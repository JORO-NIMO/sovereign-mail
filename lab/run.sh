#!/usr/bin/env bash
# Runs a clean two-node Stalwart lab; never binds public ports.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
mode=${1:-verify}
[[ "$mode" == verify || "$mode" == serve || "$mode" == tenant-verify || "$mode" == tenant-serve || "$mode" == oauth-verify || "$mode" == backup-verify ]] || { echo "Use verify, serve, tenant-verify, tenant-serve, oauth-verify, or backup-verify" >&2; exit 2; }
for tool in jq curl openssl; do command -v "$tool" >/dev/null; done
stalwart=${STALWART_BIN:-stalwart}
app=${MAIL_APP_BIN:-"$PWD/target/debug/sovereign-mail"}
command -v "$stalwart" >/dev/null
test -x "$app" || { echo "Run cargo build --locked first" >&2; exit 2; }
root=$(mktemp -d)
pids=()
cleanup() {
  local rc=$?
  trap - EXIT
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
  if [[ $rc != 0 ]]; then
    echo "Lab failed; private logs preserved at $root" >&2
  elif [[ "$mode" == *verify ]]; then rm -rf "$root"
  else echo "Lab logs and stores saved at $root"
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
wait_url() {
  local url=$1
  for ((i=0;i<80;i++)); do
    if curl -fsS --noproxy '*' --max-time 2 "$url" >/dev/null 2>&1; then return; fi
    sleep 1
  done
  echo "Timed out: $url" >&2; return 1
}
call_admin() {
  local port=$1 secret=$2
  jq -c '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:.}' |
    curl -fsS --noproxy '*' --max-time 25 -u "admin:$secret" -H 'content-type: application/json' --data-binary @- "http://127.0.0.1:$port/jmap/"
}
checked() {
  local data
  data=$(cat)
  jq -e '(.methodResponses|length)>0 and all(.methodResponses[]; .[0]!="error" and (.[1]|((.notCreated // {})+(.notUpdated // {})+(.notDestroyed // {}))|length)==0)' >/dev/null <<<"$data" ||
    { jq 'del(.methodResponses[]?[1].created)' <<<"$data" >&2; return 1; }
  printf '%s\n' "$data"
}
new_node() {
  local name=$1 user=$2 port=$3 smtp=$4 peer=$5 peer_smtp=$6
  local cfg="$root/$name" secret password org_password p domain listeners
  mkdir -p "$cfg/db"
  secret=$(openssl rand -hex 18); password=$(openssl rand -hex 18)
  printf '%s\n' "$password" >"$cfg/app-password"
  org_password=$(openssl rand -hex 18)
  printf '%s\n' "$org_password" >"$cfg/org-admin-password"
  echo "Bootstrapping $name.test…" >&2
  env TOKIO_WORKER_THREADS=2 STALWART_RECOVERY_ADMIN="admin:$secret" STALWART_RECOVERY_MODE_BIND=127.0.0.1 \
    STALWART_RECOVERY_MODE_PORT="$port" "$stalwart" -c "$cfg/config.json" >"$cfg/bootstrap.log" 2>&1 &
  p=$!; pids+=("$p")
  wait_url "http://127.0.0.1:$port/healthz/live"
  jq -nc --arg d "$name.test" --arg path "$cfg/db" '[
    ["x:Bootstrap/set",{update:{singleton:{defaultHostname:("mail."+$d),defaultDomain:$d,requestTlsCertificate:false,
      generateDkimKeys:false,dataStore:{"@type":"RocksDb",path:$path,poolWorkers:2},tracer:{"@type":"Log",path:($path+"/.."),prefix:"events",ansi:false,level:"info"}}}},"s"]
  ]' | call_admin "$port" "$secret" | checked >/dev/null
  kill "$p"; wait "$p" || true
  test -s "$cfg/config.json"
  env TOKIO_WORKER_THREADS=2 STALWART_RECOVERY_ADMIN="admin:$secret" STALWART_RECOVERY_MODE=1 STALWART_RECOVERY_MODE_BIND=127.0.0.1 \
    STALWART_RECOVERY_MODE_PORT="$port" "$stalwart" -c "$cfg/config.json" >"$cfg/setup.log" 2>&1 &
  p=$!; pids+=("$p")
  wait_url "http://127.0.0.1:$port/healthz/live"
  domain=$(jq -nc '[["x:Domain/get",{},"d"]]' | call_admin "$port" "$secret" | checked |
    jq -er --arg name "$name.test" '.methodResponses[0][1].list[] | select(.name==$name) | .id')
  listeners=$(jq -nc '[["x:NetworkListener/get",{},"l"]]' | call_admin "$port" "$secret" | checked |
    jq -ec '[.methodResponses[0][1].list[].id]')
  jq -nc --arg u "$user" --arg pw "$password" --arg org_pw "$org_password" --arg d "$domain" --argjson listeners "$listeners" \
      --arg http "127.0.0.1:$port" --arg incoming "127.0.0.1:$smtp" --arg peer "$peer.test" --argjson peer_port "$peer_smtp" '[
    ["x:NetworkListener/set",{destroy:$listeners,create:{
      http:{name:"lab-http",protocol:"http",bind:{($http):true},implicitTls:false},
      smtp:{name:"lab-smtp",protocol:"smtp",bind:{($incoming):true},implicitTls:false}
    }},"l"],
    ["x:Account/set",{create:{user:{"@type":"User",name:$u,domainId:$d,roles:{"@type":"User"},
      credentials:{"0":{"@type":"Password",secret:$pw}}},
      orgadmin:{"@type":"User",name:"orgadmin",domainId:$d,roles:{"@type":"Admin"},
      credentials:{"0":{"@type":"Password",secret:$org_pw}}}}},"a"],
    ["x:MtaStageAuth/set",{update:{singleton:{require:{else:"local_port != 25",match:{"0":{if:"listener == \u0027lab-smtp\u0027",then:"false"}}}}}},"auth"],
    ["x:MtaRoute/set",{create:{relay:{"@type":"Relay",name:"lab-peer",host:"127.0.0.1",port:$peer_port,protocol:"smtp",implicitTls:false,allowInvalidCerts:true}}},"r"],
    ["x:MtaOutboundStrategy/set",{update:{singleton:{route:{else:"\u0027local\u0027",match:{"0":{if:("rcpt_domain == \u0027"+$peer+"\u0027"),then:"\u0027lab-peer\u0027"}}}}}},"o"]
  ]' | call_admin "$port" "$secret" | checked >/dev/null
  kill "$p"; wait "$p" || true
  local public_url="http://127.0.0.1:$port"
  if [[ "$mode" == oauth-verify ]]; then public_url=https://127.0.0.1:17443; fi
  env TOKIO_WORKER_THREADS=2 STALWART_PUBLIC_URL="$public_url" \
    "$stalwart" -c "$cfg/config.json" >"$cfg/stalwart.log" 2>&1 &
  pids+=("$!")
}
new_node alpha alice 17081 17251 beta 17252
alpha_live=${pids[${#pids[@]}-1]}
if [[ "$mode" == oauth-verify ]]; then
  wait_url "http://127.0.0.1:17081/healthz/live"
  MAIL_APP_BIN="$app" bash lab/oauth-verify.sh "$root"
  exit 0
fi
new_node beta bob 17082 17252 alpha 17251
for spec in 'alpha alice 17081 8081 bob@beta.test' 'beta bob 17082 8082 alice@alpha.test'; do
  read -r node user jport wport recipient <<<"$spec"
  wait_url "http://127.0.0.1:$jport/healthz/live"
  mode_config=()
  ready=/api/mail
  if [[ "$mode" == tenant-* || "$mode" == backup-verify ]]; then
    mode_config=(MAIL_ORG_DOMAIN="$node.test")
    ready=/
  else
    mode_config=(MAIL_FIXED_PILOT=1 MAIL_EMAIL="$user@$node.test" MAIL_PASSWORD_FILE="$root/$node/app-password")
  fi
  env "${mode_config[@]}" MAIL_WEB_PORT="$wport" MAIL_JMAP="http://127.0.0.1:$jport/jmap/session" MAIL_ALLOWED_TO="$recipient" \
    "$app" >"$root/$node/web.log" 2>&1 &
  pids+=("$!")
  wait_url "http://127.0.0.1:$wport$ready"
done
if [[ "$mode" == *verify ]]; then
  if [[ "$mode" == tenant-verify || "$mode" == backup-verify ]]; then
    bash lab/tenant-verify.sh "$root"
    if [[ "$mode" == backup-verify ]]; then bash lab/backup-verify.sh "$root" "$alpha_live"; fi
  else
    bash lab/verify.sh
  fi
  if [[ "$mode" == verify && "${MAIL_BROWSER_CHECK:-0}" == 1 ]]; then node lab/browser-check.cjs; fi
else
  printf 'Alice: http://127.0.0.1:8081\nBob:   http://127.0.0.1:8082\nPress Ctrl+C to stop the local lab.\n'
  if [[ "$mode" == tenant-serve ]]; then
    printf 'Temporary test app-password files are in the private lab directory: %s\n' "$root"
  fi
  wait -n
fi
