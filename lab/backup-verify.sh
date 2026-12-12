#!/usr/bin/env bash
# Restore only into a new test directory. Never use --force or a real mail store.
set -euo pipefail
umask 077
root=${1:?lab directory required}
alpha_pid=${2:?original disposable alpha process ID required}
stalwart=${STALWART_BIN:-stalwart}
source_dir="$root/alpha"
fresh_dir="$root/alpha-restored"
admin="http://127.0.0.1:17081"
web="http://127.0.0.1:8081"
p=''
cleanup() { if [[ -n "$p" ]]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi; }
trap cleanup EXIT
mkdir -p "$fresh_dir"
c() { curl --noproxy '*' -sS --max-time 10 "$@"; }
printf 'machine 127.0.0.1 login orgadmin@alpha.test password %s\n' "$(cat "$source_dir/org-admin-password")" >"$fresh_dir/restore.netrc"
mgmt() {
  jq -c '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:.}' |
    c -f --netrc-file "$fresh_dir/restore.netrc" -H 'content-type: application/json' --data-binary @- "$admin/jmap/"
}
issue_login() {
  local csrf
  csrf=$(c -f "$web/" | sed -n 's/.*name="mail-csrf" content="\([a-f0-9]*\)".*/\1/p')
  jq -nc --rawfile pw "$source_dir/app-password" '{email:"alice@alpha.test",password:($pw|rtrimstr("\n"))}' |
    c -f -c "$fresh_dir/web.session" -H "Origin: $web" -H "X-Mail-CSRF: $csrf" -H 'content-type: application/json' \
      --data-binary @- "$web/api/login" | jq -e '.signedIn' >/dev/null
}
inventory() {
  c -f -b "$fresh_dir/web.session" "$web/api/mail" |
    jq -ce 'select(.email=="alice@alpha.test" and (.inbox|length)>0 and (.sent|length)>0) |
          {inbox:[.inbox[]|{id,subject,bodyValues}],sent:[.sent[]|{id,subject,bodyValues}]}'
}
issue_login
inventory >"$fresh_dir/before.json"
openssl rand -base64 32 >"$fresh_dir/backup.key"
openssl rand -base64 32 >"$fresh_dir/wrong.key"
key_id=$(jq -nc --rawfile key "$fresh_dir/backup.key" '[
 ["x:SymmetricKey/set",{create:{key:{description:"Disposable backup test key",
   key:{"@type":"Value",secret:($key|rtrimstr("\n"))}}}},"k"]]' | mgmt |
 jq -er 'if .methodResponses[0][1].created.key.id then .methodResponses[0][1].created.key.id else error(.methodResponses[0][1]|del(.created)|tostring) end')
jq -nc --arg dir "$fresh_dir/backup" --arg key "$key_id" '[
 ["x:DataRetention/set",{update:{singleton:{backupTarget:{"@type":"FileSystem",path:$dir},
  backupEncryptionKey:$key,backupVerify:"full"}}},"d"]]' | mgmt |
 jq -e 'if (.methodResponses[0][0]=="x:DataRetention/set" and (.methodResponses[0][1].notUpdated|not)) then true else error(.methodResponses[0][1]|tostring) end' >/dev/null
stop_original() {
  local pid=$1
  kill -TERM "$pid"
  for ((i=0;i<15;i++)); do
    if ! kill -0 "$pid" 2>/dev/null || [[ "$(ps -p "$pid" -o stat=)" == Z* ]]; then return; fi
    sleep 1
  done
  echo 'Original lab listener did not stop' >&2; return 1
}
wait_alpha() {
  for ((i=0;i<45;i++)); do if c -f "$admin/healthz/live" >/dev/null 2>&1; then return; fi; sleep 1; done
  echo 'Lab Stalwart did not start' >&2; return 1
}
# Reload the newly created encryption-key registry before running maintenance.
stop_original "$alpha_pid"
env TOKIO_WORKER_THREADS=2 STALWART_PUBLIC_URL="$admin" "$stalwart" -c "$source_dir/config.json" >"$fresh_dir/backup-server.log" 2>&1 & p=$!
wait_alpha
jq -nc --arg due "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '[
 ["x:Task/set",{create:{job:{"@type":"StoreMaintenance",maintenanceType:"backup",status:{"@type":"Pending",due:$due}}}},"b"]]' |
 mgmt | jq -e 'if .methodResponses[0][1].created.job.id then true else error(.methodResponses[0][1]|tostring) end' >/dev/null
for ((i=0;i<55;i++)); do
  if grep -F 'store.data-store-backed-up' "$source_dir"/events.* >/dev/null 2>&1; then break; fi
  sleep 1
done
grep -F 'store.data-store-backed-up' "$source_dir"/events.* >/dev/null
jq --arg path "$fresh_dir/store" '.path=$path' "$source_dir/config.json" >"$fresh_dir/config.json"
"$stalwart" -c "$fresh_dir/config.json" --restore-backup "$fresh_dir/backup" --backup-key-file "$fresh_dir/wrong.key" >"$fresh_dir/wrong-key.log" 2>&1 && { echo 'Unexpectedly restored with wrong key' >&2; exit 1; }
grep -Ei 'fingerprint|wrong key|does not match|key mismatch|incorrect key' "$fresh_dir/wrong-key.log" >/dev/null || { echo 'Wrong-key refusal reason was not confirmed' >&2; exit 1; }
"$stalwart" -c "$fresh_dir/config.json" --restore-backup "$fresh_dir/backup" --backup-key-file "$fresh_dir/backup.key" >"$fresh_dir/restore.log" 2>&1
# Stop the old test server only after the new data directory has been restored.
stop_original "$p"
wait "$p" || true
env TOKIO_WORKER_THREADS=2 STALWART_PUBLIC_URL="$admin" "$stalwart" -c "$fresh_dir/config.json" >"$fresh_dir/stalwart.log" 2>&1 & p=$!
wait_alpha
issue_login
inventory >"$fresh_dir/after.json"
cmp "$fresh_dir/before.json" "$fresh_dir/after.json"
echo 'PASS: encrypted Stalwart backup rejects the wrong key and restores both Inbox and Sent into a fresh store.'
