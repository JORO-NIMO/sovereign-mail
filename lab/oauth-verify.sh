#!/usr/bin/env bash
# Real Stalwart, real HTTPS, and a real authorization-code round trip.
# Test-only scripted interaction with the built-in Stalwart sign-in endpoint.
set -euo pipefail
umask 077
root=${1:?lab directory required}
issuer=https://127.0.0.1:17443
origin=https://127.0.0.1:18443
client="sovereign-release-$(openssl rand -hex 6)"
pids=()
cleanup(){ for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Sovereign Mail private release CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$root/ca.key" -out "$root/ca.pem" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' \
  -addext 'subjectAltName=IP:127.0.0.1' -addext 'basicConstraints=critical,CA:FALSE' \
  -addext 'extendedKeyUsage=serverAuth' -keyout "$root/localhost.key" -out "$root/localhost.csr" >/dev/null 2>&1
openssl x509 -req -in "$root/localhost.csr" -CA "$root/ca.pem" -CAkey "$root/ca.key" -CAcreateserial \
  -days 1 -copy_extensions copy -out "$root/localhost.pem" >/dev/null 2>&1
node lab/tls-proxy.cjs "$root/localhost.key" "$root/localhost.pem" >"$root/tls.log" 2>&1 & pids+=("$!")
c(){ curl --noproxy '*' --cacert "$root/ca.pem" --max-time 10 -sS "$@"; }
for ((i=0;i<30;i++)); do c -f "$issuer/healthz/live" >/dev/null 2>&1 && break; sleep 1; done
printf 'machine 127.0.0.1 login orgadmin@alpha.test password %s\n' "$(cat "$root/alpha/org-admin-password")" >"$root/admin.netrc"
jq -nc --arg id "$client" --arg cb "$origin/oauth/callback" '{
 using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[
 ["x:OAuthClient/set",{create:{client:{clientId:$id,description:"Sovereign release check",redirectUris:{($cb):true},
 scopes:{mail:true},grantTypes:{authorizationCode:true}}}},"o"]]}' |
 c -f --netrc-file "$root/admin.netrc" -H 'content-type: application/json' --data-binary @- "$issuer/jmap/" |
 jq -e 'if (.methodResponses[0][1].created.client.id|type)=="string" then true else error(.methodResponses[0][1]|del(.created)|tostring) end' >/dev/null
env MAIL_WEB_PORT=8081 MAIL_PUBLIC_ORIGIN="$origin" MAIL_ORG_DOMAIN=alpha.test MAIL_JMAP="$issuer/jmap/session" \
 MAIL_OAUTH_ISSUER="$issuer" MAIL_OAUTH_CLIENT_ID="$client" MAIL_ALLOWED_TO=bob@beta.test MAIL_PRIVATE_CA_FILE="$root/ca.pem" \
 "${MAIL_APP_BIN:?set MAIL_APP_BIN}" >"$root/oauth-gateway.log" 2>&1 & pids+=("$!")
for ((i=0;i<30;i++)); do if c -f "$origin/" >"$root/gateway-index" 2>/dev/null; then break; fi; sleep 1; done
csrf=$(sed -n 's/.*name="mail-csrf" content="\([a-f0-9]*\)".*/\1/p' "$root/gateway-index")
[[ -n "$csrf" ]]
landing=$(c -f -c "$root/oauth.session" -H "Origin: $origin" -H "X-Mail-CSRF: $csrf" -d '{}' "$origin/api/oauth/start" | jq -er .redirect)
case "$landing" in "$issuer/login?"*) ;; *) exit 1 ;; esac
request=${landing#*\?}
jq -nc --arg q "$request" --rawfile pw "$root/alpha/app-password" \
 '{type:"authCode",accountName:"alice@alpha.test",accountSecret:($pw|rtrimstr("\n")),mfaToken:null,query:$q,consent:true}' |
 c -f -H 'content-type: application/json' --data-binary @- "$issuer/api/auth" >"$root/auth-response.json"
callback=$(node -e 'const data=require(process.argv[1]);const origin=process.argv[2];let found;
function walk(x){if(typeof x==="string"&&x.startsWith(origin+"/oauth/callback?"))found=x;else if(x&&typeof x==="object")Object.values(x).forEach(walk);}
walk(data);if(!found){console.error("No OAuth redirect. Response keys:",Object.keys(data),Object.keys(data.data||{}));process.exit(1)} console.log(found);' "$root/auth-response.json" "$origin")
c -f -L -b "$root/oauth.session" -c "$root/oauth.session" "$callback" >/dev/null
c -f -b "$root/oauth.session" "$origin/api/mail" | jq -e '.email=="alice@alpha.test" and .inbox==[] and .sent==[]' >/dev/null
[[ "$(c -o /dev/null -w '%{http_code}' -b "$root/oauth.session" -H "Origin: $origin" -H "X-Mail-CSRF: $csrf" -d '{}' "$origin/api/logout")" == 403 ]]
csrf=$(c -f -b "$root/oauth.session" "$origin/api/session" | jq -er '.csrf')
[[ "$(c -o /dev/null -w '%{http_code}' -b "$root/oauth.session" "$callback")" == 401 ]]
c -f -b "$root/oauth.session" -H "Origin: $origin" -H "X-Mail-CSRF: $csrf" -d '{}' "$origin/api/logout" | jq -e '.signedOut' >/dev/null
[[ "$(c -o /dev/null -w '%{http_code}' -b "$root/oauth.session" "$origin/api/mail")" == 401 ]]
echo 'PASS: real Stalwart authorization code + PKCE, trusted HTTPS, mailbox lookup, callback replay protection and logout.'
if [[ "${MAIL_OAUTH_BROWSER_CHECK:-0}" == 1 ]]; then node lab/oauth-browser.cjs "$root"; fi
