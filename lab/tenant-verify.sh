#!/usr/bin/env bash
# Against two independent Stalwart stores and two isolated Rust gateways.
set -euo pipefail
umask 077
root=${1:?lab directory required}
a=http://127.0.0.1:8081
b=http://127.0.0.1:8082
stamp=$(openssl rand -hex 6)
title="Organization lab $stamp"
curl_local() { curl --noproxy '*' --max-time 12 -sS "$@"; }
token() { local url=$1; shift; curl_local -f "$@" "$url/" | sed -n 's/.*name="mail-csrf" content="\([a-f0-9]*\)".*/\1/p'; }
status() { curl_local -o /dev/null -w '%{http_code}' "$@"; }
login() {
  local url=$1 email=$2 secret_file=$3
  shift 3
  jq -nc --arg email "$email" --rawfile pw "$secret_file" '{email:$email,password:($pw|rtrimstr("\n"))}' |
   curl_local -o /dev/null -w '%{http_code}' "$@" -H "Origin: $url" -H "X-Mail-CSRF: $(token "$url")" \
      -H 'Content-Type: application/json' --data-binary @- "$url/api/login"
}
send_message() {
  local url=$1 jar=$2 to=$3 subject=$4 message=$5 reply=${6:-}
  jq -nc --arg to "$to" --arg subject "$subject" --arg text "$message" --arg reply "$reply" '{to:$to,subject:$subject,text:$text,reply:$reply}' |
   curl_local -fb "$jar" -H "Origin: $url" -H "X-Mail-CSRF: $(token "$url" -b "$jar")" -H 'Content-Type: application/json' --data-binary @- "$url/api/send" |
   jq -e '.queued==true' >/dev/null
}
message() {
  local url=$1 jar=$2 subject=$3 folder=$4
  for ((i=0;i<35;i++)); do
    if curl_local -fb "$jar" "$url/api/mail" | jq -ec --arg subject "$subject" --arg folder "$folder" '.[$folder][] | select(.subject==$subject)'; then return; fi
    sleep 1
  done
  echo "No $folder message at $url: $subject" >&2; return 1
}
received_message() {
  local url=$1 jar=$2 subject=$3
  for ((i=0;i<35;i++)); do
    local result
    result=$(curl_local -fb "$jar" "$url/api/mail")
    if jq -ec --arg subject "$subject" '.inbox[] | select(.subject==$subject)' <<<"$result"; then return; fi
    if jq -ec --arg subject "$subject" '.junk[] | select(.subject==$subject)' <<<"$result"; then return; fi
    sleep 1
  done
  echo "No received message at $url: $subject" >&2; return 1
}
management() {
  local url=$1 identity=$2
  jq -c '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:.}' |
    curl_local -f --netrc-file "$identity" -H 'content-type: application/json' --data-binary @- "$url/jmap/"
}
make_auth() {
  local account=$1 password_file=$2 path=$3
  printf 'machine 127.0.0.1 login %s password %s\n' "$account" "$(cat "$password_file")" >"$path"
}
alpha_jmap=http://127.0.0.1:17081
beta_jmap=http://127.0.0.1:17082
make_auth orgadmin@alpha.test "$root/alpha/org-admin-password" "$root/alpha.admin.netrc"
make_auth orgadmin@beta.test "$root/beta/org-admin-password" "$root/beta.admin.netrc"
make_auth alice@alpha.test "$root/alpha/app-password" "$root/alice.user.netrc"
alpha_domain=$(jq -nc '[["x:Domain/get",{},"d"]]' | management "$alpha_jmap" "$root/alpha.admin.netrc" |
  jq -er '.methodResponses[0][1].list[] | select(.name=="alpha.test") | .id')
jq -nc '[["x:Domain/get",{},"d"]]' | management "$beta_jmap" "$root/beta.admin.netrc" |
  jq -e '(.methodResponses[0][1].list | map(.name)) == ["beta.test"]' >/dev/null
if jq -nc '[["x:Domain/get",{},"d"]]' | management "$beta_jmap" "$root/alpha.admin.netrc" >/dev/null 2>&1; then
  echo 'Alpha admin unexpectedly authenticated to Beta' >&2; exit 1
fi
printf '%s\n' "$(openssl rand -hex 18)" >"$root/alpha/carol-password"
jq -nc --arg d "$alpha_domain" --rawfile pw "$root/alpha/carol-password" '[
  ["x:Account/set",{create:{new:{"@type":"User",name:"carol",domainId:$d,roles:{"@type":"User"},
    credentials:{"0":{"@type":"Password",secret:($pw|rtrimstr("\n"))}}}}},"a"]
]' | management "$alpha_jmap" "$root/alpha.admin.netrc" | jq -e '.methodResponses[0][1].created.new.id | type == "string"' >/dev/null
jq -nc '[["x:Account/get",{},"a"]]' | management "$alpha_jmap" "$root/alice.user.netrc" |
  jq -e '.methodResponses[0][0]=="error"' >/dev/null
[[ "$(login "$a" carol@alpha.test "$root/alpha/carol-password" -c "$root/carol.session")" == 200 ]]
curl_local -fb "$root/carol.session" "$a/api/mail" |
  jq -e '.email=="carol@alpha.test" and .inbox==[] and .sent==[]' >/dev/null
echo 'PASS: organization admin created a mailbox; the peer admin and ordinary user had no access to its management.'

[[ "$(status "$a/api/mail")" == 401 ]]
[[ "$(status "$b/api/mail")" == 401 ]]
[[ "$(login "$a" bob@beta.test "$root/beta/app-password")" == 401 ]]
[[ "$(login "$b" alice@alpha.test "$root/alpha/app-password")" == 401 ]]
[[ "$(login "$a" alice@alpha.test "$root/alpha/app-password" -c "$root/a.session")" == 200 ]]
[[ "$(login "$b" bob@beta.test "$root/beta/app-password" -c "$root/b.session")" == 200 ]]
[[ "$(status -b "$root/a.session" "$b/api/mail")" == 401 ]]
[[ "$(status -b "$root/b.session" "$a/api/mail")" == 401 ]]
[[ "$(status -b "$root/a.session" -H "Origin: $a" -H 'content-type: application/json' -d '{}' "$a/api/send")" == 403 ]]
echo 'PASS: signed-out access, wrong-organization credentials, cross-organization sessions, and untrusted writes are rejected.'
send_message "$a" "$root/a.session" bob@beta.test "$title" "From Alpha $stamp"
incoming=$(received_message "$b" "$root/b.session" "$title")
mid=$(jq -er --arg stamp "$stamp" 'select(.from[0].email=="alice@alpha.test" and (.bodyValues|tostring|contains("From Alpha "+$stamp))) | .messageId[0]' <<<"$incoming")
message "$a" "$root/a.session" "$title" sent >/dev/null
send_message "$b" "$root/b.session" alice@alpha.test "Re: $title" "From Beta $stamp" "$mid"
received_message "$a" "$root/a.session" "Re: $title" |
  jq -e --arg mid "$mid" --arg stamp "$stamp" '.from[0].email=="bob@beta.test" and .inReplyTo[0]==$mid and (.bodyValues|tostring|contains("From Beta "+$stamp))' >/dev/null
message "$b" "$root/b.session" "Re: $title" sent >/dev/null
curl_local -fb "$root/carol.session" "$a/api/mail" |
  jq -e '.email=="carol@alpha.test" and .inbox==[] and .sent==[]' >/dev/null
echo 'PASS: mail and linked reply crossed the Stalwart stores; another user in Alpha cannot see Alice’s mail.'
[[ "$(status -b "$root/a.session" -H "Origin: $a" -H "X-Mail-CSRF: $(token "$a" -b "$root/a.session")" -H 'content-type: application/json' -d '{}' "$a/api/logout")" == 200 ]]
[[ "$(status -b "$root/a.session" "$a/api/mail")" == 401 ]]
echo 'PASS: sign-out revokes the existing session.'
