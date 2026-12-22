#!/usr/bin/env bash
set -euo pipefail
a=http://127.0.0.1:8081
b=http://127.0.0.1:8082
stamp=$(openssl rand -hex 6)
title="Rust/Stalwart round trip $stamp"
curl_local() { curl --noproxy '*' --max-time 12 -sS "$@"; }
token() { curl_local -f "$1/" | sed -n 's/.*name="mail-csrf" content="\([a-f0-9]*\)".*/\1/p'; }
post() {
  local url=$1 to=$2 subject=$3 message=$4 reply=${5:-}
  jq -nc --arg to "$to" --arg subject "$subject" --arg text "$message" --arg reply "$reply" '{to:$to,subject:$subject,text:$text,reply:$reply}' |
   curl_local -f -H "Origin: $url" -H "X-Mail-CSRF: $(token "$url")" -H 'Content-Type: application/json' --data-binary @- "$url/api/send" |
   jq -e '.queued==true' >/dev/null
}
message() {
  local uri=$1 subject=$2 folder=$3
  for ((i=0;i<35;i++)); do
    if curl_local -f "$uri/api/mail" | jq -ec --arg subject "$subject" --arg folder "$folder" '.[$folder][] | select(.subject==$subject)'; then return; fi
    sleep 1
  done
  echo "No $folder message at $uri: $subject" >&2; return 1
}
post "$a" bob@beta.test "$title" "Hello Bob $stamp"
incoming=$(message "$b" "$title" inbox)
mid=$(jq -er --arg stamp "$stamp" 'select(.from[0].email=="alice@alpha.test" and (.bodyValues|tostring|contains("Hello Bob "+$stamp))) | .messageId[0]' <<<"$incoming")
message "$a" "$title" sent >/dev/null
post "$b" alice@alpha.test "Re: $title" "Received Alice $stamp" "$mid"
message "$a" "Re: $title" inbox |
  jq -e --arg mid "$mid" --arg stamp "$stamp" '.from[0].email=="bob@beta.test" and .inReplyTo[0]==$mid and (.bodyValues|tostring|contains("Received Alice "+$stamp))' >/dev/null
message "$b" "Re: $title" sent >/dev/null
printf 'PASS: both Stalwart stores expose the received messages; Sent and reply headers match.\n'
code=$(jq -nc '{to:"outside@example.org",subject:"blocked",text:"never submitted"}' |
   curl_local -o /dev/null -w '%{http_code}' -H "Origin: $a" -H "X-Mail-CSRF: $(token "$a")" -H 'Content-Type: application/json' --data-binary @- "$a/api/send")
[[ "$code" == 403 ]] && printf 'PASS: recipient outside the lab allowlist is blocked.\n'
[[ "$code" == 403 ]]
folder_id=$(jq -nc '{name:"Operations"}' |
   curl_local -f -H "Origin: $a" -H "X-Mail-CSRF: $(token "$a")" -H 'Content-Type: application/json' --data-binary @- "$a/api/folders" | jq -er .id)
jq -nc --arg id "$folder_id" '{id:$id,name:"Operations Archive"}' |
   curl_local -f -H "Origin: $a" -H "X-Mail-CSRF: $(token "$a")" -H 'Content-Type: application/json' --data-binary @- "$a/api/folders/update" | jq -e '.updated==true' >/dev/null
jq -nc --arg id "$folder_id" '{id:$id,evacuate_to_trash:true}' |
   curl_local -f -H "Origin: $a" -H "X-Mail-CSRF: $(token "$a")" -H 'Content-Type: application/json' --data-binary @- "$a/api/folders/delete" | jq -e '.deleted==true' >/dev/null
draft_id=$(jq -nc '{to:"bob@beta.test",subject:"Lab draft",text:"Saved in Stalwart"}' |
   curl_local -f -H "Origin: $a" -H "X-Mail-CSRF: $(token "$a")" -H 'Content-Type: application/json' --data-binary @- "$a/api/drafts" | jq -er .id)
jq -nc --arg id "$draft_id" '{id:$id}' |
   curl_local -f -H "Origin: $a" -H "X-Mail-CSRF: $(token "$a")" -H 'Content-Type: application/json' --data-binary @- "$a/api/drafts/delete" | jq -e '.deleted==true' >/dev/null
curl_local -f "$a/api/directory?q=bob" | jq -e '.entries | length >= 1' >/dev/null
curl_local -f "$a/api/submissions" | jq -e 'has("supported")' >/dev/null
curl_local -f "$a/api/admin/diagnostics" | jq -e '.gateway.sendingPolicy == "restricted-allowlist"' >/dev/null
printf 'PASS: folders, drafts, directory autocomplete, delivery diagnostics, and admin posture endpoints verified.\n'
