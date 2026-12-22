#!/usr/bin/env bash
# Exercises the HTTPS-mode gateway boundary over its internal loopback port.
# The placeholder issuer is never contacted by this test.
set -euo pipefail
umask 077
app=${MAIL_APP_BIN:-"$PWD/target/debug/sovereign-mail"}
d=$(mktemp -d)
p=''
cleanup() { if [[ -n "$p" ]]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi; rm -rf "$d"; }
trap cleanup EXIT
host=webmail.example.org
origin=https://$host
internal=http://127.0.0.1:18088
export MAIL_WEB_PORT=18088 MAIL_PUBLIC_ORIGIN="$origin" MAIL_ORG_DOMAIN=example.org
export MAIL_JMAP=https://mail.example.org/jmap/session MAIL_OAUTH_ISSUER=https://mail.example.org
export MAIL_OAUTH_CLIENT_ID=reviewed-client MAIL_ALLOWED_TO=qa@example.net
unset MAIL_FIXED_PILOT MAIL_EMAIL MAIL_PASSWORD_FILE MAIL_OAUTH_SECRET_FILE
"$app" >"$d/gateway.log" 2>&1 & p=$!
req() { curl --noproxy '*' -sS --max-time 8 -H "Host: $host" "$@"; }
status() { req -o /dev/null -w '%{http_code}' "$@"; }
for ((i=0;i<30;i++)); do req -f "$internal/" >"$d/index" 2>/dev/null && break; sleep 1; done
csrf=$(sed -n 's/.*name="mail-csrf" content="\([a-f0-9]*\)".*/\1/p' "$d/index")
grep -q 'name="mail-interactive" content="oauth"' "$d/index"
[[ -n "$csrf" && "$(status "$internal/api/mail")" == 401 ]]
[[ "$(status "$internal/api/session")" == 401 ]]
[[ "$(status "$internal/api/directory")" == 401 ]]
[[ "$(status "$internal/api/submissions")" == 401 ]]
[[ "$(status "$internal/api/admin/diagnostics")" == 401 ]]
[[ "$(status "$internal/api/attachments/msg1/blob1")" == 401 ]]
[[ "$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' "$internal/healthz")" == 204 ]]
[[ "$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' "$internal/readyz")" == 204 ]]
[[ "$(status -H 'Origin: https://unrelated.example.net' -H "X-Mail-CSRF: $csrf" -d '{}' "$internal/api/oauth/start")" == 403 ]]
[[ "$(status -H "Origin: $origin" -H "X-Mail-CSRF: $csrf" -H 'content-type: application/json' -d '{"email":"x@example.org","password":"ignored"}' "$internal/api/login")" == 404 ]]
req -f -D "$d/headers" -H "Origin: $origin" -H "X-Mail-CSRF: $csrf" -d '{}' "$internal/api/oauth/start" |
  jq -e '.redirect | startswith("https://mail.example.org/login?") and contains("code_challenge_method=S256") and contains("redirect_uri=https%3A%2F%2Fwebmail.example.org%2Foauth%2Fcallback") and contains("scope=urn%3Aietf%3Aparams%3Aoauth%3Ascope%3Amail")' >/dev/null
grep -Eiq '^set-cookie: __Host-sovereign-oauth=[a-f0-9]{32}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=300' "$d/headers"
[[ "$(status "$internal/oauth/callback?state=00000000000000000000000000000000&code=invalid")" == 401 ]]
[[ "$(status -H "Host: wrong.example.org" "$internal/")" == 403 ]] || [[ "$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' "$internal/")" == 403 ]]
echo 'PASS: production mode uses S256, secure handshake cookies and a pinned issuer; rejects password fallback, foreign origins, forged callback state, and unauthenticated inbox access.'
