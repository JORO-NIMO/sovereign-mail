#!/usr/bin/env bash
# Sovereign Mail — Organization Bootstrapper for Live Stalwart
# Reads deploy/live/gateway.env, registers the organization domain, generates
# a DKIM key, enables internal directory queries, registers the exact OAuth 2.1
# PKCE client for webmail.<domain>, and optionally creates the first user mailbox.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$SCRIPT_DIR/live/gateway.env"
STALWART_URL="http://127.0.0.1:8080"
ADMIN_USER="admin"
ADMIN_PASS=""
FIRST_USER=""
FIRST_USER_NAME=""
ENABLE_DIRECTORY=1

info()  { printf '\033[1;34m[info]\033[0m %s\n' "$*"; }
ok()    { printf '\033[1;32m[ok]\033[0m   %s\n' "$*"; }
warn()  { printf '\033[1;33m[warn]\033[0m %s\n' "$*"; }
fail()  { printf '\033[1;31m[fail]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  bash deploy/bootstrap-org.sh --admin-password <pass> [options]

Options:
  --env <path>             Path to gateway.env (default: deploy/live/gateway.env)
  --stalwart-url <url>     Loopback or HTTPS Stalwart JMAP base URL (default: http://127.0.0.1:8080)
  --admin-user <user>      Stalwart admin username (default: admin)
  --admin-password <pass>  Stalwart admin password (or set STALWART_ADMIN_PASS env var)
  --user <localpart>       Optional first user mailbox to create (e.g. alice -> alice@<domain>)
  --user-name <name>       Display name for --user
  --no-directory           Do not enable internal Principal/query directory autocomplete
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env)            ENV_FILE="$2"; shift 2 ;;
    --stalwart-url)   STALWART_URL="$2"; shift 2 ;;
    --admin-user)     ADMIN_USER="$2"; shift 2 ;;
    --admin-password) ADMIN_PASS="$2"; shift 2 ;;
    --user)           FIRST_USER="$2"; shift 2 ;;
    --user-name)      FIRST_USER_NAME="$2"; shift 2 ;;
    --no-directory)   ENABLE_DIRECTORY=0; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                fail "Unknown option: $1" ;;
  esac
done

for cmd in curl jq openssl; do
  command -v "$cmd" >/dev/null 2>&1 || fail "Missing required tool: $cmd"
done

[[ -f "$ENV_FILE" ]] || fail "Environment file not found: $ENV_FILE (run deploy/install.sh first)"

# Read required keys safely from gateway.env without executing arbitrary shell
get_env_val() {
  local key="$1"
  grep -E "^${key}=" "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- | tr -d '\r'
}

DOMAIN="$(get_env_val MAIL_ORG_DOMAIN)"
PUBLIC_ORIGIN="$(get_env_val MAIL_PUBLIC_ORIGIN)"
CLIENT_ID="$(get_env_val MAIL_OAUTH_CLIENT_ID)"
OAUTH_SCOPES="$(get_env_val MAIL_OAUTH_SCOPES)"

[[ -n "$DOMAIN" ]]        || fail "MAIL_ORG_DOMAIN missing in $ENV_FILE"
[[ -n "$PUBLIC_ORIGIN" ]] || fail "MAIL_PUBLIC_ORIGIN missing in $ENV_FILE"
[[ -n "$CLIENT_ID" ]]     || fail "MAIL_OAUTH_CLIENT_ID missing in $ENV_FILE"

ADMIN_PASS="${ADMIN_PASS:-${STALWART_ADMIN_PASS:-}}"
if [[ -z "$ADMIN_PASS" ]]; then
  read -r -s -p "Stalwart admin password for '$ADMIN_USER': " ADMIN_PASS
  echo ""
fi
[[ -n "$ADMIN_PASS" ]] || fail "Admin password is required."

CALLBACK_URI="${PUBLIC_ORIGIN%/}/oauth/callback"

# Build temporary netrc so password never appears in process command-line arguments
NETRC_FILE="$(mktemp)"
cleanup() { rm -f "$NETRC_FILE"; }
trap cleanup EXIT
STALWART_HOST="$(printf '%s' "$STALWART_URL" | sed -E 's#^https?://([^/:]+).*#\1#')"
printf 'machine %s login %s password %s\n' "$STALWART_HOST" "$ADMIN_USER" "$ADMIN_PASS" >"$NETRC_FILE"
chmod 600 "$NETRC_FILE"

jmap_admin() {
  jq -c '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:.}' | \
    curl -fsS --max-time 20 --netrc-file "$NETRC_FILE" \
      -H 'content-type: application/json' \
      --data-binary @- "${STALWART_URL%/}/jmap/"
}

info "Connecting to Stalwart at $STALWART_URL…"
DOMAINS_RES="$(jq -nc '[["x:Domain/get",{},"d"]]' | jmap_admin)"
DOMAIN_ID="$(jq -r --arg d "$DOMAIN" '.methodResponses[0][1].list[]? | select(.name==$d) | .id' <<<"$DOMAINS_RES" | head -n 1)"

if [[ -z "$DOMAIN_ID" ]]; then
  info "Creating domain '$DOMAIN' in Stalwart…"
  CREATE_DOM="$(jq -nc --arg d "$DOMAIN" '[["x:Domain/set",{create:{org:{name:$d,description:"Sovereign Mail organization domain"}}},"d"]]' | jmap_admin)"
  DOMAIN_ID="$(jq -er '.methodResponses[0][1].created.org.id' <<<"$CREATE_DOM")"
  ok "Domain '$DOMAIN' created (id: $DOMAIN_ID)."
else
  ok "Domain '$DOMAIN' already exists (id: $DOMAIN_ID)."
fi

# Register OAuth 2.1 Authorization Code + PKCE client
info "Registering OAuth client '$CLIENT_ID' with redirect '$CALLBACK_URI'…"
SCOPES_JSON='{"mail":true}'
if [[ "$OAUTH_SCOPES" == *"contacts"* ]]; then
  SCOPES_JSON='{"mail":true,"contacts":true}'
fi

EXISTING_OAUTH="$(jq -nc '[["x:OAuthClient/get",{},"o"]]' | jmap_admin)"
HAS_CLIENT="$(jq -r --arg id "$CLIENT_ID" '.methodResponses[0][1].list[]? | select(.clientId==$id) | .id' <<<"$EXISTING_OAUTH" | head -n 1)"

if [[ -z "$HAS_CLIENT" ]]; then
  OAUTH_RES="$(jq -nc --arg id "$CLIENT_ID" --arg cb "$CALLBACK_URI" --argjson sc "$SCOPES_JSON" '[
    ["x:OAuthClient/set",{create:{webmail:{
      clientId:$id,
      description:"Sovereign Mail Webmail Gateway",
      redirectUris:{($cb):true},
      scopes:$sc,
      grantTypes:{authorizationCode:true}
    }}},"o"]
  ]' | jmap_admin)"
  jq -e '.methodResponses[0][1].created.webmail.id | type == "string"' >/dev/null <<<"$OAUTH_RES" \
    || fail "Failed to register OAuth client: $(jq -c '.methodResponses[0][1]' <<<"$OAUTH_RES")"
  ok "OAuth client '$CLIENT_ID' registered."
else
  ok "OAuth client '$CLIENT_ID' already registered (id: $HAS_CLIENT)."
fi

if [[ "$ENABLE_DIRECTORY" == "1" ]]; then
  info "Enabling organization directory queries (Principal/query) for compose autocomplete…"
  jq -nc '[["x:Sharing/set",{update:{singleton:{allowDirectoryQueries:true}}},"sh"]]' | jmap_admin >/dev/null
  ok "Directory autocomplete enabled."
fi

if [[ -n "$FIRST_USER" ]]; then
  USER_PASS="$(openssl rand -base64 18 | tr -d '/+=' | head -c 20)"
  DISPLAY_NAME="${FIRST_USER_NAME:-$FIRST_USER}"
  info "Creating mailbox '${FIRST_USER}@${DOMAIN}'…"
  USER_RES="$(jq -nc --arg u "$FIRST_USER" --arg n "$DISPLAY_NAME" --arg d "$DOMAIN_ID" --arg pw "$USER_PASS" '[
    ["x:Account/set",{create:{user:{
      "@type":"User",
      name:$u,
      description:$n,
      domainId:$d,
      roles:{"@type":"User"},
      credentials:{"0":{"@type":"Password",secret:$pw}}
    }}},"a"]
  ]' | jmap_admin)"
  if jq -e '.methodResponses[0][1].created.user.id | type == "string"' >/dev/null <<<"$USER_RES"; then
    ok "Created mailbox: ${FIRST_USER}@${DOMAIN}"
    echo "    Initial password (change after first sign-in): $USER_PASS"
  else
    warn "Could not create '${FIRST_USER}@${DOMAIN}' (may already exist): $(jq -c '.methodResponses[0][1].notCreated' <<<"$USER_RES")"
  fi
fi

# Print Stalwart's generated DNS / DKIM zone records for the domain
info "Fetching Stalwart's generated DNS records for $DOMAIN…"
ZONE_RES="$(jq -nc --arg id "$DOMAIN_ID" '[["x:Domain/get",{ids:[$id],properties:["name","dnsZoneFile"]},"z"]]' | jmap_admin)"
ZONE_FILE="$(jq -r '.methodResponses[0][1].list[0].dnsZoneFile // empty' <<<"$ZONE_RES")"
if [[ -n "$ZONE_FILE" ]]; then
  echo ""
  echo "================ STALWART DNS / DKIM RECORDS ($DOMAIN) ================"
  printf '%s\n' "$ZONE_FILE"
  echo "======================================================================="
else
  warn "Stalwart did not return a dnsZoneFile yet. Open Stalwart WebAdmin -> Domains -> $DOMAIN -> DNS Records to copy the DKIM TXT record."
fi

ok "Organization bootstrap complete. Run 'bash deploy/doctor.sh --domain $DOMAIN' next."
