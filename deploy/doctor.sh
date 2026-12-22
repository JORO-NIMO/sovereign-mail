#!/usr/bin/env bash
# Sovereign Mail — Real-Internet Production Readiness Doctor
# Checks DNS (A, MX, SPF, DMARC, PTR), outbound TCP/25 reachability,
# HTTPS TLS certificates, OAuth/JMAP endpoints, and local gateway probes.
set -euo pipefail

DOMAIN=""
MAIL_HOST=""
WEB_HOST=""
GATEWAY_LOCAL="http://127.0.0.1:8081"
PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

pass() { PASS_COUNT=$((PASS_COUNT + 1)); printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; }
warn() { WARN_COUNT=$((WARN_COUNT + 1)); printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); printf '\033[1;31m[FAIL]\033[0m %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage:
  bash deploy/doctor.sh --domain <domain> [options]

Options:
  --domain <domain>        Organization mail domain (e.g. acme.org)
  --mail-host <host>       Mail/JMAP hostname (default: mail.<domain>)
  --web-host <host>        Webmail hostname (default: webmail.<domain>)
  --gateway-local <url>    Loopback gateway URL (default: http://127.0.0.1:8081)
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)        DOMAIN="$2"; shift 2 ;;
    --mail-host)     MAIL_HOST="$2"; shift 2 ;;
    --web-host)      WEB_HOST="$2"; shift 2 ;;
    --gateway-local) GATEWAY_LOCAL="$2"; shift 2 ;;
    -h|--help)       usage; exit 0 ;;
    *)               echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$DOMAIN" ]] || { usage; exit 2; }
MAIL_HOST="${MAIL_HOST:-mail.$DOMAIN}"
WEB_HOST="${WEB_HOST:-webmail.$DOMAIN}"

dns_query() {
  local type="$1" name="$2"
  if command -v dig >/dev/null 2>&1; then
    dig +short "$type" "$name" 2>/dev/null
  elif command -v host >/dev/null 2>&1; then
    host -t "$type" "$name" 2>/dev/null || true
  elif command -v nslookup >/dev/null 2>&1; then
    nslookup -type="$type" "$name" 2>/dev/null || true
  else
    echo ""
  fi
}

echo "=== Sovereign Mail Production Doctor: $DOMAIN ==="
echo "Mail host:    $MAIL_HOST"
echo "Webmail host: $WEB_HOST"
echo ""

# 1. Forward DNS A records
MAIL_IP="$(dns_query A "$MAIL_HOST" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)"
WEB_IP="$(dns_query A "$WEB_HOST" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)"

if [[ -n "$MAIL_IP" ]]; then
  pass "A record for $MAIL_HOST resolves to $MAIL_IP"
else
  fail "No A record found for $MAIL_HOST"
fi

if [[ -n "$WEB_IP" ]]; then
  pass "A record for $WEB_HOST resolves to $WEB_IP"
else
  fail "No A record found for $WEB_HOST"
fi

# 2. MX record
MX_RECS="$(dns_query MX "$DOMAIN" || true)"
if grep -qi "$MAIL_HOST" <<<"$MX_RECS"; then
  pass "MX record for $DOMAIN points to $MAIL_HOST"
else
  fail "MX record for $DOMAIN does not point to $MAIL_HOST (found: ${MX_RECS:-none})"
fi

# 3. SPF record
TXT_RECS="$(dns_query TXT "$DOMAIN" || true)"
if grep -qi "v=spf1" <<<"$TXT_RECS"; then
  pass "SPF TXT record published on $DOMAIN"
else
  fail "No SPF (v=spf1) TXT record found on $DOMAIN"
fi

# 4. DMARC record
DMARC_RECS="$(dns_query TXT "_dmarc.$DOMAIN" || true)"
if grep -qi "v=DMARC1" <<<"$DMARC_RECS"; then
  pass "DMARC TXT record published on _dmarc.$DOMAIN"
else
  warn "No DMARC TXT record found on _dmarc.$DOMAIN (strongly recommended for public delivery)"
fi

# 5. Reverse DNS (PTR)
if [[ -n "$MAIL_IP" ]] && command -v dig >/dev/null 2>&1; then
  PTR_REC="$(dig +short -x "$MAIL_IP" 2>/dev/null | head -n 1 || true)"
  if [[ -n "$PTR_REC" ]] && grep -qi "$MAIL_HOST" <<<"$PTR_REC"; then
    pass "PTR/rDNS for $MAIL_IP matches $MAIL_HOST ($PTR_REC)"
  else
    warn "PTR/rDNS for $MAIL_IP is '${PTR_REC:-missing}', expected '$MAIL_HOST.' (set in your VPS provider panel)"
  fi
else
  warn "Skipping PTR check (requires 'dig' and resolved MAIL_IP)"
fi

# 6. Outbound TCP/25 check (required for far-distance internet SMTP)
if command -v timeout >/dev/null 2>&1; then
  if timeout 5 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25' 2>/dev/null; then
    pass "Outbound TCP/25 is open (reached remote MX gmail-smtp-in.l.google.com:25)"
  else
    fail "Outbound TCP/25 appears blocked by ISP/cloud firewall (required for direct internet mail delivery)"
  fi
else
  warn "Skipping outbound TCP/25 check ('timeout' not installed)"
fi

# 7. Public HTTPS webmail & probe privacy
if command -v curl >/dev/null 2>&1; then
  WEB_CODE="$(curl -sS --max-time 8 -o /dev/null -w '%{http_code}' "https://$WEB_HOST/" 2>/dev/null || echo "000")"
  if [[ "$WEB_CODE" == "200" ]]; then
    pass "HTTPS webmail https://$WEB_HOST/ responds 200 with valid TLS"
  else
    fail "HTTPS webmail https://$WEB_HOST/ returned HTTP $WEB_CODE"
  fi

  PROBE_CODE="$(curl -sS --max-time 8 -o /dev/null -w '%{http_code}' "https://$WEB_HOST/healthz" 2>/dev/null || echo "000")"
  if [[ "$PROBE_CODE" == "404" || "$PROBE_CODE" == "403" ]]; then
    pass "Public https://$WEB_HOST/healthz is properly blocked (HTTP $PROBE_CODE)"
  else
    warn "Public https://$WEB_HOST/healthz returned HTTP $PROBE_CODE (should be blocked by reverse proxy)"
  fi

  JMAP_CODE="$(curl -sS --max-time 8 -o /dev/null -w '%{http_code}' "https://$MAIL_HOST/jmap/session" 2>/dev/null || echo "000")"
  if [[ "$JMAP_CODE" == "401" || "$JMAP_CODE" == "200" ]]; then
    pass "HTTPS Stalwart JMAP https://$MAIL_HOST/jmap/session reachable (HTTP $JMAP_CODE)"
  else
    fail "HTTPS Stalwart JMAP https://$MAIL_HOST/jmap/session returned HTTP $JMAP_CODE"
  fi

  # 8. Local loopback gateway readiness
  LOCAL_READY="$(curl --noproxy '*' -sS --max-time 4 -o /dev/null -w '%{http_code}' "${GATEWAY_LOCAL%/}/readyz" 2>/dev/null || echo "000")"
  if [[ "$LOCAL_READY" == "204" ]]; then
    pass "Local gateway ${GATEWAY_LOCAL%/}/readyz returned 204 (production OAuth config loaded)"
  else
    warn "Local gateway ${GATEWAY_LOCAL%/}/readyz returned HTTP $LOCAL_READY (run doctor on the server host to check loopback)"
  fi
fi

echo ""
echo "Summary: $PASS_COUNT passed, $WARN_COUNT warnings, $FAIL_COUNT failed."
[[ "$FAIL_COUNT" -eq 0 ]]
