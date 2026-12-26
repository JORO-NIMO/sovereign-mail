# Changelog

All notable documentation and deployment updates to **Sovereign Mail** are recorded here.

## [Unreleased] - 2026-12-26

### Added
- **Home Lab Walkthrough & Proof** (`docs/HOME-LAB-WALKTHROUGH.md`): Complete real-world deployment log on a physical home lab (`amanya.dev`) with embedded screenshots (`docs/assets/`), port-conflict resolutions, Cloudflare Tunnel CGNAT setup, OAuth issuer debugging, and DKIM/SPF verification.
- **Mailing List Signup Page** (`site/join/index.html` → `https://mail.ugadocs.dev/join/`): Captures name, email, interests, and questions for readers while the physical home lab is offline.
- **Starting Stalwart Guide** (`docs/PRODUCTION-DEPLOYMENT.md`): Added explicit Docker Compose and native systemd startup commands.

### Documented / Troubleshooting Fixes
- **Gmail `550 5.7.1 NotAuthorizedError` on Residential/Mobile ISP IPs** (`docs/TROUBLESHOOTING.md`, `docs/HOME-LAB-WALKTHROUGH.md`): Documented why direct SMTP from residential/CGNAT ISP IPs (especially with attachments) is rejected by Gmail and how to fix it using either a Stalwart outbound SMTP relay (smart host) or a VPS with a static public IPv4 and custom PTR record.
- **OAuth 2.1 `401 Unauthorized` Issuer Mismatch**: Documented diagnosing and removing accidental leading whitespace in Stalwart's hostname setting.
- **Caddy + Gateway `502 Bad Gateway` after Caddy Restart**: Documented recreating `gateway` (`--force-recreate`) when sharing Caddy's network namespace (`network_mode: "service:caddy"`).
