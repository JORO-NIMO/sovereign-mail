# Sovereign Mail

A self-hosted, zero-database Rust webmail gateway for **Stalwart Mail Server**, built for organizations that want full sovereignty over their domain, mail store, policies, and encryption keys.

Each organization runs its own independent stack (**Stalwart + Caddy + Sovereign Mail Gateway**) on its own Linux server or VPS. There is no central server, no shared database, and no master admin credential. Organizations exchange real internet email over standard SMTP/STARTTLS (`MX` records) with other Sovereign Mail servers and any external provider (Gmail, Outlook, Proton, Fastmail, etc.), while staff connect from any PC or mobile browser over HTTPS.

---

## Key Features

- **User-delegated OAuth 2.1 + S256 PKCE**: The gateway never sees or stores webmail passwords. Tokens stay strictly in memory with sliding idle expiration (`MAIL_SESSION_MINUTES`) and per-session CSRF tokens.
- **Full JMAP Webmail**:
  - Standard folders (`Inbox`, `Drafts`, `Sent`, `Archive`, `Junk`, `Trash`) plus hierarchical custom folders (create, rename, nest, and delete with Trash evacuation).
  - Server-persisted drafts (including retained and uploaded draft attachments), `To` / `Cc` / `Bcc`, `Reply`, `Reply all`, `Forward` (carrying forward existing server blobs), and multi-identity sender alias selection.
  - Full-text + faceted search (`Unread`, `Flagged`, `Attachments`), bulk actions, and configurable pagination.
  - Organization directory & address-book autocomplete (`Principal/query`, `ContactCard/query`, and recent correspondents).
- **Defense-in-Depth Plain-Text Safety**:
  - Never renders untrusted HTML email or remote tracking images in the browser. HTML-only messages are converted to clean plain text server-side.
  - Safe attachment downloads (`Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`), or disabled entirely in webmail via `MAIL_ALLOW_ATTACHMENT_DOWNLOADS=false`.
- **Diagnostics & Transparency**:
  - **Headers & Thread Inspector**: Inspect `SPF`, `DKIM`, `DMARC` verdicts, `Received` hops, and full JMAP conversation threads.
  - **Delivery Diagnostics UI**: Per-recipient `EmailSubmission` status and remote SMTP replies (`2xx` accepted, `4xx` deferred, `5xx` rejected).
  - **Administrator Diagnostics**: Read-only gateway security posture and user-delegated `urn:stalwart:jmap` domain, account, DKIM, certificate, and MTA queue probe.
- **Per-Organization Policy Controls**:
  - Own domain or subdomain (`MAIL_ORG_DOMAIN`), custom UI branding (`MAIL_ORG_NAME`), recipient allowlists with domain wildcards (`MAIL_ALLOWED_TO=*` or `*@acme.org,*@partner.org`), session timeout (`MAIL_SESSION_MINUTES`), attachment upload limits, and webmail download toggle (`MAIL_ALLOW_ATTACHMENT_DOWNLOADS`).

---

## Screenshots

### 1. OAuth 2.1 + S256 PKCE Sign-In (Zero Password Custody)
Users authenticate directly against Stalwart's OAuth 2.1 consent screen. The Sovereign Mail Gateway never sees or stores webmail passwords.

![Stalwart OAuth 2.1 Authorize Screen](docs/assets/stalwart-oauth-authorize.png)

### 2. Plain-Text-First Inbox & Thread Reader
Clean three-pane JMAP webmail with folder hierarchy, faceted search (`Unread`, `Flagged`, `Attachments`), and server-side HTML-to-plain-text sanitization that blocks remote tracking pixels.

![Sovereign Mail Inbox and Reader](docs/assets/inbox-reader.png)

### 3. Compose with Organization Directory Autocomplete
Built-in `Principal/query` and `ContactCard/query` autocomplete, server-persisted drafts, multi-identity sender alias selection, and safe attachment uploads.

![Compose with Directory Autocomplete](docs/assets/compose-autocomplete.png)

### 4. Administrator & Delivery Diagnostics Panel
Read-only gateway security posture plus user-delegated `urn:stalwart:jmap` domain, DKIM, TLS certificate, and per-recipient SMTP delivery diagnostics.

![Administrator Diagnostics Panel](docs/assets/admin-panel.png)

---

## Production Deployment (Real Internet Mail)

### Prerequisites
1. **A domain or subdomain you control** (e.g. `acme.org` or `corp.acme.org`) with access to its DNS zone.
2. **A Linux server / VPS** (Ubuntu LTS or Debian stable, 2 vCPU / 2–4 GB RAM) with:
   - Docker Engine + Docker Compose v2 (`docker compose`).
   - A static public IPv4 address with **Reverse DNS (PTR)** control in your VPS panel.
   - **Inbound and outbound TCP port 25 unblocked** (confirm with your VPS provider; residential ISPs block port 25).
   - Open firewall ports: `25`, `465`, `587`, `993`, `80`, `443`.

### 4-Step Setup on Your Server

```sh
# 1. Clone the repository
git clone https://github.com/JORO-NIMO/sovereign-mail.git
cd sovereign-mail

# 2. Generate production config and start Stalwart for private setup
bash deploy/install.sh \
  --domain acme.org \
  --org-name "Acme Corp Mail" \
  --allowed-to "*" \
  --session-minutes 20 \
  --up
```

3. **Publish DNS & PTR records**: Add the `A`, `MX`, `SPF`, and `DMARC` records printed by `install.sh` (saved in `deploy/live/dns-records.txt`) at your DNS provider, and set the `PTR` record in your VPS panel (`<server-ip> -> mail.acme.org`).
   - *Cloudflare users*: Set the `mail.<domain>` A record to **DNS Only (grey cloud)** so SMTP port 25 is not blocked.

```sh
# 4. Bootstrap the domain, OAuth 2.1 PKCE client, directory autocomplete, DKIM key, and first mailbox
bash deploy/bootstrap-org.sh \
  --user alice \
  --user-name "Alice"
```
Complete Stalwart's setup wizard through an SSH tunnel first. Configure a trusted
certificate for the mail hostname using DNS-01, enable SMTP listeners, and create
the domain's DKIM key. The bootstrap script prompts privately for the admin
password. Publish Stalwart's DKIM TXT record. The public proxy never exposes the
bootstrap listener and requires a verified TLS connection to Stalwart.

```sh
# 5. Verify live DNS, PTR, outbound TCP/25, HTTPS TLS, JMAP, and gateway readiness
bash deploy/doctor.sh --domain acme.org
```

Remove the temporary `127.0.0.1:8080:8080` bootstrap port from `deploy/compose.yaml`,
start the full stack, then run the doctor and launch checks:
```sh
docker compose -f deploy/compose.yaml -f deploy/live/compose.override.yaml up -d
```

Staff on any PC or phone can now open **`https://webmail.acme.org`**, sign in through Stalwart OAuth, and exchange real email with anyone on the internet.

---

## Organization Policy Examples (`deploy/live/gateway.env`)

| Use Case | `gateway.env` Configuration |
|---|---|
| **Open internet mail** | `MAIL_ALLOWED_TO=*` |
| **Internal-only organization mail** | `MAIL_ALLOWED_TO=*@acme.org` |
| **Internal + approved partner domains** | `MAIL_ALLOWED_TO=*@acme.org,*@partner.gov` |
| **Strict high-security webmail** | `MAIL_SESSION_MINUTES=10` and `MAIL_ALLOW_ATTACHMENT_DOWNLOADS=false` |
| **Custom organization branding** | `MAIL_ORG_NAME=Acme Corp Mail` |

See [docs/ENVIRONMENT-REFERENCE.md](docs/ENVIRONMENT-REFERENCE.md) for all variables and [deploy/README.md](deploy/README.md) for systemd deployment and connecting two distant organizations.

---

## Local Development & Verification Lab

Requirements: Rust toolchain, Bash, `curl`, `jq`, `openssl`, and the official [Stalwart 1.2.4](https://github.com/stalwartlabs/stalwart/releases/tag/v1.2.4) binary (Linux / WSL2).

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked

# Verify HTTPS edge boundary, OAuth S256 PKCE, host/origin/CSRF checks
bash lab/production-edge-verify.sh

# Run full two-organization Stalwart verification suites
STALWART_BIN=/path/to/stalwart bash lab/run.sh oauth-verify
STALWART_BIN=/path/to/stalwart bash lab/run.sh tenant-verify
STALWART_BIN=/path/to/stalwart bash lab/run.sh backup-verify
STALWART_BIN=/path/to/stalwart bash lab/run.sh tenant-serve
```

---

## Documentation & Project Website

- **Cloudflare Pages Website (`site/`)**: Connect this GitHub repository to **Cloudflare Pages** with **Build output directory = `site`** (and no build command) to publish the project landing page and deployment guide automatically.
- **Single-Binary Desktop Mode**: The Rust binary embeds the entire webmail frontend (`web/index.html`, `app.css`, `app.js`, and icons) into one executable (`sovereign-mail` / `sovereign-mail.exe`). Run `sovereign-mail --desktop` to start the gateway and automatically open the dashboard in your default browser.
- [Quick-Start & Two-Server Deployment](deploy/README.md)
- [Production Deployment Guide](docs/PRODUCTION-DEPLOYMENT.md)
- [Domain & DNS Onboarding](docs/DOMAIN-AND-DNS-ONBOARDING.md)
- [Environment Reference](docs/ENVIRONMENT-REFERENCE.md)
- [Security Architecture](docs/SECURITY-ARCHITECTURE.md)
- [Governance & Isolation Model](GOVERNANCE.md)
- [User Guide](docs/USER-GUIDE.md) · [Administrator Guide](docs/ADMINISTRATOR-GUIDE.md)
- [Launch Checklist](docs/LAUNCH-CHECKLIST.md) · [Backup & Recovery](docs/BACKUP-AND-RECOVERY.md) · [Troubleshooting](docs/TROUBLESHOOTING.md)
