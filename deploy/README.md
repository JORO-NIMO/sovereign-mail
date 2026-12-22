# Quick-start production deployment (real internet mail)

Each organization deploys its own independent Stalwart + Caddy + Rust gateway
stack on a Linux server or VPS with a static public IPv4 address, outbound and
inbound TCP/25, and a domain you control. Once DNS is published, users on any
PC, phone, or server anywhere in the world open `https://webmail.<your-domain>`
in a browser and exchange real SMTP mail with any other Sovereign Mail server or
external provider (Gmail, Outlook, Proton, Fastmail, etc.).

## 4-step deployment on Ubuntu LTS or Debian stable

```sh
# 1. Generate production gateway.env, Caddyfile, Compose override, and DNS records
bash deploy/install.sh --domain acme.org --up

# 2. Publish the printed A, MX, SPF, DMARC, and PTR records at your DNS/VPS provider

# 3. Register the domain, OAuth 2.1 PKCE client, directory autocomplete, and first user
#    (also prints Stalwart's generated DKIM TXT record to add to your DNS zone)
bash deploy/bootstrap-org.sh --admin-password "<stalwart-admin-password>" --user alice --user-name "Alice"

# 4. Verify live DNS, PTR, outbound TCP/25, HTTPS TLS, JMAP, and gateway readiness
bash deploy/doctor.sh --domain acme.org
```

> **Note:** After bootstrapping Stalwart, remove the loopback `127.0.0.1:8080:8080`
> port mapping from `deploy/compose.yaml` and run
> `docker compose -f deploy/compose.yaml -f deploy/live/compose.override.yaml up -d`.

## Connecting two distant servers (Organization A <-> Organization B)

Repeat the exact 4 steps above on **Server A** (`org-a.com`) and **Server B**
(`org-b.com`). No shared database, VPN, or central relay is required:
- Server A's Stalwart resolves `MX` for `org-b.com` over public DNS and delivers
  directly over STARTTLS/SMTP TCP/25.
- Server B's Stalwart verifies Server A's SPF, DKIM, DMARC, and PTR records and
  delivers into the recipient's mailbox.
- Staff on any PC or mobile device simply sign in at `https://webmail.org-a.com`
  or `https://webmail.org-b.com`.

## What if a PC is behind a home/office router (no port 25)?

Residential ISPs block TCP/25 and assign dynamic IPs. To run Sovereign Mail for
real far-distance mail, host the Docker Compose stack on any small Linux VPS
(2 vCPU / 2–4 GB RAM) with unblocked TCP/25 and PTR support; staff PCs connect
over HTTPS (`443`) from anywhere with zero local mail server setup.

## Manual / systemd deployment

1. Install Stalwart using its official platform guide and configure HTTPS, MX,
   SPF, DKIM, DMARC, and PTR.
2. Build `cargo build --release --locked` and install
   `target/release/sovereign-mail` to `/usr/local/bin/sovereign-mail`.
3. Copy `deploy/gateway.env.example` to `/etc/sovereign-mail/gateway.env`
   (`root:sovereign-mail`, mode `0640`), install `deploy/sovereign-mail.service`,
   and enable it with `systemctl enable --now sovereign-mail`.
4. Install `deploy/Caddyfile.example` with your exact `webmail.<domain>` host.
5. Complete every item in [docs/LAUNCH-CHECKLIST.md](../docs/LAUNCH-CHECKLIST.md).
