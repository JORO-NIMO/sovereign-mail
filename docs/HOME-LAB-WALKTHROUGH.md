# Physical Home Lab Deployment Walkthrough & Troubleshooting Proof

> **Note for Readers (Physical Home Lab):** This walkthrough was executed and verified on a **physical home lab server** (`amanya.dev` behind a residential/mobile ISP). Because it is a physical lab machine, the live test mail server (`webmail.amanya.dev` / `mx.amanya.dev`) will likely be **offline** by the time you read this.
>
> **Want to test or ask questions?** [Join the Sovereign Mail Mailing List](https://mail.ugadocs.dev/join/) (captures your name, email, interests, and question) — when the lab is spun back up, I will forward updates and reply directly to you!

---

## Test Environment

| Component | Details |
|---|---|
| **Host** | Physical Linux server on LAN (`192.168.18.50`, Ubuntu/Debian) |
| **Stack** | Stalwart Mail Server `v1.3.2` + Caddy `2.10-alpine` + Sovereign Mail Gateway `v0.3.0` (Docker Compose) |
| **Domain** | `amanya.dev` (`mx.amanya.dev`, `webmail.amanya.dev`) managed on Cloudflare DNS |
| **Existing Co-hosted Services** | Host `nginx` (port `80`), `kokash-nginx-lb` (port `8080`), `cloudflared` tunnel |
| **Ingress / NAT** | Airtel ISP (CGNAT / dynamic outbound IP `102.80.x.x`), exposed via Cloudflare Tunnel (`cloudflared`) |

---

## Step-by-Step Setup & Every Problem We Solved

### 1. Port `8080` Conflict & Missing `deploy/gateway.env`
- **Problem:** `docker compose ... up -d stalwart` failed with `Bind for 0.0.0.0:8080 failed: port is already allocated` (used by `kokash-nginx-lb`), and `up -d` failed because `deploy/gateway.env` was not found (generated at `deploy/live/gateway.env`).
- **Fix:**
  ```sh
  sed -i 's/8080:8080/8082:8080/g' deploy/compose.yaml
  ln -sf live/gateway.env deploy/gateway.env
  docker compose -f deploy/compose.yaml -f deploy/live/compose.override.yaml up -d stalwart
  ```

### 2. Stalwart Setup Wizard & Bootstrap Mode Restart
- **Problem:** After completing the Stalwart `/admin` setup wizard through an SSH tunnel (`ssh -L 8082:127.0.0.1:8082 ...`), `deploy/bootstrap-org.sh` returned `HTTP 401` because Stalwart was still running in its initial `http-recovery` bootstrap mode and hadn't reloaded `/etc/stalwart/config.json`.
- **Fix:** Restarted Stalwart so it loaded the saved configuration, then ran `bootstrap-org.sh`:
  ```sh
  docker compose -f deploy/compose.yaml -f deploy/live/compose.override.yaml restart stalwart
  bash deploy/bootstrap-org.sh \
    --stalwart-url http://127.0.0.1:8082 \
    --admin-user admin \
    --user orgadmin \
    --user-name "Organization Admin"
  ```
- **Proof:** Registered domain `amanya.dev`, registered OAuth 2.1 PKCE client `sovereign-webmail-b455f6317bfb`, enabled `Principal/query` directory autocomplete, created `orgadmin@amanya.dev`, and generated Ed25519 + RSA DKIM keys.

### 3. Host `nginx` Port `80` Conflict & CGNAT (Cloudflare Tunnel)
- **Problem:** Caddy failed to bind port `80` (`address already in use` by host `nginx`), and Let's Encrypt HTTP-01/TLS-ALPN-01 timed out (`102.80.56.74: Timeout during connect`) because the home lab sits behind Airtel CGNAT.
- **Fix:**
  1. Remapped Caddy's HTTP port to `127.0.0.1:8083:80` in `deploy/compose.yaml`.
  2. Updated `deploy/live/Caddyfile` to serve `http://webmail.amanya.dev` and `http://mx.amanya.dev` (TLS terminated at Cloudflare's edge).
  3. Added both hostnames to `/etc/cloudflared/config.yml` pointing to `http://127.0.0.1:8083` and pointed Cloudflare DNS `CNAME` records to the tunnel.
  4. **Gotcha:** After restarting Caddy, `127.0.0.1:8083` returned `502 Bad Gateway` because `gateway` uses `network_mode: "service:caddy"`. Recreating `gateway` (`docker compose ... up -d --force-recreate gateway`) immediately returned `HTTP/1.1 200 OK`.

### 4. OAuth Callback `401 Unauthorized` (Leading Space in Stalwart Hostname)
- **Problem:** Clicking **Authorize** on Stalwart's OAuth consent screen redirected to `/oauth/callback?...&iss=https%3A%2F%2F+mx.amanya.dev` and returned `401 Unauthorized`. Gateway logs showed `{"detail":"issuer","event":"oauth.callback","outcome":"denied"}`.
- **Root Cause:** A leading space (`" mx.amanya.dev"`) had been saved in Stalwart's hostname setting, causing `.well-known/oauth-authorization-server` to advertise `"issuer": "https:// mx.amanya.dev"`.
- **Fix:** Removed the leading space in Stalwart `/admin` (`https://mx.amanya.dev/admin`) and restarted Stalwart. `.well-known/oauth-authorization-server` then returned `"issuer": "https://mx.amanya.dev"`, and OAuth sign-in succeeded immediately.

![Stalwart OAuth Authorize Screen](assets/stalwart-oauth-authorize.png)

### 5. Outbound Gmail Delivery: Empty RSA DKIM & Dynamic ISP SPF
- **Problem:** Sending a test email from `orgadmin@amanya.dev` to Gmail connected over SMTP port 25, but Gmail rejected it with `550 5.7.26`: `DKIM = did not pass` and `SPF [amanya.dev] with ip: [102.80.241.67] = did not pass`.
- **Root Cause:** `dig +short TXT` revealed `v1-rsa-20261226._domainkey.amanya.dev` had an empty key (`"v=DKIM1; p="`), and SPF had been removed when clearing old Cloudflare Email Routing records.
- **Fix:** Published the full RSA DKIM TXT record and added `v=spf1 ip4:102.80.0.0/16 ~all` to cover the dynamic Airtel IP range.
- **Result:** Gmail **accepted and delivered** the email! (It landed in Spam due to residential/mobile ISP PTR `*.r.airtel.ug.`, confirming that production deployments should use a VPS with a static IP + custom PTR or an outbound SMTP relay.)

### 6. Attachments Rejected by Gmail: `550 5.7.1 NotAuthorizedError` (Residential ISP IP Block)
- **Problem:** Sending an email **with an attachment** to Gmail failed with:
  `550 5.7.1 [102.80.241.67] The IP you're using to send mail is not authorized to send email directly to our servers. Please use the SMTP relay at your service provider instead. (NotAuthorizedError)`
- **Root Cause:** Gmail blocks direct SMTP delivery from residential/mobile ISP IP blocks (such as Airtel's `102.80.241.67`, listed on residential policy blocklists like Spamhaus PBL), applying even stricter rejection to messages with attachments. No local server setting can override Gmail's residential IP block.
- **Fix (Choose One):**
  1. **Outbound SMTP Relay (keep your home lab):** In Stalwart `/admin` → **Settings → MTA → Outbound Routing / Relay**, configure a smart-host SMTP relay (e.g., SMTP2GO, Brevo, Postmark, Amazon SES, or Mailgun) so Stalwart sends outbound mail through an authorized, high-reputation IP while keeping all mailboxes and webmail on your home lab.
  2. **Self-Hosted WireGuard Exit VPS (100% sovereign, keep your physical home lab):** Pair your on-site server with a minimal static-IP VPS (with PTR set to `mx.<domain>`) connected over WireGuard. The VPS holds no mailboxes or keys—it only forwards encrypted WireGuard traffic and provides a clean static IP for SMTP/HTTPS.
  3. **VPS with Static Public IP + PTR (full sovereignty):** Deploy the exact same stack on a Linux VPS with a clean static IPv4, port 25 open, and Reverse DNS (PTR) set to `mx.<domain>`.

---

## Sovereignty Comparison: Direct Caddy vs. Cloudflare Tunnel

> **Important:** Adding a **Cloudflare Tunnel** makes a deployment only **partially sovereign**. While your mail store, mailboxes, and DKIM keys remain on your own hardware, Cloudflare terminates HTTPS/TLS at its edge (meaning decrypted webmail traffic passes through a third-party proxy), introduces an external availability dependency, and cannot carry SMTP port 25.
>
> **For strict, 100% end-to-end sovereignty, direct Caddy is strongly preferred** (on a business static IP, your own VPS, or behind a self-hosted WireGuard exit node forwarding raw TCP `443` and `25` so your own Caddy terminates TLS directly).

| Deployment Model | Data & Keys On-Site | End-to-End TLS Sovereignty | Inbound/Outbound SMTP (Port 25) | Recommended For |
|---|---|---|---|---|
| **Direct Caddy (Business Static IP + PTR)** | Yes | **100% (Caddy)** | Yes (direct) | On-premises orgs with business ISP line |
| **Direct Caddy (Own Linux VPS + PTR)** | On org's VPS | **100% (Caddy)** | Yes (direct) | Most production organizations |
| **On-Site + Self-Hosted WireGuard Exit VPS** | Yes | **100% (Caddy)** | Yes (via WireGuard) | On-premises orgs behind CGNAT/dynamic IP |
| **Cloudflare Tunnel (+ Optional SMTP Relay)** | Yes | **Partial (CF edge TLS)** | No (HTTPS only; needs relay) | Home labs, quick demos, CGNAT without VPS |
| **Internal-Only (`MAIL_ALLOWED_TO=*@org`)** | Yes | **100% (LAN/VPN)** | Not needed | Air-gapped or internal-only org mail |

![Live Sovereign Mail Webmail Session](assets/webmail-live-session.png)

---

## Join the Mailing List

Have questions about self-hosting Stalwart + Sovereign Mail, or want to test when the home lab comes back online?
**[Join the Mailing List & Ask a Question →](https://mail.ugadocs.dev/join/)**
