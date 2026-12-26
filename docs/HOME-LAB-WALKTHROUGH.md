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

![Live Sovereign Mail Webmail Session](assets/webmail-live-session.png)

---

## Join the Mailing List

Have questions about self-hosting Stalwart + Sovereign Mail, or want to test when the home lab comes back online?
**[Join the Mailing List & Ask a Question →](https://mail.ugadocs.dev/join/)**
