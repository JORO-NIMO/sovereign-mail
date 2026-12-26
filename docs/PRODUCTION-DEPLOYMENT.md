# Production deployment

Deploy one organization per Stalwart and gateway instance. The mail data path,
Stalwart administration account, backup destination, DNS zone, and encryption
keys must be organization-controlled. No gateway administrator account exists.

## Prerequisites

- Ubuntu LTS or Debian stable; a static public IPv4 address; outbound and inbound TCP 25.
- DNS-zone and reverse-DNS authority, plus a hostname that resolves to the IP.
- Docker Engine with Compose, or systemd, Caddy, and a current Rust-built binary.
- A protected `/etc/sovereign-mail/gateway.env` (`root:sovereign-mail`, mode `0640`).

## Starting Stalwart

### Docker Compose (recommended)

From the `sovereign-mail` directory on your server:

- **First-time setup** (generates config in `deploy/live/` and starts Stalwart):
  ```sh
  bash deploy/install.sh \
    --domain acme.org \
    --org-name "Acme Corp Mail" \
    --allowed-to "*" \
    --session-minutes 20 \
    --up
  ```
- **Start only Stalwart**:
  ```sh
  docker compose -f deploy/compose.yaml -f deploy/live/compose.override.yaml up -d stalwart
  ```
- **Start the full stack** (Stalwart + Caddy + Sovereign Mail Gateway):
  ```sh
  docker compose -f deploy/compose.yaml -f deploy/live/compose.override.yaml up -d
  ```
- **Check status and logs**:
  ```sh
  docker compose -f deploy/compose.yaml -f deploy/live/compose.override.yaml ps
  docker compose -f deploy/compose.yaml -f deploy/live/compose.override.yaml logs -f stalwart
  ```

### Native Linux (systemd)

If Stalwart is installed natively on Linux:

```sh
sudo systemctl enable --now stalwart-mail
sudo systemctl status stalwart-mail
```

Or run the binary directly:

```sh
stalwart --config /opt/stalwart-mail/etc/config.toml
```

## Compose

Copy `deploy/gateway.env.example` to `deploy/gateway.env`, replacing every
example value. The file is required and ignored by Git. Replace both hostnames
in `deploy/Caddyfile.compose.example`, including the upstream Host and TLS server
name. Keep `MAIL_WEB_PORT=8081` with this topology.

Start Stalwart first with `docker compose -f deploy/compose.yaml up -d stalwart`.
Use its loopback setup listener through an SSH tunnel to configure the domain,
administrator, SMTP authentication, TLS, DKIM, malware policy, and OAuth client.
Stalwart must have a trusted certificate for the mail hostname before Caddy can
proxy to it. Provision/renew that certificate with DNS-01 or your managed PKI;
Caddy owns the public HTTP/HTTPS challenge ports. Configure Stalwart's external
URL as `https://mail.<domain>` and explicitly enable STARTTLS submission on 587.
Publishing a port does not enable a listener.

Remove the `8080` port mapping after setup, then run
`docker compose -f deploy/compose.yaml up -d --build`. Caddy and the gateway
share a network namespace: Caddy reaches `127.0.0.1:8081`, while port 8081 is
never published. Stalwart is reached using verified HTTPS. Health checks use
the official Stalwart image check and the gateway's own healthcheck command.
Container logs rotate locally.

After recreating Caddy, recreate the gateway too so it joins the new namespace.
To probe the container gateway, use `docker compose -f deploy/compose.yaml exec
gateway /usr/local/bin/sovereign-mail --healthcheck`.

## systemd

Install the release binary at `/usr/local/bin/sovereign-mail`, install
`deploy/sovereign-mail.service`, and use `systemctl daemon-reload && systemctl
enable --now sovereign-mail`. Run Stalwart as its own service according to the
vendor’s current installation guide. Caddy terminates HTTPS and proxies only to
`127.0.0.1:8081`; do not proxy `/healthz` or `/readyz` publicly.

Open TCP 25, 465, 587, 993, 80, and 443 as required. The gateway itself has no
public listener. Pin image and OS update versions through your normal change
control and test upgrades before production.

## Acceptance

`curl -fsS http://127.0.0.1:8081/healthz` and `/readyz` should return 204.
Then complete every item in `docs/LAUNCH-CHECKLIST.md`. A successful JMAP
submission is only “submitted to the mail server”; verify recipient-server
acceptance and inbox placement separately.

For a full real-world deployment log (including port conflicts, Cloudflare Tunnel behind CGNAT, OAuth issuer debugging, and DKIM/SPF verification), see [docs/HOME-LAB-WALKTHROUGH.md](HOME-LAB-WALKTHROUGH.md) or [join the mailing list](https://mail.ugadocs.dev/join/).
