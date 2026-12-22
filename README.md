# Sovereign Mail · release candidate in validation

A Rust webmail gateway for Stalwart, with user-delegated OAuth sign-in, JMAP
mailbox access, and real SMTP submission. It is not a mail store or an SMTP
server: Stalwart owns mailbox data, attachments, delivery queues and transport.
The application has no mailbox database. It authenticates to Stalwart with JMAP,
and Stalwart owns the mailbox data, submission queue and server-to-server SMTP.
The frontend uses plain HTML, CSS and JavaScript. No Python or hosted mail APIs. Each organization runs a separate gateway and Stalwart instance; mail, mailboxes, and administrative credentials are not shared across organizations.

Production mode uses your organization’s Stalwart sign-in with OAuth authorization code and S256 PKCE. The Rust gateway stays on loopback behind an HTTPS reverse proxy. See [two-server deployment and launch gates](deploy/README.md). Live public delivery and production authentication still require verification on the actual hosts.

## Production operation

The supported targets are Docker Compose and a systemd service on Ubuntu LTS or
Debian stable. Start with [the deployment guide](docs/PRODUCTION-DEPLOYMENT.md),
then complete the [domain onboarding](docs/DOMAIN-AND-DNS-ONBOARDING.md) and
[launch checklist](docs/LAUNCH-CHECKLIST.md). Do not expose the gateway directly:
it binds to loopback and requires an HTTPS reverse proxy.

The production gateway never accepts a webmail password. Production sign-in is OAuth
authorization code with S256 PKCE at the organization-operated Stalwart server.
`/healthz` and `/readyz` are loopback-only supervisor probes; publish neither
through the reverse proxy.

## Run the private lab

Requirements: a stable Rust toolchain (tested with Rust 1.100.1), Bash, curl, jq,
OpenSSL, and the official Stalwart 1.2.4 binary for your OS/architecture. Use
Linux or a Linux environment such as WSL2 for the lab scripts. Download Stalwart
from the [official release](https://github.com/stalwartlabs/stalwart/releases/tag/v1.2.4)
and verify its published checksum. Initial server resource downloads and Cargo
builds need internet access; the test mail itself does not leave loopback.

~~~sh
cargo build --locked
bash lab/release-verify.sh # Requires STALWART_BIN pointing to the verified binary.
bash lab/production-edge-verify.sh
STALWART_BIN=/absolute/path/to/stalwart bash lab/run.sh oauth-verify
STALWART_BIN=/absolute/path/to/stalwart bash lab/run.sh backup-verify
STALWART_BIN=/absolute/path/to/stalwart bash lab/run.sh tenant-verify
STALWART_BIN=/absolute/path/to/stalwart bash lab/run.sh tenant-serve
~~~

The OAuth drill uses Node as a test-only loopback HTTPS reverse proxy and drives the real Stalwart sign-in endpoint. The backup drill restores a generated encrypted backup to a fresh lab store. Neither connects to a public SMTP server.
To also run the real Chromium browser check, make Playwright available to Node and set `MAIL_OAUTH_BROWSER_CHECK=1` for `oauth-verify`. Set `CHROMIUM` to a trusted local executable if needed.

In tenant-serve mode, use the test credentials from the per-organization files in the private directory printed by the launcher. Open Alice at http://127.0.0.1:8081 and Bob at
http://127.0.0.1:8082. Send to `bob@beta.test`, switch tabs, refresh, open the
message, and reply. Lab ports 17081–17082 and 17251–17252, plus 8081–8082, must
be free. Each Stalwart process has an independent RocksDB store. The lab uses
fixed private SMTP next hops, not public MX records. It applies loopback-only
listeners before starting the mail services. Ignore lab-only TLS settings for
all production deployments. Serve mode keeps its private temporary lab logs
and data after stopping; a successful verify run discards its temporary stores.

Optional browser verification of the original fixed-mailbox lab: make Playwright available to Node and set
`MAIL_BROWSER_CHECK=1` when running `lab/run.sh verify`. Use `CHROMIUM` to point
to an installed Chromium binary, or use Playwright's bundled Chromium.
The application itself doesn't require Node.

## Prove public delivery from your own server

Use a **separate Stalwart installation**, not either lab node or its test routes.

1. Choose a sending domain or dedicated subdomain you control and a host with a
   stable public IP and outbound TCP/25. Confirm outbound SMTP with the host
   before provisioning. Set the hostname A/AAAA and ask the IP owner to set
   matching PTR. Do not publish an AAAA record for broken IPv6 delivery.
2. Follow [Stalwart's production setup](https://www.stalwart.email/docs/install/platform/):
   issue a trusted HTTPS certificate and publish the SPF, DKIM and DMARC
   records for the test sending domain. Use the actual Stalwart DNS output,
   not sample records. For receiving replies as well, publish MX for the test
   domain and allow inbound TCP/25. Do not change a live domain's existing MX
   to prove outbound delivery. Keep Stalwart's normal direct MX routing.
3. Create a test mailbox, register the gateway OAuth client and configure the
   HTTPS reverse proxy as described in [deployment](deploy/README.md).
   Never point the loopback lab mode at the public internet.
4. Configure `MAIL_ALLOWED_TO` for the **exact recipient you've confirmed**.
   Start the candidate from [the example configuration](deploy/gateway.env.example).
5. Send one plain-text message with a unique subject. “Queued by Stalwart” is
   not proof of receipt. Check the Stalwart outbound queue and delivery log,
   then confirm the message in the recipient's Inbox or Junk. Inspect the
   recipient's headers for SPF, DKIM and DMARC results. If the receiving server
   accepted it but it isn't visible, investigate filtering. If delivery is
   deferred, read the SMTP response before retrying. To prove inbound delivery
   too, reply from that real mailbox and look for the reply in the dashboard.

## Organization administration

See [Organization deployment and governance](GOVERNANCE.md). An organization owner uses its own Stalwart Admin UI to add domains, create mailboxes and manage user access. In production mode, staff authenticate directly at their organization’s Stalwart sign-in page. There is no central mail database or global administration credential in the Rust application.

## Scope

One organization per gateway with separate user sign-in, full JMAP folder management (standard role folders plus hierarchical custom folders with create, rename, move, and trash-evacuated deletion), server-persisted drafts (including retained and uploaded draft attachments), archive/trash/junk/restore/permanent-delete actions, full-text and faceted search with configurable pagination, directory & contact autocomplete (`Principal/query`, `ContactCard/query`, and recent correspondents), `To`/`Cc`/`Bcc` compose, message forwarding with retained blob attachments, multi-identity sender alias & display-name support, safe attachment downloads (`Content-Disposition: attachment` + `nosniff`), server-side HTML-to-plain-text fallback conversion, `SPF`/`DKIM`/`DMARC` header & JMAP conversation thread inspector, per-recipient delivery diagnostics UI (`EmailSubmission` status and remote SMTP replies), read-only administrator diagnostics (`urn:stalwart:jmap` posture & queue probe without storing any gateway admin secret), sliding session renewal with per-session CSRF tokens, structured operational JSON audit logging, and CI lint/test/audit gates. Set `MAIL_ALLOWED_TO=*` only in a verified production deployment: it permits authenticated users to address external recipients but does not make Stalwart an open relay. The gateway defaults to 10 attachments, 10 MiB each and 25 MiB total; configure Stalwart JMAP upload and Email attachment limits at least as high, and deploy malware scanning and retention rules before accepting untrusted files. Organization onboarding is operator-managed through Stalwart, not public self-signup. Public deployment must pass the launch gates. No migration or approval for handling officially classified material.
The dashboard never renders incoming HTML and does not fetch remote images.
