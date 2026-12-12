# Deployment on two independently operated servers

This is a release candidate, not an attestation of security or live delivery.
Complete the checks below on the actual hosts before onboarding organizations.

## Repeat once per organization

Use one host/VM (not another organization's container) and one independently
controlled Stalwart instance, domain, admin account and backup key. Choose
`mail.<domain>` for Stalwart and `webmail.<domain>` for the Rust gateway;
confirm you have authority over the DNS zone and can set reverse DNS through
the infrastructure provider. Do not publish DNS while still on the lab.

1. Provision a supported Linux server with persistent storage, outbound
   TCP/25 enabled and a stable public IP. Set A, optionally AAAA only for
   working IPv6, and matching PTR. Install and patch Stalwart using its
   official platform docs. Keep its setup/recovery port private.
2. Enable trusted HTTPS for Stalwart, and publish its generated MX, SPF,
   DKIM and DMARC records. Avoid editing existing production MX until a
   separately planned cutover. Inbound port 25 must reach Stalwart, not
   the Rust app or Caddy. Review submission, relay, and firewall rules.
3. In the organization's Stalwart admin UI, register an OAuth client
   limited to the mail scope, authorization-code grant only, and the exact
   `https://webmail.<domain>/oauth/callback` redirect URI. Use no other
   redirects or broad/full scope. A public client uses S256 PKCE; an
   optional confidential secret is read from a protected file. Configure
   users and dedicated admin access in Stalwart. Do not enter administrator
   credentials into the dashboard.
4. Build using `cargo build --release --locked` in a clean source checkout.
   Install the binary, create a dedicated unprivileged service account, and
   copy/adapt the example environment and systemd service. Keep the
   environment and client secret files readable only by the service and
   operators. Do not add them to Git. Keep the Rust listener on loopback.
5. Install the Caddy example with your Webmail hostname and valid DNS.
   Ensure nothing else exposes the loopback export. Keep the exact public
   Host, use HTTPS only, and never log OAuth callbacks, cookies, headers or
   app secrets. Put an edge rate limit/WAF on sign-in in addition to the
   gateway cap. Use normal firewall protections and keep the OS patched.

## Launch gates

- In a browser, log in through Stalwart with an ordinary mailbox. Confirm
  that Rust does not ask for a password, the callback uses the correct
  host, sign-out clears the local session, and no secret appears in logs.
- Verify that org B's operator and users cannot reach org A's management
  or data. Add a second user to each organization and test isolation,
  deactivation and notification of access changes. Check no open relay.
- Exchange messages both ways between the actual hosts. Confirm the
  recipient's mailbox and inspect authenticated delivery headers. Check
  a third independent mailbox, bounces, wrong recipient behavior, queue
  retries and Spam. Document provider TCP/25 and reverse DNS. A remote
  SMTP 250 or app “queued” status is not proof of inbox receipt.
- Set mailbox, log, backup retention and deletion policies. Restore an
  encrypted backup onto a separate isolated host and validate recovery
  and data deletion policy. Configure monitoring and escalation for disk
  capacity, mail queue, TLS expiry, health checks, and patch advisories.
- Review identity, any administrative APIs, abuse controls, dependency
  scan, secret storage, and recovery procedures before inviting real users.
  Do not handle officially classified information without the responsible
  authority's approval and operating procedures.

The cloud acceptance tests exercise the OAuth exchange and browser UI using a disposable Stalwart instance and a private test CA. They do not prove your public DNS, authentication or deliverability.

The gateway holds access tokens only in memory (no refresh tokens) and
sessions are short-lived. One organization per process per independent
deployment; do not horizontally scale the gateway without a reviewed
session design. Rust does not own mail storage. Incoming addresses and
aliases are provisioned in each organization's Stalwart console.
