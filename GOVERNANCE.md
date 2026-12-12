# Organization deployment and governance

## Isolation model

Each organization operates an independent Stalwart instance, Rust gateway,
mail store, backups, DNS zone, and admin credentials. Separate deployments use
a separate instance or VM per organization and a distinct operating-system
identity. A single PC can simulate these with two isolated process pairs;
**it does not simulate VM/host compromise or a multi-operator trust boundary**.
An organization controls its own host and keys. There is no hosting control
plane shared across organizations. Stalwart's built-in shared-server tenancy
is an Enterprise feature and is not required by this design.

The organization gateway is configured with exactly one domain and one trusted
Stalwart JMAP URL. It never uses an administrator credential or a user-supplied
JMAP endpoint. Stalwart authenticates the mailbox and checks access to its account.
The gateway runs on loopback. Lab mode uses a short-lived in-memory app password
and must not be proxied publicly. Production mode delegates credentials to
Stalwart over OAuth with S256 PKCE and keeps the mail-scoped access token only
in memory for up to 20 minutes, and never longer than token expiry. Local logout
destroys the gateway session; it does not globally sign the user out of Stalwart.
Use a trusted HTTPS reverse proxy and secure cookies. Validate the edge on each
actual host before launch. Local operators with sufficient host access still
control the instance. Use the separate Stalwart console for privileged operations,
never an admin password in the user dashboard.

## Onboard an organization

1. Have the organization designate an administrator and choose a public
   domain/subdomain it controls, a host, and who holds its backup keys.
2. Install a supported Stalwart release on that host and complete its production
   DNS, TLS and mail routing checks. No global secret or existing mail cutover
   is needed. Use a test subdomain for the first public delivery.
3. In the organization's Stalwart Admin UI, add its domain and create the staff
   mailboxes. Use least privilege for operators; configure quotas, TLS,
   outbound rate limits and anti-abuse controls. Verify ownership before
   accepting someone else's domain.
4. Configure one gateway with that organization's canonical domain, trusted
   Stalwart URL, and approved test recipient addresses. Verify two users have
   different inboxes. Use a local session or existing SSH tunnel for the pilot.
5. The administrator registers the gateway OAuth client and users sign in at
   their own Stalwart server. Suspend departed accounts and revoke access
   centrally in that organization. Keep the test-only password mode private.

## Before live use

- Record the data owner, hosting region, who can access admin/logs/backups,
  retention and deletion windows, and when credentials and keys rotate.
- Keep secrets out of Git; commit templates only. Keep backups encrypted under
  organization-controlled keys and test restoration on an isolated host.
- Record privileged actions without copying email bodies, credentials, or
  session cookies into logs; restrict log access and set retention.
- Require independent review of authentication, mailbox and API boundaries,
  abuse controls, backups, patching, and production network configuration.
- Test authorization with two organizations and two accounts per organization;
  test invalid and revoked credentials, reset/offboarding, backup restoration,
  retries/bounces, and delivery in both directions. Check public DNS, TLS,
  outbound TCP/25, SPF, DKIM, DMARC, and PTR separately.
- Do not use this pilot for classified data. Technical isolation alone does not
  provide accreditation or permission to handle classified material.
