# Administrator guide

Use Stalwart’s administrative interface for domains, accounts, aliases,
identities, DKIM keys, queue modification, spam policy, submission rules,
directory permissions, and roles. Grant support/auditor access only where the
mail server can enforce its least-privilege scope; the gateway has no global
administrator function or stored admin credential. Use the organization’s
documented Stalwart recovery process as break-glass administration and audit
every use.

To allow staff compose autocomplete across the organization directory via JMAP
`Principal/query`, enable directory queries (`x:Sharing.allowDirectoryQueries`)
in Stalwart only for single-organization deployments where internal address
discovery is approved. When disabled, autocomplete falls back to the user’s own
JMAP contacts and recent mail correspondents.

The webmail **Administrator diagnostics** view reports read-only gateway posture
(OAuth/PKCE mode, organization domain, origin pinning, recipient policy, session
utilization, attachment limits, and advertised JMAP capabilities) and probes
read-only `urn:stalwart:jmap` summaries (configured domains, account count, DKIM
selectors, certificate/OAuth client counts, and active `x:QueuedMessage`
entries) strictly using the signed-in user’s delegated token. Ordinary mail-only
OAuth sessions remain restricted from management objects by Stalwart.

Review queue and bounce diagnostics daily during onboarding. “Submitted” means
Stalwart accepted the message; inspect **Delivery diagnostics**, the MTA queue,
and recipient SMTP responses for accepted, deferred/retrying, or permanent
failure/bounce status. Configure authenticated submission, per-user/IP rate and
recipient limits, and malware scanning policy in Stalwart before public access.
