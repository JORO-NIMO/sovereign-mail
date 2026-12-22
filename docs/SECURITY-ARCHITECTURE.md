# Security architecture

The browser authenticates at the organization’s Stalwart issuer using OAuth
authorization code plus S256 PKCE. The gateway holds a delegated access token
only in its in-memory session with sliding idle expiration bounded strictly by
the upstream OAuth token expiry, paired with a per-session CSRF token. Its
session cookie is `HttpOnly`, `Secure`, `SameSite=Strict`, and `__Host-`-prefixed
in production. Host, Origin, CSRF token, request-body size, attachment
filename/type/size, sender identity domain, and recipient inputs are validated.
Responses set `no-store`, strict `Content-Security-Policy`, `nosniff`, and
`no-referrer` protections.

Stalwart is the authority for identities, mailbox authorization, SMTP
submission, queueing, spam placement, DKIM and transport. The gateway stores no
message bodies, attachments, passwords, database, refresh tokens, or admin
credential. Incoming HTML-only messages are converted to plain text server-side
and raw HTML parts are stripped before responses leave the gateway; attachment
downloads verify message-level blob ownership and force
`Content-Disposition: attachment`.

Structured JSON audit events record startup, authentication rate limits, session
issuance/revocation, boundary blocks, and submission outcomes without logging
tokens, passwords, cookies, message text, or attachment contents. Run formatting,
Clippy, unit tests, edge-boundary verification, and `cargo audit` in CI
(`.github/workflows/ci.yml`), and review Stalwart’s malware scanning and
outbound-rate policies before enabling untrusted uploads.
