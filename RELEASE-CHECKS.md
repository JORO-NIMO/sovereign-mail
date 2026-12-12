# Release evidence

This commit was tested in disposable local/cloud fixtures. It is not approval
to put live or officially classified mail on the system.

## Passed in test infrastructure

- Rust unit tests, including OAuth S256 and origin handling.
- HTTPS-mode rejects unauthenticated inbox access, the password fallback,
  invalid Origin/Host, and forged callback state.
- Real Stalwart authorization code exchange over trusted test HTTPS, followed
  by mailbox access, rejected callback replay, and local sign-out.
- Chromium completed Stalwart sign-in/consent, opened the Rust inbox, and signed out.
- Two independent Stalwart databases exchanged an SMTP message and its reply.
- Organization admin created a mailbox; cross-organization admin and mailbox
  access were denied; a second user could not read the first user's mail.
- Stalwart encrypted backup refused the wrong key and restored Inbox and Sent
  with matching message bodies into a fresh RocksDB store.

## Still required before inviting organizations

- Repeat these checks on both actual hosts using their certificate and DNS
  configuration. Verify public bidirectional SMTP, SPF, DKIM, DMARC, PTR,
  blocked relaying, bounces/retries and a monitored recovery drill.
- Complete an independent deployment security review, set organization-owned
  keys and retention, exercise recovery on separate infrastructure, and
  review the handling policy for any sensitive material. Never use this
  candidate for officially classified mail without requisite approval.
- Local Windows test and GitHub push are separate: neither is represented
  as passed by this test evidence.
