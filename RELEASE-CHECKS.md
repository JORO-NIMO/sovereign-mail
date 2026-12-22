# Release evidence

Release approval is pending. The historical checks below are not evidence that
the current expanded source tree passed integration or public deployment tests.
Run `STALWART_BIN=/verified/path/stalwart bash lab/release-verify.sh` on Linux
and retain the results for the exact release revision.

## Historical test infrastructure results (must be repeated)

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

- Run the current CI gate against this release candidate. The expanded JMAP
  folder, draft, attachment, directory, delivery-diagnostics, and administrator
  diagnostics flows must be exercised against the pinned real Stalwart version
  on Linux. An Ubuntu WSL Rust/GCC environment is available for local validation;
  native Windows Rust still requires its linker to be installed.
- Repeat these checks on both actual hosts using their certificate and DNS
  configuration. Verify public bidirectional SMTP, SPF, DKIM, DMARC, PTR,
  blocked relaying, bounces/retries and a monitored recovery drill.
- Complete an independent deployment security review, set organization-owned
  keys and retention, exercise recovery on separate infrastructure, and
  review the handling policy for any sensitive material. Never use this
  candidate for officially classified mail without requisite approval.
- Local Windows test and GitHub push are separate: neither is represented
  as passed by this test evidence.
