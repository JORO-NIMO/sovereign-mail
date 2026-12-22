# User guide

Sign in through your organization’s mail server. Use the sidebar to switch
between standard folders (Inbox, Drafts, Sent, Archive, Junk, Trash) and any
custom or nested folders you create. Use **＋ Folder** to create folders and
**Manage** on custom folders to rename, nest, or delete them (optionally moving
messages inside to Trash first).

Search within any folder by full-text query or filter by Unread, Flagged, or
Attachments, and adjust page size or navigate pages with Previous and Next.
Select one or multiple messages to mark read/unread, flag/unflag, archive, move
to any folder, move to Junk or Trash, restore to Inbox, or permanently delete
messages from Trash or Drafts.

In the message reader, use **Reply**, **Reply all**, or **Forward** (which
carries forward existing message attachments without re-uploading), download
attachments directly as safe non-rendered files, and click **Headers & Thread**
to inspect `SPF`, `DKIM`, and `DMARC` authentication verdicts, `Received` hops,
and full JMAP conversation threads. HTML-only incoming emails are stripped to
plain text server-side so no untrusted HTML or remote tracking images ever load
in your browser.

Compose supports sender alias selection (when your account has multiple
identities in the organization domain), multiple comma-separated `To`, `Cc`, and
`Bcc` recipients with directory/contact autocomplete, saving/resuming/discarding
drafts (including draft attachments) in Stalwart, and safe file uploads within
administrator-set limits. If your session nears idle expiry while working, an
in-app banner lets you extend the session cleanly.

After sending, the dashboard reports “Queued by Stalwart (submitted to your mail
server).” Submission is not recipient inbox confirmation. Open **Delivery
diagnostics** (or view a Sent message) to inspect per-recipient JMAP
`EmailSubmission` status and remote SMTP replies (`2xx` accepted, `4xx`
deferred/retrying, `5xx` rejected). Sign out when finished, especially on shared
devices.
