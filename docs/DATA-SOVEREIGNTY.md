# Data sovereignty and data flow

Browser traffic terminates at the organization-controlled HTTPS proxy, then
reaches the loopback Rust gateway. The gateway exchanges OAuth codes and calls
the organization-controlled Stalwart JMAP endpoint using an in-memory access
token. Stalwart stores mail, attachments, identities, folders, queues, TLS/DKIM
configuration, and backups in organization-selected infrastructure. External
recipients necessarily receive outbound messages through normal SMTP routing.

The gateway retains no durable mail copy. Choose storage, backup, monitoring,
DNS, and key locations within the required jurisdiction; document operators,
subprocessors, retention, export, legal hold, and approved deletion workflows.
