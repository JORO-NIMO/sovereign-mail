# Upgrade and rollback guide

Back up and independently verify restore before each change. Read Stalwart and
gateway release notes, test the exact image/binary and configuration on staging,
run formatting/lint/tests and a real smoke send/receive, then schedule a
maintenance window. Upgrade one component at a time, monitor authentication,
queue, error, TLS and disk signals, and retain the previous signed artifact.

Rollback the gateway by restoring the prior binary/image and its compatible
environment. Roll back Stalwart only according to its documented data-format
compatibility rules; restore a verified backup into isolated infrastructure when
required. Never downgrade by editing live storage files.
