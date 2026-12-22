# Backup and recovery runbook

Use Stalwart’s supported backup mechanism for its selected data and blob store;
never copy a live database directory as a backup. Back up its configuration and
environment with the store. Enable backup encryption, store key material outside
the server and backup destination, and keep all copies in the organization’s
approved sovereignty boundary. Monitor every job and retain immutable/off-site
copies according to the approved retention policy.

At least quarterly, restore to an isolated host, verify account metadata,
message bodies, attachments, queue/configuration expectations, and record the
recovery time and point achieved. For compromise: revoke OAuth sessions and
credentials, rotate administrator/DKIM/backup keys as indicated, preserve audit
evidence, rebuild from trusted media, restore only validated data, and perform
a fresh DNS/TLS/relay check before reopening service.

For server loss, provision replacement infrastructure, restore configuration
and data using the separately held key, rebuild search indexes if needed, then
test authentication and mail flow. For DNS migration, lower TTLs in advance,
maintain old MX acceptance during propagation, and keep old signing material
available until queued mail and DNS caches have aged out.
