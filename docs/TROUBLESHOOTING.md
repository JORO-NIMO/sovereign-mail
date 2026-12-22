# Troubleshooting

If sign-in fails, verify the exact HTTPS origin, OAuth issuer, redirect URI,
client ID, session cookie, and JMAP certificate chain. If sending fails, inspect
the gateway error, Stalwart submission event, identity/domain authorization,
attachment policy, queue, and recipient SMTP reply. If messages are deferred,
preserve the remote response and check DNS, port 25, TLS, IP reputation and PTR.
If rejected, correct the receiving-server reason rather than resubmitting blindly.

For missing inbound mail, check MX, firewall TCP 25, Stalwart logs, recipient
address/alias, spam placement and quarantine. For backup failures, protect the
current data, check destination space/permissions/key availability, and perform
an isolated restore after remediation.
