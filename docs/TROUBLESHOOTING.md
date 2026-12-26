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

## Gmail `550 5.7.1 NotAuthorizedError` (Residential / Mobile ISP IP)

If Gmail rejects outbound mail (especially messages with attachments) with:

```text
550 5.7.1 [<ip>] The IP you're using to send mail is not authorized to send email directly to our servers. Please use the SMTP relay at your service provider instead.
```

Your server's outbound IP is in a residential/mobile ISP blocklist (e.g., Spamhaus PBL) or lacks a matching Reverse DNS (PTR) record. No local Stalwart setting can bypass this block. To resolve it:

1. **Configure an outbound SMTP relay (smart host) in Stalwart** (e.g., SMTP2GO, Brevo, Postmark, Amazon SES, or Mailgun) so outbound mail exits from an authorized IP while mailboxes and webmail stay self-hosted; **or**
2. **Deploy on a Linux VPS** with a clean static public IPv4, open TCP/25, and a custom PTR record pointing to `mx.<domain>`.
