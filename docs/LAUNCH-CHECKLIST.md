# Launch checklist

- [ ] Static IP, forward DNS, PTR/rDNS, inbound and outbound TCP 25 verified.
- [ ] MX, SPF, DKIM, DMARC, TLS, MTA-STS/TLS-RPT where used, and renewal verified.
- [ ] Stalwart requires authenticated submission and rejects open relay attempts.
- [ ] OAuth redirect URI is exact; normal user, administrator, and support/auditor access are least-privilege.
- [ ] Gateway is loopback-only, secure cookies are observed, and `/healthz`/`/readyz` are not public.
- [ ] Attachment malware policy, quotas, throttles, abuse controls, retention, legal hold, and deletion policy are approved.
- [ ] Encrypted backup succeeds; keys are stored separately; an isolated restore is verified.
- [ ] Alerts cover disk, certificate expiry, backup failure, queue growth, TLS errors, and rejection spikes.
- [ ] A real external send and reply are verified with recipient headers and queue outcomes recorded.
