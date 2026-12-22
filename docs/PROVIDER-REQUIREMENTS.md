# Provider requirements checklist

- Static public IP under the organization’s control and matching PTR/rDNS.
- Unblocked inbound and outbound TCP 25; TCP 465/587/993/443 as selected.
- DNS-zone authority for MX, SPF, DKIM, DMARC, MTA-STS and TLS-RPT.
- Certificate issuance path and a host name resolving to the IP.
- Customer-controlled Linux host/data center, persistent encrypted storage,
  backup destination, separate encryption-key custody, and known physical data
  location/jurisdiction.
- Provider terms that allow mail transport and do not silently relay or inspect
  organization mail beyond the agreed infrastructure boundary.
