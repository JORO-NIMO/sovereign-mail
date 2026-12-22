# Environment reference

| Variable | Required | Meaning |
|---|---:|---|
| `MAIL_WEB_PORT` | no | Loopback gateway port; default `8081`. |
| `MAIL_ORG_NAME` | no | Organization display name shown in the webmail title/sidebar (up to 64 chars; default `Sovereign Mail`). |
| `MAIL_PUBLIC_ORIGIN` | yes | Exact HTTPS webmail origin, no path/query. |
| `MAIL_ORG_DOMAIN` | yes | One canonical organization mail domain (root domain or subdomain). |
| `MAIL_JMAP` | yes | Trusted HTTPS Stalwart JMAP session URL. |
| `MAIL_OAUTH_ISSUER` | yes | Same-origin HTTPS Stalwart issuer. |
| `MAIL_OAUTH_CLIENT_ID` | yes | Registered OAuth client identifier. |
| `MAIL_OAUTH_SCOPES` | no | Optional space/comma-separated OAuth scopes; defaults to `urn:ietf:params:oauth:scope:mail` (supports adding `urn:ietf:params:oauth:scope:contacts`, `openid`, or Stalwart management scopes when registered on the OAuth client). |
| `MAIL_OAUTH_SECRET_FILE` | no | Protected confidential-client secret file. |
| `MAIL_ALLOWED_TO` | yes | Recipient policy: `*` for open internet mail (after launch approval), domain wildcards (`*@example.org,*@partner.org`), or comma-separated exact addresses. |
| `MAIL_SESSION_MINUTES` | no | Sliding session idle timeout in minutes (`5`–`480`; default `20`). Never exceeds the upstream OAuth token expiry. |
| `MAIL_ALLOW_ATTACHMENT_DOWNLOADS` | no | `true` (default) or `false`. When `false`, blocks attachment downloads in webmail (`403`) so files must be retrieved via an approved endpoint client. |
| `MAIL_MAX_ATTACHMENTS` | no | Maximum attachment count; default `10`. |
| `MAIL_MAX_ATTACHMENT_BYTES` | no | Per-file maximum; default `10485760`. |
| `MAIL_MAX_TOTAL_ATTACHMENT_BYTES` | no | Total attachment maximum; default `26214400`. |
| `MAIL_PRIVATE_CA_FILE` | no | PEM root for an organization-operated private PKI. |

`MAIL_DEBUG`, `MAIL_FIXED_PILOT`, `MAIL_EMAIL`, and `MAIL_PASSWORD_FILE` are
not production configuration. Do not place them in service environment files.
