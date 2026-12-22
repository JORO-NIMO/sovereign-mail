# Environment reference

| Variable | Required | Meaning |
|---|---:|---|
| `MAIL_WEB_PORT` | no | Loopback gateway port; default `8081`. |
| `MAIL_PUBLIC_ORIGIN` | yes | Exact HTTPS webmail origin, no path/query. |
| `MAIL_ORG_DOMAIN` | yes | One canonical organization mail domain. |
| `MAIL_JMAP` | yes | Trusted HTTPS Stalwart JMAP session URL. |
| `MAIL_OAUTH_ISSUER` | yes | Same-origin HTTPS Stalwart issuer. |
| `MAIL_OAUTH_CLIENT_ID` | yes | Registered OAuth client identifier. |
| `MAIL_OAUTH_SCOPES` | no | Optional space/comma-separated OAuth scopes; defaults to `urn:ietf:params:oauth:scope:mail` (supports adding `urn:ietf:params:oauth:scope:contacts`, `openid`, or Stalwart management scopes when registered on the OAuth client). |
| `MAIL_OAUTH_SECRET_FILE` | no | Protected confidential-client secret file. |
| `MAIL_ALLOWED_TO` | yes | Comma-separated explicit recipients or `*` after launch approval. |
| `MAIL_MAX_ATTACHMENTS` | no | Maximum attachment count; default `10`. |
| `MAIL_MAX_ATTACHMENT_BYTES` | no | Per-file maximum; default `10485760`. |
| `MAIL_MAX_TOTAL_ATTACHMENT_BYTES` | no | Total attachment maximum; default `26214400`. |
| `MAIL_PRIVATE_CA_FILE` | no | PEM root for an organization-operated private PKI. |

`MAIL_DEBUG`, `MAIL_FIXED_PILOT`, `MAIL_EMAIL`, and `MAIL_PASSWORD_FILE` are
not production configuration. Do not place them in service environment files.
