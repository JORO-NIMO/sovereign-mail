use anyhow::{Context, Result, anyhow, ensure};
use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashMap, env, sync::Arc, time::Duration};
use uuid::Uuid;
mod admin;
mod diagnostics;
mod oauth;
mod sanitize;
mod tenant;
use tenant::Gateway;
use zeroize::Zeroizing;

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const SUB: &str = "urn:ietf:params:jmap:submission";

struct App {
    http: Client,
    jmap: Url,
    email: String,
    credential: Credential,
    allowed: Vec<String>,
    attachments: AttachmentLimits,
}

#[derive(Clone, Copy)]
struct AttachmentLimits {
    count: usize,
    each_bytes: usize,
    total_bytes: usize,
}

enum Credential {
    Basic(Zeroizing<String>),
    Bearer(Zeroizing<String>),
}
impl Credential {
    fn apply(&self, req: reqwest::RequestBuilder, email: &str) -> reqwest::RequestBuilder {
        match self {
            Self::Basic(secret) => req.basic_auth(email, Some(secret.as_str())),
            Self::Bearer(token) => req.bearer_auth(token.as_str()),
        }
    }
}

struct Session<'a> {
    app: &'a App,
    api: Url,
    account: String,
    primary_accounts: HashMap<String, String>,
    capabilities: Vec<String>,
    username: Option<String>,
    upload: Url,
    download_template: Option<String>,
}

#[derive(Debug)]
struct Failure(StatusCode, &'static str);
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}
impl Failure {
    fn backend(err: anyhow::Error) -> Self {
        tenant::audit_event("jmap.upstream", "error", "JMAP call failed");
        if matches!(env::var("MAIL_DEBUG").as_deref(), Ok("1")) {
            eprintln!("JMAP error: {err:#}");
        }
        Self(
            StatusCode::BAD_GATEWAY,
            "The mail server could not complete the request. Check the mailbox and server queue before retrying.",
        )
    }
}

fn loopback(url: &Url) -> bool {
    url.host_str() == Some("127.0.0.1")
}

impl App {
    async fn session(&self) -> Result<Session<'_>> {
        let session: Value = self
            .credential
            .apply(self.http.get(self.jmap.clone()), &self.email)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let api = self.jmap.join(str_key(&session, "apiUrl")?)?;
        ensure!(
            api.origin() == self.jmap.origin()
                && api.username().is_empty()
                && api.password().is_none(),
            "unexpected JMAP API origin"
        );
        let account = session["primaryAccounts"][MAIL]
            .as_str()
            .context("missing mail account")?
            .to_owned();
        let primary_accounts = session["primaryAccounts"]
            .as_object()
            .map(|map| {
                map.iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        let mut capabilities: Vec<String> = session["capabilities"]
            .as_object()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default();
        capabilities.sort();
        let upload = self.jmap.join(
            session["uploadUrl"]
                .as_str()
                .context("mail server does not advertise an upload endpoint")?
                .replace("{accountId}", &account)
                .as_str(),
        )?;
        ensure!(
            upload.origin() == self.jmap.origin(),
            "unexpected upload origin"
        );
        let download_template = session["downloadUrl"].as_str().map(str::to_owned);
        Ok(Session {
            app: self,
            api,
            account,
            primary_accounts,
            capabilities,
            username: session["username"].as_str().map(str::to_owned),
            upload,
            download_template,
        })
    }
}

fn str_key<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().ok_or_else(|| anyhow!("missing {key}"))
}

impl Session<'_> {
    async fn call_using(&self, using: &[&str], calls: Value) -> Result<Value> {
        let res: Value = self
            .app
            .credential
            .apply(self.app.http.post(self.api.clone()), &self.app.email)
            .json(&json!({"using":using,"methodCalls":calls}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(res["methodResponses"].is_array(), "invalid JMAP response");
        Ok(res)
    }

    async fn call(&self, calls: Value, submission: bool) -> Result<Value> {
        let using: &[&str] = if submission {
            &[CORE, MAIL, SUB]
        } else {
            &[CORE, MAIL]
        };
        self.call_using(using, calls).await
    }

    fn account_for(&self, capability: &str) -> Option<&str> {
        self.primary_accounts
            .get(capability)
            .map(String::as_str)
            .or_else(|| {
                self.capabilities
                    .iter()
                    .any(|c| c == capability)
                    .then_some(self.account.as_str())
            })
    }

    fn download_url(&self, blob_id: &str, name: &str, media_type: &str) -> Result<Url> {
        let tpl = self
            .download_template
            .as_deref()
            .context("mail server does not advertise a download endpoint")?;
        let expanded = tpl
            .replace("{accountId}", &percent_segment(&self.account))
            .replace("{blobId}", &percent_segment(blob_id))
            .replace("{name}", &percent_segment(name))
            .replace("{type}", &percent_segment(media_type));
        let url = self.app.jmap.join(&expanded)?;
        ensure!(
            url.origin() == self.app.jmap.origin()
                && url.username().is_empty()
                && url.password().is_none(),
            "unexpected JMAP download origin"
        );
        Ok(url)
    }

    async fn roles(&self) -> Result<Value> {
        self.call(
            json!([[
                "Mailbox/get",
                {
                    "accountId": self.account,
                    "properties": ["id", "name", "parentId", "role", "sortOrder", "unreadEmails", "totalEmails"]
                },
                "m"
            ]]),
            false,
        )
        .await
    }
}

fn percent_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn method<'a>(out: &'a Value, call: &str, name: &str) -> Result<&'a Value> {
    let v = out["methodResponses"]
        .as_array()
        .context("response missing")?
        .iter()
        .find(|row| row[2].as_str() == Some(call))
        .context("method missing")?;
    ensure!(
        v[0].as_str() == Some(name),
        "mail server rejected method {name}"
    );
    Ok(&v[1])
}

fn role<'a>(mailboxes: &'a Value, name: &str) -> Result<&'a str> {
    method(mailboxes, "m", "Mailbox/get")?["list"]
        .as_array()
        .context("no mailboxes")?
        .iter()
        .find(|row| row["role"].as_str() == Some(name))
        .context("mailbox role unavailable")
        .and_then(|row| str_key(row, "id"))
}

fn role_opt<'a>(mailboxes: &'a Value, name: &str) -> Option<&'a str> {
    method(mailboxes, "m", "Mailbox/get").ok()?["list"]
        .as_array()?
        .iter()
        .find(|row| row["role"].as_str() == Some(name))
        .and_then(|row| row["id"].as_str())
}

fn requires_auth(path: &str) -> bool {
    matches!(
        path,
        "/api/session"
            | "/api/mail"
            | "/api/mail/details"
            | "/api/mail/action"
            | "/api/folders"
            | "/api/folders/update"
            | "/api/folders/delete"
            | "/api/drafts"
            | "/api/drafts/attachments"
            | "/api/drafts/delete"
            | "/api/send"
            | "/api/send/attachments"
            | "/api/directory"
            | "/api/submissions"
            | "/api/admin/diagnostics"
            | "/api/admin/accounts"
            | "/api/admin/accounts/update"
            | "/api/admin/accounts/delete"
            | "/api/admin/queue/action"
            | "/api/admin/policy/directory"
    ) || path.starts_with("/api/attachments/")
}

async fn boundary(State(gateway): State<Arc<Gateway>>, mut req: Request, next: Next) -> Response {
    let h = req.headers();
    let matches = |key| h.get(key).and_then(|v| v.to_str().ok());
    let path = req.uri().path().to_owned();
    let is_local_probe = matches!(path.as_str(), "/healthz" | "/readyz");
    if (!is_local_probe && matches("host") != Some(&gateway.host))
        || (req.method() == "POST"
            && (matches("origin") != Some(&gateway.origin)
                || !gateway.valid_csrf(h, matches("x-mail-csrf"))))
    {
        tenant::audit_event("http.boundary", "blocked", "host, origin, or CSRF mismatch");
        return Failure(
            StatusCode::FORBIDDEN,
            "Use the local dashboard. Refresh and retry if needed.",
        )
        .into_response();
    }
    let mut refresh_cookie: Option<HeaderValue> = None;
    let mut res = if requires_auth(&path) {
        if let Some(sess) = gateway.authenticate(req.headers()) {
            refresh_cookie = sess.refresh_cookie.clone();
            req.extensions_mut().insert(sess.app.clone());
            req.extensions_mut().insert(sess);
            next.run(req).await
        } else {
            Failure(StatusCode::UNAUTHORIZED, "Sign in to your organization.").into_response()
        }
    } else {
        next.run(req).await
    };
    if let Some(cookie) = refresh_cookie {
        res.headers_mut().append(header::SET_COOKIE, cookie);
    }
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
        ),
    ] {
        res.headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    res
}

fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn valid_allowed_rule(rule: &str) -> bool {
    if let Some(domain) = rule.strip_prefix("*@") {
        address(&format!("user@{domain}"))
    } else {
        address(rule)
    }
}

fn recipient_permitted(allowed_rules: &[String], recipient: &str) -> bool {
    let recipient_domain = recipient.rsplit_once('@').map(|(_, d)| d);
    allowed_rules.iter().any(|rule| {
        if rule == "*" {
            true
        } else if let Some(domain) = rule.strip_prefix("*@") {
            recipient_domain.is_some_and(|d| d.eq_ignore_ascii_case(domain))
        } else {
            rule.eq_ignore_ascii_case(recipient)
        }
    })
}

async fn index(State(g): State<Arc<Gateway>>, headers: HeaderMap) -> Html<String> {
    let csrf = g.csrf_for_headers(&headers);
    let org_name = escape_html_text(&g.org_name);
    Html(
        include_str!("../web/index.html")
            .replace("MAIL_CSRF_PLACEHOLDER", &csrf)
            .replace("MAIL_INTERACTIVE_PLACEHOLDER", g.signin_mode())
            .replace("MAIL_ORG_NAME_PLACEHOLDER", &org_name),
    )
}

/// Liveness intentionally performs no network I/O.
async fn liveness() -> StatusCode {
    StatusCode::NO_CONTENT
}

/// Readiness proves that the process loaded a valid, production configuration.
async fn readiness(State(gateway): State<Arc<Gateway>>) -> StatusCode {
    if gateway.oauth.is_some() && gateway.domain.is_some() {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

#[derive(Deserialize)]
struct MailQuery {
    #[serde(default)]
    mailbox: String,
    #[serde(default)]
    position: usize,
    #[serde(default)]
    search: String,
    #[serde(default)]
    filter: String,
    #[serde(default)]
    limit: usize,
}

fn mailbox_id(mailboxes: &Value, requested: &str) -> Result<String> {
    let list = method(mailboxes, "m", "Mailbox/get")?["list"]
        .as_array()
        .context("no mailboxes")?;
    let known_roles = ["inbox", "junk", "sent", "drafts", "trash", "archive"];
    let requested = if requested.is_empty() {
        "inbox"
    } else {
        requested
    };
    let mailbox = list
        .iter()
        .find(|row| {
            row["id"].as_str() == Some(requested)
                || (known_roles.contains(&requested) && row["role"].as_str() == Some(requested))
        })
        .context("mailbox is unavailable")?;
    Ok(str_key(mailbox, "id")?.to_owned())
}

fn role_order(role: Option<&str>) -> u8 {
    match role {
        Some("inbox") => 0,
        Some("drafts") => 1,
        Some("sent") => 2,
        Some("archive") => 3,
        Some("junk") => 4,
        Some("trash") => 5,
        Some(_) => 6,
        None => 7,
    }
}

fn mailbox_summary(mailboxes: &Value) -> Result<Vec<Value>> {
    let list = method(mailboxes, "m", "Mailbox/get")?["list"]
        .as_array()
        .context("no mailboxes")?;
    let mut items: Vec<Value> = list
        .iter()
        .filter_map(|row| {
            let id = row["id"].as_str()?;
            let name = row["name"].as_str()?;
            let role = row["role"].as_str();
            Some(json!({
                "id": id,
                "name": name,
                "parentId": row["parentId"],
                "role": row["role"],
                "system": role.is_some(),
                "sortOrder": row["sortOrder"].as_u64().unwrap_or(100),
                "unread": row["unreadEmails"].as_u64().unwrap_or(0),
                "total": row["totalEmails"].as_u64().unwrap_or(0)
            }))
        })
        .collect();
    items.sort_by(|a, b| {
        let ra = role_order(a["role"].as_str());
        let rb = role_order(b["role"].as_str());
        ra.cmp(&rb)
            .then_with(|| {
                a["sortOrder"]
                    .as_u64()
                    .unwrap_or(100)
                    .cmp(&b["sortOrder"].as_u64().unwrap_or(100))
            })
            .then_with(|| {
                a["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .cmp(&b["name"].as_str().unwrap_or("").to_ascii_lowercase())
            })
    });
    Ok(items)
}

fn build_mail_filter(selected: &str, search: &str, facet: &str) -> Result<Value> {
    let mut conditions = vec![json!({ "inMailbox": selected })];
    let trimmed = search.trim();
    if !trimmed.is_empty() {
        conditions.push(json!({ "text": trimmed }));
    }
    match facet {
        "" | "all" => {}
        "unread" => conditions.push(json!({ "notKeyword": "$seen" })),
        "flagged" => conditions.push(json!({ "hasKeyword": "$flagged" })),
        "attachments" => conditions.push(json!({ "hasAttachment": true })),
        _ => anyhow::bail!("invalid search filter"),
    }
    if conditions.len() == 1 {
        Ok(conditions.into_iter().next().expect("single condition"))
    } else {
        Ok(json!({
            "operator": "AND",
            "conditions": conditions
        }))
    }
}

const EMAIL_PROPS: &[&str] = &[
    "id",
    "threadId",
    "mailboxIds",
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
    "receivedAt",
    "preview",
    "messageId",
    "inReplyTo",
    "references",
    "textBody",
    "htmlBody",
    "bodyValues",
    "keywords",
    "hasAttachment",
    "attachments",
];

/// Normalizes an Email object returned by JMAP:
/// - If `textBody` has no rendered plain text, converts `htmlBody` values to safe plain text
///   server-side and removes raw HTML values before sending to the browser.
fn sanitize_email_item(mut item: Value) -> Value {
    let has_plain = item["textBody"].as_array().is_some_and(|parts| {
        parts.iter().any(|p| {
            p["partId"]
                .as_str()
                .and_then(|pid| item["bodyValues"][pid]["value"].as_str())
                .is_some_and(|val| !val.trim().is_empty())
        })
    });

    if !has_plain && let Some(html_parts) = item["htmlBody"].as_array().cloned() {
        let mut converted = Vec::new();
        for p in &html_parts {
            if let Some(pid) = p["partId"].as_str()
                && let Some(raw_html) = item["bodyValues"][pid]["value"].as_str()
            {
                let plain = sanitize::html_to_plain_text(raw_html);
                if !plain.is_empty() {
                    converted.push(plain);
                }
            }
        }
        if !converted.is_empty() {
            item["textBody"] = json!([{ "partId": "_sanitized_html", "type": "text/plain" }]);
            if !item["bodyValues"].is_object() {
                item["bodyValues"] = json!({});
            }
            item["bodyValues"]["_sanitized_html"] = json!({
                "value": converted.join("\n\n"),
                "isTruncated": false
            });
            item["htmlConverted"] = json!(true);
        }
    }

    // Strip raw HTML body part values so untrusted HTML never reaches the browser DOM
    if let Some(html_parts) = item["htmlBody"].as_array().cloned() {
        let text_pids: Vec<String> = item["textBody"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|p| p["partId"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(bv) = item["bodyValues"].as_object_mut() {
            for p in html_parts {
                if let Some(pid) = p["partId"].as_str()
                    && !text_pids.iter().any(|tp| tp == pid)
                {
                    bv.remove(pid);
                }
            }
        }
    }
    if let Some(obj) = item.as_object_mut() {
        obj.remove("htmlBody");
    }
    item
}

fn sanitize_email_list(raw: &Value) -> Vec<Value> {
    raw.as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(sanitize_email_item)
        .collect()
}

async fn query_folder_slice(s: &Session<'_>, mailbox_id: Option<&str>) -> Result<Vec<Value>> {
    let Some(id) = mailbox_id else {
        return Ok(Vec::new());
    };
    let out = s
        .call(
            json!([
                [
                    "Email/query",
                    {
                        "accountId": s.account,
                        "filter": { "inMailbox": id },
                        "sort": [{ "property": "receivedAt", "isAscending": false }],
                        "position": 0,
                        "limit": 25
                    },
                    "q"
                ],
                [
                    "Email/get",
                    {
                        "accountId": s.account,
                        "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
                        "properties": EMAIL_PROPS,
                        "fetchAllBodyValues": true,
                        "maxBodyValueBytes": 32768
                    },
                    "g"
                ]
            ]),
            false,
        )
        .await?;
    Ok(sanitize_email_list(
        &method(&out, "g", "Email/get")?["list"],
    ))
}

async fn ensure_standard_role(
    s: &Session<'_>,
    boxes: &mut Value,
    role_name: &str,
) -> Result<String> {
    if let Some(existing) = role_opt(boxes, role_name) {
        return Ok(existing.to_owned());
    }
    let default_name = match role_name {
        "archive" => "Archive",
        "trash" => "Trash",
        "drafts" => "Drafts",
        "junk" => "Junk",
        "sent" => "Sent",
        _ => anyhow::bail!("mailbox role {role_name} is unavailable"),
    };
    let out = s
        .call(
            json!([[
                "Mailbox/set",
                {
                    "accountId": s.account,
                    "create": {
                        "rolebox": {
                            "name": default_name,
                            "role": role_name
                        }
                    }
                },
                "create_role"
            ]]),
            false,
        )
        .await?;
    let id = method(&out, "create_role", "Mailbox/set")?["created"]["rolebox"]["id"]
        .as_str()
        .context("mail server could not provision the requested system folder")?
        .to_owned();
    *boxes = s.roles().await?;
    Ok(id)
}

async fn fetch_identities(
    s: &Session<'_>,
    primary_email: &str,
    org_domain: Option<&str>,
) -> Vec<Value> {
    let Ok(out) = s
        .call(
            json!([["Identity/get", { "accountId": s.account }, "i"]]),
            true,
        )
        .await
    else {
        return vec![json!({ "id": "", "email": primary_email, "name": "" })];
    };
    let Some(list) = method(&out, "i", "Identity/get")
        .ok()
        .and_then(|v| v["list"].as_array())
    else {
        return vec![json!({ "id": "", "email": primary_email, "name": "" })];
    };
    let mut items: Vec<Value> = list
        .iter()
        .filter_map(|i| {
            let em = i["email"].as_str()?;
            if !address(em) {
                return None;
            }
            if let Some(dom) = org_domain
                && !em
                    .rsplit_once('@')
                    .is_some_and(|(_, d)| d.eq_ignore_ascii_case(dom))
            {
                return None;
            }
            Some(json!({
                "id": i["id"].as_str().unwrap_or(""),
                "email": em,
                "name": i["name"].as_str().unwrap_or(""),
                "primary": em.eq_ignore_ascii_case(primary_email)
            }))
        })
        .collect();
    items.sort_by(|a, b| {
        b["primary"]
            .as_bool()
            .unwrap_or(false)
            .cmp(&a["primary"].as_bool().unwrap_or(false))
            .then_with(|| {
                a["email"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["email"].as_str().unwrap_or(""))
            })
    });
    if items.is_empty() {
        items.push(json!({ "id": "", "email": primary_email, "name": "", "primary": true }));
    }
    items
}

async fn inbox(
    State(gateway): State<Arc<Gateway>>,
    Extension(sess): Extension<tenant::AuthenticatedSession>,
    Extension(app): Extension<Arc<App>>,
    Query(query): Query<MailQuery>,
) -> Result<Json<Value>, Failure> {
    let is_default_overview = query.mailbox.is_empty()
        && query.position == 0
        && query.search.is_empty()
        && query.filter.is_empty();
    if query.position > 100_000
        || query.search.len() > 256
        || query.search.chars().any(char::is_control)
        || !matches!(
            query.filter.as_str(),
            "" | "all" | "unread" | "flagged" | "attachments"
        )
    {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Invalid mailbox search or pagination parameters.",
        ));
    }
    let limit = if query.limit == 0 {
        25
    } else {
        query.limit.clamp(5, 50)
    };
    let res = async {
        let s = app.session().await?;
        let roles = s.roles().await?;
        let selected = mailbox_id(&roles, &query.mailbox)?;
        let filter = build_mail_filter(&selected, &query.search, &query.filter)?;
        let out = s
            .call(
                json!([
                    [
                        "Email/query",
                        {
                            "accountId": s.account,
                            "filter": filter,
                            "calculateTotal": true,
                            "sort": [{ "property": "receivedAt", "isAscending": false }],
                            "position": query.position,
                            "limit": limit
                        },
                        "q"
                    ],
                    [
                        "Email/get",
                        {
                            "accountId": s.account,
                            "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
                            "properties": EMAIL_PROPS,
                            "fetchAllBodyValues": true,
                            "maxBodyValueBytes": 32768
                        },
                        "g"
                    ]
                ]),
                false,
            )
            .await?;
        let page = method(&out, "q", "Email/query")?;
        let messages = sanitize_email_list(&method(&out, "g", "Email/get")?["list"]);
        let identities = fetch_identities(&s, &app.email, gateway.domain.as_deref()).await;

        let computed_total = page["total"].as_u64().unwrap_or_else(|| {
            let pos = page["position"].as_u64().unwrap_or(0);
            let len = messages.len() as u64;
            if len == limit as u64 {
                pos + len + 1
            } else {
                pos + len
            }
        });

        let mut payload = json!({
            "email": app.email,
            "orgName": gateway.org_name,
            "allowAttachmentDownloads": gateway.allow_attachment_downloads,
            "identities": identities,
            "csrf": sess.csrf,
            "sessionExpiresInSecs": sess.remaining_secs,
            "mailboxes": mailbox_summary(&roles)?,
            "mailboxId": selected,
            "messages": messages,
            "position": page["position"].as_u64().unwrap_or(0),
            "limit": limit,
            "total": computed_total
        });

        // Backward compatibility for all existing automated lab verification scripts
        if is_default_overview {
            let inbox_id = role_opt(&roles, "inbox");
            let junk_id = role_opt(&roles, "junk");
            let sent_id = role_opt(&roles, "sent");
            let inbox_list = if inbox_id == Some(selected.as_str()) {
                payload["messages"].as_array().cloned().unwrap_or_default()
            } else {
                query_folder_slice(&s, inbox_id).await?
            };
            let junk_list = if junk_id == Some(selected.as_str()) {
                payload["messages"].as_array().cloned().unwrap_or_default()
            } else {
                query_folder_slice(&s, junk_id).await?
            };
            let sent_list = if sent_id == Some(selected.as_str()) {
                payload["messages"].as_array().cloned().unwrap_or_default()
            } else {
                query_folder_slice(&s, sent_id).await?
            };
            payload["inbox"] = Value::Array(inbox_list);
            payload["junk"] = Value::Array(junk_list);
            payload["sent"] = Value::Array(sent_list);
        }

        Ok(payload)
    }
    .await;
    res.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
struct DetailsQuery {
    id: String,
}

/// Fetches security headers (`Authentication-Results`, `Received-SPF`, `DKIM-Signature`, `Received`,
/// `Return-Path`, `Message-ID`) and all messages belonging to the same JMAP `threadId`.
async fn mail_details(
    Extension(app): Extension<Arc<App>>,
    Query(query): Query<DetailsQuery>,
) -> Result<Json<Value>, Failure> {
    if !safe_id(&query.id) {
        return Err(Failure(StatusCode::BAD_REQUEST, "Invalid message ID."));
    }
    let mut not_found = false;
    let res = async {
        let s = app.session().await?;
        let out = s
            .call(
                json!([[
                    "Email/get",
                    {
                        "accountId": s.account,
                        "ids": [query.id.clone()],
                        "properties": [
                            "id",
                            "threadId",
                            "messageId",
                            "inReplyTo",
                            "references",
                            "headers",
                            "header:Authentication-Results:asText:all",
                            "header:ARC-Authentication-Results:asText:all",
                            "header:Received-SPF:asText:all",
                            "header:DKIM-Signature:asText:all",
                            "header:Return-Path:asText",
                            "header:Received:asText:all"
                        ]
                    },
                    "eg"
                ]]),
                false,
            )
            .await?;
        let list = method(&out, "eg", "Email/get")?["list"]
            .as_array()
            .context("missing list")?;
        let Some(msg) = list.first() else {
            not_found = true;
            return Ok(Value::Null);
        };

        let collect_hdr = |prop: &str, fallback_name: &str| -> Vec<String> {
            if let Some(arr) = msg[prop].as_array() {
                let vals: Vec<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.trim().to_owned()))
                    .filter(|s| !s.is_empty())
                    .collect();
                if !vals.is_empty() {
                    return vals;
                }
            } else if let Some(single) = msg[prop].as_str()
                && !single.trim().is_empty()
            {
                return vec![single.trim().to_owned()];
            }
            if let Some(raw_headers) = msg["headers"].as_array() {
                return raw_headers
                    .iter()
                    .filter(|h| {
                        h["name"]
                            .as_str()
                            .is_some_and(|n| n.eq_ignore_ascii_case(fallback_name))
                    })
                    .filter_map(|h| h["value"].as_str().map(|s| s.trim().to_owned()))
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            Vec::new()
        };

        let auth_results = collect_hdr(
            "header:Authentication-Results:asText:all",
            "Authentication-Results",
        );
        let arc_results = collect_hdr(
            "header:ARC-Authentication-Results:asText:all",
            "ARC-Authentication-Results",
        );
        let spf_headers = collect_hdr("header:Received-SPF:asText:all", "Received-SPF");
        let dkim_headers = collect_hdr("header:DKIM-Signature:asText:all", "DKIM-Signature");
        let received_hops = collect_hdr("header:Received:asText:all", "Received");
        let return_path = collect_hdr("header:Return-Path:asText", "Return-Path")
            .into_iter()
            .next()
            .unwrap_or_default();

        let combined_auth = auth_results
            .first()
            .or_else(|| arc_results.first())
            .cloned()
            .unwrap_or_default();
        let verdicts = sanitize::parse_auth_verdicts(&combined_auth);

        let mut thread_messages = Vec::new();
        if let Some(tid) = msg["threadId"].as_str().filter(|t| !t.is_empty())
            && let Ok(t_out) = s
                .call(
                    json!([
                        [
                            "Thread/get",
                            { "accountId": s.account, "ids": [tid] },
                            "tg"
                        ],
                        [
                            "Email/get",
                            {
                                "accountId": s.account,
                                "#ids": {
                                    "resultOf": "tg",
                                    "name": "Thread/get",
                                    "path": "/list/*/emailIds"
                                },
                                "properties": EMAIL_PROPS,
                                "fetchAllBodyValues": true,
                                "maxBodyValueBytes": 32768
                            },
                            "teg"
                        ]
                    ]),
                    false,
                )
                .await
            && let Ok(teg) = method(&t_out, "teg", "Email/get")
        {
            thread_messages = sanitize_email_list(&teg["list"]);
            thread_messages.sort_by(|a, b| {
                a["receivedAt"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["receivedAt"].as_str().unwrap_or(""))
            });
        }

        Ok(json!({
            "id": msg["id"],
            "threadId": msg["threadId"],
            "security": {
                "verdicts": verdicts,
                "authenticationResults": auth_results,
                "arcAuthenticationResults": arc_results,
                "receivedSpf": spf_headers,
                "dkimSignaturesCount": dkim_headers.len(),
                "returnPath": return_path,
                "receivedHops": received_hops
            },
            "thread": thread_messages
        }))
    }
    .await;

    if not_found {
        return Err(Failure(StatusCode::NOT_FOUND, "Message not found."));
    }
    res.map(Json).map_err(Failure::backend)
}

/// Safe attachment download proxy:
/// Verifies that `blob_id` actually belongs to message `email_id` in the authenticated user's
/// account, reads a bounded blob from Stalwart's `downloadUrl`, and forces safe download headers
/// (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`).
async fn download_attachment(
    State(gateway): State<Arc<Gateway>>,
    Extension(app): Extension<Arc<App>>,
    Path((email_id, blob_id)): Path<(String, String)>,
) -> Result<Response, Failure> {
    if !gateway.allow_attachment_downloads {
        tenant::audit_event(
            "mail.attachment_download",
            "blocked",
            "disabled by MAIL_ALLOW_ATTACHMENT_DOWNLOADS",
        );
        return Err(Failure(
            StatusCode::FORBIDDEN,
            "Attachment downloads in webmail are disabled by your organization’s policy.",
        ));
    }
    if !safe_id(&email_id) || !safe_id(&blob_id) {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Invalid attachment identifier.",
        ));
    }
    let mut bad_req: Option<Failure> = None;
    let res = async {
        let s = app.session().await?;
        let check = s
            .call(
                json!([[
                    "Email/get",
                    {
                        "accountId": s.account,
                        "ids": [email_id],
                        "properties": ["id", "attachments"]
                    },
                    "chk"
                ]]),
                false,
            )
            .await?;
        let list = method(&check, "chk", "Email/get")?["list"]
            .as_array()
            .context("missing list")?;
        let Some(msg) = list.first() else {
            bad_req = Some(Failure(StatusCode::NOT_FOUND, "Message not found."));
            return Ok(Response::new(Body::empty()));
        };
        let Some(att) = msg["attachments"]
            .as_array()
            .and_then(|arr| arr.iter().find(|a| a["blobId"].as_str() == Some(&blob_id)))
        else {
            bad_req = Some(Failure(
                StatusCode::NOT_FOUND,
                "Attachment not found on this message.",
            ));
            return Ok(Response::new(Body::empty()));
        };
        let safe_name = file_name(att["name"].as_str()).unwrap_or_else(|| "attachment.bin".into());
        let mime = media_type(att["type"].as_str());
        let url = s.download_url(&blob_id, &safe_name, &mime)?;
        let mut upstream = app
            .credential
            .apply(app.http.get(url), &app.email)
            .send()
            .await?
            .error_for_status()?;
        let limit = app.attachments.total_bytes.saturating_add(1_048_576);
        if upstream
            .content_length()
            .is_some_and(|size| size > limit as u64)
        {
            bad_req = Some(Failure(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Attachment exceeds gateway download size limit.",
            ));
            return Ok(Response::new(Body::empty()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = upstream.chunk().await? {
            if chunk.len() > limit.saturating_sub(bytes.len()) {
                bad_req = Some(Failure(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Attachment exceeds gateway download size limit.",
                ));
                return Ok(Response::new(Body::empty()));
            }
            bytes.extend_from_slice(&chunk);
        }
        let ascii_fallback: String = safe_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || ".-_ ".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let disposition = format!(
            "attachment; filename=\"{}\"; filename*=UTF-8''{}",
            ascii_fallback.trim(),
            percent_segment(&safe_name)
        );
        let mut resp = Response::new(Body::from(bytes));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_str(&mime)
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
        );
        if let Ok(disp_val) = HeaderValue::from_str(&disposition) {
            resp.headers_mut()
                .insert(header::CONTENT_DISPOSITION, disp_val);
        }
        Ok(resp)
    }
    .await;

    if let Some(err) = bad_req {
        return Err(err);
    }
    res.map_err(Failure::backend)
}

#[derive(Deserialize)]
struct MailAction {
    ids: Vec<String>,
    action: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    target: String,
}

pub(crate) fn safe_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

async fn mail_action(
    Extension(app): Extension<Arc<App>>,
    Json(input): Json<MailAction>,
) -> Result<Json<Value>, Failure> {
    if input.ids.is_empty() || input.ids.len() > 100 || !input.ids.iter().all(|id| safe_id(id)) {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Select up to 100 valid messages.",
        ));
    }
    if input.action == "move" && (input.target.is_empty() || !safe_id(&input.target)) {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Choose a valid destination folder.",
        ));
    }
    if !matches!(
        input.action.as_str(),
        "archive"
            | "trash"
            | "restore"
            | "junk"
            | "notJunk"
            | "move"
            | "destroy"
            | "read"
            | "unread"
            | "flag"
            | "unflag"
    ) {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Unsupported message action.",
        ));
    }

    let mut s_boxes_err: Option<Failure> = None;
    let result = async {
        let s = app.session().await?;
        let mut boxes = s.roles().await?;
        let source = mailbox_id(&boxes, &input.source)?;

        if input.action == "destroy" {
            let trash_id = role_opt(&boxes, "trash");
            let drafts_id = role_opt(&boxes, "drafts");
            if Some(source.as_str()) != trash_id && Some(source.as_str()) != drafts_id {
                s_boxes_err = Some(Failure(
                    StatusCode::BAD_REQUEST,
                    "Permanent deletion is only permitted from Trash or Drafts.",
                ));
                return Ok(Value::Null);
            }
            // The browser's `source` is advisory only. Verify each selected
            // object against Stalwart before a destructive action so a forged
            // request cannot permanently delete mail from another mailbox.
            let membership = s
                .call(
                    json!([[
                        "Email/get",
                        {
                            "accountId": s.account,
                            "ids": input.ids,
                            "properties": ["id", "mailboxIds", "keywords"]
                        },
                        "destroy_check"
                    ]]),
                    false,
                )
                .await?;
            let checked = method(&membership, "destroy_check", "Email/get")?;
            let deletion_state = str_key(checked, "state")?;
            let found = checked["list"]
                .as_array()
                .context("missing deletion check results")?;
            let eligible = found.len() == input.ids.len()
                && found.iter().all(|message| {
                    message["mailboxIds"][&source].as_bool() == Some(true)
                        && (Some(source.as_str()) == trash_id
                            || message["keywords"]["$draft"].as_bool() == Some(true))
                });
            if !eligible {
                s_boxes_err = Some(Failure(
                    StatusCode::FORBIDDEN,
                    "Permanent deletion is restricted to messages currently in Trash or Drafts.",
                ));
                return Ok(Value::Null);
            }
            let out = s
                .call(
                    json!([[
                        "Email/set",
                        {
                            "accountId": s.account,
                            "destroy": input.ids,
                            "ifInState": deletion_state
                        },
                        "destroy"
                    ]]),
                    false,
                )
                .await?;
            let set = method(&out, "destroy", "Email/set")?;
            ensure!(
                set["notDestroyed"]
                    .as_object()
                    .is_none_or(|errors| errors.is_empty()),
                "permanent message deletion rejected"
            );
            return Ok(json!({ "updated": input.ids.len(), "destroyed": true }));
        }

        let destination = match input.action.as_str() {
            "archive" => Some(ensure_standard_role(&s, &mut boxes, "archive").await?),
            "trash" => Some(ensure_standard_role(&s, &mut boxes, "trash").await?),
            "junk" => Some(ensure_standard_role(&s, &mut boxes, "junk").await?),
            "restore" | "notJunk" => Some(role(&boxes, "inbox")?.to_owned()),
            "move" => Some(mailbox_id(&boxes, &input.target)?),
            _ => None,
        };

        if let Some(dest) = destination.as_deref()
            && dest == source
        {
            return Ok(json!({ "updated": 0 }));
        }

        let mut update = serde_json::Map::new();
        for id in &input.ids {
            let mut patch = serde_json::Map::new();
            match input.action.as_str() {
                "read" => {
                    patch.insert("keywords/$seen".into(), json!(true));
                }
                "unread" => {
                    patch.insert("keywords/$seen".into(), Value::Null);
                }
                "flag" => {
                    patch.insert("keywords/$flagged".into(), json!(true));
                }
                "unflag" => {
                    patch.insert("keywords/$flagged".into(), Value::Null);
                }
                _ => {
                    let dest = destination.as_deref().context("missing destination")?;
                    patch.insert("mailboxIds".into(), json!({ (dest): true }));
                    if input.action == "junk" {
                        patch.insert("keywords/$junk".into(), json!(true));
                        patch.insert("keywords/$notjunk".into(), Value::Null);
                    } else if input.action == "notJunk" {
                        patch.insert("keywords/$junk".into(), Value::Null);
                        patch.insert("keywords/$notjunk".into(), json!(true));
                    }
                }
            }
            update.insert(id.clone(), Value::Object(patch));
        }
        let out = s
            .call(
                json!([[
                    "Email/set",
                    { "accountId": s.account, "update": update },
                    "set"
                ]]),
                false,
            )
            .await?;
        let set = method(&out, "set", "Email/set")?;
        ensure!(
            set["notUpdated"]
                .as_object()
                .is_none_or(|errors| errors.is_empty()),
            "message action rejected"
        );
        Ok(json!({ "updated": input.ids.len() }))
    }
    .await;

    if let Some(err) = s_boxes_err {
        return Err(err);
    }
    result.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
struct FolderCreateInput {
    name: String,
    #[serde(default)]
    parent_id: Option<String>,
}

fn valid_folder_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && !name.chars().any(char::is_control)
}

async fn create_folder(
    Extension(app): Extension<Arc<App>>,
    Json(input): Json<FolderCreateInput>,
) -> Result<Json<Value>, Failure> {
    let name = input.name.trim();
    let parent_id = input
        .parent_id
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    if !valid_folder_name(name) || parent_id.is_some_and(|id| !safe_id(id)) {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Enter a valid folder name.",
        ));
    }
    let result = async {
        let s = app.session().await?;
        if let Some(pid) = parent_id {
            let boxes = s.roles().await?;
            let _ = mailbox_id(&boxes, pid)?;
        }
        let mut folder_obj = json!({ "name": name });
        if let Some(pid) = parent_id {
            folder_obj["parentId"] = json!(pid);
        }
        let out = s
            .call(
                json!([[
                    "Mailbox/set",
                    {
                        "accountId": s.account,
                        "create": { "folder": folder_obj }
                    },
                    "set"
                ]]),
                false,
            )
            .await?;
        let created = method(&out, "set", "Mailbox/set")?["created"]["folder"]["id"]
            .as_str()
            .context("folder creation rejected")?;
        Ok(json!({ "id": created, "name": name, "parentId": parent_id }))
    }
    .await;
    result.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
struct FolderUpdateInput {
    id: String,
    name: String,
    #[serde(default)]
    parent_id: Option<String>,
}

async fn update_folder(
    Extension(app): Extension<Arc<App>>,
    Json(input): Json<FolderUpdateInput>,
) -> Result<Json<Value>, Failure> {
    let name = input.name.trim();
    let parent_id = input
        .parent_id
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    if !safe_id(&input.id)
        || !valid_folder_name(name)
        || parent_id.is_some_and(|pid| !safe_id(pid) || pid == input.id)
    {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Enter a valid folder name and parent folder.",
        ));
    }
    let mut bad_req: Option<Failure> = None;
    let result = async {
        let s = app.session().await?;
        let boxes = s.roles().await?;
        let list = method(&boxes, "m", "Mailbox/get")?["list"]
            .as_array()
            .context("no mailboxes")?;
        let Some(target) = list
            .iter()
            .find(|row| row["id"].as_str() == Some(&input.id))
        else {
            bad_req = Some(Failure(StatusCode::NOT_FOUND, "Folder not found."));
            return Ok(Value::Null);
        };
        if target["role"].as_str().is_some() {
            bad_req = Some(Failure(
                StatusCode::FORBIDDEN,
                "System folders cannot be renamed or moved.",
            ));
            return Ok(Value::Null);
        }
        if let Some(pid) = parent_id {
            let mut cursor = Some(pid);
            let mut hops = 0usize;
            while let Some(curr) = cursor {
                if curr == input.id || hops > 32 {
                    bad_req = Some(Failure(
                        StatusCode::BAD_REQUEST,
                        "Cannot move a folder inside itself.",
                    ));
                    return Ok(Value::Null);
                }
                let node = list
                    .iter()
                    .find(|row| row["id"].as_str() == Some(curr))
                    .context("parent folder unavailable")?;
                cursor = node["parentId"].as_str();
                hops += 1;
            }
        }
        let patch = json!({
            "name": name,
            "parentId": parent_id
        });
        let out = s
            .call(
                json!([[
                    "Mailbox/set",
                    {
                        "accountId": s.account,
                        "update": { (input.id.clone()): patch }
                    },
                    "upd"
                ]]),
                false,
            )
            .await?;
        let set = method(&out, "upd", "Mailbox/set")?;
        ensure!(
            set["notUpdated"]
                .as_object()
                .is_none_or(|errors| errors.is_empty()),
            "folder update rejected"
        );
        Ok(json!({ "id": input.id, "name": name, "parentId": parent_id, "updated": true }))
    }
    .await;
    if let Some(err) = bad_req {
        return Err(err);
    }
    result.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
struct FolderDeleteInput {
    id: String,
    #[serde(default)]
    evacuate_to_trash: bool,
}

async fn delete_folder(
    Extension(app): Extension<Arc<App>>,
    Json(input): Json<FolderDeleteInput>,
) -> Result<Json<Value>, Failure> {
    if !safe_id(&input.id) {
        return Err(Failure(StatusCode::BAD_REQUEST, "Invalid folder ID."));
    }
    let mut bad_req: Option<Failure> = None;
    let result = async {
        let s = app.session().await?;
        let mut boxes = s.roles().await?;
        let list = method(&boxes, "m", "Mailbox/get")?["list"]
            .as_array()
            .context("no mailboxes")?
            .clone();
        let Some(target) = list
            .iter()
            .find(|row| row["id"].as_str() == Some(&input.id))
        else {
            bad_req = Some(Failure(StatusCode::NOT_FOUND, "Folder not found."));
            return Ok(Value::Null);
        };
        if target["role"].as_str().is_some() {
            bad_req = Some(Failure(
                StatusCode::FORBIDDEN,
                "System folders cannot be deleted.",
            ));
            return Ok(Value::Null);
        }
        if list
            .iter()
            .any(|row| row["parentId"].as_str() == Some(&input.id))
        {
            bad_req = Some(Failure(
                StatusCode::BAD_REQUEST,
                "Delete or move subfolders before deleting this folder.",
            ));
            return Ok(Value::Null);
        }

        let total = target["totalEmails"].as_u64().unwrap_or(0);
        if total > 0 {
            if !input.evacuate_to_trash {
                bad_req = Some(Failure(
                    StatusCode::CONFLICT,
                    "Folder contains messages. Move messages to Trash or empty the folder first.",
                ));
                return Ok(Value::Null);
            }
            let trash_id = ensure_standard_role(&s, &mut boxes, "trash").await?;
            for _ in 0..5 {
                let q_out = s
                    .call(
                        json!([[
                            "Email/query",
                            {
                                "accountId": s.account,
                                "filter": { "inMailbox": input.id },
                                "limit": 100
                            },
                            "eq"
                        ]]),
                        false,
                    )
                    .await?;
                let ids = method(&q_out, "eq", "Email/query")?["ids"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                if ids.is_empty() {
                    break;
                }
                let mut updates = serde_json::Map::new();
                for val in ids {
                    if let Some(mid) = val.as_str() {
                        updates.insert(
                            mid.to_owned(),
                            json!({ "mailboxIds": { (trash_id.clone()): true } }),
                        );
                    }
                }
                let u_out = s
                    .call(
                        json!([[
                            "Email/set",
                            { "accountId": s.account, "update": updates },
                            "eu"
                        ]]),
                        false,
                    )
                    .await?;
                let set = method(&u_out, "eu", "Email/set")?;
                ensure!(
                    set["notUpdated"].as_object().is_none_or(|e| e.is_empty()),
                    "could not move folder messages to Trash"
                );
            }
        }

        let out = s
            .call(
                json!([[
                    "Mailbox/set",
                    {
                        "accountId": s.account,
                        "destroy": [input.id],
                        "onDestroyRemoveEmails": false
                    },
                    "del"
                ]]),
                false,
            )
            .await?;
        let set = method(&out, "del", "Mailbox/set")?;
        if set["notDestroyed"]
            .as_object()
            .is_some_and(|e| !e.is_empty())
        {
            bad_req = Some(Failure(
                StatusCode::CONFLICT,
                "Folder could not be deleted because it is not empty.",
            ));
            return Ok(Value::Null);
        }
        Ok(json!({ "deleted": true, "id": input.id }))
    }
    .await;
    if let Some(err) = bad_req {
        return Err(err);
    }
    result.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize, Clone)]
struct ExistingBlobRef {
    blob_id: String,
    name: String,
    #[serde(default)]
    media_type: String,
}

#[derive(Deserialize)]
struct Draft {
    #[serde(default)]
    draft_id: String,
    #[serde(default)]
    identity_email: String,
    to: String,
    #[serde(default)]
    cc: String,
    #[serde(default)]
    bcc: String,
    subject: String,
    text: String,
    #[serde(default)]
    reply: String,
    #[serde(default)]
    forward_of: String,
    #[serde(default)]
    keep_blobs: Vec<ExistingBlobRef>,
}

fn optional_recipients(value: &str) -> Result<Vec<&str>, Failure> {
    let list: Vec<&str> = value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if list.len() > 50 || !list.iter().all(|recipient| address(recipient)) {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Enter valid comma-separated email addresses (up to 50).",
        ));
    }
    Ok(list)
}

fn valid_reply_id(reply: &str) -> bool {
    reply.is_empty()
        || (reply.len() <= 250
            && reply.contains('@')
            && reply
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'<' && b != b'>'))
}

struct Attachment {
    name: String,
    media_type: String,
    bytes: Vec<u8>,
}

fn media_type(value: Option<&str>) -> String {
    let value = value.unwrap_or("application/octet-stream").trim();
    let valid = value.split_once('/').is_some_and(|(kind, subtype)| {
        !kind.is_empty()
            && !subtype.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-/".contains(&b))
    });
    if valid {
        value.to_ascii_lowercase()
    } else {
        "application/octet-stream".to_owned()
    }
}

fn file_name(value: Option<&str>) -> Option<String> {
    let name = value?.rsplit(['/', '\\']).next()?.trim();
    (!name.is_empty() && name.len() <= 255 && !name.chars().any(char::is_control))
        .then(|| name.to_owned())
}

pub(crate) fn address(x: &str) -> bool {
    let Some((user, domain)) = x.split_once('@') else {
        return false;
    };
    !user.is_empty()
        && user.len() <= 64
        && domain.contains('.')
        && x.len() <= 254
        && !user.starts_with('.')
        && !user.ends_with('.')
        && !user.contains("..")
        && user
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
        && domain.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn recipients(value: &str) -> Result<Vec<&str>, Failure> {
    let recipients: Vec<&str> = value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if recipients.is_empty()
        || recipients.len() > 50
        || !recipients.iter().all(|recipient| address(recipient))
    {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Enter up to 50 valid recipient addresses.",
        ));
    }
    Ok(recipients)
}

/// Validates that any `keep_blobs` references actually belong to the user's `draft_id` or `forward_of` message,
/// preventing unauthorized cross-blob referencing.
async fn verified_existing_blobs(
    s: &Session<'_>,
    draft_id: &str,
    forward_of: &str,
    requested: &[ExistingBlobRef],
) -> Result<Vec<Value>> {
    if requested.is_empty() {
        return Ok(Vec::new());
    }
    let mut source_ids = Vec::new();
    if !draft_id.is_empty() && safe_id(draft_id) {
        source_ids.push(draft_id.to_owned());
    }
    if !forward_of.is_empty() && safe_id(forward_of) {
        source_ids.push(forward_of.to_owned());
    }
    if source_ids.is_empty() {
        return Ok(Vec::new());
    }
    let out = s
        .call(
            json!([[
                "Email/get",
                {
                    "accountId": s.account,
                    "ids": source_ids,
                    "properties": ["id", "attachments"]
                },
                "src"
            ]]),
            false,
        )
        .await?;
    let mut allowed_blobs = HashMap::new();
    if let Some(list) = method(&out, "src", "Email/get")?["list"].as_array() {
        for msg in list {
            if let Some(atts) = msg["attachments"].as_array() {
                for a in atts {
                    if let Some(bid) = a["blobId"].as_str() {
                        let name = file_name(a["name"].as_str())
                            .unwrap_or_else(|| "attachment.bin".to_owned());
                        let mime = media_type(a["type"].as_str());
                        allowed_blobs.insert(bid.to_owned(), (name, mime));
                    }
                }
            }
        }
    }
    let mut parts = Vec::new();
    for req in requested {
        if let Some((verified_name, verified_mime)) = allowed_blobs.get(&req.blob_id) {
            let final_name = file_name(Some(&req.name)).unwrap_or_else(|| verified_name.clone());
            let final_mime = if req.media_type.is_empty() {
                verified_mime.clone()
            } else {
                media_type(Some(&req.media_type))
            };
            parts.push(json!({
                "type": final_mime,
                "name": final_name,
                "disposition": "attachment",
                "blobId": req.blob_id
            }));
        }
    }
    Ok(parts)
}

async fn upload_new_attachments(
    app: &App,
    s: &Session<'_>,
    attachments: Vec<Attachment>,
) -> Result<Vec<Value>> {
    let mut parts = Vec::new();
    for attachment in attachments {
        let upload: Value = app
            .credential
            .apply(
                app.http
                    .post(s.upload.clone())
                    .header(header::CONTENT_TYPE, &attachment.media_type)
                    .body(attachment.bytes),
                &app.email,
            )
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let blob_id = upload["blobId"]
            .as_str()
            .context("attachment upload returned no blob id")?;
        parts.push(json!({
            "type": attachment.media_type,
            "name": attachment.name,
            "disposition": "attachment",
            "blobId": blob_id
        }));
    }
    Ok(parts)
}

/// Resolves the chosen sender `Identity` from Stalwart, ensuring it belongs to the user's JMAP
/// account and (when `org_domain` is set) matches the canonical organization domain.
async fn resolve_sender_identity(
    s: &Session<'_>,
    app_email: &str,
    requested_email: &str,
    org_domain: Option<&str>,
) -> Result<(String, Value)> {
    let id_result = s
        .call(
            json!([["Identity/get", { "accountId": s.account }, "i"]]),
            true,
        )
        .await?;
    let ids = method(&id_result, "i", "Identity/get")?["list"]
        .as_array()
        .context("missing identities")?;
    let target_email = if requested_email.trim().is_empty() {
        app_email
    } else {
        requested_email.trim()
    };
    if let Some(dom) = org_domain {
        ensure!(
            target_email
                .rsplit_once('@')
                .is_some_and(|(_, d)| d.eq_ignore_ascii_case(dom)),
            "sender identity outside organization domain"
        );
    }
    let identity = ids
        .iter()
        .find(|i| {
            i["email"]
                .as_str()
                .is_some_and(|x| x.eq_ignore_ascii_case(target_email))
        })
        .context("sender identity does not match an authorized mailbox identity")?;
    let id = str_key(identity, "id")?.to_owned();
    let email_str = identity["email"].as_str().unwrap_or(app_email);
    let display_name = identity["name"].as_str().unwrap_or("").trim();
    let from_obj = if display_name.is_empty() {
        json!({ "email": email_str })
    } else {
        json!({ "name": display_name, "email": email_str })
    };
    Ok((id, from_obj))
}

async fn save_draft(
    State(gateway): State<Arc<Gateway>>,
    Extension(app): Extension<Arc<App>>,
    Json(draft): Json<Draft>,
) -> Result<Json<Value>, Failure> {
    save_draft_with_attachments(gateway, app, draft, Vec::new()).await
}

async fn save_draft_attachments(
    State(gateway): State<Arc<Gateway>>,
    Extension(app): Extension<Arc<App>>,
    multipart: Multipart,
) -> Result<Json<Value>, Failure> {
    let (draft, attachments) = parse_compose_multipart(multipart, true).await?;
    save_draft_with_attachments(gateway, app, draft, attachments).await
}

async fn save_draft_with_attachments(
    gateway: Arc<Gateway>,
    app: Arc<App>,
    draft: Draft,
    attachments: Vec<Attachment>,
) -> Result<Json<Value>, Failure> {
    let to_list = optional_recipients(&draft.to)?;
    let cc_list = optional_recipients(&draft.cc)?;
    let bcc_list = optional_recipients(&draft.bcc)?;
    if (!draft.draft_id.is_empty() && !safe_id(&draft.draft_id))
        || (!draft.forward_of.is_empty() && !safe_id(&draft.forward_of))
        || (!draft.identity_email.is_empty() && !address(draft.identity_email.trim()))
        || !valid_reply_id(&draft.reply)
        || draft.subject.len() > 200
        || draft.subject.chars().any(char::is_control)
        || draft.text.len() > 24_000
        || draft.text.chars().any(|c| c == '\0')
        || draft.keep_blobs.len() > app.attachments.count
    {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Draft contains invalid fields.",
        ));
    }
    if attachments.len() + draft.keep_blobs.len() > app.attachments.count
        || attachments
            .iter()
            .any(|a| a.bytes.len() > app.attachments.each_bytes)
        || attachments.iter().map(|a| a.bytes.len()).sum::<usize>() > app.attachments.total_bytes
    {
        return Err(Failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Attachment limit exceeded. Remove files or use smaller attachments.",
        ));
    }

    let result = async {
        let s = app.session().await?;
        let mut roles = s.roles().await?;
        let drafts = ensure_standard_role(&s, &mut roles, "drafts").await?;
        let from_obj = resolve_sender_identity(
            &s,
            &app.email,
            &draft.identity_email,
            gateway.domain.as_deref(),
        )
        .await
        .map(|(_, obj)| obj)
        .unwrap_or_else(|_| json!({ "email": app.email }));

        let mut email = json!({
            "mailboxIds": { (drafts.clone()): true },
            "keywords": { "$draft": true, "$seen": true },
            "from": [from_obj],
            "to": to_list.iter().map(|e| json!({ "email": e })).collect::<Vec<_>>(),
            "subject": draft.subject,
            "bodyStructure": { "type": "text/plain", "partId": "text" },
            "bodyValues": { "text": { "value": draft.text } }
        });
        if !cc_list.is_empty() {
            email["cc"] = json!(
                cc_list
                    .iter()
                    .map(|e| json!({ "email": e }))
                    .collect::<Vec<_>>()
            );
        }
        if !bcc_list.is_empty() {
            email["bcc"] = json!(
                bcc_list
                    .iter()
                    .map(|e| json!({ "email": e }))
                    .collect::<Vec<_>>()
            );
        }
        if !draft.reply.is_empty() {
            email["inReplyTo"] = json!([draft.reply]);
            email["references"] = json!([draft.reply]);
        }

        let mut attachment_parts =
            verified_existing_blobs(&s, &draft.draft_id, &draft.forward_of, &draft.keep_blobs)
                .await?;
        let uploaded_parts = upload_new_attachments(&app, &s, attachments).await?;
        attachment_parts.extend(uploaded_parts);
        if !attachment_parts.is_empty() {
            let mut parts = vec![json!({ "type": "text/plain", "partId": "text" })];
            parts.extend(attachment_parts);
            email["bodyStructure"] = json!({ "type": "multipart/mixed", "subParts": parts });
        }

        let set_args = json!({
            "accountId": s.account,
            "create": { "draft": email }
        });

        let out = s
            .call(json!([["Email/set", set_args, "set"]]), false)
            .await?;
        let id = method(&out, "set", "Email/set")?["created"]["draft"]["id"]
            .as_str()
            .context("draft creation rejected")?;
        let previous_draft_retained = !retire_previous_draft(&s, &draft.draft_id, &drafts).await;
        Ok(json!({ "id": id, "saved": true, "previousDraftRetained": previous_draft_retained }))
    }
    .await;
    result.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
struct DraftDeleteInput {
    id: String,
}

/// Called only after replacement creation/submission succeeds. A failed cleanup
/// preserves the old copy and is reported separately from the successful save.
async fn retire_previous_draft(s: &Session<'_>, id: &str, drafts: &str) -> bool {
    if id.is_empty() {
        return true;
    }
    let result: Result<()> = async {
        let check = s
            .call(
                json!([["Email/get", {
            "accountId": s.account, "ids": [id], "properties": ["id", "mailboxIds", "keywords"]
        }, "old"]]),
                false,
            )
            .await?;
        let got = method(&check, "old", "Email/get")?;
        let list = got["list"].as_array().context("missing old draft")?;
        if list.is_empty() {
            return Ok(());
        }
        ensure!(
            list.len() == 1
                && list[0]["keywords"]["$draft"] == true
                && list[0]["mailboxIds"][drafts] == true,
            "old message is no longer a draft"
        );
        let state = str_key(got, "state")?;
        let out = s
            .call(
                json!([["Email/set", {
            "accountId": s.account, "ifInState": state, "destroy": [id]
        }, "retire"]]),
                false,
            )
            .await?;
        ensure!(
            method(&out, "retire", "Email/set")?["destroyed"]
                .as_array()
                .is_some_and(|ids| ids.iter().any(|value| value.as_str() == Some(id))),
            "draft cleanup rejected"
        );
        Ok(())
    }
    .await;
    if result.is_err() {
        tenant::audit_event(
            "draft.cleanup",
            "retained",
            "previous draft retained after replacement",
        );
    }
    result.is_ok()
}

async fn delete_draft(
    Extension(app): Extension<Arc<App>>,
    Json(input): Json<DraftDeleteInput>,
) -> Result<Json<Value>, Failure> {
    if !safe_id(&input.id) {
        return Err(Failure(StatusCode::BAD_REQUEST, "Invalid draft ID."));
    }
    let mut bad_req: Option<Failure> = None;
    let result = async {
        let s = app.session().await?;
        let roles = s.roles().await?;
        let drafts_box = role_opt(&roles, "drafts");
        let check = s
            .call(
                json!([[
                    "Email/get",
                    {
                        "accountId": s.account,
                        "ids": [input.id.clone()],
                        "properties": ["id", "mailboxIds", "keywords"]
                    },
                    "chk"
                ]]),
                false,
            )
            .await?;
        let list = method(&check, "chk", "Email/get")?["list"]
            .as_array()
            .context("missing list")?;
        let Some(item) = list.first() else {
            bad_req = Some(Failure(StatusCode::NOT_FOUND, "Draft not found."));
            return Ok(Value::Null);
        };
        let is_draft = item["keywords"]["$draft"].as_bool() == Some(true)
            || drafts_box.is_some_and(|d| item["mailboxIds"][d].as_bool() == Some(true));
        if !is_draft {
            bad_req = Some(Failure(
                StatusCode::FORBIDDEN,
                "Only draft messages can be discarded here.",
            ));
            return Ok(Value::Null);
        }
        let out = s
            .call(
                json!([[
                    "Email/set",
                    { "accountId": s.account, "destroy": [input.id] },
                    "del"
                ]]),
                false,
            )
            .await?;
        let set = method(&out, "del", "Email/set")?;
        ensure!(
            set["notDestroyed"].as_object().is_none_or(|e| e.is_empty()),
            "draft discard rejected"
        );
        Ok(json!({ "deleted": true }))
    }
    .await;
    if let Some(err) = bad_req {
        return Err(err);
    }
    result.map(Json).map_err(Failure::backend)
}

async fn send(
    State(gateway): State<Arc<Gateway>>,
    Extension(app): Extension<Arc<App>>,
    Json(draft): Json<Draft>,
) -> Result<Json<Value>, Failure> {
    send_draft(gateway, app, draft, Vec::new()).await
}

async fn send_draft(
    gateway: Arc<Gateway>,
    app: Arc<App>,
    draft: Draft,
    attachments: Vec<Attachment>,
) -> Result<Json<Value>, Failure> {
    let to = recipients(&draft.to)?;
    let cc = optional_recipients(&draft.cc)?;
    let bcc = optional_recipients(&draft.bcc)?;
    if to.len() + cc.len() + bcc.len() > 50 {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Enter at most 50 combined To, Cc, and Bcc recipients.",
        ));
    }
    if (!draft.draft_id.is_empty() && !safe_id(&draft.draft_id))
        || (!draft.forward_of.is_empty() && !safe_id(&draft.forward_of))
        || (!draft.identity_email.is_empty() && !address(draft.identity_email.trim()))
        || !valid_reply_id(&draft.reply)
        || draft.subject.trim().is_empty()
        || draft.subject.len() > 200
        || draft.subject.chars().any(char::is_control)
        || draft.text.trim().is_empty()
        || draft.text.len() > 24_000
        || draft.keep_blobs.len() > app.attachments.count
    {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Enter a valid address, subject, and plain-text message.",
        ));
    }
    if !to
        .iter()
        .chain(cc.iter())
        .chain(bcc.iter())
        .all(|recipient| recipient_permitted(&app.allowed, recipient))
    {
        tenant::audit_event(
            "mail.submit",
            "blocked",
            "recipient outside MAIL_ALLOWED_TO",
        );
        return Err(Failure(
            StatusCode::FORBIDDEN,
            "This recipient is not permitted by your organization’s sending policy.",
        ));
    }
    if attachments.len() + draft.keep_blobs.len() > app.attachments.count
        || attachments
            .iter()
            .any(|a| a.bytes.len() > app.attachments.each_bytes)
        || attachments.iter().map(|a| a.bytes.len()).sum::<usize>() > app.attachments.total_bytes
    {
        return Err(Failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Attachment limit exceeded. Remove files or use smaller attachments.",
        ));
    }
    let result = async {
        let s = app.session().await?;
        let mut roles = s.roles().await?;
        let drafts = ensure_standard_role(&s, &mut roles, "drafts").await?;
        let sent = ensure_standard_role(&s, &mut roles, "sent").await?;
        let (identity_id, from_obj) = resolve_sender_identity(
            &s,
            &app.email,
            &draft.identity_email,
            gateway.domain.as_deref(),
        )
        .await?;

        let mut email = json!({
            "mailboxIds": { (drafts.clone()): true },
            "keywords": { "$draft": true, "$seen": true },
            "from": [from_obj],
            "to": to.iter().map(|email| json!({ "email": email })).collect::<Vec<_>>(),
            "subject": draft.subject,
            "bodyStructure": { "type": "text/plain", "partId": "text" },
            "bodyValues": { "text": { "value": draft.text } }
        });
        if !cc.is_empty() {
            email["cc"] = json!(
                cc.iter()
                    .map(|email| json!({ "email": email }))
                    .collect::<Vec<_>>()
            );
        }
        if !bcc.is_empty() {
            email["bcc"] = json!(
                bcc.iter()
                    .map(|email| json!({ "email": email }))
                    .collect::<Vec<_>>()
            );
        }
        if !draft.reply.is_empty() {
            email["inReplyTo"] = json!([draft.reply]);
            email["references"] = json!([draft.reply]);
        }

        let mut attachment_parts =
            verified_existing_blobs(&s, &draft.draft_id, &draft.forward_of, &draft.keep_blobs)
                .await?;
        let uploaded_parts = upload_new_attachments(&app, &s, attachments).await?;
        attachment_parts.extend(uploaded_parts);
        if !attachment_parts.is_empty() {
            let mut parts = vec![json!({ "type": "text/plain", "partId": "text" })];
            parts.extend(attachment_parts);
            email["bodyStructure"] = json!({ "type": "multipart/mixed", "subParts": parts });
        }

        let on_success_patch = json!({
            "mailboxIds": { (sent): true },
            "keywords/$draft": null
        });

        let email_set = json!({
            "accountId": s.account,
            "create": { "draft": email }
        });

        let out = s
            .call(
                json!([
                    ["Email/set", email_set, "d"],
                    [
                        "EmailSubmission/set",
                        {
                            "accountId": s.account,
                            "create": {
                                "submit": {
                                    "identityId": identity_id,
                                    "emailId": "#draft"
                                }
                            },
                            "onSuccessUpdateEmail": {
                                "#submit": on_success_patch
                            }
                        },
                        "q"
                    ]
                ]),
                true,
            )
            .await?;
        let email_id = method(&out, "d", "Email/set")?["created"]["draft"]["id"]
            .as_str()
            .context("message creation rejected")?;
        let submission = method(&out, "q", "EmailSubmission/set")?;
        let submission_id = submission["created"]["submit"]["id"]
            .as_str()
            .context("submission rejected")?;
        let previous_draft_retained = !retire_previous_draft(&s, &draft.draft_id, &drafts).await;
        tenant::audit_event("mail.submit", "queued", "JMAP EmailSubmission accepted");
        Ok(json!({
            "queued": true,
            "emailId": email_id,
            "submissionId": submission_id,
            "previousDraftRetained": previous_draft_retained
        }))
    }
    .await;
    result.map(Json).map_err(Failure::backend)
}

async fn parse_compose_multipart(
    mut multipart: Multipart,
    allow_empty_fields: bool,
) -> Result<(Draft, Vec<Attachment>), Failure> {
    let mut draft_id = None;
    let mut identity_email = None;
    let mut to = None;
    let mut cc = None;
    let mut bcc = None;
    let mut subject = None;
    let mut text = None;
    let mut reply = None;
    let mut forward_of = None;
    let mut keep_blobs_raw = None;
    let mut attachments = Vec::new();

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| Failure(StatusCode::BAD_REQUEST, "Could not read the message form."))?
    {
        let name = field.name().unwrap_or_default().to_owned();
        match name.as_str() {
            "draft_id" | "identity_email" | "to" | "cc" | "bcc" | "subject" | "text" | "reply"
            | "forward_of" | "keep_blobs" => {
                let value = field.text().await.map_err(|_| {
                    Failure(StatusCode::BAD_REQUEST, "Could not read the message form.")
                })?;
                let slot = match name.as_str() {
                    "draft_id" => &mut draft_id,
                    "identity_email" => &mut identity_email,
                    "to" => &mut to,
                    "cc" => &mut cc,
                    "bcc" => &mut bcc,
                    "subject" => &mut subject,
                    "text" => &mut text,
                    "reply" => &mut reply,
                    "forward_of" => &mut forward_of,
                    _ => &mut keep_blobs_raw,
                };
                if slot.replace(value).is_some() {
                    return Err(Failure(
                        StatusCode::BAD_REQUEST,
                        "Message form contains duplicate fields.",
                    ));
                }
            }
            "attachments" => {
                let Some(raw_file_name) = field.file_name() else {
                    continue;
                };
                if raw_file_name.is_empty() {
                    continue;
                }
                let name = file_name(Some(raw_file_name)).ok_or(Failure(
                    StatusCode::BAD_REQUEST,
                    "Each attachment needs a safe file name.",
                ))?;
                let media_type = media_type(field.content_type());
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|_| Failure(StatusCode::BAD_REQUEST, "Could not read an attachment."))?
                    .to_vec();
                attachments.push(Attachment {
                    name,
                    media_type,
                    bytes,
                });
            }
            _ => {
                return Err(Failure(
                    StatusCode::BAD_REQUEST,
                    "Message form contains an unsupported field.",
                ));
            }
        }
    }

    let keep_blobs: Vec<ExistingBlobRef> = match keep_blobs_raw.as_deref() {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(s).map_err(|_| {
            Failure(
                StatusCode::BAD_REQUEST,
                "Invalid existing attachment metadata.",
            )
        })?,
        _ => Vec::new(),
    };

    let draft = if allow_empty_fields {
        Draft {
            draft_id: draft_id.unwrap_or_default(),
            identity_email: identity_email.unwrap_or_default(),
            to: to.unwrap_or_default(),
            cc: cc.unwrap_or_default(),
            bcc: bcc.unwrap_or_default(),
            subject: subject.unwrap_or_default(),
            text: text.unwrap_or_default(),
            reply: reply.unwrap_or_default(),
            forward_of: forward_of.unwrap_or_default(),
            keep_blobs,
        }
    } else {
        Draft {
            draft_id: draft_id.unwrap_or_default(),
            identity_email: identity_email.unwrap_or_default(),
            to: to.ok_or(Failure(
                StatusCode::BAD_REQUEST,
                "Enter a recipient address.",
            ))?,
            cc: cc.unwrap_or_default(),
            bcc: bcc.unwrap_or_default(),
            subject: subject.ok_or(Failure(StatusCode::BAD_REQUEST, "Enter a subject."))?,
            text: text.ok_or(Failure(StatusCode::BAD_REQUEST, "Enter a message."))?,
            reply: reply.unwrap_or_default(),
            forward_of: forward_of.unwrap_or_default(),
            keep_blobs,
        }
    };

    Ok((draft, attachments))
}

async fn send_attachments(
    State(gateway): State<Arc<Gateway>>,
    Extension(app): Extension<Arc<App>>,
    multipart: Multipart,
) -> Result<Json<Value>, Failure> {
    let (draft, attachments) = parse_compose_multipart(multipart, false).await?;
    send_draft(gateway, app, draft, attachments).await
}

fn load_env_file(path: &std::path::Path) -> Result<()> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("could not read config file {}", path.display()))?;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim().trim_matches('"').trim_matches('\'');
        if !key.is_empty() && env::var_os(key).is_none() {
            // Safe here: called synchronously at startup before spawning any worker threads.
            unsafe {
                env::set_var(key, val);
            }
        }
    }
    Ok(())
}

fn prompt_line(label: &str, default: &str) -> Result<String> {
    use std::io::Write;
    if default.is_empty() {
        print!("{label}: ");
    } else {
        print!("{label} [{default}]: ");
    }
    std::io::stdout().flush()?;
    let mut buf = String::new();
    std::io::stdin().read_line(&mut buf)?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        Ok(default.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

fn ensure_desktop_config(args: &[String]) -> Result<bool> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Sovereign Mail Gateway\n\n\
             Usage:\n\
               sovereign-mail [options]\n\n\
             Options:\n\
               --desktop, --open      Start and open the dashboard in your default browser\n\
               --env-file <path>      Load configuration from a .env file (auto-loads ./sovereign-mail.env if present)\n\
               --healthcheck          Verify local /healthz returns 204 and exit\n\
               -h, --help             Show this help message"
        );
        std::process::exit(0);
    }

    let mut env_file_path: Option<std::path::PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--env-file" {
            let next = args.get(i + 1).context("--env-file requires a file path")?;
            env_file_path = Some(std::path::PathBuf::from(next));
            i += 2;
        } else {
            i += 1;
        }
    }

    if let Some(path) = env_file_path {
        load_env_file(&path)?;
    } else if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let beside_exe = dir.join("sovereign-mail.env");
        if beside_exe.is_file() {
            load_env_file(&beside_exe)?;
        }
    }
    let cwd_env = std::path::Path::new("sovereign-mail.env");
    if cwd_env.is_file() {
        load_env_file(cwd_env)?;
    }

    let desktop_mode = args.iter().any(|a| a == "--desktop" || a == "--open");
    if desktop_mode
        && (env::var_os("MAIL_JMAP").is_none() || env::var_os("MAIL_ALLOWED_TO").is_none())
    {
        println!("=== Sovereign Mail First-Time Desktop Setup ===");
        let domain = prompt_line("Organization mail domain (e.g. acme.org)", "")?;
        ensure!(!domain.is_empty(), "organization domain is required");
        let default_jmap = format!("https://mx.{domain}/jmap/session");
        let jmap = prompt_line("Mail server JMAP URL", &default_jmap)?;
        let org_name = prompt_line("Organization display name", "Sovereign Mail")?;
        let default_allowed = format!("*@{domain}");
        let allowed = prompt_line(
            "Allowed recipients (*@domain or addresses)",
            &default_allowed,
        )?;
        let port = prompt_line("Local web port", "8081")?;

        let save = prompt_line(
            "Save settings to sovereign-mail.env for next launch? (y/n)",
            "y",
        )?;
        if save.eq_ignore_ascii_case("y") || save.eq_ignore_ascii_case("yes") {
            let body = format!(
                "MAIL_WEB_PORT={port}\n\
                 MAIL_ORG_NAME={org_name}\n\
                 MAIL_ORG_DOMAIN={domain}\n\
                 MAIL_JMAP={jmap}\n\
                 MAIL_ALLOWED_TO={allowed}\n"
            );
            let _ = std::fs::write("sovereign-mail.env", body);
            println!("Saved sovereign-mail.env");
        }
        unsafe {
            env::set_var("MAIL_WEB_PORT", &port);
            env::set_var("MAIL_ORG_NAME", &org_name);
            env::set_var("MAIL_ORG_DOMAIN", &domain);
            env::set_var("MAIL_JMAP", &jmap);
            env::set_var("MAIL_ALLOWED_TO", &allowed);
        }
    }
    Ok(desktop_mode)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--healthcheck") {
        let port: u16 = env::var("MAIL_WEB_PORT")
            .unwrap_or_else(|_| "8081".into())
            .parse()?;
        let url = format!("http://127.0.0.1:{port}/healthz");
        let status = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()?
            .get(url)
            .send()
            .await?
            .status();
        ensure!(
            status == StatusCode::NO_CONTENT,
            "healthcheck returned {status}"
        );
        return Ok(());
    }

    let desktop_mode = ensure_desktop_config(&args)?;

    let port: u16 = env::var("MAIL_WEB_PORT")
        .unwrap_or_else(|_| "8081".into())
        .parse()?;
    ensure!(port != 0, "use a fixed nonzero web port");
    let host = format!("127.0.0.1:{port}");
    let allowed: Vec<String> = env::var("MAIL_ALLOWED_TO")
        .context("set MAIL_ALLOWED_TO")?
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    ensure!(
        (!allowed.is_empty() && allowed.iter().all(|a| valid_allowed_rule(a)))
            || (allowed == ["*"] && env::var_os("MAIL_PUBLIC_ORIGIN").is_some()),
        "invalid MAIL_ALLOWED_TO list"
    );
    let attachment_limits = AttachmentLimits {
        count: env::var("MAIL_MAX_ATTACHMENTS")
            .unwrap_or_else(|_| "10".into())
            .parse()?,
        each_bytes: env::var("MAIL_MAX_ATTACHMENT_BYTES")
            .unwrap_or_else(|_| "10485760".into())
            .parse()?,
        total_bytes: env::var("MAIL_MAX_TOTAL_ATTACHMENT_BYTES")
            .unwrap_or_else(|_| "26214400".into())
            .parse()?,
    };
    ensure!(
        attachment_limits.count > 0
            && attachment_limits.each_bytes > 0
            && attachment_limits.total_bytes >= attachment_limits.each_bytes,
        "invalid attachment limits"
    );
    let mut jmap = Url::parse(&env::var("MAIL_JMAP").context("set MAIL_JMAP")?)?;
    ensure!(
        jmap.username().is_empty()
            && jmap.password().is_none()
            && (jmap.scheme() == "https" || (jmap.scheme() == "http" && loopback(&jmap))),
        "JMAP requires HTTPS except for the local test on 127.0.0.1"
    );
    if jmap.path() == "/.well-known/jmap" {
        jmap.set_path("/jmap/session");
    }
    let mut http = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8));
    if let Some(path) = env::var_os("MAIL_PRIVATE_CA_FILE") {
        let pem = std::fs::read(path).context("read explicit organization CA certificate")?;
        let root =
            reqwest::Certificate::from_pem(&pem).context("parse organization CA certificate")?;
        http = http.add_root_certificate(root);
    }
    let http = http.build()?;
    let gateway = Arc::new(Gateway::from_env(
        http,
        jmap,
        host.clone(),
        allowed,
        attachment_limits,
    )?);
    let weak = Arc::downgrade(&gateway);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            let Some(g) = weak.upgrade() else {
                break;
            };
            g.prune();
        }
    });
    let assets = |kind, data| ([(axum::http::header::CONTENT_TYPE, kind)], data);
    let router = Router::new()
        .route("/", get(index))
        .route(
            "/app.css",
            get(async move || assets("text/css; charset=utf-8", include_str!("../web/app.css"))),
        )
        .route(
            "/app.js",
            get(async move || {
                assets(
                    "text/javascript; charset=utf-8",
                    include_str!("../web/app.js"),
                )
            }),
        )
        .route(
            "/assets/sovereign-mail-logo.png",
            get(async move || {
                (
                    [(axum::http::header::CONTENT_TYPE, "image/png")],
                    include_bytes!("../web/assets/sovereign-mail-logo.png").as_slice(),
                )
            }),
        )
        .route(
            "/assets/sovereign-mail-favicon.png",
            get(async move || {
                (
                    [(axum::http::header::CONTENT_TYPE, "image/png")],
                    include_bytes!("../web/assets/sovereign-mail-favicon.png").as_slice(),
                )
            }),
        )
        .route("/api/session", get(tenant::session_status))
        .route("/api/mail", get(inbox))
        .route("/api/mail/details", get(mail_details))
        .route("/api/mail/action", post(mail_action))
        .route(
            "/api/attachments/{email_id}/{blob_id}",
            get(download_attachment),
        )
        .route("/api/folders", post(create_folder))
        .route("/api/folders/update", post(update_folder))
        .route("/api/folders/delete", post(delete_folder))
        .route("/api/drafts", post(save_draft))
        .route("/api/drafts/attachments", post(save_draft_attachments))
        .route("/api/drafts/delete", post(delete_draft))
        .route("/api/send", post(send))
        .route("/api/send/attachments", post(send_attachments))
        .route("/api/directory", get(diagnostics::directory))
        .route("/api/submissions", get(diagnostics::submissions))
        .route(
            "/api/admin/diagnostics",
            get(diagnostics::admin_diagnostics),
        )
        .route(
            "/api/admin/accounts",
            get(admin::list_accounts).post(admin::create_account),
        )
        .route("/api/admin/accounts/update", post(admin::update_account))
        .route("/api/admin/accounts/delete", post(admin::delete_account))
        .route("/api/admin/queue/action", post(admin::queue_action))
        .route(
            "/api/admin/policy/directory",
            post(admin::set_directory_policy),
        )
        .route("/api/login", post(tenant::login))
        .route("/api/logout", post(tenant::logout))
        .route("/api/oauth/start", post(oauth::start))
        .route("/oauth/callback", get(oauth::callback))
        .route("/healthz", get(liveness))
        .route("/readyz", get(readiness))
        .layer(DefaultBodyLimit::max(
            attachment_limits.total_bytes.saturating_add(1_048_576),
        ))
        .layer(middleware::from_fn_with_state(gateway.clone(), boundary))
        .with_state(gateway);
    let listen = tokio::net::TcpListener::bind(&host).await?;
    let dashboard_url = format!("http://{host}");
    tenant::audit_event("gateway.startup", "ok", &format!("listening on {host}"));
    println!("Mail dashboard: {dashboard_url}");
    if desktop_mode {
        open_in_browser(&dashboard_url);
    }
    axum::serve(listen, router).await?;
    Ok(())
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_validation() {
        for a in ["a+b@alpha.test", "info@example.org"] {
            assert!(address(a));
        }
        for a in [
            "",
            "a@localhost",
            "a@x..com",
            "a @x.com",
            "a@x.org\nBcc:x@z.org",
            "x@y@z.org",
        ] {
            assert!(!address(a), "{a}");
        }
    }

    #[test]
    fn mail_filter_building() {
        let simple = build_mail_filter("mbx1", "", "all").unwrap();
        assert_eq!(simple, json!({ "inMailbox": "mbx1" }));

        let compound = build_mail_filter("mbx1", "invoice", "unread").unwrap();
        assert_eq!(compound["operator"], "AND");
        assert_eq!(compound["conditions"].as_array().unwrap().len(), 3);

        assert!(build_mail_filter("mbx1", "", "unsupported").is_err());
    }

    #[test]
    fn mailbox_sorting_places_standard_roles_first() {
        let raw = json!({
            "methodResponses": [[
                "Mailbox/get",
                {
                    "list": [
                        { "id": "custom1", "name": "Projects", "role": null, "sortOrder": 10, "unreadEmails": 1, "totalEmails": 3 },
                        { "id": "trash1", "name": "Trash", "role": "trash", "sortOrder": 50, "unreadEmails": 0, "totalEmails": 2 },
                        { "id": "inbox1", "name": "Inbox", "role": "inbox", "sortOrder": 1, "unreadEmails": 4, "totalEmails": 10 },
                        { "id": "drafts1", "name": "Drafts", "role": "drafts", "sortOrder": 5, "unreadEmails": 0, "totalEmails": 1 }
                    ]
                },
                "m"
            ]]
        });
        let summary = mailbox_summary(&raw).unwrap();
        let ids: Vec<&str> = summary.iter().filter_map(|v| v["id"].as_str()).collect();
        assert_eq!(ids, vec!["inbox1", "drafts1", "trash1", "custom1"]);
    }

    #[test]
    fn folder_name_and_recipient_validation() {
        assert!(valid_folder_name("Finance / Q4"));
        assert!(!valid_folder_name(""));
        assert!(!valid_folder_name("bad\nfolder"));
        assert_eq!(
            recipients("alice@alpha.test, bob@beta.test").unwrap(),
            vec!["alice@alpha.test", "bob@beta.test"]
        );
        assert!(recipients("").is_err());
        assert!(optional_recipients("").unwrap().is_empty());
    }

    #[test]
    fn html_only_email_is_converted_and_stripped() {
        let raw = json!({
            "id": "em-html",
            "textBody": [],
            "htmlBody": [{ "partId": "h1", "type": "text/html" }],
            "bodyValues": {
                "h1": { "value": "<div><p>Hello <b>World</b></p><script>evil()</script></div>" }
            }
        });
        let clean = sanitize_email_item(raw);
        assert_eq!(clean["htmlConverted"], json!(true));
        assert!(clean.get("htmlBody").is_none());
        assert!(clean["bodyValues"].get("h1").is_none());
        let text = clean["bodyValues"]["_sanitized_html"]["value"]
            .as_str()
            .unwrap();
        assert!(text.contains("Hello World"));
        assert!(!text.contains("evil()"));
    }

    #[test]
    fn allowed_recipient_domain_rules() {
        assert!(valid_allowed_rule("*@acme.org"));
        assert!(valid_allowed_rule("alice@partner.org"));
        assert!(!valid_allowed_rule("*@localhost"));
        assert!(!valid_allowed_rule("*@"));

        let rules = vec!["*@acme.org".to_owned(), "vip@partner.net".to_owned()];
        assert!(recipient_permitted(&rules, "bob@ACME.org"));
        assert!(recipient_permitted(&rules, "vip@partner.net"));
        assert!(!recipient_permitted(&rules, "other@partner.net"));
        assert!(!recipient_permitted(&rules, "evil@evil.acme.org"));

        let open = vec!["*".to_owned()];
        assert!(recipient_permitted(&open, "anyone@anywhere.org"));
    }
}
