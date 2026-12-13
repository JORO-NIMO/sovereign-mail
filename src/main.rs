use anyhow::{Context, Result, anyhow, ensure};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Multipart, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{env, sync::Arc, time::Duration};
use uuid::Uuid;
mod oauth;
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
    username: Option<String>,
    upload: Url,
}

struct Failure(StatusCode, &'static str);
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}
impl Failure {
    fn backend(err: anyhow::Error) -> Self {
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
        let upload = Url::parse(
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
        Ok(Session {
            app: self,
            api,
            account,
            username: session["username"].as_str().map(str::to_owned),
            upload,
        })
    }
}

fn str_key<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().ok_or_else(|| anyhow!("missing {key}"))
}

impl Session<'_> {
    async fn call(&self, calls: Value, submission: bool) -> Result<Value> {
        let using = if submission {
            vec![CORE, MAIL, SUB]
        } else {
            vec![CORE, MAIL]
        };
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

    async fn roles(&self) -> Result<Value> {
        self.call(
            json!([["Mailbox/get",{"accountId": self.account, "properties":["id","role"]},"m"]]),
            false,
        )
        .await
    }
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

async fn boundary(State(gateway): State<Arc<Gateway>>, mut req: Request, next: Next) -> Response {
    let h = req.headers();
    let matches = |key| h.get(key).and_then(|v| v.to_str().ok());
    if matches("host") != Some(&gateway.host)
        || (req.method() == "POST"
            && (matches("origin") != Some(&gateway.origin)
                || matches("x-mail-csrf") != Some(&gateway.token)))
    {
        return Failure(
            StatusCode::FORBIDDEN,
            "Use the local dashboard. Refresh and retry if needed.",
        )
        .into_response();
    }
    let mut res = if matches!(
        req.uri().path(),
        "/api/mail" | "/api/send" | "/api/send/attachments"
    ) {
        if let Some(app) = gateway.app(req.headers()) {
            req.extensions_mut().insert(app);
            next.run(req).await
        } else {
            Failure(StatusCode::UNAUTHORIZED, "Sign in to your organization.").into_response()
        }
    } else {
        next.run(req).await
    };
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

async fn index(State(g): State<Arc<Gateway>>) -> Html<String> {
    Html(
        include_str!("../web/index.html")
            .replace("MAIL_CSRF_PLACEHOLDER", &g.token)
            .replace("MAIL_INTERACTIVE_PLACEHOLDER", g.signin_mode()),
    )
}

async fn inbox(Extension(app): Extension<Arc<App>>) -> Result<Json<Value>, Failure> {
    let res = async {
        let s = app.session().await?;
        let roles = s.roles().await?;
        let inbox = role(&roles, "inbox")?;
        let junk = role(&roles, "junk")?;
        let sent = role(&roles, "sent")?;
        let query = |id, cid| json!(["Email/query", {"accountId":s.account,"filter":{"inMailbox":id},
                    "sort":[{"property":"receivedAt","isAscending":false}],"limit":25}, cid]);
        let get_mail = |qid, cid| json!(["Email/get",{"accountId":s.account,
            "#ids":{"resultOf":qid,"name":"Email/query","path":"/ids"},
            "properties":["id","from","to","subject","receivedAt","preview","messageId","inReplyTo","textBody","bodyValues","keywords"],
            "fetchTextBodyValues":true,"maxBodyValueBytes":32768},cid]);
        let out = s.call(json!([
            query(inbox,"iq"), get_mail("iq","ig"),
            query(junk,"jq"), get_mail("jq","jg"),
            query(sent,"sq"), get_mail("sq","sg")
        ]),false).await?;
        Ok(json!({"email":app.email,"inbox":method(&out,"ig","Email/get")?["list"],
                  "junk":method(&out,"jg","Email/get")?["list"],
                  "sent":method(&out,"sg","Email/get")?["list"]}))
    }.await;
    res.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
struct Draft {
    to: String,
    subject: String,
    text: String,
    #[serde(default)]
    reply: String,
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
    valid
        .then(|| value.to_ascii_lowercase())
        .unwrap_or_else(|| "application/octet-stream".to_owned())
}

fn file_name(value: Option<&str>) -> Option<String> {
    let name = value?.rsplit(['/', '\\']).next()?.trim();
    (!name.is_empty() && name.len() <= 255 && !name.chars().any(char::is_control))
        .then(|| name.to_owned())
}

fn address(x: &str) -> bool {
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

async fn send(
    Extension(app): Extension<Arc<App>>,
    Json(draft): Json<Draft>,
) -> Result<Json<Value>, Failure> {
    send_draft(app, draft, Vec::new()).await
}

async fn send_draft(
    app: Arc<App>,
    draft: Draft,
    attachments: Vec<Attachment>,
) -> Result<Json<Value>, Failure> {
    let to = draft.to.trim();
    let valid_reply = draft.reply.is_empty()
        || (draft.reply.len() <= 250
            && draft.reply.contains('@')
            && draft
                .reply
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'<' && b != b'>'));
    if !address(to)
        || !valid_reply
        || draft.subject.trim().is_empty()
        || draft.subject.len() > 200
        || draft.subject.chars().any(char::is_control)
        || draft.text.trim().is_empty()
        || draft.text.len() > 24_000
    {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Enter a valid address, subject, and plain-text message.",
        ));
    }
    if !app
        .allowed
        .iter()
        .any(|a| a == "*" || a.eq_ignore_ascii_case(to))
    {
        return Err(Failure(
            StatusCode::FORBIDDEN,
            "This recipient is not permitted by your organization’s sending policy.",
        ));
    }
    if attachments.len() > app.attachments.count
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
        let roles = s.roles().await?;
        let (drafts, sent) = (role(&roles, "drafts")?, role(&roles, "sent")?);
        let id_result = s.call(json!([["Identity/get",{"accountId":s.account},"i"]]),true).await?;
        let ids = method(&id_result,"i","Identity/get")?["list"].as_array().context("missing identities")?;
        let identity = ids.iter().find(|i| i["email"].as_str().is_some_and(|x| x.eq_ignore_ascii_case(&app.email)))
            .context("sender identity does not match configured address")?;
        let mut email = json!({
            "mailboxIds":{(drafts):true},"keywords":{"$draft":true},
            "from":[{"email":app.email}],"to":[{"email":to}],"subject":draft.subject,
            "bodyStructure":{"type":"text/plain","partId":"text"},
            "bodyValues":{"text":{"value":draft.text}}
        });
        if !draft.reply.is_empty() {
            email["inReplyTo"] = json!([draft.reply]);
            email["references"] = json!([draft.reply]);
        }
        if !attachments.is_empty() {
            let mut parts = vec![json!({"type":"text/plain","partId":"text"})];
            for attachment in attachments {
                let upload: Value = app.credential.apply(
                    app.http.post(s.upload.clone())
                        .header(header::CONTENT_TYPE, &attachment.media_type)
                        .body(attachment.bytes),
                    &app.email,
                ).send().await?.error_for_status()?.json().await?;
                let blob_id = upload["blobId"].as_str().context("attachment upload returned no blob id")?;
                parts.push(json!({"type":attachment.media_type,"name":attachment.name,
                    "disposition":"attachment","blobId":blob_id}));
            }
            email["bodyStructure"] = json!({"type":"multipart/mixed","subParts":parts});
        }
        let out = s.call(json!([
            ["Email/set",{"accountId":s.account,"create":{"draft":email}},"d"],
            ["EmailSubmission/set",{"accountId":s.account,
                "create":{"submit":{"identityId":str_key(identity,"id")?,"emailId":"#draft"}},
                "onSuccessUpdateEmail":{"#submit":{"mailboxIds":{(sent):true},"keywords/$draft":null}}},"q"]
        ]),true).await?;
        ensure!(method(&out,"d","Email/set")?["created"]["draft"]["id"].is_string(), "message creation rejected");
        let submission = method(&out,"q","EmailSubmission/set")?;
        ensure!(submission["created"]["submit"]["id"].is_string(), "submission rejected");
        Ok(json!({"queued":true}))
    }.await;
    result.map(Json).map_err(Failure::backend)
}

async fn send_attachments(
    Extension(app): Extension<Arc<App>>,
    mut multipart: Multipart,
) -> Result<Json<Value>, Failure> {
    let mut to = None;
    let mut subject = None;
    let mut text = None;
    let mut reply = None;
    let mut attachments = Vec::new();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| Failure(StatusCode::BAD_REQUEST, "Could not read the message form."))?
    {
        let name = field.name().unwrap_or_default().to_owned();
        match name.as_str() {
            "to" | "subject" | "text" | "reply" => {
                let value = field.text().await.map_err(|_| {
                    Failure(StatusCode::BAD_REQUEST, "Could not read the message form.")
                })?;
                let slot = match name.as_str() {
                    "to" => &mut to,
                    "subject" => &mut subject,
                    "text" => &mut text,
                    _ => &mut reply,
                };
                if slot.replace(value).is_some() {
                    return Err(Failure(
                        StatusCode::BAD_REQUEST,
                        "Message form contains duplicate fields.",
                    ));
                }
            }
            "attachments" => {
                let name = file_name(field.file_name()).ok_or(Failure(
                    StatusCode::BAD_REQUEST,
                    "Each attachment needs a safe file name.",
                ))?;
                let media_type = media_type(field.content_type().map(|value| value.as_ref()));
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
    send_draft(
        app,
        Draft {
            to: to.ok_or(Failure(
                StatusCode::BAD_REQUEST,
                "Enter a recipient address.",
            ))?,
            subject: subject.ok_or(Failure(StatusCode::BAD_REQUEST, "Enter a subject."))?,
            text: text.ok_or(Failure(StatusCode::BAD_REQUEST, "Enter a message."))?,
            reply: reply.unwrap_or_default(),
        },
        attachments,
    )
    .await
}

#[tokio::main]
async fn main() -> Result<()> {
    let port: u16 = env::var("MAIL_WEB_PORT")
        .unwrap_or_else(|_| "8081".into())
        .parse()?;
    ensure!(port != 0, "use a fixed nonzero web port");
    let host = format!("127.0.0.1:{port}");
    let allowed: Vec<String> = env::var("MAIL_ALLOWED_TO")
        .context("set MAIL_ALLOWED_TO")?
        .split(',')
        .map(str::trim)
        .map(str::to_owned)
        .collect();
    ensure!(
        !allowed.is_empty() && allowed.iter().all(|a| address(a))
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
        .route("/api/mail", get(inbox))
        .route("/api/send", post(send))
        .route("/api/send/attachments", post(send_attachments))
        .route("/api/login", post(tenant::login))
        .route("/api/logout", post(tenant::logout))
        .route("/api/oauth/start", post(oauth::start))
        .route("/oauth/callback", get(oauth::callback))
        .layer(DefaultBodyLimit::max(
            attachment_limits.total_bytes.saturating_add(1_048_576),
        ))
        .layer(middleware::from_fn_with_state(gateway.clone(), boundary))
        .with_state(gateway);
    let listen = tokio::net::TcpListener::bind(&host).await?;
    println!("Mail dashboard: http://{host}");
    axum::serve(listen, router).await?;
    Ok(())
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
}
