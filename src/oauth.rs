use super::*;
use axum::{
    extract::Query,
    http::{HeaderMap, header},
    response::Redirect,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::digest::{SHA256, digest};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

pub const MAIL_SCOPE: &str = "urn:ietf:params:oauth:scope:mail";
const ALLOWED_EXTRA_SCOPES: &[&str] = &[
    "urn:ietf:params:oauth:scope:contacts",
    "urn:stalwart:oauth:scope:settings",
    "urn:stalwart:oauth:scope:security",
    "urn:stalwart:oauth:scope:full",
    "openid",
];
const STATE_COOKIE: &str = "__Host-sovereign-oauth";
const HANDSHAKE_SECS: u64 = 300;
const MAX_PENDING: usize = 96;

pub struct Flow {
    authorization: Url,
    token: Url,
    issuer: Url,
    callback: Url,
    client_id: String,
    scopes: String,
    secret: Option<Zeroizing<String>>,
    pending: Mutex<HashMap<String, Pending>>,
}

struct Pending {
    expires: Instant,
    verifier: Zeroizing<String>,
}

fn https_url(value: &str) -> Result<Url> {
    let url = Url::parse(value)?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "expected a clean https URL"
    );
    Ok(url)
}

pub(crate) fn public_origin(raw: &str) -> Result<(String, String)> {
    let url = https_url(raw)?;
    ensure!(
        url.path() == "/",
        "MAIL_PUBLIC_ORIGIN must not contain a path"
    );
    let origin = url.origin().ascii_serialization();
    let host = origin
        .strip_prefix("https://")
        .context("invalid public origin")?
        .to_owned();
    Ok((origin, host))
}

pub(crate) fn parse_oauth_scopes(raw: Option<&str>) -> Result<String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(MAIL_SCOPE.to_owned());
    };
    let mut list = Vec::new();
    for token in raw.split(|c: char| c.is_ascii_whitespace() || c == ',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        ensure!(
            token == MAIL_SCOPE || ALLOWED_EXTRA_SCOPES.contains(&token),
            "unsupported OAuth scope in MAIL_OAUTH_SCOPES: {token}"
        );
        if !list.contains(&token) {
            list.push(token);
        }
    }
    if !list.contains(&MAIL_SCOPE) {
        list.insert(0, MAIL_SCOPE);
    }
    Ok(list.join(" "))
}

impl Flow {
    pub fn from_env(origin: &str, jmap: &Url) -> Result<Self> {
        let issuer = https_url(&env::var("MAIL_OAUTH_ISSUER").context("set MAIL_OAUTH_ISSUER")?)?;
        ensure!(
            issuer.path() == "/" && issuer.origin() == jmap.origin(),
            "issuer must be the same HTTPS origin as JMAP"
        );
        let client_id = env::var("MAIL_OAUTH_CLIENT_ID").context("set MAIL_OAUTH_CLIENT_ID")?;
        ensure!(
            !client_id.trim().is_empty() && client_id.len() <= 4096,
            "invalid OAuth client ID"
        );
        let scopes = parse_oauth_scopes(env::var("MAIL_OAUTH_SCOPES").ok().as_deref())?;
        let secret = if let Some(file) = env::var_os("MAIL_OAUTH_SECRET_FILE") {
            let value = std::fs::read_to_string(file)?
                .trim_end_matches(['\n', '\r'])
                .to_owned();
            ensure!(
                !value.is_empty() && value.len() <= 4096,
                "invalid OAuth client secret"
            );
            Some(Zeroizing::new(value))
        } else {
            None
        };
        Ok(Self {
            authorization: issuer.join("/login")?,
            token: issuer.join("/auth/token")?,
            callback: https_url(origin)?.join("/oauth/callback")?,
            issuer,
            client_id,
            scopes,
            secret,
            pending: Mutex::new(HashMap::new()),
        })
    }

    pub fn requested_scopes(&self) -> &str {
        &self.scopes
    }

    pub fn prune(&self) {
        self.pending
            .lock()
            .expect("oauth lock")
            .retain(|_, entry| entry.expires > Instant::now());
    }

    fn take(&self, state: &str) -> Option<Pending> {
        self.pending
            .lock()
            .expect("oauth lock")
            .remove(state)
            .filter(|v| v.expires > Instant::now())
    }
}

fn handshake_cookie(value: &str, ttl: u64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{STATE_COOKIE}={value}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={ttl}"
    ))
    .expect("generated cookie")
}

fn single_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter_map(|(key, value)| (key == name).then_some(value));
    let val = values.next()?;
    values.next().is_none().then(|| val.to_owned())
}

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref())
}

pub async fn start(State(g): State<Arc<Gateway>>) -> Result<Response, Failure> {
    let f = g.oauth.as_ref().ok_or(Failure(
        StatusCode::NOT_FOUND,
        "OAuth sign-in is unavailable.",
    ))?;
    if !g.allow_login_attempt() {
        return Err(Failure(
            StatusCode::TOO_MANY_REQUESTS,
            "Try signing in again in a minute.",
        ));
    }
    f.prune();
    let state = Uuid::new_v4().simple().to_string();
    let verifier = Zeroizing::new(format!(
        "{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    ));
    let hash = challenge(&verifier);
    {
        let mut pending = f.pending.lock().expect("oauth lock");
        if pending.len() >= MAX_PENDING {
            tenant::audit_event("oauth.start", "busy", "pending OAuth capacity reached");
            return Err(Failure(StatusCode::SERVICE_UNAVAILABLE, "Sign-in is busy."));
        }
        pending.insert(
            state.clone(),
            Pending {
                expires: Instant::now() + Duration::from_secs(HANDSHAKE_SECS),
                verifier,
            },
        );
    }
    let mut target = f.authorization.clone();
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", f.client_id.as_str()),
        ("redirect_uri", f.callback.as_str()),
        ("scope", f.scopes.as_str()),
        ("state", state.as_str()),
        ("code_challenge", hash.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    tenant::audit_event("oauth.start", "ok", "issued PKCE challenge");
    let mut result = Json(json!({"redirect":target.as_str()})).into_response();
    result
        .headers_mut()
        .insert(header::SET_COOKIE, handshake_cookie(&state, HANDSHAKE_SECS));
    Ok(result)
}

#[derive(Deserialize)]
pub struct Callback {
    state: Option<String>,
    code: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    token_type: String,
    expires_in: u64,
    scope: Option<String>,
}

pub async fn callback(
    State(g): State<Arc<Gateway>>,
    headers: HeaderMap,
    Query(query): Query<Callback>,
) -> Result<Response, Failure> {
    let f = g.oauth.as_ref().ok_or(Failure(
        StatusCode::NOT_FOUND,
        "OAuth sign-in is unavailable.",
    ))?;
    let reject = || {
        tenant::audit_event("oauth.callback", "denied", "missing state or code");
        Failure(
            StatusCode::UNAUTHORIZED,
            "Sign-in could not be completed. Return to the dashboard and try again.",
        )
    };
    let incoming = query.state.as_deref().ok_or_else(reject)?;
    if incoming.len() != 32 || single_cookie(&headers, STATE_COOKIE).as_deref() != Some(incoming) {
        return Err(oauth_failure(
            "state",
            "browser cookie missing or mismatched",
        ));
    }
    let pending = f
        .take(incoming)
        .ok_or_else(|| oauth_failure("state", "expired or already consumed"))?;
    if query.error.is_some()
        || query.iss.as_deref().is_some_and(|iss| {
            https_url(iss).is_err()
                || iss.trim_end_matches('/') != f.issuer.as_str().trim_end_matches('/')
        })
    {
        return Err(oauth_failure(
            "issuer",
            "authorization denied or issuer did not match",
        ));
    }
    let code = query
        .code
        .as_deref()
        .filter(|v| !v.is_empty() && v.len() <= 4096)
        .ok_or_else(reject)?;
    let mut params = vec![
        ("grant_type", "authorization_code"),
        ("redirect_uri", f.callback.as_str()),
        ("code", code),
        ("code_verifier", pending.verifier.as_str()),
    ];
    let mut request = g.http.post(f.token.clone());
    if let Some(secret) = &f.secret {
        request = request.basic_auth(&f.client_id, Some(secret.as_str()));
    } else {
        params.push(("client_id", f.client_id.as_str()));
    }
    let token: Token = request
        .form(&params)
        .send()
        .await
        .map_err(|e| oauth_failure("token transport", e))?
        .error_for_status()
        .map_err(|e| oauth_failure("token response", e))?
        .json()
        .await
        .map_err(|e| oauth_failure("token shape", e))?;
    if !token.token_type.eq_ignore_ascii_case("bearer")
        || token.expires_in < 10
        || token.access_token.is_empty()
        || token.access_token.len() > 8192
        || token.scope.as_deref().is_some_and(|scope| {
            !scope
                .split_whitespace()
                .any(|s| s == MAIL_SCOPE || s == "urn:stalwart:oauth:scope:full")
        })
    {
        return Err(oauth_failure(
            "token",
            "missing scope, invalid scheme or expired",
        ));
    }
    let mut app = App {
        http: g.http.clone(),
        jmap: g.jmap.clone(),
        email: String::new(),
        credential: Credential::Bearer(Zeroizing::new(token.access_token)),
        allowed: g.allowed.clone(),
        attachments: g.attachments,
    };
    let domain = g.domain.as_deref().ok_or_else(reject)?;
    app.email = mailbox_address(&app, domain)
        .await
        .map_err(|e| oauth_failure("mailbox identity", e))?;
    let cookie = g.issue(&headers, Arc::new(app), token.expires_in.saturating_sub(5))?;
    let mut result = Redirect::to("/").into_response();
    result.headers_mut().append(header::SET_COOKIE, cookie);
    result
        .headers_mut()
        .append(header::SET_COOKIE, handshake_cookie("", 0));
    Ok(result)
}

fn oauth_failure(stage: &'static str, detail: impl std::fmt::Display) -> Failure {
    tenant::audit_event("oauth.callback", "denied", stage);
    if matches!(env::var("MAIL_DEBUG").as_deref(), Ok("1")) {
        eprintln!("OAuth {stage}: {detail}");
    }
    Failure(
        StatusCode::UNAUTHORIZED,
        "Sign-in could not be completed. Return to the dashboard and try again.",
    )
}

async fn mailbox_address(app: &App, domain: &str) -> Result<String> {
    let session = app.session().await?;
    let out = session
        .call(
            json!([["Identity/get",{"accountId":session.account},"i"]]),
            true,
        )
        .await?;
    let list = method(&out, "i", "Identity/get")?["list"]
        .as_array()
        .context("missing identities")?;
    let mut matches = list
        .iter()
        .filter_map(|i| i["email"].as_str())
        .filter(|value| {
            address(value)
                && value
                    .rsplit_once('@')
                    .is_some_and(|(_, d)| d.eq_ignore_ascii_case(domain))
        });
    let first = matches.next().context("no identity in this organization")?;
    if let Some(user) = session.username.as_deref() {
        if first.eq_ignore_ascii_case(user) {
            return Ok(first.to_owned());
        }
        if let Some(m) = matches.clone().find(|m| m.eq_ignore_ascii_case(user)) {
            return Ok(m.to_owned());
        }
    }
    // When multiple aliases exist in the same org domain and none matches `username` literally,
    // deterministically select the first verified org-domain identity rather than blocking login.
    Ok(first.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc_pkce_example() {
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
    #[test]
    fn trusted_public_origin() {
        assert_eq!(
            public_origin("https://webmail.example.org/").unwrap(),
            (
                "https://webmail.example.org".into(),
                "webmail.example.org".into()
            )
        );
        for invalid in [
            "http://example.org",
            "https://u@x.test",
            "https://x.test/mail",
            "https://x.test/?x=1",
        ] {
            assert!(public_origin(invalid).is_err());
        }
    }
    #[test]
    fn duplicates_do_not_prove_oauth_state() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("__Host-sovereign-oauth=one; __Host-sovereign-oauth=two"),
        );
        assert!(single_cookie(&h, STATE_COOKIE).is_none());
    }
    #[test]
    fn oauth_scope_validation() {
        assert_eq!(parse_oauth_scopes(None).unwrap(), MAIL_SCOPE);
        assert_eq!(
            parse_oauth_scopes(Some("urn:ietf:params:oauth:scope:contacts")).unwrap(),
            "urn:ietf:params:oauth:scope:mail urn:ietf:params:oauth:scope:contacts"
        );
        assert!(parse_oauth_scopes(Some("https://evil.example/scope")).is_err());
    }
}
