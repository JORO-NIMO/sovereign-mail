use super::*;
use axum::http::{HeaderMap, header};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_SESSIONS: usize = 96;
pub const MAX_SESSIONS_LIMIT: usize = MAX_SESSIONS;
const DEFAULT_SESSION_MINUTES: u64 = 20;
const LOGIN_PER_MINUTE: usize = 20;
const MAX_AUDIT_EVENTS: usize = 100;

static AUDIT_RING: OnceLock<Mutex<VecDeque<Value>>> = OnceLock::new();

fn audit_ring() -> &'static Mutex<VecDeque<Value>> {
    AUDIT_RING.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_AUDIT_EVENTS)))
}

/// Structured JSON operational audit event (never logs message bodies, tokens, cookies, or passwords).
pub fn audit_event(event: &str, outcome: &str, detail: &str) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = json!({
        "ts": ts,
        "component": "sovereign-mail-gateway",
        "event": event,
        "outcome": outcome,
        "detail": detail
    });
    if let Ok(mut ring) = audit_ring().lock() {
        if ring.len() >= MAX_AUDIT_EVENTS {
            ring.pop_front();
        }
        ring.push_back(line.clone());
    }
    eprintln!("{line}");
}

pub fn recent_audit_events() -> Vec<Value> {
    audit_ring()
        .lock()
        .map(|ring| ring.iter().rev().cloned().collect())
        .unwrap_or_default()
}

struct SessionRecord {
    idle_until: Instant,
    hard_until: Instant,
    csrf: String,
    app: Arc<App>,
}

#[derive(Clone)]
pub struct AuthenticatedSession {
    pub app: Arc<App>,
    pub csrf: String,
    pub remaining_secs: u64,
    pub refresh_cookie: Option<HeaderValue>,
}

pub struct Gateway {
    pub http: Client,
    pub jmap: Url,
    pub origin: String,
    pub host: String,
    pub token: String,
    pub allowed: Vec<String>,
    pub attachments: AttachmentLimits,
    pub allow_attachment_downloads: bool,
    pub org_name: String,
    pub session_secs: u64,
    pub domain: Option<String>,
    pub oauth: Option<oauth::Flow>,
    fixed: Option<Arc<App>>,
    cookie: String,
    sessions: Mutex<HashMap<String, SessionRecord>>,
    attempts: Mutex<VecDeque<Instant>>,
}

impl Gateway {
    pub fn from_env(
        http: Client,
        jmap: Url,
        host: String,
        allowed: Vec<String>,
        attachments: AttachmentLimits,
    ) -> Result<Self> {
        let public = env::var("MAIL_PUBLIC_ORIGIN").ok();
        ensure!(
            public.is_none() || env::var_os("MAIL_DEBUG").is_none(),
            "MAIL_DEBUG must not be set in production"
        );
        let (origin, host) = if let Some(value) = public.as_deref() {
            oauth::public_origin(value)?
        } else {
            (format!("http://{host}"), host)
        };
        let oauth = if public.is_some() {
            Some(oauth::Flow::from_env(&origin, &jmap)?)
        } else {
            None
        };
        let domain = env::var("MAIL_ORG_DOMAIN")
            .ok()
            .map(|d| d.to_ascii_lowercase());
        ensure!(
            oauth.is_none() || (domain.is_some() && env::var_os("MAIL_FIXED_PILOT").is_none()),
            "production requires one organization domain and forbids fixed lab mode"
        );
        let fixed = if let Some(domain) = &domain {
            ensure!(
                address(&format!("mailbox@{domain}")),
                "invalid MAIL_ORG_DOMAIN"
            );
            ensure!(
                env::var_os("MAIL_EMAIL").is_none() && env::var_os("MAIL_PASSWORD_FILE").is_none(),
                "do not configure a fixed mailbox when organization sign-in is enabled"
            );
            None
        } else {
            // Keep the original automated, fixed-mailbox pilot available explicitly.
            ensure!(
                env::var("MAIL_FIXED_PILOT").as_deref() == Ok("1"),
                "set MAIL_ORG_DOMAIN, or explicitly opt in to MAIL_FIXED_PILOT=1"
            );
            let email = env::var("MAIL_EMAIL").context("set MAIL_EMAIL")?;
            ensure!(address(&email), "invalid MAIL_EMAIL");
            let file = env::var("MAIL_PASSWORD_FILE").context("set MAIL_PASSWORD_FILE")?;
            let password = std::fs::read_to_string(file)?
                .trim_end_matches(['\n', '\r'])
                .to_owned();
            ensure!(!password.is_empty(), "empty mailbox password");
            Some(Arc::new(App {
                http: http.clone(),
                jmap: jmap.clone(),
                email,
                credential: Credential::Basic(Zeroizing::new(password)),
                allowed: allowed.clone(),
                attachments,
            }))
        };
        let session_minutes: u64 = match env::var("MAIL_SESSION_MINUTES") {
            Ok(v) if !v.trim().is_empty() => {
                v.trim().parse().context("invalid MAIL_SESSION_MINUTES")?
            }
            _ => DEFAULT_SESSION_MINUTES,
        };
        ensure!(
            (5..=480).contains(&session_minutes),
            "MAIL_SESSION_MINUTES must be between 5 and 480"
        );
        let session_secs = session_minutes * 60;

        let org_name = match env::var("MAIL_ORG_NAME") {
            Ok(v) if !v.trim().is_empty() => {
                let clean = v.trim().to_owned();
                ensure!(
                    clean.len() <= 64 && !clean.chars().any(char::is_control),
                    "invalid MAIL_ORG_NAME"
                );
                clean
            }
            _ => "Sovereign Mail".to_owned(),
        };

        let allow_attachment_downloads = match env::var("MAIL_ALLOW_ATTACHMENT_DOWNLOADS") {
            Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
                "" | "1" | "true" | "yes" => true,
                "0" | "false" | "no" => false,
                _ => anyhow::bail!("MAIL_ALLOW_ATTACHMENT_DOWNLOADS must be true or false"),
            },
            Err(_) => true,
        };

        Ok(Self {
            origin,
            host,
            http,
            jmap,
            allowed,
            attachments,
            allow_attachment_downloads,
            org_name,
            session_secs,
            domain,
            cookie: if oauth.is_some() {
                "__Host-sovereign-session".to_owned()
            } else {
                format!("sovereign_{}", Uuid::new_v4().simple())
            },
            oauth,
            fixed,
            token: Uuid::new_v4().simple().to_string(),
            sessions: Mutex::new(HashMap::new()),
            attempts: Mutex::new(VecDeque::new()),
        })
    }

    pub fn prune(&self) {
        if let Some(flow) = &self.oauth {
            flow.prune();
        }
        let now = Instant::now();
        self.sessions
            .lock()
            .expect("session lock")
            .retain(|_, rec| rec.idle_until > now && rec.hard_until > now);
    }

    pub fn active_session_count(&self) -> usize {
        if self.fixed.is_some() {
            return 1;
        }
        let now = Instant::now();
        self.sessions
            .lock()
            .expect("session lock")
            .values()
            .filter(|rec| rec.idle_until > now && rec.hard_until > now)
            .count()
    }

    pub fn signin_mode(&self) -> &'static str {
        if self.oauth.is_some() {
            "oauth"
        } else if self.domain.is_some() {
            "yes"
        } else {
            "no"
        }
    }

    /// Returns the CSRF token to inject into `index.html`:
    /// per-session CSRF token if signed in, otherwise the bootstrap pre-auth CSRF token.
    pub fn csrf_for_headers(&self, headers: &HeaderMap) -> String {
        if let Some(sid) = self.session_id(headers) {
            let now = Instant::now();
            if let Some(rec) = self.sessions.lock().expect("session lock").get(sid)
                && rec.idle_until > now
                && rec.hard_until > now
            {
                return rec.csrf.clone();
            }
        }
        self.token.clone()
    }

    /// Authenticated sessions require their own token. The bootstrap token is
    /// accepted only when no live session exists, for sign-in and lab fixtures.
    pub fn valid_csrf(&self, headers: &HeaderMap, candidate: Option<&str>) -> bool {
        let Some(candidate) = candidate else {
            return false;
        };
        if let Some(sid) = self.session_id(headers) {
            let now = Instant::now();
            if let Some(rec) = self.sessions.lock().expect("session lock").get(sid)
                && rec.idle_until > now
                && rec.hard_until > now
            {
                return rec.csrf == candidate;
            }
        }
        candidate == self.token
    }

    /// Resolves the authenticated session and slides its idle expiration window up to `hard_until`.
    pub fn authenticate(&self, headers: &HeaderMap) -> Option<AuthenticatedSession> {
        if let Some(app) = &self.fixed {
            return Some(AuthenticatedSession {
                app: app.clone(),
                csrf: self.token.clone(),
                remaining_secs: self.session_secs,
                refresh_cookie: None,
            });
        }
        let sid = self.session_id(headers)?;
        let now = Instant::now();
        let mut sessions = self.sessions.lock().expect("session lock");
        let rec = sessions.get_mut(sid)?;
        if rec.idle_until <= now || rec.hard_until <= now {
            return None;
        }
        let desired_idle = now + Duration::from_secs(self.session_secs);
        let new_idle = if desired_idle < rec.hard_until {
            desired_idle
        } else {
            rec.hard_until
        };
        let prev_remaining = rec.idle_until.saturating_duration_since(now).as_secs();
        rec.idle_until = new_idle;
        let remaining_secs = new_idle.saturating_duration_since(now).as_secs();
        // Refresh browser cookie Max-Age periodically when sliding extends lifetime by >= 60s
        let refresh_cookie = (remaining_secs > prev_remaining.saturating_add(60))
            .then(|| self.set_cookie(sid, remaining_secs));
        Some(AuthenticatedSession {
            app: rec.app.clone(),
            csrf: rec.csrf.clone(),
            remaining_secs,
            refresh_cookie,
        })
    }

    fn session_id<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        let mut values = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|line| line.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter_map(|(name, val)| {
                (name == self.cookie
                    && val.len() == 32
                    && val.bytes().all(|b| b.is_ascii_hexdigit()))
                .then_some(val)
            });
        let id = values.next()?;
        if values.next().is_some() {
            return None;
        }
        Some(id)
    }

    fn forget(&self, headers: &HeaderMap) -> bool {
        if let Some(id) = self.session_id(headers) {
            return self
                .sessions
                .lock()
                .expect("session lock")
                .remove(id)
                .is_some();
        }
        false
    }

    fn set_cookie(&self, value: &str, max_age: u64) -> HeaderValue {
        HeaderValue::from_str(&format!(
            "{}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{}",
            self.cookie,
            if self.oauth.is_some() { "; Secure" } else { "" }
        ))
        .expect("generated cookie")
    }

    pub fn allow_login_attempt(&self) -> bool {
        let now = Instant::now();
        let mut attempts = self.attempts.lock().expect("login lock");
        while attempts
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            attempts.pop_front();
        }
        if attempts.len() >= LOGIN_PER_MINUTE {
            audit_event(
                "auth.rate_limit",
                "blocked",
                "exceeded 20 sign-in attempts/min",
            );
            return false;
        }
        attempts.push_back(now);
        true
    }

    /// Issues a new authenticated session with an idle window of `SESSION_SECS` (capped by `hard_ttl_secs`,
    /// such as the OAuth access token expiry).
    pub(crate) fn issue(
        &self,
        headers: &HeaderMap,
        app: Arc<App>,
        hard_ttl_secs: u64,
    ) -> Result<HeaderValue, Failure> {
        self.prune();
        self.forget(headers);
        if hard_ttl_secs == 0 {
            return Err(Failure(
                StatusCode::UNAUTHORIZED,
                "Sign-in expired. Try again.",
            ));
        }
        let initial_idle = hard_ttl_secs.min(self.session_secs);
        let id = Uuid::new_v4().simple().to_string();
        let csrf = Uuid::new_v4().simple().to_string();
        let now = Instant::now();
        let mut sessions = self.sessions.lock().expect("session lock");
        if sessions.len() >= MAX_SESSIONS {
            audit_event("auth.session_issue", "rejected", "session capacity full");
            return Err(Failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "No available sign-in capacity.",
            ));
        }
        sessions.insert(
            id.clone(),
            SessionRecord {
                idle_until: now + Duration::from_secs(initial_idle),
                hard_until: now + Duration::from_secs(hard_ttl_secs),
                csrf,
                app,
            },
        );
        audit_event("auth.session_issue", "ok", "delegated session created");
        Ok(self.set_cookie(&id, initial_idle))
    }
}

pub async fn session_status(Extension(sess): Extension<AuthenticatedSession>) -> Json<Value> {
    Json(json!({
        "authenticated": true,
        "email": sess.app.email,
        "csrf": sess.csrf,
        "expiresInSecs": sess.remaining_secs
    }))
}

pub async fn logout(State(g): State<Arc<Gateway>>, headers: HeaderMap) -> Response {
    if g.forget(&headers) {
        audit_event("auth.logout", "ok", "local session destroyed");
    }
    let mut res = Json(json!({"signedOut":true, "csrf": g.token})).into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, g.set_cookie("", 0));
    res
}

#[derive(Deserialize)]
pub struct Login {
    email: String,
    password: String,
}

/// Lab-only HTTP sign-in (only enabled when `MAIL_ORG_DOMAIN` is set without `MAIL_PUBLIC_ORIGIN`).
/// Always disabled (`404`) when `MAIL_PUBLIC_ORIGIN` / OAuth production mode is active.
pub async fn login(
    State(g): State<Arc<Gateway>>,
    headers: HeaderMap,
    Json(input): Json<Login>,
) -> Result<Response, Failure> {
    if g.oauth.is_some() {
        return Err(Failure(
            StatusCode::NOT_FOUND,
            "Use your organization’s sign-in.",
        ));
    }
    let Some(domain) = &g.domain else {
        return Err(Failure(StatusCode::NOT_FOUND, "Sign-in is unavailable."));
    };
    if !g.allow_login_attempt() {
        return Err(Failure(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many sign-in attempts. Try again in a minute.",
        ));
    }
    let email = input.email.trim().to_ascii_lowercase();
    let reject = || {
        audit_event(
            "auth.lab_login",
            "denied",
            "invalid lab mailbox credentials",
        );
        Failure(
            StatusCode::UNAUTHORIZED,
            "Sign-in failed. Check this workspace, address, and mailbox password.",
        )
    };
    if !address(&email)
        || email.rsplit_once('@').map(|(_, d)| d) != Some(domain.as_str())
        || input.password.is_empty()
        || input.password.len() > 1024
    {
        return Err(reject());
    }
    let app = Arc::new(App {
        http: g.http.clone(),
        jmap: g.jmap.clone(),
        email,
        credential: Credential::Basic(Zeroizing::new(input.password)),
        allowed: g.allowed.clone(),
        attachments: g.attachments,
    });
    let _ = app.session().await.map_err(|_| reject())?;
    // Allow sliding renewal up to 8 hours in local lab sessions while enforcing 20-minute idle timeout
    let cookie = g.issue(&headers, app, 8 * 60 * 60)?;
    let mut res = Json(json!({"signedIn":true})).into_response();
    res.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gateway() -> Gateway {
        Gateway {
            http: Client::new(),
            jmap: Url::parse("https://mail.example.org/jmap/session").unwrap(),
            origin: "https://webmail.example.org".into(),
            host: "webmail.example.org".into(),
            token: "bootstrap".into(),
            allowed: vec![],
            attachments: AttachmentLimits {
                count: 1,
                each_bytes: 1024,
                total_bytes: 1024,
            },
            allow_attachment_downloads: true,
            org_name: "Sovereign Mail".into(),
            session_secs: DEFAULT_SESSION_MINUTES * 60,
            domain: Some("example.org".into()),
            oauth: None,
            fixed: None,
            cookie: "session".into(),
            sessions: Mutex::new(HashMap::new()),
            attempts: Mutex::new(VecDeque::new()),
        }
    }

    #[test]
    fn authenticated_csrf_rejects_bootstrap_and_other_sessions() {
        let gateway = gateway();
        let app = Arc::new(App {
            http: gateway.http.clone(),
            jmap: gateway.jmap.clone(),
            email: "user@example.org".into(),
            credential: Credential::Bearer(Zeroizing::new("unit-test-token".into())),
            allowed: vec![],
            attachments: gateway.attachments,
        });
        let first_cookie = gateway.issue(&HeaderMap::new(), app.clone(), 60).unwrap();
        let second_cookie = gateway.issue(&HeaderMap::new(), app, 60).unwrap();
        let cookie_headers = |cookie: HeaderValue| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::COOKIE,
                HeaderValue::from_str(cookie.to_str().unwrap().split(';').next().unwrap()).unwrap(),
            );
            headers
        };
        let first = cookie_headers(first_cookie);
        let second = cookie_headers(second_cookie);
        let csrf = gateway.csrf_for_headers(&first);
        assert!(gateway.valid_csrf(&first, Some(&csrf)));
        assert!(!gateway.valid_csrf(&first, Some(&gateway.token)));
        assert!(!gateway.valid_csrf(&second, Some(&csrf)));
        assert!(!gateway.valid_csrf(&first, None));
        assert!(gateway.valid_csrf(&HeaderMap::new(), Some(&gateway.token)));
        assert!(gateway.forget(&first));
        assert!(gateway.authenticate(&first).is_none());
        assert!(!gateway.valid_csrf(&first, Some(&csrf)));
    }
}
