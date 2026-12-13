use super::*;
use axum::http::{HeaderMap, header};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Instant;

const MAX_SESSIONS: usize = 96;
const SESSION_SECS: u64 = 20 * 60;
const LOGIN_PER_MINUTE: usize = 20;

pub struct Gateway {
    pub http: Client,
    pub jmap: Url,
    pub origin: String,
    pub host: String,
    pub token: String,
    pub allowed: Vec<String>,
    pub attachments: AttachmentLimits,
    pub domain: Option<String>,
    pub oauth: Option<oauth::Flow>,
    fixed: Option<Arc<App>>,
    cookie: String,
    sessions: Mutex<HashMap<String, (Instant, Arc<App>)>>,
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
        Ok(Self {
            origin,
            host,
            http,
            jmap,
            allowed,
            attachments,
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
        self.sessions
            .lock()
            .expect("session lock")
            .retain(|_, (until, _)| *until > Instant::now());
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

    pub fn app(&self, headers: &HeaderMap) -> Option<Arc<App>> {
        if let Some(app) = &self.fixed {
            return Some(app.clone());
        }
        let sid = self.session_id(headers)?;
        let sessions = self.sessions.lock().expect("session lock");
        sessions
            .get(sid)
            .and_then(|(until, app)| (*until > Instant::now()).then(|| app.clone()))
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

    fn forget(&self, headers: &HeaderMap) {
        if let Some(id) = self.session_id(headers) {
            self.sessions.lock().expect("session lock").remove(id);
        }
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
            return false;
        }
        attempts.push_back(now);
        true
    }

    pub(crate) fn issue(
        &self,
        headers: &HeaderMap,
        app: Arc<App>,
        ttl: u64,
    ) -> Result<HeaderValue, Failure> {
        self.prune();
        self.forget(headers);
        let ttl = ttl.min(SESSION_SECS);
        if ttl == 0 {
            return Err(Failure(
                StatusCode::UNAUTHORIZED,
                "Sign-in expired. Try again.",
            ));
        }
        let id = Uuid::new_v4().simple().to_string();
        let mut sessions = self.sessions.lock().expect("session lock");
        if sessions.len() >= MAX_SESSIONS {
            return Err(Failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "No available sign-in capacity.",
            ));
        }
        sessions.insert(id.clone(), (Instant::now() + Duration::from_secs(ttl), app));
        Ok(self.set_cookie(&id, ttl))
    }
}

#[derive(Deserialize)]
pub struct Login {
    email: String,
    password: String,
}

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
    let cookie = g.issue(&headers, app, SESSION_SECS)?;
    let mut res = Json(json!({"signedIn":true})).into_response();
    res.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(res)
}

pub async fn logout(State(g): State<Arc<Gateway>>, headers: HeaderMap) -> Response {
    g.forget(&headers);
    let mut res = Json(json!({"signedOut":true})).into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, g.set_cookie("", 0));
    res
}
