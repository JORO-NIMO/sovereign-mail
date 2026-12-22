//! User-delegated organization administration endpoints (`urn:stalwart:jmap`).
//! The gateway NEVER stores an administrator credential. Every call executes
//! strictly with the signed-in user's own Stalwart bearer/session token, and
//! Stalwart enforces role permissions on every `x:*` management object.

use super::*;
use crate::diagnostics::STALWART;
use serde::Deserialize;

fn valid_local_part(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
}

fn check_jmap_err(out: &Value, call: &str) -> Option<String> {
    let row = out["methodResponses"]
        .as_array()?
        .iter()
        .find(|r| r[2].as_str() == Some(call))?;
    if row[0].as_str() == Some("error") {
        let kind = row[1]["type"].as_str().unwrap_or("error");
        let desc = row[1]["description"].as_str().unwrap_or("");
        return Some(if desc.is_empty() {
            kind.to_owned()
        } else {
            format!("{kind}: {desc}")
        });
    }
    None
}

async fn resolve_org_domain_id(
    s: &Session<'_>,
    org_domain: Option<&str>,
) -> Result<(String, String)> {
    let out = s
        .call_using(&[CORE, STALWART], json!([["x:Domain/get", {}, "d"]]))
        .await?;
    if let Some(err) = check_jmap_err(&out, "d") {
        anyhow::bail!("Stalwart denied domain lookup ({err})");
    }
    let list = method(&out, "d", "x:Domain/get")?["list"]
        .as_array()
        .context("no domains returned")?;
    let domain = if let Some(expected) = org_domain {
        list.iter()
            .find(|d| {
                d["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(expected))
            })
            .context("organization domain not found in Stalwart")?
    } else {
        list.first().context("no domain configured in Stalwart")?
    };
    Ok((
        str_key(domain, "id")?.to_owned(),
        str_key(domain, "name")?.to_owned(),
    ))
}

pub async fn list_accounts(
    State(gateway): State<Arc<Gateway>>,
    Extension(app): Extension<Arc<App>>,
) -> Result<Json<Value>, Failure> {
    let mut denied: Option<Failure> = None;
    let res = async {
        let s = app.session().await?;
        let out = s
            .call_using(
                &[CORE, STALWART],
                json!([
                    ["x:Account/query", { "limit": 100 }, "aq"],
                    [
                        "x:Account/get",
                        {
                            "#ids": {
                                "resultOf": "aq",
                                "name": "x:Account/query",
                                "path": "/ids"
                            }
                        },
                        "ag"
                    ],
                    ["x:Sharing/get", {}, "sh"]
                ]),
            )
            .await?;

        if check_jmap_err(&out, "aq").is_some() {
            denied = Some(Failure(
                StatusCode::FORBIDDEN,
                "Administrator privileges are required in Stalwart to manage accounts.",
            ));
            return Ok(Value::Null);
        }

        let accounts: Vec<Value> = method(&out, "ag", "x:Account/get")?["list"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|a| {
                let role_type = a["roles"]["@type"]
                    .as_str()
                    .or_else(|| a["roles"].as_str())
                    .unwrap_or("User");
                let enabled = a["enabled"].as_bool().unwrap_or(true);
                json!({
                    "id": a["id"],
                    "name": a["name"],
                    "description": a["description"].as_str().unwrap_or(""),
                    "type": a["@type"].as_str().unwrap_or("User"),
                    "role": role_type,
                    "enabled": enabled,
                    "quota": a["quota"]
                })
            })
            .collect();

        let directory_enabled = method(&out, "sh", "x:Sharing/get")
            .ok()
            .and_then(|v| v["list"].as_array()?.first())
            .and_then(|s| s["allowDirectoryQueries"].as_bool());

        Ok(json!({
            "organizationDomain": gateway.domain,
            "accounts": accounts,
            "directoryQueriesEnabled": directory_enabled,
            "auditEvents": tenant::recent_audit_events()
        }))
    }
    .await;

    if let Some(err) = denied {
        return Err(err);
    }
    res.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
pub struct CreateAccountInput {
    pub username: String,
    #[serde(default)]
    pub display_name: String,
    pub password: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub quota_mb: Option<u64>,
}

pub async fn create_account(
    State(gateway): State<Arc<Gateway>>,
    Extension(app): Extension<Arc<App>>,
    Json(input): Json<CreateAccountInput>,
) -> Result<Json<Value>, Failure> {
    let username = input.username.trim().to_ascii_lowercase();
    let display_name = input.display_name.trim();
    if !valid_local_part(&username)
        || display_name.len() > 120
        || display_name.chars().any(char::is_control)
        || input.password.len() < 8
        || input.password.len() > 1024
        || !matches!(input.role.as_str(), "" | "User" | "Admin")
    {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Provide a valid username, role (User/Admin), and password of at least 8 characters.",
        ));
    }

    let role_type = if input.role == "Admin" {
        "Admin"
    } else {
        "User"
    };
    let mut err_override: Option<Failure> = None;

    let res = async {
        let s = app.session().await?;
        let (domain_id, domain_name) = resolve_org_domain_id(&s, gateway.domain.as_deref()).await?;

        let mut account_obj = json!({
            "@type": "User",
            "name": username,
            "description": if display_name.is_empty() { &username } else { display_name },
            "domainId": domain_id,
            "roles": { "@type": role_type },
            "credentials": {
                "0": {
                    "@type": "Password",
                    "secret": input.password
                }
            }
        });
        if let Some(mb) = input.quota_mb
            && mb > 0
        {
            account_obj["quota"] = json!(mb.saturating_mul(1024 * 1024));
        }

        let out = s
            .call_using(
                &[CORE, STALWART],
                json!([[
                    "x:Account/set",
                    { "create": { "new": account_obj } },
                    "create_acc"
                ]]),
            )
            .await?;

        if check_jmap_err(&out, "create_acc").is_some() {
            err_override = Some(Failure(
                StatusCode::FORBIDDEN,
                "Stalwart denied account creation for this session.",
            ));
            return Ok(Value::Null);
        }
        let set = method(&out, "create_acc", "x:Account/set")?;
        let Some(id) = set["created"]["new"]["id"].as_str() else {
            err_override = Some(Failure(
                StatusCode::CONFLICT,
                "Account could not be created (username may already exist).",
            ));
            return Ok(Value::Null);
        };
        tenant::audit_event(
            "admin.account_create",
            "ok",
            &format!("created {username}@{domain_name} ({role_type})"),
        );
        Ok(json!({
            "id": id,
            "email": format!("{username}@{domain_name}"),
            "role": role_type,
            "created": true
        }))
    }
    .await;

    if let Some(err) = err_override {
        return Err(err);
    }
    res.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
pub struct UpdateAccountInput {
    pub id: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub new_password: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

pub async fn update_account(
    Extension(app): Extension<Arc<App>>,
    Json(input): Json<UpdateAccountInput>,
) -> Result<Json<Value>, Failure> {
    if !safe_id(&input.id) {
        return Err(Failure(StatusCode::BAD_REQUEST, "Invalid account ID."));
    }
    if let Some(pw) = &input.new_password
        && (pw.len() < 8 || pw.len() > 1024)
    {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "New password must be between 8 and 1024 characters.",
        ));
    }
    if let Some(role) = &input.role
        && !matches!(role.as_str(), "User" | "Admin")
    {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Role must be User or Admin.",
        ));
    }

    let mut patch = serde_json::Map::new();
    if let Some(enabled) = input.enabled {
        patch.insert("enabled".into(), json!(enabled));
    }
    if let Some(role) = &input.role {
        patch.insert("roles".into(), json!({ "@type": role }));
    }
    if let Some(pw) = &input.new_password {
        patch.insert(
            "credentials".into(),
            json!({ "0": { "@type": "Password", "secret": pw } }),
        );
    }
    if patch.is_empty() {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Specify at least one account field to update.",
        ));
    }

    let mut err_override: Option<Failure> = None;
    let res = async {
        let s = app.session().await?;
        let out = s
            .call_using(
                &[CORE, STALWART],
                json!([[
                    "x:Account/set",
                    { "update": { (input.id.clone()): Value::Object(patch) } },
                    "upd_acc"
                ]]),
            )
            .await?;
        if check_jmap_err(&out, "upd_acc").is_some() {
            err_override = Some(Failure(
                StatusCode::FORBIDDEN,
                "Stalwart denied account modification.",
            ));
            return Ok(Value::Null);
        }
        let set = method(&out, "upd_acc", "x:Account/set")?;
        ensure!(
            set["notUpdated"].as_object().is_none_or(|e| e.is_empty()),
            "account update rejected"
        );
        tenant::audit_event(
            "admin.account_update",
            "ok",
            &format!("updated account {}", input.id),
        );
        Ok(json!({ "updated": true, "id": input.id }))
    }
    .await;

    if let Some(err) = err_override {
        return Err(err);
    }
    res.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
pub struct DeleteAccountInput {
    pub id: String,
}

pub async fn delete_account(
    Extension(app): Extension<Arc<App>>,
    Json(input): Json<DeleteAccountInput>,
) -> Result<Json<Value>, Failure> {
    if !safe_id(&input.id) {
        return Err(Failure(StatusCode::BAD_REQUEST, "Invalid account ID."));
    }
    let mut err_override: Option<Failure> = None;
    let res = async {
        let s = app.session().await?;
        let out = s
            .call_using(
                &[CORE, STALWART],
                json!([[
                    "x:Account/set",
                    { "destroy": [input.id.clone()] },
                    "del_acc"
                ]]),
            )
            .await?;
        if check_jmap_err(&out, "del_acc").is_some() {
            err_override = Some(Failure(
                StatusCode::FORBIDDEN,
                "Stalwart denied account deletion.",
            ));
            return Ok(Value::Null);
        }
        let set = method(&out, "del_acc", "x:Account/set")?;
        ensure!(
            set["notDestroyed"].as_object().is_none_or(|e| e.is_empty()),
            "account deletion rejected"
        );
        tenant::audit_event(
            "admin.account_delete",
            "ok",
            &format!("deleted account {}", input.id),
        );
        Ok(json!({ "deleted": true, "id": input.id }))
    }
    .await;

    if let Some(err) = err_override {
        return Err(err);
    }
    res.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
pub struct QueueActionInput {
    pub id: String,
    pub action: String,
}

/// Moderates an outbound queued message in Stalwart (`cancel` destroys it from the queue).
pub async fn queue_action(
    Extension(app): Extension<Arc<App>>,
    Json(input): Json<QueueActionInput>,
) -> Result<Json<Value>, Failure> {
    if !safe_id(&input.id) || input.action != "cancel" {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Provide a valid queue message ID and action ('cancel').",
        ));
    }
    let mut err_override: Option<Failure> = None;
    let res = async {
        let s = app.session().await?;
        let out = s
            .call_using(
                &[CORE, STALWART],
                json!([[
                    "x:QueuedMessage/set",
                    { "destroy": [input.id.clone()] },
                    "qmod"
                ]]),
            )
            .await?;
        if check_jmap_err(&out, "qmod").is_some() {
            err_override = Some(Failure(
                StatusCode::FORBIDDEN,
                "Stalwart denied queue moderation.",
            ));
            return Ok(Value::Null);
        }
        let set = method(&out, "qmod", "x:QueuedMessage/set")?;
        ensure!(
            set["notDestroyed"].as_object().is_none_or(|e| e.is_empty()),
            "queue cancellation rejected"
        );
        tenant::audit_event(
            "admin.queue_cancel",
            "ok",
            &format!("cancelled queued message {}", input.id),
        );
        Ok(json!({ "cancelled": true, "id": input.id }))
    }
    .await;

    if let Some(err) = err_override {
        return Err(err);
    }
    res.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
pub struct DirectoryToggleInput {
    pub allow_directory_queries: bool,
}

pub async fn set_directory_policy(
    Extension(app): Extension<Arc<App>>,
    Json(input): Json<DirectoryToggleInput>,
) -> Result<Json<Value>, Failure> {
    let mut err_override: Option<Failure> = None;
    let res = async {
        let s = app.session().await?;
        let out = s
            .call_using(
                &[CORE, STALWART],
                json!([[
                    "x:Sharing/set",
                    {
                        "update": {
                            "singleton": {
                                "allowDirectoryQueries": input.allow_directory_queries
                            }
                        }
                    },
                    "sh_upd"
                ]]),
            )
            .await?;
        if check_jmap_err(&out, "sh_upd").is_some() {
            err_override = Some(Failure(
                StatusCode::FORBIDDEN,
                "Stalwart denied directory policy update.",
            ));
            return Ok(Value::Null);
        }
        tenant::audit_event(
            "admin.directory_policy",
            "ok",
            &format!("allowDirectoryQueries={}", input.allow_directory_queries),
        );
        Ok(json!({
            "updated": true,
            "allowDirectoryQueries": input.allow_directory_queries
        }))
    }
    .await;

    if let Some(err) = err_override {
        return Err(err);
    }
    res.map(Json).map_err(Failure::backend)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_validation() {
        assert!(valid_local_part("alice"));
        assert!(valid_local_part("ops.team-1"));
        assert!(!valid_local_part(""));
        assert!(!valid_local_part(".hidden"));
        assert!(!valid_local_part("bad..dots"));
        assert!(!valid_local_part("alice@acme.org"));
    }
}
