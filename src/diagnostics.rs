use super::*;
use serde::Deserialize;

pub const PRINCIPALS: &str = "urn:ietf:params:jmap:principals";
pub const CONTACTS: &str = "urn:ietf:params:jmap:contacts";
pub const STALWART: &str = "urn:stalwart:jmap";

#[derive(Deserialize)]
pub struct DirectoryQuery {
    #[serde(default)]
    pub q: String,
}

#[derive(Clone)]
struct ContactEntry {
    name: String,
    email: String,
    source: &'static str,
}

fn clean_label(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn push_contact(
    entries: &mut Vec<ContactEntry>,
    seen: &mut std::collections::HashSet<String>,
    needle: &str,
    name: &str,
    email: &str,
    source: &'static str,
) {
    let email = email.trim();
    if !address(email) {
        return;
    }
    let key = email.to_ascii_lowercase();
    if seen.contains(&key) {
        return;
    }
    let label = clean_label(name);
    if !needle.is_empty() && !key.contains(needle) && !label.to_ascii_lowercase().contains(needle) {
        return;
    }
    seen.insert(key);
    entries.push(ContactEntry {
        name: label,
        email: email.to_owned(),
        source,
    });
}

pub async fn directory(
    Extension(app): Extension<Arc<App>>,
    Query(query): Query<DirectoryQuery>,
) -> Result<Json<Value>, Failure> {
    let q = query.q.trim();
    if q.len() > 128 || q.chars().any(char::is_control) {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Enter a valid directory search query.",
        ));
    }
    let needle = q.to_ascii_lowercase();
    let res = async {
        let s = app.session().await?;
        let mut entries = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut sources = Vec::new();
        let mut directory_enabled = false;

        // 1. Organization directory (JMAP Principals / RFC 9670)
        if let Some(account) = s.account_for(PRINCIPALS) {
            let filter = if q.is_empty() {
                json!({})
            } else {
                json!({ "text": q })
            };
            if let Ok(out) = s
                .call_using(
                    &[CORE, PRINCIPALS],
                    json!([
                        [
                            "Principal/query",
                            {
                                "accountId": account,
                                "filter": filter,
                                "limit": 25
                            },
                            "pq"
                        ],
                        [
                            "Principal/get",
                            {
                                "accountId": account,
                                "#ids": {
                                    "resultOf": "pq",
                                    "name": "Principal/query",
                                    "path": "/ids"
                                },
                                "properties": ["id", "name", "email", "type", "description"]
                            },
                            "pg"
                        ]
                    ]),
                )
                .await
                && let Ok(get_res) = method(&out, "pg", "Principal/get")
                && let Some(list) = get_res["list"].as_array()
            {
                directory_enabled = true;
                sources.push("directory");
                for item in list {
                    if let Some(email) = item["email"].as_str() {
                        let name = item["description"]
                            .as_str()
                            .filter(|d| !d.trim().is_empty())
                            .or_else(|| item["name"].as_str())
                            .unwrap_or("");
                        push_contact(&mut entries, &mut seen, &needle, name, email, "directory");
                    }
                }
            }
        }

        // 2. Personal/shared address book (JMAP Contacts / JSContact RFC 9610)
        if let Some(account) = s.account_for(CONTACTS) {
            let filter = if q.is_empty() {
                json!({})
            } else {
                json!({ "text": q })
            };
            if let Ok(out) = s
                .call_using(
                    &[CORE, CONTACTS],
                    json!([
                        [
                            "ContactCard/query",
                            {
                                "accountId": account,
                                "filter": filter,
                                "limit": 25
                            },
                            "cq"
                        ],
                        [
                            "ContactCard/get",
                            {
                                "accountId": account,
                                "#ids": {
                                    "resultOf": "cq",
                                    "name": "ContactCard/query",
                                    "path": "/ids"
                                },
                                "properties": ["id", "name", "emails"]
                            },
                            "cg"
                        ]
                    ]),
                )
                .await
                && let Ok(get_res) = method(&out, "cg", "ContactCard/get")
                && let Some(list) = get_res["list"].as_array()
            {
                sources.push("contacts");
                for card in list {
                    let full_name = card["name"]["full"]
                        .as_str()
                        .or_else(|| card["name"].as_str())
                        .unwrap_or("");
                    if let Some(emails) = card["emails"].as_object() {
                        for entry in emails.values() {
                            if let Some(addr) = entry["address"].as_str() {
                                push_contact(
                                    &mut entries,
                                    &mut seen,
                                    &needle,
                                    full_name,
                                    addr,
                                    "contacts",
                                );
                            }
                        }
                    }
                }
            }
        }

        // 3. Recent correspondents from user's own JMAP mail + organization policy allowlist
        let filter = if q.is_empty() {
            json!({})
        } else {
            json!({ "text": q })
        };
        if let Ok(out) = s
            .call(
                json!([
                    [
                        "Email/query",
                        {
                            "accountId": s.account,
                            "filter": filter,
                            "sort": [{ "property": "receivedAt", "isAscending": false }],
                            "limit": 30
                        },
                        "eq"
                    ],
                    [
                        "Email/get",
                        {
                            "accountId": s.account,
                            "#ids": {
                                "resultOf": "eq",
                                "name": "Email/query",
                                "path": "/ids"
                            },
                            "properties": ["from", "to", "cc"]
                        },
                        "eg"
                    ]
                ]),
                false,
            )
            .await
            && let Ok(get_res) = method(&out, "eg", "Email/get")
            && let Some(list) = get_res["list"].as_array()
        {
            sources.push("recent");
            for msg in list {
                for field in ["from", "to", "cc"] {
                    if let Some(addrs) = msg[field].as_array() {
                        for item in addrs {
                            if let Some(addr) = item["email"].as_str() {
                                let name = item["name"].as_str().unwrap_or("");
                                push_contact(
                                    &mut entries,
                                    &mut seen,
                                    &needle,
                                    name,
                                    addr,
                                    "recent",
                                );
                            }
                        }
                    }
                }
            }
        }

        for allowed in &app.allowed {
            if allowed != "*" && !allowed.starts_with("*@") {
                push_contact(&mut entries, &mut seen, &needle, "", allowed, "policy");
            }
        }
        push_contact(&mut entries, &mut seen, &needle, "", &app.email, "self");
        entries.truncate(20);

        Ok(json!({
            "directoryEnabled": directory_enabled,
            "sources": sources,
            "entries": entries.into_iter().map(|e| json!({
                "name": e.name,
                "email": e.email,
                "source": e.source
            })).collect::<Vec<_>>()
        }))
    }
    .await;
    res.map(Json).map_err(Failure::backend)
}

#[derive(Deserialize)]
pub struct SubmissionsQuery {
    #[serde(default)]
    pub email_id: String,
    #[serde(default)]
    pub limit: usize,
}

fn classify_delivery(delivered: &str, smtp_reply: &str) -> &'static str {
    let stripped = smtp_reply
        .strip_prefix("Code:")
        .unwrap_or(smtp_reply)
        .trim();
    let code = stripped
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .next()
        .unwrap_or("")
        .chars()
        .next();
    match delivered {
        "yes" => "delivered",
        "no" => "failed",
        "queued" => match code {
            Some('4') => "deferred",
            Some('5') => "failed",
            _ => "queued",
        },
        _ => match code {
            Some('2') => "accepted",
            Some('4') => "deferred",
            Some('5') => "failed",
            _ => "queued",
        },
    }
}

pub async fn submissions(
    Extension(app): Extension<Arc<App>>,
    Query(query): Query<SubmissionsQuery>,
) -> Result<Json<Value>, Failure> {
    if !query.email_id.is_empty() && !safe_id(&query.email_id) {
        return Err(Failure(
            StatusCode::BAD_REQUEST,
            "Enter a valid message identifier.",
        ));
    }
    let limit = query.limit.clamp(1, 50);
    let default_limit = if query.limit == 0 { 25 } else { limit };
    let res = async {
        let s = app.session().await?;
        let Some(sub_account) = s.account_for(SUB) else {
            return Ok(json!({
                "supported": false,
                "submissions": [],
                "note": "Mail server does not advertise JMAP EmailSubmission inspection for this session."
            }));
        };
        let filter = if query.email_id.is_empty() {
            json!({})
        } else {
            json!({ "emailIds": [query.email_id] })
        };
        let out = s
            .call_using(
                &[CORE, MAIL, SUB],
                json!([
                    [
                        "EmailSubmission/query",
                        {
                            "accountId": sub_account,
                            "filter": filter,
                            "limit": default_limit
                        },
                        "sq"
                    ],
                    [
                        "EmailSubmission/get",
                        {
                            "accountId": sub_account,
                            "#ids": {
                                "resultOf": "sq",
                                "name": "EmailSubmission/query",
                                "path": "/ids"
                            },
                            "properties": [
                                "id",
                                "identityId",
                                "emailId",
                                "threadId",
                                "envelope",
                                "sendAt",
                                "undoStatus",
                                "deliveryStatus"
                            ]
                        },
                        "sg"
                    ]
                ]),
            )
            .await?;

        if out["methodResponses"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r[0].as_str() == Some("error")))
        {
            return Ok(json!({
                "supported": false,
                "submissions": [],
                "note": "Submission history query is restricted or unavailable on this server."
            }));
        }

        let mut list = method(&out, "sg", "EmailSubmission/get")?["list"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        list.sort_by(|a, b| {
            b["sendAt"]
                .as_str()
                .unwrap_or("")
                .cmp(a["sendAt"].as_str().unwrap_or(""))
        });

        let email_ids: Vec<String> = list
            .iter()
            .filter_map(|item| item["emailId"].as_str().map(str::to_owned))
            .collect();

        let mut subjects = std::collections::HashMap::new();
        if !email_ids.is_empty()
            && let Ok(emails_out) = s
                .call(
                    json!([[
                        "Email/get",
                        {
                            "accountId": s.account,
                            "ids": email_ids,
                            "properties": ["id", "subject", "to", "receivedAt", "messageId"]
                        },
                        "eg"
                    ]]),
                    false,
                )
                .await
            && let Ok(eg) = method(&emails_out, "eg", "Email/get")
            && let Some(items) = eg["list"].as_array()
        {
            for em in items {
                if let Some(id) = em["id"].as_str() {
                    subjects.insert(
                        id.to_owned(),
                        json!({
                            "subject": em["subject"].as_str().unwrap_or("(No subject)"),
                            "messageId": em["messageId"][0],
                            "to": em["to"]
                        }),
                    );
                }
            }
        }

        let formatted: Vec<Value> = list
            .into_iter()
            .map(|sub| {
                let email_id = sub["emailId"].as_str().unwrap_or("");
                let meta = subjects.get(email_id);
                let mut recipients = Vec::new();
                if let Some(status_map) = sub["deliveryStatus"].as_object() {
                    for (rcpt, detail) in status_map {
                        let delivered = detail["delivered"].as_str().unwrap_or("unknown");
                        let reply = detail["smtpReply"].as_str().unwrap_or("");
                        let displayed = detail["displayed"].as_str().unwrap_or("unknown");
                        recipients.push(json!({
                            "email": rcpt,
                            "delivered": delivered,
                            "state": classify_delivery(delivered, reply),
                            "smtpReply": reply,
                            "displayed": displayed
                        }));
                    }
                } else if let Some(rcpts) = sub["envelope"]["rcptTo"].as_array() {
                    for r in rcpts {
                        if let Some(addr) = r["email"].as_str() {
                            recipients.push(json!({
                                "email": addr,
                                "delivered": "unknown",
                                "state": "queued",
                                "smtpReply": "",
                                "displayed": "unknown"
                            }));
                        }
                    }
                }
                let overall = if recipients.is_empty() {
                    "submitted"
                } else if recipients.iter().any(|r| r["state"] == "failed") {
                    "failed"
                } else if recipients.iter().any(|r| r["state"] == "deferred") {
                    "deferred"
                } else if recipients.iter().all(|r| r["state"] == "delivered") {
                    "delivered"
                } else {
                    "queued"
                };
                json!({
                    "id": sub["id"],
                    "emailId": email_id,
                    "subject": meta.and_then(|m| m["subject"].as_str()).unwrap_or("(Submitted message)"),
                    "messageId": meta.map(|m| m["messageId"].clone()).unwrap_or(Value::Null),
                    "sendAt": sub["sendAt"],
                    "undoStatus": sub["undoStatus"],
                    "mailFrom": sub["envelope"]["mailFrom"]["email"].as_str().unwrap_or(&app.email),
                    "overall": overall,
                    "recipients": recipients
                })
            })
            .collect();

        Ok(json!({
            "supported": true,
            "submissions": formatted,
            "note": "Submitted or 250 Queued indicates server handoff; inspect per-recipient SMTP replies for deferred (4xx) or rejected (5xx) outcomes."
        }))
    }
    .await;
    res.map(Json).map_err(Failure::backend)
}

fn jmap_error_kind<'a>(out: &'a Value, call: &str) -> Option<(&'a str, &'a str)> {
    let row = out["methodResponses"]
        .as_array()?
        .iter()
        .find(|r| r[2].as_str() == Some(call))?;
    if row[0].as_str() == Some("error") {
        Some((
            row[1]["type"].as_str().unwrap_or("error"),
            row[1]["description"].as_str().unwrap_or(""),
        ))
    } else {
        None
    }
}

pub async fn admin_diagnostics(
    State(gateway): State<Arc<Gateway>>,
    Extension(app): Extension<Arc<App>>,
) -> Result<Json<Value>, Failure> {
    let res = async {
        let s = app.session().await?;
        let gateway_info = json!({
            "mode": gateway.signin_mode(),
            "organizationName": gateway.org_name,
            "organizationDomain": gateway.domain,
            "publicOrigin": gateway.origin,
            "jmapOrigin": gateway.jmap.origin().ascii_serialization(),
            "oauthScopes": gateway.oauth.as_ref().map(|f| f.requested_scopes()),
            "sessionTimeoutMinutes": gateway.session_secs / 60,
            "allowAttachmentDownloads": gateway.allow_attachment_downloads,
            "sendingPolicy": if gateway.allowed.iter().any(|a| a == "*") {
                "all-external-permitted"
            } else {
                "restricted-allowlist"
            },
            "allowedRecipientsCount": gateway.allowed.len(),
            "attachmentLimits": {
                "maxCount": gateway.attachments.count,
                "maxEachBytes": gateway.attachments.each_bytes,
                "maxTotalBytes": gateway.attachments.total_bytes
            },
            "activeSessions": gateway.active_session_count(),
            "maxSessions": tenant::MAX_SESSIONS_LIMIT,
            "sessionCapabilities": s.capabilities
        });

        // Stalwart 1.2.4 accepts `urn:stalwart:jmap` in `using` on `/jmap/` without listing it
        // in `/jmap/session` `capabilities`, and uses standard method names (`Domain/get`, etc.)
        // inside back-references (`#ids.name`).
        let probe = s
            .call_using(
                &[CORE, STALWART],
                json!([
                    ["x:Domain/query", { "limit": 50 }, "dq"],
                    [
                        "x:Domain/get",
                        {
                            "#ids": {
                                "resultOf": "dq",
                                "name": "x:Domain/query",
                                "path": "/ids"
                            },
                            "properties": ["id", "name", "description"]
                        },
                        "dg"
                    ],
                    ["x:QueuedMessage/query", { "calculateTotal": true, "limit": 25 }, "qq"],
                    [
                        "x:QueuedMessage/get",
                        {
                            "#ids": {
                                "resultOf": "qq",
                                "name": "x:QueuedMessage/query",
                                "path": "/ids"
                            },
                            "properties": [
                                "id",
                                "createdAt",
                                "nextRetry",
                                "returnPath",
                                "recipients",
                                "size",
                                "priority"
                            ]
                        },
                        "qg"
                    ],
                    ["x:Account/query", { "calculateTotal": true, "limit": 50 }, "aq"],
                    ["x:DkimSignature/query", { "limit": 25 }, "kq"],
                    [
                        "x:DkimSignature/get",
                        {
                            "#ids": {
                                "resultOf": "kq",
                                "name": "x:DkimSignature/query",
                                "path": "/ids"
                            },
                            "properties": ["id", "domain", "selector", "algorithm"]
                        },
                        "kg"
                    ],
                    ["x:Certificate/query", { "calculateTotal": true, "limit": 50 }, "cq"],
                    ["x:OAuthClient/query", { "calculateTotal": true, "limit": 50 }, "oq"]
                ]),
            )
            .await;

        let Ok(out) = probe else {
            return Ok(json!({
                "gateway": gateway_info,
                "admin": {
                    "authorized": false,
                    "reason": "Management probe could not be executed with the current user-delegated token."
                }
            }));
        };

        // Check whether the user/token actually has management permission on any admin object
        let domain_ok = jmap_error_kind(&out, "dq").is_none();
        let queue_ok = jmap_error_kind(&out, "qq").is_none();
        let account_ok = jmap_error_kind(&out, "aq").is_none();

        if !domain_ok && !queue_ok && !account_ok {
            let reason = jmap_error_kind(&out, "dq")
                .or_else(|| jmap_error_kind(&out, "qq"))
                .map(|(kind, desc)| {
                    if desc.is_empty() {
                        format!(
                            "Delegated session lacks Stalwart administrative permission ({kind}). Standard mail tokens only carry mail scope."
                        )
                    } else {
                        format!("Stalwart denied management query ({kind}): {desc}")
                    }
                })
                .unwrap_or_else(|| {
                    "Sign in with an authorized administrator session or use Stalwart WebAdmin.".to_owned()
                });
            return Ok(json!({
                "gateway": gateway_info,
                "admin": {
                    "authorized": false,
                    "reason": reason
                }
            }));
        }

        let domains: Vec<Value> = method(&out, "dg", "x:Domain/get")
            .ok()
            .and_then(|v| v["list"].as_array())
            .map(|list| {
                list.iter()
                    .map(|d| {
                        json!({
                            "id": d["id"],
                            "name": d["name"],
                            "description": d["description"]
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let query_count = |call: &str, name: &str| -> Option<u64> {
            let v = method(&out, call, name).ok()?;
            v["total"]
                .as_u64()
                .or_else(|| v["ids"].as_array().map(|a| a.len() as u64))
        };

        let queue_total = query_count("qq", "x:QueuedMessage/query").unwrap_or(0);

        let queued_messages: Vec<Value> = method(&out, "qg", "x:QueuedMessage/get")
            .ok()
            .and_then(|v| v["list"].as_array())
            .map(|list| {
                list.iter()
                    .map(|q| {
                        let recipient_count = q["recipients"]
                            .as_object()
                            .map(|m| m.len())
                            .or_else(|| q["recipients"].as_array().map(|a| a.len()))
                            .unwrap_or(0);
                        // Avoid exposing full message bodies or unrelated private envelope details beyond operational summary
                        json!({
                            "id": q["id"],
                            "createdAt": q["createdAt"],
                            "nextRetry": q["nextRetry"],
                            "returnPath": q["returnPath"],
                            "recipientCount": recipient_count,
                            "size": q["size"],
                            "priority": q["priority"]
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let accounts_total = query_count("aq", "x:Account/query");

        let dkim_signatures: Vec<Value> = method(&out, "kg", "x:DkimSignature/get")
            .ok()
            .and_then(|v| v["list"].as_array())
            .map(|list| {
                list.iter()
                    .map(|k| {
                        json!({
                            "id": k["id"],
                            "domain": k["domain"],
                            "selector": k["selector"],
                            "algorithm": k["algorithm"]
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let certificates_total = query_count("cq", "x:Certificate/query");

        let oauth_clients_total = query_count("oq", "x:OAuthClient/query");

        Ok(json!({
            "gateway": gateway_info,
            "admin": {
                "authorized": true,
                "permissions": {
                    "domains": domain_ok,
                    "queue": queue_ok,
                    "accounts": account_ok
                },
                "domains": domains,
                "accountsTotal": accounts_total,
                "dkimSignatures": dkim_signatures,
                "certificatesTotal": certificates_total,
                "oauthClientsTotal": oauth_clients_total,
                "queue": {
                    "total": queue_total,
                    "messages": queued_messages
                }
            }
        }))
    }
    .await;
    res.map(Json).map_err(Failure::backend)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_classification() {
        assert_eq!(classify_delivery("yes", "250 2.0.0 Ok"), "delivered");
        assert_eq!(classify_delivery("no", "550 5.1.1 User unknown"), "failed");
        assert_eq!(
            classify_delivery("queued", "451 4.4.1 Temporary failure"),
            "deferred"
        );
        assert_eq!(classify_delivery("queued", "250 2.0.0 Queued"), "queued");
        assert_eq!(
            classify_delivery("unknown", "554 Transaction failed"),
            "failed"
        );
    }

    #[test]
    fn directory_dedup_and_filtering() {
        let mut entries = Vec::new();
        let mut seen = std::collections::HashSet::new();
        push_contact(
            &mut entries,
            &mut seen,
            "ali",
            "Alice Example",
            "alice@alpha.test",
            "directory",
        );
        push_contact(
            &mut entries,
            &mut seen,
            "ali",
            "Duplicate Alice",
            "ALICE@alpha.test",
            "recent",
        );
        push_contact(
            &mut entries,
            &mut seen,
            "ali",
            "Bob Example",
            "bob@beta.test",
            "directory",
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].email, "alice@alpha.test");
        assert_eq!(entries[0].source, "directory");
    }
}
