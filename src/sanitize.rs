//! Safe HTML-to-plain-text conversion and JMAP security header formatting.
//! Sovereign Mail never renders HTML or remote images in the browser; when an
//! incoming message only provides `text/html`, this module extracts clean,
//! readable plain text server-side.

pub fn html_to_plain_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len().min(32_768));
    let bytes = html.as_bytes();
    let mut i = 0;
    let mut skip_until: Option<&'static [u8]> = None;

    while i < bytes.len() {
        if let Some(closing) = skip_until {
            if bytes[i..].len() >= closing.len()
                && bytes[i..i + closing.len()].eq_ignore_ascii_case(closing)
            {
                i += closing.len();
                skip_until = None;
            } else {
                i += 1;
            }
            continue;
        }

        if bytes[i] == b'<' {
            if bytes[i..].starts_with(b"<!--") {
                if let Some(end) = html[i + 4..].find("-->") {
                    i += 4 + end + 3;
                    continue;
                } else {
                    break;
                }
            }
            let Some(rel_end) = html[i..].find('>') else {
                break;
            };
            let tag_inner = html[i + 1..i + rel_end].trim();
            i += rel_end + 1;

            let is_closing = tag_inner.starts_with('/');
            let tag_body = tag_inner.trim_start_matches('/').trim();
            let tag_name = tag_body
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();

            if !is_closing {
                match tag_name.as_str() {
                    "script" => {
                        skip_until = Some(b"</script>");
                        continue;
                    }
                    "style" => {
                        skip_until = Some(b"</style>");
                        continue;
                    }
                    "head" => {
                        skip_until = Some(b"</head>");
                        continue;
                    }
                    "br" | "hr" => {
                        push_newline(&mut out, 1);
                        continue;
                    }
                    "li" => {
                        push_newline(&mut out, 1);
                        out.push_str("• ");
                        continue;
                    }
                    "p" | "div" | "section" | "article" | "header" | "footer" | "blockquote"
                    | "pre" | "table" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        push_newline(&mut out, 2);
                        continue;
                    }
                    "td" | "th" => {
                        if !out.ends_with([' ', '\n', '\t']) {
                            out.push('\t');
                        }
                        continue;
                    }
                    _ => {}
                }
            } else if matches!(
                tag_name.as_str(),
                "p" | "div"
                    | "section"
                    | "article"
                    | "blockquote"
                    | "pre"
                    | "table"
                    | "ul"
                    | "ol"
                    | "h1"
                    | "h2"
                    | "h3"
                    | "h4"
                    | "h5"
                    | "h6"
            ) {
                push_newline(&mut out, 2);
            } else if tag_name == "tr" || tag_name == "li" {
                push_newline(&mut out, 1);
            }
            continue;
        }

        if bytes[i] == b'&'
            && let Some((decoded, consumed)) = decode_entity(&html[i..])
        {
            out.push_str(&decoded);
            i += consumed;
            continue;
        }

        let ch = html[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
        if ch.is_ascii_whitespace() {
            if !out.ends_with([' ', '\n', '\t']) {
                out.push(' ');
            }
        } else if !ch.is_control() {
            out.push(ch);
        }
    }

    collapse_whitespace(&out)
}

fn push_newline(out: &mut String, max_consecutive: usize) {
    while out.ends_with(' ') || out.ends_with('\t') {
        out.pop();
    }
    let trailing = out.chars().rev().take_while(|&c| c == '\n').count();
    if !out.is_empty() && trailing < max_consecutive {
        for _ in trailing..max_consecutive {
            out.push('\n');
        }
    }
}

fn decode_entity(slice: &str) -> Option<(String, usize)> {
    let semi = slice.as_bytes().iter().take(12).position(|&b| b == b';')?;
    let entity = &slice[1..semi];
    let consumed = semi + 1;
    let decoded = match entity {
        "amp" | "AMP" => "&".to_owned(),
        "lt" | "LT" => "<".to_owned(),
        "gt" | "GT" => ">".to_owned(),
        "quot" | "QUOT" => "\"".to_owned(),
        "apos" | "#39" | "#039" => "'".to_owned(),
        "nbsp" | "NBSP" => " ".to_owned(),
        "ndash" => "–".to_owned(),
        "mdash" => "—".to_owned(),
        "bull" => "•".to_owned(),
        "copy" => "©".to_owned(),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            let code = u32::from_str_radix(&entity[2..], 16).ok()?;
            let ch = char::from_u32(code)?;
            if ch.is_control() && ch != '\n' {
                return Some((String::new(), consumed));
            }
            ch.to_string()
        }
        _ if entity.starts_with('#') => {
            let code: u32 = entity[1..].parse().ok()?;
            let ch = char::from_u32(code)?;
            if ch.is_control() && ch != '\n' {
                return Some((String::new(), consumed));
            }
            ch.to_string()
        }
        _ => return None,
    };
    Some((decoded, consumed))
}

fn collapse_whitespace(s: &str) -> String {
    let mut lines = Vec::new();
    let mut blank_run = 0usize;
    for line in s.lines() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !lines.is_empty() {
                lines.push("");
            }
        } else {
            blank_run = 0;
            lines.push(trimmed);
        }
    }
    while lines.last() == Some(&"") {
        lines.pop();
    }
    lines.join("\n")
}

/// Parses an RFC 8601 `Authentication-Results` header string into clean SPF, DKIM, and DMARC verdicts.
pub fn parse_auth_verdicts(auth_results: &str) -> serde_json::Value {
    let lower = auth_results.to_ascii_lowercase();
    let extract = |method: &str| -> &'static str {
        let needle = format!("{method}=");
        let Some(pos) = lower.find(&needle) else {
            return "none";
        };
        let rest = &lower[pos + needle.len()..];
        let token: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        match token.as_str() {
            "pass" => "pass",
            "fail" | "hardfail" => "fail",
            "softfail" => "softfail",
            "neutral" => "neutral",
            "temperror" => "temperror",
            "permerror" => "permerror",
            "policy" => "policy",
            "none" => "none",
            _ => "unknown",
        }
    };
    serde_json::json!({
        "spf": extract("spf"),
        "dkim": extract("dkim"),
        "dmarc": extract("dmarc")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_scripts_styles_and_decodes_entities() {
        let raw = "<html><head><title>Secret</title><style>body{color:red}</style></head>\
                   <body><h1>Quarterly &amp; Annual</h1><script>alert(1)</script>\
                   <p>Hello&nbsp;<b>Alice</b> &lt;alice@alpha.test&gt;!</p>\
                   <ul><li>First</li><li>Second</li></ul></body></html>";
        let plain = html_to_plain_text(raw);
        assert!(!plain.contains("alert(1)"));
        assert!(!plain.contains("color:red"));
        assert!(plain.contains("Quarterly & Annual"));
        assert!(plain.contains("Hello Alice <alice@alpha.test>!"));
        assert!(plain.contains("• First"));
        assert!(plain.contains("• Second"));
    }

    #[test]
    fn parses_authentication_results_verdicts() {
        let header = "mail.alpha.test; spf=pass smtp.mailfrom=beta.test; dkim=pass header.d=beta.test; dmarc=fail";
        let v = parse_auth_verdicts(header);
        assert_eq!(v["spf"], "pass");
        assert_eq!(v["dkim"], "pass");
        assert_eq!(v["dmarc"], "fail");
    }
}
