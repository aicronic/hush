//! Secret detection: known token formats first, then assignments and
//! high-entropy strings.

use regex::Regex;
use std::sync::OnceLock;

/// How aggressively to look for secrets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Known formats, `key = value` assignments and high-entropy tokens.
    /// Used on text the user pasted or typed.
    Paste,
    /// Known formats and `key = value` assignments, without guessing at
    /// unlabelled strings. Used in place of `Paste` when guessing is off.
    Labelled,
    /// Known formats only. Used on tool output, where hashes, ids and
    /// lockfile checksums would otherwise be mangled.
    Strict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub start: usize,
    pub end: usize,
    /// Short label for the kind of secret, e.g. `stripe`.
    pub kind: &'static str,
    /// Suggested vault name, e.g. `STRIPE_SECRET_KEY`.
    pub name: String,
}

struct Pattern {
    kind: &'static str,
    name: &'static str,
    re: Regex,
    /// Capture group holding the secret (0 = whole match).
    group: usize,
}

fn patterns() -> &'static Vec<Pattern> {
    static P: OnceLock<Vec<Pattern>> = OnceLock::new();
    P.get_or_init(|| {
        let p = |kind, name, re: &str, group| Pattern {
            kind,
            name,
            re: Regex::new(re).expect("valid pattern"),
            group,
        };
        vec![
            p(
                "private-key",
                "PRIVATE_KEY",
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                0,
            ),
            p("anthropic", "ANTHROPIC_API_KEY", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", 0),
            p("openai", "OPENAI_API_KEY", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}", 0),
            p("stripe", "STRIPE_SECRET_KEY", r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}", 0),
            p("stripe-webhook", "STRIPE_WEBHOOK_SECRET", r"\bwhsec_[A-Za-z0-9]{24,}", 0),
            p("github", "GITHUB_TOKEN", r"\bgh[pousr]_[A-Za-z0-9]{36,}", 0),
            p("github", "GITHUB_TOKEN", r"\bgithub_pat_[A-Za-z0-9_]{50,}", 0),
            p("gitlab", "GITLAB_TOKEN", r"\bglpat-[A-Za-z0-9_\-]{20,}", 0),
            p("aws", "AWS_ACCESS_KEY_ID", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", 0),
            p("slack", "SLACK_TOKEN", r"\bxox[abeprs]-[A-Za-z0-9\-]{10,}", 0),
            p("google", "GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z_\-]{35}", 0),
            p("groq", "GROQ_API_KEY", r"\bgsk_[A-Za-z0-9]{40,}", 0),
            p("xai", "XAI_API_KEY", r"\bxai-[A-Za-z0-9]{40,}", 0),
            p("huggingface", "HF_TOKEN", r"\bhf_[A-Za-z0-9]{30,}", 0),
            p("npm", "NPM_TOKEN", r"\bnpm_[A-Za-z0-9]{36}", 0),
            p("sendgrid", "SENDGRID_API_KEY", r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}", 0),
            p("twilio", "TWILIO_API_KEY", r"\bSK[0-9a-f]{32}\b", 0),
            p("resend", "RESEND_API_KEY", r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}", 0),
            p("supabase", "SUPABASE_KEY", r"\bsb_(?:secret|publishable)_[A-Za-z0-9_\-]{20,}", 0),
            p("neon", "NEON_API_KEY", r"\bnapi_[A-Za-z0-9]{40,}", 0),
            // Cloudflare's prefixed formats: prefix, 40 characters, 8-character checksum.
            p("cloudflare-account-token", "CLOUDFLARE_API_TOKEN", r"\bcfat_[A-Za-z0-9_\-]{40,}", 0),
            p("cloudflare-user-token", "CLOUDFLARE_API_TOKEN", r"\bcfut_[A-Za-z0-9_\-]{40,}", 0),
            p("cloudflare-global-key", "CLOUDFLARE_API_KEY", r"\bcfk_[A-Za-z0-9_\-]{40,}", 0),
            p("cloudflare-access", "CF_ACCESS_CLIENT_SECRET", r"\bcfast_[A-Za-z0-9_\-]{40,}", 0),
            p(
                "jwt",
                "JWT",
                r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
                0,
            ),
            p(
                "url-password",
                "URL_PASSWORD",
                r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:([^\s@/]{6,})@",
                1,
            ),
        ]
    })
}

fn assignment() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r#"(?i)\b([A-Za-z0-9_\-]*(?:api[_\-]?key|secret|token|passw(?:or)?d|pwd|credential|auth)[A-Za-z0-9_\-]*)["']?\s*[:=]\s*["']?([^\s"'`,;]{12,})"#,
        )
        .unwrap()
    })
}

fn bare_token() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_=\-]{32,}").unwrap())
}

fn preceding_name() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"([A-Za-z_][A-Za-z0-9_]*)["']?\s*[:=]\s*["']?$"#).unwrap())
}

/// Shannon entropy in bits per character.
pub fn entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn looks_random(s: &str) -> bool {
    let digits = s.bytes().any(|b| b.is_ascii_digit());
    let lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let classes = digits as u8 + lower as u8 + upper as u8;
    classes >= 2 && entropy(s) >= 3.5
}

/// Values that are references to a secret rather than the secret itself:
/// `process.env.API_KEY`, `$TOKEN`, `os.getenv("X")`, `<your-key-here>`.
fn looks_like_code(value: &str) -> bool {
    let dotted = value.contains('.')
        && value
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !part.as_bytes()[0].is_ascii_digit())
        && value.split('.').count() <= 4
        && value.split('.').any(|part| part.len() <= 12 && part.bytes().all(|b| b.is_ascii_lowercase()));
    dotted
        || value.starts_with(['$', '<', '{', '[', '('])
        || value.contains('(')
        || value.contains("...")
}

/// Turn an identifier found next to a secret into a vault name.
fn env_name(raw: &str) -> Option<String> {
    let name: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .collect();
    let name = name.trim_matches('_').to_string();
    if name.len() < 3 || name.len() > 64 || name.chars().next()?.is_ascii_digit() {
        return None;
    }
    Some(name)
}

/// The kind of a value that is, as a whole, one known token format.
pub fn classify(value: &str) -> Option<&'static str> {
    find(value, Mode::Strict)
        .into_iter()
        .find(|f| f.start == 0 && f.end == value.len())
        .map(|f| f.kind)
}

/// What an agent needs to know to use a secret of this kind correctly, where
/// the obvious approach fails. Shown next to the secret's name; it must not
/// depend on the value.
pub fn hint(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "cloudflare-account-token" => "Cloudflare account-owned API token (53 characters is correct). Send as `Authorization: Bearer`. Verify with GET /client/v4/accounts/<account_id>/tokens/verify; /user/tokens/verify answers \"Invalid API Token\" for this kind. GET /client/v4/accounts lists the account id. wrangler needs CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID.",
        "cloudflare-user-token" => "Cloudflare user API token (53 characters is correct). Send as `Authorization: Bearer`. Verify with GET /client/v4/user/tokens/verify.",
        "cloudflare-global-key" => "Cloudflare Global API Key, not a bearer token. Send as `X-Auth-Key` together with `X-Auth-Email`.",
        "cloudflare-access" => "Cloudflare Access service token secret. Send as `CF-Access-Client-Secret` together with `CF-Access-Client-Id`.",
        _ => return None,
    })
}

pub fn find(text: &str, mode: Mode) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();

    for p in patterns() {
        for caps in p.re.captures_iter(text) {
            let m = caps.get(p.group).unwrap();
            // An assignment such as `STRIPE_KEY=sk_live_...` names the secret
            // better than the generic label does.
            let name = preceding_name()
                .captures(&text[..m.start()])
                .and_then(|c| env_name(c.get(1).unwrap().as_str()))
                .filter(|n| n.len() >= 4 && n.contains('_'))
                .unwrap_or_else(|| p.name.to_string());
            out.push(Finding { start: m.start(), end: m.end(), kind: p.kind, name });
        }
    }

    if mode != Mode::Strict {
        for caps in assignment().captures_iter(text) {
            let v = caps.get(2).unwrap();
            let value = v.as_str();
            let key = caps.get(1).unwrap().as_str().to_ascii_lowercase();
            // A password need not look random; other values must.
            let is_password = key.contains("passw") || key.contains("pwd");
            if value.starts_with("{{tightlip:") || looks_like_code(value) {
                continue;
            }
            if !is_password && !(looks_random(value) && value.bytes().any(|b| b.is_ascii_digit())) {
                continue;
            }
            let name = env_name(caps.get(1).unwrap().as_str()).unwrap_or_else(|| "SECRET".into());
            out.push(Finding { start: v.start(), end: v.end(), kind: "assignment", name });
        }
    }
    if mode == Mode::Paste {
        for m in bare_token().find_iter(text) {
            let s = m.as_str();
            let all_hex = s.bytes().all(|b| b.is_ascii_hexdigit());
            // Hex digests (git shas, checksums) are common and rarely secret.
            if all_hex || s.contains('/') && !s.contains('+') && entropy(s) < 4.5 {
                continue;
            }
            if entropy(s) >= 4.3 && looks_random(s) {
                out.push(Finding {
                    start: m.start(),
                    end: m.end(),
                    kind: "high-entropy",
                    name: "SECRET".into(),
                });
            }
        }
    }

    // Earlier patterns are more specific: keep them when findings overlap.
    let mut kept: Vec<Finding> = Vec::new();
    for f in out {
        if !kept.iter().any(|k| f.start < k.end && k.start < f.end) {
            kept.push(f);
        }
    }
    kept.sort_by_key(|f| f.start);
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str, mode: Mode) -> Vec<(&'static str, String, String)> {
        find(text, mode)
            .into_iter()
            .map(|f| (f.kind, f.name.clone(), text[f.start..f.end].to_string()))
            .collect()
    }

    #[test]
    fn known_formats() {
        let key = format!("sk_live_{}", "a1B2c3D4e5F6g7H8i9J0k1L2");
        let got = kinds(&format!("use {key} for billing"), Mode::Strict);
        assert_eq!(got, vec![("stripe", "STRIPE_SECRET_KEY".to_string(), key)]);
    }

    #[test]
    fn cloudflare_prefixed_tokens() {
        let body = format!("{}{}", "a1B2c3D4e5F6g7H8i9J0".repeat(2), "0a1b2c3d");
        for (prefix, kind, name) in [
            ("cfat_", "cloudflare-account-token", "CLOUDFLARE_API_TOKEN"),
            ("cfut_", "cloudflare-user-token", "CLOUDFLARE_API_TOKEN"),
            ("cfk_", "cloudflare-global-key", "CLOUDFLARE_API_KEY"),
            ("cfast_", "cloudflare-access", "CF_ACCESS_CLIENT_SECRET"),
        ] {
            let token = format!("{prefix}{body}");
            let got = kinds(&format!("my cf token: {token} | thanks"), Mode::Paste);
            assert_eq!(got, vec![(kind, name.to_string(), token.clone())]);
            assert_eq!(classify(&token), Some(kind));
            assert!(hint(kind).is_some());
        }
        assert_eq!(classify("q7Rz2Lx9Vb4Nc8Md1Kf6Hj3Gs5Dp0AwE"), None);
        assert_eq!(classify(&format!("x cfat_{body}")), None);
    }

    #[test]
    fn assignment_names_the_secret() {
        let key = format!("ghp_{}", "A".repeat(36));
        let got = kinds(&format!("DEPLOY_TOKEN={key}"), Mode::Strict);
        assert_eq!(got[0].1, "DEPLOY_TOKEN");
        assert_eq!(got[0].2, key);
    }

    #[test]
    fn url_password_only() {
        let got = kinds("postgres://app:hunter2hunter2@db.example.com/x", Mode::Strict);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].2, "hunter2hunter2");
    }

    #[test]
    fn pem_block() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END RSA PRIVATE KEY-----";
        let got = kinds(&format!("here:\n{pem}\nthanks"), Mode::Strict);
        assert_eq!(got[0].2, pem);
    }

    #[test]
    fn generic_assignment_in_paste_mode_only() {
        let text = "db_password: Xk9mQ2vL8pRw4TzN";
        assert_eq!(kinds(text, Mode::Strict).len(), 0);
        let got = kinds(text, Mode::Paste);
        assert_eq!(got[0].1, "DB_PASSWORD");
        assert_eq!(got[0].2, "Xk9mQ2vL8pRw4TzN");
    }

    #[test]
    fn password_without_digits() {
        let got = kinds("password = correct-horse-battery", Mode::Paste);
        assert_eq!(got[0].2, "correct-horse-battery");
    }

    #[test]
    fn ignores_ordinary_text() {
        for text in [
            "please refactor the authentication module and add tests",
            "commit 3f2a9c1b7d4e8f6a0b1c2d3e4f5a6b7c8d9e0f1a broke the build",
            "token = process.env.API_TOKEN_VALUE",
            "password: {{tightlip:DB_PASSWORD}}",
            "apiKey: os.getenv(\"STRIPE_API_KEY\")",
            "secret = config.stripe.webhookSecret",
            "auth_token=<paste-your-token-here>",
            "see /home/user/projects/app/src/components/Header.tsx",
        ] {
            assert_eq!(kinds(text, Mode::Paste), vec![], "{text}");
        }
    }

    #[test]
    fn guessing_off_keeps_labelled_and_known_secrets() {
        let link = "open https://example.com/share/q7Rz2Lx9Vb4Nc8Md1Kf6Hj3Gs5Dp0AwE please";
        assert_eq!(kinds(link, Mode::Paste).len(), 1);
        assert_eq!(kinds(link, Mode::Labelled), vec![]);
        assert_eq!(kinds("db_password: Xk9mQ2vL8pRw4TzN", Mode::Labelled).len(), 1);
        let key = format!("sk_live_{}", "a1B2c3D4e5F6g7H8i9J0k1L2");
        assert_eq!(kinds(&key, Mode::Labelled)[0].0, "stripe");
    }

    #[test]
    fn high_entropy_token() {
        let got = kinds("here it is: q7Rz2Lx9Vb4Nc8Md1Kf6Hj3Gs5Dp0AwE", Mode::Paste);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "high-entropy");
    }
}
