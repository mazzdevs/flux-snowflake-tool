use std::collections::{BTreeMap, BTreeSet};

use rsa::RsaPrivateKey;

use crate::auth::{account_parts, public_fingerprint};
use crate::diag::Report;
use crate::key::{self, ParsedKey};

pub const ACCOUNT: &str = "SNOWFLAKE_ACCOUNT";
pub const USER: &str = "SNOWFLAKE_USER";
pub const KEY_B64: &str = "SNOWFLAKE_PRIVATE_KEY_B64_DER";
pub const KEY_PEM: &str = "SNOWFLAKE_PRIVATE_KEY_PEM";
pub const ROLE: &str = "SNOWFLAKE_ROLE";
pub const WAREHOUSE: &str = "SNOWFLAKE_WAREHOUSE";
pub const DATABASE: &str = "SNOWFLAKE_DEV_DATABASE";
const KNOWN: [&str; 7] = [ACCOUNT, USER, KEY_B64, KEY_PEM, ROLE, WAREHOUSE, DATABASE];

#[derive(Default)]
pub struct Env {
    vars: BTreeMap<String, String>,
    non_utf8: BTreeSet<String>,
}

impl Env {
    pub fn from_process() -> Env {
        let mut env = Env::default();
        for (k, v) in std::env::vars_os() {
            let Some(name) = k.to_str() else { continue };
            match v.into_string() {
                Ok(value) => {
                    env.vars.insert(name.to_string(), value);
                }
                Err(_) => {
                    env.non_utf8.insert(name.to_string());
                }
            }
        }
        env
    }

    pub fn from_pairs(pairs: &[(&str, &str)]) -> Env {
        Env {
            vars: pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            non_utf8: BTreeSet::new(),
        }
    }
}

pub struct Config {
    pub account: String,
    pub host: String,
    pub user: String,
    pub key: RsaPrivateKey,
    pub key_source: &'static str,
    pub role: Option<String>,
    pub warehouse: Option<String>,
    pub database: Option<String>,
}

pub fn is_plain_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && s.len() <= 255
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

enum Scalar {
    Missing,
    Bad,
    Value(String),
}

/// Reads one variable and reports problems that apply to every variable.
fn scalar(env: &Env, name: &str, report: &mut Report, required: bool) -> Scalar {
    if env.non_utf8.contains(name) {
        report.error(
            Some(name),
            "value is not valid UTF-8",
            "re-set the variable with plain text",
        );
        return Scalar::Bad;
    }
    let Some(raw) = env.vars.get(name) else {
        if required {
            report.error(Some(name), "MISSING (not set in this environment)", "set it as an instance variable or secret and restart; an `export` in one shell does not reach other processes");
        }
        return Scalar::Missing;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        if required {
            report.error(
                Some(name),
                "is set but empty",
                "give it a value, or unset it if it is not needed",
            );
            return Scalar::Bad;
        }
        report.warn(
            Some(name),
            "is set but empty (treated as not set)",
            "give it a value, or unset it",
        );
        return Scalar::Missing;
    }
    if trimmed != raw {
        report.warn(
            Some(name),
            "has leading or trailing whitespace or a newline (ignored)",
            "remove the extra whitespace from the stored value",
        );
    }
    let quoted = trimmed.len() >= 2
        && (trimmed.starts_with('"') && trimmed.ends_with('"')
            || trimmed.starts_with('\'') && trimmed.ends_with('\''));
    if quoted {
        report.error(Some(name), "value is wrapped in quotes", "remove the surrounding quotes; shells and .env files add them, the stored value must not contain them");
        return Scalar::Bad;
    }
    if trimmed.chars().any(char::is_control) {
        report.error(
            Some(name),
            "contains control characters or a line break",
            "store the value on a single line without control characters",
        );
        return Scalar::Bad;
    }
    Scalar::Value(trimmed.to_string())
}

fn account(env: &Env, report: &mut Report) -> Option<(String, String)> {
    let Scalar::Value(value) = scalar(env, ACCOUNT, report, true) else {
        return None;
    };
    if value.contains("://") || value.contains('/') {
        report.error(Some(ACCOUNT), "looks like a URL", "use only the account identifier, for example orgname-accountname, without https:// or a path");
        return None;
    }
    if value.contains(['@', ':', ' ']) {
        report.error(
            Some(ACCOUNT),
            "contains characters that are not allowed (@ : or spaces)",
            "use only the account identifier, for example orgname-accountname",
        );
        return None;
    }
    match account_parts(&value) {
        Ok((host, _)) => {
            if value.to_lowercase().ends_with(".snowflakecomputing.com") {
                report.warn(
                    Some(ACCOUNT),
                    "includes .snowflakecomputing.com (accepted)",
                    "the identifier alone is the documented form",
                );
            }
            if value.contains('_') {
                report.warn(
                    Some(ACCOUNT),
                    "contains underscores; the host form uses hyphens (converted)",
                    "prefer the hyphenated identifier",
                );
            }
            report.ok(ACCOUNT, "set, valid endpoint form");
            Some((value, host))
        }
        Err(_) => {
            report.error(
                Some(ACCOUNT),
                "is not a valid account identifier",
                "use letters, digits, hyphens and dots, for example orgname-accountname",
            );
            None
        }
    }
}

fn user(env: &Env, report: &mut Report) -> Option<String> {
    let Scalar::Value(value) = scalar(env, USER, report, true) else {
        return None;
    };
    report.ok(USER, "set");
    Some(value)
}

fn describe(var: &str, parsed: &Result<ParsedKey, key::KeyError>, report: &mut Report) {
    match parsed {
        Ok(p) => {
            let bits = key::bits(&p.key);
            if bits < 2048 {
                report.warn(
                    Some(var),
                    format!("parsed RSA-{bits}; Snowflake expects 2048 bits or more"),
                    "generate a 2048-bit or larger RSA key",
                );
            } else {
                report.ok(var, format!("parsed RSA-{bits} PKCS8"));
            }
            if p.repaired {
                report.warn(Some(var), "PEM line breaks were lost or escaped as \\n; repaired for this tool", "store the key as base64 DER in SNOWFLAKE_PRIVATE_KEY_B64_DER, which survives env storage; other apps may not repair it");
            }
        }
        Err(e) => report.error(Some(var), e.msg.clone(), &e.fix),
    }
}

fn private_key(env: &Env, report: &mut Report) -> Option<(RsaPrivateKey, &'static str)> {
    let b64_scalar = scalar(env, KEY_B64, report, false);
    let pem_scalar = scalar_pem(env, report);
    if matches!(b64_scalar, Scalar::Bad) || matches!(pem_scalar, Scalar::Bad) {
        return None;
    }
    let b64 = match &b64_scalar {
        Scalar::Value(v) => Some(key::parse_b64_der(v)),
        _ => None,
    };
    let pem = match &pem_scalar {
        Scalar::Value(v) => Some(key::parse_pem(v)),
        _ => None,
    };
    for (name, parsed) in [(KEY_B64, &b64), (KEY_PEM, &pem)] {
        if let Some(p) = parsed {
            describe(name, p, report);
        }
    }
    // The base64 variable wins when set, matching the apps; never fall back silently.
    let ((chosen, name), other) = match (b64, pem) {
        (Some(b), other) => ((b, KEY_B64), other.map(|p| (p, KEY_PEM))),
        (None, Some(p)) => ((p, KEY_PEM), None),
        (None, None) => {
            report.error(None, "no private key: neither SNOWFLAKE_PRIVATE_KEY_B64_DER nor SNOWFLAKE_PRIVATE_KEY_PEM is set", "set SNOWFLAKE_PRIVATE_KEY_B64_DER (preferred) or SNOWFLAKE_PRIVATE_KEY_PEM as an instance secret");
            return None;
        }
    };
    let Ok(chosen) = chosen else {
        if let Some((Ok(_), other_name)) = &other {
            report.info(None, format!("{name} is used when set, so its error blocks the connection even though {other_name} parses; fix or unset {name}"));
        }
        return None;
    };
    match other {
        Some((Ok(o), _)) if public_fingerprint(&o.key) == public_fingerprint(&chosen.key) => {
            report.info(None, "both key variables are set and hold the same keypair");
        }
        Some((Ok(_), _)) => report.warn(
            None,
            format!("{KEY_B64} and {KEY_PEM} hold DIFFERENT keypairs; {name} is used"),
            "check which key is registered for the Snowflake user and remove the other variable",
        ),
        Some((Err(_), other_name)) => report.info(
            None,
            format!("{other_name} is also set but could not be parsed ({name} is used)"),
        ),
        None => {}
    }
    Some((chosen.key, name))
}

/// PEM values keep their inner newlines, so only the checks that do not touch them apply.
fn scalar_pem(env: &Env, report: &mut Report) -> Scalar {
    if env.non_utf8.contains(KEY_PEM) {
        report.error(
            Some(KEY_PEM),
            "value is not valid UTF-8",
            "re-set the variable with plain text",
        );
        return Scalar::Bad;
    }
    let Some(raw) = env.vars.get(KEY_PEM) else {
        return Scalar::Missing;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        report.warn(
            Some(KEY_PEM),
            "is set but empty (treated as not set)",
            "give it a value, or unset it",
        );
        return Scalar::Missing;
    }
    if trimmed.len() >= 2
        && (trimmed.starts_with('"') && trimmed.ends_with('"')
            || trimmed.starts_with('\'') && trimmed.ends_with('\''))
    {
        report.error(
            Some(KEY_PEM),
            "value is wrapped in quotes",
            "remove the surrounding quotes from the stored value",
        );
        return Scalar::Bad;
    }
    Scalar::Value(trimmed.to_string())
}

fn optional(
    env: &Env,
    name: &str,
    missing_note: &str,
    fix: &str,
    report: &mut Report,
) -> Option<String> {
    match scalar(env, name, report, false) {
        Scalar::Value(v) => {
            if is_plain_identifier(&v) {
                report.ok(name, "set");
            } else {
                report.info(
                    Some(name),
                    "set (not a plain identifier; sent as given, quoted names are case-sensitive)",
                );
            }
            Some(v)
        }
        Scalar::Missing => {
            if !env.vars.contains_key(name) && !env.non_utf8.contains(name) {
                report.warn(Some(name), format!("not set: {missing_note}"), fix);
            }
            None
        }
        Scalar::Bad => None,
    }
}

fn stray_variables(env: &Env, report: &mut Report) {
    let mut ignored = Vec::new();
    for name in env.vars.keys().chain(env.non_utf8.iter()) {
        if !name.to_uppercase().starts_with("SNOWFLAKE_") || KNOWN.contains(&name.as_str()) {
            continue;
        }
        if let Some(expected) = KNOWN.iter().find(|k| k.eq_ignore_ascii_case(name)) {
            report.warn(None, format!("found `{name}`; variable names are case-sensitive and this tool reads `{expected}`"), "rename the variable");
        } else if name == "SNOWFLAKE_PRIVATE_KEY" || name == "SNOWFLAKE_PRIVATE_KEY_PATH" {
            report.warn(
                None,
                format!("`{name}` is not read by this tool"),
                "use SNOWFLAKE_PRIVATE_KEY_B64_DER or SNOWFLAKE_PRIVATE_KEY_PEM",
            );
        } else if name == "SNOWFLAKE_PASSWORD" {
            report.warn(
                None,
                "`SNOWFLAKE_PASSWORD` is not used; this tool authenticates with a key pair only",
                "use the key variables",
            );
        } else {
            ignored.push(name.as_str());
        }
    }
    if !ignored.is_empty() {
        report.info(
            None,
            format!(
                "other SNOWFLAKE* variables are present and ignored: {}",
                ignored.join(", ")
            ),
        );
    }
}

pub fn load(env: &Env) -> (Report, Option<Config>) {
    let mut report = Report::default();
    let acct = account(env, &mut report);
    let usr = user(env, &mut report);
    let key = private_key(env, &mut report);
    let role = optional(
        env,
        ROLE,
        "Snowflake uses the user's default role",
        "set SNOWFLAKE_ROLE to the role this instance should use if the user's default is not the right one",
        &mut report,
    );
    let warehouse = optional(
        env,
        WAREHOUSE,
        "Snowflake uses the user's default warehouse, and queries fail if there is none",
        "set SNOWFLAKE_WAREHOUSE to a warehouse the role can use; without a default warehouse, queries fail",
        &mut report,
    );
    let database = optional(
        env,
        DATABASE,
        "`check --check-database` and the default database for queries are unavailable",
        "set SNOWFLAKE_DEV_DATABASE to enable `check --check-database` and a default database for queries and listings",
        &mut report,
    );
    if let Some(db) = &database
        && !is_plain_identifier(db)
    {
        report.warn(
            Some(DATABASE),
            "is not a plain identifier, so `--check-database` and queries cannot use it",
            "use letters, digits, _ and $ only, starting with a letter or _",
        );
    }
    stray_variables(env, &mut report);
    let config = match (acct, usr, key) {
        (Some((account, host)), Some(user), Some((key, key_source))) if !report.has_errors() => {
            Some(Config {
                account,
                host,
                user,
                key,
                key_source,
                role,
                warehouse,
                database,
            })
        }
        _ => None,
    };
    (report, config)
}
