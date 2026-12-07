mod common;
use common::*;
use flux_snowflake_tool::diag::Level;
use flux_snowflake_tool::env::load;

fn report_text(changes: &[(&str, Option<&str>)]) -> (String, bool) {
    let (report, config) = load(&env_with(changes));
    (report.render(), config.is_some())
}

#[test]
fn good_env_is_ready_and_masked() {
    let (report, config) = load(&env_with(&[]));
    assert!(config.is_some());
    assert_eq!(report.count(Level::Error), 0);
    assert_no_secrets(&report.render());
}

#[test]
fn missing_required_variables_are_named() {
    for name in ["SNOWFLAKE_ACCOUNT", "SNOWFLAKE_USER"] {
        let (text, ready) = report_text(&[(name, None)]);
        assert!(!ready);
        assert!(text.contains(&format!("[error] {name}: MISSING")), "{text}");
        assert!(text.contains("fix:"));
    }
    let (text, ready) = report_text(&[("SNOWFLAKE_PRIVATE_KEY_B64_DER", None)]);
    assert!(!ready);
    assert!(
        text.contains("neither SNOWFLAKE_PRIVATE_KEY_B64_DER nor SNOWFLAKE_PRIVATE_KEY_PEM"),
        "{text}"
    );
}

#[test]
fn empty_quoted_and_multiline_values_are_rejected() {
    let cases: [(&str, &str, &str); 6] = [
        ("SNOWFLAKE_ACCOUNT", "   ", "is set but empty"),
        ("SNOWFLAKE_USER", "\"someone\"", "wrapped in quotes"),
        ("SNOWFLAKE_USER", "'someone'", "wrapped in quotes"),
        ("SNOWFLAKE_USER", "some\none", "control characters"),
        ("SNOWFLAKE_ACCOUNT", "org-acct\tx", "control characters"),
        (
            "SNOWFLAKE_PRIVATE_KEY_PEM",
            "\"-----BEGIN PRIVATE KEY-----\"",
            "wrapped in quotes",
        ),
    ];
    for (name, value, expect) in cases {
        let (text, ready) = report_text(&[(name, Some(value))]);
        assert!(!ready, "{name}");
        assert!(text.contains(expect), "{name}: {text}");
        assert!(!text.contains("someone"));
    }
}

#[test]
fn whitespace_around_values_is_a_warning_only() {
    let (text, ready) = report_text(&[("SNOWFLAKE_USER", Some("svc.user\n"))]);
    assert!(ready);
    assert!(
        text.contains("[warn]") && text.contains("leading or trailing whitespace"),
        "{text}"
    );
}

#[test]
fn account_problems_have_specific_messages() {
    let cases: [(&str, &str, bool); 6] = [
        (
            "https://org-acct.snowflakecomputing.com",
            "looks like a URL",
            false,
        ),
        ("org-acct/extra", "looks like a URL", false),
        ("user@org-acct", "characters that are not allowed", false),
        ("-bad-", "not a valid account identifier", false),
        (
            "org-acct.snowflakecomputing.com",
            "includes .snowflakecomputing.com",
            true,
        ),
        ("org_acct", "contains underscores", true),
    ];
    for (value, expect, ready_expected) in cases {
        let (text, ready) = report_text(&[("SNOWFLAKE_ACCOUNT", Some(value))]);
        assert_eq!(ready, ready_expected, "{value}");
        assert!(text.contains(expect), "{value}: {text}");
    }
}

#[test]
fn private_key_problems_have_specific_fixes() {
    let k = keys();
    let escaped = k.pem.trim().replace('\n', "\\n");
    let collapsed: String = k.pem.split_whitespace().collect::<Vec<_>>().join(" ");
    let truncated = &k.pem[..k.pem.len() / 2];
    let b64_of_pem = base64_of(&k.pem);
    let armored = |label: &str, body: &str| {
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    };
    let fake_label = |label: &str| armored(label, "AAAA");
    let pem_cases: Vec<(String, &str)> = vec![
        (k.pkcs1_pem.clone(), "PKCS1"),
        (fake_label("ENCRYPTED PRIVATE KEY"), "encrypted"),
        (fake_label("EC PRIVATE KEY"), "EC key"),
        (fake_label("PUBLIC KEY"), "PUBLIC key"),
        ("not a key at all".to_string(), "no -----BEGIN"),
        (truncated.to_string(), "no matching END"),
        (armored("PRIVATE KEY", "!!!!"), "not valid base64"),
    ];
    for (value, expect) in pem_cases {
        let (text, ready) = report_text(&[
            ("SNOWFLAKE_PRIVATE_KEY_B64_DER", None),
            ("SNOWFLAKE_PRIVATE_KEY_PEM", Some(&value)),
        ]);
        assert!(!ready);
        assert!(text.contains(expect), "{expect}: {text}");
        assert!(text.contains("[error] SNOWFLAKE_PRIVATE_KEY_PEM"));
        assert_no_secrets(&text);
    }
    let b64_cases: Vec<(String, &str)> = vec![
        ("!!!not base64!!!".to_string(), "not valid base64"),
        (b64_of_pem, "base64 of PEM text"),
        (k.pkcs1_b64.clone(), "PKCS1"),
        ("QUJDREVGR0g=".to_string(), "not DER"),
    ];
    for (value, expect) in b64_cases {
        let (text, ready) = report_text(&[("SNOWFLAKE_PRIVATE_KEY_B64_DER", Some(&value))]);
        assert!(!ready);
        assert!(text.contains(expect), "{expect}: {text}");
        assert_no_secrets(&text);
    }
    for value in [escaped, collapsed] {
        let (text, ready) = report_text(&[
            ("SNOWFLAKE_PRIVATE_KEY_B64_DER", None),
            ("SNOWFLAKE_PRIVATE_KEY_PEM", Some(&value)),
        ]);
        assert!(ready, "{text}");
        assert!(text.contains("repaired"), "{text}");
    }
}

fn base64_of(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}

#[test]
fn two_key_variables_are_compared_by_fingerprint() {
    let k = keys();
    let (text, ready) = report_text(&[("SNOWFLAKE_PRIVATE_KEY_PEM", Some(&k.pem))]);
    assert!(ready && text.contains("same keypair"), "{text}");
    let (text, ready) = report_text(&[("SNOWFLAKE_PRIVATE_KEY_PEM", Some(&k.other_pem))]);
    assert!(
        ready && text.contains("[warn]") && text.contains("DIFFERENT keypairs"),
        "{text}"
    );
    assert_no_secrets(&text);
    let (text, ready) = report_text(&[("SNOWFLAKE_PRIVATE_KEY_PEM", Some("garbage"))]);
    assert!(
        !ready,
        "an invalid second variable is still an error: {text}"
    );
}

#[test]
fn invalid_b64_blocks_even_when_pem_is_valid() {
    let k = keys();
    let (text, ready) = report_text(&[
        ("SNOWFLAKE_PRIVATE_KEY_B64_DER", Some("###")),
        ("SNOWFLAKE_PRIVATE_KEY_PEM", Some(&k.pem)),
    ]);
    assert!(!ready);
    assert!(
        text.contains("error blocks the connection even though SNOWFLAKE_PRIVATE_KEY_PEM parses"),
        "{text}"
    );
}

#[test]
fn optional_variables_warn_with_consequences() {
    for (name, expect) in [
        ("SNOWFLAKE_ROLE", "default role"),
        ("SNOWFLAKE_WAREHOUSE", "default warehouse"),
        ("SNOWFLAKE_DEV_DATABASE", "check-database"),
    ] {
        let (text, ready) = report_text(&[(name, None)]);
        assert!(ready, "optional variables never block");
        assert!(
            text.contains(&format!("[warn]  {name}: not set")) && text.contains(expect),
            "{text}"
        );
    }
    let (text, ready) = report_text(&[("SNOWFLAKE_DEV_DATABASE", Some("my db"))]);
    assert!(ready && text.contains("not a plain identifier"), "{text}");
}

#[test]
fn near_miss_names_are_called_out() {
    let (text, _) = report_text(&[
        ("snowflake_user", Some("x")),
        ("SNOWFLAKE_PASSWORD", Some("x")),
        ("SNOWFLAKE_PRIVATE_KEY", Some("x")),
        ("SNOWFLAKE_EXTRA", Some("x")),
        ("SnowflakeSettings__Thing", Some("x")),
    ]);
    assert!(
        text.contains("found `snowflake_user`") && text.contains("expected")
            || text.contains("reads `SNOWFLAKE_USER`"),
        "{text}"
    );
    assert!(
        text.contains("SNOWFLAKE_PASSWORD") && text.contains("key pair only"),
        "{text}"
    );
    assert!(
        text.contains("`SNOWFLAKE_PRIVATE_KEY` is not read"),
        "{text}"
    );
    assert!(
        text.contains("present and ignored: SNOWFLAKE_EXTRA"),
        "{text}"
    );
    assert!(!text.contains("SnowflakeSettings"), "{text}");
}
