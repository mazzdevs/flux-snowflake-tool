use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flux_snowflake_tool::auth::{account_parts, make_jwt};
use flux_snowflake_tool::guard::{GuardError, identifier, path, read_only};
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::sha2::Sha256;
use rsa::signature::Verifier;

mod common;

#[test]
fn account_normalization() {
    let cases = [
        ("Org-Acct", "org-acct.snowflakecomputing.com", "ORG-ACCT"),
        ("org_acct", "org-acct.snowflakecomputing.com", "ORG-ACCT"),
        (
            "ORG-ACCT.snowflakecomputing.com",
            "org-acct.snowflakecomputing.com",
            "ORG-ACCT",
        ),
        (
            "xy12345.us-east-1",
            "xy12345.us-east-1.snowflakecomputing.com",
            "XY12345",
        ),
        (
            "xy12345.us-east-1.aws",
            "xy12345.us-east-1.aws.snowflakecomputing.com",
            "XY12345",
        ),
        (
            "org-acct.global",
            "org-acct.global.snowflakecomputing.com",
            "ORG-ACCT-GLOBAL",
        ),
    ];
    for (input, host, jwt) in cases {
        assert_eq!(
            account_parts(input).unwrap(),
            (host.to_string(), jwt.to_string()),
            "{input}"
        );
    }
    for bad in [
        "",
        "a/b",
        "a b",
        "evil.com/x",
        "-a",
        "a-",
        "a..b",
        "https://x",
        "a@b",
        &"a".repeat(64),
    ] {
        assert!(account_parts(bad).is_err(), "{bad}");
    }
}

#[test]
fn jwt_claims_and_signature_verify() {
    let k = common::keys();
    let token = make_jwt(
        &k.key,
        "Org-Acct",
        " svc.user@example.com ",
        1_700_000_000,
        300,
    )
    .unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    assert_eq!(header["alg"], "RS256");
    assert_eq!(claims["sub"], "ORG-ACCT.SVC.USER@EXAMPLE.COM");
    assert_eq!(claims["iat"], 1_700_000_000u64);
    assert_eq!(claims["exp"], 1_700_000_300u64);
    assert!(
        claims["iss"]
            .as_str()
            .unwrap()
            .starts_with("ORG-ACCT.SVC.USER@EXAMPLE.COM.SHA256:")
    );
    let sig = Signature::try_from(URL_SAFE_NO_PAD.decode(parts[2]).unwrap().as_slice()).unwrap();
    let verifier = VerifyingKey::<Sha256>::new(k.key.to_public_key());
    verifier
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .unwrap();
    let wrong = VerifyingKey::<Sha256>::new(k.other.to_public_key());
    assert!(
        wrong
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .is_err()
    );
}

#[test]
fn guard_allows_read_only_statements() {
    let allowed = [
        "select 1",
        "SELECT * FROM t WHERE a = 'insert into x' -- drop table y",
        "select \"update\" from t",
        "with c as (select 1 as a) select a from c;",
        "show tables",
        "describe table t",
        "desc table t",
        "explain select 1",
        "select 1 /* delete from t */",
        "select 'it''s; fine'",
        "select $$a; drop table b$$",
        "select updated_at, created, is_deleted from t",
        "select 1;\n-- trailing comment\n",
        "show grants to role r",
    ];
    for sql in allowed {
        assert!(read_only(sql).is_ok(), "{sql}: {:?}", read_only(sql));
    }
    assert_eq!(read_only("select 1;  ").unwrap(), "select 1");
}

#[test]
fn guard_refusals_name_the_reason() {
    assert_eq!(read_only(""), Err(GuardError::Empty));
    assert_eq!(
        read_only("select 1; select 2"),
        Err(GuardError::MultipleStatements)
    );
    assert_eq!(
        read_only("select 1; -- c\n drop table t"),
        Err(GuardError::MultipleStatements)
    );
    assert_eq!(read_only("select '"), Err(GuardError::Unterminated));
    assert_eq!(read_only("select 1 /* open"), Err(GuardError::Unterminated));
    assert_eq!(
        read_only("drop table t"),
        Err(GuardError::NotAllowed("drop".into()))
    );
    assert_eq!(
        read_only("explain delete from t"),
        Err(GuardError::Forbidden("delete".into()))
    );
    assert_eq!(
        read_only("with x as (select 1) merge into t using x on 1=1 when matched then delete"),
        Err(GuardError::Forbidden("merge".into()))
    );
}

#[test]
fn identifiers_and_paths() {
    for ok in ["A", "_a", "a1$", "\"Mixed Case\"", "\"with.dot\""] {
        assert!(identifier(ok).is_ok(), "{ok}");
    }
    for bad in ["", "1a", "a b", "a;b", "a\"b", "\"a\"b\"", "\"\"", "a-b"] {
        assert!(identifier(bad).is_err(), "{bad}");
    }
    assert_eq!(path("a.b.c").unwrap(), "a.b.c");
    assert_eq!(path("\"x.y\".z").unwrap(), "\"x.y\".z");
    for bad in ["a.b.c.d", "a..b", "a.b;", ""] {
        assert!(path(bad).is_err(), "{bad}");
    }
}
