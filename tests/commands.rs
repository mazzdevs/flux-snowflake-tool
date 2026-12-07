mod common;
use common::*;
use flux_snowflake_tool::http::NetError;

const GOOD_ROW: &str = r#"{"data":[["1","9.9.9","true","true","true"]]}"#;
const GOOD_ROW_DB: &str = r#"{"data":[["1","9.9.9","true","true","true","true"]]}"#;

#[test]
fn check_offline_makes_no_request() {
    let fake = Fake::default();
    let (code, out, _) = go(&["check"], &env_with(&[]), &fake);
    assert_eq!(code, 0);
    assert_eq!(fake.count(), 0);
    assert!(
        out.contains("0 errors, 0 warnings") && out.contains("Offline checks passed"),
        "{out}"
    );
    assert_no_secrets(&out);
}

#[test]
fn check_with_errors_exits_2_and_lists_every_problem() {
    let fake = Fake::default();
    let env = env_with(&[
        ("SNOWFLAKE_ACCOUNT", None),
        ("SNOWFLAKE_USER", Some("\"quoted\"")),
        ("SNOWFLAKE_PRIVATE_KEY_B64_DER", Some("***")),
    ]);
    let (code, out, _) = go(&["check", "--live"], &env, &fake);
    assert_eq!(code, 2);
    assert_eq!(fake.count(), 0, "no network when configuration is broken");
    assert!(out.contains("SNOWFLAKE_ACCOUNT: MISSING"), "{out}");
    assert!(
        out.contains("SNOWFLAKE_USER: value is wrapped in quotes"),
        "{out}"
    );
    assert!(
        out.contains("SNOWFLAKE_PRIVATE_KEY_B64_DER: value is not valid base64"),
        "{out}"
    );
    assert!(out.contains("3 errors"), "{out}");
    assert!(out.contains("Not ready"));
}

#[test]
fn live_success_request_shape() {
    let fake = Fake::with(vec![Fake::ok(GOOD_ROW)]);
    let (code, out, _) = go(&["check", "--live"], &env_with(&[]), &fake);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("live: PASS SELECT 1 (auth smoke only"),
        "{out}"
    );
    assert!(out.contains("role matches env: true") && out.contains("user matches env: true"));
    assert!(!out.contains("database matches"));
    let calls = fake.calls.borrow();
    let call = &calls[0];
    assert_eq!(
        call.url,
        "https://org-acct.snowflakecomputing.com/api/v2/statements"
    );
    let header = |n: &str| {
        call.headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    assert_eq!(
        header("X-Snowflake-Authorization-Token-Type"),
        "KEYPAIR_JWT"
    );
    assert!(header("Authorization").starts_with("Bearer "));
    assert!(header("User-Agent").starts_with("flux-snowflake-tool/"));
    assert_eq!(call.body["role"], ROLE);
    assert_eq!(call.body["warehouse"], WAREHOUSE);
    assert_eq!(call.body["timeout"], 30);
    assert!(call.body.get("database").is_none());
    assert_eq!(call.body["bindings"]["3"]["value"], USER);
    assert_no_secrets(&out);
}

#[test]
fn check_database_adds_one_comparison_and_database_context() {
    let fake = Fake::with(vec![Fake::ok(GOOD_ROW_DB)]);
    let (code, out, _) = go(&["check", "--check-database"], &env_with(&[]), &fake);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("database matches env: true") && out.contains("not a grant audit"),
        "{out}"
    );
    let body = fake.last_body();
    assert_eq!(body["database"], DATABASE);
    assert!(
        body["statement"]
            .as_str()
            .unwrap()
            .contains("UPPER(CURRENT_DATABASE()) = UPPER(?)")
    );
    assert!(!body["statement"].as_str().unwrap().contains(DATABASE));
    assert_no_secrets(&out);
}

#[test]
fn check_database_needs_a_plain_identifier() {
    for value in [None, Some("my db"), Some("x;drop")] {
        let fake = Fake::default();
        let (code, out, _) = go(
            &["check", "--check-database"],
            &env_with(&[("SNOWFLAKE_DEV_DATABASE", value)]),
            &fake,
        );
        assert_eq!(code, 2, "{value:?}: {out}");
        assert_eq!(fake.count(), 0);
        assert!(
            out.contains("--check-database needs SNOWFLAKE_DEV_DATABASE"),
            "{out}"
        );
    }
}

#[test]
fn live_failures_are_sanitized_with_hints() {
    let leaky = r#"{"code":"390144","message":"leaks SOME_ROLE svc.user@example.com"}"#;
    let cases: Vec<(Result<flux_snowflake_tool::http::Reply, NetError>, &str)> = vec![
        (Fake::status(401, leaky), "JWT rejected"),
        (Fake::status(403, "{}"), "network policy"),
        (
            Fake::status(404, "{}"),
            "SNOWFLAKE_ACCOUNT is probably wrong",
        ),
        (
            Fake::status(
                400,
                r#"{"code":"1","message":"Role 'SOME_ROLE' specified in the connect string is not granted to this user."}"#,
            ),
            "not granted to this user",
        ),
        (
            Fake::status(
                400,
                r#"{"code":"1","message":"Role 'SOME_ROLE' does not exist or not authorized."}"#,
            ),
            "role does not exist",
        ),
        (
            Fake::status(
                400,
                r#"{"code":"1","message":"Warehouse 'SOME_WH' does not exist or not authorized."}"#,
            ),
            "warehouse does not exist",
        ),
        (
            Fake::status(
                400,
                r#"{"code":"1","message":"Database 'SOME_DB' does not exist or not authorized."}"#,
            ),
            "no USAGE",
        ),
        (
            Fake::status(422, r#"{"code":"<script>"}"#),
            "snowflake_code=unknown",
        ),
        (Fake::status(400, "not json"), "snowflake_code=unparsed"),
        (Fake::status(302, ""), "redirect refused"),
        (Fake::status(202, "{}"), "had not finished"),
        (Fake::ok(r#"{"data":[]}"#), "unexpected response shape"),
        (Fake::ok("garbage"), "unexpected response shape"),
        (Err(NetError::Dns), "could not resolve"),
        (Err(NetError::Timeout), "timed out"),
    ];
    for (reply, expect) in cases {
        let fake = Fake::with(vec![reply.clone_reply(), reply.clone_reply()]);
        let (code, out, _) = go(&["check", "--live"], &env_with(&[]), &fake);
        assert_eq!(code, 3, "{expect}: {out}");
        assert!(out.contains(expect), "{expect}: {out}");
        assert_no_secrets(&out);
        assert!(!out.contains("leaks"));
    }
}

trait CloneReply {
    fn clone_reply(&self) -> Self;
}
impl CloneReply for Result<flux_snowflake_tool::http::Reply, NetError> {
    fn clone_reply(&self) -> Self {
        match self {
            Ok(r) => Ok(flux_snowflake_tool::http::Reply {
                status: r.status,
                body: r.body.clone(),
            }),
            Err(e) => Err(*e),
        }
    }
}

#[test]
fn row_validation_rejects_anything_but_the_exact_shape() {
    let bad = [
        r#"{"data":[["2","9.9.9","true","true","true"]]}"#,
        r#"{"data":[["1","x","true","true","true"]]}"#,
        r#"{"data":[["1","9.9.9","true","true"]]}"#,
        r#"{"data":[["1","9.9.9","true","true","true","extra"]]}"#,
        r#"{"data":[["1","9.9.9",null,"true","true"]]}"#,
        r#"{"data":[["1","9.9.9","TRUE","true","true"]]}"#,
        r#"{"data":[["1","9.9.9","true","true","true"],["1","9.9.9","true","true","true"]]}"#,
    ];
    for body in bad {
        let fake = Fake::with(vec![Fake::ok(body)]);
        let (code, out, _) = go(&["check", "--live"], &env_with(&[]), &fake);
        assert_eq!(code, 3, "{body}");
        assert!(!out.contains("PASS"), "{body}");
    }
    let mismatch = Fake::with(vec![Fake::ok(
        r#"{"data":[["1","9.9.9","true","false","true"]]}"#,
    )]);
    let (code, out, _) = go(&["check", "--live"], &env_with(&[]), &mismatch);
    assert_eq!(code, 3);
    assert!(out.contains("does not match env for: warehouse"), "{out}");
}

#[test]
fn retries_are_bounded_and_auth_failures_are_not_retried() {
    let fake = Fake::with(vec![Fake::status(503, "{}"), Fake::ok(GOOD_ROW)]);
    assert_eq!(go(&["check", "--live"], &env_with(&[]), &fake).0, 0);
    assert_eq!(fake.count(), 2);
    let fake = Fake::with(vec![
        Fake::status(503, "{}"),
        Fake::status(503, "{}"),
        Fake::ok(GOOD_ROW),
    ]);
    assert_eq!(go(&["check", "--live"], &env_with(&[]), &fake).0, 3);
    assert_eq!(fake.count(), 2);
    let fake = Fake::with(vec![Err(NetError::Connect), Fake::ok(GOOD_ROW)]);
    assert_eq!(go(&["check", "--live"], &env_with(&[]), &fake).0, 0);
    let fake = Fake::with(vec![Fake::status(401, "{}"), Fake::ok(GOOD_ROW)]);
    assert_eq!(go(&["check", "--live"], &env_with(&[]), &fake).0, 3);
    assert_eq!(fake.count(), 1);
}

fn rows(cols: &[&str], data: &str) -> String {
    let types: Vec<String> = cols
        .iter()
        .map(|c| format!(r#"{{"name":"{c}"}}"#))
        .collect();
    format!(
        r#"{{"resultSetMetaData":{{"rowType":[{}]}},"data":{data}}}"#,
        types.join(",")
    )
}

#[test]
fn query_runs_read_only_with_caps_and_tag() {
    let fake = Fake::with(vec![Fake::ok(&rows(
        &["A", "B"],
        r#"[["1","x"],["2",null],["3","z"]]"#,
    ))]);
    let (code, out, _) = go(
        &["query", "select a, b from t;", "--limit", "2"],
        &env_with(&[]),
        &fake,
    );
    assert_eq!(code, 0, "{out}");
    let body = fake.last_body();
    assert_eq!(body["statement"], "select a, b from t");
    assert_eq!(body["parameters"]["ROWS_PER_RESULTSET"], "3");
    assert_eq!(body["parameters"]["MULTI_STATEMENT_COUNT"], "1");
    assert_eq!(body["parameters"]["QUERY_TAG"], "flux-snowflake-tool");
    assert_eq!(body["database"], DATABASE);
    assert_eq!(body["timeout"], 30);
    assert!(body.get("bindings").is_none());
    assert!(out.contains("A | B") && out.contains("NULL"), "{out}");
    assert!(
        out.contains("(2 rows, output stopped at --limit 2; more rows exist)"),
        "{out}"
    );
    assert!(!out.contains("| z"));
}

#[test]
fn query_formats() {
    let data = r#"[["a,b","say \"hi\""],[null,"line\nbreak\u001b[31m"]]"#;
    let fake = Fake::with(vec![Fake::ok(&rows(&["C1", "C2"], data))]);
    let (_, csv, _) = go(
        &["query", "select 1", "--format", "csv"],
        &env_with(&[]),
        &fake,
    );
    assert_eq!(
        csv,
        "C1,C2\n\"a,b\",\"say \"\"hi\"\"\"\n,\"line\nbreak[31m\"\n"
    );
    let fake = Fake::with(vec![Fake::ok(&rows(&["C1", "C2"], data))]);
    let (_, table, _) = go(&["query", "select 1"], &env_with(&[]), &fake);
    assert!(table.contains("line\\nbreak\\x1b[31m"), "{table}");
    assert!(!table.contains('\u{1b}'));
    let fake = Fake::with(vec![Fake::ok(&rows(&["C1", "C2"], data))]);
    let (_, json, _) = go(
        &["query", "select 1", "--format", "json"],
        &env_with(&[]),
        &fake,
    );
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["columns"][0], "C1");
    assert!(v["rows"][1][0].is_null());
    assert_eq!(v["truncated"], false);
}

#[test]
fn query_refuses_writes_and_multiple_statements_without_a_request() {
    let refused = [
        "insert into t values (1)",
        "update t set a = 1",
        "delete from t",
        "drop table t",
        "create table t (a int)",
        "select 1; select 2",
        "select 1; drop table t",
        "use role accountadmin",
        "call my_proc()",
        "with x as (select 1) insert into t select * from x",
        "",
        "  -- only a comment",
        "select 'unterminated",
    ];
    for sql in refused {
        let fake = Fake::default();
        let (code, _, err) = go(&["query", sql], &env_with(&[]), &fake);
        assert_eq!(code, 2, "{sql}");
        assert_eq!(fake.count(), 0, "{sql}");
        assert!(err.contains("refused:"), "{sql}: {err}");
    }
}

#[test]
fn query_context_flags_are_validated_and_applied() {
    let fake = Fake::with(vec![Fake::ok(&rows(&["A"], r#"[["1"]]"#))]);
    let (code, _, _) = go(
        &[
            "query",
            "select 1",
            "--database",
            "OTHER_DB",
            "--schema",
            "\"Mixed Case\"",
            "--timeout",
            "60",
        ],
        &env_with(&[]),
        &fake,
    );
    assert_eq!(code, 0);
    let body = fake.last_body();
    assert_eq!(body["database"], "OTHER_DB");
    assert_eq!(body["schema"], "\"Mixed Case\"");
    assert_eq!(body["timeout"], 60);
    for bad in ["x; drop", "a b", "\"a\"b\"", "1abc"] {
        let fake = Fake::default();
        let (code, _, err) = go(
            &["query", "select 1", "--database", bad],
            &env_with(&[]),
            &fake,
        );
        assert_eq!(code, 2, "{bad}");
        assert_eq!(fake.count(), 0);
        assert!(err.contains("not a valid name"), "{err}");
    }
}

#[test]
fn query_limits_are_range_checked() {
    for args in [
        ["--limit", "0"],
        ["--limit", "10001"],
        ["--timeout", "0"],
        ["--timeout", "301"],
    ] {
        let fake = Fake::default();
        let mut argv = vec!["query", "select 1"];
        argv.extend(args);
        assert_eq!(go(&argv, &env_with(&[]), &fake).0, 2, "{args:?}");
        assert_eq!(fake.count(), 0);
    }
}

#[test]
fn query_with_broken_config_prints_why_and_exits_2() {
    let fake = Fake::default();
    let (code, _, err) = go(
        &["query", "select 1"],
        &env_with(&[("SNOWFLAKE_USER", None)]),
        &fake,
    );
    assert_eq!(code, 2);
    assert!(err.contains("SNOWFLAKE_USER: MISSING"), "{err}");
    assert_eq!(fake.count(), 0);
}

#[test]
fn query_server_errors_show_the_message_but_not_for_auth_failures() {
    let fake = Fake::with(vec![Fake::status(
        422,
        r#"{"code":"1003","message":"SQL compilation error: syntax error line 1 at position 7"}"#,
    )]);
    let (code, _, err) = go(&["query", "select from"], &env_with(&[]), &fake);
    assert_eq!(code, 3);
    assert!(
        err.contains("snowflake_code=1003") && err.contains("syntax error line 1"),
        "{err}"
    );
    let fake = Fake::with(vec![Fake::status(
        401,
        r#"{"code":"390144","message":"leaks something"}"#,
    )]);
    let (_, _, err) = go(&["query", "select 1"], &env_with(&[]), &fake);
    assert!(
        err.contains("JWT rejected") && !err.contains("leaks"),
        "{err}"
    );
    assert_no_secrets(&err);
}

#[test]
fn list_builds_fixed_statements() {
    let ok = || Fake::with(vec![Fake::ok(&rows(&["name"], r#"[["X"]]"#))]);
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["list", "databases"], "SHOW TERSE DATABASES"),
        (
            vec!["list", "schemas"],
            "SHOW TERSE SCHEMAS IN DATABASE SOME_DB",
        ),
        (
            vec!["list", "schemas", "--database", "OTHER"],
            "SHOW TERSE SCHEMAS IN DATABASE OTHER",
        ),
        (
            vec!["list", "tables"],
            "SHOW TERSE TABLES IN DATABASE SOME_DB",
        ),
        (
            vec!["list", "tables", "--schema", "PUBLIC"],
            "SHOW TERSE TABLES IN SCHEMA SOME_DB.PUBLIC",
        ),
        (
            vec![
                "list",
                "tables",
                "--schema",
                "PUBLIC",
                "--database",
                "OTHER",
            ],
            "SHOW TERSE TABLES IN SCHEMA OTHER.PUBLIC",
        ),
        (
            vec!["list", "columns", "db.sch.tbl"],
            "DESCRIBE TABLE db.sch.tbl",
        ),
        (
            vec!["list", "columns", "\"Db\".\"a.b\".t"],
            "DESCRIBE TABLE \"Db\".\"a.b\".t",
        ),
        (
            vec!["list", "databases", "--limit", "5", "--format", "json"],
            "SHOW TERSE DATABASES",
        ),
    ];
    for (args, sql) in cases {
        let fake = ok();
        let (code, _, err) = go(&args, &env_with(&[]), &fake);
        assert_eq!(code, 0, "{args:?}: {err}");
        assert_eq!(fake.last_body()["statement"], sql, "{args:?}");
    }
}

#[test]
fn list_rejects_unsafe_names_and_missing_database() {
    for args in [
        vec!["list", "schemas", "--database", "x; drop table y"],
        vec!["list", "tables", "--schema", "a b"],
        vec!["list", "columns", "a.b.c.d"],
        vec!["list", "columns", "t; drop"],
    ] {
        let fake = Fake::default();
        let (code, _, err) = go(&args, &env_with(&[]), &fake);
        assert_eq!(code, 2, "{args:?}");
        assert_eq!(fake.count(), 0);
        assert!(!err.is_empty());
    }
    let fake = Fake::default();
    let (code, _, err) = go(
        &["list", "schemas"],
        &env_with(&[("SNOWFLAKE_DEV_DATABASE", None)]),
        &fake,
    );
    assert_eq!(code, 2);
    assert!(
        err.contains("pass --database or set SNOWFLAKE_DEV_DATABASE"),
        "{err}"
    );
}

#[test]
fn help_and_usage_errors() {
    let fake = Fake::default();
    let (code, out, _) = go(&["--help"], &env_with(&[]), &fake);
    assert_eq!(code, 0);
    assert!(out.contains("check") && out.contains("query") && out.contains("list"));
    assert_eq!(go(&["bogus"], &env_with(&[]), &fake).0, 2);
    assert_eq!(go(&[], &env_with(&[]), &fake).0, 2);
}
