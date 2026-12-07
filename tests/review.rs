mod common;
use common::*;

fn meta(cols: &[&str], num_rows: Option<u64>, partitions: usize, data: &str) -> String {
    let types: Vec<String> = cols
        .iter()
        .map(|c| format!(r#"{{"name":"{c}"}}"#))
        .collect();
    let parts = vec![r#"{"rowCount":1}"#; partitions].join(",");
    let num = num_rows.map_or(String::new(), |n| format!(r#""numRows":{n},"#));
    format!(
        r#"{{"resultSetMetaData":{{{num}"rowType":[{}],"partitionInfo":[{parts}]}},"data":{data}}}"#,
        types.join(",")
    )
}

#[test]
fn state_changing_selects_are_refused_without_a_request() {
    let sqls = [
        "SELECT SYSTEM$CANCEL_QUERY('x')",
        "select system$cancel_all_queries(1)",
        "select SyStEm$AbOrT_SeSsIoN(1)",
        "SELECT s.NEXTVAL",
        "select db.sch.seq.nextval",
        "SELECT * FROM TABLE(GETNEXTVAL(s))",
        "select /* c */ system$ /* x */ cancel_query('x')",
        "select \"SYSTEM$CANCEL_QUERY\"('x')",
        "select s.\"NEXTVAL\"",
        "select 1 -- ok\n, system$cancel_query('x')",
    ];
    for sql in sqls {
        let fake = Fake::default();
        let (code, _, err) = go(&["query", sql], &env_with(&[]), &fake);
        assert_eq!(code, 2, "{sql}: {err}");
        assert_eq!(fake.count(), 0, "{sql}");
    }
}

#[test]
fn harmless_text_that_resembles_the_refused_names_still_runs() {
    let sqls = [
        "select 'system$cancel_query' as note",
        "select 1 -- system$cancel_query\n",
        "select \"nextval_count\" from t",
        "select nextvalue from t",
    ];
    for sql in sqls {
        let fake = Fake::with(vec![Fake::ok(&meta(&["A"], Some(1), 1, r#"[["1"]]"#))]);
        let (code, _, err) = go(&["query", sql], &env_with(&[]), &fake);
        assert_eq!(code, 0, "{sql}: {err}");
    }
}

#[test]
fn partial_results_are_reported_in_every_format_even_below_the_limit() {
    for (format, in_stdout) in [("table", true), ("json", false), ("csv", false)] {
        let fake = Fake::with(vec![Fake::ok(&meta(
            &["A"],
            Some(100),
            3,
            r#"[["1"],["2"]]"#,
        ))]);
        let (code, out, err) = go(
            &["query", "select a from t", "--format", format],
            &env_with(&[]),
            &fake,
        );
        assert_eq!(code, 0, "{format}");
        let said = if in_stdout { &out } else { &err };
        assert!(said.contains("PARTIAL"), "{format}: {out} / {err}");
        assert!(
            !out.contains("(2 rows)\n") || format == "csv",
            "{format}: {out}"
        );
        if format == "json" {
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["truncated"], true);
            assert_eq!(v["partial"], true);
            assert_eq!(v["reported_rows"], 100);
        }
    }
}

#[test]
fn complete_single_partition_is_not_marked_partial() {
    let fake = Fake::with(vec![Fake::ok(&meta(
        &["A"],
        Some(2),
        1,
        r#"[["1"],["2"]]"#,
    ))]);
    let (code, out, err) = go(
        &["query", "select 1", "--format", "json"],
        &env_with(&[]),
        &fake,
    );
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["truncated"], false);
    assert_eq!(v["partial"], false);
    assert!(err.is_empty());
}

#[test]
fn limit_and_partition_notes_combine_and_cap_holds() {
    let fake = Fake::with(vec![Fake::ok(&meta(
        &["A"],
        Some(50),
        2,
        r#"[["1"],["2"],["3"]]"#,
    ))]);
    let (code, out, _) = go(
        &["query", "select 1", "--limit", "2"],
        &env_with(&[]),
        &fake,
    );
    assert_eq!(code, 0);
    assert!(
        out.contains("(2 rows, output stopped at --limit 2"),
        "{out}"
    );
    assert!(out.contains("PARTIAL"), "{out}");
    assert!(
        !out.contains("| 3") && !out.lines().any(|l| l.trim() == "3"),
        "{out}"
    );
}

#[test]
fn numrows_smaller_than_returned_rows_is_a_shape_failure() {
    let fake = Fake::with(vec![Fake::ok(&meta(
        &["A"],
        Some(1),
        1,
        r#"[["1"],["2"]]"#,
    ))]);
    let (code, _, err) = go(&["query", "select 1"], &env_with(&[]), &fake);
    assert_eq!(code, 3, "{err}");
}

#[test]
fn context_fields_are_api_names_not_sql_text() {
    let cases = [
        (
            &["--database", "\"Mixed Db\"", "--schema", "\"Mixed Case\""][..],
            "Mixed Db",
            Some("Mixed Case"),
        ),
        (
            &["--database", "lower_db", "--schema", "public"][..],
            "LOWER_DB",
            Some("PUBLIC"),
        ),
    ];
    for (flags, db, schema) in cases {
        for cmd in [vec!["query", "select 1"], vec!["list", "tables"]] {
            let fake = Fake::with(vec![Fake::ok(&meta(&["A"], Some(1), 1, r#"[["1"]]"#))]);
            let mut args = cmd.clone();
            args.extend_from_slice(flags);
            let (code, _, err) = go(&args, &env_with(&[]), &fake);
            assert_eq!(code, 0, "{args:?}: {err}");
            let body = fake.last_body();
            assert_eq!(body["database"], db, "{args:?}");
            match schema {
                Some(s) => assert_eq!(body["schema"], s, "{args:?}"),
                None => assert!(body.get("schema").is_none() || body["schema"].is_null()),
            }
        }
    }
}

#[test]
fn list_sql_keeps_sql_quoting_while_context_is_unquoted() {
    let fake = Fake::with(vec![Fake::ok(&meta(&["n"], Some(1), 1, r#"[["x"]]"#))]);
    let (code, _, err) = go(
        &[
            "list",
            "tables",
            "--database",
            "\"Mixed Db\"",
            "--schema",
            "\"S 1\"",
        ],
        &env_with(&[]),
        &fake,
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        fake.last_body()["statement"],
        "SHOW TERSE TABLES IN SCHEMA \"Mixed Db\".\"S 1\""
    );
}

#[test]
fn env_default_database_keeps_its_exact_case_everywhere() {
    let env = env_with(&[("SNOWFLAKE_DEV_DATABASE", Some("MixedDb"))]);

    let fake = Fake::with(vec![Fake::ok(&meta(&["A"], Some(1), 1, r#"[["1"]]"#))]);
    let (code, _, err) = go(&["query", "select 1"], &env, &fake);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.last_body()["database"], "MixedDb");

    for (args, sql) in [
        (
            vec!["list", "schemas"],
            "SHOW TERSE SCHEMAS IN DATABASE \"MixedDb\"",
        ),
        (
            vec!["list", "tables"],
            "SHOW TERSE TABLES IN DATABASE \"MixedDb\"",
        ),
        (
            vec!["list", "tables", "--schema", "public"],
            "SHOW TERSE TABLES IN SCHEMA \"MixedDb\".public",
        ),
    ] {
        let fake = Fake::with(vec![Fake::ok(&meta(&["n"], Some(1), 1, r#"[["x"]]"#))]);
        let (code, _, err) = go(&args, &env, &fake);
        assert_eq!(code, 0, "{args:?}: {err}");
        let body = fake.last_body();
        assert_eq!(body["statement"], sql);
        assert_eq!(body["database"], "MixedDb", "{args:?}");
        assert!(!body.to_string().contains("MIXEDDB"));
    }
}

#[test]
fn check_database_sends_the_exact_name_and_compares_case_sensitively() {
    let env = env_with(&[("SNOWFLAKE_DEV_DATABASE", Some("MixedDb"))]);
    let fake = Fake::with(vec![Fake::ok(
        r#"{"data":[["1","9.9.9","true","true","true","true"]]}"#,
    )]);
    let (code, _, err) = go(&["check", "--check-database"], &env, &fake);
    assert_eq!(code, 0, "{err}");
    let body = fake.last_body();
    assert_eq!(body["database"], "MixedDb");
    assert_eq!(body["bindings"]["4"]["value"], "MixedDb");
    let sql = body["statement"].as_str().unwrap();
    assert!(sql.contains("CURRENT_DATABASE() = ?"), "{sql}");
    assert!(!sql.contains("UPPER(CURRENT_DATABASE())"), "{sql}");
    assert!(!body.to_string().contains("MIXEDDB"));
}

#[test]
fn stdin_sql_is_read_fully_or_refused_before_any_request() {
    let fake = Fake::with(vec![Fake::ok(&meta(&["A"], Some(1), 1, r#"[["1"]]"#))]);
    let (code, _, err) = go_stdin(
        &["query", "-"],
        &env_with(&[]),
        &fake,
        &mut "select 1".as_bytes(),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.last_body()["statement"], "select 1");

    // A valid prefix followed by a megabyte of padding must not run as a truncated statement.
    let big = format!("select 1 /*{}*/ where false", " ".repeat((1 << 20) + 10));
    let fake = Fake::default();
    let (code, _, err) = go_stdin(&["query", "-"], &env_with(&[]), &fake, &mut big.as_bytes());
    assert_eq!(code, 2);
    assert_eq!(fake.count(), 0);
    assert!(err.contains("larger than"), "{err}");

    struct Broken;
    impl std::io::Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("boom"))
        }
    }
    let fake = Fake::default();
    let (code, _, err) = go_stdin(&["query", "-"], &env_with(&[]), &fake, &mut Broken);
    assert_eq!(code, 2);
    assert_eq!(fake.count(), 0);
    assert!(err.contains("could not read"), "{err}");

    let fake = Fake::default();
    let (code, _, err) = go_stdin(
        &["query", "-"],
        &env_with(&[]),
        &fake,
        &mut &b"select '\xff'"[..],
    );
    assert_eq!(code, 2);
    assert_eq!(fake.count(), 0);
    assert!(err.contains("UTF-8"), "{err}");
}

#[test]
fn ragged_or_inconsistent_rows_are_rejected_in_every_format() {
    let bodies = [
        meta(&["A"], None, 1, r#"[["1"],["2","3"]]"#),
        meta(&["A", "B"], None, 1, r#"[["1","2"],["3"]]"#),
        meta(&["A", "B"], None, 1, r#"[["1"],["2"]]"#),
        meta(&["A"], None, 1, r#"[[],[]]"#),
    ];
    for body in bodies {
        for format in ["table", "json", "csv"] {
            let fake = Fake::with(vec![Fake::ok(&body)]);
            let (code, out, _) = go(
                &["query", "select 1", "--format", format],
                &env_with(&[]),
                &fake,
            );
            assert_eq!(code, 3, "{format}: {body}");
            assert!(out.is_empty(), "{format}: {out}");
        }
    }
}

#[test]
fn empty_and_null_results_render_in_every_format() {
    for data in ["[]", r#"[[null],[null]]"#] {
        for format in ["table", "json", "csv"] {
            let fake = Fake::with(vec![Fake::ok(&meta(&["A"], None, 1, data))]);
            let (code, _, err) = go(
                &["query", "select 1", "--format", format],
                &env_with(&[]),
                &fake,
            );
            assert_eq!(code, 0, "{format} {data}: {err}");
        }
    }
}
