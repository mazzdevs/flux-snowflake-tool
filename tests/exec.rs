mod common;
use common::*;
use flux_snowflake_tool::http::NetError;
use std::time::{Duration, Instant};

const INSERTED: &str = r#"{"resultSetMetaData":{"numRows":1,"rowType":[{"name":"number of rows inserted"}]},"data":[["2"]]}"#;

fn exec(args: &[&str], fake: &Fake) -> (i32, String, String) {
    let mut argv = vec!["exec"];
    argv.extend_from_slice(args);
    go(&argv, &env_with(&[]), fake)
}

#[test]
fn dry_run_is_the_default_and_sends_nothing_even_without_credentials() {
    let fake = Fake::default();
    let env = env_with(&[("SNOWFLAKE_ACCOUNT", None), ("SNOWFLAKE_USER", None)]);
    let (code, out, _) = go(
        &["exec", "insert into t values (1)", "--database", "SBX"],
        &env,
        &fake,
    );
    assert_eq!(code, 0);
    assert_eq!(fake.count(), 0);
    assert!(
        out.contains("dry run, nothing sent: INSERT; session database SBX"),
        "{out}"
    );
    assert!(out.contains("add --execute"), "{out}");
}

#[test]
fn exec_never_falls_back_to_the_env_database() {
    for extra in [vec![], vec!["--execute"]] {
        let fake = Fake::default();
        let mut args = vec!["insert into t values (1)"];
        args.extend(extra);
        let (code, _, err) = exec(&args, &fake);
        assert_eq!(code, 2);
        assert_eq!(fake.count(), 0);
        assert!(err.contains("explicit --database"), "{err}");
    }
}

#[test]
fn allowed_statements_run_once_with_the_exec_tag_in_the_named_database() {
    let cases = [
        ("insert into t values (1), (2)", "INSERT"),
        ("INSERT INTO a.b.t SELECT * FROM src", "INSERT"),
        ("update t set a = 1 where id = 2", "UPDATE"),
        ("delete from t where id = 2", "DELETE"),
        (
            "merge into t using s on t.id = s.id when matched then update set a = 1",
            "MERGE",
        ),
        (
            "create table if not exists t (id number, name text)",
            "CREATE TABLE",
        ),
        ("create transient table t (id number)", "CREATE TABLE"),
        ("create view v as select 1", "CREATE VIEW"),
        ("create schema mock", "CREATE SCHEMA"),
        ("create sequence s", "CREATE SEQUENCE"),
        ("alter table t add column c text", "ALTER TABLE"),
        ("insert into t select s.nextval from src;", "INSERT"),
        ("/* mock */ insert into t values ('where')", "INSERT"),
    ];
    for (sql, kind) in cases {
        let fake = Fake::with(vec![Fake::ok(INSERTED)]);
        let (code, out, err) = exec(&[sql, "--database", "Sbx_Db", "--execute"], &fake);
        assert_eq!(code, 0, "{sql}: {err}");
        assert_eq!(fake.count(), 1, "{sql}");
        let body = fake.last_body();
        assert_eq!(body["parameters"]["QUERY_TAG"], "flux-snowflake-tool exec");
        assert_eq!(body["database"], "SBX_DB");
        assert!(
            body["statement"]
                .as_str()
                .unwrap()
                .ends_with(sql.trim_end_matches(';')),
            "{sql}"
        );
        let dry = {
            let f = Fake::default();
            exec(&[sql, "--database", "SBX"], &f).1
        };
        assert!(
            dry.contains(&format!("dry run, nothing sent: {kind}; session database")),
            "{sql}: {dry}"
        );
        assert!(out.contains("number of rows inserted"), "{out}");
    }
}

#[test]
fn account_level_and_unrelated_statements_are_refused_without_a_request() {
    let sqls = [
        "select 1",
        "show tables",
        "grant select on t to role r",
        "revoke select on t from role r",
        "call p()",
        "copy into @stage from t",
        "execute immediate 'drop table t'",
        "undrop table t",
        "create database d",
        "create or replace database d",
        "create user u",
        "create role r",
        "create warehouse w",
        "create stage s",
        "create function f() returns int as '1'",
        "create procedure p() returns int language sql as 'select 1'",
        "create task t warehouse = w as select 1",
        "create integration i",
        "alter session set query_tag = 'x'",
        "alter user u set password = 'x'",
        "drop user u",
        "truncate",
        "insert into t values (1); insert into t values (2)",
        "insert into t values (1); drop table t",
        "insert into t select system$cancel_query('x')",
        "insert into t select \"SYSTEM$CANCEL_ALL_QUERIES\"(1)",
        "",
        "   ",
    ];
    for sql in sqls {
        let fake = Fake::default();
        let (code, _, err) = exec(
            &[sql, "--database", "SBX", "--execute", "--allow-destructive"],
            &fake,
        );
        assert_eq!(code, 2, "{sql:?}: {err}");
        assert_eq!(fake.count(), 0, "{sql:?}");
        assert!(
            err.contains("refused") || err.contains("error"),
            "{sql:?}: {err}"
        );
    }
}

#[test]
fn destructive_statements_need_the_explicit_flag() {
    let sqls = [
        "drop table t",
        "drop view if exists v",
        "drop schema s",
        "truncate table t",
        "truncate t",
        "create or replace table t (id number)",
        "create or replace transient table t (id number)",
        "insert overwrite into t select 1",
        "update t set a = 1",
        "delete from t",
        "delete from t -- where id = 1",
        "merge into t using s on t.id = s.id when matched then delete",
        "alter table t drop column c",
        "alter table t swap with u",
        "alter table t rename to u",
    ];
    for sql in sqls {
        let fake = Fake::default();
        let (code, _, err) = exec(&[sql, "--database", "SBX", "--execute"], &fake);
        assert_eq!(code, 2, "{sql}: {err}");
        assert_eq!(fake.count(), 0, "{sql}");
        assert!(err.contains("--allow-destructive"), "{sql}: {err}");

        let fake = Fake::default();
        let (code, out, _) = exec(&[sql, "--database", "SBX", "--allow-destructive"], &fake);
        assert_eq!(code, 0, "{sql}");
        assert!(out.contains("(destructive, allowed)"), "{sql}: {out}");
        assert_eq!(fake.count(), 0);

        let fake = Fake::with(vec![Fake::ok(INSERTED)]);
        let (code, _, err) = exec(
            &[sql, "--database", "SBX", "--execute", "--allow-destructive"],
            &fake,
        );
        assert_eq!(code, 0, "{sql}: {err}");
        assert_eq!(fake.count(), 1);
    }
}

#[test]
fn writes_are_never_retried_and_an_unknown_outcome_is_stated() {
    let unknown: Vec<Vec<Result<_, NetError>>> = vec![
        vec![Fake::status(503, "{}"), Fake::ok(INSERTED)],
        vec![Err(NetError::Timeout), Fake::ok(INSERTED)],
        vec![Fake::status(202, "{}"), Fake::ok(INSERTED)],
        vec![Fake::ok("not json"), Fake::ok(INSERTED)],
        vec![Fake::status(408, "{}"), Fake::ok(INSERTED)],
    ];
    for replies in unknown {
        let fake = Fake::with(replies);
        let (code, _, err) = exec(
            &["insert into t values (1)", "--database", "SBX", "--execute"],
            &fake,
        );
        assert_eq!(code, 3, "{err}");
        assert_eq!(fake.count(), 1, "a write must not be retried");
        assert!(err.contains("outcome unknown"), "{err}");
        assert_no_secrets(&err);
        assert!(!err.contains("retry was already made"), "{err}");
    }
}

#[test]
fn a_failed_write_does_not_wait_for_a_retry_that_will_not_happen() {
    let fake = Fake::with(vec![Fake::status(503, "{}"), Fake::ok(INSERTED)]);
    let started = Instant::now();
    let (code, _, _) = go_delay(
        &[
            "exec",
            "insert into t values (1)",
            "--database",
            "SBX",
            "--execute",
        ],
        &env_with(&[]),
        &fake,
        &mut std::io::empty(),
        Duration::from_secs(5),
    );
    assert_eq!(code, 3);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "slept before giving up"
    );
}

#[test]
fn only_a_where_on_the_statement_itself_limits_rows() {
    let need_flag = [
        "update t set a = (select max(a) from s where id = 1)",
        "delete from t using (select id from s where x = 1) q",
        "update t set \"where\" = 1",
        "update t set a = 1 -- where id = 2",
        "update t set a = 'where'",
    ];
    for sql in need_flag {
        let fake = Fake::default();
        let (code, _, err) = exec(&[sql, "--database", "SBX", "--execute"], &fake);
        assert_eq!(code, 2, "{sql}: {err}");
        assert_eq!(fake.count(), 0, "{sql}");
        assert!(err.contains("--allow-destructive"), "{sql}: {err}");
    }
    let fine = [
        "update t set a = (select max(a) from s where id = 1) where t.id = 2",
        "delete from t using s where t.id = s.id",
        "update t set a = 1 where id in (select id from s)",
        "delete from t where id = 1",
    ];
    for sql in fine {
        let fake = Fake::with(vec![Fake::ok(INSERTED)]);
        let (code, _, err) = exec(&[sql, "--database", "SBX", "--execute"], &fake);
        assert_eq!(code, 0, "{sql}: {err}");
        assert_eq!(fake.count(), 1);
    }
}

#[test]
fn quoted_targets_are_recognised_and_missing_targets_are_not_invented() {
    let ok = [
        ("create schema \"Mock Space\"", false),
        ("create sequence \"MockSeq\"", false),
        ("create table \"Mock T\" (id number)", false),
        ("create table if not exists \"T\" (id number)", false),
        ("alter table \"T\" add column c text", false),
        ("drop table \"MockTable\"", true),
        ("drop view if exists \"V\"", true),
        ("truncate table \"T\"", true),
        ("create or replace table \"X\" (id number)", true),
    ];
    for (sql, destructive) in ok {
        let fake = Fake::with(vec![Fake::ok(INSERTED)]);
        let mut args = vec![sql, "--database", "SBX", "--execute"];
        if destructive {
            args.push("--allow-destructive");
        }
        let (code, _, err) = exec(&args, &fake);
        assert_eq!(code, 0, "{sql}: {err}");
        assert_eq!(fake.count(), 1, "{sql}");
    }
    let refused = [
        "create table",
        "create schema",
        "create sequence",
        "create table (id number)",
        "create table if not exists",
        "drop table",
        "drop table if exists",
        "truncate",
        "truncate table",
        "create \"x\" y",
        "\"insert\" into t values (1)",
    ];
    for sql in refused {
        let fake = Fake::default();
        let (code, _, err) = exec(
            &[sql, "--database", "SBX", "--execute", "--allow-destructive"],
            &fake,
        );
        assert_eq!(code, 2, "{sql}: {err}");
        assert_eq!(fake.count(), 0, "{sql}");
    }
}

#[test]
fn dry_run_says_the_database_is_context_not_a_fence() {
    let fake = Fake::default();
    let (code, out, _) = exec(
        &[
            "insert into other_db.public.t values (1)",
            "--database",
            "SBX",
        ],
        &fake,
    );
    assert_eq!(code, 0);
    assert_eq!(fake.count(), 0);
    assert!(out.contains("session database SBX"), "{out}");
    assert!(
        out.contains("names in the SQL can reach any database"),
        "{out}"
    );
    assert!(out.contains("other_db.public.t"), "{out}");
}

#[test]
fn rejected_writes_are_not_retried_and_never_claim_a_retry() {
    for status in [400, 401, 403, 429] {
        let fake = Fake::with(vec![
            Fake::status(
                status,
                r#"{"code":"2003","message":"SQL compilation error"}"#,
            ),
            Fake::ok(INSERTED),
        ]);
        let (code, _, err) = exec(
            &["insert into t values (1)", "--database", "SBX", "--execute"],
            &fake,
        );
        assert_eq!(code, 3, "{status}");
        assert_eq!(fake.count(), 1, "{status}");
        assert!(!err.contains("retry was already made"), "{status}: {err}");
    }
}

#[test]
fn reads_still_retry_once() {
    let fake = Fake::with(vec![
        Fake::status(503, "{}"),
        Fake::ok(r#"{"data":[["1"]]}"#),
    ]);
    let (code, _, _) = go(&["query", "select 1"], &env_with(&[]), &fake);
    assert_eq!(code, 0);
    assert_eq!(fake.count(), 2);
}

#[test]
fn exec_reads_stdin_and_validates_the_database_name() {
    let fake = Fake::with(vec![Fake::ok(INSERTED)]);
    let (code, _, err) = go_stdin(
        &["exec", "-", "--database", "SBX", "--execute"],
        &env_with(&[]),
        &fake,
        &mut "insert into t values (1)".as_bytes(),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(fake.last_body()["statement"], "insert into t values (1)");

    let fake = Fake::default();
    let (code, _, err) = exec(
        &[
            "insert into t values (1)",
            "--database",
            "x; drop",
            "--execute",
        ],
        &fake,
    );
    assert_eq!(code, 2);
    assert_eq!(fake.count(), 0);
    assert!(err.contains("not a valid name"), "{err}");
}
