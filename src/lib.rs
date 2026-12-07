pub mod auth;
pub mod diag;
pub mod env;
pub mod guard;
pub mod http;
pub mod key;
pub mod render;
pub mod snowflake;

use std::io::{Read, Write};
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

use env::{Config, Env};
use http::Transport;
use render::Format;
use snowflake::{Client, Failure, Statement};

#[derive(Parser)]
#[command(
    name = "flux-snowflake-tool",
    version,
    about = "Headless Snowflake key-pair CLI driven by Flux/VAPE SNOWFLAKE_* env vars"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the SNOWFLAKE_* variables; optionally test the connection
    Check {
        /// Send one SELECT 1 round trip using the declared role and warehouse
        #[arg(long)]
        live: bool,
        /// Like --live, and also confirm SNOWFLAKE_DEV_DATABASE is accepted as the session database
        #[arg(long)]
        check_database: bool,
    },
    /// Run one read-only statement (SELECT, WITH, SHOW, DESCRIBE, EXPLAIN); use - to read it from stdin
    Query {
        sql: String,
        #[command(flatten)]
        common: Common,
    },
    /// Run one data-change statement (INSERT, UPDATE, DELETE, MERGE, CREATE/ALTER/DROP TABLE, VIEW, SCHEMA, SEQUENCE, TRUNCATE) to load mock data. Shows what it would do unless --execute is given
    Exec {
        sql: String,
        /// Actually send the statement; without it nothing is sent
        #[arg(long)]
        execute: bool,
        /// Allow statements that can lose data: DROP, TRUNCATE, CREATE OR REPLACE, INSERT OVERWRITE, UPDATE/DELETE without WHERE
        #[arg(long)]
        allow_destructive: bool,
        #[command(flatten)]
        common: Common,
    },
    /// List what the configured role can see
    List {
        #[command(subcommand)]
        what: ListWhat,
        #[command(flatten)]
        common: Common,
    },
}

#[derive(Subcommand)]
enum ListWhat {
    /// Databases visible to the role
    Databases,
    /// Schemas in --database (default SNOWFLAKE_DEV_DATABASE)
    Schemas,
    /// Tables in --schema, or the whole database
    Tables,
    /// Columns of one table: database.schema.table
    Columns { table: String },
}

#[derive(Args, Clone)]
struct Common {
    /// Maximum rows to print
    #[arg(long, global = true, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=10000))]
    limit: u32,
    /// Seconds before Snowflake cancels the statement
    #[arg(long, global = true, default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..=300))]
    timeout: u32,
    #[arg(long, global = true, value_enum, default_value = "table")]
    format: Format,
    /// Session database (default SNOWFLAKE_DEV_DATABASE)
    #[arg(long, global = true)]
    database: Option<String>,
    /// Session schema
    #[arg(long, global = true)]
    schema: Option<String>,
}

pub struct Runtime<'a> {
    pub transport: &'a dyn Transport,
    pub now: u64,
    pub retry_delay: Duration,
}

pub fn run(
    args: &[String],
    env: &Env,
    rt: &Runtime,
    stdin: &mut dyn Read,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = e.exit_code();
            if code == 0 {
                let _ = write!(out, "{e}");
            } else {
                let _ = write!(err, "{e}");
            }
            return code;
        }
    };
    let (report, config) = env::load(env);
    match cli.command {
        Command::Check {
            live,
            check_database,
        } => check(
            report,
            config,
            live || check_database,
            check_database,
            rt,
            out,
        ),
        Command::Query { sql, common } => {
            let Some(config) = need_config(&report, config, err) else {
                return 2;
            };
            let sql = if sql == "-" {
                match read_sql(stdin) {
                    Ok(s) => s,
                    Err(msg) => {
                        let _ = writeln!(err, "error: {msg}");
                        return 2;
                    }
                }
            } else {
                sql
            };
            match guard::read_only(&sql) {
                Ok(statement) => execute(&config, statement, &common, false, rt, out, err),
                Err(e) => {
                    let _ = writeln!(err, "refused: {}", e.message());
                    2
                }
            }
        }
        Command::Exec {
            sql,
            execute: send,
            allow_destructive,
            common,
        } => {
            let sql = if sql == "-" {
                match read_sql(stdin) {
                    Ok(s) => s,
                    Err(msg) => {
                        let _ = writeln!(err, "error: {msg}");
                        return 2;
                    }
                }
            } else {
                sql
            };
            let Some(database) = common.database.clone() else {
                let _ = writeln!(
                    err,
                    "error: exec needs an explicit --database; it never falls back to SNOWFLAKE_DEV_DATABASE"
                );
                return 2;
            };
            if let Err(e) = guard::context_name(&database) {
                let _ = writeln!(err, "error: {e}");
                return 2;
            }
            let statement = match guard::write_statement(&sql) {
                Ok(s) => s,
                Err(e) => {
                    let _ = writeln!(err, "refused: {}", e.message());
                    return 2;
                }
            };
            if let Some(reason) = statement.destructive
                && !allow_destructive
            {
                let _ = writeln!(
                    err,
                    "refused: {reason}; add --allow-destructive if that is intended"
                );
                return 2;
            }
            if !send {
                let _ = writeln!(
                    out,
                    "dry run, nothing sent: {}; session database {}{}{}\nThe session database is only the default context: names in the SQL can reach any database the role may write to.\n{}\nadd --execute to run it",
                    statement.kind,
                    database,
                    common
                        .schema
                        .as_ref()
                        .map_or(String::new(), |s| format!(", schema {s}")),
                    if statement.destructive.is_some() {
                        " (destructive, allowed)"
                    } else {
                        ""
                    },
                    statement.sql
                );
                return 0;
            }
            let Some(config) = need_config(&report, config, err) else {
                return 2;
            };
            execute(&config, statement.sql, &common, true, rt, out, err)
        }
        Command::List { what, common } => {
            let Some(config) = need_config(&report, config, err) else {
                return 2;
            };
            match list_sql(&what, &common, &config) {
                Ok(sql) => execute(&config, sql, &common, false, rt, out, err),
                Err(msg) => {
                    let _ = writeln!(err, "error: {msg}");
                    2
                }
            }
        }
    }
}

const MAX_SQL_BYTES: u64 = 1 << 20;

/// Reads the whole statement or fails; a truncated prefix must never be executed.
pub fn read_sql(reader: &mut dyn Read) -> Result<String, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_SQL_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read the statement from stdin".to_string())?;
    if bytes.len() as u64 > MAX_SQL_BYTES {
        return Err(format!(
            "the statement on stdin is larger than {MAX_SQL_BYTES} bytes; nothing was run"
        ));
    }
    String::from_utf8(bytes).map_err(|_| "the statement on stdin is not valid UTF-8".to_string())
}

fn need_config(
    report: &diag::Report,
    config: Option<Config>,
    err: &mut dyn Write,
) -> Option<Config> {
    if config.is_none() {
        let _ = write!(err, "{}", report.render());
        let _ = writeln!(
            err,
            "configuration is not usable ({}); run `flux-snowflake-tool check` for the full report",
            report.summary()
        );
    }
    config
}

fn client<'a>(config: &Config, rt: &'a Runtime) -> Result<Client<'a>, String> {
    let token = auth::make_jwt(&config.key, &config.account, &config.user, rt.now, 300)
        .map_err(|e| e.to_string())?;
    Ok(Client {
        transport: rt.transport,
        host: config.host.clone(),
        token,
        role: config.role.clone(),
        warehouse: config.warehouse.clone(),
        retry_delay: rt.retry_delay,
    })
}

fn check(
    report: diag::Report,
    config: Option<Config>,
    live: bool,
    check_database: bool,
    rt: &Runtime,
    out: &mut dyn Write,
) -> i32 {
    let _ = writeln!(out, "flux-snowflake-tool {}", env!("CARGO_PKG_VERSION"));
    let _ = write!(out, "{}", report.render());
    let _ = writeln!(out, "{}", report.summary());
    let Some(config) = config else {
        let _ = writeln!(
            out,
            "Not ready: fix the errors above, then run `flux-snowflake-tool check` again."
        );
        return 2;
    };
    if check_database
        && !config
            .database
            .as_deref()
            .is_some_and(env::is_plain_identifier)
    {
        let _ = writeln!(
            out,
            "[error] --check-database needs SNOWFLAKE_DEV_DATABASE set to a plain identifier"
        );
        return 2;
    }
    if !live {
        let _ = writeln!(
            out,
            "Offline checks passed. Next: `flux-snowflake-tool check --live` tests the connection."
        );
        return 0;
    }
    let client = match client(&config, rt) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(out, "live: FAIL config - {e}");
            return 2;
        }
    };
    let (lines, ok) = live_check(&client, &config, check_database);
    for l in lines {
        let _ = writeln!(out, "{l}");
    }
    if ok { 0 } else { 3 }
}

fn live_check(client: &Client, config: &Config, check_database: bool) -> (Vec<String>, bool) {
    let mut checks: Vec<(&str, &str, &String)> = Vec::new();
    if let Some(v) = &config.role {
        checks.push(("role", "CURRENT_ROLE()", v));
    }
    if let Some(v) = &config.warehouse {
        checks.push(("warehouse", "CURRENT_WAREHOUSE()", v));
    }
    checks.push(("user", "CURRENT_USER()", &config.user));
    if check_database && let Some(v) = &config.database {
        checks.push(("database", "CURRENT_DATABASE()", v));
    }
    let sql = format!(
        "SELECT 1, CURRENT_VERSION(), {}",
        checks
            .iter()
            .map(|(name, e, _)| {
                if *name == "database" {
                    format!("{e} = ?")
                } else {
                    format!("UPPER({e}) = UPPER(?)")
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    let statement = Statement {
        sql,
        bindings: checks.iter().map(|(_, _, v)| (*v).clone()).collect(),
        database: if check_database {
            config.database.clone()
        } else {
            None
        },
        schema: None,
        timeout_secs: 30,
        retry: true,
        parameters: vec![("QUERY_TAG", "flux-snowflake-tool check".into())],
    };
    let rows = match client.execute(&statement) {
        Ok(r) => r,
        Err(f) => return (f.lines(false), false),
    };
    let names: Vec<&str> = checks.iter().map(|(n, _, _)| *n).collect();
    let well_formed = rows.rows.len() == 1
        && rows.rows[0].len() == 2 + names.len()
        && rows.rows[0].iter().all(Option::is_some)
        && rows.rows[0][1].as_deref().is_some_and(is_version);
    if !well_formed {
        return (Failure::Shape.lines(false), false);
    }
    let row: Vec<&str> = rows.rows[0]
        .iter()
        .map(|c| c.as_deref().unwrap_or_default())
        .collect();
    if row[0] != "1" {
        return (
            vec!["live: FAIL SELECT 1 returned an unexpected value".into()],
            false,
        );
    }
    if row[2..].iter().any(|f| *f != "true" && *f != "false") {
        return (Failure::Shape.lines(false), false);
    }
    let bad: Vec<&str> = names
        .iter()
        .zip(&row[2..])
        .filter(|(_, f)| **f != "true")
        .map(|(n, _)| *n)
        .collect();
    if !bad.is_empty() {
        return (
            vec![
                format!("live: FAIL session does not match env for: {}", bad.join(", ")),
                "hint: Snowflake started the session with a different value than the one declared; check the grants and defaults with the Snowflake admin, do not try other roles".into(),
            ],
            false,
        );
    }
    let scope = if check_database {
        "the requested database is accepted as the session context; this is not a grant audit"
    } else {
        "auth smoke only; no database, schema or table check"
    };
    let mut lines = vec![
        format!("live: PASS SELECT 1 ({scope})"),
        format!("server version: {}", row[1]),
    ];
    lines.extend(names.iter().map(|n| format!("{n} matches env: true")));
    (lines, true)
}

fn is_version(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    (2..=4).contains(&parts.len())
        && parts
            .iter()
            .all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

fn list_sql(what: &ListWhat, common: &Common, config: &Config) -> Result<String, String> {
    let database = || -> Result<String, String> {
        match (&common.database, &config.database) {
            (Some(d), _) => guard::identifier(d),
            // The environment value is the exact stored name, so refer to it case-sensitively.
            (None, Some(d)) if env::is_plain_identifier(d) => Ok(format!("\"{d}\"")),
            _ => Err("a database is needed: pass --database or set SNOWFLAKE_DEV_DATABASE".into()),
        }
    };
    Ok(match what {
        ListWhat::Databases => "SHOW TERSE DATABASES".into(),
        ListWhat::Schemas => format!("SHOW TERSE SCHEMAS IN DATABASE {}", database()?),
        ListWhat::Tables => match &common.schema {
            Some(s) => format!(
                "SHOW TERSE TABLES IN SCHEMA {}.{}",
                database()?,
                guard::identifier(s)?
            ),
            None => format!("SHOW TERSE TABLES IN DATABASE {}", database()?),
        },
        ListWhat::Columns { table } => format!("DESCRIBE TABLE {}", guard::path(table)?),
    })
}

fn execute(
    config: &Config,
    sql: String,
    common: &Common,
    write: bool,
    rt: &Runtime,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let context =
        |value: &Option<String>, fallback: Option<&String>| -> Result<Option<String>, String> {
            match value {
                Some(v) => guard::context_name(v).map(Some),
                None => Ok(fallback.filter(|d| env::is_plain_identifier(d)).cloned()),
            }
        };
    let (database, schema) = match (
        context(&common.database, config.database.as_ref()),
        context(&common.schema, None),
    ) {
        (Ok(d), Ok(s)) => (d, s),
        (Err(e), _) | (_, Err(e)) => {
            let _ = writeln!(err, "error: {e}");
            return 2;
        }
    };
    let client = match client(config, rt) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "error: {e}");
            return 2;
        }
    };
    let statement = Statement {
        sql,
        bindings: Vec::new(),
        database,
        schema,
        timeout_secs: common.timeout,
        retry: !write,
        parameters: vec![
            (
                "QUERY_TAG",
                if write {
                    "flux-snowflake-tool exec"
                } else {
                    "flux-snowflake-tool"
                }
                .into(),
            ),
            ("MULTI_STATEMENT_COUNT", "1".into()),
            ("ROWS_PER_RESULTSET", (common.limit + 1).to_string()),
        ],
    };
    match client.execute(&statement) {
        Ok(mut rows) => {
            let outcome = render::Outcome {
                over_limit: rows.rows.len() > common.limit as usize,
                partial: rows.is_partial(),
                reported_rows: rows.reported_rows,
            };
            rows.rows.truncate(common.limit as usize);
            let _ = write!(out, "{}", render::render(&rows, common.format, outcome));
            let footer = render::footer(rows.rows.len(), common.limit, outcome);
            if common.format == Format::Table {
                let _ = writeln!(out, "{footer}");
            } else if outcome.truncated() {
                let _ = writeln!(err, "{footer}");
            }
            0
        }
        Err(f) => {
            for line in f.lines(true) {
                let _ = writeln!(err, "{}", line.replacen("live: FAIL", "FAIL", 1));
            }
            if write && f.outcome_unknown() {
                let _ = writeln!(
                    err,
                    "outcome unknown: the statement may or may not have run, and it was not retried. Check the data before running it again"
                );
            }
            3
        }
    }
}
