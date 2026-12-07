# flux-snowflake-tool

Headless Snowflake key-pair CLI for Flux/VAPE, driven by the `SNOWFLAKE_*` environment variables the instance already injects. One static Rust binary: it signs a key-pair JWT in memory and calls the Snowflake SQL REST API v2. No Snowflake client, driver, Python, browser login or config file.

**Docs page:** https://andrew-mazzola.pages.dutchie.tools/flux-snowflake-tool/

It replaces the earlier Python `bin/snow` script in this repo and the Python checker in the `flux-snowflake-env` skill. Status: v0.1, in review, no release yet.

## Why this exists

Flux/VAPE instances have three Snowflake paths; this tool is the third.

| Path | Auth | Fits |
|---|---|---|
| `snow` CLI with `externalbrowser` | Human SSO | A person at a laptop |
| Guardian OAuth `snowflake` MCP tool | Flux consent flow | Interactive queries through an agent gateway |
| **flux-snowflake-tool** (this repo) | Key-pair JWT from env vars | Headless agents, scripts, CI-style checks |

## Install

Download the archive for your platform from the [releases page](https://github.com/mazzdevs/flux-snowflake-tool/releases) once a release exists, verify it against the `.sha256` file next to it, and put `flux-snowflake-tool` on your `PATH`. Linux builds are static (musl).

```sh
sha256sum -c flux-snowflake-tool-<version>-<platform>.tar.gz.sha256
tar -xzf flux-snowflake-tool-<version>-<platform>.tar.gz
```

Until then, build from source with a Rust toolchain: `cargo build --release` (binary in `target/release/`).

## Quickstart

```sh
flux-snowflake-tool check                  # offline: validate every variable, no network
flux-snowflake-tool check --check-database # + live SELECT 1 and the database context
flux-snowflake-tool query "select current_role(), current_warehouse()"
flux-snowflake-tool list tables --database MYDB --schema MYSCHEMA
```

Run `check` first on a new instance. It proves the account resolves, the key is registered to the user, and the declared role and warehouse can start a session. It proves nothing about object grants; a privilege error on a real query is a grants question, not a connection failure.

## Commands

```sh
flux-snowflake-tool check [--live] [--check-database]
flux-snowflake-tool query <sql|-> [--limit 100] [--timeout 30] [--format table|json|csv] [--database D] [--schema S]
flux-snowflake-tool exec <sql|-> --database D [--schema S] [--execute] [--allow-destructive] [--timeout 30]

flux-snowflake-tool list databases
flux-snowflake-tool list schemas [--database D]
flux-snowflake-tool list tables  [--database D] [--schema S]
flux-snowflake-tool list columns <database.schema.table>
```

| Command | What it does |
|---|---|
| `check` | Validates the variables offline and reports every problem at once, each with a fix. `--live` adds one `SELECT 1` round trip and compares role, warehouse and user. `--check-database` implies `--live` and confirms `SNOWFLAKE_DEV_DATABASE` is accepted as session context. |
| `query` | Runs one read-only statement. `-` reads the statement from stdin. `--limit` 1..10000, `--timeout` 1..300 seconds. |
| `exec` | Loads mock data: one `INSERT`, `UPDATE`, `DELETE`, `MERGE`, `TRUNCATE`, or `CREATE`/`ALTER`/`DROP` of a `TABLE`, `VIEW`, `SCHEMA` or `SEQUENCE`. **Dry run by default**: it prints what it would do and sends nothing until `--execute` is given. `--database` is required and never falls back to `SNOWFLAKE_DEV_DATABASE`. Any database the role can write to is allowed; the role's grants are the real limit. See [Writing data](#writing-data-exec). |
| `list` | Fixed `SHOW`/`DESCRIBE` statements for databases, schemas, tables and columns. |

Exit codes: `0` ok, `2` configuration, usage or refused statement, `3` Snowflake or network failure.

## Environment variables

Names only; values are never printed.

| Variable | Needed | Notes |
|---|---|---|
| `SNOWFLAKE_ACCOUNT` | yes | Account identifier such as `orgname-account`; not a URL. Must be the account that holds the data you need. |
| `SNOWFLAKE_USER` | yes | Login name. |
| `SNOWFLAKE_PRIVATE_KEY_B64_DER` | one key | Base64 of the unencrypted PKCS8 DER key, on one line. Wins when both are set. |
| `SNOWFLAKE_PRIVATE_KEY_PEM` | one key | Unencrypted PKCS8 PEM. Lost or `\n`-escaped line breaks are repaired with a warning. |
| `SNOWFLAKE_ROLE`, `SNOWFLAKE_WAREHOUSE` | no | Sent with every request. |
| `SNOWFLAKE_DEV_DATABASE` | no | Default database context for `query` and `list`; required by `--check-database`. Used as the exact, case-sensitive stored name (never upper-cased); `list` quotes it in SQL. |

`check` catches missing, empty, quoted and multi-line values, a URL in the account, PKCS1 or encrypted or EC or public keys, base64 of PEM text, two key variables that hold different keypairs, near-miss variable names such as `snowflake_user`, and `SNOWFLAKE_*` variables this tool does not read.

## Writing data (`exec`)

`exec` exists to load mock data into a database such as a personal sandbox. It is separate from `query`, which stays read-only.

```sh
flux-snowflake-tool exec "create table if not exists mock_orders (id number, total number(10,2))" --database MYDB --schema MYSCHEMA
flux-snowflake-tool exec "insert into mock_orders values (1, 9.99), (2, 19.50)" --database MYDB --schema MYSCHEMA          # dry run
flux-snowflake-tool exec "insert into mock_orders values (1, 9.99), (2, 19.50)" --database MYDB --schema MYSCHEMA --execute
```

- **Dry run first.** Without `--execute` nothing is sent, no credentials are needed, and the statement kind, target database and text are printed.
- **Explicit session context, not a fence.** `--database` is required and nothing is written to a default, but it only sets the session context. Fully qualified names in the SQL can write to any other database the role may write to, and the dry run says so.
- **Destructive statements need `--allow-destructive`**: `DROP`, `TRUNCATE`, `CREATE OR REPLACE`, `INSERT OVERWRITE`, `UPDATE` or `DELETE` without a `WHERE` on the statement itself (a `WHERE` inside a subquery does not count), `MERGE ... DELETE`, and `ALTER` that drops, swaps or renames.
- **Refused always:** `GRANT`, `REVOKE`, `CALL`, `COPY`, `EXECUTE`, `UNDROP`, `SYSTEM$` functions, multiple statements, and any `CREATE`/`ALTER`/`DROP` of something other than a table, view, schema or sequence (users, roles, warehouses, databases, stages, functions, procedures, tasks, integrations). `ALTER SESSION` is refused too.
- **Never retried.** A failed write is not sent twice. If the outcome is unknown (network error, timeout, HTTP 408 or 5xx, still running, unreadable response), the tool says so; check the data before running it again.
- **Not a security boundary.** The scan is a heuristic: it cannot judge how selective a `WHERE` is (`WHERE 1=1` passes). It cannot see what a user-defined function does, and it does not know what your role may touch. Use a role whose write grants cover only what you intend. Statements carry `QUERY_TAG=flux-snowflake-tool exec`.

## Safety properties

- Credentials stay in memory; nothing is written to disk. TLS verification is on, redirects are refused, and requests go only to the validated account host.
- `query` (read-only; see `exec` above for writes) accepts one `SELECT`, `WITH`, `SHOW`, `DESCRIBE` or `EXPLAIN` statement. A client-side scan refuses writes, DDL, `CALL`, multiple statements, `SYSTEM$` functions (for example `SYSTEM$CANCEL_QUERY`) and sequence `NEXTVAL`/`GETNEXTVAL`, however they are cased, quoted or commented, and the request also sets `MULTI_STATEMENT_COUNT=1`. **This is a guard, not a security boundary.** It cannot see side effects of user-defined or external functions, so use a role that only has read privileges.
- A statement on stdin must be valid UTF-8 and at most 1 MiB; anything else is refused before any request is made.
- Row output is capped (`--limit`) with `ROWS_PER_RESULTSET`, and the server cancels a statement after `--timeout` seconds. Only the first result partition is read: if the server reports more rows or partitions than were returned, every format says the result is PARTIAL (`"partial": true` and `"truncated": true` in JSON, a note on stderr for CSV) instead of presenting it as complete.
- Requests carry `QUERY_TAG=flux-snowflake-tool` so they are easy to find in query history.
- Names for `list`, `--database` and `--schema` must be plain or double-quoted identifiers and are never spliced into SQL as free text. In the request context a plain name is upper-cased and a double-quoted name keeps its case, without the quotes.
- `check` errors never echo the server message; `query` and `list` show a sanitized, truncated server message so SQL errors are usable. Control characters are escaped in table output.

## Differences from the Python tools

Not a line-for-line port. Compared with the earlier `bin/snow` script and the skill's checker:

- A malformed `SNOWFLAKE_PRIVATE_KEY_PEM` is an error even when the DER variable is valid.
- Results are limited to the first partition and flagged PARTIAL; the Python `bin/snow` fetched all partitions.
- No async-statement polling, no `--role`/`--warehouse` flags (use the environment variables), no TSV output and no `--coerce`; values are returned as text. Output formats are `table`, `json` and `csv`.
- `check` replaces `snow test`; `list` is new.

## Troubleshooting

| Output | Likely cause | Action |
|---|---|---|
| `390144` or HTTP 401 on `check --live` | JWT rejected: key not registered for this user, wrong account or user, or clock skew | Check the key's public half is assigned to this user and the account is right. Do not retry in a loop. |
| `[error]` about key format | PKCS1, encrypted, EC or public key, or base64 of PEM text | Regenerate as unencrypted PKCS8; prefer the B64 DER variable. |
| `invalid identifier` | Wrong column name or session context | `flux-snowflake-tool list columns <db.schema.table>` first. |
| `does not exist or not authorized` | Missing grant, or the object was dropped by a clone refresh | Check grants. |
| `refused:` | Intentional: the statement is not read-only | Use dbt or an authorized client for writes. |
| `PARTIAL` in the footer | The server returned more rows than the first partition | Narrow the query or add a filter. |
| Empty output, exit 0 | The query returned zero rows | Check filters and the database/schema context. |

## Development

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

Tests are offline: HTTP is replaced by a fake transport and keys are generated at test time.

## Related

- [mazz-flux-skills](https://github.com/mazzdevs/mazz-flux-skills): the `flux-snowflake-env` skill that shares this tool's auth rules.
- Docs page: https://andrew-mazzola.pages.dutchie.tools/flux-snowflake-tool/
