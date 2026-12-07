# flux-snowflake-tool

A small, static CLI that talks to Snowflake from a Flux/VAPE instance using the `SNOWFLAKE_*` environment variables Flux already injects. It signs a key-pair JWT in memory and calls the Snowflake SQL REST API v2. No Snowflake client, driver or Python is needed.

It replaces the Python checker in the `flux-snowflake-env` skill and adds read-only queries and a schema browser.

## Differences from the Python checker

This is not a line-for-line port. A malformed `SNOWFLAKE_PRIVATE_KEY_PEM` is an error even when the selected `SNOWFLAKE_PRIVATE_KEY_B64_DER` is valid, so a broken unused variable is reported instead of ignored. `query` and `list` do not exist in the Python checker.

## Commands

```sh
flux-snowflake-tool check                    # validate the variables (offline, no network)
flux-snowflake-tool check --live             # + one SELECT 1 round trip with the declared role/warehouse
flux-snowflake-tool check --check-database   # + confirm SNOWFLAKE_DEV_DATABASE is accepted as session context

flux-snowflake-tool query "select current_version()" [--limit 100] [--timeout 30] [--format table|json|csv] [--database D] [--schema S]
echo "show tables" | flux-snowflake-tool query -

flux-snowflake-tool list databases
flux-snowflake-tool list schemas [--database D]
flux-snowflake-tool list tables  [--database D] [--schema S]
flux-snowflake-tool list columns <database.schema.table>
```

Exit codes: `0` ok, `2` configuration, usage or refused statement, `3` Snowflake or network failure.

## Environment variables

| Variable | Needed | Notes |
|---|---|---|
| `SNOWFLAKE_ACCOUNT` | yes | Account identifier such as `orgname-account`; not a URL. |
| `SNOWFLAKE_USER` | yes | Login name. |
| `SNOWFLAKE_PRIVATE_KEY_B64_DER` | one key | Base64 of the unencrypted PKCS8 DER key. Wins when both are set. |
| `SNOWFLAKE_PRIVATE_KEY_PEM` | one key | Unencrypted PKCS8 PEM. Lost or `\n`-escaped line breaks are repaired with a warning. |
| `SNOWFLAKE_ROLE`, `SNOWFLAKE_WAREHOUSE` | no | Sent with every request. |
| `SNOWFLAKE_DEV_DATABASE` | no | Default database context for `query` and `list`; required by `--check-database`. |

`check` reports every problem at once with a fixed message and a fix, and never prints a value. It catches missing, empty, quoted and multi-line values, a URL in the account, PKCS1 or encrypted or EC or public keys, base64 of PEM text, two key variables that hold different keypairs, near-miss variable names such as `snowflake_user`, and variables this tool does not read.

## Safety properties

- Credentials stay in memory; nothing is written to disk. TLS verification is on and redirects are refused.
- `query` accepts one `SELECT`, `WITH`, `SHOW`, `DESCRIBE` or `EXPLAIN` statement. A client-side scan refuses writes, DDL, `CALL`, multiple statements, `SYSTEM$` functions (for example `SYSTEM$CANCEL_QUERY`) and sequence `NEXTVAL`/`GETNEXTVAL`, however they are cased, quoted or commented, and the request also sets `MULTI_STATEMENT_COUNT=1`. **This is a guard, not a security boundary.** It cannot see side effects of user-defined or external functions, so use a role that only has read privileges.
- A statement on stdin must be valid UTF-8 and at most 1 MiB; anything else is refused before any request is made.
- Row output is capped (`--limit`, default 100, max 10000) using Snowflake's `ROWS_PER_RESULTSET`, and statements are cancelled by the server after `--timeout` seconds (default 30, max 300). Only the first result partition is read: if the server reports more rows or partitions than were returned, every format says the result is PARTIAL (`"partial": true` and `"truncated": true` in JSON, a note on stderr for CSV) instead of presenting it as complete.
- Requests carry `QUERY_TAG=flux-snowflake-tool` so they are easy to find in query history.
- Names passed to `list` and `--database/--schema` must be plain or double-quoted identifiers and are never spliced into SQL as free text. In the request context a plain name is upper-cased and a double-quoted name keeps its case, without the quotes. `check --check-database` only confirms that the session context was accepted; it is not a grant audit.
- Query results are printed because you asked for them. Control characters are escaped in table output.
- `check` errors never echo the server message; `query` and `list` show a sanitized, truncated server message so SQL errors are usable.

## Install

Download the archive for your platform from the [releases page](https://github.com/mazzdevs/flux-snowflake-tool/releases), verify it against the `.sha256` file next to it, and put `flux-snowflake-tool` on your `PATH`. Linux builds are static (musl), so they do not depend on the system glibc.

```sh
sha256sum -c flux-snowflake-tool-<version>-<platform>.tar.gz.sha256
tar -xzf flux-snowflake-tool-<version>-<platform>.tar.gz
```

Or build from source with a Rust toolchain: `cargo build --release`.

## Development

```sh
cargo fmt --check && cargo clippy --all-targets && cargo test
```

Tests are offline: HTTP is replaced by a fake transport and keys are generated at test time.
