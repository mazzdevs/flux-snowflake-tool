# flux-snowflake-tool

Headless Snowflake key-pair CLI driven by Flux/VAPE `SNOWFLAKE_*` env vars.

One binary-less `python3` script, two commands: `snow test` proves the
credential works; `snow sql` runs real read-only queries. No SSO browser, no
OAuth consent screen, no Snowflake client install, no config file — the
instance's injected environment *is* the configuration.

## Why this exists

Flux/VAPE instances have three distinct Snowflake paths, and this tool is
deliberately the third:

| Path | Auth | Fits |
|---|---|---|
| `snow` CLI with `externalbrowser` (the [snowflake skill][snow-skill]) | Human SSO | A person at a laptop |
| Guardian OAuth `snowflake` MCP tool | Flux consent flow | Interactive queries through an agent gateway |
| **flux-snowflake-tool** (this repo) | Key-pair JWT from env vars | Headless agents, scripts, CI-style checks |

[snow-skill]: https://github.com/dutchie-cclaude-plugins/dutchie-claude-plugins-edge

Auth and key handling follow [mazz-flux-skills flux-snowflake-env][skill]
verbatim: unencrypted PKCS8 RSA keys only (`SNOWFLAKE_PRIVATE_KEY_B64_DER`
wins over `SNOWFLAKE_PRIVATE_KEY_PEM`), RS256 key-pair JWT against the Snowflake
SQL REST API v2, the account identifier validated before any request. Error
messages are value-free; env values and key material are never printed.

[skill]: https://github.com/mazzdevs/mazz-flux-skills

## Install

```bash
git clone https://github.com/mazzdevs/flux-snowflake-tool.git
ln -sf "$(pwd)/flux-snowflake-tool/bin/snow" ~/.local/bin/snow
```

Requires `python3` with `cryptography` and `requests` — both are preinstalled
on Flux/VAPE instances. Nothing else; there is no build step and no config
file to maintain.

## Quickstart

```bash
snow test
# test: PASS account reachable, key-pair auth accepted
# server version: 10.43.102
# role matches env: true
# warehouse matches env: true
# user matches env: true

snow sql "SELECT CURRENT_ROLE(), CURRENT_WAREHOUSE()"
# CURRENT_ROLE()	CURRENT_WAREHOUSE()
# APP-SNOWFLAKE-PROD-ENGINEERING	PUBLIC_XS_STD

snow sql "SELECT COUNT(*) FROM mydb.myschema.mytable" \
    --db DUTCHIE --schema MODELS --json --coerce
# {"COUNT(*)": 501344719}
```

Run `snow test` first on a new instance: it proves the account resolves, the
key is registered to the user, and the declared role/warehouse can start a
session. It proves nothing about object grants — privilege errors on real
queries are grants questions, not connection failures.

## Commands

### `snow test`

Live auth smoke: signs a key-pair JWT and sends one constant statement
(`SELECT 1` plus `CURRENT_VERSION()` and role/warehouse/user comparisons
against the env). PASS is printed only when the response is exactly the
expected row with `true` for every configured comparison; unset variables are
not compared, and no response values are echoed.

### `snow sql "STATEMENT"`

Runs one statement and prints TSV (or JSON with `--json`). Read-only:

| Option | Meaning | Default |
|---|---|---|
| `--db` | Database (`SNOWFLAKE_DEV_DATABASE` if unset) | env fallback |
| `--schema` | Schema | none |
| `--role` | Session role (`SNOWFLAKE_ROLE` if unset) | env fallback |
| `--warehouse`, `--wh` | Warehouse (`SNOWFLAKE_WAREHOUSE` if unset) | env fallback |
| `--timeout` | Statement timeout, seconds | 120 |
| `--max-rows` | Row cap; truncation note on stderr | 10000 |
| `--json` | One JSON object per row | off (TSV) |
| `--coerce` | With `--json`: FIXED/REAL → numbers, BOOLEAN → true/false | off |
| `--no-header` | Omit the TSV header row | header on |

## Environment variables

Names only — never print values.

| Variable | Kind | Notes |
|---|---|---|
| `SNOWFLAKE_ACCOUNT` | required | Account identifier, e.g. `<org>-<account>` or locator. Must be the account that holds the data you need; dev and prod accounts are separate. |
| `SNOWFLAKE_USER` | required | Snowflake login name (often an email). |
| `SNOWFLAKE_PRIVATE_KEY_B64_DER` | key (option A) | Single-line base64 of raw **unencrypted PKCS8 DER** bytes. Preferred: survives secret UIs that strip newlines. |
| `SNOWFLAKE_PRIVATE_KEY_PEM` | key (option B) | **Unencrypted PKCS8 PEM** (header `PRIVATE KEY`). Collapsed or `\n`-escaped newlines are repaired. |
| `SNOWFLAKE_ROLE` | optional | Key-pair credentials may be allowed fewer roles than an interactive SSO login. |
| `SNOWFLAKE_WAREHOUSE` | optional | Warehouse for the session. |
| `SNOWFLAKE_DEV_DATABASE` | optional | Default for `--db` only. |

If both key variables are set, the DER variable is used first. They can hold
different keys; only a key registered on the Snowflake user authenticates.

## Contract

- **Read-only, fail closed.** Only statements whose first token is `SELECT`,
  `WITH`, `SHOW`, `DESCRIBE` or `EXPLAIN` are submitted. Anything else —
  `INSERT`, `DELETE`, `CALL`, `GRANT`, a trailing `; INSERT ...` smuggled in
  comments — is refused locally before any request. The session role's
  grants are the real limit; this guard prevents accidents, not privilege.
- **Multi-partition results** are fetched automatically. Partition 0 arrives
  inline in the submit response; partitions 1..N are fetched via
  `?partition=` and stitched in order.
- **Async statements** (HTTP 202) are polled until completion and cancelled
  at the deadline when `--timeout` elapses.
- **Requests are hardened:** HTTPS to `<account>.snowflakecomputing.com` only
  (the account string is validated), certificate verification on, redirects
  refused, at most one retry for network errors / 429 / 5xx and none for auth
  failures.
- **JSON output types:** the SQL API returns every value as text. `--coerce`
  turns FIXED/REAL into numbers and BOOLEAN into true/false; TEXT, dates and
  timestamps stay strings. NULL is JSON `null` in either mode.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 2 | Configuration: missing required env var, or the key failed format validation |
| 3 | Query or auth failure: HTTP error, Snowflake error, refusal, timeout |

## Troubleshooting

| Output | Likely cause | Action |
|---|---|---|
| `http=401 snowflake_code=390144` | JWT rejected: key not registered for this user, wrong account/user, or clock skew | Check the key's public half is assigned to this user and the account is right. Do not retry in a loop. |
| `config: FAIL private key is not PKCS8` | Wrong key format (PKCS1, encrypted, or base64 of PEM text) | Regenerate as unencrypted PKCS8; prefer the B64 DER variable. |
| `SQL compilation error ... invalid identifier` | Column name or session context (`--db`/`--schema`) is wrong | `snow sql "SHOW COLUMNS IN <table>"` first; warehouse models often use `NK_`/`SK_` naming. |
| `Object ... does not exist or not authorized` | Missing grant, or dev-clone refresh dropped a custom schema | Check grants; rebuild the schema. |
| Refused: `starts with 'INSERT'` | Intentional — the CLI is read-only | Use dbt or an authorized client for writes. |
| Empty output, exit 0 | The query genuinely returned zero rows | Filters (`_storage = '...'`, storage-scoped schemas) often explain it. |

## Related

- **[flux-snowflake-env][skill]** — the env-var connection skill this tool
  shares auth with; its check script covers offline format validation and a
  `--check-database` object/privilege probe, which this tool deliberately
  does not duplicate.
- **snowflake-stub** — answers Snowflake.Data driver wire calls with fixture
  rows for local app development; unrelated code, same author.
