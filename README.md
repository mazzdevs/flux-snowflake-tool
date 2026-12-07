# flux-snowflake-tool

Headless Snowflake key-pair CLI driven by Flux/VAPE `SNOWFLAKE_*` env vars.

Auth and key handling follow [mazz-flux-skills flux-snowflake-env](https://github.com/mazzdevs/mazz-flux-skills)
verbatim: unencrypted PKCS8 RSA keys only (B64 DER var wins over PEM var),
RS256 key-pair JWT against the SQL REST API v2. The CLI never prints env
values or key material, and error messages are value-free.

## Install

```bash
git clone https://github.com/mazzdevs/flux-snowflake-tool.git
ln -sf "$(pwd)/flux-snowflake-tool/bin/snow" ~/.local/bin/snow
```

Requires `python3` with `cryptography` and `requests` (both present on
Flux/VAPE instances). No other dependencies.

## Usage

```bash
snow test          # live auth smoke: SELECT 1 + role/warehouse/user match env
snow sql "SELECT CURRENT_ROLE()"                          # read-only query, TSV
snow sql "..." --db DUTCHIE --schema MODELS --json        # one JSON object per row
snow sql "..." --json --coerce                            # FIXED/REAL -> numbers, BOOLEAN -> bool
snow sql "SHOW COLUMNS IN mydb.myschema.mytable"          # metadata works too
```

Options for `sql`: `--db`, `--schema`, `--role`, `--warehouse/--wh` (default
from `SNOWFLAKE_ROLE` / `SNOWFLAKE_WAREHOUSE` / `SNOWFLAKE_DEV_DATABASE`),
`--timeout SECONDS` (statement timeout, default 120), `--max-rows N`
(default 10000), `--json`, `--coerce`, `--no-header`.

## Contract

- **Read-only, fail closed.** Only statements starting with SELECT, WITH,
  SHOW, DESCRIBE, or EXPLAIN are submitted. Everything else is refused
  locally (the role's grants are the real limit; this guard prevents
  accidents, not privilege).
- **Multi-partition results** are fetched automatically (partition 0
  arrives inline in the submit response; partitions 1..N via
  `?partition=`).
- **Async statements** (HTTP 202) are polled to completion and cancelled at
  the deadline.
- All values arrive as strings — the SQL API returns everything as text.
  `--coerce` converts FIXED/REAL to numbers and BOOLEAN to true/false
  in `--json` output; TEXT, dates and timestamps stay strings. NULL is
  JSON null in either mode.
