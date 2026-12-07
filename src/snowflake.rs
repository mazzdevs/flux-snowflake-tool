use std::time::Duration;

use serde_json::{Value, json};

use crate::http::{NetError, Transport};

pub struct Client<'a> {
    pub transport: &'a dyn Transport,
    pub host: String,
    pub token: String,
    pub role: Option<String>,
    pub warehouse: Option<String>,
    pub retry_delay: Duration,
}

pub struct Statement {
    pub sql: String,
    pub bindings: Vec<String>,
    pub database: Option<String>,
    pub schema: Option<String>,
    pub timeout_secs: u32,
    /// Allow one retry after a network error, 429 or 5xx. Never for statements that change data.
    pub retry: bool,
    pub parameters: Vec<(&'static str, String)>,
}

pub struct Rows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    /// `numRows` from the response metadata, when present.
    pub reported_rows: Option<u64>,
    /// Number of result partitions the server reported; only the first is read.
    pub partitions: usize,
}

impl Rows {
    /// True when the server says more rows exist than were returned in this response.
    pub fn is_partial(&self) -> bool {
        self.partitions > 1
            || self
                .reported_rows
                .is_some_and(|n| n > self.rows.len() as u64)
    }
}

pub enum Failure {
    Network(NetError),
    Redirect(u16),
    Http {
        status: u16,
        code: String,
        message: String,
    },
    Unfinished,
    Shape,
}

pub fn clean_message(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(300).collect()
}

impl Client<'_> {
    pub fn execute(&self, st: &Statement) -> Result<Rows, Failure> {
        let mut body = json!({"statement": st.sql, "timeout": st.timeout_secs});
        if !st.bindings.is_empty() {
            let bindings: serde_json::Map<String, Value> = st
                .bindings
                .iter()
                .enumerate()
                .map(|(i, v)| ((i + 1).to_string(), json!({"type": "TEXT", "value": v})))
                .collect();
            body["bindings"] = Value::Object(bindings);
        }
        for (key, value) in [
            ("role", &self.role),
            ("warehouse", &self.warehouse),
            ("database", &st.database),
            ("schema", &st.schema),
        ] {
            if let Some(v) = value {
                body[key] = json!(v);
            }
        }
        if !st.parameters.is_empty() {
            body["parameters"] = Value::Object(
                st.parameters
                    .iter()
                    .map(|(k, v)| (k.to_string(), json!(v)))
                    .collect(),
            );
        }
        let headers = [
            ("Authorization", format!("Bearer {}", self.token)),
            (
                "X-Snowflake-Authorization-Token-Type",
                "KEYPAIR_JWT".to_string(),
            ),
            ("Content-Type", "application/json".to_string()),
            ("Accept", "application/json".to_string()),
            (
                "User-Agent",
                format!("flux-snowflake-tool/{}", env!("CARGO_PKG_VERSION")),
            ),
        ];
        let url = format!("https://{}/api/v2/statements", self.host);
        let payload = body.to_string();
        let mut last = Failure::Shape;
        let attempts = if st.retry { 2 } else { 1 };
        for attempt in 1..=attempts {
            match self.transport.post(&url, &headers, &payload) {
                Err(e) => last = Failure::Network(e),
                Ok(reply) if matches!(reply.status, 429 | 500 | 502 | 503 | 504) => {
                    last = http_failure(reply.status, &reply.body)
                }
                Ok(reply) => return parse(reply.status, &reply.body),
            }
            if attempt < attempts {
                std::thread::sleep(self.retry_delay);
            }
        }
        Err(last)
    }
}

fn http_failure(status: u16, body: &str) -> Failure {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let code = parsed
        .as_ref()
        .and_then(|v| v.get("code"))
        .and_then(|c| {
            c.as_str()
                .map(str::to_string)
                .or_else(|| c.as_u64().map(|n| n.to_string()))
        })
        .filter(|c| !c.is_empty() && c.len() <= 8 && c.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| {
            if parsed.is_some() {
                "unknown".into()
            } else {
                "unparsed".into()
            }
        });
    let message = parsed
        .as_ref()
        .and_then(|v| v.get("message"))
        .and_then(Value::as_str)
        .map(clean_message)
        .unwrap_or_default();
    Failure::Http {
        status,
        code,
        message,
    }
}

fn parse(status: u16, body: &str) -> Result<Rows, Failure> {
    if (300..400).contains(&status) {
        return Err(Failure::Redirect(status));
    }
    if status == 202 {
        return Err(Failure::Unfinished);
    }
    if status != 200 {
        return Err(http_failure(status, body));
    }
    let value: Value = serde_json::from_str(body).map_err(|_| Failure::Shape)?;
    let data = value
        .get("data")
        .and_then(Value::as_array)
        .ok_or(Failure::Shape)?;
    let mut rows = Vec::with_capacity(data.len());
    for row in data {
        let cells = row.as_array().ok_or(Failure::Shape)?;
        rows.push(
            cells
                .iter()
                .map(|c| match c {
                    Value::Null => Ok(None),
                    Value::String(s) => Ok(Some(s.clone())),
                    Value::Number(n) => Ok(Some(n.to_string())),
                    Value::Bool(b) => Ok(Some(b.to_string())),
                    _ => Err(Failure::Shape),
                })
                .collect::<Result<Vec<_>, _>>()?,
        );
    }
    let width = rows.first().map_or(0, Vec::len);
    if !rows.is_empty() && (width == 0 || rows.iter().any(|r| r.len() != width)) {
        return Err(Failure::Shape);
    }
    let named: Option<Vec<String>> = value
        .pointer("/resultSetMetaData/rowType")
        .and_then(Value::as_array)
        .map(|cols| {
            cols.iter()
                .map(|c| clean_message(c.get("name").and_then(Value::as_str).unwrap_or("?")))
                .collect()
        });
    let columns = match named {
        Some(c) if rows.is_empty() || c.len() == width => c,
        Some(_) => return Err(Failure::Shape),
        None => (1..=width).map(|i| format!("col{i}")).collect(),
    };
    let reported_rows = value
        .pointer("/resultSetMetaData/numRows")
        .and_then(Value::as_u64);
    if reported_rows.is_some_and(|n| n < rows.len() as u64) {
        return Err(Failure::Shape);
    }
    let partitions = value
        .pointer("/resultSetMetaData/partitionInfo")
        .and_then(Value::as_array)
        .map_or(1, Vec::len);
    Ok(Rows {
        columns,
        rows,
        reported_rows,
        partitions,
    })
}

impl Failure {
    /// True when the statement may have run even though the call failed.
    pub fn outcome_unknown(&self) -> bool {
        match self {
            Failure::Network(_) | Failure::Unfinished | Failure::Shape => true,
            Failure::Http { status, .. } => *status >= 500 || *status == 408,
            Failure::Redirect(_) => false,
        }
    }

    /// Fixed, value-free lines. The server message is shown only when `show_message` is set.
    pub fn lines(&self, show_message: bool) -> Vec<String> {
        match self {
            Failure::Network(e) => {
                let (what, fix) = match e {
                    NetError::Dns => (
                        "could not resolve the Snowflake host name",
                        "check SNOWFLAKE_ACCOUNT spelling and network/WARP access",
                    ),
                    NetError::Connect => (
                        "could not connect to Snowflake",
                        "check network, proxy and WARP access to *.snowflakecomputing.com",
                    ),
                    NetError::Timeout => (
                        "the request timed out",
                        "check network access; the statement may still be running on the server",
                    ),
                    NetError::Other => (
                        "a network or TLS error occurred",
                        "check network access and that no proxy is intercepting TLS",
                    ),
                };
                vec![
                    format!("live: FAIL network: {what}"),
                    format!("hint: {fix}"),
                ]
            }
            Failure::Redirect(s) => vec![
                format!("live: FAIL http={s} redirect refused"),
                "hint: the account host answered with a redirect; check SNOWFLAKE_ACCOUNT".into(),
            ],
            Failure::Unfinished => vec![
                "live: FAIL the statement had not finished when the response returned (HTTP 202)"
                    .into(),
                "hint: raise --timeout, or use a smaller query; the server may still be running it"
                    .into(),
            ],
            Failure::Shape => vec!["live: FAIL unexpected response shape".into()],
            Failure::Http {
                status,
                code,
                message,
            } => {
                let mut out = vec![format!("live: FAIL http={status} snowflake_code={code}")];
                if show_message && !message.is_empty() && *status != 401 {
                    out.push(format!("server message: {message}"));
                }
                if let Some(h) = hint(*status, code, message) {
                    out.push(format!("hint: {h}"));
                }
                out
            }
        }
    }
}

fn hint(status: u16, code: &str, message: &str) -> Option<&'static str> {
    if code == "390144" || status == 401 {
        return Some(
            "JWT rejected: the public key is not registered for this user, the account or user is wrong, or the clock is skewed. Do not retry in a loop",
        );
    }
    let text = message.to_lowercase();
    let pairs: [(&[&str], &str); 4] = [
        (
            &["not granted to this user"],
            "the configured role is not granted to this user; ask the Snowflake admin, do not try other roles",
        ),
        (
            &["role", "does not exist or not authorized"],
            "the configured role does not exist or this user cannot use it",
        ),
        (
            &["warehouse", "does not exist or not authorized"],
            "the configured warehouse does not exist or the role cannot use it",
        ),
        (
            &["database", "does not exist or not authorized"],
            "the database does not exist or the role has no USAGE on it",
        ),
    ];
    for (needles, h) in pairs {
        if needles.iter().all(|n| text.contains(n)) {
            return Some(h);
        }
    }
    match status {
        403 => Some(
            "access was refused; a Snowflake network policy may block this IP, or the user is disabled",
        ),
        404 => Some("the host answered 404; SNOWFLAKE_ACCOUNT is probably wrong"),
        429 | 500 | 502 | 503 | 504 => {
            Some("Snowflake or the network is throttling or unavailable; wait before trying again")
        }
        _ => None,
    }
}
