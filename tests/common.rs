#![allow(dead_code)]
use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flux_snowflake_tool::env::Env;
use flux_snowflake_tool::http::{NetError, Reply, Transport};
use flux_snowflake_tool::{Runtime, run};
use rsa::RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use serde_json::Value;

pub struct Keys {
    pub key: RsaPrivateKey,
    pub other: RsaPrivateKey,
    pub b64_der: String,
    pub pem: String,
    pub other_pem: String,
    pub pkcs1_pem: String,
    pub pkcs1_b64: String,
}

pub fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut rng = rand::thread_rng();
        let key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let other = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        Keys {
            b64_der: STANDARD.encode(key.to_pkcs8_der().unwrap().as_bytes()),
            pem: key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
            other_pem: other.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
            pkcs1_pem: key.to_pkcs1_pem(LineEnding::LF).unwrap().to_string(),
            pkcs1_b64: STANDARD.encode(key.to_pkcs1_der().unwrap().as_bytes()),
            key,
            other,
        }
    })
}

pub const ACCOUNT: &str = "Org-Acct";
pub const USER: &str = "svc.user@example.com";
pub const ROLE: &str = "SOME_ROLE";
pub const WAREHOUSE: &str = "SOME_WH";
pub const DATABASE: &str = "SOME_DB";

pub fn good_pairs() -> Vec<(String, String)> {
    let k = keys();
    [
        ("SNOWFLAKE_ACCOUNT", ACCOUNT),
        ("SNOWFLAKE_USER", USER),
        ("SNOWFLAKE_PRIVATE_KEY_B64_DER", k.b64_der.as_str()),
        ("SNOWFLAKE_ROLE", ROLE),
        ("SNOWFLAKE_WAREHOUSE", WAREHOUSE),
        ("SNOWFLAKE_DEV_DATABASE", DATABASE),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect()
}

pub fn env_with(changes: &[(&str, Option<&str>)]) -> Env {
    let mut pairs = good_pairs();
    for (name, value) in changes {
        pairs.retain(|(k, _)| k != name);
        if let Some(v) = value {
            pairs.push((name.to_string(), v.to_string()));
        }
    }
    let refs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    Env::from_pairs(&refs)
}

pub struct Call {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

#[derive(Default)]
pub struct Fake {
    replies: RefCell<VecDeque<Result<Reply, NetError>>>,
    pub calls: RefCell<Vec<Call>>,
}

impl Fake {
    pub fn with(replies: Vec<Result<Reply, NetError>>) -> Fake {
        Fake {
            replies: RefCell::new(replies.into()),
            calls: RefCell::default(),
        }
    }
    pub fn ok(body: &str) -> Result<Reply, NetError> {
        Ok(Reply {
            status: 200,
            body: body.to_string(),
        })
    }
    pub fn status(status: u16, body: &str) -> Result<Reply, NetError> {
        Ok(Reply {
            status,
            body: body.to_string(),
        })
    }
    pub fn count(&self) -> usize {
        self.calls.borrow().len()
    }
    pub fn last_body(&self) -> Value {
        self.calls.borrow().last().unwrap().body.clone()
    }
}

impl Transport for Fake {
    fn post(&self, url: &str, headers: &[(&str, String)], body: &str) -> Result<Reply, NetError> {
        self.calls.borrow_mut().push(Call {
            url: url.to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
            body: serde_json::from_str(body).unwrap(),
        });
        self.replies
            .borrow_mut()
            .pop_front()
            .unwrap_or(Err(NetError::Other))
    }
}

pub fn go(args: &[&str], env: &Env, fake: &Fake) -> (i32, String, String) {
    go_stdin(args, env, fake, &mut std::io::empty())
}

pub fn go_stdin(
    args: &[&str],
    env: &Env,
    fake: &Fake,
    stdin: &mut dyn std::io::Read,
) -> (i32, String, String) {
    go_delay(args, env, fake, stdin, Duration::ZERO)
}

pub fn go_delay(
    args: &[&str],
    env: &Env,
    fake: &Fake,
    stdin: &mut dyn std::io::Read,
    retry_delay: Duration,
) -> (i32, String, String) {
    let rt = Runtime {
        transport: fake,
        now: 1_700_000_000,
        retry_delay,
    };
    let mut argv = vec!["flux-snowflake-tool".to_string()];
    argv.extend(args.iter().map(|a| a.to_string()));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(&argv, env, &rt, stdin, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

pub fn assert_no_secrets(text: &str) {
    let k = keys();
    for secret in [
        ACCOUNT,
        USER,
        ROLE,
        WAREHOUSE,
        DATABASE,
        k.b64_der.as_str(),
        k.pkcs1_b64.as_str(),
    ] {
        assert!(!text.contains(secret), "output leaked a value");
    }
    for line in k
        .pem
        .lines()
        .chain(k.other_pem.lines())
        .filter(|l| l.len() > 20)
    {
        assert!(!text.contains(line), "output leaked key material");
    }
}
