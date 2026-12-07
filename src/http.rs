use std::io::Read;
use std::time::Duration;

const MAX_BODY: u64 = 32 * 1024 * 1024;

pub struct Reply {
    pub status: u16,
    pub body: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetError {
    Dns,
    Connect,
    Timeout,
    Other,
}

pub trait Transport {
    fn post(&self, url: &str, headers: &[(&str, String)], body: &str) -> Result<Reply, NetError>;
}

pub struct Ureq;

impl Transport for Ureq {
    fn post(&self, url: &str, headers: &[(&str, String)], body: &str) -> Result<Reply, NetError> {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(40))
            .timeout_write(Duration::from_secs(20))
            .build();
        let mut request = agent.post(url);
        for (k, v) in headers {
            request = request.set(k, v);
        }
        let response = match request.send_string(body) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                return Err(match t.kind() {
                    ureq::ErrorKind::Dns => NetError::Dns,
                    ureq::ErrorKind::ConnectionFailed => NetError::Connect,
                    _ if t.to_string().to_lowercase().contains("timed out") => NetError::Timeout,
                    _ => NetError::Other,
                });
            }
        };
        let status = response.status();
        let mut text = String::new();
        let _ = response
            .into_reader()
            .take(MAX_BODY)
            .read_to_string(&mut text);
        Ok(Reply { status, body: text })
    }
}
