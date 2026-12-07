use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flux_snowflake_tool::env::Env;
use flux_snowflake_tool::http::Ureq;
use flux_snowflake_tool::{Runtime, run};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let rt = Runtime {
        transport: &Ureq,
        now,
        retry_delay: Duration::from_secs(2),
    };
    let code = run(
        &args,
        &Env::from_process(),
        &rt,
        &mut std::io::stdin(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    std::process::exit(code);
}
