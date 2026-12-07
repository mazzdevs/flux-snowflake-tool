//! Findings are fixed text that names variables, never their values.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Ok,
    Info,
    Warn,
    Error,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub level: Level,
    pub var: Option<String>,
    pub msg: String,
    pub fix: Option<String>,
}

#[derive(Default, Debug)]
pub struct Report {
    pub findings: Vec<Finding>,
}

impl Report {
    fn push(&mut self, level: Level, var: Option<&str>, msg: impl Into<String>, fix: Option<&str>) {
        self.findings.push(Finding {
            level,
            var: var.map(str::to_string),
            msg: msg.into(),
            fix: fix.map(str::to_string),
        });
    }

    pub fn ok(&mut self, var: &str, msg: impl Into<String>) {
        self.push(Level::Ok, Some(var), msg, None);
    }

    pub fn info(&mut self, var: Option<&str>, msg: impl Into<String>) {
        self.push(Level::Info, var, msg, None);
    }

    pub fn warn(&mut self, var: Option<&str>, msg: impl Into<String>, fix: &str) {
        self.push(Level::Warn, var, msg, Some(fix));
    }

    pub fn error(&mut self, var: Option<&str>, msg: impl Into<String>, fix: &str) {
        self.push(Level::Error, var, msg, Some(fix));
    }

    pub fn count(&self, level: Level) -> usize {
        self.findings.iter().filter(|f| f.level == level).count()
    }

    pub fn has_errors(&self) -> bool {
        self.count(Level::Error) > 0
    }

    pub fn extend(&mut self, other: Report) {
        self.findings.extend(other.findings);
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for f in &self.findings {
            let tag = match f.level {
                Level::Ok => "[ok]   ",
                Level::Info => "[info] ",
                Level::Warn => "[warn] ",
                Level::Error => "[error]",
            };
            match &f.var {
                Some(v) => out.push_str(&format!("{tag} {v}: {}\n", f.msg)),
                None => out.push_str(&format!("{tag} {}\n", f.msg)),
            }
            if let Some(fix) = &f.fix {
                out.push_str(&format!("        fix: {fix}\n"));
            }
        }
        out
    }

    pub fn summary(&self) -> String {
        let (e, w) = (self.count(Level::Error), self.count(Level::Warn));
        let plural = |n: usize, word: &str| format!("{n} {word}{}", if n == 1 { "" } else { "s" });
        format!("{}, {}", plural(e, "error"), plural(w, "warning"))
    }
}
