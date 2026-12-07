//! Client-side guard for `query`. It is defense in depth, not a security boundary:
//! the role's privileges are what actually limit a session.

use crate::env::is_plain_identifier;

const FIRST_WORDS: [&str; 6] = ["select", "with", "show", "describe", "desc", "explain"];
const FORBIDDEN: [&str; 14] = [
    "insert", "update", "delete", "merge", "drop", "create", "alter", "truncate", "grant",
    "revoke", "call", "copy", "execute", "undrop",
];

#[derive(Debug, PartialEq, Eq)]
pub enum GuardError {
    Empty,
    MultipleStatements,
    Unterminated,
    NotAllowed(String),
    Forbidden(String),
    Mutating(String),
}

impl GuardError {
    pub fn message(&self) -> String {
        match self {
            GuardError::Empty => "the statement is empty".into(),
            GuardError::MultipleStatements => "only one statement is allowed".into(),
            GuardError::Unterminated => "unterminated string, quoted name or comment".into(),
            GuardError::NotAllowed(w) => format!(
                "`{w}` statements are not allowed; query accepts SELECT, WITH, SHOW, DESCRIBE and EXPLAIN"
            ),
            GuardError::Forbidden(w) => {
                format!("the keyword `{w}` is not allowed in a read-only query")
            }
            GuardError::Mutating(w) => {
                format!("`{w}` can change state: SYSTEM$ calls and sequence NEXTVAL are refused")
            }
        }
    }
}

/// Returns the statement without a trailing semicolon, or why it was refused.
pub fn read_only(sql: &str) -> Result<String, GuardError> {
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0;
    let mut words: Vec<String> = Vec::new();
    let mut quoted: Vec<String> = Vec::new();
    let mut semicolon_at: Option<usize> = None;
    let mut content_after_semicolon = false;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match c {
            _ if c.is_whitespace() => i += 1,
            '-' if next == Some('-') => i = skip_line(&chars, i),
            '/' if next == Some('/') => i = skip_line(&chars, i),
            '/' if next == Some('*') => {
                let mut j = i + 2;
                loop {
                    if j + 1 >= chars.len() {
                        return Err(GuardError::Unterminated);
                    }
                    if chars[j] == '*' && chars[j + 1] == '/' {
                        break;
                    }
                    j += 1;
                }
                i = j + 2;
            }
            ';' => {
                semicolon_at.get_or_insert(i);
                i += 1;
            }
            _ => {
                if semicolon_at.is_some() {
                    content_after_semicolon = true;
                }
                match c {
                    '\'' => i = skip_quoted(&chars, i, '\'', true)?,
                    '"' => {
                        let end = skip_quoted(&chars, i, '"', false)?;
                        quoted.push(
                            chars[i + 1..end - 1]
                                .iter()
                                .collect::<String>()
                                .replace("\"\"", "\"")
                                .to_lowercase(),
                        );
                        i = end;
                    }
                    '$' if next == Some('$') => {
                        let mut j = i + 2;
                        loop {
                            if j + 1 >= chars.len() {
                                return Err(GuardError::Unterminated);
                            }
                            if chars[j] == '$' && chars[j + 1] == '$' {
                                break;
                            }
                            j += 1;
                        }
                        i = j + 2;
                    }
                    _ if c.is_alphanumeric() || c == '_' || c == '$' => {
                        let start = i;
                        while i < chars.len()
                            && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '$')
                        {
                            i += 1;
                        }
                        words.push(chars[start..i].iter().collect::<String>().to_lowercase());
                    }
                    _ => i += 1,
                }
            }
        }
    }
    if content_after_semicolon {
        return Err(GuardError::MultipleStatements);
    }
    let first = words.first().ok_or(GuardError::Empty)?;
    if !FIRST_WORDS.contains(&first.as_str()) {
        return Err(GuardError::NotAllowed(first.clone()));
    }
    if let Some(w) = words.iter().find(|w| FORBIDDEN.contains(&w.as_str())) {
        return Err(GuardError::Forbidden(w.clone()));
    }
    // Quoted names may be columns named like keywords, but never system calls or sequences.
    if let Some(w) = words.iter().chain(&quoted).find(|w| is_state_changing(w)) {
        return Err(GuardError::Mutating(w.clone()));
    }
    let end = semicolon_at.unwrap_or(chars.len());
    Ok(chars[..end].iter().collect::<String>().trim().to_string())
}

fn is_state_changing(word: &str) -> bool {
    word.starts_with("system$") || word == "nextval" || word == "getnextval"
}

fn skip_line(chars: &[char], mut i: usize) -> usize {
    while i < chars.len() && chars[i] != '\n' {
        i += 1;
    }
    i
}

fn skip_quoted(
    chars: &[char],
    start: usize,
    quote: char,
    backslash: bool,
) -> Result<usize, GuardError> {
    let mut i = start + 1;
    while i < chars.len() {
        if backslash && chars[i] == '\\' {
            i += 2;
            continue;
        }
        if chars[i] == quote {
            if chars.get(i + 1) == Some(&quote) {
                i += 2;
                continue;
            }
            return Ok(i + 1);
        }
        i += 1;
    }
    Err(GuardError::Unterminated)
}

/// A plain identifier, or a double-quoted one without inner quotes. Quoted names keep their case.
pub fn identifier(s: &str) -> Result<String, String> {
    let ok_quoted = s.len() >= 3
        && s.len() <= 257
        && s.starts_with('"')
        && s.ends_with('"')
        && !s[1..s.len() - 1].contains('"')
        && !s.chars().any(char::is_control);
    if is_plain_identifier(s) || ok_quoted {
        Ok(s.to_string())
    } else {
        Err(format!(
            "`{}` is not a valid name; use letters, digits, _ and $, or a \"double-quoted\" name",
            s.chars()
                .filter(|c| !c.is_control())
                .take(40)
                .collect::<String>()
        ))
    }
}

/// Dotted path of one to three names. Dots inside quoted names are kept together.
pub fn path(s: &str) -> Result<String, String> {
    let (mut parts, mut current, mut quoted) = (Vec::new(), String::new(), false);
    for c in s.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                current.push(c);
            }
            '.' if !quoted => parts.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    parts.push(current);
    if parts.len() > 3 {
        return Err("a name can have at most three parts: database.schema.object".into());
    }
    for p in &parts {
        identifier(p)?;
    }
    Ok(parts.join("."))
}

/// Value for the SQL API database/schema context fields. They are case-sensitive names
/// without SQL quotes: a plain identifier is folded to upper case like Snowflake does,
/// and a double-quoted one keeps its case.
pub fn context_name(s: &str) -> Result<String, String> {
    identifier(s)?;
    Ok(
        match s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
            Some(inner) => inner.to_string(),
            None => s.to_uppercase(),
        },
    )
}
