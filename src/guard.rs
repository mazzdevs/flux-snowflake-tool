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
    ObjectNotAllowed(String),
    Incomplete,
}

impl GuardError {
    pub fn message(&self) -> String {
        match self {
            GuardError::Empty => "the statement is empty".into(),
            GuardError::MultipleStatements => "only one statement is allowed".into(),
            GuardError::Unterminated => "unterminated string, quoted name or comment".into(),
            GuardError::NotAllowed(w) => format!(
                "`{w}` statements are not allowed here; query accepts SELECT, WITH, SHOW, DESCRIBE and EXPLAIN, exec accepts INSERT, UPDATE, DELETE, MERGE, CREATE, ALTER, DROP and TRUNCATE"
            ),
            GuardError::Forbidden(w) => {
                format!("the keyword `{w}` is not allowed in this statement")
            }
            GuardError::Incomplete => "the statement has no target object".into(),
            GuardError::ObjectNotAllowed(o) => {
                format!("exec supports tables, views, schemas and sequences, not `{o}`")
            }
            GuardError::Mutating(w) => {
                format!("`{w}` can change state: SYSTEM$ calls and sequence NEXTVAL are refused")
            }
        }
    }
}

struct Token {
    text: String,
    quoted: bool,
    /// Parenthesis nesting depth; 0 is the outer statement.
    depth: usize,
}

struct Scan {
    tokens: Vec<Token>,
    words: Vec<String>,
    quoted: Vec<String>,
    statement: String,
}

/// Tokenizes one statement: lower-cased words outside strings and comments, lower-cased
/// quoted names, and the text without a trailing semicolon.
fn scan(sql: &str) -> Result<Scan, GuardError> {
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0;
    let mut words: Vec<String> = Vec::new();
    let mut quoted: Vec<String> = Vec::new();
    let mut tokens: Vec<Token> = Vec::new();
    let mut depth = 0usize;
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
                        let name = chars[i + 1..end - 1]
                            .iter()
                            .collect::<String>()
                            .replace("\"\"", "\"")
                            .to_lowercase();
                        tokens.push(Token {
                            text: name.clone(),
                            quoted: true,
                            depth,
                        });
                        quoted.push(name);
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
                        let word = chars[start..i].iter().collect::<String>().to_lowercase();
                        tokens.push(Token {
                            text: word.clone(),
                            quoted: false,
                            depth,
                        });
                        words.push(word);
                    }
                    '(' => {
                        depth += 1;
                        i += 1;
                    }
                    ')' => {
                        depth = depth.saturating_sub(1);
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
        }
    }
    if content_after_semicolon {
        return Err(GuardError::MultipleStatements);
    }
    if words.is_empty() {
        return Err(GuardError::Empty);
    }
    let end = semicolon_at.unwrap_or(chars.len());
    Ok(Scan {
        tokens,
        words,
        quoted,
        statement: chars[..end].iter().collect::<String>().trim().to_string(),
    })
}

/// Returns the statement without a trailing semicolon, or why it was refused.
pub fn read_only(sql: &str) -> Result<String, GuardError> {
    let Scan {
        words,
        quoted,
        statement,
        ..
    } = scan(sql)?;
    let first = &words[0];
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
    Ok(statement)
}

const WRITE_FIRST_WORDS: [&str; 8] = [
    "insert", "update", "delete", "merge", "create", "alter", "drop", "truncate",
];
const WRITE_OBJECTS: [&str; 4] = ["table", "view", "schema", "sequence"];
const CREATE_MODIFIERS: [&str; 14] = [
    "or",
    "replace",
    "temp",
    "temporary",
    "transient",
    "local",
    "global",
    "volatile",
    "secure",
    "materialized",
    "recursive",
    "if",
    "not",
    "exists",
];
const WRITE_REFUSED: [&str; 6] = ["grant", "revoke", "call", "copy", "execute", "undrop"];

#[derive(Debug, PartialEq, Eq)]
pub struct WriteStatement {
    pub sql: String,
    pub kind: String,
    /// Why this statement needs `--allow-destructive`, when it does.
    pub destructive: Option<&'static str>,
}

/// Accepts one data-change or table/view/schema/sequence statement for `exec`. Statements that
/// can lose data are returned flagged so the caller can require an explicit opt-in. The scan is a
/// heuristic: it cannot judge how selective a `WHERE` is (`WHERE 1=1` passes).
pub fn write_statement(sql: &str) -> Result<WriteStatement, GuardError> {
    let Scan {
        tokens,
        words,
        quoted,
        statement,
    } = scan(sql)?;
    let verb = words[0].clone();
    if tokens[0].quoted || !WRITE_FIRST_WORDS.contains(&verb.as_str()) {
        return Err(GuardError::NotAllowed(verb));
    }
    if let Some(w) = words.iter().find(|w| WRITE_REFUSED.contains(&w.as_str())) {
        return Err(GuardError::Forbidden(w.clone()));
    }
    if let Some(w) = words
        .iter()
        .chain(&quoted)
        .find(|w| w.starts_with("system$"))
    {
        return Err(GuardError::Mutating(w.clone()));
    }
    let has = |w: &str| words.iter().any(|x| x == w);
    // A WHERE inside a subquery does not limit which rows are changed.
    let outer_where = tokens
        .iter()
        .any(|t| !t.quoted && t.depth == 0 && t.text == "where");
    let mut kind = verb.to_uppercase();
    let mut destructive = None;
    match verb.as_str() {
        "create" | "alter" | "drop" | "truncate" => {
            // The object type is the first token after the verb that is not a CREATE modifier;
            // a name must follow it, and a quoted name counts.
            let at = if verb == "truncate" {
                0
            } else {
                tokens[1..]
                    .iter()
                    .position(|t| t.quoted || !CREATE_MODIFIERS.contains(&t.text.as_str()))
                    .map_or(tokens.len(), |p| p + 1)
            };
            let object = if verb == "truncate" {
                "table".to_string()
            } else {
                match tokens.get(at) {
                    Some(t) if !t.quoted => t.text.clone(),
                    Some(_) => "a quoted name".to_string(),
                    None => String::new(),
                }
            };
            if !WRITE_OBJECTS.contains(&object.as_str()) {
                return Err(GuardError::ObjectNotAllowed(object));
            }
            // A target name is a top-level token after the object type; names inside parentheses
            // are column definitions, and quoted names count.
            let skip = if verb == "truncate" { 1 } else { at + 1 };
            let named = tokens[skip.min(tokens.len())..].iter().any(|t| {
                t.depth == 0
                    && (t.quoted
                        || !(CREATE_MODIFIERS.contains(&t.text.as_str()) || t.text == "table"))
            });
            if !named {
                return Err(GuardError::Incomplete);
            }
            kind = format!("{} {}", verb.to_uppercase(), object.to_uppercase());
            if verb == "drop" {
                destructive = Some("DROP removes the object and its data");
            } else if verb == "truncate" {
                destructive = Some("TRUNCATE removes every row");
            } else if verb == "create" && has("replace") {
                destructive = Some("CREATE OR REPLACE discards the existing object");
            } else if verb == "alter" && (has("drop") || has("swap") || has("rename")) {
                destructive = Some("this ALTER drops, swaps or renames");
            }
        }
        "insert" if has("overwrite") => {
            destructive = Some("INSERT OVERWRITE replaces the table's rows");
        }
        "update" | "delete" if !outer_where => {
            destructive = Some("no WHERE clause on the statement itself: every row is changed");
        }
        "merge" if has("delete") => {
            destructive = Some("MERGE can delete rows");
        }
        _ => {}
    }
    Ok(WriteStatement {
        sql: statement,
        kind,
        destructive,
    })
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
