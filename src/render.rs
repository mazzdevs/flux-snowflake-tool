use serde_json::json;

use crate::snowflake::Rows;

#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum Format {
    Table,
    Json,
    Csv,
}

const MAX_CELL: usize = 60;

fn printable(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => " ".to_string(),
            c if c.is_control() => format!("\\x{:02x}", c as u32),
            c => c.to_string(),
        })
        .collect()
}

/// What was cut from the output, so every format can say so honestly.
#[derive(Clone, Copy, Debug, Default)]
pub struct Outcome {
    pub over_limit: bool,
    pub partial: bool,
    pub reported_rows: Option<u64>,
}

impl Outcome {
    pub fn truncated(&self) -> bool {
        self.over_limit || self.partial
    }
}

pub fn render(rows: &Rows, format: Format, outcome: Outcome) -> String {
    match format {
        Format::Json => {
            let value = json!({
                "columns": rows.columns,
                "rows": rows.rows,
                "truncated": outcome.truncated(),
                "partial": outcome.partial,
                "reported_rows": outcome.reported_rows,
            });
            serde_json::to_string_pretty(&value).unwrap_or_default() + "\n"
        }
        Format::Csv => {
            let quote = |s: &str| {
                let s: String = s
                    .chars()
                    .filter(|c| !c.is_control() || *c == '\n')
                    .collect();
                if s.contains([',', '"', '\n']) {
                    format!("\"{}\"", s.replace('"', "\"\""))
                } else {
                    s
                }
            };
            let mut out = rows
                .columns
                .iter()
                .map(|c| quote(c))
                .collect::<Vec<_>>()
                .join(",")
                + "\n";
            for row in &rows.rows {
                out += &row
                    .iter()
                    .map(|c| c.as_deref().map(quote).unwrap_or_default())
                    .collect::<Vec<_>>()
                    .join(",");
                out.push('\n');
            }
            out
        }
        Format::Table => {
            let cell = |c: &Option<String>| match c {
                None => "NULL".to_string(),
                Some(s) => {
                    let p = printable(s);
                    if p.chars().count() > MAX_CELL {
                        p.chars().take(MAX_CELL - 1).collect::<String>() + "…"
                    } else {
                        p
                    }
                }
            };
            let header: Vec<String> = rows.columns.iter().map(|c| printable(c)).collect();
            let body: Vec<Vec<String>> = rows
                .rows
                .iter()
                .map(|r| r.iter().map(cell).collect())
                .collect();
            let widths: Vec<usize> = (0..header.len())
                .map(|i| {
                    body.iter()
                        .map(|r| r.get(i).map_or(0, |c| c.chars().count()))
                        .chain([header[i].chars().count()])
                        .max()
                        .unwrap_or(0)
                })
                .collect();
            let line = |cells: &[String]| {
                cells
                    .iter()
                    .enumerate()
                    .map(|(i, c)| format!("{c:<w$}", w = widths.get(i).copied().unwrap_or(0)))
                    .collect::<Vec<_>>()
                    .join(" | ")
                    .trim_end()
                    .to_string()
                    + "\n"
            };
            let mut out = line(&header);
            out += &widths
                .iter()
                .map(|w| "-".repeat(*w))
                .collect::<Vec<_>>()
                .join("-+-");
            out.push('\n');
            for r in &body {
                out += &line(r);
            }
            out
        }
    }
}

pub fn footer(shown: usize, limit: u32, outcome: Outcome) -> String {
    let noun = if shown == 1 { "row" } else { "rows" };
    let mut notes = Vec::new();
    if outcome.over_limit {
        notes.push(format!(
            "output stopped at --limit {limit}; more rows exist"
        ));
    }
    if outcome.partial {
        notes.push(match outcome.reported_rows {
            Some(n) => format!(
                "PARTIAL: the server reported {n} rows, but only the first result partition was read"
            ),
            None => "PARTIAL: the server reported more result partitions, only the first was read"
                .to_string(),
        });
    }
    if notes.is_empty() {
        format!("({shown} {noun})")
    } else {
        format!("({shown} {noun}, {})", notes.join("; "))
    }
}
