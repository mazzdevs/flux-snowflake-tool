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

pub fn render(rows: &Rows, format: Format, truncated: bool) -> String {
    match format {
        Format::Json => {
            let value = json!({"columns": rows.columns, "rows": rows.rows, "truncated": truncated});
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
                    .map(|(i, c)| format!("{c:<w$}", w = widths[i]))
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

pub fn footer(rows: usize, limit: u32, truncated: bool) -> String {
    let noun = if rows == 1 { "row" } else { "rows" };
    if truncated {
        format!("({rows} {noun}, output stopped at --limit {limit}; more rows exist)")
    } else {
        format!("({rows} {noun})")
    }
}
