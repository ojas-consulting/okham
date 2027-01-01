//! Whether an answer can hold text that came with the query.
//!
//! `SELECT 'any text'` reads no table, so asking only which tables were read would call
//! that text trusted. Whoever wrote the query, maybe on the word of a web page, could
//! have anything vouched for in this way.
//!
//! This does not understand SQL. It knows a few harmless forms, and the answer to
//! everything else is "maybe".

/// Functions that make no new text.
const HARMLESS: [&str; 10] = [
    "count", "sum", "total", "avg", "min", "max", "length", "abs", "coalesce", "ifnull",
];
/// Words that can stand before a bracket and are no function.
const KEYWORDS: [&str; 20] = [
    "select", "from", "where", "and", "or", "not", "in", "on", "as", "by", "having", "exists",
    "when", "then", "else", "is", "union", "all", "join", "distinct",
];
/// A text after one of these is compared, and the result is 0 or 1 ...
const COMPARISONS: [&str; 10] = ["=", "==", "!=", "<>", "<", "<=", ">", ">=", "like", "glob"];
/// ... if the comparison ends with it.
const ENDS: [&str; 12] = [
    "",
    ")",
    ";",
    "and",
    "or",
    "order",
    "limit",
    "group",
    "having",
    "union",
    "except",
    "intersect",
];

const TEXT: &str = "'";

/// Whether every text in the answer to `sql` was read from a table as it is.
pub(crate) fn only_from_tables(sql: &str, columns: &[String]) -> bool {
    // The name of a column without a name of its own is its piece of the query.
    let plain = |c: char| c.is_ascii_alphanumeric() || "_.*()".contains(c);
    if !columns.iter().all(|name| name.chars().all(plain)) {
        return false;
    }
    let Some(tokens) = tokens(sql) else {
        return false;
    };
    let at = |index: usize| tokens.get(index).map_or("", String::as_str);
    (0..tokens.len()).all(|index| {
        let before = index.checked_sub(1).map_or("", at);
        match at(index) {
            TEXT => COMPARISONS.contains(&before) && ENDS.contains(&at(index + 1)),
            "(" if is_word(before) => HARMLESS.contains(&before) || KEYWORDS.contains(&before),
            _ => true,
        }
    })
}

fn is_word(token: &str) -> bool {
    token.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
}

/// Words in lower case, signs, and [`TEXT`] for every text. `None` for what has no
/// harmless form: comments, names in quotes, joined texts.
fn tokens(sql: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut rest = sql.trim_start();
    while let Some(first) = rest.chars().next() {
        let length = if first == '\'' {
            tokens.push(TEXT.to_string());
            end_of_text(rest)?
        } else if first.is_ascii_alphanumeric() || first == '_' {
            let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            let end = end.unwrap_or(rest.len());
            tokens.push(rest[..end].to_ascii_lowercase());
            end
        } else {
            let two = rest.get(..2).unwrap_or("");
            if ["--", "/*", "||", "->"].contains(&two) || !"=!<>(),;.*+-/%".contains(first) {
                return None;
            }
            let sign = if COMPARISONS.contains(&two) {
                two
            } else {
                &rest[..1]
            };
            tokens.push(sign.to_string());
            sign.len()
        };
        rest = rest[length..].trim_start();
    }
    Some(tokens)
}

/// The length of a text in quotes. A quote inside of it is written twice.
fn end_of_text(sql: &str) -> Option<usize> {
    let mut from = 1;
    loop {
        from += sql.get(from..)?.find('\'')? + 1;
        if !sql[from..].starts_with('\'') {
            return Some(from);
        }
        from += 1;
    }
}
