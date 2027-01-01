//! A refused query over the whole disk, in the form that runs (ST-OBJ.2).

/// What ends the condition of a query.
const AFTER: [&str; 6] = ["GROUP", "HAVING", "WINDOW", "ORDER", "LIMIT", "WHERE"];
/// With one of these it is not certain which table a condition is about.
const UNSURE: [&str; 9] = [
    "WITH",
    "JOIN",
    "UNION",
    "EXCEPT",
    "INTERSECT",
    "VALUES",
    "OVER",
    "EXPLAIN",
    "INDEXED",
];
/// More than this is not worth reading in a hint.
const LONGEST: usize = 600;

/// `sql` with `full_scan = 1`, if it is one plain query of one table. Else nothing: a hint
/// that may be wrong is worse than a general one.
pub fn asked_for(sql: &str) -> Option<String> {
    let sql = sql.trim().trim_end_matches(';').trim_end();
    let words = words(sql).filter(|_| sql.len() <= LONGEST)?;
    let is = |word: &str, other: &str| word.eq_ignore_ascii_case(other);
    let count = |other: &str| words.iter().filter(|(_, _, word)| is(word, other)).count();
    if UNSURE.iter().any(|word| count(word) > 0) || count("SELECT") != 1 || count("FROM") != 1 {
        return None;
    }
    let from = words.iter().position(|(_, _, word)| is(word, "FROM"))?;
    let rest = words.get(from + 1..)?;
    let after = |(_, depth, word): &&(usize, usize, &str)| {
        *depth == 0 && AFTER.iter().any(|other| is(word, other))
    };
    let first = rest.iter().find(after);
    let tables = sql.get(rest.first()?.0..first.map_or(sql.len(), |(at, ..)| *at))?;
    if tables.contains([',', '(']) {
        return None;
    }
    let Some((at, _, _)) = first.filter(|(_, _, word)| is(word, "WHERE")) else {
        let at = first.map_or(sql.len(), |(at, ..)| *at);
        let (before, behind) = (sql.get(..at)?.trim_end(), sql.get(at..)?);
        return Some(
            format!("{before} WHERE full_scan = 1 {behind}")
                .trim_end()
                .to_string(),
        );
    };
    let start = at + "WHERE".len();
    let end = rest.iter().filter(after).find(|(other, ..)| other > at);
    let end = end.map_or(sql.len(), |(at, ..)| *at);
    let (before, behind) = (sql.get(..start)?, sql.get(end..)?);
    let condition = sql.get(start..end)?.trim();
    let whole = format!("{before} ({condition}) AND full_scan = 1 {behind}");
    Some(whole.trim_end().to_string())
}

/// The words outside of quotes: where each begins, and in how many parentheses it is.
/// Nothing if there is a comment, or something is not closed.
fn words(sql: &str) -> Option<Vec<(usize, usize, &str)>> {
    if sql.contains("--") || sql.contains("/*") || sql.contains(';') {
        return None;
    }
    let mut words = Vec::new();
    let mut depth = 0_usize;
    let mut quote = None;
    let mut begin = None;
    let end = std::iter::once((sql.len(), ' '));
    for (at, sign) in sql.char_indices().chain(end) {
        if let Some(open) = quote {
            // A doubled quote closes and opens again, which comes to the same.
            if sign == open && at < sql.len() {
                quote = None;
            }
            continue;
        }
        if sign.is_alphanumeric() || sign == '_' {
            begin.get_or_insert(at);
            continue;
        }
        if let Some(begin) = begin.take() {
            words.push((begin, depth, sql.get(begin..at)?));
        }
        match sign {
            '\'' | '"' | '`' => quote = Some(sign),
            '[' => quote = Some(']'),
            '(' => depth += 1,
            ')' => depth = depth.checked_sub(1)?,
            _ => {}
        }
    }
    (depth == 0 && quote.is_none()).then_some(words)
}
