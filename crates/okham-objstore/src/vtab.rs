//! Connects a [`Table`] to SQLite as a virtual table.
//!
//! This is the only module with `unsafe`. Both uses are `unsafe impl` of a rusqlite
//! trait, and there is no unsafe block: the traits ask for a certain memory layout,
//! which `#[repr(C)]` and the position of `base` provide.

#![allow(unsafe_code)]

use crate::table::{Column, Op, Request, Rows, Scan, Table, Term, Value};
use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::vtab::{
    eponymous_only_module, Context, IndexConstraintOp, IndexInfo, VTab, VTabConnection, VTabCursor,
    Values,
};
use rusqlite::{ffi, Connection, Error, Result, ToSql};
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::os::raw::c_int;
use std::sync::Arc;

/// What every use of one table in a query shares.
#[derive(Clone)]
pub struct Source {
    /// The table.
    pub table: Arc<dyn Table>,
    /// The query it is read for.
    pub scan: Arc<Scan>,
}

/// Make `source` available under its name.
pub fn register(connection: &Connection, source: Source) -> Result<()> {
    let name = source.table.name();
    connection.create_module(name, eponymous_only_module::<Bridge>(), Some(source))
}

/// SQLite's view of a table.
#[repr(C)]
pub struct Bridge {
    /// SQLite reads this. It has to be the first field.
    base: ffi::sqlite3_vtab,
    source: Source,
}

// SAFETY: the struct is `repr(C)` and starts with `ffi::sqlite3_vtab`, which is what
// this trait asks for.
unsafe impl<'vtab> VTab<'vtab> for Bridge {
    type Aux = Source;
    type Cursor = Cursor<'vtab>;

    fn connect(
        _: &mut VTabConnection,
        aux: Option<&Source>,
        _args: &[&[u8]],
    ) -> Result<(String, Self)> {
        let source = aux.ok_or_else(|| Error::ModuleError("no source".to_string()))?;
        let declare = |column: &crate::table::Column| {
            let hidden = if column.setting { " HIDDEN" } else { "" };
            // Then every comparison of it in the query is one of times.
            let time = source.table.times().contains(&column.name.as_ref());
            let collate = if time { " COLLATE moment" } else { "" };
            format!(
                "\"{}\" {}{collate}{hidden}",
                column.name.replace('"', "\"\""),
                column.kind
            )
        };
        let columns: Vec<_> = source.table.columns().iter().map(declare).collect();
        let bridge = Bridge {
            base: ffi::sqlite3_vtab::default(),
            source: source.clone(),
        };
        Ok((format!("CREATE TABLE x({})", columns.join(", ")), bridge))
    }

    /// Tell SQLite which comparisons to pass on. The plan is written into a string:
    /// `<used columns as bits>;<r if reversed>;<column>:<op>,...;<column to look up>`.
    ///
    /// The last one is for joins. SQLite makes an index of its own for an ordinary table
    /// that has none, but not for a virtual one, and would read all of it again for every
    /// row of the other table. So the cursor makes one.
    fn best_index(&self, info: &mut IndexInfo) -> Result<()> {
        let table = &self.source.table;
        let columns = table.columns();
        let used = info.col_used();
        let mut plan = Vec::new();
        let mut lookup = None;
        let mut rows = table.magnitude();
        for (constraint, mut usage) in info.constraints_and_usages() {
            let index = constraint.column();
            let column = usize::try_from(index)
                .ok()
                .and_then(|index| columns.get(index));
            let (Some(column), Some((op, letter))) = (column, known(&constraint.operator())) else {
                continue;
            };
            if !constraint.is_usable() {
                continue;
            }
            if !(column.setting || table.narrows(&column.name, op)) {
                if op == Op::Eq && lookup.is_none() && can_look_up(table.as_ref(), column) {
                    lookup = Some((index, usage));
                }
                continue;
            }
            plan.push(format!("{index}:{letter}"));
            usage.set_argv_index(plan.len() as c_int);
            // SQLite checks the rest again. A setting has no value to check.
            usage.set_omit(column.setting);
            rows = match op {
                Op::Eq if table.key() == [column.name.as_ref()] => 1.0,
                Op::Eq if !column.setting => rows / 1000.0,
                _ => rows / 10.0,
            };
        }
        rows = rows.max(1.0);
        let mut cost = 10.0 + rows;
        let mut looked_up = String::new();
        if let Some((index, mut usage)) = lookup {
            usage.set_argv_index(plan.len() as c_int + 1);
            looked_up = index.to_string();
            // Every row is kept in memory, so rather do this to the smaller table.
            cost = 1.0 + rows.powf(1.5) / 1000.0;
            rows = (rows / 1000.0).max(1.0);
        }
        let mut order = None;
        if info.num_of_order_by() == 1 {
            order = info.order_bys().next().and_then(|by| {
                let column = columns.get(usize::try_from(by.column()).ok()?)?;
                (table.ordered_by() == Some(column.name.as_ref())).then(|| by.is_order_by_desc())
            });
        }
        info.set_order_by_consumed(order.is_some());
        let reverse = if order == Some(true) { "r" } else { "" };
        let plan = plan.join(",");
        info.set_idx_str(&format!("{used};{reverse};{plan};{looked_up}"));
        info.set_estimated_cost(cost);
        info.set_estimated_rows(rows as i64);
        Ok(())
    }

    fn open(&'vtab mut self) -> Result<Cursor<'vtab>> {
        Ok(Cursor {
            base: ffi::sqlite3_vtab_cursor::default(),
            source: self.source.clone(),
            rows: Reading::Nothing,
            last: None,
            kept: None,
            may_keep: true,
            row: None,
            number: 0,
            phantom: PhantomData,
        })
    }
}

/// Whether rows can be found by the hash of this column. Times are equal in many ways of
/// writing, and a column without a type holds anything.
fn can_look_up(table: &dyn Table, column: &Column) -> bool {
    ["TEXT", "INTEGER"].contains(&column.kind) && !table.times().contains(&column.name.as_ref())
}

/// A value to find rows by. Texts that are equal under one of SQLite's own collations have
/// the same key. SQLite compares every row that was found again, so it may be too many.
#[derive(Debug, PartialEq, Eq, Hash)]
enum Key {
    Text(String),
    Int(i64),
}

impl Key {
    fn of(value: &Value) -> Option<Self> {
        match value {
            Value::Text(text) => Some(Key::Text(text.trim_end().to_ascii_lowercase())),
            Value::Int(number) => Some(Key::Int(*number)),
            Value::Null | Value::Real(_) => None,
        }
    }

    /// Whether SQLite compares it with a column of this type without changing it.
    fn fits(&self, kind: &str) -> bool {
        match self {
            Key::Text(_) => kind == "TEXT",
            Key::Int(_) => kind == "INTEGER",
        }
    }
}

/// Keep at most this many bytes of rows. A query may use 256 MiB in all.
const MOST_KEPT: usize = 96 * 1024 * 1024;

/// All rows of a scan that is repeated.
struct Kept {
    rows: Vec<Arc<Vec<Value>>>,
    /// The positions of the rows by the value in one column.
    index: Option<HashMap<Key, Vec<usize>>>,
}

impl Kept {
    /// Read everything. `lookup` is the position of the column for the index. `None` if it
    /// is too much to keep.
    fn read(source: &Source, request: &Request, lookup: Option<usize>) -> Result<Option<Self>> {
        let columns = source.table.columns();
        let key = source.table.key();
        let is_needed = |name: &str| request.uses(name) || key.contains(&name);
        let needed: Vec<_> = columns.iter().map(|c| is_needed(&c.name)).collect();
        let mut rows = Vec::new();
        let mut size = 0;
        for mut row in open(source, request)? {
            for (value, needed) in row.iter_mut().zip(&needed) {
                if !needed {
                    *value = Value::Null;
                }
            }
            let texts = row.iter().map(|value| match value {
                Value::Text(text) => text.len(),
                _ => 0,
            });
            size += std::mem::size_of_val(row.as_slice()) + texts.sum::<usize>();
            if size > MOST_KEPT {
                return Ok(None);
            }
            rows.push(Arc::new(row));
        }
        check(&source.scan, true)?;
        let index = lookup.and_then(|column| {
            let mut index: HashMap<Key, Vec<usize>> = HashMap::new();
            for (position, row) in rows.iter().enumerate() {
                match row.get(column)? {
                    Value::Null => {} // Equal to nothing.
                    value => {
                        let key = Key::of(value).filter(|key| key.fits(columns[column].kind))?;
                        index.entry(key).or_default().push(position);
                    }
                }
            }
            Some(index)
        });
        Ok(Some(Self { rows, index }))
    }

    /// The positions of the rows that can have `value` in the column of the index.
    fn find(&self, value: Option<&Value>, kind: &str) -> Reading {
        let all = Reading::All(0..self.rows.len());
        let (Some(index), Some(value)) = (&self.index, value) else {
            return all;
        };
        match Key::of(value) {
            Some(key) if key.fits(kind) => {
                Reading::Found(index.get(&key).cloned().unwrap_or_default().into_iter())
            }
            None if *value == Value::Null => Reading::Nothing,
            _ => all,
        }
    }
}

/// Where the next rows come from.
enum Reading {
    Nothing,
    /// From the table.
    Table(Rows),
    /// From these positions in [`Kept`].
    All(std::ops::Range<usize>),
    /// The same, for those that were looked up.
    Found(std::vec::IntoIter<usize>),
}

/// Ask the table for rows.
fn open(source: &Source, request: &Request) -> Result<Rows> {
    source.table.rows(request, &source.scan).map_err(|error| {
        let message = error.message.clone();
        source.scan.fail(error);
        Error::ModuleError(message)
    })
}

/// Fails if the scan did, or if it has come to its `end` because the time is up.
fn check(scan: &Scan, end: bool) -> Result<()> {
    match scan.failure() {
        Some(error) => Err(Error::ModuleError(error.message)),
        // SQLite looks at the time between its own steps. A table that skips many rows
        // returns early instead.
        None if end && scan.is_late() => Err(Error::ModuleError("the time is up".to_string())),
        None => Ok(()),
    }
}

fn known(op: &IndexConstraintOp) -> Option<(Op, char)> {
    Some(match op {
        IndexConstraintOp::SQLITE_INDEX_CONSTRAINT_EQ => (Op::Eq, 'e'),
        IndexConstraintOp::SQLITE_INDEX_CONSTRAINT_GT => (Op::Gt, 'g'),
        IndexConstraintOp::SQLITE_INDEX_CONSTRAINT_GE => (Op::Ge, 'G'),
        IndexConstraintOp::SQLITE_INDEX_CONSTRAINT_LT => (Op::Lt, 'l'),
        IndexConstraintOp::SQLITE_INDEX_CONSTRAINT_LE => (Op::Le, 'L'),
        IndexConstraintOp::SQLITE_INDEX_CONSTRAINT_LIKE => (Op::Like, 'k'),
        IndexConstraintOp::SQLITE_INDEX_CONSTRAINT_GLOB => (Op::Glob, 'b'),
        _ => return None,
    })
}

fn op_of(letter: &str) -> Option<Op> {
    Some(match letter {
        "e" => Op::Eq,
        "g" => Op::Gt,
        "G" => Op::Ge,
        "l" => Op::Lt,
        "L" => Op::Le,
        "k" => Op::Like,
        "b" => Op::Glob,
        _ => return None,
    })
}

/// One pass over a table.
#[repr(C)]
pub struct Cursor<'vtab> {
    /// SQLite reads this. It has to be the first field.
    base: ffi::sqlite3_vtab_cursor,
    source: Source,
    rows: Reading,
    /// What the table was asked before, and the column to look up.
    last: Option<(Request, Option<usize>)>,
    /// The answer to `last`, once it was asked twice and if it is not too long.
    kept: Option<Kept>,
    may_keep: bool,
    row: Option<Arc<Vec<Value>>>,
    number: i64,
    phantom: PhantomData<&'vtab Bridge>,
}

impl Cursor<'_> {
    /// Read the plan of `best_index` back. The second part is the column to look up and the
    /// value that it has to have.
    fn request(&self, plan: &str, args: &Values<'_>) -> Option<(Request, Option<(usize, Value)>)> {
        let columns = self.source.table.columns();
        let mut parts = plan.split(';');
        let used: u64 = parts.next()?.parse().ok()?;
        let reverse = parts.next()? == "r";
        // SQLite has one bit for each of the first 63 columns and one for the rest.
        let is_used = |index: usize| used & (1 << index.min(63)) != 0;
        let mut request = Request {
            terms: Vec::new(),
            used: columns
                .iter()
                .enumerate()
                .filter(|(index, _)| is_used(*index))
                .map(|(_, column)| column.name.to_string())
                .collect(),
            reverse,
            within: None,
        };
        let terms = parts.next()?.split(',').filter(|term| !term.is_empty());
        let mut args = args.iter().map(|value| match value {
            ValueRef::Null => Value::Null,
            ValueRef::Integer(number) => Value::Int(number),
            ValueRef::Real(number) => Value::Real(number),
            ValueRef::Text(text) | ValueRef::Blob(text) => {
                Value::Text(String::from_utf8_lossy(text).into_owned())
            }
        });
        for term in terms {
            let (index, op) = term.split_once(':')?;
            request.terms.push(Term {
                column: columns.get(index.parse::<usize>().ok()?)?.name.to_string(),
                op: op_of(op)?,
                value: args.next()?,
            });
        }
        let lookup = match parts.next()? {
            "" => None,
            index => Some((index.parse().ok()?, args.next()?)),
        };
        Some((request, lookup))
    }
}

// SAFETY: the struct is `repr(C)` and starts with `ffi::sqlite3_vtab_cursor`, which is
// what this trait asks for.
unsafe impl VTabCursor for Cursor<'_> {
    fn filter(&mut self, _: c_int, plan: Option<&str>, args: &Values<'_>) -> Result<()> {
        let (request, lookup) = self
            .request(plan.unwrap_or(""), args)
            .ok_or_else(|| Error::ModuleError("unreadable plan".to_string()))?;
        self.number = 0;
        let column = lookup.as_ref().map(|(column, _)| *column);
        let asked = (request, column);
        if self.last.as_ref() != Some(&asked) {
            self.kept = None;
            self.may_keep = true;
        } else if self.kept.is_none() && self.may_keep {
            // The same again: this is the inner table of a join, and more will follow.
            self.rows = Reading::Nothing;
            self.kept = Kept::read(&self.source, &asked.0, column)?;
            self.may_keep = self.kept.is_some();
        }
        self.rows = match &self.kept {
            Some(kept) => {
                let columns = self.source.table.columns();
                let kind = column.and_then(|column| columns.get(column));
                kept.find(
                    lookup.as_ref().map(|(_, value)| value),
                    kind.map_or("", |column| column.kind),
                )
            }
            None => Reading::Table(open(&self.source, &asked.0)?),
        };
        self.last = Some(asked);
        self.next()
    }

    fn next(&mut self) -> Result<()> {
        let mut kept = |position: Option<usize>| {
            let position = position?;
            // As if all rows had been counted: this can be what identifies the row.
            self.number = position as i64 + 1;
            self.kept.as_ref()?.rows.get(position).cloned()
        };
        self.row = match &mut self.rows {
            Reading::Nothing => None,
            Reading::Table(rows) => {
                self.number += 1;
                rows.next().map(Arc::new)
            }
            Reading::All(positions) => kept(positions.next()),
            Reading::Found(positions) => kept(positions.next()),
        };
        check(&self.source.scan, self.row.is_none())
    }

    fn eof(&self) -> bool {
        self.row.is_none()
    }

    fn column(&self, context: &mut Context, index: c_int) -> Result<()> {
        let row = self.row.as_ref();
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        let value = row.and_then(|row| row.get(index)).unwrap_or(&Value::Null);
        context.set_result(value)
    }

    fn rowid(&self) -> Result<i64> {
        let key = self.source.table.key();
        let (Some(row), false) = (&self.row, key.is_empty()) else {
            return Ok(self.number);
        };
        // The same in every scan of this query, also at another position.
        let mut hash = DefaultHasher::new();
        let columns = self.source.table.columns().iter().zip(row.iter());
        for (_, value) in columns.filter(|(column, _)| key.contains(&column.name.as_ref())) {
            match value {
                Value::Text(text) => text.hash(&mut hash),
                Value::Int(number) => number.hash(&mut hash),
                Value::Null | Value::Real(_) => {}
            }
        }
        Ok(hash.finish() as i64)
    }
}

impl ToSql for Value {
    fn to_sql(&self) -> Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(match self {
            Value::Null => ValueRef::Null,
            Value::Int(number) => ValueRef::Integer(*number),
            Value::Real(number) => ValueRef::Real(*number),
            Value::Text(text) => ValueRef::Text(text.as_bytes()),
        }))
    }
}
