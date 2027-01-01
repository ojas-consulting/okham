//! What an agent task may see.
//!
//! `objstored` can read more than the task that asks it: the journal, the files that
//! its own user may read, every command line. A sandbox around the task does not help,
//! because the daemon is outside of it. So a task gets a view of the tables: what is
//! about the system and public, and of the rest only what is its own.
//!
//! Every table says itself what a task may see, and one that says nothing is closed.
//! `objstored --task-tables=files,logs` opens tables completely. Callers in no task,
//! such as a person's shell, are let in by the socket and see everything.
//!
//! A task also sends its token, and `capsd` says what that allows (ST-OBJ.18): of `files`
//! and `dirs` a task sees what is below the paths in its manifest.

use crate::engine::Engine;
use crate::table::{Column, ForTasks, Op, Request, Rows, Scan, Table, Value};
use okham_caps::peer::{permission_denied, Door, NO_USE};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_databus::error::{Category, ErrorEnvelope};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// What a task needs to ask `objstored` at all.
pub(crate) const DOOR: Door = Door {
    daemon: "objstored",
    scopes: &["objstore:ro"],
};

/// The tables that the administrator opened to every task. None by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskAccess {
    open: BTreeSet<String>,
}

impl TaskAccess {
    /// From names with commas between them. An empty text opens nothing.
    ///
    /// # Errors
    ///
    /// Fails for a name that is no table of `engine`.
    pub fn parse(names: &str, engine: &Engine) -> Result<Self, String> {
        let names = names.split(',').map(str::trim);
        let open: BTreeSet<_> = names
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect();
        let known: Vec<_> = engine.tables().iter().map(|table| table.name()).collect();
        match open.iter().find(|name| !known.contains(&name.as_str())) {
            Some(name) => Err(format!(
                "there is no table {name:?}, only {}",
                known.join(", ")
            )),
            None => Ok(Self { open }),
        }
    }

    pub(crate) fn to_json(&self) -> Json {
        self.open.iter().cloned().collect::<Vec<_>>().into()
    }

    pub(crate) fn from_names(names: Vec<String>) -> Self {
        Self {
            open: names.into_iter().collect(),
        }
    }

    /// `engine` as `task` may see it, with `paths` from its token.
    pub(crate) fn view(&self, engine: &Engine, task: &str, paths: &[PathBuf]) -> Engine {
        let view = |table: &Arc<dyn Table>| -> Arc<dyn Table> {
            let rule = table.for_tasks();
            if self.open.contains(table.name()) || matches!(rule, ForTasks::Everything) {
                return Arc::clone(table);
            }
            Arc::new(View {
                table: Arc::clone(table),
                rule,
                task: task.to_string(),
                paths: paths.to_vec(),
            })
        };
        Engine::new(engine.tables().iter().map(view).collect())
    }
}

/// A table with only the rows that a task may see.
struct View {
    table: Arc<dyn Table>,
    rule: ForTasks,
    task: String,
    paths: Vec<PathBuf>,
}

impl Table for View {
    fn name(&self) -> &'static str {
        self.table.name()
    }

    fn about(&self) -> &'static str {
        self.table.about()
    }

    fn columns(&self) -> &[Column] {
        self.table.columns()
    }

    fn narrows(&self, column: &str, op: Op) -> bool {
        self.table.narrows(column, op)
    }

    fn key(&self) -> &'static [&'static str] {
        self.table.key()
    }

    fn ordered_by(&self) -> Option<&'static str> {
        self.table.ordered_by()
    }

    fn times(&self) -> &'static [&'static str] {
        self.table.times()
    }

    fn magnitude(&self) -> f64 {
        self.table.magnitude()
    }

    fn rows(&self, request: &Request, scan: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
        let (own, request) = match self.rule {
            ForTasks::Everything => return self.table.rows(request, scan),
            ForTasks::Paths => {
                let mut request = request.clone();
                request.within = Some(self.paths.clone());
                return self.table.rows(&request, scan);
            }
            ForTasks::Nothing => return Err(not_allowed(self.name())),
            ForTasks::Own {
                is_own,
                needs,
                called,
            } => {
                if let Some(called) = called {
                    scan.limit(called.to_string());
                }
                let mut request = request.clone();
                let needs = needs.iter().map(ToString::to_string);
                request.used.extend(needs);
                (is_own, request)
            }
        };
        // What it counts is also about rows that the task must not know of, so its
        // counts stay here. A failure has to get out.
        let inner = Arc::new(Scan::new(scan.deadline));
        let mut rows = self.table.rows(&request, &inner)?;
        let (task, scan) = (self.task.clone(), Arc::clone(scan));
        let (name, columns) = (self.name(), self.columns().to_vec());
        Ok(Box::new(std::iter::from_fn(move || {
            let row = rows.by_ref().find(|row| own(row, &task));
            // Of the gaps only those in a row that the task gets.
            for gap in row.iter().flat_map(|_| inner.all_unreadable()) {
                let column = gap.column.strip_prefix(name);
                let column = column.and_then(|column| column.strip_prefix('.'));
                let index = columns.iter().position(|c| Some(c.name.as_ref()) == column);
                let value = index.and_then(|index| row.as_ref()?.get(index));
                if value == Some(&Value::Null) {
                    scan.unreadable(&gap.column, &gap.hint);
                }
            }
            if let Some(failure) = inner.failure() {
                scan.fail(failure);
            }
            row
        })))
    }
}

fn not_allowed(table: &str) -> ErrorEnvelope {
    let message = format!("Agent tasks may not read the table {table:?}.");
    let hint = format!(
        "It can show what belongs to others. The administrator opens it to all tasks with \
         objstored --task-tables={table}. Until then asking again gives the same."
    );
    ErrorEnvelope::new(
        "OBJ_TABLE_NOT_ALLOWED",
        Category::Permission,
        &message,
        &hint,
    )
    .exit(126)
}

/// Name at most this many paths.
const MOST_PATHS: usize = 10;

/// `/srv/a, /srv/b and 3 more`.
pub(crate) fn list(paths: &[&Path]) -> String {
    let names = paths.iter().take(MOST_PATHS);
    let names: Vec<_> = names.map(|path| path.to_string_lossy()).collect();
    match paths.len().saturating_sub(MOST_PATHS) {
        0 => names.join(", "),
        more => format!("{} and {more} more", names.join(", ")),
    }
}

/// The answer to a question about a path that is not in the token of the task. It says what
/// would open it, and nothing about whether there is such a file. `asked` is what the task
/// wrote, `wanted` the file or directory in it, and `within` what the task may see.
pub(crate) fn outside(asked: &str, wanted: Option<&Path>, within: &[&Path]) -> ErrorEnvelope {
    let message = format!("This task may not see {asked}.");
    let sees = match within {
        [] => "It may see no files, because `fs` in its manifest is empty.".to_string(),
        within => format!("It may see what is at or below {}.", list(within)),
    };
    let entry = wanted.map_or(String::new(), |path| {
        let path = path.to_string_lossy().into_owned();
        let entry = json_object([("path", path.into()), ("mode", "ro".into())]);
        format!(
            " An entry in `fs` of the manifest opens this: {}.",
            to_json_string(&entry)
        )
    });
    let hint =
        format!("{sees}{entry} {NO_USE} The task may still be able to read it with ls or cat.");
    permission_denied(&message, &hint)
}

/// The text in a column of a row, for [`ForTasks::Own`].
pub(crate) fn text_in<'a>(row: &'a [Value], columns: &[Column], name: &str) -> Option<&'a str> {
    let index = columns.iter().position(|column| column.name == name)?;
    row.get(index)?.as_str()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // panicking on bad input is the point of a test
mod tests {
    use super::*;
    use crate::table::Unreadable;
    use std::time::Duration;

    const TASK: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";

    /// Two rows, one of them of [`TASK`], and in both nobody may know `secret`.
    struct Two([Column; 2]);

    impl Table for Two {
        fn name(&self) -> &'static str {
            "two"
        }

        fn about(&self) -> &'static str {
            ""
        }

        fn columns(&self) -> &[Column] {
            &self.0
        }

        fn for_tasks(&self) -> ForTasks {
            ForTasks::Own {
                is_own: |row, task| row[0].as_str() == Some(task),
                needs: &["task_id"],
                called: None,
            }
        }

        fn rows(&self, _: &Request, scan: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
            let scan = Arc::clone(scan);
            Ok(Box::new(["t-other", TASK].into_iter().map(move |task| {
                scan.unreadable("two.secret", "Ask root.");
                vec![task.into(), Value::Null]
            })))
        }
    }

    #[test]
    fn a_task_hears_only_of_gaps_in_its_own_rows() {
        let column = |name: &'static str| Column {
            name: name.into(),
            kind: "TEXT",
            about: "",
            setting: false,
        };
        let engine = Engine::new(vec![Arc::new(Two(["task_id", "secret"].map(column)))]);
        let gaps = |engine: &Engine| {
            let all = "SELECT secret FROM two";
            let facts = engine.query(all, Duration::from_secs(5), &mut |_, _| Ok(()));
            facts.unwrap().unreadable
        };
        let gap = |rows| Unreadable {
            column: "two.secret".to_string(),
            rows,
            hint: "Ask root.".to_string(),
        };
        assert_eq!(gaps(&engine), [gap(2)]);
        let view = |task| TaskAccess::default().view(&engine, task, &[]);
        assert_eq!(gaps(&view(TASK)), [gap(1)]);
        assert_eq!(gaps(&view("t-none")), []);
    }
}
