//! Helpers for the objstore tests.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

pub mod daemon;

use okham_caps::client::Permit;
use okham_core::ids::TaskId;
use okham_core::taint::TaintLevel;
use okham_databus::error::ErrorEnvelope;
use okham_objstore::engine::{Engine, Facts};
use okham_objstore::table::{Table, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub fn ask(engine: &Engine, sql: &str) -> Result<(Vec<Vec<Value>>, Facts), ErrorEnvelope> {
    let mut rows = Vec::new();
    let facts = engine.query(sql, Duration::from_secs(10), &mut |_, row| {
        rows.push(row);
        Ok(())
    })?;
    Ok((rows, facts))
}

pub fn rows(engine: &Engine, sql: &str) -> Vec<Vec<Value>> {
    ask(engine, sql)
        .unwrap_or_else(|error| panic!("{sql}: {}", error.message))
        .0
}

/// The first column of every row as text.
pub fn column(engine: &Engine, sql: &str) -> Vec<String> {
    let text = |row: &Vec<Value>| match &row[0] {
        Value::Text(text) => text.clone(),
        Value::Int(number) => number.to_string(),
        other => format!("{other:?}"),
    };
    rows(engine, sql).iter().map(text).collect()
}

pub fn engine(table: impl Table + 'static) -> Engine {
    Engine::new(vec![Arc::new(table)])
}

/// A `capsd` for which the token is the id of the task, with `paths` for each of them.
pub fn permits(paths: &[&str]) -> impl Fn(u32, &str) -> Result<Permit, ErrorEnvelope> {
    let paths: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    move |_, token| {
        Ok(Permit {
            task_id: TaskId::parse_canonical(token).unwrap(),
            paths: paths.clone(),
            scopes: vec!["objstore:ro".to_string()],
            max_taint_read: TaintLevel::External,
        })
    }
}

pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("objstore-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }

    pub fn file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
        std::fs::write(&path, content).expect("write");
        path
    }

    pub fn str(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
