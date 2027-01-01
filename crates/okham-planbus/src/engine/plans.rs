//! The plans that run now, and a file that says so to others.

use super::Running;
use crate::store::Key;
use std::collections::HashMap;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::Arc;

/// Plans that run or wait. While there is one, the file is there: `planbusd` should not be
/// restarted now.
#[derive(Debug, Default)]
pub(super) struct Plans {
    all: HashMap<Key, Arc<Running>>,
    busy: Option<PathBuf>,
}

impl Plans {
    /// Nothing runs yet, so an old file goes.
    pub(super) fn with_file(busy: PathBuf) -> Self {
        let _ = std::fs::remove_file(&busy);
        Self {
            all: HashMap::new(),
            busy: Some(busy),
        }
    }

    pub(super) fn insert(&mut self, key: Key, plan: Arc<Running>) {
        self.all.insert(key, plan);
        if let Some(busy) = &self.busy {
            if let Err(error) = std::fs::write(busy, "") {
                eprintln!("planbusd: {}: {error}", busy.display());
            }
        }
    }

    pub(super) fn remove(&mut self, key: &Key) {
        self.all.remove(key);
        if let Some(busy) = self.busy.as_ref().filter(|_| self.all.is_empty()) {
            let _ = std::fs::remove_file(busy);
        }
    }
}

impl Deref for Plans {
    type Target = HashMap<Key, Arc<Running>>;

    fn deref(&self) -> &Self::Target {
        &self.all
    }
}
