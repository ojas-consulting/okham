//! Room on the disk for a database (ST-AUD.8).
//!
//! If the disk is full, a plan that makes room has to be stored before it can run. So some room
//! behind the end of the files stays reserved for them. SQLite does not see it, because the
//! files look no larger.

use rustix::fs::{fallocate, FallocateFlags};
use std::fs::{File, OpenOptions};
use std::path::Path;

/// Room for new pages of the database.
const DATABASE: u64 = 2 << 20;
/// SQLite writes 4 MiB to this file and then begins at its start again. One change can go beyond
/// that.
const WRITE_AHEAD: u64 = 6 << 20;

/// Keeps the room of one database. It has to live as long as the connection: to close a file
/// gives up the locks that SQLite has on it.
#[derive(Debug)]
pub struct Reserve(Vec<(File, u64)>);

impl Reserve {
    /// Reserve room for the open database at `path`. Where that does not work, as on ZFS or on
    /// a disk that is full already, everything else does.
    pub fn of(path: &Path) -> Self {
        let mut write_ahead = path.as_os_str().to_owned();
        write_ahead.push("-wal");
        let files = [(path, DATABASE), (Path::new(&write_ahead), WRITE_AHEAD)];
        let open = |(path, room)| {
            let file = OpenOptions::new().write(true).open(path);
            file.ok().map(|file| (file, room))
        };
        let reserve = Self(files.into_iter().filter_map(open).collect());
        reserve.top_up();
        reserve
    }

    /// Replace what was used.
    pub fn top_up(&self) {
        for (file, room) in &self.0 {
            let Ok(about) = file.metadata() else { continue };
            // The write-ahead file has its room from the start, the database behind its end.
            let end = match *room {
                WRITE_AHEAD => WRITE_AHEAD,
                room => about.len() + room,
            };
            let _ = fallocate(file, FallocateFlags::KEEP_SIZE, 0, end);
        }
    }
}
