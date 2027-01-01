//! Local, unsigned JSONL [`AuditSink`](crate::seams::AuditSink) for Phases 1 and 2.
//!
//! Story: **ST-CORE.10** (`TRD.md`: `FR-CORE-004`, `FR-AUD-001`). It holds the place
//! of the signed log until `audit-ingestd` takes over in Phase 6.
//!
//! * One `audit.event.v1` object per line, flushed to disk before `append` returns.
//! * A full file is renamed to `<name>.<number>` and a new one is started. Nothing is
//!   ever deleted here: how long to keep the files is a policy for the operator.
//! * Events are neither redacted nor signed. Both arrive with the audit plane.
//!
//! Only one sink may have a given file open. Appends from many threads are safe; two
//! processes would rotate the file from under each other.

#[cfg(unix)]
pub use unix::LocalJsonlAuditSink;

#[cfg(unix)]
mod unix {
    use crate::ipc::to_json_string;
    use crate::seams::{AuditEvent, AuditSink, SeamError};
    use std::ffi::OsString;
    use std::fs::{File, OpenOptions, Permissions};
    use std::io::{Error, ErrorKind, Read, Result, Seek, SeekFrom, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    /// Readable by the audit group, writable only by the daemon.
    const MODE: u32 = 0o640;

    /// Appends audit events to a local file.
    #[derive(Debug)]
    pub struct LocalJsonlAuditSink {
        path: PathBuf,
        max_bytes: u64,
        active: Mutex<Active>,
    }

    /// The file being written.
    #[derive(Debug)]
    struct Active {
        file: File,
        size: u64,
        /// The file ends in the middle of a line, after a crash or a failed write.
        torn: bool,
    }

    impl LocalJsonlAuditSink {
        /// Open or create the log at `path`, and rotate it before it passes `max_bytes`.
        ///
        /// An event that is larger than `max_bytes` on its own is stored anyway, in a
        /// file of its own.
        ///
        /// # Errors
        ///
        /// Fails when `path` is a symlink or anything else that is not a regular file,
        /// or when it cannot be opened and set to mode `0640`.
        pub fn open(path: &Path, max_bytes: u64) -> Result<Self> {
            Ok(Self {
                path: path.to_path_buf(),
                max_bytes,
                active: Mutex::new(Active::open(path)?),
            })
        }

        fn store(&self, event: &AuditEvent) -> Result<()> {
            let mut line = to_json_string(&event.to_json());
            line.push('\n');
            // Poisoned means that a thread panicked in here, maybe in mid-write. The
            // `torn` flag already covers that case.
            let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
            active.check_still_at(&self.path)?;
            if active.size > 0 && active.size + line.len() as u64 > self.max_bytes {
                rotate(&self.path)?;
                *active = Active::open(&self.path)?;
            }
            active.write_line(&line)
        }
    }

    impl AuditSink for LocalJsonlAuditSink {
        fn append(&self, event: &AuditEvent) -> std::result::Result<(), SeamError> {
            self.store(event).map_err(|error| {
                SeamError::Unavailable(format!("{}: {error}", self.path.display()))
            })
        }
    }

    impl Active {
        fn open(path: &Path) -> Result<Self> {
            // `create_new` never follows a symlink, not even a dangling one.
            let mut options = OpenOptions::new();
            options.read(true).append(true);
            let file = match options.clone().create_new(true).mode(MODE).open(path) {
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    // Look before opening: opening a pipe would block.
                    require_regular_file(path)?;
                    options.open(path)?
                }
                created => {
                    let file = created?;
                    sync_directory(path)?;
                    file
                }
            };
            let mut active = Self {
                size: file.metadata()?.len(),
                file,
                torn: false,
            };
            active.check_still_at(path)?;
            // Exactly this mode, whatever the umask or an earlier owner left.
            active.file.set_permissions(Permissions::from_mode(MODE))?;
            if active.size > 0 {
                let mut last = [0u8; 1];
                active.file.seek(SeekFrom::End(-1))?;
                active.file.read_exact(&mut last)?;
                active.torn = last != *b"\n";
            }
            Ok(active)
        }

        /// Fail unless `path` still names the file this handle writes to.
        ///
        /// Catches a symlink that replaced the file between looking and opening, and a
        /// log that was deleted or moved away later.
        fn check_still_at(&self, path: &Path) -> Result<()> {
            let named = require_regular_file(path)?;
            let open = self.file.metadata()?;
            if (named.dev(), named.ino()) == (open.dev(), open.ino()) {
                Ok(())
            } else {
                Err(Error::other("the log file was replaced"))
            }
        }

        fn write_line(&mut self, line: &str) -> Result<()> {
            // End a torn line first, so that it does not swallow this event.
            let mut bytes = Vec::with_capacity(line.len() + 1);
            if self.torn {
                bytes.push(b'\n');
            }
            bytes.extend_from_slice(line.as_bytes());
            // Until the write is known to be complete, assume that it is not.
            self.torn = true;
            self.file.write_all(&bytes)?;
            self.file.sync_data()?;
            self.torn = false;
            self.size += bytes.len() as u64;
            Ok(())
        }
    }

    fn require_regular_file(path: &Path) -> Result<std::fs::Metadata> {
        let found = std::fs::symlink_metadata(path)?;
        if found.is_file() {
            Ok(found)
        } else {
            Err(Error::new(ErrorKind::InvalidInput, "not a regular file"))
        }
    }

    /// Make a created or renamed directory entry survive a power cut.
    fn sync_directory(path: &Path) -> Result<()> {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        File::open(parent.unwrap_or(Path::new(".")))?.sync_all()
    }

    /// Rename the full log at `path` to the next free `<name>.<number>`.
    fn rotate(path: &Path) -> Result<()> {
        let mut prefix = path.file_name().unwrap_or_default().to_os_string();
        prefix.push(".");
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let mut last = 0u64;
        for entry in std::fs::read_dir(parent.unwrap_or(Path::new(".")))? {
            let name = entry?.file_name();
            // Only the leading digits, so that `<name>.000007.gz` still counts as 7.
            let Some(rest) = name.as_bytes().strip_prefix(prefix.as_bytes()) else {
                continue;
            };
            let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
            let number = std::str::from_utf8(&rest[..digits]).map(str::parse);
            if let Ok(Ok(number)) = number {
                last = last.max(number);
            }
        }
        let mut name: OsString = prefix;
        // Padded, so that sorting by name sorts by age.
        name.push(format!("{:06}", last.saturating_add(1)));
        std::fs::rename(path, path.with_file_name(name))?;
        sync_directory(path)
    }
}
