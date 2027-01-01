//! Who is on the other end of a control-plane socket.
//!
//! Story: **ST-CORE.6** (`TRD.md`: `FR-CORE-001`, `NFR-SEC-003`; `DESIGN.md` §2.4.1,
//! ADR-08 and ADR-09).
//!
//! [`PeerAuthenticator`] answers that from the kernel alone:
//!
//! 1. `SO_PEERCRED` names the process that connected, with its user and group.
//! 2. A pidfd pins that process, so that a recycled pid cannot take its place.
//! 3. `/proc/<pid>/cgroup` says which task it belongs to.
//!
//! The result is a [`Caller`]: a task, or a process of the host that is in no task.
//! An [`AccessPolicy`] then decides whether this socket is open to it. Every failure
//! on the way is a refusal.
//!
//! # What counts as being in a task
//!
//! Only `/okham.slice/okham-t<ULID>.slice/...`, counted from the root of the
//! cgroup tree. Any local user can create slices of any name below their own
//! `user@<uid>.service`, so the same name further down proves nothing.
//!
//! A process inside `okham.slice` but in no proper task slice is refused, whoever
//! owns it. It is some agent's process, and must not pass for a trusted one.
//!
//! # A gap that remains
//!
//! The pid is recorded at `connect` and pinned right after `accept`. If the process
//! exits in between, hands its socket to another one, and the kernel gives its pid to
//! a process of another task, that task is reported. The kernel hands out pids in
//! order, so this takes a full round through all of them while the server is slow to
//! accept. `SO_PEERPIDFD` (Linux 6.5) closes the gap; `rustix` 1.1 does not offer it.

use crate::ids::TaskId;
use std::collections::BTreeSet;
use std::fmt;

/// The environment variable with the permission token of an agent task. It sends the token
/// as `cap_token` in its calls to daemons.
pub const TOKEN_VARIABLE: &str = "OKHAM_CAP_TOKEN";

#[cfg(target_os = "linux")]
pub use linux::{peer_credentials, pin_process, AuthenticatedPeer, PeerAuthenticator, PidPin};

/// The slice at the root of the cgroup tree that holds every agent task.
pub const OKHAM_SLICE: &str = "okham.slice";

/// What the name of a task's slice starts with; the ULID follows.
pub const TASK_SLICE_PREFIX: &str = "okham-t";

/// What the name of a task's slice ends with.
pub const TASK_SLICE_SUFFIX: &str = ".slice";

/// Prefix of the unified (cgroup v2) line in `/proc/<pid>/cgroup`.
pub const CGROUP_V2_PREFIX: &str = "0::";

/// The name of the `systemd` slice for a task, directly inside [`OKHAM_SLICE`].
///
/// It is the task id without its dash: `systemd` reads a dash as one more level.
///
/// ```
/// use okham_core::{auth::task_slice, ids::TaskId};
///
/// let task = TaskId::parse("t-01ARZ3NDEKTSV4RRFFQ69G5FAV")?;
/// assert_eq!(task_slice(&task), "okham-t01ARZ3NDEKTSV4RRFFQ69G5FAV.slice");
/// # Ok::<(), okham_core::ids::IdError>(())
/// ```
pub fn task_slice(task_id: &TaskId) -> String {
    format!("{TASK_SLICE_PREFIX}{}{TASK_SLICE_SUFFIX}", task_id.body())
}

/// What the kernel says about the process that connected a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerCredentials {
    /// Process id.
    pub pid: u32,
    /// Effective user id.
    pub uid: u32,
    /// Effective group id.
    pub gid: u32,
}

/// Who sent a request, as established by the kernel and not by the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// A process in the slice of an agent task.
    Task {
        /// The task.
        task_id: TaskId,
        /// The process.
        credentials: PeerCredentials,
    },
    /// A process outside [`OKHAM_SLICE`]: another daemon, or somebody's shell.
    Host {
        /// The process.
        credentials: PeerCredentials,
    },
}

impl Caller {
    /// The task this caller belongs to, if any.
    pub fn task_id(&self) -> Option<&TaskId> {
        match self {
            Caller::Task { task_id, .. } => Some(task_id),
            Caller::Host { .. } => None,
        }
    }

    /// The process behind the call.
    pub fn credentials(&self) -> &PeerCredentials {
        match self {
            Caller::Task { credentials, .. } | Caller::Host { credentials } => credentials,
        }
    }
}

/// Why a caller was refused.
///
/// Every variant is a denial. None of them may be read as "probably fine".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// A system call failed, so the kernel's word could not be had.
    Kernel {
        /// The call.
        call: &'static str,
        /// What went wrong.
        reason: String,
    },
    /// The process that opened the connection has ended.
    PeerExited,
    /// `/proc/<pid>/cgroup` could not be read.
    CgroupUnreadable,
    /// `/proc/<pid>/cgroup` holds no usable cgroup v2 path.
    CgroupMalformed,
    /// The process is inside [`OKHAM_SLICE`], but not in the slice of a task.
    NoTaskSlice,
    /// The request names another task than the one it comes from.
    TaskIdMismatch {
        /// The task it comes from.
        actual: TaskId,
    },
    /// This socket is not open to agent tasks.
    TasksNotAdmitted,
    /// This socket is not open to host processes of this user.
    UidNotAdmitted(u32),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("access denied: ")?;
        match self {
            AuthError::Kernel { call, reason } => write!(f, "{call} failed: {reason}"),
            AuthError::PeerExited => {
                f.write_str("the process that opened this connection has ended")
            }
            AuthError::CgroupUnreadable => f.write_str("the caller's cgroup cannot be read"),
            AuthError::CgroupMalformed => f.write_str("the caller's cgroup makes no sense"),
            AuthError::NoTaskSlice => {
                write!(
                    f,
                    "the caller is in {OKHAM_SLICE} but not in a task's slice"
                )
            }
            AuthError::TaskIdMismatch { actual } => {
                write!(f, "`task_id` is not the calling task, which is {actual}")
            }
            AuthError::TasksNotAdmitted => f.write_str("this socket is not open to agent tasks"),
            AuthError::UidNotAdmitted(uid) => {
                write!(
                    f,
                    "this socket is not open to uid {uid} outside of a task; try as root"
                )
            }
        }
    }
}

impl std::error::Error for AuthError {}

/// Work out who a process is from its credentials and its `/proc/<pid>/cgroup` file.
///
/// # Errors
///
/// Fails when the file holds no cgroup v2 path that is visible from here, and for a
/// process inside [`OKHAM_SLICE`] that is not in a proper task slice.
pub fn identify(credentials: &PeerCredentials, cgroup_file: &str) -> Result<Caller, AuthError> {
    let path = cgroup_file
        .lines()
        .find_map(|line| line.strip_prefix(CGROUP_V2_PREFIX))
        .and_then(|path| path.strip_prefix('/'))
        .ok_or(AuthError::CgroupMalformed)?;
    let mut segments = path.split('/');
    match segments.next() {
        // Not below the root of this daemon's cgroup namespace: it could be anywhere.
        Some("..") => Err(AuthError::CgroupMalformed),
        Some(OKHAM_SLICE) => {
            let task_id = segments.next().and_then(parse_task_slice);
            Ok(Caller::Task {
                task_id: task_id.ok_or(AuthError::NoTaskSlice)?,
                credentials: *credentials,
            })
        }
        _ => Ok(Caller::Host {
            credentials: *credentials,
        }),
    }
}

/// The inverse of [`task_slice`]. Accepts exactly what that produces.
fn parse_task_slice(name: &str) -> Option<TaskId> {
    let ulid = name
        .strip_prefix(TASK_SLICE_PREFIX)?
        .strip_suffix(TASK_SLICE_SUFFIX)?;
    let task_id = TaskId::parse_canonical(&format!("t-{ulid}")).ok()?;
    // Parsing also takes lowercase. Two spellings would make two cgroups one task.
    (task_slice(&task_id) == name).then_some(task_id)
}

/// Whom a socket is open to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPolicy {
    /// Whether agent tasks may call.
    pub tasks: bool,
    /// Users whose processes may call from outside any task, such as other daemons.
    pub host_uids: BTreeSet<u32>,
    /// Whether all other users may call from outside any task as well. Then the methods have
    /// to look at who it is.
    pub others: bool,
}

impl Default for AccessPolicy {
    /// Every task, and root.
    fn default() -> Self {
        Self {
            tasks: true,
            host_uids: [0].into(),
            others: false,
        }
    }
}

impl AccessPolicy {
    /// The default, plus the user this process runs as. For development and tests.
    #[cfg(target_os = "linux")]
    pub fn same_user() -> Self {
        let mut policy = Self::default();
        policy.host_uids.insert(rustix::process::geteuid().as_raw());
        policy
    }

    /// Let `caller` in or say why not.
    ///
    /// # Errors
    ///
    /// Fails when the policy does not name this kind of caller.
    pub fn admit(&self, caller: &Caller) -> Result<(), AuthError> {
        match caller {
            Caller::Task { .. } if self.tasks => Ok(()),
            Caller::Task { .. } => Err(AuthError::TasksNotAdmitted),
            Caller::Host { credentials } if self.host_uids.contains(&credentials.uid) => Ok(()),
            Caller::Host { .. } if self.others => Ok(()),
            Caller::Host { credentials } => Err(AuthError::UidNotAdmitted(credentials.uid)),
        }
    }
}

/// The number of a user in `/etc/passwd`. Users from elsewhere run no daemon of ours.
///
/// # Errors
///
/// Fails when the file cannot be read, or makes no sense.
#[cfg(unix)]
pub fn user_id(name: &str) -> std::io::Result<Option<u32>> {
    let users = std::fs::read_to_string("/etc/passwd")?;
    let mut users = users.lines().map(|line| line.split(':'));
    let uid = users.find_map(|mut user| (user.next() == Some(name)).then(|| user.nth(1)));
    let uid = uid.flatten().map(str::parse).transpose();
    uid.map_err(|error| std::io::Error::other(format!("/etc/passwd: {name}: {error}")))
}

/// Where to read a process's cgroup from. Tests put a fake one in.
pub trait CgroupReader: Send + Sync {
    /// Return the content of `/proc/<pid>/cgroup`.
    ///
    /// # Errors
    ///
    /// Fails with [`AuthError::CgroupUnreadable`].
    fn read(&self, pid: u32) -> Result<String, AuthError>;
}

/// Reads the real `/proc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcCgroupReader;

impl CgroupReader for ProcCgroupReader {
    fn read(&self, pid: u32) -> Result<String, AuthError> {
        std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .map_err(|_| AuthError::CgroupUnreadable)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{
        identify, AccessPolicy, AuthError, Caller, CgroupReader, PeerCredentials, ProcCgroupReader,
    };
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use rustix::fd::OwnedFd;
    use rustix::process::{pidfd_open, Pid, PidfdFlags};
    use std::fmt;
    use std::os::unix::net::UnixStream;

    fn kernel(call: &'static str, error: rustix::io::Errno) -> AuthError {
        AuthError::Kernel {
            call,
            reason: error.to_string(),
        }
    }

    /// Ask the kernel which process connected `socket` (`SO_PEERCRED`).
    ///
    /// # Errors
    ///
    /// Fails with [`AuthError::Kernel`].
    pub fn peer_credentials(socket: &UnixStream) -> Result<PeerCredentials, AuthError> {
        let peer = rustix::net::sockopt::socket_peercred(socket)
            .map_err(|error| kernel("SO_PEERCRED", error))?;
        Ok(PeerCredentials {
            // A peer in a pid namespace that this one cannot see has pid 0. Nothing
            // can be pinned under that number, so it goes no further than that.
            pid: peer.pid.as_raw_pid().unsigned_abs(),
            uid: peer.uid.as_raw(),
            gid: peer.gid.as_raw(),
        })
    }

    /// A hold on one process that a later process with the same pid cannot take over.
    #[derive(Debug)]
    pub struct PidPin {
        pid: u32,
        fd: OwnedFd,
    }

    impl PidPin {
        /// The process id.
        pub fn pid(&self) -> u32 {
            self.pid
        }

        /// Whether the process is still running. `false` when that cannot be told.
        pub fn is_alive(&self) -> bool {
            // A pidfd becomes readable when its process ends.
            let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
            poll(&mut fds, Some(&Timespec::default())) == Ok(0)
        }
    }

    /// Pin the process that has `pid` now (`pidfd_open`).
    ///
    /// # Errors
    ///
    /// Fails when there is no such process.
    pub fn pin_process(pid: u32) -> Result<PidPin, AuthError> {
        let raw = i32::try_from(pid).ok().and_then(Pid::from_raw);
        let fd = raw
            .ok_or(rustix::io::Errno::SRCH)
            .and_then(|raw| pidfd_open(raw, PidfdFlags::empty()))
            .map_err(|error| kernel("pidfd_open", error))?;
        Ok(PidPin { pid, fd })
    }

    /// The other end of an accepted connection, identified and admitted.
    #[derive(Debug)]
    pub struct AuthenticatedPeer {
        caller: Caller,
        pin: PidPin,
    }

    impl AuthenticatedPeer {
        /// Who it is.
        pub fn caller(&self) -> &Caller {
            &self.caller
        }

        /// Check that the identified process still exists.
        ///
        /// A socket can outlive the process that opened it, in the hands of another one
        /// that was never checked. Call this before acting on each request.
        ///
        /// # Errors
        ///
        /// Fails with [`AuthError::PeerExited`].
        pub fn still_there(&self) -> Result<(), AuthError> {
            if self.pin.is_alive() {
                Ok(())
            } else {
                Err(AuthError::PeerExited)
            }
        }
    }

    /// Identifies whoever connects to a socket, and applies the socket's policy.
    pub struct PeerAuthenticator {
        policy: AccessPolicy,
        cgroups: Box<dyn CgroupReader>,
    }

    impl fmt::Debug for PeerAuthenticator {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("PeerAuthenticator")
                .field("policy", &self.policy)
                .finish_non_exhaustive()
        }
    }

    impl PeerAuthenticator {
        /// Admit callers according to `policy`.
        pub fn new(policy: AccessPolicy) -> Self {
            Self::with_cgroup_reader(policy, Box::new(ProcCgroupReader))
        }

        /// Like [`PeerAuthenticator::new`], with another source for cgroups. For tests.
        pub fn with_cgroup_reader(policy: AccessPolicy, cgroups: Box<dyn CgroupReader>) -> Self {
            Self { policy, cgroups }
        }

        /// Identify the process that connected `socket`. Call it right after `accept`.
        ///
        /// # Errors
        ///
        /// Fails when any step fails or the policy does not admit the caller.
        pub fn authenticate(&self, socket: &UnixStream) -> Result<AuthenticatedPeer, AuthError> {
            let credentials = peer_credentials(socket)?;
            let pin = pin_process(credentials.pid)?;
            let cgroup_file = self.cgroups.read(credentials.pid)?;
            let peer = AuthenticatedPeer {
                caller: identify(&credentials, &cgroup_file)?,
                pin,
            };
            // Alive now means alive all along, so the file was about this process and
            // not about another one that got its pid in the meantime.
            peer.still_there()?;
            self.policy.admit(&peer.caller)?;
            Ok(peer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Caller = Caller::Host {
        credentials: PeerCredentials {
            pid: 7,
            uid: 1000,
            gid: 1000,
        },
    };

    fn in_task() -> Caller {
        Caller::Task {
            task_id: TaskId::generate(),
            credentials: *HOST.credentials(),
        }
    }

    #[test]
    fn every_generated_task_slice_parses_back() {
        for _ in 0..100 {
            let task_id = TaskId::generate();
            assert_eq!(parse_task_slice(&task_slice(&task_id)), Some(task_id));
        }
    }

    #[test]
    fn default_policy_is_tasks_and_root() {
        let policy = AccessPolicy::default();
        assert_eq!(policy.admit(&in_task()), Ok(()));
        assert_eq!(policy.admit(&HOST), Err(AuthError::UidNotAdmitted(1000)));
        let root = Caller::Host {
            credentials: PeerCredentials {
                uid: 0,
                ..*HOST.credentials()
            },
        };
        assert_eq!(policy.admit(&root), Ok(()));
    }

    #[test]
    fn an_allowed_uid_does_not_open_a_socket_to_tasks() {
        // A task may run under the same uid as a daemon that is let in.
        let policy = AccessPolicy {
            tasks: false,
            host_uids: [1000].into(),
            others: false,
        };
        assert_eq!(policy.admit(&HOST), Ok(()));
        assert_eq!(policy.admit(&in_task()), Err(AuthError::TasksNotAdmitted));
    }

    #[test]
    fn a_socket_for_all_users_can_be_closed_to_tasks() {
        let policy = AccessPolicy {
            tasks: false,
            others: true,
            ..AccessPolicy::default()
        };
        assert_eq!(policy.admit(&HOST), Ok(()));
        assert_eq!(policy.admit(&in_task()), Err(AuthError::TasksNotAdmitted));
    }

    #[test]
    fn every_denial_says_so() {
        for error in [
            AuthError::Kernel {
                call: "pidfd_open",
                reason: "no".to_string(),
            },
            AuthError::PeerExited,
            AuthError::CgroupUnreadable,
            AuthError::CgroupMalformed,
            AuthError::NoTaskSlice,
            AuthError::TaskIdMismatch {
                actual: TaskId::generate(),
            },
            AuthError::TasksNotAdmitted,
            AuthError::UidNotAdmitted(7),
        ] {
            assert!(error.to_string().starts_with("access denied: "), "{error}");
        }
    }
}
