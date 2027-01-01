//! What `planbusd` does in the unit of a clone. It is root there, with all capabilities
//! and with mounts that nobody else sees.

use super::apply::{Aside, ASIDE};
use super::Volume;
use okham_databus::launch::AGENT_ENV;
use rustix::fs::{lgetxattr, llistxattr, openat, Gid, Mode, OFlags, Uid, CWD};
use rustix::mount::{
    mount, mount_bind, mount_bind_recursive, mount_change, mount_remount, unmount, MountFlags,
    MountPropagationFlags, UnmountFlags,
};
use rustix::process::{pivot_root, set_dumpable_behavior, wait, DumpableBehavior, WaitOptions};
use rustix::thread::{
    capability_is_in_bounding_set, remove_capability_from_bounding_set, set_capabilities,
    CapabilitySet, CapabilitySets,
};
use std::collections::BTreeSet;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, Metadata, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The file in the directory of a clone that says why a command could not even start.
pub const FAILED: &str = "failed";
/// The file with the answer of [`compare`].
pub(super) const DIFFERENCE: &str = "difference";

/// The file with the volumes of a clone. Each is a path and a zero byte, and then where its
/// copy is and another one.
const VOLUMES: &str = "volumes";

/// The first argument of [`enter`] for a command without a network.
pub(super) const ALONE: &str = "alone";
/// The same for one that has that of the host.
pub(super) const ONLINE: &str = "online";

/// The exit code when there is a [`FAILED`].
const NOT_STARTED: i32 = 125;

/// These are made new in every clone, or are only the kernel.
pub(super) const OWN_NAMES: [&str; 4] = ["/proc", "/sys", "/dev", "/run"];

/// Devices without a memory and without a machine behind them.
const DEVICES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];

/// Read by `apt` before its other configuration.
const APT_CONFIG: &str = "/run/okham/apt.conf";

const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// What root in a clone can still do: everything to files, and to its own processes.
const KEPT: CapabilitySet = CapabilitySet::CHOWN
    .union(CapabilitySet::DAC_OVERRIDE)
    .union(CapabilitySet::FOWNER)
    .union(CapabilitySet::FSETID)
    .union(CapabilitySet::KILL)
    .union(CapabilitySet::SETGID)
    .union(CapabilitySet::SETUID)
    .union(CapabilitySet::SETPCAP)
    .union(CapabilitySet::SETFCAP)
    .union(CapabilitySet::NET_BIND_SERVICE)
    .union(CapabilitySet::SYS_CHROOT);

pub(super) type Done<T> = Result<T, String>;

/// Says what it was that failed.
pub(super) trait Told<T> {
    fn told(self, what: impl std::fmt::Display) -> Done<T>;
}

impl<T, E: std::fmt::Display> Told<T> for Result<T, E> {
    fn told(self, what: impl std::fmt::Display) -> Done<T> {
        self.map_err(|error| format!("{what}: {error}"))
    }
}

/// A mount of the host.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Mount {
    pub(super) at: PathBuf,
    flags: MountFlags,
}

/// The mounts that a clone has a copy of, those further up first.
pub(super) fn mounts(home: &Path) -> Done<Vec<Mount>> {
    let table = fs::read("/proc/self/mountinfo").told("the mounts")?;
    let mut mounts = parse(&table);
    let own = |at: &Path| OWN_NAMES.iter().any(|own| at.starts_with(own)) || at.starts_with(home);
    mounts.retain(|mount| !own(&mount.at));
    Ok(mounts)
}

/// Write down which volumes the clone in `dir` has.
pub(super) fn write_volumes(dir: &Path, volumes: &[Volume]) -> io::Result<()> {
    let mut all = Vec::new();
    for Volume { at, copy } in volumes {
        let copy = copy.as_deref().unwrap_or(Path::new(""));
        for path in [at, copy] {
            all.extend_from_slice(path.as_os_str().as_bytes());
            all.push(0);
        }
    }
    fs::write(dir.join(VOLUMES), all)
}

/// Those that [`write_volumes`] wrote. A clone without copies has none.
fn read_volumes(dir: &Path) -> Done<Vec<Volume>> {
    let all = match fs::read(dir.join(VOLUMES)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        all => all.told("the volumes")?,
    };
    let paths = all.split(|byte| *byte == 0).map(OsStr::from_bytes);
    let paths: Vec<PathBuf> = paths.map(PathBuf::from).collect();
    let volume = |pair: &[PathBuf]| Volume {
        at: pair[0].clone(),
        copy: Some(pair[1].clone()).filter(|copy| copy != Path::new("")),
    };
    Ok(paths.chunks_exact(2).map(volume).collect())
}

/// What the clone in `dir` consists of: mounts, and where the copy of each is, if there is one.
fn layers(dir: &Path, home: &Path) -> Done<Vec<(Mount, Option<PathBuf>)>> {
    let mounts = mounts(home)?.into_iter();
    let mut layers: Vec<_> = mounts.map(|mount| (mount, None)).collect();
    for Volume { at, copy } in read_volumes(dir)? {
        // A volume that is in another one need not be mounted itself.
        let over = layers
            .iter()
            .rposition(|(mount, _)| at.starts_with(&mount.at));
        let over = over.ok_or("there is no root file system")?;
        if layers[over].0.at == at {
            layers[over].1 = copy;
        } else {
            let flags = layers[over].0.flags;
            layers.insert(over + 1, (Mount { at, flags }, copy));
        }
    }
    Ok(layers)
}

/// Read `/proc/PID/mountinfo`. Mounts that lie under others are left out.
fn parse(table: &[u8]) -> Vec<Mount> {
    let mut mounts: Vec<Mount> = Vec::new();
    for line in table.split(|byte| *byte == b'\n') {
        let mut fields = line.split(|byte| *byte == b' ');
        let (Some(at), Some(options)) = (fields.nth(4), fields.next()) else {
            continue;
        };
        let at = PathBuf::from(unescape(at));
        mounts.retain(|mount| !mount.at.starts_with(&at));
        let kind = fields.skip_while(|field| *field != b"-").nth(1);
        // It mounts something else as soon as somebody looks.
        if kind == Some(b"autofs") {
            continue;
        }
        let mut flags = MountFlags::NODEV;
        for option in options.split(|byte| *byte == b',') {
            flags |= match option {
                b"ro" => MountFlags::RDONLY,
                b"nosuid" => MountFlags::NOSUID,
                b"noexec" => MountFlags::NOEXEC,
                _ => MountFlags::empty(),
            };
        }
        mounts.push(Mount { at, flags });
    }
    mounts.sort_by(|a, b| a.at.cmp(&b.at));
    mounts
}

/// The kernel writes a space as `\040`.
fn unescape(field: &[u8]) -> OsString {
    let mut bytes = Vec::new();
    let mut rest = field;
    while let Some((&first, after)) = rest.split_first() {
        let code = (first == b'\\').then(|| after.get(..3)).flatten();
        let code = code.and_then(|digits| std::str::from_utf8(digits).ok());
        let code = code.and_then(|digits| u8::from_str_radix(digits, 8).ok());
        bytes.push(code.unwrap_or(first));
        rest = if code.is_some() { &after[3..] } else { after };
    }
    OsString::from_vec(bytes)
}

/// A path as the name of one file.
pub(super) fn encode(path: &Path) -> OsString {
    let mut name = Vec::new();
    for byte in path.as_os_str().as_bytes() {
        match byte {
            b'/' => name.extend_from_slice(b"%2F"),
            b'%' => name.extend_from_slice(b"%25"),
            other => name.push(*other),
        }
    }
    OsString::from_vec(name)
}

/// Where the path of the host is in the clone at `root`.
fn below(root: &Path, path: &Path) -> PathBuf {
    root.join(path.strip_prefix("/").unwrap_or(path))
}

/// Whether this is root of the system. In a user namespace, as in the tests, root can
/// neither use the attributes that overlayfs has for itself nor give files to others.
pub(super) fn is_real() -> Done<bool> {
    let map = fs::read_to_string("/proc/self/uid_map").told("the users")?;
    Ok(map.split_whitespace().eq(["0", "0", "4294967295"]))
}

/// The owner and mode of a file.
fn give(path: &Path, like: &Metadata, real: bool) -> io::Result<()> {
    if real {
        let (uid, gid) = (Uid::from_raw(like.uid()), Gid::from_raw(like.gid()));
        rustix::fs::chown(path, Some(uid), Some(gid))?;
    }
    fs::set_permissions(path, Permissions::from_mode(like.mode() & 0o7777))
}

fn directory(path: &Path) -> io::Result<OwnedFd> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(openat(CWD, path, flags, Mode::empty())?)
}

/// Put the clone in `dir` together at `dir/root`.
fn assemble(dir: &Path, home: &Path) -> Done<PathBuf> {
    let private = MountPropagationFlags::PRIVATE | MountPropagationFlags::REC;
    mount_change("/", private).told("mounts of its own")?;
    let real = is_real()?;
    let root = dir.join("root");

    // All of them are opened first. Afterwards the new mounts could be in the way.
    let mut open = Vec::new();
    let mut has_copies = false;
    for (mount, copy) in layers(dir, home)? {
        has_copies |= copy.is_some();
        // One that somebody else unmounts right now is not there any more.
        if let Ok(meta) = fs::symlink_metadata(&mount.at) {
            let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let from = copy.as_ref().unwrap_or(&mount.at);
            let lower = openat(CWD, from, flags, Mode::empty()).told(from.display())?;
            open.push((mount, copy.is_some(), meta, lower));
        }
    }
    if open.first().map(|(mount, ..)| mount.at.as_path()) != Some(Path::new("/")) {
        return Err("there is no root file system".to_string());
    }
    for (Mount { at, flags }, is_copy, meta, lower) in open {
        let to = below(&root, &at);
        if is_copy {
            // It is mounted somewhere with other flags.
            mount_bind(format!("/proc/self/fd/{}", lower.as_raw_fd()), &to).told(at.display())?;
            mount_remount(&to, flags | MountFlags::BIND, c"").told(at.display())?;
            continue;
        }
        // An older state can lack the directory for what is mounted there now.
        if has_copies && fs::symlink_metadata(&to).is_err() {
            continue;
        }
        let layered = meta.is_dir().then(|| {
            let name = encode(&at);
            let (upper, work) = (dir.join("upper").join(&name), dir.join("work").join(&name));
            if fs::create_dir(&upper).is_ok() {
                give(&upper, &meta, real).told("its place for changes")?;
            }
            let _ = fs::create_dir(&work);
            let upper = directory(&upper).told("its place for changes")?;
            let work = directory(&work).told("its place for work")?;
            // A path could contain the characters that mean something here.
            let fd = |fd: &OwnedFd| format!("/proc/self/fd/{}", fd.as_raw_fd());
            let options = format!(
                "lowerdir={},upperdir={},workdir={},metacopy=off,index=off,xino=off,{}",
                fd(&lower),
                fd(&upper),
                fd(&work),
                if real {
                    "redirect_dir=off"
                } else {
                    "userxattr"
                },
            );
            let options = CString::new(options).told("the options")?;
            mount("overlay", &to, "overlay", flags, options.as_c_str()).told(at.display())
        });
        match layered {
            Some(Ok(())) => {}
            Some(Err(why)) if at == Path::new("/") => return Err(why),
            // overlayfs cannot use every file system. Those can only be read.
            _ => {
                let from = format!("/proc/self/fd/{}", lower.as_raw_fd());
                mount_bind(from, &to).told(at.display())?;
                let flags = flags | MountFlags::RDONLY | MountFlags::BIND;
                mount_remount(&to, flags, c"").told(at.display())?;
            }
        }
    }
    Ok(root)
}

/// `/run`, `/dev`, `/proc` and `/sys`, and nothing where the clones are.
fn furnish(root: &Path, home: &Path) -> Done<()> {
    let plain = MountFlags::NOSUID | MountFlags::NODEV;
    let memory = |at: &Path, options: &str| {
        let options = CString::new(options).told("the options")?;
        mount("tmpfs", at, "tmpfs", plain, options.as_c_str()).told(at.display())
    };
    let clones = below(root, home);
    // A copy of an older state need not have it.
    if clones.is_dir() {
        memory(&clones, "mode=0700,size=4k")?;
    }

    let run = root.join("run");
    memory(&run, "mode=0755,size=10%")?;
    let locks = run.join("lock");
    fs::create_dir(&locks).told("/run/lock")?;
    fs::set_permissions(&locks, Permissions::from_mode(0o1777)).told("/run/lock")?;

    let dev = root.join("dev");
    memory(&dev, "mode=0755,size=1m")?;
    for name in DEVICES {
        let to = dev.join(name);
        File::create(&to).told(name)?;
        mount_bind(Path::new("/dev").join(name), &to).told(name)?;
    }
    for name in ["shm", "pts"] {
        fs::create_dir(dev.join(name)).told(name)?;
    }
    memory(&dev.join("shm"), "mode=1777,size=50%")?;
    let terminals = plain.difference(MountFlags::NODEV) | MountFlags::NOEXEC;
    let options = c"newinstance,ptmxmode=0666,mode=0620";
    mount("devpts", dev.join("pts"), "devpts", terminals, options).told("/dev/pts")?;
    for (name, target) in [
        ("ptmx", "pts/ptmx"),
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        symlink(target, dev.join(name)).told(name)?;
    }

    processes(&root.join("proc")).told("/proc")?;
    let read = plain | MountFlags::NOEXEC | MountFlags::RDONLY;
    mount("sysfs", root.join("sys"), "sysfs", read, None).told("/sys")
}

/// `/proc`. That of an older systemd still shows the processes of the host, see
/// [`crate::runner::arguments_for`]. Then this is a new one, and what systemd has closed in
/// the old one lies over it in the same places.
fn processes(to: &Path) -> Done<()> {
    let old = Path::new("/proc");
    let me = fs::read_link(old.join("self")).told("who this is")?;
    if me.as_os_str() == std::process::id().to_string().as_str() {
        return mount_bind_recursive(old, to).told("that of the unit");
    }
    let table = fs::read(old.join("self/mountinfo")).told("the mounts")?;
    let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    mount("proc", to, "proc", flags, None).told("a new one")?;
    for Mount { at, .. } in parse(&table) {
        if let Some(name) = at
            .strip_prefix(old)
            .ok()
            .filter(|name| !name.as_os_str().is_empty())
        {
            mount_bind(&at, to.join(name)).told(at.display())?;
        }
    }
    Ok(())
}

/// `apt` tries for seconds to reach a server. Here nothing will change until then.
fn for_apt(root: &Path, online: bool) -> io::Result<()> {
    let file = below(root, Path::new(APT_CONFIG));
    file.parent().map_or(Ok(()), fs::create_dir)?;
    let retries = if online {
        ""
    } else {
        "Acquire::Retries \"0\";\n"
    };
    fs::write(file, format!("APT::Get::Assume-Yes \"true\";\n{retries}"))
}

/// `/etc/resolv.conf` is often a link to a file in `/run`, which is empty in the clone.
fn name_servers(root: &Path) -> io::Result<()> {
    let Ok(file) = fs::canonicalize("/etc/resolv.conf") else {
        return Ok(());
    };
    let to = below(root, &file);
    if let (true, Some(parent)) = (file.starts_with("/run"), to.parent()) {
        fs::create_dir_all(parent)?;
        fs::copy(&file, &to)?;
    }
    Ok(())
}

/// Make `root` the root directory. Nothing of the old one can be reached afterwards.
fn move_in(root: &Path) -> Done<()> {
    std::env::set_current_dir(root).told("the clone")?;
    pivot_root(".", ".").told("the clone as root")?;
    unmount(".", UnmountFlags::DETACH).told("the old root")?;
    std::env::set_current_dir("/").told("/")
}

/// Give up everything that could be used against the host.
fn drop_power() -> Done<()> {
    for bit in 0..64 {
        let one = CapabilitySet::from_bits_retain(1 << bit);
        // The kernel does not know those that are left.
        let Ok(present) = capability_is_in_bounding_set(one) else {
            break;
        };
        if present && !KEPT.contains(one) {
            remove_capability_from_bounding_set(one).told("fewer capabilities")?;
        }
    }
    let sets = CapabilitySets {
        effective: KEPT,
        permitted: KEPT,
        inheritable: CapabilitySet::empty(),
    };
    set_capabilities(None, sets).told("fewer capabilities")?;
    // This program is still the one of the host. Now nobody in the clone gets at it
    // through /proc.
    set_dumpable_behavior(DumpableBehavior::NotDumpable).told("a closed /proc")
}

/// The line of a user in `/etc/passwd`, or what `getent` finds elsewhere.
fn user(uid: u32) -> Option<Vec<String>> {
    let output = Command::new("getent")
        .args(["passwd", &uid.to_string()])
        .output()
        .ok()?;
    let line = String::from_utf8(output.stdout).ok()?;
    let fields: Vec<_> = line.trim_end().split(':').map(str::to_string).collect();
    (fields.len() == 7).then_some(fields)
}

/// Run a command in the clone in `dir`, and end with its exit code. `args` are whether it has
/// a network, the user, the group, the working directory, `NAME=VALUE`s, `--`, and the command.
pub fn enter(dir: &Path, args: &[String]) -> i32 {
    match prepare(dir, args) {
        Ok((mut command, aside)) => {
            let code = run(&mut command);
            aside.look();
            code
        }
        Err((place, why)) => {
            eprintln!("{why}");
            if let Some(place) = place {
                let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC;
                if let Ok(file) = openat(place, FAILED, flags, Mode::RUSR | Mode::WUSR) {
                    let _ = File::from(file).write_all(why.as_bytes());
                }
            }
            NOT_STARTED
        }
    }
}

/// The error comes with the directory, which cannot be found by its name any more.
fn prepare(dir: &Path, args: &[String]) -> Result<(Command, Aside), (Option<OwnedFd>, String)> {
    let place = directory(dir)
        .told("the clone")
        .map_err(|why| (None, why))?;
    // `place` ends here if all goes well. Nothing in the clone may find it open.
    set_up(dir, args).map_err(|why| (Some(place), why))
}

fn set_up(dir: &Path, args: &[String]) -> Done<(Command, Aside)> {
    let wrong = "wrong arguments";
    let home = dir.parent().ok_or(wrong)?;
    let [net, uid, gid, cwd, rest @ ..] = args else {
        return Err(wrong.to_string());
    };
    let split = rest.iter().position(|arg| arg == "--").ok_or(wrong)?;
    let (variables, argv) = (&rest[..split], &rest[split + 1..]);
    let id: u32 = uid.parse().told("the user")?;
    // Asked on the host, where the answer cannot come from the clone.
    let user = user(id);

    // Only this one file. A directory that is open would be a way out of the clone.
    let aside = File::options()
        .create(true)
        .append(true)
        .open(dir.join(ASIDE));
    let aside = aside.told("the clone")?;

    super::apply::note_tmp(dir).told("the clone")?;
    let root = assemble(dir, home)?;
    furnish(&root, home)?;
    if net == ONLINE {
        name_servers(&root).told("the name servers")?;
    }
    for_apt(&root, net == ONLINE).told(APT_CONFIG)?;
    move_in(&root)?;
    drop_power()?;

    let mut words: Vec<&str> = Vec::new();
    if id != 0 || gid != "0" {
        let groups = match user {
            Some(_) => "--init-groups",
            None => "--clear-groups",
        };
        words.extend(["setpriv", "--reuid", uid, "--regid", gid, groups, "--"]);
    }
    words.extend(["env", "--chdir", cwd, "--"]);
    words.extend(argv.iter().map(String::as_str));
    let mut command = Command::new(words[0]);
    command.args(&words[1..]).env_clear().env("PATH", PATH);
    command.envs(AGENT_ENV);
    command.env("APT_CONFIG", APT_CONFIG);
    if let Some(user) = &user {
        command.env("USER", &user[0]).env("LOGNAME", &user[0]);
        command.env("HOME", &user[5]).env("SHELL", &user[6]);
    }
    command.envs(variables.iter().filter_map(|pair| pair.split_once('=')));
    Ok((command, Aside::new(aside)))
}

/// This process is the first one in the unit. When it ends all others do.
fn run(command: &mut Command) -> i32 {
    let child = match command.spawn() {
        Ok(child) => child.id(),
        Err(error) => {
            eprintln!("{}: {error}", command.get_program().to_string_lossy());
            return 127;
        }
    };
    loop {
        match wait(WaitOptions::empty()) {
            Ok(Some((pid, status))) if pid.as_raw_nonzero().get().unsigned_abs() == child => {
                let signal = status.terminating_signal().map(|signal| 128 + signal);
                return status.exit_status().or(signal).unwrap_or(1);
            }
            // Some orphan.
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(_) => return 1,
        }
    }
}

/// Write down what is different in the clone in `dir`. Every entry is `A`, `M` or `D`, the
/// time of the last change to a file or nothing, `:`, a path, and a zero byte, because a path
/// can contain everything else.
///
/// # Errors
///
/// Says what could not be read.
pub fn compare(dir: &Path) -> Result<(), String> {
    let home = dir.parent().ok_or("wrong arguments")?;
    let real = is_real()?;
    let mut found = Vec::new();
    for (Mount { at, .. }, _) in layers(dir, home)? {
        let upper = dir.join("upper").join(encode(&at));
        let Ok(now) = fs::symlink_metadata(&upper) else {
            continue;
        };
        let was = fs::symlink_metadata(&at).told(at.display())?;
        if real && moved(&now, &was) {
            note(&mut found, b'M', Some(&now), &at);
        }
        walk(&upper, Some(&at), &at, &mut found).told(at.display())?;
    }
    fs::write(dir.join(DIFFERENCE), found).told("the answer")
}

fn note(found: &mut Vec<u8>, kind: u8, now: Option<&Metadata>, path: &Path) {
    found.push(kind);
    // The one of a directory changes with every file that comes into it.
    if let Some(now) = now.filter(|now| !now.is_dir()) {
        let time = now.ctime() * 1_000_000_000 + now.ctime_nsec();
        found.extend_from_slice(time.to_string().as_bytes());
    }
    found.push(b':');
    found.extend_from_slice(path.as_os_str().as_bytes());
    found.push(0);
}

/// Whether the mode or the owner is another.
pub(super) fn moved(now: &Metadata, was: &Metadata) -> bool {
    (now.mode(), now.uid(), now.gid()) != (was.mode(), was.uid(), was.gid())
}

/// Go through what a clone has in one directory. `lower` is the same one of the host, if
/// there is one, and `path` is what both are called.
fn walk(upper: &Path, lower: Option<&Path>, path: &Path, found: &mut Vec<u8>) -> io::Result<()> {
    let hidden = lower.is_some() && opaque(upper);
    let mut seen = BTreeSet::new();
    for entry in fs::read_dir(upper)? {
        let name = entry?.file_name();
        let (from, to) = (upper.join(&name), path.join(&name));
        let old = lower.map(|lower| lower.join(&name));
        let now = fs::symlink_metadata(&from)?;
        let was = old.as_deref().map(fs::symlink_metadata);
        let was = was.and_then(Result::ok);
        let both = old.as_deref().zip(was.as_ref());
        // This is how overlayfs says that something is gone.
        if now.file_type().is_char_device() && now.rdev() == 0 {
            if let Some((old, _)) = both {
                lost(old, &to, found)?;
            }
            seen.insert(name);
            continue;
        }
        match both {
            None => note(found, b'A', Some(&now), &to),
            Some((_, was)) if now.is_dir() && was.is_dir() => {
                if moved(&now, was) {
                    note(found, b'M', Some(&now), &to);
                }
            }
            Some((old, was)) => {
                if was.is_dir() {
                    lost_inside(old, &to, found)?;
                }
                if differs(&from, &now, old, was)? {
                    note(found, b'M', Some(&now), &to);
                }
            }
        }
        if now.is_dir() {
            let old = both.filter(|(_, was)| was.is_dir()).map(|(old, _)| old);
            walk(&from, old, &to, found)?;
        }
        seen.insert(name);
    }
    if let (true, Some(lower)) = (hidden, lower) {
        for entry in fs::read_dir(lower)? {
            let name = entry?.file_name();
            if !seen.contains(&name) {
                lost(&lower.join(&name), &path.join(&name), found)?;
            }
        }
    }
    Ok(())
}

/// Something is gone, with all that was in it.
fn lost(old: &Path, path: &Path, found: &mut Vec<u8>) -> io::Result<()> {
    note(found, b'D', None, path);
    if fs::symlink_metadata(old).is_ok_and(|was| was.is_dir()) {
        lost_inside(old, path, found)?;
    }
    Ok(())
}

fn lost_inside(old: &Path, path: &Path, found: &mut Vec<u8>) -> io::Result<()> {
    for entry in fs::read_dir(old)? {
        let name = entry?.file_name();
        lost(&old.join(&name), &path.join(&name), found)?;
    }
    Ok(())
}

/// Whether a directory hides the one of the host.
pub(super) fn opaque(dir: &Path) -> bool {
    ["trusted.overlay.opaque", "user.overlay.opaque"]
        .iter()
        .any(|name| attribute(dir, OsStr::new(name)).is_ok_and(|value| value == b"y"))
}

fn attribute(path: &Path, name: &OsStr) -> io::Result<Vec<u8>> {
    let mut value = vec![0; 64 * 1024];
    let size = lgetxattr(path, name, value.as_mut_slice())?;
    value.truncate(size);
    Ok(value)
}

/// The extended attributes, such as access lists, without those of overlayfs.
pub(super) fn attributes(path: &Path) -> io::Result<BTreeSet<(OsString, Vec<u8>)>> {
    let names = attribute_names(path)?;
    let names = names.into_iter().filter(|name| !is_own(name));
    names
        .map(|name| {
            let value = attribute(path, &name)?;
            Ok((name, value))
        })
        .collect()
}

/// The attributes that overlayfs has for itself.
pub(super) fn own_attributes(path: &Path) -> io::Result<Vec<OsString>> {
    let mut names = attribute_names(path)?;
    names.retain(|name| is_own(name));
    Ok(names)
}

fn is_own(name: &OsStr) -> bool {
    let prefixes = [&b"trusted.overlay."[..], b"user.overlay."];
    prefixes
        .iter()
        .any(|prefix| name.as_bytes().starts_with(prefix))
}

fn attribute_names(path: &Path) -> io::Result<Vec<OsString>> {
    let mut names = vec![0u8; 64 * 1024];
    let size = match llistxattr(path, names.as_mut_slice()) {
        Ok(size) => size,
        Err(rustix::io::Errno::NOTSUP) => 0,
        Err(error) => return Err(error.into()),
    };
    let names = names[..size].split(|byte| *byte == 0);
    let names = names.filter(|name| !name.is_empty());
    Ok(names
        .map(|name| OsStr::from_bytes(name).to_os_string())
        .collect())
}

/// Whether two files are different, of which one is not a directory.
fn differs(new: &Path, now: &Metadata, old: &Path, was: &Metadata) -> io::Result<bool> {
    let time = |meta: &Metadata| (meta.mtime(), meta.mtime_nsec());
    if moved(now, was)
        || time(now) != time(was)
        || now.len() != was.len()
        || now.rdev() != was.rdev()
    {
        return Ok(true);
    }
    if now.is_symlink() && fs::read_link(new)? != fs::read_link(old)? {
        return Ok(true);
    }
    Ok((now.is_file() && !same_content(new, old)?) || attributes(new)? != attributes(old)?)
}

fn same_content(new: &Path, old: &Path) -> io::Result<bool> {
    let (mut new, mut old) = (File::open(new)?, File::open(old)?);
    let (mut one, mut two) = (vec![0; 64 * 1024], Vec::new());
    loop {
        let size = new.read(&mut one)?;
        two.resize(size, 0);
        if size == 0 {
            return Ok(true);
        }
        match old.read_exact(&mut two) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            other => other?,
        }
        if one[..size] != two[..] {
            return Ok(false);
        }
    }
}

/// Remove a clone. Gives back how many bytes of the disk it had.
///
/// # Errors
///
/// Says what is still there.
pub fn remove(dir: &Path) -> Result<u64, String> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(format!("{}: {error}", dir.display())),
    };
    let freed = size(dir, &meta);
    let removed = match meta.is_dir() {
        true => fs::remove_dir_all(dir),
        false => fs::remove_file(dir),
    };
    removed.told(dir.display())?;
    Ok(freed)
}

fn size(path: &Path, meta: &Metadata) -> u64 {
    let mut bytes = meta.blocks() * 512;
    if meta.is_dir() {
        for entry in fs::read_dir(path).into_iter().flatten().flatten() {
            bytes += entry
                .metadata()
                .map_or(0, |meta| size(&entry.path(), &meta));
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_are_read_as_the_kernel_writes_them() {
        let table = b"1 0 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
            2 1 0:5 / /old rw - tmpfs none rw\n\
            3 2 0:6 / /old/in rw - tmpfs none rw\n\
            4 1 0:7 / /a\\040b ro,nosuid,noexec shared:2 master:1 - ext4 /dev/sdb ro\n\
            5 1 0:8 / /old rw,nosuid - tmpfs none rw\n\
            6 1 0:9 / /boot/efi rw - autofs systemd-1 rw\n";
        let mount = |at: &str, flags| Mount {
            at: at.into(),
            flags: MountFlags::NODEV | flags,
        };
        let strict = MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NOEXEC;
        let expected = [
            mount("/", MountFlags::empty()),
            mount("/a b", strict),
            mount("/old", MountFlags::NOSUID),
        ];
        assert_eq!(parse(table), expected);
    }

    #[test]
    fn two_mounts_never_share_a_directory() {
        assert_eq!(encode(Path::new("/")), "%2F");
        assert_eq!(encode(Path::new("/a/b")), "%2Fa%2Fb");
        assert_eq!(encode(Path::new("/a%2Fb")), "%2Fa%252Fb");
    }
}
