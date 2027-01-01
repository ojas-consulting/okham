//! Places that look different to this daemon than to everybody else.
//!
//! systemd can give a service folders of its own: an empty `/tmp`, a `/dev` with next to
//! nothing in it, a closed folder instead of `/usr/lib/modules`. What is read there is not
//! wrong for the daemon, but it is for whoever asks. So its mounts are compared with those
//! of PID 1, and `files` shows nothing of a place that differs and names it.

use std::path::{Path, PathBuf};

/// Mounts of this process.
pub(crate) const OWN: &str = "/proc/self/mountinfo";
/// Mounts of the system.
pub(crate) const SYSTEM: &str = "/proc/1/mountinfo";

/// One line of `mountinfo`, see `proc(5)`.
struct Mount {
    device: String,
    /// What of that device is mounted.
    root: PathBuf,
    at: PathBuf,
}

/// `mountinfo` writes a space as `\\040`.
fn unescape(text: &str) -> PathBuf {
    let plain = [
        ("\\040", " "),
        ("\\011", "\t"),
        ("\\012", "\n"),
        ("\\134", "\\"),
    ];
    let text = plain
        .iter()
        .fold(text.to_string(), |text, (from, to)| text.replace(from, to));
    PathBuf::from(text)
}

fn parse(table: &str) -> Vec<Mount> {
    let mount = |line: &str| {
        let mut fields = line.split(' ').skip(2);
        let device = fields.next()?.to_string();
        let (root, at) = (unescape(fields.next()?), unescape(fields.next()?));
        Some(Mount { device, root, at })
    };
    table.lines().filter_map(mount).collect()
}

/// Which device is at `path`, and which path that is there.
fn origin<'a>(mounts: &'a [Mount], path: &Path) -> Option<(&'a str, PathBuf)> {
    let above = mounts.iter().filter(|mount| path.starts_with(&mount.at));
    // Of several at the same place the last one is on top, and `max_by_key` takes that.
    let mount = above.max_by_key(|mount| mount.at.components().count())?;
    let rest = path.strip_prefix(&mount.at).ok()?;
    let place = mount.root.join(rest).components().collect();
    Some((&mount.device, place))
}

/// The topmost places where `own` shows something else than `system`.
fn differing(own: &str, system: &str) -> Vec<PathBuf> {
    let (own, system) = (parse(own), parse(system));
    let mut places: Vec<&PathBuf> = own.iter().chain(&system).map(|mount| &mount.at).collect();
    places.sort();
    let mut found: Vec<PathBuf> = Vec::new();
    for place in places {
        let known = found.iter().any(|above| place.starts_with(above));
        if !known && origin(&own, place) != origin(&system, place) {
            found.push(place.clone());
        }
    }
    found
}

/// Compare two files such as [`OWN`] and [`SYSTEM`].
pub(crate) fn hidden(own: &Path, system: &Path) -> Vec<PathBuf> {
    let read = |path: &Path| std::fs::read_to_string(path).unwrap_or_default();
    let (own, system) = (read(own), read(system));
    if !system.is_empty() {
        return differing(&own, &system);
    }
    // PID 1 shows nothing. Then what systemd is known to put there has to do.
    let of_systemd = |mount: &Mount| {
        let root = mount.root.to_string_lossy();
        root.contains("/systemd-private-") || root.contains("/systemd/inaccessible/")
    };
    let mounts = parse(&own).into_iter();
    mounts.filter(of_systemd).map(|mount| mount.at).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // panicking on bad input is the point of a test
mod tests {
    use super::*;

    const SYSTEM: &str = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:5 / /dev rw - devtmpfs udev rw
24 22 0:22 / /run rw - tmpfs tmpfs rw
25 22 8:2 / /home rw - ext4 /dev/sda2 rw
26 22 0:40 /@srv /srv rw - btrfs /dev/sdb rw
";

    fn with(lines: &str) -> Vec<String> {
        let found = differing(&format!("{SYSTEM}{lines}"), SYSTEM);
        found
            .iter()
            .map(|path| path.to_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn the_same_mounts_hide_nothing() {
        assert!(with("").is_empty());
        // `ProtectSystem=strict` and `ReadWritePaths=` mount what is there once more.
        let again = "30 22 8:1 / / ro - ext4 /dev/sda1 rw
31 30 8:1 /var/lib/okham /var/lib/okham rw - ext4 /dev/sda1 rw
32 30 8:2 / /home ro - ext4 /dev/sda2 rw
33 30 0:40 /@srv/data /srv/data ro - btrfs /dev/sdb rw
";
        assert!(with(again).is_empty());
    }

    #[test]
    fn what_systemd_puts_over_a_place_is_found() {
        let own = "30 22 8:1 /tmp/systemd-private-1-objstored/tmp /tmp rw - ext4 /dev/sda1 rw
31 22 0:50 / /dev ro - tmpfs tmpfs rw
32 31 0:51 / /dev/pts rw - devpts devpts rw
33 22 0:22 /systemd/inaccessible/dir /usr/lib/modules ro - tmpfs tmpfs rw
34 22 8:1 /etc /srv/with\\040space ro - ext4 /dev/sda1 rw
";
        let places = ["/dev", "/srv/with space", "/tmp", "/usr/lib/modules"];
        assert_eq!(with(own), places, "/dev/pts is inside /dev");
    }

    #[test]
    fn a_disk_that_only_the_others_see_is_found() {
        let system = format!("{SYSTEM}40 22 8:3 / /mnt/new rw - ext4 /dev/sda3 rw\n");
        assert_eq!(differing(SYSTEM, &system), [PathBuf::from("/mnt/new")]);
    }
}
