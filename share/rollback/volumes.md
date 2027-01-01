# What undo needs on the disk

`rollbackd` keeps older states of `/etc`, `/usr`, `/opt`, `/srv`, `/var/lib` and `/home/agent`
as snapshots of btrfs or ZFS. `/` and whatever of these is a volume of its own have to be on
the same btrfs, or in the same ZFS pool.

Two directories must not be in these snapshots, because an undo would take them back as well:

| Directory | What it has |
|---|---|
| `/var/log/okham/audit` | what happened, also what was undone later |
| `/var/lib/okham/rollback` | the list of states, and how far an undo came |

So each of them needs a volume of its own. Until then `rollbackd` does not start, and
`journalctl -u rollbackd` names what is missing.

## With the script

    /usr/share/okham/rollback/setup-volumes            # only says what it would do
    /usr/share/okham/rollback/setup-volumes --apply    # does it, and starts rollbackd

What is in the directories is moved to the new volumes. The audit log is not written meanwhile,
so every change is refused for that moment. On btrfs there are two more lines in
`/etc/fstab` afterwards. ZFS keeps the places itself.

## By hand, on btrfs

This is for empty directories. If the audit log is there already, take the script: the files of
the log only grow, and `audit-ingestd` has to stop while they move.

`/dev/sda2` is the disk that `findmnt -no SOURCE /` names, without what is in brackets.

    mount -o subvolid=5 /dev/sda2 /mnt
    btrfs subvolume create /mnt/okham-audit
    btrfs subvolume create /mnt/okham-rollback
    umount /mnt
    mkdir -p /var/log/okham/audit /var/lib/okham/rollback

Then these lines in `/etc/fstab`, with the UUID that `findmnt -no UUID /` says:

    UUID=... /var/log/okham/audit btrfs subvol=/okham-audit 0 0
    UUID=... /var/lib/okham/rollback btrfs subvol=/okham-rollback 0 0

And at last:

    systemctl daemon-reload
    mount -a
    systemctl restart rollbackd

## By hand, on ZFS

`rpool` is the pool that `findmnt -no SOURCE /` names, up to the first `/`.

    zfs create -o mountpoint=/var/log/okham/audit -o refreservation=64M rpool/okham-audit
    zfs create -o mountpoint=/var/lib/okham/rollback rpool/okham-rollback
    systemctl restart rollbackd

The 64 MiB stay free for the audit log when the disk is full. A dataset from before gets them
with `zfs set refreservation=64M rpool/okham-audit`.

## When the disk is full

Nothing is changed any more until root has made room, for example with `apt-get clean` or `rm`.
Then it goes on by itself. On ext4 such a clean-up can also be a plan. On btrfs and ZFS it cannot:
both write to a new place even when a file is changed, so no room can be kept for the plans.

`apt-get remove` keeps all states. `apt-get purge` removes them, all copies, and the volume of
`/var/lib/okham/rollback` if it has the name above. The audit log stays, with its volume.
