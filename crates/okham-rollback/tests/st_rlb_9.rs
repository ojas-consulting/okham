//! ST-RLB.9 — packages and Nix generations go back together with the files.
//!
//! Acceptance criteria (STORIES.md):
//! - Simulated Nix generation switch + file edit restores both prior symlink and file state
//!   atomically.
//! - Forced digest mismatch sets `ROLLBACK_ERROR` instead of claiming success.
//! - Hosts without `/nix` skip Nix steps cleanly with `nix_generation: null`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod world;

use okham_core::ids::SnapshotId;
use okham_core::ipc::to_json_string;
use okham_rollback::undo::{Conflicts, Keeper, UndoError};
use std::fs;
use std::os::unix::fs::symlink;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use world::{Trouble, World};

const PROFILES: &str = "nix/var/nix/profiles";
const STATUS: &str = "var/lib/dpkg/status";

fn package(name: &str) -> String {
    format!("Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\n")
}

/// As Nix does it: a new link under another name, and then its name.
fn switch(world: &World, profile: &str, generation: u32) {
    let dir = world.at(PROFILES);
    fs::create_dir_all(&dir).unwrap();
    let name = format!("{profile}-{generation}-link");
    let store = dir.join(&name);
    if !store.exists() {
        fs::create_dir_all(&store).unwrap();
    }
    let new = dir.join("new");
    symlink(name, &new).unwrap();
    fs::rename(new, dir.join(profile)).unwrap();
}

fn generation(world: &World) -> String {
    let link = fs::read_link(world.at(PROFILES).join("system"));
    link.map_or("none".into(), |link| link.display().to_string())
}

fn world(name: &str) -> (World, Keeper, SnapshotId) {
    let world = World::new(name);
    world.write(STATUS, &package("a"));
    switch(&world, "system", 41);
    switch(&world, "system", 42);
    let mut keeper = world.keeper();
    let id = world.snapshot(&mut keeper);
    (world, keeper, id)
}

/// The machine stops at every point where it can.
#[test]
fn the_generation_and_the_files_go_back_together() {
    let mut crashes = 0;
    for n in 1.. {
        let (world, mut keeper, id) = world("nix");
        assert_eq!(keeper.store().get(&id).unwrap().nix_generation, Some(42));
        let before = world.listing();
        switch(&world, "system", 43);
        switch(&world, "default", 1);
        world.write("etc/hosts", "two");
        world.trouble(n, Trouble::Crash);
        let undo = || keeper.undo(&id, None, Conflicts::Refuse);
        let done = catch_unwind(AssertUnwindSafe(undo));
        drop(keeper);
        world.reboot();
        if done.is_err() {
            crashes += 1;
            world.keeper().recover().unwrap();
        }
        assert_eq!(generation(&world), "system-42-link", "{n}");
        assert!(!world.at(PROFILES).join("default").exists(), "{n}");
        assert_eq!(world.listing(), before, "{n}");
        // Nothing of it stays behind.
        let mut names: Vec<_> = fs::read_dir(world.at(PROFILES)).unwrap().collect();
        assert_eq!(names.len(), 5, "{names:?}");
        names.clear();
        let own = fs::read_dir(world.at("var/lib/okham")).unwrap();
        let own = own.map(|entry| entry.unwrap().file_name());
        assert!(own
            .into_iter()
            .all(|name| name == "state" || name == "rollback"));
        let own = world.at("var/lib/okham/rollback");
        assert!(fs::read_dir(own).map_or(true, |mut own| own.next().is_none()));
        if let Ok(undone) = done {
            let undone = undone.unwrap();
            assert!(undone.complete(), "{undone:?}");
            let text = to_json_string(&undone.answer(50, &|_| Err(String::new())));
            assert!(text.contains("~/nix/var/nix/profiles/system\""), "{text}");
            break;
        }
    }
    assert!(crashes >= 3, "{crashes}");
}

#[test]
fn a_file_that_cannot_be_replaced_keeps_the_new_generation_too() {
    for n in 1..4 {
        let (world, mut keeper, id) = world("busy-nix");
        switch(&world, "system", 43);
        world.write("etc/hosts", "two");
        world.trouble(n, Trouble::Busy);
        let undone = keeper.undo(&id, None, Conflicts::Refuse).unwrap();
        if !undone.reboot_required {
            assert!(n > 2, "{n}");
            break;
        }
        assert_eq!(generation(&world), "system-43-link");
        assert_eq!(world.read("etc/hosts"), "two");
        drop(keeper);
        world.reboot();
        assert!(world.keeper().recover().unwrap()[0].is_ok());
        assert_eq!(generation(&world), "system-42-link");
        assert_eq!(world.read("etc/hosts"), "one");
    }
}

/// Files without their packages, or packages without their files, would be worse than both.
#[test]
fn packages_and_generations_that_others_changed_are_not_left_out() {
    let (world, mut keeper, id) = world("others-nix");
    switch(&world, "system", 43);
    world.write(STATUS, &(package("a") + &package("b")));
    world.write("usr/bin/b", "b");
    let after = world.snapshot(&mut keeper);
    world.write(STATUS, &(package("a") + &package("b") + &package("c")));
    let refused = keeper.undo(&id, Some(&after), Conflicts::Keep);
    let status = PathBuf::from("/").join(STATUS);
    assert_eq!(refused.unwrap_err(), UndoError::Changed(vec![status]));
    assert_eq!(world.read("usr/bin/b"), "b");
    assert_eq!(generation(&world), "system-43-link");

    world.write(STATUS, &(package("a") + &package("b")));
    let snapshot = world.snapshot(&mut keeper);
    switch(&world, "system", 44);
    let refused = keeper.undo(&id, Some(&snapshot), Conflicts::Keep);
    assert!(matches!(refused, Err(UndoError::Changed(_))), "{refused:?}");
    assert_eq!(generation(&world), "system-44-link");
    assert_eq!(world.read("usr/bin/b"), "b");
}

#[test]
fn what_others_installed_does_not_matter_if_the_step_installed_nothing() {
    let (world, mut keeper, id) = world("plain");
    world.write("etc/hosts", "two");
    let after = world.snapshot(&mut keeper);
    world.write(STATUS, &(package("a") + &package("c")));
    switch(&world, "system", 43);
    let undone = keeper.undo(&id, Some(&after), Conflicts::Refuse).unwrap();
    assert_eq!(undone.error, None);
    assert_eq!(world.read("etc/hosts"), "one");
    assert_eq!(generation(&world), "system-43-link");
}

#[test]
fn a_snapshot_with_other_packages_than_it_should_have_is_not_used() {
    let (world, mut keeper, id) = world("digest");
    let digest = keeper.store().get(&id).unwrap().dpkg_digest_sha256;
    assert_eq!(digest.map(|digest| digest.len()), Some(64));
    let file = world.0.join("snaps").join(id.as_str()).join(STATUS);
    fs::write(file, package("a") + &package("z")).unwrap();
    world.write("etc/hosts", "two");
    let refused = keeper.undo(&id, None, Conflicts::Refuse).unwrap_err();
    assert!(
        refused.to_string().starts_with("ROLLBACK_ERROR: "),
        "{refused}"
    );
    assert_eq!(world.read("etc/hosts"), "two");
    assert!(keeper.store().unfinished().unwrap().is_empty());
}

/// Nix removes old generations when it is told to.
#[test]
fn a_generation_that_is_gone_is_not_pointed_to() {
    let (world, mut keeper, id) = world("gone");
    switch(&world, "system", 43);
    world.write("etc/hosts", "two");
    fs::remove_dir(world.at(PROFILES).join("system-42-link")).unwrap();
    let refused = keeper.undo(&id, None, Conflicts::Keep).unwrap_err();
    let said = refused.to_string();
    assert!(
        said.starts_with("ROLLBACK_ERROR: ") && said.contains("system-42-link"),
        "{said}"
    );
    assert_eq!(world.read("etc/hosts"), "two");
    assert_eq!(generation(&world), "system-43-link");
    assert!(keeper.store().unfinished().unwrap().is_empty());
}

#[test]
fn packages_that_are_different_afterwards_are_an_error_and_no_success() {
    let mut errors = 0;
    for n in 1..6 {
        let (world, mut keeper, id) = world("late");
        world.write(STATUS, &(package("a") + &package("b")));
        world.write("etc/hosts", "two");
        world.write("usr/bin/b", "b");
        world.trouble(n, Trouble::Changed(STATUS));
        match keeper.undo(&id, None, Conflicts::Keep) {
            Ok(undone) if world.read(STATUS) == "in the last moment" => {
                errors += 1;
                assert!(!undone.complete());
                assert!(undone.error.is_some(), "{undone:?}");
                let left = format!("/{STATUS}: is not as it was");
                assert_eq!(undone.left, [left], "it was back, and then changed");
                let mut text = to_json_string(&undone.answer(50, &|_| Err(String::new())));
                assert!(text.contains("\"error\":\"ROLLBACK_ERROR: "), "{text}");
                text.push('\n');
                let registry = okham_databus::registry::Registry::load(None).unwrap();
                let valid = registry.validate("rollback.undo.v1", &mut text.as_bytes());
                assert!(valid.is_ok(), "{text}");
            }
            Ok(undone) => assert!(undone.complete(), "{undone:?}"),
            // Before its turn: everything was put back.
            Err(error) => {
                assert!(matches!(error, UndoError::Changed(_)), "{error}");
                assert_eq!(world.read("usr/bin/b"), "b", "{n}");
                assert_eq!(world.read("etc/hosts"), "two", "{n}");
            }
        }
    }
    assert!(errors > 0);
}

#[test]
fn without_nix_there_is_no_generation() {
    let world = World::new("no-nix");
    let before = world.listing();
    let mut keeper = world.keeper();
    let id = world.snapshot(&mut keeper);
    let snapshot = keeper.store().get(&id).unwrap();
    assert_eq!(snapshot.nix_generation, None);
    assert_eq!(snapshot.dpkg_digest_sha256, None, "there is no dpkg here");
    let text = to_json_string(&snapshot.to_json());
    assert!(text.contains("\"nix_generation\":null"), "{text}");
    world.write("etc/hosts", "two");
    let undone = keeper.undo(&id, None, Conflicts::Refuse).unwrap();
    assert!(undone.complete(), "{undone:?}");
    assert_eq!(world.listing(), before);
    assert!(!world.at("nix").exists());
}

/// It has to come to an end, but nobody may believe that all is well.
#[test]
fn packages_that_somebody_changed_after_a_crash_are_an_error() {
    for nix in [false, true] {
        let (world, mut keeper, id) = world("crash-late");
        switch(&world, "system", 43);
        world.write(STATUS, &(package("a") + &package("b")));
        world.write("etc/hosts", "two");
        world.trouble(2, Trouble::Crash);
        let undo = || keeper.undo(&id, None, Conflicts::Refuse);
        assert!(catch_unwind(AssertUnwindSafe(undo)).is_err());
        drop(keeper);
        world.reboot();
        if nix {
            switch(&world, "system", 44);
        } else {
            world.write(STATUS, &(package("a") + &package("c")));
        }
        let mut keeper = world.keeper();
        let undone = keeper.recover().unwrap().remove(0).unwrap();
        let error = undone.error.clone().unwrap();
        let what = if nix { "/system" } else { "packages" };
        assert!(error.contains(what), "{error}");
        assert!(!undone.complete());
        assert_eq!(world.read("etc/hosts"), "one");
        assert!(keeper.store().unfinished().unwrap().is_empty());
    }
}

#[test]
fn what_was_only_prepared_leaves_nothing_behind() {
    let (world, mut keeper, id) = world("prepared-nix");
    switch(&world, "system", 43);
    world.trouble(1, Trouble::Crash);
    let undo = || keeper.undo(&id, None, Conflicts::Refuse);
    assert!(catch_unwind(AssertUnwindSafe(undo)).is_err());
    let entry = keeper.store().unfinished().unwrap().remove(0);
    // As if it had not got so far.
    keeper.store().abandon(entry.seq).unwrap();
    let begun = keeper.store().begin("snapshot.restore", &id, &entry.detail);
    begun.unwrap();
    keeper.recover().unwrap();
    assert_eq!(generation(&world), "system-43-link");
    for dir in [PROFILES, "var/lib/okham/rollback"] {
        for entry in fs::read_dir(world.at(dir)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(
                !name.contains("undo") && !name.starts_with("links"),
                "{name}"
            );
        }
    }
}

#[test]
fn a_snapshot_knows_its_packages_and_its_generation() {
    let (world, mut keeper, first) = world("knows");
    // Neither of them is the generation of the system.
    switch(&world, "default", 7);
    symlink("/somewhere", world.at(PROFILES).join("current")).unwrap();
    world.write(STATUS, &package("a").replace("Version: 1", "Version: 2"));
    let second = world.snapshot(&mut keeper);
    let first = keeper.store().get(&first).unwrap();
    let second = keeper.store().get(&second).unwrap();
    assert_eq!(second.nix_generation, Some(42));
    assert_ne!(first.dpkg_digest_sha256, second.dpkg_digest_sha256);
    let undone = keeper.undo(&first.snapshot_id, None, Conflicts::Refuse);
    assert_eq!(undone.unwrap().error, None);
    let current = fs::read_link(world.at(PROFILES).join("current"));
    assert_eq!(current.unwrap(), PathBuf::from("/somewhere"));
}
