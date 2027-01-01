//! ST-DAT.6 — ANSI escapes and progress bars out of a stream.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_databus::normalize::*;

fn lines(input: &[u8]) -> Vec<String> {
    // Feed it byte by byte too: a sequence may be split anywhere.
    let mut whole = Normalizer::new();
    let mut at_once: Vec<_> = whole.push(input);
    at_once.extend(whole.finish());
    let mut split = Normalizer::new();
    let mut one_by_one: Vec<_> = input.iter().flat_map(|byte| split.push(&[*byte])).collect();
    one_by_one.extend(split.finish());
    assert_eq!(at_once, one_by_one);
    at_once.into_iter().map(|line| line.text()).collect()
}

#[test]
fn colours_titles_and_links_disappear() {
    assert_eq!(lines(b"\x1b[1;31mred\x1b[0m plain\n"), ["red plain"]);
    assert_eq!(lines(b"\x1b]0;title\x07text\n"), ["text"]);
    assert_eq!(
        lines(b"\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\\n"),
        ["link"]
    );
    assert_eq!(lines(b"\x1b(Bsane\x1b=\n"), ["sane"]);
    assert_eq!(lines(b"\x1b[?25l\x1b[2Khidden cursor\n"), ["hidden cursor"]);
}

#[test]
fn a_progress_bar_becomes_its_last_state() {
    assert_eq!(lines(b"10%\r50%\r100% done\nnext\n"), ["100% done", "next"]);
    assert_eq!(lines(b"windows\r\nlines\r\n"), ["windows", "lines"]);
    assert_eq!(
        lines(b"kept\r\r\n"),
        ["kept"],
        "nothing came after the return"
    );
    assert_eq!(
        lines(b"working\r"),
        ["working"],
        "the last state is what counts"
    );
}

#[test]
fn overstrike_from_man_pages_is_undone() {
    assert_eq!(lines(b"N\x08NA\x08AME\n"), ["NAME"]);
}

#[test]
fn text_without_escapes_is_untouched() {
    let text = "tabs\tand \u{fc}mlaut \u{20ac}\n\nempty line above\n";
    assert_eq!(lines(text.as_bytes()).join("\n") + "\n", text);
}

#[test]
fn it_says_whether_it_removed_something_and_whether_the_line_was_complete() {
    let mut normalizer = Normalizer::new();
    let mut found = normalizer.push(b"plain\n\x1b[1mbold\x1b[0m\ncut off");
    found.extend(normalizer.finish());
    let flags: Vec<_> = found
        .iter()
        .map(|l| (l.ansi_stripped, l.complete))
        .collect();
    assert_eq!(flags, [(false, true), (true, true), (false, false)]);
    assert_eq!(normalizer.bytes_seen(), 26);
}

#[test]
fn a_line_without_end_does_not_fill_the_memory() {
    let mut normalizer = Normalizer::new();
    let chunk = vec![b'x'; 10_000];
    let mut total = 0;
    for _ in 0..100 {
        for line in normalizer.push(&chunk) {
            assert!(line.bytes.len() <= MAX_LINE_BYTES);
            assert!(!line.complete);
            total += line.bytes.len();
        }
    }
    total += normalizer.finish().map_or(0, |line| line.bytes.len());
    assert_eq!(total, 1_000_000, "split, not dropped");
    assert_eq!(
        lines(&[b"\x1b]".as_slice(), &chunk].concat()),
        Vec::<String>::new()
    );
}

#[test]
fn bytes_that_are_not_text_are_marked() {
    let mut normalizer = Normalizer::new();
    let line = normalizer.push(b"caf\xe9\n").remove(0);
    assert_eq!(line.bytes, b"caf\xe9");
    assert_eq!(line.text(), "caf\u{fffd}");
}
