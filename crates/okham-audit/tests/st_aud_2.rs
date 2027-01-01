//! ST-AUD.2 — secrets are taken out before anything is rendered, signed or stored.
//!
//! - Redacts `secret`/`pii`-tagged values 100% of the time with zero plaintext leaks.
//! - Produces deterministic salted SHA-256 commitments verifying redacted span integrity
//!   without revealing plaintext.
//! - Supports policy loading from `/etc/okham/audit/redaction.json` and dry-run testing.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_audit::canonical::canonical;
use okham_audit::pattern::Pattern;
use okham_audit::policy::Policy;
use okham_audit::redact::Redactor;
use okham_core::ipc::{json_object, parse_json, Json};
use std::os::unix::fs::PermissionsExt;

const SALT: &[u8] = b"a salt that only the audit daemon has";

fn redactor() -> Redactor {
    Redactor::new(&Policy::default(), SALT).unwrap()
}

/// What is left of `json`, and the rules that found something.
fn redact(json: &str) -> (String, Vec<String>) {
    let (json, found) = redactor().redact("detail", &parse_json(json).unwrap());
    let rules = found
        .into_iter()
        .map(|one| format!("{} {}", one.path, one.rule_id));
    (canonical(&json), rules.collect())
}

#[test]
fn what_is_labelled_secret_goes_whatever_it_looks_like() {
    for (label, event) in [
        (
            "secret",
            r#"{"labels":["secret"],"note":"the cat","n":42,"list":["is",{"x":"called"}],"yes":true}"#,
        ),
        (
            "pii",
            r#"{"taint_labels":["pii"],"note":"the cat","n":42,"list":["is",{"x":"called"}],"yes":true}"#,
        ),
        (
            "secret",
            r#"{"taint":{"level":"external","labels":["secret"]},"note":"the cat","n":42,"list":["is",{"x":"called"}],"yes":true}"#,
        ),
        (
            "restricted_secret",
            r#"{"taint":"restricted_secret","note":"the cat","n":42,"list":["is",{"x":"called"}],"yes":true}"#,
        ),
    ] {
        let (left, found) = redact(event);
        for gone in ["cat", "42", "called", "true", "\"is\""] {
            assert!(!left.contains(gone), "{gone}: {left}");
        }
        assert!(left.contains(label), "{left}");
        assert!(left.contains("[REDACTED:taint_label]"), "{left}");
        assert!(
            found.contains(&"detail.list[1].x taint_label".to_string()),
            "{found:?}"
        );
    }
    // The label counts for all that is in the object, and for nothing next to it.
    let (left, _) = redact(r#"{"a":{"labels":["secret"],"deep":{"er":["cat"]}},"b":"dog"}"#);
    assert!(!left.contains("cat") && left.contains("dog"), "{left}");
    // What leads to the event stays: it says nothing about what is secret.
    let (left, _) = redact(concat!(
        r#"{"taint":"restricted_secret","grant_id":"gr-01MAWQAYBJWNB581EFDZHH4Y8C","owner":"uid:1000","#,
        r#""action_digest":"sha256:9b32b636504c54e14bbc11cc601bb17fef8938bc7afe6025801ade0da704c57f","#,
        r#""cmd":"gr-is not an id"}"#
    ));
    for stays in ["gr-01MAWQAYBJWNB581EFDZHH4Y8C", "uid:1000", "sha256:9b32"] {
        assert!(left.contains(stays), "{left}");
    }
    assert!(!left.contains("is not an id"), "{left}");
    let (left, _) = redact(
        r#"{"taint":{"level":"restricted_secret"},"owner":"task:t-01ARZ3NDEKTSV4RRFFQ69G5FAV","cmd":"cat"}"#,
    );
    assert!(
        left.contains("task:t-01ARZ") && !left.contains("cat"),
        "{left}"
    );
    // Which file got the label is what a person looks for.
    let (left, _) =
        redact(r#"{"path":"/srv/vault/one","source":"vault","level":"restricted_secret"}"#);
    assert!(left.contains("/srv/vault/one"), "{left}");
    // Other labels are no secrets.
    let (left, found) = redact(r#"{"labels":["untrusted_text"],"note":"the cat"}"#);
    assert!(left.contains("the cat") && found.is_empty(), "{left}");
}

#[test]
fn a_field_with_the_name_of_a_secret_goes() {
    let (left, found) = redact(
        r#"{"password":"cat","a":{"Token":7,"list":[{"api_key":"dog"}]},
            "request":{"headers":{"Authorization":"Basic bird"}},"env":{"DB_PASSPHRASE":"fish","PATH":"/bin"},
            "tokens":318,"key_id":"audit-key-1"}"#,
    );
    for gone in ["cat", "7,", "dog", "bird", "fish"] {
        assert!(!left.contains(gone), "{gone}: {left}");
    }
    for stays in ["/bin", "318", "audit-key-1"] {
        assert!(left.contains(stays), "{stays}: {left}");
    }
    assert!(
        found.contains(&"detail.password key:*.password".to_string()),
        "{found:?}"
    );
    assert!(
        found.contains(&"detail.env.DB_PASSPHRASE secret_name".to_string()),
        "{found:?}"
    );
    assert!(
        found.contains(&"detail.a.list[0].api_key key:*.api_key".to_string()),
        "{found:?}"
    );
}

#[test]
fn a_secret_inside_of_a_text_goes_and_the_text_stays() {
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9P";
    let pem =
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADANBg==\nabc-def\n-----END RSA PRIVATE KEY-----";
    let random = "q7Zr2VbX9kLmP4sTn8WcY1dHf6JgA3eU";
    for (text, secret, rule) in [
        (format!("before {jwt} after"), &jwt[10..], "jwt"),
        (format!("before {pem} after"), "MIIEvQIBADANBg", "pem_key"),
        (
            "before AKIAIOSFODNN7EXAMPLE after".to_string(),
            "IOSFODNN7",
            "cloud_key",
        ),
        (format!("before {random} after"), random, "entropy"),
        (
            "before curl -H 'X-Auth-Token: hunter2' after".to_string(),
            "hunter2",
            "secret_word",
        ),
        (
            "before https://me:hunter2@example.org/x after".to_string(),
            "hunter2",
            "secret_word",
        ),
        (
            "before --password hunter2 after".to_string(),
            "hunter2",
            "secret_word",
        ),
    ] {
        let event = json_object([("why", text.as_str().into())]);
        let (left, found) = redactor().redact("detail", &event);
        let left = left.get("why").unwrap().as_str().unwrap().to_string();
        assert!(!left.contains(secret), "{left}");
        assert!(
            left.starts_with("before ") && left.ends_with(" after"),
            "{left}"
        );
        assert!(
            left.contains(&format!("[REDACTED:{rule}]")),
            "{rule}: {left}"
        );
        assert_eq!(found.len(), 1, "{found:?}");
        // The same text as the name of a field.
        let event = json_object([(text.as_str(), 1.into())]);
        let (left, _) = redactor().redact("detail", &event);
        assert!(!canonical(&left).contains(secret), "{}", canonical(&left));
    }
    // The end of the key is missing, because the text was cut.
    let (left, _) = redact(r#"{"why":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg=="}"#);
    assert!(!left.contains("MIIE"), "{left}");
    // A command as a list of its words.
    let (left, _) = redact(r#"{"argv":["app","--password","hun ter2","x"]}"#);
    assert_eq!(
        left,
        r#"{"argv":["app","--password","[REDACTED:secret_word]","x"]}"#
    );
}

#[test]
fn what_daemons_write_every_day_stays_as_it_is() {
    for event in [
        r#"{"command":"sh -c command -v ls; ls /etc/apt | wc -l","reads":["/etc/apt"],"objstore":false}"#,
        r#"{"path":"/var/tmp/live-taint-01MASGKYN2KCHMZJ5HKE0X9414","source":"web","url":"https://example.invalid/"}"#,
        r#"{"action_digest":"sha256:9b32b636504c54e14bbc11cc601bb17fef8938bc7afe6025801ade0da704c57f"}"#,
        r#"{"lease_id":"kvl-01MAX6RD6C2SXVBCD26C66MCFX","tokens":318,"backend":"llama.cpp"}"#,
        r#"{"cwd":"/home/user/okham-cmp-shims","plan":"p-installed-558b951979354365b10b5deb092a8b3d"}"#,
        r#"{"cmd":"apt-get install -y python3-cryptography libssl3t64 nginx-common=1.26.3-3+deb13u1"}"#,
        r#"{"cmd":"make -C /usr/src/linux-headers-6.12.0-9-amd64/include/generated/uapi/linux M=$PWD"}"#,
        r#"{"why":"The command exited with 0, but 1 of 1 checks did not pass.","password":null}"#,
    ] {
        let (left, found) = redact(event);
        assert_eq!(left, canonical(&parse_json(event).unwrap()));
        assert_eq!(found, Vec::<String>::new());
    }
}

#[test]
fn a_commitment_shows_that_a_text_was_there_only_to_who_has_text_and_salt() {
    let event = parse_json(r#"{"password":"hunter2","why":"--token hunter2"}"#).unwrap();
    let (first, one) = redactor().redact("detail", &event);
    let (second, two) = redactor().redact("detail", &event);
    assert_eq!((canonical(&first), &one), (canonical(&second), &two));
    assert_eq!(one.len(), 2);
    for found in &one {
        assert_eq!(found.commitment_sha256, redactor().commitment("hunter2"));
        assert_ne!(found.commitment_sha256, redactor().commitment("hunter3"));
        assert!(!format!("{found:?}").contains("hunter2"));
    }
    // Without the salt nobody can try all short passwords.
    let other = Redactor::new(&Policy::default(), b"another salt").unwrap();
    assert_ne!(
        other.commitment("hunter2"),
        redactor().commitment("hunter2")
    );
    assert!(!format!("{:?}", redactor()).contains("only the audit daemon"));
}

#[test]
fn what_was_taken_out_already_is_not_taken_out_again() {
    let event = r#"{"password":"cat","url":"https://me:hunter2@x.org/","why":"token=hunter2 AKIAIOSFODNN7EXAMPLE"}"#;
    let (once, _) = redact(event);
    let (twice, found) = redact(&once);
    assert_eq!(once, twice);
    assert_eq!(found, Vec::<String>::new());
}

#[test]
fn a_pattern_finds_what_it_says_and_never_takes_long() {
    let find = |pattern: &str, text: &str| {
        let found = Pattern::parse(pattern).unwrap().find(text);
        found.map(|range| text[range].to_string())
    };
    for (pattern, text, found) in [
        ("b+", "abbbc", Some("bbb")),
        ("a|ab|abc", "xabcd", Some("abc")),
        ("[^a-c]x?", "abcdx", Some("dx")),
        (r"\bsk-\w{3,5}", "task-abcd sk-abcdefg", Some("sk-abcde")),
        (r"\d{2}\.\d", "1.2 12.3", Some("12.3")),
        ("(?i)bearer", "a BeArEr b", Some("BeArEr")),
        ("^a(b|c)*$", "abcb", Some("abcb")),
        ("^b", "ab", None),
        ("a.c", "aäc", Some("aäc")),
        ("ä+", "xääy", Some("ää")),
        ("a{2}", "a", None),
        ("[]x]", "]", Some("]")),
    ] {
        assert_eq!(find(pattern, text).as_deref(), found, "{pattern} in {text}");
    }
    // This takes other engines longer than the age of the universe.
    let started = std::time::Instant::now();
    assert_eq!(find("(a*)*b", &"a".repeat(20_000)), None);
    assert_eq!(find("(x+x+)+y", &"x".repeat(20_000)), None);
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    for wrong in [
        "(",
        ")",
        "a{",
        "a{3,2}",
        "[a",
        "*",
        "a**",
        r"\",
        r"\q",
        "a{1000}{1000}",
        "[b-a]",
        "",
    ] {
        assert!(Pattern::parse(wrong).is_err(), "{wrong}");
    }
}

#[test]
fn the_policy_comes_from_a_file_and_a_wrong_one_is_refused() {
    let dir = std::env::temp_dir().join(format!("aud2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("redaction.json");
    assert_eq!(Policy::load(&path).unwrap(), Policy::default());

    let mut policy = Policy::default();
    policy.regex_rules[0].id = "badge".to_string();
    policy.regex_rules[0].pattern = r"\bEMP-\d{4}\b".to_string();
    std::fs::write(&path, canonical(&policy.to_json())).unwrap();
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o644)).unwrap();
    let read = Policy::load(&path).unwrap();
    assert_eq!(read, policy);
    let event = parse_json(r#"{"why":"EMP-1234 was here"}"#).unwrap();
    let (left, _) = Redactor::new(&read, SALT).unwrap().redact("detail", &event);
    assert_eq!(canonical(&left), r#"{"why":"[REDACTED:badge] was here"}"#);

    // Whoever could change it could switch it off.
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o666)).unwrap();
    assert!(Policy::load(&path).unwrap_err().contains("others"));
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o644)).unwrap();
    std::fs::write(&path, "{").unwrap();
    assert!(Policy::load(&path).unwrap_err().contains("redaction.json"));
    policy.regex_rules[0].pattern = "(".to_string();
    std::fs::write(&path, canonical(&policy.to_json())).unwrap();
    assert!(Policy::load(&path).unwrap_err().contains("regex_rules[0]"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_dry_run_says_what_would_go_and_does_not_say_what_it_is() {
    let event = parse_json(r#"{"password":"hunter2","why":"the cat"}"#).unwrap();
    let report = canonical(&redactor().dry_run(&event));
    assert!(
        report.contains("\"redacted\":{") && report.contains("the cat"),
        "{report}"
    );
    assert!(
        report.contains("\"path\":\"password\",\"rule_id\":\"key:*.password\""),
        "{report}"
    );
    assert!(!report.contains("hunter2"), "{report}");
    let clean = redactor().dry_run(&Json::from("the cat"));
    assert_eq!(
        canonical(&clean),
        r#"{"redacted":"the cat","redactions_applied":[]}"#
    );
}
