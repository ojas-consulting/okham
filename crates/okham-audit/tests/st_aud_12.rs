//! ST-AUD.12 — secrets that people really have, a log that somebody has changed, and an undo.
//!
//! - Redaction corpus passes ≥ 99% known patterns, 100% `secret`-tainted fields, 0 plaintext
//!   leaks, and `audit verify` remains `VERIFIED`.
//! - Tamper fuzzer detects 100% of single-bit edits, deletions, and line swaps.
//! - Restoring a pre-step rollback snapshot leaves post-snapshot audit records untouched.
//!
//! The undo is tested on real btrfs and ZFS in `st_rlb_17` and `live_undo` of
//! `okham-rollback`. This file has what has to be true for it here.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{numbered, Dir};
use okham_audit::event::Event;
use okham_audit::humanize::draft;
use okham_audit::keys::{FileKey, Signer};
use okham_audit::policy::Policy;
use okham_audit::redact::Redactor;
use okham_audit::segments::Segments;
use okham_audit::verify::{verify, Options, Report};
use okham_core::ids::{PlanId, StepId};
use okham_core::ipc::{json_object, Json};
use okham_core::seams::AuditEvent;
use std::path::Path;
use std::sync::Arc;

/// Lines as they are in commands, configuration files and output. The second part of each is
/// the secret; it is apart from what is before it so that no scanner takes this for a leak.
const CORPUS: &[[&str; 3]] = &[
    // Keys in PEM and the like.
    [
        "cat id_rsa\n-----BEGIN RSA PRIVATE KEY-----\n",
        "MIIEpAIBAAKCAQEAwJbq8n0Zc3Y1\nq0ZkV3s9mXb2",
        "\n-----END RSA PRIVATE KEY-----",
    ],
    [
        "-----BEGIN OPENSSH PRIVATE KEY-----\n",
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ",
        "\n-----END OPENSSH PRIVATE KEY-----",
    ],
    [
        "-----BEGIN EC PRIVATE KEY-----\n",
        "MHcCAQEEIIrYSSNQFaA2Hwf1duRSxKtLYX5CB04f",
        "\n-----END EC PRIVATE KEY-----",
    ],
    [
        "-----BEGIN PRIVATE KEY-----\n",
        "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp",
        "\n-----END PRIVATE KEY-----",
    ],
    [
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n",
        "MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0B",
        "\n-----END ENCRYPTED PRIVATE KEY-----",
    ],
    [
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n",
        "lQVYBGPxkq8BDADKz0Zs1x2mF5vH",
        "\n=aBcD\n-----END PGP PRIVATE KEY BLOCK-----",
    ],
    [
        "PrivateKey = ",
        "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
        " # wg0.conf",
    ],
    [
        "PresharedKey=",
        "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=",
        "",
    ],
    // Tokens that everybody knows by their beginning.
    [
        "aws configure set aws_access_key_id AKIA",
        "Z7QH3NVKX2WPLM5T",
        "",
    ],
    [
        "aws_secret_access_key = ",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzK3mQ8LvTd",
        "",
    ],
    [
        "AWS_SESSION_TOKEN=",
        "FwoGZXIvYXdzEBYaDHqa0AP1kVb7ZlN5ciLIAZ9",
        " aws s3 ls",
    ],
    [
        "git clone https://ghp_",
        "Xk29vQmZp4TfRw7LsNb81cYhUeJ3aGdK5oVx",
        "@github.example/a/b",
    ],
    [
        "GITHUB_TOKEN=ghs_",
        "a8Kd02LmQp5XvN7tRzW3yBcF6hJgS1eUoVi4",
        " gh pr list",
    ],
    [
        "using github_pat_",
        "11ABCDEFG0aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
        " for now",
    ],
    ["glpat-", "zY9xWv8uTs7rQp6oNm5l", " is in the pipeline"],
    [
        "curl -H 'PRIVATE-TOKEN: ",
        "f8Qz1LmVx0Rk",
        "' https://git.example/api",
    ],
    [
        "slack: xoxb-",
        "2738492837-2839482938471-Qm3kZx81LpVt09Nb",
        "",
    ],
    ["sk_live_", "4eC39HqLyjWDarjtT1zdp7dc", " paid"],
    [
        "export OPENAI_API_KEY=sk-",
        "proj-T3BlbkFJq8Lk2mVx91RzPw",
        "",
    ],
    ["key AIza", "SyD3kQ9wLmZx7VbNc5TfRgYhUjMkIoLp012", " maps"],
    [
        "npm config set //registry.npmjs.org/:_authToken=npm_",
        "Qw3Er5Ty7Ui9Op1As2Df4Gh6Jk8Lz0XcVbN",
        "",
    ],
    [
        "twine upload -u __token__ -p pypi-",
        "AgEIcHlwaS5vcmcCJDU1ZmQ0NzYyLTk3",
        " dist/*",
    ],
    [
        "SENDGRID=SG.",
        "ngeVfQFYQlKU0ufo8x5d1A.TwL2iGABf9DHoTf09kqeF8tAmbihYzrnopKc1s5cr",
        "",
    ],
    [
        "hf_",
        "QmZxLkPwRtYvBnHgFdSaJuIeOcTqXyWzAb",
        " downloads the model",
    ],
    [
        "dop_v1_",
        "b7d03a6947b217efb6f3ec3bd3504582b7d03a6947b217efb6f3ec3bd3504582",
        "",
    ],
    [
        "DISCORD=https://discord.example/api/webhooks/1234/",
        "kQ8Lm2Vx9RzPwT3BlbkFJq7Yc5Nd0SgHuXe",
        "",
    ],
    [
        "AccountKey=",
        "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq==",
        ";EndpointSuffix=core.example",
    ],
    // Signed tokens and headers.
    [
        "Cookie: jwt=eyJhbGciOiJIUzI1NiJ9.",
        "eyJzdWIiOiJwcmFzYWQifQ.c2lnbmF0dXJlLWhlcmU",
        "; path=/",
    ],
    ["Authorization: Bearer ", "mF_9.B5f-4.1JqM", ""],
    [
        "curl -H \"Authorization: Basic ",
        "YWxpY2U6d29uZGVybGFuZA==",
        "\" https://x.example",
    ],
    [
        "curl -H 'Authorization: Token ",
        "9944b09199c62bcf9418ad84",
        "' https://x.example",
    ],
    ["Set-Cookie: session=", "s%3AqL2m9", "; HttpOnly"],
    ["X-Api-Key: ", "abc-123-def", ""],
    [
        "wget --header='X-Vault-Token: ",
        "hvs.CAESIJ3kq",
        "' https://vault.example",
    ],
    // Passwords in commands.
    ["mysql -u root -p", "Tr0ub4dor", " shop"],
    ["mysqldump --password=", "correcthorse", " shop"],
    ["PGPASSWORD=", "staple9", " psql -h db shop"],
    ["sshpass -p ", "letmein77", " ssh root@db"],
    ["curl -u alice:", "wonderland", " https://x.example"],
    ["curl --user alice:", "wonderland", " https://x.example"],
    ["echo 'alice:", "w0nderland!", "' | chpasswd"],
    [
        "useradd -p '",
        "$6$rounds=5000$saltsalt$Qm3kZx81LpVt09Nb",
        "' alice",
    ],
    [
        "openssl enc -aes-256-cbc -pass pass:",
        "rabbit-hole",
        " -in a -out b",
    ],
    ["openssl rsa -passin pass:", "rabbit-hole", " -in k.pem"],
    ["htpasswd -b /etc/nginx/users alice ", "teaparty", ""],
    ["docker login -u alice -p ", "teaparty", " registry.example"],
    ["redis-cli -a ", "cheshire", " ping"],
    ["restic --password-command 'echo ", "cheshire", "' backup"],
    ["smbclient //nas/x -U alice%", "cheshire", ""],
    ["psql postgres://shop:", "cheshire", "@db.example/shop"],
    ["DATABASE_URL=mysql://shop:", "cheshire", "@db.example/shop"],
    ["AMQP=amqps://u:", "cheshire", "@mq.example:5671/v"],
    [
        "git remote add x https://alice:",
        "cheshire",
        "@git.example/x.git",
    ],
    ["ldapsearch -D cn=admin -w ", "cheshire", " -b dc=example"],
    ["vault login ", "hvs.CAESIJ3kqLm81VxQz7RtPwYb", ""],
    [
        "ansible-playbook -e ansible_become_pass=",
        "cheshire",
        " x.yml",
    ],
    // Files and output.
    ["machine x.example login alice password ", "cheshire", ""],
    [
        "root:",
        "$y$j9T$F5Jx5fExrKuPp53xLKQ..1$X3DX6M94c7o.9agCG9G317fhZg9SqC.5i5rd.RhAtQ7",
        ":20000:0:99999:7:::",
    ],
    ["db_password: \"", "cheshire", "\""],
    ["  password: ", "cheshire", "\n  port: 5432"],
    ["{\"client_secret\": \"", "cheshire", "\"}"],
    ["requirepass ", "cheshire", ""],
    ["spring.datasource.password=", "cheshire", ""],
    ["The password is ", "ch3shire", ""],
    ["wpa_passphrase=", "cheshire-cat", ""],
    ["psk=\"", "cheshire-cat", "\""],
    ["SECRET_KEY = '", "django-insecure-k3$x9!", "'"],
    [
        "otpauth://totp/x:alice?secret=",
        "JBSWY3DPEHPK3PXP",
        "&issuer=x",
    ],
    ["https://x.example/reset?token=", "q8lm2vx9", "&u=alice"],
    [
        "https://b.example/f?X-Amz-Signature=",
        "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
        "",
    ],
    [
        "kubeadm join 10.0.0.1:6443 --token ",
        "abcdef.0123456789abcdef",
        "",
    ],
];

/// What looks a little like a secret and is none. It has to stay, or nobody can read the log.
const HARMLESS: &[&str] = &[
    "apt-get install -y password-store libsecret-1-0 python3-keyring",
    "mkdir -p /srv/shop && cp -p /etc/nginx/nginx.conf /srv/shop/",
    "ssh -p 2222 root@db uptime",
    "systemctl restart sshd.service; ls -a /etc/ssh",
    "git checkout 9fceb02d0ae598e95dc970b74767f19372d61af8",
    "sha256sum -c 9b32b636504c54e14bbc11cc601bb17fef8938bc7afe6025801ade0da704c57f",
    "docker run -p 8080:80 -u 1000:1000 nginx",
    "passwd --status root",
    "curl -u alice https://x.example/token/help",
    "grep -w error /var/log/syslog",
    "tar -a -cf /srv/backup.tar.xz /srv/shop",
    "The service nginx.service has been running for 3 days as user www-data.",
    "rsync -a --delete /srv/a/ /srv/b/",
];

fn plan_step(command: &str) -> Event {
    let detail = json_object([
        ("command", command.into()),
        ("cwd", "/srv".into()),
        ("owner", "uid:1000".into()),
        ("why", format!("It said: {command}").into()),
        (
            "argv",
            Json::Array(vec!["sh".into(), "-c".into(), command.into()]),
        ),
    ]);
    let mut event = AuditEvent::on_host("step.started", detail);
    event.plan_id = Some(PlanId::generate());
    event.step_id = StepId::parse_canonical("s-01").ok();
    Event::from_json(&event.to_json()).unwrap()
}

fn open(dir: &Path) -> Segments {
    let key: Arc<dyn Signer> = Arc::new(FileKey::open_or_create(&dir.join("keys")).unwrap());
    Segments::open(dir, key).unwrap()
}

/// Everything that is in the log, with its escapes undone.
fn text_of(dir: &Path) -> String {
    let text = std::fs::read_to_string(dir.join("audit.seg.1.jsonl")).unwrap();
    text.replace("\\\"", "\"")
        .replace("\\n", "\n")
        .replace("\\\\", "\\")
}

#[test]
fn no_secret_of_the_corpus_gets_to_the_disk() {
    assert!(CORPUS.len() >= 50);
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let mut leaked = Vec::new();
    for [before, secret, after] in CORPUS {
        let dir = Dir::new("aud12-corpus");
        let made = draft(
            redactor.event(plan_step(&format!("{before}{secret}{after}"))),
            "planbusd",
        );
        open(&dir.0).append(vec![made]).unwrap();
        let text = text_of(&dir.0);
        // Also no large part of it.
        let parts = secret.split('\n').flat_map(|line| {
            let half = line.len().div_ceil(2).max(6).min(line.len());
            [line.get(..half), line.get(line.len() - half..)]
        });
        if parts.flatten().any(|part| text.contains(part)) {
            leaked.push(format!("{before}{secret}{after}"));
        }
        assert!(verify(&dir.0, &Options::default())
            .unwrap()
            .problem
            .is_none());
    }
    assert!(
        leaked.is_empty(),
        "{} of {}:\n{}",
        leaked.len(),
        CORPUS.len(),
        leaked.join("\n")
    );
}

#[test]
fn what_is_marked_as_secret_goes_whatever_it_is() {
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let dir = Dir::new("aud12-labels");
    let mut log = open(&dir.0);
    let plain = HARMLESS.iter().map(ToString::to_string);
    let all = CORPUS.iter().map(|parts| parts.concat()).chain(plain);
    let all: Vec<String> = all.collect();
    for label in ["secret", "pii"] {
        for text in &all {
            let detail = json_object([
                ("labels", Json::Array(vec![label.into()])),
                ("text", text.as_str().into()),
                ("deep", json_object([("x", text.as_str().into())])),
            ]);
            let event = AuditEvent::on_host("test.happened", detail);
            let event = Event::from_json(&event.to_json()).unwrap();
            log.append(vec![draft(redactor.event(event), "test")])
                .unwrap();
        }
    }
    let text = text_of(&dir.0);
    for one in &all {
        assert!(!text.contains(one.as_str()), "{one}");
    }
    assert!(verify(&dir.0, &Options::default())
        .unwrap()
        .problem
        .is_none());
}

#[test]
fn ordinary_work_stays_readable() {
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    for text in HARMLESS {
        let made = draft(redactor.event(plan_step(text)), "planbusd");
        assert_eq!(made.redactions_applied, [], "{text}");
        assert!(made.summary_prose.contains(text), "{}", made.summary_prose);
    }
}

/// Numbers that are always the same ones.
struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}

/// The same bytes as a new file, because the old one can be one that only grows.
fn replace(dir: &Path, bytes: &[u8]) {
    let (new, path) = (dir.join("new"), dir.join("audit.seg.1.jsonl"));
    std::fs::write(&new, bytes).unwrap();
    std::fs::rename(&new, &path).unwrap();
}

#[test]
fn every_change_of_a_bit_a_line_or_the_order_is_found() {
    let dir = Dir::new("aud12-fuzz");
    let mut log = open(&dir.0);
    log.append((0..12).map(numbered).collect()).unwrap();
    let anchor = log.anchor().unwrap();
    drop(log);
    let path = dir.0.join("audit.seg.1.jsonl");
    let _ = std::process::Command::new("chattr")
        .arg("-a")
        .arg(&path)
        .output();
    let good = std::fs::read(&path).unwrap();
    let options = Options {
        anchors: vec![anchor],
        ..Options::default()
    };
    let check = |bytes: &[u8]| -> Report {
        replace(&dir.0, bytes);
        verify(&dir.0, &options).unwrap()
    };
    assert!(check(&good).problem.is_none());
    let mut dice = Dice(0x9e37_79b9_7f4a_7c15);
    // One bit, anywhere, line breaks included.
    for _ in 0..300 {
        let (at, bit) = (dice.below(good.len()), dice.below(8));
        let mut bytes = good.clone();
        bytes[at] ^= 1 << bit;
        let problem = check(&bytes).problem;
        let problem = problem.unwrap_or_else(|| panic!("bit {bit} of byte {at}"));
        // The record that it is in, or the one before it if the line break is gone.
        let line = good[..at].iter().filter(|byte| **byte == b'\n').count() as u64 + 1;
        assert!(
            (line..=line + 1).contains(&problem.seq),
            "{at}: {problem:?}"
        );
    }
    let lines: Vec<&[u8]> = good.split_inclusive(|byte| *byte == b'\n').collect();
    for index in 0..lines.len() {
        let mut fewer = lines.clone();
        fewer.remove(index);
        assert!(check(&fewer.concat()).problem.is_some(), "without {index}");
        let mut twice = lines.clone();
        twice.insert(index, lines[index]);
        assert!(check(&twice.concat()).problem.is_some(), "{index} twice");
        for other in index + 1..lines.len() {
            let mut swapped = lines.clone();
            swapped.swap(index, other);
            assert!(
                check(&swapped.concat()).problem.is_some(),
                "{index} and {other}"
            );
        }
    }
}

#[test]
fn the_log_is_not_in_what_an_undo_takes_back() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap();
    // The daemon writes where the volumes of its own are, and the undo refuses to cover it.
    let unit = read("systemd/audit-ingestd.service");
    assert!(unit.contains("\nLogsDirectory=okham/audit\n"), "{unit}");
    assert!(read("share/rollback/setup-volumes").contains("/var/log/okham/audit"));
    assert!(read("crates/okham-rollback/src/scope.rs").contains("/var/log/okham/audit"));
}
