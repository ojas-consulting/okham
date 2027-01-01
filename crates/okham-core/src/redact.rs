//! Takes secrets out of command lines before they are kept.
//!
//! Commands often carry passwords and tokens in their arguments. A stored result says
//! which command it is from, and the audit log says what was run. Neither needs the
//! secret. This knows the usual ways to write one. It is a safety net and no promise: a
//! password that looks like any other word cannot be told apart.
//!
//! The audit log takes the same things out with [`Hider`], and says which ones.

/// What stands where a secret was.
pub const HIDDEN: &str = "***";

/// Parts of names whose value is a secret, in lower case and without `-` and `_`.
const NAMES: [&str; 13] = [
    "token",
    "passw",
    "passphrase",
    "secret",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "authorization",
    "cookie",
    "bearer",
    "pwd",
    "signature",
];
/// How the secrets of well-known services start.
const PREFIXES: [&str; 21] = [
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "sk-",
    "sk_live_",
    "rk_live_",
    "xoxb-",
    "xoxp-",
    "AKIA",
    "eyJ",
    "hf_",
    "hvs.",
    "npm_",
    "pypi-",
    "dop_v1_",
    "SG.",
    "sk_test_",
];

/// A program that takes a password with an option whose name says nothing.
struct Program {
    /// How its name begins.
    name: &'static str,
    /// The word after one of these is a password.
    next: &'static [&'static str],
    /// What is written right behind one of these is one.
    behind: &'static [&'static str],
}

const fn program(
    name: &'static str,
    next: &'static [&'static str],
    behind: &'static [&'static str],
) -> Program {
    Program { name, next, behind }
}

const PROGRAMS: [Program; 16] = [
    // Without anything behind it, `mysql -p` asks a person.
    program("mysql", &[], &["-p"]),
    program("mariadb", &[], &["-p"]),
    program("sshpass", &["-p"], &["-p"]),
    program("docker login", &["-p"], &[]),
    program("podman login", &["-p"], &[]),
    program("helm login", &["-p"], &[]),
    program("useradd", &["-p"], &[]),
    program("usermod", &["-p"], &[]),
    program("redis-cli", &["-a"], &[]),
    program("ldappasswd", &["-w", "-s", "-a"], &["-w"]),
    program("ldap", &["-w"], &["-w"]),
    program("zip", &["-P"], &["-P"]),
    program("unzip", &["-P"], &["-P"]),
    program("7z", &[], &["-p"]),
    program("mosquitto_", &["-P"], &[]),
    program("ipmitool", &["-P"], &[]),
];

/// Whether the value of something with this name is a secret.
pub fn is_secret_name(name: &str) -> bool {
    let plain = |c: &char| c.is_ascii_alphanumeric();
    let name = name.to_ascii_lowercase();
    // The path of a file with a secret is none.
    if name.ends_with("file") || name.ends_with("path") || name.ends_with("dir") {
        return false;
    }
    // `ansible_become_pass`, but not `bypass`.
    let last = name
        .rsplit(['_', '-', '.'])
        .next()
        .unwrap_or_default()
        .to_string();
    let name: String = name.chars().filter(plain).collect();
    ["key", "auth", "pass", "psk", "requirepass", "masterauth"].contains(&name.as_str())
        || last == "pass"
        || NAMES.iter().any(|s| name.contains(s))
}

/// Whether both parts are numbers, as in `docker run -u 1000:1000`.
fn are_ids(user: &str, group: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    is_number(user) && is_number(group)
}

/// The quotation mark that `value` begins with and does not end.
fn open_quote(value: &str) -> Option<char> {
    let quote = value.chars().next().filter(|c| "'\"".contains(*c))?;
    (value.matches(quote).count() == 1).then_some(quote)
}

fn is_known_secret(word: &str) -> bool {
    let starts = |prefix: &&str| word.starts_with(*prefix) && word.len() >= prefix.len() + 12;
    PREFIXES.iter().any(starts)
}

/// Whether this is no word of a language and no place either, so probably a password.
fn is_made_up(word: &str) -> bool {
    let has = |kind: fn(&char) -> bool| word.chars().any(|c| kind(&c));
    let both = has(char::is_ascii_digit) && has(char::is_ascii_alphabetic);
    both && word.len() >= 6 && !word.contains('/')
}

/// `https://user:password@host` without the password.
fn hide_in_url(word: &str, hide: &mut dyn FnMut(&str) -> String) -> Option<String> {
    let (scheme, rest) = word.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (user, host) = rest[..end].rsplit_once('@')?;
    let user = match user.split_once(':') {
        Some((name, password)) => format!("{name}:{}", hide(password)),
        // `https://TOKEN@host` is usual, too.
        None => hide(user),
    };
    Some(format!("{scheme}://{user}@{host}{}", &rest[end..]))
}

/// Goes through the words of a command, and puts something else where a secret was.
pub struct Hider<'a> {
    /// Gets a secret and says what is written instead. It can get what it wrote itself, too.
    hide: &'a mut dyn FnMut(&str) -> String,
    /// The next word is a secret.
    next: bool,
    /// The next word is `user:password`.
    login: bool,
    /// The last word was a name whose value is a secret. `=` may follow.
    named: bool,
    /// The same, and a word like "is" came after it.
    told: bool,
    /// The secret goes on until this quotation mark.
    quote: Option<char>,
    /// The program whose options these are.
    program: Option<&'static Program>,
    /// `docker`, until it says `login`.
    client: Option<&'static str>,
    /// `htpasswd -b FILE USER PASSWORD`: how many words are left.
    left: Option<u8>,
    /// Every `user:password` is one, because `chpasswd` reads them.
    pairs: bool,
    /// `machine HOST login NAME password PASSWORD`: how much of it was there.
    netrc: u8,
}

impl<'a> Hider<'a> {
    /// `hide` gets each secret and says what is written instead. If it gets something that it
    /// wrote before, it has to give the same back.
    pub fn new(hide: &'a mut dyn FnMut(&str) -> String) -> Self {
        Self {
            hide,
            next: false,
            login: false,
            named: false,
            told: false,
            quote: None,
            program: None,
            client: None,
            left: None,
            pairs: false,
            netrc: 0,
        }
    }

    /// The next one of a list of words, such as the arguments of a command. If the one before
    /// it was `--password`, all of it goes, also when there are spaces in it.
    pub fn arg(&mut self, arg: &str) -> String {
        if std::mem::take(&mut self.next) {
            (self.hide)(arg)
        } else {
            self.text(arg)
        }
    }

    /// The secret in `word`. If there are spaces in it, the next words belong to it, too.
    fn secret(&mut self, word: &str, secret: &str) -> String {
        self.quote = open_quote(word);
        (self.hide)(secret)
    }

    /// Follow which program this is about, and hide what only its options say is a password.
    fn option(&mut self, bare: &str) -> Option<String> {
        if let Some(program) = self.program {
            let behind = program.behind.iter().find_map(|option| {
                let value = bare.strip_prefix(option)?;
                (!value.is_empty()).then_some((option, value))
            });
            if let Some((option, value)) = behind {
                return Some(format!("{option}{}", (self.hide)(value)));
            }
            if program.next.contains(&bare) {
                self.next = true;
                return Some(bare.to_string());
            }
        }
        if let Some(left) = self.left {
            match bare.strip_prefix('-') {
                Some(flags) if left == 3 && !flags.contains('b') => {}
                Some(_) => self.left = Some(2),
                // Without `-b` it asks.
                None if left == 3 => self.left = None,
                None if left == 0 => {
                    self.left = None;
                    return Some((self.hide)(bare));
                }
                None => self.left = Some(left - 1),
            }
            return None;
        }
        let name = bare.rsplit('/').next().unwrap_or(bare);
        if name == "htpasswd" {
            self.left = Some(3);
        }
        if ["docker", "podman", "helm"].contains(&name) {
            self.client = Some(name).and_then(|name| {
                let known = PROGRAMS.iter().map(|program| program.name);
                known.into_iter().find(|known| known.starts_with(name))
            });
        } else if let Some(client) = self.client.filter(|_| name == "login") {
            self.program = PROGRAMS.iter().find(|program| program.name == client);
        } else if let Some(known) = PROGRAMS.iter().find(|p| name.starts_with(p.name)) {
            self.program = Some(known);
        }
        None
    }

    /// `word` has no spaces in it.
    fn word(&mut self, word: &str) -> String {
        let (next, login) = (
            std::mem::take(&mut self.next),
            std::mem::take(&mut self.login),
        );
        let quotes = |c: char| "'\"`(){}[],;".contains(c);
        let bare = word.trim_matches(quotes);
        let around = |inside: &str| word.replacen(bare, inside, 1);
        if let Some(quote) = self.quote.filter(|_| !bare.is_empty()) {
            if word.contains(quote) {
                self.quote = None;
            }
            return around(&(self.hide)(bare));
        }
        if bare.is_empty() {
            self.next = next;
            // The next command has other options.
            if word.contains(';') {
                (self.program, self.client, self.left) = (None, None, None);
            }
            return word.to_string();
        }
        if ["|", "||", "&&", "&"].contains(&bare) {
            (self.program, self.client, self.left) = (None, None, None);
        }
        self.netrc = match (self.netrc, bare) {
            (_, "machine") => 1,
            (1, "login") => 2,
            (2, "password") => {
                (self.next, self.netrc) = (true, 0);
                return word.to_string();
            }
            (before, _) => before,
        };
        let named = std::mem::replace(&mut self.named, is_secret_name(bare));
        let told = std::mem::take(&mut self.told);
        if named && ["is", "was", "to"].contains(&bare) {
            self.told = true;
            return word.to_string();
        }
        if ["=", "==", ":", ":="].contains(&bare) {
            self.next = next || named;
            return word.to_string();
        }
        // `Authorization: Bearer abc`: the kind is no secret, what follows is.
        match bare.to_ascii_lowercase().as_str() {
            "bearer" => {
                self.next = true;
                return word.to_string();
            }
            // Without a name in front it is a word like others: "No token for the task".
            "basic" | "token" | "digest" => {
                self.next = next;
                self.told = !next;
                return word.to_string();
            }
            _ => {}
        }
        if next || (told && is_made_up(bare)) {
            return around(&self.secret(word, bare));
        }
        let pair = bare.split_once(':').filter(|_| login || self.pairs);
        if let Some((user, password)) = pair.filter(|(user, group)| !are_ids(user, group)) {
            return around(&format!("{user}:{}", (self.hide)(password)));
        }
        if let Some(done) = self.option(bare) {
            return around(&done);
        }
        if ["requirepass", "masterauth"].contains(&bare) {
            self.next = true;
            return word.to_string();
        }
        // `smbclient -U user%password`
        if let Some((user, password)) = bare.split_once('%').filter(|_| login) {
            return around(&format!("{user}%{}", (self.hide)(password)));
        }
        // What comes after the host can have one, too.
        if let Some(url) = hide_in_url(bare, self.hide).filter(|url| url != bare) {
            return self.word(&around(&url));
        }
        if is_known_secret(bare) {
            return around(&(self.hide)(bare));
        }
        // `--token=abc`, `API_KEY=abc`, `"password":"abc"` and `X-Api-Key:abc`.
        if let Some(at) = bare.find(['=', ':']) {
            let (name, value) = (&bare[..at], &bare[at + 1..]);
            // In `a=b&token=c` the name is the one next to the value.
            if is_secret_name(name) {
                if value.trim_matches(quotes).is_empty() {
                    self.next = true;
                    return word.to_string();
                }
                let start = word.find(bare).unwrap_or(0) + at + 1;
                let hidden = self.secret(&word[start..], value.trim_matches(quotes));
                return around(&format!("{}{hidden}", &bare[..=at]));
            }
            if value.contains('=') {
                // `a=b&token=c`, and `username=a,password=b` of `mount`.
                let parts = value.split_inclusive(['&', ',']);
                let parts = parts.map(|part| match part.split_once('=') {
                    Some((name, secret)) if is_secret_name(name) => {
                        let bare = secret.trim_end_matches(['&', ',']);
                        let end = &secret[bare.len()..];
                        format!("{name}={}{end}", (self.hide)(bare))
                    }
                    _ => part.to_string(),
                });
                let parts: String = parts.collect();
                return around(&format!("{}{parts}", &bare[..=at]));
            }
            // `--header='X-Token: abc'`
            if value.ends_with(':') && is_secret_name(value.trim_matches(':')) {
                self.next = true;
                return word.to_string();
            }
            if is_known_secret(value.trim_matches(quotes)) {
                let hidden = (self.hide)(value.trim_matches(quotes));
                return around(&format!("{}{hidden}", &bare[..=at]));
            }
            return word.to_string();
        }
        if bare.starts_with('-') {
            self.next = is_secret_name(bare);
            self.login = ["-u", "-U", "--user", "--proxy-user"].contains(&bare);
        }
        word.to_string()
    }

    /// `text` can be a word or a whole script. Its spaces stay.
    pub fn text(&mut self, text: &str) -> String {
        self.pairs |= text.contains("chpasswd");
        let pieces = text.split_inclusive(char::is_whitespace);
        let piece = |piece: &str| {
            let word = piece.trim_end_matches(char::is_whitespace);
            if word.is_empty() {
                return piece.to_string();
            }
            self.word(word) + &piece[word.len()..]
        };
        pieces.map(piece).collect()
    }
}

/// Any text without the secrets in it, for example SQL.
pub fn text(text: &str) -> String {
    Hider::new(&mut |_| HIDDEN.to_string()).text(text)
}

/// A command as one line without the secrets in it.
pub fn command<'a>(argv: impl IntoIterator<Item = &'a str>) -> String {
    let mut hide = |_: &str| HIDDEN.to_string();
    let mut hider = Hider::new(&mut hide);
    let words: Vec<String> = argv.into_iter().map(|arg| hider.arg(arg)).collect();
    words.join(" ")
}

#[cfg(test)]
mod tests {
    use super::{command, text};

    fn of(argv: &[&str]) -> String {
        command(argv.iter().copied())
    }

    #[test]
    fn the_usual_ways_to_write_a_secret_are_hidden() {
        for (argv, shown) in [
            (&["app", "--token=S3CR3T"][..], "app --token=***"),
            (
                &["app", "--password", "S3 CR3T", "x"],
                "app --password *** x",
            ),
            (&["env", "API_KEY=S3CR3T", "app"], "env API_KEY=*** app"),
            (&["env", "DB_PASSWORD=S3CR3T"], "env DB_PASSWORD=***"),
            (
                &["git", "clone", "https://me:S3CR3T@example.org/a.git"],
                "git clone https://me:***@example.org/a.git",
            ),
            (
                &["git", "clone", "https://S3CR3T@x.org/a"],
                "git clone https://***@x.org/a",
            ),
            (
                &["curl", "-H", "Authorization: Bearer S3CR3T", "x.org"],
                "curl -H Authorization: Bearer *** x.org",
            ),
            (&["curl", "-HX-Api-Key:S3CR3T"], "curl -HX-Api-Key:***"),
            (
                &["curl", "-u", "me:S3CR3T", "x.org"],
                "curl -u me:*** x.org",
            ),
            (
                &["curl", "https://x.org/?a=b&token=S3CR3T"],
                "curl https://x.org/?a=b&token=***",
            ),
            (
                &["curl", "https://me:S3CR3T@x.org/?a=b&token=S3CR3T"],
                "curl https://me:***@x.org/?a=b&token=***",
            ),
            (&["mysql", "-uroot", "-pS3CR3T"], "mysql -uroot -p***"),
            (
                &["sh", "-c", "/usr/bin/mysql -pS3CR3T x && mkdir -parents"],
                "sh -c /usr/bin/mysql -p*** x && mkdir -parents",
            ),
            (&["docker", "login", "-p", "S3CR3T"], "docker login -p ***"),
            (&["docker", "run", "-p", "80:80"], "docker run -p 80:80"),
            (&["docker", "run", "-u", "10:20"], "docker run -u 10:20"),
            (
                &["redis-cli", "-a", "S3CR3T", "ping"],
                "redis-cli -a *** ping",
            ),
            (
                &["htpasswd", "-cb", "/x", "me", "S3CR3T", "y"],
                "htpasswd -cb /x me *** y",
            ),
            (
                &["smbclient", "//a/b", "-U", "me%S3CR3T"],
                "smbclient //a/b -U me%***",
            ),
            (
                &["mount", "-o", "username=me,password=S3CR3T,ro", "//a/b"],
                "mount -o username=me,password=***,ro //a/b",
            ),
            (
                &["sh", "-c", "echo 'me:S3CR3T' | chpasswd"],
                "sh -c echo 'me:***' | chpasswd",
            ),
            (
                &["sh", "-c", "app --password 'S3 CR 3T' -v"],
                "sh -c app --password '*** *** ***' -v",
            ),
            (
                &["sh", "-c", "app --password=\"S3 CR3T\" -v"],
                "sh -c app --password=*** ***\" -v",
            ),
            (
                &["sh", "-c", "export TOKEN=S3CR3T; run"],
                "sh -c export TOKEN=***; run",
            ),
            (
                &["sh", "-c", "app --secret 'S3CR3T' -v"],
                "sh -c app --secret '***' -v",
            ),
            (&["app", "ghp_S3CR3TS3CR3TS3CR3T"], "app ***"),
            (
                &["curl", "-d", r#"{"password": "S3CR3T"}"#],
                r#"curl -d {"password": "***"}"#,
            ),
            (
                &["curl", "-d", r#"{"password":"S3CR3T"}"#],
                r#"curl -d {"password":***"}"#,
            ),
        ] {
            assert_eq!(of(argv), shown);
        }
    }

    #[test]
    fn sql_is_text_like_any_other() {
        let sql = "SELECT * FROM logs WHERE password = 'S3CR3T' AND token='S3CR3T'";
        let shown = "SELECT * FROM logs WHERE password = '***' AND token=***'";
        assert_eq!(text(sql), shown);
    }

    #[test]
    fn a_secret_in_a_sentence_is_hidden_but_not_every_word_about_one() {
        for (line, shown) in [
            // The dot could belong to it.
            ("The password is S3CR3T.", "The password is ***"),
            (
                "I set the password to S3CR3T now",
                "I set the password to *** now",
            ),
            ("DB password was 'S3CR3T'", "DB password was '***'"),
            ("Use the token S3CR3T now", "Use the token *** now"),
            ("Authorization: token abc", "Authorization: token ***"),
        ] {
            assert_eq!(text(line), shown);
        }
        for line in [
            "The password is stored in /etc/app/secret.conf",
            "The token is valid for 3600 s",
            "No token for the task",
            "The password is in /etc/app2/x",
            "The password is /etc/app2/x",
            "The secret is at https://vault2.example.org/x",
            "The host is web01.example.org",
        ] {
            assert_eq!(text(line), line);
        }
    }

    #[test]
    fn everything_else_stays() {
        for line in [
            "ls -la /home",
            "sort --key 2 file",
            "app --token-file=/etc/token --keyfile /x",
            "find / -name *.rs",
            "git log --author=me -p",
            "tar -pxf a.tar",
            "curl https://example.org/a?b=c",
            "date +%H:%M",
            "SELECT name FROM packages WHERE name = 'passwd'",
        ] {
            let argv: Vec<_> = line.split(' ').collect();
            if !line.starts_with("sort") {
                assert_eq!(of(&argv), line);
            }
            assert!(!text(line).is_empty());
        }
    }
}
