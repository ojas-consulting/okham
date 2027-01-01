//! The key that signs the audit log (ST-AUD.4).
//!
//! It is in a directory that only the audit daemon can enter. What a signature proves: that
//! a record was not changed by anybody who has not got this key. Who is root on this machine
//! can get it. What was signed before can then only be checked against a copy of the head of
//! the chain that is somewhere else (ST-AUD.9).

use crate::canonical::{hex, unhex};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Signs records. A key in a file does it, and a TPM could.
pub trait Signer: Send + Sync + std::fmt::Debug {
    /// The name of the key, made from its public half.
    fn key_id(&self) -> &str;

    /// The public half.
    fn public(&self) -> VerifyingKey;

    /// The Ed25519 signature of `bytes`.
    ///
    /// # Errors
    ///
    /// Fails if the key cannot be reached.
    fn sign(&self, bytes: &[u8]) -> Result<[u8; 64], String>;

    /// The public half in hexadecimal.
    fn public_hex(&self) -> String {
        hex(self.public().as_bytes())
    }
}

/// The name of a key: the beginning of the hash of its public half.
pub fn key_id(public: &VerifyingKey) -> String {
    let hash = hex(&Sha256::digest(public.as_bytes()));
    format!("audit-key-{}", &hash[..16])
}

/// A key in a file that only its owner can read.
pub struct FileKey {
    id: String,
    key: SigningKey,
}

impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl FileKey {
    /// The key in the directory `dir`, the newest one if there are several. If there is none,
    /// one is made.
    ///
    /// # Errors
    ///
    /// Fails if others could read the key, or if it cannot be read or written.
    pub fn open_or_create(dir: &Path) -> Result<Self, String> {
        match Self::all(dir)?.pop() {
            Some(newest) => Ok(newest),
            None => Self::create(dir),
        }
    }

    /// All keys in the directory `dir`, the newest one last.
    ///
    /// # Errors
    ///
    /// Fails as [`FileKey::open_or_create`] does.
    pub fn all(dir: &Path) -> Result<Vec<Self>, String> {
        let wrong =
            |path: &Path, what: &dyn std::fmt::Display| format!("{}: {what}", path.display());
        match DirBuilder::new().mode(0o700).create(dir) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            made => made.map_err(|error| wrong(dir, &error))?,
        }
        only_ours(dir)?;
        let mut paths = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|error| wrong(dir, &error))? {
            let path = entry.map_err(|error| wrong(dir, &error))?.path();
            if path.extension().is_some_and(|end| end == "key") {
                only_ours(&path)?;
                let time = std::fs::metadata(&path).and_then(|file| file.modified());
                let time = time.map_err(|error| wrong(&path, &error))?;
                paths.push((time, path));
            }
        }
        paths.sort();
        let read = |(_, path): &(_, PathBuf)| {
            let text = std::fs::read_to_string(path).map_err(|error| wrong(path, &error))?;
            let seed = unhex(text.trim_end()).ok_or_else(|| wrong(path, &"is no key"))?;
            let key = SigningKey::from_bytes(&seed);
            let id = key_id(&key.verifying_key());
            if path.file_stem().and_then(|name| name.to_str()) != Some(&id) {
                return Err(wrong(path, &"has another key than its name says"));
            }
            Ok(Self { id, key })
        };
        paths.iter().map(read).collect()
    }

    /// Delete this key from the directory `dir`. Its public half stays.
    ///
    /// # Errors
    ///
    /// Fails if it is still there.
    pub fn forget(self, dir: &Path) -> Result<(), String> {
        let path = dir.join(format!("{}.key", self.id));
        let gone = std::fs::remove_file(&path).and_then(|()| File::open(dir)?.sync_all());
        gone.map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Make a new key, and write it down with its public half.
    ///
    /// # Errors
    ///
    /// Fails if it cannot be written.
    pub fn create(dir: &Path) -> Result<Self, String> {
        let key = SigningKey::from_bytes(&random()?);
        let public = key.verifying_key();
        let id = key_id(&public);
        write_new(
            &dir.join(format!("{id}.pub")),
            0o444,
            &hex(public.as_bytes()),
        )?;
        write_new(&dir.join(format!("{id}.key")), 0o400, &hex(&key.to_bytes()))?;
        Ok(Self { id, key })
    }
}

impl Signer for FileKey {
    fn key_id(&self) -> &str {
        &self.id
    }

    fn public(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    fn sign(&self, bytes: &[u8]) -> Result<[u8; 64], String> {
        Ok(self.key.sign(bytes).to_bytes())
    }
}

/// 32 bytes from the kernel.
fn random() -> Result<[u8; 32], String> {
    let mut bytes = [0; 32];
    let read = File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes));
    read.map_err(|error| format!("/dev/urandom: {error}"))?;
    Ok(bytes)
}

/// A secret in a file next to the key, such as the salt for what is taken out of the log.
///
/// # Errors
///
/// Fails as [`FileKey::open_or_create`] does.
pub fn secret(path: &Path) -> Result<[u8; 32], String> {
    match std::fs::read_to_string(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let secret = random()?;
            write_new(path, 0o400, &hex(&secret))?;
            Ok(secret)
        }
        Err(error) => Err(format!("{}: {error}", path.display())),
        Ok(text) => {
            only_ours(path)?;
            let secret = unhex(text.trim_end());
            secret.ok_or_else(|| format!("{}: is no secret", path.display()))
        }
    }
}

fn write_new(path: &Path, mode: u32, text: &str) -> Result<(), String> {
    let write = || {
        let mut options = OpenOptions::new();
        let mut file = options.write(true).create_new(true).mode(mode).open(path)?;
        file.write_all(text.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        File::open(path.parent().unwrap_or(Path::new("/")))?.sync_all()
    };
    write().map_err(|error| format!("{}: {error}", path.display()))
}

/// Fail unless `path` is no link, belongs to who runs this, and says nothing to others.
fn only_ours(path: &Path) -> Result<(), String> {
    let wrong = |what: &str| Err(format!("{}: {what}", path.display()));
    let file = std::fs::symlink_metadata(path);
    let file = file.map_err(|error| format!("{}: {error}", path.display()))?;
    if file.is_symlink() {
        return wrong("is a link");
    }
    if file.uid() != rustix::process::geteuid().as_raw() {
        return wrong("belongs to somebody else");
    }
    if file.mode() & 0o077 != 0 {
        return wrong("others can read it, so it may be known to anybody");
    }
    Ok(())
}
