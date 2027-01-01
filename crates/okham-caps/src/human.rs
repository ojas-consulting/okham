//! The key with which a person allows something, and what is signed with it (ST-CAP.11,
//! ST-CAP.12).
//!
//! The key is in no file. It is made each time from a secret in the file and a passphrase that
//! the person types, so neither of them is enough. `capsd` has only the public half.

use crate::token::{hex, private_text, unhex};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use okham_core::ids::GrantId;
use okham_core::ipc::{json_object, to_json_string};
use sha2::{Digest, Sha512};
use std::io::{self, ErrorKind, Read};
use std::path::Path;

/// In front of what is signed, so that a signature for something else is none for this.
const CONTEXT: &[u8] = b"okham caps.grant.v1\n";
/// Where `capsd` finds the public half.
pub const PUBLIC_KEY: &str = "/etc/okham/caps/human/human.pub";
const KIND: &str = "okham-human-key-v1";
/// How often a guess at the passphrase has to be hashed.
pub const ROUNDS: u32 = 210_000;
/// The shortest passphrase.
pub const SHORTEST: usize = 10;

/// What a person allows: one action of one owner until a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// Which question it answers.
    pub grant_id: GrantId,
    /// `task:t-…` or `uid:…`.
    pub owner: String,
    /// See [`crate::sink::Action::digest`].
    pub action_digest: String,
    /// In seconds since 1970. From then on it is worth nothing.
    pub expires_at: u64,
}

impl Approval {
    fn message(&self) -> Vec<u8> {
        let json = json_object([
            ("grant_id", self.grant_id.as_str().into()),
            ("owner", self.owner.as_str().into()),
            ("action_digest", self.action_digest.as_str().into()),
            ("expires_at", self.expires_at.into()),
        ]);
        [CONTEXT, to_json_string(&json).as_bytes()].concat()
    }
}

fn wrong(why: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, why.to_string())
}

/// PBKDF2 with HMAC-SHA-512 (RFC 8018), for one block.
fn stretch(passphrase: &[u8], salt: &[u8], rounds: u32) -> [u8; 64] {
    let mut key = [0u8; 128];
    if passphrase.len() > key.len() {
        key[..64].copy_from_slice(&Sha512::digest(passphrase));
    } else {
        key[..passphrase.len()].copy_from_slice(passphrase);
    }
    let pad = |with: u8| Sha512::new().chain_update(key.map(|byte| byte ^ with));
    let (inner, outer) = (pad(0x36), pad(0x5c));
    let hmac = |data: &[u8]| -> [u8; 64] {
        let digest = inner.clone().chain_update(data).finalize();
        outer.clone().chain_update(digest).finalize().into()
    };
    let mut block = hmac(&[salt, &1u32.to_be_bytes()].concat());
    let mut all = block;
    for _ in 1..rounds {
        block = hmac(&block);
        all.iter_mut()
            .zip(block)
            .for_each(|(sum, byte)| *sum ^= byte);
    }
    all
}

/// The key of a person, as long as it is needed.
pub struct HumanKey(SigningKey);

impl std::fmt::Debug for HumanKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HumanKey(..)")
    }
}

impl HumanKey {
    /// A new secret for a file, which is worth nothing without the passphrase.
    ///
    /// # Errors
    ///
    /// Fails when the system gives no random numbers.
    pub fn new_file(rounds: u32) -> io::Result<String> {
        let mut secret = [0; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
        Ok(format!("{KIND} {rounds} {}\n", hex(&secret)))
    }

    /// The key from the text of a file and the passphrase. Another passphrase gives another
    /// key, so this does not say if it was the right one.
    ///
    /// # Errors
    ///
    /// Fails when the file is not from [`HumanKey::new_file`].
    pub fn unlock(file: &str, passphrase: &str) -> io::Result<Self> {
        let parts: Vec<_> = file.trim_end().split(' ').collect();
        let [KIND, rounds, secret] = parts[..] else {
            return Err(wrong("not a key of cap-human"));
        };
        let rounds = rounds.parse().ok().filter(|rounds| *rounds > 0);
        let rounds = rounds.ok_or_else(|| wrong("not a key of cap-human"))?;
        let secret = unhex(secret).filter(|secret| secret.len() == 32);
        let secret = secret.ok_or_else(|| wrong("not a key of cap-human"))?;
        let long = stretch(passphrase.as_bytes(), &secret, rounds);
        let mut seed = [0; 32];
        seed.copy_from_slice(&long[..32]);
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// The text of the file with the key.
    ///
    /// # Errors
    ///
    /// Fails when anybody but the owner, who has to be this user, could read or change it.
    pub fn read_file(file: &Path) -> io::Result<String> {
        private_text(file, 0o077)
    }

    /// The half that `capsd` gets.
    pub fn public(&self) -> String {
        hex(self.0.verifying_key().as_bytes())
    }

    /// Allow it.
    pub fn sign(&self, approval: &Approval) -> String {
        hex(&self.0.sign(&approval.message()).to_bytes())
    }
}

/// Whether the owner of the public key in `file` signed this.
///
/// # Errors
///
/// Fails when there is no such key, or when others than its owner could change it.
pub fn verify(file: &Path, approval: &Approval, signature: &str) -> io::Result<bool> {
    let text = private_text(file, 0o022)?;
    let key = unhex(text.trim_end()).and_then(|key| <[u8; 32]>::try_from(key).ok());
    let key = key.and_then(|key| VerifyingKey::from_bytes(&key).ok());
    let key = key.ok_or_else(|| wrong("not a public key of cap-human"))?;
    let signature = unhex(signature).and_then(|bytes| Signature::from_slice(&bytes).ok());
    Ok(signature.is_some_and(|given| key.verify_strict(&approval.message(), &given).is_ok()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_stretched_as_everywhere() {
        // Python: hashlib.pbkdf2_hmac("sha512", password, salt, rounds)
        let of = |pass: &str, salt: &str, rounds| {
            hex(&stretch(pass.as_bytes(), salt.as_bytes(), rounds))
        };
        assert_eq!(of("password", "salt", 1), "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce");
        assert_eq!(of("password", "salt", 2), "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e");
        assert_eq!(of(&"long ".repeat(40), "salt and more", 1000), "d2ba04cba8a43f79cd8eb8ac6dff7302f8e07506742e2b487188ec99261f3694b4b407be8c620f636de9db98412914615906de8c24e67a3ad6c970be66979cfd");
    }
}
