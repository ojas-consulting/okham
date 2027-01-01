//! The end of the audit log at a certain time, to be kept somewhere else (ST-AUD.9).
//!
//! Who is root on this machine can read the key, and could write a whole new log that is good in
//! itself. Or cut off its end. Neither fits to an anchor that is out of their reach.

use crate::canonical::{canonical, hex, unhex};
use crate::fields::Fields;
use crate::keys::{key_id, Signer};
use crate::record::time;
use ed25519_dalek::{Signature, VerifyingKey};
use okham_core::ipc::{json_object, parse_json, Json};

/// The name of this form.
pub const SCHEMA: &str = "audit.anchor.v1";
/// So that this signature is good for nothing else.
const SIGNED: &[u8] = b"okham.audit.anchor.v1\0";

/// The last record at a certain time, signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// When it was written.
    pub ts: String,
    /// The number of the record.
    pub seq: u64,
    /// The file that it is in.
    pub segment_epoch: u64,
    /// Its hash. All records before it are in there.
    pub record_hash: String,
    /// The public half of the key.
    pub public_key: String,
    /// The signature of all of this.
    pub sig_ed25519: String,
}

impl Anchor {
    /// Sign the end of the log.
    ///
    /// # Errors
    ///
    /// Fails if the key cannot be used.
    pub fn sign(
        ts: String,
        seq: u64,
        segment_epoch: u64,
        record_hash: &str,
        signer: &dyn Signer,
    ) -> Result<Self, String> {
        let mut anchor = Self {
            ts,
            seq,
            segment_epoch,
            record_hash: record_hash.to_string(),
            public_key: signer.public_hex(),
            sig_ed25519: String::new(),
        };
        anchor.sig_ed25519 = hex(&signer.sign(&anchor.signed())?);
        Ok(anchor)
    }

    fn signed(&self) -> Vec<u8> {
        let unsigned = Self {
            sig_ed25519: String::new(),
            ..self.clone()
        };
        [SIGNED, canonical(&unsigned.to_json()).as_bytes()].concat()
    }

    /// The name of the key, if the signature is good.
    fn key_id(&self) -> Option<String> {
        let key = VerifyingKey::from_bytes(&unhex(&self.public_key)?).ok()?;
        let signature = Signature::from_bytes(&unhex(&self.sig_ed25519)?);
        let good = key.verify_strict(&self.signed(), &signature).is_ok();
        good.then(|| key_id(&key))
    }

    /// The object that is kept.
    pub fn to_json(&self) -> Json {
        json_object([
            ("schema", SCHEMA.into()),
            ("ts", self.ts.as_str().into()),
            ("seq", Json::Integer(self.seq.into())),
            ("segment_epoch", Json::Integer(self.segment_epoch.into())),
            ("record_hash", self.record_hash.as_str().into()),
            ("public_key", self.public_key.as_str().into()),
            ("sig_ed25519", self.sig_ed25519.as_str().into()),
        ])
    }

    pub(crate) fn from_json(json: &Json) -> Result<Self, String> {
        let names = [
            "schema",
            "ts",
            "seq",
            "segment_epoch",
            "record_hash",
            "public_key",
            "sig_ed25519",
        ];
        let all = Fields::of("", json, &names)?;
        let text = |json: &Json| json.as_str().map(str::to_string).ok_or("has to be a text");
        let anchor = Self {
            ts: all.read("ts", time)?,
            seq: all.read("seq", crate::fields::number)?,
            segment_epoch: all.read("segment_epoch", crate::fields::number)?,
            record_hash: all.read("record_hash", text)?,
            public_key: all.read("public_key", text)?,
            sig_ed25519: all.read("sig_ed25519", text)?,
        };
        match anchor.key_id() {
            Some(_) => Ok(anchor),
            None => Err("the signature is wrong".to_string()),
        }
    }

    /// All anchors in a text, one in a line, such as the journal of the daemon. Other lines and
    /// what is before an anchor do not matter.
    ///
    /// # Errors
    ///
    /// Fails if there is none, or if one of them is damaged or forged.
    pub fn read_all(text: &str) -> Result<Vec<Self>, String> {
        let mut anchors = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let is_one = line.contains(SCHEMA);
            let Some(start) = line.find('{').filter(|_| is_one) else {
                continue;
            };
            let json = parse_json(line[start..].trim_end()).map_err(|error| error.to_string());
            let anchor = json.and_then(|json| Self::from_json(&json));
            anchors.push(anchor.map_err(|error| format!("line {}: {error}", index + 1))?);
        }
        match anchors.is_empty() {
            true => Err("there is no anchor in it".to_string()),
            false => Ok(anchors),
        }
    }
}
