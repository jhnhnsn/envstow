//! envstow crypto core — age encrypt/decrypt (post-quantum ML-KEM-768 + X25519 keys, still
//! reading legacy X25519 ones; ChaCha20-Poly1305 payload) and dotenv parsing.
//!
//! This module owns all cryptography, delegated to the `age` crate (the reference Rust
//! implementation). envstow does NOT reimplement the age format or shell out to any external
//! CLI. Everything here operates on in-memory buffers; callers are responsible for zeroizing
//! plaintext once it is no longer needed.
//!
//! The plaintext payload is dotenv (`KEY=value` lines), matching how secrets are consumed as
//! environment variables. Keys stay parseable so we can list variable *names* without ever
//! surfacing values.

use std::io::{Read, Write};
use std::str::FromStr;

/// Errors surfaced by the crypto layer. Messages NEVER include secret values or key material.
#[derive(Debug)]
pub enum CryptoError {
    /// The recipient set was empty — age refuses to encrypt to nobody.
    NoRecipients,
    /// A recipient string ("age1...") could not be parsed.
    BadRecipient(String),
    /// The recipient set mixed post-quantum and legacy keys, which age can't encrypt to.
    MixedRecipients,
    /// An identity string ("AGE-SECRET-KEY-...") could not be parsed.
    BadIdentity,
    /// Encryption failed inside the age layer.
    Encrypt(String),
    /// Decryption failed — wrong key, corrupt file, or MAC mismatch.
    Decrypt(String),
    /// The decrypted bytes were not valid UTF-8 (a dotenv payload must be text).
    NotUtf8,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::NoRecipients => write!(f, "no recipients to encrypt to"),
            CryptoError::BadRecipient(s) => {
                write!(f, "invalid age recipient: {}", abbreviate_key(s))
            }
            CryptoError::MixedRecipients => write!(
                f,
                "can't encrypt to post-quantum and legacy keys in one file (see `envstow migrate`)"
            ),
            CryptoError::BadIdentity => write!(f, "invalid age identity (secret key)"),
            CryptoError::Encrypt(e) => write!(f, "encryption failed: {e}"),
            CryptoError::Decrypt(e) => write!(f, "decryption failed: {e}"),
            CryptoError::NotUtf8 => write!(f, "decrypted payload was not valid UTF-8"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Which kind of age key a recipient, identity or stanza is.
///
/// `Pq` is age's hybrid ML-KEM-768 + X25519 type (`age1pq1…` / `AGE-SECRET-KEY-PQ-1…`): it stays
/// safe unless BOTH halves break. `Legacy` is plain X25519 (`age1…` / `AGE-SECRET-KEY-1…`), which
/// a future quantum computer can break — and since a committed store's history never goes away,
/// anything encrypted to it today stays exposed to that future. envstow still reads legacy keys
/// (old stores, old commits) but only ever generates PQ ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Pq,
    Legacy,
}

impl KeyKind {
    /// Short tag for listings: `pq` / `legacy`.
    pub fn tag(self) -> &'static str {
        match self {
            KeyKind::Pq => "pq",
            KeyKind::Legacy => "legacy",
        }
    }
}

const PQ_RECIPIENT_PREFIX: &str = "age1pq1";
const PQ_IDENTITY_PREFIX: &str = "AGE-SECRET-KEY-PQ-1";

/// Classify a public key string by its prefix, without validating it. `None` if it isn't an age
/// recipient at all. (`age1pq1…` can't be a legacy key: `1` is outside bech32's data alphabet, so
/// a legacy key's data part never starts with `pq1`.)
pub fn recipient_kind(s: &str) -> Option<KeyKind> {
    let s = s.trim();
    if s.starts_with(PQ_RECIPIENT_PREFIX) {
        Some(KeyKind::Pq)
    } else if s.starts_with("age1") {
        Some(KeyKind::Legacy)
    } else {
        None
    }
}

/// Shorten a public key for display. A PQ recipient is ~1,960 characters — unreadable in a
/// listing or an error message. Legacy keys (62 chars) are shown whole. The full key is always
/// available from the recipients file or `envstow pubkey`.
pub fn abbreviate_key(key: &str) -> String {
    const HEAD: usize = 16;
    const TAIL: usize = 8;
    let key = key.trim();
    if key.len() <= 80 || !key.is_ascii() {
        return key.to_string();
    }
    format!("{}…{}", &key[..HEAD], &key[key.len() - TAIL..])
}

/// A parsed age recipient (public key) of either kind.
#[derive(Clone)]
pub enum AgeRecipient {
    Pq(age::pq::Recipient),
    #[allow(deprecated)]
    Legacy(age::x25519::Recipient),
}

impl AgeRecipient {
    pub fn kind(&self) -> KeyKind {
        match self {
            AgeRecipient::Pq(_) => KeyKind::Pq,
            AgeRecipient::Legacy(_) => KeyKind::Legacy,
        }
    }

    #[allow(deprecated)]
    fn boxed(&self) -> Box<dyn age::Recipient + Send> {
        match self {
            AgeRecipient::Pq(r) => Box::new(r.clone()),
            AgeRecipient::Legacy(r) => Box::new(r.clone()),
        }
    }
}

/// A parsed age identity (private key) of either kind.
pub enum AgeIdentity {
    Pq(age::pq::Identity),
    Legacy(age::x25519::Identity),
}

impl AgeIdentity {
    pub fn kind(&self) -> KeyKind {
        match self {
            AgeIdentity::Pq(_) => KeyKind::Pq,
            AgeIdentity::Legacy(_) => KeyKind::Legacy,
        }
    }

    /// The matching public key, as its canonical `age1…` string.
    pub fn public(&self) -> String {
        match self {
            AgeIdentity::Pq(id) => id.to_public().to_string(),
            AgeIdentity::Legacy(id) => id.to_public().to_string(),
        }
    }

    fn as_dyn(&self) -> &dyn age::Identity {
        match self {
            AgeIdentity::Pq(id) => id,
            AgeIdentity::Legacy(id) => id,
        }
    }
}

/// Generate a fresh post-quantum (hybrid ML-KEM-768 + X25519) age keypair.
///
/// Returns `(public, secret)` as their canonical strings:
///   * public: `age1pq1...`             (share this — it goes in the recipients list)
///   * secret: `AGE-SECRET-KEY-PQ-1...` (keep this private — never commit or print)
///
/// There is deliberately no legacy counterpart: envstow never creates new X25519 keys.
pub fn generate_keypair() -> (String, String) {
    let id = age::pq::Identity::generate();
    let public = id.to_public().to_string();
    let secret = age::secrecy::ExposeSecret::expose_secret(&id.to_string()).to_string();
    (public, secret)
}

/// Parse and validate an `age1...` recipient string of either kind.
#[allow(deprecated)]
pub fn parse_recipient(s: &str) -> Result<AgeRecipient, CryptoError> {
    let t = s.trim();
    let bad = || CryptoError::BadRecipient(s.to_string());
    match recipient_kind(t).ok_or_else(bad)? {
        KeyKind::Pq => age::pq::Recipient::from_str(t)
            .map(AgeRecipient::Pq)
            .map_err(|_| bad()),
        KeyKind::Legacy => age::x25519::Recipient::from_str(t)
            .map(AgeRecipient::Legacy)
            .map_err(|_| bad()),
    }
}

/// Parse an `AGE-SECRET-KEY-...` string (either kind) into an identity for decryption.
pub fn parse_identity(secret: &str) -> Result<AgeIdentity, CryptoError> {
    let t = secret.trim();
    if t.starts_with(PQ_IDENTITY_PREFIX) {
        age::pq::Identity::from_str(t)
            .map(AgeIdentity::Pq)
            .map_err(|_| CryptoError::BadIdentity)
    } else {
        age::x25519::Identity::from_str(t)
            .map(AgeIdentity::Legacy)
            .map_err(|_| CryptoError::BadIdentity)
    }
}

/// Encrypt `plaintext` to every recipient in `recipients`. Any recipient's identity can later
/// decrypt the result. Returns the age ciphertext (binary format).
///
/// All recipients must be the same kind: age refuses to mix PQ and legacy recipients in one file,
/// since the legacy stanza would undo the PQ protection. Choosing which set to encrypt to is the
/// caller's job (see `store::encryption_recipients`); this refuses a mix with a plain message
/// rather than age's label error.
pub fn encrypt(plaintext: &[u8], recipients: &[AgeRecipient]) -> Result<Vec<u8>, CryptoError> {
    let Some(first) = recipients.first() else {
        return Err(CryptoError::NoRecipients);
    };
    if recipients.iter().any(|r| r.kind() != first.kind()) {
        return Err(CryptoError::MixedRecipients);
    }
    // age wants an iterator of &dyn Recipient; box + collect so the borrows outlive the call.
    let boxed: Vec<Box<dyn age::Recipient + Send>> =
        recipients.iter().map(AgeRecipient::boxed).collect();
    let encryptor =
        age::Encryptor::with_recipients(boxed.iter().map(|b| b.as_ref() as &dyn age::Recipient))
            .map_err(|e| CryptoError::Encrypt(e.to_string()))?;

    let mut out = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut out)
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    writer
        .write_all(plaintext)
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    writer
        .finish()
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    Ok(out)
}

/// Decrypt age `ciphertext` with whichever of `identities` it was encrypted to. Returns the
/// plaintext bytes. More than one identity is normal around a PQ migration: the PQ key opens
/// migrated stores, the legacy key opens unmigrated ones (and every old commit).
pub fn decrypt(ciphertext: &[u8], identities: &[AgeIdentity]) -> Result<Vec<u8>, CryptoError> {
    let decryptor =
        age::Decryptor::new(ciphertext).map_err(|e| CryptoError::Decrypt(e.to_string()))?;
    let mut reader = decryptor
        .decrypt(identities.iter().map(AgeIdentity::as_dyn))
        .map_err(|e| CryptoError::Decrypt(e.to_string()))?;
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .map_err(|e| CryptoError::Decrypt(e.to_string()))?;
    Ok(out)
}

/// How many recipient stanzas of each kind an age file's header holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StanzaCount {
    pub pq: usize,
    pub legacy: usize,
}

impl StanzaCount {
    pub fn total(&self) -> usize {
        self.pq + self.legacy
    }
}

/// Count the recipient stanzas in an age file's header — how many keys it was encrypted to, and
/// of which kind. Returns `None` if the header doesn't parse.
///
/// This is a COUNT, not a list: a stanza carries an ephemeral share, not the recipient's public
/// key, so the header cannot say WHO can decrypt. Only `X25519` and `mlkem768x25519` stanzas are
/// counted, so grease stanzas (random tags age may add) don't inflate it. Reads the header only;
/// no key material is needed and nothing is decrypted.
pub fn count_stanzas(ciphertext: &[u8]) -> Option<StanzaCount> {
    let mut lines = ciphertext.split(|b| *b == b'\n');
    if lines.next()? != b"age-encryption.org/v1" {
        return None;
    }
    let mut count = StanzaCount::default();
    for line in lines {
        if line.starts_with(b"---") {
            return Some(count);
        }
        if line.starts_with(b"-> X25519 ") {
            count.legacy += 1;
        } else if line.starts_with(b"-> mlkem768x25519 ") {
            count.pq += 1;
        }
    }
    None // no MAC line: truncated or not an age file
}

/// Whether `ciphertext` was encrypted to post-quantum recipients. Header scan only.
pub fn is_post_quantum(ciphertext: &[u8]) -> bool {
    count_stanzas(ciphertext).is_some_and(|c| c.pq > 0)
}

/// Whether any of `identities` can unwrap the file key of `ciphertext` — i.e. is one of its
/// recipients. Stops at the header: the payload is never read, so no plaintext is produced.
pub fn is_recipient_of(ciphertext: &[u8], identities: &[AgeIdentity]) -> bool {
    age::Decryptor::new(ciphertext)
        .and_then(|d| d.decrypt(identities.iter().map(AgeIdentity::as_dyn)))
        .is_ok()
}

/// Decrypt and interpret the store as UTF-8 dotenv text in one step.
pub fn decrypt_to_text(
    ciphertext: &[u8],
    identities: &[AgeIdentity],
) -> Result<String, CryptoError> {
    let bytes = decrypt(ciphertext, identities)?;
    String::from_utf8(bytes).map_err(|_| CryptoError::NotUtf8)
}

/// Sentinel marking a value stored base64-encoded (used for values that contain newlines,
/// which the line-based dotenv store can't hold verbatim). Chosen to be extremely unlikely to
/// collide with a real single-line secret prefix.
const B64_MARKER: &str = "!envstow:b64!";

/// Encode a value for on-disk storage. Single-line values are stored verbatim (readable in a
/// `git diff`); values containing a newline are base64-encoded behind [`B64_MARKER`] so the
/// dotenv store stays strictly one line per key.
pub fn encode_value(value: &str) -> String {
    if value.contains('\n') || value.contains('\r') {
        use base64::Engine;
        format!(
            "{B64_MARKER}{}",
            base64::engine::general_purpose::STANDARD.encode(value.as_bytes())
        )
    } else {
        value.to_string()
    }
}

/// Reverse [`encode_value`]: decode a marked base64 value back to its original bytes; pass any
/// other value through unchanged (so raw values from older stores are untouched).
pub fn decode_value(stored: &str) -> Result<String, CryptoError> {
    match stored.strip_prefix(B64_MARKER) {
        Some(b64) => {
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|_| CryptoError::NotUtf8)?;
            String::from_utf8(bytes).map_err(|_| CryptoError::NotUtf8)
        }
        None => Ok(stored.to_string()),
    }
}

/// Parse dotenv `KEY=value` text into ordered pairs.
///
/// Rules (kept deliberately simple and predictable):
///   * blank lines and lines whose first non-space char is `#` are skipped;
///   * the first `=` splits key from value (values may contain further `=`, e.g. base64/JWT);
///   * a single matching pair of surrounding quotes is stripped from the value;
///   * trailing `\r` (CRLF files) is trimmed;
///   * lines with an empty key or no `=` are dropped.
pub fn parse_dotenv(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in s.lines() {
        let line = line.trim_end_matches('\r');
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(eq) = line.find('=') else { continue };
        let key = line[..eq].trim();
        if key.is_empty() {
            continue;
        }
        let mut val = line[eq + 1..].to_string();
        if val.len() >= 2 {
            let b = val.as_bytes();
            if (b[0] == b'"' && b[val.len() - 1] == b'"')
                || (b[0] == b'\'' && b[val.len() - 1] == b'\'')
            {
                val = val[1..val.len() - 1].to_string();
            }
        }
        out.push((key.to_string(), val));
    }
    out
}

/// A legacy X25519 keypair, for tests that model stores made before 0.3.0. Production code never
/// creates one.
#[cfg(test)]
#[allow(deprecated)]
pub fn legacy_keypair_for_tests() -> (String, String) {
    let id = age::x25519::Identity::generate();
    let public = id.to_public().to_string();
    let secret = age::secrecy::ExposeSecret::expose_secret(&id.to_string()).to_string();
    (public, secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recip(p: &str) -> AgeRecipient {
        parse_recipient(p).unwrap()
    }
    fn ids(s: &[&str]) -> Vec<AgeIdentity> {
        s.iter().map(|s| parse_identity(s).unwrap()).collect()
    }

    // --- age round-trip ---

    #[test]
    fn new_keypairs_are_post_quantum() {
        let (public, secret) = generate_keypair();
        assert!(public.starts_with("age1pq1"));
        assert!(secret.starts_with("AGE-SECRET-KEY-PQ-1"));
        assert_eq!(recipient_kind(&public), Some(KeyKind::Pq));
        assert_eq!(parse_identity(&secret).unwrap().kind(), KeyKind::Pq);
    }

    #[test]
    fn pq_roundtrip_single_recipient() {
        let (public, secret) = generate_keypair();
        let pt = b"AI_API_KEY=sk-abc\nDB_PASSWORD=hunter2\n";
        let ct = encrypt(pt, &[recip(&public)]).unwrap();
        assert_ne!(ct, pt, "ciphertext must differ from plaintext");
        assert!(is_post_quantum(&ct));
        assert_eq!(decrypt(&ct, &ids(&[&secret])).unwrap(), pt);
    }

    #[test]
    fn legacy_roundtrip_still_works() {
        let (public, secret) = legacy_keypair_for_tests();
        assert!(public.starts_with("age1") && !public.starts_with("age1pq1"));
        assert_eq!(recipient_kind(&public), Some(KeyKind::Legacy));
        let ct = encrypt(b"X=1\n", &[recip(&public)]).unwrap();
        assert!(!is_post_quantum(&ct));
        assert_eq!(decrypt(&ct, &ids(&[&secret])).unwrap(), b"X=1\n");
    }

    #[test]
    fn public_derivable_from_secret_both_kinds() {
        let (public, secret) = generate_keypair();
        assert_eq!(parse_identity(&secret).unwrap().public(), public);
        let (public, secret) = legacy_keypair_for_tests();
        assert_eq!(parse_identity(&secret).unwrap().public(), public);
    }

    #[test]
    fn multi_recipient_each_can_decrypt() {
        let (pub_a, sec_a) = generate_keypair();
        let (pub_b, sec_b) = generate_keypair();
        let pt = b"TOKEN=xyz\n";
        let ct = encrypt(pt, &[recip(&pub_a), recip(&pub_b)]).unwrap();
        // Both identities independently decrypt the same ciphertext.
        assert_eq!(decrypt(&ct, &ids(&[&sec_a])).unwrap(), pt);
        assert_eq!(decrypt(&ct, &ids(&[&sec_b])).unwrap(), pt);
    }

    #[test]
    fn mixed_recipient_kinds_are_refused() {
        let (pq, _) = generate_keypair();
        let (legacy, _) = legacy_keypair_for_tests();
        assert!(matches!(
            encrypt(b"X=1\n", &[recip(&pq), recip(&legacy)]),
            Err(CryptoError::MixedRecipients)
        ));
    }

    #[test]
    fn several_identities_open_either_kind_of_store() {
        // The migration case: one identity file holding a PQ key and the old legacy key.
        let (pq_pub, pq_sec) = generate_keypair();
        let (old_pub, old_sec) = legacy_keypair_for_tests();
        let both = ids(&[&pq_sec, &old_sec]);
        let new_store = encrypt(b"A=1\n", &[recip(&pq_pub)]).unwrap();
        let old_store = encrypt(b"B=2\n", &[recip(&old_pub)]).unwrap();
        assert_eq!(decrypt(&new_store, &both).unwrap(), b"A=1\n");
        assert_eq!(decrypt(&old_store, &both).unwrap(), b"B=2\n");
        assert!(is_recipient_of(&old_store, &both));
    }

    #[test]
    fn wrong_identity_cannot_decrypt() {
        let (pub_a, _sec_a) = generate_keypair();
        let (_pub_b, sec_b) = generate_keypair(); // B is NOT a recipient
        let ct = encrypt(b"SECRET=1\n", &[recip(&pub_a)]).unwrap();
        let err = decrypt(&ct, &ids(&[&sec_b]));
        assert!(matches!(err, Err(CryptoError::Decrypt(_))));
    }

    #[test]
    fn stanza_count_matches_recipient_count_and_kind() {
        let pq: Vec<_> = (0..3).map(|_| generate_keypair()).collect();
        let legacy: Vec<_> = (0..2).map(|_| legacy_keypair_for_tests()).collect();
        for n in 1..=3 {
            let recips: Vec<_> = pq[..n].iter().map(|(p, _)| recip(p)).collect();
            let ct = encrypt(b"X=1\n", &recips).unwrap();
            assert_eq!(count_stanzas(&ct), Some(StanzaCount { pq: n, legacy: 0 }));
        }
        let recips: Vec<_> = legacy.iter().map(|(p, _)| recip(p)).collect();
        let ct = encrypt(b"X=1\n", &recips).unwrap();
        assert_eq!(count_stanzas(&ct), Some(StanzaCount { pq: 0, legacy: 2 }));

        assert_eq!(count_stanzas(b"not an age file"), None);
        assert_eq!(
            count_stanzas(b"age-encryption.org/v1\n-> X25519 abc\n"),
            None
        );
    }

    #[test]
    fn is_recipient_of_checks_membership() {
        let (pub_a, sec_a) = generate_keypair();
        let (_pub_b, sec_b) = generate_keypair();
        let ct = encrypt(b"X=1\n", &[recip(&pub_a)]).unwrap();
        assert!(is_recipient_of(&ct, &ids(&[&sec_a])));
        assert!(!is_recipient_of(&ct, &ids(&[&sec_b])));
    }

    #[test]
    fn empty_recipients_is_rejected() {
        assert!(matches!(
            encrypt(b"X=1\n", &[]),
            Err(CryptoError::NoRecipients)
        ));
    }

    #[test]
    fn corrupt_ciphertext_fails_cleanly() {
        let (public, secret) = generate_keypair();
        let mut ct = encrypt(b"X=1\n", &[recip(&public)]).unwrap();
        // Flip bytes in the body to trigger a MAC/format failure, not a panic.
        let n = ct.len();
        for b in ct[n / 2..].iter_mut() {
            *b ^= 0xff;
        }
        assert!(decrypt(&ct, &ids(&[&secret])).is_err());
    }

    #[test]
    fn bad_recipient_and_identity_strings() {
        assert!(matches!(
            parse_recipient("not-an-age-key"),
            Err(CryptoError::BadRecipient(_))
        ));
        assert!(matches!(
            parse_recipient("age1pq1notreallyakey"),
            Err(CryptoError::BadRecipient(_))
        ));
        assert!(matches!(
            parse_identity("not-a-secret"),
            Err(CryptoError::BadIdentity)
        ));
        assert!(matches!(
            parse_identity("AGE-SECRET-KEY-PQ-1NOTAKEY"),
            Err(CryptoError::BadIdentity)
        ));
    }

    #[test]
    fn abbreviates_only_long_keys() {
        let (pq, _) = generate_keypair();
        let (legacy, _) = legacy_keypair_for_tests();
        let short = abbreviate_key(&pq);
        assert!(short.len() < 40, "{short}");
        assert!(short.starts_with("age1pq1") && short.contains('…'));
        assert_eq!(abbreviate_key(&legacy), legacy);
    }

    // --- dotenv parsing (ported, unchanged semantics) ---

    #[test]
    fn encode_decode_roundtrips_singleline_and_multiline() {
        // Single-line values are stored verbatim (readable in git diff).
        assert_eq!(encode_value("sk-abc123"), "sk-abc123");
        assert_eq!(decode_value("sk-abc123").unwrap(), "sk-abc123");

        // Multi-line values are marked + base64-encoded, and decode back exactly.
        let pem = "-----BEGIN KEY-----\nline1\nline2\n-----END KEY-----";
        let enc = encode_value(pem);
        assert!(enc.starts_with(B64_MARKER), "multi-line must be marked");
        assert!(!enc.contains('\n'), "encoded form must be single-line");
        assert_eq!(decode_value(&enc).unwrap(), pem);
    }

    #[test]
    fn decode_passes_through_unmarked_values() {
        // Backward-compat: values from older stores (no marker) are returned unchanged,
        // even if they happen to contain base64-looking text.
        assert_eq!(decode_value("YWJjMTIz").unwrap(), "YWJjMTIz");
        assert_eq!(
            decode_value("plain value with spaces").unwrap(),
            "plain value with spaces"
        );
    }

    #[test]
    fn crlf_value_is_also_encoded() {
        let v = "a\r\nb";
        let enc = encode_value(v);
        assert!(enc.starts_with(B64_MARKER));
        assert_eq!(decode_value(&enc).unwrap(), v);
    }

    #[test]
    fn dotenv_simple_pairs() {
        assert_eq!(
            parse_dotenv("A=1\nB=two\n"),
            vec![("A".into(), "1".into()), ("B".into(), "two".into())]
        );
    }

    #[test]
    fn dotenv_strips_one_quote_pair() {
        assert_eq!(parse_dotenv("A=\"hi\"\n"), vec![("A".into(), "hi".into())]);
        assert_eq!(parse_dotenv("A='hi'\n"), vec![("A".into(), "hi".into())]);
    }

    #[test]
    fn dotenv_preserves_equals_in_value() {
        assert_eq!(
            parse_dotenv("T=abc==\n"),
            vec![("T".into(), "abc==".into())]
        );
        assert_eq!(
            parse_dotenv("URL=postgres://u:p@h/db?x=1\n"),
            vec![("URL".into(), "postgres://u:p@h/db?x=1".into())]
        );
    }

    #[test]
    fn dotenv_skips_comments_and_blanks_and_crlf() {
        assert_eq!(
            parse_dotenv("# c\r\n\r\nA=1\r\n  # c2\r\nB=2\r\n"),
            vec![("A".into(), "1".into()), ("B".into(), "2".into())]
        );
    }

    #[test]
    fn dotenv_drops_empty_key_or_no_equals_keeps_empty_value() {
        assert_eq!(
            parse_dotenv("=nokey\nnoequals\nA=\n"),
            vec![("A".into(), String::new())]
        );
    }
}
