//! The store layer: decrypt/encrypt the age file and marshal it to/from the dotenv text and the
//! in-memory [`Secrets`]. This is the glue between the commands and the `crypto`/`layout` modules;
//! commands never touch `crypto` directly.

use std::path::Path;

use zeroize::{Zeroize, Zeroizing};

use crate::crypto;
use crate::error::AppError;
use crate::layout::{self, Recipient};
use crate::secrets::Secrets;

/// Decrypt the selected store for `profile` with the user's identity into a [`Secrets`] (whose
/// values are zeroized on drop).
pub fn load_secrets_in(sel: &layout::StoreSelector, profile: &str) -> Result<Secrets, AppError> {
    load_secrets_versioned(sel, profile).map(|(secrets, _)| secrets)
}

/// [`load_secrets_in`], also returning the store's on-disk state at the moment it was read.
///
/// Commands that write the store back must use this and hand the [`layout::StoreVersion`] to
/// [`write_secrets`], so a concurrent writer can't be silently overwritten. Read-only commands
/// (`get`, `list`, `run`) have nothing to protect and use the plain version.
pub fn load_secrets_versioned(
    sel: &layout::StoreSelector,
    profile: &str,
) -> Result<(Secrets, layout::StoreVersion), AppError> {
    let paths = layout::locate_in(sel, profile)?;
    let identities = load_identities()?;
    // A missing store for a NAMED profile means the profile doesn't exist — point the user at
    // `profile create` rather than the generic "no store" error (guards against typos too).
    if !paths.store.is_file() && profile != layout::DEFAULT_PROFILE {
        return Err(AppError::msg(format!(
            "no such profile '{profile}'. Create it with `envstow profile create {profile}`"
        )));
    }
    // One read serves both purposes: the bytes we decrypt ARE the version we'll check against.
    // Reading twice would open a window where the file changes in between, leaving the version
    // describing contents we never decrypted — a spurious conflict rather than a caught one.
    let version = layout::StoreVersion::read(&paths.store)?;
    let ciphertext = version.split_ciphertext(&paths.store)?;

    let mut text = crypto::decrypt_to_text(&ciphertext, &identities).map_err(|e| {
        AppError::msg(explain_decrypt_failure(
            e.to_string(),
            &identities,
            &paths.recipients,
        ))
    })?;
    let parsed = crypto::parse_dotenv(&text);
    text.zeroize();
    // Decode any base64-marked (multi-line) values back to their originals.
    let mut vars = Vec::with_capacity(parsed.len());
    for (k, v) in parsed {
        let decoded = crypto::decode_value(&v)?;
        vars.push((k, decoded));
    }
    Ok((Secrets::from_pairs(vars), version))
}

/// Turn age's `No matching keys found` into an error that says what to actually do.
///
/// That one message covers several very different situations, and the most common — "you've
/// installed envstow and cloned the repo, but nobody has added you yet" — is the one it explains
/// worst. It reads as though something is broken, especially right after `init` has cheerfully
/// reported adding your key to `recipients`. (It did; but `recipients` is an INPUT to encryption,
/// not an access list. Your key only grants decryption once an existing recipient re-encrypts.)
///
/// We can tell the cases apart without any crypto: compare our public key against the recipients
/// file. If we're absent, we were never added. If we're present but decryption still failed, the
/// store is stale — encrypted before our key was listed, and someone needs to `reencrypt`.
fn explain_decrypt_failure(
    original: String,
    identities: &[crypto::AgeIdentity],
    recipients_path: &Path,
) -> String {
    // Only reinterpret the "your key doesn't open this" case; other failures (corrupt file, bad
    // format) should keep their own message.
    if !original.contains("No matching keys") {
        return original;
    }
    let Some(primary) = identities.first() else {
        return original;
    };
    let public = primary.public();
    let ours: Vec<String> = identities.iter().map(crypto::AgeIdentity::public).collect();
    let recipients = layout::read_recipients(recipients_path).unwrap_or_default();
    let listed = recipients.iter().any(|r| ours.contains(&r.key));

    // Listed with a PQ key, but the store still holds legacy keys: it keeps being encrypted to
    // the legacy keys only (age can't mix the two), so no re-encrypt will add us. Only the
    // migration does.
    let legacy_remain = recipients
        .iter()
        .any(|r| crypto::recipient_kind(&r.key) == Some(crypto::KeyKind::Legacy));
    let listed_pq_only = recipients.iter().any(|r| {
        ours.contains(&r.key) && crypto::recipient_kind(&r.key) == Some(crypto::KeyKind::Pq)
    }) && !recipients.iter().any(|r| {
        ours.contains(&r.key) && crypto::recipient_kind(&r.key) == Some(crypto::KeyKind::Legacy)
    });
    if listed_pq_only && legacy_remain {
        return format!(
            "your post-quantum key is listed in `{}`, but this store still uses legacy keys.\n\
             \x20  age can't encrypt one file to both kinds, so the store stays on the legacy keys \
             until\n\
             \x20  the team migrates. Ask an existing recipient to run:\n\
             \x20    envstow migrate",
            recipients_path.display()
        );
    }

    // How the re-keyed store gets BACK to you depends on how this store is shared. A committed
    // store travels by git; a central or synced-folder store does not, and telling someone to
    // `git pull` a store that was deliberately kept out of the repo is worse than saying
    // nothing — it's advice that can't work, for a setup they chose on purpose.
    let committed = is_committed_store(recipients_path);
    if listed {
        let rekey = if committed {
            "git pull && envstow reencrypt && git add .envstow && git commit && git push"
        } else {
            "envstow reencrypt   (then re-share the updated store)"
        };
        format!(
            "your key is listed in `{}`, but the store wasn't encrypted to it yet.\n\
             \x20  The store is re-keyed only when someone runs a re-encrypt. Ask an existing \
             recipient to:\n\
             \x20    {rekey}\n\
             \x20  (Adding a key to `recipients` alone does not grant access — that file is an \
             input to\n\
             \x20   encryption, not an access list.)",
            recipients_path.display()
        )
    } else {
        let after = if committed {
            "…then `git pull` once they've pushed."
        } else {
            "…then get the updated store from them."
        };
        format!(
            "your key isn't a recipient of this store, so you can't decrypt it yet.\n\
             \x20  Your public key:\n\
             \x20    {public}\n\
             \x20  Send it to someone who already has access and ask them to run:\n\
             \x20    envstow add-recipient {public} <your-name>\n\
             \x20  {after}"
        )
    }
}

/// Whether this store looks like a committed, git-distributed one — i.e. it sits in a
/// `.envstow/` directory inside a git work tree. Used only to pick which "how do I get the
/// re-keyed store" advice to print; a wrong guess costs a slightly-off hint, never correctness.
pub fn is_committed_store(recipients_path: &Path) -> bool {
    let Some(root) = recipients_path.parent() else {
        return false;
    };
    if root.file_name().and_then(|n| n.to_str()) != Some(layout::ENVSTOW_DIR) {
        return false;
    }
    let mut dir = root.parent();
    while let Some(d) = dir {
        if d.join(".git").exists() {
            return true;
        }
        dir = d.parent();
    }
    false
}

/// Serialize `secrets` to dotenv, encrypt to the current recipients, and write the store.
/// Zeroizes the plaintext payload buffer; the caller's `Secrets` scrubs its own values on drop.
///
/// `expected` is the store's state when this cycle read it (from [`load_secrets_versioned`]).
/// If the file changed since, the write is refused rather than silently discarding whoever else
/// wrote it. Pass `None` only when not modifying prior contents.
pub fn write_secrets(
    recipients_path: &Path,
    store: &Path,
    secrets: &Secrets,
    expected: Option<&layout::StoreVersion>,
) -> crate::Cmd {
    let recipients = layout::read_recipients(recipients_path).unwrap_or_default();
    if recipients.is_empty() {
        return Err(AppError::msg("no recipients — cannot encrypt."));
    }
    let recips = encryption_recipients(&recipients)?;
    if let Some(hint) = load_identities()
        .ok()
        .and_then(|ids| rotation_hint(&recipients, &ids))
    {
        eprintln!("{hint}");
    }

    // Multi-line values are stored base64-encoded (see crypto::encode_value), so the dotenv
    // store stays one line per key. render_dotenv applies the encoding.
    let mut payload = render_dotenv(secrets.pairs());
    let result = crypto::encrypt(payload.as_bytes(), &recips);
    payload.zeroize();
    let ct = result?; // CryptoError -> "encryption failed: {e}"

    layout::write_store(store, &ct, expected)
        .map_err(|e| AppError::msg(format!("could not write store: {e}")))
}

/// Decrypt the store with our identity and re-encrypt it to `recipients`. Used after any change
/// to the recipient set. Plaintext is zeroized.
pub fn reencrypt_store(store: &Path, recipients: &[Recipient]) -> crate::Cmd {
    let identities = load_identities()?;
    // Its own read-modify-write cycle, so it needs the same concurrency guard as `set`/`delete`:
    // re-encrypting stale contents would drop whatever landed in between.
    let version = layout::StoreVersion::read(store)?;
    let ciphertext = version.split_ciphertext(store)?;
    let mut plaintext = crypto::decrypt(&ciphertext, &identities)?;

    let recips = match encryption_recipients(recipients) {
        Ok(r) => r,
        Err(e) => {
            plaintext.zeroize();
            return Err(AppError::msg(e));
        }
    };
    let result = crypto::encrypt(&plaintext, &recips);
    plaintext.zeroize();
    let ct = result.map_err(|e| AppError::msg(format!("re-encryption failed: {e}")))?;

    layout::write_store(store, &ct, Some(&version))
        .map_err(|e| AppError::msg(format!("could not write store: {e}")))?;
    eprintln!("re-encrypted store to {} recipient(s).", recips.len());
    Ok(())
}

/// Change the recipient set: write `recipients` to `recipients_path` and re-encrypt EVERY profile
/// under `root` to it. Used by add/remove-recipient — all profiles share the one recipients file,
/// so re-encrypting only the current one would leave an added collaborator locked out of the
/// rest, and a removed one still able to read them.
///
/// Every profile is decrypted before anything is written. If any can't be (you aren't one of its
/// recipients, it's corrupt, a newer format), nothing changes: for a removal, carrying on would
/// report success while the removed key still opens that profile. Plaintexts are zeroized.
pub fn change_recipients(
    root: &Path,
    recipients_path: &Path,
    recipients: &[Recipient],
) -> crate::Cmd {
    let recips = encryption_recipients(recipients)?;
    let identities = load_identities()?;

    let mut opened = Vec::new();
    for profile in layout::list_profiles(root) {
        let store = root.join(format!("{profile}.enc"));
        let version = layout::StoreVersion::read(&store)?;
        let plaintext = version
            .split_ciphertext(&store)
            .map_err(AppError::from)
            .and_then(|ct| crypto::decrypt(&ct, &identities).map_err(AppError::from))
            .map_err(|e| {
                AppError::msg(format!(
                    "can't decrypt profile '{profile}' ({e}), so it can't be re-encrypted to the \
                     new recipients.\n  Nothing was changed. Every profile shares the recipients \
                     file, so a recipient change needs a key that opens all of them."
                ))
            })?;
        opened.push((profile, store, version, Zeroizing::new(plaintext)));
    }

    std::fs::write(recipients_path, layout::render_recipients(recipients))
        .map_err(|e| AppError::msg(format!("could not update recipients file: {e}")))?;

    // Past the point of no return: the recipients file is written. Carry on through every
    // profile rather than stopping at the first failure, and name exactly what's left to fix.
    let mut done = Vec::new();
    let mut failed = Vec::new();
    for (profile, store, version, plaintext) in &opened {
        let result = crypto::encrypt(plaintext, &recips)
            .map_err(|e| e.to_string())
            .and_then(|ct| {
                layout::write_store(store, &ct, Some(version)).map_err(|e| e.to_string())
            });
        match result {
            Ok(()) => done.push(profile.as_str()),
            Err(e) => failed.push(format!(
                "  {profile}: {e}\n    fix: envstow --profile {profile} reencrypt"
            )),
        }
    }
    if !done.is_empty() {
        eprintln!(
            "re-encrypted {} to {} recipient(s).",
            done.join(", "),
            recips.len()
        );
    }
    if !failed.is_empty() {
        return Err(AppError::msg(format!(
            "recipients file updated, but these profiles were NOT re-encrypted:\n{}",
            failed.join("\n")
        )));
    }
    Ok(())
}

/// Encrypt a plaintext payload to a recipient set (helper for init's empty store).
pub fn encrypt_payload(plaintext: &[u8], recipients: &[Recipient]) -> Result<Vec<u8>, String> {
    let recips = encryption_recipients(recipients)?;
    crypto::encrypt(plaintext, &recips).map_err(|e| e.to_string())
}

/// What `rotate-key` would do to one store's recipients.
#[derive(Debug, PartialEq, Eq)]
pub enum Rotation {
    /// The store already lists your current key, and none of your older keys can go.
    NothingToDo,
    /// None of your keys is listed: you can't open this store, so you can't re-key it.
    NotARecipient,
    /// Write these recipients (and re-encrypt every profile to them).
    Rekey {
        recipients: Vec<Recipient>,
        /// How many of your older keys were removed.
        removed: usize,
        /// Your legacy key had to stay: other legacy keys remain, so the store stays on legacy
        /// encryption, and removing yours would lock you out until `migrate`.
        kept_legacy: bool,
    },
}

/// Plan the move of one store from your older key(s) to `current`, your current key.
///
/// `ours` is every public key in your identity file; `current` is the first of them. Each of your
/// older keys is replaced by `current` in place, keeping its label (so `migrate` can still pair
/// legacy and PQ keys by label) — except a legacy key in a store that still has OTHER legacy
/// keys. Such a store stays on legacy encryption until `migrate` (age can't mix the kinds), so
/// removing your legacy key would lock you out; it stays, and `current` is added beside it.
pub fn plan_rotation(recipients: &[Recipient], ours: &[String], current: &str) -> Rotation {
    let is_ours_old = |r: &Recipient| r.key != current && ours.contains(&r.key);
    let Some(first_old) = recipients.iter().position(is_ours_old) else {
        return if recipients.iter().any(|r| r.key == current) {
            Rotation::NothingToDo
        } else {
            Rotation::NotARecipient
        };
    };
    let is_legacy = |k: &str| crypto::recipient_kind(k) == Some(crypto::KeyKind::Legacy);
    let others_legacy = recipients
        .iter()
        .any(|r| !ours.contains(&r.key) && is_legacy(&r.key));

    let mut out = Vec::with_capacity(recipients.len());
    let (mut removed, mut kept_legacy) = (0, false);
    for r in recipients {
        if !is_ours_old(r) {
            out.push(r.clone());
        } else if is_legacy(&r.key) && others_legacy {
            kept_legacy = true;
            out.push(r.clone());
        } else {
            removed += 1;
        }
    }
    if !out.iter().any(|r| r.key == current) {
        // Take the place (and label) of the first old key, so the file reads the same.
        let at = recipients[..first_old]
            .iter()
            .filter(|r| out.contains(r))
            .count();
        out.insert(
            at,
            Recipient {
                key: current.to_string(),
                label: recipients[first_old].label.clone(),
            },
        );
    }
    if out == recipients {
        return Rotation::NothingToDo;
    }
    Rotation::Rekey {
        recipients: out,
        removed,
        kept_legacy,
    }
}

/// A one-line hint when this store lists one of your older keys but not your current one — i.e.
/// a store you haven't moved over since `rotate-key --new`. `None` otherwise.
pub fn rotation_hint(
    recipients: &[Recipient],
    identities: &[crypto::AgeIdentity],
) -> Option<String> {
    let current = identities.first()?.public();
    let ours: Vec<String> = identities.iter().map(crypto::AgeIdentity::public).collect();
    let lists_current = recipients.iter().any(|r| r.key == current);
    let lists_old = recipients
        .iter()
        .any(|r| r.key != current && ours.contains(&r.key));
    (lists_old && !lists_current).then(|| {
        "ℹ️  envstow: this store still uses an older key of yours. Run `envstow rotate-key` to \
         move it to your current key."
            .to_string()
    })
}

/// Parse every key in the identity file (PQ first). Fails on the first unparseable one.
pub fn load_identities() -> Result<Vec<crypto::AgeIdentity>, AppError> {
    let secrets = Zeroizing::new(layout::read_identity_secrets()?);
    let mut out = Vec::with_capacity(secrets.len());
    for s in secrets.iter() {
        out.push(crypto::parse_identity(s)?);
    }
    Ok(out)
}

/// True if `v` both starts and ends with the same quote char — the one case where writing it
/// verbatim would let `parse_dotenv` strip a quote pair that is actually part of the value.
fn starts_and_ends_with_matching_quote(v: &str) -> bool {
    let b = v.as_bytes();
    v.len() >= 2
        && ((b[0] == b'"' && b[b.len() - 1] == b'"') || (b[0] == b'\'' && b[b.len() - 1] == b'\''))
}

/// Render (name, value) pairs to dotenv text that `crypto::parse_dotenv` reads back exactly.
/// Values are written verbatim after `=`; a value that itself begins and ends with a matching
/// quote is wrapped in the *other* quote style so parse's quote-stripping cancels out.
/// Caller must ensure no value contains a newline.
pub fn render_dotenv(vars: &[(String, String)]) -> String {
    let mut payload = String::new();
    for (k, v) in vars {
        // Encode multi-line values (base64 behind a marker); single-line values pass through.
        let encoded = crypto::encode_value(v);
        payload.push_str(k);
        payload.push('=');
        if starts_and_ends_with_matching_quote(&encoded) {
            let q = if encoded.starts_with('"') { '\'' } else { '"' };
            payload.push(q);
            payload.push_str(&encoded);
            payload.push(q);
        } else {
            payload.push_str(&encoded);
        }
        payload.push('\n');
    }
    payload
}

/// The keys a store is actually encrypted to, given the recipients file. Fails on the first
/// unparseable key.
///
/// age can't encrypt one file to post-quantum and legacy keys together, and a recipients file
/// holds both kinds while a team migrates: people add their PQ keys (`envstow keygen`) before
/// anyone runs `envstow migrate`. Until then the store stays on the LEGACY keys, so nobody who
/// can read it today is locked out mid-transition. The PQ keys take over when `migrate` removes
/// the legacy ones. A one-line warning says so on every write.
pub fn encryption_recipients(
    recipients: &[Recipient],
) -> Result<Vec<crypto::AgeRecipient>, String> {
    let parsed: Vec<crypto::AgeRecipient> = recipients
        .iter()
        .map(|r| crypto::parse_recipient(&r.key).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let pq = parsed
        .iter()
        .filter(|r| r.kind() == crypto::KeyKind::Pq)
        .count();
    let legacy = parsed.len() - pq;
    if legacy == 0 {
        return Ok(parsed);
    }
    if pq > 0 {
        eprintln!(
            "⚠️  envstow: {pq} post-quantum key(s) in recipients are NOT used yet — the store stays \
             on its {legacy} legacy key(s)\n\
             \x20  until every recipient has a PQ key. Then run `envstow migrate`."
        );
    } else {
        eprintln!(
            "⚠️  envstow: this store uses legacy (non-post-quantum) keys. Plan a move: \
             `envstow migrate`."
        );
    }
    Ok(parsed
        .into_iter()
        .filter(|r| r.kind() == crypto::KeyKind::Legacy)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;

    fn r(key: &str, label: &str) -> Recipient {
        Recipient {
            key: key.to_string(),
            label: Some(label.to_string()),
        }
    }

    #[test]
    fn rotation_replaces_old_keys_in_place_keeping_the_label() {
        let (old, new) = (crypto::generate_keypair().0, crypto::generate_keypair().0);
        let (other, _) = crypto::generate_keypair();
        let rs = [r(&other, "alice"), r(&old, "me")];
        let ours = [new.clone(), old.clone()];
        assert_eq!(
            plan_rotation(&rs, &ours, &new),
            Rotation::Rekey {
                recipients: vec![r(&other, "alice"), r(&new, "me")],
                removed: 1,
                kept_legacy: false,
            }
        );
    }

    #[test]
    fn rotation_is_idempotent_and_needs_one_of_your_keys() {
        let (old, new) = (crypto::generate_keypair().0, crypto::generate_keypair().0);
        let (other, _) = crypto::generate_keypair();
        let ours = [new.clone(), old.clone()];
        assert_eq!(
            plan_rotation(&[r(&new, "me")], &ours, &new),
            Rotation::NothingToDo
        );
        assert_eq!(
            plan_rotation(&[r(&other, "alice")], &ours, &new),
            Rotation::NotARecipient
        );
    }

    #[test]
    fn rotation_keeps_your_legacy_key_while_others_are_legacy() {
        let (mine, _) = crypto::legacy_keypair_for_tests();
        let (theirs, _) = crypto::legacy_keypair_for_tests();
        let (new, _) = crypto::generate_keypair();
        let ours = [new.clone(), mine.clone()];
        let rs = [r(&mine, "me"), r(&theirs, "bob")];
        assert_eq!(
            plan_rotation(&rs, &ours, &new),
            Rotation::Rekey {
                recipients: vec![r(&new, "me"), r(&mine, "me"), r(&theirs, "bob")],
                removed: 0,
                kept_legacy: true,
            }
        );
        // Run again: the current key is listed and the legacy key must stay — nothing to do.
        let after = [r(&new, "me"), r(&mine, "me"), r(&theirs, "bob")];
        assert_eq!(plan_rotation(&after, &ours, &new), Rotation::NothingToDo);

        // Alone on the store, the legacy key goes: the store becomes post-quantum.
        assert_eq!(
            plan_rotation(&[r(&mine, "me")], &ours, &new),
            Rotation::Rekey {
                recipients: vec![r(&new, "me")],
                removed: 1,
                kept_legacy: false,
            }
        );
    }

    #[test]
    fn render_dotenv_roundtrips_through_parse() {
        let cases = vec![
            ("A".to_string(), "1".to_string()),
            ("SPACES".to_string(), "has spaces and # hash".to_string()),
            ("EQ".to_string(), "a=b=c".to_string()),
            ("B64".to_string(), "abc123==".to_string()),
            ("QUOTED".to_string(), "\"already quoted\"".to_string()),
            ("SQUOTED".to_string(), "'single quoted'".to_string()),
            ("URL".to_string(), "postgres://u:p@h/db?x=1".to_string()),
        ];
        let text = render_dotenv(&cases);
        let parsed = crypto::parse_dotenv(&text);
        assert_eq!(
            parsed, cases,
            "every value must survive render -> parse unchanged"
        );
    }
}
