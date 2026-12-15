//! envstow file & key layout — where the identity, recipients, and encrypted store live,
//! and how they are located, read, and written.
//!
//! Locations
//! ---------
//!   * Identity (PRIVATE key): `$ENVSTOW_IDENTITY`, else `~/.config/envstow/identity.txt`
//!     (`%APPDATA%\envstow\identity.txt` on Windows). Contains one `AGE-SECRET-KEY-...` line.
//!     Never committed; created mode 0600 on Unix.
//!   * Recipients (PUBLIC keys): `<store root>/recipients`. One `age1...` per line;
//!     `#` comments and optional trailing `# Name` allowed. Shared across all profiles of a
//!     store, but NOT across stores — each store has its own collaborators.
//!   * Encrypted stores: `<store root>/<profile>.enc`, one per profile. The default
//!     profile is `default.enc`. Each file is an `envstow-format: <n>` header line
//!     followed by the age payload; the decrypted plaintext is dotenv. The header is checked
//!     before decryption so a store from a newer envstow reports that plainly instead of
//!     failing as a decryption error — see [`FORMAT_VERSION`].
//!
//! Where the store root comes from
//! -------------------------------
//! Resolved by [`resolve_root`], from exactly two kinds of source:
//!
//!   * **The repo** — `.envstow/` beside your code, found by walking up from the CWD. The
//!     default, and the only kind anything committed can select. The store travels to
//!     collaborators the same way the code does.
//!   * **Somewhere else, said explicitly** — `--store <name>` (a directory under
//!     `~/.config/envstow/stores/`) or `--store-dir <path>` (anywhere: a synced folder, a
//!     mounted path in CI), or the matching env vars. Never committed, never inferred.
//!
//! Why nothing committed can point outside the repo
//! ------------------------------------------------
//! A `.envstow` FILE containing `store: <name>` used to work: a committed redirect saying
//! *this project's secrets live elsewhere*, so commands here needed no flag. It was removed.
//!
//! The problem is what it makes possible. Where a project's secrets come from becomes a thing
//! one person can change and everyone else inherits on the next `git pull` — and the switch
//! from an external store to a committed one is *silent*, because a local `.envstow/` is a
//! perfectly plausible answer with nothing for the resolver to be suspicious of. Same command,
//! same directory, different secret. For anyone who is a recipient of both stores (which
//! happens the moment they have ever run `init` in that repo), the wrong value is simply used.
//!
//! Making a redirect uncommittable removes the failure class rather than detecting it after the
//! fact. The cost is real — reaching an external store now means a flag or an exported variable
//! every time, and forgetting falls back to the walk — but that failure is one person's, in
//! their own shell, and recoverable. The other silently changed everyone's secrets.
//!
//! Coordination moves to where it belongs: if a team shares an external store, they have to
//! agree how, because no file in the repo will arrange it for them.
//!
//! Files left over from the old scheme are not skipped — a `.envstow` file stops the walk with
//! [`LayoutError::PointerUnsupported`], since skipping is the very silent substitution this
//! removal exists to prevent.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use zeroize::Zeroize;

/// The repo's store directory. A `.envstow` FILE is a leftover redirect from an older scheme
/// and is refused rather than followed — see the module docs.
pub const ENVSTOW_DIR: &str = ".envstow";
/// The name of the default (unnamed) profile.
pub const DEFAULT_PROFILE: &str = "default";
/// The recipients file's basename, resolved against whatever store root is in effect.
pub const RECIPIENTS_NAME: &str = "recipients";

/// Central stores live under this directory, beside — deliberately NOT inside — the directory
/// holding the identity key.
///
/// Colocating stores with `identity.txt` would make one directory sufficient to decrypt
/// everything in it: an over-broad backup, a synced config dir, or a dotfiles repo that
/// symlinks `~/.config` would carry both halves at once. Today each half is useless alone —
/// the key decrypts nothing by itself, the ciphertext opens for no one without it. The
/// `stores/` subdirectory keeps that true while still putting everything envstow owns in one
/// findable place.
pub const STORES_SUBDIR: &str = "stores";

/// The pointer file's field prefix: `store: <name>`.
///
/// A prefixed key rather than a bare name, mirroring git's `gitdir:`. A bare value would leave
/// nowhere to add a second field later, and would make an empty or truncated file
/// indistinguishable from a missing one — the prefix turns both into a clear parse error.
const POINTER_PREFIX: &str = "store:";

/// Where to send someone whose envstow is too old to read a store.
pub const REPO_URL: &str = "https://github.com/jhnhnsn/envstow";

/// The on-disk store format this binary reads and writes.
///
/// This versions the *file layout*, not the tool — bump it only when the bytes change shape in a
/// way an older binary would misread (a new envelope, a different payload encoding, a header
/// field). Ordinary releases leave it alone: 0.1.6 → 0.1.7 added a command and did NOT touch the
/// format. Bumping it on every release would cry wolf and train people to ignore the warning.
///
/// When you DO bump it, both guards below start firing for anyone on an older binary — a read
/// gets [`LayoutError::FormatTooNew`], a write gets [`LayoutError::FormatWouldDowngrade`] — each
/// naming the version and pointing at [`REPO_URL`]. Add a note to CHANGELOG.md saying the format
/// moved and that everyone sharing a store must update.
///
/// History:
///   * 1 — headerless: the file is a bare age payload. Everything envstow wrote before 0.1.9.
///   * 2 — the `envstow-format:` header, added in 0.1.9. This bump is the one break the scheme
///     couldn't avoid: a binary with no header code (≤ 0.1.8) sees the header as a corrupt age
///     envelope and reports "decryption failed: Header is invalid". That's precisely the
///     cryptic failure the header exists to prevent — but it can only be prevented for versions
///     that already know to look for it. From 2 onward, an old binary gets a real explanation.
///   * 3 — a store encrypted to post-quantum (`mlkem768x25519`) recipients, added in 0.3.0. The
///     bytes are the same shape; what changed is that a ≤ 0.2.x binary (age 0.11) can't unwrap
///     the new stanza and would report "No matching keys found" — indistinguishable from "you were
///     removed". Format 3 turns that into "update envstow". It is written ONLY for PQ stores
///     ([`LEGACY_FORMAT_VERSION`] stays on legacy ones), so a team can keep using a legacy store
///     with mixed envstow versions until it migrates.
pub const FORMAT_VERSION: u32 = 3;

/// The format written for a store still encrypted to legacy X25519 recipients. See
/// [`FORMAT_VERSION`]; the format a write uses follows from the ciphertext ([`format_for`]).
pub const LEGACY_FORMAT_VERSION: u32 = 2;

/// The format a store holding `ciphertext` is written as: [`FORMAT_VERSION`] if it is encrypted
/// to post-quantum recipients, else [`LEGACY_FORMAT_VERSION`].
pub fn format_for(ciphertext: &[u8]) -> u32 {
    if crate::crypto::is_post_quantum(ciphertext) {
        FORMAT_VERSION
    } else {
        LEGACY_FORMAT_VERSION
    }
}

/// The header line prefixed to every store: `envstow-format: <n>\n`, before the age payload.
///
/// It lives OUTSIDE the ciphertext deliberately. A version sealed inside the encrypted payload is
/// unreadable until after decryption — useless for catching an envelope change, which is exactly
/// the case that would otherwise surface as the maximally-confusing "No matching keys found"
/// (indistinguishable from "you were removed as a recipient"). age itself does the same thing
/// with its own `age-encryption.org/v1` line. The version is public metadata, not a secret.
const FORMAT_PREFIX: &str = "envstow-format: ";

/// Split a store file's bytes into `(format, ciphertext)`.
///
/// A store with no header is format 1: every store written before 0.1.9 starts directly with
/// age's own `age-encryption.org/v1` line. Reading those still works — this binary upgrades them
/// to format 2 the next time anything writes. (The reverse isn't true: a ≤0.1.8 binary can't read
/// what we write. See [`FORMAT_VERSION`].)
fn split_format_header(bytes: &[u8]) -> Result<(u32, &[u8]), LayoutError> {
    let Some(rest) = bytes.strip_prefix(FORMAT_PREFIX.as_bytes()) else {
        return Ok((1, bytes));
    };
    let Some(nl) = rest.iter().position(|b| *b == b'\n') else {
        return Err(LayoutError::BadFormatHeader);
    };
    let digits = std::str::from_utf8(&rest[..nl])
        .map_err(|_| LayoutError::BadFormatHeader)?
        .trim();
    let version: u32 = digits.parse().map_err(|_| LayoutError::BadFormatHeader)?;
    Ok((version, &rest[nl + 1..]))
}

/// Validate a profile name: non-empty, and only chars safe as a filename component (so it can't
/// escape the `.envstow/` dir or collide with the `.enc` suffix). `recipients` is reserved.
pub fn valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name != "recipients"
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Validate a central store name. Same rules as a profile name — it becomes a single directory
/// component under `stores/`, so it must not be able to escape it (`..`, `/`) or be empty.
pub fn valid_store_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Where a store root came from. Carried alongside the resolved path so commands can *say*
/// which store they acted on and why — a silently-relocated secret store is a bad thing to
/// have to debug, and "did it use the store I meant?" should never need guessing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreSource {
    /// `--store-dir <path>` or `$ENVSTOW_STORE_DIR`.
    ExplicitDir,
    /// `--store <name>` or `$ENVSTOW_STORE` → a central store.
    NamedFlag(String),
    /// A `.envstow/` directory found by walking up from the CWD — the original model.
    LocalDir,
}

impl StoreSource {
    /// A short human phrase for status output, mirroring `profile`'s "from $ENVSTOW_PROFILE".
    pub fn describe(&self) -> String {
        match self {
            StoreSource::ExplicitDir => "from --store-dir".to_string(),
            StoreSource::NamedFlag(n) => format!("external store '{n}'"),
            StoreSource::LocalDir => "local .envstow/ directory".to_string(),
        }
    }
}

/// How the caller asked for a store, before it is resolved to a path. Built by the CLI layer
/// from flags and environment; [`resolve_root`] turns it into a real directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum StoreSelector {
    /// No explicit selection — walk up from the CWD and use whatever is found.
    #[default]
    Discover,
    /// An explicit central store name.
    Named(String),
    /// An explicit directory, used as the store root verbatim.
    Dir(PathBuf),
}

/// The root directory of the central stores area: `~/.config/envstow/stores/`.
///
/// Derived from the identity path's parent so the two always agree about where envstow's
/// config lives, including under `$XDG_CONFIG_HOME` or `%APPDATA%`. `$ENVSTOW_IDENTITY` is a
/// deliberate exception: it relocates only the key, not the stores, since the whole point of
/// keeping them apart is that they need not travel together.
pub fn central_stores_dir() -> PathBuf {
    config_dir().join(STORES_SUBDIR)
}

/// The path of a central store by name.
pub fn central_store_path(name: &str) -> PathBuf {
    central_stores_dir().join(name)
}

/// List the central store names that exist, sorted. A directory counts as a store only if it
/// has a `recipients` file — a half-created or stray directory is not offered as a choice.
pub fn list_central_stores() -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = fs::read_dir(central_stores_dir()) {
        for e in entries.flatten() {
            if e.path().join(RECIPIENTS_NAME).is_file() {
                names.push(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    names.sort();
    names
}

/// The store name a legacy `.envstow` pointer file names, or `None` if it names nothing legible.
///
/// envstow no longer resolves through these files — see [`discover_root`] — but reading the name
/// out of one still makes the "this project uses an external store" error concrete rather than
/// generic. Best-effort by design: an unparseable file simply has no name to report, and the
/// error says the same thing either way.
pub fn parse_pointer_name(text: &str) -> Option<String> {
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let name = t.strip_prefix(POINTER_PREFIX)?.trim();
        return valid_store_name(name).then(|| name.to_string());
    }
    None
}

/// Walk up from the CWD looking for a `.envstow` directory, and use it as the store root.
///
/// Nearest wins, so a nested project overrides an outer one, matching how the walk has always
/// behaved and how git resolves `.git`.
///
/// A `.envstow` FILE stops the walk with [`LayoutError::PointerUnsupported`]. Such a file used
/// to be a "pointer" naming a store under `~/.config/envstow/stores/` — a committed redirect
/// saying *this project's secrets live elsewhere*. That was removed (see the module docs): a
/// committed file that changes where secrets resolve is a change one person can make and
/// everyone else silently inherits on the next pull. It stops the walk rather than being
/// skipped, because skipping is precisely the silent substitution the removal exists to
/// prevent — the walk would sail past and hand back some outer store instead.
fn discover_root() -> Result<(PathBuf, StoreSource), LayoutError> {
    let mut dir = env::current_dir().map_err(|e| LayoutError::Io(e.to_string()))?;
    loop {
        let cand = dir.join(ENVSTOW_DIR);
        match fs::metadata(&cand) {
            Ok(meta) if meta.is_dir() => {
                // A directory without `recipients` is not a store — it's an unrelated directory
                // that happens to share the name, or a half-finished init. Keep walking rather
                // than claiming this level, so an outer real store still wins.
                if cand.join(RECIPIENTS_NAME).is_file() {
                    return Ok((cand, StoreSource::LocalDir));
                }
            }
            Ok(_) => {
                // Name the store if the file is a readable pointer — it makes the message
                // actionable — but never resolve through it.
                let named = fs::read_to_string(&cand)
                    .ok()
                    .and_then(|t| parse_pointer_name(&t));
                return Err(LayoutError::PointerUnsupported {
                    from: cand,
                    name: named,
                });
            }
            Err(_) => {}
        }
        if !dir.pop() {
            return Err(LayoutError::NoRecipientsFile);
        }
    }
}

/// Resolve a [`StoreSelector`] to a concrete store root plus the reason it was chosen.
///
/// An explicit selection never falls back to the walk. If you named a store and it isn't there,
/// that is an error — quietly walking instead could hand you a different store than the one you
/// asked for, and in the case this feature exists for (keeping secrets OUT of a public repo)
/// the store it would find is precisely the one you were avoiding.
pub fn resolve_root(sel: &StoreSelector) -> Result<(PathBuf, StoreSource), LayoutError> {
    match sel {
        StoreSelector::Dir(path) => {
            if !path.join(RECIPIENTS_NAME).is_file() {
                return Err(LayoutError::NoStoreAtDir(path.clone()));
            }
            Ok((path.clone(), StoreSource::ExplicitDir))
        }
        StoreSelector::Named(name) => {
            if !valid_store_name(name) {
                return Err(LayoutError::BadStoreName(name.clone()));
            }
            let root = central_store_path(name);
            if !root.join(RECIPIENTS_NAME).is_file() {
                return Err(LayoutError::NoSuchStore {
                    name: name.clone(),
                    known: list_central_stores(),
                });
            }
            Ok((root, StoreSource::NamedFlag(name.clone())))
        }
        StoreSelector::Discover => discover_root(),
    }
}

/// A parsed recipient entry: the `age1...` key plus an optional human label from a trailing
/// `# Name` comment. The label is cosmetic — matching/removal can use either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    pub key: String,
    pub label: Option<String>,
}

#[derive(Debug)]
pub enum LayoutError {
    NoRecipientsFile,
    NoStore(PathBuf),
    Io(String),
    NoIdentity(PathBuf),
    Empty(&'static str),
    /// The store is a newer format than this binary can read.
    FormatTooNew {
        found: u32,
    },
    /// The store is a newer format than this binary writes; writing would downgrade it.
    FormatWouldDowngrade {
        found: u32,
    },
    /// The header is present but unparseable — a truncated or corrupted file.
    BadFormatHeader,
    /// `.envstow` is a FILE — a legacy committed pointer to an external store, no longer
    /// resolved. `name` is the store it named, if the file is still legible.
    PointerUnsupported {
        from: PathBuf,
        name: Option<String>,
    },
    /// The store changed on disk between this command reading it and writing it back —
    /// completing the write would discard whatever the other writer put there.
    StoreChangedUnderUs {
        path: PathBuf,
        /// The file is gone entirely, rather than merely different.
        vanished: bool,
    },
    /// `--store <name>` named a central store that doesn't exist.
    NoSuchStore {
        name: String,
        known: Vec<String>,
    },
    /// `--store-dir <path>` pointed somewhere that isn't a store.
    NoStoreAtDir(PathBuf),
    /// A store name that can't be a directory component.
    BadStoreName(String),
}

impl std::fmt::Display for LayoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LayoutError::NoRecipientsFile => {
                let known = list_central_stores();
                write!(
                    f,
                    "no `{ENVSTOW_DIR}` found in this directory or any parent \
                     (run `envstow init` first)"
                )?;
                if !known.is_empty() {
                    // They have central stores — most likely they meant one of them and are
                    // simply outside a repo that points at it. Naming them turns a dead end
                    // into a next step.
                    write!(
                        f,
                        "\n\x20  Central stores on this machine: {}\n\
                         \x20  Use one with `envstow --store <name> ...`",
                        known.join(", ")
                    )?;
                }
                Ok(())
            }
            LayoutError::NoStore(p) => {
                write!(f, "no store file at {}", p.display())
            }
            LayoutError::Io(e) => write!(f, "{e}"),
            LayoutError::NoIdentity(p) => write!(
                f,
                "no identity (private key) at {} — run `envstow init` or set $ENVSTOW_IDENTITY",
                p.display()
            ),
            LayoutError::Empty(what) => write!(f, "{what} is empty"),
            LayoutError::FormatTooNew { found } => write!(
                f,
                "this store uses format {found}, but your envstow only understands format \
                 {FORMAT_VERSION}.\n\
                 A teammate wrote it with a newer envstow. Update yours to read it:\n\
                 \x20  {REPO_URL}"
            ),
            LayoutError::FormatWouldDowngrade { found } => write!(
                f,
                "refusing to write — this store is format {found} and your envstow writes format \
                 {FORMAT_VERSION}.\n\
                 Writing would downgrade it and break it for teammates on a newer envstow. \
                 Update yours first:\n\
                 \x20  {REPO_URL}"
            ),
            LayoutError::BadFormatHeader => write!(
                f,
                "the store's `{}` header is malformed — the file looks truncated or corrupted. \
                 Restore it from a backup, or from git history if the store is committed \
                 (`git checkout -- {ENVSTOW_DIR}`).",
                FORMAT_PREFIX.trim_end()
            ),
            // A committed file that redirects where secrets come from is a change one person
            // makes and everyone else inherits on the next pull — silently, since a store found
            // by the walk looks like a perfectly good answer. envstow no longer follows these.
            // The message explains the situation and hands the coordination back to the humans:
            // how a team shares an external store is a conversation, not something a file in the
            // repo can decide for everyone.
            LayoutError::PointerUnsupported { from, name } => {
                let store = match name {
                    Some(n) => format!("the external store '{n}'"),
                    None => "an external store".to_string(),
                };
                write!(
                    f,
                    "{} is a FILE saying this project's secrets live in {store}.\n\
                     \x20 envstow no longer follows these — a committed file that redirects \
                     where secrets\n\
                     \x20 come from silently changes them for everyone on the next pull.\n\
                     \n\
                     \x20  If you HAVE that store, name it per command (nothing to commit):\n\
                     \x20    envstow --store <name> <command>     …or export ENVSTOW_STORE=<name>\n\
                     \x20    envstow store                        …lists the stores you have\n\
                     \x20  If you DON'T have it, ask whoever set this up to share it — and agree \
                     with\n\
                     \x20  them how you'll keep it in sync, since git won't do it for you.\n\
                     \x20  If this project's secrets should live IN THE REPO (simplest for a \
                     team):\n\
                     \x20    rm {} && envstow init",
                    from.display(),
                    from.display()
                )
            }
            LayoutError::NoSuchStore { name, known } => {
                write!(f, "no central store named '{name}'.")?;
                if known.is_empty() {
                    write!(
                        f,
                        "\n\x20  There are no central stores yet — create one with \
                         `envstow init --store {name}`."
                    )
                } else {
                    write!(f, "\n\x20  Known stores: {}", known.join(", "))
                }
            }
            LayoutError::NoStoreAtDir(p) => write!(
                f,
                "no `{RECIPIENTS_NAME}` file in {} — that directory isn't an envstow store.\n\
                 \x20  Create one there with `envstow init --store-dir {}`.",
                p.display(),
                p.display()
            ),
            LayoutError::BadStoreName(n) => {
                write!(f, "invalid store name '{n}' (use letters, digits, - or _)")
            }
            // Refusing costs the user one retype. Proceeding costs someone else their secret,
            // with nothing to indicate it happened — so this errors rather than warns.
            LayoutError::StoreChangedUnderUs { path, vanished } => {
                if *vanished {
                    write!(
                        f,
                        "the store was deleted while this command was running:\n\
                         \x20   {}\n\
                         \x20 Nothing was written. If that was a sync client mid-update, wait for \
                         it to\n\
                         \x20 settle and try again; if someone removed the store, get a current \
                         copy first.",
                        path.display()
                    )
                } else {
                    write!(
                        f,
                        "someone else changed this store while your command was running, so \
                         writing\n\
                         \x20 now would silently discard their change:\n\
                         \x20   {}\n\
                         \n\
                         \x20 Nothing was written — your change is the one that didn't happen. \
                         Re-run the\n\
                         \x20 same command and it will apply on top of theirs.\n\
                         \x20 (Every envstow write rewrites the whole store, so \"last one wins\" \
                         would\n\
                         \x20  quietly drop a secret. Git refuses the equivalent push; a shared \
                         folder\n\
                         \x20  can't, so envstow checks.)",
                        path.display()
                    )
                }
            }
        }
    }
}

impl std::error::Error for LayoutError {}

/// Resolved paths for a store: the recipients file and the encrypted store beside it, plus
/// where the store root came from so commands can report it.
pub struct Paths {
    pub recipients: PathBuf,
    pub store: PathBuf,
    pub source: StoreSource,
}

/// Resolve the store root for `sel` and derive the paths for `profile` inside it. Does not
/// require the profile's store file to exist yet (init and `profile create` create it).
/// All profiles of a store share its one `recipients` file.
pub fn locate_in(sel: &StoreSelector, profile: &str) -> Result<Paths, LayoutError> {
    let (root, source) = resolve_root(sel)?;
    Ok(Paths {
        recipients: root.join(RECIPIENTS_NAME),
        store: root.join(format!("{profile}.enc")),
        source,
    })
}

/// [`locate_in`] with the default selector — walk up from the CWD. Kept for the call sites that
/// have no selector of their own.
pub fn locate(profile: &str) -> Result<Paths, LayoutError> {
    locate_in(&StoreSelector::Discover, profile)
}

/// The store root, for enumerating profiles.
pub fn store_root(sel: &StoreSelector) -> Result<PathBuf, LayoutError> {
    resolve_root(sel).map(|(root, _)| root)
}

/// The store root discovered by walking up from the CWD.
pub fn repo_root() -> Result<PathBuf, LayoutError> {
    store_root(&StoreSelector::Discover)
}

/// List the profile names present in a store root (from `<root>/*.enc`). Each `<name>.enc` is
/// the profile `<name>` (so `default.enc` → `default`). Sorted and de-duplicated.
pub fn list_profiles(root: &Path) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for e in entries.flatten() {
            let fname = e.file_name();
            let fname = fname.to_string_lossy();
            if let Some(stem) = fname.strip_suffix(".enc") {
                names.push(stem.to_string());
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

/// envstow's per-user config directory: `~/.config/envstow` (`%APPDATA%\envstow` on Windows).
/// Holds the identity key and, under `stores/`, any central stores.
pub fn config_dir() -> PathBuf {
    let base = if cfg!(windows) {
        env::var_os("APPDATA").map(PathBuf::from)
    } else {
        env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    };
    base.unwrap_or_else(|| PathBuf::from(".")).join("envstow")
}

/// Path to the identity (private key) file: `$ENVSTOW_IDENTITY` or the per-user config path.
pub fn identity_path() -> PathBuf {
    if let Some(p) = env::var_os("ENVSTOW_IDENTITY") {
        return PathBuf::from(p);
    }
    config_dir().join("identity.txt")
}

/// Warn (once per invocation, to stderr) if the identity private key is readable by group or
/// other. envstow creates it `0600`, but permissions drift — a copy, a restore from backup, or a
/// loose umask can leave the key world-readable, and anyone who can read it decrypts every store
/// you can. We warn rather than refuse (unlike `ssh`) so a permission slip can't lock you out of
/// your own secrets; the message says exactly how to fix it. Never prints key contents.
#[cfg(unix)]
fn warn_if_identity_perms_loose(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode();
        // Any group/other bit set (0o077) means someone besides the owner can read it.
        if mode & 0o077 != 0 {
            eprintln!(
                "⚠️  envstow: your identity key is readable by others (mode {:o}) — {}\n\
                 \x20  Anyone who can read it can decrypt every store you have access to. Fix it:\n\
                 \x20    chmod 600 {}",
                mode & 0o777,
                path.display(),
                path.display()
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_if_identity_perms_loose(_path: &Path) {
    // Windows: the key lives under %APPDATA%, which is already per-user; no POSIX mode to check.
}

/// Read every identity secret string (`AGE-SECRET-KEY-...`) from the identity file, post-quantum
/// keys first.
///
/// One file can hold several keys. The usual case is a PQ key added by `envstow keygen` next to
/// the legacy X25519 key from before 0.3.0: the PQ key opens migrated stores, and the legacy key
/// must stay because it still opens unmigrated stores and every old commit. Order matters to
/// callers that want ONE key (`pubkey`, `init`): the first entry is the primary key.
///
/// The file may be an age-keygen-style file with `# ` comment lines. If it has no
/// `AGE-SECRET-KEY-` line at all, the first non-comment line is returned so the caller reports it
/// as an unparseable identity rather than a missing one.
pub fn read_identity_secrets() -> Result<Vec<String>, LayoutError> {
    let path = identity_path();
    warn_if_identity_perms_loose(&path);
    let raw = fs::read_to_string(&path).map_err(|_| LayoutError::NoIdentity(path.clone()))?;
    let keys: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|t| t.starts_with("AGE-SECRET-KEY-"))
        .collect();
    if !keys.is_empty() {
        let (pq, legacy): (Vec<&str>, Vec<&str>) = keys
            .into_iter()
            .partition(|t| t.starts_with("AGE-SECRET-KEY-PQ-"));
        return Ok(pq.into_iter().chain(legacy).map(str::to_string).collect());
    }
    raw.lines()
        .map(str::trim)
        .find(|t| !t.is_empty() && !t.starts_with('#'))
        .map(|t| vec![t.to_string()])
        .ok_or(LayoutError::Empty("identity file"))
}

/// Append another secret key to the EXISTING identity file, keeping every key already in it.
/// Used to add a post-quantum key beside a legacy one; never replaces anything, since an old key
/// is still the only thing that opens old commits. Re-applies owner-only permissions.
pub fn append_identity(secret: &str) -> Result<PathBuf, LayoutError> {
    let path = identity_path();
    let mut raw = fs::read_to_string(&path).map_err(|_| LayoutError::NoIdentity(path.clone()))?;
    if !raw.is_empty() && !raw.ends_with('\n') {
        raw.push('\n');
    }
    raw.push_str(
        "# post-quantum key added by envstow — keep the key(s) above: they open older stores.\n",
    );
    raw.push_str(secret);
    raw.push('\n');
    let result = fs::write(&path, raw.as_bytes()).map_err(|e| LayoutError::Io(e.to_string()));
    raw.zeroize();
    result?;
    set_owner_only(&path)?;
    Ok(path)
}

/// Write a new identity file with the given secret string, creating parent dirs. On Unix the
/// file is created mode 0600. Refuses to overwrite an existing identity.
pub fn write_new_identity(secret: &str) -> Result<PathBuf, LayoutError> {
    let path = identity_path();
    if path.exists() {
        return Err(LayoutError::Io(format!(
            "identity already exists at {} — refusing to overwrite",
            path.display()
        )));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| LayoutError::Io(e.to_string()))?;
    }
    let contents = format!("{IDENTITY_HEADER}\n{secret}\n");
    fs::write(&path, contents).map_err(|e| LayoutError::Io(e.to_string()))?;
    set_owner_only(&path)?;
    Ok(path)
}

/// The header line envstow writes at the top of an identity file.
const IDENTITY_HEADER: &str = "# envstow age identity — PRIVATE. Never commit or share.";

/// Make `secret` the CURRENT key of the existing identity file: write it at the top, and keep
/// every key already there below a dated `# retired` comment. Used by `rotate-key --new`.
///
/// Old keys are kept on purpose. They are the only keys that open old commits, and they still
/// open every store not yet moved to the new key. [`read_identity_secrets`] returns PQ keys in
/// file order, so the new key becomes the primary one (`pubkey`, `rotate-key`).
///
/// The file is replaced atomically — a temp file created owner-only (0600 on Unix) from the start,
/// then renamed over the old one — so a crash can't leave a half-written identity, and the keys are
/// never readable by others even briefly. No backup copy is made: that would be one more copy of
/// every private key on disk.
pub fn rotate_identity(secret: &str) -> Result<PathBuf, LayoutError> {
    let path = identity_path();
    let mut old = fs::read_to_string(&path).map_err(|_| LayoutError::NoIdentity(path.clone()))?;
    let mut contents = format!(
        "{IDENTITY_HEADER}\n{secret}\n# retired {} by `envstow rotate-key` — the keys below open \
         older versions only.\n",
        today_utc()
    );
    for line in old.lines() {
        if line.trim() != IDENTITY_HEADER {
            contents.push_str(line);
            contents.push('\n');
        }
    }
    old.zeroize();
    let result = write_owner_only_atomic(&path, contents.as_bytes());
    contents.zeroize();
    result.map(|()| path)
}

/// Write `bytes` to `path` via a temp file that is owner-only from creation, then rename it over
/// `path`. The rename is atomic on the same filesystem.
fn write_owner_only_atomic(path: &Path, bytes: &[u8]) -> Result<(), LayoutError> {
    use std::io::Write as _;
    let io = |e: std::io::Error| LayoutError::Io(e.to_string());
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    let _ = fs::remove_file(&tmp); // a leftover from an interrupted run
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = opts.open(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()
    });
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(io(e));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        io(e)
    })?;
    set_owner_only(path)
}

/// Today's date (UTC) as `YYYY-MM-DD`, for the `# retired` comment. Civil-from-days conversion
/// (Howard Hinnant's algorithm) so the crate needs no date dependency.
fn today_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    civil_date((secs / 86_400) as i64)
}

fn civil_date(days_since_epoch: i64) -> String {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(unix)]
fn set_owner_only(path: &Path) -> Result<(), LayoutError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| LayoutError::Io(e.to_string()))
}

#[cfg(not(unix))]
fn set_owner_only(_path: &Path) -> Result<(), LayoutError> {
    // Windows ACLs are not adjusted here; APPDATA is already per-user.
    Ok(())
}

/// Parse the recipients file text into ordered [`Recipient`] entries.
///
/// Format: one recipient per line, `age1...` optionally followed by `# Label`. Blank lines and
/// full-line `#` comments are ignored. Any line whose first token isn't `age1...` is skipped
/// (keeps the file forgiving of stray notes).
pub fn parse_recipients(text: &str) -> Vec<Recipient> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        // Split off an inline `# label` comment.
        let (keypart, labelpart) = match t.split_once('#') {
            Some((k, l)) => (k.trim(), Some(l.trim().to_string())),
            None => (t, None),
        };
        let key = keypart.split_whitespace().next().unwrap_or("");
        if !key.starts_with("age1") {
            continue;
        }
        out.push(Recipient {
            key: key.to_string(),
            label: labelpart.filter(|s| !s.is_empty()),
        });
    }
    out
}

/// Render recipients back to file text, preserving labels as trailing `# Label` comments.
pub fn render_recipients(recipients: &[Recipient]) -> String {
    let mut s = String::from(
        "# envstow recipients — age PUBLIC keys that can decrypt the store.\n\
         # One `age1pq1...` (post-quantum) or legacy `age1...` key per line; add a `# Name` label.\n\
         # After editing, run `envstow reencrypt` (or add/remove-recipient) to re-key the store.\n",
    );
    for r in recipients {
        match &r.label {
            Some(l) => s.push_str(&format!("{}  # {}\n", r.key, l)),
            None => s.push_str(&format!("{}\n", r.key)),
        }
    }
    s
}

/// Read + parse the recipients file at `path`.
pub fn read_recipients(path: &Path) -> Result<Vec<Recipient>, LayoutError> {
    let text = fs::read_to_string(path).map_err(|e| LayoutError::Io(e.to_string()))?;
    Ok(parse_recipients(&text))
}

/// Read just the format version of an existing store, without reading it as a store. Used by the
/// write guard, which must inspect a file it may be about to refuse. A store that doesn't exist
/// yet (init, `profile create`) has no format to conflict with.
fn store_format(path: &Path) -> Result<Option<u32>, LayoutError> {
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = fs::read(path).map_err(|e| LayoutError::Io(e.to_string()))?;
    let (version, _) = split_format_header(&bytes)?;
    Ok(Some(version))
}

/// A fingerprint of the store file as it was read, carried through a read-modify-write cycle so
/// the write can tell whether anyone else changed the file in between.
///
/// Every envstow write is read-modify-write: decrypt the whole store, change one key, re-encrypt
/// the whole thing. Two people doing that at once against the same shared folder means the second
/// write silently discards the first person's change — they had already decrypted the old
/// contents before it existed. Git refuses the equivalent push and makes you pull; a synced folder
/// has no such gate, so envstow provides one.
///
/// Content-based rather than mtime-based on purpose. Sync clients (Drive, Dropbox, Syncthing)
/// rewrite files with timestamps that don't reflect edit order, some restore an older mtime
/// wholesale, and coarse filesystem timestamp resolution can make two writes a second apart look
/// identical. The bytes can't lie about whether the file changed.
///
/// `None` means the file did not exist when read — the write then requires it to still not exist,
/// which is what makes two concurrent `init`s or `profile create`s safe.
///
/// Holds the ciphertext bytes themselves rather than a hash. A store is a few hundred bytes to a
/// few kilobytes and is already read into memory twice on every write, so hashing would buy
/// nothing but a dependency — and this crate deliberately keeps to three (see `cli`). The bytes
/// are ciphertext, already public; this is a change detector, not a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreVersion(Option<Vec<u8>>);

impl StoreVersion {
    /// Fingerprint whatever is at `path` right now (absent counts, as `None`).
    pub fn read(path: &Path) -> Result<StoreVersion, LayoutError> {
        match fs::read(path) {
            Ok(bytes) => Ok(StoreVersion(Some(bytes))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StoreVersion(None)),
            Err(e) => Err(LayoutError::Io(e.to_string())),
        }
    }

    /// The age ciphertext from the bytes this version captured, format header verified and
    /// stripped — the same contract as [`read_store`], but without a second read of the file.
    /// Lets a read-modify-write cycle decrypt exactly the bytes it will later check against.
    pub fn split_ciphertext(&self, path: &Path) -> Result<Vec<u8>, LayoutError> {
        let Some(bytes) = &self.0 else {
            return Err(LayoutError::NoStore(path.to_path_buf()));
        };
        let (version, ciphertext) = split_format_header(bytes)?;
        if version > FORMAT_VERSION {
            return Err(LayoutError::FormatTooNew { found: version });
        }
        Ok(ciphertext.to_vec())
    }
}

/// Write the encrypted store with this binary's format header, creating `.envstow/` if needed.
///
/// Refuses to overwrite a store written in a NEWER format: an old binary re-encrypting a newer
/// store would silently downgrade it and break every teammate who has already updated. The read
/// guard alone can't catch this — by the time anyone reads it, the damage is committed.
///
/// `expected` is the fingerprint taken when this cycle read the store. If the file no longer
/// matches, someone else wrote it in between and this write would silently drop their change, so
/// it is refused. Pass `None` to skip the check — for writes that aren't modifying prior contents
/// (creating a store from scratch), where there is nothing to lose.
pub fn write_store(
    path: &Path,
    ciphertext: &[u8],
    expected: Option<&StoreVersion>,
) -> Result<(), LayoutError> {
    if let Some(found) = store_format(path)? {
        if found > FORMAT_VERSION {
            return Err(LayoutError::FormatWouldDowngrade { found });
        }
    }
    if let Some(expected) = expected {
        let current = StoreVersion::read(path)?;
        if &current != expected {
            return Err(LayoutError::StoreChangedUnderUs {
                path: path.to_path_buf(),
                vanished: current.0.is_none(),
            });
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| LayoutError::Io(e.to_string()))?;
    }
    let mut out = format!("{FORMAT_PREFIX}{}\n", format_for(ciphertext)).into_bytes();
    out.extend_from_slice(ciphertext);
    fs::write(path, out).map_err(|e| LayoutError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_labeled_recipients() {
        let text = "# header comment\n\
                    age1aaa   # Alice\n\
                    age1bbb\n\
                    \n\
                    age1ccc # CI runner\n\
                    not-a-key should be skipped\n";
        let r = parse_recipients(text);
        assert_eq!(
            r,
            vec![
                Recipient {
                    key: "age1aaa".into(),
                    label: Some("Alice".into())
                },
                Recipient {
                    key: "age1bbb".into(),
                    label: None
                },
                Recipient {
                    key: "age1ccc".into(),
                    label: Some("CI runner".into())
                },
            ]
        );
    }

    #[test]
    fn render_then_parse_roundtrips() {
        let recips = vec![
            Recipient {
                key: "age1aaa".into(),
                label: Some("Alice".into()),
            },
            Recipient {
                key: "age1bbb".into(),
                label: None,
            },
        ];
        let text = render_recipients(&recips);
        assert_eq!(parse_recipients(&text), recips);
    }

    #[test]
    fn civil_date_matches_known_days() {
        assert_eq!(civil_date(0), "1970-01-01");
        assert_eq!(civil_date(11_016), "2000-02-29");
        assert_eq!(civil_date(20_437), "2025-12-15");
        assert_eq!(civil_date(-1), "1969-12-31");
    }

    #[test]
    fn identity_path_respects_env_override() {
        // Save/restore so we don't disturb other tests' environment assumptions.
        let prev = env::var_os("ENVSTOW_IDENTITY");
        env::set_var("ENVSTOW_IDENTITY", "/tmp/custom-identity.txt");
        assert_eq!(identity_path(), PathBuf::from("/tmp/custom-identity.txt"));
        match prev {
            Some(v) => env::set_var("ENVSTOW_IDENTITY", v),
            None => env::remove_var("ENVSTOW_IDENTITY"),
        }
    }

    #[test]
    fn skips_blank_and_comment_lines() {
        assert!(parse_recipients("\n\n#only comments\n#age1notreal\n").is_empty());
    }

    #[test]
    fn headerless_store_is_format_1() {
        // Every store written before the header existed begins with age's own line. These must
        // keep working untouched — that's what makes the header a silent, migration-free rollout.
        let legacy = b"age-encryption.org/v1\n-----> X25519 abc\npayload";
        let (version, ciphertext) = split_format_header(legacy).unwrap();
        assert_eq!(version, 1, "absent header means format 1");
        assert_eq!(
            ciphertext, legacy,
            "ciphertext must be passed through whole"
        );
    }

    #[test]
    fn header_is_split_from_the_ciphertext() {
        let stored = b"envstow-format: 1\nage-encryption.org/v1\npayload";
        let (version, ciphertext) = split_format_header(stored).unwrap();
        assert_eq!(version, 1);
        assert_eq!(
            ciphertext, b"age-encryption.org/v1\npayload",
            "the age payload must come back byte-exact, header removed"
        );
    }

    #[test]
    fn a_newer_format_is_reported_not_guessed_at() {
        let future = b"envstow-format: 7\nage-encryption.org/v1\npayload";
        let (version, _) = split_format_header(future).unwrap();
        assert_eq!(
            version, 7,
            "parse must report the real version, not clamp it"
        );
        assert!(version > FORMAT_VERSION, "7 is newer than we understand");
    }

    #[test]
    fn malformed_headers_are_rejected() {
        // Truncated (no newline) and non-numeric versions are corruption, not a format we can
        // reason about — better to say so than to guess.
        for bad in [
            &b"envstow-format: 1"[..],
            &b"envstow-format: abc\npayload"[..],
            &b"envstow-format: \npayload"[..],
        ] {
            assert!(
                matches!(split_format_header(bad), Err(LayoutError::BadFormatHeader)),
                "should reject malformed header: {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn a_write_is_refused_when_the_store_changed_since_it_was_read() {
        // The shared-folder race: two people run `envstow set` at once. Both decrypt the same
        // store; the second to write would re-encrypt contents that predate the first's change,
        // silently dropping it. Git refuses the equivalent push — a synced folder can't, so the
        // check lives here.
        let dir = env::temp_dir().join(format!("envstow-cw-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = dir.join("default.enc");

        write_store(&store, b"age-encryption.org/v1\nfirst", None).unwrap();
        // What our command read when it started.
        let ours = StoreVersion::read(&store).unwrap();
        // Someone else completes a write in the meantime.
        write_store(&store, b"age-encryption.org/v1\ntheirs", None).unwrap();

        let err = write_store(&store, b"age-encryption.org/v1\nours", Some(&ours)).unwrap_err();
        assert!(
            matches!(
                err,
                LayoutError::StoreChangedUnderUs {
                    vanished: false,
                    ..
                }
            ),
            "a changed store must refuse the write, got {err:?}"
        );
        assert_eq!(
            fs::read(&store).unwrap(),
            // Fake ciphertext with no PQ stanza, so it was written in the legacy format.
            format!("{FORMAT_PREFIX}{LEGACY_FORMAT_VERSION}\nage-encryption.org/v1\ntheirs")
                .into_bytes(),
            "the refused write must leave THEIR change intact"
        );

        // Re-reading and retrying is the documented fix, and it must work.
        let fresh = StoreVersion::read(&store).unwrap();
        write_store(&store, b"age-encryption.org/v1\nmerged", Some(&fresh)).unwrap();

        // A store that vanished mid-cycle is reported distinctly — "someone deleted it" needs
        // different advice from "someone changed it".
        let gone = dir.join("gone.enc");
        write_store(&gone, b"age-encryption.org/v1\nx", None).unwrap();
        let before = StoreVersion::read(&gone).unwrap();
        fs::remove_file(&gone).unwrap();
        let err = write_store(&gone, b"age-encryption.org/v1\ny", Some(&before)).unwrap_err();
        assert!(
            matches!(err, LayoutError::StoreChangedUnderUs { vanished: true, .. }),
            "a deleted store is its own case, got {err:?}"
        );

        // Creating from scratch: the guard requires it to still be absent, so two concurrent
        // `init`s can't have the second silently clobber the first.
        let fresh_path = dir.join("new.enc");
        let absent = StoreVersion::read(&fresh_path).unwrap();
        write_store(&fresh_path, b"age-encryption.org/v1\na", None).unwrap();
        let err = write_store(&fresh_path, b"age-encryption.org/v1\nb", Some(&absent)).unwrap_err();
        assert!(
            matches!(err, LayoutError::StoreChangedUnderUs { .. }),
            "an expected-absent store that now exists must refuse, got {err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_conflict_message_says_nothing_was_written_and_what_to_do() {
        // Someone hitting this is mid-task and needs two facts fast: their change did NOT land,
        // and re-running is the fix. Anything vaguer invites a destructive workaround.
        let changed = LayoutError::StoreChangedUnderUs {
            path: PathBuf::from("/shared/default.enc"),
            vanished: false,
        }
        .to_string();
        assert!(
            changed.contains("Nothing was written"),
            "must say their change didn't land: {changed}"
        );
        assert!(changed.contains("Re-run"), "must give the fix: {changed}");
        assert!(
            changed.contains("/shared/default.enc"),
            "must name the store: {changed}"
        );

        let vanished = LayoutError::StoreChangedUnderUs {
            path: PathBuf::from("/shared/default.enc"),
            vanished: true,
        }
        .to_string();
        assert!(
            vanished.contains("deleted"),
            "a vanished store gets its own explanation: {vanished}"
        );
    }

    #[test]
    fn write_store_refuses_to_downgrade_a_newer_store() {
        // No CLI path reaches this today — set/delete both decrypt first, so the READ guard
        // fires before this one. It's a backstop: it makes downgrade-safety a property of the
        // layout layer, so a future command that writes without reading first can't silently
        // break a newer teammate's store. Tested here because only a unit test can reach it.
        let dir = env::temp_dir().join(format!("envstow-fmt-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let store = dir.join("future.enc");
        fs::write(&store, b"envstow-format: 42\nage-encryption.org/v1\n").unwrap();

        let err = write_store(&store, b"age-encryption.org/v1\nnew", None).unwrap_err();
        assert!(
            matches!(err, LayoutError::FormatWouldDowngrade { found: 42 }),
            "should refuse, got {err:?}"
        );
        assert_eq!(
            fs::read(&store).unwrap(),
            b"envstow-format: 42\nage-encryption.org/v1\n",
            "the refused write must leave the file untouched"
        );

        // A store at our own format is fine to overwrite, and gets the header back — the format
        // that matches the new ciphertext (legacy here: the fake payload has no PQ stanza).
        let ours = dir.join("ours.enc");
        fs::write(&ours, format!("{FORMAT_PREFIX}{FORMAT_VERSION}\nold")).unwrap();
        write_store(&ours, b"age-encryption.org/v1\nnew", None).unwrap();
        assert_eq!(
            fs::read(&ours).unwrap(),
            format!("{FORMAT_PREFIX}{LEGACY_FORMAT_VERSION}\nage-encryption.org/v1\nnew")
                .into_bytes()
        );
    }

    #[test]
    fn the_written_format_follows_the_key_kind() {
        use crate::crypto;
        let dir = env::temp_dir().join(format!("envstow-fmt-kind-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let (pq, _) = crypto::generate_keypair();
        let (legacy, _) = crypto::legacy_keypair_for_tests();
        for (key, want) in [(pq, FORMAT_VERSION), (legacy, LEGACY_FORMAT_VERSION)] {
            let ct = crypto::encrypt(b"X=1\n", &[crypto::parse_recipient(&key).unwrap()]).unwrap();
            let store = dir.join(format!("{want}.enc"));
            write_store(&store, &ct, None).unwrap();
            assert_eq!(store_format(&store).unwrap(), Some(want));
            // And it reads back: format 3 is within what this binary understands.
            assert_eq!(
                StoreVersion::read(&store)
                    .unwrap()
                    .split_ciphertext(&store)
                    .unwrap(),
                ct
            );
        }
        let _ = fs::remove_dir_all(&dir);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_legacy_pointer_name_is_read_for_the_message_only() {
        // Not resolution — these files are never followed. The name just makes the "this project
        // uses an external store" error concrete, so it's read past comments and blanks the way
        // the old writer emitted them.
        assert_eq!(parse_pointer_name("store: acme\n").as_deref(), Some("acme"));
        assert_eq!(
            parse_pointer_name("# a note\n\nstore:  acme  \n").as_deref(),
            Some("acme")
        );
    }

    #[test]
    fn an_illegible_pointer_yields_no_name_rather_than_a_guess() {
        // A name that isn't a safe directory component must not come back — the error prints it,
        // and `store: ../../etc` should never be echoed as though envstow would go there.
        for bad in [
            "",                     // empty file
            "\n\n",                 // only blanks
            "# just a comment\n",   // no field
            "acme\n",               // bare name, no `store:` key
            "store:\n",             // key with no value
            "store: ../../etc\n",   // path traversal in a name
            "store: has spaces\n",  // not a valid directory component
            "gitdir: /somewhere\n", // right shape, wrong tool
        ] {
            assert_eq!(
                parse_pointer_name(bad),
                None,
                "should not extract a name from {bad:?}"
            );
        }
    }

    #[test]
    fn store_names_cannot_escape_the_stores_directory() {
        // A name becomes one directory component under `stores/`. Anything that could climb out
        // of it, or name a different file, must be refused before it reaches the filesystem.
        assert!(valid_store_name("acme"));
        assert!(valid_store_name("my-store_2"));
        for bad in ["", "..", "a/b", "../etc", "a b", ".hidden", "a.enc"] {
            assert!(!valid_store_name(bad), "should reject store name {bad:?}");
        }
    }

    #[test]
    fn stores_live_beside_the_identity_not_with_it() {
        // The separation is deliberate (see STORES_SUBDIR): one directory must not be enough to
        // both decrypt and hold the ciphertext. If someone "simplifies" this later, this fails.
        let ident = config_dir().join("identity.txt");
        let stores = central_stores_dir();
        assert_ne!(
            stores,
            ident.parent().unwrap(),
            "central stores must NOT sit in the same directory as the identity key"
        );
        assert!(
            stores.starts_with(config_dir()),
            "but they should still live under the one envstow config dir"
        );
    }

    #[test]
    fn an_explicit_selection_never_falls_back_to_the_walk() {
        // The safety property of resolve_root: naming a store that isn't there is an error, not
        // an invitation to go looking. Silently walking could hand back a DIFFERENT store than
        // the one asked for.
        let missing = env::temp_dir().join("envstow-definitely-not-a-store");
        let err = resolve_root(&StoreSelector::Dir(missing.clone())).unwrap_err();
        assert!(
            matches!(err, LayoutError::NoStoreAtDir(_)),
            "a --store-dir with no recipients must fail, got {err:?}"
        );

        let err = resolve_root(&StoreSelector::Named("nope-not-real-store".into())).unwrap_err();
        assert!(
            matches!(err, LayoutError::NoSuchStore { .. }),
            "an unknown --store must fail, got {err:?}"
        );
    }

    #[test]
    fn store_errors_say_what_to_do_next() {
        // These messages ARE the feature for anyone who mistypes a store name or clones a repo
        // whose central store they don't have yet.
        // The legacy-pointer error is the one a teammate meets after pulling a repo that still
        // carries one. It has to explain WHY envstow won't follow it (or it reads as a bug),
        // and hand the sync question back to the people involved.
        let legacy = LayoutError::PointerUnsupported {
            from: PathBuf::from("/repo/.envstow"),
            name: Some("acme".into()),
        }
        .to_string();
        assert!(legacy.contains("acme"), "names the store: {legacy}");
        assert!(
            legacy.contains("/repo/.envstow"),
            "names the file: {legacy}"
        );
        assert!(
            legacy.contains("no longer follows"),
            "says this is deliberate, not broken: {legacy}"
        );
        assert!(
            legacy.matches("If you").count() >= 2,
            "routes by what the reader was trying to do: {legacy}"
        );
        assert!(
            legacy.contains("--store") && legacy.contains("&& envstow init"),
            "gives both the per-command route and the move-into-the-repo route: {legacy}"
        );
        // With no legible name it must still be a complete instruction, not a half-sentence.
        let anon = LayoutError::PointerUnsupported {
            from: PathBuf::from("/repo/.envstow"),
            name: None,
        }
        .to_string();
        assert!(
            anon.contains("an external store") && anon.contains("--store"),
            "an unreadable pointer still gets actionable advice: {anon}"
        );

        let unknown = LayoutError::NoSuchStore {
            name: "typo".into(),
            known: vec!["acme".into(), "side".into()],
        }
        .to_string();
        assert!(
            unknown.contains("acme, side"),
            "lists what DOES exist, so a typo is obvious: {unknown}"
        );
    }

    #[test]
    fn format_errors_name_the_version_and_the_repo() {
        // The message IS the feature: it must say what to do, not just what went wrong.
        let too_new = LayoutError::FormatTooNew { found: 2 }.to_string();
        assert!(too_new.contains("format 2"), "names the found version");
        assert!(too_new.contains(REPO_URL), "points at the repo: {too_new}");

        let downgrade = LayoutError::FormatWouldDowngrade { found: 2 }.to_string();
        assert!(
            downgrade.contains("refusing to write"),
            "leads with refusal"
        );
        assert!(downgrade.contains(REPO_URL), "points at the repo");
    }
}
