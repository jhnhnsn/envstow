//! envstow — an age-encrypted key-value store committed to the repo, decrypted with each user's
//! own age key, surfaced by NAME so neither a human nor an agent has to paste a literal secret
//! value onto a command line.
//!
//! Commands:
//!   envstow get <NAME> [--show]     Resolve one secret by name (masked under an agent).
//!   envstow set <NAME> [--clipboard] Store a value from stdin, or the OS clipboard.
//!   envstow delete <NAME>           Remove one secret and re-encrypt (then rotate!).
//!   envstow unlock                  Interactive subshell with the whole env set; `exit` locks.
//!   envstow run [--only A,B] -- <c> Run one command with all — or only the named — secrets.
//!   envstow env [--off]             Emit eval-able exports/unsets for the CURRENT shell (guarded).
//!   envstow refresh                 Emit `unset` lines for secrets that left the store (eval it).
//!   envstow shell-init              Print the optional shell wrapper to source from your rc.
//!   envstow status                  Show unlock state, profile, and loaded secret NAMES.
//!   envstow upgrade [--check|--yes] Check for / install a newer envstow.
//!   envstow scan-leak               PostToolUse hook: block tool output containing a live value.
//!   envstow init [--store <name>]   Generate an identity, add self as recipient, create store.
//!   envstow store                   Show which store is in effect (and why); list central ones.
//!   envstow pubkey                  Print your age public key (share it to be added).
//!   envstow add-recipient <age1..>  Add a recipient and re-encrypt the store.
//!   envstow remove-recipient <k|nm> Remove a recipient and re-encrypt (then rotate!).
//!   envstow list-recipients         List recipients; check each profile was encrypted to them.
//!   envstow reencrypt               Re-encrypt the store to the current recipients file.
//!   envstow --version               Print the version.
//!   envstow -h | --help
//!
//! Design notes:
//!   * All crypto is the `age` crate (see `crypto`). No external CLI is invoked.
//!   * Plaintext lives only in this process's memory and any child's environment. It is never
//!     written to disk. Buffers are zeroized once no longer needed.
//!   * `get` never prints a value unless the output is safe (not captured by an agent) or the
//!     human explicitly passes `--show`.

use std::env;
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::process::Command;

use zeroize::Zeroize;

mod agent;
mod cli;
mod crypto;
mod error;
mod layout;
mod leakscan;
mod secrets;
mod selfupdate;
mod session;
mod store;

use agent::{mask, masked_preview, under_agent};
use cli::{parse_simple, resolve_target};
use error::AppError;
use layout::Recipient;
use store::{change_recipients, encrypt_payload, load_secrets_in, reencrypt_store, write_secrets};

/// A command's result: `Ok(())` on success, or an [`AppError`] carrying the message and exit code.
type Cmd = Result<(), AppError>;

fn main() {
    let mut args: Vec<String> = env::args().skip(1).collect();
    // Allow `--profile <name>` (or `--profile=<name>`) as a GLOBAL flag before the subcommand,
    // e.g. `envstow --profile prod set X`. We lift it into ENVSTOW_PROFILE so the per-command
    // resolve_profile() picks it up, then drop it from args so dispatch sees the subcommand.
    // Also accept `--store` / `--store-dir` here, same treatment: lifted into the environment
    // so the per-command resolve_store() sees them wherever they were written. Looping lets
    // them combine, e.g. `envstow --store acme --profile prod get X`.
    while let Some(first) = args.first().cloned() {
        let lift = |var: &str, args: &mut Vec<String>| {
            if args.len() >= 2 {
                env::set_var(var, &args[1]);
                args.drain(0..2);
                true
            } else {
                false
            }
        };
        let consumed = match first.as_str() {
            "--profile" => lift("ENVSTOW_PROFILE", &mut args),
            "--store" => lift("ENVSTOW_STORE", &mut args),
            "--store-dir" => lift("ENVSTOW_STORE_DIR", &mut args),
            _ => {
                if let Some(v) = first.strip_prefix("--profile=") {
                    env::set_var("ENVSTOW_PROFILE", v);
                    args.remove(0);
                    true
                } else if let Some(v) = first.strip_prefix("--store=") {
                    env::set_var("ENVSTOW_STORE", v);
                    args.remove(0);
                    true
                } else if let Some(v) = first.strip_prefix("--store-dir=") {
                    env::set_var("ENVSTOW_STORE_DIR", v);
                    args.remove(0);
                    true
                } else {
                    false
                }
            }
        };
        if !consumed {
            break;
        }
    }
    // Commands that print their own output and always succeed (help/version) short-circuit here;
    // everything else returns `Cmd`, and its error is turned into a message + exit code in ONE
    // place below rather than at every failure site.
    let result: Cmd = match args.first().map(String::as_str) {
        Some("-h") | Some("--help") => {
            print_help();
            Ok(())
        }
        Some("-V") | Some("--version") | Some("version") => {
            println!("envstow {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        None => {
            print_help();
            // No subcommand is a usage error (exit 2), but help was already printed, so carry an
            // empty message that main suppresses.
            Err(AppError::usage(""))
        }
        Some("get") => cmd_get(&args[1..]),
        Some("set") => cmd_set(&args[1..]),
        Some("delete") => cmd_delete(&args[1..]),
        // Removed in 0.1.21: `edit` was the one command that parked the whole store's plaintext
        // on disk for an editor session (editor swap/undo files outlive any shred, and it had no
        // agent guard). A tombstone beats "unknown command" for anyone who used it.
        Some("edit") => Err(AppError::msg(
            "`edit` was removed — it wrote the whole store's plaintext to a temp file for your \
             editor,\n  which editors copy into swap/undo files envstow can't clean up.\n  \
             Use `envstow set <NAME>` to add or change (pipe for multi-line values) and \
             `envstow delete <NAME>` to remove.",
        )),
        Some("list") => cmd_list(&args[1..]),
        Some("pubkey") => cmd_pubkey(&args[1..]),
        Some("keygen") => cmd_keygen(&args[1..]),
        Some("rotate-key") => cmd_rotate_key(&args[1..]),
        Some("migrate") => cmd_migrate(&args[1..]),
        Some("unlock") => session::cmd_unlock(&args[1..]),
        Some("run") => session::cmd_run(&args[1..]),
        Some("env") => session::cmd_env(&args[1..]),
        Some("refresh") => session::cmd_refresh(&args[1..]),
        Some("status") => session::cmd_status(&args[1..]),
        Some("shell-init") => session::cmd_shell_init(&args[1..]),
        Some("scan-leak") => leakscan::cmd_scan_leak(&args[1..]),
        // `upgrade` is the canonical name (deno upgrade, rustup self update): "upgrade" means
        // the program itself, while "update" tends to mean the things a program manages (npm
        // update, brew upgrade, rustup update). envstow manages secrets, so `update` is kept
        // free for that sense — and accepted here as an undocumented alias for anyone who used
        // it in 0.1.12, the one release where it was the real name.
        Some("upgrade") | Some("update") => selfupdate::cmd_upgrade(&args[1..]),
        Some("init") => cmd_init(&args[1..]),
        Some("add-recipient") => cmd_add_recipient(&args[1..]),
        Some("remove-recipient") => cmd_remove_recipient(&args[1..]),
        Some("list-recipients") | Some("recipients") => cmd_list_recipients(&args[1..]),
        Some("reencrypt") => cmd_reencrypt(&args[1..]),
        Some("store") => cmd_store(&args[1..]),
        Some("profile") => cmd_profile(&args[1..]),
        Some("profiles") => cmd_profiles(),
        Some(other) => {
            eprintln!("envstow: unknown command '{other}'\n");
            print_help();
            Err(AppError::usage(""))
        }
    };

    let code = match result {
        Ok(()) => 0,
        Err(e) => {
            // Some paths (help, unknown command) already printed and carry an empty message.
            if !e.to_string().is_empty() {
                eprintln!("envstow: {e}");
            }
            e.code()
        }
    };
    std::process::exit(code);
}

// ---------------------------------------------------------------------------
// get
// ---------------------------------------------------------------------------

/// `envstow get <NAME> [--show]` — resolve one secret by name with guarded output.
///
/// Masking policy (see DESIGN.md):
///   * `--show` given → always print the raw value (explicit request).
///   * running under an agent → mask, because the agent captures stdout and we cannot tell
///     "inside $(...)" from "ran bare into the transcript".
///   * stdout is a terminal (human at a shell) → mask; a bare terminal print is rarely wanted.
///   * stdout is a pipe / command substitution (and NOT under an agent) → print the value.
fn cmd_get(args: &[String]) -> Cmd {
    let (sel, profile, args) = resolve_target(args)?;
    let parsed = parse_simple(&args, &[("--show", "show")])?;
    let show = parsed.has("show");
    let Some(name) = parsed.positional else {
        return Err(AppError::usage(
            "usage: envstow get <NAME> [--profile P] [--show]",
        ));
    };

    let secrets = load_secrets_in(&sel, &profile)?;

    // `secrets` (and thus every value, including the one we print below) is zeroized when it drops
    // at the end of this function — no manual scrubbing needed.
    let Some(value) = secrets.get(name) else {
        return Err(AppError::msg(format!("no secret named '{name}'")));
    };

    let reveal = show || (!under_agent() && !io::stdout().is_terminal());
    if reveal {
        // Raw value to stdout, no trailing newline munging beyond a single newline so it works
        // cleanly in `$(...)` (command substitution strips the trailing newline).
        let mut out = io::stdout().lock();
        let _ = out.write_all(value.as_bytes());
        let _ = out.write_all(b"\n");
        let _ = out.flush();
    } else {
        // Masked: tell the human/agent how to reveal, without leaking the value.
        println!("{}", mask(value));
        eprintln!(
            "envstow: value masked (running under an agent or a terminal). \
             Use it by name via `envstow run --only {name} -- <cmd using ${name}>`, \
             or pass --show to reveal."
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// set / list
// ---------------------------------------------------------------------------

/// `envstow set <NAME>` — read a value from STDIN (never argv) and store it under NAME,
/// re-encrypting the store. Reading from stdin keeps the literal value off the command line.
/// `--clipboard` reads the OS clipboard instead of stdin (same guarantee: never in argv).
fn cmd_set(args: &[String]) -> Cmd {
    let (sel, profile, args) = resolve_target(args)?;
    let parsed = parse_simple(
        &args,
        // `--export` is an internal flag used by the shell wrapper `unlock` installs: after
        // storing, it prints `export NAME=<value>` to stdout so the CALLER's shell can `eval` it
        // and the value goes live in that shell. Not documented in the usage string.
        &[
            ("--clipboard", "clipboard"),
            ("-c", "clipboard"),
            ("--export", "export"),
        ],
    )?;
    let from_clipboard = parsed.has("clipboard");
    let want_export = parsed.has("export");
    let Some(name) = parsed.positional else {
        return Err(AppError::usage(
            "usage: envstow set <NAME> [--profile P] [--clipboard]   (then type the value + \
             Enter, or pipe it: `printf '%s' value | envstow set <NAME>`)",
        ));
    };
    if name.contains('=') || name.trim().is_empty() {
        return Err(AppError::usage(
            "NAME must be non-empty and contain no '='.",
        ));
    }
    let name = name.to_string();
    let name = &name;

    // Read the value. Three modes, none of which put it in argv:
    //   * --clipboard: shell out to the platform's paste tool (see read_clipboard).
    //   * interactive TTY (you typing): prompt, then read ONE line — finishes on Enter.
    //   * piped (`printf … | envstow set`): read ALL of stdin, so multi-line values survive.
    let mut value = String::new();
    if from_clipboard {
        value = read_clipboard()?;
    } else {
        let read = if io::stdin().is_terminal() {
            eprint!("Enter value for {name} (press Enter to finish): ");
            let _ = io::stderr().flush();
            io::stdin().read_line(&mut value)
        } else {
            io::stdin().read_to_string(&mut value)
        };
        if read.is_err() {
            return Err(AppError::msg("could not read value from stdin."));
        }
    }
    if from_clipboard && value.is_empty() {
        return Err(AppError::msg("the clipboard is empty — nothing to store."));
    }
    // Trim a single trailing newline (the Enter keystroke, or a trailing newline from `echo`).
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }

    // From here `value` holds plaintext. On the two fallible steps before it's moved into the
    // store, scrub it explicitly on failure (a bare `?` would skip that).
    let paths = match layout::locate_in(&sel, &profile) {
        Ok(p) => p,
        Err(e) => {
            value.zeroize();
            return Err(e.into());
        }
    };
    let (mut secrets, version) = match store::load_secrets_versioned(&sel, &profile) {
        Ok(v) => v,
        Err(e) => {
            value.zeroize();
            return Err(e);
        }
    };

    // Compute a masked preview (first few chars + asterisks) so a HUMAN can sanity-check the
    // paste. Under an agent, even the first few chars shouldn't reach the transcript, so mask
    // fully. Preview never holds more than the first 5 chars of the value.
    let preview = if under_agent() {
        mask(&value)
    } else {
        masked_preview(&value)
    };

    // If asked to export (and it's safe to — never emit a value under an agent, whose stdout is
    // the transcript), build the `export NAME=<value>` line now, before `value` is moved into the
    // store. The value is shell-single-quoted so ANY content (spaces, `;`, `$()`, newlines) is
    // inert when the caller's shell eval's it — the injection-safety counterpart to refresh's
    // identifier check, but for a value.
    let mut export_line = if want_export && !under_agent() {
        Some(format!(
            "export {name}={}",
            session::shell_single_quote(&value)
        ))
    } else {
        None
    };

    // Hand the value to the store (upsert scrubs any prior value it replaces). `value` is moved
    // in, so nothing left here to zeroize; `secrets` scrubs everything on drop.
    secrets.upsert(name, value);

    if let Err(e) = write_secrets(&paths.recipients, &paths.store, &secrets, Some(&version)) {
        if let Some(mut line) = export_line {
            line.zeroize();
        }
        return Err(e);
    }
    eprintln!("set {name} ({preview})");

    if let Some(mut line) = export_line.take() {
        // The caller's shell captures this via `$(…)` and eval's it — the value becomes live in
        // that shell without ever being displayed. Zeroize our copy right after writing it.
        {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
        }
        line.zeroize();
    } else {
        // Couldn't make it live (no --export, or under an agent) — nudge to re-unlock if we're in
        // an unlocked shell holding now-stale values.
        session::nudge_if_unlocked_shell();
    }
    Ok(())
}

/// The platform's clipboard-paste commands, tried in order until one runs. Each writes the
/// clipboard to stdout, so we capture it and never let it touch a shell or the command line.
///
/// These are the OS's own tools, not a dependency envstow ships — consistent with `age` being
/// compiled in rather than shelled out to. On Linux the display server isn't knowable at compile
/// time (a binary built anywhere may run under Wayland or X11), so we probe both at runtime and
/// let the first one that exists win.
#[cfg(target_os = "macos")]
const CLIPBOARD_CMDS: &[(&str, &[&str])] = &[("pbpaste", &[])];

#[cfg(all(unix, not(target_os = "macos")))]
const CLIPBOARD_CMDS: &[(&str, &[&str])] = &[
    ("wl-paste", &["--no-newline"]),
    ("xclip", &["-selection", "clipboard", "-o"]),
    ("xsel", &["--clipboard", "--output"]),
];

#[cfg(windows)]
const CLIPBOARD_CMDS: &[(&str, &[&str])] =
    &[("powershell", &["-NoProfile", "-Command", "Get-Clipboard"])];

/// Read the OS clipboard as text. Returns a human-actionable error naming the tool to install if
/// none of the platform's paste commands are present.
fn read_clipboard() -> Result<String, String> {
    let mut missing = Vec::new();
    for (program, args) in CLIPBOARD_CMDS {
        let output = Command::new(program).args(*args).output();
        match output {
            Ok(out) if out.status.success() => {
                let mut text = String::from_utf8(out.stdout).map_err(|_| {
                    format!("clipboard contents are not valid UTF-8 (via {program})")
                })?;
                // Strip ONE trailing newline: some tools (pbpaste on a copied line, Get-Clipboard)
                // append one that isn't part of the value. `set` trims stdin the same way.
                if text.ends_with('\n') {
                    text.pop();
                    if text.ends_with('\r') {
                        text.pop();
                    }
                }
                return Ok(text);
            }
            Ok(out) => {
                // The tool exists but failed (e.g. xclip with no X display). Surface its own
                // complaint — it explains the problem better than we can.
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(if err.is_empty() {
                    format!("{program} failed to read the clipboard")
                } else {
                    format!("{program}: {err}")
                });
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => missing.push(*program),
            Err(e) => return Err(format!("could not run {program}: {e}")),
        }
    }
    Err(format!(
        "no clipboard tool found (tried: {}). Install one, or pipe the value instead: \
         `<paste-command> | envstow set <NAME>`",
        missing.join(", ")
    ))
}

/// `envstow delete <NAME>` — remove one secret from the store and re-encrypt.
///
/// Deleting a name only removes it going FORWARD. The value stays readable in every historical
/// commit of the store to anyone who is (or was) a recipient, so a deleted secret is not a
/// revoked one — hence the rotate reminder, mirroring `remove-recipient`.
fn cmd_delete(args: &[String]) -> Cmd {
    let (sel, profile, args) = resolve_target(args)?;
    let parsed = parse_simple(&args, &[("--force", "force"), ("-f", "force")])?;
    let force = parsed.has("force");
    let Some(name) = parsed.positional else {
        return Err(AppError::usage(
            "usage: envstow delete <NAME> [--profile P] [--force]",
        ));
    };

    let paths = layout::locate_in(&sel, &profile)?;
    let (mut secrets, version) = store::load_secrets_versioned(&sel, &profile)?;

    if !secrets.contains(name) {
        return Err(AppError::msg(format!("no secret named '{name}'")));
    }

    // Confirm on a TTY: deleting is destructive and the value is unrecoverable from the store
    // once re-encrypted (only git history keeps it). Non-interactive callers are unblocked by
    // --force, and a piped stdin (CI) proceeds without prompting, matching `init`'s convention.
    if !force && io::stdin().is_terminal() {
        eprint!("Delete '{name}' from profile '{profile}'? [y/N] ");
        let _ = io::stderr().flush();
        let mut input = String::new();
        let confirmed = io::stdin().read_line(&mut input).is_ok()
            && matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes");
        if !confirmed {
            return Err(AppError::msg("aborted — store left unchanged."));
        }
    }

    // Drop the entry (its value is zeroized as it leaves the store).
    secrets.remove(name);

    write_secrets(&paths.recipients, &paths.store, &secrets, Some(&version))?;
    eprintln!("deleted {name}");
    eprintln!(
        "\n⚠️  Deleting only removes it going forward. The value is still readable in this\n\
         \x20   store's git history by anyone who is (or was) a recipient. Rotate it at the\n\
         \x20   source if it should no longer be valid."
    );
    session::nudge_if_unlocked_shell();
    Ok(())
}

/// `envstow list` — print the variable NAMES in the store (never values).
///
/// On a terminal the names get a `NAME` header (dim and underlined, unless `$NO_COLOR` is set).
/// Piped, the output stays one bare name per line, so `envstow list | xargs …` keeps working.
fn cmd_list(args: &[String]) -> Cmd {
    let (sel, profile, _args) = resolve_target(args)?;
    let secrets = load_secrets_in(&sel, &profile)?;
    let names: Vec<&str> = secrets.names().collect();
    let style = if !io::stdout().is_terminal() {
        ListStyle::Plain
    } else if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        ListStyle::Table { color: false }
    } else {
        ListStyle::Table { color: true }
    };
    print!("{}", render_list(&names, style));
    Ok(())
}

#[derive(Clone, Copy)]
enum ListStyle {
    /// One bare name per line — the scriptable form.
    Plain,
    /// A `NAME` header over the names; `color` adds ANSI dim + underline to the header.
    Table { color: bool },
}

/// Render `envstow list` output. An empty store renders as nothing in either style — a header
/// over no rows reads as a glitch.
fn render_list(names: &[&str], style: ListStyle) -> String {
    let mut out = String::new();
    if let ListStyle::Table { color } = style {
        if names.is_empty() {
            return out;
        }
        const HEADER: &str = "NAME";
        let width = names
            .iter()
            .map(|n| n.chars().count())
            .chain([HEADER.len()])
            .max()
            .unwrap_or(0);
        if color {
            // Underline the padded header so the rule spans the column, as `gh` tables do.
            out.push_str(&format!("\x1b[2;4m{HEADER:<width$}\x1b[0m\n"));
        } else {
            out.push_str(&format!("{HEADER}\n"));
        }
    }
    for name in names {
        out.push_str(name);
        out.push('\n');
    }
    out
}

/// `envstow pubkey [--clipboard]` — print YOUR age public key (derived from your identity), so
/// you can share it with a collaborator who will `add-recipient` it. The public key is not a
/// secret; it is always safe to print, even under an agent.
///
/// With several keys in the identity file this is the primary one: the post-quantum key if there
/// is one. A PQ key is ~1,960 characters, which is easy to mangle when copied out of a terminal,
/// so `--clipboard` puts it straight on the OS clipboard instead.
fn cmd_pubkey(args: &[String]) -> Cmd {
    let to_clipboard = match args {
        [] => false,
        [a] if a == "--clipboard" || a == "-c" => true,
        _ => return Err(AppError::usage("usage: envstow pubkey [--clipboard]")),
    };
    let identities = store::load_identities()
        .map_err(|e| AppError::msg(format!("identity is unreadable: {e}")))?;
    let Some(primary) = identities.first() else {
        return Err(AppError::msg("identity file has no keys."));
    };
    let public = primary.public();
    if primary.kind() == crypto::KeyKind::Legacy {
        eprintln!(
            "⚠️  this is a legacy (non-post-quantum) key. Run `envstow keygen` to add a \
             post-quantum one."
        );
    }
    if to_clipboard {
        write_clipboard(&public).map_err(AppError::msg)?;
        eprintln!(
            "copied your public key ({}) to the clipboard.",
            crypto::abbreviate_key(&public)
        );
    } else {
        println!("{public}");
    }
    Ok(())
}

/// The platform's clipboard-copy commands, tried in order until one runs. Each reads the text to
/// copy from stdin. Counterpart of [`CLIPBOARD_CMDS`].
#[cfg(target_os = "macos")]
const CLIPBOARD_COPY_CMDS: &[(&str, &[&str])] = &[("pbcopy", &[])];

#[cfg(all(unix, not(target_os = "macos")))]
const CLIPBOARD_COPY_CMDS: &[(&str, &[&str])] = &[
    ("wl-copy", &[]),
    ("xclip", &["-selection", "clipboard", "-i"]),
    ("xsel", &["--clipboard", "--input"]),
];

#[cfg(windows)]
const CLIPBOARD_COPY_CMDS: &[(&str, &[&str])] = &[(
    "powershell",
    &["-NoProfile", "-Command", "$input | Set-Clipboard"],
)];

/// Put `text` on the OS clipboard, via stdin so it never touches a command line. Only used for
/// public keys today.
fn write_clipboard(text: &str) -> Result<(), String> {
    use std::process::Stdio;
    let mut missing = Vec::new();
    for (program, args) in CLIPBOARD_COPY_CMDS {
        let child = Command::new(program)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(*program);
                continue;
            }
            Err(e) => return Err(format!("could not run {program}: {e}")),
        };
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("could not write to {program}: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("{program} failed: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("{program} failed to set the clipboard")
        } else {
            format!("{program}: {err}")
        });
    }
    Err(format!(
        "no clipboard tool found (tried: {}). Run `envstow pubkey` and copy the output instead.",
        missing.join(", ")
    ))
}

/// Make sure the identity file holds a post-quantum key, creating or extending it as needed.
/// Returns that PQ public key and whether this call created it.
///
/// Three starting points:
///   * no identity file — write a new one holding one PQ key;
///   * a legacy key only (from envstow ≤ 0.2.x) — APPEND a PQ key and keep the legacy one, which
///     is still the only thing that opens unmigrated stores and every old commit;
///   * a PQ key already — nothing to do.
fn ensure_pq_identity() -> Result<(String, bool), AppError> {
    match store::load_identities() {
        Ok(ids) => {
            if let Some(pq) = ids.iter().find(|i| i.kind() == crypto::KeyKind::Pq) {
                return Ok((pq.public(), false));
            }
            let (public, mut secret) = crypto::generate_keypair();
            let result = layout::append_identity(&secret);
            secret.zeroize();
            let path = result
                .map_err(|e| AppError::msg(format!("could not add a key to your identity: {e}")))?;
            eprintln!(
                "added a post-quantum key to {} (your legacy key stays: it opens older stores)",
                path.display()
            );
            Ok((public, true))
        }
        Err(e) if layout::identity_path().exists() => Err(AppError::msg(format!(
            "existing identity is unreadable: {e}"
        ))),
        Err(_) => {
            let (public, mut secret) = crypto::generate_keypair();
            let result = layout::write_new_identity(&secret);
            secret.zeroize();
            let path =
                result.map_err(|e| AppError::msg(format!("could not write identity: {e}")))?;
            eprintln!("generated post-quantum identity at {}", path.display());
            Ok((public, true))
        }
    }
}

/// `envstow keygen` — make sure your identity holds a post-quantum key (adding one beside a
/// legacy key if needed). Touches no store: this is the step each teammate does before a team
/// runs `envstow migrate`.
fn cmd_keygen(args: &[String]) -> Cmd {
    if !args.is_empty() {
        return Err(AppError::usage("usage: envstow keygen"));
    }
    let (public, created) = ensure_pq_identity()?;
    if !created {
        eprintln!(
            "you already have a post-quantum key ({}).",
            crypto::abbreviate_key(&public)
        );
    }
    eprintln!(
        "share it with:  envstow pubkey --clipboard\n\
         an existing recipient adds it with:  envstow add-recipient <key> <your-name>"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

/// `envstow init` — generate an age identity (if none), create the `recipients` file with the
/// user as sole recipient (if none), and create an empty encrypted store (if none). Idempotent.
/// Also offers to add the Claude Code agent skill to this repo (`--no-skill` to skip).
///
/// Three shapes, by where the store should live:
///   * `envstow init` — a local `.envstow/` store beside the code, committed with it.
///   * `envstow init --store <name>` — a central store at `~/.config/envstow/stores/<name>/`,
///     plus a `.envstow` POINTER file in the CWD naming it. Nothing encrypted ever enters the
///     working tree. This is the shape for a public repo, or for a store shared by some means
///     other than git.
///   * `envstow init --store-dir <path>` — a store at an arbitrary directory (a synced folder,
///     say). No pointer is written: a path is machine-specific, so committing one would break
///     for everyone else. Reach it with `--store-dir` or `$ENVSTOW_STORE_DIR`.
fn cmd_init(args: &[String]) -> Cmd {
    let skip_skill = args.iter().any(|a| a == "--no-skill");
    let (sel, _rest) = cli::resolve_store(args)?;

    // 1. Identity: make sure it holds a post-quantum key (new file, or a PQ key added beside a
    //    legacy one). Every key in it, so step 2 can tell whether we're already listed.
    let (public, created) = ensure_pq_identity()?;
    if !created {
        eprintln!(
            "using existing identity at {}",
            layout::identity_path().display()
        );
    }
    let ours: Vec<String> = store::load_identities()?
        .iter()
        .map(crypto::AgeIdentity::public)
        .collect();
    eprintln!(
        "   your public key: {}   (full key: envstow pubkey)",
        crypto::abbreviate_key(&public)
    );

    // 2. Decide where the store itself lives, and create that directory.
    let cwd = env::current_dir().unwrap_or_else(|_| ".".into());
    let store_root = match &sel {
        layout::StoreSelector::Named(name) => layout::central_store_path(name),
        layout::StoreSelector::Dir(path) => path.clone(),
        layout::StoreSelector::Discover => cwd.join(layout::ENVSTOW_DIR),
    };
    // `.envstow` here is a FILE — a leftover redirect from the removed pointer scheme. Refuse
    // rather than replace it: it names a store that may hold the only copy of someone's secrets,
    // and whoever set it up needs to hear about it before this repo starts using a different one.
    if matches!(sel, layout::StoreSelector::Discover) && store_root.is_file() {
        let named = std::fs::read_to_string(&store_root)
            .ok()
            .and_then(|t| layout::parse_pointer_name(&t));
        let store = match &named {
            Some(n) => format!("the external store '{n}'"),
            None => "an external store".to_string(),
        };
        return Err(AppError::msg(format!(
            "{0} is a FILE saying this project's secrets live in {store}.\n\
             \x20 envstow no longer follows these — a committed file that redirects where \
             secrets come\n\
             \x20 from silently changes them for everyone on the next pull.\n\
             \n\
             \x20  If you HAVE that store, name it per command (nothing to commit):\n\
             \x20    envstow --store <name> <command>     …or export ENVSTOW_STORE=<name>\n\
             \x20    envstow store                        …lists the stores you have\n\
             \x20  If you DON'T have it, ask whoever set this up to share it — and agree with \
             them\n\
             \x20  how you'll keep it in sync, since git won't do it for you.\n\
             \x20  If this project's secrets should live IN THE REPO (simplest for a team):\n\
             \x20    rm {0} && envstow init",
            store_root.display()
        )));
    }

    if let Err(e) = std::fs::create_dir_all(&store_root) {
        return Err(AppError::msg(format!(
            "could not create {}: {e}",
            store_root.display()
        )));
    }
    let recipients_path = store_root.join(layout::RECIPIENTS_NAME);
    let mut recipients = if recipients_path.is_file() {
        layout::read_recipients(&recipients_path).unwrap_or_default()
    } else {
        Vec::new()
    };
    // Listed under ANY of our keys counts: an existing member whose legacy key is listed must
    // not be re-added (and mislabelled as a newcomer) just because init gave them a PQ key.
    let listed = recipients.iter().find(|r| ours.contains(&r.key));
    let joining_existing = !recipients.is_empty() && listed.is_none();
    if let Some(r) = listed {
        eprintln!("already a recipient in {}", recipients_path.display());
        if crypto::recipient_kind(&r.key) == Some(crypto::KeyKind::Legacy) {
            eprintln!(
                "   (listed with your legacy key. To move this store to post-quantum keys, see\n\
                 \x20   `envstow migrate`.)"
            );
        }
    } else {
        if joining_existing {
            // A store already exists, encrypted to OTHER people. We add ourselves to the
            // recipients list, but the on-disk store can't be re-keyed to include us until
            // an EXISTING recipient re-encrypts. Adding our key alone does not grant us
            // decryption — say so plainly rather than leaving a broken state. A store still on
            // legacy keys can't take our PQ key at all until it migrates.
            let still_legacy = recipients
                .iter()
                .any(|r| crypto::recipient_kind(&r.key) == Some(crypto::KeyKind::Legacy));
            let fix = if still_legacy {
                "`envstow migrate` (this store still uses legacy keys)"
            } else {
                "`envstow reencrypt`"
            };
            eprintln!(
                "⚠️  {} already lists {} other recipient(s). Adding your key here does NOT let\n\
                 \x20   you decrypt the existing store — ask an existing recipient to run\n\
                 \x20   {fix} after pulling your key.",
                recipients_path.display(),
                recipients.len()
            );
        }
        recipients.push(Recipient {
            key: public.clone(),
            label: Some("me".to_string()),
        });
        if let Err(e) = std::fs::write(&recipients_path, layout::render_recipients(&recipients)) {
            return Err(AppError::msg(format!(
                "could not write recipients file: {e}"
            )));
        }
        eprintln!("added you to {}", recipients_path.display());
    }

    // 3. Encrypted store: create an empty one if absent (the default profile → default.enc).
    let store_path = store_root.join(format!("{}.enc", layout::DEFAULT_PROFILE));
    if store_path.is_file() {
        eprintln!("store already exists at {}", store_path.display());
    } else {
        let seed = b"# envstow secrets -- KEY=value lines. Edit via `envstow unlock`.\n";
        match encrypt_payload(seed, &recipients) {
            Ok(ct) => {
                let absent = layout::StoreVersion::read(&store_path)?;
                if let Err(e) = layout::write_store(&store_path, &ct, Some(&absent)) {
                    return Err(AppError::msg(format!("could not write store: {e}")));
                }
                eprintln!("created empty store at {}", store_path.display());
            }
            Err(e) => {
                return Err(AppError::msg(format!(
                    "could not encrypt initial store: {e}"
                )));
            }
        }
    }

    // 4. Nothing is written into the repo for an external store — that's the point. A committed
    //    file naming the store would make "where do this project's secrets come from" a thing
    //    one person can change for everyone, silently, on the next pull. Reaching an external
    //    store is a per-machine choice: `--store` / `--store-dir`, or the env vars.
    //
    // 5. Offer to add the Claude Code agent skill to THIS repo (so it commits + travels to
    //    teammates). Prompts [Y/n]; --no-skill skips; non-interactive defaults to yes.
    if !skip_skill {
        maybe_install_skill(cwd.as_path());
    }

    // Don't claim "Ready" when we just told them they can't decrypt yet. Someone joining a repo
    // whose store belongs to other people is NOT ready — they're waiting on a recipient. Saying
    // otherwise (right after two green checkmarks) is what makes the later "No matching keys"
    // look like a bug rather than the expected next step.
    if joining_existing {
        eprintln!(
            "\n⏳ Almost there — you can't decrypt this store yet. Send your public key to \
             someone\n\
             \x20  who already has access:\n\
             \x20    {public}\n\
             \x20  They run:  envstow add-recipient {public} <your-name>\n\
             \x20  Then `git pull` and you're in."
        );
    } else {
        eprintln!("\nReady. Add secrets by editing the store, then `envstow unlock`.");
        eprintln!("   Share your public key with collaborators so they can add you.");
        // An external store leaves NOTHING in the working directory, so the walk will never find
        // it — say how to reach it, or the next command fails with "no store found" and no clue.
        match &sel {
            layout::StoreSelector::Named(n) => eprintln!(
                "\n   This store is outside the repo, so nothing here points at it. Reach it \
                 with:\n\
                 \x20    envstow --store {n} <command>       (or export ENVSTOW_STORE={n})"
            ),
            layout::StoreSelector::Dir(p) => eprintln!(
                "\n   This store is outside the repo, so nothing here points at it. Reach it \
                 with:\n\
                 \x20    envstow --store-dir {0} <command>\n\
                 \x20    (or export ENVSTOW_STORE_DIR={0})",
                p.display()
            ),
            layout::StoreSelector::Discover => {}
        }
    }
    Ok(())
}

/// The agent skill content, embedded at compile time so the binary can write it into any repo
/// (a consuming repo has no copy of the source file). Kept in sync with `agent/envstow-skill.md`.
const AGENT_SKILL: &str = include_str!("../../../agent/envstow-skill.md");

/// Offer to write the Claude Code agent skill into `<repo>/.claude/skills/envstow/SKILL.md`.
/// Prompts `[Y/n]` on a TTY (default yes); on a non-TTY (CI) it installs without prompting.
/// Writing it into the repo means it gets committed and travels to teammates who clone.
fn maybe_install_skill(repo_root: &Path) {
    let dest = repo_root
        .join(".claude")
        .join("skills")
        .join("envstow")
        .join("SKILL.md");

    let existed = dest.is_file();
    let prompt = if existed {
        "Update the Claude Code agent skill in this repo? [Y/n] "
    } else {
        "Add the Claude Code agent skill to this repo (so your agent uses secrets safely)? [Y/n] "
    };

    if io::stdin().is_terminal() {
        eprint!("{prompt}");
        let _ = io::stderr().flush();
        let mut input = String::new();
        if io::stdin().read_line(&mut input).is_ok() {
            let ans = input.trim().to_ascii_lowercase();
            if ans == "n" || ans == "no" {
                eprintln!("   skipped. (Install later: see GUARDRAILS.md)");
                return;
            }
        }
    }

    if let Some(parent) = dest.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            eprintln!("envstow: could not create {}: {e}", parent.display());
            return;
        }
    }
    match std::fs::write(&dest, AGENT_SKILL) {
        Ok(()) => {
            let verb = if existed { "updated" } else { "added" };
            eprintln!("{verb} agent skill at {}", dest.display());
            eprintln!("   commit `.claude/skills/envstow/` so teammates get it on clone.");
        }
        Err(e) => eprintln!("envstow: could not write agent skill: {e}"),
    }
}

// ---------------------------------------------------------------------------
// recipient management
// ---------------------------------------------------------------------------

/// `envstow add-recipient <age1...> [label]` — add a key and re-encrypt EVERY profile to it.
/// `--profile` is accepted but irrelevant: all profiles share the one recipients file.
fn cmd_add_recipient(args: &[String]) -> Cmd {
    let (sel, _profile, args) = resolve_target(args)?;
    let Some(key) = args.first() else {
        return Err(AppError::usage(
            "usage: envstow add-recipient <age1...> [label]",
        ));
    };
    let kind = match crypto::parse_recipient(key) {
        Ok(r) => r.kind(),
        Err(_) => {
            return Err(AppError::msg(format!(
                "'{}' is not a valid age public key (expected age1pq1... or age1...).",
                crypto::abbreviate_key(key)
            )));
        }
    };
    let label = args.get(1).cloned();

    let (root, _source) = layout::resolve_root(&sel)?;
    let paths = layout::locate_in(&sel, layout::DEFAULT_PROFILE)?;
    let mut recipients = layout::read_recipients(&paths.recipients).unwrap_or_default();
    if recipients.iter().any(|r| &r.key == key) {
        // Already present is not an error — nothing to do.
        eprintln!(
            "envstow: {} is already a recipient.",
            crypto::abbreviate_key(key)
        );
        return Ok(());
    }
    // A store that is fully post-quantum must not take a legacy key: age can't mix the kinds, so
    // the store would fall back to legacy-only and lock out every PQ-only member. The newcomer
    // upgrading is the fix, not everyone else downgrading.
    let store_is_pq = !recipients.is_empty()
        && recipients
            .iter()
            .all(|r| crypto::recipient_kind(&r.key) == Some(crypto::KeyKind::Pq));
    if kind == crypto::KeyKind::Legacy && store_is_pq {
        return Err(AppError::msg(
            "that is a legacy (non-post-quantum) key, and this store uses post-quantum keys.\n\
             \x20 Adding it would drop the store back to legacy encryption. Ask them to update \
             envstow\n\
             \x20 (`envstow upgrade`), run `envstow keygen`, and send you `envstow pubkey` \
             instead.",
        ));
    }
    recipients.push(Recipient {
        key: key.clone(),
        label,
    });

    change_recipients(&root, &paths.recipients, &recipients)?;
    eprintln!("added recipient to {}", paths.recipients.display());
    Ok(())
}

/// `envstow remove-recipient <age1...|label>` — drop a key and re-encrypt EVERY profile without
/// it. Refuses (changing nothing) if any profile can't be re-encrypted, since a partial removal
/// would leave the key able to read that profile.
fn cmd_remove_recipient(args: &[String]) -> Cmd {
    let (sel, _profile, args) = resolve_target(args)?;
    let Some(target) = args.first() else {
        return Err(AppError::usage(
            "usage: envstow remove-recipient <age1...|label>",
        ));
    };

    let (root, _source) = layout::resolve_root(&sel)?;
    let paths = layout::locate_in(&sel, layout::DEFAULT_PROFILE)?;
    let recipients = layout::read_recipients(&paths.recipients).unwrap_or_default();

    let matches: Vec<&Recipient> = recipients
        .iter()
        .filter(|r| recipient_matches(r, target))
        .collect();
    if matches.is_empty() {
        return Err(AppError::msg(format!(
            "no recipient matching '{}'.",
            crypto::abbreviate_key(target)
        )));
    }
    if matches.len() > 1 {
        return Err(AppError::msg(format!(
            "'{}' matches {} recipients — pass a longer key prefix, or the key as \
             `envstow list-recipients` shows it.",
            crypto::abbreviate_key(target),
            matches.len()
        )));
    }
    let removed_key = matches[0].key.clone();
    let kept: Vec<Recipient> = recipients
        .into_iter()
        .filter(|r| r.key != removed_key)
        .collect();
    if kept.is_empty() {
        return Err(AppError::msg(
            "refusing to remove the last recipient (store would be unreadable).",
        ));
    }

    change_recipients(&root, &paths.recipients, &kept)?;
    eprintln!("removed recipient; {} remain.", kept.len());
    eprintln!(
        "\n⚠️  Removing a recipient only blocks FUTURE decryptions. Their key still decrypts\n\
         every historical commit in any clone they kept. Rotate every secret they saw — in\n\
         every profile — at the source to truly revoke access."
    );
    Ok(())
}

/// Whether `target` (from the command line) names recipient `r`. Accepts:
///   * the exact key, or its label;
///   * a key prefix of at least [`MIN_KEY_PREFIX`] characters — nobody types a ~1,960-character
///     PQ key, and a prefix that long can't plausibly collide by accident;
///   * the abbreviated `head…tail` form `list-recipients` prints, so it can be pasted back.
fn recipient_matches(r: &Recipient, target: &str) -> bool {
    const MIN_KEY_PREFIX: usize = 16;
    if r.key == target || r.label.as_deref() == Some(target) {
        return true;
    }
    if !target.starts_with("age1") {
        return false;
    }
    match target.split_once('…') {
        Some((head, tail)) => {
            head.len() >= MIN_KEY_PREFIX && r.key.starts_with(head) && r.key.ends_with(tail)
        }
        None => target.len() >= MIN_KEY_PREFIX && r.key.starts_with(target),
    }
}

/// `envstow list-recipients` — print the store's recipients (public keys + labels, never secret
/// material; safe under an agent), then check each profile's ciphertext against that list.
///
/// The check is the point beyond `cat recipients`: that file is an INPUT to encryption, not an
/// access list, and it drifts from what the `.enc` files were actually encrypted to (a key added
/// by hand or by a teammate's `init`, never re-encrypted). The age header can't name its
/// recipients, only count them, so drift is caught by count — plus, when we have an identity,
/// whether YOUR key is really among them. A swap (one key out, another in, no re-encrypt) keeps
/// the count equal and is only caught for your own key.
fn cmd_list_recipients(args: &[String]) -> Cmd {
    // `--profile` is accepted (and ignored) so the global flag doesn't break this: every profile
    // shares the one recipients file, and all of them are checked.
    let (sel, _profile, rest) = resolve_target(args)?;
    if !rest.is_empty() {
        return Err(AppError::usage("usage: envstow list-recipients"));
    }
    let (root, _source) = layout::resolve_root(&sel)?;
    let paths = layout::locate_in(&sel, layout::DEFAULT_PROFILE)?;
    let recipients = layout::read_recipients(&paths.recipients).map_err(|e| {
        AppError::msg(format!(
            "could not read {}: {e}",
            paths.recipients.display()
        ))
    })?;

    // Your identity is optional here: listing public keys needs no key, and someone who hasn't
    // run `init` yet may reasonably want to see who's on the store.
    let identities = store::load_identities().unwrap_or_default();
    let ours: Vec<String> = identities.iter().map(crypto::AgeIdentity::public).collect();

    // On a terminal, PQ keys (~1,960 chars) are abbreviated and tagged with their kind so the
    // list stays readable; the abbreviated form is accepted back by `remove-recipient`. Piped,
    // the line keeps its pre-0.3 shape — full key, then label — so scripts get a usable key.
    let for_humans = io::stdout().is_terminal();
    let width = recipients
        .iter()
        .map(|r| crypto::abbreviate_key(&r.key).chars().count())
        .max()
        .unwrap_or(0);
    eprintln!("recipients ({}):", paths.recipients.display());
    for r in &recipients {
        let mut line = if for_humans {
            let kind = crypto::recipient_kind(&r.key).map_or("?", crypto::KeyKind::tag);
            format!("{:<width$} [{kind}]", crypto::abbreviate_key(&r.key))
        } else {
            r.key.clone()
        };
        if let Some(label) = &r.label {
            line.push_str(&format!("  {label}"));
        }
        // Your current key is "(you)"; any other key from your identity file is one you've
        // rotated away from (or a legacy key beside your PQ one).
        if ours.first() == Some(&r.key) {
            line.push_str("  (you)");
        } else if ours.contains(&r.key) {
            line.push_str("  (you, retired key)");
        }
        println!("{line}");
    }
    if recipients.is_empty() {
        eprintln!("   (none)");
    }
    if let Some(hint) = store::rotation_hint(&recipients, &identities) {
        eprintln!("\n{hint}");
    }
    let listed_me = recipients.iter().any(|r| ours.contains(&r.key));

    // What the store files SHOULD be encrypted to. With both kinds listed, only the legacy keys
    // are used until `migrate` (see store::encryption_recipients).
    let n_pq = recipients
        .iter()
        .filter(|r| crypto::recipient_kind(&r.key) == Some(crypto::KeyKind::Pq))
        .count();
    let n_legacy = recipients.len() - n_pq;
    let expected = if n_legacy > 0 { n_legacy } else { n_pq };
    if n_legacy > 0 && n_pq > 0 {
        eprintln!(
            "\n⚠️  {n_legacy} legacy and {n_pq} post-quantum key(s). The store stays on the legacy \
             keys until\n\
             \x20  `envstow migrate` — the PQ keys aren't used yet."
        );
    } else if n_legacy > 0 {
        eprintln!(
            "\n⚠️  every key is legacy (non-post-quantum). See `envstow migrate` to move this store."
        );
    }

    let profiles = layout::list_profiles(&root);
    if profiles.is_empty() {
        return Ok(());
    }
    eprintln!();
    let mut stale = false;
    for profile in &profiles {
        let store = root.join(format!("{profile}.enc"));
        let reencrypt = if profile == layout::DEFAULT_PROFILE {
            "envstow reencrypt".to_string()
        } else {
            format!("envstow --profile {profile} reencrypt")
        };
        let ct = match layout::StoreVersion::read(&store).and_then(|v| v.split_ciphertext(&store)) {
            Ok(ct) => ct,
            Err(e) => {
                eprintln!("{profile}: unreadable — {e}");
                continue;
            }
        };
        let Some(stanzas) = crypto::count_stanzas(&ct) else {
            eprintln!("{profile}: not a valid age file");
            continue;
        };
        let count = stanzas.total();
        let kind = if stanzas.pq > 0 {
            "post-quantum"
        } else {
            "legacy"
        };
        // Only meaningful when one of our keys is among those actually used for encryption: a PQ
        // key listed beside legacy ones isn't expected to open the store yet.
        let used_me = recipients.iter().any(|r| {
            ours.contains(&r.key)
                && (n_legacy == 0
                    || crypto::recipient_kind(&r.key) == Some(crypto::KeyKind::Legacy))
        });
        let decryptable =
            (!identities.is_empty()).then(|| crypto::is_recipient_of(&ct, &identities));
        if count != expected {
            stale = true;
            eprintln!(
                "{profile}: encrypted to {count} {kind} key(s), but recipients calls for \
                 {expected} — an existing recipient must run `{reencrypt}`"
            );
        } else if listed_me && used_me && decryptable == Some(false) {
            stale = true;
            eprintln!(
                "{profile}: encrypted to {count} {kind} key(s), but not yours although you're \
                 listed — an existing recipient must run `{reencrypt}`"
            );
        } else {
            eprintln!("{profile}: encrypted to {count} {kind} key(s) ✓");
        }
    }
    if !stale {
        eprintln!("   (a count check: it can't tell a swapped key from the one it replaced)");
    }
    Ok(())
}

fn cmd_reencrypt(args: &[String]) -> Cmd {
    let (sel, profile, _args) = resolve_target(args)?;
    let paths = layout::locate_in(&sel, &profile)?;
    let recipients = layout::read_recipients(&paths.recipients).unwrap_or_default();
    if recipients.is_empty() {
        return Err(AppError::msg("recipients file has no keys."));
    }
    reencrypt_store(&paths.store, &recipients)
}

/// `envstow rotate-key [--new]` — move the store in this directory from your older key(s) to your
/// current key, re-encrypting every profile. With `--new`, first make a new key and make it your
/// current one (older keys stay in the identity file, marked retired).
///
/// A key rotation spans every store you use, and envstow can't know them all, so this works on
/// one store at a time: `--new` once, then plain `rotate-key` in each other project. The plain form
/// is idempotent, which is why making a key is behind a flag — re-running a command that rotates
/// every time would rotate twice. `list-recipients` and every write point at stores left behind.
fn cmd_rotate_key(args: &[String]) -> Cmd {
    let (sel, _profile, rest) = resolve_target(args)?;
    let new = match rest.as_slice() {
        [] => false,
        [a] if a == "--new" => true,
        _ => return Err(AppError::usage("usage: envstow rotate-key [--new]")),
    };

    if new {
        if !layout::identity_path().exists() {
            return Err(AppError::msg(
                "no identity to rotate — run `envstow init` to make your first key.",
            ));
        }
        // Parse the existing keys first: never rewrite an identity file we can't read.
        store::load_identities()?;
        let (public, mut secret) = crypto::generate_keypair();
        let result = layout::rotate_identity(&secret);
        secret.zeroize();
        let path = result.map_err(|e| AppError::msg(format!("could not rotate your key: {e}")))?;
        eprintln!(
            "made a new post-quantum key ({}) and made it your current key in {}.\n\
             \x20  Your older keys stay in that file, marked retired: they open old commits and \
             every store\n\
             \x20  you haven't moved yet.",
            crypto::abbreviate_key(&public),
            path.display()
        );
    }

    let identities = store::load_identities()?;
    let Some(current) = identities.first() else {
        return Err(AppError::msg("identity file has no keys."));
    };
    if current.kind() == crypto::KeyKind::Legacy {
        return Err(AppError::msg(
            "your current key is legacy (non-post-quantum). Run `envstow rotate-key --new` to make \
             a post-quantum one.",
        ));
    }
    let current = current.public();
    let ours: Vec<String> = identities.iter().map(crypto::AgeIdentity::public).collect();

    // `--new` may run outside any project: the key rotation is the point, stores come after.
    let located = layout::resolve_root(&sel).and_then(|(root, _)| {
        layout::locate_in(&sel, layout::DEFAULT_PROFILE).map(|paths| (root, paths))
    });
    let (root, paths) = match located {
        Ok(found) => found,
        Err(_) if new => {
            eprintln!(
                "no store here. Now run `envstow rotate-key` in each project that uses your key."
            );
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let recipients = layout::read_recipients(&paths.recipients).unwrap_or_default();

    match store::plan_rotation(&recipients, &ours, &current) {
        store::Rotation::NothingToDo => {
            eprintln!("this store already uses your current key — nothing to do.");
        }
        store::Rotation::NotARecipient => {
            return Err(AppError::msg(format!(
                "none of your keys is a recipient of {}, so you can't re-key it.",
                paths.recipients.display()
            )));
        }
        store::Rotation::Rekey {
            recipients: next,
            removed,
            kept_legacy,
        } => {
            change_recipients(&root, &paths.recipients, &next).map_err(|e| {
                if new {
                    AppError::msg(format!(
                        "{e}\n  Your new key is already in place — fix that, then re-run \
                         `envstow rotate-key` (without --new)."
                    ))
                } else {
                    e
                }
            })?;
            eprintln!(
                "moved this store to your current key ({}); {removed} older key(s) of yours removed.",
                crypto::abbreviate_key(&current)
            );
            if kept_legacy {
                eprintln!(
                    "   Your legacy key stays: this store still has other legacy keys, so it stays \
                     on legacy\n\
                     \x20  encryption. When everyone has a post-quantum key, run `envstow migrate`."
                );
            }
            if store::is_committed_store(&paths.recipients) {
                eprintln!(
                    "   Commit it:  git add .envstow && git commit -m \"Rotate my key\" && git push"
                );
            }
            eprintln!(
                "\n⚠️  Your older key still opens every earlier version of this store. If its \
                 private key was\n\
                 stolen or exposed, delete it from your identity file and rotate every secret it \
                 could open."
            );
        }
    }
    Ok(())
}

/// `envstow migrate [--force]` — move the store to post-quantum keys: drop every legacy key from
/// `recipients` and re-encrypt EVERY profile to the PQ keys that remain.
///
/// Run by one existing recipient once the others have added their PQ keys (`envstow keygen`,
/// then `add-recipient`). Before changing anything it checks that nobody is about to be dropped:
/// each legacy key must have a PQ key under the same label. Unlabelled legacy keys, labels with
/// no PQ key, and labels used more than once (every `init` labels its own key `me`) can't be
/// matched to a person, so they block the migration unless `--force` says dropping them is
/// intended. It also refuses if YOUR PQ key isn't listed — you'd lock yourself out.
fn cmd_migrate(args: &[String]) -> Cmd {
    let (sel, _profile, rest) = resolve_target(args)?;
    let force = match rest.as_slice() {
        [] => false,
        [a] if a == "--force" => true,
        _ => return Err(AppError::usage("usage: envstow migrate [--force]")),
    };
    let (root, _source) = layout::resolve_root(&sel)?;
    let paths = layout::locate_in(&sel, layout::DEFAULT_PROFILE)?;
    let recipients = layout::read_recipients(&paths.recipients).unwrap_or_default();
    let is_pq = |r: &Recipient| crypto::recipient_kind(&r.key) == Some(crypto::KeyKind::Pq);
    let (pq, legacy): (Vec<Recipient>, Vec<Recipient>) =
        recipients.iter().cloned().partition(|r| is_pq(r));

    if pq.is_empty() {
        return Err(AppError::msg(
            "no recipient has a post-quantum key yet, so there is nothing to migrate to.\n\
             \x20 Each recipient: update envstow (`envstow upgrade`), run `envstow keygen`, and \
             have their\n\
             \x20 key added: `envstow add-recipient <their pubkey> <their-name>`. Then run \
             `envstow migrate`.",
        ));
    }
    let ours: Vec<String> = store::load_identities()?
        .iter()
        .map(crypto::AgeIdentity::public)
        .collect();
    if !pq.iter().any(|r| ours.contains(&r.key)) {
        return Err(AppError::msg(
            "your own post-quantum key isn't in recipients, so migrating would lock you out.\n\
             \x20 Add it first:  envstow keygen && envstow add-recipient \"$(envstow pubkey)\" \
             <your-name>",
        ));
    }

    // Already migrated? Then only the store files might lag behind (a hand-edited recipients
    // file); re-encrypting every profile to the PQ set fixes that.
    let profiles = layout::list_profiles(&root);
    let files_pq = profiles.iter().all(|p| {
        let store = root.join(format!("{p}.enc"));
        layout::StoreVersion::read(&store)
            .and_then(|v| v.split_ciphertext(&store))
            .is_ok_and(|ct| crypto::is_post_quantum(&ct))
    });
    if legacy.is_empty() && files_pq {
        eprintln!("this store already uses post-quantum keys only — nothing to do.");
        return Ok(());
    }

    // Match each legacy key to a person by label. A label is usable only if it appears on
    // exactly one legacy line and exactly one PQ line.
    let count_label =
        |set: &[Recipient], l: &str| set.iter().filter(|r| r.label.as_deref() == Some(l)).count();
    let mut dropped = Vec::new();
    for r in &legacy {
        let who = r.label.as_deref().unwrap_or("(no label)");
        let paired = r
            .label
            .as_deref()
            .is_some_and(|l| count_label(&legacy, l) == 1 && count_label(&pq, l) == 1);
        if paired {
            eprintln!("  {who}: legacy key → post-quantum key ✓");
        } else {
            eprintln!(
                "  {who}: legacy key {} has no matching post-quantum key",
                crypto::abbreviate_key(&r.key)
            );
            dropped.push(r);
        }
    }
    if !dropped.is_empty() && !force {
        return Err(AppError::msg(format!(
            "{} legacy key(s) can't be matched to a post-quantum key (by label), so migrating \
             would\n\
             \x20 drop those people. Nothing was changed. Either add their PQ keys with the SAME \
             label\n\
             \x20 (`envstow add-recipient <key> <label>`), or re-run with `--force` to drop them.",
            dropped.len()
        )));
    }

    change_recipients(&root, &paths.recipients, &pq)?;
    eprintln!(
        "migrated to post-quantum keys: {} recipient(s); {} legacy key(s) removed.",
        pq.len(),
        legacy.len()
    );
    if !dropped.is_empty() {
        eprintln!(
            "   {} of them had no PQ key and can no longer read new versions of the store.",
            dropped.len()
        );
    }
    eprintln!(
        "\n⚠️  Old versions of the store are still encrypted to the legacy keys — in every git \
         commit\n\
         and every copy anyone kept. Re-encrypting protects the future, not the past. For any \
         secret\n\
         that must stay safe from a future quantum computer, rotate it at its source.\n\
         Keep your legacy key in your identity file: it is the only key that opens those old \
         versions."
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// profiles
// ---------------------------------------------------------------------------

/// `envstow profile [create <name>]` — show the current profile (and available ones), or create
/// a new one. The current profile is resolved from ENVSTOW_PROFILE (or `default`).
fn cmd_profile(args: &[String]) -> Cmd {
    // Subcommand: `profile create <name>`
    if args.first().map(String::as_str) == Some("create") {
        let Some(name) = args.get(1) else {
            return Err(AppError::usage("usage: envstow profile create <name>"));
        };
        return profile_create(name);
    }
    if !args.is_empty() {
        return Err(AppError::usage("usage: envstow profile [create <name>]"));
    }

    // Show current + available.
    let current = env::var("ENVSTOW_PROFILE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| layout::DEFAULT_PROFILE.to_string());
    let source = if env::var("ENVSTOW_PROFILE")
        .ok()
        .filter(|s| !s.is_empty())
        .is_some()
    {
        "from $ENVSTOW_PROFILE"
    } else {
        "default"
    };
    println!("current profile: {current} ({source})");

    match layout::repo_root() {
        Ok(root) => {
            let profiles = layout::list_profiles(&root);
            if profiles.is_empty() {
                eprintln!("   (no stores yet — run `envstow init`)");
            } else {
                eprintln!("available: {}", profiles.join(", "));
            }
        }
        Err(_) => eprintln!("   (not inside an envstow repo)"),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// stores
// ---------------------------------------------------------------------------

/// `envstow store` — say which store is in effect and WHY, and list the central ones.
///
/// The "why" is the point. With four ways to select a store (flag, env var, committed pointer,
/// the walk), "am I about to write this secret where I think?" must be answerable without
/// guessing — especially for the setup this feature exists for, where the wrong answer means a
/// secret lands in a repo the user deliberately kept it out of.
fn cmd_store(args: &[String]) -> Cmd {
    let (sel, _rest) = cli::resolve_store(args)?;
    match layout::resolve_root(&sel) {
        Ok((root, source)) => {
            println!("current store: {} ({})", root.display(), source.describe());
            let profiles = layout::list_profiles(&root);
            if !profiles.is_empty() {
                eprintln!("profiles: {}", profiles.join(", "));
            }
        }
        // Not an error worth exiting on: `envstow store` is the command you run precisely
        // BECAUSE something isn't resolving. Print the reason and still list what exists.
        Err(e) => eprintln!("current store: none — {e}"),
    }
    let central = layout::list_central_stores();
    if central.is_empty() {
        eprintln!(
            "\ncentral stores: none yet ({})",
            layout::central_stores_dir().display()
        );
    } else {
        eprintln!("\ncentral stores: {}", central.join(", "));
    }
    Ok(())
}

/// `envstow profiles` — list the profiles that exist in this repo.
fn cmd_profiles() -> Cmd {
    let root = layout::repo_root()?;
    for p in layout::list_profiles(&root) {
        println!("{p}");
    }
    Ok(())
}

/// Create an empty store for a new profile (encrypted to the current recipients).
fn profile_create(name: &str) -> Cmd {
    if !layout::valid_profile_name(name) {
        return Err(AppError::usage(format!(
            "invalid profile name '{name}' (use letters, digits, - or _)"
        )));
    }
    if name == layout::DEFAULT_PROFILE {
        return Err(AppError::msg(format!(
            "'{name}' is the default profile — it already exists after `init`."
        )));
    }
    let paths = layout::locate(name)?;
    if paths.store.is_file() {
        return Err(AppError::msg(format!(
            "profile '{name}' already exists at {}",
            paths.store.display()
        )));
    }
    let recipients = layout::read_recipients(&paths.recipients).unwrap_or_default();
    if recipients.is_empty() {
        return Err(AppError::msg(
            "recipients file has no keys — run `envstow init` first.",
        ));
    }
    let seed = format!("# envstow profile '{name}' -- KEY=value lines.\n");
    let ct = encrypt_payload(seed.as_bytes(), &recipients)
        .map_err(|e| AppError::msg(format!("could not create profile store: {e}")))?;
    let absent = layout::StoreVersion::read(&paths.store)?;
    layout::write_store(&paths.store, &ct, Some(&absent))
        .map_err(|e| AppError::msg(format!("could not write store: {e}")))?;
    eprintln!("created profile '{name}' at {}", paths.store.display());
    eprintln!(
        "   use it with:  envstow --profile {name} set <NAME>   (or export ENVSTOW_PROFILE={name})"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// help
// ---------------------------------------------------------------------------

fn print_help() {
    eprintln!(
        "envstow — a local, encrypted key-value store (age) surfaced by NAME\n\
         \n\
         USAGE:\n\
         \x20 envstow get <NAME> [--show]      Resolve one secret (masked under an agent).\n\
         \x20 envstow set <NAME> [--clipboard] Read a value from stdin (or clipboard) and store it.\n\
         \x20 envstow delete <NAME>            Remove one secret and re-encrypt (then rotate).\n\
         \x20 envstow list                     List secret NAMES (never values).\n\
         \x20 envstow pubkey [--clipboard]     Print (or copy) your age PUBLIC key, to share it.\n\
         \x20 envstow keygen                   Add a post-quantum key to your identity (keeps old keys).\n\
         \x20 envstow rotate-key [--new]       Move this store to your current key (--new: make one first).\n\
         \x20 envstow unlock                   Interactive subshell with every secret set; `exit` locks.\n\
         \x20 envstow run [--only A,B] -- <c>  Run one command with all — or only the named — secrets.\n\
         \x20 envstow env [--off]              Load (or --off: unset) secrets in THIS shell: eval \"$(envstow env)\".\n\
         \x20 envstow refresh                  Unset secrets that left the store: eval \"$(envstow refresh)\".\n\
         \x20 envstow status                   Show whether you're unlocked, the profile, and secret NAMES.\n\
         \x20 envstow shell-init               Print the optional shell hook for your rc: eval \"$(envstow shell-init)\".\n\
         \x20 envstow init [--no-skill]        Create identity + recipients + store; add agent skill.\n\
         \x20 envstow store                    Show which store is in effect (and why); list stores.\n\
         \x20 envstow add-recipient <age1..>   Add a collaborator; re-encrypt every profile.\n\
         \x20 envstow remove-recipient <k|nm>  Remove a collaborator; re-encrypt every profile (then rotate).\n\
         \x20 envstow list-recipients          List collaborators; flag profiles not re-encrypted to them.\n\
         \x20 envstow reencrypt                Re-encrypt the store to the current recipients.\n\
         \x20 envstow migrate [--force]        Move the store to post-quantum keys; drop legacy ones.\n\
         \x20 envstow profile [create <name>]  Show the current profile, or create a new one.\n\
         \x20 envstow profiles                 List available profiles.\n\
         \x20 envstow upgrade [--check|--yes]  Upgrade envstow to the latest release.\n\
         \x20 envstow scan-leak                Hook: block tool output that leaks a value (see GUARDRAILS.md).\n\
         \x20 envstow --version                Print the envstow version.\n\
         \n\
         Profiles: add `--profile <name>` to any command to use a separate secret set\n\
         (e.g. dev/staging/prod), or set $ENVSTOW_PROFILE. Default is `default`.\n\
         \n\
         Stores: by default your secrets live in `.envstow/` beside your code, committed with\n\
         it. A store can instead live outside the repo:\n\
         \x20 envstow init --store <name>      In ~/.config/envstow/stores/<name>/\n\
         \x20 envstow init --store-dir <path>  At any path (e.g. a shared folder).\n\
         Nothing is written into the repo for these — nothing committed can change which store a\n\
         project uses — so reach them with `--store <name>` / `--store-dir <path>`, or\n\
         $ENVSTOW_STORE / $ENVSTOW_STORE_DIR. `envstow store` says which one is in effect.\n\
         \n\
         EXAMPLES:\n\
         \x20 envstow set MY_TOKEN --clipboard         # store a secret straight from the clipboard\n\
         \x20 envstow run --only DB_URL -- ./migrate   # one command, only the secrets it needs\n\
         \x20 envstow run -- npm run build             # one command, whole store\n\
         \x20 envstow unlock                           # interactive subshell (agents: prefer run --only)\n\
         \x20 do-thing \"$(envstow get DB_PASSWORD)\"    # one value by name; masked under an agent\n\
         \n\
         All crypto is the `age` crate — no external tools. Values are never printed unless\n\
         output is safe or you pass --show."
    );
    let _ = io::stdout().flush();
}

#[cfg(test)]
mod list_tests {
    use super::{render_list, ListStyle};

    #[test]
    fn plain_is_bare_names() {
        assert_eq!(render_list(&["A", "BB"], ListStyle::Plain), "A\nBB\n");
    }

    #[test]
    fn table_underlines_header_to_column_width() {
        let out = render_list(&["A", "LONG_NAME"], ListStyle::Table { color: true });
        assert_eq!(out, "\x1b[2;4mNAME     \x1b[0m\nA\nLONG_NAME\n");
    }

    #[test]
    fn table_header_never_narrower_than_its_label() {
        let out = render_list(&["A"], ListStyle::Table { color: true });
        assert_eq!(out, "\x1b[2;4mNAME\x1b[0m\nA\n");
    }

    #[test]
    fn no_color_table_is_plain_header() {
        let out = render_list(&["A"], ListStyle::Table { color: false });
        assert_eq!(out, "NAME\nA\n");
    }

    #[test]
    fn empty_store_renders_nothing() {
        assert_eq!(render_list(&[], ListStyle::Table { color: true }), "");
        assert_eq!(render_list(&[], ListStyle::Plain), "");
    }
}
