use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use sigil::{
    add_to_constellation, backend_by_name, copy_sigil_binary, deluge_pieces, format_bakeoff_report,
    gather_pieces, hex32, inject_initrd, inscribe_path_to, inscribe_stars_dir_to, install_hooks,
    is_constellation_input, is_dir_pack, is_fountain_dir, keygen_ecc, keygen_legacy, mend_boot,
    mend_bytes_ex, mend_kit, mend_scan, mixed_complete_mana_error, overture_report,
    path_extract_keys, path_walk_keys, place_kit, prepare_boot, resolve_recipient, run_bakeoff,
    run_open_keys, run_showing, seal_kn_mds_to_opts, sha256_path, talisman_pass, tally_pieces,
    umount_path, unseal_ex, unseal_ex_mds_keys, unseal_path_keys, unseal_range_keys,
    vault_format_recipients, vault_format_retention, vault_format_status,
    vault_format_status_brief, vault_format_versions, vault_get_recipients, vault_get_retention,
    vault_list_versions, vault_maybe_prune_after_commit, vault_prune_with, vault_restore_ex,
    vault_set_recipients, vault_set_retention, vault_status, vault_track_ex, vessel_present,
    write_vessel, AddOpts, BootOutcome, CdcProfile, Identity, Mode, Pad, SealOpts, VaultRetention,
    CDC_DEDUP, CDC_MEDIA, DEFAULT_CHUNK, MAX_NEST_DEPTH, OVERTURE, VESSEL,
};
use std::fs;
use std::io::Read;

/// When set, human status lines go to stderr so stdout stays clean (`--json`, `-o -`).
static HUMAN_TO_STDERR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Extra fields (already JSON, each starting with `,`) for the `--json` result line.
static JSON_EXTRA: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// A human status line: stdout normally, stderr when stdout carries data or JSON.
macro_rules! say_raw {
    ($($t:tt)*) => {
        // Stored names can carry terminal controls: print them escaped.
        if MINIMAL_SHOWN.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            // `sigil scry` showed its minimal view: the report is behind --details.
        } else if HUMAN_TO_STDERR.load(std::sync::atomic::Ordering::Relaxed) {
            eprint!("{}", sigil::shown::line(&format!($($t)*)));
        } else {
            print!("{}", sigil::shown::line(&format!($($t)*)));
        }
    };
}

/// A human status line: stdout normally, stderr when stdout carries data or JSON.
macro_rules! say {
    ($($t:tt)*) => {
        // Stored names can carry terminal controls: print them escaped.
        if MINIMAL_SHOWN.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            // `sigil scry` showed its minimal view: the report is behind --details.
        } else if HUMAN_TO_STDERR.load(std::sync::atomic::Ordering::Relaxed) {
            eprintln!("{}", sigil::shown::line(&format!($($t)*)));
        } else {
            println!("{}", sigil::shown::line(&format!($($t)*)));
        }
    };
}

static JSON_MODE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `sigil scry` without `--details` (and without `--json`): show the minimal view.
static SCRY_MINIMAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The minimal view was shown to a person at a terminal, so the technical report (and the
/// error headline it repeats) stays behind `--details`: 1 for a Sigil ("What you can
/// try" is still printed), 2 for a piece, packet or Codex folder (its card already says
/// what to do). Exit codes are unchanged.
static MINIMAL_SHOWN: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// The `--details` view already included a readable technical section on a terminal
/// stdout, so `scry_verdict` must not dump the raw report again.
static DETAILS_TECHNICAL_SHOWN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// True while a core command runs with `--json`.
fn json_on() -> bool {
    JSON_MODE.load(std::sync::atomic::Ordering::Relaxed)
}

fn json_extra(field: &str) {
    if let Ok(mut g) = JSON_EXTRA.lock() {
        g.push_str(field);
    }
}

/// A JSON string literal.
fn jq(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// `sigil seal - -o X`: stdin copied into a private temp folder beside X (so a large
/// pipe takes the normal large-file path), removed again when the seal ends.
struct StdinStage {
    dir: PathBuf,
    file: PathBuf,
}

impl StdinStage {
    fn from_input(
        input: &Path,
        output: &Path,
        name: Option<&str>,
    ) -> Result<Option<StdinStage>, Box<dyn std::error::Error>> {
        if input.as_os_str() != "-" {
            if name.is_some() {
                return Err("--stdin-name is only for `sigil seal -` (data on stdin)".into());
            }
            return Ok(None);
        }
        if output.as_os_str() == "-" {
            return Err(
                "seal writes a Sigil file: give -o PATH (stdout output is not supported)".into(),
            );
        }
        {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() {
                return Err("`sigil seal -` reads data from a pipe, but stdin is a terminal. Try: some-command | sigil seal - -o out.sg1".into());
            }
        }
        let name = name.unwrap_or("stdin");
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name == "."
            || name == ".."
        {
            return Err("--stdin-name must be a plain file name (no slashes)".into());
        }
        let parent = match output.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let leaf = output
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "mark".into());
        let dir = parent.join(format!(".{leaf}.stdin-{}", std::process::id()));
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&dir)?;
        let stage = StdinStage {
            file: dir.join(name),
            dir,
        };
        let n = {
            let mut f = fs::File::create(&stage.file)?;
            std::io::copy(&mut std::io::stdin().lock(), &mut f)?
        };
        if n == 0 {
            return Err(
                "stdin was empty: refusing to seal nothing (did the command before the pipe fail?)"
                    .into(),
            );
        }
        Ok(Some(stage))
    }
}

impl Drop for StdinStage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.file);
        let _ = fs::remove_dir(&self.dir);
    }
}

/// `sigil unseal X -o -`: one file's original bytes to stdout. A large-file pack is
/// streamed one checked part at a time; if a later part fails the exit code is non-zero
/// (treat the output as incomplete).
fn unseal_to_stdout(
    input: &Path,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    identities: &[Identity],
    star: Option<u32>,
    from_mb: Option<u32>,
    to_mb: Option<u32>,
) -> Result<u64, Box<dyn std::error::Error>> {
    use std::io::Write;
    // A Tome whose head is damaged is not a single file: refuse before writing anything.
    if let Some(why) = sigil::damaged_tome_head(input) {
        return Err(why.into());
    }
    let mut out = std::io::stdout().lock();
    if sigil::is_work_pack(input) {
        let (head, locs) = sigil::index_pack_keys(input, pass, companions, identities)?;
        let mib =
            |mb: u32| ((u64::from(mb) * 1024 * 1024) / u64::from(head.chunk_size.max(1))) as u32;
        let from = star.or(from_mb.map(mib)).unwrap_or(0);
        let to = star
            .or(to_mb.map(mib))
            .unwrap_or(head.stars.saturating_sub(1));
        let mut n = 0u64;
        let mut want = from;
        for loc in locs.iter().filter(|l| l.index >= from && l.index <= to) {
            if loc.index != want {
                return Err(format!("work pack incomplete: part {want} is missing").into());
            }
            let plain = sigil::unseal_star_at_keys(input, loc, pass, companions, identities)?;
            out.write_all(&plain)?;
            n += plain.len() as u64;
            want += 1;
        }
        if want <= to && want < head.stars {
            return Err(format!("work pack incomplete: part {want} is missing").into());
        }
        out.flush()?;
        return Ok(n);
    }
    if star.is_some() || from_mb.is_some() || to_mb.is_some() {
        return Err("--star / --from-mb / --to-mb are for a large-file pack".into());
    }
    // A classic seal with intact framing: checked whole first, then written a window at a
    // time (nothing reaches stdout unless the whole file checks out).
    if let Some(n) =
        sigil::unseal_file_classic_verified(input, &mut out, pass, companions, identities, input)?
    {
        return Ok(n);
    }
    let data = fs::read(input)?;
    let plain = sigil::unseal_ex_keys(&data, pass, companions, identities)?;
    out.write_all(&plain)?;
    out.flush()?;
    Ok(plain.len() as u64)
}

fn jstr(s: &str) -> String {
    sigil::doctor::json_str(s)
}
fn jsigner(pk: Option<&[u8; 32]>) -> String {
    pk.map_or("null".to_string(), |k| format!("\"{}\"", hex::encode(k)))
}
/// `--json` on a command that writes a proof / card: the file goes to `-o`, never into the JSON.
fn needs_output(json: bool, output: &Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    if json && output.is_none() {
        return Err("--json needs -o FILE: the data / proof / card is written there and the JSON only describes it".into());
    }
    Ok(())
}
/// A failed check with `--json`: one `ok:false` line (the caller still exits 2).
fn check_fail_json(json: bool, format: &str, e: &str) {
    if json {
        println!(
            "{{\"format\":\"{format}\",\"ok\":false,\"error\":{}}}",
            jstr(e)
        );
    }
}
fn jnums(v: &[u64]) -> String {
    v.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Log commands whose `--json` failure is `{"format":F,"ok":false,"exit":N,"error":…}`.
fn log_json_fail_format(cmd: &Cmd) -> Option<&'static str> {
    match cmd {
        Cmd::Log { cmd } => match cmd {
            LogCmd::Init { json: true, .. } => Some("sigil-log-init=1"),
            LogCmd::Append { json: true, .. } => Some("sigil-log-append=1"),
            LogCmd::Tombstone { json: true, .. } => Some("sigil-log-tombstone=1"),
            LogCmd::Shred { json: true, .. } => Some("sigil-log-shred=1"),
            LogCmd::Prove { json: true, .. } => Some("sigil-log-prove=1"),
            LogCmd::Card { json: true, .. } => Some("sigil-log-card=1"),
            LogCmd::CardProve { json: true, .. } => Some("sigil-log-card-prove=1"),
            LogCmd::ProveConsistency { json: true, .. } => Some("sigil-log-prove-consistency=1"),
            LogCmd::Privatize { json: true, .. } => Some("sigil-log-privatize=1"),
            LogCmd::Epoch { json: true, .. } => Some("sigil-log-epoch=1"),
            LogCmd::Pad { json: true, .. } => Some("sigil-log-pad=1"),
            LogCmd::EnableSegmentKeys { json: true, .. } => Some("sigil-log-enable-segment-keys=1"),
            LogCmd::AddSigner { json: true, .. } => Some("sigil-log-add-signer=1"),
            LogCmd::RotateSigner { json: true, .. } => Some("sigil-log-rotate-signer=1"),
            LogCmd::Adopt { json: true, .. } => Some("sigil-log-adopt=1"),
            LogCmd::Read { json: true, .. } => Some("sigil-log-read=1"),
            _ => None,
        },
        _ => None,
    }
}

/// `--json` result context: (command, output path) when the parsed command asked for it.
fn json_ctx(cmd: &Cmd) -> Option<(&'static str, Option<PathBuf>)> {
    match cmd {
        Cmd::Seal {
            json: true, output, ..
        } => Some(("seal", output.clone())),
        Cmd::Unseal {
            json: true, output, ..
        } => Some(("unseal", output.clone())),
        Cmd::Verify { json: true, .. } => Some(("verify", None)),
        Cmd::Gather {
            json: true, output, ..
        } => Some(("gather", output.clone())),
        Cmd::Scry { json: true, .. } => Some(("scry", None)),
        Cmd::IdentityTool {
            cmd: IdentityCmd::Protect { json: true, .. },
        } => Some(("identity protect", None)),
        Cmd::IdentityTool {
            cmd: IdentityCmd::AddPasskey { json: true, .. },
        } => Some(("identity add-passkey", None)),
        Cmd::IdentityTool {
            cmd: IdentityCmd::RemovePasskey { json: true, .. },
        } => Some(("identity remove-passkey", None)),
        Cmd::IdentityTool {
            cmd: IdentityCmd::Unprotect { json: true, .. },
        } => Some(("identity unprotect", None)),
        Cmd::IdentityTool {
            cmd: IdentityCmd::Info { json: true, .. },
        } => Some(("identity info", None)),
        Cmd::IdentityTool {
            cmd: IdentityCmd::ExportPublic { json: true, .. },
        } => Some(("identity export-public", None)),
        Cmd::Boot {
            cmd: BootCmd::Prepare { json: true, .. },
        } => Some(("boot prepare", None)),
        Cmd::Boot {
            cmd: BootCmd::Mend { json: true, .. },
        } => Some(("boot mend", None)),
        Cmd::Boot {
            cmd: BootCmd::Install { json: true, .. },
        } => Some(("boot install", None)),
        Cmd::Dispatch { json: true, .. } => Some(("dispatch", None)),
        Cmd::Overture { json: true, .. } => Some(("overture", None)),
        Cmd::ImportPgp { json: true, .. } => Some(("import-pgp", None)),
        Cmd::Mount {
            json: true,
            export_dir,
            ..
        } => Some(("mount", export_dir.clone())),
        Cmd::Umount { json: true, .. } => Some(("umount", None)),
        Cmd::Constellation {
            cmd: SkyCmd::Add { json: true, .. },
        } => Some(("constellation add", None)),
        Cmd::Constellation {
            cmd: SkyCmd::Atlas { json: true, .. },
        } => Some(("constellation atlas", None)),
        Cmd::Constellation {
            cmd: SkyCmd::Remove { json: true, .. },
        } => Some(("constellation remove", None)),
        Cmd::Constellation {
            cmd: SkyCmd::Scry { json: true, .. },
        } => Some(("constellation scry", None)),
        Cmd::Vault {
            cmd: VaultCmd::Track { json: true, .. },
        } => Some(("vault track", None)),
        Cmd::Vault {
            cmd: VaultCmd::Commit { json: true, .. },
        } => Some(("vault commit", None)),
        Cmd::Vault {
            cmd: VaultCmd::Restore { json: true, .. },
        } => Some(("vault restore", None)),
        Cmd::Vault {
            cmd: VaultCmd::Prune { json: true, .. },
        } => Some(("vault prune", None)),
        Cmd::Vault {
            cmd: VaultCmd::Remove { json: true, .. },
        } => Some(("vault remove", None)),
        Cmd::Vault {
            cmd: VaultCmd::Recipients { json: true, .. },
        } => Some(("vault recipients", None)),
        Cmd::Vault {
            cmd: VaultCmd::Retention { json: true, .. },
        } => Some(("vault retention", None)),
        Cmd::Vault {
            cmd: VaultCmd::Access { json: true, .. },
        } => Some(("vault access", None)),
        Cmd::Deluge {
            json: true, output, ..
        } => Some(("deluge", Some(output.clone()))),
        Cmd::SealFolderNames {
            json: true, output, ..
        } => Some(("seal-folder-names", Some(output.clone()))),
        Cmd::Keygen {
            json: true, output, ..
        } => Some(("keygen", Some(output.clone()))),
        Cmd::Path {
            json: true, output, ..
        } => Some(("path", output.clone())),
        Cmd::Sign { json: true, .. } => Some(("sign", None)),
        Cmd::Tidy { json: true, .. } => Some(("tidy", None)),
        Cmd::Gc { json: true, .. } => Some(("gc", None)),
        Cmd::Vault {
            cmd: VaultCmd::Status { json: true, .. },
        } => Some(("vault status", None)),
        Cmd::Vault {
            cmd: VaultCmd::Versions { json: true, .. },
        } => Some(("vault versions", None)),
        Cmd::Vault {
            cmd: VaultCmd::Export { json: true, .. },
        } => Some(("vault export", None)),
        Cmd::Mend {
            json: true,
            scan: true,
            ..
        } => Some(("mend", None)),
        Cmd::Mend {
            json: true, output, ..
        } => Some(("mend", output.clone())),
        Cmd::Upgrade { json: true, .. } => Some(("upgrade", None)),
        Cmd::Scatter {
            json: true, output, ..
        } => Some(("scatter", Some(output.clone()))),
        Cmd::Kit {
            cmd: KitCmd::Place {
                json: true, output, ..
            },
        } => Some(("kit place", Some(output.clone()))),
        Cmd::Kit {
            cmd: KitCmd::Mend {
                json: true, output, ..
            },
        } => Some(("kit mend", Some(output.clone()))),
        _ => None,
    }
}
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Parser)]
#[command(
    name = "sigil",
    // The product name as branding (the version line); the command stays `sigil`.
    display_name = "SIGIL",
    version = concat!(env!("CARGO_PKG_VERSION"), " (commit ", env!("SIGIL_GIT_COMMIT"), ")"),
    about = "Wrap a file so a damaged copy can still be restored, and so you can tell if it was swapped.",
    long_about = "Inscribe makes a .sg1 Sigil file. Scry checks it without unpacking. De-scribe gets the original back.\nDefault redundancy style is Reflection (~1.3× size, ~25% repair). Seal is opt-in for worse damage.\nFriendly start page (recipes + guide links): docs/START.md in the repo.\nNo command replaces an existing output unless you add --force; the input itself is never replaced.",
    after_long_help = "See docs/START.md in the repo for a plain-English map of everyday commands."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Passphrase for a passphrase-protected identity (an .sgk made with `keygen --pass`),
    /// read from the first line of a file only you can read. Used wherever an identity is
    /// opened (--identity, --unlock, --sign, sign --key, identity unprotect). Without it,
    /// Sigil asks on the terminal (hidden), or refuses when there is no terminal.
    #[arg(
        long = "identity-pass-file",
        value_name = "PATH",
        global = true,
        hide = true,
        value_parser = parse_pass_file
    )]
    identity_pass_file: Option<String>,
}

/// The `--identity-pass-file` passphrase, set once in `main` before any command runs.
static ID_PASS: std::sync::OnceLock<zeroize::Zeroizing<String>> = std::sync::OnceLock::new();

/// Open an identity file: plain, passkey (`SGKW`) or passphrase (`SGKP`; unlocked with
/// `--identity-pass-file` if given, else a hidden prompt, else refused).
fn load_identity(p: &Path) -> sigil::Result<Identity> {
    Identity::load_unlocking(p, ID_PASS.get().map(|s| s.as_bytes()))
}

#[derive(Subcommand)]
enum Cmd {
    /// Inscribe a file or a folder. Optional Dispatch after pack.
    /// Folder: `--exclude PATTERN` (repeatable) and DIR/.sigilignore leave matching files
    /// and whole folders out; `--no-ignore-file` skips the ignore file.
    #[command(visible_alias = "inscribe")]
    Seal {
        /// File or folder to wrap, or `-` to read the data from stdin (a pipe)
        input: PathBuf,
        /// Where to write the Sigil. Default: the input's name plus `.sg1`, next to it
        /// (`photo.jpg` → `photo.jpg.sg1`, `album` → `album.sg1`). Never replaces a file.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Replace OUTPUT if it is already there. Without it Sigil refuses and writes
        /// nothing (exit 1). The input itself is never replaced, not even with --force.
        #[arg(short = 'f', long)]
        force: bool,
        /// With `-` input: the name stored inside the Sigil (default `stdin`)
        #[arg(long = "stdin-name", value_name = "NAME")]
        stdin_name: Option<String>,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Repair style: Reflection (default), Seal, or Glyph
        #[arg(long, value_enum, default_value = "reflection")]
        mode: ModeArg,
        /// Encrypt with a passphrase. Use `-` to type it on the terminal (asked twice, hidden); a typed-out value is refused so it stays out of shell history. For scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Encrypt-to recipient: .pub / .sgk / OpenPGP cv25519 .asc / hex X25519 pk (repeatable). Implies encrypted.
        /// Alone is enough; with --pass, either passphrase OR matching --identity opens.
        #[arg(long = "to")]
        to: Vec<String>,
        /// Per-file Ward passphrase inside a Tome: --ward photos/cat.jpg=secret (repeatable).
        /// Needs --pass or --to as well, so the file names stay hidden.
        #[arg(long = "ward")]
        ward: Vec<String>,
        /// Per-file Ward passphrase from a file, like --pass-file: --ward-file photos/cat.jpg=PWFILE
        /// (repeatable; first line, owner-only permissions). Keeps it off the command line.
        #[arg(long = "ward-file", value_name = "PATH=PWFILE")]
        ward_file: Vec<String>,
        /// Opt-in (less safe): allow --ward without --pass / --to. File names and sizes in the
        /// pack are then readable without any key; only the warded files' contents are locked.
        #[arg(long = "ward-names-visible")]
        ward_names_visible: bool,
        /// Folder only: let a key read some files only: --for photos/=bob.pub (repeatable;
        /// a file or a folder). Needs --to or --pass, which open every file. Each --for key
        /// sees every file name and size, and opens only the files under its paths
        #[arg(long = "for", value_name = "PATH=KEY")]
        for_: Vec<String>,
        /// Folder only: refuse (write nothing, exit 1) when any path would be left out of the
        /// Tome (dotfiles and dot-folders, special files, broken links, empty folders).
        /// Without it those paths are listed on stderr and the Tome is written.
        #[arg(long = "fail-on-skip")]
        fail_on_skip: bool,
        /// Folder only: write the older Tome layout that older sigil builds can read: v1
        /// (folder list outside the repair data) without --pass / --to, v2 with them; no file
        /// details. By default a new unlocked Tome keeps its folder list inside the
        /// repair-protected body (protection against accidental damage only; add --pass / --to
        /// against deliberate edits), and every new Tome keeps file details.
        /// SIGIL_OLD_TOME_LAYOUT=1 does the same for every Tome writer (Vault commits too).
        #[arg(long = "old-tome-layout")]
        old_tome_layout: bool,
        /// Folder only (opt-in): also pack dotfiles and dot-folders (.env, .git, .ssh, ...).
        /// Off by default because they often hold secrets a person sharing a Tome does not
        /// expect in it; without it they are listed on stderr as not packed.
        #[arg(long = "dotfiles")]
        dotfiles: bool,
        /// Folder only: do not keep file details (permissions, modified times, empty
        /// folders). Kept by default (a few bytes per file). Without them the Tome uses the
        /// previous layout (v3, or v2 with --pass / --to), which sigil builds from before
        /// file details can read; builds from before that need --old-tome-layout.
        #[arg(long = "no-file-details")]
        no_file_details: bool,
        /// Folder only: skip files/folders matching PATTERN (relative to the folder; a
        /// matching folder skips its whole subtree, unread). Repeatable, e.g.
        /// --exclude target/ --exclude '*.tmp'. A leading ./ is ignored. Same patterns as
        /// `log add --exclude`.
        #[arg(long = "exclude", value_name = "PATTERN")]
        exclude: Vec<String>,
        /// Folder only: do not read DIR/.sigilignore (only --exclude patterns apply).
        /// By default a .sigilignore at the top of DIR is read when present. UTF-8 BOMs
        /// at the start of that file are ignored.
        #[arg(long = "no-ignore-file")]
        no_ignore_file: bool,
        /// A purpose label stored in the Sigil. It is a note, never an access control
        #[arg(long)]
        covenant: Option<String>,
        /// Companion file the Sigil is tied to (repeatable): opening needs the same file again (`unseal --bind`). The tie is a CRC-32 usage check, not access control
        #[arg(long = "bind")]
        bind: Vec<PathBuf>,
        /// Part size in bytes for a large-file pack
        #[arg(long, default_value_t = DEFAULT_CHUNK)]
        chunk: u32,
        /// Single file larger than --chunk only: spend the repair share on parity across
        /// groups of parts instead of inside each part, so a burst, a lost front or end, or
        /// dense sector loss bigger than one part can be repaired. Same stored size.
        /// Needs a build that reads it (older builds refuse the file). Off by default.
        #[arg(long = "cross-chunk-repair", conflicts_with_all = ["combined_repair", "standard_repair"])]
        cross_chunk_repair: bool,
        /// Combined repair: a code inside every 512-byte block fixes scattered bit rot in
        /// place, and parity spread across the whole file rebuilds lost sectors, bursts and a
        /// cut-off end, at no more than the standard stored size. The default for a single file of 1 MiB or more
        /// or a folder body of 1 MiB or more; this flag also asks for it on a smaller one. Older builds refuse the file.
        #[arg(long = "combined-repair", conflicts_with = "standard_repair")]
        combined_repair: bool,
        /// Keep the standard layout (repair pieces inside each part) for a file or folder that would
        /// get combined repair by default, e.g. for builds from before combined repair.
        #[arg(long = "standard-repair")]
        standard_repair: bool,
        /// Single file only: split a large file into parts of equal size (at most --chunk
        /// each) instead of full parts plus a small last part. Same number of parts and
        /// stored size; a cut-off end then removes less of the last part. Off by default.
        #[arg(long = "even-chunks")]
        even_chunks: bool,
        /// Target size of one part in MiB (auto count). Default 4.
        #[arg(long, default_value_t = DEFAULT_PIECE_MB)]
        piece_mb: u32,
        /// Force number of parts (16–254). Overrides auto.
        #[arg(long)]
        shards: Option<u8>,
        /// First this many MiB are the boot (Overture). Copy those first; Play can start. 0 = whole file.
        #[arg(long, default_value_t = sigil::DEFAULT_OVERTURE_MB)]
        overture_mb: u32,
        /// Opt-in FastCDC chunking: `media` (1/4/8 MiB) or `dedup` (256KiB/1/4 MiB). Default = fixed 4 MiB.
        #[arg(long, value_enum)]
        cdc: Option<CdcArg>,
        /// MDS backend: vandermonde (default) or cauchy (opt-in after bake-off win). Env SIGIL_MDS.
        /// Cauchy is experimental (no header marker) — De-scribe with the same --mds. Single-star .sg1 only.
        #[arg(long, default_value = "vandermonde")]
        mds: String,
        /// Opt-in ciphertext-length padding for encrypted seals only (default off).
        /// `off` = no padding; `bucket` / `buckets` ≈ ≤6.25% growth; `max` / `pow2` = next power of two.
        /// Needs `--pass` / `--pass-file` / `--talisman` / `--to`. Single-file seals only for now.
        #[arg(long, default_value = "off", value_name = "MODE", value_parser = parse_pad_mode)]
        pad: Pad,
        /// Write the Sigil as separate pieces in this folder instead of one .sg1 (a single file only, not a folder)
        #[arg(long)]
        pieces: Option<PathBuf>,
        /// rsync destination, e.g. user@host:/backup/  (your usual truck)
        #[arg(long)]
        rsync: Option<String>,
        /// rclone destination, e.g. remote:bucket/path
        #[arg(long)]
        rclone: Option<String>,
        /// run `wormhole send` on the Sigil (needs magic-wormhole installed)
        #[arg(long)]
        wormhole: bool,
    },
    /// De-scribe a .sg1 back to the original file or folder (`--pass-file` / `--identity` when
    /// locked; `--repair` to open a bit-rotten copy; `--salvage` to save what still checks
    /// out from a damaged Tome). Aliases: de-scribe, describe
    #[command(visible_aliases = ["de-scribe", "describe"])]
    Unseal {
        input: PathBuf,
        /// Where to write; `-` streams one file's bytes to stdout. Default: next to the
        /// archive, under the file name stored in it (`photo.sg1` → `photo.jpg`), or the
        /// file's name without `.sg1` (a Tome → that folder; a locked file whose name is
        /// hidden). Never replaces a file.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Replace OUTPUT (or, for a Tome, files already in the OUTPUT folder) if already
        /// there. Without it Sigil lists them, refuses and writes nothing (exit 1). The
        /// file being opened is never replaced, not even with --force.
        #[arg(short = 'f', long)]
        force: bool,
        /// Machine-readable result on stdout (one JSON line); not with `-o -`
        #[arg(long)]
        json: bool,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity file (.sgk) to unlock a Warded Sigil file (repeatable). Tried before failing passphrase-required.
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Per-file Ward passphrase for one member of a Tome: --ward photos/cat.jpg=secret (repeatable; --ward-file keeps it off the command line)
        #[arg(long = "ward")]
        ward: Vec<String>,
        /// Per-file Ward passphrase from a file, like --pass-file: --ward-file photos/cat.jpg=PWFILE
        /// (repeatable; first line, owner-only permissions). Keeps it off the command line.
        #[arg(long = "ward-file", value_name = "PATH=PWFILE")]
        ward_file: Vec<String>,
        /// Companion file the Sigil was sealed with --bind (repeatable); it must be the same file. The tie is a CRC-32 usage check, not access control
        #[arg(long = "bind")]
        bind: Vec<PathBuf>,
        /// Pull only these paths out of a Tome (repeatable). e.g. --only photos/cat.jpg
        #[arg(long = "only")]
        only: Vec<String>,
        /// Tome: write the files your key opens and list the rest as locked (exit 7 when
        /// any is locked). Without it a Tome with a file your key cannot open writes nothing
        #[arg(long = "mine", conflicts_with_all = ["json", "salvage"])]
        mine: bool,
        /// Work pack: only this slice number (0-based)
        #[arg(long)]
        star: Option<u32>,
        /// Work pack: start at this payload offset (MiB)
        #[arg(long)]
        from_mb: Option<u32>,
        /// Work pack: stop at this payload offset (MiB)
        #[arg(long)]
        to_mb: Option<u32>,
        /// Must match Inscribe --mds when Cauchy was used. Env SIGIL_MDS.
        #[arg(long, default_value = "vandermonde")]
        mds: String,
        /// Opt-in: if the Sigil will not open, repair scattered bit flips in memory (same
        /// salvage as `mend --soft`, Merkle + true name checked) and open that. Writes no
        /// mended file; output is written only on success. Plain .sg1 only.
        #[arg(long)]
        repair: bool,
        /// Opt-in for a damaged Tome that will not open: save every file that still passes
        /// its own checks into the -o folder (repairing each one first if it can), never
        /// write one that fails, never overwrite. Unconfirmed names go under
        /// recovered-names/, taken names get .salvaged-N. Writes <output>.salvage-report.txt
        /// and lists restored / renamed / lost. Exit 0 all saved, 7 some saved (something
        /// lost or renamed), 2 nothing saved, 130 Ctrl-C. With --json the report is one
        /// JSON line on stdout.
        #[arg(long, conflicts_with_all = ["repair", "only", "star", "from_mb", "to_mb"])]
        salvage: bool,
        /// With --salvage: stop after this many seconds and report what was not tried
        /// (default: no time limit)
        #[arg(long = "max-secs", value_name = "SECS", requires = "salvage")]
        max_secs: Option<u64>,
        /// Tome with file details: apply stored permissions exactly, set-user-ID,
        /// set-group-ID and sticky bits included, ignoring the umask. By default those
        /// bits are dropped and permissions are limited by the umask.
        #[arg(long = "exact-modes", conflicts_with = "salvage")]
        exact_modes: bool,
    },
    /// Check a .sg1 Sigil file without writing anything: shards, Merkle binding, header copies
    /// (and with --read-data, the original bytes). Exit 0 ok, 1 key problem/error, 2 NOT recoverable,
    /// 5 damaged but repairable with `sigil mend`, 6 damaged and the repair not checked in time.
    /// Starts with the same plain summary as `scry` (in a terminal, or SIGIL_SUMMARY=1)
    Verify {
        input: PathBuf,
        /// Machine-readable result on stdout (one JSON line)
        #[arg(long)]
        json: bool,
        /// Deep read: open every part to the original bytes (decrypt + true-name check)
        #[arg(long = "read-data", conflicts_with = "read_data_subset")]
        read_data: bool,
        /// Deep read a rolling sample of parts, e.g. 10% (moves each day)
        #[arg(long = "read-data-subset", value_name = "P%", value_parser = sigil::readdata::parse_subset)]
        read_data_subset: Option<f64>,
        /// Fix the sample start instead of the daily rolling one
        #[arg(long = "subset-offset", value_name = "N")]
        subset_offset: Option<u64>,
        /// Key for a Warded Tome: list its (hidden) member names
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity file (.sgk) that opens a Sigil sealed to it with --to (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Ward passphrase of a Tome member, for --read-data: --ward-file photos/cat.jpg=PWFILE
        /// (repeatable; first line, owner-only permissions). There is no literal --ward here
        #[arg(long = "ward-file", value_name = "PATH=PWFILE")]
        ward_file: Vec<String>,
        /// Trusted signer of the detached .sig: 64-hex Ed25519 public key, or a .pub / .sgk file.
        /// Without it, an intact signature is reported as NOT trusted and the exit code is 8
        /// With it: exit 9 if another key signed, exit 1 if the file or .sig was changed,
        /// exit 10 if the .sig is missing
        #[arg(long)]
        signer: Option<String>,
    },
    /// Check a .sg1 Sigil file, or a vault or segment-log Codex folder, without unpacking it or needing a key: how many pieces are intact
    /// and how many are needed, the hash tree, the header copies.
    /// Exit 0 ok (a `needs repair` line means `unseal` still works and `sigil mend` restores full redundancy);
    /// 5 damaged but repairable with `sigil mend` (cannot open as-is, e.g. scattered bit rot;
    /// checked by running the repair in memory, at most SIGIL_SCRY_PROBE_SECS seconds, default 3);
    /// 6 damaged, that check did not finish (run `sigil mend` to find out);
    /// 2 NOT recoverable from this copy alone; 1 error or wrong/missing key.
    /// In a terminal it starts with a plain summary (what it is, lock, signature, repair data,
    /// features, status), read without a key; SIGIL_SUMMARY=1 always shows it, 0 never; --json
    /// has it as `about`. A valid Channel mana packet or scatter piece is named as one and
    /// exits 0 (facts only; it is not a whole Sigil). A damaged packet or piece is named as
    /// damaged and exits 1
    #[command(visible_alias = "gaze")]
    Scry {
        /// The Sigil Archive to check (.sg1, large-file archive, Tome, or constellation)
        input: PathBuf,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Run the full check in the same typography as the default view, plus a short
        /// technical section (scripts still get the full report on a pipe; --json is unchanged)
        #[arg(long, short = 'v')]
        details: bool,
        /// Key for a Warded Tome: list its (hidden) member names
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity file (.sgk) that opens a Sigil sealed to it with --to (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Trusted signer of the detached .sig: 64-hex Ed25519 public key, or a .pub / .sgk file.
        /// Without it, an intact signature is reported as NOT trusted and the exit code is 8
        /// With it: exit 9 if another key signed, exit 1 if the file or .sig was changed,
        /// exit 10 if the .sig is missing
        #[arg(long)]
        signer: Option<String>,
    },
    /// Seal the member names of an old Tome (SGDR v1, names in the clear) into a new
    /// sealed-directory pack (v2). Members are copied as they are; INPUT is never changed.
    SealFolderNames {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        input: PathBuf,
        /// Where to write the new Tome (the input is never changed)
        #[arg(short, long)]
        output: PathBuf,
        /// Replace OUTPUT if it is already there (without it: refused, nothing written, exit 1)
        #[arg(short = 'f', long)]
        force: bool,
        /// Passphrase: only `-` (hidden prompt); scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Passphrase file: seals the names, and must open at least one encrypted member
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Recipient the names are sealed to (repeatable)
        #[arg(long = "to")]
        to: Vec<String>,
        /// Identity (.sgk) that opens the old members (the key check when only --to is given)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Repair style: Reflection (default), Seal, or Glyph
        #[arg(long, value_enum, default_value = "reflection")]
        mode: ModeArg,
        /// Seal the names under a key that opens none of the members (ward-only packs)
        #[arg(long = "allow-new-key")]
        allow_new_key: bool,
    },
    /// Split a .sg1 into its piece files in a folder (one per shard) to spread over drives or
    /// links; any k pieces are enough for `sigil gather`
    ///
    /// Warns when the archive is not locked: anyone holding one piece can read parts of it.
    Scatter {
        input: PathBuf,
        /// Folder to write the pieces and manifest.txt into
        #[arg(short, long)]
        output: PathBuf,
        /// Replace piece files (and manifest.txt) already in OUTPUT with other contents
        /// (without it: refused, nothing written, exit 1). Pieces of this same Sigil are fine
        #[arg(short = 'f', long)]
        force: bool,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
    },
    /// Extra pieces: keep raining until the far side has any k. Alias: rain.
    ///
    /// Warns when the archive is not locked: anyone holding one piece, or some Channel packets, can read parts of it.
    #[command(visible_alias = "rain")]
    Deluge {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr. Not with --watch
        #[arg(long, conflicts_with = "watch")]
        json: bool,
        /// Replace numbered piece files (and manifest.txt) already in OUTPUT with other
        /// contents (without it: refused, nothing written, exit 1). Extra pieces never
        /// replace a file, and Channel mana never does either
        #[arg(short = 'f', long)]
        force: bool,
        input: PathBuf,
        /// Folder to write the pieces into
        #[arg(short, long)]
        output: PathBuf,
        /// How many extra pieces (max index 254; default 16). With --channel: extra packets
        /// per block (default: enough for 10% packet loss, as with --loss 10%)
        #[arg(long)]
        extra: Option<u8>,
        /// First extra part number (16–254). Different people pick different numbers so their rain does not overlap.
        /// Not with --channel (mana packets already get random symbol IDs, so senders rarely overlap).
        #[arg(long, conflicts_with = "fountain")]
        from: Option<u8>,
        /// Write only the new drops (for “they’re one short”). Not with --channel (a channel
        /// folder is topped up in place; use `gather --report` + `deluge --channel --answer`).
        #[arg(long, conflicts_with = "fountain")]
        only_rain: bool,
        /// Send it with rsync to this destination, e.g. user@host:/backup/
        #[arg(long)]
        rsync: Option<String>,
        /// Send it with rclone to this destination, e.g. remote:bucket/path
        #[arg(long)]
        rclone: Option<String>,
        /// Send it with `wormhole send` (needs magic-wormhole installed)
        #[arg(long)]
        wormhole: bool,
        /// Make one extra part, copy, see if they have enough, repeat until they do. Not with
        /// --channel (use `gather --report` + `deluge --channel --answer`).
        #[arg(long, conflicts_with = "fountain")]
        watch: bool,
        /// Channel: pour the Sigil out as mana (no 255 cap; RaptorQ codec). Writes .mana files.
        /// Gather rebuilds from any enough set (only .mana files are read). `--fountain` still works.
        /// Each packet gets a random symbol ID from RaptorQ's full 24-bit space (RFC 6330 3.2),
        /// so independent senders rarely overlap and partial shares can be pooled.
        #[arg(long = "channel", alias = "fountain")]
        fountain: bool,
        /// With --channel: number packets 0, 1, 2, ... (the old order) instead of at random.
        /// Two senders using this send the same packets
        #[arg(long, requires = "fountain")]
        sequential: bool,
        /// With --channel: expected packet loss (0.1 or 10%). Sigil works out the extra
        /// packets per block so the chance the far side cannot rebuild without a resend is at
        /// most 1 in 10 000, assuming each packet is lost independently (no bursts). Replaces --extra.
        #[arg(long, value_name = "P", requires = "fountain", conflicts_with = "extra", value_parser = sigil::fountain_loss::parse_loss)]
        loss: Option<f64>,
        /// With --channel: answer a receiver's `gather --report` line by writing exactly
        /// the packets each block is missing (fresh random IDs). A report for another file is refused.
        #[arg(long, value_name = "REPORT", requires = "fountain", conflicts_with_all = ["extra", "loss", "sequential", "watch"])]
        answer: Option<String>,
    },
    /// Rebuild a .sg1 from a folder of pieces (scatter / deluge / channel); any k of n will do.
    /// A Channel folder with complete mana for more than one file is refused (put each file's packets in its own folder).
    /// Extra INPUT paths and `--sources` pool packets from several folders or files; a missing
    /// or junk source is skipped and the rest are tried.
    Gather {
        input: PathBuf,
        /// More folders or files of pieces or Channel mana, pooled with INPUT
        #[arg(value_name = "EXTRA_INPUTS")]
        extra: Vec<PathBuf>,
        /// Newline-separated list of more source paths (`#` comments and blank lines ignored)
        #[arg(long, value_name = "FILE")]
        sources: Option<PathBuf>,
        /// Where to write the rebuilt .sg1 (or, with --open, the original). Needed unless --report
        #[arg(short, long, required_unless_present = "report")]
        output: Option<PathBuf>,
        /// Replace OUTPUT if it is already there (without it: refused, nothing written, exit 1)
        #[arg(short = 'f', long)]
        force: bool,
        /// Channel folder: print a one-line "have / need" receiver report (fits one
        /// uplink packet) instead of rebuilding. Send it back; the sender runs
        /// `sigil deluge --channel --answer "<line>"` to send exactly what is missing.
        #[arg(long, conflicts_with_all = ["watch", "open"])]
        report: bool,
        /// Also open the rebuilt Sigil to the original, so OUTPUT is the original (use --pass if it is locked)
        #[arg(long)]
        open: bool,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Wait for parts to show up. Write VESSEL when rebuilt so the sender can stop.
        #[arg(long)]
        watch: bool,
        /// If it cannot fully rebuild: still exit 2 and write no Sigil, but leave a JSON
        /// progress receipt at OUTPUT.partial.json (or on stdout with --json)
        #[arg(long, conflicts_with_all = ["watch", "report"])]
        partial: bool,
        /// Machine-readable result on stdout (one JSON line)
        #[arg(long, conflicts_with = "report")]
        json: bool,
    },
    /// Repair a damaged Sigil into a new healthy copy (no passphrase). Alias: repair.
    /// Plain `sigil mend damaged.sg1` tries the quick repair first, then the deeper repair for
    /// bit rot, and writes `damaged.mended.sg1` next to it (never over the input or an existing
    /// file). A result is kept only if it passes the Merkle check, and the true name
    /// when the file is not encrypted.
    /// A large-file work pack (SGWK) heals every torn chunk star in one go; -o may be the input. An atlas bag (.sga) gets every repairable star healed into a new bag.
    /// Several damaged copies of one Sigil (`sigil mend A.sg1 B.sg1 -o fixed.sg1`) are pooled: the good shards from every copy are combined.
    /// Exit 0 repaired; 2 too damaged (nothing written); 4 repair skipped (`--max-secs`, a
    /// "no" at the question, or too long with nobody to ask); 130 stopped with Ctrl-C.
    #[command(visible_alias = "repair")]
    Mend {
        /// The damaged Sigil Archive (.sg1, large-file archive, Tome, or atlas bag)
        input: PathBuf,
        /// More damaged copies of the same Sigil (.sg1). Their good shards are pooled with
        /// INPUT's; copies of different Sigils are refused
        #[arg(value_name = "MORE_COPIES")]
        more: Vec<PathBuf>,
        /// Where to write the repaired copy. Default: next to INPUT as `<name>.mended.<ext>`
        /// (`-2`, `-3`, … added if that name is taken); never the input, never an existing file
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Salvage CRC-failed (bit-rotten) shard bodies: per-column Reed-Solomon error
        /// correction (scattered bit flips), then soft-RS / GMD-lite. Output is kept only if
        /// the Merkle binding and true name match. Plain `mend` already does this when the
        /// quick repair fails; `--soft` stays for scripts
        #[arg(long)]
        soft: bool,
        /// Only try the quick repair (whole shards that pass their CRC); skip the deeper
        /// bit-rot repair that plain `mend` falls back to
        #[arg(long, conflicts_with = "soft")]
        hard_only: bool,
        /// Only look: report the kind of damage, which repair it needs and a rough time
        /// estimate, then stop. Writes nothing. Exit 0, including when the body is
        /// probably too damaged. Exit 2 only when the companion vow cannot be recovered.
        #[arg(long, conflicts_with_all = ["output", "max_secs"])]
        scan: bool,
        /// For scripts and scheduled jobs: scan first, and if the padded time estimate is
        /// over SECS, write nothing and exit 4 ("repair skipped") instead of repairing
        #[arg(long, value_name = "SECS")]
        max_secs: Option<u64>,
        /// Start even a long repair without asking first (plain `mend` asks on a terminal
        /// when the estimate is over about 2 minutes, and skips with exit 4 when nobody can
        /// be asked and the estimate is over 15 minutes)
        #[arg(short = 'y', long, conflicts_with = "scan")]
        yes: bool,
        /// A GNU ddrescue mapfile for INPUT (as rescued from a failing disk). Bytes it lists
        /// as not read are treated as known-missing, which roughly doubles the damage a
        /// piece of the repair code can take there. The map is only a hint: when the
        /// guided repair does not pass the full check, plain mend runs instead.
        /// One single Sigil file or large-file Sigil at a time
        #[arg(long, value_name = "MAPFILE", conflicts_with_all = ["scan", "hard_only", "more"])]
        bad_map: Option<PathBuf>,
    },
    /// Wrap an existing large-file work pack (`SGWK`) in combined repair (`SGDRWRAP`)
    /// without a key or passphrase. Default output: `INPUT.upgraded.sg1`, placed
    /// without replacing a file that is already there. Without `--repair`, prints a
    /// no-op and writes nothing. Classic single `SGIL` seals are refused (they need
    /// a reader change first).
    Upgrade {
        /// The existing `.sg1` work pack (plain or encrypted)
        input: PathBuf,
        /// Where to write the upgraded file. Default: `INPUT.upgraded.sg1`. Never
        /// replaces an existing file. Conflicts with `--in-place`
        #[arg(short, long, conflicts_with = "in_place")]
        output: Option<PathBuf>,
        /// Replace INPUT. With keep-old (the default), INPUT is moved to
        /// `INPUT.prev-<short-id>` and the new file is then placed at INPUT; a
        /// crash between those steps leaves the previous copy at the backup path.
        /// `--no-keep-old` replaces INPUT with one rename. A symbolic-link INPUT
        /// is replaced itself; the target is left untouched
        #[arg(long, conflicts_with = "output")]
        in_place: bool,
        /// Repair layout to add. `combined` wraps the pack in `SGDRWRAP`. Without
        /// this flag, upgrade is a no-op and writes nothing
        #[arg(long, value_name = "LAYOUT")]
        repair: Option<UpgradeRepairArg>,
        /// With `--in-place`, keep the previous file as `INPUT.prev-<short-id>` (default)
        #[arg(long, conflicts_with = "no_keep_old")]
        keep_old: bool,
        /// With `--in-place`, do not keep the previous file
        #[arg(long = "no-keep-old", conflicts_with = "keep_old")]
        no_keep_old: bool,
        /// Verify the input and report what would change; write nothing
        #[arg(long)]
        dry_run: bool,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
    },
    /// Copy an existing Sigil with rsync, rclone, and/or wormhole.
    #[command(visible_alias = "send")]
    Dispatch {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        input: PathBuf,
        /// Copy with rsync to this destination, e.g. user@host:/backup/
        #[arg(long)]
        rsync: Option<String>,
        /// Copy with rclone to this destination, e.g. remote:bucket/path
        #[arg(long)]
        rclone: Option<String>,
        /// Send it with `wormhole send` (needs magic-wormhole installed)
        #[arg(long)]
        wormhole: bool,
        /// Send only the Overture (boot) bytes first
        #[arg(long)]
        overture: bool,
    },
    /// Share a rain folder with others. First to rebuild starts Deluge. Alias: coven.
    #[command(visible_alias = "coven")]
    Circle {
        /// Local folder of parts
        input: PathBuf,
        /// Local folder to write new parts into
        #[arg(short, long)]
        output: PathBuf,
        /// Other people's rain folders: user@host:rain/ or a local path
        #[arg(long = "peer")]
        peers: Vec<String>,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Also open the rebuilt Sigil to the original when a peer finishes first
        #[arg(long)]
        open: bool,
        /// New parts to mint each time we are already whole (for the others)
        #[arg(long, default_value_t = 8)]
        extra: u8,
    },
    /// Plex/Jellyfin or any HTTP player: De-scribe the bytes they ask for (work-pack slices). Alias: showing, unveil.
    #[command(visible_aliases = ["showing", "unveil"])]
    Show {
        input: PathBuf,
        /// e.g. 127.0.0.1:7845 (Plex on this machine)
        #[arg(long, default_value = "127.0.0.1:7845")]
        bind: String,
        /// URL written into the .strm (change if Plex is on another PC)
        #[arg(long, default_value = "http://127.0.0.1:7845")]
        public: String,
        /// Write Title.strm into this Plex/Jellyfin library folder
        #[arg(long)]
        plex: Option<PathBuf>,
        /// Write this exact .strm path
        #[arg(long)]
        strm: Option<PathBuf>,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Seconds with no reads before the temp copy is deleted (default 20 min). Ctrl-C, SIGTERM and SIGHUP also delete it and stop. SIGKILL cannot be caught; the next show or open removes leftover sigil-showing-* files of yours that are stale.
        #[arg(long, default_value_t = 1200)]
        idle: u64,
    },
    /// What to copy first so Play can start (Blizzard-style boot).
    Overture {
        input: PathBuf,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
    },
    /// De-scribe to temp, open in the usual app, delete when you press Enter.
    Open {
        input: PathBuf,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity file (.sgk) that opens a Sigil sealed to it with --to (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Per-file Ward passphrase for one member of a Tome: --ward photos/cat.jpg=secret (repeatable; --ward-file keeps it off the command line)
        #[arg(long = "ward")]
        ward: Vec<String>,
        /// Per-file Ward passphrase from a file, like --pass-file: --ward-file photos/cat.jpg=PWFILE
        /// (repeatable; first line, owner-only permissions). Keeps it off the command line.
        #[arg(long = "ward-file", value_name = "PATH=PWFILE")]
        ward_file: Vec<String>,
        /// Take only these paths out of a Tome (repeatable), e.g. --only photos/cat.jpg
        #[arg(long = "only")]
        only: Vec<String>,
        /// Don't delete the temp copy
        #[arg(long)]
        keep: bool,
    },
    /// Check this copy of Sigil: known answers for its ciphers and repair code, then a seal,
    /// check, open and repair round trip in every mode and three refusals. Writes nothing.
    /// Exit 0 when every check passes, 1 otherwise.
    Selftest,
    /// Prove an existing archive can be verified and, with a key, opened into a private
    /// scratch folder. The archive is never changed. The scratch folder is always deleted.
    /// Exit 0 on PASS, 1 on FAIL.
    Drill {
        /// The Sigil archive to drill (.sg1 seal, work pack, combined-repair file, or Tome)
        input: PathBuf,
        /// Read the passphrase from the first line of a file only you can read
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "key", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman) used instead of --pass-file
        #[arg(long)]
        key: Option<PathBuf>,
        /// Write a dated receipt here. Refused if the path already exists
        #[arg(long, value_name = "PATH")]
        receipt: Option<PathBuf>,
        /// Machine-readable result on stdout (one JSON line) on both pass and fail
        #[arg(long)]
        json: bool,
    },
    /// Split a key file into shares: any NEED of them rebuild it, fewer reveal nothing.
    /// Works on any key file (an identity .sgk, a passphrase file, a raw key). Each share is a
    /// small private text file; give each one to a different person or place.
    Keysplit {
        /// The key file to split (at most 4096 bytes); it is not changed
        key: PathBuf,
        /// How many shares rebuild the key
        #[arg(long, default_value_t = 3)]
        need: u8,
        /// How many shares to make (at most 16)
        #[arg(long, default_value_t = 5)]
        of: u8,
        /// Folder for the shares (default: the key's folder). Existing files are never replaced
        #[arg(short, long, value_name = "FOLDER")]
        output: Option<PathBuf>,
    },
    /// Rebuild a key file from shares made by `sigil keysplit`. Refuses too few shares,
    /// shares of different splits, a damaged share and a forged one; writes nothing then.
    Keyjoin {
        /// The share files (at least as many as the split needs)
        #[arg(required = true, value_name = "SHARES")]
        shares: Vec<PathBuf>,
        /// Where to write the rebuilt key (a new file, owner-only)
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Write an identity key. Default: modern .sgk (X25519 encrypt-to + Ed25519 attest).
    /// Use --legacy / --attest-only for the old raw 32-byte Ed25519/Talisman seed.
    Keygen {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Where to write the identity file (.sgk); its public half is written beside it
        #[arg(short, long)]
        output: PathBuf,
        /// Replace OUTPUT and its public half if already there. Without it Sigil refuses and
        /// writes nothing (exit 1), so an existing key is never lost by accident.
        #[arg(short = 'f', long)]
        force: bool,
        /// Also write public half here (default: <output>.pub)
        #[arg(long = "pub-out")]
        pub_out: Option<PathBuf>,
        /// Legacy raw 32-byte Ed25519 attest seed (also Talisman). Alias: --attest-only.
        #[arg(long = "legacy", alias = "attest-only")]
        legacy: bool,
        /// Force modern ECC identity even if defaults change later.
        #[arg(long = "ecc", default_value_t = true)]
        ecc: bool,
        /// Protect the new identity with a FIDO2 passkey (hmac-secret / PRF) — the plain
        /// secret is never written to disk. Needs a build with `--features passkey`.
        #[arg(long, conflicts_with = "legacy")]
        passkey: bool,
        /// Relying-party id for the passkey credential.
        #[arg(long = "rp-id", default_value = sigil::passkey::DEFAULT_RP_ID, requires = "passkey")]
        rp_id: String,
        /// Touch-only passkey (skip PIN / user verification). Default requires UV.
        #[arg(long = "no-uv", requires = "passkey")]
        no_uv: bool,
        /// Lock the new identity with a passphrase: `--pass -` asks twice on the terminal
        /// (hidden). The plain secret is never written to disk. Open it later with the same
        /// passphrase (asked on the terminal, or --identity-pass-file PATH in scripts).
        #[arg(long, value_parser = PassParser(true), conflicts_with_all = ["legacy", "passkey"])]
        pass: Option<String>,
        /// Like --pass, but read the new passphrase from the first line of a file only you can read
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with_all = ["pass", "legacy", "passkey"], value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Write the key without a passphrase. On a terminal, `keygen` asks for one by
        /// default (twice, hidden); scripts and `--json` are never asked
        #[arg(long = "no-pass", conflicts_with_all = ["pass", "pass_file", "passkey", "legacy"])]
        no_pass: bool,
    },
    /// Identity key-file tools: passkey protect / unprotect / backup keys / info.
    #[command(name = "identity")]
    IdentityTool {
        #[command(subcommand)]
        cmd: IdentityCmd,
    },
    /// Import an OpenPGP Curve25519 key (Ed25519 primary + cv25519/X25519 subkey; v4 or RFC 9580 v6).
    /// Public key → .pub for --to. Secret key (plain, CFB, or AEAD/Argon2-protected) + -o → .sgk for --identity.
    #[command(name = "import-pgp", visible_alias = "pgp-import")]
    ImportPgp {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Armored (.asc) or binary OpenPGP key export
        input: PathBuf,
        /// Write the secret identity here (.sgk v2); needs a secret export (asks for its passphrase if protected)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Write the public half here (default: <output>.pub, else <input>.pub)
        #[arg(long = "pub-out")]
        pub_out: Option<PathBuf>,
        /// Read the secret key's passphrase from the first line of this file
        /// (else $SIGIL_PGP_PASSPHRASE, else a no-echo prompt). Never logged.
        #[arg(long = "passphrase-file", requires = "output")]
        passphrase_file: Option<PathBuf>,
        /// Lock the imported identity to a FIDO2 passkey (plain secret never written).
        #[arg(long, requires = "output")]
        passkey: bool,
    },
    /// Sign a Sigil (writes file.sg1.sig). Alias: attest.
    #[command(visible_alias = "attest")]
    Sign {
        input: PathBuf,
        /// Identity (.sgk) or key file whose signing key makes the attestation
        #[arg(long)]
        key: PathBuf,
        /// Replace an existing INPUT.sig made by another key or for other contents
        /// (without it: refused, nothing written, exit 1). Signing again with the same key
        /// is fine: the signature comes out the same
        #[arg(short = 'f', long)]
        force: bool,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
    },
    /// Live USB: wrap squashfs so initrd can Scry and mend before it mounts. Alias: keystone.
    #[command(visible_alias = "keystone")]
    Boot {
        #[command(subcommand)]
        cmd: BootCmd,
    },
    /// Move an old-layout vault (`x.sgv/`) or flat constellation folder into a Codex
    /// (`name.sigil/` folder). Copies, verifies fingerprints, then removes the old files.
    Tidy {
        /// Vault live path / `.sgv` chart dir, or constellation folder
        path: PathBuf,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Show what would move; change nothing
        #[arg(long)]
        dry_run: bool,
        /// Optional: open the card to also check no star goes missing
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity (.sgk) that opens an encrypt-to card (repeatable; optional)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
    },
    /// Reclaim orphan stars / versions and abandoned temp files from a Codex (`name.sigil/` folder)
    /// (report-only unless --apply). Never deletes anything the card / CHART lists, nor cold/ folders (Frost Rune).
    Gc {
        /// Vault live path / `.sigil` / `.sgv`, or constellation folder / `.sigil`
        path: PathBuf,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Delete for real (default: report only)
        #[arg(long)]
        apply: bool,
        /// Report only (this is already the default; kept so scripts can say so)
        #[arg(long = "dry-run", conflicts_with = "apply")]
        dry_run: bool,
        /// Passphrase of a warded constellation card (gc must read the list)
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity (.sgk) that opens an encrypt-to card (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Only reclaim temp files older than this many seconds (default 3600)
        #[arg(long = "temp-age", default_value_t = sigil::gc::DEFAULT_TEMP_AGE_SECS)]
        temp_age: u64,
    },
    /// Read-only health check of a vault or constellation: manifest, old layout, missing
    /// members, bit rot (ECC verify), orphans/temp files, cold folders (Frost Rune). Exit 0 healthy, 1 warnings,
    /// 2 problems, 3 could not check. `--fix` only tidies an old layout and runs gc --apply.
    #[command(name = "detect", alias = "doctor")]
    Doctor {
        /// Vault live path / `.sigil` / `.sgv`, or constellation folder / `.sigil`
        path: PathBuf,
        /// Machine-readable report on stdout
        #[arg(long)]
        json: bool,
        /// Safe fixes only: `sigil tidy` an old layout, then `sigil gc --apply`. Never touches bit rot, missing members or cold folders
        #[arg(long)]
        fix: bool,
        /// Skip bit-level verification (existence and structure only)
        #[arg(long)]
        quick: bool,
        /// Treat PATH as a folder of .sg1 Sigils and .sgp pieces: repair scattered bit flips
        /// in a Sigil (as `mend --soft`) and rewrite it only when Merkle + true name pass;
        /// uncorrectable Sigils and damaged pieces are reported and left byte-identical.
        /// Exit 2 if any are uncorrectable. Pieces are checked with the same verification as
        /// `sigil scry` on a piece. A piece that cannot be checked, a limit hit, a missing
        /// path, a file instead of a folder, or a folder with nothing to check exits 3
        /// ("nothing was checked" / "could not check"), never 0.
        #[arg(long, conflicts_with_all = ["json", "fix", "quick"])]
        scrub: bool,
        /// Passphrase of a warded constellation card
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity (.sgk) that opens an encrypt-to card (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Only count temp files older than this many seconds as abandoned (default 3600)
        #[arg(long = "temp-age", default_value_t = sigil::gc::DEFAULT_TEMP_AGE_SECS)]
        temp_age: u64,
    },
    /// Append-only segment log: each append seals one batch as an immutable segment star,
    /// chained in a Merkle/hash-chained INDEX (optionally Ed25519-signed). Lives in a Codex (`name.sigil/` folder).
    Log {
        #[command(subcommand)]
        cmd: LogCmd,
    },
    /// Named list of stars. Add unique files; rsync the folder; atlas to carry the bag.
    Constellation {
        #[command(subcommand)]
        cmd: SkyCmd,
    },
    /// Frost Rune: spread a Seal across cold drives (Option A placement). Alias: frost-rune.
    /// Old names `kit` / `cold-usb` still work (deprecated).
    #[command(name = "frost", visible_alias = "frost-rune", aliases = ["kit", "cold-usb"])]
    Kit {
        #[command(subcommand)]
        cmd: KitCmd,
    },
    /// Walk nested .sg1 seals (breadcrumb) without unpacking the durable store. Aliases: walk, ls.
    #[command(visible_aliases = ["walk", "ls"])]
    Path {
        /// Outer .sg1 (Tome or single-file Sigil file)
        input: PathBuf,
        /// Machine-readable view on stdout (one JSON line: trail, kind, name, entries); not with
        /// --pretty. For a log / constellation / vault folder use their own listing commands
        #[arg(long, conflicts_with = "pretty")]
        json: bool,
        /// Breadcrumb segments (positional). Same as repeating --into.
        segments: Vec<String>,
        /// Descend into this entry / nest layer (repeatable). Use `.` to unwrap a single-file nest.
        #[arg(long = "into")]
        into: Vec<String>,
        /// Key for a Warded Tome (and Warded members): walk its hidden names
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity file (.sgk) that opens a Sigil sealed to it with --to (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Per-file Ward passphrase for one member of a Tome: --ward photos/cat.jpg=secret (repeatable; --ward-file keeps it off the command line)
        #[arg(long = "ward")]
        ward: Vec<String>,
        /// Per-file Ward passphrase from a file, like --pass-file: --ward-file photos/cat.jpg=PWFILE
        /// (repeatable; first line, owner-only permissions). Keeps it off the command line.
        #[arg(long = "ward-file", value_name = "PATH=PWFILE")]
        ward_file: Vec<String>,
        /// Max nest depth (hard cap 32).
        #[arg(long, default_value_t = MAX_NEST_DEPTH)]
        depth: usize,
        /// Extract the current view (nested Sigil or leaf bytes) to this path — temp-friendly; outer .sg1 unchanged.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Human inspect card: framed header, tree of members, seal health for a single Sigil.
        /// Color when stdout is a terminal (NO_COLOR off; CLICOLOR_FORCE=1 forces). SIGIL_ASCII=1 for +-| frames.
        /// Default output stays plain and stable for scripts.
        #[arg(long)]
        pretty: bool,
    },
    /// Version tip + drift detect for a live path (its Codex, `NAME.sigil/`; an older `.sgv` folder still works). Alias: backup.
    #[command(visible_alias = "backup")]
    Vault {
        #[command(subcommand)]
        cmd: VaultCmd,
    },
    /// FUSE mount (read-only) or export-dir of a .sg1 / SGDR pack, vault tip, or segment log. Alias: fuse.
    /// Durable seal / log is never rewritten. Use --export-dir --writable for a dirty cleartext vault tree.
    /// A `kind=log` Codex (`name.sigil/` folder) mounts as one file per live segment (tombstones omitted).
    #[command(visible_alias = "fuse")]
    Mount {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr. Needs
        /// --export-dir (a FUSE mount runs until unmounted)
        #[arg(long, requires = "export_dir")]
        json: bool,
        /// .sg1 / SGDR pack, vault live path / `.sgv` (with --vault), or segment log (`events` / `events.sigil`)
        input: PathBuf,
        /// Empty directory mountpoint (ignored with --export-dir)
        mountpoint: PathBuf,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity file (.sgk) that opens a Sigil sealed to it with --to (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Per-file Ward passphrase for one member of a Tome: --ward photos/cat.jpg=secret (repeatable; --ward-file keeps it off the command line)
        #[arg(long = "ward")]
        ward: Vec<String>,
        /// Per-file Ward passphrase from a file, like --pass-file: --ward-file photos/cat.jpg=PWFILE
        /// (repeatable; first line, owner-only permissions). Keeps it off the command line.
        #[arg(long = "ward-file", value_name = "PATH=PWFILE")]
        ward_file: Vec<String>,
        /// Mount the vault tip seal for this live path / its Codex (`.sigil`, or an older `.sgv` folder)
        #[arg(long)]
        vault: bool,
        /// Materialize a tree here instead of FUSE (seal still intact)
        #[arg(long)]
        export_dir: Option<PathBuf>,
        /// With --export-dir: writable cleartext + `.sigil-dirty` sidecar (re-seal via vault commit --from-export)
        #[arg(long)]
        writable: bool,
        /// Tome or folder vault: show only the files your --identity keys open and list the
        /// rest as locked (with --export-dir, exit 7 when any is locked). Without it, a key
        /// that opens only some of the files is refused
        #[arg(long, conflicts_with_all = ["writable", "json"])]
        mine: bool,
        /// Segment log only: present each named member under its original relative path
        /// (newest live version only, deleted members hidden, compacted members unpacked)
        #[arg(long)]
        names: bool,
    },
    /// Unmount a Sigil FUSE mountpoint (`fusermount3 -u`). Alias: unmount.
    #[command(visible_alias = "unmount")]
    Umount {
        mountpoint: PathBuf,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
    },
    /// Bake-off Vandermonde vs Cauchy MDS (encode + multi-erasure decode MiB/s).
    #[command(name = "bench-mds")]
    BenchMds {
        /// Iterations per (backend, k/n, size). Default 3.
        #[arg(long, default_value_t = 3)]
        iters: usize,
    },
}

#[derive(Subcommand)]
enum IdentityCmd {
    /// Lock a plain .sgk (v1 or imported v2) under a FIDO2 passkey (SGKW key file, --passkey)
    /// or a passphrase (SGKP key file, --pass - / --pass-file).
    Protect {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        input: PathBuf,
        /// Write the protected identity here
        #[arg(short, long, required_unless_present = "in_place")]
        output: Option<PathBuf>,
        /// Replace the input file (atomic rename). Delete other plain copies yourself.
        #[arg(long = "in-place", conflicts_with = "output")]
        in_place: bool,
        /// Protection method: a FIDO2 passkey (or give --pass / --pass-file instead)
        #[arg(long, required_unless_present_any = ["pass", "pass_file"])]
        passkey: bool,
        #[arg(long = "rp-id", default_value = sigil::passkey::DEFAULT_RP_ID)]
        rp_id: String,
        /// Touch-only (no PIN / user verification)
        #[arg(long = "no-uv", conflicts_with_all = ["pass", "pass_file"])]
        no_uv: bool,
        /// Protection method: a passphrase. `--pass -` asks twice on the terminal (hidden)
        #[arg(long, value_parser = PassParser(true), conflicts_with = "passkey")]
        pass: Option<String>,
        /// Like --pass, but read the new passphrase from the first line of a file only you can read
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with_all = ["pass", "passkey"], value_parser = parse_pass_file)]
        pass_file: Option<String>,
    },
    /// Add a backup passkey slot (unlock with an existing one, then register a new key).
    #[command(name = "add-passkey")]
    AddPasskey {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        input: PathBuf,
        /// Relying-party id for the passkey (advanced)
        #[arg(long = "rp-id", default_value = sigil::passkey::DEFAULT_RP_ID)]
        rp_id: String,
        /// Touch-only (no PIN / user verification)
        #[arg(long = "no-uv")]
        no_uv: bool,
    },
    /// Remove passkey slot N (see `identity info`). Refuses to drop the last slot.
    #[command(name = "remove-passkey")]
    RemovePasskey {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        input: PathBuf,
        /// Passkey slot to remove (see `identity info`)
        #[arg(long)]
        slot: usize,
    },
    /// Write a plain .sgk back out (unlocks with the passkey, or the passphrase: asked on the
    /// terminal, or --identity-pass-file PATH).
    Unprotect {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        input: PathBuf,
        /// Where to write the plain identity file (.sgk)
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Show identity kind, public keys and passkey slots (no unlock, no secrets).
    Info {
        input: PathBuf,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
    },
    /// Write only the public half of an identity (.sgk) or public key (.pub) to a new file.
    #[command(name = "export-public")]
    ExportPublic {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Identity or public key to read
        input: PathBuf,
        /// New file for the public key; an existing file is never overwritten
        #[arg(short, long)]
        output: PathBuf,
    },
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Start tracking a live file or folder: create a Codex (`<path>.sigil/` folder) and seal v1. Alias: init.
    /// A folder becomes a folder vault (each version is a Tome). An existing `.sgv/` sidecar keeps being used until `sigil tidy`.
    #[command(visible_alias = "init")]
    Track {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Live file or folder to protect
        path: PathBuf,
        /// Repair style: Reflection (default), Seal, or Glyph
        #[arg(long, value_enum, default_value = "reflection")]
        mode: ModeArg,
        /// Encrypt with a passphrase. Use `-` to type it on the terminal (asked twice, hidden); a typed-out value is refused so it stays out of shell history. For scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Encrypt-to recipient (.pub / .sgk / hex pk); repeatable
        #[arg(long = "to")]
        to: Vec<String>,
        /// Folder vault: per-file Ward passphrase, --ward photos/cat.jpg=secret (repeatable)
        #[arg(long = "ward")]
        ward: Vec<String>,
        /// Per-file Ward passphrase from a file, like --pass-file: --ward-file photos/cat.jpg=PWFILE
        /// (repeatable; first line, owner-only permissions). Keeps it off the command line.
        #[arg(long = "ward-file", value_name = "PATH=PWFILE")]
        ward_file: Vec<String>,
        /// Folder only: store each distinct file once and share it between versions
        /// (shared-file layout; much smaller when most files stay the same). With --to,
        /// each file is sealed to those readers and write rights turn on.
        #[arg(long)]
        shared: bool,
        /// Sealed shared-file vault (`--shared --to`): this key (.sgk) is the first admin
        /// and writer. Write rights are signed before the Codex is in place.
        #[arg(long = "identity", value_name = "KEY.sgk")]
        identity: Option<PathBuf>,
        /// Sealed shared-file vault (`--shared --to`): leave write rights off.
        #[arg(long = "no-write-rights", conflicts_with = "identity")]
        no_write_rights: bool,
    },
    /// Report drift of live bytes vs tip true-name (match | changed | missing-seal | missing-live).
    /// Default names the live file, tip and drift only; paths and digests are behind --details.
    Status {
        /// Live file or its Codex (`.sigil`, or an older `.sgv` folder)
        path: PathBuf,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Also print the live path and short digests
        #[arg(long)]
        details: bool,
        /// Vault with write limits: key(s) that read the vault, to check versions saved by
        /// limited writers (repeatable; a key that reads only some files is enough for those)
        #[arg(long = "identity", value_name = "KEY.sgk")]
        identity: Vec<PathBuf>,
        /// Vault with write limits sealed with a passphrase: read it from this file
        #[arg(long = "pass-file", value_name = "PATH", value_parser = parse_pass_file)]
        pass_file: Option<String>,
    },
    /// Re-seal live (or a dirty --from-export tree) into the next version; tip moves.
    /// Skips when already matching unless --force.
    Commit {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Live file or its Codex (`.sigil`, or an older `.sgv` folder); optional when --from-export supplies the target via sidecar
        path: Option<PathBuf>,
        /// Dirty export dir from `mount … --export-dir DIR --writable`
        #[arg(long = "from-export")]
        from_export: Option<PathBuf>,
        /// Repair style: Reflection (default), Seal, or Glyph
        #[arg(long, value_enum, default_value = "reflection")]
        mode: ModeArg,
        /// Encrypt with a passphrase. Use `-` to type it on the terminal (asked twice, hidden); a typed-out value is refused so it stays out of shell history. For scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Encrypt-to recipient (.pub / .sgk / hex pk); repeatable
        #[arg(long = "to")]
        to: Vec<String>,
        /// Folder vault: per-file Ward passphrase, --ward photos/cat.jpg=secret (repeatable)
        #[arg(long = "ward")]
        ward: Vec<String>,
        /// Per-file Ward passphrase from a file, like --pass-file: --ward-file photos/cat.jpg=PWFILE
        /// (repeatable; first line, owner-only permissions). Keeps it off the command line.
        #[arg(long = "ward-file", value_name = "PATH=PWFILE")]
        ward_file: Vec<String>,
        /// Commit even when cleartext already matches tip
        #[arg(long)]
        force: bool,
        /// After commit, keep only the newest N version seals (overrides light policy for this commit)
        #[arg(long)]
        keep: Option<u32>,
        /// Cold folder root (Frost Rune) for auto-prune / --keep (DIR/vN/); required when light policy would drop
        #[arg(long)]
        cold: Option<PathBuf>,
        /// Light auto-prune: discard without --cold
        #[arg(long = "force-drop")]
        force_drop: bool,
        /// Vault with write rights: your writer key (.sgk), which signs the new version
        #[arg(long = "identity", value_name = "WRITER.sgk")]
        identity: Option<PathBuf>,
    },
    /// Write one version (default: tip) as a standalone .sg1 that opens without the vault.
    Export {
        /// Live file or folder (or its Codex)
        path: PathBuf,
        /// Version number (default: tip)
        #[arg(long)]
        version: Option<u32>,
        /// Output .sg1 (never overwritten)
        #[arg(short = 'o', long)]
        output: PathBuf,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Vault with write limits: key(s) that read the vault, to check versions saved by
        /// limited writers (repeatable; a key that reads only some files is enough for those)
        #[arg(long = "identity", value_name = "KEY.sgk")]
        identity: Vec<PathBuf>,
        /// Vault with write limits sealed with a passphrase: read it from this file
        #[arg(long = "pass-file", value_name = "PATH", value_parser = parse_pass_file)]
        pass_file: Option<String>,
    },
    /// List version stack (v1…tip) from the chart.
    Versions {
        path: PathBuf,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Vault with write limits: key(s) that read the vault, to check versions saved by
        /// limited writers (repeatable; a key that reads only some files is enough for those)
        #[arg(long = "identity", value_name = "KEY.sgk")]
        identity: Vec<PathBuf>,
        /// Vault with write limits sealed with a passphrase: read it from this file
        #[arg(long = "pass-file", value_name = "PATH", value_parser = parse_pass_file)]
        pass_file: Option<String>,
    },
    /// Restore tip (or --version N) over the live path. Unsaved edits in a single file are
    /// saved as a new version first (--force discards them). Mends a torn seal if needed.
    Restore {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        path: PathBuf,
        /// Version number (default: tip)
        #[arg(long)]
        version: Option<u32>,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity (.sgk) to unwrap encrypt-to CEK (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Folder vault: per-file Ward passphrase, --ward photos/cat.jpg=secret (repeatable)
        #[arg(long = "ward")]
        ward: Vec<String>,
        /// Per-file Ward passphrase from a file, like --pass-file: --ward-file photos/cat.jpg=PWFILE
        /// (repeatable; first line, owner-only permissions). Keeps it off the command line.
        #[arg(long = "ward-file", value_name = "PATH=PWFILE")]
        ward_file: Vec<String>,
        /// Discard unsaved edits. Without it, a live file or folder whose contents match no
        /// saved version is first saved as a new version (and the output says which one)
        #[arg(long)]
        force: bool,
        /// Folder vault: write the files your key opens into a new folder (-o) and list the
        /// rest as locked (exit 7 when any is). The live folder is not touched
        #[arg(long, requires = "output", conflicts_with_all = ["json", "force"])]
        mine: bool,
        /// With --mine: the folder to write into
        #[arg(short, long, requires = "mine")]
        output: Option<PathBuf>,
    },
    /// Drop old version seals; keep the newest N (always keeps tip).
    Prune {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        path: PathBuf,
        /// How many newest versions to keep (≥ 1)
        #[arg(long)]
        keep: u32,
        /// Before deleting a version seal, keep a copy of it under DIR/vN/ (Frost Rune placement or plain .sg1)
        #[arg(long)]
        cold: Option<PathBuf>,
        /// Light retention: allow dropping seals without --cold (discards history)
        #[arg(long = "force-drop")]
        force_drop: bool,
        /// Keep the copy in this Codex's own `cold/` folder (a Codex / `name.sigil/` folder only)
        #[arg(long = "cold-here", conflicts_with = "cold")]
        cold_here: bool,
    },
    /// Remove one named old version (never the tip). Light retention needs --cold/--cold-here or --force-drop.
    #[command(visible_alias = "rm")]
    Remove {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Live file / folder or its `.sigil` / `.sgv` chart dir
        path: PathBuf,
        /// Version number to remove (see `vault versions`)
        #[arg(long)]
        version: u32,
        /// Keep a copy of the seal under DIR/vN/ first (Frost Rune placement or plain .sg1)
        #[arg(long)]
        cold: Option<PathBuf>,
        /// Keep the copy in this Codex's own `cold/` folder (a Codex / `name.sigil/` folder only)
        #[arg(long = "cold-here", conflicts_with = "cold")]
        cold_here: bool,
        /// Discard without a cold folder (light retention)
        #[arg(long = "force-drop")]
        force_drop: bool,
        /// Show what would happen; change nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Show or set remembered encrypt-to recipients (public keys in CHART).
    /// `vault commit` reuses them when no --to is given; --to on commit replaces them.
    Recipients {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Live file / folder or its Codex (`.sigil`, or an older `.sgv` folder)
        path: PathBuf,
        /// Replace the remembered set (.pub / .sgk / OpenPGP / hex pk); repeatable
        #[arg(long = "to", conflicts_with = "clear")]
        to: Vec<String>,
        /// Forget all recipients: future versions are NOT encrypt-to (old seals unchanged)
        #[arg(long)]
        clear: bool,
    },
    /// Show or set chart retention (full = keep all; light = keep newest N hot).
    Retention {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Live file or its Codex (`.sigil`, or an older `.sgv` folder)
        path: PathBuf,
        /// Keep every version seal in the chart (Bitcoin full-node style)
        #[arg(long, conflicts_with = "light")]
        full: bool,
        /// Keep only newest N hot; older seals need --cold on prune (pruned-node style)
        #[arg(long, conflicts_with = "full")]
        light: bool,
        /// With --light: how many newest versions stay hot (≥ 1)
        #[arg(long)]
        keep: Option<u32>,
    },
    /// Show, check or change who may add versions (write rights, signed with each key).
    /// Without options: checks every version is signed by a writer and shows the head.
    /// Reading is not limited: every key the versions are sealed to still reads them.
    Access {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Live file / folder or its Codex (`.sigil`)
        path: PathBuf,
        /// Turn write rights on: your key (--identity) becomes the first admin and writer
        #[arg(long)]
        start: bool,
        /// Let this key add versions (.pub / .sgk); repeatable; needs an admin --identity
        #[arg(long = "add-writer", value_name = "KEY.pub")]
        add_writer: Vec<String>,
        /// Let this key change rights (.pub / .sgk); repeatable; needs an admin --identity
        #[arg(long = "add-admin", value_name = "KEY.pub")]
        add_admin: Vec<String>,
        /// Take every right away from this key; repeatable; needs an admin --identity
        #[arg(long, value_name = "KEY.pub")]
        remove: Vec<String>,
        /// Let a key read only the files under PATH in versions saved from now on (a file or
        /// folder; in a single-file vault PATH is the file's own name); KEY may be a role
        /// key; repeatable; needs an admin --identity
        #[arg(long = "add-reader", value_name = "PATH=KEY")]
        add_reader: Vec<String>,
        /// Take a read scope away (for versions saved from now on); repeatable; admin
        #[arg(long = "remove-reader", value_name = "PATH=KEY")]
        remove_reader: Vec<String>,
        /// Folder vault: let KEY add versions that change only the files under PATH (it
        /// becomes a writer if it is not one; repeat for more paths; KEY may be a role
        /// key); needs an admin --identity
        #[arg(long = "limit-writer", value_name = "PATH=KEY")]
        limit_writer: Vec<String>,
        /// Take one path away from a limited writer (not its last); repeatable; admin
        #[arg(long = "unlimit-writer", value_name = "PATH=KEY")]
        unlimit_writer: Vec<String>,
        /// Sealed shared-file vault: retire the name key. The next commit draws a new one.
        /// Needs an admin --identity. Does nothing until that commit, and nothing without
        /// this signature.
        #[arg(long = "rotate-key")]
        rotate_key: bool,
        /// Your key (.sgk) that signs the change
        #[arg(long = "identity", value_name = "YOUR.sgk")]
        identity: Option<PathBuf>,
        /// A head shown earlier (64 hex digits): refuse if versions were cut off the end,
        /// rolled back or the list replaced since
        #[arg(long, value_name = "HEAD")]
        pin: Option<String>,
    },
}

#[derive(Subcommand)]
enum KitCmd {
    /// Round-robin pieces into usb-0..usb-(N-1) plus an on-disk KIT manifest (Frost Rune) (Option A).
    ///
    /// Warns when the archive is not locked: anyone holding one drive can read parts of it.
    Place {
        input: PathBuf,
        /// Folder to write the usb-0..usb-N pieces and the kit manifest into
        #[arg(short, long)]
        output: PathBuf,
        /// How many USB directories (default 4 → 4 shards each for Seal 16).
        #[arg(long, default_value_t = 4)]
        drives: usize,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
    },
    /// Rebuild a healthy .sg1 from the remaining usb-* folders after a drive loss.
    Mend {
        /// Frost Rune folder that still has the surviving usb-* dirs (and the on-disk KIT manifest).
        input: PathBuf,
        /// Where to write the rebuilt .sg1
        #[arg(short, long)]
        output: PathBuf,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum BootCmd {
    /// Wrap live/filesystem.squashfs (or casper/) as a Seal on a mounted USB.
    Prepare {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Mounted USB root (contains live/ or casper/)
        root: PathBuf,
        /// Repair style: Reflection (default), Seal, or Glyph
        #[arg(long, value_enum, default_value = "seal")]
        mode: ModeArg,
        /// Encrypt with a passphrase. Use `-` to type it on the terminal (asked twice, hidden); a typed-out value is refused so it stays out of shell history. For scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Delete the original squashfs after wrapping (needs a writable stick).
        #[arg(long)]
        only_mark: bool,
        /// Do not rewrite the USB's initrd.
        #[arg(long)]
        no_inject: bool,
    },
    /// Scry the Sigil; De-scribe the squashfs if it was chewed. Exit 2 = too damaged, 3 = no Sigil,
    /// 8 = signer not pinned, 9 = different signer, 10 = pinned but .sig missing, 11 = invalid .sig or --signer
    Mend {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Mounted USB root. Omit with --scan to search disks.
        root: Option<PathBuf>,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Temporary folder used while mending the live USB
        #[arg(long, default_value = "/run/sigil")]
        stage: PathBuf,
        /// Scan known live-boot mounts and block devices.
        #[arg(long)]
        scan: bool,
        /// Trusted signer of the detached .sig: 64-hex Ed25519 public key, or a .pub / .sgk file.
        /// Without it, a Sigil whose .sig checks out for an embedded key is refused, like a FAILED one
        #[arg(long)]
        signer: Option<String>,
    },
    /// Write Debian live-boot + dracut hooks under a prefix (default /usr). Then rebuild the initrd.
    Install {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Prefix to install the live-boot hooks under (default /usr)
        #[arg(default_value = "/usr")]
        prefix: PathBuf,
    },
}

#[derive(Subcommand)]
enum LogCmd {
    /// Create an empty signed log as a Codex (`PATH` or `PATH.sigil`). With --identity every append must be signed by that key.
    Init {
        path: PathBuf,
        /// Identity (.sgk) whose Ed25519 key signs HEAD; pinned in the manifest. Omit for an unsigned log
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Opt in to per-segment keys (crypto-shredding): every segment is sealed under its own key, kept
        /// in a small key ring wrapped to the --pass / --to given at each append. The log becomes `log=3`
        #[arg(long = "segment-keys")]
        segment_keys: bool,
        /// Keep the INDEX private: each entry's size, SHA-256 and file name are sealed (AES-256-GCM)
        /// under an index key wrapped to --to and/or --pass; every segment must be encrypted. The log
        /// becomes `log=5`. Keyless verify / mend / gc keep working. This is the default whenever
        /// --pass or --to is given; the flag is kept for scripts
        #[arg(long = "private-index", conflicts_with = "public_index")]
        private_index: bool,
        /// Opt out of the private INDEX for a log created with --pass / --to: sizes, SHA-256s and
        /// file names are written in the clear (as in a log created with no key). Prints a warning
        #[arg(long = "public-index")]
        public_index: bool,
        /// Private INDEX: zero-pad every new segment to a Padmé size (at least 4 KiB) before sealing,
        /// so on-disk sizes show only a size bucket (`log=7`)
        #[arg(long, conflicts_with = "public_index")]
        pad: bool,
        /// Private INDEX: passphrase the index key is wrapped to
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Private INDEX: recipient the index key is wrapped to: .pub / .sgk / OpenPGP cv25519 .asc / hex (repeatable)
        #[arg(long = "to")]
        to: Vec<String>,
        /// Machine-readable result on stdout (`sigil-log-init=1`); notes stay on stderr; a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
    },
    /// Seal FILE (or `-` for stdin) as the next immutable segment and extend the chain.
    Append {
        path: PathBuf,
        /// File to append, or `-` for stdin
        input: String,
        /// Repair style: Reflection (default), Seal, or Glyph
        #[arg(long, value_enum, default_value = "reflection")]
        mode: ModeArg,
        /// Encrypt with a passphrase. Use `-` to type it on the terminal (asked twice, hidden); a typed-out value is refused so it stays out of shell history. For scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Encrypt-to recipient for this segment: .pub / .sgk / OpenPGP cv25519 .asc / hex (repeatable).
        /// In a --segment-keys log they wrap the segment's own key instead
        #[arg(long = "to")]
        to: Vec<String>,
        /// Signing identity (.sgk); required exactly when the log was created with --identity
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Private INDEX: another identity (.sgk) that opens the log's index key, when it is not
        /// the signing --identity (repeatable)
        #[arg(long = "unlock")]
        unlock: Vec<PathBuf>,
        /// Machine-readable result on stdout (`sigil-log-append=1`); notes stay on stderr; a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
    },
    /// Back up a folder: seal every file under DIR that is new or changed since the last add as its
    /// own segment (recursive, stable order; symlinks and special files are skipped and listed).
    /// Unchanged files (same path, size and SHA-256) are skipped; files gone from DIR are reported,
    /// never deleted from the log. Re-running with no changes writes nothing.
    ///
    /// Skipping: `--exclude PATTERN` (repeatable) and DIR/.sigilignore (one pattern per line,
    /// `#` comments; leading UTF-8 BOMs are ignored) leave files and whole folders out. Patterns
    /// match the path relative to DIR: `*` `?` `[a-z]` stay inside one folder, `**` crosses
    /// folders, a name without `/` matches at any depth, a `/` anchors at DIR, a trailing `/`
    /// means folders only, a leading `./` is ignored. Excluded paths already in the log are kept
    /// (never reported missing, never tombstoned).
    Add {
        path: PathBuf,
        /// Folder to back up (its relative paths are what the log remembers)
        dir: PathBuf,
        /// Repair style: Reflection (default), Seal, or Glyph
        #[arg(long, value_enum, default_value = "reflection")]
        mode: ModeArg,
        /// Encrypt with a passphrase. Use `-` to type it on the terminal (asked twice, hidden); a typed-out value is refused so it stays out of shell history. For scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Encrypt-to recipient for each new segment: .pub / .sgk / OpenPGP cv25519 .asc / hex (repeatable).
        /// In a --segment-keys log they wrap each segment's own key instead
        #[arg(long = "to")]
        to: Vec<String>,
        /// Signing identity (.sgk); required exactly when the log was created with --identity
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Show what would be added, skipped, excluded and missing; write nothing
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Skip files/folders matching PATTERN (relative to DIR; a matching folder skips its whole
        /// subtree). Repeatable, e.g. --exclude .tools-venv/ --exclude '*.tmp'. A leading ./ is
        /// ignored.
        #[arg(long = "exclude", value_name = "PATTERN")]
        exclude: Vec<String>,
        /// Machine-readable report on stdout (`sigil-log-add=1`); notes stay on stderr
        #[arg(long)]
        json: bool,
        /// Do not read DIR/.sigilignore (only --exclude patterns apply)
        #[arg(long = "no-ignore-file")]
        no_ignore_file: bool,
        /// Remember each file's size + mtime/ctime/inode in ADDCACHE (log folder) and skip
        /// re-hashing files whose stamp is unchanged since they last matched (a speed-up, not a
        /// cryptographic check; refused for a private INDEX)
        #[arg(long)]
        cache: bool,
        /// Private INDEX: another identity (.sgk) that opens the log's index key, when it is not
        /// the signing --identity (repeatable)
        #[arg(long = "unlock")]
        unlock: Vec<PathBuf>,
    },
    /// List segments (from the INDEX; reads no segment bytes). A private INDEX shows its sizes,
    /// hashes and file names only with --pass / --identity.
    Ls {
        path: PathBuf,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity (.sgk) that opens a private INDEX (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Machine-readable listing on stdout (format `sigil-log-ls=1`)
        #[arg(long, conflicts_with = "pretty")]
        json: bool,
        /// Human summary for archivists: identity, condition (fast check), extent, live files
        /// by folder (big folders collapsed), current root. Color on a terminal (NO_COLOR off;
        /// CLICOLOR_FORCE=1 forces); SIGIL_ASCII=1 for plain ASCII rules.
        #[arg(long)]
        pretty: bool,
        /// With --pretty: run the full bit-level check (`sigil log verify`) instead of the fast one
        #[arg(long, requires = "pretty")]
        deep: bool,
        /// With --pretty: list this folder in full (repeatable), e.g. --expand posts
        #[arg(long, value_name = "FOLDER", requires = "pretty")]
        expand: Vec<String>,
        /// With --pretty: also list the N most recently added live files
        #[arg(long, value_name = "N", requires = "pretty")]
        recent: Option<usize>,
        /// With --pretty: count live files these `log add --exclude` patterns match (excluded-kept)
        #[arg(long = "exclude", value_name = "PATTERN", requires = "pretty")]
        exclude: Vec<String>,
    },
    /// Write segment bytes (checked against the INDEX) to stdout or -o. Default: all, in order.
    #[command(
        after_help = "The plaintext is first written in full to a private temporary file, and copied to stdout or renamed to -o only after every check passed. With -o, that file is next to the output file. Without -o, it is in the current directory (or the system temp folder if the current directory is not writable). It needs free disk space for all the bytes read and is removed afterwards or on error."
    )]
    Read {
        /// Metadata only on stdout (`sigil-log-read=1`: seq, size, sha256, path, time, segment
        /// file); needs -o, where the bytes go (they are never put in the JSON)
        #[arg(long)]
        json: bool,
        path: PathBuf,
        /// One segment
        #[arg(long, conflicts_with_all = ["from", "to"])]
        seq: Option<u64>,
        /// One file by its stored name (path inside the backed-up folder, e.g. posts/a.jpg, or a
        /// bare file name when only one folder has it): its newest live version. Refuses an
        /// ambiguous, unknown or deleted name.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["seq", "from", "to", "strict"])]
        name: Option<String>,
        /// First segment (1-based, inclusive)
        #[arg(long)]
        from: Option<u64>,
        /// Last segment (inclusive)
        #[arg(long)]
        to: Option<u64>,
        /// Where to write the file (the bytes are never put in --json)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// In a range, fail on a deleted segment instead of skipping it
        #[arg(long)]
        strict: bool,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity (.sgk) that opens encrypt-to segments (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
    },
    /// Get a file or a whole folder back by the path `log add` recorded (latest version of each,
    /// or an older one with --at TIME / --seq N).
    /// Every file is checked against the INDEX before anything is written; never overwrites;
    /// refuses a deleted (tombstoned / shredded) file. `PATH` `.` = everything (needs -o).
    Restore {
        log: PathBuf,
        /// A file or folder path as `log ls` shows it (relative to the folder given to `log add`)
        path: String,
        /// Where to create the file / folder (must not exist; default: its name, here)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Older version: as it was at this UTC time (unix seconds, YYYY-MM-DD = end of that day,
        /// or YYYY-MM-DDTHH:MM:SSZ as `log ls` prints); file or folder
        #[arg(long, value_name = "TIME", conflicts_with = "seq")]
        at: Option<String>,
        /// Older version: exactly this entry (a seq `log ls` shows for that file); file only
        #[arg(long)]
        seq: Option<u64>,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity (.sgk) that opens encrypt-to segments or a private INDEX (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Machine-readable report on stdout (`sigil-log-restore=1`)
        #[arg(long)]
        json: bool,
    },
    /// Change who can open the log's wrapped keys (per-segment key ring of a --segment-keys log,
    /// index key of a private INDEX) without touching any segment: add or remove `--to`
    /// recipients, set or drop the passphrase, or --replace them all. Needs the current keys.
    /// Does not take back what a removed recipient already opened (use `log compact` for that).
    Rewrap {
        path: PathBuf,
        /// Current passphrase: only `-` (hidden prompt); scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the current passphrase from the first line of a file only you can read
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Current identity (.sgk) that opens the keys (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Recipient to add (.pub / .sgk / 64-hex; repeatable)
        #[arg(long = "add-to", value_name = "RECIPIENT")]
        add_to: Vec<String>,
        /// Recipient to remove (repeatable)
        #[arg(long = "remove-to", value_name = "RECIPIENT")]
        remove_to: Vec<String>,
        /// New passphrase (replaces the current one): only `-` (asks twice)
        #[arg(value_parser = PassParser(true), long = "new-pass")]
        new_pass: Option<String>,
        /// New passphrase from the first line of a file only you can read
        #[arg(long = "new-pass-file", value_name = "PATH", conflicts_with = "new_pass", value_parser = parse_pass_file)]
        new_pass_file: Option<String>,
        /// Remove the passphrase (the keys stay open to the --to recipients only)
        #[arg(long = "drop-pass")]
        drop_pass: bool,
        /// Drop every current recipient and passphrase; wrap to exactly --add-to / --new-pass-file
        #[arg(long)]
        replace: bool,
        /// Check that every key opens and count; write nothing
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Machine-readable report on stdout (`sigil-log-rewrap=1`)
        #[arg(long)]
        json: bool,
    },
    /// Make a card: a small signed file committing, under its own Merkle root, to the vouched
    /// HEADs (SEQ:ROOT) of segment logs and/or to other cards (daily logs -> monthly card ->
    /// yearly card). Check it with `log check-card`.
    Card {
        /// Machine-readable summary on stdout (`sigil-log-card=1`); needs -o (the file itself is never put in the JSON); a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
        /// Child segment logs and/or card files, in order
        #[arg(required = true)]
        children: Vec<PathBuf>,
        /// Card name (1-128 of A-Z a-z 0-9 . _ - :), e.g. 2026-10
        #[arg(long)]
        name: String,
        /// Sign the card with this identity (.sgk)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Write the card here (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Check a card offline (root, signatures); with --child, also check those logs / cards
    /// against it. Exit 0 ok, 2 does not verify.
    CheckCard {
        /// Machine-readable result on stdout (`sigil-log-check-card=1`); a failed check prints
        /// `"ok":false` with the error (exit 2)
        #[arg(long)]
        json: bool,
        card: PathBuf,
        /// A child log or card file to check against the card (repeatable)
        #[arg(long)]
        child: Vec<PathBuf>,
        /// Require every child of the card to be given with --child
        #[arg(long)]
        all: bool,
        /// Require the card signed by this key (64-hex, .pub or .sgk)
        #[arg(long)]
        signer: Option<String>,
    },
    /// Copy a log with a public INDEX into a NEW log with a private INDEX (names, sizes and hashes
    /// sealed). SRC is only read; DEST gets a new log id and chain (old receipts stay valid for SRC).
    Privatize {
        /// Machine-readable summary on stdout (`sigil-log-privatize=1`); a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
        src: PathBuf,
        dest: PathBuf,
        /// Repair style: Reflection (default), Seal, or Glyph
        #[arg(long, value_enum, default_value = "reflection")]
        mode: ModeArg,
        /// Passphrase: only `-` (hidden prompt); scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Passphrase file: opens SRC's encrypted segments and wraps DEST's index key and segments
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Recipient DEST's index key and segments are wrapped to (repeatable)
        #[arg(long = "to")]
        to: Vec<String>,
        /// Identity (.sgk) that opens SRC's encrypted segments (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Sign DEST with this identity (.sgk); required (and must be SRC's signer) when SRC is signed
        #[arg(long)]
        sign: Option<PathBuf>,
        /// Also turn on segment padding in DEST (`log=7`, `pad=padme`), like `log pad DEST`
        #[arg(long)]
        pad: bool,
    },
    /// Close a log at its HEAD and start a NEW epoch log (seqs from 1) whose first line links to it
    /// through a signed card. OLD is only read and becomes the old log; sigil never deletes it.
    Epoch {
        /// Machine-readable summary on stdout (`sigil-log-epoch=1`); a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
        old: PathBuf,
        new: PathBuf,
        /// Signs the epoch card and the new log (required; a signed OLD needs its current signer)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Identity (.sgk) that also opens OLD's encrypted segments / private INDEX (repeatable)
        #[arg(long = "unlock")]
        unlock: Vec<PathBuf>,
        /// Passphrase: only `-` (hidden prompt); scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Passphrase file: opens OLD's encrypted segments and wraps the new log's keys and segments
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Recipient the new log's keys and segments are wrapped to (repeatable)
        #[arg(long = "to")]
        to: Vec<String>,
        /// Repair style: Reflection (default), Seal, or Glyph
        #[arg(long, value_enum, default_value = "reflection")]
        mode: ModeArg,
        /// Epoch card name (default epoch-<old id prefix>-<N>)
        #[arg(long)]
        name: Option<String>,
        /// Also write the epoch card to this file (it is always kept in NEW as EPOCH.card)
        #[arg(long = "card-out")]
        card_out: Option<PathBuf>,
    },
    /// Check an epoch log's link: its epoch line, the signed card and (with --archive) the old log
    /// log's root at the cut. Exit 0 ok, 2 does not verify.
    CheckEpoch {
        /// Machine-readable result on stdout (`sigil-log-check-epoch=1`)
        #[arg(long)]
        json: bool,
        path: PathBuf,
        /// The epoch card file (default: EPOCH.card inside the log)
        #[arg(long)]
        card: Option<PathBuf>,
        /// The old log: check card → root → old log
        #[arg(long)]
        archive: Option<PathBuf>,
        /// Require the log and card signed by this key (64-hex, .pub or .sgk)
        #[arg(long)]
        signer: Option<String>,
    },
    /// Turn per-segment keys on for an existing log: segments written from now on are sealed under
    /// their own key (key ring, `log=8`); older segments keep their bytes until `log compact --apply`.
    EnableSegmentKeys {
        /// Machine-readable summary on stdout (`sigil-log-enable-segment-keys=1`); a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
        path: PathBuf,
        /// Passphrase: only `-` (hidden prompt); scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Passphrase file (a private log's index key must open with it)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity (.sgk) that opens a private log's index key (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
    },
    /// Pad new segments of a private log to a Padmé size (at least 4 KiB) from now on, so on-disk
    /// sizes show only a size bucket. Existing segments are not changed. The log becomes `log=7`.
    Pad {
        /// Machine-readable summary on stdout (`sigil-log-pad=1`); a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
        path: PathBuf,
        /// Signing identity (.sgk); required when the log is signed (writer role)
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Receipt for one child of a card (its line + Merkle path + the card's signed root), so the
    /// rest of the card need not be shown. CHILD: a number, a log id or a card name.
    CardProve {
        /// Machine-readable summary on stdout (`sigil-log-card-prove=1`); needs -o (the file itself is never put in the JSON); a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
        card: PathBuf,
        child: String,
        /// Write the receipt here (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Check a card child receipt offline. Exit 0 ok, 2 does not verify.
    CheckCardChild {
        /// Machine-readable result on stdout (`sigil-log-check-card-child=1`); a failed check prints
        /// `"ok":false` with the error (exit 2)
        #[arg(long)]
        json: bool,
        receipt: PathBuf,
        /// Require the card signed by this key (64-hex, .pub or .sgk)
        #[arg(long)]
        signer: Option<String>,
        /// Require the proved child to be this log id or card name
        #[arg(long)]
        expect: Option<String>,
        /// Also check this log / card file against the proved child
        #[arg(long)]
        child: Option<PathBuf>,
    },
    /// Check that NEW card carries every child of OLD card at the same or a proved later state
    /// (same name and signer; added children allowed). Exit 0 ok, 2 not consistent.
    CheckCardConsistency {
        /// Machine-readable result on stdout (`sigil-log-check-card-consistency=1`); a failed check prints
        /// `"ok":false` with the error (exit 2)
        #[arg(long)]
        json: bool,
        old: PathBuf,
        new: PathBuf,
        /// Require both cards signed by this key
        #[arg(long)]
        signer: Option<String>,
        /// A child log whose INDEX proves its growth (repeatable)
        #[arg(long)]
        child: Vec<PathBuf>,
        /// A `log prove-consistency` file proving a child log's growth (repeatable)
        #[arg(long)]
        proof: Vec<PathBuf>,
        /// Old and new versions of a nested card that changed (repeatable: --pair OLD NEW)
        #[arg(long, num_args = 2, value_names = ["OLD", "NEW"])]
        pair: Vec<PathBuf>,
    },
    /// Check INDEX chain, HEAD (+signature), every segment's ECC and true-name. Needs no keys;
    /// with --pass / --identity it also unseals each segment. Exit 0 ok, 1 warnings, 2 problems.
    Verify {
        path: PathBuf,
        /// Skip bit-level ECC verification (existence + header digest only)
        #[arg(long)]
        quick: bool,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity file (.sgk) that opens a Sigil sealed to it with --to (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Require HEAD signed by this key, or by a key it handed the log over to (`log rotate-signer`):
        /// 64-hex Ed25519 public key, or a .pub / .sgk file
        #[arg(long)]
        signer: Option<String>,
        /// Pinned `SEQ:ROOT` (printed by `log ls`); fails if the log was rolled back or rewritten (repeatable)
        #[arg(long)]
        anchor: Vec<String>,
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// How old a temp file must be (seconds) before detect/gc mentions it
        #[arg(long = "temp-age", default_value_t = sigil::gc::DEFAULT_TEMP_AGE_SECS)]
        temp_age: u64,
    },
    /// Heal repairable segments in place (ECC); INDEX and HEAD never change.
    Mend {
        path: PathBuf,
        /// Machine-readable report on stdout (`sigil-log-mend=1`); exit 2 still when not ok
        #[arg(long)]
        json: bool,
    },
    /// Write a receipt that one entry is in this log: its INDEX line plus a Merkle path to the
    /// anchor root (and the HEAD signature on a signed log). Anyone can check it offline with
    /// `sigil log check-proof`, without the log and without keys.
    Prove {
        /// Machine-readable summary on stdout (`sigil-log-prove=1`); needs -o (the file itself is never put in the JSON); a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
        path: PathBuf,
        /// The entry to prove (any INDEX entry: segment, compaction or tombstone)
        #[arg(
            long,
            required_unless_present = "file_path",
            conflicts_with = "file_path"
        )]
        seq: Option<u64>,
        /// Prove the latest version of this file (a path `log add` recorded, as `log ls` shows it)
        #[arg(long = "path", id = "file_path", value_name = "PATH")]
        file_path: Option<String>,
        /// Prove against the root over the first N entries (an anchor you pinned earlier) instead
        /// of the current HEAD; signed only when N is the HEAD
        #[arg(long)]
        at: Option<u64>,
        /// Write the proof here (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Private INDEX: open the index key so the receipt carries this entry's key (and
        /// `check-proof --file` can compare the bytes)
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity file (.sgk) that opens a Sigil sealed to it with --to (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
    },
    /// Check a proof from `log prove` offline. Exit 0 when it verifies, 2 when it does not.
    CheckProof {
        proof: PathBuf,
        /// Also require that this file is exactly the entry's plain bytes (e.g. the batch you appended)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Require it signed by this key, or by a key it handed the log over to (the proof carries the
        /// handovers): 64-hex Ed25519 public key, or a .pub / .sgk file
        #[arg(long)]
        signer: Option<String>,
        /// Require it to be against this pinned `SEQ:ROOT`
        #[arg(long)]
        anchor: Option<String>,
        /// Require the entry to be the file `log add` recorded at this path
        #[arg(long = "path", value_name = "PATH")]
        file_path: Option<String>,
        /// Machine-readable output on stdout
        #[arg(long)]
        json: bool,
    },
    /// Write a receipt that the log state OLD (an anchor `SEQ:ROOT` you pinned, or just `SEQ`) is a
    /// prefix of a later state NEW (default: the current HEAD): one Merkle path from which both
    /// roots rebuild. Anyone can check it offline with `sigil log check-consistency`, without the
    /// INDEX and without keys. Refuses when the log's root at OLD is not the pinned ROOT.
    ProveConsistency {
        /// Machine-readable summary on stdout (`sigil-log-prove-consistency=1`); needs -o (the file itself is never put in the JSON); a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
        path: PathBuf,
        /// Old anchor: `SEQ:ROOT` (as printed by `log ls`; checked here) or `SEQ`
        old: String,
        /// New state: `SEQ` or `SEQ:ROOT` (default: the HEAD the log vouches for; signed when it is
        /// a signed HEAD)
        new: Option<String>,
        /// Write the proof here (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Check a proof from `log prove-consistency` offline: OLD is a prefix of NEW. Exit 0 when it
    /// verifies, 2 when it does not.
    CheckConsistency {
        proof: PathBuf,
        /// Require the old side to be this pinned `SEQ:ROOT`
        #[arg(long)]
        old: Option<String>,
        /// Require the new side to be this `SEQ:ROOT`
        #[arg(long)]
        new: Option<String>,
        /// Require the new root signed by this key, or by a key it handed the log over to:
        /// 64-hex Ed25519 public key, or a .pub / .sgk file
        #[arg(long)]
        signer: Option<String>,
        /// Machine-readable output on stdout
        #[arg(long)]
        json: bool,
    },
    /// Pin a first signing key on a log created unsigned. The key signs the HEAD covering every
    /// entry already in the log (it vouches for that state), and the manifest pins it; from then on
    /// every write needs --identity, like a log signed at init. Refused on a log that is already
    /// signed (use rotate-signer).
    AddSigner {
        /// Machine-readable summary on stdout (`sigil-log-add-signer=1`); a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
        path: PathBuf,
        /// The new signer's identity (.sgk)
        #[arg(long)]
        identity: PathBuf,
    },
    /// Hand a signed log over to a new signing key. The current signer (--identity) appends a
    /// handover entry naming the new key, signed with its own key; from the next write on, HEAD must
    /// be signed by the new key. Earlier HEADs, anchors and proofs stay valid; `verify --signer` and
    /// `check-proof --signer` accept any key of the chain. The log becomes `log=4`.
    RotateSigner {
        /// Machine-readable summary on stdout (`sigil-log-rotate-signer=1`); a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
        path: PathBuf,
        /// The current signer's identity (.sgk)
        #[arg(long)]
        identity: PathBuf,
        /// The new signer's public key: 64-hex Ed25519 key, or a .pub / .sgk file (only its public half is used)
        #[arg(long = "new")]
        new: String,
    },
    /// Tidy loose `.sg1` stars (files, or a folder of them in natural name order) into this log as
    /// new segments, byte-for-byte: nothing is unsealed, so no keys are needed and each star keeps
    /// its own ECC and protection. Originals are removed once committed (unless --keep). Re-running
    /// is safe: stars already adopted are recognised and not appended twice.
    Adopt {
        /// Machine-readable summary on stdout (`sigil-log-adopt=1`); a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
        path: PathBuf,
        /// Stars and/or folders of `*.sg1` (a folder is not searched recursively)
        #[arg(required = true)]
        sources: Vec<PathBuf>,
        /// Signing identity (.sgk); required exactly when the log was created with --identity
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Leave the original files in place
        #[arg(long)]
        keep: bool,
        /// Show the plan, change nothing
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Private INDEX: passphrase only `-` (hidden prompt); scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Private INDEX: passphrase file that opens the index key and the stars and seals re-sealed ones
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Private INDEX: recipient re-sealed stars are encrypted to (repeatable)
        #[arg(long = "to")]
        to: Vec<String>,
        /// Private INDEX: identity (.sgk) that opens the index key and the stars (repeatable)
        #[arg(long = "unlock")]
        unlock: Vec<PathBuf>,
    },
    /// Mark segments as deleted (chain-covered, permanent). Reads honour it at once; the bytes are
    /// erased by `log compact --apply` (or `gc --apply`). The log becomes `log=2`.
    Tombstone {
        path: PathBuf,
        /// One segment
        #[arg(long, conflicts_with_all = ["from", "to"], required_unless_present_any = ["from", "to"])]
        seq: Option<u64>,
        /// First segment of a range (needs --to)
        #[arg(long, requires = "to")]
        from: Option<u64>,
        /// Last segment of a range (needs --from)
        #[arg(long, requires = "from")]
        to: Option<u64>,
        /// Why (free text). Public INDEX: kept in the clear (no secrets). Private INDEX: sealed
        /// under the index key (needs --pass-file, --unlock or the signing --identity)
        #[arg(long)]
        reason: Option<String>,
        /// Signing identity (.sgk); required exactly when the log was created with --identity
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Private INDEX: passphrase only `-` (hidden prompt); scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Private INDEX: read the passphrase that opens the index key from a file only you can read
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Private INDEX: an identity (.sgk) the index key was wrapped to (repeatable)
        #[arg(long = "unlock")]
        unlock: Vec<PathBuf>,
        /// Machine-readable result on stdout (`sigil-log-tombstone=1`); notes stay on stderr; a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
    },
    /// Crypto-shred segments of a `--segment-keys` log: record it in the INDEX, destroy the segment's
    /// key and unlink its ciphertext. Needs no key. Anchors and verify keep working; the data cannot
    /// be recovered from this log afterwards (copies of the key or of the old files are out of reach)
    Shred {
        path: PathBuf,
        /// One segment
        #[arg(long, conflicts_with_all = ["from", "to"], required_unless_present_any = ["from", "to"])]
        seq: Option<u64>,
        /// First segment of a range (needs --to)
        #[arg(long, requires = "to")]
        from: Option<u64>,
        /// Last segment of a range (needs --from)
        #[arg(long, requires = "from")]
        to: Option<u64>,
        /// Why (free text). Public INDEX: kept in the clear (no secrets). Private INDEX: sealed
        /// under the index key (needs --pass-file, --unlock or the signing --identity)
        #[arg(long)]
        reason: Option<String>,
        /// Signing identity (.sgk); required exactly when the log was created with --identity
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Private INDEX: passphrase only `-` (hidden prompt); scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Private INDEX: read the passphrase that opens the index key from a file only you can read
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Private INDEX: an identity (.sgk) the index key was wrapped to (repeatable)
        #[arg(long = "unlock")]
        unlock: Vec<PathBuf>,
        /// Erase batches that share a compaction segment with live ones: tombstone them, then
        /// rewrite only that segment file (others re-sealed, old file and key destroyed). Opens it
        /// with --pass-file / --unlock / --identity; works in any log
        #[arg(long)]
        rewrite: bool,
        /// --rewrite: passphrase file for the rewritten segment
        #[arg(long = "seal-pass-file", value_name = "PATH", requires = "rewrite", value_parser = parse_pass_file)]
        seal_pass_file: Option<String>,
        /// --rewrite: encrypt-to recipient for the rewritten segment (repeatable)
        #[arg(long = "seal-to", requires = "rewrite")]
        seal_to: Vec<String>,
        /// Machine-readable result on stdout (`sigil-log-shred=1`); notes stay on stderr; a failure prints
        /// `"ok":false` with the error and keeps the exit code
        #[arg(long)]
        json: bool,
    },
    /// Merge live segments into fewer, larger ones and erase the files of deleted / merged-away
    /// segments. Dry run unless --apply. The INDEX keeps every old entry, so pinned anchors still verify.
    Compact {
        path: PathBuf,
        /// Leave the newest N batches alone
        #[arg(long = "keep-last")]
        keep_last: Option<u64>,
        /// Only merge batches appended at least this long ago (e.g. 30d, 12h, 90m, 3600)
        #[arg(long = "older-than")]
        older_than: Option<String>,
        /// Only merge batches with original seq in A-B
        #[arg(long)]
        range: Option<String>,
        /// Do it (default: only show the plan)
        #[arg(long)]
        apply: bool,
        /// Stop growing a merged segment at about this many plain bytes
        #[arg(long = "target-size", default_value_t = 64 << 20)]
        target_size: u64,
        /// Repair style: Reflection (default), Seal, or Glyph
        #[arg(long, value_enum, default_value = "reflection")]
        mode: ModeArg,
        /// Passphrase that opens the source segments
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity (.sgk) that opens encrypt-to segments; for a signed log also the signing key (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Passphrase for the merged segments
        #[arg(value_parser = PassParser(true), long = "seal-pass")]
        seal_pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "seal-pass-file", value_name = "PATH", conflicts_with = "seal_pass", value_parser = parse_pass_file)]
        seal_pass_file: Option<String>,
        /// Encrypt-to recipient for the merged segments (repeatable)
        #[arg(long = "to")]
        to: Vec<String>,
        /// Allow merging encrypted batches into an unencrypted segment
        #[arg(long = "allow-decrypt")]
        allow_decrypt: bool,
        /// Machine-readable output on stdout
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SkyCmd {
    /// Wrap a file (or a folder of files) as a star and put it on the list. Skips bytes you already have.
    /// A new constellation is created as a Codex (`name.sigil/` folder).
    Add {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        /// Codex (`name.sigil/` folder) or old flat folder that holds the card and the stars
        sky: PathBuf,
        /// File or folder to add
        input: PathBuf,
        /// Name of the constellation (default: the folder's name)
        #[arg(long)]
        name: Option<String>,
        /// Name of this file on the list (single file only)
        #[arg(long = "as")]
        as_name: Option<String>,
        /// Repair style: Reflection (default), Seal, or Glyph
        #[arg(long, value_enum, default_value = "reflection")]
        mode: ModeArg,
        /// Encrypt with a passphrase. Use `-` to type it on the terminal (asked twice, hidden); a typed-out value is refused so it stays out of shell history. For scripts use --pass-file
        #[arg(value_parser = PassParser(true), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// USB/file key (Talisman). Hex of its hash becomes the Ward. Instead of --pass.
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// A purpose label stored in the Sigil. It is a note, never an access control
        #[arg(long)]
        covenant: Option<String>,
        /// Companion file the Sigil is tied to (repeatable): opening needs the same file again (`unseal --bind`). The tie is a CRC-32 usage check, not access control
        #[arg(long = "bind")]
        bind: Vec<PathBuf>,
        /// Part size in bytes for a large-file pack
        #[arg(long, default_value_t = DEFAULT_CHUNK)]
        chunk: u32,
        /// rsync destination, e.g. user@host:/backup/
        #[arg(long)]
        rsync: Option<String>,
        /// rclone destination, e.g. remote:bucket/path
        #[arg(long)]
        rclone: Option<String>,
        /// run `wormhole send` on the Sigil (needs magic-wormhole installed)
        #[arg(long)]
        wormhole: bool,
        /// Encrypt-to recipient for new stars and the card: .pub / .sgk / OpenPGP cv25519 .asc / hex (repeatable).
        /// Give the same set on every add; an encrypt-to card refuses an add without --to.
        #[arg(long = "to")]
        to: Vec<String>,
        /// Identity (.sgk) that opens an existing encrypt-to card (repeatable).
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
    },
    /// Pack the card and every star into one atlas (.sga) so they cannot scatter.
    Atlas {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        sky: PathBuf,
        /// Where to write the atlas bag (default: next to the constellation)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Passphrase of a warded card (the card is read to find every star)
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity (.sgk) that opens an encrypt-to card (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
    },
    /// Take names off the list and free the stars nothing else needs. A trailing `/` removes a folder.
    /// The card is rewritten first (atomically); an encrypt-to card needs the same --to as `add`.
    #[command(visible_alias = "rm")]
    Remove {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        sky: PathBuf,
        /// List names to remove (`docs/a.txt`, or `docs/` for everything under it)
        names: Vec<String>,
        /// Passphrase of a warded card
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Encrypt-to recipients the rewritten card keeps (same as on add)
        #[arg(long = "to")]
        to: Vec<String>,
        /// Identity (.sgk) that opens an encrypt-to card (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
        /// Leave star files on disk (`sigil gc` reclaims them later)
        #[arg(long = "keep-stars")]
        keep_stars: bool,
        /// Show what would be removed; change nothing
        #[arg(long)]
        dry_run: bool,
    },
    Scry {
        /// Machine-readable result on stdout (one JSON line); human lines go to stderr
        #[arg(long)]
        json: bool,
        sky: PathBuf,
        /// Passphrase that opens it. Use `-` to type it on the terminal (hidden). For scripts use --pass-file
        #[arg(value_parser = PassParser(false), long)]
        pass: Option<String>,
        /// Read the passphrase from the first line of a file only you can read (for scripts; see --pass)
        #[arg(long = "pass-file", value_name = "PATH", conflicts_with = "pass", value_parser = parse_pass_file)]
        pass_file: Option<String>,
        /// Key file (a Talisman, e.g. on a USB stick) used instead of --pass
        #[arg(long)]
        talisman: Option<PathBuf>,
        /// Identity (.sgk) that opens an encrypt-to card (repeatable)
        #[arg(long = "identity")]
        identity: Vec<PathBuf>,
    },
}

/// `--repair` layout for `sigil upgrade`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum UpgradeRepairArg {
    /// Wrap the work pack in combined repair (`SGDRWRAP`).
    Combined,
}

#[derive(Copy, Clone, ValueEnum)]
enum ModeArg {
    Glyph,
    Reflection,
    Seal,
}

#[derive(Copy, Clone, ValueEnum)]
enum CdcArg {
    Media,
    Dedup,
}

impl From<CdcArg> for CdcProfile {
    fn from(v: CdcArg) -> Self {
        match v {
            CdcArg::Media => CDC_MEDIA,
            CdcArg::Dedup => CDC_DEDUP,
        }
    }
}

impl From<ModeArg> for Mode {
    fn from(m: ModeArg) -> Self {
        match m {
            ModeArg::Glyph => Mode::Glyph,
            ModeArg::Reflection => Mode::Reflection,
            ModeArg::Seal => Mode::Seal,
        }
    }
}

fn binds(paths: &[PathBuf]) -> Result<Vec<[u8; 32]>, Box<dyn std::error::Error>> {
    // Hashed a window at a time, never read whole.
    paths.iter().map(|p| Ok(sha256_path(p)?)).collect()
}

const EMPTY_PASS: &str =
    "an empty passphrase (--pass \"\", or only spaces) is refused: it would not protect anything. \
Leave out --pass for an unencrypted file, or use --pass - to type one without it showing";

/// `--pass` / `--seal-pass`: only `-` (ask on the terminal, hidden; `true` = ask twice, for
/// something new) is accepted; an empty or literal value is refused. A custom parser so the error
/// does not repeat the value (clap's default "invalid value 'X'" would echo the secret).
#[derive(Clone, Copy)]
struct PassParser(bool);

impl clap::builder::TypedValueParser for PassParser {
    type Value = String;

    fn parse_ref(
        &self,
        _cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<String, clap::Error> {
        let v = value.to_str().unwrap_or("\u{fffd}");
        pass_arg(v, self.0).map_err(|m| {
            let flag = arg
                .map(|a| a.to_string())
                .unwrap_or_else(|| "--pass".into());
            clap::Error::raw(
                clap::error::ErrorKind::ValueValidation,
                format!("{flag}: {m}\n"),
            )
        })
    }
}

/// While set, `--pass -` is parsed without asking and `--pass-file` without reading (empty
/// placeholders): `main` first parses once this way to check the input file exists before
/// anyone is asked to type a passphrase, and keeps it set when that check fails (the
/// command then does not run).
static DEFER_PROMPT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn pass_arg(v: &str, confirm: bool) -> Result<String, String> {
    if v.trim().is_empty() {
        return Err(EMPTY_PASS.into());
    }
    if v == "-" {
        if DEFER_PROMPT.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(String::new());
        }
        return prompt_pass("Passphrase: ", confirm).map_err(|e| e.to_string());
    }
    Err(LITERAL_PASS_REFUSED.into())
}

/// Refused (before any key is derived or any file is written) when a passphrase is typed straight
/// onto the command line: it would be visible to other programs (process list) and saved in shell
/// history.
const LITERAL_PASS_REFUSED: &str =
    "a passphrase given as --pass VALUE is refused: it is visible to other programs on this \
computer (process list) and may be saved in your shell history. Use --pass-file PATH (a file only \
you can read, e.g. --pass-file <(pass show sigil)) or --pass - (type it, hidden)";

/// Largest passphrase file accepted: a passphrase, not a document.
const PASS_FILE_MAX: u64 = 64 * 1024;

/// `--pass-file PATH` (and `--seal-pass-file`): the passphrase from [`read_pass_file`].
/// Not read during `main`'s first, check-only parse ([`DEFER_PROMPT`]): a pipe such as
/// `<(pass show sigil)` can be read only once.
fn parse_pass_file(v: &str) -> Result<String, String> {
    if DEFER_PROMPT.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(String::new());
    }
    read_pass_file(Path::new(v)).map(|p| p.as_str().to_owned())
}

/// A passphrase source: the opened file, plus one byte already read while checking that a
/// named pipe has a writer.
struct PassSource {
    file: fs::File,
    first: Option<u8>,
}

impl std::io::Read for PassSource {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(b) = self.first.take() {
            buf[0] = b;
            return Ok(1);
        }
        std::io::Read::read(&mut self.file, buf)
    }
}

impl PassSource {
    fn metadata(&self) -> std::io::Result<fs::Metadata> {
        self.file.metadata()
    }
}

/// Opens a passphrase file. A regular file is opened as usual. A named pipe or socket is
/// opened without waiting: a pipe such as `--pass-file <(pass show x)` has a writer and is
/// read as before, while a named pipe that nobody writes to is refused instead of waiting
/// forever for a writer.
#[cfg(unix)]
fn open_pass_file(path: &Path) -> std::io::Result<PassSource> {
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
    let plain = |file| PassSource { file, first: None };
    let kind = fs::metadata(path).map(|m| m.file_type());
    if !kind.is_ok_and(|k| k.is_fifo() || k.is_socket()) {
        return fs::File::open(path).map(plain);
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let mut probe = [0u8; 1];
    let got = std::io::Read::read(&mut &file, &mut probe);
    let first = match got {
        // No writer and nothing buffered: a blocking read would wait for a writer.
        Ok(0) => {
            return Err(std::io::Error::other(
                "it is a named pipe that nobody is writing to",
            ))
        }
        Ok(_) => Some(probe[0]),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
        Err(e) => return Err(e),
    };
    use std::os::unix::io::AsRawFd;
    // SAFETY: `file` is an open descriptor owned here; fcntl F_GETFL/F_SETFL only read and
    // change its status flags (blocking mode), and the descriptor stays valid.
    let fd = file.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags >= 0 {
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
    }
    Ok(PassSource { file, first })
}

#[cfg(not(unix))]
fn open_pass_file(path: &Path) -> std::io::Result<PassSource> {
    fs::File::open(path).map(|file| PassSource { file, first: None })
}

/// Read a passphrase file: the first line, minus its `\n` / `\r\n` ending.
/// Fails closed: a missing or unreadable file, an empty first line, text that is not
/// UTF-8, a file over 64 KiB, or (on unix) a regular file that other users can read
/// or change (any group/other permission bit) is refused. Pipes such as `/dev/fd/3`
/// or `<(pass show sigil)` are accepted; they have no lasting permissions to check.
fn read_pass_file(path: &Path) -> Result<zeroize::Zeroizing<String>, String> {
    use std::io::Read;
    let shown = path.display();
    let mut file = open_pass_file(path)
        .map_err(|e| format!("cannot read passphrase file {shown}: {e}; nothing was done"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read passphrase file {shown}: {e}; nothing was done"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if meta.is_file() && mode & 0o077 != 0 {
            return Err(format!(
                "passphrase file {shown} can be read or changed by other users (mode {mode:03o}); \
run  chmod 600 {shown}  so only you can, then try again. Nothing was done"
            ));
        }
    }
    if meta.is_dir() {
        return Err(format!(
            "passphrase file {shown} is a folder; nothing was done"
        ));
    }
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut file)
        .take(PASS_FILE_MAX + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read passphrase file {shown}: {e}; nothing was done"))?;
    if raw.len() as u64 > PASS_FILE_MAX {
        return Err(format!(
            "passphrase file {shown} is larger than 64 KiB; it should hold one line"
        ));
    }
    let line = raw.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(format!(
            "passphrase file {shown} is empty (or its first line is, or holds only spaces): an empty passphrase \
would not protect anything; nothing was done"
        ));
    }
    let text = std::str::from_utf8(line)
        .map_err(|_| format!("passphrase file {shown} is not UTF-8 text; nothing was done"))?;
    Ok(zeroize::Zeroizing::new(text.to_owned()))
}

/// Read a passphrase from the terminal without echo (rpassword). Refuses an empty one;
/// with `confirm`, asks again and refuses a mismatch.
fn prompt_pass(label: &str, confirm: bool) -> Result<String, Box<dyn std::error::Error>> {
    let first = rpassword::prompt_password(label).map_err(|e| {
        format!(
            "could not read a passphrase from the terminal ({e}); use --pass-file PATH in scripts"
        )
    })?;
    if first.trim().is_empty() {
        return Err(EMPTY_PASS.into());
    }
    if confirm {
        let again = rpassword::prompt_password("Same passphrase again: ")
            .map_err(|e| format!("could not read a passphrase from the terminal ({e})"))?;
        if again != first {
            return Err("the two passphrases do not match; nothing was written".into());
        }
    }
    Ok(first)
}

/// True when stdin and stderr are a terminal (someone can answer a prompt).
fn can_prompt() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// The error says a key is needed (as opposed to a wrong key or damage).
fn needs_key(msg: &str) -> bool {
    msg.contains("passphrase or --identity required")
        || msg.contains("member names are hidden")
        || msg.contains("this pack is locked")
}

fn resolve_pass(
    pass: Option<String>,
    talisman: Option<PathBuf>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(p) = talisman {
        return Ok(Some(talisman_pass(&p)?));
    }
    Ok(pass)
}

/// PGP secret passphrase: --passphrase-file (same rules as --pass-file: [`read_pass_file`]),
/// $SIGIL_PGP_PASSPHRASE, or prompt.
fn pgp_passphrase(
    file: Option<&Path>,
) -> Result<zeroize::Zeroizing<String>, Box<dyn std::error::Error>> {
    if let Some(f) = file {
        return Ok(read_pass_file(f)?);
    }
    if let Ok(v) = std::env::var("SIGIL_PGP_PASSPHRASE") {
        return Ok(zeroize::Zeroizing::new(v));
    }
    Ok(zeroize::Zeroizing::new(rpassword::prompt_password(
        "OpenPGP secret key passphrase: ",
    )?))
}

fn load_identities(paths: &[PathBuf]) -> Result<Vec<Identity>, Box<dyn std::error::Error>> {
    paths.iter().map(|p| Ok(load_identity(p)?)).collect()
}

/// `--for PATH=KEY` entries: a path inside the folder and one recipient key.
fn parse_readers_for(
    v: &[String],
) -> Result<Vec<(String, sigil::PublicIdentity)>, Box<dyn std::error::Error>> {
    let mut out = Vec::with_capacity(v.len());
    for s in v {
        let Some((path, key)) = s.split_once('=') else {
            return Err(
                "--for needs PATH=KEY (a file or folder inside the Tome, then a .pub key)".into(),
            );
        };
        let path = path.trim().trim_start_matches("./").trim_end_matches('/');
        if path.is_empty() || key.trim().is_empty() {
            return Err(
                "--for needs PATH=KEY (a file or folder inside the Tome, then a .pub key)".into(),
            );
        }
        out.push((path.to_string(), resolve_recipient(key.trim())?));
    }
    Ok(out)
}

fn load_recipients(
    specs: &[String],
) -> Result<Vec<sigil::PublicIdentity>, Box<dyn std::error::Error>> {
    specs.iter().map(|s| Ok(resolve_recipient(s)?)).collect()
}

/// Ward passwords from `--ward PATH=PASSWORD` and `--ward-file PATH=PWFILE`.
/// `--ward PATH=-` asks on the terminal (hidden; twice when `new` encrypts something).
/// A literal password is refused (process list, shell history), as is an empty one; nothing is
/// read or written before this runs.
/// One path given twice is refused rather than silently picking one.
fn parse_wards(
    v: &[String],
    files: &[String],
    new: bool,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(v.len() + files.len());
    for s in v {
        let (path, pw) = match s.split_once('=') {
            Some((a, "")) => return Err(format!("--ward {a}=: {EMPTY_PASS}").into()),
            Some((a, b)) => (a, b),
            None => return Err("--ward needs PATH=PASSWORD (or PATH=- to type it)".into()),
        };
        let pw = if pw == "-" {
            if !can_prompt() {
                return Err(format!(
                    "--ward {path}=- types the Ward passphrase on a terminal, and there is none here \
(input is piped or redirected); use --ward-file {path}=PWFILE in scripts. Nothing was done"
                )
                .into());
            }
            prompt_pass(&format!("Ward password for {path}: "), new)?
        } else if pw.trim().is_empty() {
            return Err(format!("--ward {path}=: {EMPTY_PASS}").into());
        } else {
            return Err(format!("--ward {path}=…: {LITERAL_WARD_REFUSED}").into());
        };
        out.push((path.to_string(), pw));
    }
    for s in files {
        let Some((path, file)) = s.split_once('=') else {
            return Err("--ward-file needs PATH=PWFILE".into());
        };
        if file.is_empty() {
            return Err(format!("--ward-file {path}= names no password file").into());
        }
        let pw = read_pass_file(Path::new(file))?;
        out.push((path.to_string(), pw.as_str().to_owned()));
    }
    for (i, (a, _)) in out.iter().enumerate() {
        if out[..i].iter().any(|(b, _)| b == a) {
            return Err(
                format!("ward {a} is given more than once; give each file one password").into(),
            );
        }
    }
    Ok(out)
}

/// Refused when a Ward passphrase is typed straight onto the command line (the value is not echoed).
const LITERAL_WARD_REFUSED: &str =
    "a Ward passphrase given as --ward PATH=PASSWORD is refused: it is visible to other programs on \
this computer (process list) and may be saved in your shell history. Use --ward-file PATH=PWFILE \
(a file only you can read) or --ward PATH=- (type it, hidden). Nothing was done";

fn companion_bytes(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
    paths.iter().map(|p| Ok(fs::read(p)?)).collect()
}

fn print_hash(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let h = sha256_path(path)?;
    println!("envelope sha256 {}", hex32(&h));
    Ok(())
}

fn run_cmd(bin: &str, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let status = Command::new(bin)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();
    match status {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("{bin} is not installed. Install it, or copy the .sg1 yourself.").into())
        }
        Err(e) => Err(e.into()),
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("{bin} failed ({s})").into()),
    }
}

fn run_cmd_quiet(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn slash(dest: &str) -> String {
    if dest.ends_with('/') {
        dest.to_string()
    } else {
        format!("{dest}/")
    }
}

fn rsync_file(src: &Path, dest: &str) -> Result<(), Box<dyn std::error::Error>> {
    let dest = slash(dest);
    let path = src.to_str().ok_or("path")?;
    println!("rsync {} → {dest}", src.display());
    run_cmd("rsync", &["-av", "--partial", path, &dest])
}

fn vessel_at(dest: &str) -> bool {
    let dest = slash(dest);
    if dest.contains(':') {
        let tmp = std::env::temp_dir().join("sigil-vessel-probe");
        let _ = fs::remove_file(&tmp);
        let spec = format!("{dest}{VESSEL}");
        run_cmd_quiet("rsync", &["-q", &spec, tmp.to_str().unwrap_or("/dev/null")]) && tmp.is_file()
    } else {
        Path::new(dest.trim_end_matches('/')).join(VESSEL).is_file()
    }
}

fn rsync_dir(src: &str, dest: &str) -> Result<(), Box<dyn std::error::Error>> {
    let src = slash(src);
    let dest = slash(dest);
    println!("rsync {src} ↔ {dest}");
    run_cmd(
        "rsync",
        &[
            "-av",
            "--partial",
            "--exclude",
            VESSEL,
            "--exclude",
            "manifest.txt",
            &src,
            &dest,
        ],
    )
}

fn all_peers_vessel(peers: &[String]) -> bool {
    !peers.is_empty() && peers.iter().all(|p| vessel_at(p))
}

fn dispatch(
    file: &Path,
    rsync: &Option<String>,
    rclone: &Option<String>,
    wormhole: bool,
    overture: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if rsync.is_none() && rclone.is_none() && !wormhole {
        return Ok(());
    }
    print_hash(file)?;
    let send_path: PathBuf = if overture {
        let (head, locs) = sigil::index_pack(file)?;
        let end = locs
            .iter()
            .filter(|l| l.index < head.overture)
            .map(|l| l.file_off + l.star_len)
            .max()
            .unwrap_or(0);
        if end == 0 {
            file.to_path_buf()
        } else {
            let tmp = std::env::temp_dir().join(format!("sigil-overture-{}", std::process::id()));
            let src = fs::File::open(file)?;
            let mut dst = fs::File::create(&tmp)?;
            let mut taken = src.take(end);
            let n = std::io::copy(&mut taken, &mut dst)?;
            say!("Overture slice {n} bytes (boot) — did not load the whole file");
            tmp
        }
    } else {
        file.to_path_buf()
    };
    let path = send_path.to_str().ok_or("path is not utf-8")?;
    if let Some(dest) = rsync {
        say!("dispatch rsync → {dest}");
        run_cmd("rsync", &["-av", "--partial", "--progress", path, dest])?;
    }
    if let Some(dest) = rclone {
        say!("dispatch rclone → {dest}");
        run_cmd("rclone", &["copy", path, dest])?;
    }
    if wormhole {
        say!("dispatch wormhole send (you and the other person type the code)");
        run_cmd("wormhole", &["send", path])?;
    }
    say!("far side: sha256sum the copy, then  sigil scry <file>  and  sigil de-scribe -o restored <file>");
    Ok(())
}

/// `gather --partial` after a failed rebuild: collect progress, write the receipt (file,
/// or JSON fields on the stdout result line with `--json`), and return the exit-2 error.
/// Writes no Sigil: nothing that looks complete is left behind.
fn gather_partial_pool(
    inputs: &[&Path],
    output: &Path,
    fountain: bool,
    json: bool,
    why: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let input = inputs.first().copied().unwrap_or(Path::new("."));
    let fields = if fountain {
        let p = if inputs.len() > 1 {
            sigil::fountain_progress_pool(inputs).0
        } else {
            sigil::fountain_progress(input)
        };
        format!(
            ",\"partial\":true,\"kind\":\"fountain\",\"packets_accepted\":{},\"packets_usable\":{},\"packets_needed\":{},\"packets_more\":{},\"blocks\":{},\"damaged_files\":{},\"stray_files\":{},\"duplicates\":{},\"packets_verified\":{},\"report\":{},\"artifact\":null",
            p.packets_accepted,
            p.usable,
            p.needed,
            p.more,
            p.blocks,
            p.damaged,
            p.stray,
            p.duplicates,
            p.verified,
            p.report.as_deref().map(jq).unwrap_or_else(|| "null".into()),
        )
    } else {
        let (have, k, _) = tally_pieces(input).unwrap_or((0, 0, 0));
        format!(
            ",\"partial\":true,\"kind\":\"pieces\",\"packets_accepted\":{have},\"packets_needed\":{k},\"packets_more\":{},\"artifact\":null",
            k.saturating_sub(have)
        )
    };
    let msg = format!("gather incomplete (too damaged to rebuild from these packets yet): {why}");
    if json {
        json_extra(&fields);
    } else {
        let mut rp = output.as_os_str().to_os_string();
        rp.push(".partial.json");
        let rp = PathBuf::from(rp);
        fs::write(
            &rp,
            format!(
                "{{\"ok\":false,\"cmd\":\"gather\",\"exit\":2,\"output\":null,\"reason\":{}{fields}}}\n",
                jq(why)
            ),
        )?;
        eprintln!("partial receipt → {} (no Sigil written)", rp.display());
    }
    Ok(msg)
}

/// `verify` / `scry`: the cheap structural check, plus the opt-in deep read.
/// `,"status":{...}` for `scry` / `verify --json` (schema 1; additive next to `report`).
/// Make the human report agree with `status.health`: when Scry's text reads fine but the
/// detect check found something to mend, say so (the JSON `report` gets the same line).
/// `target` is the path `sigil mend` takes, so the hint is a full copyable command.
fn agree_report(
    text: String,
    st: Option<&sigil::status::ScryStatus>,
    target: Option<&Path>,
) -> String {
    match st {
        Some(st) if st.verdict == sigil::status::Verdict::NeedsRepair => {
            let why = st.repair.as_deref().unwrap_or("damage found");
            match target {
                Some(t) => format!(
                    "{text}\nneeds repair: {why} (run: {})",
                    sigil::mend_out::mend_command(t)
                ),
                None => format!("{text}\nneeds repair: {why} (run `sigil mend`)"),
            }
        }
        _ => text,
    }
}

fn status_json(st: &sigil::status::ScryStatus) -> String {
    let opt_s = |v: &Option<String>| v.as_deref().map(jq).unwrap_or_else(|| "null".into());
    let opt_n = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_else(|| "null".into());
    let mut o = format!(
        ",\"status\":{{\"schema\":1,\"kind\":\"{}\",\"health\":\"{}\",\"reason\":{},\"repair\":{}",
        st.kind,
        st.verdict.as_str(),
        opt_s(&st.reason),
        opt_s(&st.repair)
    );
    if let Some(m) = &st.mark {
        o.push_str(&format!(
            ",\"version\":{},\"shards\":{{\"live\":{},\"total\":{},\"need\":{},\"len\":{}}},\"merkle_closed\":{},\"header_recovered\":{},\"encrypted\":{},\"compressed\":{},\"private_label\":{},\"orig_len\":{}",
            m.version, m.live, m.total, m.need, m.shard_len, m.merkle_closed, m.header_recovered,
            m.encrypted, m.compressed, m.private_label, opt_n(m.orig_len)
        ));
    }
    if let Some(p) = &st.pack {
        o.push_str(&format!(
            ",\"parts\":{{\"total\":{},\"present\":{}}},\"chunk_size\":{},\"overture\":{},\"orig_len\":{}",
            p.parts_total, p.parts_present, p.chunk_size, p.overture, opt_n(p.orig_len)
        ));
    }
    if let Some(n) = st.members {
        o.push_str(&format!(",\"members\":{n}"));
    }
    if let Some(e) = st.encrypted {
        o.push_str(&format!(",\"encrypted\":{e}"));
    }
    if let Some(c) = &st.stars {
        o.push_str(&format!(
            ",\"stars\":{{\"members\":{},\"packed\":{},\"present\":{},\"missing\":{},\"needs_repair\":{},\"beyond_repair\":{}}}",
            c.members, c.packed, c.present, c.missing, c.needs_repair, c.beyond_repair
        ));
    }
    o.push('}');
    o
}

/// True when `sigil scry` will show the default (minimal) view: no `--details`,
/// no `--json`, and a person is reading (a terminal, or `SIGIL_SUMMARY=minimal`).
fn scry_default_view() -> bool {
    use std::io::IsTerminal;
    if !SCRY_MINIMAL.load(std::sync::atomic::Ordering::Relaxed) || json_on() {
        return false;
    }
    match std::env::var("SIGIL_SUMMARY")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some("minimal") => true,
        Some("card") | Some("1") | Some("0") => false,
        _ => std::io::stderr().is_terminal(),
    }
}

fn verify_cmd(
    input: PathBuf,
    pass: Option<String>,
    talisman: Option<PathBuf>,
    identity: Vec<PathBuf>,
    subset: Option<f64>,
    subset_offset: Option<u64>,
    wards: &[(String, String)],
) -> Result<(), Box<dyn std::error::Error>> {
    use sigil::recovery::ProbeBudget;
    if about_non_archive(&input)? {
        // A vault or segment-log Codex folder, or a Channel mana packet already
        // named as itself: the card is the check. Do not then try to open it as
        // a .sg1 (that would look like a damaged archive, not a fact).
        return Ok(());
    }
    // With --read-data the deep read runs before the verdict is printed (only when the
    // structure check says the copy opens as it is), so the "What it is" status and
    // `--json` `about.status` describe the deep read too, never "healthy" ahead of it.
    let mut deep: Option<DeepRead> = None;
    if is_constellation_input(&input) {
        // A locked card opens with the same key the deep read uses.
        let key = resolve_pass(pass.clone(), talisman.clone())?;
        let ids = load_identities(&identity)?;
        let text = sigil::scry_constellation_keys(&input, key.as_deref(), &ids)
            .map_err(|e| card_failure(&input, &e.to_string()))?;
        let mut budget = ProbeBudget::from_env()?;
        let (condition, star) =
            sigil::recovery::assess_constellation(&input, key.as_deref(), &ids, &mut budget)
                .map_err(|e| card_failure(&input, &e.to_string()))?;
        let st = sigil::status::scry_status_constellation_assessed(
            &input,
            key.as_deref(),
            &ids,
            &condition,
        );
        let st = if json_on() { Some(st?) } else { st.ok() };
        let text = match condition.unrecoverable_reason() {
            Some(why) => format!("{text}\nNOT recoverable: {why}"),
            None => text,
        };
        if condition.opens_as_is() {
            deep = deep_read_first(
                &input,
                &pass,
                &talisman,
                &identity,
                subset,
                subset_offset,
                wards,
            )?;
        }
        scry_verdict(
            &input,
            text,
            &condition,
            st.as_ref(),
            None,
            star.as_deref(),
            None,
        )?;
    } else if let Some(why) = sigil::damaged_tome_head(&input) {
        // Never read a Tome with a damaged head as a single archive (it would look
        // healthy or only lightly damaged). A proven body can still restore the folder
        // (`sigil unseal`); a v1 list whose head is lost is still not recoverable here.
        return scry_lost_tome_head(
            &input,
            why == sigil::TOME_HEAD_LOST,
            file_looks_locked(&input),
            &why,
            true,
        );
    } else {
        // A locked body, or a Tome with junk in front, may not trip
        // `damaged_tome_head`. Prove the folder list with the key when one was
        // given; without a key, an embedded intact `SGDR` is still visible.
        let key = resolve_pass(pass.clone(), talisman.clone())?;
        let ids = load_identities(&identity)?;
        let restorable = sigil::lost_head_folder_restorable(&input, key.as_deref(), &[], &ids)
            || sigil::embedded_tome_offset(&input).is_some();
        if restorable {
            let locked = key.is_some() || !ids.is_empty() || file_looks_locked(&input);
            return scry_lost_tome_head(&input, true, locked, sigil::TOME_HEAD_LOST, true);
        }
        // Without a key, a locked body whose official header is gone may still
        // show a recovered private label. The folder list cannot be checked, so
        // do not lead with `ok`. Exit 5 when the visible seal is still
        // restorable (same as the with-key path); leave an unrecoverable copy
        // to the classic path (exit 2, as at drop 8192).
        if key.is_none() && ids.is_empty() && sigil::looks_like_locked_lost_head(&input) {
            let mut budget = ProbeBudget::from_env()?;
            if let Ok(c) = sigil::recovery::assess_path(&input, &mut budget) {
                if c.unrecoverable_reason().is_none() {
                    return scry_lost_tome_head(&input, true, true, sigil::TOME_HEAD_LOST, false);
                }
            }
        }
        if let Some(why) = sigil::lost_pack_front(&input) {
            // A later part still looks healthy on its own. Do not call that "ok" or
            // suggest a one-file repair: unseal and mend already refuse this copy.
            if let Ok(mut about) = sigil::identify::about(&input) {
                about.what = sigil::identify::What::LargeFile;
                about.label = None;
                about.large = None;
                show_about(
                    about,
                    &input,
                    Some((sigil::identify::Tone::Bad, why.clone())),
                );
            }
            return Err(hinted_err(
                why,
                vec!["restore it from another copy".into()],
                2,
            ));
        } else if is_dir_pack(&input) {
            let key = resolve_pass(pass.clone(), talisman.clone())?;
            let identities = load_identities(&identity)?;
            let mut budget = ProbeBudget::from_env()?;
            let (condition, tome) = sigil::recovery::assess_tome(&input, &mut budget)?;
            let text = match sigil::scry_dir_keys(&input, key.as_deref(), &[], &identities) {
                Ok(t) => t,
                // A cut-off Tome cannot be listed; report what is known instead.
                Err(_) if tome.as_ref().is_some_and(|t| t.truncated.is_some()) => {
                    match tome.as_ref().filter(|_| !sigil::is_sealed_dir_pack(&input)) {
                        Some(t) => format!(
                            "Tome  cut off; {} before the cut",
                            sigil::pretty::count(
                                t.intact.len() as u64,
                                "undamaged member",
                                "undamaged members"
                            )
                        ),
                        None => "Tome  cut off (its body holds the member list)".to_string(),
                    }
                }
                // A protected plain Tome (v3) whose body cannot be restored: its list is in
                // that body, so report the verdict (exit 2) as for a locked Warded Tome.
                Err(_)
                    if matches!(sigil::tome_version(&input), Some(3) | Some(4))
                        && condition.unrecoverable_reason().is_some() =>
                {
                    "folder  (the file list is inside the body, which cannot be restored)"
                        .to_string()
                }
                Err(e) => return Err(open_failure(&input, e.into())),
            };
            let text = if condition.opens_as_is() || condition.unrecoverable_reason().is_some() {
                sigil::dir_report(&input, text, &condition, tome.as_ref()).0
            } else {
                text
            };
            let st = sigil::status::scry_status_assessed(&input, &condition)?;
            if condition.opens_as_is() {
                deep = deep_read_first(
                    &input,
                    &pass,
                    &talisman,
                    &identity,
                    subset,
                    subset_offset,
                    wards,
                )?;
            }
            scry_verdict(
                &input,
                text,
                &condition,
                Some(&st),
                tome.as_ref(),
                None,
                Some(&input),
            )?;
        } else if scry_default_view()
            && (sigil::is_work_pack(&input) || sigil::is_damaged_work_pack_or_limit(&input))
        {
            // Default `scry` on a large-file pack: pack head and first-part label
            // only, plus a size lower bound (a few bounded reads). Walking every
            // part header seeks past each body. The full piece check stays on
            // `scry --details`, `scry --json` and `verify`; a deep read of the
            // original bytes stays on `verify --read-data`.
            let text = sigil::scry_path_brief(&input).unwrap_or_default();
            let condition = sigil::recovery::assess_pack_label(&input)?;
            let text = sigil::path_report(text, &condition);
            HEADER_ONLY.set(condition.opens_as_is());
            // Do not call `scry_status_assessed` here: it indexes every part (a
            // seek past each body). The card takes pack facts from the head via
            // `identify::about`. `--json` and `--details` still use the full path.
            let st = None;
            scry_verdict(
                &input,
                text,
                &condition,
                st.as_ref(),
                None,
                None,
                Some(&input),
            )?;
        } else {
            let text = sigil::scry_path(&input)?;
            let mut budget = ProbeBudget::from_env()?;
            let condition = sigil::recovery::assess_path(&input, &mut budget)?;
            let text = sigil::path_report(text, &condition);
            let st = sigil::status::scry_status_assessed(&input, &condition)?;
            if condition.opens_as_is() {
                deep = deep_read_first(
                    &input,
                    &pass,
                    &talisman,
                    &identity,
                    subset,
                    subset_offset,
                    wards,
                )?;
            }
            scry_verdict(
                &input,
                text,
                &condition,
                Some(&st),
                None,
                None,
                Some(&input),
            )?;
        }
    }
    DEEP_READ_STATUS.with(|c| c.borrow_mut().take());
    HEADER_ONLY.set(false);
    if let Some((pct, offset, r)) = deep {
        say!(
            "read-data {pct}%: tried {} of {}, {} bytes read, {} failed",
            r.checked.len(),
            sigil::pretty::count(r.total_parts, "part", "parts"),
            r.bytes_read,
            r.failed.len()
        );
        for (i, why) in &r.failed {
            say!(
                "  part {i} ({}): {why}",
                sigil::readdata::cause_of(why).as_str()
            );
        }
        for (i, why) in &r.skipped {
            say!("  part {i} skipped: {why}");
        }
        json_extra(&format!(
            ",\"read_data\":{{\"kind\":\"{}\",\"percent\":{},\"offset\":{},\"total_parts\":{},\"checked\":[{}],\"bytes_read\":{},\"failed\":[{}],\"skipped\":[{}]}}",
            r.kind,
            pct,
            offset,
            r.total_parts,
            r.checked.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(","),
            r.bytes_read,
            r.failed
                .iter()
                .map(|(i, w)| {
                    format!(
                        "{{\"part\":{i},\"cause\":\"{}\",\"why\":{}}}",
                        sigil::readdata::cause_of(w).as_str(),
                        jq(w)
                    )
                })
                .collect::<Vec<_>>()
                .join(","),
            r.skipped
                .iter()
                .map(|(i, w)| format!("{{\"part\":{i},\"why\":{}}}", jq(w)))
                .collect::<Vec<_>>()
                .join(",")
        ));
        if r.key_only() {
            return Err(hinted_err(
                format!(
                    "deep read: {} of {} could not be opened with the key given \
                     (key needed, wrong key, or a member locked with its own --ward key). \
                     This is a key problem, not damage: nothing was shown to be damaged. \
                     Give the right --pass-file / --identity (or --ward-file PATH=PWFILE for a warded member) and run it again",
                    r.failed.len(),
                    sigil::pretty::count(r.checked.len() as u64, "sampled part", "sampled parts")
                ),
                sigil::recovery::hints(
                    sigil::recovery::ArchiveKind::of(&input),
                    &sigil::recovery::Situation::WrongKey,
                    &input,
                ),
                1,
            ));
        }
        if !r.ok() {
            let tome = if sigil::is_plain_dir_pack(&input) {
                // Names of the members that open as-is (no repair probes needed for that).
                sigil::recovery::inspect_plain_tome(&input, &mut ProbeBudget::disabled()).ok()
            } else {
                None
            };
            let intact = tome.map(|t| t.intact).unwrap_or_default();
            return Err(hinted_err(
                not_recoverable(&format!(
                    "deep read: {} of {} would not open",
                    r.failed.len(),
                    sigil::pretty::count(r.checked.len() as u64, "sampled part", "sampled parts")
                )),
                sigil::recovery::hints(
                    sigil::recovery::ArchiveKind::of(&input),
                    &sigil::recovery::Situation::NotRecoverable { intact },
                    &input,
                ),
                2,
            ));
        }
    }
    Ok(())
}

thread_local! {
    /// Status line for the "What it is" summary after a `verify --read-data` deep read
    /// (set by [`deep_read_first`], read by [`about_status`]).
    static DEEP_READ_STATUS: std::cell::RefCell<Option<(bool, String)>> =
        const { std::cell::RefCell::new(None) };
    /// Default `scry` view used the bounded header/label check only (no piece
    /// data was hashed). `about_status` must not say "healthy".
    static HEADER_ONLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A finished deep read: the percent asked for, the sample offset, and the receipt.
type DeepRead = (f64, u64, sigil::readdata::ReadDataReceipt);

/// `verify --read-data[-subset]`: run the deep read before the verdict is printed and
/// record the status it earns. `None` when no deep read was asked for.
fn deep_read_first(
    input: &Path,
    pass: &Option<String>,
    talisman: &Option<PathBuf>,
    identity: &[PathBuf],
    subset: Option<f64>,
    subset_offset: Option<u64>,
    wards: &[(String, String)],
) -> Result<Option<DeepRead>, Box<dyn std::error::Error>> {
    let Some(pct) = subset else {
        return Ok(None);
    };
    let key = resolve_pass(pass.clone(), talisman.clone())?;
    let identities = load_identities(identity)?;
    let offset = subset_offset.unwrap_or_else(sigil::readdata::rolling_offset);
    if is_constellation_input(input) && !wards.is_empty() {
        return Err("--ward-file is for members of a Tome, not a constellation".into());
    }
    let r = if is_constellation_input(input) {
        sigil::readdata::read_constellation(input, key.as_deref(), &identities, pct, offset)?
    } else {
        sigil::readdata::read_data_subset_wards(
            input,
            key.as_deref(),
            &identities,
            wards,
            pct,
            offset,
        )?
    };
    let status = (r.ok(), deep_read_status(&r));
    DEEP_READ_STATUS.with(|c| *c.borrow_mut() = Some(status));
    Ok(Some((pct, offset, r)))
}

/// The plain words a deep read adds to the summary's `Status:` line (a passing read is
/// appended to the structure status; a failing one replaces it).
fn deep_read_status(r: &sigil::readdata::ReadDataReceipt) -> String {
    let (n, of) = (r.checked.len(), r.total_parts);
    if r.ok() {
        let skipped = if r.skipped.is_empty() {
            String::new()
        } else {
            format!(", {} not read", r.skipped.len())
        };
        format!(
            "deep read opened {n} of {} to their original bytes{skipped}",
            sigil::pretty::count(of, "part", "parts")
        )
    } else if r.key_only() {
        format!(
            "structure checks out, but the deep read could not open {} of {} with the key given (a key problem, not damage)",
            r.failed.len(),
            sigil::pretty::count(n, "part", "parts")
        )
    } else {
        format!(
            "NOT healthy: the deep read found {} of {} that will not open",
            r.failed.len(),
            sigil::pretty::count(n, "part", "parts")
        )
    }
}

/// Plain words for how much loss a Channel folder survives: `spare` extra packets per
/// block of a file of `len` bytes, judged like `--loss` (a resend needed at most 1 time
/// in 10 000, losses independent).
fn channel_spare_line(len: u64, spare: u32) -> String {
    let Ok(blocks) = sigil::fountain_loss::source_blocks(len) else {
        return format!("{spare} spare packets per block");
    };
    let needed: u64 = blocks.iter().map(|k| u64::from(*k)).sum();
    let total = u64::from(spare) * blocks.len() as u64;
    let pct = if needed == 0 {
        0.0
    } else {
        total as f64 * 100.0 / needed as f64
    };
    let survives = sigil::fountain_loss::survivable_loss(
        &blocks,
        spare,
        sigil::fountain_loss::LOSS_TARGET_FAILURE,
    );
    let spare_words = if blocks.len() == 1 {
        format!("{total} spare packets beyond the {needed} needed ({pct:.1}% extra)")
    } else {
        format!(
            "{total} spare packets beyond the {needed} needed ({spare} per block, {pct:.1}% extra)"
        )
    };
    if survives > 0.0 {
        format!(
            "{spare_words}: survives losing about {:.1}% of the packets on the way",
            survives * 100.0
        )
    } else {
        format!("{spare_words}: too few to count on surviving any loss; add --loss 10%")
    }
}

/// `sigil unseal` was run without `-o`: the output name was picked by
/// [`default_unseal_output`] (a taken name is refused as a whole, not merged into).
static UNSEAL_DEFAULT_OUT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// `sigil mend` was run without `-o`: the output name was picked by
/// [`sigil::mend_out::default_mend_output`] and must not replace a file that appears meanwhile.
static MEND_DEFAULT_OUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The mend output path: `-o` as given, else a fresh name next to `input`.
fn mend_output(
    input: &Path,
    output: Option<PathBuf>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    match output {
        Some(o) => Ok(o),
        None => Ok(sigil::mend_out::default_mend_output(input)?),
    }
}

/// Move a finished `.mend-part` into place. With an explicit `-o` this renames as before;
/// with a picked default name it refuses to replace a file that appeared since the name was
/// chosen (hard link first, so the check and the move are one step where the disk allows).
fn persist_mend(tmp: &Path, out: &Path) -> std::io::Result<()> {
    if !MEND_DEFAULT_OUT.load(std::sync::atomic::Ordering::Relaxed) {
        return fs::rename(tmp, out);
    }
    let taken = || {
        let _ = fs::remove_file(tmp);
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "{} appeared while repairing, so nothing was written over it; run the same command again to pick a new name",
                out.display()
            ),
        )
    };
    match fs::hard_link(tmp, out) {
        Ok(()) => fs::remove_file(tmp),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(taken()),
        // Some disks (FAT USB sticks) have no hard links: check, then rename.
        Err(_) if fs::symlink_metadata(out).is_ok() => Err(taken()),
        Err(_) => fs::rename(tmp, out),
    }
}

/// From this padded estimate on, plain `mend` tells the person what it found before it
/// starts (wait-UX notes, 11 Nov 2026: show progress and a rough time from ~10 s).
const MEND_TELL_SECS: f64 = 10.0;

/// `--max-secs`: refuse (exit 4, nothing written) when the padded estimate is over `limit`.
fn mend_time_gate(
    input: &Path,
    rep: &sigil::repair_scan::RepairScan,
    limit: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    if rep.est_secs <= limit as f64 {
        return Ok(());
    }
    json_extra(",\"skipped\":true");
    Err(format!(
        "{}\nrepair skipped: the padded estimate ({:.1} seconds) is over --max-secs {limit}. Nothing was written. To repair it anyway:\n  sigil mend {}",
        rep.describe(),
        rep.est_secs,
        sigil::mend_out::shell_word(&input.display().to_string())
    )
    .into())
}

/// Plain `mend` without `--max-secs`: ask on a terminal before a repair over the ask point
/// (`SIGIL_MEND_ASK_SECS`, default 120); with nobody to ask (no terminal, or `--json`),
/// skip with exit 4 past the unattended budget (`SIGIL_MEND_UNATTENDED_SECS`, default 900).
/// `--yes` starts without asking. Returns `true` when the person was asked and said yes.
fn mend_wait_gate(
    input: &Path,
    rep: &sigil::repair_scan::RepairScan,
    yes: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    use sigil::repair_ctl::{decide, secs_setting, WaitDecision};
    if matches!(
        rep.path,
        sigil::repair_scan::RepairPath::NotNeeded | sigil::repair_scan::RepairPath::NotEnough
    ) {
        // Nothing slow to start: "not enough" is refused quickly by mend itself.
        return Ok(false);
    }
    let ask_secs = secs_setting("SIGIL_MEND_ASK_SECS", sigil::repair_ctl::ASK_SECS)?;
    let budget = secs_setting(
        "SIGIL_MEND_UNATTENDED_SECS",
        sigil::repair_ctl::UNATTENDED_SECS,
    )?;
    let interactive = can_prompt() && !JSON_MODE.load(std::sync::atomic::Ordering::Relaxed);
    let again = format!(
        "  sigil mend --yes {}",
        sigil::mend_out::shell_word(&input.display().to_string())
    );
    match decide(rep.est_secs, interactive, yes, ask_secs, budget) {
        WaitDecision::Go => Ok(false),
        WaitDecision::Ask => {
            eprintln!("{}", rep.describe());
            let words = sigil::repair_scan::coarse_time(rep.est_secs);
            let ok = sigil::repair_ctl::ask_keep_going(
                &mut std::io::stdin().lock(),
                &mut std::io::stderr(),
                &words,
            );
            if ok {
                return Ok(true);
            }
            json_extra(",\"skipped\":true");
            Err(format!(
                "repair skipped: you chose not to start it now. Nothing was written; {} is unchanged. To repair it later without this question:\n{again}",
                input.display()
            )
            .into())
        }
        WaitDecision::Skip => {
            json_extra(",\"skipped\":true");
            Err(format!(
                "{}\nrepair skipped: there is no one at a terminal to ask, and the padded estimate ({:.1} seconds) is over the {budget}-second limit for unattended runs (SIGIL_MEND_UNATTENDED_SECS). Nothing was written. To repair it anyway:\n{again}",
                rep.describe(),
                rep.est_secs
            )
            .into())
        }
    }
}

/// After a repair returns: if Ctrl-C was pressed, report "stopped" (exit 130) and write
/// nothing, whatever the repair produced.
fn mend_stop_gate(input: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if !sigil::repair_ctl::stop_requested() {
        return Ok(());
    }
    json_extra(",\"stopped\":true");
    Err(format!(
        "{} you pressed Ctrl-C. Nothing was written; {} is unchanged. Run the same command again to start over.",
        sigil::repair_ctl::STOPPED,
        input.display()
    )
    .into())
}

/// Ctrl-C handling and the progress line while a repair runs. Ctrl-C once asks the repair
/// to stop at its next check (nothing is written); twice quits at once.
struct RepairWatch {
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RepairWatch {
    /// Install the Ctrl-C handler and, when stderr is a terminal, start a thread that
    /// shows a progress line once the repair has run for 5 seconds (short repairs stay
    /// quiet). `est` is the padded scan estimate in seconds, if there is one.
    fn start(est: Option<f64>) -> Self {
        use std::io::IsTerminal;
        install_stop_handler();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread = std::io::stderr().is_terminal().then(|| {
            let done = done.clone();
            std::thread::spawn(move || {
                let t0 = std::time::Instant::now();
                let mut shown = false;
                let mut last = 0u64;
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    let el = t0.elapsed().as_secs_f64();
                    let tick = el as u64;
                    if el < 5.0 || tick == last || sigil::repair_ctl::stop_requested() {
                        continue;
                    }
                    last = tick;
                    shown = true;
                    let line =
                        sigil::repair_ctl::progress_line(el, est, sigil::repair_ctl::progress());
                    eprint!("\r\x1b[2K{line}");
                }
                if shown {
                    eprint!("\r\x1b[2K");
                }
            })
        });
        RepairWatch { done, thread }
    }
}

impl Drop for RepairWatch {
    fn drop(&mut self) {
        self.done.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Most skipped paths printed by name; the rest are summarised as a count.
const SKIPS_SHOWN: usize = 50;

/// Tell the user, on stderr, every path a folder Inscribe leaves out of the Tome and, when
/// the Tome keeps no file details, that file permissions are not stored. Silent when
/// nothing is left out and no file is executable. With `refusing`, the closing hint says
/// nothing will be written.
fn report_skips(
    root: &Path,
    skips: &sigil::SkipReport,
    refusing: bool,
    details: bool,
    dotfiles: bool,
) {
    if skips.total > 0 {
        let by: Vec<String> = skips
            .counts()
            .iter()
            .map(|(r, n)| format!("{n} {}", r.label()))
            .collect();
        eprintln!(
            "WARNING: {} in {} {} not packed into the Tome ({}):",
            sigil::pretty::count(skips.total, "path", "paths"),
            root.display(),
            if skips.total == 1 { "is" } else { "are" },
            by.join(", ")
        );
        for s in skips.listed.iter().take(SKIPS_SHOWN) {
            let tail = match s.reason {
                sigil::SkipReason::HiddenFolder => "/  (not entered: nothing under it is packed)",
                sigil::SkipReason::EmptyFolder => "/",
                _ => "",
            };
            eprintln!("  {:<14} {}{tail}", s.reason.label(), s.rel);
        }
        let shown = skips.listed.len().min(SKIPS_SHOWN) as u64;
        if skips.total > shown {
            eprintln!("  ... and {} more", skips.total - shown);
        }
        let hidden = skips.counts().iter().any(|(r, _)| {
            matches!(
                r,
                sigil::SkipReason::HiddenFile | sigil::SkipReason::HiddenFolder
            )
        });
        if hidden && !dotfiles {
            eprintln!("  (dotfiles are left out by default; add --dotfiles to pack them)");
        }
        if !refusing {
            eprintln!("  (add --fail-on-skip to refuse instead of packing without them)");
        }
    }
    if skips.executables > 0 && !refusing && !details {
        eprintln!(
            "note: file permissions are not stored in this layout; {} will restore without the executable bit",
            sigil::pretty::count(skips.executables, "executable file", "executable files")
        );
    }
}

/// Tell the user, on stderr, every path left out of the Tome by `--exclude` or
/// `.sigilignore`. Silent when nothing matched. Intentional excludes are not counted
/// as `--fail-on-skip` skips.
fn report_excluded(skips: &sigil::SkipReport) {
    if skips.excluded_total == 0 {
        return;
    }
    eprintln!(
        "left out {} matching --exclude / .sigilignore:",
        sigil::pretty::count(skips.excluded_total, "path", "paths")
    );
    for s in skips.excluded.iter().take(SKIPS_SHOWN) {
        let tail = if s.is_dir { "/" } else { "" };
        eprintln!(
            "  excluded       {}{tail}  ({} from {})",
            s.rel, s.pattern, s.origin
        );
    }
    let shown = skips.excluded.len().min(SKIPS_SHOWN) as u64;
    if skips.excluded_total > shown {
        eprintln!("  ... and {} more", skips.excluded_total - shown);
    }
}

/// `sigil unseal --salvage`: save what passes its own checks from a damaged Tome, print
/// a bounded summary on stderr (with `json`, also the whole report as one JSON line on
/// stdout), and exit 0 (all saved under their names), 7 (something written, something
/// lost or renamed, or a limit stopped it), 2 (nothing saved) or 130 (Ctrl-C).
fn run_salvage(
    input: &Path,
    output: &Path,
    opts: &sigil::SalvageOpts<'_>,
    mds: &str,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if output.as_os_str() == "-" {
        return Err("--salvage writes a folder; give -o a folder path, not -".into());
    }
    if mds != "vandermonde" {
        return Err("--salvage is for Tomes written with the default --mds".into());
    }
    if output.exists() && !output.is_dir() {
        return Err(format!(
            "{} exists and is not a folder; nothing was written",
            output.display()
        )
        .into());
    }
    install_stop_handler();
    let report = sigil::salvage_tome(input, output, opts)?;
    const SHOWN: usize = 50;
    let mut shown = 0usize;
    for o in &report.outcomes {
        let line = match o {
            sigil::SalvageOutcome::Restored { .. } => continue,
            sigil::SalvageOutcome::Renamed { listed, path, why } => format!(
                "renamed  {} -> {path} ({why})",
                listed.as_deref().unwrap_or("(no name)")
            ),
            sigil::SalvageOutcome::Lost { label, why } => format!("lost     {label} ({why})"),
        };
        if shown < SHOWN {
            eprintln!("{}", sigil::shown::name(&line));
        }
        shown += 1;
    }
    if shown > SHOWN {
        eprintln!("... and {} more (see the report file)", shown - SHOWN);
    }
    if let Some(w) = &report.stopped {
        eprintln!("STOPPED: {w}");
    }
    let code = report.exit_code();
    eprintln!(
        "salvage: restored {}, renamed {}, lost {} → {}{}",
        report.restored(),
        report.renamed(),
        report.lost(),
        output.display(),
        report
            .report_path
            .as_ref()
            .map(|p| format!("  (report: {})", p.display()))
            .unwrap_or_default()
    );
    let code = if code != 0 && sigil::repair_ctl::stop_requested() {
        130
    } else {
        code
    };
    if json {
        // The whole report is the result: print it here (main prints nothing more).
        use std::io::Write;
        let mut so = std::io::stdout().lock();
        let _ = writeln!(so, "{}", report.json(input, output, code));
        let _ = so.flush();
        std::process::exit(code);
    }
    if code == 0 {
        return Ok(());
    }
    std::process::exit(code);
}

/// First Ctrl-C: ask the repair to stop safely. Second: quit at once (exit 130).
#[cfg(unix)]
fn install_stop_handler() {
    extern "C" fn on_int(_sig: libc::c_int) {
        if sigil::repair_ctl::request_stop() {
            // SAFETY: `_exit` is async-signal-safe and takes no pointers.
            unsafe { libc::_exit(130) };
        }
        let msg = b"\nStopping safely... nothing half-done will be written. (Ctrl-C again quits at once.)\n";
        // SAFETY: `write` is async-signal-safe; `msg` is a valid static buffer of that length.
        let _ = unsafe { libc::write(2, msg.as_ptr().cast(), msg.len()) };
    }
    // SAFETY: the handler only does an atomic swap and async-signal-safe calls (`write`,
    // `_exit`); `signal` with a valid `extern "C"` function pointer has no other preconditions.
    unsafe {
        libc::signal(libc::SIGINT, on_int as *const () as libc::sighandler_t);
    }
}

/// Not Unix: Ctrl-C keeps its default (the process ends). A repair still writes nothing
/// until its result has passed the full check.
#[cfg(not(unix))]
fn install_stop_handler() {}

/// Plain-English lines after a successful single-file `sigil mend`.
fn mend_guidance(out: &Path, deeper_used: bool, auto: bool, encrypted: bool) {
    if deeper_used && auto {
        if encrypted {
            say!("The quick repair was not enough, so Sigil used the deeper repair for bit rot. The result passed the Merkle check; the true name is checked when you unseal it with your key.");
        } else {
            say!("The quick repair was not enough, so Sigil used the deeper repair for bit rot. The result passed the full check (Merkle root and true name).");
        }
    }
    if MEND_DEFAULT_OUT.load(std::sync::atomic::Ordering::Relaxed) {
        say!(
            "Your repaired copy is {} (no -o given, so Sigil picked a new name next to the original). The damaged file was left as it is.",
            out.display()
        );
    }
    say!(
        "To double-check the repaired copy: sigil verify {}",
        sigil::mend_out::shell_word(&out.display().to_string())
    );
}

/// Error for a single-file mend that found no verified repair. Says nothing was written;
/// contains "too damaged" (exit 2). The next steps come from [`sigil::recovery::remedies`].
fn mend_failed(input: &Path, why: &str) -> String {
    format!(
        "could not repair {}: too damaged to rebuild from this copy ({why}). Nothing was written.",
        input.display()
    )
}

/// Refuse a mistaken input (exit 1) before any passphrase prompt, key file or
/// Ward is read: a missing path for inscribe and for commands that read a Sigil
/// Archive, and, for those archive-reading commands, an empty or too-short file
/// or a key/identity file given in place of an archive. `seal` / `inscribe` only
/// get the missing-path check (an empty file or a key can be sealed on purpose).
fn early_input(cmd: &Cmd) -> Option<Box<dyn std::error::Error>> {
    let (inputs, archive): (Vec<&PathBuf>, bool) = match cmd {
        Cmd::Seal { input, .. } => (vec![input], false),
        Cmd::Unseal { input, .. }
        | Cmd::Scry { input, .. }
        | Cmd::Verify { input, .. }
        | Cmd::Show { input, .. }
        | Cmd::Open { input, .. }
        | Cmd::Scatter { input, .. }
        | Cmd::Dispatch { input, .. }
        | Cmd::Overture { input, .. }
        | Cmd::Sign { input, .. }
        | Cmd::SealFolderNames { input, .. }
        | Cmd::Path { input, .. }
        | Cmd::Upgrade { input, .. } => (vec![input], true),
        Cmd::Mend { input, more, .. } => (std::iter::once(input).chain(more).collect(), true),
        _ => return None,
    };
    for p in inputs {
        if let Some(m) = sigil::input_check::missing(p) {
            return Some(hinted_err(m, Vec::new(), 1));
        }
        // `seal` may read a device such as /dev/null, but a named pipe or socket
        // would make it wait forever for a writer.
        #[cfg(unix)]
        if !archive {
            if let Some(m) = sigil::input_check::pipe_or_socket(p) {
                return Some(hinted_err(m, Vec::new(), 1));
            }
        }
        if archive {
            // A FIFO, socket or device is refused by its type, before anything opens it
            // (opening a named pipe with no writer would wait forever).
            if let Some(m) = sigil::input_check::not_regular(p) {
                return Some(hinted_err(m, Vec::new(), 1));
            }
            if let Some(m) = sigil::input_check::identity_as_archive(p) {
                return Some(hinted_err(m, Vec::new(), 1));
            }
            if let Some(m) = sigil::input_check::too_short(p) {
                return Some(hinted_err(m, Vec::new(), 1));
            }
        }
    }
    None
}

/// The input of a command that reads a Sigil Archive (unseal / scry / verify / mend), and
/// whether a not-a-Sigil wording may apply (not a mend that pools more copies).
fn read_input(cmd: &Cmd) -> Option<(PathBuf, bool)> {
    match cmd {
        Cmd::Unseal { input, .. }
        | Cmd::Scry { input, .. }
        | Cmd::Verify { input, .. }
        | Cmd::Show { input, .. }
        | Cmd::Open { input, .. }
        | Cmd::Scatter { input, .. }
        | Cmd::Dispatch { input, .. }
        | Cmd::Overture { input, .. }
        | Cmd::Sign { input, .. }
        | Cmd::SealFolderNames { input, .. }
        | Cmd::Upgrade { input, .. } => Some((input.clone(), true)),
        Cmd::Mend { input, more, .. } => Some((input.clone(), more.is_empty())),
        _ => None,
    }
}

/// Reword raw errors of a reading command: a folder given as the archive, a missing
/// file, an empty or too-short file (including the raw `read_exact` "failed to fill
/// whole buffer" string), a key/identity file given as an archive, and a file with no
/// header left that holds no Sigil marker (see [`sigil::input_check::not_a_sigil`]).
/// Empty, too-short, and identity mistakes use exit 1 (same as a missing path). Other
/// rewords keep the exit code the read already produced. Only the wording changes;
/// the read and any repair already ran and failed. Other errors pass.
fn reword_input_error(
    e: Box<dyn std::error::Error>,
    ctx: Option<&(PathBuf, bool)>,
) -> Box<dyn std::error::Error> {
    let Some((input, single)) = ctx else {
        return e;
    };
    let msg = e.to_string();
    let code = e
        .downcast_ref::<HintedError>()
        .map(|h| h.exit_code)
        .unwrap_or_else(|| classify_exit(&msg));
    // The error is exactly what reading the input itself gives (a bare system message, in
    // whatever language the system uses). Only tried for a folder or a missing path, where
    // the read fails at once without loading anything.
    let is_input_read_error = || {
        (input.is_dir() || fs::symlink_metadata(input).is_err())
            && fs::read(input).err().is_some_and(|r| r.to_string() == msg)
    };
    if is_input_read_error() {
        if let Some((m, hints)) = sigil::input_check::folder(input) {
            return hinted_err(m, hints, code);
        }
        if let Some(m) = sigil::input_check::missing(input) {
            return hinted_err(m, Vec::new(), code);
        }
    }
    if *single
        && (msg.contains(sigil::input_check::FILL_BUFFER)
            || msg.contains(sigil::input_check::NO_HEADER_LEFT))
    {
        // Folder by file type, before any length-based "empty" or "too short"
        // wording. A directory read can end at once when the filesystem reports
        // the directory's length as 0, and that short read is not an empty file.
        if let Some((m, hints)) = sigil::input_check::folder(input) {
            return hinted_err(m, hints, 1);
        }
        if let Some(m) = sigil::input_check::identity_as_archive(input) {
            return hinted_err(m, Vec::new(), 1);
        }
        if let Some(m) = sigil::input_check::too_short(input) {
            return hinted_err(m, Vec::new(), 1);
        }
    }
    if *single && msg.contains(sigil::input_check::FILL_BUFFER) {
        // A file longer than the magic can still end mid-header. Never show the raw IO string.
        return hinted_err(
            format!(
                "{} is too short to be a Sigil file.",
                sigil::shown::name(&input.to_string_lossy())
            ),
            Vec::new(),
            1,
        );
    }
    if *single && msg.contains(sigil::input_check::NO_HEADER_LEFT) {
        if let Some(m) = sigil::input_check::not_a_sigil(input) {
            return hinted_err(m, Vec::new(), code);
        }
    }
    e
}

/// `sigil --help`, `sigil help` and `sigil --version` at a terminal start with the Sigil mark
/// (or the plain wordmark when the terminal is narrow). A pipe or file gets no logo and the
/// text clap prints, unchanged. Never part of the `scry` view.
fn show_brand_banner() {
    use std::io::IsTerminal;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [arg] = args.as_slice() else { return };
    let is_help = matches!(arg.as_str(), "-h" | "--help" | "help");
    let is_version = matches!(arg.as_str(), "-V" | "--version");
    if !(is_help || is_version) || !std::io::stdout().is_terminal() {
        return;
    }
    let style = sigil::card::CardStyle::from_env(true, term_cols());
    let style = sigil::card::CardStyle {
        color: style.color && std::env::var_os("NO_COLOR").is_none(),
        ..style
    };
    if is_version {
        let side = vec![
            format!("{} {}", sigil::logo::WORDMARK, env!("CARGO_PKG_VERSION")),
            format!("commit {}", env!("SIGIL_GIT_COMMIT")),
        ];
        println!("{}", sigil::logo::banner(&style, &side));
        std::process::exit(0);
    }
    // `SIGIL` beside the mark (under it when narrow), then the help text.
    println!(
        "{}\n",
        sigil::logo::banner(&style, &[sigil::logo::WORDMARK.to_string()])
    );
}

/// The command list in `sigil --help`: everyday commands first and a short line for each
/// one (the full text stays in `sigil COMMAND --help`); a lab benchmark is hidden from the
/// list (it still runs); `check` is another name for `scry`.
fn cli_command() -> clap::Command {
    const ORDER: &[(&str, &str)] = &[
        ("seal", "Inscribe a file or folder into a .sg1 Sigil file"),
        (
            "unseal",
            "De-scribe a .sg1 back to the original file or folder",
        ),
        ("scry", "Check a .sg1 or a vault Codex folder"),
        ("mend", "Repair a damaged Sigil into a new healthy copy"),
        (
            "upgrade",
            "Wrap an existing work pack in combined repair (no key)",
        ),
        (
            "open",
            "De-scribe to a temporary place, open it, delete it on Enter",
        ),
        (
            "verify",
            "Check a .sg1 thoroughly, optionally reading the data back",
        ),
        (
            "keygen",
            "Make an identity key (asks for a passphrase on a terminal)",
        ),
        ("sign", "Sign a Sigil (writes file.sg1.sig)"),
        (
            "scatter",
            "Split a .sg1 into piece files to spread over drives or links",
        ),
        ("gather", "Rebuild a .sg1 from a folder of pieces"),
        (
            "deluge",
            "Send more pieces, or Channel mana, until the far side has enough",
        ),
        ("vault", "Keep versions of a file or folder in a Codex"),
        ("frost", "Spread a Seal across cold drives"),
    ];
    let mut cmd = Cli::command().long_about(format!(
        "Inscribe makes a .sg1 Sigil file. Scry checks it without unpacking. De-scribe gets the original back.\nDefault redundancy style is Reflection (~1.3× size, ~25% repair). Seal is opt-in for worse damage.\nFriendly start page (recipes + guide links): docs/START.md in the repo.\nNo command replaces an existing output unless you add --force; the input itself is never replaced.\nExit codes: {}",
        sigil::recovery::EXIT_CODES_HELP
    ));
    for (i, (name, short)) in ORDER.iter().enumerate() {
        cmd = cmd.mut_subcommand(*name, |c| {
            let full = c.get_about().cloned();
            let c = c.display_order(i).about(*short);
            match full {
                Some(f) if f.to_string() != *short => c.long_about(f),
                _ => c,
            }
        });
    }
    // The rest keep their order, after the everyday ones.
    let rest: Vec<String> = cmd
        .get_subcommands()
        .map(|c| c.get_name().to_string())
        .filter(|n| !ORDER.iter().any(|(o, _)| o == n))
        .collect();
    for (i, name) in rest.into_iter().enumerate() {
        cmd = cmd.mut_subcommand(name, |c| c.display_order(ORDER.len() + i));
    }
    let mut cmd = cmd
        .mut_subcommand("scry", |c| c.visible_alias("check"))
        .mut_subcommand("bench-mds", |c| c.hide(true));
    // `--identity-pass-file` is global so scripts can pass it on any command, but
    // its help paragraph only belongs on commands that open an identity.
    show_identity_pass_help(&mut cmd);
    cmd
}

/// Show `--identity-pass-file` on commands that open an identity, hide it elsewhere.
fn show_identity_pass_help(cmd: &mut clap::Command) {
    let opens = matches!(
        cmd.get_name(),
        "sign" | "identity" | "unprotect" | "import-pgp"
    ) || cmd
        .get_arguments()
        .any(|a| matches!(a.get_id().as_str(), "identity" | "unlock" | "identities"));
    if opens {
        const EXTRA: &str = "For a passphrase-protected identity, give --identity-pass-file PATH or type the passphrase when asked.";
        let existing = cmd
            .get_after_help()
            .map(|s| s.to_string())
            .unwrap_or_default();
        let text = if existing.is_empty() {
            EXTRA.to_string()
        } else if existing.contains("--identity-pass-file") {
            existing
        } else {
            format!("{existing}\n{EXTRA}")
        };
        *cmd = std::mem::take(cmd).after_help(text);
    }
    let names: Vec<String> = cmd
        .get_subcommands()
        .map(|c| c.get_name().to_string())
        .collect();
    for name in names {
        if let Some(sub) = cmd.find_subcommand_mut(&name) {
            show_identity_pass_help(sub);
        }
    }
}

fn parse_cli() -> Cli {
    let matches = cli_command().get_matches();
    Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit())
}

fn try_parse_cli() -> Result<Cli, clap::Error> {
    let matches = cli_command().try_get_matches()?;
    Cli::from_arg_matches(&matches)
}

const KEEP_REFUSED: &str = "--keep is not available for a vault with write rights: readers check every signed version, so none can be dropped; nothing was written";

/// Default `seal --piece-mb`. A different value asks for the standard layout's part size, so
/// it also turns off the default combined repair.
const DEFAULT_PIECE_MB: u32 = 4;

/// Refuses, before any command opens a file, every command-line argument that names an
/// existing named pipe (FIFO) or socket, except the value of a passphrase-file option
/// (those may be pipes on purpose, such as `--pass-file <(pass show x)`, and are checked
/// by [`read_pass_file`] without waiting). Only the file type is read; nothing is opened,
/// so a pipe with no writer cannot make the check wait. `-` (stdin or stdout) is skipped.
#[cfg(unix)]
fn refuse_pipe_or_socket_arguments() -> Option<Box<dyn std::error::Error>> {
    use std::os::unix::fs::FileTypeExt;
    const PASS_FILE_OPTS: &[&str] = &[
        "--pass-file",
        "--seal-pass-file",
        "--identity-pass-file",
        "--new-pass-file",
        "--ward-file",
    ];
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let mut skip_next = false;
    let mut after_ddash = false;
    for a in &args {
        let s = a.to_string_lossy();
        if skip_next {
            skip_next = false;
            continue;
        }
        if !after_ddash && s == "--" {
            after_ddash = true;
            continue;
        }
        if !after_ddash && s.starts_with("--") {
            let name = s.split('=').next().unwrap_or(&s);
            if !s.contains('=') && PASS_FILE_OPTS.contains(&name) {
                skip_next = true;
            }
            continue;
        }
        if s == "-" || s.is_empty() {
            continue;
        }
        let path = Path::new(a);
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        let kind = meta.file_type();
        if kind.is_fifo() || kind.is_socket() {
            return Some(hinted_err(
                format!(
                    "{} is not a regular file",
                    sigil::shown::name(&path.to_string_lossy())
                ),
                Vec::new(),
                1,
            ));
        }
    }
    None
}

fn main() {
    show_brand_banner();
    // Parse once without asking for a passphrase, to refuse a missing, empty, too-short,
    // or identity-as-archive input first.
    DEFER_PROMPT.store(true, std::sync::atomic::Ordering::Relaxed);
    let early = try_parse_cli().ok().and_then(|c| early_input(&c.cmd));
    // Any other argument that is a named pipe or socket (a key, identity, card or
    // passphrase-free input of a command the early check does not list) is refused here,
    // before anything opens it.
    #[cfg(unix)]
    let early = early.or_else(refuse_pipe_or_socket_arguments);
    DEFER_PROMPT.store(early.is_some(), std::sync::atomic::Ordering::Relaxed);
    let mut cli = parse_cli();
    if let Some(p) = cli.identity_pass_file.take() {
        let _ = ID_PASS.set(zeroize::Zeroizing::new(p));
    }
    // Plain `sigil mend` without -o: pick a fresh name next to the input before the JSON
    // context is built, so `--json` reports the real output path. (On failure the mend arm
    // repeats the call and reports the error.)
    // Skipped when the input was already refused above: picking a name can read the
    // input (unseal reads its stored name), which would wait forever on a named pipe.
    if let Cmd::Mend {
        input,
        output,
        scan: false,
        ..
    } = &mut cli.cmd
    {
        if output.is_none() && early.is_none() {
            if let Ok(p) = sigil::mend_out::default_mend_output(input) {
                *output = Some(p);
                MEND_DEFAULT_OUT.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    // Inscribe / unseal without -o: pick the default name the same way, before the JSON
    // context is built (on failure the command arm repeats the call and reports why).
    match &mut cli.cmd {
        Cmd::Seal { input, output, .. } if output.is_none() && early.is_none() => {
            *output = default_seal_output(input).ok();
        }
        Cmd::Unseal {
            input,
            output,
            salvage: false,
            ..
        } if output.is_none() && early.is_none() => {
            *output = default_unseal_output(input).ok();
            UNSEAL_DEFAULT_OUT.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        _ => {}
    }
    let jctx = json_ctx(&cli.cmd);
    let log_fail = log_json_fail_format(&cli.cmd);
    let piped_out = matches!(&cli.cmd, Cmd::Unseal { output: Some(o), .. } if o.as_os_str() == "-");
    JSON_MODE.store(jctx.is_some(), std::sync::atomic::Ordering::Relaxed);
    if jctx.is_some() || piped_out {
        HUMAN_TO_STDERR.store(true, std::sync::atomic::Ordering::Relaxed);
        sigil::set_human_to_stderr(true);
    }
    let input_ctx = read_input(&cli.cmd);
    let res = match early {
        Some(e) => Err(e),
        None => run(cli).map_err(|e| reword_input_error(e, input_ctx.as_ref())),
    };
    let extra = JSON_EXTRA.lock().map(|g| g.clone()).unwrap_or_default();
    match (res, jctx) {
        (Ok(()), None) => {}
        (Ok(()), Some((cmd, out))) => {
            let mut line = format!("{{\"ok\":true,\"cmd\":\"{cmd}\",\"exit\":0");
            if let Some(o) = out {
                line.push_str(&format!(",\"output\":{}", jq(&o.to_string_lossy())));
                if let Ok(m) = fs::metadata(&o) {
                    if m.is_file() {
                        line.push_str(&format!(",\"output_bytes\":{}", m.len()));
                    }
                }
            }
            line.push_str(&extra);
            println!("{line}}}");
        }
        (Err(e), j) => {
            let hinted = e.downcast_ref::<HintedError>();
            let code = hinted
                .map(|h| h.exit_code)
                .unwrap_or_else(|| classify_exit(&e.to_string()));
            // Error text can quote stored names: print control characters escaped.
            let minimal = MINIMAL_SHOWN.load(std::sync::atomic::Ordering::Relaxed);
            if minimal == 2 {
                // The minimal view already said what this piece, packet or folder is and
                // what to do with it; the whole-archive verdict is behind --details.
            } else if let Some(h) = hinted {
                if minimal == 0 {
                    eprintln!("{}", sigil::shown::line(&h.msg));
                }
                // The minimal view states facts only; the next steps are behind --details.
                if j.is_none() && !h.hints.is_empty() && minimal == 0 {
                    eprintln!("\nWhat you can try:");
                    use std::io::IsTerminal;
                    let tty = std::io::stderr().is_terminal();
                    let width = term_cols().unwrap_or(80).clamp(56, 100);
                    for opt in &h.hints {
                        let line = sigil::shown::line(opt);
                        if tty {
                            let parts = sigil::card::wrap(&line, width.saturating_sub(4));
                            for (i, part) in parts.iter().enumerate() {
                                if i == 0 {
                                    eprintln!("  - {part}");
                                } else {
                                    eprintln!("    {part}");
                                }
                            }
                        } else {
                            eprintln!("  - {line}");
                        }
                    }
                }
            } else {
                eprintln!("{}", sigil::shown::line(&e.to_string()));
            }
            if let Some((cmd, _)) = j {
                let hints_json = match hinted {
                    Some(h) if !h.hints.is_empty() => format!(
                        ",\"hints\":[{}]",
                        h.hints.iter().map(|s| jq(s)).collect::<Vec<_>>().join(",")
                    ),
                    _ => String::new(),
                };
                println!(
                    "{{\"ok\":false,\"cmd\":\"{cmd}\",\"exit\":{code},\"error\":{}{extra}{hints_json}}}",
                    jq(&e.to_string())
                );
            } else if let Some(f) = log_fail {
                println!(
                    "{{\"format\":\"{f}\",\"ok\":false,\"exit\":{code},\"error\":{}}}",
                    jstr(&e.to_string())
                );
            }
            std::process::exit(code);
        }
    }
}

fn mana_mixed_hints() -> Vec<String> {
    vec![
        "Put each file's packets in its own folder.".into(),
        "Then: sigil gather -o <file.sg1> <folder>".into(),
    ]
}

/// Fountain gather that prints which packet files were skipped (stderr).
fn gather_fountain_noted(
    dir: &Path,
) -> Result<(Vec<u8>, sigil::FountainReport), Box<dyn std::error::Error>> {
    let (data, rep) = sigil::gather_fountain_report(dir)?;
    for (p, why) in &rep.bad {
        eprintln!("skipped {}: {why}", p.display());
    }
    for p in &rep.stray {
        eprintln!("skipped {}: belongs to another file", p.display());
    }
    Ok((data, rep))
}

/// Read `--sources FILE`: UTF-8, leading BOMs, `#` comments and blank lines ignored.
fn read_sources_file(path: &Path) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let bytes = fs::read(path)
        .map_err(|e| format!("cannot read --sources file {}: {e}", path.display()))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("sources file {} is not UTF-8", path.display()))?;
    let text = text.trim_start_matches('\u{feff}');
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim().trim_start_matches('\u{feff}');
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        out.push(PathBuf::from(t));
    }
    Ok(out)
}

fn dedup_sources(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for p in paths {
        let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen.insert(key) {
            out.push(p);
        }
    }
    out
}

fn gather_source_list(
    input: &Path,
    extra: Vec<PathBuf>,
    sources: Option<&Path>,
) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut paths = vec![input.to_path_buf()];
    paths.extend(extra);
    if let Some(file) = sources {
        paths.extend(read_sources_file(file)?);
    }
    Ok(dedup_sources(paths))
}

fn pool_is_pieces(paths: &[&Path]) -> bool {
    paths.iter().any(|p| {
        p.extension().and_then(|x| x.to_str()) == Some("sgp")
            || fs::read_dir(p)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .any(|e| e.path().extension().and_then(|x| x.to_str()) == Some("sgp"))
    })
}

fn gather_pool_noted(
    sources: &[&Path],
) -> Result<(Vec<u8>, usize, usize), Box<dyn std::error::Error>> {
    let fountain = sources.iter().any(|p| sigil::is_fountain_path(p))
        || (!pool_is_pieces(sources) && sources.iter().any(|p| !p.exists() || p.is_dir()));
    if fountain && !pool_is_pieces(sources) {
        let (data, pool) = sigil::gather_fountain_pool(sources)?;
        for (p, why) in &pool.report.bad {
            eprintln!("skipped {}: {why}", p.display());
        }
        for p in &pool.report.stray {
            eprintln!("skipped {}: belongs to another file", p.display());
        }
        for s in &pool.sources {
            if let Some(why) = &s.error_if_skipped {
                eprintln!("skipped source {}: {why}", s.path.display());
            }
        }
        Ok((data, pool.report.packets, pool.report.needed as usize))
    } else {
        let data = sigil::gather_piece_dirs(sources)?;
        Ok((data, 0, 0))
    }
}

fn say_pool_summary(sources: &[&Path], fountain: bool) {
    if fountain {
        if let Ok((_, pool)) = sigil::gather_fountain_pool(sources) {
            let used = pool.sources.iter().filter(|s| s.used).count();
            let skipped = pool.sources.len().saturating_sub(used);
            say!(
                "sources: {} tried, {used} used, {skipped} skipped",
                pool.sources.len()
            );
            for s in &pool.sources {
                if s.used {
                    say!(
                        "  used {} ({} packets)",
                        s.path.display(),
                        s.packets_accepted
                    );
                } else {
                    let why = s
                        .error_if_skipped
                        .as_deref()
                        .unwrap_or("no accepted packets");
                    say!("  skipped {}: {why}", s.path.display());
                }
            }
            return;
        }
    }
    let outcomes = sigil::piece_pool_outcomes(sources);
    let used = outcomes.iter().filter(|s| s.used).count();
    let skipped = outcomes.len().saturating_sub(used);
    say!(
        "sources: {} tried, {used} used, {skipped} skipped",
        outcomes.len()
    );
    for s in &outcomes {
        if s.used {
            say!("  used {}", s.path.display());
        } else {
            let why = s
                .error_if_skipped
                .as_deref()
                .unwrap_or("no accepted pieces");
            say!("  skipped {}: {why}", s.path.display());
        }
    }
}

fn note_pool_json(sources: &[&Path], fountain: bool) {
    if !json_on() {
        return;
    }
    let outcomes = if fountain {
        if let Ok((_, pool)) = sigil::gather_fountain_pool(sources) {
            pool.sources
        } else {
            sigil::fountain_progress_pool(sources).1
        }
    } else {
        sigil::piece_pool_outcomes(sources)
    };
    let used = outcomes.iter().filter(|s| s.used).count();
    json_extra(&format!(
        ",\"sources_tried\":{},\"sources_used\":{used},\"sources_skipped\":{}",
        outcomes.len(),
        outcomes.len().saturating_sub(used)
    ));
}

/// An error that carries its own exit code and "What you can try" lines (printed after
/// the message, or as the optional JSON `hints` array).
#[derive(Debug)]
struct HintedError {
    msg: String,
    hints: Vec<String>,
    exit_code: i32,
}

impl std::fmt::Display for HintedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for HintedError {}

/// Default `scry` / `verify` line when a Tome's folder header is lost but the
/// body can still restore the folder (`unseal`). Locked bodies add a short Ward
/// note; the passphrase is never printed.
fn lost_head_scry_lead(locked: bool, list_proven: bool) -> String {
    if !list_proven {
        // Without the key, scry can see a private label but cannot check the
        // folder list. Do not claim `ok` or that the folder can be restored.
        return "the label is private; the folder list was not checked (the passphrase or identity is needed)"
            .into();
    }
    let lead = "the folder header is lost; the folder can still be restored with sigil unseal";
    if locked {
        format!("{lead} (the passphrase or identity is needed)")
    } else {
        lead.into()
    }
}

fn file_looks_locked(input: &Path) -> bool {
    match sigil::identify::about(input).ok().and_then(|a| a.label) {
        Some(l) => {
            l.encrypted
                || l.private_label
                || !matches!(
                    l.lock,
                    sigil::identify::Lock::None | sigil::identify::Lock::Unknown
                )
        }
        None => false,
    }
}

/// `scry` / `verify` for a Tome whose head is lost or displaced. Exit 5 when
/// `unseal` can still restore the folder; exit 2 when it cannot.
fn scry_lost_tome_head(
    input: &Path,
    recoverable: bool,
    locked: bool,
    why: &str,
    list_proven: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let tone = if recoverable {
        sigil::identify::Tone::Warn
    } else {
        sigil::identify::Tone::Bad
    };
    let lead: String = if recoverable {
        lost_head_scry_lead(locked, list_proven)
    } else {
        "NOT recoverable from this copy alone".into()
    };
    // The first bytes are gone or displaced, so a generic peek would call this a
    // single file. Keep the Tome title and drop body-pack names so the default
    // view stays "SIGIL · Tome" with one plain amber fact.
    if let Ok(mut about) = sigil::identify::about(input) {
        about.what = sigil::identify::What::Tome;
        about.large = None;
        about.members = None;
        about.label = None;
        about.tome_version = None;
        about.tome_files.clear();
        show_about(about, input, Some((tone, lead.clone())));
    }
    if recoverable {
        return Err(hinted_err(
            lead,
            vec![format!("sigil unseal -o <folder> {}", input.display())],
            5,
        ));
    }
    Err(hinted_err(
        not_recoverable(why),
        sigil::recovery::hints(
            sigil::recovery::ArchiveKind::Tome,
            &sigil::recovery::Situation::NotRecoverable { intact: Vec::new() },
            input,
        ),
        2,
    ))
}

fn hinted_err(
    msg: impl Into<String>,
    hints: Vec<String>,
    exit_code: i32,
) -> Box<dyn std::error::Error> {
    Box::new(HintedError {
        msg: msg.into(),
        hints,
        exit_code,
    })
}

/// Error text for a file `scry` / `verify` found beyond repair (exit 2: "too damaged").
fn not_recoverable(why: &str) -> String {
    sigil::recovery::not_recoverable(why)
}

/// Print a Scry report and its JSON status; then, when the archive will not open as-is,
/// fail with its verdict: exit 5 (`sigil mend` repair confirmed), 6 (not confirmed) or 2
/// (beyond repair), with "What you can try". `star` is a constellation's damaged star
/// file; `mend_target` the file `needs repair` lines name (`None` for a constellation).
/// The plain status line of the "What it is" summary, from the checks `scry` ran.
fn about_status(
    condition: &sigil::recovery::Condition,
    st: Option<&sigil::status::ScryStatus>,
    target: &Path,
) -> (sigil::identify::Tone, String) {
    use sigil::identify::Tone;
    let mend = sigil::mend_out::mend_command(target);
    // The default view read only the label and found the file shorter than it was
    // written: say so, and point at the check that tells whether it can be restored.
    if let sigil::recovery::Condition::Unconfirmed {
        why,
        skip: sigil::recovery::ProbeSkip::LabelOnly,
    } = condition
    {
        // "More: sigil scry --details" is already on the default view; do not
        // repeat the command here.
        return (Tone::Warn, why.clone());
    }
    if condition.exit_code() == 0 {
        if HEADER_ONLY.get() {
            return (Tone::Neutral, "label checks out".into());
        }
        if let Some((ok, deep)) = DEEP_READ_STATUS.with(|c| c.borrow().clone()) {
            let repair = st.is_some_and(|s| s.verdict == sigil::status::Verdict::NeedsRepair);
            return match (ok, repair) {
                (true, true) => (
                    Tone::Warn,
                    format!("opens as it is, but needs repair (run: {mend}); {deep}"),
                ),
                (true, false) => (Tone::Good, format!("healthy; {deep}")),
                // A key problem is not damage: neutral, not red.
                (false, _) if deep.starts_with("structure checks out") => (Tone::Neutral, deep),
                (false, _) => (Tone::Bad, deep),
            };
        }
    }
    match condition.exit_code() {
        0 if st.is_some_and(|s| s.verdict == sigil::status::Verdict::NeedsRepair) => (
            Tone::Warn,
            format!("opens as it is, but needs repair (run: {mend})"),
        ),
        0 => (Tone::Good, "healthy".into()),
        2 => (Tone::Bad, "NOT recoverable from this copy alone".into()),
        6 => (
            Tone::Warn,
            format!("damaged; repair not checked in time (run: {mend})"),
        ),
        _ => (
            Tone::Warn,
            format!("damaged; it can be repaired (run: {mend})"),
        ),
    }
}

/// Print the "What it is" summary on stderr (stdout keeps the detailed report scripts read)
/// and add it to `--json` as `about`. Keyless and bounded (see [`sigil::identify`]).
fn show_about(
    about: sigil::identify::About,
    input: &Path,
    status: Option<(sigil::identify::Tone, String)>,
) {
    let j = print_about(about, input, status, None);
    json_extra(&j);
}

/// [`show_about`] without the JSON step: returns the `,"about":{...}` field to add later
/// (after `report`, so existing `--json` field order is kept).
/// `report` is the technical check; on a terminal `--details` view it is shown in a
/// short readable form and not dumped again on stdout.
fn print_about(
    mut about: sigil::identify::About,
    input: &Path,
    status: Option<(sigil::identify::Tone, String)>,
    report: Option<&str>,
) -> String {
    if let Some((tone, text)) = status {
        about.tone = tone;
        about.status = Some(text);
    }
    // The long `--details` walk may still have a progress line on stderr; clear it
    // before the view is written, or the lead would share that line.
    sigil::tty_progress::finish();
    let j = format!(",\"about\":{}", sigil::identify::to_json(&about));
    if !summary_on() {
        return j;
    }
    use std::io::{IsTerminal, Write};
    let mut err = std::io::stderr().lock();
    let tty = std::io::stderr().is_terminal();
    let card_env = std::env::var("SIGIL_SUMMARY").ok();
    let forced = card_env.as_deref().map(str::trim);
    if SCRY_MINIMAL.load(std::sync::atomic::Ordering::Relaxed)
        && forced != Some("card")
        && (tty || forced == Some("minimal"))
    {
        // `sigil scry` at a terminal: the minimal view. The report scripts read stays on
        // stdout unless stdout is a terminal too (then it is behind --details).
        let style = sigil::card::CardStyle::from_env(tty, term_cols());
        let shown = input.to_str();
        let _ = writeln!(err, "{}", sigil::card::minimal(&about, &style, shown));
        if std::io::stdout().is_terminal() || forced == Some("minimal") {
            let level = match about.what {
                sigil::identify::What::Piece
                | sigil::identify::What::Mana
                | sigil::identify::What::CodexVault
                | sigil::identify::What::CodexLog => 2,
                _ => 1,
            };
            MINIMAL_SHOWN.store(level, std::sync::atomic::Ordering::Relaxed);
        }
        return j;
    }
    if tty || forced == Some("card") {
        // A person at a terminal: the Spine details view (same typography as default
        // `scry`, plus the #54 lead). Colour and layout follow DESIGN.md: facts once,
        // healthy uncoloured, emerald only on the title and hairline.
        let style = sigil::card::CardStyle::from_env(tty, term_cols());
        let include_report = std::io::stdout().is_terminal();
        let _ = writeln!(
            err,
            "{}",
            sigil::card::details(
                &about,
                &style,
                input.to_str(),
                if include_report { report } else { None },
            )
        );
        if include_report {
            DETAILS_TECHNICAL_SHOWN.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        return j;
    }
    // Forced on without a terminal (SIGIL_SUMMARY=1 into a log): the plain aligned rows.
    for line in sigil::identify::render(&about).lines() {
        // A closed stderr (e.g. piped into `head`) must not stop the check itself.
        let _ = writeln!(err, "{}", sigil::shown::line(line));
    }
    let _ = writeln!(err);
    j
}

/// Width of the terminal on stderr: its window size, else `COLUMNS`.
fn term_cols() -> Option<usize> {
    #[cfg(unix)]
    {
        let mut ws = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: TIOCGWINSZ only fills the winsize struct we pass; fd 2 is not changed.
        let r = unsafe { libc::ioctl(2, libc::TIOCGWINSZ, &mut ws) };
        if r == 0 && ws.ws_col > 0 {
            return Some(usize::from(ws.ws_col));
        }
    }
    std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.trim().parse().ok())
        .filter(|&c: &usize| c > 0)
}

/// Whether to print the "What it is" summary: when stderr is a terminal (a person is
/// reading), or when `SIGIL_SUMMARY=1`; never with `SIGIL_SUMMARY=0`. Scripts that read
/// stdout or the first stderr line therefore see exactly what they saw before; `--json`
/// always carries the same facts as `about`.
fn summary_on() -> bool {
    use std::io::IsTerminal;
    match std::env::var("SIGIL_SUMMARY")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some("1") | Some("card") | Some("minimal") => true,
        Some("0") => false,
        _ => std::io::stderr().is_terminal(),
    }
}

/// `scry` / `verify` of something that is not one archive but can still be named: a scatter
/// piece, a Channel mana packet, or a vault / log Codex folder. A Codex folder is the
/// check (facts only, exit 0). A valid Channel mana packet or scatter piece is the same:
/// facts only, exit 0 (`ok` true in `--json`; `complete` is false because one packet or
/// piece is not a whole Sigil). A damaged packet or piece is named as damaged and exits 1,
/// without a follow-on open-as-a-Sigil error (which used to call a healthy piece
/// "NOT recoverable" / "too damaged").
fn about_non_archive(input: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    use sigil::identify::{Tone, What};
    let resolved = sigil::container::sky_for_read(input);
    let probe = resolved.as_path();
    let kind = if probe.is_dir() {
        match sigil::identify::codex_kind(probe).as_deref() {
            Some("vault") | Some("log") => true,
            _ => return Ok(false),
        }
    } else {
        let mut m = [0u8; 4];
        let ok = fs::File::open(probe)
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut m))
            .is_ok();
        ok && (&m == b"SGPC" || &m == b"SGFT")
    };
    if !kind {
        return Ok(false);
    }
    let Ok(mut about) = sigil::identify::about(input) else {
        return Ok(false);
    };
    match about.what {
        What::CodexVault | What::CodexLog => {
            // Facts only: name, versions or entries, lock if any. A "run: …"
            // status would be a command, not a fact, and the follow-on open
            // used to print "is a folder" after the card.
            show_about(about, input, None);
            return Ok(true);
        }
        What::Piece => {
            // Facts only, like a valid mana packet. Do not pair a "✔ ok" / "PIECE OK"
            // tone with a later failed open of this piece as a whole Sigil
            // ("NOT recoverable" / "too damaged").
            match about.piece.as_ref().and_then(|p| p.intact) {
                Some(true) => {
                    show_about(about, input, None);
                    return Ok(true);
                }
                Some(false) => {
                    let msg = "this piece is damaged; use other pieces";
                    show_about(about, input, Some((Tone::Bad, msg.into())));
                    return Err(hinted_err(msg, Vec::new(), 1));
                }
                None => {
                    let msg = "this piece could not be checked";
                    show_about(about, input, Some((Tone::Neutral, msg.into())));
                    return Err(hinted_err(msg, Vec::new(), 1));
                }
            }
        }
        What::Mana => {
            // Packets beside this one: counted by name only (a bounded listing; none opened).
            about.mana_beside = probe.parent().and_then(|d| {
                let d = if d.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    d
                };
                let n = fs::read_dir(d)
                    .ok()?
                    .take(100_000)
                    .filter_map(|e| e.ok())
                    .filter(|e| e.path().extension().is_some_and(|x| x == "mana"))
                    .count();
                Some(n as u64)
            });
            if about.mana.is_some() {
                // Facts only, like a Codex folder. Do not pair a "✔ ok" / "PACKET OK"
                // tone with a later failed open of this packet as a whole Sigil.
                show_about(about, input, None);
                return Ok(true);
            }
            let msg = "this packet is damaged or unreadable; use other packets";
            show_about(about, input, Some((Tone::Bad, msg.into())));
            return Err(hinted_err(msg, Vec::new(), 1));
        }
        _ => {}
    }
    Ok(false)
}

fn scry_verdict(
    input: &Path,
    text: String,
    condition: &sigil::recovery::Condition,
    st: Option<&sigil::status::ScryStatus>,
    tome: Option<&sigil::recovery::TomeInspection>,
    star: Option<&Path>,
    mend_target: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let text = if condition.opens_as_is() {
        agree_report(text, st, mend_target)
    } else {
        text
    };
    let about_json = if let Some(mut about) = sigil::identify::about(input)
        .ok()
        // A piece or packet already returned from `about_non_archive` (this
        // follow-on open is for whole archives only).
        .filter(|a| {
            !matches!(
                a.what,
                sigil::identify::What::Piece | sigil::identify::What::Mana
            )
        }) {
        if let Some(c) = st.and_then(|s| s.stars.as_ref()) {
            about.members = Some(c.members);
        }
        if about.members.is_none() {
            about.members = st.and_then(|s| s.members);
        }
        about.live = st.and_then(|s| s.mark.as_ref()).map(|m| m.live);
        if matches!(
            about.what,
            sigil::identify::What::Constellation | sigil::identify::What::Atlas
        ) {
            about.sky = sigil::identify::SkyFacts::from_report(&text, 1000);
            if let Some(sky) = about.sky.as_mut() {
                sigil::fill_star_peeks(input, sky);
            }
        }
        if about.what == sigil::identify::What::Tome {
            // The files the report already lists (`file` / `nest  <path>  <n> bytes`).
            about.tome_files = text
                .lines()
                .filter_map(|l| {
                    l.strip_prefix("file  ")
                        .or_else(|| l.strip_prefix("nest  "))
                })
                .filter_map(|r| {
                    let (path, n) = r.rsplit_once("  ")?;
                    let n = n.strip_suffix(" bytes")?.parse().ok()?;
                    Some((path.to_string(), n))
                })
                .take(1000)
                .collect();
            if let Some(p) = sigil::list_tome_contents(input) {
                if !p.hidden {
                    if !p.files.is_empty() {
                        about.tome_files = p.files;
                    }
                    about.tome_empty = p.empty;
                    if about.members.is_none() {
                        about.members = Some(p.members);
                    }
                }
            }
        }
        let target = star.or(mend_target).unwrap_or(input);
        if let Some(why) = st
            .and_then(|s| s.repair.as_deref())
            .filter(|r| r.ends_with(" is short)") || r.ends_with(" is longer than it was written)"))
        {
            about.note = Some(why.to_string());
        }
        Some(print_about(
            about,
            input,
            Some(about_status(condition, st, target)),
            Some(&text),
        ))
    } else {
        None
    };
    if !DETAILS_TECHNICAL_SHOWN.load(std::sync::atomic::Ordering::Relaxed) {
        say!("{text}");
    }
    json_extra(&format!(",\"report\":{}", jq(&text)));
    if let Some(j) = about_json {
        json_extra(&j);
    }
    if let (true, Some(st)) = (json_on(), st) {
        let mut j = status_json(st);
        // Additive field, only for a single file with an identity-key recipient list (or
        // when that check could not run): the list is protected by a CRC32 only, so it is
        // never reported as authenticated. Files without such a list omit the field.
        if st.kind == "mark" && sigil::recipient_list_caveat(input) && j.ends_with('}') {
            j.pop();
            j.push_str(",\"recipients_authenticated\":false}");
        }
        json_extra(&j);
    }
    let Some(situation) = sigil::recovery::situation_of(condition, tome, star) else {
        return Ok(());
    };
    let mend = sigil::mend_out::mend_command(star.unwrap_or(input));
    let message = condition.headline(&mend).unwrap_or_default();
    let kind = sigil::recovery::ArchiveKind::of(input);
    Err(hinted_err(
        message,
        sigil::recovery::hints(kind, &situation, input),
        condition.exit_code(),
    ))
}

/// A command that opened `input` failed. Damage or a key problem gets a plain message,
/// "What you can try" and its exit code from [`sigil::recovery::diagnose_open_failure`];
/// any other error (a missing file, an output that exists, Ctrl-C, a bad option) is
/// returned unchanged, with its own exit code.
fn open_failure(input: &Path, e: Box<dyn std::error::Error>) -> Box<dyn std::error::Error> {
    if e.downcast_ref::<HintedError>().is_some() {
        return e;
    }
    let msg = e.to_string();
    let not_damage = msg.contains(sigil::repair_ctl::STOPPED)
        || msg.contains("repair skipped:")
        || msg.contains("(os error")
        || msg.contains("already exists")
        || sigil::out_guard::is_refusal(&msg);
    if not_damage {
        return e;
    }
    let Ok(mut budget) = sigil::recovery::ProbeBudget::from_env() else {
        return e;
    };
    match sigil::recovery::diagnose_open_failure(input, &msg, &mut budget) {
        Some(g) => hinted_err(g.message, g.hints, g.exit_code),
        None => e,
    }
}

/// A repair or rebuild failed: attach "What you can try" when it failed for damage or a
/// shortage of pieces (exit 2); any other error keeps its own message and exit code.
fn damage_failure(msg: String, hints: Vec<String>) -> Box<dyn std::error::Error> {
    let code = classify_exit(&msg);
    if code == 2 {
        hinted_err(msg, hints, code)
    } else {
        msg.into()
    }
}

/// "What you can try" after `sigil mend` on `input` found no verified repair.
/// `quick_only`: only the quick repair ran (`--hard-only`); `intact`: the members of a
/// plain Tome that open as-is.
fn mend_hints(input: &Path, quick_only: bool, intact: Vec<String>) -> Vec<String> {
    let kind = sigil::recovery::ArchiveKind::of(input);
    let cut = matches!(kind, sigil::recovery::ArchiveKind::Tome)
        && sigil::recovery::inspect_plain_tome(
            input,
            &mut sigil::recovery::ProbeBudget::disabled(),
        )
        .is_ok_and(|t| t.truncated.is_some());
    let cut = cut
        || (matches!(kind, sigil::recovery::ArchiveKind::WardedTome)
            && sigil::sealed_dir_body_loc(input).is_err());
    let situation = if cut {
        sigil::recovery::Situation::Truncated
    } else {
        sigil::recovery::Situation::MendFailed { quick_only, intact }
    };
    sigil::recovery::hints(kind, &situation, input)
}

/// A Warded constellation card would not open: key errors get the key hints.
fn card_failure(input: &Path, err: &str) -> Box<dyn std::error::Error> {
    let msg = format!(
        "{err}\n(locked card: give --pass-file / --identity, or use `sigil constellation scry <sky> --pass/--identity`)"
    );
    match sigil::recovery::key_problem(err) {
        Some(s) => hinted_err(
            msg,
            sigil::recovery::hints(sigil::recovery::ArchiveKind::of(input), &s, input),
            1,
        ),
        None => msg.into(),
    }
}

/// Exit code for an error without its own (see `sigil --help` for the table).
fn classify_exit(msg: &str) -> i32 {
    if msg.contains("no boot Sigil") {
        3
    } else if msg.contains("repair skipped:") {
        4
    } else if msg.contains(sigil::repair_ctl::STOPPED) {
        130
    } else if msg.contains("too damaged")
        || msg.contains(sigil::FOLDER_LIST_DAMAGED)
        || msg.contains("truncated Tome")
        || msg.contains("will not guess")
        || msg.contains("work pack incomplete")
        || msg.contains("Attest refused")
        || msg.contains("missing a star")
        || msg.contains("vow copies disagree")
        || msg.contains("vow record is damaged")
        || msg.contains("refusing to write a result")
        || msg.contains("did not verify clean")
        || sigil::recovery::is_pieces_short(msg)
        || sigil::recovery::is_mana_mixed(msg)
    {
        2
    } else {
        1
    }
}

fn drop_unless_merkle(ok: bool, tmp: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if ok {
        return Ok(());
    }
    let _ = fs::remove_file(tmp);
    Err(hinted_err(
        "repair failed the Merkle check, so nothing was kept",
        Vec::new(),
        2,
    ))
}

fn parse_pad_mode(s: &str) -> Result<Pad, String> {
    Pad::parse(s).map_err(|e| e.to_string())
}

fn resolve_mds(cli: &str) -> Result<Box<dyn sigil::MdsBackend>, String> {
    let from_cli = cli.trim().to_ascii_lowercase();
    let name = if from_cli != "vandermonde" && !from_cli.is_empty() {
        from_cli
    } else {
        std::env::var("SIGIL_MDS")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "vandermonde".into())
    };
    // Bake-off measured a clear win; --mds cauchy is opt-in. Vandermonde stays default.
    // Feature `mds-cauchy` documents the opt-in; Cauchy code is always compiled for benches.
    let _ = cfg!(feature = "mds-cauchy");
    backend_by_name(&name).map_err(|e| e.to_string())
}

/// `sigil mend --bad-map MAPFILE`: check the input kind, read and check the map, then run the
/// normal mend with the map active (the mend code falls back to plain mend on its own).
fn run_with_bad_map(mut cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let Cmd::Mend { input, bad_map, .. } = &mut cli.cmd else {
        return run(cli);
    };
    let Some(map_path) = bad_map.take() else {
        return run(cli);
    };
    let input = input.clone();
    if sigil::is_atlas_file(&input)
        || sigil::is_sealed_dir_pack(&input)
        || sigil::is_plain_dir_pack(&input)
        || sigil::tome_version(&input).is_some()
    {
        return Err(
            "--bad-map works on one single Sigil file or large-file Sigil (not a Tome or atlas bag) yet. Nothing was written."
                .into(),
        );
    }
    let file_len = fs::metadata(&input)?.len();
    let meta = fs::metadata(&map_path).map_err(|e| {
        format!(
            "could not read the bad-sector map {}: {e}",
            map_path.display()
        )
    })?;
    if meta.len() > sigil::badmap::MAX_MAP_BYTES {
        return Err("bad-sector map: the map is over 64 MiB; nothing was written".into());
    }
    let text = fs::read_to_string(&map_path).map_err(|e| {
        format!(
            "could not read the bad-sector map {}: {e}",
            map_path.display()
        )
    })?;
    let map = sigil::badmap::BadMap::parse(&text, file_len)?;
    say!(
        "bad-sector map: {} not read in {}",
        sigil::pretty::human_bytes(map.bad_bytes()),
        input.display()
    );
    sigil::badmap::with(map, || run(cli))
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    if matches!(
        &cli.cmd,
        Cmd::Mend {
            bad_map: Some(_),
            ..
        }
    ) {
        return run_with_bad_map(cli);
    }
    match cli.cmd {
        Cmd::Seal {
            input,
            output,
            stdin_name,
            force,
            json: _,
            mode,
            pass,
            pass_file,
            talisman,
            to,
            ward,
            ward_file,
            ward_names_visible,
            for_,
            fail_on_skip,
            old_tome_layout,
            dotfiles,
            no_file_details,
            exclude,
            no_ignore_file,
            covenant,
            bind,
            chunk,
            cross_chunk_repair,
            combined_repair,
            standard_repair,
            even_chunks,
            piece_mb,
            shards,
            overture_mb,
            cdc,
            mds,
            pad,
            pieces,
            rsync,
            rclone,
            wormhole,
        } => {
            let output = match output {
                Some(o) => o,
                None => default_seal_output(&input)?,
            };
            // wards first: a refused literal ward password must stop before stdin is staged
            let wards = parse_wards(&ward, &ward_file, true)?;
            // Refuse an existing output (or the input itself) before reading stdin or asking
            // for a passphrase; the Sigil is written to a private work path, then placed.
            let mut outs = sigil::out_guard::Outputs::new(&[&input], force);
            let work_out = match pieces {
                Some(_) => output.clone(),
                None => outs.add_outside(&output, input.is_dir().then_some(input.as_path()))?,
            };
            let stage = StdinStage::from_input(&input, &output, stdin_name.as_deref())?;
            let input = stage.as_ref().map(|s| s.file.clone()).unwrap_or(input);
            let pass = pass.or(pass_file);
            let geas = binds(&bind)?;
            let cov = covenant.as_deref().unwrap_or("");
            let pass = resolve_pass(pass, talisman)?;
            let recipients = load_recipients(&to)?;
            let readers_for = parse_readers_for(&for_)?;
            if !readers_for.is_empty() && !input.is_dir() {
                return Err("--for applies to a folder Inscribe only".into());
            }
            if !readers_for.is_empty() && old_tome_layout {
                return Err("--for cannot be used with --old-tome-layout".into());
            }
            if fail_on_skip && !input.is_dir() {
                return Err("--fail-on-skip applies to a folder Inscribe only".into());
            }
            if old_tome_layout && !input.is_dir() {
                return Err("--old-tome-layout applies to a folder Inscribe only".into());
            }
            if even_chunks && (input.is_dir() || cdc.is_some() || pieces.is_some()) {
                return Err(
                    "--even-chunks applies to one .sg1 of a single file (no folder, --cdc or --pieces)"
                        .into(),
                );
            }
            let chunk = if even_chunks {
                sigil::even_chunk(fs::metadata(&input)?.len(), chunk)
            } else {
                chunk
            };
            if (dotfiles || no_file_details) && !input.is_dir() {
                return Err(
                    "--dotfiles and --no-file-details apply to a folder Inscribe only".into(),
                );
            }
            if (!exclude.is_empty() || no_ignore_file) && !input.is_dir() {
                return Err(
                    "--exclude and --no-ignore-file apply to a folder Inscribe only".into(),
                );
            }
            if ward_names_visible && (wards.is_empty() || pass.is_some() || !recipients.is_empty())
            {
                return Err(
                    "--ward-names-visible only applies to a folder sealed with --ward and no --pass / --to"
                        .into(),
                );
            }
            if pad != Pad::Off {
                if pass.is_none() && recipients.is_empty() {
                    return Err(
                        "--pad needs encryption (--pass / --pass-file / --talisman / --to)".into(),
                    );
                }
                if input.is_dir() {
                    return Err("--pad is for a single encrypted file for now (not a Tome)".into());
                }
            }
            let seal_opts = SealOpts {
                pad,
                ..Default::default()
            };
            let piece_bytes = piece_mb.saturating_mul(1024 * 1024).max(64 * 1024);
            let mds_be = resolve_mds(&mds)?;
            // The same choice for a folder body (Tome v2 to v5). The older Tome layout is
            // for older readers and keeps the standard layout.
            let folder_repair = if combined_repair {
                sigil::FolderRepair::Combined
            } else if standard_repair
                || matches!(mode, ModeArg::Glyph)
                || cdc.is_some()
                || pieces.is_some()
                || pad != Pad::Off
                || shards.is_some()
                || piece_mb != DEFAULT_PIECE_MB
                || mds_be.name() != "vandermonde"
            {
                sigil::FolderRepair::Standard
            } else {
                sigil::FolderRepair::Auto
            };
            if input.is_dir() && combined_repair {
                if cdc.is_some()
                    || pieces.is_some()
                    || pad != Pad::Off
                    || shards.is_some()
                    || mds_be.name() != "vandermonde"
                {
                    return Err("--combined-repair does not combine with --cdc, --pieces, --pad, --shards or Cauchy --mds".into());
                }
                if old_tome_layout || sigil::folder_old_layout_requested()? {
                    return Err("--combined-repair does not apply to the older Tome layout".into());
                }
                if matches!(mode, ModeArg::Glyph) {
                    return Err("--combined-repair needs --mode reflection or seal (Glyph has no repair data to spread)".into());
                }
            }
            // Combined repair is the default for one .sg1 of a single file of at least
            // `COMBINED_DEFAULT_MIN_BYTES`, unless a layout or an option it does not combine
            // with was asked for.
            let combined_auto = !standard_repair
                && !cross_chunk_repair
                && !matches!(mode, ModeArg::Glyph)
                && !input.is_dir()
                && cdc.is_none()
                && pieces.is_none()
                && !even_chunks
                && pad == Pad::Off
                && shards.is_none()
                && piece_mb == DEFAULT_PIECE_MB
                && mds_be.name() == "vandermonde"
                && fs::metadata(&input)
                    .is_ok_and(|m| m.is_file() && sigil::combined_by_default(m.len()));
            if (combined_repair && !input.is_dir()) || combined_auto {
                if input.is_dir()
                    || cdc.is_some()
                    || pieces.is_some()
                    || even_chunks
                    || pad != Pad::Off
                    || shards.is_some()
                    || mds_be.name() != "vandermonde"
                {
                    return Err("--combined-repair applies to one .sg1 of a single file (no folder, --cdc, --pieces, --even-chunks, --pad, --shards or Cauchy --mds)".into());
                }
                let (orig, stars, _) = sigil::inscribe_path_combined_to(
                    &input,
                    &work_out,
                    mode.into(),
                    pass.as_deref(),
                    cov,
                    &geas,
                    chunk,
                    overture_mb,
                    &recipients,
                )?;
                outs.place()?;
                say!(
                    "work pack {stars} {} with combined repair, {orig} bytes → {}{}",
                    if stars == 1 { "star" } else { "stars" },
                    output.display(),
                    if recipients.is_empty() {
                        ""
                    } else {
                        " (encrypt-to)"
                    },
                );
                dispatch(&output, &rsync, &rclone, wormhole, false)?;
                return Ok(());
            }
            if cross_chunk_repair {
                if input.is_dir()
                    || cdc.is_some()
                    || pieces.is_some()
                    || even_chunks
                    || pad != Pad::Off
                    || shards.is_some()
                    || mds_be.name() != "vandermonde"
                {
                    return Err("--cross-chunk-repair applies to one .sg1 of a single file (no folder, --cdc, --pieces, --even-chunks, --pad, --shards or Cauchy --mds)".into());
                }
                let (orig, stars, _) = sigil::inscribe_path_group_to(
                    &input,
                    &work_out,
                    mode.into(),
                    pass.as_deref(),
                    cov,
                    &geas,
                    chunk,
                    overture_mb,
                    &recipients,
                )?;
                outs.place()?;
                say!(
                    "work pack {stars} stars with cross-chunk repair, {orig} bytes → {}{}",
                    output.display(),
                    if recipients.is_empty() {
                        ""
                    } else {
                        " (encrypt-to)"
                    },
                );
                dispatch(&output, &rsync, &rclone, wormhole, false)?;
                return Ok(());
            }
            if mds_be.name() != "vandermonde" {
                if even_chunks {
                    return Err("--even-chunks does not apply with Cauchy --mds (one piece)".into());
                }
                if input.is_dir() || pieces.is_some() || cdc.is_some() {
                    return Err(
                        "Cauchy --mds is single-star .sg1 only (no folder / --pieces / --cdc yet)"
                            .into(),
                    );
                }
                let name = input.file_name().and_then(|s| s.to_str()).unwrap_or("file");
                let orig = sigil::seal_file_classic(
                    &input,
                    &work_out,
                    mode.into(),
                    pass.as_deref(),
                    name,
                    cov,
                    &geas,
                    shards,
                    piece_bytes,
                    &*mds_be,
                    &recipients,
                    &seal_opts,
                )?;
                outs.place()?;
                say!(
                    "inscribed {} bytes → {} (mds {}{})",
                    orig,
                    output.display(),
                    mds_be.name(),
                    if recipients.is_empty() {
                        ""
                    } else {
                        ", encrypt-to"
                    },
                );
                dispatch(&output, &rsync, &rclone, wormhole, false)?;
                return Ok(());
            }
            if input.is_dir() {
                if pieces.is_some() {
                    return Err("folder Inscribe writes one pack. Omit --pieces.".into());
                }
                let old_layout = old_tome_layout || sigil::folder_old_layout_requested()?;
                let tree_opts =
                    sigil::TreeOpts::for_cli(dotfiles, !no_file_details, exclude, no_ignore_file);
                let details_written = tree_opts.details && !old_layout;
                let skips = sigil::tree_skips_opts(&input, tree_opts.clone(), details_written)?;
                report_skips(&input, &skips, fail_on_skip, details_written, dotfiles);
                report_excluded(&skips);
                if fail_on_skip && skips.total > 0 {
                    return Err(format!(
                        "--fail-on-skip: {} in {} would be left out of the Tome (listed above). Nothing was written",
                        sigil::pretty::count(skips.total, "path", "paths"),
                        input.display()
                    )
                    .into());
                }
                json_extra(&format!(",\"not_packed\":{}", skips.total));
                if skips.excluded_total > 0 {
                    json_extra(&format!(",\"excluded\":{}", skips.excluded_total));
                }
                if ward_names_visible {
                    eprintln!(
                        "WARNING: --ward-names-visible: every file name and size in {} is readable without a key; only the warded files' contents are locked",
                        output.display()
                    );
                }
                let (n, orig) = sigil::with_folder_repair(folder_repair, || {
                    if !readers_for.is_empty() {
                        sigil::inscribe_dir_for(
                            &input,
                            &work_out,
                            mode.into(),
                            pass.as_deref(),
                            cov,
                            &geas,
                            chunk,
                            &wards,
                            &recipients,
                            &readers_for,
                            tree_opts,
                        )
                    } else if old_layout {
                        sigil::inscribe_dir_old_layout(
                            &input,
                            &work_out,
                            mode.into(),
                            pass.as_deref(),
                            cov,
                            &geas,
                            chunk,
                            &wards,
                            &recipients,
                            ward_names_visible,
                            tree_opts,
                        )
                    } else {
                        sigil::inscribe_dir_protected(
                            &input,
                            &work_out,
                            mode.into(),
                            pass.as_deref(),
                            cov,
                            &geas,
                            chunk,
                            &wards,
                            &recipients,
                            ward_names_visible,
                            tree_opts,
                        )
                    }
                })?;
                outs.place()?;
                say!(
                    "folder {n} files, {orig} bytes → {}{}{}",
                    output.display(),
                    if recipients.is_empty() {
                        ""
                    } else {
                        " (encrypt-to)"
                    },
                    if skips.total > 0 {
                        format!(" ({} not packed: listed on stderr)", skips.total)
                    } else {
                        String::new()
                    },
                );
                dispatch(&output, &rsync, &rclone, wormhole, false)?;
            } else if let Some(dir) = pieces {
                let meta = fs::metadata(&input)?;
                if meta.len() <= chunk as u64 {
                    let data = fs::read(&input)?;
                    let name = input.file_name().and_then(|s| s.to_str()).unwrap_or("file");
                    let sg1 = seal_kn_mds_to_opts(
                        &data,
                        mode.into(),
                        pass.as_deref(),
                        name,
                        false,
                        cov,
                        &geas,
                        shards,
                        piece_bytes,
                        &*mds_be,
                        &recipients,
                        &seal_opts,
                    )?;
                    let n = sigil::scatter_pieces_force(&sg1, &dir, force)?;
                    say!("scattered {n} pieces into {}", dir.display());
                } else {
                    if pad != Pad::Off {
                        return Err(
                            "--pad is for a single encrypted file for now (not a multi-star --pieces layout)"
                                .into(),
                        );
                    }
                    // Star files, the manifest and the Overture list of an earlier layout
                    // in this folder are never replaced without --force.
                    sigil::out_guard::refuse_taken_names(
                        &dir,
                        &|n: &str| {
                            n == "manifest.txt"
                                || n == OVERTURE
                                || (n.starts_with("star-") && n.ends_with(".sg1"))
                        },
                        force,
                    )?;
                    let (orig, stars) = inscribe_stars_dir_to(
                        &input,
                        &dir,
                        mode.into(),
                        pass.as_deref(),
                        cov,
                        &geas,
                        chunk,
                        shards,
                        piece_bytes,
                        overture_mb,
                        cdc.map(Into::into),
                        &recipients,
                    )?;
                    say!(
                        "wrote {stars} stars ({orig} bytes) into {}{}",
                        dir.display(),
                        if recipients.is_empty() {
                            ""
                        } else {
                            " (encrypt-to)"
                        },
                    );
                    say!("Overture list: {}/{OVERTURE}", dir.display());
                }
            } else if (!recipients.is_empty() && cdc.is_none())
                || (pad != Pad::Off && cdc.is_none())
            {
                // Single-star encrypt-to, or passphrase seal with --pad (vandermonde /
                // explicit mds already handled above). --pad on a work-pack-sized file
                // or with --cdc is refused: pad is single-file for now.
                if pad != Pad::Off {
                    let meta = fs::metadata(&input)?;
                    if meta.len() > chunk as u64 {
                        return Err(
                            "--pad is for a single encrypted file for now (file would become a work pack; omit --pad or raise --chunk)"
                                .into(),
                        );
                    }
                }
                let name = input.file_name().and_then(|s| s.to_str()).unwrap_or("file");
                let orig = sigil::seal_file_classic(
                    &input,
                    &work_out,
                    mode.into(),
                    pass.as_deref(),
                    name,
                    cov,
                    &geas,
                    shards,
                    piece_bytes,
                    &*mds_be,
                    &recipients,
                    &seal_opts,
                )?;
                outs.place()?;
                say!(
                    "inscribed {} bytes → {} (encrypt-to {} recipient{})",
                    orig,
                    output.display(),
                    recipients.len(),
                    if recipients.len() == 1 { "" } else { "s" },
                );
                dispatch(&output, &rsync, &rclone, wormhole, false)?;
            } else {
                if pad != Pad::Off {
                    return Err(
                        "--pad is for a single encrypted file for now (not --cdc / work packs)"
                            .into(),
                    );
                }
                let (orig, stars, work) = inscribe_path_to(
                    &input,
                    &work_out,
                    mode.into(),
                    pass.as_deref(),
                    cov,
                    &geas,
                    chunk,
                    shards,
                    piece_bytes,
                    overture_mb,
                    cdc.map(Into::into),
                    &recipients,
                )?;
                outs.place()?;
                if work {
                    say!(
                        "work pack {stars} stars, {orig} bytes → {}{}",
                        output.display(),
                        if recipients.is_empty() {
                            ""
                        } else {
                            " (encrypt-to)"
                        },
                    );
                    say!(
                        "Overture: first {overture_mb} MiB is boot. sigil overture {}",
                        output.display()
                    );
                } else {
                    say!(
                        "inscribed {orig} bytes → {}{}",
                        output.display(),
                        if recipients.is_empty() {
                            ""
                        } else {
                            " (encrypt-to)"
                        },
                    );
                }
                dispatch(&output, &rsync, &rclone, wormhole, false)?;
            }
        }
        Cmd::Unseal {
            input,
            output,
            force,
            json,
            pass,
            pass_file,
            talisman,
            identity,
            ward,
            ward_file,
            bind,
            only,
            mine,
            star,
            from_mb,
            to_mb,
            mds,
            repair,
            salvage,
            max_secs,
            exact_modes,
        } => {
            let defaulted =
                output.is_none() || UNSEAL_DEFAULT_OUT.load(std::sync::atomic::Ordering::Relaxed);
            let output = match output {
                Some(o) => o,
                None if salvage => return Err(
                    "--salvage needs -o FOLDER (where the files that still check out are saved)"
                        .into(),
                ),
                None => default_unseal_output(&input)?,
            };
            // A picked name that is taken (a file, or a folder a Tome would merge into) is
            // refused as a whole unless --force; the person chooses with -o.
            if defaulted && !force && fs::symlink_metadata(&output).is_ok() {
                return Err(format!(
                    "{} {}. Pick another name with -o (or add --force to restore over it)",
                    output.display(),
                    sigil::out_guard::EXISTS
                )
                .into());
            }
            let pass = pass.or(pass_file);
            let companions = companion_bytes(&bind)?;
            let wards = parse_wards(&ward, &ward_file, false)?;
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let mds_be = resolve_mds(&mds)?;
            if salvage {
                return run_salvage(
                    &input,
                    &output,
                    &sigil::SalvageOpts {
                        pass: pass.as_deref(),
                        companions: &companions,
                        identities: &identities,
                        wards: &wards,
                        max_secs,
                    },
                    mds_be.name(),
                    json,
                );
            }
            let to_stdout = output.as_os_str() == "-";
            if to_stdout {
                if json {
                    return Err("--json and -o - both want stdout; pick one".into());
                }
                if repair
                    || mds_be.name() != "vandermonde"
                    || !only.is_empty()
                    || is_dir_pack(&input)
                    || is_constellation_input(&input)
                    || sigil::damaged_tome_head(&input).is_some_and(|w| w == sigil::TOME_HEAD_LOST)
                    || sigil::lost_head_folder_restorable(
                        &input,
                        pass.as_deref(),
                        &companions,
                        &identities,
                    )
                    || sigil::embedded_tome_offset(&input).is_some()
                {
                    return Err("-o - streams one file only (not a Tome, constellation, --only, --repair or --mds)".into());
                }
            }
            // A single-file output is written to a private work path and placed after it
            // opened in full; a Tome checks each file it would place (see Staging).
            let lost_head_folder = sigil::damaged_tome_head(&input)
                .is_some_and(|w| w == sigil::TOME_HEAD_LOST)
                || sigil::lost_head_folder_restorable(
                    &input,
                    pass.as_deref(),
                    &companions,
                    &identities,
                )
                || sigil::embedded_tome_offset(&input).is_some();
            let dir_out = to_stdout
                || is_dir_pack(&input)
                || is_constellation_input(&input)
                || lost_head_folder;
            if mine && !is_dir_pack(&input) {
                return Err("--mine is for a Tome (a sealed folder); this is not one".into());
            }
            let mine_locked = std::cell::Cell::new(0usize);
            let mut outs = sigil::out_guard::Outputs::new(&[&input], force);
            let wrote_folder = std::cell::Cell::new(dir_out);
            let target = if dir_out {
                sigil::out_guard::refuse_input(&output, &[&input])?;
                output.clone()
            } else {
                outs.add(&output)?
            };
            // Returns the line to print once the output is in place.
            let attempt = |pass: Option<&str>| -> Result<String, Box<dyn std::error::Error>> {
                if to_stdout {
                    let n = unseal_to_stdout(
                        &input,
                        pass,
                        &companions,
                        &identities,
                        star,
                        from_mb,
                        to_mb,
                    )?;
                    return Ok(format!("de-scribed {n} bytes → stdout"));
                }
                if repair {
                    if mds_be.name() != "vandermonde"
                        || star.is_some()
                        || from_mb.is_some()
                        || to_mb.is_some()
                        || !only.is_empty()
                        || is_dir_pack(&input)
                        || is_constellation_input(&input)
                        || sigil::is_work_pack(&input)
                    {
                        return Err(
                            "--repair is for a plain .sg1 only (use `sigil mend` for packs)".into(),
                        );
                    }
                    let data = fs::read(&input)?;
                    let (plain, repaired) =
                        sigil::unseal_repair_keys(&data, pass, &companions, &identities)?;
                    if repaired {
                        eprintln!("warning: --repair corrected damage in memory (Merkle + true name checked); the Sigil on disk is still damaged — to keep a healthy copy, run: {}", sigil::mend_out::mend_command(&input));
                    }
                    fs::write(&target, &plain)?;
                    return Ok(format!(
                        "de-scribed {} bytes → {}{}",
                        plain.len(),
                        output.display(),
                        if repaired {
                            " (repaired in memory)"
                        } else {
                            ""
                        }
                    ));
                }
                if mds_be.name() != "vandermonde" {
                    if star.is_some()
                        || from_mb.is_some()
                        || to_mb.is_some()
                        || is_dir_pack(&input)
                        || is_constellation_input(&input)
                    {
                        return Err("Cauchy --mds De-scribe is plain .sg1 only for now".into());
                    }
                    let data = fs::read(&input)?;
                    let plain =
                        unseal_ex_mds_keys(&data, pass, &companions, &*mds_be, &identities)?;
                    let n = plain.len();
                    fs::write(&target, &plain)?;
                    return Ok(format!(
                        "de-scribed {n} bytes → {} (mds {})",
                        output.display(),
                        mds_be.name()
                    ));
                }
                if star.is_some() || from_mb.is_some() || to_mb.is_some() {
                    let (head, _) = sigil::index_pack(&input)?;
                    let from = if let Some(s) = star {
                        s
                    } else {
                        let mb = from_mb.unwrap_or(0) as u64;
                        ((mb * 1024 * 1024) / head.chunk_size.max(1) as u64) as u32
                    };
                    let to = if let Some(s) = star {
                        s
                    } else if let Some(mb) = to_mb {
                        (((mb as u64) * 1024 * 1024) / head.chunk_size.max(1) as u64) as u32
                    } else {
                        head.stars.saturating_sub(1)
                    };
                    let (n, stars) = unseal_range_keys(
                        &input,
                        &target,
                        pass,
                        &companions,
                        from,
                        to,
                        &identities,
                    )?;
                    Ok(format!(
                        "de-scribed {stars} slices ({n} bytes) → {}",
                        output.display()
                    ))
                } else if is_dir_pack(&input) && mine {
                    let (n, locked, note) = sigil::unseal_dir_mine(
                        &input,
                        &output,
                        pass,
                        &companions,
                        &only,
                        &wards,
                        &identities,
                        sigil::details::RestoreOpts {
                            exact_modes,
                            replace: force,
                        },
                    )?;
                    if let Some(note) = note {
                        eprintln!("note: {note}");
                    }
                    for p in &locked {
                        eprintln!("locked: {} (no key for this file)", sigil::shown::name(p));
                    }
                    mine_locked.set(locked.len());
                    Ok(format!(
                        "de-scribed {} → {}{}",
                        sigil::pretty::count(n as u64, "file", "files"),
                        output.display(),
                        if locked.is_empty() {
                            String::new()
                        } else {
                            format!(" ({} locked)", locked.len())
                        }
                    ))
                } else if is_dir_pack(&input) {
                    let (n, note) = sigil::unseal_dir_only_keys_opts(
                        &input,
                        &output,
                        pass,
                        &companions,
                        &only,
                        &wards,
                        &identities,
                        sigil::details::RestoreOpts {
                            exact_modes,
                            replace: force,
                        },
                    )?;
                    if let Some(note) = note {
                        eprintln!("note: {note}");
                    }
                    Ok(format!(
                        "de-scribed {} → {}",
                        sigil::pretty::count(n as u64, "file", "files"),
                        output.display()
                    ))
                } else if let Some((n, note)) = sigil::unseal_lost_head_dir(
                    &input,
                    &output,
                    pass,
                    &companions,
                    &only,
                    &wards,
                    &identities,
                    sigil::details::RestoreOpts {
                        exact_modes,
                        replace: force,
                    },
                )? {
                    wrote_folder.set(true);
                    if let Some(note) = note {
                        eprintln!("note: {note}");
                    }
                    Ok(format!(
                        "de-scribed {} → {}",
                        sigil::pretty::count(n as u64, "file", "files"),
                        output.display()
                    ))
                } else if is_constellation_input(&input) {
                    let n = sigil::unseal_constellation_keys(
                        &input,
                        &output,
                        pass,
                        &companions,
                        &only,
                        &identities,
                    )?;
                    Ok(format!(
                        "de-scribed {} → {}",
                        sigil::pretty::count(n as u64, "file", "files"),
                        output.display()
                    ))
                } else {
                    if !only.is_empty() {
                        return Err("--only is for a Tome; this is a single file.".into());
                    }
                    let n = unseal_path_keys(&input, &target, pass, &companions, &identities)?;
                    Ok(format!("de-scribed {n} bytes → {}", output.display()))
                }
            };
            let res = match attempt(pass.as_deref()) {
                // Encrypted and no key given: ask on the terminal (hidden) instead of failing.
                Err(e)
                    if pass.is_none()
                        && identities.is_empty()
                        && needs_key(&e.to_string())
                        && can_prompt() =>
                {
                    let typed = prompt_pass("Passphrase: ", false)?;
                    attempt(Some(&typed))
                }
                r => r,
            };
            let line = res.map_err(|e| open_failure(&input, e))?;
            if !wrote_folder.get() {
                outs.place()?;
            }
            say!("{line}");
            if mine_locked.get() > 0 {
                use std::io::Write;
                let _ = std::io::stdout().flush();
                // `exit` skips destructors: wipe the secret keys first.
                drop(identities);
                std::process::exit(7);
            }
        }
        Cmd::Verify {
            input,
            json: _,
            read_data,
            read_data_subset,
            subset_offset,
            pass,
            pass_file,
            talisman,
            identity,
            ward_file,
            signer,
        } => {
            pin_signer(signer.as_deref())?;
            let subset = if read_data {
                Some(100.0)
            } else {
                read_data_subset
            };
            let wards = parse_wards(&[], &ward_file, false)?;
            if !wards.is_empty() && subset.is_none() {
                return Err(
                    "--ward-file is used by the deep read: add --read-data or --read-data-subset"
                        .into(),
                );
            }
            let checked = input.clone();
            verify_cmd(
                input,
                pass.or(pass_file),
                talisman,
                identity,
                subset,
                subset_offset,
                &wards,
            )?;
            signer_verdict(&checked)?;
        }
        Cmd::Scry {
            input,
            json,
            details,
            pass,
            pass_file,
            talisman,
            identity,
            signer,
        } => {
            pin_signer(signer.as_deref())?;
            if let Some(w) = sigil::weak_random_warning(&input) {
                eprintln!("warning: {w}");
            }
            SCRY_MINIMAL.store(!details && !json, std::sync::atomic::Ordering::Relaxed);
            let _progress = {
                use std::io::IsTerminal;
                sigil::tty_progress::enable_if(details && !json && std::io::stderr().is_terminal())
            };
            let checked = input.clone();
            verify_cmd(
                input,
                pass.or(pass_file),
                talisman,
                identity,
                None,
                None,
                &[],
            )?;
            signer_verdict(&checked)?;
        }
        Cmd::SealFolderNames {
            input,
            output,
            force,
            pass,
            pass_file,
            talisman,
            to,
            identity,
            mode,
            allow_new_key,
            json,
        } => {
            let mut outs = sigil::out_guard::Outputs::new(&[&input], force);
            let work_out = outs.add(&output)?;
            let pass = resolve_pass(pass.or(pass_file), talisman)?;
            let recipients = load_recipients(&to)?;
            let identities = load_identities(&identity)?;
            let r = sigil::seal_dir_names(
                &input,
                &work_out,
                mode.into(),
                pass.as_deref(),
                &recipients,
                pass.as_deref(),
                &identities,
                allow_new_key,
            )?;
            outs.place()?;
            if json {
                json_extra(&format!(
                    ",\"files\":{},\"out_bytes\":{}",
                    r.files, r.out_bytes
                ));
            }
            say!(
                "sealed Tome written to {} ({} files, {} bytes): member names, sizes and the tree are now encrypted; {} is unchanged, delete it (and its copies) yourself",
                output.display(),
                r.files,
                r.out_bytes,
                input.display()
            );
        }
        Cmd::Scatter {
            input,
            output,
            force,
            ..
        } => {
            let data = fs::read(input)?;
            let n = sigil::scatter_pieces_force(&data, &output, force)?;
            json_extra(&format!(",\"pieces\":{n}"));
            say!("scattered {n} pieces into {}", output.display());
            warn_if_unlocked_pieces(&data, "one of these pieces");
        }
        Cmd::Deluge {
            input,
            output,
            extra,
            from,
            only_rain,
            rsync,
            rclone,
            wormhole,
            watch,
            fountain,
            sequential,
            loss,
            answer,
            json: _,
            force,
        } => {
            let data = fs::read(&input)?;
            if let Some(line) = answer {
                let n = sigil::deluge_answer_report(&data, &output, &line)?;
                say!(
                    "answered report: wrote {n} missing packets → {}",
                    output.display()
                );
                warn_if_unlocked_pieces(&data, "some of these packets");
                dispatch(&output, &rsync, &rclone, wormhole, false)?;
                return Ok(());
            }
            if fountain {
                let planned = match (loss, extra) {
                    (Some(p), _) => Some(p),
                    (None, None) => Some(sigil::fountain_loss::DEFAULT_CHANNEL_LOSS),
                    (None, Some(_)) => None,
                };
                if loss.is_none() && planned.is_some() {
                    say!("planning for 10% packet loss (the default; change it with --loss or --extra)");
                }
                let (count, what) = match planned {
                    Some(p) => {
                        let plan = sigil::fountain_loss::loss_plan(
                            data.len() as u64,
                            p,
                            sigil::fountain_loss::LOSS_TARGET_FAILURE,
                        )?;
                        say!(
                            "--loss {:.4}%: {} extra packets per block ({}, {}); chance of needing a resend at most {:.1e} if losses are independent",
                            p * 100.0,
                            plan.extra,
                            sigil::pretty::count(plan.blocks.len() as u64, "block", "blocks"),
                            sigil::pretty::count(plan.packets(), "packet", "packets"),
                            plan.failure_bound
                        );
                        if sequential {
                            say!("note: with --sequential that chance is measured, not guaranteed (RFC 6330 5.8 assumes random symbol IDs)");
                        }
                        (
                            plan.extra,
                            format!("--loss {:.4}% = {} extra", p * 100.0, plan.extra),
                        )
                    }
                    None => {
                        let e = extra.unwrap_or(16);
                        (u32::from(e), format!("--extra {e}"))
                    }
                };
                let rep = sigil::deluge_fountain_report(&data, &output, count, sequential)?;
                for (p, why) in &rep.bad {
                    eprintln!("not counted {}: {why}", p.display());
                }
                for p in &rep.stray {
                    eprintln!("not counted {}: belongs to another file", p.display());
                }
                say!(
                    "channel {} mana (.mana, {} symbol IDs) → {}",
                    rep.total(),
                    if sequential { "sequential" } else { "random" },
                    output.display()
                );
                if rep.kept > 0 {
                    if rep.written == 0 {
                        say!(
                            "already {} packets of this file there (target {} = source symbols + {what}): nothing written",
                            rep.kept, rep.target
                        );
                    } else {
                        say!(
                            "topped up to {} (source symbols + {what}): kept {} already there, wrote {} new",
                            rep.target, rep.kept, rep.written
                        );
                    }
                }
                say!("{}", channel_spare_line(data.len() as u64, count));
                say!("far side: sigil gather -o rebuilt.sg1 <folder>");
                warn_if_unlocked_pieces(&data, "some of these packets");
                dispatch(&output, &rsync, &rclone, wormhole, false)?;
            } else {
                let from = match from {
                    Some(f) => Some(f),
                    None if watch => Some(sigil::rain_lane()?),
                    None => None,
                };
                if let Some(f) = from {
                    say!("this lane starts at part {f} (other people should pick a different --from so rain does not overlap)");
                }
                let extra = extra.unwrap_or(16);
                if watch {
                    fs::create_dir_all(&output)?;
                    say!("sending parts one at a time. Stops when the far side writes VESSEL.");
                    for round in 1..=extra {
                        if vessel_present(&output)
                            || rsync.as_deref().map(vessel_at).unwrap_or(false)
                        {
                            say!("Vessel is full. Stopping.");
                            break;
                        }
                        let before: std::collections::HashSet<_> = fs::read_dir(&output)
                            .ok()
                            .into_iter()
                            .flatten()
                            .flatten()
                            .filter_map(|e| e.file_name().into_string().ok())
                            .collect();
                        // Round 1 may replace with --force; later rounds rewrite this
                        // run's own pieces, which hold the same bytes.
                        sigil::deluge_pieces_force(
                            &data,
                            round,
                            &output,
                            only_rain,
                            from,
                            force && round == 1,
                        )?;
                        let new_files: Vec<_> = fs::read_dir(&output)?
                            .flatten()
                            .map(|e| e.path())
                            .filter(|p| {
                                p.extension().and_then(|x| x.to_str()) == Some("sgp")
                                    && p.file_name()
                                        .and_then(|n| n.to_str())
                                        .map(|n| !before.contains(n))
                                        .unwrap_or(false)
                            })
                            .collect();
                        for f in &new_files {
                            say!("new part {}", f.display());
                            if let Some(d) = &rsync {
                                rsync_file(f, d)?;
                            }
                        }
                        if rsync.is_none() {
                            say!("copy the new part to them, or use --rsync user@host:rain/");
                        }
                        if rsync.as_deref().map(vessel_at).unwrap_or(false)
                            || vessel_present(&output)
                        {
                            say!("Vessel is full. Stopping.");
                            break;
                        }
                    }
                    if wormhole {
                        dispatch(&output, &None, &None, true, false)?;
                    }
                    if let Some(d) = &rclone {
                        dispatch(&output, &None, &Some(d.clone()), false, false)?;
                    }
                } else {
                    let n =
                        sigil::deluge_pieces_force(&data, extra, &output, only_rain, from, force)?;
                    if only_rain {
                        say!("rained {n} new pieces → {}", output.display());
                    } else {
                        say!("deluge {n} pieces → {}", output.display());
                    }
                    say!("far side can: sigil gather --watch -o rebuilt.sg1 <folder>");
                    dispatch(&output, &rsync, &rclone, wormhole, false)?;
                }
                warn_if_unlocked_pieces(&data, "one of these pieces");
            }
        }
        Cmd::Gather {
            input,
            extra,
            sources,
            output,
            force,
            open,
            pass,
            pass_file,
            watch,
            report,
            partial,
            json,
        } => {
            let pass = pass.or(pass_file);
            let pool = gather_source_list(&input, extra, sources.as_deref())?;
            let pool_refs: Vec<&Path> = pool.iter().map(|p| p.as_path()).collect();
            let multi = pool.len() > 1;
            if report {
                if multi {
                    say!("{}", sigil::receiver_report_pool(&pool_refs)?);
                } else {
                    say!("{}", sigil::receiver_report(&input)?);
                }
                return Ok(());
            }
            let output = output.ok_or("gather needs -o")?;
            sigil::out_guard::check(&output, &pool_refs, force)?;
            if watch {
                if !multi && is_fountain_dir(&input) {
                    if let Some(e) = mixed_complete_mana_error(&input) {
                        return Err(hinted_err(e.to_string(), mana_mixed_hints(), 2));
                    }
                }
                say!(
                    "watching {}. Rebuilds when enough parts arrive, then writes {VESSEL} so the sender stops.",
                    input.display()
                );
                loop {
                    let fountain = if multi {
                        pool_refs.iter().any(|p| sigil::is_fountain_path(p))
                    } else {
                        is_fountain_dir(&input)
                    };
                    let mut ft_count = None;
                    let gathered = if multi {
                        gather_pool_noted(&pool_refs).map(|(d, n, k)| {
                            ft_count = Some((n, k));
                            d
                        })
                    } else if fountain {
                        gather_fountain_noted(&input).map(|(d, r)| {
                            ft_count = Some((r.packets, r.needed as usize));
                            d
                        })
                    } else {
                        gather_pieces(&input).map_err(|e| e.into())
                    };
                    let gathered: Result<Vec<u8>, Box<dyn std::error::Error>> = gathered;
                    match gathered {
                        Ok(sg1) => {
                            let (have, k, _) = match ft_count {
                                Some((h, k)) => (h, k, 0),
                                None => tally_pieces(&input).unwrap_or((0, 0, 0)),
                            };
                            if open {
                                let plain = unseal_ex(&sg1, pass.as_deref(), &[])?;
                                write_guarded(&output, &plain, &pool_refs, force)?;
                                say!("enough ({have} ≥ {k}). De-scribed → {}", output.display());
                            } else {
                                write_guarded(&output, &sg1, &pool_refs, force)?;
                                say!("enough ({have} ≥ {k}). Gathered → {}", output.display());
                            }
                            write_vessel(&input, have, k)?;
                            say!("Vessel is full. Sender can stop.");
                            break;
                        }
                        Err(e) if fountain => {
                            let why = e.to_string();
                            if sigil::recovery::is_mana_mixed(&why) {
                                return Err(hinted_err(why, mana_mixed_hints(), 2));
                            }
                            say!("waiting… {e}");
                            std::thread::sleep(std::time::Duration::from_secs(1));
                        }
                        Err(_) => {
                            if let Ok((have, k, _)) = tally_pieces(&input) {
                                say!("waiting… {have} good parts, need {k}");
                            } else {
                                say!("waiting for the first part…");
                            }
                            std::thread::sleep(std::time::Duration::from_secs(1));
                        }
                    }
                }
            } else {
                let fountain = if multi {
                    pool_refs.iter().any(|p| sigil::is_fountain_path(p))
                        || pool_refs.iter().all(|p| !p.exists())
                } else {
                    is_fountain_dir(&input)
                };
                let got: Result<Vec<u8>, Box<dyn std::error::Error>> = if multi {
                    gather_pool_noted(&pool_refs).map(|(d, _, _)| d)
                } else if fountain {
                    gather_fountain_noted(&input).map(|r| r.0)
                } else {
                    gather_pieces(&input).map_err(|e| e.into())
                };
                let sg1 = match got {
                    Ok(b) => b,
                    Err(e) => {
                        let why = e.to_string();
                        if sigil::recovery::is_mana_mixed(&why) {
                            return Err(hinted_err(why, mana_mixed_hints(), 2));
                        }
                        let short = sigil::recovery::is_pieces_short(&why);
                        let refused = why.contains("refusing to write a result")
                            || why.contains("vow copies disagree")
                            || why.contains("vow record is damaged");
                        if multi {
                            note_pool_json(&pool_refs, fountain);
                        }
                        let msg = if partial {
                            gather_partial_pool(&pool_refs, &output, fountain, json, &why)?
                        } else if short || refused {
                            why
                        } else {
                            return Err(e);
                        };
                        let situation = if fountain {
                            sigil::recovery::Situation::ManaShort {
                                receipt_saved: partial,
                            }
                        } else {
                            sigil::recovery::Situation::PiecesShort
                        };
                        let hints = if short {
                            sigil::recovery::hints(
                                sigil::recovery::ArchiveKind::Single,
                                &situation,
                                &input,
                            )
                        } else {
                            Vec::new()
                        };
                        return Err(hinted_err(msg, hints, 2));
                    }
                };
                if multi {
                    note_pool_json(&pool_refs, fountain);
                    say_pool_summary(&pool_refs, fountain);
                }
                if open {
                    let plain = unseal_ex(&sg1, pass.as_deref(), &[]).map_err(|e| {
                        let msg = e.to_string();
                        match sigil::recovery::key_problem(&msg) {
                            Some(s) => {
                                let wrong = s == sigil::recovery::Situation::WrongKey;
                                let s = sigil::recovery::Situation::GatherOpenKey { wrong };
                                let hints = sigil::recovery::hints(
                                    sigil::recovery::ArchiveKind::Single,
                                    &s,
                                    &input,
                                );
                                hinted_err(msg, hints, 1)
                            }
                            None => e.into(),
                        }
                    })?;
                    write_guarded(&output, &plain, &pool_refs, force)?;
                    say!("gathered and de-scribed → {}", output.display());
                } else {
                    write_guarded(&output, &sg1, &pool_refs, force)?;
                    say!("gathered Sigil → {}", output.display());
                }
            }
        }
        Cmd::Mend {
            input,
            more,
            scan: true,
            ..
        } => {
            if !more.is_empty() {
                return Err("--scan looks at one copy at a time".into());
            }
            let rep = sigil::repair_scan::scan_path(&input).map_err(|e| {
                format!(
                    "could not scan {}: {e}. Plain `sigil mend {}` may still be able to repair it.",
                    input.display(),
                    sigil::mend_out::shell_word(&input.display().to_string())
                )
            })?;
            json_extra(&format!(",\"scan\":{}", rep.json()));
            say!("{}", rep.describe());
            // Exit 2 only when no vow copy can be trusted. One bad copy, with the
            // others still agreeing, is damage the body report already describes.
            if rep.vow_lost {
                return Err(hinted_err(
                    "NOT recoverable: too damaged to restore from this copy alone",
                    vec!["Nothing was written.".into()],
                    2,
                ));
            }
            if !matches!(rep.path, sigil::repair_scan::RepairPath::NotNeeded) {
                say!(
                    "Nothing was written. To repair it: sigil mend {}",
                    sigil::mend_out::shell_word(&input.display().to_string())
                );
            }
        }
        Cmd::Mend { input, .. }
            if sigil::tome_version(&input).is_none()
                && (sigil::damaged_tome_head(&input).is_some_and(|w| {
                    w == sigil::TOME_HEAD_LOST || w == sigil::TOME_HEAD_LOST_LIST
                }) || sigil::lost_head_folder_restorable(&input, None, &[], &[])
                    || sigil::embedded_tome_offset(&input).is_some()) =>
        {
            // A Tome whose head is lost must not be "mended" into a single archive of
            // its body (or of its first member): that would drop the folder for good.
            // Locked bodies that only prove themselves with a key are not refused here
            // (mend has no passphrase); unseal of a rewritten body still restores the
            // folder once a key is given.
            let why = sigil::damaged_tome_head(&input)
                .unwrap_or_else(|| sigil::TOME_HEAD_LOST.to_string());
            let hint = if why == sigil::TOME_HEAD_LOST_LIST {
                "Nothing was written.".to_string()
            } else {
                format!(
                    "Nothing was written. If the body is still intact, restore the folder with: sigil unseal -o <folder> {}",
                    input.display()
                )
            };
            return Err(format!("could not repair {}: {why}. {hint}", input.display(),).into());
        }
        Cmd::Mend { input, .. }
            if sigil::tome_version(&input).is_some_and(|v| !(1..=5).contains(&v)) =>
        {
            // Never guess at a Tome layout this build does not know (it would be read as
            // a damaged large-file pack and the message would mislead).
            let v = sigil::tome_version(&input).unwrap_or(0);
            return Err(format!(
                "could not repair {}: unknown Tome version {v}: made by a newer sigil, or damaged (update sigil and try again). Nothing was written.",
                input.display()
            )
            .into());
        }
        Cmd::Mend {
            input,
            more,
            max_secs: Some(_),
            ..
        } if !more.is_empty()
            || sigil::is_atlas_file(&input)
            || sigil::is_sealed_dir_pack(&input)
            || sigil::is_plain_dir_pack(&input) =>
        {
            return Err(
                "--max-secs works on one single Sigil file or large-file Sigil at a time (not several copies, Tomes, or atlas bags)".into(),
            );
        }
        Cmd::Mend {
            input,
            more,
            output,
            soft,
            ..
        } if !more.is_empty() => {
            let output = mend_output(&input, output)?;
            if soft {
                return Err(
                    "--soft works on one copy at a time; mend several copies without --soft".into(),
                );
            }
            let mut paths = vec![input];
            paths.extend(more);
            for p in &paths {
                if sigil::is_atlas_file(p)
                    || sigil::is_sealed_dir_pack(p)
                    || sigil::is_plain_dir_pack(p)
                    || sigil::is_work_pack(p)
                {
                    return Err(format!(
                        "{} is a Tome, atlas bag, or large-file Sigil; mend those one copy at a time",
                        p.display()
                    )
                    .into());
                }
            }
            let data: Vec<Vec<u8>> = paths.iter().map(fs::read).collect::<Result<_, _>>()?;
            let views: Vec<&[u8]> = data.iter().map(|d| d.as_slice()).collect();
            let rep = sigil::mend_copies(&views).map_err(|e| {
                let all: Vec<String> = paths
                    .iter()
                    .map(|p| sigil::mend_out::shell_word(&p.display().to_string()))
                    .collect();
                let hints = sigil::recovery::hints_for_target(
                    sigil::recovery::ArchiveKind::Single,
                    &sigil::recovery::Situation::PooledMendFailed,
                    &all.join(" "),
                );
                damage_failure(e.to_string(), hints)
            })?;
            drop(data);
            let mut tmp = output.as_os_str().to_os_string();
            tmp.push(".mend-part");
            let tmp = PathBuf::from(tmp);
            fs::write(&tmp, &rep.bytes)?;
            let (h, merkle_ok, live, k, _) = match sigil::verify(&rep.bytes) {
                Ok(v) => v,
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(e.into());
                }
            };
            drop_unless_merkle(merkle_ok, &tmp)?;
            if let Err(e) = persist_mend(&tmp, &output) {
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
            let per: Vec<String> = rep.live_per_copy.iter().map(|c| c.to_string()).collect();
            json_extra(&format!(
                ",\"kind\":\"mark\",\"copies\":{},\"live_per_copy\":[{}],\"pooled\":{},\"live\":{live},\"n\":{},\"need\":{k},\"merkle\":{merkle_ok}",
                paths.len(),
                per.join(","),
                rep.live_combined,
                h.n
            ));
            let names: Vec<String> = paths
                .iter()
                .zip(&rep.live_per_copy)
                .map(|(p, c)| format!("{} ({c}/{})", p.display(), rep.n))
                .collect();
            say!(
                "mended {} copies → {} (good shards per copy: {}; pooled {}/{n}, need {need}; now live {live}/{n}, piece list {ok})",
                paths.len(),
                output.display(),
                names.join(", "),
                rep.live_combined,
                n = h.n,
                need = rep.k,
                ok = if merkle_ok { "complete" } else { "incomplete" }
            );
        }
        Cmd::Mend {
            input,
            output,
            soft,
            hard_only,
            ..
        } if sigil::is_atlas_file(&input) => {
            let output = mend_output(&input, output)?;
            let mended = sigil::mend_atlas(&input, &output, soft || !hard_only).map_err(|e| {
                let quick_only = hard_only && !soft;
                damage_failure(e.to_string(), mend_hints(&input, quick_only, Vec::new()))
            })?;
            json_extra(&format!(
                ",\"kind\":\"atlas\",\"mended\":[{}]",
                mended.iter().map(|n| jq(n)).collect::<Vec<_>>().join(",")
            ));
            if mended.is_empty() {
                say!(
                    "atlas {} → {}: no damage",
                    input.display(),
                    output.display()
                );
            } else {
                say!(
                    "mended atlas {} → {}: {} healed: {}",
                    input.display(),
                    output.display(),
                    sigil::pretty::count(mended.len() as u64, "star", "stars"),
                    mended.join(", ")
                );
            }
        }
        Cmd::Mend {
            input,
            output,
            soft,
            hard_only,
            ..
        } if sigil::is_sealed_dir_pack(&input) => {
            let output = mend_output(&input, output)?;
            json_extra(",\"kind\":\"sealed-folder-pack\"");
            let msg = sigil::mend_sealed_dir(&input, &output, soft || !hard_only).map_err(|e| {
                damage_failure(
                    e.to_string(),
                    mend_hints(&input, hard_only && !soft, Vec::new()),
                )
            })?;
            say!("{msg}");
        }
        Cmd::Mend {
            input,
            output,
            soft,
            hard_only,
            ..
        } if sigil::is_plain_dir_pack(&input) => {
            let output = mend_output(&input, output)?;
            json_extra(",\"kind\":\"folder-pack\"");
            let msg = sigil::mend_plain_dir(&input, &output, soft || !hard_only).map_err(|e| {
                // Members that open as-is can still be taken out (no repair probes needed).
                let intact = sigil::recovery::inspect_plain_tome(
                    &input,
                    &mut sigil::recovery::ProbeBudget::disabled(),
                )
                .map(|t| t.intact)
                .unwrap_or_default();
                damage_failure(
                    e.to_string(),
                    mend_hints(&input, hard_only && !soft, intact),
                )
            })?;
            say!("{msg}");
        }
        Cmd::Mend {
            input,
            output,
            soft,
            hard_only,
            max_secs,
            ..
        } if sigil::is_work_pack(&input) => {
            let output = mend_output(&input, output)?;
            if let Some(limit) = max_secs {
                // A pack whose framing will not parse skips the scan; mend decides.
                if let Ok(rep) = sigil::repair_scan::scan_path(&input) {
                    mend_time_gate(&input, &rep, limit)?;
                }
            }
            let watch = RepairWatch::start(None);
            let result = mend_pack_report(&input, &output, soft || !hard_only);
            drop(watch);
            mend_stop_gate(&input)?;
            result.map_err(|e| {
                damage_failure(
                    e.to_string(),
                    mend_hints(&input, hard_only && !soft, Vec::new()),
                )
            })?;
        }
        Cmd::Mend {
            input,
            output,
            soft,
            hard_only,
            max_secs,
            yes,
            ..
        } => {
            let output = mend_output(&input, output)?;
            // Easy by default: quick (hard) repair first, then the deeper soft repair on
            // its own. Both keep a result only if the Merkle root and true name match.
            let auto_soft = !soft && !hard_only;
            let try_soft = soft || auto_soft;
            match sigil::try_recover_work_pack(&input) {
                Ok(true) => {
                    let watch = RepairWatch::start(None);
                    let result = mend_pack_report(&input, &output, try_soft);
                    drop(watch);
                    mend_stop_gate(&input)?;
                    return result.map_err(|e| {
                        damage_failure(
                            e.to_string(),
                            mend_hints(&input, hard_only && !soft, Vec::new()),
                        )
                    });
                }
                Err(e) => {
                    let msg = mend_failed(&input, &e.to_string());
                    return Err(hinted_err(
                        msg,
                        mend_hints(&input, !try_soft, Vec::new()),
                        2,
                    ));
                }
                Ok(false) => {}
            }
            // Scan → estimate → decide. A scan error is not a verdict: mend still tries.
            let gate =
                |rep: &sigil::repair_scan::RepairScan| -> Result<f64, Box<dyn std::error::Error>> {
                    json_extra(&format!(",\"scan\":{}", rep.json()));
                    let asked = match max_secs {
                        Some(limit) => {
                            mend_time_gate(&input, rep, limit)?;
                            false
                        }
                        None => mend_wait_gate(&input, rep, yes)?,
                    };
                    // From here Ctrl-C stops safely (after any question, so it still quits there).
                    install_stop_handler();
                    if asked {
                        say!("Working on it now. Ctrl-C stops without touching the original.");
                    } else if rep.est_secs >= MEND_TELL_SECS {
                        say!(
                        "{}\nWorking on it now. Nothing is written until the result passes the full check, and Ctrl-C stops without touching the original.",
                        rep.describe()
                    );
                    }
                    Ok(rep.est_secs)
                };
            let mut tmp = output.as_os_str().to_os_string();
            tmp.push(".mend-part");
            let tmp = PathBuf::from(tmp);
            let mut est = None;
            let mut scanned = false;
            // A classic seal with intact framing is mended a window at a time; only the
            // deeper (soft) repair still needs the whole file in memory.
            if let Some((plan, rep)) = sigil::classic_mend_plan(&input, &output)? {
                est = Some(gate(&rep)?);
                scanned = true;
                let watch = RepairWatch::start(est);
                let result = sigil::classic_mend_run(plan, &tmp, try_soft);
                drop(watch);
                mend_stop_gate(&input)?;
                match result {
                    Ok(Some(done)) => {
                        if !done.merkle_ok {
                            let _ = fs::remove_file(&tmp);
                            return Err(hinted_err(
                                "repair failed the Merkle check, so nothing was kept",
                                mend_hints(&input, !try_soft, Vec::new()),
                                2,
                            ));
                        }
                        persist_mend(&tmp, &output)?;
                        let (live, k, n) = (done.live, done.k, done.header.n);
                        json_extra(&format!(
                            ",\"kind\":\"mark\",\"live\":{live},\"n\":{n},\"need\":{k},\"merkle\":{},\"soft_salvage\":false",
                            done.merkle_ok
                        ));
                        say!(
                            "mended {} → {} (live {live}/{n}, need {k}, piece list {ok})",
                            input.display(),
                            output.display(),
                            ok = if done.merkle_ok {
                                "complete"
                            } else {
                                "incomplete"
                            },
                        );
                        mend_guidance(&output, false, auto_soft, done.header.encrypted());
                        return Ok(());
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let _ = fs::remove_file(&tmp);
                        let msg = mend_failed(&input, &e.to_string());
                        return Err(hinted_err(
                            msg,
                            mend_hints(&input, !try_soft, Vec::new()),
                            2,
                        ));
                    }
                }
            }
            let data = fs::read(&input)?;
            if !scanned {
                if let Ok(rep) = sigil::repair_scan::scan_bytes(&data) {
                    est = Some(gate(&rep)?);
                }
            }
            let watch = RepairWatch::start(est);
            let result = mend_bytes_ex(&data, try_soft);
            drop(watch);
            mend_stop_gate(&input)?;
            let (healed, used_soft) = match result {
                Ok(v) => v,
                // A large-file pack whose head (even its magic) is damaged looks like
                // several seals back to back; rebuild the head when that is unambiguous.
                Err(e) => {
                    drop(data);
                    if sigil::is_damaged_work_pack(&input) || sigil::is_shifted_work_pack(&input) {
                        return mend_pack_report(&input, &output, try_soft).map_err(|e| {
                            damage_failure(e.to_string(), mend_hints(&input, !try_soft, Vec::new()))
                        });
                    }
                    let msg = mend_failed(&input, &e.to_string());
                    return Err(hinted_err(
                        msg,
                        mend_hints(&input, !try_soft, Vec::new()),
                        2,
                    ));
                }
            };
            fs::write(&tmp, &healed)?;
            let (h, merkle_ok, live, k, _) = match sigil::verify(&healed) {
                Ok(v) => v,
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(e.into());
                }
            };
            drop_unless_merkle(merkle_ok, &tmp)?;
            if let Err(e) = persist_mend(&tmp, &output) {
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
            json_extra(&format!(
                ",\"kind\":\"mark\",\"live\":{live},\"n\":{},\"need\":{k},\"merkle\":{merkle_ok},\"soft_salvage\":{used_soft}",
                h.n
            ));
            say!(
                "mended {} → {} (live {live}/{n}, need {k}, piece list {ok}{soft_note})",
                input.display(),
                output.display(),
                n = h.n,
                ok = if merkle_ok { "complete" } else { "incomplete" },
                soft_note = if used_soft { ", soft salvage" } else { "" }
            );
            mend_guidance(&output, used_soft, auto_soft, h.encrypted());
        }
        Cmd::Upgrade {
            input,
            output,
            in_place,
            repair,
            keep_old: _,
            no_keep_old,
            dry_run,
            json: _,
        } => {
            let opts = sigil::upgrade::UpgradeOpts {
                output,
                in_place,
                repair: repair.map(|r| match r {
                    UpgradeRepairArg::Combined => sigil::upgrade::Repair::Combined,
                }),
                keep_old: !no_keep_old,
                dry_run,
            };
            let rep = sigil::upgrade::upgrade_path(&input, &opts)?;
            json_extra(&format!(
                ",\"class\":{},\"key_needed\":{},\"input_layout\":{},\"target_layout\":{},\"wrote\":{},\"noop\":{},\"dry_run\":{},\"detached_sig\":{}",
                jq(rep.class),
                rep.key_needed,
                jq(&rep.input_layout),
                jq(&rep.target_layout),
                rep.wrote,
                rep.noop,
                rep.dry_run,
                rep.detached_sig
            ));
            if let Some(out) = &rep.output {
                json_extra(&format!(",\"output\":{}", jq(&out.to_string_lossy())));
                if let Ok(m) = fs::metadata(out) {
                    if m.is_file() {
                        json_extra(&format!(",\"output_bytes\":{}", m.len()));
                    }
                }
                json_extra(&format!(
                    ",\"planned_output\":{}",
                    jq(&out.to_string_lossy())
                ));
            } else {
                json_extra(",\"output\":null");
            }
            if let Some(sha) = rep.payload_sha256 {
                json_extra(&format!(",\"payload_sha256\":{}", jq(&hex32(&sha))));
            }
            if let Some(b) = &rep.backup {
                json_extra(&format!(",\"backup\":{}", jq(&b.to_string_lossy())));
            }
            if let Some(w) = &rep.warning {
                json_extra(&format!(",\"warning\":{}", jq(w)));
            }
            if !rep.warnings.is_empty() {
                let listed = rep
                    .warnings
                    .iter()
                    .map(|w| jq(w))
                    .collect::<Vec<_>>()
                    .join(",");
                json_extra(&format!(",\"warnings\":[{listed}]"));
                for w in &rep.warnings {
                    eprintln!("warning: {}", sigil::shown::line(w));
                }
            }
            say!("{}", rep.message);
        }
        Cmd::Dispatch {
            input,
            rsync,
            rclone,
            wormhole,
            overture,
            json: _,
        } => {
            if rsync.is_none() && rclone.is_none() && !wormhole {
                return Err("dispatch needs --rsync, --rclone, and/or --wormhole".into());
            }
            dispatch(&input, &rsync, &rclone, wormhole, overture)?;
        }
        Cmd::Circle {
            input,
            output,
            peers,
            pass,
            pass_file,
            open,
            extra,
        } => {
            let pass = pass.or(pass_file);
            fs::create_dir_all(&input)?;
            println!(
                "Coven on {}. Share parts. First to rebuild mints new parts. Ctrl-C to stop.",
                input.display()
            );
            if peers.is_empty() {
                println!("no --peer: using this folder as the pool (Syncthing/USB/NFS).");
            }
            let lane = sigil::rain_lane()?;
            println!("this machine’s new parts start at {lane}");
            let mut rained = false;
            loop {
                for p in &peers {
                    let _ = rsync_dir(p, input.to_str().unwrap_or("."));
                }
                match gather_pieces(&input) {
                    Ok(sg1) => {
                        if !vessel_present(&input) {
                            let (have, k, _) = tally_pieces(&input).unwrap_or((0, 0, 0));
                            if open {
                                let plain = unseal_ex(&sg1, pass.as_deref(), &[])?;
                                fs::write(&output, plain)?;
                                println!("whole ({have} ≥ {k}). De-scribed → {}", output.display());
                            } else {
                                fs::write(&output, &sg1)?;
                                println!("whole ({have} ≥ {k}). Gathered → {}", output.display());
                            }
                            write_vessel(&input, have, k)?;
                        }
                        if !rained {
                            let n = deluge_pieces(&sg1, extra.max(1), &input, true, Some(lane))?;
                            println!(
                                "raining {n} new parts from lane {lane} for people still short"
                            );
                            rained = true;
                        }
                    }
                    Err(_) => {
                        if let Ok((have, k, _)) = tally_pieces(&input) {
                            println!("not whole: {have}/{k} unique parts");
                        } else {
                            println!("waiting for parts…");
                        }
                    }
                }
                let local = input.to_str().unwrap_or(".");
                for p in &peers {
                    let _ = rsync_dir(local, p);
                }
                if vessel_present(&input) && !peers.is_empty() && all_peers_vessel(&peers) {
                    println!("everyone in --peer has a Vessel. Coven is done.");
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
        }
        Cmd::Show {
            input,
            bind,
            public,
            plex,
            strm,
            pass,
            pass_file,
            idle,
        } => {
            let pass = pass.or(pass_file);
            if plex.is_none() && strm.is_none() {
                eprintln!("tip: pass --plex /path/to/Plex/Movies so a .strm stub is written there");
            }
            run_showing(
                &input,
                &bind,
                plex.as_deref(),
                strm.as_deref(),
                &public,
                pass.as_deref(),
                idle,
            )?;
        }
        Cmd::Overture { input, json: _ } => {
            let rep = overture_report(&input)?;
            json_extra(&format!(",\"report\":{}", jq(&rep)));
            say!("{rep}");
        }
        Cmd::Open {
            input,
            pass,
            pass_file,
            talisman,
            identity,
            ward,
            ward_file,
            only,
            keep,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let wards = parse_wards(&ward, &ward_file, false)?;
            run_open_keys(&input, pass.as_deref(), &wards, &only, keep, &identities)
                .map_err(|e| open_failure(&input, e.into()))?;
        }
        Cmd::Drill {
            input,
            pass_file,
            key,
            receipt,
            json,
        } => {
            if json {
                HUMAN_TO_STDERR.store(true, std::sync::atomic::Ordering::Relaxed);
                sigil::set_human_to_stderr(true);
            }
            sigil::drill::install_interrupt_handler();
            let report = sigil::drill::drill_path(
                &input,
                &sigil::drill::DrillOpts {
                    pass: pass_file,
                    key_file: key,
                    receipt,
                    json,
                },
            );
            if json {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.to_text());
            }
            if !report.ok {
                return Err(report
                    .error
                    .unwrap_or_else(|| "recovery drill FAILED".into())
                    .into());
            }
        }
        Cmd::Selftest => {
            let r = sigil::selftest::run();
            say!("SIGIL · Self-test");
            let mut groups: Vec<&str> = Vec::new();
            for c in &r.checks {
                if !groups.contains(&c.group) {
                    groups.push(c.group);
                }
            }
            for g in groups {
                let of: Vec<&sigil::selftest::Check> =
                    r.checks.iter().filter(|c| c.group == g).collect();
                let bad: Vec<&&sigil::selftest::Check> =
                    of.iter().filter(|c| c.failure.is_some()).collect();
                let names: Vec<&str> = of.iter().map(|c| c.name).collect();
                if bad.is_empty() {
                    say!("  {g:<12} ok      {}", names.join(", "));
                } else {
                    for c in bad {
                        say!(
                            "  {g:<12} FAILED  {}: {}",
                            c.name,
                            c.failure.as_deref().unwrap_or("")
                        );
                    }
                }
            }
            let failed = r.checks.iter().filter(|c| c.failure.is_some()).count();
            if failed == 0 {
                say!("All {} checks passed ({:.1} s).", r.checks.len(), r.secs);
            } else {
                return Err(format!(
                    "{failed} of {} self-test checks FAILED: do not trust this copy of sigil; reinstall it from the official release",
                    r.checks.len()
                )
                .into());
            }
        }
        Cmd::Keysplit {
            key,
            need,
            of,
            output,
        } => {
            let secret = sigil::keysplit::read_key_file(&key)?;
            let shares = sigil::keysplit::split(&secret, need, of)?;
            drop(secret);
            let dir = match output {
                Some(d) => d,
                None => key
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from(".")),
            };
            let stem = key
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "key".into());
            let paths: Vec<PathBuf> = shares
                .iter()
                .map(|s| dir.join(format!("{stem}.share-{}-of-{of}", s.number)))
                .collect();
            if let Some(p) = paths.iter().find(|p| p.exists()) {
                return Err(format!("{} already exists; nothing was written", p.display()).into());
            }
            let mut written: Vec<&PathBuf> = Vec::new();
            for (s, p) in shares.iter().zip(&paths) {
                if let Err(e) = sigil::keysplit::write_new_private(p, s.to_text().as_bytes()) {
                    for w in &written {
                        let _ = fs::remove_file(w);
                    }
                    return Err(format!("{e}; no shares were kept").into());
                }
                written.push(p);
            }
            say!("SIGIL · Key split");
            say!(
                "{of} shares written: any {need} rebuild the key, {} or fewer reveal nothing.",
                need - 1
            );
            for p in &paths {
                say!("  {}", p.display());
            }
            say!("Give each share to a different person or place, and keep each one private.");
        }
        Cmd::Keyjoin { shares, output } => {
            if shares.len() > usize::from(sigil::keysplit::MAX_SHARES) {
                return Err(format!(
                    "at most {} shares can be joined",
                    sigil::keysplit::MAX_SHARES
                )
                .into());
            }
            let mut parsed = Vec::with_capacity(shares.len());
            for p in &shares {
                parsed.push(
                    sigil::keysplit::read_share_file(p)
                        .map_err(|e| format!("{}: {e}; nothing was written", p.display()))?,
                );
            }
            let secret = sigil::keysplit::join(&parsed)?;
            sigil::keysplit::write_new_private(&output, &secret)?;
            say!("SIGIL · Key join");
            say!(
                "Rebuilt the key from {} shares → {}",
                parsed.len(),
                output.display()
            );
        }
        Cmd::Keygen {
            output,
            force,
            pub_out,
            legacy,
            ecc: _,
            passkey,
            rp_id,
            no_uv,
            pass,
            pass_file,
            no_pass,
            json,
        } => {
            // Never lose a key by accident: refuse existing files before generating, write
            // to private work paths, then place the public half and the key.
            let pub_dest = pub_out.clone().unwrap_or_else(|| {
                let mut p = output.as_os_str().to_os_string();
                p.push(".pub");
                PathBuf::from(p)
            });
            if !legacy && pub_dest == output {
                return Err("--pub-out must differ from -o (the key file)".into());
            }
            let mut outs = sigil::out_guard::Outputs::new(&[], force);
            let pub_work = if legacy {
                None
            } else {
                Some(outs.add(&pub_dest)?)
            };
            let key_work = outs.add(&output)?;
            // Existing files were refused above, before anyone types a passphrase.
            // On a terminal a new key is locked by default: ask for a passphrase (twice,
            // hidden) unless --no-pass, --legacy or --passkey was given. Scripts and
            // --json are never asked.
            let pass = if pass.is_none()
                && pass_file.is_none()
                && !no_pass
                && !legacy
                && !passkey
                && !json
                && can_prompt()
            {
                eprintln!(
                    "A new key should be locked with a passphrase (add --no-pass to skip it)."
                );
                Some(prompt_pass("New passphrase: ", true)?)
            } else {
                pass
            };
            if let Some(pw) = pass.or(pass_file).map(zeroize::Zeroizing::new) {
                let pk =
                    sigil::keygen_ecc_with_pass(&key_work, pub_work.as_deref(), pw.as_bytes())?;
                outs.place()?;
                let pub_path = pub_out.unwrap_or_else(|| {
                    let mut p = output.as_os_str().to_os_string();
                    p.push(".pub");
                    PathBuf::from(p)
                });
                json_extra(&format!(
                    ",\"public\":{},\"x25519\":\"{}\",\"passkey\":false,\"passphrase\":true",
                    jq(&pub_path.to_string_lossy()),
                    hex32(&pk.x25519_pk)
                ));
                say!(
                    "identity → {}  (passphrase-protected)  x25519 {}",
                    output.display(),
                    hex32(&pk.x25519_pk)
                );
                say!(
                    "public → {}  (encrypt-to: --to {})",
                    pub_path.display(),
                    pub_path.display()
                );
                say!(
                    "attest seed is inside .sgk; sign with --key {}",
                    output.display()
                );
                say!("keep the passphrase safe: without it this identity cannot be opened (there is no reset)");
            } else if passkey {
                let id = Identity::generate()?;
                let mut auth = sigil::passkey::default_authenticator()?;
                let w = sigil::passkey::Wrapped::protect(&id, auth.as_mut(), &rp_id, !no_uv)?;
                w.write(&key_work)?;
                let pub_path = pub_dest;
                w.public.write(pub_work.as_deref().unwrap_or(&pub_path))?;
                outs.place()?;
                json_extra(&format!(
                    ",\"public\":{},\"x25519\":\"{}\",\"passkey\":true",
                    jq(&pub_path.to_string_lossy()),
                    hex32(&w.public.x25519_pk)
                ));
                say!(
                    "identity → {}  (passkey-protected, {})  x25519 {}",
                    output.display(),
                    if w.slots[0].uv {
                        "PIN/UV"
                    } else {
                        "touch only"
                    },
                    hex32(&w.public.x25519_pk)
                );
                say!(
                    "public → {}  (encrypt-to: --to {})",
                    pub_path.display(),
                    pub_path.display()
                );
                say!(
                    "add a backup key now: sigil identity add-passkey {}",
                    output.display()
                );
            } else if legacy {
                let pk = keygen_legacy(&key_work)?;
                outs.place()?;
                say!(
                    "legacy attest key → {}  public {}",
                    output.display(),
                    hex32(&pk)
                );
                say!("same file is a Talisman: --talisman {}", output.display());
            } else {
                let pk = keygen_ecc(&key_work, pub_work.as_deref())?;
                outs.place()?;
                let pub_path = pub_out.unwrap_or_else(|| {
                    let mut p = output.as_os_str().to_os_string();
                    p.push(".pub");
                    PathBuf::from(p)
                });
                json_extra(&format!(
                    ",\"public\":{},\"x25519\":\"{}\",\"passkey\":false",
                    jq(&pub_path.to_string_lossy()),
                    hex32(&pk.x25519_pk)
                ));
                say!(
                    "identity → {}  x25519 {}",
                    output.display(),
                    hex32(&pk.x25519_pk)
                );
                say!(
                    "public → {}  (encrypt-to: --to {})",
                    pub_path.display(),
                    pub_path.display()
                );
                say!(
                    "attest seed is inside .sgk; sign with --key {}",
                    output.display()
                );
                eprintln!(
                    "warning: {} is not protected: anyone who copies it can open what is sent to you and sign as you. \
Use --pass - (passphrase) or --passkey next time; to protect this one: sigil identity protect --pass - --in-place {}",
                    output.display(),
                    output.display()
                );
            }
        }
        Cmd::ImportPgp {
            input,
            output,
            pub_out,
            passphrase_file,
            passkey,
            json: _,
        } => {
            let raw = zeroize::Zeroizing::new(fs::read(&input)?);
            let mut imp = sigil::pgp::import(&raw)?;
            if output.is_some() && imp.secret.is_none() && sigil::pgp::secret_is_protected(&raw) {
                let pass = pgp_passphrase(passphrase_file.as_deref())?;
                imp = sigil::pgp::import_with_passphrase(&raw, Some(pass.as_bytes()))?;
            }
            let pub_path = pub_out.unwrap_or_else(|| {
                let base = output.as_ref().unwrap_or(&input);
                let mut p = base.with_extension("").into_os_string();
                p.push(".pub");
                PathBuf::from(p)
            });
            if let Some(out) = &output {
                let Some(id) = imp.secret.as_ref() else {
                    return Err(format!(
                        "no secret identity written: {}",
                        sigil::pgp::secret_unavailable_reason(&raw)
                    )
                    .into());
                };
                if passkey {
                    let mut auth = sigil::passkey::default_authenticator()?;
                    let w = sigil::passkey::Wrapped::protect(
                        id,
                        auth.as_mut(),
                        sigil::passkey::DEFAULT_RP_ID,
                        true,
                    )?;
                    w.write(out)?;
                    say!("identity → {}  (passkey-protected; add a backup: sigil identity add-passkey {})", out.display(), out.display());
                } else {
                    id.write(out)?;
                    say!("identity → {}  (.sgk v2, owner-only)", out.display());
                }
            } else if imp.had_secret_packets {
                say!("note: secret packets ignored (public only); pass -o me.sgk to import them");
            }
            imp.public.write(&pub_path)?;
            json_extra(&format!(
                ",\"fingerprint\":\"{}\",\"encrypt_subkey\":\"{}\",\"user_id\":{},\"key_version\":{},\"public\":{},\"x25519\":\"{}\",\"identity\":{}",
                hex::encode_upper(&imp.primary_fpr),
                hex::encode_upper(&imp.subkey_fpr),
                imp.user_id.as_deref().map_or("null".to_string(), jq),
                imp.key_version,
                jq(&pub_path.to_string_lossy()),
                hex32(&imp.public.x25519_pk),
                output
                    .as_ref()
                    .map_or("null".to_string(), |o| jq(&o.to_string_lossy()))
            ));
            say!(
                "pgp {}  {}{}",
                hex::encode_upper(&imp.primary_fpr),
                imp.user_id.as_deref().unwrap_or("(no verified user id)"),
                if imp.key_version == 6 {
                    "  (OpenPGP v6)"
                } else {
                    ""
                }
            );
            say!("encrypt subkey {}", hex::encode_upper(&imp.subkey_fpr));
            say!(
                "public → {}  x25519 {}  (encrypt-to: --to {})",
                pub_path.display(),
                hex32(&imp.public.x25519_pk),
                pub_path.display()
            );
        }
        Cmd::Sign {
            input, key, force, ..
        } => {
            let dest = sigil::attest_unlocking_force(
                &input,
                &key,
                ID_PASS.get().map(|s| s.as_bytes()),
                force,
            )?;
            json_extra(&format!(",\"attestation\":{}", jq(&dest.to_string_lossy())));
            say!("attestation → {}", dest.display());
        }
        Cmd::Boot { cmd } => run_boot(cmd)?,
        Cmd::Constellation { cmd } => run_sky(cmd)?,
        Cmd::Log { cmd } => run_log(cmd)?,
        Cmd::Tidy {
            path,
            dry_run,
            pass,
            pass_file,
            talisman,
            identity,
            ..
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let report = sigil::container::tidy(
                &path,
                &sigil::container::TidyOpts {
                    dry_run,
                    pass: pass.as_deref(),
                    identities: &identities,
                    fault: None,
                },
            )?;
            json_extra(&format!(",\"report\":{}", report.to_json()));
            if HUMAN_TO_STDERR.load(std::sync::atomic::Ordering::Relaxed) {
                eprint!("{}", report.render());
            } else {
                print!("{}", report.render());
            }
        }
        Cmd::Doctor {
            path,
            json,
            fix,
            quick,
            scrub,
            pass,
            pass_file,
            talisman,
            identity,
            temp_age,
        } => {
            if scrub {
                match sigil::scrub::scrub_dir(&path) {
                    Ok(r) => {
                        print!("{}", r.render());
                        std::process::exit(r.exit_code());
                    }
                    Err(e) => {
                        eprintln!("sigil detect --scrub: {e}");
                        std::process::exit(3);
                    }
                }
            }
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            match sigil::doctor::doctor(
                &path,
                &sigil::doctor::DoctorOpts {
                    pass: pass.as_deref(),
                    identities: &identities,
                    quick,
                    fix,
                    temp_age_secs: temp_age,
                },
            ) {
                Ok(r) => {
                    if json {
                        print!("{}", r.to_json());
                    } else {
                        print!("{}", r.render());
                    }
                    std::process::exit(r.exit_code());
                }
                Err(e) => {
                    eprintln!("sigil detect: {e}");
                    std::process::exit(3);
                }
            }
        }
        Cmd::Gc {
            path,
            apply,
            dry_run: _,
            pass,
            pass_file,
            talisman,
            identity,
            temp_age,
            ..
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let r = sigil::gc::gc(
                &path,
                &sigil::gc::GcOpts {
                    apply,
                    pass: pass.as_deref(),
                    identities: &identities,
                    temp_age_secs: temp_age,
                },
            )?;
            json_extra(&format!(",\"report\":{}", r.to_json()));
            if HUMAN_TO_STDERR.load(std::sync::atomic::Ordering::Relaxed) {
                eprint!("{}", r.render());
            } else {
                print!("{}", r.render());
            }
        }
        Cmd::Kit { cmd } => run_kit(cmd)?,
        Cmd::Path {
            input,
            segments,
            into,
            pass,
            pass_file,
            talisman,
            identity,
            ward,
            ward_file,
            depth,
            output,
            pretty,
            json,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let wards = parse_wards(&ward, &ward_file, false)?;
            let mut steps = into;
            steps.extend(segments);
            // Containers: list / address members by their own names (`Sky.sigil`, `notes.txt.sigil`).
            let mut input = input;
            if json && !input.is_file() {
                return Err(format!(
                    "path --json takes a .sg1 file; for {} use `sigil log ls --json`, `sigil detect --json` or `sigil vault versions --json`",
                    input.display()
                )
                .into());
            }
            if !input.is_file() && sigil::seglog::is_log(&input) {
                if pretty {
                    use std::io::IsTerminal;
                    let style = sigil::pretty::Style::from_env(std::io::stdout().is_terminal());
                    let page = sigil::pretty::log::log_page(
                        &input,
                        &sigil::pretty::log::PageOpts {
                            pass: pass.as_deref(),
                            identities: &identities,
                            ..Default::default()
                        },
                    )?;
                    println!("{}", sigil::pretty::log::render_log_page(&page, &style));
                    return Ok(());
                }
                print!("{}", sigil::seglog::list(&input)?.render());
                return Ok(());
            }
            if !input.is_file() {
                if let Some(sky) = sigil::names::sky_dir(&input) {
                    let entries = sigil::names::sky_entries(&sky, pass.as_deref(), &identities)?;
                    let first = steps
                        .first()
                        .map(|s| s.trim().trim_start_matches("./").to_string());
                    match first
                        .as_deref()
                        .and_then(|f| entries.iter().find(|e| e.name == f))
                    {
                        Some(e) => {
                            input = e.star.clone().ok_or_else(|| {
                                format!("star for {} is missing (see `sigil detect`)", e.name)
                            })?;
                            steps.remove(0);
                        }
                        None => {
                            let prefix = first.unwrap_or_default();
                            if !prefix.is_empty()
                                && !entries.iter().any(|e| e.name.starts_with(&prefix))
                            {
                                return Err(format!("nothing named {prefix:?} on the list").into());
                            }
                            print!("{}", sigil::names::render_sky(&sky, &entries, &prefix));
                            return Ok(());
                        }
                    }
                } else if let Some(vdir) = sigil::names::vault_dir(&input) {
                    match steps.first().map(|s| sigil::names::parse_version_ref(s)) {
                        None => {
                            print!("{}", sigil::names::render_vault(&vdir)?);
                            return Ok(());
                        }
                        Some(Some(n)) => {
                            input = sigil::names::version_seal(&vdir, n)?;
                            steps.remove(0);
                        }
                        Some(None) => {
                            return Err(format!(
                                "{:?} is not a version (try v1, @2, or notes.txt@v3)",
                                steps[0]
                            )
                            .into());
                        }
                    }
                }
            }
            let mut view =
                path_walk_keys(&input, &steps, pass.as_deref(), &wards, depth, &identities)?;
            if pretty {
                use std::io::IsTerminal;
                let style = sigil::pretty::Style::from_env(std::io::stdout().is_terminal());
                // Condition comes from the same Scry verdicts `sigil scry` prints;
                // only the outer file (no breadcrumb) is checked.
                let mut extra = sigil::pretty::Extra::default();
                let mark_scry = if steps.is_empty() && view.kind == sigil::NestKind::Mark {
                    sigil::scry_path_checked(&input).ok()
                } else {
                    None
                };
                if let Some((text, bad)) = &mark_scry {
                    let line = text.lines().next().unwrap_or_default();
                    extra.health = sigil::pretty::health_from_mark_scry(line, bad.as_deref());
                    extra.scry_line = Some(line);
                }
                if steps.is_empty() && view.kind == sigil::NestKind::DirPack {
                    if let Ok((text, bad)) =
                        sigil::scry_dir_checked(&input, pass.as_deref(), &[], &identities)
                    {
                        extra.health =
                            Some(sigil::pretty::health_from_dir_scry(&text, bad.as_deref()));
                    }
                }
                // Same structured verdict as `scry --json` (Scry + detect), for the outer
                // file; a work pack or an item inside the file gets it too.
                let full = sigil::status::scry_status_path(&input).ok();
                if steps.is_empty() && view.kind == sigil::NestKind::Work {
                    extra.pack = full.as_ref().and_then(|st| st.pack.clone());
                    if extra.pack.as_ref().is_some_and(|p| p.orig_len.is_none()) {
                        // Name and size live inside the lock: open them with the key, or
                        // say they are hidden (never the placeholder name).
                        let label =
                            sigil::status::pack_hidden_label(&input, pass.as_deref(), &identities);
                        extra.pack_size = label.as_ref().map(|(_, n)| *n);
                        view.payload_name = Some(
                            label
                                .map(|(name, _)| name)
                                .unwrap_or_else(|| "hidden (needs key)".into()),
                        );
                    }
                }
                let status = full.as_ref().map(sigil::pretty::health_from_status);
                extra.health = sigil::pretty::worse(extra.health.take(), status);
                extra.outer = !steps.is_empty() && extra.health.is_some();
                // The badge must not read as a plain "healthy" when the file has an
                // identity-key recipient list, which these checks do not authenticate.
                extra.recipient_caveat = steps.is_empty() && sigil::recipient_list_caveat(&input);
                println!("{}", sigil::pretty::render_path_view(&view, &extra, &style));
            } else if json {
                json_extra(&format!(",\"view\":{}", view.to_json()));
            } else {
                println!("{}", view.format());
            }
            if let Some(dest) = output {
                let (written, trail) = path_extract_keys(
                    &input,
                    &steps,
                    &dest,
                    pass.as_deref(),
                    &wards,
                    depth,
                    &identities,
                )?;
                say!(
                    "extracted {} → {} (outer .sg1 unchanged)",
                    trail.join(" → "),
                    written.display()
                );
            }
        }
        Cmd::Vault { cmd } => run_vault(cmd)?,
        Cmd::IdentityTool { cmd } => run_identity(cmd)?,
        Cmd::Mount {
            input,
            mountpoint,
            pass,
            pass_file,
            talisman,
            identity,
            ward,
            ward_file,
            vault,
            export_dir,
            writable,
            mine,
            names,
            json: _,
        } => {
            sigil::shared::refuse_if_shared(&input, "mount")?;
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let pass = match pass {
                Some(p) => Some(p),
                None => match std::env::var("SIGIL_WARD") {
                    Ok(s) if !s.trim().is_empty() => Some(s),
                    _ => None,
                },
            };
            let wards = parse_wards(&ward, &ward_file, false)?;
            let locked = sigil::run_mount_view_names(
                &input,
                &mountpoint,
                pass.as_deref(),
                &wards,
                vault,
                export_dir.as_deref(),
                &identities,
                writable,
                mine,
                names,
            )?;
            if export_dir.is_some() && !locked.is_empty() {
                use std::io::Write;
                let _ = std::io::stdout().flush();
                // `exit` skips destructors: wipe the secret keys first.
                drop(identities);
                std::process::exit(7);
            }
        }
        Cmd::Umount {
            mountpoint,
            json: _,
        } => {
            umount_path(&mountpoint)?;
            json_extra(&format!(
                ",\"mountpoint\":{}",
                jq(&mountpoint.to_string_lossy())
            ));
            say!("unmounted {}", mountpoint.display());
        }
        Cmd::BenchMds { iters } => {
            let rows = run_bakeoff(iters)?;
            let (report, _keep) = format_bakeoff_report(&rows);
            print!("{report}");
        }
    }
    Ok(())
}

/// Write `bytes` to `output` through the output guard: refused when `output` is already
/// there (unless `force`) or is one of `inputs`; written to a private work path, then placed.
/// Default `-o` for inscribe: the input's file name plus `.sg1`, in the input's folder
/// (`photo.jpg` → `photo.jpg.sg1`, `album/` → `album.sg1`). Keeping the whole name avoids
/// two inputs (`photo.jpg`, `photo.png`) sharing one default. Data on stdin needs `-o`.
fn default_seal_output(input: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if input.as_os_str() == "-" {
        return Err(
            "seal writes a Sigil file: give -o PATH (stdout output is not supported)".into(),
        );
    }
    let name = input.file_name().ok_or_else(|| {
        format!(
            "cannot pick an output name for {}; give one with -o, for example: sigil inscribe -o out.sg1 {}",
            input.display(),
            sigil::mend_out::shell_word(&input.display().to_string())
        )
    })?;
    let mut file = name.to_os_string();
    file.push(".sg1");
    Ok(input.with_file_name(file))
}

/// Default `-o` for unseal, next to the archive: the file name stored in it when that is
/// a plain, visible name (no folders, no control characters, not hidden with a leading
/// dot), else the archive's name without `.sg1`. A Tome restores into a folder named after
/// the archive. A constellation needs `-o`. The output guard then refuses a name that is
/// taken, so the default never replaces anything.
fn default_unseal_output(input: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let need_o = |why: &str| -> Box<dyn std::error::Error> {
        format!(
            "{why}; give a name with -o, for example: sigil unseal -o restored {}",
            sigil::mend_out::shell_word(&input.display().to_string())
        )
        .into()
    };
    if is_constellation_input(input) {
        return Err(need_o("a constellation restores into a folder you choose"));
    }
    let stem = input
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".sg1"))
        .filter(|n| plain_visible_name(n))
        .map(str::to_string);
    // Reading the stored name loads a single-seal file whole: only do that for a size a
    // single seal can have (a large file is a work pack, whose name is read from its head).
    const NAME_READ_MAX: u64 = 64 * 1024 * 1024;
    let small_or_pack =
        fs::metadata(input).is_ok_and(|m| m.len() <= NAME_READ_MAX) || sigil::is_work_pack(input);
    let chosen = if input.is_file() && small_or_pack && !is_dir_pack(input) {
        let stored = sigil::suggested_output_name(input);
        if plain_visible_name(&stored) && stored != "payload.bin" && stored != "recovered.bin" {
            Some(stored)
        } else {
            stem
        }
    } else {
        stem
    };
    let name = chosen.ok_or_else(|| {
        need_o(&format!(
            "cannot pick an output name for {} (it does not end in .sg1 and holds no usable name)",
            input.display()
        ))
    })?;
    Ok(input.with_file_name(name))
}

/// A name that is safe and unsurprising as a default output: one path component, not
/// empty, not `.` / `..`, not hidden (leading dot), no control or invisible characters.
fn plain_visible_name(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with('.')
        && !n.contains(['/', '\\'])
        && n.len() <= 255
        && sigil::shown::name(n) == n
}

fn write_guarded(
    output: &Path,
    bytes: &[u8],
    inputs: &[&Path],
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut outs = sigil::out_guard::Outputs::new(inputs, force);
    let work = outs.add(output)?;
    fs::write(&work, bytes)?;
    outs.place()?;
    Ok(())
}

fn write_atomic_secret(
    dest: &Path,
    w: &sigil::passkey::Wrapped,
) -> Result<(), Box<dyn std::error::Error>> {
    write_atomic_secret_bytes(dest, &w.to_bytes())
}

/// Owner-only temp file beside `dest`, then rename over it.
fn write_atomic_secret_bytes(dest: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let mut tmp = dest.as_os_str().to_os_string();
    tmp.push(".sigil-tmp");
    let tmp = PathBuf::from(tmp);
    sigil::write_secret_file(&tmp, bytes)?;
    fs::rename(&tmp, dest)?;
    Ok(())
}

fn run_identity(cmd: IdentityCmd) -> Result<(), Box<dyn std::error::Error>> {
    use sigil::passkey::{default_authenticator, is_wrapped, Wrapped};
    match cmd {
        IdentityCmd::Protect {
            input,
            output,
            in_place,
            passkey: _,
            rp_id,
            no_uv,
            pass,
            pass_file,
            json: _,
        } => {
            let raw = zeroize::Zeroizing::new(fs::read(&input)?);
            if is_wrapped(&raw) {
                return Err(
                    "already passkey-protected; use `identity add-passkey` for a backup key".into(),
                );
            }
            if sigil::passid::is_pass_protected(&raw) {
                return Err(
                    "already passphrase-protected; run `sigil identity unprotect` first to change how it is locked"
                        .into(),
                );
            }
            let id = Identity::load(&input)?;
            if let Some(pw) = pass.or(pass_file).map(zeroize::Zeroizing::new) {
                let bytes = sigil::passid::protect(&id, pw.as_bytes())?;
                // Prove the new file opens (full unlock) before anything is replaced.
                let back = sigil::passid::unlock(&bytes, pw.as_bytes())?;
                if back.public().x25519_pk != id.public().x25519_pk {
                    return Err(
                        "protected copy did not open to the same identity; nothing was written"
                            .into(),
                    );
                }
                let dest = if in_place {
                    input.clone()
                } else {
                    output.ok_or("give -o OUTPUT or --in-place")?
                };
                write_atomic_secret_bytes(&dest, &bytes)?;
                json_extra(",\"protection\":\"passphrase\"");
                say!("protected → {}  (passphrase, Argon2id)", dest.display());
                if !in_place {
                    say!("the plain copy {} still exists — delete it (shred -u) once you've tested the new file", input.display());
                }
                say!("keep the passphrase safe: without it this identity cannot be opened (there is no reset)");
                return Ok(());
            }
            let mut auth = default_authenticator()?;
            let w = Wrapped::protect(&id, auth.as_mut(), &rp_id, !no_uv)?;
            // Prove the new file opens before anything is replaced.
            Wrapped::parse(&w.to_bytes())?.unlock(auth.as_mut())?;
            let dest = if in_place {
                input.clone()
            } else {
                output.unwrap()
            };
            write_atomic_secret(&dest, &w)?;
            say!(
                "protected → {}  ({}, rp {})",
                dest.display(),
                if w.slots[0].uv {
                    "PIN/UV"
                } else {
                    "touch only"
                },
                rp_id
            );
            if !in_place {
                say!("the plain copy {} still exists — delete it (shred -u) once you've tested the new file", input.display());
            }
            say!(
                "add a backup key: sigil identity add-passkey {}",
                dest.display()
            );
        }
        IdentityCmd::AddPasskey {
            input,
            rp_id,
            no_uv,
            json: _,
        } => {
            let mut w = Wrapped::load(&input)?;
            let mut unlock = default_authenticator()?;
            let mut new_auth = default_authenticator()?;
            eprintln!(
                "passkey: unlock with an existing key first; then plug in the new key when asked"
            );
            w.add_slot(unlock.as_mut(), new_auth.as_mut(), &rp_id, !no_uv)?;
            write_atomic_secret(&input, &w)?;
            say!(
                "added passkey slot #{} → {}",
                w.slots.len() - 1,
                input.display()
            );
        }
        IdentityCmd::RemovePasskey {
            input,
            slot,
            json: _,
        } => {
            let mut w = Wrapped::load(&input)?;
            w.remove_slot(slot)?;
            write_atomic_secret(&input, &w)?;
            say!("removed passkey slot #{slot}; {} left", w.slots.len());
        }
        IdentityCmd::Unprotect {
            input,
            output,
            json: _,
        } => {
            let id = load_identity(&input)?;
            id.write(&output)?;
            say!(
                "plain identity → {}  (owner-only; anyone with this file can open your seals)",
                output.display()
            );
        }
        IdentityCmd::ExportPublic {
            input,
            output,
            json: _,
        } => {
            let public = sigil::export_public_identity(&input)?;
            let bytes = public.to_bytes();
            use std::io::Write;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output)
                .map_err(|e| format!("{}: {e} (nothing written)", output.display()))?;
            let written = f.write_all(&bytes).and_then(|()| {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    f.set_permissions(fs::Permissions::from_mode(0o644))?;
                }
                Ok(())
            });
            if let Err(e) = written {
                drop(f);
                let _ = fs::remove_file(&output);
                return Err(format!("{}: {e}", output.display()).into());
            }
            json_extra(&format!(
                ",\"public\":{}",
                jq(&output.display().to_string())
            ));
            say!("public → {}", output.display());
        }
        IdentityCmd::Info { input, json: _ } => {
            let raw = fs::read(&input)?;
            if is_wrapped(&raw) {
                let d = Wrapped::parse(&raw)?.describe();
                json_extra(&format!(
                    ",\"kind\":\"passkey-protected\",\"report\":{}",
                    jq(&d)
                ));
                say_raw!("{d}");
            } else if sigil::passid::is_pass_protected(&raw) {
                let i = sigil::passid::inspect(&raw)?;
                let kind = format!(
                    "passphrase-protected identity (SGKP v{}, Argon2id m={} KiB t={} p={})",
                    sigil::passid::SGKP_VERSION,
                    i.kdf.m_kib,
                    i.kdf.t,
                    i.kdf.p
                );
                json_extra(&format!(
                    ",\"kind\":\"passphrase-protected\",\"report\":{},\"x25519\":\"{}\",\"ed25519\":\"{}\"",
                    jq(&kind),
                    hex32(&i.public.x25519_pk),
                    hex32(&i.public.ed25519_pk)
                ));
                say!(
                    "{kind}\n  x25519 {}\n  ed25519 {}",
                    hex32(&i.public.x25519_pk),
                    hex32(&i.public.ed25519_pk)
                );
            } else {
                let pk = sigil::PublicIdentity::load(&input)?;
                let kind = if raw.len() > 4 && raw[0..4] == sigil::ID_MAGIC {
                    match raw[4] {
                        1 => "plain identity (.sgk v1, unprotected)",
                        2 => "plain identity (.sgk v2 imported, unprotected)",
                        _ => "identity (unknown version)",
                    }
                } else {
                    "public key"
                };
                json_extra(&format!(
                    ",\"kind\":{},\"x25519\":\"{}\",\"ed25519\":\"{}\"",
                    jq(kind),
                    hex32(&pk.x25519_pk),
                    hex32(&pk.ed25519_pk)
                ));
                say!(
                    "{kind}\n  x25519 {}\n  ed25519 {}",
                    hex32(&pk.x25519_pk),
                    hex32(&pk.ed25519_pk)
                );
            }
        }
    }
    Ok(())
}

fn run_vault(cmd: VaultCmd) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        VaultCmd::Track {
            path,
            mode,
            pass,
            pass_file,
            talisman,
            to,
            ward,
            ward_file,
            shared,
            identity,
            no_write_rights,
            json,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let recipients = load_recipients(&to)?;
            let wards = parse_wards(&ward, &ward_file, true)?;
            let sealed = shared && !recipients.is_empty();
            if no_write_rights && !sealed {
                return Err("--no-write-rights is only for a sealed shared-file vault (--shared --to); nothing was written".into());
            }
            if identity.is_some() && !sealed {
                return Err("--identity on vault track is only for a sealed shared-file vault (--shared --to); nothing was written".into());
            }
            if sealed && identity.is_none() && !no_write_rights {
                return Err("a sealed shared-file vault turns write rights on at track: add --identity KEY.sgk, or pass --no-write-rights; nothing was written".into());
            }
            let signer = identity.as_deref().map(load_identity).transpose()?;
            let report = if shared {
                if let Some(id) = &signer {
                    sigil::vault_track_shared_rights(
                        &path,
                        mode.into(),
                        pass.as_deref(),
                        &recipients,
                        &wards,
                        id,
                    )?
                } else {
                    sigil::vault_track_shared(
                        &path,
                        mode.into(),
                        pass.as_deref(),
                        &recipients,
                        &wards,
                    )?
                }
            } else {
                vault_track_ex(&path, mode.into(), pass.as_deref(), &recipients, &wards)?
            };
            if json {
                json_extra(&format!(
                    ",\"version\":{},\"size\":{},\"sha256\":\"{}\"",
                    report.version,
                    report.size,
                    hex32(&report.digest)
                ));
            }
            say!(
                "vault track → {}  v{}  {} bytes  digest={}",
                report.vault_dir.display(),
                report.version,
                report.size,
                &hex32(&report.digest)[..12]
            );
            if !recipients.is_empty() {
                say!(
                    "encrypt-to {} recipient{}",
                    recipients.len(),
                    if recipients.len() == 1 { "" } else { "s" }
                );
            }
            // A sealed vault's status needs the reader's key, which track does not take.
            if !sigil::shared::is_sealed_codex(&report.vault_dir) {
                say!("{}", vault_format_status(&vault_status(&path)?));
            }
        }
        VaultCmd::Status {
            path,
            json,
            details,
            identity,
            pass_file,
        } => {
            let identities = load_identities(&identity)?;
            sigil::vault_check_limits_readonly(
                &path,
                sigil::VaultLimitScope::Upto(None),
                pass_file.as_deref(),
                &identities,
                &[],
                "",
            )?;
            let st = sigil::vault_status_keys(&path, &identities)?;
            if json {
                json_extra(&format!(",\"status\":{}", st.to_json()));
            }
            if st.drift == sigil::VaultDrift::MissingVault {
                // Not tracked is an answer a script must not mistake for "all fine".
                return Err(hinted_err(
                    format!("{} is not kept in a vault", path.display()),
                    vec![format!("Start one: sigil vault track {}", path.display())],
                    1,
                ));
            }
            if !json {
                if details {
                    say!("{}", vault_format_status(&st));
                } else {
                    say!("{}", vault_format_status_brief(&st));
                }
            }
        }
        VaultCmd::Commit {
            path,
            from_export,
            mode,
            pass,
            pass_file,
            talisman,
            to,
            ward,
            ward_file,
            force,
            keep,
            cold,
            force_drop,
            json,
            identity,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let recipients = load_recipients(&to)?;
            let wards = parse_wards(&ward, &ward_file, true)?;
            let signer = identity.as_deref().map(load_identity).transpose()?;
            let (report, status_path) = if let Some(export) = from_export {
                if keep.is_some() {
                    if let Some(live) = sigil::VaultDirtyMeta::read(&export)?.live {
                        if sigil::vault_access_report(&live, None).is_ok_and(|r| r.on) {
                            return Err(KEEP_REFUSED.into());
                        }
                    }
                }
                let report = sigil::vault_commit_from_export_signed(
                    &export,
                    mode.into(),
                    pass.as_deref(),
                    force,
                    &recipients,
                    &wards,
                    signer.as_ref(),
                )?;
                let meta = sigil::VaultDirtyMeta::read(&export)?;
                let live = meta
                    .live
                    .ok_or("dirty export missing live= (not vault-tracked)")?;
                (report, live)
            } else {
                let path = path.ok_or("vault commit needs a live path, or --from-export DIR")?;
                if (keep.is_some() || cold.is_some() || force_drop)
                    && sigil::shared::detect(&path).is_some()
                {
                    return Err("--keep, --cold and --force-drop are not available for a shared-file vault yet".into());
                }
                if keep.is_some() && sigil::vault_access_report(&path, None).is_ok_and(|r| r.on) {
                    return Err(KEEP_REFUSED.into());
                }
                let report = sigil::vault_commit_signed(
                    &path,
                    mode.into(),
                    pass.as_deref(),
                    force,
                    &recipients,
                    &wards,
                    signer.as_ref(),
                )?;
                (report, path)
            };
            if json {
                json_extra(&format!(
                    ",\"version\":{},\"size\":{},\"sha256\":\"{}\",\"skipped\":{}",
                    report.version,
                    report.size,
                    hex32(&report.digest),
                    report.skipped
                ));
                if let (Some(by), Some(head)) = (report.signed_by, report.head) {
                    json_extra(&format!(
                        ",\"signed_by\":\"{}\",\"head\":\"{}\"",
                        hex32(&by),
                        hex32(&head)
                    ));
                }
            }
            if let (Some(by), Some(head)) = (report.signed_by, report.head) {
                say!("signed by {}  head {}", hex32(&by), hex32(&head));
            }
            if report.skipped {
                say!(
                    "vault commit skipped (matches tip v{})  digest={}",
                    report.version,
                    &hex32(&report.digest)[..12]
                );
            } else {
                say!(
                    "vault commit → v{}  {} bytes  digest={}",
                    report.version,
                    report.size,
                    &hex32(&report.digest)[..12]
                );
            }
            if let Some(note) = &report.note {
                say!("note: {note}");
            }
            if !report.skipped {
                let effective = vault_get_recipients(&status_path)?;
                if !effective.is_empty() {
                    say!(
                        "encrypt-to {} recipient{}{}",
                        effective.len(),
                        if effective.len() == 1 { "" } else { "s" },
                        if recipients.is_empty() {
                            " (remembered)"
                        } else {
                            " (now remembered)"
                        }
                    );
                }
            }
            // Explicit --keep, or chart light policy: prune after a real commit.
            if !report.skipped {
                if let Some(p) =
                    vault_maybe_prune_after_commit(&status_path, keep, cold.as_deref(), force_drop)?
                {
                    if !p.removed.is_empty() {
                        let where_cold = p
                            .cold_dir
                            .as_ref()
                            .map(|d| format!("  cold={}", d.display()))
                            .unwrap_or_default();
                        say!(
                            "pruned v{{{}}}  kept={}{}",
                            p.removed
                                .iter()
                                .map(|n| n.to_string())
                                .collect::<Vec<_>>()
                                .join(","),
                            p.kept,
                            where_cold
                        );
                    }
                }
            }
            let status_ids: &[sigil::Identity] = signer.as_slice();
            say!(
                "{}",
                vault_format_status(&sigil::vault_status_keys(&status_path, status_ids)?)
            );
        }
        VaultCmd::Export {
            path,
            version,
            output,
            json,
            identity,
            pass_file,
        } => {
            sigil::vault_check_limits(
                &path,
                sigil::VaultLimitScope::Upto(version),
                pass_file.as_deref(),
                &load_identities(&identity)?,
                &[],
                "; nothing was written",
            )?;
            let r = sigil::vault_export(&path, version, &output)?;
            if json {
                json_extra(&format!(
                    ",\"version\":{},\"size\":{},\"output\":{}",
                    r.version,
                    r.size,
                    jq(&r.out.to_string_lossy())
                ));
            }
            say!(
                "vault export → {}  v{}  {} bytes",
                r.out.display(),
                r.version,
                r.size
            );
        }
        VaultCmd::Versions {
            path,
            json,
            identity,
            pass_file,
        } => {
            sigil::vault_check_limits_readonly(
                &path,
                sigil::VaultLimitScope::All,
                pass_file.as_deref(),
                &load_identities(&identity)?,
                &[],
                "",
            )?;
            let c = vault_list_versions(&path)?;
            if json {
                json_extra(&format!(",\"chart\":{}", c.to_json()));
            } else {
                say_raw!("{}", vault_format_versions(&c));
            }
        }
        VaultCmd::Restore {
            path,
            version,
            pass,
            pass_file,
            talisman,
            identity,
            ward,
            ward_file,
            force,
            json,
            mine,
            output,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let wards = parse_wards(&ward, &ward_file, false)?;
            if mine {
                let out = output.ok_or("--mine needs -o FOLDER")?;
                let (n, got, locked) = sigil::vault_restore_mine(
                    &path,
                    version,
                    pass.as_deref(),
                    &identities,
                    &wards,
                    &out,
                )?;
                for p in &locked {
                    eprintln!("locked: {} (no key for this file)", sigil::shown::name(p));
                }
                say!(
                    "restored v{n}: {} → {}{}",
                    sigil::pretty::count(got as u64, "file", "files"),
                    out.display(),
                    if locked.is_empty() {
                        String::new()
                    } else {
                        format!(" ({} locked)", locked.len())
                    }
                );
                if !locked.is_empty() {
                    use std::io::Write;
                    let _ = std::io::stdout().flush();
                    // `exit` skips destructors: wipe the secret keys first.
                    drop(identities);
                    std::process::exit(7);
                }
                return Ok(());
            }
            let report =
                vault_restore_ex(&path, version, pass.as_deref(), &identities, &wards, force)?;
            if let Some(v) = report.saved_first {
                say!(
                    "{} had unsaved edits: saved them first as v{v} (get them back with: sigil vault restore --version {v} {})",
                    report.path.display(),
                    report.path.display()
                );
            }
            if json {
                json_extra(&format!(
                    ",\"version\":{},\"size\":{},\"sha256\":\"{}\",\"mended\":{},\"saved_first\":{}",
                    report.version,
                    report.size,
                    hex32(&report.digest),
                    report.mended,
                    report
                        .saved_first
                        .map_or_else(|| "null".to_string(), |v| v.to_string())
                ));
            }
            say!(
                "vault restore → {}  v{}  {} bytes  digest={}{}",
                report.path.display(),
                report.version,
                report.size,
                &hex32(&report.digest)[..12],
                if report.mended { "  (mended seal)" } else { "" }
            );
            say!(
                "{}",
                vault_format_status(&sigil::vault_status_keys(&path, &identities)?)
            );
        }
        VaultCmd::Prune {
            path,
            keep,
            cold,
            force_drop,
            cold_here,
            json,
        } => {
            let cold = if cold_here {
                Some(sigil::vault_cold_here(&path)?)
            } else {
                cold
            };
            let p = vault_prune_with(&path, keep, cold.as_deref(), force_drop)?;
            let removed = if p.removed.is_empty() {
                "(none)".to_string()
            } else {
                p.removed
                    .iter()
                    .map(|n| format!("v{n}"))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let where_cold = p
                .cold_dir
                .as_ref()
                .map(|d| format!("  cold={}", d.display()))
                .unwrap_or_default();
            if json {
                json_extra(&format!(
                    ",\"kept\":{},\"tip\":{},\"removed\":[{}]",
                    p.kept,
                    p.tip,
                    p.removed
                        .iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            say!(
                "vault prune kept={} tip=v{} removed={}{}",
                p.kept,
                p.tip,
                removed,
                where_cold
            );
            say_raw!("{}", vault_format_versions(&vault_list_versions(&path)?));
        }
        VaultCmd::Remove {
            path,
            version,
            cold,
            cold_here,
            force_drop,
            dry_run,
            json,
        } => {
            let cold = if cold_here {
                Some(sigil::vault_cold_here(&path)?)
            } else {
                cold
            };
            let r =
                sigil::vault_remove_version(&path, version, cold.as_deref(), force_drop, dry_run)?;
            if json {
                json_extra(&format!(
                    ",\"removed\":{},\"tip\":{},\"remaining\":{},\"dry_run\":{}",
                    r.removed, r.tip, r.remaining, r.dry_run
                ));
            }
            say!(
                "{}vault remove v{} tip=v{} remaining={}{}",
                if r.dry_run { "dry run: would " } else { "" },
                r.removed,
                r.tip,
                r.remaining,
                r.cold_dir
                    .as_ref()
                    .map(|d| format!("  cold={}", d.display()))
                    .unwrap_or_default()
            );
            if !r.dry_run {
                say_raw!("{}", vault_format_versions(&vault_list_versions(&path)?));
            }
        }
        VaultCmd::Recipients {
            path,
            to,
            clear,
            json: _,
        } => {
            if clear {
                vault_set_recipients(&path, &[])?;
                say!("vault recipients cleared — future versions are not encrypt-to (existing seals unchanged)");
            } else if !to.is_empty() {
                let rs = load_recipients(&to)?;
                vault_set_recipients(&path, &rs)?;
            }
            say_raw!("{}", vault_format_recipients(&vault_get_recipients(&path)?));
        }
        VaultCmd::Retention {
            path,
            full,
            light,
            keep,
            json: _,
        } => {
            if full {
                let p = vault_set_retention(&path, VaultRetention::Full)?;
                say!("vault retention → {}", vault_format_retention(p));
            } else if light {
                let k = keep.ok_or("light retention needs --keep N (≥ 1)")?;
                if k == 0 {
                    return Err("light --keep must be ≥ 1".into());
                }
                let p = vault_set_retention(&path, VaultRetention::Light { keep: k })?;
                say!("vault retention → {}", vault_format_retention(p));
            } else if keep.is_some() {
                return Err("pass --light with --keep N, or --full".into());
            } else {
                let p = vault_get_retention(&path)?;
                say!("vault {}  {}", path.display(), vault_format_retention(p));
            }
            say_raw!("{}", vault_format_versions(&vault_list_versions(&path)?));
        }
        VaultCmd::Access {
            path,
            start,
            add_writer,
            add_admin,
            remove,
            add_reader,
            remove_reader,
            limit_writer,
            unlimit_writer,
            rotate_key,
            identity,
            pin,
            json,
        } => {
            let changing = !add_writer.is_empty()
                || !add_admin.is_empty()
                || !remove.is_empty()
                || !add_reader.is_empty()
                || !remove_reader.is_empty()
                || !limit_writer.is_empty()
                || !unlimit_writer.is_empty()
                || rotate_key;
            if pin.is_some() && (start || changing) {
                return Err(
                    "--pin checks only; run it without --start / --add-* / --remove".into(),
                );
            }
            let report = if start || changing {
                let id = identity
                    .as_deref()
                    .ok_or("--identity YOUR.sgk is needed: it signs the change (an admin's key)")?;
                let id = load_identity(id)?;
                let mut report = None;
                if start {
                    report = Some(sigil::vault_access_start(&path, &id)?);
                }
                if changing {
                    let mut changes = Vec::new();
                    for k in &add_writer {
                        changes.push(sigil::VaultAccessChange::AddWriter(resolve_recipient(k)?));
                    }
                    for k in &add_admin {
                        changes.push(sigil::VaultAccessChange::AddAdmin(resolve_recipient(k)?));
                    }
                    for k in &remove {
                        changes.push(sigil::VaultAccessChange::Remove(resolve_recipient(k)?));
                    }
                    for (p, k) in parse_readers_for(&add_reader)? {
                        changes.push(sigil::VaultAccessChange::AddReader(p, k));
                    }
                    for (p, k) in parse_readers_for(&remove_reader)? {
                        changes.push(sigil::VaultAccessChange::RemoveReader(p, k));
                    }
                    for (p, k) in parse_readers_for(&limit_writer)? {
                        changes.push(sigil::VaultAccessChange::LimitWriter(p, k));
                    }
                    for (p, k) in parse_readers_for(&unlimit_writer)? {
                        changes.push(sigil::VaultAccessChange::UnlimitWriter(p, k));
                    }
                    if rotate_key {
                        changes.push(sigil::VaultAccessChange::RotateKey);
                    }
                    report = Some(sigil::vault_access_change(&path, &id, &changes)?);
                }
                report.ok_or("nothing to change")?
            } else {
                sigil::vault_access_report(&path, pin.as_deref())?
            };
            if json {
                json_extra(&format!(",\"access\":{}", report.to_json()));
            } else {
                say_raw!("{}", sigil::vault_format_access(&report));
            }
        }
    }
    Ok(())
}

fn run_kit(cmd: KitCmd) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        KitCmd::Place {
            input,
            output,
            drives,
            ..
        } => {
            let data = fs::read(&input)?;
            let report = place_kit(&data, &output, drives)?;
            json_extra(&format!(
                ",\"drives\":{},\"pieces\":{},\"per_drive\":[{}],\"star\":{}",
                report.drives,
                report.pieces,
                report
                    .per_drive
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                jq(&report.star_id)
            ));
            say!(
                "Frost Rune → {}  drives={} pieces={} ({} each) star={}",
                output.display(),
                report.drives,
                report.pieces,
                report
                    .per_drive
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join("/"),
                &report.star_id[..8.min(report.star_id.len())],
            );
            say!("copy each usb-* folder to its own stick. Lose one stick → sigil frost mend");
            warn_if_unlocked_pieces(&data, "one of these drives");
        }
        KitCmd::Mend { input, output, .. } => {
            let healed = mend_kit(&input).map_err(|e| {
                let s = e.to_string();
                if !sigil::recovery::is_pieces_short(&s) {
                    return Box::<dyn std::error::Error>::from(e);
                }
                let none = sigil::recovery::is_no_drives(&s);
                let hints = sigil::recovery::hints(
                    sigil::recovery::ArchiveKind::Single,
                    &sigil::recovery::Situation::DrivesShort { none },
                    &input,
                );
                hinted_err(
                    format!("Not enough Frost Rune pieces to rebuild: {s} (nothing was written)"),
                    hints,
                    2,
                )
            })?;
            let n = healed.len();
            fs::write(&output, &healed)?;
            say!("frost mend {n} bytes → {}", output.display());
        }
    }
    Ok(())
}

/// Warning for `frost place` / `scatter` / `deluge` / Channel mana when the archive has no
/// Ward (no passphrase and no encrypt-to key): each piece or packet can show the name and
/// parts of the data.
const UNLOCKED_PIECES_WARNING: &str = "this archive is not locked. Anyone holding just {who} \
can read parts of it and see its name. To keep it private, seal it again with a passphrase \
(--pass -) or with --to KEY, and spread that copy instead.";

/// After pieces were written: say on stderr (and in the `--json` line) whether the archive
/// is locked. A label that cannot be read counts as not locked, so the warning is never
/// skipped by mistake. Only adds output; the result and exit code stay the same.
fn warn_if_unlocked_pieces(data: &[u8], who: &str) {
    let locked = sigil::locate_header(data).is_ok_and(|(h, _, _)| h.encrypted());
    if locked {
        json_extra(",\"locked\":true");
        return;
    }
    let msg = UNLOCKED_PIECES_WARNING.replace("{who}", who);
    json_extra(&format!(",\"locked\":false,\"warning\":{}", jq(&msg)));
    eprintln!("warning: {msg}");
}

/// Pin the trusted signer named by `--signer` for the attestation checks that follow.
fn pin_signer(spec: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    let pk = spec.map(parse_signer).transpose()?;
    sigil::set_trusted_signer(pk);
    Ok(())
}

fn signer_exit(msg: String, exit_code: i32) -> Box<dyn std::error::Error> {
    Box::new(HintedError {
        msg,
        hints: Vec::new(),
        exit_code,
    })
}

/// After `verify` or `scry` succeeded: a detached .sig that does not check out fails (exit 1).
/// A signature by a key other than `--signer` exits 9. `--signer` without a .sig exits 10.
/// A signature that checks out with no trusted key given is NOT trusted and exits 8.
/// The JSON result gets `signer` and `signer_trusted` whenever a signature checks out.
fn signer_verdict(input: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let trusted = sigil::trusted_signer();
    if !input.is_file() && trusted.is_none() {
        return Ok(());
    }
    let a = if input.is_file() {
        sigil::check_attestation(input, trusted.as_ref())?
    } else {
        // A directory has no detached signature of its own: a pinned check fails closed.
        match trusted {
            Some(expected) => sigil::Attestation::Missing { expected },
            None => return Ok(()),
        }
    };
    match &a {
        sigil::Attestation::None => Ok(()),
        sigil::Attestation::Failed(_) => Err(signer_exit(a.line(), 1)),
        sigil::Attestation::Missing { .. } => {
            Err(signer_exit(a.line(), sigil::EXIT_SIGNATURE_MISSING))
        }
        sigil::Attestation::Mismatch { signer, .. } => {
            json_extra(&format!(
                ",\"signer\":{},\"signer_trusted\":false",
                jq(&hex::encode(signer))
            ));
            Err(signer_exit(a.line(), sigil::EXIT_SIGNER_MISMATCH))
        }
        sigil::Attestation::Valid { signer, trusted } => {
            json_extra(&format!(
                ",\"signer\":{},\"signer_trusted\":{}",
                jq(&hex::encode(signer)),
                trusted == &Some(true)
            ));
            if a.untrusted() {
                return Err(Box::new(HintedError {
                    msg: a.line(),
                    hints: vec!["pin the signer: --signer <64-hex public key, .pub or .sgk>".into()],
                    exit_code: sigil::EXIT_SIGNER_UNTRUSTED,
                }));
            }
            Ok(())
        }
    }
}

/// `--signer`: 64-hex Ed25519 public key, or a .pub / .sgk file.
fn parse_signer(spec: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let p = Path::new(spec);
    if p.is_file() {
        // A secret identity is never read through the public-key reader, which does not
        // wipe its buffer. Only the derived public half is kept; the identity is wiped on drop.
        let mut magic = [0u8; 4];
        let is_public = {
            use std::io::Read;
            let mut f = fs::File::open(p)?;
            f.read_exact(&mut magic).is_ok() && magic == sigil::PUB_MAGIC
        };
        if is_public {
            return Ok(sigil::PublicIdentity::load(p)?.ed25519_pk);
        }
        let id = load_identity(p)?;
        let public = id.public().ed25519_pk;
        drop(id);
        return Ok(public);
    }
    // Do not echo the value: someone may have pasted secret key material here.
    let b = hex::decode(spec.trim()).map_err(|_| "--signer: not a file and not hex")?;
    b.try_into()
        .map_err(|_| "--signer hex must be 32 bytes (64 hex chars)".into())
}

/// `90`, `45s`, `30m`, `12h`, `7d`, `2w` → seconds.
fn parse_duration_secs(spec: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let t = spec.trim();
    let (num, mult) = match t.chars().last() {
        Some('s') => (&t[..t.len() - 1], 1),
        Some('m') => (&t[..t.len() - 1], 60),
        Some('h') => (&t[..t.len() - 1], 3600),
        Some('d') => (&t[..t.len() - 1], 86400),
        Some('w') => (&t[..t.len() - 1], 7 * 86400),
        _ => (t, 1),
    };
    let n: u64 = num
        .trim()
        .parse()
        .map_err(|_| format!("bad duration {spec:?}: use e.g. 90, 30m, 12h, 7d, 2w"))?;
    Ok(n.saturating_mul(mult))
}

fn parse_anchor(spec: &str) -> Result<(u64, [u8; 32]), Box<dyn std::error::Error>> {
    let (n, r) = spec
        .split_once(':')
        .ok_or("--anchor needs SEQ:ROOT (as printed by `sigil log ls`)")?;
    let root: [u8; 32] = hex::decode(r.trim())
        .map_err(|_| "--anchor ROOT is not hex")?
        .try_into()
        .map_err(|_| "--anchor ROOT must be 32 bytes (64 hex chars)")?;
    Ok((n.trim().parse()?, root))
}

/// Private staging file for `sigil log read`. Removed when dropped unless it was
/// renamed into place.
struct LogReadPart {
    path: PathBuf,
    file: fs::File,
    linked: bool,
}

impl Drop for LogReadPart {
    fn drop(&mut self) {
        if self.linked {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn log_read_dir(p: &Path) -> PathBuf {
    p.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn log_read_name() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    format!(
        ".sigil-log-read.sigil-part-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

impl LogReadPart {
    fn create(dir: &Path) -> std::io::Result<Self> {
        let path = dir.join(log_read_name());
        let mut o = fs::OpenOptions::new();
        o.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let file = o.open(&path)?;
        Ok(Self {
            path,
            file,
            linked: true,
        })
    }

    /// Staging for stdout, or for an output that is not a regular file.
    fn scratch() -> std::io::Result<Self> {
        let mut part = match Self::create(Path::new(".")) {
            Ok(p) => p,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
                ) =>
            {
                Self::create(&std::env::temp_dir())?
            }
            Err(e) => return Err(e),
        };
        // The open file stays usable after its name is removed, and the system frees
        // its space even if this process is killed.
        #[cfg(unix)]
        {
            fs::remove_file(&part.path)?;
            part.linked = false;
        }
        Ok(part)
    }

    fn reader(&mut self) -> std::io::Result<&mut fs::File> {
        use std::io::Seek as _;
        self.file.seek(std::io::SeekFrom::Start(0))?;
        Ok(&mut self.file)
    }

    /// The regular file to replace, following symbolic links. None for a device,
    /// pipe or other non-regular destination, which is written into directly.
    fn destination(out: &Path) -> Option<PathBuf> {
        match fs::symlink_metadata(out) {
            Ok(m) if m.file_type().is_symlink() => fs::canonicalize(out)
                .ok()
                .filter(|t| fs::metadata(t).is_ok_and(|m| m.is_file())),
            Ok(m) if !m.is_file() => None,
            _ => Some(out.to_path_buf()),
        }
    }

    fn publish(mut self, out: &Path) -> std::io::Result<()> {
        match Self::destination(out) {
            Some(dst) if self.linked && log_read_dir(&self.path) == log_read_dir(&dst) => {
                let perms = match fs::metadata(&dst) {
                    Ok(m) => m.permissions(),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        // A new output file gets the permissions File::create gives.
                        let probe = log_read_dir(&dst).join(log_read_name());
                        let f = fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&probe)?;
                        let perms = f.metadata().map(|m| m.permissions());
                        drop(f);
                        let _ = fs::remove_file(&probe);
                        perms?
                    }
                    Err(e) => return Err(e),
                };
                self.file.set_permissions(perms)?;
                fs::rename(&self.path, &dst)?;
                self.linked = false;
                Ok(())
            }
            Some(dst) => Err(std::io::Error::other(format!(
                "output {} changed while it was being written; nothing was written",
                dst.display()
            ))),
            None => {
                let mut dst = fs::File::create(out)?;
                std::io::copy(self.reader()?, &mut dst)?;
                std::io::Write::flush(&mut dst)
            }
        }
    }
}

fn run_log(cmd: LogCmd) -> Result<(), Box<dyn std::error::Error>> {
    use sigil::seglog;
    match cmd {
        LogCmd::Init {
            path,
            identity,
            segment_keys,
            private_index,
            public_index,
            pad,
            pass,
            pass_file,
            talisman,
            to,
            json,
        } => {
            let pass = pass.or(pass_file);
            let id = identity.as_deref().map(load_identity).transpose()?;
            let mut pass = resolve_pass(pass, talisman)?;
            let mut recipients = load_recipients(&to)?;
            let keyed = pass.is_some() || !recipients.is_empty();
            // Safe by default: a log created with a key gets a private INDEX.
            let private_index = private_index || (keyed && !public_index);
            if public_index {
                eprintln!(
                    "WARNING: --public-index: every entry's file name, size and SHA-256 will be \
                     readable by anyone who can see the log folder (and a guessed file can be \
                     confirmed by hashing it). Leave out --public-index to seal them."
                );
                if keyed {
                    eprintln!(
                        "WARNING: --pass / --to are not used by a public INDEX; give them to each \
                         `log append` / `log add` to encrypt the segments."
                    );
                    pass = None;
                    recipients.clear();
                }
            }
            let log = seglog::init_opts(
                &path,
                &seglog::InitOpts {
                    sign: id.as_ref(),
                    segment_keys,
                    private_index,
                    index_pass: pass.as_deref(),
                    index_to: &recipients,
                    pad,
                },
            )?;
            if json {
                println!(
                    "{{\"format\":\"sigil-log-init=1\",\"ok\":true,\"dir\":{},\"signer\":{},\"segment_keys\":{segment_keys},\"private_index\":{private_index},\"pad\":{pad}}}",
                    jstr(&log.dir.display().to_string()),
                    log.signer
                        .map_or("null".to_string(), |pk| format!("\"{}\"", hex::encode(pk)))
                );
                return Ok(());
            }
            println!(
                "log {}  created ({}{})",
                log.dir.display(),
                match &log.signer {
                    Some(pk) => format!("signed; signer {}", hex::encode(pk)),
                    None => "unsigned: HEAD is a checksum, not a signature (use --identity for authenticity)".to_string(),
                },
                if segment_keys { "; per-segment keys: append with --pass and/or --to to wrap each segment's key, then `sigil log shred` can destroy it" } else { "" }
            );
            if private_index {
                println!("private INDEX: sizes, hashes and file names are sealed; writers and readers need the --pass / --identity the index key was wrapped to");
            } else if !public_index {
                println!("public INDEX: no --pass / --to given, so file names, sizes and SHA-256s are stored in the clear (create the log with --pass or --to to seal them)");
            }
        }
        LogCmd::Append {
            path,
            input,
            mode,
            pass,
            pass_file,
            talisman,
            to,
            identity,
            unlock,
            json,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let recipients = load_recipients(&to)?;
            let id = identity.as_deref().map(load_identity).transpose()?;
            let unlock = load_identities(&unlock)?;
            let data = if input == "-" {
                use std::io::Read;
                let mut b = Vec::new();
                std::io::stdin().lock().read_to_end(&mut b)?;
                b
            } else {
                fs::read(&input)?
            };
            let r = seglog::append(
                &path,
                &data,
                &seglog::AppendOpts {
                    mode: mode.into(),
                    pass: pass.as_deref(),
                    recipients: &recipients,
                    identity: id.as_ref(),
                    unlock: &unlock,
                },
            )?;
            for n in &r.notes {
                eprintln!("note: {n}");
            }
            if json {
                println!(
                    "{{\"format\":\"sigil-log-append=1\",\"ok\":true,\"seq\":{},\"size\":{},\"sealed_bytes\":{},\"sha256\":\"{}\",\"segment\":{},\"root\":\"{}\",\"signed\":{}}}",
                    r.seq,
                    r.size,
                    r.sealed_bytes,
                    hex::encode(r.sha),
                    jstr(&r.segment.display().to_string()),
                    hex::encode(r.root),
                    r.signed
                );
                return Ok(());
            }
            println!(
                "segment {}  {} bytes → {} sealed  sha256 {}…  head {}:{}{}",
                r.seq,
                r.size,
                r.sealed_bytes,
                &hex::encode(r.sha)[..16],
                r.seq,
                hex::encode(r.root),
                if r.signed { "  (signed)" } else { "" }
            );
        }
        LogCmd::Add {
            path,
            dir,
            mode,
            pass,
            pass_file,
            talisman,
            to,
            identity,
            dry_run,
            exclude,
            no_ignore_file,
            cache,
            unlock,
            json,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let recipients = load_recipients(&to)?;
            let id = identity.as_deref().map(load_identity).transpose()?;
            let unlock = load_identities(&unlock)?;
            let r = seglog::add(
                &path,
                &dir,
                &seglog::AddOpts {
                    mode: mode.into(),
                    pass: pass.as_deref(),
                    recipients: &recipients,
                    identity: id.as_ref(),
                    dry_run,
                    exclude: &exclude,
                    no_ignore_file,
                    unlock: &unlock,
                    cache,
                    ..Default::default()
                },
            )?;
            for n in &r.notes {
                eprintln!("note: {n}");
            }
            print!("{}", if json { r.to_json() } else { r.render() });
            if !r.unreadable.is_empty() {
                std::process::exit(1);
            }
        }
        LogCmd::Ls {
            path,
            pass,
            pass_file,
            talisman,
            identity,
            json,
            pretty,
            deep,
            expand,
            recent,
            exclude,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            if pretty {
                use std::io::IsTerminal;
                let style = sigil::pretty::Style::from_env(std::io::stdout().is_terminal());
                let page = sigil::pretty::log::log_page(
                    &path,
                    &sigil::pretty::log::PageOpts {
                        pass: pass.as_deref(),
                        identities: &identities,
                        deep,
                        expand,
                        recent: recent.unwrap_or(0),
                        exclude,
                    },
                )?;
                println!("{}", sigil::pretty::log::render_log_page(&page, &style));
                return Ok(());
            }
            let l = seglog::list_with(&path, pass.as_deref(), &identities)?;
            print!("{}", if json { l.to_json() } else { l.render() })
        }
        LogCmd::Restore {
            log,
            path,
            output,
            at,
            seq,
            pass,
            pass_file,
            talisman,
            identity,
            json,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let ver = seglog::Version {
                at: at.as_deref().map(seglog::parse_utc).transpose()?,
                seq,
            };
            let r = seglog::restore_version(
                &log,
                &path,
                output.as_deref(),
                &seglog::ReadOpts {
                    pass: pass.as_deref(),
                    identities: &identities,
                },
                &ver,
            )?;
            print!("{}", if json { r.to_json() } else { r.render() });
        }
        LogCmd::Rewrap {
            path,
            pass,
            pass_file,
            talisman,
            identity,
            add_to,
            remove_to,
            new_pass,
            new_pass_file,
            drop_pass,
            replace,
            dry_run,
            json,
        } => {
            let pass = resolve_pass(pass.or(pass_file), talisman)?;
            let identities = load_identities(&identity)?;
            let add = load_recipients(&add_to)?;
            let remove = load_recipients(&remove_to)?;
            let new_pass = new_pass.or(new_pass_file);
            let r = seglog::rewrap(
                &path,
                &seglog::RewrapOpts {
                    pass: pass.as_deref(),
                    identities: &identities,
                    add: &add,
                    remove: &remove,
                    new_pass: new_pass.as_deref(),
                    drop_pass,
                    replace,
                    dry_run,
                },
            )?;
            print!("{}", if json { r.to_json() } else { r.render() });
        }
        LogCmd::Card {
            children,
            name,
            identity,
            output,
            json,
        } => {
            needs_output(json, &output)?;
            let id = identity.as_deref().map(load_identity).transpose()?;
            let c = seglog::make_card(&name, &children, id.as_ref())?;
            let text = c.render();
            if json {
                if let Some(o) = &output {
                    fs::write(o, &text)?;
                    println!(
                        "{{\"format\":\"sigil-log-card=1\",\"ok\":true,\"output\":{},\"kind\":\"card\",\"name\":{},\"children\":{},\"root\":\"{}\",\"signer\":{}}}",
                        jstr(&o.display().to_string()),
                        jstr(&c.name),
                        c.children.len(),
                        hex::encode(c.root),
                        jsigner(c.signer.as_ref().map(|s| &s.0))
                    );
                }
                return Ok(());
            }
            match output {
                Some(o) => {
                    fs::write(&o, &text)?;
                    eprintln!(
                        "card {} ({} children, {}) root {} written to {}",
                        c.name,
                        c.children.len(),
                        if c.signer.is_some() {
                            "signed"
                        } else {
                            "unsigned"
                        },
                        hex::encode(c.root),
                        o.display()
                    );
                }
                None => print!("{text}"),
            }
        }
        LogCmd::CheckCard {
            card,
            child,
            all,
            signer,
            json,
        } => {
            let text =
                fs::read_to_string(&card).map_err(|e| format!("read {}: {e}", card.display()))?;
            let opts = seglog::CardCheckOpts {
                signer: signer.as_deref().map(parse_signer).transpose()?,
                children: &child,
                all,
            };
            match seglog::Card::parse(&text).and_then(|c| seglog::check_card(&c, &opts)) {
                Ok(c) if json => {
                    let checked: Vec<String> = c
                        .checked
                        .iter()
                        .map(|(i, what, how)| {
                            format!(
                                "{{\"child\":{i},\"what\":{},\"how\":{}}}",
                                jstr(what),
                                jstr(how)
                            )
                        })
                        .collect();
                    println!(
                        "{{\"format\":\"sigil-log-check-card=1\",\"ok\":true,\"name\":{},\"children\":{},\"root\":\"{}\",\"signed_by\":{},\"checked\":[{}]}}",
                        jstr(&c.name),
                        c.n,
                        hex::encode(c.root),
                        jsigner(c.signed_by.as_ref()),
                        checked.join(",")
                    );
                }
                Ok(c) => print!("{}", c.render()),
                Err(e) => {
                    check_fail_json(json, "sigil-log-check-card=1", &e.to_string());
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            }
        }
        LogCmd::Privatize {
            src,
            dest,
            mode,
            pass,
            pass_file,
            talisman,
            to,
            identity,
            sign,
            pad,
            json,
        } => {
            let pass = resolve_pass(pass.or(pass_file), talisman)?;
            let recipients = load_recipients(&to)?;
            let identities = load_identities(&identity)?;
            let sign = sign.as_deref().map(load_identity).transpose()?;
            let r = seglog::privatize(
                &src,
                &dest,
                &seglog::PrivatizeOpts {
                    pass: pass.as_deref(),
                    identities: &identities,
                    to: &recipients,
                    sign: sign.as_ref(),
                    mode: mode.into(),
                },
            )?;
            if json {
                if pad {
                    seglog::enable_pad(&dest, sign.as_slice())?;
                }
                println!(
                    "{{\"format\":\"sigil-log-privatize=1\",\"ok\":true,\"src_id\":{},\"src_size\":{},\"src_root\":\"{}\",\"dest\":{},\"dest_id\":{},\"dest_root\":\"{}\",\"copied\":{},\"skipped\":[{}],\"signed\":{},\"pad\":{pad}}}",
                    jstr(&r.src_id),
                    r.src_size,
                    hex::encode(r.src_root),
                    jstr(&r.dest.display().to_string()),
                    jstr(&r.dest_id),
                    hex::encode(r.dest_root),
                    r.copied.len(),
                    jnums(&r.skipped),
                    r.signed
                );
                return Ok(());
            }
            print!("{}", r.render());
            if pad {
                seglog::enable_pad(&dest, sign.as_slice())?;
                println!("padding on in DEST: new segments are padded (log=7); copied segments keep their sizes until `log compact --apply`");
            }
        }
        LogCmd::Epoch {
            old,
            new,
            identity,
            unlock,
            pass,
            pass_file,
            talisman,
            to,
            mode,
            name,
            card_out,
            json,
        } => {
            let pass = resolve_pass(pass.or(pass_file), talisman)?;
            let recipients = load_recipients(&to)?;
            let unlock = load_identities(&unlock)?;
            let identity = identity.as_deref().map(load_identity).transpose()?;
            let r = seglog::epoch(
                &old,
                &new,
                &seglog::EpochOpts {
                    identity: identity.as_ref(),
                    pass: pass.as_deref(),
                    to: &recipients,
                    unlock: &unlock,
                    mode: mode.into(),
                    name: name.as_deref(),
                    card_out: card_out.as_deref(),
                },
            )?;
            if json {
                println!(
                    "{{\"format\":\"sigil-log-epoch=1\",\"ok\":true,\"prev_log\":{},\"prev_size\":{},\"prev_root\":\"{}\",\"dest\":{},\"dest_id\":{},\"dest_size\":{},\"dest_root\":\"{}\",\"card_name\":{},\"card_sha256\":\"{}\",\"copied\":{},\"skipped\":{}}}",
                    jstr(&r.prev_id),
                    r.prev_size,
                    hex::encode(r.prev_root),
                    jstr(&r.dest.display().to_string()),
                    jstr(&r.dest_id),
                    r.dest_size,
                    hex::encode(r.dest_root),
                    jstr(&r.card_name),
                    hex::encode(r.card_sha),
                    r.copied.len(),
                    r.skipped.len()
                );
                return Ok(());
            }
            print!("{}", r.render());
        }
        LogCmd::CheckEpoch {
            path,
            card,
            archive,
            signer,
            json,
        } => {
            let opts = seglog::EpochCheckOpts {
                card: card.as_deref(),
                archive: archive.as_deref(),
                signer: signer.as_deref().map(parse_signer).transpose()?,
            };
            match seglog::check_epoch(&path, &opts) {
                Ok(c) if json => println!(
                    "{{\"format\":\"sigil-log-check-epoch=1\",\"ok\":true,\"log_id\":{},\"prev_log\":{},\"prev_size\":{},\"prev_root\":\"{}\",\"card_signer\":\"{}\",\"archive_size\":{}}}",
                    jstr(&c.log_id),
                    jstr(&c.link.prev_log),
                    c.link.prev_size,
                    hex::encode(c.link.prev_root),
                    hex::encode(c.card_signer),
                    c.archive_size.map(|n| n.to_string()).unwrap_or_else(|| "null".into())
                ),
                Ok(c) => print!("{}", c.render()),
                Err(e) => {
                    check_fail_json(json, "sigil-log-check-epoch=1", &e.to_string());
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            }
        }
        LogCmd::EnableSegmentKeys {
            path,
            pass,
            pass_file,
            talisman,
            identity,
            json,
        } => {
            let pass = resolve_pass(pass.or(pass_file), talisman)?;
            let identities = load_identities(&identity)?;
            let from = seglog::enable_segment_keys(&path, pass.as_deref(), &identities)?;
            if json {
                println!(
                    "{{\"format\":\"sigil-log-enable-segment-keys=1\",\"ok\":true,\"changed\":{},\"from_seq\":{}}}",
                    from.is_some(),
                    from.map_or("null".to_string(), |n| n.to_string())
                );
                return Ok(());
            }
            match from {
                Some(n) => println!("segment keys on from seq {n} (log=8): new segments are sealed under their own key (append with --pass-file and/or --to); earlier segments keep their old bytes, readable as before, until `log compact --apply` re-seals them"),
                None => println!("segment keys are already on"),
            }
        }
        LogCmd::Pad {
            path,
            identity,
            json,
        } => {
            let id = identity.as_deref().map(load_identity).transpose()?;
            let changed = seglog::enable_pad(&path, id.as_slice())?;
            if json {
                println!("{{\"format\":\"sigil-log-pad=1\",\"ok\":true,\"changed\":{changed}}}");
                return Ok(());
            }
            if changed {
                println!("padding on: new segments are padded (log=7); existing segments keep their sizes (`log compact --apply` re-seals them padded)");
            } else {
                println!("padding is already on");
            }
        }
        LogCmd::CardProve {
            card,
            child,
            output,
            json,
        } => {
            needs_output(json, &output)?;
            let text =
                fs::read_to_string(&card).map_err(|e| format!("read {}: {e}", card.display()))?;
            let p = seglog::prove_card_child(&seglog::Card::parse(&text)?, &child)?;
            if json {
                if let Some(o) = &output {
                    fs::write(o, p.render())?;
                    println!(
                        "{{\"format\":\"sigil-log-card-prove=1\",\"ok\":true,\"output\":{},\"kind\":\"card-child-receipt\",\"card\":{},\"child_index\":{},\"children\":{},\"child\":{},\"root\":\"{}\",\"signer\":{}}}",
                        jstr(&o.display().to_string()),
                        jstr(&p.name),
                        p.index,
                        p.n,
                        jstr(&p.child.describe()),
                        hex::encode(p.root),
                        jsigner(p.signer.as_ref().map(|s| &s.0))
                    );
                }
                return Ok(());
            }
            match output {
                Some(o) => {
                    fs::write(&o, p.render())?;
                    eprintln!(
                        "receipt for child-{} of {} ({}) written to {}",
                        p.index,
                        p.name,
                        p.child.describe(),
                        o.display()
                    );
                }
                None => print!("{}", p.render()),
            }
        }
        LogCmd::CheckCardChild {
            receipt,
            signer,
            expect,
            child,
            json,
        } => {
            let text = fs::read_to_string(&receipt)
                .map_err(|e| format!("read {}: {e}", receipt.display()))?;
            let opts = seglog::CardChildCheckOpts {
                signer: signer.as_deref().map(parse_signer).transpose()?,
                expect: expect.as_deref(),
                child: child.as_deref(),
            };
            match seglog::CardChildProof::parse(&text)
                .and_then(|p| seglog::check_card_child(&p, &opts))
            {
                Ok(c) if json => println!(
                    "{{\"format\":\"sigil-log-check-card-child=1\",\"ok\":true,\"card\":{},\"children\":{},\"child_index\":{},\"child\":{},\"root\":\"{}\",\"signed_by\":{},\"matched\":{}}}",
                    jstr(&c.name),
                    c.n,
                    c.index,
                    jstr(&c.what),
                    hex::encode(c.root),
                    jsigner(c.signed_by.as_ref()),
                    c.matched.as_deref().map_or("null".to_string(), jstr)
                ),
                Ok(c) => print!("{}", c.render()),
                Err(e) => {
                    check_fail_json(json, "sigil-log-check-card-child=1", &e.to_string());
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            }
        }
        LogCmd::CheckCardConsistency {
            old,
            new,
            signer,
            child,
            proof,
            pair,
            json,
        } => {
            let read = |p: &PathBuf| {
                fs::read_to_string(p).map_err(|e| format!("read {}: {e}", p.display()))
            };
            let (ot, nt) = (read(&old)?, read(&new)?);
            let pairs: Vec<(PathBuf, PathBuf)> = pair
                .chunks(2)
                .filter_map(|c| match c {
                    [a, b] => Some((a.clone(), b.clone())),
                    _ => None,
                })
                .collect();
            let opts = seglog::CardConsistencyOpts {
                signer: signer.as_deref().map(parse_signer).transpose()?,
                logs: &child,
                proofs: &proof,
                pairs: &pairs,
            };
            let r = seglog::Card::parse(&ot).and_then(|o| {
                seglog::Card::parse(&nt).and_then(|n| seglog::check_card_consistency(&o, &n, &opts))
            });
            match r {
                Ok(c) if json => {
                    let list =
                        |v: &[String]| v.iter().map(|x| jstr(x)).collect::<Vec<_>>().join(",");
                    println!(
                        "{{\"format\":\"sigil-log-check-card-consistency=1\",\"ok\":true,\"name\":{},\"old_children\":{},\"new_children\":{},\"kept\":[{}],\"added\":[{}]}}",
                        jstr(&c.name),
                        c.old_n,
                        c.new_n,
                        list(&c.kept),
                        list(&c.added)
                    );
                }
                Ok(c) => print!("{}", c.render()),
                Err(e) => {
                    check_fail_json(json, "sigil-log-check-card-consistency=1", &e.to_string());
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            }
        }
        LogCmd::Read {
            path,
            seq,
            name,
            from,
            to,
            output,
            strict,
            pass,
            pass_file,
            talisman,
            identity,
            json,
        } => {
            needs_output(json, &output)?;
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            // --name: find the newest live version of that stored path, then read it like --seq
            let seq = match &name {
                Some(n) => {
                    let l = seglog::list_with(&path, pass.as_deref(), &identities)?;
                    let (s, found, note) = seglog::resolve_name(&l, n)?;
                    if let Some(note) = note {
                        eprintln!("note: {note}");
                    }
                    if output.is_some() {
                        eprintln!("reading {found} (segment {s})");
                    }
                    Some(s)
                }
                None => seq,
            };
            // one INDEX parse for --seq (read_range checks the bounds); the count only for a range
            let (a, b) = match (seq, to) {
                (Some(s), _) => (s, s),
                (None, Some(t)) => (from.unwrap_or(1), t),
                (None, None) => {
                    let n = seglog::list(&path)?.entries.len() as u64;
                    if n == 0 {
                        return Err("the log is empty".into());
                    }
                    (from.unwrap_or(1), n)
                }
            };
            let mode = if seq.is_some() {
                seglog::ReadMode::Single
            } else if strict {
                seglog::ReadMode::Strict
            } else {
                seglog::ReadMode::SkipDeleted
            };
            // Stream every segment into a hidden part file, and hand it out only after
            // every segment passed its checks. On any error the part file is removed, so
            // neither `-o` nor stdout gets partial or unchecked bytes, and memory stays
            // bounded whatever the segment size.
            let mut part = match &output {
                Some(o) => match LogReadPart::destination(o) {
                    Some(dst) => LogReadPart::create(&log_read_dir(&dst)).map_err(|e| {
                        format!(
                            "log read: cannot create a temporary file in {}: {e}",
                            log_read_dir(&dst).display()
                        )
                    })?,
                    None => LogReadPart::scratch()?,
                },
                None => LogReadPart::scratch().map_err(|e| {
                    format!("log read: cannot create a temporary file for stdout: {e}")
                })?,
            };
            let beside = log_read_dir(&part.path);
            let opts = seglog::ReadOpts {
                pass: pass.as_deref(),
                identities: &identities,
            };
            let got = {
                let mut w = std::io::BufWriter::new(&mut part.file);
                let got = seglog::stream_range_to(&path, a, b, &opts, mode, &mut w, &beside)?;
                std::io::Write::flush(&mut w)?;
                got
            };
            if !got.skipped_deleted.is_empty() {
                eprintln!(
                    "note: skipped {}: {}",
                    sigil::pretty::count(
                        got.skipped_deleted.len() as u64,
                        "deleted segment",
                        "deleted segments"
                    ),
                    seglog::fmt_ranges(&seglog::compress(&got.skipped_deleted))
                );
            }
            if json {
                if let Some(o) = &output {
                    let l = seglog::list_with(&path, pass.as_deref(), &identities)?;
                    let mut total = 0u64;
                    let mut segs = Vec::new();
                    let f = part.reader()?;
                    for (seq, len) in &got.parts {
                        use sha2::Digest as _;
                        let mut hasher = sha2::Sha256::new();
                        let mut left = *len;
                        let mut buf = vec![0u8; 1 << 20];
                        while left > 0 {
                            let want = (left as usize).min(buf.len());
                            f.read_exact(&mut buf[..want])?;
                            sha2::Digest::update(&mut hasher, &buf[..want]);
                            left -= want as u64;
                        }
                        total += len;
                        let e = l.entries.iter().find(|e| e.seq == *seq);
                        segs.push(format!(
                            "{{\"seq\":{seq},\"size\":{len},\"sha256\":\"{}\",\"path\":{},\"time\":{},\"segment\":{}}}",
                            hex::encode(hasher.finalize()),
                            e.and_then(|e| e.path())
                                .map_or("null".to_string(), |p| jstr(&String::from_utf8_lossy(&p))),
                            e.map_or("null".to_string(), |e| e.time.to_string()),
                            jstr(&seglog::segment_path(&l.log.dir, *seq).display().to_string())
                        ));
                    }
                    LogReadPart::publish(part, o)?;
                    println!(
                        "{{\"format\":\"sigil-log-read=1\",\"ok\":true,\"output\":{},\"bytes\":{total},\"segments\":[{}],\"skipped_deleted\":[{}]}}",
                        jstr(&o.display().to_string()),
                        segs.join(","),
                        jnums(&got.skipped_deleted)
                    );
                }
                return Ok(());
            }
            match &output {
                Some(p) => LogReadPart::publish(part, p)?,
                None => {
                    let mut out = std::io::stdout().lock();
                    std::io::copy(part.reader()?, &mut out)?;
                    std::io::Write::flush(&mut out)?;
                }
            }
        }
        LogCmd::Verify {
            path,
            quick,
            pass,
            pass_file,
            talisman,
            identity,
            signer,
            anchor,
            json,
            temp_age,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let signer = signer.as_deref().map(parse_signer).transpose()?;
            let anchors = anchor
                .iter()
                .map(|a| parse_anchor(a))
                .collect::<Result<Vec<_>, _>>()?;
            match seglog::check(
                &path,
                &seglog::CheckOpts {
                    pass: pass.as_deref(),
                    identities: &identities,
                    quick,
                    signer,
                    anchors: &anchors,
                    temp_age_secs: temp_age,
                },
            ) {
                Ok(c) => {
                    let dir = sigil::seglog::Log::open(&path)
                        .map(|l| l.dir)
                        .unwrap_or(path.clone());
                    let r = sigil::doctor::DoctorReport {
                        kind: "log".into(),
                        root: dir,
                        layout: format!(
                            "Codex, {}{}{}",
                            sigil::pretty::count(c.segments, "segment", "segments"),
                            if c.signed {
                                if c.handovers > 0 {
                                    format!(", signed (signer handed over {}×)", c.handovers)
                                } else {
                                    ", signed".to_string()
                                }
                            } else {
                                String::new()
                            },
                            if c.format >= 2 {
                                format!(
                                    ", log={}: {} deleted, {}{}",
                                    c.format,
                                    c.deleted,
                                    sigil::pretty::count(
                                        c.compactions,
                                        "compaction",
                                        "compactions"
                                    ),
                                    if c.segkeys {
                                        format!(", per-segment keys, {} shredded", c.shredded)
                                    } else {
                                        String::new()
                                    }
                                )
                            } else {
                                String::new()
                            }
                        ),
                        container_version: c.container_version,
                        findings: c.findings,
                        verified: c.verified,
                        fixed: Vec::new(),
                    };
                    // Report where the trusted key came from without changing the exit code
                    // or the status: automated log checks depend on both.
                    let key = c.head_signer.or(c.manifest_signer);
                    let trust = if c.signed || c.manifest_signer.is_some() || signer.is_some() {
                        let shown = key.map(hex::encode).unwrap_or_else(|| "none".to_string());
                        Some(match signer {
                            Some(external) => {
                                let trust = if r.exit_code() >= 2
                                    || r.findings.iter().any(|f| {
                                        f.code == "head-signer"
                                            || f.code == "head-signature"
                                            || f.code == "head-unsigned"
                                    }) {
                                    format!("not confirmed by --signer {}", hex::encode(external))
                                } else {
                                    "trusted: checked against --signer".to_string()
                                };
                                ("external", format!("signer {shown}: {trust}"), trust)
                            }
                            None => {
                                let trust =
                                    "pinned by the log's own manifest (not externally trusted)"
                                        .to_string();
                                ("manifest", format!("signer {shown}: {trust}"), trust)
                            }
                        })
                    } else {
                        None
                    };
                    if json {
                        let mut out = r.to_json();
                        if let Some((source, _, trust)) = &trust {
                            let end = out.trim_end().len();
                            if end > 0 && out[..end].ends_with('}') {
                                let signer_json = key
                                    .map(|k| jq(&hex::encode(k)))
                                    .unwrap_or_else(|| "null".to_string());
                                out.insert_str(
                                    end - 1,
                                    &format!(
                                        ",\"signer\":{signer_json},\"signer_source\":{},\"signer_trust\":{}",
                                        jq(source),
                                        jq(trust)
                                    ),
                                );
                            }
                        }
                        print!("{out}");
                    } else {
                        let mut out = r.render_as("log verify");
                        if let Some((_, line, _)) = &trust {
                            out.push_str(line);
                            out.push('\n');
                        }
                        print!("{out}");
                    }
                    std::process::exit(r.exit_code());
                }
                Err(e) => {
                    eprintln!("sigil log verify: {e}");
                    std::process::exit(3);
                }
            }
        }
        LogCmd::Tombstone {
            path,
            seq,
            from,
            to,
            reason,
            identity,
            pass,
            pass_file,
            unlock,
            json,
        } => {
            let id = identity.as_deref().map(load_identity).transpose()?;
            let rpass = resolve_pass(pass.or(pass_file), None)?;
            let runlock = load_identities(&unlock)?;
            let rkeys = seglog::ReasonKeys {
                pass: rpass.as_deref(),
                unlock: &runlock,
            };
            let target = match (seq, from, to) {
                (Some(s), _, _) => seglog::TombTarget::Seq(s),
                (None, Some(a), Some(b)) => seglog::TombTarget::Range(a, b),
                _ => return Err("give --seq N, or --from A --to B".into()),
            };
            let r = seglog::tombstone_with(&path, target, reason.as_deref(), id.as_ref(), &rkeys)?;
            for n in &r.notes {
                eprintln!("note: {n}");
            }
            if json {
                println!(
                    "{{\"format\":\"sigil-log-tombstone=1\",\"ok\":true,\"entry\":{},\"deleted\":[{}],\"already\":[{}],\"pending_bytes\":{},\"root\":\"{}\",\"signed\":{}}}",
                    r.entry,
                    jnums(&r.deleted),
                    jnums(&r.already),
                    r.pending_bytes,
                    hex::encode(r.root),
                    r.signed
                );
                return Ok(());
            }
            println!(
                "tombstone {}: deleted {} {}{}  head {}:{}{}",
                r.entry,
                sigil::pretty::noun(r.deleted.len() as u64, "segment", "segments"),
                seglog::fmt_ranges(&seglog::compress(&r.deleted)),
                if r.already.is_empty() {
                    String::new()
                } else {
                    format!(" ({} already deleted, skipped)", r.already.len())
                },
                r.entry,
                hex::encode(r.root),
                if r.signed { "  (signed)" } else { "" }
            );
            println!("  reads and `log ls` honour it now; {} stay on disk until `sigil log compact --apply` (or `gc --apply`)", sigil::pretty::count(r.pending_bytes, "byte", "bytes"));
        }
        LogCmd::Shred {
            path,
            seq,
            from,
            to,
            reason,
            identity,
            pass,
            pass_file,
            unlock,
            rewrite,
            seal_pass_file,
            seal_to,
            json,
        } => {
            let id = identity.as_deref().map(load_identity).transpose()?;
            let rpass = resolve_pass(pass.or(pass_file), None)?;
            let runlock = load_identities(&unlock)?;
            let rkeys = seglog::ReasonKeys {
                pass: rpass.as_deref(),
                unlock: &runlock,
            };
            let target = match (seq, from, to) {
                (Some(s), _, _) => seglog::TombTarget::Seq(s),
                (None, Some(a), Some(b)) => seglog::TombTarget::Range(a, b),
                _ => return Err("give --seq N, or --from A --to B".into()),
            };
            if rewrite {
                let recipients = load_recipients(&seal_to)?;
                let mut readers = runlock.clone();
                readers.extend(id.iter().cloned());
                let r = seglog::shred_rewrite(
                    &path,
                    target,
                    reason.as_deref(),
                    id.as_ref(),
                    &rkeys,
                    &seglog::CompactOpts {
                        seal_pass: seal_pass_file.as_deref(),
                        recipients: &recipients,
                        read: seglog::ReadOpts {
                            pass: rpass.as_deref(),
                            identities: &readers,
                        },
                        ..Default::default()
                    },
                )?;
                if json {
                    println!(
                        "{{\"format\":\"sigil-log-shred=1\",\"ok\":true,\"rewrite\":true,\"entry\":{},\"erased\":[{}],\"already\":[{}],\"rewritten\":[{}],\"files_removed\":{},\"keys_destroyed\":{},\"root\":\"{}\",\"signed\":{}}}",
                        r.tomb.entry,
                        jnums(&r.tomb.deleted),
                        jnums(&r.tomb.already),
                        jnums(&r.holders),
                        r.compact.removed,
                        r.compact.keys_destroyed,
                        hex::encode(r.tomb.root),
                        r.tomb.signed
                    );
                    return Ok(());
                }
                println!(
                    "erased {} {} (tombstone #{}) by rewriting only {} {}: {} erased, {} destroyed",
                    sigil::pretty::noun(r.tomb.deleted.len() as u64, "segment", "segments"),
                    seglog::fmt_ranges(&seglog::compress(&r.tomb.deleted)),
                    r.tomb.entry,
                    sigil::pretty::noun(r.holders.len() as u64, "segment file", "segment files"),
                    seglog::fmt_ranges(&seglog::compress(&r.holders)),
                    sigil::pretty::count(r.compact.removed, "old file", "old files"),
                    sigil::pretty::count(r.compact.keys_destroyed, "key record", "key records")
                );
                println!("  Copies of the old file or its key (backups, snapshots, an exported key ring) are not reached: see docs/SEGMENT-LOG.md");
                return Ok(());
            }
            let r = seglog::shred_with(&path, target, reason.as_deref(), id.as_ref(), &rkeys)?;
            for n in &r.notes {
                eprintln!("note: {n}");
            }
            if json {
                println!(
                    "{{\"format\":\"sigil-log-shred=1\",\"ok\":true,\"rewrite\":false,\"entry\":{},\"erased\":[{}],\"already\":[{}],\"rewritten\":[],\"files_removed\":{},\"keys_destroyed\":{},\"root\":\"{}\",\"signed\":{}}}",
                    r.entry,
                    jnums(&r.shredded),
                    jnums(&r.already),
                    r.files_removed,
                    r.keys_destroyed,
                    hex::encode(r.root),
                    r.signed
                );
                return Ok(());
            }
            println!(
                "shred {}: crypto-shredded {} {}{}  head {}:{}{}",
                r.entry,
                sigil::pretty::noun(r.shredded.len() as u64, "segment", "segments"),
                seglog::fmt_ranges(&seglog::compress(&r.shredded)),
                if r.already.is_empty() {
                    String::new()
                } else {
                    format!(" ({} already shredded, skipped)", r.already.len())
                },
                r.entry,
                hex::encode(r.root),
                if r.signed { "  (signed)" } else { "" }
            );
            println!(
                "  {} destroyed, {} unlinked; the INDEX entries and every pinned anchor still verify.\n  Copies of the key or of the old files (backups, snapshots, an exported key ring) are not reached: see docs/SEGMENT-LOG.md",
                sigil::pretty::count(r.keys_destroyed, "key record", "key records"),
                sigil::pretty::count(r.files_removed, "ciphertext file", "ciphertext files")
            );
        }
        LogCmd::Compact {
            path,
            keep_last,
            older_than,
            range,
            apply,
            target_size,
            mode,
            pass,
            pass_file,
            talisman,
            identity,
            seal_pass,
            seal_pass_file,
            to,
            allow_decrypt,
            json,
        } => {
            let pass = pass.or(pass_file);
            let seal_pass = seal_pass.or(seal_pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let recipients = load_recipients(&to)?;
            let older = older_than.as_deref().map(parse_duration_secs).transpose()?;
            let range = match range.as_deref() {
                Some(r) => {
                    let (a, b) = r.split_once('-').ok_or("--range needs A-B")?;
                    Some((a.trim().parse::<u64>()?, b.trim().parse::<u64>()?))
                }
                None => None,
            };
            let rep = seglog::compact(
                &path,
                &seglog::CompactOpts {
                    keep_last,
                    older_than_secs: older,
                    range,
                    apply,
                    target_size,
                    mode: mode.into(),
                    seal_pass: seal_pass.as_deref(),
                    recipients: &recipients,
                    allow_decrypt,
                    read: seglog::ReadOpts {
                        pass: pass.as_deref(),
                        identities: &identities,
                    },
                    ..Default::default()
                },
            )?;
            let dir = seglog::Log::open(&path)
                .map(|l| l.dir)
                .unwrap_or(path.clone());
            print!(
                "{}",
                if json {
                    rep.to_json(&dir)
                } else {
                    rep.render(&dir)
                }
            );
        }
        LogCmd::Adopt {
            path,
            sources,
            identity,
            keep,
            dry_run,
            pass,
            pass_file,
            to,
            unlock,
            json,
        } => {
            let id = identity.as_deref().map(load_identity).transpose()?;
            let pass = resolve_pass(pass.or(pass_file), None)?;
            let to = load_recipients(&to)?;
            let unlock = load_identities(&unlock)?;
            let r = seglog::adopt(
                &path,
                &sources,
                &seglog::AdoptOpts {
                    identity: id.as_ref(),
                    keep,
                    dry_run,
                    pass: pass.as_deref(),
                    to: &to,
                    unlock: &unlock,
                },
            )?;
            for n in &r.notes {
                eprintln!("note: {n}");
            }
            if json {
                let skipped: Vec<String> = r
                    .skipped
                    .iter()
                    .map(|(p, m)| {
                        format!(
                            "{{\"path\":{},\"why\":{}}}",
                            jstr(&p.display().to_string()),
                            jstr(m)
                        )
                    })
                    .collect();
                println!(
                    "{{\"format\":\"sigil-log-adopt=1\",\"ok\":{},\"dir\":{},\"dry_run\":{},\"adopted\":{},\"skipped\":[{}],\"ignored\":{},\"removed\":{},\"root\":{},\"signed\":{}}}",
                    r.skipped.is_empty(),
                    jstr(&r.dir.display().to_string()),
                    r.dry_run,
                    r.adopted(),
                    skipped.join(","),
                    r.ignored,
                    r.removed,
                    r.root
                        .map_or("null".to_string(), |x| format!("\"{}\"", hex::encode(x))),
                    r.signed
                );
            } else {
                print!("{}", r.render());
            }
            if !r.skipped.is_empty() {
                std::process::exit(1);
            }
        }
        LogCmd::AddSigner {
            path,
            identity,
            json,
        } => {
            let id = load_identity(&identity)?;
            let r = seglog::add_signer(&path, &id)?;
            for n in &r.notes {
                eprintln!("note: {n}");
            }
            if json {
                println!(
                    "{{\"format\":\"sigil-log-add-signer=1\",\"ok\":true,\"signer\":\"{}\",\"covered\":{},\"root\":\"{}\"}}",
                    hex::encode(r.signer),
                    r.covered,
                    hex::encode(r.root)
                );
                return Ok(());
            }
            println!(
                "signer added: {}  head {}:{}  (signed by the new key; {} earlier entr{} written unsigned)",
                hex::encode(r.signer),
                r.covered,
                hex::encode(r.root),
                r.covered,
                if r.covered == 1 { "y" } else { "ies" }
            );
            println!(
                "  from now on every write needs --identity; verify with --signer {}",
                hex::encode(r.signer)
            );
        }
        LogCmd::RotateSigner {
            path,
            identity,
            new,
            json,
        } => {
            let id = load_identity(&identity)?;
            let new = parse_signer(&new).map_err(|e| e.to_string().replace("--signer", "--new"))?;
            let r = seglog::rotate_signer(&path, &id, new)?;
            for n in &r.notes {
                eprintln!("note: {n}");
            }
            if json {
                println!(
                    "{{\"format\":\"sigil-log-rotate-signer=1\",\"ok\":true,\"entry\":{},\"from\":\"{}\",\"to\":\"{}\",\"root\":\"{}\",\"handovers\":{}}}",
                    r.entry,
                    hex::encode(r.from),
                    hex::encode(r.to),
                    hex::encode(r.root),
                    r.handovers
                );
                return Ok(());
            }
            println!(
                "signer handover {}: {} → {}  head {}:{}  (signed by the outgoing key)",
                r.entry,
                hex::encode(r.from),
                hex::encode(r.to),
                r.entry,
                hex::encode(r.root)
            );
            println!(
                "  from the next write on, sign with the new key (--identity NEW.sgk); earlier HEADs, anchors and proofs stay valid.\n  verify --signer / check-proof --signer accept any key of the chain ({} so far)",
                sigil::pretty::count(r.handovers, "handover", "handovers")
            );
        }
        LogCmd::Prove {
            path,
            seq,
            file_path,
            at,
            output,
            pass,
            pass_file,
            talisman,
            identity,
            json,
        } => {
            needs_output(json, &output)?;
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let seq = match (seq, &file_path) {
                (Some(s), _) => s,
                (None, Some(fp)) => seglog::seq_for_path(&path, fp, pass.as_deref(), &identities)?,
                (None, None) => return Err("give --seq N or --path FILE".into()),
            };
            let p = seglog::prove_with(&path, seq, at, pass.as_deref(), &identities)?;
            let text = p.render();
            if json {
                if let Some(o) = &output {
                    fs::write(o, &text)?;
                    println!(
                        "{{\"format\":\"sigil-log-prove=1\",\"ok\":true,\"output\":{},\"kind\":\"inclusion-proof\",\"seq\":{seq},\"size\":{},\"root\":\"{}\",\"signed\":{}}}",
                        jstr(&o.display().to_string()),
                        p.size,
                        hex::encode(p.root),
                        p.head.is_some()
                    );
                }
                return Ok(());
            }
            match output {
                Some(o) => {
                    fs::write(&o, &text)?;
                    eprintln!(
                        "proof of entry {seq} against {}:{} ({}) written to {}",
                        p.size,
                        hex::encode(p.root),
                        if p.head.is_some() {
                            "signed"
                        } else {
                            "unsigned"
                        },
                        o.display()
                    );
                }
                None => print!("{text}"),
            }
        }
        LogCmd::CheckProof {
            proof,
            file,
            signer,
            anchor,
            file_path,
            json,
        } => {
            let text =
                fs::read_to_string(&proof).map_err(|e| format!("read {}: {e}", proof.display()))?;
            let opts = seglog::ProofCheckOpts {
                signer: signer.as_deref().map(parse_signer).transpose()?,
                anchor: anchor.as_deref().map(parse_anchor).transpose()?,
                path: file_path.map(|p| p.trim_matches('/').as_bytes().to_vec()),
                file: match &file {
                    Some(f) => {
                        let b = fs::read(f).map_err(|e| format!("read {}: {e}", f.display()))?;
                        Some((sigil::sha256(&b), b.len() as u64))
                    }
                    None => None,
                },
            };
            match seglog::Proof::parse(&text).and_then(|p| seglog::check_proof(&p, &opts)) {
                Ok(c) if json => print!("{}", c.to_json()),
                Ok(c) => print!("{}", c.render()),
                Err(e) => {
                    if json {
                        println!(
                            "{{\"format\":\"sigil-log-check-proof=1\",\"ok\":false,\"error\":{}}}",
                            sigil::doctor::json_str(&e.to_string())
                        );
                    }
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            }
        }
        LogCmd::ProveConsistency {
            path,
            old,
            new,
            output,
            json,
        } => {
            needs_output(json, &output)?;
            let seq_root = |spec: &str| -> Result<SeqRoot, Box<dyn std::error::Error>> {
                if spec.contains(':') {
                    let (s, r) = parse_anchor(spec)?;
                    Ok((s, Some(r)))
                } else {
                    Ok((
                        spec.trim()
                            .parse()
                            .map_err(|_| "anchor must be SEQ or SEQ:ROOT")?,
                        None,
                    ))
                }
            };
            let (o, oroot) = seq_root(&old)?;
            let (n, nroot) = match new.as_deref().map(seq_root).transpose()? {
                Some((n, r)) => (Some(n), r),
                None => (None, None),
            };
            let c = seglog::prove_consistency(&path, o, oroot, n)?;
            if let Some(r) = nroot {
                if r != c.new_root {
                    return Err(format!(
                        "this log's root at {} is {}, not {}",
                        c.new_size,
                        hex::encode(c.new_root),
                        hex::encode(r)
                    )
                    .into());
                }
            }
            let text = c.render();
            if json {
                if let Some(f) = &output {
                    fs::write(f, &text)?;
                    println!(
                        "{{\"format\":\"sigil-log-prove-consistency=1\",\"ok\":true,\"output\":{},\"kind\":\"consistency-proof\",\"old_size\":{},\"old_root\":\"{}\",\"new_size\":{},\"new_root\":\"{}\",\"signed\":{}}}",
                        jstr(&f.display().to_string()),
                        c.old_size,
                        hex::encode(c.old_root),
                        c.new_size,
                        hex::encode(c.new_root),
                        c.head.is_some()
                    );
                }
                return Ok(());
            }
            match output {
                Some(f) => {
                    fs::write(&f, &text)?;
                    eprintln!(
                        "consistency proof {}:{} -> {}:{} ({}) written to {}",
                        c.old_size,
                        hex::encode(c.old_root),
                        c.new_size,
                        hex::encode(c.new_root),
                        if c.head.is_some() {
                            "signed"
                        } else {
                            "unsigned"
                        },
                        f.display()
                    );
                }
                None => print!("{text}"),
            }
        }
        LogCmd::CheckConsistency {
            proof,
            old,
            new,
            signer,
            json,
        } => {
            let text =
                fs::read_to_string(&proof).map_err(|e| format!("read {}: {e}", proof.display()))?;
            let opts = seglog::ConsistencyCheckOpts {
                old: old.as_deref().map(parse_anchor).transpose()?,
                new: new.as_deref().map(parse_anchor).transpose()?,
                signer: signer.as_deref().map(parse_signer).transpose()?,
            };
            match seglog::Consistency::parse(&text)
                .and_then(|c| seglog::check_consistency(&c, &opts))
            {
                Ok(c) if json => print!("{}", c.to_json()),
                Ok(c) => print!("{}", c.render()),
                Err(e) => {
                    if json {
                        println!(
                            "{{\"format\":\"sigil-log-check-consistency=1\",\"ok\":false,\"error\":{}}}",
                            sigil::doctor::json_str(&e.to_string())
                        );
                    }
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            }
        }
        LogCmd::Mend { path, json } => {
            let r = seglog::mend(&path)?;
            if json {
                print!("{}", r.to_json());
                if !r.ok() {
                    std::process::exit(2);
                }
                return Ok(());
            }
            println!(
                "log mend: checked {}, healed {}{}",
                sigil::pretty::count(r.checked, "segment", "segments"),
                r.mended.len(),
                if r.mended.is_empty() {
                    String::new()
                } else {
                    format!(
                        " ({})",
                        r.mended
                            .iter()
                            .map(|s| s.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            );
            if !r.keys_mended.is_empty() {
                println!(
                    "  {} healed: {}",
                    sigil::pretty::count(
                        r.keys_mended.len() as u64,
                        "key ring shard",
                        "key ring shards"
                    ),
                    r.keys_mended
                        .iter()
                        .map(|s| format!("{s:04}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            for (s, m) in &r.keys_unrecoverable {
                println!("  key ring shard {s:04}: cannot be healed: {m}");
            }
            if r.ixkey_mended {
                println!("  {} (wrapped index key) healed", seglog::IXKEY_FILE);
            }
            if let Some(m) = &r.ixkey_unrecoverable {
                println!(
                    "  {}: cannot be healed: {m} (restore it from a copy)",
                    seglog::IXKEY_FILE
                );
            }
            for s in &r.missing {
                println!("  segment {s}: file missing (restore from a copy)");
            }
            for (s, m) in &r.unrecoverable {
                println!("  segment {s}: cannot be healed: {m}");
            }
            if !r.missing.is_empty()
                || !r.unrecoverable.is_empty()
                || !r.keys_unrecoverable.is_empty()
                || r.ixkey_unrecoverable.is_some()
            {
                std::process::exit(2);
            }
        }
    }
    Ok(())
}

fn run_sky(cmd: SkyCmd) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        SkyCmd::Add {
            sky,
            input,
            name,
            as_name,
            mode,
            pass,
            pass_file,
            talisman,
            covenant,
            bind,
            chunk,
            rsync,
            rclone,
            wormhole,
            to,
            identity,
            json,
        } => {
            let pass = pass.or(pass_file);
            let geas = binds(&bind)?;
            let pass = resolve_pass(pass, talisman)?;
            let cov = covenant.unwrap_or_default();
            let recipients = load_recipients(&to)?;
            let identities = load_identities(&identity)?;
            let sky = sigil::container::sky_for_add(&sky);
            let report = add_to_constellation(
                &sky,
                &input,
                AddOpts {
                    title: name.as_deref(),
                    mode: mode.into(),
                    pass: pass.as_deref(),
                    covenant: &cov,
                    geas: &geas,
                    chunk,
                    as_name: as_name.as_deref(),
                    recipients: &recipients,
                    identities: &identities,
                },
            )?;
            if json {
                json_extra(&format!(
                    ",\"added\":{},\"linked\":{},\"skipped\":{},\"replaced\":{},\"new_bytes\":{}",
                    report.added, report.linked, report.skipped, report.replaced, report.bytes_new
                ));
            }
            say!(
                "constellation {}  added={} linked={} skipped={} replaced={} new_bytes={}",
                sky.display(),
                report.added,
                report.linked,
                report.skipped,
                report.replaced,
                report.bytes_new
            );
            if !recipients.is_empty() {
                say!(
                    "encrypt-to {} recipient{} (new stars + card)",
                    recipients.len(),
                    if recipients.len() == 1 { "" } else { "s" }
                );
            }
            if let Some(chart) = report.chart.as_ref() {
                say!("{}", sigil::scry_chart(&sky, chart));
            }
            if rsync.is_some() || rclone.is_some() {
                let src = sky.to_str().ok_or("path")?;
                if let Some(dest) = rsync {
                    rsync_dir(src, &dest)?;
                }
                if let Some(dest) = rclone {
                    say!("rclone {src} → {dest}");
                    run_cmd("rclone", &["copy", src, &dest])?;
                }
            }
            if wormhole {
                let bag = sky.join(format!(
                    "{}.sga",
                    sky.file_name()
                        .and_then(|s| s.to_str())
                        .map(sigil::container::strip_suffix)
                        .unwrap_or("constellation")
                ));
                let chart = report
                    .chart
                    .as_ref()
                    .ok_or("constellation list missing after add")?;
                sigil::pack_atlas_chart(&sky, chart, &bag)?;
                dispatch(&bag, &None, &None, true, false)?;
            }
        }
        SkyCmd::Atlas {
            sky,
            output,
            pass,
            pass_file,
            talisman,
            identity,
            json,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let sky = sigil::container::sky_for_read(&sky);
            let dest = output.unwrap_or_else(|| {
                let stem = sky
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(sigil::container::strip_suffix)
                    .unwrap_or("constellation");
                sky.join(format!("{stem}.sga"))
            });
            let n = sigil::pack_atlas_keys(&sky, &dest, pass.as_deref(), &identities)?;
            if json {
                json_extra(&format!(
                    ",\"files\":{n},\"output\":{}",
                    jq(&dest.to_string_lossy())
                ));
            }
            say!("atlas {n} files → {}", dest.display());
        }
        SkyCmd::Remove {
            sky,
            names,
            pass,
            pass_file,
            talisman,
            to,
            identity,
            keep_stars,
            dry_run,
            json,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let recipients = load_recipients(&to)?;
            let identities = load_identities(&identity)?;
            let r = sigil::constellation_remove(
                &sky,
                &names,
                sigil::ConstellationRemoveOpts {
                    pass: pass.as_deref(),
                    recipients: &recipients,
                    identities: &identities,
                    keep_stars,
                    dry_run,
                },
            )?;
            if json {
                json_extra(&format!(
                    ",\"dry_run\":{},\"removed\":[{}],\"stars_freed\":{},\"remaining\":{}",
                    r.dry_run,
                    r.removed
                        .iter()
                        .map(|n| jq(n))
                        .collect::<Vec<_>>()
                        .join(","),
                    r.stars_freed.len(),
                    r.remaining
                ));
            }
            let verb = if r.dry_run { "would remove" } else { "removed" };
            for n in &r.removed {
                say!("  {verb} {n}");
            }
            for p in &r.stars_freed {
                say!(
                    "  {} star {}",
                    if r.dry_run { "would delete" } else { "deleted" },
                    p.display()
                );
            }
            say!(
                "{}constellation {}: {} off the list, {} freed, {} remain",
                if r.dry_run { "dry run: " } else { "" },
                sky.display(),
                sigil::pretty::count(r.removed.len() as u64, "name", "names"),
                sigil::pretty::count(r.stars_freed.len() as u64, "star file", "star files"),
                sigil::pretty::count(r.remaining, "name", "names")
            );
        }
        SkyCmd::Scry {
            sky,
            pass,
            pass_file,
            talisman,
            identity,
            json,
        } => {
            let pass = pass.or(pass_file);
            let pass = resolve_pass(pass, talisman)?;
            let identities = load_identities(&identity)?;
            let text = sigil::scry_constellation_keys(&sky, pass.as_deref(), &identities)
                .map_err(|e| card_failure(&sky, &e.to_string()))?;
            let mut budget = sigil::recovery::ProbeBudget::from_env()?;
            let (condition, star) = sigil::recovery::assess_constellation(
                &sky,
                pass.as_deref(),
                &identities,
                &mut budget,
            )
            .map_err(|e| card_failure(&sky, &e.to_string()))?;
            let st = sigil::status::scry_status_constellation_assessed(
                &sky,
                pass.as_deref(),
                &identities,
                &condition,
            );
            let st = if json { Some(st?) } else { st.ok() };
            let text = match condition.unrecoverable_reason() {
                Some(why) => format!("{text}\nNOT recoverable: {why}"),
                None => text,
            };
            scry_verdict(
                &sky,
                text,
                &condition,
                st.as_ref(),
                None,
                star.as_deref(),
                None,
            )?;
        }
    }
    Ok(())
}

fn boot_pass(
    pass: Option<String>,
    talisman: Option<PathBuf>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let p = resolve_pass(pass, talisman)?;
    if p.is_some() {
        return Ok(p);
    }
    match std::env::var("SIGIL_WARD") {
        Ok(s) if !s.trim().is_empty() => Ok(Some(s)),
        _ => Ok(None),
    }
}

fn run_boot(cmd: BootCmd) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        BootCmd::Prepare {
            root,
            mode,
            pass,
            pass_file,
            talisman,
            only_mark,
            no_inject,
            json: _,
        } => {
            let pass = pass.or(pass_file);
            let pass = boot_pass(pass, talisman)?;
            let find = prepare_boot(&root, mode.into(), pass.as_deref(), only_mark)?;
            say!(
                "wrapped {} → {} ({})",
                find.payload.display(),
                find.mark.display(),
                match mode {
                    ModeArg::Glyph => "Glyph",
                    ModeArg::Reflection => "Reflection",
                    ModeArg::Seal => "Seal",
                }
            );
            if only_mark {
                say!("original squashfs removed (--only-mark). Stick must be writable, or initrd will De-scribe into RAM.");
            }
            let exe = std::env::current_exe()?;
            match copy_sigil_binary(&root, &exe) {
                Ok(p) => say!("helper → {}", p.display()),
                Err(e) => eprintln!("could not copy sigil onto the stick: {e}"),
            }
            if no_inject {
                say!("skipped initrd. Hook will run if the initrd already carries it, or: sigil boot install && rebuild the live initrd.");
            } else {
                match inject_initrd(&root, &exe) {
                    Ok(p) => say!("initrd injected → {} (backup next to it as .bak)", p.display()),
                    Err(sigil::Error::BootAttest { message, exit_code }) => {
                        return Err(signer_exit(message, exit_code));
                    }
                    Err(e) => eprintln!(
                        "initrd not injected ({e}). The stick still has live/sigil. Put the hook in the initrd, or: sigil boot install && rebuild the live initrd."
                    ),
                }
            }
            say!("boot: firmware still loads GRUB + kernel + initrd. Initrd Scrys, De-scribes if chewed, then the live image mounts.");
        }
        BootCmd::Mend {
            root,
            pass,
            pass_file,
            talisman,
            stage,
            scan,
            signer,
            json: _,
        } => {
            pin_signer(signer.as_deref())
                .map_err(|e| signer_exit(e.to_string(), sigil::EXIT_BOOT_SIGNATURE_FAILED))?;
            let pass = pass.or(pass_file);
            let pass = boot_pass(pass, talisman)?;
            let out = if scan {
                mend_scan(&stage, pass.as_deref())
            } else {
                let root = root.ok_or("boot mend needs a mounted USB path, or --scan")?;
                mend_boot(&root, pass.as_deref(), &stage)
            }
            .map_err(|e| -> Box<dyn std::error::Error> {
                match e {
                    sigil::Error::BootAttest { message, exit_code } => {
                        signer_exit(message, exit_code)
                    }
                    e => e.into(),
                }
            })?;
            match out {
                BootOutcome::Intact { find } => {
                    say!("boot intact: {} is itself", find.payload.display());
                }
                BootOutcome::Mended { find, wrote } => {
                    say!(
                        "boot mended: {} ← {}",
                        find.payload.display(),
                        wrote.display()
                    );
                }
            }
        }
        BootCmd::Install { prefix, json: _ } => {
            let wrote = install_hooks(&prefix)?;
            for p in &wrote {
                say!("wrote {}", p.display());
            }
            say!("rebuild the live USB's initrd so the stick carries these (update-initramfs / dracut), or run sigil boot prepare on the mounted stick.");
        }
    }
    Ok(())
}

/// `sigil mend` on a large-file pack: heal, then print what was done.
fn mend_pack_report(
    input: &std::path::Path,
    output: &std::path::Path,
    soft: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let rep = sigil::mend_pack_path(input, output, soft)?;
    let healed = sigil::pack_mend_summary(&rep);
    json_extra(&format!(
        ",\"kind\":\"work-pack\",\"stars\":{},\"facets_checked\":{}",
        rep.stars, rep.facets_checked
    ));
    say!(
        "mended large-file Sigil {} → {} ({healed}; {} parts verified{}{})",
        input.display(),
        output.display(),
        rep.stars,
        if rep.facets_checked {
            ", part list ok"
        } else {
            ", no part list"
        },
        if rep.soft_used { ", soft salvage" } else { "" }
    );
    Ok(())
}

/// `SEQ` or `SEQ:ROOT` (root optional).
type SeqRoot = (u64, Option<[u8; 32]>);
