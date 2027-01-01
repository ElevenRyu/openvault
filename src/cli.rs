//! Command-line interface.

use std::collections::BTreeSet;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use crate::apns;
use crate::audit;
use crate::discover;
use crate::history;
use crate::import::{self, Conflict, Format};
use crate::mac;
use crate::mcp;
use crate::names;
use crate::phone;
use crate::platform::{self, SecretBuf};
use crate::policy;
use crate::release;
use crate::run::{self, Request};
use crate::session;
use crate::sign;
use crate::sync;
use crate::unlock::{self, Auth};
use crate::update;
use crate::util;
use crate::vault::{self, Meta, MetaKeys, Vault};

#[derive(Parser)]
#[command(
    name = "openvault",
    version = concat!(env!("CARGO_PKG_VERSION"), " build ", env!("OPENVAULT_BUILD"), " (", env!("OPENVAULT_COMMIT"), ")"),
    about = "Agent-safe secrets vault: age-encrypted, Touch ID gated, no daemon.",
    long_about = "openvault keeps secrets as age-encrypted files and hands them to programs \
                  (and AI agents) as environment variables without ever showing the values.\n\n\
                  Quick start:\n  openvault init\n  openvault add github/token --env GITHUB_TOKEN\n  \
                  openvault run --env GITHUB_TOKEN -- gh api user"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a vault and print the paper recovery key.
    Init {
        /// How the value key is unlocked: se (Secure Enclave + Touch ID) or passphrase.
        #[arg(long)]
        unlock: Option<String>,
        /// Secure Enclave access control (age-plugin-se): any-biometry, current-biometry,
        /// any-biometry-or-passcode, passcode, none, ...
        #[arg(long, default_value = "any-biometry")]
        se_access_control: String,
        /// Write the recovery key to this file (0600) instead of the terminal.
        #[arg(long)]
        recovery_file: Option<PathBuf>,
        /// Allow printing the recovery key to a non-terminal stdout.
        #[arg(long)]
        reveal: bool,
    },
    /// Add or update a secret. The value is read from stdin or a hidden prompt — never argv.
    Add {
        name: String,
        /// Human description (searchable; encrypted at rest).
        #[arg(long = "desc", visible_alias = "description")]
        description: Option<String>,
        /// Tag (repeatable). The tag `confirm` forces a fresh Touch ID on every use.
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Environment variable name this secret is injected as (default: from the name).
        #[arg(long)]
        env: Option<String>,
        /// Restrict use to this directory tree (repeatable).
        #[arg(long)]
        scope: Vec<PathBuf>,
        /// Overwrite an existing value.
        #[arg(long, short)]
        force: bool,
        /// Only update metadata; keep the stored value.
        #[arg(long)]
        meta_only: bool,
    },
    /// Show a secret to a human at a terminal (Touch ID). Refuses pipes unless --reveal.
    Get {
        name: String,
        /// Print even though stdout is not a terminal. Still needs a terminal on stdin and
        /// a fresh Touch ID / passphrase (or OPENVAULT_IDENTITY, which is root access anyway).
        #[arg(long)]
        reveal: bool,
        /// One of several versions made on different Macs at the same time (see `sync status`).
        #[arg(long)]
        version: Option<String>,
    },
    /// List secret names (decrypts metadata only).
    Ls {
        prefix: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Fuzzy-search names, env vars, descriptions and tags. Never shows values.
    Search {
        #[arg(required = true)]
        query: Vec<String>,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// List the env vars available to a project directory.
    Env {
        /// Project directory (default: current directory).
        #[arg(long = "for")]
        dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Delete secrets.
    Rm {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Run a command with secrets injected as env vars; values are redacted from its output.
    Run {
        /// Secret ref to inject: `github/token`, `secret://github/token` or `VAR=ref` (repeatable, comma-separated).
        #[arg(long)]
        only: Vec<String>,
        /// Env var names to inject, resolved via .openvault.toml and secret metadata (comma-separated).
        #[arg(long)]
        env: Vec<String>,
        /// Start the child with a minimal environment (PATH, HOME, ...) plus the injected secrets.
        #[arg(long)]
        clean_env: bool,
        /// Don't redact output (exec directly). Requires an interactive terminal.
        #[arg(long)]
        no_redact: bool,
        /// Why, in a few words. Shown on the phone as your claim, next to what openvault knows.
        #[arg(long)]
        reason: Option<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Import from 1Password (.1pux/CSV), Bitwarden JSON, Apple Passwords CSV, LastPass CSV or .env.
    Import {
        file: Option<PathBuf>,
        /// Format (default: detected): 1pux, 1password-csv, bitwarden, apple-csv, lastpass-csv, dotenv
        #[arg(long)]
        from: Option<String>,
        /// Shorthand for `--from dotenv FILE`; env var names are kept for discovery.
        #[arg(long)]
        from_env_file: Option<PathBuf>,
        /// Prefix for every imported name, e.g. `bw` -> bw/github/password.
        #[arg(long)]
        prefix: Option<String>,
        /// Extra tag for every imported secret (repeatable).
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Show what would happen; write nothing.
        #[arg(long)]
        dry_run: bool,
        /// When a name already exists: skip, overwrite or rename.
        #[arg(long, default_value = "skip")]
        on_conflict: String,
        /// Revert an import batch (`last` for the most recent).
        #[arg(long, conflicts_with_all = ["file", "from_env_file", "dry_run"])]
        undo: Option<String>,
        /// Overwrite and delete the plaintext export after a successful import.
        #[arg(long)]
        shred: bool,
    },
    /// Show the audit log, or `audit verify` to check its hash chain.
    Audit {
        action: Option<String>,
        #[arg(short, default_value_t = 20)]
        n: usize,
    },
    /// Approve secrets ahead of time with one Touch ID, so `run` and MCP don't ask for them.
    Unlock {
        /// Secrets to approve for the current project. Without names: every secret not
        /// tagged `confirm`, in every project.
        names: Vec<String>,
        /// How long, e.g. 90s, 15m, 1h (default: session_ttl in vault.json, else 15m).
        #[arg(long = "for")]
        ttl: Option<String>,
    },
    /// End every grant now (and cancel requests waiting for approval).
    Lock,
    /// List what is currently approved, where, and for how long.
    Grants,
    /// Approve from your iPhone with Face ID: pair, list, sync, remove.
    Phone {
        #[command(subcommand)]
        cmd: PhoneCmd,
    },
    /// Use this vault on your other Macs through iCloud Drive. Without a subcommand: sync now.
    Sync {
        #[command(subcommand)]
        cmd: Option<SyncCmd>,
    },
    /// The Macs that can open this vault: list, add, remove.
    Mac {
        #[command(subcommand)]
        cmd: MacCmd,
    },
    /// Serve the agent tools (search, list_env, run) over MCP stdio.
    Mcp,
    /// Update to the latest release: download it, check the publisher's signature and
    /// Apple's notarization, swap the binary. Only a person at a terminal can do it
    /// (Touch ID). On Linux: build the latest main here.
    Update {
        /// Only show the installed and the latest version.
        #[arg(long)]
        check: bool,
        /// Build the latest main on this computer instead (needs git and Rust).
        #[arg(long)]
        from_source: bool,
    },
    /// macOS: sign an openvault that you built yourself with your Apple certificate, so
    /// that the Keychain does not ask again after every build. Once;
    /// `update --from-source` keeps using it. Published versions do not need it.
    Sign {
        /// Name or hash from `security find-identity -v -p codesigning`.
        identity: String,
    },
    /// Internal: the session agent process.
    #[command(name = "__agent", hide = true)]
    Agent,
    /// Internal: check a downloaded program the way `update` does (scripts/publish.sh).
    #[command(name = "__verify-release", hide = true)]
    VerifyRelease {
        file: PathBuf,
        /// Expect the signature of `publish.sh --rehearse`.
        #[arg(long)]
        rehearsal: bool,
    },
    /// Internal: Touch ID for a request that is also waiting on the phone.
    #[command(name = "__approve", hide = true)]
    Approve,
}

#[derive(Subcommand)]
enum SyncCmd {
    /// Share this vault through iCloud Drive (makes a backup first), or resume.
    On {
        /// Folder to use instead of iCloud Drive/openvault.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// What to call this Mac (default: its name in System Settings).
        #[arg(long)]
        name: Option<String>,
    },
    /// Stop syncing this Mac. The vault stays complete and usable here.
    Off,
    /// Show the folder, problems, and secrets that were changed on two Macs at once.
    Status,
    /// Keep one VERSION (from `sync status`) of a secret that was changed on two Macs at once.
    Pick { name: String, version: String },
}

#[derive(Subcommand)]
enum MacCmd {
    /// On a new Mac: ask to be added to your vault, and wait for the approval.
    Join {
        /// Shared folder (default: iCloud Drive/openvault).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// What to call this Mac (default: its name in System Settings).
        #[arg(long)]
        name: Option<String>,
        /// se (Secure Enclave + Touch ID, the default) or passphrase.
        #[arg(long)]
        unlock: Option<String>,
        /// Secure Enclave access control, see `openvault init --help`.
        #[arg(long, default_value = "any-biometry")]
        se_access_control: String,
        /// How long to wait for the approval.
        #[arg(long, default_value = "30m")]
        wait: String,
    },
    /// On a Mac that has the vault: approve a new Mac. Asks for the code it shows, then
    /// for Touch ID.
    Approve {
        /// How long to wait for iCloud to deliver the request.
        #[arg(long, default_value = "3m")]
        wait: String,
    },
    /// The Macs that can open this vault.
    List,
    /// Remove a Mac: changes the vault's keys and prints a new recovery key.
    Remove {
        /// Name or id from `openvault mac list`.
        mac: String,
        /// Write the new recovery key to this file (0600) instead of the terminal.
        #[arg(long)]
        recovery_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PhoneCmd {
    /// Pair an iPhone: shows a QR code for the OpenVault app, then asks for Touch ID.
    Enroll {
        /// Address to listen on (default: this Mac's Tailscale address, port 47600).
        #[arg(long)]
        addr: Option<std::net::SocketAddr>,
        /// Shell command to run when an approval is waiting (gets no details).
        #[arg(long)]
        notify: Option<String>,
        /// Also print the pairing data as text, to paste into the app.
        #[arg(long)]
        text: bool,
    },
    /// Show the paired phone and which secrets it can approve.
    Status,
    /// Let the phone approve secrets added or changed since the last Touch ID.
    Sync,
    /// Set (or, without a command, clear) the notification command.
    Notify { command: Option<String> },
    /// Push notifications straight from this Mac to Apple. With a key file: import it
    /// into the login Keychain. Then connect the phone and send a test notification.
    Push {
        /// APNs signing key (.p8) from your Apple developer account.
        #[arg(requires_all = ["key_id", "team_id"])]
        key: Option<PathBuf>,
        /// The key's 10-character id.
        #[arg(long, requires = "key")]
        key_id: Option<String>,
        /// Your 10-character Apple developer team id.
        #[arg(long, requires = "key")]
        team_id: Option<String>,
        /// The key works with Apple's production service only (the app from
        /// TestFlight or the App Store). Kept next to the other key.
        #[arg(long, requires = "key")]
        production: bool,
        /// Delete the keys from this Mac and stop sending.
        #[arg(long, conflicts_with = "key")]
        off: bool,
    },
    /// Unpair the phone and end every grant.
    Remove,
}

pub fn main() -> i32 {
    platform::harden_process();
    let cli = Cli::parse();
    match dispatch(cli.cmd) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("openvault: {e:#}");
            1
        }
    }
}

fn cwd() -> Result<PathBuf> {
    Ok(std::env::current_dir()?.canonicalize()?)
}

/// The vault and its metadata key, brought up to date with the other Macs.
fn open_vault() -> Result<(Vault, MetaKeys)> {
    let v = Vault::open()?;
    let mk = unlock::meta_keys(&v)?;
    sync::auto(&v, &mk, false);
    Ok((v, mk))
}

fn dispatch(cmd: Cmd) -> Result<i32> {
    match cmd {
        Cmd::Init {
            unlock,
            se_access_control,
            recovery_file,
            reveal,
        } => cmd_init(unlock, se_access_control, recovery_file, reveal),
        Cmd::Add {
            name,
            description,
            tags,
            env,
            scope,
            force,
            meta_only,
        } => cmd_add(&name, description, tags, env, scope, force, meta_only),
        Cmd::Get {
            name,
            reveal,
            version,
        } => cmd_get(&name, reveal, version),
        Cmd::Ls { prefix, json } => cmd_ls(prefix, json),
        Cmd::Search { query, json, limit } => cmd_search(&query.join(" "), json, limit),
        Cmd::Env { dir, json } => cmd_env(dir, json),
        Cmd::Rm { names } => cmd_rm(&names),
        Cmd::Run {
            only,
            env,
            clean_env,
            no_redact,
            reason,
            command,
        } => cmd_run(only, env, clean_env, no_redact, reason, command),
        Cmd::Import {
            file,
            from,
            from_env_file,
            prefix,
            tags,
            dry_run,
            on_conflict,
            undo,
            shred,
        } => cmd_import(
            file,
            from,
            from_env_file,
            prefix,
            tags,
            dry_run,
            &on_conflict,
            undo,
            shred,
        ),
        Cmd::Audit { action, n } => cmd_audit(action.as_deref(), n),
        Cmd::Unlock { names, ttl } => cmd_unlock(&names, ttl),
        Cmd::Lock => {
            let v = Vault::open()?;
            if session::lock(&v)? {
                eprintln!("openvault: locked");
            } else {
                eprintln!("openvault: no active session");
            }
            Ok(0)
        }
        Cmd::Grants => cmd_grants(),
        Cmd::Phone { cmd } => cmd_phone(cmd),
        Cmd::Sync { cmd } => cmd_sync(cmd),
        Cmd::Mac { cmd } => cmd_mac(cmd),
        Cmd::Approve => {
            session::approve_pending()?;
            Ok(0)
        }
        Cmd::Agent => {
            session::serve_agent()?;
            Ok(0)
        }
        Cmd::Update { check, from_source } => cmd_update(check, from_source),
        Cmd::VerifyRelease { file, rehearsal } => {
            let publisher = if rehearsal {
                release::Publisher::rehearsal()
            } else {
                release::Publisher::official()
            };
            release::verify(&file, &publisher)?;
            println!("{}", release::version(&file)?);
            Ok(0)
        }
        Cmd::Sign { identity } => cmd_sign(&identity),
        Cmd::Mcp => {
            mcp::serve()?;
            Ok(0)
        }
    }
}

/// Whether a person could be at the other end: input, output and errors are all
/// a terminal. Agents and `openvault mcp` run commands with pipes.
fn at_terminal() -> bool {
    util::stdin_is_tty() && util::stdout_is_tty() && io::stderr().is_terminal()
}

/// Proof that a person wants the installed program replaced: a typed `y`, then
/// Touch ID or the passphrase. A `y` can be faked through a pseudo-terminal; the
/// other cannot. Returns the vault that asked, for the audit log, or `None` on "no".
fn confirm_replacing(op: &str, question: &str) -> Result<Option<Vault>> {
    eprint!("\n{question} [y/N] ");
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if !answer.trim().eq_ignore_ascii_case("y") {
        return Ok(None);
    }
    let v = update::person_vault(&platform::account_home()?)?;
    // Logged before the prompt: killing openvault while it waits must leave a trace.
    let asked = Some("asking for Touch ID or the passphrase".into());
    audit::record(&v.home, &format!("{op}-ask"), &[], true, asked, "cli")?;
    if let Err(e) = unlock::value_key(&v, true) {
        audit::record(&v.home, op, &[], false, Some(format!("{e:#}")), "cli")?;
        return Err(e);
    }
    Ok(Some(v))
}

/// Stop the session agents: that of the vault that confirmed, and that of
/// `OPENVAULT_HOME` if it is another one.
fn lock_agents(person: &Vault) -> Result<()> {
    session::lock(person)?;
    if let Ok(v) = Vault::open() {
        if v.home != person.home {
            session::lock(&v)?;
        }
    }
    Ok(())
}

/// Re-sign the installed programs. The copy is swapped in like an update.
fn cmd_sign(identity: &str) -> Result<i32> {
    if !at_terminal() {
        bail!("only a person at a terminal can sign openvault");
    }
    if !cfg!(target_os = "macos") {
        bail!("`openvault sign` is only needed on macOS");
    }
    let exe = std::env::current_exe()?.canonicalize()?;
    if release::is_published(&exe, &release::Publisher::official())? {
        bail!("this openvault is a published version and is signed already; your own signature would only replace its notarized one");
    }
    let question = format!("Sign {} with {identity:?}?", exe.display());
    let Some(person) = confirm_replacing("sign", &question)? else {
        eprintln!("openvault: not signed");
        return Ok(1);
    };
    let result = (|| -> Result<sign::Signature> {
        let cache = update::cache_dir()?;
        let _lock = update::exclusive(&cache)?;
        let work = update::Workspace::new(&cache)?;
        let copy = work.dir.join("openvault");
        std::fs::copy(&exe, &copy).context("could not copy openvault")?;
        let s = sign::sign(&copy, identity)?;
        if release::signed_by(&copy, &release::Publisher::official())? {
            bail!("this certificate is for published versions, which are notarized too; use an Apple Development certificate");
        }
        // The agent of the old signature goes away.
        lock_agents(&person)?;
        update::install(&copy, &exe, |_| Ok(()))?;
        // It is installed: failing to stop an agent now is not a failure to sign.
        let _ = lock_agents(&person);
        Ok(s)
    })();
    let detail = match &result {
        Ok(s) => format!("{} (team {})", s.authority, s.team),
        Err(e) => format!("{e:#}"),
    };
    audit::record(
        &person.home,
        "sign",
        &[],
        result.is_ok(),
        Some(detail),
        "cli",
    )?;
    let s = result?;
    eprintln!(
        "openvault: signed by {} (team {}). macOS asks once more for each Keychain item: choose Always Allow.",
        s.authority, s.team
    );
    Ok(0)
}

/// What `update` found, before it asks.
enum Offer {
    /// A published program, downloaded and verified.
    Release(release::Update),
    /// The latest `main`, to be built here.
    Source(update::Source, update::Fetched),
}

fn cmd_update(check: bool, from_source: bool) -> Result<i32> {
    if !check && !at_terminal() {
        bail!("only a person at a terminal can update openvault; `openvault update --check` works anywhere");
    }
    let from_source = from_source || !cfg!(target_os = "macos");
    if !from_source && !release::AVAILABLE {
        bail!("there is no published version for this kind of Mac; `openvault update --from-source` builds it here (needs Rust)");
    }
    let exe = std::env::current_exe()?.canonicalize()?;
    let cache = update::cache_dir()?;
    let _lock = (!check).then(|| update::exclusive(&cache)).transpose()?;
    let work = update::Workspace::new(&cache)?;
    let found = if from_source {
        find_source(&work)?
    } else {
        find_release(&work, &exe)?
    };
    let Some((offer, new)) = found else {
        println!("openvault is up to date.");
        return Ok(0);
    };
    if check {
        let flag = if from_source && cfg!(target_os = "macos") {
            " --from-source"
        } else {
            ""
        };
        println!("\nRun `openvault update{flag}` to install it.");
        return Ok(0);
    }

    let verb = if from_source { "Build" } else { "Install" };
    let question = format!("{verb} this and replace {}?", exe.display());
    let Some(person) = confirm_replacing("update", &question)? else {
        eprintln!("openvault: not updated");
        return Ok(1);
    };
    let result = (|| -> Result<()> {
        let unchanged = "not updated; the installed version is unchanged";
        let built = match &offer {
            Offer::Release(_) => None,
            Offer::Source(source, fetched) => {
                let built = update::build(source, &work, fetched).context(unchanged)?;
                if cfg!(target_os = "macos") {
                    keep_signature(&exe, &built).context(unchanged)?;
                }
                Some(built)
            }
        };
        // The old session agent only serves the old binary. Once more after the
        // swap, for one that started in between.
        lock_agents(&person)?;
        match (&offer, built) {
            (_, Some(built)) => update::install(&built, &exe, |_| Ok(()))?,
            // Signed by the publisher: never signed again here.
            (Offer::Release(update), None) => update.install(&exe).context(unchanged)?,
            (Offer::Source(..), None) => unreachable!("a source is built above"),
        }
        // It is installed: failing to stop an agent now is not a failed update.
        let _ = lock_agents(&person);
        Ok(())
    })();
    let how = if from_source { "source" } else { "release" };
    let mut detail = format!("{} -> {new} ({how})", update::COMMIT);
    if let Err(e) = &result {
        detail = format!("{detail}: {e:#}");
    }
    audit::record(
        &person.home,
        "update",
        &[],
        result.is_ok(),
        Some(detail),
        "cli",
    )?;
    result?;
    eprintln!("openvault: updated to {}", update::short(&new));
    // Let the Keychain question come up now, while somebody is here to answer it,
    // and not in the middle of an agent's next command.
    if cfg!(target_os = "macos") && Vault::open().is_ok() {
        eprintln!(
            "openvault: if macOS asks to let the new version use `openvault.meta`, \
             enter your login password and choose Always Allow."
        );
        let ok = std::process::Command::new(&exe)
            .arg("ls")
            .stdout(std::process::Stdio::null())
            .status()?
            .success();
        if !ok {
            eprintln!("openvault: the new version could not list the vault; run `openvault ls`");
        }
    }
    eprintln!(
        "openvault: restart running agent sessions; their MCP servers are still the old version."
    );
    Ok(0)
}

/// Download the latest release and verify it. `None` if it is installed already.
fn find_release(work: &update::Workspace, exe: &Path) -> Result<Option<(Offer, String)>> {
    let installed = release::Version::installed();
    println!("installed: {installed}");
    let published = release::is_published(exe, &release::Publisher::official())?;
    let found = release::find(
        &release::Channel::official(),
        release::official,
        &installed,
        published,
        &work.dir.join("openvault"),
    )?;
    let Some(update) = found else {
        return Ok(None);
    };
    let new = update.version.clone();
    println!("latest:    {new}");
    if installed.commit == new.commit {
        println!("\nThe installed version was built on this Mac; this is the published one.");
    } else if installed.build == 0 {
        println!("\nThe installed build does not know its age, so whether this is newer was not checked.");
    } else {
        println!(
            "\nChanges: https://github.com/ElevenRyu/openvault/compare/{}...{}",
            update::short(&installed.commit),
            update::short(&new.commit)
        );
    }
    Ok(Some((Offer::Release(update), new.commit)))
}

/// Fetch the latest `main`. `None` if it is installed already.
fn find_source(work: &update::Workspace) -> Result<Option<(Offer, String)>> {
    let source = update::Source::official();
    let fetched = update::fetch(&source, work)?;
    println!("installed: {}", update::COMMIT);
    println!("latest:    {}", fetched.head);
    match update::new_commits(&source, &fetched, update::COMMIT)? {
        Some(c) if c.is_empty() => return Ok(None),
        Some(c) => {
            println!("\nNew on main:");
            for line in c {
                println!("  {line}");
            }
        }
        None => println!("\nThe installed build does not know its commit."),
    }
    let head = fetched.head.clone();
    Ok(Some((Offer::Source(source, fetched), head)))
}

/// Sign a new build like the installed one, so the Keychain keeps knowing it.
fn keep_signature(installed: &Path, built: &Path) -> Result<()> {
    // The publisher's own signature is for releases: a local build must not carry
    // it, not even on the Mac that holds the key.
    if release::signed_by(installed, &release::Publisher::official())? {
        eprintln!("openvault: this build replaces a published version and is not signed, so macOS will ask for the Keychain items again; see `openvault sign --help`");
        return Ok(());
    }
    let Some(old) = sign::signature(installed)? else {
        eprintln!("openvault: this build is not signed, so macOS will ask again after the update; see `openvault sign --help`");
        return Ok(());
    };
    let new = sign::sign(built, &sign::identity(&old.authority)?)?;
    if new.team != old.team {
        bail!("the signing identity now belongs to another team");
    }
    Ok(())
}

fn cmd_init(
    unlock_m: Option<String>,
    se_ac: String,
    recovery_file: Option<PathBuf>,
    reveal: bool,
) -> Result<i32> {
    if recovery_file.is_none() && !reveal && !util::stdout_is_tty() {
        bail!("refusing to print the recovery key to a non-terminal; use --recovery-file PATH (or --reveal)");
    }
    let home = vault::home_dir()?;
    let res = unlock::init(
        &home,
        &unlock::InitOptions {
            unlock: unlock_m,
            se_access_control: se_ac,
        },
    )?;
    eprintln!(
        "openvault: vault created at {} (values unlock with: {}, metadata cache: {})",
        home.display(),
        if res.unlock == "se" {
            "Secure Enclave / Touch ID"
        } else {
            "passphrase"
        },
        res.meta_cache
    );
    show_recovery(&res.recovery_key, recovery_file.as_deref())?;
    Ok(0)
}

fn show_recovery(key: &SecretString, file: Option<&Path>) -> Result<()> {
    match file {
        Some(p) => {
            util::write_atomic(p, format!("{}\n", key.expose_secret()).as_bytes())?;
            eprintln!("openvault: recovery key written to {} — print it, store it offline, then delete the file.", p.display());
        }
        None => {
            println!(
                "\nRECOVERY KEY — write this down and keep it offline. It decrypts everything:\n"
            );
            println!("    {}\n", key.expose_secret());
            println!("To recover: OPENVAULT_IDENTITY=<key> openvault ...   (or plain `age -d -i` on keys/recovery.age)");
        }
    }
    Ok(())
}

fn read_value(name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut v = if io::stdin().is_terminal() {
        let s = rpassword::prompt_password(format!("Value for {name} (hidden): "))?;
        Zeroizing::new(s.into_bytes())
    } else {
        let mut buf = Zeroizing::new(Vec::new());
        io::stdin()
            .take(vault::MAX_VALUE_LEN as u64 + 2)
            .read_to_end(&mut buf)?;
        if buf.ends_with(b"\r\n") {
            let n = buf.len() - 2;
            buf.truncate(n);
        } else if buf.ends_with(b"\n") {
            let n = buf.len() - 1;
            buf.truncate(n);
        }
        buf
    };
    if v.is_empty() {
        bail!("empty value; nothing stored");
    }
    if v.len() > vault::MAX_VALUE_LEN {
        v.clear();
        bail!("value too large (max {} bytes)", vault::MAX_VALUE_LEN);
    }
    Ok(v)
}

fn cmd_add(
    name: &str,
    description: Option<String>,
    tags: Vec<String>,
    env: Option<String>,
    scope: Vec<PathBuf>,
    force: bool,
    meta_only: bool,
) -> Result<i32> {
    let name = names::strip_ref(name);
    names::validate(name)?;
    if let Some(e) = &env {
        names::validate_env_var(e)?;
    }
    let (v, mk) = open_vault()?;
    let existing = v.read_meta(&mk, name)?;
    if meta_only && existing.is_none() {
        bail!("{name} does not exist");
    }
    if existing.is_some() && !force && !meta_only {
        bail!("{name} already exists; use --force to replace its value or --meta-only to edit metadata");
    }
    let now = util::now_utc();
    let mut meta = existing.unwrap_or_else(|| {
        let mut m = Meta::new(name);
        m.created = Some(now.clone());
        m
    });
    if description.is_some() {
        meta.description = description;
    }
    if !tags.is_empty() {
        meta.tags = tags.iter().map(|t| names::slug(t)).collect();
    }
    if env.is_some() {
        meta.env = env;
    }
    if !scope.is_empty() {
        meta.scope = scope
            .iter()
            .map(|s| s.canonicalize().map(|p| p.display().to_string()))
            .collect::<std::io::Result<_>>()
            .context("--scope must be an existing directory")?;
    }
    meta.updated = Some(now);
    if meta_only {
        v.put_meta(&mk, &meta)?;
        eprintln!("openvault: updated metadata for {name}");
    } else {
        let value = read_value(name)?;
        v.put(&mk, &meta, &value)?;
        eprintln!("openvault: stored {name} (env: {})", meta.env_var());
    }
    sync::auto(&v, &mk, true);
    audit::record(
        &v.home,
        if meta_only { "meta" } else { "add" },
        &[name.to_string()],
        true,
        None,
        "cli",
    )?;
    Ok(0)
}

fn cmd_get(name: &str, reveal: bool, version: Option<String>) -> Result<i32> {
    let name = names::strip_ref(name).to_string();
    names::validate(&name)?;
    let v = Vault::open()?;
    let env_key = std::env::var_os(unlock::ENV_IDENTITY).is_some();
    let to_tty = util::stdout_is_tty();
    let refuse = |why: &str| -> Result<i32> {
        let _ = audit::record(
            &v.home,
            "get",
            std::slice::from_ref(&name),
            false,
            Some(why.to_string()),
            "cli",
        );
        bail!(
            "{why}. Secrets are never printed for programs or agents: use \
             `openvault run --only {name} -- <cmd>` to inject it instead"
        )
    };
    if !to_tty && !reveal {
        return refuse("refusing to print a secret to a non-terminal (pipe, file or agent)");
    }
    if reveal && !to_tty && !env_key && !util::stdin_is_tty() {
        return refuse("--reveal needs a human at a terminal (stdin is not a terminal)");
    }
    let mk = unlock::meta_keys(&v)?;
    sync::auto(&v, &mk, false);
    let meta = v
        .read_meta(&mk, &name)?
        .with_context(|| format!("no secret named {name}"))?;
    let cwd = cwd()?;
    let project = policy::find(&cwd)?;
    if let Err(e) = run::check_access(&meta, project.as_ref(), &cwd) {
        return refuse(&e.to_string());
    }
    let confirm = meta.needs_confirm(
        project
            .as_ref()
            .map(|p| p.confirm_tags.as_slice())
            .unwrap_or(&[]),
    );
    let vk = unlock::value_key(&v, confirm)?;
    if vk.auth == Auth::Interactive && !util::stdin_is_tty() && !to_tty {
        return refuse("--reveal needs a human at a terminal");
    }
    let value: SecretBuf = match version {
        None => v.read_value(&mk, &vk.identity, &name)?,
        Some(n) => {
            let (ct, _) = sync::version(&v, &mk, &name, &n)?;
            Vault::open_value(&vk.identity, &ct, &name)?
        }
    };
    audit::record(
        &v.home,
        "get",
        std::slice::from_ref(&name),
        true,
        Some(if reveal {
            "reveal".into()
        } else {
            "tty".into()
        }),
        "cli",
    )?;
    let mut out = io::stdout().lock();
    out.write_all(value.as_bytes())?;
    if to_tty {
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(0)
}

fn cmd_ls(prefix: Option<String>, json: bool) -> Result<i32> {
    let (v, mk) = open_vault()?;
    let mut all = v.all_meta(&mk)?;
    if let Some(p) = prefix {
        let p = names::strip_ref(&p).trim_end_matches('/').to_string();
        all.retain(|m| m.name == p || m.name.starts_with(&format!("{p}/")));
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&all)?);
    } else {
        for m in all {
            println!("{}", m.name);
        }
    }
    Ok(0)
}

fn cmd_search(query: &str, json: bool, limit: usize) -> Result<i32> {
    let (v, mk) = open_vault()?;
    let hits = discover::search(&v.all_meta(&mk)?, query, limit);
    if json {
        println!("{}", serde_json::to_string_pretty(&hits)?);
        return Ok(0);
    }
    if hits.is_empty() {
        eprintln!("openvault: no matches for {query:?}");
        return Ok(1);
    }
    let rows: Vec<Vec<String>> = hits
        .iter()
        .map(|h| {
            vec![
                h.reference.clone(),
                h.env.clone(),
                h.tags.join(","),
                h.description.clone().unwrap_or_default(),
            ]
        })
        .collect();
    print!(
        "{}",
        util::table(&["REF", "ENV", "TAGS", "DESCRIPTION"], &rows)
    );
    Ok(0)
}

fn cmd_env(dir: Option<PathBuf>, json: bool) -> Result<i32> {
    let dir = match dir {
        Some(d) => d
            .canonicalize()
            .with_context(|| format!("no such directory {}", d.display()))?,
        None => cwd()?,
    };
    let (v, mk) = open_vault()?;
    let project = policy::find(&dir)?;
    let entries = discover::env_for(&v.all_meta(&mk)?, project.as_ref(), &dir);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dir": dir,
                "project_file": project.as_ref().map(|p| p.file.display().to_string()),
                "env": entries
            }))?
        );
        return Ok(0);
    }
    if let Some(p) = &project {
        eprintln!("openvault: policy {}", p.file.display());
    }
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                e.var.clone(),
                e.reference.clone(),
                e.source.clone(),
                e.description.clone().unwrap_or_default(),
            ]
        })
        .collect();
    print!(
        "{}",
        util::table(&["VAR", "REF", "SOURCE", "DESCRIPTION"], &rows)
    );
    Ok(0)
}

fn cmd_rm(list: &[String]) -> Result<i32> {
    let (v, mk) = open_vault()?;
    let mut code = 0;
    let mut removed = Vec::new();
    for n in list {
        let n = names::strip_ref(n);
        names::validate(n)?;
        if v.remove(&mk, n)? {
            eprintln!("openvault: removed {n}");
            removed.push(n.to_string());
        } else {
            eprintln!("openvault: no secret named {n}");
            code = 1;
        }
    }
    if !removed.is_empty() {
        audit::record(&v.home, "rm", &removed, true, None, "cli")?;
        sync::auto(&v, &mk, true);
    }
    Ok(code)
}

fn cmd_run(
    only: Vec<String>,
    env: Vec<String>,
    clean_env: bool,
    no_redact: bool,
    reason: Option<String>,
    command: Vec<String>,
) -> Result<i32> {
    if no_redact && !(util::stdin_is_tty() && util::stdout_is_tty()) {
        bail!("--no-redact requires an interactive terminal (stdin and stdout); agents always get redacted output");
    }
    let (v, mk) = open_vault()?;
    let req = Request {
        only,
        env,
        cwd: cwd()?,
        inherited: std::env::vars().collect(),
        command: command.clone(),
        reason,
    };
    let prepared = run::prepare(&v, &mk, &req, "cli")?;
    drop(mk);
    let cmd = run::build_command(&command, &prepared, clean_env, None)?;
    if no_redact {
        run::exec(cmd)
    } else {
        run::run_streaming(cmd, &prepared)
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_import(
    file: Option<PathBuf>,
    from: Option<String>,
    from_env_file: Option<PathBuf>,
    prefix: Option<String>,
    tags: Vec<String>,
    dry_run: bool,
    on_conflict: &str,
    undo: Option<String>,
    shred: bool,
) -> Result<i32> {
    let (v, mk) = open_vault()?;
    if let Some(id) = undo {
        let id = if id == "last" {
            import::latest_batch(&v)?
        } else {
            id
        };
        let (n, kept) = import::undo(&v, &mk, &id)?;
        for k in &kept {
            eprintln!("openvault: kept {k}: changed since the import");
        }
        eprintln!("openvault: undid import {id}: {n} secret(s) reverted");
        audit::record(&v.home, "import-undo", &[id], true, None, "cli")?;
        sync::auto(&v, &mk, true);
        return Ok(0);
    }
    let conflict = Conflict::parse(on_conflict)?;
    let (path, format) = match (file, from_env_file) {
        (Some(_), Some(_)) => bail!("give either FILE or --from-env-file, not both"),
        (None, Some(p)) => (p, Some(Format::Dotenv)),
        (Some(p), None) => (p, from.as_deref().map(Format::parse).transpose()?),
        (None, None) => {
            bail!("nothing to import: pass FILE (or --from-env-file FILE, or --undo ID)")
        }
    };
    let data = import::read_capped(&path)?;
    let format = match format {
        Some(f) => f,
        None => import::detect(&path, &data[..data.len().min(4096)])?,
    };
    let items = import::parse(format, &data)?;
    drop(data);
    let file_label = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut records = import::to_records(items, prefix.as_deref(), format, &file_label)?;
    for r in &mut records {
        for t in &tags {
            r.meta.tags.push(names::slug(t));
        }
    }
    let existing: BTreeSet<String> = v.all_meta(&mk)?.into_iter().map(|m| m.name).collect();
    let plan = import::plan(&records, &existing, conflict);
    print!("{}", import::render_plan(&records, &plan));
    if dry_run {
        let adds = plan
            .iter()
            .filter(|p| p.action != import::Action::Skip)
            .count();
        eprintln!(
            "openvault: dry run ({}): {adds} to write, {} skipped — nothing written",
            format.id(),
            plan.len() - adds
        );
        return Ok(0);
    }
    let res = import::apply(&v, &mk, &mut records, &plan, format)?;
    audit::record(
        &v.home,
        "import",
        std::slice::from_ref(&res.batch),
        true,
        Some(format!(
            "{} added, {} overwritten, {} skipped from {}",
            res.added,
            res.overwritten,
            res.skipped,
            format.id()
        )),
        "cli",
    )?;
    eprintln!(
        "openvault: imported batch {} ({}): {} added, {} overwritten, {} skipped\nopenvault: undo with: openvault import --undo {}",
        res.batch,
        format.id(),
        res.added,
        res.overwritten,
        res.skipped,
        res.batch
    );
    sync::auto(&v, &mk, true);
    maybe_shred(&path, shred)?;
    Ok(0)
}

fn maybe_shred(path: &Path, shred: bool) -> Result<()> {
    let mut do_it = shred;
    if !shred && util::stdin_is_tty() && io::stderr().is_terminal() {
        eprint!(
            "openvault: {} contains plaintext secrets. Shred it now? [y/N] ",
            path.display()
        );
        let mut s = String::new();
        io::stdin().read_line(&mut s)?;
        do_it = s.trim().eq_ignore_ascii_case("y");
    }
    if do_it {
        import::shred(path)?;
        eprintln!("openvault: shredded {} (note: SSD/APFS copies may survive; empty the Trash and any backups)", path.display());
    } else {
        eprintln!(
            "openvault: WARNING: {} still holds plaintext secrets — delete it (`--shred` does this)",
            path.display()
        );
    }
    Ok(())
}

fn cmd_audit(action: Option<&str>, n: usize) -> Result<i32> {
    let home = vault::home_dir()?;
    Vault::open_at(&home)?;
    match action {
        Some("verify") => {
            let count = audit::verify(&home)?;
            println!("ok: {count} entries, hash chain intact");
        }
        None | Some("show") => {
            for l in audit::tail(&home, n)? {
                println!("{l}");
            }
        }
        Some(other) => bail!("unknown audit action {other:?} (use `verify`)"),
    }
    Ok(0)
}

fn cmd_unlock(list: &[String], ttl: Option<String>) -> Result<i32> {
    let v = Vault::open()?;
    let ttl = match ttl {
        Some(t) => session::parse_duration(&t)?,
        None => session::configured_ttl(&v)?,
    };
    if ttl.is_zero() {
        bail!("session TTL is 0 (grants disabled); pass --for 15m");
    }
    let mk = unlock::meta_keys(&v)?;
    sync::auto(&v, &mk, false);
    let cwd = cwd()?;
    let (names, scope): (Vec<String>, Option<&Path>) = if list.is_empty() {
        let all = v.all_meta(&mk)?;
        let open = all.into_iter().filter(|m| !m.needs_confirm(&[]));
        (open.map(|m| m.name).collect(), None)
    } else {
        let mut out = vec![];
        for n in list {
            let n = names::strip_ref(n);
            names::validate(n)?;
            if v.read_meta(&mk, n)?.is_none() {
                bail!("no secret named {n}");
            }
            out.push(n.to_string());
        }
        (out, Some(&cwd))
    };
    // Always a fresh human unlock: never extend a grant from a grant.
    let asked = util::unix_now();
    let vk = unlock::value_key(&v, false)?;
    session::sync_phone(&v, &mk, &vk.identity);
    if names.is_empty() {
        bail!("there are no secrets to unlock (those tagged `confirm` are always approved one use at a time)");
    }
    session::grant(&v, &mk, &vk.identity, &names, scope, ttl)?;
    audit::record(
        &v.home,
        "unlock",
        &names,
        true,
        Some(format!("session {}", session::human(ttl))),
        "cli",
    )?;
    history::Event {
        id: util::random_hex(16),
        result: history::APPROVED.into(),
        how: history::at_mac(&v.cfg.unlock),
        ttl: Some(ttl.as_secs()),
        items: if scope.is_none() {
            vec![]
        } else {
            names.clone()
        },
        dir: match scope {
            Some(d) => Some(policy::find(d)?.map_or(d.to_path_buf(), |p| p.root))
                .map(|d| d.display().to_string()),
            None => None,
        },
        asked,
        at: util::unix_now(),
        ..Default::default()
    }
    .record(&v.home, "cli");
    eprintln!(
        "openvault: {} unlocked for {} — `openvault lock` ends it early; secrets tagged `confirm` still need a fresh approval",
        if list.is_empty() {
            format!("all {} secrets", names.len())
        } else {
            names.join(", ")
        },
        session::human(ttl)
    );
    Ok(0)
}

fn cmd_grants() -> Result<i32> {
    let v = Vault::open()?;
    let grants = match session::Client::connect(&v) {
        Some(c) => c.grants()?,
        None => vec![],
    };
    if grants.is_empty() {
        eprintln!("openvault: nothing is approved right now");
        return Ok(0);
    }
    let rows: Vec<Vec<String>> = grants
        .iter()
        .map(|g| {
            vec![
                g["name"].as_str().unwrap_or_default().into(),
                match g["project"].as_str() {
                    Some("*") => "(any)".into(),
                    Some(p) => p.into(),
                    None => "(no project)".into(),
                },
                g["via"].as_str().unwrap_or_default().into(),
                format!("{}s", g["expires_in"].as_u64().unwrap_or(0)),
            ]
        })
        .collect();
    print!(
        "{}",
        util::table(&["NAME", "PROJECT", "APPROVED ON", "LEFT"], &rows)
    );
    Ok(0)
}

fn cmd_phone(cmd: PhoneCmd) -> Result<i32> {
    let v = Vault::open()?;
    let paired = || phone::load(&v)?.context("no phone is paired; run `openvault phone enroll`");
    match cmd {
        PhoneCmd::Enroll { addr, notify, text } => phone_enroll(&v, addr, notify, text)?,
        PhoneCmd::Status => {
            let r = paired()?;
            let mk = unlock::meta_keys(&v)?;
            let all = v.all_meta(&mk)?;
            let stale: Vec<&str> = all
                .iter()
                .filter(|m| phone::current_wrap(&v, &mk, m).is_none())
                .map(|m| m.name.as_str())
                .collect();
            println!("paired with {} since {} ({})", r.device, r.enrolled, r.addr);
            println!(
                "can approve {} of {} secrets",
                all.len() - stale.len(),
                all.len()
            );
            if !stale.is_empty() {
                println!(
                    "not yet: {} (run `openvault phone sync` at the Mac)",
                    stale.join(", ")
                );
            }
            println!("push notifications: {}", apns::status(&v, &r.sign_pk)?);
        }
        PhoneCmd::Sync => {
            paired()?;
            let mk = unlock::meta_keys(&v)?;
            let vk = unlock::value_key(&v, false)?;
            let n = phone::sync(&v, &mk, &vk.identity)?;
            eprintln!("openvault: {n} secret(s) updated for the phone");
        }
        PhoneCmd::Notify { command } => {
            let mut r = paired()?;
            r.notify = command;
            phone::save(&v, &r)?;
        }
        PhoneCmd::Push { off: true, .. } => {
            apns::forget_key(&v)?;
            eprintln!("openvault: push notifications are off; revoke the key in your Apple developer account if you no longer need it");
        }
        PhoneCmd::Push {
            key,
            key_id,
            team_id,
            production,
            ..
        } => {
            // What `ov` stores in the Keychain, `openvault` cannot read without asking.
            let me = std::env::current_exe()?.canonicalize()?;
            if me.ends_with("ov") {
                bail!("run `openvault phone push` instead of `ov phone push`");
            }
            if let (Some(k), Some(kid), Some(team)) = (key, key_id, team_id) {
                apns::import_key(&v, &k, &kid, &team, production)?;
                eprintln!(
                    "openvault: the key is in this Mac's login Keychain; {} is not needed any more (Apple does not let you download it again)",
                    k.display()
                );
            }
            phone_push(&v, &paired()?)?;
        }
        PhoneCmd::Remove => {
            session::lock(&v)?;
            if phone::remove(&v)? {
                audit::record(&v.home, "phone-remove", &[], true, None, "cli")?;
                eprintln!("openvault: phone unpaired");
            } else {
                eprintln!("openvault: no phone is paired");
            }
        }
    }
    Ok(0)
}

/// Get the phone's push address and prove that a notification goes through.
fn phone_push(v: &Vault, r: &phone::Record) -> Result<()> {
    if !apns::has_key(v)? {
        bail!("there is no APNs key on this Mac; run `openvault phone push KEY.p8 --key-id ID --team-id ID`");
    }
    session::hang_up(v);
    let listener = std::net::TcpListener::bind(r.addr).with_context(|| {
        format!(
            "cannot listen on {} (is Tailscale on, or a request waiting?)",
            r.addr
        )
    })?;
    eprintln!("openvault: open OpenVault on your iPhone (Tailscale on) and allow notifications. Waiting 2 minutes…");
    eprintln!("openvault: the phone does not see new requests until this command ends");
    let until = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let got = std::sync::atomic::AtomicBool::new(false);
    let done = || got.load(std::sync::atomic::Ordering::SeqCst);
    let name = phone::computer_name();
    phone::serve(
        &listener,
        &r.pair_key,
        &v.cfg.id,
        &|| done() || std::time::Instant::now() >= until,
        &|m| {
            if m["push"].is_object() && apns::remember(v, &r.sign_pk, &m["push"]).is_ok() {
                got.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            // `push`: the app may now ask the owner to allow notifications.
            serde_json::json!({"ok": m["op"] == "pending", "requests": [], "push": true,
                "name": name})
        },
    )?;
    drop(listener);
    if !done() {
        bail!("the phone did not send its push address. Is the app up to date, built with the Push Notifications capability (ios/README.md), and allowed to notify in Settings?");
    }
    apns::test(v, &r.sign_pk, &phone::push_tag(&r.pair_key))?;
    eprintln!("openvault: Apple accepted a test notification; it should be on your iPhone now");
    if r.notify.is_some() {
        eprintln!(
            "openvault: your `phone notify` command still runs too; `openvault phone notify` clears it"
        );
    }
    Ok(())
}

fn phone_enroll(
    v: &Vault,
    addr: Option<std::net::SocketAddr>,
    notify: Option<String>,
    text: bool,
) -> Result<()> {
    if phone::load(v)?.is_some() {
        bail!("a phone is already paired; run `openvault phone remove` first");
    }
    let addr = match addr {
        Some(a) => a,
        None => (phone::tailscale_ip()?, phone::DEFAULT_PORT).into(),
    };
    phone::check_addr(&addr)?;
    let mk = unlock::meta_keys(v)?;
    let listener =
        std::net::TcpListener::bind(addr).with_context(|| format!("cannot listen on {addr}"))?;
    let pair_key = util::random_hex(32);
    let link = phone::pairing_link(&v.cfg.id, &addr, &pair_key);
    eprintln!("{}", phone::render_qr(&link)?);
    if text {
        eprintln!("{link}");
    }
    eprintln!("openvault: scan this with the OpenVault app on your iPhone (Tailscale on). Waiting 5 minutes…");
    let p = phone::wait_for_pairing(
        &listener,
        &pair_key,
        &v.cfg.id,
        std::time::Duration::from_secs(300),
    )?;
    drop(listener);
    eprint!(
        "\nopenvault: {} answered. Its code must be exactly:\n\n    {}\n\nDoes the phone show the same code? Type yes: ",
        p.device,
        phone::pairing_code(&pair_key, &p)
    );
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    if s.trim() != "yes" {
        let why = "pairing code not confirmed".to_string();
        audit::record(&v.home, "phone-enroll", &[], false, Some(why), "cli")?;
        bail!("not paired; if the app lists this Mac now, remove it there");
    }
    // Only the value key can make wraps, so this needs Touch ID.
    let vk = unlock::value_key(v, false)?;
    let r = phone::new_record(v, &vk.identity, &p, &pair_key, addr, notify);
    // Vaults made before phone approval existed do not ignore it yet.
    sync::ignore_in_git(&v.home, "phone/")?;
    phone::save(v, &r)?;
    let n = phone::sync(v, &mk, &vk.identity)?;
    audit::record(
        &v.home,
        "phone-enroll",
        &[],
        true,
        Some(format!("{} ({n} secrets)", p.device)),
        "cli",
    )?;
    eprintln!(
        "openvault: paired with {}; it can approve {n} secret(s)",
        p.device
    );
    Ok(())
}

fn cmd_sync(cmd: Option<SyncCmd>) -> Result<i32> {
    let v = Vault::open()?;
    let mk = unlock::meta_keys(&v)?;
    match cmd {
        None => {
            if v.cfg.sync.is_some() {
                sync::repair(&v, &mk)?;
            }
            let r = sync::run(&v, &mk, sync::PATIENT)?;
            for c in &r.changes {
                let what = if c.deleted { "removed" } else { "updated" };
                eprintln!("openvault: {what} {}", c.name);
            }
            let w = r.warnings();
            for w in &w {
                eprintln!("openvault: warning: {w}");
            }
            if w.is_empty() {
                eprintln!("openvault: up to date");
            }
            return Ok(i32::from(!w.is_empty()));
        }
        Some(SyncCmd::On { dir, name }) => {
            if v.cfg.sync.is_some() {
                if dir.is_some() || name.is_some() {
                    bail!(
                        "this vault is synced already; --dir and --name only apply the first time"
                    );
                }
                sync::set_paused(&v, false)?;
                sync::auto(&Vault::open()?, &mk, false);
                eprintln!("openvault: syncing is on");
                return Ok(0);
            }
            let dir = sync::resolve_dir(dir)?;
            let name = name
                .map(|n| phone::clean_label(&n, 40))
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(sync::this_mac_name);
            let r = sync::turn_on(&v, &mk, dir, name)?;
            let what = Some(format!("{} secrets to {}", r.secrets, r.dir.display()));
            audit::record(&v.home, "sync-on", &[], true, what, "cli")?;
            eprintln!(
                "openvault: {} secret(s) copied to {} and checked. This Mac keeps its complete vault.\n\
                 openvault: the vault as it was is saved in {}; delete that once all is well\n\
                 openvault: to add another Mac, run `openvault mac join` there",
                r.secrets,
                r.dir.display(),
                r.backup.display()
            );
        }
        Some(SyncCmd::Off) => {
            sync::set_paused(&v, true)?;
            audit::record(&v.home, "sync-off", &[], true, None, "cli")?;
            eprintln!("openvault: syncing is off on this Mac; `openvault sync on` resumes and exchanges what changed meanwhile");
        }
        Some(SyncCmd::Status) => sync::status(&v, &mk)?,
        Some(SyncCmd::Pick { name, version }) => {
            let name = names::strip_ref(&name).to_string();
            names::validate(&name)?;
            sync::pick(&v, &mk, &name, &version)?;
            let what = Some(format!("version {version}"));
            audit::record(
                &v.home,
                "sync-pick",
                std::slice::from_ref(&name),
                true,
                what,
                "cli",
            )?;
            sync::auto(&v, &mk, true);
            eprintln!("openvault: kept version {version} of {name}");
        }
    }
    Ok(0)
}

fn cmd_mac(cmd: MacCmd) -> Result<i32> {
    match cmd {
        MacCmd::Join {
            dir,
            name,
            unlock,
            se_access_control,
            wait,
        } => mac::join(
            &vault::home_dir()?,
            mac::JoinOptions {
                name,
                dir,
                unlock,
                se_access_control,
                wait: session::parse_duration(&wait)?,
            },
        )?,
        MacCmd::Approve { wait } => {
            let (v, mk) = open_vault()?;
            // Not an argument: other users can see those.
            eprint!("Code shown on the new Mac: ");
            let mut code = Zeroizing::new(String::new());
            io::stdin().read_line(&mut code)?;
            let name = mac::approve(&v, &mk, &code, session::parse_duration(&wait)?)?;
            eprintln!("openvault: {name:?} was approved; it finishes by itself once iCloud has delivered the answer");
        }
        MacCmd::List => {
            let (v, _) = open_vault()?;
            print!(
                "{}",
                util::table(&["NAME", "ADDED", "ID", ""], &mac::list(&v)?)
            );
        }
        MacCmd::Remove { mac, recovery_file } => {
            if recovery_file.is_none() && !util::stdout_is_tty() {
                bail!("removing a Mac makes a new recovery key, which is not printed to a non-terminal; use --recovery-file PATH");
            }
            let (v, mk) = open_vault()?;
            let r = mac::remove(&v, &mk, &mac, &|k| {
                show_recovery(k, recovery_file.as_deref())
            })?;
            eprintln!(
                "openvault: removed {:?}. The vault has new keys; the OLD RECOVERY KEY NO LONGER WORKS, use the new one\n\
                 openvault: that Mac may still have every value it could read until now. If it was lost or stolen, \
                 replace those values where they were issued\n\
                 openvault: the vault with the old keys is saved in {}; delete it once all is well",
                r.name,
                r.old.display()
            );
            if !r.others.is_empty() {
                eprintln!(
                    "openvault: these Macs have to join again (`openvault mac join` there): {}",
                    r.others.join(", ")
                );
            }
        }
    }
    Ok(0)
}
