//! `openvault update`: rebuild from the official repository's `main` and swap the
//! installed binary.
//!
//! The source is fetched over HTTPS from one fixed URL, checked out at one exact
//! commit and built on this machine with the committed `Cargo.lock`. Nothing is
//! installed unless every step succeeds, and the swap is an atomic rename.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::util;

/// The commit this binary was built from, or `unknown`.
pub const COMMIT: &str = env!("OPENVAULT_COMMIT");

const OFFICIAL_URL: &str = "https://github.com/ElevenRyu/openvault.git";

/// Environment handed to git and cargo. Everything else is dropped, so no
/// `GIT_*`, `RUSTFLAGS` or `RUSTC_WRAPPER` can change what gets built.
const KEEP_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "TMPDIR",
    "USER",
    "LANG",
];

/// Where updates come from. The command line always uses [`Source::official`];
/// there is no flag, environment variable or config file that changes it.
pub struct Source {
    pub url: String,
    /// The only git transport allowed for `url`.
    pub protocol: &'static str,
}

impl Source {
    pub fn official() -> Self {
        Source {
            url: OFFICIAL_URL.into(),
            protocol: "https",
        }
    }
}

/// A private scratch directory, removed when dropped.
pub struct Workspace {
    pub dir: PathBuf,
}

impl Workspace {
    /// Under `parent`, which must not be writable by others: cargo reads
    /// `.cargo/config.toml` from every directory above the one it builds.
    pub fn new(parent: &Path) -> Result<Self> {
        util::create_private_dir(parent)?;
        let dir = parent.join(format!("update-{}", util::random_hex(8)));
        util::create_private_dir(&dir)?;
        Ok(Workspace { dir })
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn command(program: &str) -> Command {
    let mut c = Command::new(program);
    c.env_clear().stdin(Stdio::null());
    for k in KEEP_ENV {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    c
}

fn git(source: &Source, repo: &Path) -> Command {
    let mut c = command("git");
    c.current_dir(repo)
        // No user or system config: `url.insteadOf` could redirect the fetch.
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "protocol.allow=never"])
        .arg("-c")
        .arg(format!("protocol.{}.allow=always", source.protocol))
        .args(["-c", "http.sslVerify=true"])
        .args(["-c", "http.followRedirects=false"])
        .args(["-c", "fetch.fsckObjects=true"])
        .args(["-c", "core.hooksPath=/dev/null"]);
    c
}

fn output(mut c: Command, what: &str) -> Result<String> {
    let out = c.output().with_context(|| format!("could not {what}"))?;
    if !out.status.success() {
        bail!(
            "could not {what}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn is_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `main` of the source, fetched into the workspace.
pub struct Fetched {
    pub head: String,
    repo: PathBuf,
}

pub fn fetch(source: &Source, work: &Workspace) -> Result<Fetched> {
    let repo = work.dir.join("src");
    util::create_private_dir(&repo)?;
    let mut init = git(source, &repo);
    init.args(["init", "--quiet"]);
    output(init, "prepare the source directory")?;
    let mut f = git(source, &repo);
    f.args(["fetch", "--quiet", "--no-tags"])
        .arg(&source.url)
        .arg("refs/heads/main");
    output(f, &format!("fetch main from {}", source.url))?;
    let mut r = git(source, &repo);
    r.args(["rev-parse", "--verify", "FETCH_HEAD^{commit}"]);
    let head = output(r, "read the commit of main")?;
    if !is_commit(&head) {
        bail!("main is not a commit id: {head:?}");
    }
    Ok(Fetched { head, repo })
}

/// The commits on main that the installed one does not have, newest first.
/// Fails when main does not contain the installed commit: that means history was
/// rewritten (or this binary was built from a branch), and following it could
/// silently downgrade.
pub fn new_commits(
    source: &Source,
    fetched: &Fetched,
    installed: &str,
) -> Result<Option<Vec<String>>> {
    if installed == fetched.head {
        return Ok(Some(Vec::new()));
    }
    if !is_commit(installed) {
        return Ok(None);
    }
    let mut c = git(source, &fetched.repo);
    c.args(["merge-base", "--is-ancestor", installed, &fetched.head]);
    if !c
        .output()
        .context("could not compare commits")?
        .status
        .success()
    {
        bail!(
            "main ({}) does not contain the installed commit ({}), so this is not an update. \
             If you expect this, reinstall by hand with `cargo install --locked --force --git {}`",
            short(&fetched.head),
            short(installed),
            source.url
        );
    }
    let mut log = git(source, &fetched.repo);
    log.args(["log", "--format=%h %s"])
        .arg(format!("{installed}..{}", fetched.head));
    Ok(Some(
        output(log, "list the new commits")?
            .lines()
            // Commit subjects go to the terminal: no escape sequences.
            .map(|l| l.chars().filter(|c| !c.is_control()).collect())
            .collect(),
    ))
}

pub fn short(commit: &str) -> &str {
    commit.get(..12).unwrap_or(commit)
}

/// Check out exactly `fetched.head`, build it, and check that the result runs and
/// reports that commit. Returns the built binary. The install is not touched.
pub fn build(source: &Source, work: &Workspace, fetched: &Fetched) -> Result<PathBuf> {
    let mut co = git(source, &fetched.repo);
    co.args(["checkout", "--quiet", "--detach", &fetched.head]);
    output(co, "check out the new commit")?;

    let root = work.dir.join("root");
    let status = command("cargo")
        .args(["install", "--locked", "--path"])
        .arg(&fetched.repo)
        .arg("--root")
        .arg(&root)
        .arg("--target-dir")
        .arg(work.dir.join("target"))
        .current_dir(&fetched.repo)
        .env("OPENVAULT_BUILD_COMMIT", &fetched.head)
        .status()
        .context("could not run cargo (is Rust installed and on PATH?)")?;
    if !status.success() {
        bail!("the build failed");
    }

    let built = root.join("bin").join("openvault");
    let mut v = command(built.to_str().context("non-UTF-8 build path")?);
    v.arg("--version");
    let version = output(v, "run the new binary")?;
    if !version.ends_with(&format!("({})", fetched.head)) {
        bail!("the new binary does not report the expected commit: {version:?}");
    }
    Ok(built)
}

/// Put `built` in place of the running program `exe`, and of its `ov` / `openvault`
/// sibling. Both names get the same bytes, hence the same code signature, so
/// macOS asks about the Keychain once, not once per name.
pub fn install(built: &Path, exe: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = exe.parent().context("the program has no directory")?;
    let targets: Vec<PathBuf> = ["openvault", "ov"]
        .iter()
        .map(|n| dir.join(n))
        // Replace regular files only: a symlink is somebody's own arrangement.
        .filter(|p| p == exe || fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .collect();

    // Stage every copy before the first rename, so a full disk changes nothing.
    let mut staged = Vec::new();
    let result = (|| -> Result<()> {
        for target in &targets {
            let tmp = dir.join(format!(".openvault.update-{}", util::random_hex(8)));
            staged.push((tmp.clone(), target));
            fs::copy(built, &tmp)
                .with_context(|| format!("could not write to {}", dir.display()))?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
            fs::File::open(&tmp)?.sync_all()?;
        }
        for (tmp, target) in &staged {
            fs::rename(tmp, target)
                .with_context(|| format!("could not replace {}", target.display()))?;
        }
        Ok(())
    })();
    for (tmp, _) in &staged {
        let _ = fs::remove_file(tmp);
    }
    result
}
