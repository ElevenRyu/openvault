//! Replacing the installed binary, and `openvault update --from-source`: rebuild from
//! the official repository's `main`. (On a Mac, `update` takes the published program
//! instead: `release.rs`.)
//!
//! The source is fetched over HTTPS from one fixed URL, checked out at one exact
//! commit and built on this machine with the committed `Cargo.lock`. Nothing is
//! installed unless every step succeeds, and the swap is an atomic rename.
//!
//! Whoever starts `update` chooses its environment, so none of it decides what
//! gets built: programs come from fixed places, and git, cargo and rustc see no
//! configuration of the user's.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::platform;
use crate::util;
use crate::vault::Vault;

/// The commit this binary was built from, or `unknown`.
pub const COMMIT: &str = env!("OPENVAULT_COMMIT");

const OFFICIAL_URL: &str = "https://github.com/ElevenRyu/openvault.git";

/// All that git, cargo and the new binary inherit. Everything else is dropped or
/// set here, so no `PATH`, `HOME`, `CARGO_HOME`, `GIT_*` or `RUSTFLAGS` of the
/// caller can change what gets built.
const KEEP_ENV: &[&str] = &["USER", "LANG"];

const GIT: &str = "/usr/bin/git";
const SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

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
    /// Under `parent`, which must not be writable by others.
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

/// Where the caches, the lock and the workspaces of `update` and `sign` live.
pub fn cache_dir() -> Result<PathBuf> {
    Ok(platform::account_home()?.join(".cache/openvault"))
}

/// The vault whose Touch ID (or passphrase) proves that a person is here before
/// the program is replaced: the one in this account's home. `OPENVAULT_HOME` and
/// `HOME` are not consulted, or whoever starts openvault could point them at an
/// empty folder, or at a vault of their own.
pub fn person_vault(account_home: &Path) -> Result<Vault> {
    let dir = account_home.join(".openvault");
    Vault::open_at(&dir).with_context(|| {
        format!(
            "replacing openvault asks for Touch ID or the passphrase of the vault at {}, \
             whatever OPENVAULT_HOME says, and it cannot be opened",
            dir.display()
        )
    })
}

/// Held while the installed programs are being replaced.
pub fn exclusive(cache: &Path) -> Result<fs::File> {
    util::create_private_dir(cache)?;
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(cache.join("lock"))?;
    f.try_lock()
        .context("another `openvault update` or `openvault sign` is running")?;
    Ok(f)
}

/// The directory with `cargo` and `rustc`: rustup's, Homebrew's or the system's.
/// `PATH` is not searched.
fn toolchain(account_home: &Path) -> Result<PathBuf> {
    let dirs = [
        account_home.join(".cargo/bin"),
        "/opt/homebrew/bin".into(),
        // Homebrew's rustup is keg-only.
        "/opt/homebrew/opt/rustup/bin".into(),
        "/usr/local/bin".into(),
        "/usr/local/opt/rustup/bin".into(),
        "/usr/bin".into(),
    ];
    dirs.iter()
        .find(|d| d.join("cargo").is_file() && d.join("rustc").is_file())
        .cloned()
        .with_context(|| {
            let looked: Vec<_> = dirs.iter().map(|d| d.display().to_string()).collect();
            format!("no cargo and rustc in {}", looked.join(", "))
        })
}

/// The system's folders first: `cc`, the linker, must not be one that somebody
/// put next to `cargo`, where the user can write.
fn build_path(tools: &Path) -> std::ffi::OsString {
    let mut path = std::ffi::OsString::from(SYSTEM_PATH);
    path.push(":");
    path.push(tools);
    path
}

fn command(program: &Path) -> Command {
    let mut c = Command::new(program);
    c.env_clear().stdin(Stdio::null()).env("PATH", SYSTEM_PATH);
    // macOS: `/usr/bin/git` and `cc` are shims that look the real tool up in a
    // cache the user can write. Look it up again instead.
    c.env("xcrun_nocache", "1");
    for k in KEEP_ENV {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    c
}

fn git(source: &Source, repo: &Path) -> Command {
    let mut c = command(Path::new(GIT));
    c.current_dir(repo)
        .env("HOME", repo)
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

pub(crate) fn is_commit(s: &str) -> bool {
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

    // Make the checkout its own workspace: otherwise cargo takes the first
    // `[workspace]` above it, whose profiles and patches would apply.
    let manifest = fetched.repo.join("Cargo.toml");
    let mut text = fs::read_to_string(&manifest).context("the new commit has no Cargo.toml")?;
    if !text.lines().any(|l| l.trim() == "[workspace]") {
        text.push_str("\n[workspace]\n");
        fs::write(&manifest, text)?;
    }

    let account = platform::account_home()?;
    let tools = toolchain(&account)?;
    // Empty, so nothing of the user's `~/.cargo` applies; crates are downloaded
    // again and checked against `Cargo.lock`.
    let [home, cargo_home, tmp] = ["home", "cargo", "tmp"].map(|n| work.dir.join(n));
    for d in [&home, &cargo_home, &tmp] {
        util::create_private_dir(d)?;
    }
    let target = work.dir.join("target");
    let status = command(&tools.join("cargo"))
        .args(["build", "--release", "--locked", "--bin", "openvault"])
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target)
        // cargo reads `.cargo/config.toml` from the current directory and every
        // one above it. Above `/` there is nothing a user could have written.
        .current_dir("/")
        .env("PATH", build_path(&tools))
        .env("HOME", &home)
        .env("CARGO_HOME", &cargo_home)
        .env("TMPDIR", &tmp)
        .env("RUSTUP_HOME", account.join(".rustup"))
        .env("RUSTC", tools.join("rustc"))
        .env("OPENVAULT_BUILD_COMMIT", &fetched.head)
        .status()
        .context("could not run cargo")?;
    if !status.success() {
        bail!("the build failed");
    }

    let built = target.join("release").join("openvault");
    let mut v = command(&built);
    v.arg("--version");
    let version = output(v, "run the new binary")?;
    if !version.ends_with(&format!("({})", fetched.head)) {
        bail!("the new binary does not report the expected commit: {version:?}");
    }
    Ok(built)
}

/// Put `built` in place of the running program `exe`, and of its `ov` / `openvault`
/// sibling. With both there, `ov` becomes a link to `openvault`: one rename then
/// changes both, so an interrupted install cannot leave two versions behind.
/// `check` sees the very file that will be renamed, before anything is replaced.
pub fn install(built: &Path, exe: &Path, check: impl Fn(&Path) -> Result<()>) -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = exe.parent().context("the program has no directory")?;
    // Replace regular files only: a symlink is somebody's own arrangement.
    let ours = |p: &Path| p == exe || fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
    let main = dir.join("openvault");
    let alias = dir.join("ov");
    let link = ours(&main) && ours(&alias);
    let program = if link || ours(&main) { &main } else { exe };
    let temp = || dir.join(format!(".openvault.update-{}", util::random_hex(8)));
    let (copy, pointer) = (temp(), temp());

    // Stage everything before the first rename, so a full disk changes nothing.
    let result = (|| -> Result<()> {
        fs::copy(built, &copy).with_context(|| format!("could not write to {}", dir.display()))?;
        check(&copy).context("the file to install is not the one that was verified")?;
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o755))?;
        fs::File::open(&copy)?.sync_all()?;
        if link {
            symlink("openvault", &pointer)
                .with_context(|| format!("could not write to {}", dir.display()))?;
            // The link first: until the next rename, both names are the old one.
            fs::rename(&pointer, &alias)
                .with_context(|| format!("could not replace {}", alias.display()))?;
        }
        fs::rename(&copy, program)
            .with_context(|| format!("could not replace {}", program.display()))?;
        Ok(())
    })();
    for tmp in [&copy, &pointer] {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_systems_tools_come_before_the_users() {
        let path = build_path(Path::new("/opt/homebrew/bin"));
        let dirs: Vec<_> = std::env::split_paths(&path).collect();
        assert_eq!(dirs.first().unwrap(), Path::new("/usr/bin"));
        assert_eq!(dirs.last().unwrap(), Path::new("/opt/homebrew/bin"));
    }
}
