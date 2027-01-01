//! `openvault update`, against throwaway repositories and install directories.
//! The fixture is a tiny crate named `openvault`, so cargo really builds it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use assert_cmd::Command as Cli;
use openvault::update::{
    build, exclusive, fetch, install, new_commits, person_vault, Source, Workspace,
};
use predicates::str::contains;
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

const MAIN: &str = r#"fn main() {
    println!("openvault 9.9.9 ({})", option_env!("OPENVAULT_BUILD_COMMIT").unwrap_or("unknown"));
}
"#;

struct Fixture {
    dir: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let f = Fixture {
            dir: tempfile::tempdir().unwrap(),
        };
        let repo = f.repo();
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"openvault\"\nversion = \"9.9.9\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            repo.join("Cargo.lock"),
            "version = 3\n\n[[package]]\nname = \"openvault\"\nversion = \"9.9.9\"\n",
        )
        .unwrap();
        git(&repo, &["init", "--quiet", "--initial-branch=main"]);
        f.commit(MAIN, "first");
        f
    }

    fn repo(&self) -> PathBuf {
        self.dir.path().join("repo")
    }

    fn commit(&self, main_rs: &str, message: &str) -> String {
        let repo = self.repo();
        fs::write(repo.join("src/main.rs"), main_rs).unwrap();
        git(&repo, &["add", "-A"]);
        git(
            &repo,
            &["commit", "--quiet", "--allow-empty", "-m", message],
        );
        git(&repo, &["rev-parse", "HEAD"])
    }

    fn source(&self) -> Source {
        Source {
            url: format!("file://{}", self.repo().display()),
            protocol: "file",
        }
    }

    fn work(&self) -> Workspace {
        Workspace::new(&self.dir.path().join("cache")).unwrap()
    }

    /// An install directory holding the "old version".
    fn installed(&self) -> PathBuf {
        let bin = self.dir.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        for n in ["openvault", "ov"] {
            fs::write(bin.join(n), "old").unwrap();
        }
        bin.join("openvault")
    }
}

#[test]
fn builds_the_exact_commit_of_main_and_swaps_both_names() {
    let f = Fixture::new();
    let old = git(&f.repo(), &["rev-parse", "HEAD"]);
    let new = f.commit(MAIN, "second \u{1b}[31mred");
    let exe = f.installed();

    let work = f.work();
    let got = fetch(&f.source(), &work).unwrap();
    assert_eq!(got.head, new);
    let commits = new_commits(&f.source(), &got, &old).unwrap().unwrap();
    assert_eq!(commits.len(), 1);
    assert!(!commits[0].contains('\u{1b}'), "{commits:?}");
    let built = build(&f.source(), &work, &got).unwrap();
    install(&built, &exe, |_| Ok(())).unwrap();

    for n in ["openvault", "ov"] {
        let out = Command::new(exe.with_file_name(n)).output().unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains(&new));
    }
    let left: Vec<_> = fs::read_dir(exe.parent().unwrap()).unwrap().collect();
    assert_eq!(left.len(), 2, "no temporary files remain");
    // One file under two names, so the two can never be different versions.
    assert_eq!(
        fs::read_link(exe.with_file_name("ov")).unwrap(),
        Path::new("openvault")
    );
    let dir = work.dir.clone();
    drop(work);
    assert!(!dir.exists());
}

#[test]
fn nothing_new_when_already_current() {
    let f = Fixture::new();
    let work = f.work();
    let got = fetch(&f.source(), &work).unwrap();
    let head = got.head.clone();
    assert_eq!(new_commits(&f.source(), &got, &head).unwrap(), Some(vec![]));
    assert_eq!(new_commits(&f.source(), &got, "unknown").unwrap(), None);
}

#[test]
fn rewritten_history_is_not_an_update() {
    let f = Fixture::new();
    let installed = f.commit(MAIN, "installed");
    git(&f.repo(), &["reset", "--quiet", "--hard", "HEAD~1"]);
    f.commit(MAIN, "something else");
    let work = f.work();
    let got = fetch(&f.source(), &work).unwrap();
    let e = new_commits(&f.source(), &got, &installed).unwrap_err();
    assert!(e.to_string().contains("does not contain"), "{e}");
}

#[test]
fn failed_build_or_wrong_binary_is_never_returned_for_install() {
    for (main_rs, why) in [
        ("fn main() { nonsense }", "build failed"),
        (
            "fn main() { println!(\"openvault 9.9.9 (other)\") }",
            "expected commit",
        ),
        ("fn main() { std::process::exit(1) }", "run the new binary"),
    ] {
        let f = Fixture::new();
        f.commit(main_rs, "bad");
        let work = f.work();
        let got = fetch(&f.source(), &work).unwrap();
        let e = build(&f.source(), &work, &got).unwrap_err();
        assert!(e.to_string().contains(why), "{e:#}");
    }
}

#[test]
fn a_failed_install_leaves_the_old_binaries() {
    let f = Fixture::new();
    let exe = f.installed();
    assert!(install(&f.dir.path().join("missing"), &exe, |_| Ok(())).is_err());
    let new = f.dir.path().join("new");
    fs::write(&new, "new").unwrap();
    assert!(install(&new, &exe, |_| anyhow::bail!("no")).is_err());
    let left = fs::read_dir(exe.parent().unwrap()).unwrap().count();
    assert_eq!(left, 2, "no temporary files remain");
    assert_eq!(fs::read_to_string(&exe).unwrap(), "old");
    assert_eq!(fs::read_to_string(exe.with_file_name("ov")).unwrap(), "old");
}

#[test]
fn only_the_allowed_transport_is_used() {
    let f = Fixture::new();
    let official = Source::official();
    assert!(official
        .url
        .starts_with("https://github.com/ElevenRyu/openvault"));
    assert_eq!(official.protocol, "https");
    let downgraded = Source {
        url: f.source().url,
        protocol: "https",
    };
    assert!(fetch(&downgraded, &f.work()).is_err());
}

/// Agents run commands without a terminal (the MCP `run` tool included): they are
/// refused before anything is fetched.
#[test]
fn update_needs_a_terminal() {
    let d = tempfile::tempdir().unwrap();
    Cli::cargo_bin("openvault")
        .unwrap()
        .env("HOME", d.path())
        .env("OPENVAULT_HOME", d.path().join("vault"))
        .arg("update")
        .write_stdin("y\n")
        .assert()
        .failure()
        .stderr(contains("only a person at a terminal"));
    assert!(!d.path().join(".cache").exists());
}

/// The vault that asks for Touch ID is the account's. An empty folder in
/// `OPENVAULT_HOME` once let `update` replace the program without asking.
#[test]
fn no_vault_in_the_account_means_no_replacing() {
    let account = tempfile::tempdir().unwrap();
    let e = person_vault(account.path()).err().unwrap();
    assert!(format!("{e:#}").contains("no vault at"), "{e:#}");
}

#[test]
fn only_one_update_or_sign_at_a_time() {
    let d = tempfile::tempdir().unwrap();
    let first = exclusive(d.path()).unwrap();
    assert!(exclusive(d.path()).is_err());
    drop(first);
    // Tests running beside this one start programs, and a child holds a copy of
    // every descriptor until it has started: the lock can outlive the drop a moment.
    let freed = (0..100).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(20));
        exclusive(d.path()).is_ok()
    });
    assert!(freed);
}

#[test]
fn sign_needs_a_terminal() {
    Cli::cargo_bin("openvault")
        .unwrap()
        .args(["sign", "Apple Development: nobody"])
        .write_stdin("y\n")
        .assert()
        .failure()
        .stderr(contains("only a person at a terminal can sign"));
}

/// `openvault sign` in a pseudo-terminal, which any program can make: it asks,
/// and a typed `y` alone gets nowhere.
#[cfg(target_os = "macos")]
mod pty {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::process::Stdio;

    fn sign(answer: &str, vault: &Path) -> (String, bool) {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("openvault");
        fs::copy(assert_cmd::cargo::cargo_bin("openvault"), &exe).unwrap();
        let before = fs::read(&exe).unwrap();
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty writes two descriptors; the other arguments may be null.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: both were just opened and nothing else owns them.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        let mut master = fs::File::from(master);
        let mut command = Command::new(&exe);
        command
            .args(["sign", "Apple Development: nobody"])
            .env("HOME", d.path())
            .env("OPENVAULT_HOME", vault)
            .env("OPENVAULT_PASSPHRASE", "correct horse battery staple")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        let mut child = command.spawn().unwrap();
        drop(command); // the last copies of the slave, so reading ends
        master.write_all(answer.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = master.read_to_end(&mut out);
        let ok = child.wait().unwrap().success();
        assert_eq!(fs::read(&exe).unwrap(), before, "the program was replaced");
        (String::from_utf8_lossy(&out).into(), ok)
    }

    #[test]
    fn asks_first() {
        let (out, ok) = sign("n\n", Path::new("/nonexistent"));
        assert!(
            !ok && out.contains("[y/N]") && out.contains("not signed"),
            "{out}"
        );
    }

    #[test]
    fn another_vault_does_not_stand_in_for_the_accounts() {
        let account = openvault::platform::account_home().unwrap();
        // With a real vault there, `y` would ask for the owner's Touch ID. CI has none.
        if account.join(".openvault").exists() {
            return;
        }
        // The attack: a throwaway vault whose passphrase the caller knows.
        let d = tempfile::tempdir().unwrap();
        let vault = d.path().join("vault");
        Cli::cargo_bin("openvault")
            .unwrap()
            .env("HOME", d.path())
            .env("OPENVAULT_HOME", &vault)
            .env("OPENVAULT_META_CACHE", "file")
            .env("OPENVAULT_PASSPHRASE", "correct horse battery staple")
            .env("OPENVAULT_TEST_SCRYPT_LOG_N", "10")
            .args(["init", "--unlock", "passphrase", "--recovery-file"])
            .arg(d.path().join("recovery.txt"))
            .assert()
            .success();
        for folder in [vault.as_path(), Path::new("/nonexistent")] {
            let (out, ok) = sign("y\n", folder);
            assert!(!ok && out.contains("replacing openvault asks for"), "{out}");
        }
    }
}
