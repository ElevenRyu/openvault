//! Session unlock: one unlock, many uses, TTL, lock, `confirm` tags, MCP,
//! socket permissions and audit attribution.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

const PASS: &str = "correct horse battery staple";

struct Env {
    _tmp: TempDir,
    root: PathBuf,
    home: PathBuf,
    run: PathBuf,
}

impl Env {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let e = Env {
            home: root.join("v"),
            run: root.join("r"),
            root,
            _tmp: tmp,
        };
        e.with_pass()
            .args(["init", "--unlock", "passphrase", "--recovery-file"])
            .arg(e.root.join("rec"))
            .assert()
            .success();
        e
    }

    /// No key material in the environment and prompts disabled: values are
    /// only reachable through a session.
    fn bare(&self) -> Command {
        let mut c = Command::cargo_bin("openvault").unwrap();
        c.env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", &self.root)
            .env("OPENVAULT_HOME", &self.home)
            .env("OPENVAULT_RUNTIME_DIR", &self.run)
            .env("OPENVAULT_META_CACHE", "file")
            .env("OPENVAULT_TEST_SCRYPT_LOG_N", "10")
            .env("OPENVAULT_NO_PROMPT", "1")
            .current_dir(&self.root);
        c
    }

    fn with_pass(&self) -> Command {
        let mut c = self.bare();
        c.env("OPENVAULT_PASSPHRASE", PASS);
        c
    }

    fn add(&self, name: &str, value: &str, extra: &[&str]) {
        self.bare()
            .arg("add")
            .arg(name)
            .args(extra)
            .write_stdin(value.to_string())
            .assert()
            .success();
    }

    fn unlock(&self, ttl: &str) {
        self.with_pass()
            .args(["unlock", "--for", ttl])
            .assert()
            .success()
            .stderr(predicate::str::contains("unlocked for"));
    }

    fn socket(&self) -> PathBuf {
        let entries: Vec<PathBuf> = fs::read_dir(&self.run)
            .map(|rd| rd.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default();
        entries
            .into_iter()
            .find(|p| p.extension().is_some_and(|x| x == "sock"))
            .expect("session socket")
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.bare().arg("lock").output();
    }
}

fn run_ok(e: &Env, name: &str) -> assert_cmd::assert::Assert {
    e.bare()
        .args(["run", "--only", name, "--", "sh", "-c", "echo ${#V} $V"])
        .env("V", format!("secret://{name}"))
        .assert()
}

#[test]
fn no_session_means_no_values() {
    let e = Env::new();
    e.add("a/b", "value-0001", &[]);
    run_ok(&e, "a/b")
        .failure()
        .stderr(predicate::str::contains("fresh Touch ID"));
}

#[test]
fn one_unlock_serves_many_runs_until_lock() {
    let e = Env::new();
    e.add("a/b", "value-0001", &[]);
    e.unlock("10m");
    for _ in 0..3 {
        run_ok(&e, "a/b")
            .success()
            .stdout(predicate::str::contains("10 [REDACTED:a/b]"));
    }
    e.bare()
        .arg("lock")
        .assert()
        .success()
        .stderr(predicate::str::contains("locked"));
    run_ok(&e, "a/b").failure();
    assert!(
        fs::read_dir(&e.run).unwrap().next().is_none(),
        "socket left behind"
    );
}

#[test]
fn session_expires_after_ttl() {
    let e = Env::new();
    e.add("a/b", "value-0001", &[]);
    e.unlock("2s");
    run_ok(&e, "a/b").success();
    std::thread::sleep(Duration::from_millis(3500));
    run_ok(&e, "a/b").failure();
}

#[test]
fn confirm_tagged_secrets_need_fresh_auth_even_in_a_session() {
    let e = Env::new();
    e.add("prod/db", "prod-value-1", &["--tag", "confirm"]);
    e.add("dev/db", "dev-value-01", &[]);
    e.unlock("10m");
    run_ok(&e, "dev/db").success();
    run_ok(&e, "prod/db")
        .failure()
        .stderr(predicate::str::contains("fresh Touch ID"));

    // The agent enforces it too: a direct socket request is refused.
    let mut s = UnixStream::connect(e.socket()).unwrap();
    let msg = serde_json::json!({"op":"request","names":["prod/db"],"cwd":e.root});
    writeln!(s, "{msg}").unwrap();
    let mut line = String::new();
    BufReader::new(&s).read_line(&mut line).unwrap();
    assert!(
        line.contains("\"ok\":false") && line.contains("confirm"),
        "{line}"
    );
    assert!(!line.contains("prod-value-1"));
}

#[test]
fn socket_is_private_and_requests_are_attributed() {
    let e = Env::new();
    e.add("a/b", "value-0001", &[]);
    e.unlock("10m");
    let sock = e.socket();
    let mode = |p: &PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&sock), 0o600);
    assert_eq!(mode(&e.run), 0o700);
    run_ok(&e, "a/b").success();
    let log = fs::read_to_string(e.home.join("audit.log")).unwrap();
    let line = log
        .lines()
        .find(|l| l.contains("\"op\":\"session-read\""))
        .expect("session read audited");
    assert!(line.contains("for pid "), "{line}");
    assert!(!log.contains("value-0001"));
    e.bare().args(["audit", "verify"]).assert().success();
}

#[test]
fn unlock_itself_requires_authentication() {
    let e = Env::new();
    e.bare().args(["unlock", "--for", "5m"]).assert().failure();
    assert!(!e.run.exists() || fs::read_dir(&e.run).unwrap().next().is_none());
}

#[test]
fn mcp_run_uses_the_session_transparently() {
    let e = Env::new();
    e.add("github/token", "ghp_sessionFAKE01", &[]);
    e.unlock("10m");
    let bin = assert_cmd::cargo::cargo_bin("openvault");
    let mut child = std::process::Command::new(bin)
        .arg("mcp")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .env("HOME", &e.root)
        .env("OPENVAULT_HOME", &e.home)
        .env("OPENVAULT_RUNTIME_DIR", &e.run)
        .env("OPENVAULT_META_CACHE", "file")
        .env("OPENVAULT_NO_PROMPT", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let req = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{
        "command":["sh","-c","echo ${#GITHUB_TOKEN} $GITHUB_TOKEN"],"env":["GITHUB_TOKEN"],"cwd": e.root.to_str().unwrap()}}});
    writeln!(stdin, "{req}").unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    drop(stdin);
    child.wait().unwrap();
    assert!(line.contains("17 [REDACTED:github/token]"), "{line}");
    assert!(!line.contains("ghp_sessionFAKE01"));
}

/// Send one raw request to the agent's socket, bypassing the CLI.
fn raw(e: &Env, msg: serde_json::Value) -> serde_json::Value {
    let mut s = UnixStream::connect(e.socket()).unwrap();
    writeln!(s, "{msg}").unwrap();
    let mut line = String::new();
    BufReader::new(&s).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

#[test]
fn approving_one_item_does_not_open_the_others() {
    let e = Env::new();
    e.add("a/one", "value-0001", &[]);
    e.add("a/two", "value-0002", &[]);
    e.with_pass()
        .args(["unlock", "a/one", "--for", "10m"])
        .assert()
        .success();
    run_ok(&e, "a/one").success();
    run_ok(&e, "a/two")
        .failure()
        .stderr(predicate::str::contains("fresh Touch ID"));
    // Not through the socket either, alone or together with an approved item.
    for names in [vec!["a/two"], vec!["a/one", "a/two"]] {
        let r = raw(
            &e,
            serde_json::json!({"op":"request","names":names,"cwd":e.root}),
        );
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["need"], serde_json::json!(["a/two"]));
        assert!(r.get("values").is_none());
    }
    // Nor by claiming a grant with a made-up or a wrong file key.
    let fake =
        serde_json::json!({"op":"grant","keys":{"a/two":"00".repeat(16)},"cwd":e.root,"ttl":60});
    assert_eq!(raw(&e, fake)["ok"], false);
    run_ok(&e, "a/two").failure();
    e.bare()
        .arg("grants")
        .assert()
        .success()
        .stdout(predicate::str::contains("a/one").and(predicate::str::contains("a/two").not()));
    e.bare().args(["audit", "verify"]).assert().success();
}

#[test]
fn a_grant_is_bound_to_its_project_and_policy_is_enforced_by_the_agent() {
    let e = Env::new();
    e.add("a/one", "value-0001", &[]);
    e.add("a/two", "value-0002", &["--tag", "prod"]);
    let (p, q) = (e.root.join("p"), e.root.join("q"));
    for d in [&p, &q] {
        fs::create_dir(d).unwrap();
        fs::write(
            d.join(".openvault.toml"),
            "allow = [\"a/*\"]\nconfirm_tags = [\"prod\"]\n",
        )
        .unwrap();
    }
    e.with_pass()
        .current_dir(&p)
        .args(["unlock", "a/one", "--for", "10m"])
        .assert()
        .success();
    let ask = |name: &str, d: &PathBuf| {
        raw(
            &e,
            serde_json::json!({"op":"request","names":[name],"cwd":d}),
        )
    };
    assert_eq!(ask("a/one", &p)["ok"], true);
    assert_eq!(ask("a/one", &q)["ok"], false);
    assert_eq!(ask("a/one", &e.root)["ok"], false);
    // A project's confirm_tags holds in the agent as well.
    e.unlock("10m");
    assert_eq!(ask("a/two", &e.root)["ok"], true);
    assert_eq!(ask("a/two", &p)["ok"], false);
    // And so does its allowlist.
    fs::write(q.join(".openvault.toml"), "allow = [\"b/*\"]\n").unwrap();
    let r = ask("a/one", &q);
    assert!(r["error"].as_str().unwrap().contains("not allowed"), "{r}");
}

#[test]
fn replacing_a_value_ends_its_grant() {
    let e = Env::new();
    e.add("a/b", "value-0001", &[]);
    e.unlock("10m");
    run_ok(&e, "a/b").success();
    e.add("a/b", "value-0002-longer", &["--force"]);
    run_ok(&e, "a/b").failure();
}

/// `ov` starts the agent as the `openvault` next to it, and as itself if that is not
/// possible: whatever that file is, `ov` works.
#[test]
fn ov_works_whatever_is_next_to_it() {
    let real = assert_cmd::cargo::cargo_bin("openvault");
    let exec = |p: &PathBuf, mode, text: &str| {
        fs::write(p, text).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    };
    for case in [
        "real",
        "missing",
        "link",
        "not-executable",
        "fails",
        "hangs",
        "wrapper",
    ] {
        let e = Env::new();
        e.add("a/b", "value-0001", &[]);
        let bin = e.root.canonicalize().unwrap().join("bin");
        let (ov, main) = (bin.join("ov"), bin.join("openvault"));
        fs::create_dir(&bin).unwrap();
        fs::copy(assert_cmd::cargo::cargo_bin("ov"), &ov).unwrap();
        match case {
            "real" => drop(fs::copy(&real, &main).unwrap()),
            "link" => std::os::unix::fs::symlink(&real, &main).unwrap(),
            "not-executable" => exec(&main, 0o600, "junk"),
            "fails" => drop(fs::copy("/bin/cat", &main).unwrap()),
            "hangs" => exec(&main, 0o700, "#!/bin/sh\nexec sleep 60\n"),
            "wrapper" => {
                let sh = format!("#!/bin/sh\nexec '{}' \"$@\"\n", real.display());
                exec(&main, 0o700, &sh)
            }
            _ => {}
        }
        let run = |args: &[&str]| {
            let mut c = Command::from_std(std::process::Command::new(&ov));
            c.env_clear()
                .env("PATH", std::env::var("PATH").unwrap())
                .env("HOME", &e.root)
                .env("OPENVAULT_HOME", &e.home)
                .env("OPENVAULT_RUNTIME_DIR", &e.run)
                .env("OPENVAULT_META_CACHE", "file")
                .env("OPENVAULT_PASSPHRASE", PASS)
                .current_dir(&e.root)
                .args(args);
            c.output().unwrap()
        };
        let o = run(&["unlock", "--for", "5m"]);
        let err = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(o.status.success(), "{case}: {err}");
        let o = run(&["grants"]);
        let out = String::from_utf8_lossy(&o.stdout).to_string();
        assert!(out.contains("a/b"), "{case}: {out}");
        // On macOS the agent's path is visible: is it the right program?
        if cfg!(target_os = "macos") {
            let mut ps = std::process::Command::new("ps");
            let ps = ps.args(["-axo", "command"]).output().unwrap();
            let want = if case == "real" { &main } else { &ov };
            let want = format!("{} __agent", want.display());
            let ps = String::from_utf8_lossy(&ps.stdout).to_string();
            assert!(ps.lines().any(|l| l == want), "{case}");
        }
        assert!(run(&["lock"]).status.success(), "{case}");
    }
}
