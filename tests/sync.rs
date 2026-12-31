//! One vault on several "Macs": separate homes and OPENVAULT_HOMEs that share a
//! folder, the way iCloud Drive would. And someone who can write to that folder.
//! Passphrase mode, temporary directories, synthetic values.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use serde_json::Value;
use tempfile::TempDir;

struct Mac {
    root: PathBuf,
    dir: PathBuf,
    pass: String,
}

struct Fleet {
    _tmp: TempDir,
    root: PathBuf,
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

impl Fleet {
    fn new() -> Fleet {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        fs::create_dir(root.join("drive")).unwrap();
        Fleet { _tmp: tmp, root }
    }

    fn folder(&self) -> PathBuf {
        self.root.join("drive/openvault")
    }

    /// A Mac without a vault, on the shared folder.
    fn mac(&self, name: &str) -> Mac {
        let root = self.root.join(name);
        fs::create_dir(&root).unwrap();
        Mac {
            root,
            dir: self.folder(),
            pass: format!("passphrase of mac {name}"),
        }
    }

    /// A Mac with a synced vault.
    fn first(&self, name: &str, secrets: &[(&str, &str)]) -> Mac {
        let m = self.mac(name);
        m.init();
        for (n, v) in secrets {
            m.add(n, v, &[]);
        }
        m.sync_on();
        m
    }

    /// The vault's records in the folder (not the join directory).
    fn records(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        files(&self.folder())
            .into_iter()
            .filter(|(p, _)| p.extension().is_some_and(|e| e == "ov"))
            .collect()
    }
}

fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.path().is_dir() {
            out.extend(files(&e.path()));
        } else {
            out.insert(e.path(), fs::read(e.path()).unwrap());
        }
    }
    out
}

fn wipe(dir: &Path) {
    for p in files(dir).keys() {
        fs::remove_file(p).unwrap();
    }
}

fn restore(all: &BTreeMap<PathBuf, Vec<u8>>) {
    for (p, b) in all {
        fs::write(p, b).unwrap();
    }
}

impl Mac {
    fn home(&self) -> PathBuf {
        self.root.join("vault")
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_openvault"));
        c.env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", &self.root)
            .env("OPENVAULT_HOME", self.home())
            .env("OPENVAULT_RUNTIME_DIR", self.root.join("r"))
            .env("OPENVAULT_META_CACHE", "file")
            .env("OPENVAULT_TEST_SCRYPT_LOG_N", "10")
            .env("OPENVAULT_NO_PROMPT", "1")
            .env("OPENVAULT_PASSPHRASE", &self.pass)
            .current_dir(&self.root)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    fn try_run(&self, args: &[&str]) -> (bool, String) {
        let o = self.cmd(args).output().unwrap();
        (o.status.success(), text(&o))
    }

    #[track_caller]
    fn ok(&self, args: &[&str]) -> String {
        let (ok, t) = self.try_run(args);
        assert!(ok, "{args:?}: {t}");
        t
    }

    #[track_caller]
    fn fails(&self, args: &[&str]) -> String {
        let (ok, t) = self.try_run(args);
        assert!(!ok, "{args:?} should fail: {t}");
        t
    }

    fn init(&self) {
        let rec = self.root.join("recovery");
        self.ok(&[
            "init",
            "--unlock",
            "passphrase",
            "--recovery-file",
            rec.to_str().unwrap(),
        ]);
    }

    fn sync_on(&self) -> String {
        let name = self.root.file_name().unwrap().to_str().unwrap().to_string();
        self.ok(&[
            "sync",
            "on",
            "--dir",
            self.dir.to_str().unwrap(),
            "--name",
            &name,
        ])
    }

    fn add_result(&self, name: &str, value: &str, extra: &[&str]) -> (bool, String) {
        let mut c = self.cmd(&["add", name]);
        let mut c = c.args(extra).stdin(Stdio::piped()).spawn().unwrap();
        c.stdin.take().unwrap().write_all(value.as_bytes()).unwrap();
        let o = c.wait_with_output().unwrap();
        (o.status.success(), text(&o))
    }

    #[track_caller]
    fn add(&self, name: &str, value: &str, extra: &[&str]) {
        let (ok, t) = self.add_result(name, value, extra);
        assert!(ok, "{t}");
    }

    /// The value as this Mac sees it. Uses the recovery key to print headlessly.
    fn try_get(&self, name: &str, extra: &[&str]) -> Option<String> {
        let mut c = self.cmd(&["get", "--reveal", name]);
        let o = c
            .args(extra)
            .env("OPENVAULT_IDENTITY", self.value_key())
            .output()
            .unwrap();
        o.status
            .success()
            .then(|| String::from_utf8(o.stdout).unwrap())
    }

    #[track_caller]
    fn get(&self, name: &str) -> String {
        self.try_get(name, &[]).expect("readable")
    }

    fn value_key(&self) -> String {
        let id = age::scrypt::Identity::new(self.pass.clone().into());
        let ct = fs::read(self.home().join("keys/passphrase.age")).unwrap();
        String::from_utf8(age::decrypt(&id, &ct).unwrap()).unwrap()
    }

    fn ls(&self) -> Vec<String> {
        let o = self.cmd(&["ls"]).output().unwrap();
        String::from_utf8(o.stdout)
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    }

    /// Start `mac join` and read the code it shows.
    fn start_join(&self, wait: &str) -> (Child, String) {
        let name = self.root.file_name().unwrap().to_str().unwrap().to_string();
        let mut c = self
            .cmd(&["mac", "join", "--unlock", "passphrase", "--wait", wait])
            .args(["--dir", self.dir.to_str().unwrap(), "--name", &name])
            .spawn()
            .unwrap();
        let mut err = BufReader::new(c.stderr.take().unwrap());
        let mut code = None;
        let mut line = String::new();
        while code.is_none() && err.read_line(&mut line).unwrap() > 0 {
            let l = line.trim();
            code = (l.len() == 23 && l.matches('-').count() == 3).then(|| l.to_string());
            line.clear();
        }
        // Keep draining so the child never blocks or gets SIGPIPE.
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err.read_to_string(&mut s);
        });
        (c, code.expect("a code"))
    }

    fn approve(&self, code: &str, wait: &str) -> (bool, String) {
        let mut c = self.cmd(&["mac", "approve", "--wait", wait]);
        let mut c = c.stdin(Stdio::piped()).spawn().unwrap();
        let mut stdin = c.stdin.take().unwrap();
        stdin.write_all(format!("{code}\n").as_bytes()).unwrap();
        drop(stdin);
        let o = c.wait_with_output().unwrap();
        (o.status.success(), text(&o))
    }

    #[track_caller]
    fn approve_ok(&self, code: &str) {
        let (ok, t) = self.approve(code, "30s");
        assert!(ok, "{t}");
    }

    fn join_via(&self, other: &Mac) {
        let (mut c, code) = self.start_join("30s");
        other.approve_ok(&code);
        assert!(c.wait().unwrap().success());
    }

    fn state(&self) -> Value {
        serde_json::from_slice(&fs::read(self.home().join("sync/state.json")).unwrap()).unwrap()
    }

    fn audit(&self) -> String {
        self.ok(&["audit", "verify"]);
        fs::read_to_string(self.home().join("audit.log")).unwrap()
    }
}

// ------------------------------------------------------------ everyday use

#[test]
fn a_second_mac_sees_additions_changes_and_deletions_both_ways() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001"), ("x/two", "value-0002")]);
    let b = f.mac("b");
    b.join_via(&a);
    assert_eq!(b.ls(), ["x/one", "x/two"]);
    assert_eq!(b.get("x/one"), "value-0001");
    assert_ne!(a.pass, b.pass, "each Mac unlocks in its own way");

    b.add("x/three", "value-0003", &["--env", "THREE"]);
    a.add("x/one", "value-0001-new", &["--force"]);
    assert_eq!(a.get("x/three"), "value-0003");
    assert_eq!(b.get("x/one"), "value-0001-new");
    b.ok(&["add", "x/one", "--meta-only", "--desc", "from b"]);
    assert!(a.ok(&["search", "x/one"]).contains("from b"));
    assert_eq!(a.get("x/one"), "value-0001-new");

    a.ok(&["rm", "x/two"]);
    assert_eq!(b.ls(), ["x/one", "x/three"]);
    assert!(b.try_get("x/two", &[]).is_none());
    // And a deleted name can be used again.
    b.add("x/two", "value-0002-again", &[]);
    assert_eq!(a.get("x/two"), "value-0002-again");

    // One current record per secret, plus one per Mac: superseded ones are gone.
    a.ok(&["sync"]);
    assert_eq!(f.records().len(), 3 + 2);
    let l = a.ok(&["mac", "list"]);
    assert!(l.contains("this Mac") && l.lines().count() == 3, "{l}");
    assert!(b.audit().contains(r#""op":"sync-rm","refs":["x/two"]"#));
    // Using it: the redacting runner works on the second Mac as usual.
    let out = b.ok(&["run", "--only", "x/three", "--", "sh", "-c", "echo $THREE"]);
    assert!(out.contains("[REDACTED:x/three]"), "{out}");
}

#[test]
fn the_folder_holds_no_names_keys_or_logs() {
    let f = Fleet::new();
    let a = f.first("a", &[("github/token", "value-0001")]);
    let b = f.mac("b");
    b.join_via(&a);
    b.get("github/token");
    let cfg: Value =
        serde_json::from_slice(&fs::read(a.home().join("vault.json")).unwrap()).unwrap();
    let secret = a.value_key();
    let all = files(&f.folder());
    assert!(all.len() >= 3);
    for (p, bytes) in all {
        assert_eq!(p.extension().unwrap(), "ov", "{}", p.display());
        let s = String::from_utf8_lossy(&bytes);
        for leak in [
            "github",
            "value-0001",
            cfg["value_recipient"].as_str().unwrap(),
            cfg["meta_recipient"].as_str().unwrap(),
            secret.trim(),
            "AGE-SECRET",
        ] {
            assert!(!s.contains(leak), "{leak} in {}", p.display());
        }
    }
    assert!(a.audit().contains("mac-approve") && !b.audit().contains("mac-approve"));
}

#[test]
fn edits_on_two_macs_at_once_are_both_kept_until_one_is_picked() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001"), ("x/two", "value-0002")]);
    let b = f.mac("b");
    b.join_via(&a);
    b.ok(&["sync", "off"]);
    a.add("x/one", "from-a-0001", &["--force"]);
    b.add("x/one", "from-b-0001", &["--force"]);
    // Deleted here while it was edited there: the edit survives.
    a.ok(&["rm", "x/two"]);
    b.add("x/two", "from-b-0002", &["--force"]);
    b.ok(&["sync", "on"]);
    a.ok(&["ls"]);
    b.ok(&["ls"]);

    assert_eq!(a.get("x/two"), "from-b-0002");
    assert_eq!(a.get("x/one"), b.get("x/one"), "both use the same one");
    let s = b.ok(&["sync", "status"]);
    assert!(
        s.contains("x/one: choose") && !s.contains("x/two: choose"),
        "{s}"
    );
    let labels: Vec<&str> = s
        .lines()
        .filter(|l| l.contains("  changed "))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    assert_eq!(labels.len(), 2, "{s}");
    let versions: Vec<String> = labels
        .iter()
        .map(|n| b.try_get("x/one", &["--version", n]).unwrap())
        .collect();
    assert_eq!(versions[0], b.get("x/one"), "the one in use comes first");
    assert!(versions.contains(&"from-a-0001".into()), "{versions:?}");
    assert!(versions.contains(&"from-b-0001".into()), "{versions:?}");
    // Nothing can drop one of them by accident.
    let (ok, t) = a.add_result("x/one", "third", &["--force"]);
    assert!(!ok && t.contains("two Macs"), "{t}");
    a.fails(&["rm", "x/one"]);
    a.fails(&["add", "x/one", "--meta-only", "--desc", "d"]);

    b.ok(&["sync", "pick", "x/one", labels[1]]);
    b.fails(&["sync", "pick", "x/one", labels[0]]);
    assert_eq!(a.get("x/one"), versions[1]);
    assert_eq!(b.get("x/one"), versions[1]);
    assert!(!a.ok(&["sync", "status"]).contains("choose"));
    a.add("x/one", "value-after", &["--force"]);
    assert_eq!(b.get("x/one"), "value-after");
}

#[test]
fn the_same_new_name_on_two_macs_is_a_conflict_too() {
    let f = Fleet::new();
    let a = f.first("a", &[]);
    let b = f.mac("b");
    b.join_via(&a);
    a.ok(&["sync", "off"]);
    a.add("n/new", "from-a-0001", &[]);
    b.add("n/new", "from-b-0001", &[]);
    a.ok(&["sync", "on"]);
    assert!(a.ok(&["ls"]).contains("changed on two Macs"));
    assert!(a.ok(&["sync", "status"]).contains("n/new: choose"));
}

// ---------------------------------------------------------- iCloud's habits

#[test]
fn missing_and_not_downloaded_files_never_delete_a_secret() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001"), ("x/two", "value-0002")]);
    let b = f.mac("b");
    b.join_via(&a);

    // Everything vanished from the folder: both Macs keep and restore it.
    fs::remove_dir_all(f.folder()).unwrap();
    assert_eq!(a.ls(), ["x/one", "x/two"]);
    assert_eq!(b.get("x/two"), "value-0002");
    assert_eq!(f.records().len(), 4);

    // The whole drive is gone (iCloud signed out): still usable, and not recreated.
    fs::rename(f.root.join("drive"), f.root.join("off")).unwrap();
    let t = b.ok(&["ls"]);
    assert!(t.contains("x/one") && t.contains("not synced"), "{t}");
    b.add("x/off", "value-0009", &[]);
    assert!(!f.root.join("drive").exists());
    fs::rename(f.root.join("off"), f.root.join("drive")).unwrap();
    b.ok(&["ls"]);
    assert_eq!(a.get("x/off"), "value-0009");

    // A new version that is not downloaded yet: use the old one and say so.
    let old = f.records();
    a.add("x/one", "value-0001-new", &["--force"]);
    let new = f.records();
    let (p, _) = new.iter().find(|(p, _)| !old.contains_key(*p)).unwrap();
    let evicted = p.with_file_name(format!(
        ".{}.icloud",
        p.file_name().unwrap().to_str().unwrap()
    ));
    fs::rename(p, &evicted).unwrap();
    let t = b.ok(&["ls"]);
    assert!(t.contains("still downloading"), "{t}");
    assert_eq!(b.get("x/one"), "value-0001");
    // It is not re-uploaded by its author either: it is there.
    a.ok(&["ls"]);
    assert!(!p.exists());
    fs::rename(&evicted, p).unwrap();
    assert_eq!(b.get("x/one"), "value-0001-new");
}

#[test]
fn conflict_copies_and_late_deletions_are_harmless() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001")]);
    let b = f.mac("b");
    b.join_via(&a);
    let before = f.records();
    a.add("x/one", "value-0002", &["--force"]);
    // iCloud brings back superseded files and makes "NAME 2" copies.
    restore(&before);
    for (p, bytes) in f.records() {
        let n = format!("{} 2.ov", p.file_stem().unwrap().to_str().unwrap());
        fs::write(p.with_file_name(n), bytes).unwrap();
    }
    let t = b.ok(&["ls"]);
    assert!(!t.contains("warning"), "{t}");
    assert_eq!(b.get("x/one"), "value-0002");
    assert_eq!(a.get("x/one"), "value-0002");
    assert_eq!(f.records().len(), 3, "tidied up");
}

#[test]
fn an_interrupted_update_is_finished_by_the_next_command() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001")]);
    let id = a.state()["heads"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    // As after a crash between writing state.json and unpacking.
    let sp = a.home().join("sync/state.json");
    let mut st = a.state();
    st["dirty"] = serde_json::json!([id]);
    fs::write(&sp, st.to_string()).unwrap();
    fs::remove_file(a.home().join(format!("m/{id}.age"))).unwrap();
    fs::write(a.home().join(format!("v/{id}.age")), "torn").unwrap();
    a.ok(&["ls"]);
    a.ok(&["sync"]);
    assert_eq!(a.get("x/one"), "value-0001");
    // Damage without such a note is repaired by an explicit sync.
    fs::remove_file(a.home().join(format!("m/{id}.age"))).unwrap();
    a.ok(&["sync"]);
    assert_eq!(a.ls(), ["x/one"]);
}

// --------------------------------------------------- someone in the folder

#[test]
fn files_by_others_are_ignored_and_reported() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001")]);
    let b = f.mac("b");
    b.join_via(&a);

    // Another vault's perfectly valid records, renamed to fit; junk; a link.
    let g = Fleet::new();
    g.first("evil", &[("x/one", "value-evil")]);
    let theirs: Vec<Vec<u8>> = g.records().into_values().collect();
    let mine = f.records();
    let dir = mine.keys().next().unwrap().parent().unwrap().to_path_buf();
    let mut planted = vec![];
    for (i, bytes) in theirs.iter().enumerate() {
        planted.push(dir.join(format!("{:032x}-{:032x}.ov", i, i)));
        fs::write(planted.last().unwrap(), bytes).unwrap();
    }
    planted.push(dir.join("junk.ov"));
    fs::write(planted.last().unwrap(), "junk").unwrap();
    planted.push(dir.join("link.ov"));
    std::os::unix::fs::symlink("/etc/hosts", planted.last().unwrap()).unwrap();
    fs::write(dir.join("vault.json"), r#"{"value_recipient":"age1evil"}"#).unwrap();

    let t = b.ok(&["ls"]);
    assert!(t.contains("none of your Macs wrote"), "{t}");
    assert_eq!(b.ls(), ["x/one"]);
    assert_eq!(b.get("x/one"), "value-0001");
    assert_eq!(b.ok(&["mac", "list"]).lines().count(), 3 + 1, "one warning");
    assert!(b.ok(&["sync", "status"]).contains("junk.ov"));
    let log = b.audit();
    assert_eq!(log.matches("sync-reject").count(), 1, "logged once");
    assert!(
        planted.iter().all(|p| fs::symlink_metadata(p).is_ok()),
        "not ours to delete"
    );

    // What is added now is still encrypted to the vault's own key.
    b.add("x/new", "value-0007", &[]);
    assert_eq!(a.get("x/new"), "value-0007");
}

#[test]
fn a_modified_record_is_ignored_and_the_original_is_kept() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001")]);
    let b = f.mac("b");
    b.join_via(&a);
    let old = f.records();
    a.add("x/one", "value-0002", &["--force"]);
    let new = f.records();
    let (p, bytes) = new.iter().find(|(p, _)| !old.contains_key(*p)).unwrap();
    let mut bad = bytes.clone();
    *bad.last_mut().unwrap() ^= 1;
    fs::write(p, bad).unwrap();
    assert!(b.ok(&["ls"]).contains("none of your Macs"));
    assert_eq!(b.get("x/one"), "value-0001");
    fs::remove_file(p).unwrap();
    a.ok(&["ls"]);
    assert_eq!(b.get("x/one"), "value-0002", "the author delivers it again");
}

#[test]
fn rolling_the_folder_back_changes_nothing_on_macs_that_know_better() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-old"), ("x/gone", "value-gone")]);
    let b = f.mac("b");
    b.join_via(&a);
    let old = f.records();
    a.add("x/one", "value-new", &["--force"]);
    a.ok(&["rm", "x/gone"]);
    b.ok(&["ls"]);
    wipe(&f.folder());
    restore(&old);
    for m in [&b, &a] {
        assert_eq!(m.get("x/one"), "value-new");
        assert_eq!(m.ls(), ["x/one"], "the deleted secret stays deleted");
    }
}

#[test]
fn a_new_mac_notices_an_old_or_incomplete_folder() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-old"), ("x/gone", "value-gone")]);
    let old = f.records();
    a.add("x/one", "value-new", &["--force"]);
    a.ok(&["rm", "x/gone"]);
    a.add("x/two", "value-0002", &[]);

    // The attacker shows the new Mac last month's folder.
    let mut b = f.mac("b");
    b.dir = f.root.join("b-drive/openvault");
    fs::create_dir_all(b.dir.join("join")).unwrap();
    let (mut c, code) = b.start_join("30s");
    let copy = |from: &Path, to: &Path| {
        for (p, bytes) in files(&from.join("join")) {
            fs::create_dir_all(to.join("join")).unwrap();
            fs::write(to.join("join").join(p.file_name().unwrap()), bytes).unwrap();
        }
    };
    copy(&b.dir, &f.folder());
    a.approve_ok(&code);
    for (p, bytes) in &old {
        let q = b.dir.join(p.strip_prefix(f.folder()).unwrap());
        fs::create_dir_all(q.parent().unwrap()).unwrap();
        fs::write(q, bytes).unwrap();
    }
    copy(&f.folder(), &b.dir);
    assert!(c.wait().unwrap().success());
    let t = b.ok(&["ls"]);
    assert!(t.contains("3 secret(s) have not arrived"), "{t}");
    // Once the real folder arrives the warning ends.
    for (p, bytes) in f.records() {
        fs::write(b.dir.join(p.strip_prefix(f.folder()).unwrap()), bytes).unwrap();
    }
    let t = b.ok(&["ls"]);
    assert!(!t.contains("warning"), "{t}");
    assert_eq!(b.ls(), ["x/one", "x/two"]);
    assert_eq!(b.get("x/one"), "value-new");
}

#[test]
fn nobody_joins_without_the_code_and_a_swapped_key_is_refused() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001")]);
    let b = f.mac("b");
    let (mut c, code) = b.start_join("30s");
    let join = f.folder().join("join");
    let (path, real) = files(&join).into_iter().next().unwrap();

    // The attacker puts their own key into b's request, and adds one of their own.
    let evil = age::x25519::Identity::generate().to_public().to_string();
    let mut env: Value = serde_json::from_slice(&real).unwrap();
    let mut body: Value = serde_json::from_str(env["body"].as_str().unwrap()).unwrap();
    body["recipient"] = evil.into();
    env["body"] = body.to_string().into();
    fs::write(&path, env.to_string()).unwrap();
    fs::write(
        join.join("00000000000000000000000000000000.request"),
        env.to_string(),
    )
    .unwrap();

    let (ok, t) = a.approve(&code, "1s");
    assert!(!ok);
    assert!(t.contains("no Mac is asking with this code"), "{t}");
    let (ok, t) = a.approve("00000-00000-00000-00000", "1s");
    assert!(!ok);
    assert!(t.contains("no Mac is asking"), "{t}");
    assert!(!files(&join)
        .keys()
        .any(|p| p.extension().unwrap() == "grant"));
    assert_eq!(a.ok(&["mac", "list"]).lines().count(), 2);

    fs::write(&path, &real).unwrap();
    a.approve_ok(&code);
    assert!(c.wait().unwrap().success());
    assert_eq!(b.get("x/one"), "value-0001");
}

#[test]
fn a_new_mac_does_not_accept_a_vault_from_someone_else() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001")]);
    let b = f.mac("b");
    let (mut c, code) = b.start_join("30s");
    let join = f.folder().join("join");
    let (path, real) = files(&join).into_iter().next().unwrap();

    // An attacker runs openvault too, and has the request, but not the code. The best
    // they can do is approve a request of their own making and rename the answer.
    let g = Fleet::new();
    let evil = g.first("evil", &[("x/one", "value-evil")]);
    let e = g.mac("e");
    let (mut ec, ecode) = e.start_join("1s");
    evil.approve_ok(&ecode);
    let (_, grant) = files(&g.folder().join("join"))
        .into_iter()
        .find(|(p, _)| p.extension().unwrap() == "grant")
        .expect("their grant");
    let _ = ec.wait();
    fs::write(path.with_extension("grant"), &grant).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(c.try_wait().unwrap().is_none(), "still waiting");
    assert!(!b.home().join("vault.json").exists());

    // The real answer still works.
    assert!(path.exists() || !real.is_empty());
    a.approve_ok(&code);
    assert!(c.wait().unwrap().success());
    assert_eq!(b.get("x/one"), "value-0001");
}

#[test]
fn a_changed_recipient_in_vault_json_is_noticed() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001")]);
    let p = a.home().join("vault.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    let evil = age::x25519::Identity::generate().to_public().to_string();
    cfg["value_recipient"] = evil.into();
    fs::write(&p, cfg.to_string()).unwrap();
    let t = a.fails(&["run", "--only", "x/one", "--", "true"]);
    assert!(t.contains("does not belong to this vault's key"), "{t}");
}

// ---------------------------------------------------------- removing a Mac

#[test]
fn removing_a_mac_changes_every_key() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001"), ("x/two", "value-0002")]);
    let (b, c) = (f.mac("b"), f.mac("c"));
    b.join_via(&a);
    c.join_via(&a);
    c.ok(&["sync", "off"]);
    c.add("x/late", "value-late", &[]);
    let old_key = a.value_key();
    let old_recovery = fs::read_to_string(a.root.join("recovery")).unwrap();
    let before = f.records();

    let new_rec = a.root.join("recovery-new");
    let rec = new_rec.to_str().unwrap();
    a.fails(&["mac", "remove", "a", "--recovery-file", rec]);
    a.fails(&["mac", "remove", "nobody", "--recovery-file", rec]);
    a.fails(&["mac", "remove", "b"]); // would print the recovery key to a pipe
    assert_eq!(a.value_key(), old_key);
    let t = a.ok(&["mac", "remove", "b", "--recovery-file", rec]);
    assert!(t.contains("join again") && t.contains(": c"), "{t}");

    assert_ne!(a.value_key(), old_key);
    assert_eq!(a.get("x/one"), "value-0001");
    assert_eq!(a.ls(), ["x/one", "x/two"]);
    assert_eq!(a.ok(&["mac", "list"]).lines().count(), 2);
    a.audit();
    // Old keys open nothing of the new vault; the new paper key does.
    let with = |key: &str| {
        let mut c = a.cmd(&["get", "--reveal", "x/one"]);
        c.env("OPENVAULT_IDENTITY", key.trim()).output().unwrap()
    };
    assert!(!with(&old_key).status.success());
    assert!(!with(&old_recovery).status.success());
    let new_recovery = fs::read_to_string(&new_rec).unwrap();
    assert_eq!(with(&new_recovery).stdout, b"value-0001");
    assert!(f.records().keys().all(|p| !before.contains_key(p)));

    // The removed Mac gets nothing new and cannot write into the new vault.
    a.add("x/after", "value-after", &[]);
    let t = b.ok(&["ls"]);
    assert!(
        t.contains("keys were changed on a") && !t.contains("x/after"),
        "{t}"
    );
    let (ok, _) = b.add_result("x/evil", "value-evil", &[]);
    assert!(!ok);
    let new_dir = f
        .records()
        .into_keys()
        .find(|p| {
            !p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("closed")
        })
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    for (p, bytes) in &before {
        fs::write(new_dir.join(p.file_name().unwrap()), bytes).unwrap();
    }
    assert!(a.ok(&["ls"]).contains("none of your Macs"));
    for p in before.keys() {
        fs::remove_file(new_dir.join(p.file_name().unwrap())).unwrap();
    }

    // The third Mac learns that its last change did not make it, and joins again.
    c.ok(&["sync", "on"]);
    let t = c.ok(&["ls"]);
    assert!(t.contains("did NOT reach the new vault: x/late"), "{t}");
    fs::rename(c.home(), c.root.join("previous")).unwrap();
    c.join_via(&a);
    assert_eq!(c.ls(), ["x/after", "x/one", "x/two"]);
}

// --------------------------------------------------------------- migration

#[test]
fn turning_sync_on_backs_up_first_and_can_be_undone() {
    let f = Fleet::new();
    let a = f.mac("a");
    a.init();
    a.add("x/one", "value-0001", &["--desc", "d"]);
    a.add("x/two", "value-0002", &[]);
    let before = files(&a.home());
    let t = a.sync_on();
    assert!(t.contains("2 secret(s) copied"), "{t}");
    let backup = fs::read_dir(&a.root)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.to_string_lossy().contains("vault.backup-"))
        .unwrap();
    // The backup is the old vault, byte for byte; the live files did not change.
    let rel = |m: BTreeMap<PathBuf, Vec<u8>>, r: &Path| -> BTreeMap<PathBuf, Vec<u8>> {
        m.into_iter()
            .map(|(p, b)| (p.strip_prefix(r).unwrap().to_path_buf(), b))
            .collect()
    };
    assert_eq!(rel(files(&backup), &backup), rel(before.clone(), &a.home()));
    for (p, b) in &before {
        let dir = p.parent().unwrap();
        if dir.ends_with("v") || dir.ends_with("m") || dir.ends_with("keys") {
            assert_eq!(&fs::read(p).unwrap(), b);
        }
    }
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // Off: complete and usable alone, nothing is exchanged.
    let shared = f.records();
    a.ok(&["sync", "off"]);
    a.add("x/three", "value-0003", &[]);
    assert_eq!(f.records(), shared);
    assert_eq!(a.get("x/one"), "value-0001");
    // Back to exactly how it was.
    fs::rename(a.home(), a.root.join("synced")).unwrap();
    fs::rename(&backup, a.home()).unwrap();
    assert_eq!(a.get("x/two"), "value-0002");
    a.fails(&["sync"]);
}

#[test]
fn turning_sync_on_refuses_when_something_is_off() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001")]);
    let shared = f.records();
    // A second vault must not be mixed into the first.
    let b = f.mac("b");
    b.init();
    b.add("x/one", "value-b", &[]);
    let dir = f.folder().to_str().unwrap().to_string();
    let t = b.fails(&["sync", "on", "--dir", &dir]);
    assert!(t.contains("already holds a vault"), "{t}");
    let inside = b.home().join("cloud");
    b.fails(&["sync", "on", "--dir", inside.to_str().unwrap()]);
    b.fails(&["sync", "on", "--dir", "/nonexistent/x"]);
    // Nor a damaged one be spread.
    let id = fs::read_dir(b.home().join("m"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    fs::write(id.path(), "junk").unwrap();
    let other = f.root.join("drive/other");
    let t = b.fails(&["sync", "on", "--dir", other.to_str().unwrap()]);
    assert!(t.contains("damaged"), "{t}");
    assert!(!other.exists() && !b.home().join("sync").exists());
    assert_eq!(f.records(), shared);
    let t = b.fails(&["mac", "join", "--dir", &dir, "--unlock", "passphrase"]);
    assert!(t.contains("already has a vault"), "{t}");
    assert_eq!(a.get("x/one"), "value-0001");
}

#[test]
fn a_grant_for_a_value_changed_on_another_mac_is_not_used() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001")]);
    let b = f.mac("b");
    b.join_via(&a);
    b.ok(&["unlock", "x/one"]);
    let run = |m: &Mac| {
        let mut c = m.cmd(&["run", "--only", "x/one", "--", "true"]);
        let o = c.env_remove("OPENVAULT_PASSPHRASE").output().unwrap();
        (o.status.success(), text(&o))
    };
    assert!(run(&b).0);
    a.add("x/one", "value-0002", &["--force"]);
    let (ok, t) = run(&b);
    assert!(!ok && t.contains("fresh Touch ID"), "{t}");
    b.ok(&["lock"]);
}

#[test]
fn a_running_mcp_server_follows_changes_from_other_macs_and_new_keys() {
    let f = Fleet::new();
    let a = f.first("a", &[("x/one", "value-0001")]);
    let b = f.mac("b");
    b.join_via(&a);
    let mut s = a.cmd(&["mcp"]).stdin(Stdio::piped()).spawn().unwrap();
    let mut stdin = s.stdin.take().unwrap();
    let mut out = BufReader::new(s.stdout.take().unwrap());
    let mut search = || {
        let q = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"query":"x"}}}"#;
        writeln!(stdin, "{q}").unwrap();
        let mut l = String::new();
        out.read_line(&mut l).unwrap();
        l
    };
    assert!(search().contains("x/one"));
    b.add("x/two", "value-0002", &[]);
    assert!(search().contains("x/two"));
    let rec = a.root.join("rec2");
    a.ok(&[
        "mac",
        "remove",
        "b",
        "--recovery-file",
        rec.to_str().unwrap(),
    ]);
    a.add("x/three", "value-0003", &[]);
    let r = search();
    assert!(r.contains("x/one") && r.contains("x/three"), "{r}");
    drop(stdin);
    s.wait().unwrap();
}

#[test]
fn many_commands_at_once_do_not_lose_anything() {
    let f = Fleet::new();
    let a = f.first("a", &[]);
    let b = f.mac("b");
    b.join_via(&a);
    std::thread::scope(|sc| {
        for (m, tag) in [(&a, "a"), (&b, "b")] {
            for i in 0..6 {
                sc.spawn(move || m.add(&format!("{tag}/n{i}"), &format!("value-{tag}-{i}"), &[]));
            }
        }
    });
    for m in [&a, &b, &a] {
        m.ok(&["sync"]);
    }
    assert_eq!(a.ls().len(), 12);
    assert_eq!(a.ls(), b.ls());
    assert_eq!(b.get("a/n3"), "value-a-3");
}
