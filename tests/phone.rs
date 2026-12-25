//! Phone approval, end to end against the real binary, with a software "phone"
//! that speaks the same protocol as the iOS app — and attackers that do not
//! have its keys. Everything runs on a temporary vault and loopback.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use openvault::phone::{chan_open, chan_seal, pairing_code, Dir, Paired, Request};
use openvault::util::hex;
use openvault::vault::decode_hex_pub as unhex;
use p256::ecdsa::signature::Signer;
use rand_core::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const PASS: &str = "correct horse battery staple";
type WrapKem = hpke::kem::DhP256HkdfSha256;
type ReplyKem = hpke::kem::X25519HkdfSha256;
type A = hpke::aead::ChaCha20Poly1305;
type K = hpke::kdf::HkdfSha256;

struct Phone {
    sign: p256::ecdsa::SigningKey,
    seal: <WrapKem as Kem>::PrivateKey,
    seal_pk: String,
    vault: String,
    addr: SocketAddr,
    pair_key: String,
}

impl Phone {
    /// From the text in the QR code.
    fn new(link: &str) -> Phone {
        let l: Value = serde_json::from_str(link).unwrap();
        let (seal, pk) = WrapKem::gen_keypair(&mut OsRng);
        Phone {
            sign: p256::ecdsa::SigningKey::random(&mut OsRng),
            seal,
            seal_pk: hex(&pk.to_bytes()),
            vault: l["vault"].as_str().unwrap().into(),
            addr: l["addr"].as_str().unwrap().parse().unwrap(),
            pair_key: l["key"].as_str().unwrap().into(),
        }
    }

    fn paired(&self) -> Paired {
        let pk = self.sign.verifying_key().to_encoded_point(false);
        Paired {
            device: "Test iPhone".into(),
            sign_pk: hex(pk.as_bytes()),
            seal_pk: self.seal_pk.clone(),
        }
    }

    fn try_call(&self, msg: &Value) -> Option<Value> {
        let mut s = TcpStream::connect(self.addr).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let line = chan_seal(&self.pair_key, &self.vault, Dir::ToMac, msg).unwrap();
        s.write_all(format!("{line}\n").as_bytes()).ok()?;
        let mut out = String::new();
        BufReader::new(s).read_line(&mut out).ok()?;
        chan_open(&self.pair_key, &self.vault, Dir::ToPhone, &out).ok()
    }

    /// Poll like the app does until a request shows up. Returns its exact text.
    fn wait(&self) -> String {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(10) {
            if let Some(r) = self.try_call(&json!({"op": "pending"})) {
                if let Some(s) = r["requests"][0].as_str() {
                    return s.into();
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("no request reached the phone");
    }

    /// Open the wraps under the names shown. None: some name was a lie.
    fn open_wraps(&self, r: &Request) -> Option<Vec<Vec<u8>>> {
        r.items
            .iter()
            .map(|i| {
                hpke::single_shot_open::<A, K, WrapKem>(
                    &OpModeR::Base,
                    &self.seal,
                    &Deserializable::from_bytes(&unhex(&i.enc)?).ok()?,
                    format!("openvault-wrap-v1:{}", self.vault).as_bytes(),
                    &unhex(&i.ct)?,
                    format!("{}:{}", u8::from(i.confirm), i.name).as_bytes(),
                )
                .ok()
            })
            .collect()
    }

    fn approval(&self, text: &str, ttl: u32) -> Value {
        let r: Request = serde_json::from_str(text).unwrap();
        let keys = self.open_wraps(&r).expect("wraps open");
        self.approval_with(text, &r, ttl, &keys)
    }

    fn approval_with(&self, text: &str, r: &Request, ttl: u32, keys: &[Vec<u8>]) -> Value {
        let mut pt = ttl.to_be_bytes().to_vec();
        pt.extend(keys.concat());
        let hash = Sha256::digest(text.as_bytes());
        let eph = <ReplyKem as Kem>::PublicKey::from_bytes(&unhex(&r.eph).unwrap()).unwrap();
        let (enc, ct) = hpke::single_shot_seal::<A, K, ReplyKem, _>(
            &OpModeS::Base,
            &eph,
            b"openvault-approve-v1",
            &pt,
            &hash,
            &mut OsRng,
        )
        .unwrap();
        let enc = enc.to_bytes();
        let signed = [b"openvault-approval-sig-v1\0", &hash[..], &enc[..], &ct[..]].concat();
        let sig: p256::ecdsa::Signature = self.sign.sign(&signed);
        json!({"op": "approve", "id": r.id, "enc": hex(&enc), "ct": hex(&ct), "sig": hex(&sig.to_bytes())})
    }

    fn approve(&self, ttl: u32) -> Value {
        let text = self.wait();
        self.try_call(&self.approval(&text, ttl)).unwrap()
    }
}

struct Env {
    _tmp: TempDir,
    root: PathBuf,
}

impl Env {
    fn new(items: &[(&str, &str, &[&str])]) -> Env {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let e = Env { _tmp: tmp, root };
        let rec = e.root.join("rec");
        let args = ["init", "--unlock", "passphrase", "--recovery-file"];
        assert!(e.cmd(true).args(args).arg(rec).status().unwrap().success());
        for (n, v, extra) in items {
            e.add(n, v, extra);
        }
        e
    }

    /// `pass`: the owner is at the Mac. Without it only the phone can approve.
    fn cmd(&self, pass: bool) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_openvault"));
        c.env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", &self.root)
            .env("OPENVAULT_HOME", self.root.join("v"))
            .env("OPENVAULT_RUNTIME_DIR", self.root.join("r"))
            .env("OPENVAULT_META_CACHE", "file")
            .env("OPENVAULT_TEST_SCRYPT_LOG_N", "10")
            .env("OPENVAULT_NO_PROMPT", "1")
            .env("OPENVAULT_PHONE_TIMEOUT", "20s")
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if pass {
            c.env("OPENVAULT_PASSPHRASE", PASS);
        }
        c
    }

    fn add(&self, name: &str, value: &str, extra: &[&str]) {
        let mut c = self.cmd(false);
        c.arg("add").arg(name).args(extra).stdin(Stdio::piped());
        let mut c = c.spawn().unwrap();
        c.stdin.take().unwrap().write_all(value.as_bytes()).unwrap();
        assert!(c.wait().unwrap().success());
    }

    /// Pair a phone through the real `phone enroll`, comparing codes.
    fn enroll(&self) -> Phone {
        let (ph, ok) = self.try_enroll("yes\n", |_| {});
        assert!(ok);
        ph
    }

    fn try_enroll(&self, answer: &str, tamper: impl Fn(&mut Paired)) -> (Phone, bool) {
        // Below the ephemeral range, distinct per test and per process.
        static NEXT: AtomicU16 = AtomicU16::new(0);
        let base = 20000 + (std::process::id() % 900) as u16 * 10;
        let port = (0..500)
            .map(|_| base + NEXT.fetch_add(1, Ordering::SeqCst))
            .find(|p| TcpListener::bind(("127.0.0.1", *p)).is_ok())
            .unwrap();
        let addr = format!("127.0.0.1:{port}");
        let mut c = self
            .cmd(true)
            .args(["phone", "enroll", "--text", "--addr", &addr])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut err = BufReader::new(c.stderr.take().unwrap());
        let mut line = String::new();
        while !line.starts_with('{') {
            line.clear();
            assert!(err.read_line(&mut line).unwrap() > 0);
        }
        let ph = Phone::new(&line);
        let mut p = ph.paired();
        tamper(&mut p);
        let r = ph.try_call(
            &json!({"op": "pair", "device": p.device, "sign_pk": p.sign_pk, "seal_pk": p.seal_pk}),
        );
        assert_eq!(r.unwrap()["ok"], true);
        let mut stdin = c.stdin.take().unwrap();
        stdin.write_all(answer.as_bytes()).unwrap();
        drop(stdin);
        let mut rest = String::new();
        err.read_to_string(&mut rest).unwrap();
        assert!(rest.contains(&pairing_code(&ph.pair_key, &p)), "{rest}");
        (ph, c.wait().unwrap().success())
    }

    /// `openvault run --only NAME… -- echo` with no way to approve at the Mac.
    fn run(&self, names: &str) -> Child {
        let show = "for v in A B; do eval echo \\${#$v} \\$$v; done";
        self.cmd(false)
            .args(["run", "--only", names, "--", "sh", "-c", show])
            .spawn()
            .unwrap()
    }

    fn audit(&self) -> String {
        let ok = self.cmd(false).args(["audit", "verify"]).status().unwrap();
        assert!(ok.success());
        fs::read_to_string(self.root.join("v/audit.log")).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.cmd(false).arg("lock").output();
    }
}

fn finish(c: Child) -> (bool, String, String) {
    let o = c.wait_with_output().unwrap();
    (
        o.status.success(),
        String::from_utf8(o.stdout).unwrap(),
        String::from_utf8(o.stderr).unwrap(),
    )
}

#[test]
fn approval_opens_the_item_for_the_window_and_nothing_else() {
    let e = Env::new(&[("a/one", "value-0001", &[]), ("a/two", "value-0002", &[])]);
    let ph = e.enroll();
    let c = e.run("A=a/one");
    let text = ph.wait();
    let r: Request = serde_json::from_str(&text).unwrap();
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].name, "a/one");
    assert!(r.process.contains("openvault"), "{}", r.process);
    assert_eq!(r.default_ttl, 900);
    let ok = ph.try_call(&ph.approval(&text, 600)).unwrap();
    assert_eq!(ok["ok"], true, "{ok}");
    let (ok, out, err) = finish(c);
    assert!(ok && out.contains("10 [REDACTED:a/one]"), "{out}{err}");

    // Again: no question.
    let (ok, out, err) = finish(e.run("A=a/one"));
    assert!(ok && !err.contains("waiting"), "{out}{err}");

    // The other item asks, only for itself, and a denial is final.
    let c = e.run("A=a/one,B=a/two");
    let r: Request = serde_json::from_str(&ph.wait()).unwrap();
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].name, "a/two");
    let d = ph.try_call(&json!({"op": "deny", "id": r.id})).unwrap();
    assert_eq!(d["ok"], true);
    let (ok, out, err) = finish(c);
    assert!(
        !ok && out.is_empty() && err.contains("denied"),
        "{out}{err}"
    );

    let log = e.audit();
    assert!(log.contains("on the phone (Test iPhone) for 10m"));
    assert!(log.contains("denied on the phone"));
    assert!(!log.contains("value-000"));
    // `lock` ends phone grants.
    assert!(e.cmd(false).arg("lock").status().unwrap().success());
    let c = e.run("A=a/one");
    ph.wait();
    drop(e);
    assert!(!finish(c).0);
}

#[test]
fn window_expires() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let c = e.run("A=a/one");
    assert_eq!(ph.approve(2)["ok"], true);
    assert!(finish(c).0);
    std::thread::sleep(Duration::from_millis(2500));
    let c = e.run("A=a/one");
    let r: Request = serde_json::from_str(&ph.wait()).unwrap();
    ph.try_call(&json!({"op": "deny", "id": r.id}));
    assert!(!finish(c).0);
}

#[test]
fn unanswered_requests_fail_closed_and_cannot_be_approved_late() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let mut c = e.cmd(false);
    c.env("OPENVAULT_PHONE_TIMEOUT", "2s")
        .args(["run", "--only", "a/one", "--", "true"]);
    let c = c.spawn().unwrap();
    let text = ph.wait();
    let late = ph.approval(&text, 600);
    let (ok, _, err) = finish(c);
    assert!(!ok && err.contains("in time"), "{err}");
    // The listener lingers briefly; if it still answers, the answer is no.
    if let Some(r) = ph.try_call(&late) {
        assert_eq!(r["ok"], false);
    }
    assert!(e.audit().contains("nobody approved it in time"));
}

#[test]
fn confirm_items_need_a_new_approval_every_time() {
    let e = Env::new(&[("prod/db", "prod-value-1", &["--tag", "confirm"])]);
    let ph = e.enroll();
    for _ in 0..2 {
        let c = e.run("A=prod/db");
        let text = ph.wait();
        let r: Request = serde_json::from_str(&text).unwrap();
        assert!(r.items[0].confirm && r.items[0].once);
        assert_eq!(r.max_ttl, 0);
        // A window is refused, "once" is accepted.
        let no = ph.try_call(&ph.approval(&text, 600)).unwrap();
        assert_eq!(no["ok"], false, "{no}");
        let yes = ph.try_call(&ph.approval(&text, 0)).unwrap();
        assert_eq!(yes["ok"], true, "{yes}");
        assert!(finish(c).0);
    }
}

#[test]
fn forged_and_replayed_approvals_are_rejected() {
    let e = Env::new(&[("a/one", "value-0001", &[]), ("a/two", "value-0002", &[])]);
    let ph = e.enroll();

    // A legitimate approval, recorded by whoever controls the transport.
    let c = e.run("A=a/one");
    let old_text = ph.wait();
    let recorded = ph.approval(&old_text, 0);
    assert_eq!(ph.try_call(&recorded).unwrap()["ok"], true);
    assert!(finish(c).0);

    let c = e.run("A=a/one");
    let text = ph.wait();
    let r: Request = serde_json::from_str(&text).unwrap();
    let refused = |what: &str, m: Value| {
        let a = ph.try_call(&m).unwrap();
        assert_eq!(a["ok"], false, "{what} was accepted: {a}");
    };
    refused("replay", recorded.clone());
    let mut m = recorded.clone();
    m["id"] = json!(r.id);
    refused("replay under the new id", m);

    // Same-user attacker: knows the pairing key, not the phone's keys.
    let evil = Phone {
        sign: p256::ecdsa::SigningKey::random(&mut OsRng),
        ..Phone::new(&json!({"vault": ph.vault, "addr": ph.addr, "key": ph.pair_key}).to_string())
    };
    assert!(evil.open_wraps(&r).is_none(), "wraps need the phone's key");
    let junk = [vec![0u8; 16]];
    refused(
        "foreign signature",
        evil.approval_with(&text, &r, 600, &junk),
    );
    // Even with a valid signature, wrong file keys open nothing.
    refused("junk keys", ph.approval_with(&text, &r, 600, &junk));
    // The key of another item does not open this one.
    let wrong = ph.approval_with(&text, &r, 600, &[vec![7; 16], vec![7; 16]]);
    refused("wrong number of keys", wrong);
    refused("window above the maximum", ph.approval(&text, 8 * 3600 + 1));
    // An approval for a request with a different text (TTL limit, items, …).
    let altered = text.replace("\"max_ttl\":28800", "\"max_ttl\":99999");
    assert_ne!(altered, text);
    refused("altered request", ph.approval(&altered, 600));
    let mut m = ph.approval(&text, 600);
    let ct = m["ct"].as_str().unwrap().to_string();
    let flip = if ct.starts_with('0') { "1" } else { "0" };
    m["ct"] = json!(format!("{flip}{}", &ct[1..]));
    refused("modified ciphertext", m);
    // Without the pairing key there is no conversation at all.
    let stranger = Phone {
        pair_key: "11".repeat(32),
        ..Phone::new(&json!({"vault": ph.vault, "addr": ph.addr, "key": ph.pair_key}).to_string())
    };
    assert!(stranger.try_call(&json!({"op": "pending"})).is_none());

    // The honest answer still works.
    assert_eq!(ph.try_call(&ph.approval(&text, 0)).unwrap()["ok"], true);
    assert!(finish(c).0);
    assert!(e.audit().contains("phone approval rejected"));
}

#[test]
fn a_lying_mac_process_cannot_get_another_item() {
    let e = Env::new(&[
        ("a/one", "value-0001", &[]),
        ("prod/db", "prod-value-1", &["--tag", "confirm"]),
    ]);
    let ph = e.enroll();
    let c = e.run("A=prod/db");
    let text = ph.wait();
    let real: Request = serde_json::from_str(&text).unwrap();
    // The phone would show "a/one" but be handed prod/db's wrap.
    let mut lie = real.clone();
    lie.items[0].name = "a/one".into();
    assert!(ph.open_wraps(&lie).is_none());
    // Or show prod/db as an ordinary item.
    let mut lie = real.clone();
    lie.items[0].confirm = false;
    assert!(ph.open_wraps(&lie).is_none());
    assert!(ph.open_wraps(&real).is_some());
    ph.try_call(&json!({"op": "deny", "id": real.id}));
    assert!(!finish(c).0);
}

#[test]
fn new_or_changed_secrets_wait_for_the_mac() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    e.add("a/new", "value-0003", &[]);
    e.add("a/one", "value-0009", &["--force"]);
    for n in ["A=a/new", "A=a/one"] {
        let (ok, _, err) = finish(e.run(n));
        assert!(!ok && err.contains("phone sync"), "{err}");
    }
    let sync = e.cmd(true).args(["phone", "sync"]).status().unwrap();
    assert!(sync.success());
    let c = e.run("A=a/new");
    assert_eq!(ph.approve(0)["ok"], true);
    assert!(finish(c).0);
}

#[test]
fn pairing_needs_the_same_code_and_the_record_cannot_be_swapped() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let (_, ok) = e.try_enroll("no\n", |_| {});
    assert!(!ok);
    assert!(!e.root.join("v/phone").exists());

    let ph = e.enroll();
    let ignore = fs::read_to_string(e.root.join("v/.gitignore")).unwrap();
    assert!(ignore.lines().any(|l| l == "phone/"));
    // Another key pair in phone.json never receives wraps.
    let path = e.root.join("v/phone/phone.json");
    let mut rec: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let other =
        Phone::new(&json!({"vault": ph.vault, "addr": ph.addr, "key": ph.pair_key}).to_string());
    rec["seal_pk"] = json!(other.seal_pk);
    fs::write(&path, rec.to_string()).unwrap();
    let o = e.cmd(true).args(["phone", "sync"]).output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("tampered"));
    // Public addresses are refused.
    rec["addr"] = json!("0.0.0.0:47600");
    fs::write(&path, rec.to_string()).unwrap();
    let (ok, _, err) = finish(e.run("A=a/one"));
    assert!(!ok && err.contains("refusing to listen"), "{err}");
}

#[test]
fn one_answer_settles_identical_requests_and_a_gone_requester_is_dropped() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let mut dead = e.run("A=a/one");
    ph.wait();
    dead.kill().unwrap();
    dead.wait().unwrap();
    let t = Instant::now();
    loop {
        let r = ph.try_call(&json!({"op": "pending"}));
        if r.is_none_or(|r| r["requests"].as_array().unwrap().is_empty()) {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "ghost request");
        std::thread::sleep(Duration::from_millis(100));
    }
    let (a, b) = (e.run("A=a/one"), e.run("A=a/one"));
    let t = Instant::now();
    loop {
        let r = ph.try_call(&json!({"op": "pending"}));
        if r.is_some_and(|r| r["requests"].as_array().unwrap().len() == 2) {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(ph.approve(60)["ok"], true);
    assert!(finish(a).0 && finish(b).0);
}

#[test]
fn notification_command_runs_once_per_request() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let log = e.root.join("notified");
    let cmd = format!("echo ping >> '{}'", log.display());
    let set = e.cmd(false).args(["phone", "notify", &cmd]).status();
    assert!(set.unwrap().success());
    let c = e.run("A=a/one");
    let text = ph.wait();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(fs::read_to_string(&log).unwrap(), "ping\n");
    ph.try_call(&ph.approval(&text, 0));
    assert!(finish(c).0);
}
