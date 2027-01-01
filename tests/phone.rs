//! Phone approval, end to end against the real binary, with a software "phone"
//! that speaks the same protocol as the iOS app — and attackers that do not
//! have its keys. Everything runs on a temporary vault and loopback.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(target_os = "macos")]
use std::net::TcpListener;
use std::net::{SocketAddr, TcpStream};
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
        // macOS refuses this if the peer is already gone.
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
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
            // Not by binding: a child of another test could inherit that socket.
            .find(|p| TcpStream::connect(("127.0.0.1", *p)).is_err())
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
            let before = std::mem::take(&mut line);
            assert!(err.read_line(&mut line).unwrap() > 0, "{before}");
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
fn mcp_run_waits_for_the_phone() {
    let e = Env::new(&[("github/token", "ghp_phoneFAKE001", &[])]);
    let ph = e.enroll();
    let mut m = e
        .cmd(false)
        .arg("mcp")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let req = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{
        "command":["sh","-c","echo ${#GITHUB_TOKEN} $GITHUB_TOKEN"],"env":["GITHUB_TOKEN"],"cwd":e.root}}});
    let mut to = m.stdin.take().unwrap();
    writeln!(to, "{req}").unwrap();
    assert_eq!(ph.approve(600)["ok"], true);
    writeln!(to, "{req}").unwrap(); // now from the grant
    drop(to);
    let (ok, out, _) = finish(m);
    assert!(ok);
    assert_eq!(
        out.matches("16 [REDACTED:github/token]").count(),
        2,
        "{out}"
    );
    assert!(!out.contains("ghp_phoneFAKE001"));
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

/// Turn the vault into a Secure Enclave one whose `age-plugin-se` is a script:
/// it "shows Touch ID" by waiting for the file `touch`, then hands out the key.
#[cfg(target_os = "macos")]
fn fake_touch_id(e: &Env) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    struct Capture(age::x25519::Identity, std::cell::RefCell<Vec<u8>>);
    impl age::Identity for Capture {
        fn unwrap_stanza(
            &self,
            s: &age_core::format::Stanza,
        ) -> Option<Result<age_core::format::FileKey, age::DecryptError>> {
            use age::secrecy::ExposeSecret;
            let r = self.0.unwrap_stanza(s);
            if let Some(Ok(k)) = &r {
                *self.1.borrow_mut() = k.expose_secret().to_vec();
            }
            r
        }
    }
    let keys = e.root.join("v/keys");
    let pass = age::scrypt::Identity::new(PASS.to_string().into());
    let value = age::decrypt(&pass, &fs::read(keys.join("passphrase.age")).unwrap()).unwrap();
    let id = age::x25519::Identity::generate();
    let ct = age::encrypt(&id.to_public(), &value).unwrap();
    let cap = Capture(id, Default::default());
    age::decrypt(&cap, &ct).unwrap();
    fs::write(keys.join("se.age"), ct).unwrap();
    fs::write(keys.join("se.identity"), plugin_identity()).unwrap();
    let cfg = e.root.join("v/vault.json");
    let c = fs::read_to_string(&cfg).unwrap();
    fs::write(&cfg, c.replace("\"passphrase\"", "\"se\"")).unwrap();

    let bin = e.root.join("bin");
    fs::create_dir(&bin).unwrap();
    let key = openvault::util::base64(cap.1.borrow().as_slice(), false, false);
    let root = e.root.display();
    let script = format!(
        "#!/bin/sh\nwhile read -r l; do [ \"$l\" = '-> done' ] && break; done\nread -r l\n\
         echo $$ > '{root}/prompt'\nwhile [ ! -e '{root}/touch' ]; do sleep 0.05; done\n\
         printf -- '-> file-key 0\\n{key}\\n'\nread -r l; read -r l\nprintf -- '-> done\\n\\n'\n"
    );
    let plugin = bin.join("age-plugin-se");
    fs::write(&plugin, script).unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

/// What the Touch ID child of `openvault run` does, with [`fake_touch_id`]. Started by
/// the test, because `run` does not offer it while the screen of the testing Mac is locked.
#[cfg(target_os = "macos")]
fn touch_id(e: &Env, bin: &std::path::Path, id: &str, name: &str) {
    let mut c = e.cmd(false);
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    c.env("PATH", path).env_remove("OPENVAULT_NO_PROMPT");
    let mut c = c.arg("__approve").stdin(Stdio::piped()).spawn().unwrap();
    let input = format!("{id}\n{name}\n");
    c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let (ok, _, err) = finish(c);
    assert!(ok, "{err}");
}

/// Any syntactically valid identity will do: bech32, prefix `age-plugin-se-`.
#[cfg(target_os = "macos")]
fn plugin_identity() -> String {
    const CHARS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    fn polymod(v: &[u8]) -> u32 {
        v.iter().fold(1u32, |c, x| {
            let top = c >> 25;
            let c = ((c & 0x1ff_ffff) << 5) ^ u32::from(*x);
            [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
                .iter()
                .enumerate()
                .fold(c, |c, (i, g)| if top >> i & 1 == 1 { c ^ g } else { c })
        })
    }
    let hrp = b"age-plugin-se-";
    let data = [0u8; 16];
    let mut v: Vec<u8> = hrp.iter().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.iter().map(|c| c & 31));
    v.extend(data);
    v.extend([0; 6]);
    let sum = polymod(&v) ^ 1;
    let sum = (0..6).map(|i| (sum >> (5 * (5 - i)) & 31) as u8);
    let body = data.into_iter().chain(sum);
    let body: String = body.map(|d| CHARS[d as usize] as char).collect();
    format!("age-plugin-se-1{body}").to_uppercase()
}

#[cfg(target_os = "macos")]
#[test]
fn touch_id_and_phone_race_and_the_loser_is_withdrawn() {
    let e = Env::new(&[("a/one", "value-0001", &[]), ("a/two", "value-0002", &[])]);
    let ph = e.enroll();
    let bin = fake_touch_id(&e);
    let run = |name: &str| {
        let mut c = e.cmd(false);
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        c.env("PATH", path)
            .env_remove("OPENVAULT_NO_PROMPT")
            .args(["run", "--only", name, "--", "true"]);
        c.spawn().unwrap()
    };
    let prompt = e.root.join("prompt");
    let prompt_pid = || {
        let t = Instant::now();
        loop {
            if let Some(p) = fs::read_to_string(&prompt)
                .ok()
                .filter(|p| p.ends_with('\n'))
            {
                fs::remove_file(&prompt).unwrap();
                return p.trim().to_string();
            }
            if t.elapsed() > Duration::from_secs(5) {
                return String::new();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    // The phone answers first: the Touch ID prompt disappears.
    let c = run("a/one");
    let text = ph.wait();
    let pid = prompt_pid();
    if pid.is_empty() {
        ph.try_call(&ph.approval(&text, 0));
        let (_, _, err) = finish(c);
        assert!(!err.contains("Touch ID here"), "{err}");
        eprintln!("skipped: this Mac's screen is locked, so Touch ID is not offered");
        return;
    }
    assert_eq!(ph.try_call(&ph.approval(&text, 0)).unwrap()["ok"], true);
    let (ok, _, err) = finish(c);
    assert!(ok, "{err}");
    std::thread::sleep(Duration::from_millis(200));
    let alive = Command::new("kill").args(["-0", &pid]).output().unwrap();
    assert!(!alive.status.success(), "prompt still open");

    // Touch ID answers first: the phone's request is settled.
    let c = run("a/two");
    let text = ph.wait();
    prompt_pid();
    fs::write(e.root.join("touch"), "").unwrap();
    let (ok, _, err) = finish(c);
    assert!(ok, "{err}");
    if let Some(r) = ph.try_call(&ph.approval(&text, 600)) {
        assert_eq!(r["ok"], false);
    }
    assert!(e.audit().contains("at the Mac for 15m"));
}

/// The iOS app's own protocol code (compiled for the Mac, software keys)
/// against the real binary: pairing code, approval, denial, a lying request.
#[cfg(target_os = "macos")]
#[test]
fn the_ios_app_code_speaks_the_same_protocol() {
    let e = Env::new(&[("a/one", "value-0001", &[]), ("a/two", "value-0002", &[])]);
    let ios = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ios");
    let bin = e.root.join("harness");
    let st = Command::new("swiftc")
        .arg("-o")
        .arg(&bin)
        .arg(ios.join("OpenVault/Protocol.swift"))
        .arg(ios.join("OpenVault/Transport.swift"))
        .arg(ios.join("OpenVault/Shown.swift"))
        .arg(ios.join("OpenVault/History.swift"))
        .arg(ios.join("Shared/PushOutcome.swift"))
        .arg(ios.join("harness/main.swift"))
        .status()
        .expect("swiftc (Xcode command line tools)");
    assert!(st.success());

    let port = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = port.local_addr().unwrap().to_string();
    drop(port);
    let mut en = e
        .cmd(true)
        .args(["phone", "enroll", "--text", "--addr", &addr])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(en.stderr.take().unwrap());
    let mut link = String::new();
    while !link.starts_with('{') {
        link.clear();
        assert!(err.read_line(&mut link).unwrap() > 0);
    }
    let mut app = Command::new(&bin)
        .arg(link.trim())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut to = app.stdin.take().unwrap();
    let mut from = BufReader::new(app.stdout.take().unwrap());
    let mut say = |cmd: &str| {
        writeln!(to, "{cmd}").unwrap();
        let mut l = String::new();
        from.read_line(&mut l).unwrap();
        l.trim().to_string()
    };
    // The app and the Mac derive the same push tag, and the link names the Mac.
    let l: Value = serde_json::from_str(link.trim()).unwrap();
    let h = Sha256::digest(format!(
        "openvault-push-tag-v1\n{}",
        l["key"].as_str().unwrap()
    ));
    assert_eq!(say("tag"), hex(&h[..8]));
    assert_eq!(say("name"), l["name"].as_str().unwrap());
    let code = say("pair");
    en.stdin.take().unwrap().write_all(b"yes\n").unwrap();
    let mut rest = String::new();
    err.read_to_string(&mut rest).unwrap();
    assert_eq!(code.len(), 19, "{code}");
    assert!(rest.contains(&code), "app shows {code}, Mac: {rest}");
    assert!(en.wait().unwrap().success());

    assert_eq!(say("check"), "ok");

    // Several rounds: ECDSA signatures come in high-S and low-S form.
    for _ in 0..6 {
        let c = e.run("A=a/one,B=a/two");
        assert_eq!(say("approve 0"), "ok");
        assert!(finish(c).0);
    }
    let c = e.run("A=a/one");
    assert!(say("lie a/two").contains("does not match"));
    assert_eq!(say("approve 600"), "ok");
    assert!(finish(c).0);
    assert!(finish(e.run("A=a/one")).0);
    // An answer that comes too late tells how the request really ended, and the history
    // has it. (`openvault lock` ends the window of the approval before.)
    let bin = fake_touch_id(&e);
    fs::write(e.root.join("touch"), "").unwrap();
    for late in ["answer 900", "answer deny"] {
        assert!(e.cmd(false).arg("lock").status().unwrap().success());
        let c = e.run("A=a/one");
        let id = say("hold");
        touch_id(&e, &bin, &id, "a/one");
        assert!(finish(c).0, "the Mac had approved it");
        assert_eq!(say(late), "late: Already approved on the Mac");
    }
    // While it waits, a refused answer leaves it waiting.
    assert!(e.cmd(false).arg("lock").status().unwrap().success());
    let c = e.run("A=a/one");
    say("hold");
    assert!(say("answer 99999").contains("longer than allowed"));
    assert_eq!(say("answer deny"), "accepted");
    assert!(!finish(c).0);
    // The push address, with the environment read from the signing profile.
    let profile = e.root.join("embedded.mobileprovision");
    for env in ["development", "production"] {
        let plist = format!(
            "<key>aps-environment</key>\n\t<string>{env}</string><key>x</key><string>development</string>"
        );
        fs::write(&profile, [b"\x30\x82\xff", plist.as_bytes()].concat()).unwrap();
        let c = e.run("A=a/two");
        assert_eq!(say(&format!("push {}", profile.display())), "ok");
        let a = fs::read(e.root.join("v/phone/push.json")).unwrap();
        let a: Value = serde_json::from_slice(&a).unwrap();
        assert_eq!(
            (a["env"].as_str(), a["token"].as_str()),
            (Some(env), Some("ab01"))
        );
        assert_eq!(say("deny"), "ok");
        assert!(!finish(c).0);
    }
    // What the request says beyond the name, and what became of all of them.
    let mut c = e.cmd(false);
    let args = ["run", "--only", "a/two", "--reason", "Looks at it", "--"];
    let c = c.args(args).args(["sh", "-c", "exit 0"]).spawn().unwrap();
    assert_eq!(say("show"), "sh -c 'exit 0' | Looks at it |");
    assert_eq!(say("approve 0"), "ok");
    assert!(finish(c).0);
    let h = say("history");
    assert!(
        h.starts_with("approved:iphone denied:iphone denied:iphone denied:iphone approved:touch-id approved:touch-id approved:iphone"),
        "{h}"
    );
    let ended = openvault::history::Event {
        id: "r1".into(),
        result: "approved".into(),
        how: Some("touch-id".into()),
        ttl: Some(900),
        ..Default::default()
    };
    let key = l["key"].as_str().unwrap();
    let sealed = openvault::phone::seal_outcome(key, &ended).unwrap();
    assert_eq!(
        say(&format!("outcome r1 {sealed}")),
        "approved touch-id 900"
    );
    // For another request, or by somebody without the pairing key.
    assert_eq!(say(&format!("outcome r2 {sealed}")), "nothing");
    let other = openvault::phone::seal_outcome(&"00".repeat(32), &ended).unwrap();
    assert_eq!(say(&format!("outcome r1 {other}")), "nothing");
    let _ = app.kill();
    let _ = app.wait();
}

// -------------------------------------------- what was asked, how it ended

impl Phone {
    fn events(&self) -> Vec<Value> {
        let r = self.try_call(&json!({"op": "pending", "since": 0}));
        let r = r.expect("the Mac answers after a request too");
        r["events"].as_array().unwrap().clone()
    }

    /// The newest event, once there are `n`.
    fn event(&self, n: usize) -> Value {
        let t = Instant::now();
        loop {
            let e = self.events();
            if e.len() >= n {
                assert_eq!(e.len(), n, "{e:?}");
                return e[n - 1].clone();
            }
            assert!(t.elapsed() < Duration::from_secs(5), "{e:?}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[test]
fn a_request_says_who_wants_what_and_marks_what_is_missing() {
    let e = Env::new(&[("a/one", "value-0001", &["--desc", "Publishes the site"])]);
    let ph = e.enroll();
    let long = "x".repeat(20_000);
    let mut c = e.cmd(false);
    c.args([
        "run",
        "--only",
        "a/one",
        "--reason",
        "Only\u{1b} a test",
        "--",
    ])
    .args(["sh", "-c", "exit 0", &long]);
    let c = c.spawn().unwrap();
    let text = ph.wait();
    let r: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(r["items"][0]["note"], "Publishes the site");
    assert_eq!(r["reason"], "Only⟨U+001B⟩ a test");
    let argv = r["command"]["argv"].as_array().unwrap();
    assert_eq!(argv[..3], [json!("sh"), json!("-c"), json!("exit 0")]);
    let sent = argv[3].as_str().unwrap().len() as u64;
    assert_eq!(sent + r["command"]["cut"].as_u64().unwrap(), 20_000);
    assert_eq!(r["command"]["dir"], e.root.display().to_string());

    // Version 1.0 of the app: these fields, the others ignored, and the same answer.
    assert_eq!(r["v"], 1);
    for k in [
        "id",
        "vault",
        "eph",
        "process",
        "default_ttl",
        "max_ttl",
        "expires",
    ] {
        assert!(!r[k].is_null(), "{k}");
    }
    let old = ph.try_call(&json!({"op": "pending"})).unwrap();
    assert!(old["events"].is_null(), "only on request");
    // The new fields are covered by the signature like the old ones.
    let forged = text.replace(" a test", " a text");
    let no = ph.try_call(&ph.approval(&forged, 0)).unwrap();
    assert_eq!(no["ok"], false);
    assert_eq!(ph.try_call(&ph.approval(&text, 0)).unwrap()["ok"], true);
    assert!(finish(c).0);
}

/// Two projects must not look the same on the phone, and nothing may be missing unseen.
#[test]
fn paths_are_whole_and_shortened_words_say_so() {
    let desc = "d".repeat(90);
    let e = Env::new(&[("a/one", "value-0001", &["--desc", &desc])]);
    let ph = e.enroll();
    let ask = |dir: &PathBuf, reason: &str| {
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join(".openvault.toml"),
            "[env]\nA = \"secret://a/one\"\n",
        )
        .unwrap();
        let mut c = e.cmd(false);
        c.current_dir(dir)
            .args(["run", "--only", "a/one", "--reason", reason]);
        c.args(["--", "true"]).spawn().unwrap()
    };
    // The old limit of 200 characters ended right after `website`.
    let base = e
        .root
        .join("x".repeat(200 - e.root.display().to_string().len() - 9));
    for name in ["website-evil", "web\nsite"] {
        let dir = base.join(name);
        let c = ask(&dir, &"r".repeat(203));
        let text = ph.wait();
        let r: Value = serde_json::from_str(&text).unwrap();
        let shown = dir.display().to_string().replace('\n', "⟨⏎⟩");
        assert_eq!(r["project"], shown);
        assert_eq!(r["reason"], "r".repeat(200) + "⟨+3⟩");
        assert_eq!(r["items"][0]["note"], "d".repeat(80) + "⟨+10⟩");
        let deny = json!({"op": "deny", "id": r["id"]});
        assert_eq!(ph.try_call(&deny).unwrap()["ok"], true);
        assert!(!finish(c).0);
    }
}

/// Version 1.0 of the app reads 1 MiB. As many requests as can wait, each as large as it
/// gets, must fit, or they would hide the one that the owner is looking for.
#[test]
fn large_requests_do_not_hide_others() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let big = "\u{1}".repeat(20_000);
    let run = |arg: &str| {
        let mut c = e.cmd(false);
        c.args(["run", "--only", "a/one", "--", "true", arg]);
        c.spawn().unwrap()
    };
    let mut all: Vec<Child> = (0..15).map(|_| run(&big)).collect();
    all.push(run("small"));
    let t = Instant::now();
    let (size, requests) = loop {
        let mut s = TcpStream::connect(ph.addr).ok();
        let mut line = String::new();
        if let Some(s) = &mut s {
            let ask = json!({"op": "pending"});
            let ask = chan_seal(&ph.pair_key, &ph.vault, Dir::ToMac, &ask).unwrap();
            s.write_all(format!("{ask}\n").as_bytes()).unwrap();
            BufReader::new(s).read_line(&mut line).unwrap();
            let r = chan_open(&ph.pair_key, &ph.vault, Dir::ToPhone, &line).unwrap();
            let r = r["requests"].as_array().unwrap().clone();
            if r.len() == 16 {
                break (line.len(), r);
            }
        }
        assert!(t.elapsed() < Duration::from_secs(15), "{}", line.len());
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(size < 1 << 20, "{size}");
    let parsed = requests.iter().map(|r| {
        let r: Value = serde_json::from_str(r.as_str().unwrap()).unwrap();
        let arg = r["command"]["argv"][1].as_str().unwrap();
        (
            arg.chars().count() as u64,
            r["command"]["cut"].as_u64().unwrap(),
        )
    });
    let (small, large): (Vec<_>, Vec<_>) = parsed.partition(|(_, cut)| *cut == 0);
    assert_eq!(small, [(5, 0)]);
    assert!(large
        .iter()
        .all(|(sent, cut)| sent + cut == 20_000 && *sent > 1000));
    for mut c in all {
        c.kill().unwrap();
        c.wait().unwrap();
    }
}

#[test]
fn the_history_tells_how_every_request_ended_but_not_the_arguments() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let run = |wait: &str| {
        let mut c = e.cmd(false);
        c.env("OPENVAULT_PHONE_TIMEOUT", wait)
            .args(["run", "--only", "a/one", "--", "/bin/sh", "-c"])
            .arg("exit 0 # hunter2");
        c.spawn().unwrap()
    };
    let c = run("20s");
    let id = |t: String| serde_json::from_str::<Value>(&t).unwrap()["id"].clone();
    let first = id(ph.wait());
    let deny = json!({"op": "deny", "id": first});
    assert_eq!(ph.try_call(&deny).unwrap()["ok"], true);
    assert!(!finish(c).0);
    let ev = ph.event(1);
    assert_eq!(
        (&ev["id"], &ev["result"], &ev["how"], &ev["device"]),
        (
            &first,
            &json!("denied"),
            &json!("iphone"),
            &json!("Test iPhone")
        )
    );
    assert_eq!(ev["program"], "sh");
    assert_eq!(ev["dir"], e.root.display().to_string());

    assert!(!finish(run("1s")).0);
    assert_eq!(ph.event(2)["result"], "expired");

    let mut gone = run("20s");
    ph.wait();
    gone.kill().unwrap();
    gone.wait().unwrap();
    assert_eq!(ph.event(3)["result"], "cancelled");

    // One answer for two: the second says that it was covered.
    let (a, b) = (run("20s"), run("20s"));
    let t = Instant::now();
    while ph
        .try_call(&json!({"op": "pending"}))
        .map_or(0, |r| r["requests"].as_array().unwrap().len())
        < 2
    {
        assert!(t.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(ph.approve(60)["ok"], true);
    assert!(finish(a).0 && finish(b).0);
    ph.event(5);
    let mut how: Vec<_> = ph.events()[3..].iter().map(|e| e["how"].clone()).collect();
    how.sort_by_key(Value::to_string);
    assert_eq!(how, ["earlier", "iphone"]);

    // Neither a value nor an argument, on the Mac or on the way.
    let all = e.audit() + &format!("{:?}", ph.events());
    assert!(!all.contains("hunter2") && !all.contains("value-0001"));
    // The port is free again when openvault itself needs it.
    let mut c = e.cmd(false);
    let out = c.args(["phone", "push"]).output().unwrap();
    assert!(!String::from_utf8_lossy(&out.stderr).contains("cannot listen"));
}

/// The owner's complaint: Touch ID on the Mac, then a push, and nothing that says it
/// was approved already.
#[cfg(target_os = "macos")]
#[test]
fn approved_on_the_mac_first_then_the_push_is_opened() {
    let e = Env::new(&[("a/one", "value-0001", &[]), ("a/two", "value-0002", &[])]);
    let ph = e.enroll();
    let s = apns::server();
    apns::set_up(&e, &ph, &s);
    let bin = fake_touch_id(&e);
    fs::write(e.root.join("touch"), "").unwrap();
    let touch = |r: &Request| touch_id(&e, &bin, &r.id, &r.items[0].name);

    let c = apns::run(&e, &s);
    let r: Request = serde_json::from_str(&ph.wait()).unwrap();
    let ring = s.next();
    assert_eq!(ring.body["id"], r.id);
    touch(&r);
    assert!(finish(c).0);

    // The notification is replaced, without a sound, and Apple learns no more than that.
    let over = s.next();
    assert_eq!(over.headers["apns-collapse-id"], r.id);
    assert_eq!(ring.headers["apns-collapse-id"], r.id);
    let sealed = over.body["outcome"].as_str().unwrap();
    assert_eq!(
        over.body,
        json!({"aps": {"alert": {"title": "OpenVault",
            "body": "Nothing to do: this request is no longer waiting."},
            "interruption-level": "passive", "mutable-content": 1},
            "id": r.id, "mac": tag(&ph), "outcome": sealed})
    );
    assert_eq!(sealed.len(), 252, "always the same length");

    // The app is opened later than the two seconds that the Mac used to listen.
    std::thread::sleep(Duration::from_secs(3));
    let ev = ph.event(1);
    assert_eq!(ev["id"], r.id);
    assert_eq!(
        (&ev["result"], &ev["how"], &ev["ttl"]),
        (&json!("approved"), &json!("touch-id"), &json!(900))
    );

    // With somebody at the Mac the phone rings only after a while, so Touch ID at once
    // leaves no notification at all.
    let ask = || {
        let dir = fs::read_dir(e.root.join("r")).unwrap().flatten();
        let sock = dir
            .map(|f| f.path())
            .find(|p| p.extension().is_some_and(|x| x == "sock"));
        let mut c = std::os::unix::net::UnixStream::connect(sock.unwrap()).unwrap();
        let m = json!({"op": "request", "names": ["a/two"], "cwd": e.root, "phone": true,
            "at_mac": true, "wait": 20});
        writeln!(c, "{m}").unwrap();
        c
    };
    let t = Instant::now();
    let asked = ask();
    let r: Request = serde_json::from_str(&ph.wait()).unwrap();
    assert_eq!(s.next().body["id"], r.id);
    assert!(t.elapsed() > Duration::from_secs(7), "{:?}", t.elapsed());
    drop(asked);
    assert_eq!(s.next().body["id"], r.id, "cancelled");
    let asked = ask();
    let r: Request = serde_json::from_str(&ph.wait()).unwrap();
    touch(&r);
    assert_eq!(ph.event(3)["how"], "touch-id");
    std::thread::sleep(Duration::from_millis(500));
    assert!(s.got.try_recv().is_err());
    drop(asked);
}

#[cfg(target_os = "macos")]
#[test]
fn the_push_of_an_expired_request_is_replaced_too() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let s = apns::server();
    apns::set_up(&e, &ph, &s);
    let mut c = e.cmd(false);
    c.env("OPENVAULT_TEST_APNS", &s.url)
        .env("OPENVAULT_PHONE_TIMEOUT", "1s")
        .args(["run", "--only", "a/one", "--", "true"]);
    assert!(!finish(c.spawn().unwrap()).0);
    let (ring, over) = (s.next(), s.next());
    assert_eq!(ring.body["id"], over.body["id"]);
    assert_eq!(
        over.headers["apns-collapse-id"],
        over.body["id"].as_str().unwrap()
    );
    assert!(over.body["outcome"].is_string());
}

// ------------------------------------------------------ push notifications

/// APNs as far as this Mac can tell: HTTP/2 on loopback, with prior knowledge.
#[cfg(target_os = "macos")]
mod apns {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::mpsc::{channel, Receiver};
    use std::sync::{Arc, Mutex};

    pub struct Push {
        pub path: String,
        pub headers: BTreeMap<String, String>,
        pub body: Value,
    }

    pub struct Server {
        pub url: String,
        pub got: Receiver<Push>,
        /// Status and reason of the next answers; status 0: never answer.
        pub answer: Arc<Mutex<(u16, &'static str)>>,
    }

    impl Server {
        pub fn next(&self) -> Push {
            self.got.recv_timeout(Duration::from_secs(10)).unwrap()
        }
    }

    pub fn server() -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (tx, got) = channel();
        let answer = Arc::new(Mutex::new((200, "")));
        let ans = Arc::clone(&answer);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .unwrap();
            rt.block_on(async move {
                let l = tokio::net::TcpListener::from_std(l).unwrap();
                loop {
                    let (s, _) = l.accept().await.unwrap();
                    let (tx, ans) = (tx.clone(), Arc::clone(&ans));
                    tokio::spawn(async move {
                        let mut c = h2::server::handshake(s).await.unwrap();
                        let mut open = vec![];
                        while let Some(Ok((req, mut reply))) = c.accept().await {
                            let (tx, ans) = (tx.clone(), Arc::clone(&ans));
                            open.push(tokio::spawn(async move {
                                let (head, mut b) = req.into_parts();
                                let mut body = vec![];
                                while let Some(Ok(d)) = b.data().await {
                                    let _ = b.flow_control().release_capacity(d.len());
                                    body.extend_from_slice(&d);
                                }
                                assert_eq!(head.method, "POST");
                                let h = head.headers.iter();
                                let _ = tx.send(Push {
                                    path: head.uri.path().into(),
                                    headers: h
                                        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().into()))
                                        .collect(),
                                    body: serde_json::from_slice(&body).unwrap(),
                                });
                                let (status, reason) = *ans.lock().unwrap();
                                if status == 0 {
                                    std::future::pending::<()>().await;
                                }
                                let r = http::Response::builder().status(status).body(()).unwrap();
                                let mut out = reply.send_response(r, status == 200).unwrap();
                                if status != 200 {
                                    let b = json!({"reason": reason}).to_string();
                                    out.send_data(b.into(), true).unwrap();
                                }
                            }));
                        }
                    });
                }
            });
        });
        Server { url, got, answer }
    }

    pub fn address(token: &str) -> Value {
        json!({"token": token, "topic": "io.example.app", "env": "development"})
    }

    /// `phone push KEY.p8 …` with a phone that answers. Returns the public key.
    pub fn set_up(e: &Env, ph: &Phone, s: &Server) -> p256::ecdsa::VerifyingKey {
        use p256::pkcs8::EncodePrivateKey;
        let key = p256::SecretKey::random(&mut OsRng);
        let pem = key.to_pkcs8_pem(Default::default()).unwrap();
        let file = e.root.join("AuthKey.p8");
        fs::write(&file, pem.as_bytes()).unwrap();
        let mut c = e.cmd(false);
        c.env("OPENVAULT_TEST_APNS", &s.url)
            .args(["phone", "push"])
            .arg(&file)
            .args(["--key-id", "ABC123DEFG", "--team-id", "DEF123GHIJ"]);
        let mut c = c.spawn().unwrap();
        // First contact: only now is the app told to ask for permission.
        let t = Instant::now();
        let r = loop {
            if let Some(r) = ph.try_call(&json!({"op": "pending"})) {
                break r;
            }
            if c.try_wait().unwrap().is_some() || t.elapsed() > Duration::from_secs(10) {
                let _ = c.kill();
                panic!("no contact: {}", finish(c).2);
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(r["push"], true);
        ph.try_call(&json!({"op": "pending", "push": address(&"aa01".repeat(16))}));
        let (ok, out, err) = finish(c);
        assert!(ok, "{err}");
        // The import never shows the key, in any form.
        let raw = hex(key.to_bytes().as_slice());
        let line = pem.lines().nth(1).unwrap();
        assert!(!(out + &err).contains(&raw) && !err.contains(line));
        fs::remove_file(&file).unwrap();
        let test = s.next();
        assert_eq!(test.path, format!("/3/device/{}", "aa01".repeat(16)));
        assert!(test.body.get("id").is_none());
        p256::ecdsa::VerifyingKey::from(key.public_key())
    }

    pub fn run(e: &Env, s: &Server) -> Child {
        let mut c = e.cmd(false);
        c.env("OPENVAULT_TEST_APNS", &s.url)
            .args(["run", "--only", "a/one", "--", "true"]);
        c.spawn().unwrap()
    }
}

/// What the app derives from its pairing key, to know which Mac rang.
#[cfg(target_os = "macos")]
fn tag(ph: &Phone) -> String {
    let h = Sha256::digest(format!("openvault-push-tag-v1\n{}", ph.pair_key));
    hex(&h[..8])
}

#[cfg(target_os = "macos")]
fn unb64(s: &str) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut out, mut acc, mut bits) = (vec![], 0u32, 0);
    for c in s.bytes() {
        acc = acc << 6 | A.iter().position(|a| *a == c).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

#[cfg(target_os = "macos")]
#[test]
fn a_push_carries_only_the_request_id_and_a_valid_token() {
    use p256::ecdsa::signature::Verifier;
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let s = apns::server();
    let public = apns::set_up(&e, &ph, &s);

    let c = apns::run(&e, &s);
    let r: Request = serde_json::from_str(&ph.wait()).unwrap();
    let p = s.next();
    // Exactly this and nothing else: no names, project, process or requester.
    assert_eq!(
        p.body,
        json!({"aps": {"alert": {"title": "OpenVault", "body": "Your Mac is waiting for your approval."},
            "sound": "default", "mutable-content": 1}, "id": r.id, "mac": tag(&ph)})
    );
    assert_eq!(p.path, format!("/3/device/{}", "aa01".repeat(16)));
    let h = |k: &str| p.headers[k].as_str();
    assert_eq!(h("apns-topic"), "io.example.app");
    assert_eq!(h("apns-push-type"), "alert");
    assert_eq!(h("apns-priority"), "10");
    let left = h("apns-expiration").parse::<u64>().unwrap();
    assert!(left.abs_diff(r.expires) <= 2, "{left} {}", r.expires);
    // Nothing of the request hides in the headers either.
    assert!(!format!("{:?}", p.headers).contains("a/one"));

    let token = h("authorization").strip_prefix("bearer ").unwrap();
    let (signed, sig) = token.rsplit_once('.').unwrap();
    let sig = p256::ecdsa::Signature::from_slice(&unb64(sig)).unwrap();
    public.verify(signed.as_bytes(), &sig).unwrap();
    let (head, claims) = signed.split_once('.').unwrap();
    let json = |s: &str| serde_json::from_slice::<Value>(&unb64(s)).unwrap();
    assert_eq!(json(head), json!({"alg": "ES256", "kid": "ABC123DEFG"}));
    assert_eq!(json(claims)["iss"], "DEF123GHIJ");
    assert!(json(claims)["iat"].as_u64().unwrap().abs_diff(r.created) < 60);

    assert_eq!(ph.approve(0)["ok"], true);
    assert!(finish(c).0);
    // One push per request, and the token is reused by the next agent process.
    assert!(s.got.try_recv().is_err());
    assert!(e.cmd(false).arg("lock").status().unwrap().success());
    let c = apns::run(&e, &s);
    ph.wait();
    assert_eq!(s.next().headers["authorization"], h("authorization"));
    assert_eq!(ph.approve(0)["ok"], true);
    assert!(finish(c).0);
    assert!(!e.audit().contains(&"aa01".repeat(16)));
}

#[cfg(target_os = "macos")]
#[test]
fn repeating_the_test_push_reuses_the_token_until_it_is_old() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let s = apns::server();
    apns::set_up(&e, &ph, &s);
    let again = || {
        let mut c = e.cmd(false);
        c.env("OPENVAULT_TEST_APNS", &s.url).args(["phone", "push"]);
        let mut c = c.spawn().unwrap();
        while c.try_wait().unwrap().is_none() {
            ph.try_call(&json!({"op": "pending", "push": apns::address("cc03")}));
            std::thread::sleep(Duration::from_millis(50));
        }
        let (ok, _, err) = finish(c);
        assert!(ok, "{err}");
        s.next().headers["authorization"].clone()
    };
    let first = again();
    assert_eq!(again(), first);
    // 51 minutes later, and with a cached token that makes no sense.
    let file = e.root.join(format!("v/test-apns-{}.token", ph.vault));
    let cached = fs::read_to_string(&file).unwrap();
    let (iat, token) = cached.split_once('\n').unwrap();
    let old = iat.parse::<u64>().unwrap() - 51 * 60;
    fs::write(&file, format!("{old}\n{token}")).unwrap();
    let second = again();
    assert_ne!(second, first);
    fs::write(&file, "junk").unwrap();
    assert_ne!(again(), second);

    // `ov` would store the key where only `ov` can read it.
    let mut ov = Command::new(env!("CARGO_BIN_EXE_ov"));
    ov.env_clear().env("OPENVAULT_HOME", e.root.join("v"));
    ov.env("OPENVAULT_TEST_APNS", &s.url)
        .args(["phone", "push"]);
    let o = ov.output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("run `openvault phone push`"));
}

#[cfg(target_os = "macos")]
#[test]
fn a_slow_or_refused_push_does_not_affect_the_approval() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let s = apns::server();
    apns::set_up(&e, &ph, &s);

    *s.answer.lock().unwrap() = (0, "");
    let t = Instant::now();
    let c = apns::run(&e, &s);
    s.next(); // Apple has it and never answers.
    assert_eq!(ph.approve(0)["ok"], true);
    assert!(finish(c).0);
    assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());

    // The app is gone from the phone: approval still works, the address is dropped.
    *s.answer.lock().unwrap() = (410, "Unregistered");
    let c = apns::run(&e, &s);
    s.next();
    let file = e.root.join("v/phone/push.json");
    let t = Instant::now();
    while file.exists() {
        assert!(t.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(ph.approve(0)["ok"], true);
    assert!(finish(c).0);
    assert!(e.audit().contains("410 Unregistered"));
    let c = apns::run(&e, &s);
    assert_eq!(ph.approve(0)["ok"], true);
    assert!(finish(c).0);
    assert!(s.got.try_recv().is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn the_push_address_follows_the_pairing() {
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let s = apns::server();
    apns::set_up(&e, &ph, &s);

    // A new token arrives with the app's next poll and is used from then on.
    let c = apns::run(&e, &s);
    assert_eq!(s.next().path, format!("/3/device/{}", "aa01".repeat(16)));
    ph.wait();
    for bad in ["", "../aa", "zz"] {
        ph.try_call(&json!({"op": "pending", "push": apns::address(bad)}));
    }
    ph.try_call(&json!({"op": "pending", "push": apns::address(&"bb02".repeat(16))}));
    assert_eq!(ph.approve(0)["ok"], true);
    assert!(finish(c).0);
    let c = apns::run(&e, &s);
    assert_eq!(s.next().path, format!("/3/device/{}", "bb02".repeat(16)));
    assert_eq!(ph.approve(0)["ok"], true);
    assert!(finish(c).0);

    // An address that belongs to another phone is not used.
    let file = e.root.join("v/phone/push.json");
    let good = fs::read_to_string(&file).unwrap();
    let mut a: Value = serde_json::from_str(&good).unwrap();
    a["phone"] = json!("04ff");
    fs::write(&file, a.to_string()).unwrap();
    let c = apns::run(&e, &s);
    assert_eq!(ph.approve(0)["ok"], true);
    assert!(finish(c).0);
    assert!(s.got.try_recv().is_err());
    fs::write(&file, good).unwrap();

    // Without the key nothing is sent; unpairing deletes the address.
    let mut off = e.cmd(false);
    off.env("OPENVAULT_TEST_APNS", &s.url);
    let off = off.args(["phone", "push", "--off"]).status().unwrap();
    assert!(off.success());
    let c = apns::run(&e, &s);
    assert_eq!(ph.approve(0)["ok"], true);
    assert!(finish(c).0);
    assert!(s.got.try_recv().is_err());
    let rm = e.cmd(false).args(["phone", "remove"]).status().unwrap();
    assert!(rm.success() && !file.exists());
}

/// Builds from the store are on Apple's production service, which gets its own key.
#[cfg(target_os = "macos")]
#[test]
fn a_production_key_serves_the_production_app_and_leaves_the_other_one() {
    use p256::pkcs8::EncodePrivateKey;
    let e = Env::new(&[("a/one", "value-0001", &[])]);
    let ph = e.enroll();
    let s = apns::server();
    apns::set_up(&e, &ph, &s);

    let pem = p256::SecretKey::random(&mut OsRng)
        .to_pkcs8_pem(Default::default())
        .unwrap();
    let file = e.root.join("Production.p8");
    fs::write(&file, pem.as_bytes()).unwrap();
    let key_id = |p: &apns::Push| {
        let token = p.headers["authorization"].strip_prefix("bearer ").unwrap();
        let head = unb64(token.split_once('.').unwrap().0);
        serde_json::from_slice::<Value>(&head).unwrap()["kid"].clone()
    };
    let push_to = |env: &str, import: bool| {
        let mut c = e.cmd(false);
        c.env("OPENVAULT_TEST_APNS", &s.url).args(["phone", "push"]);
        if import {
            c.arg(&file)
                .args(["--key-id", "PRD123DEFG", "--team-id", "DEF123GHIJ"])
                .arg("--production");
        }
        let c = c.spawn().unwrap();
        let mut address = apns::address(&"aa01".repeat(16));
        address["env"] = env.into();
        let message = json!({"op": "pending", "push": address});
        let t = Instant::now();
        while ph.try_call(&message).is_none() {
            assert!(t.elapsed() < Duration::from_secs(10), "no contact");
            std::thread::sleep(Duration::from_millis(50));
        }
        let (ok, _, err) = finish(c);
        assert!(ok, "{err}");
        key_id(&s.next())
    };
    assert_eq!(push_to("production", true), "PRD123DEFG");
    assert_eq!(push_to("development", false), "ABC123DEFG");
    assert_eq!(push_to("production", false), "PRD123DEFG");

    let mut off = e.cmd(false);
    off.env("OPENVAULT_TEST_APNS", &s.url);
    assert!(off
        .args(["phone", "push", "--off"])
        .status()
        .unwrap()
        .success());
    assert!(!e.root.join(format!("v/test-apns-{}", ph.vault)).exists());
    let production = format!("v/test-apns-{}.production", ph.vault);
    assert!(!e.root.join(production).exists());
}
