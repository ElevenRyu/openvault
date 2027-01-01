//! Approval from an iPhone with Face ID.
//!
//! The phone holds two Secure Enclave P-256 keys that only work after Face ID:
//! one opens **wraps**, the other signs approvals. A wrap is the age *file key*
//! of one secret, HPKE-sealed to the phone with the secret's name (and whether
//! it is tagged `confirm`) as authenticated data. Wraps are only ever created
//! right after the Mac's value key was unlocked by a human.
//!
//! To approve a request the phone opens the wraps of exactly the listed items and
//! returns their file keys, HPKE-sealed to a key pair the session agent made for
//! that one request, and signed together with the hash of the request. Hence:
//!
//! * a process that lies about names gets nothing: the wrap of `aws/prod` does
//!   not open under the name `github/token`;
//! * a forged approval is useless: the forger does not know the file keys;
//! * a replayed approval is useless: the request's private key is gone;
//! * neither values nor the value key ever leave the Mac.
//!
//! The transport (plain TCP on the tailnet address) is not trusted. Messages are
//! additionally sealed with a pairing key, which hides item names and
//! authenticates denials; approvals do not depend on it.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use age::secrecy::ExposeSecret;
use age::x25519;
use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use p256::ecdsa::signature::Verifier;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::platform::{self, SecretBuf};
use crate::util;
use crate::vault::{decode_hex_pub as unhex, Meta, MetaKeys, Vault, FILE_KEY_LEN};

pub const DEFAULT_PORT: u16 = 47600;
/// The longest window that can be granted from the phone.
pub const MAX_TTL: Duration = Duration::from_secs(8 * 3600);
/// Most items one phone request may list, so the owner can actually read them.
pub const MAX_ITEMS: usize = 32;

/// Bytes of a command that go to the phone.
pub const MAX_COMMAND: usize = 8 * 1024;

const MAX_LINE: u64 = 256 * 1024;
/// Most bytes of one request, as it is quoted inside an answer. Sixteen of them
/// (`MAX_PENDING`), twice as long in hex, fit into the 1 MiB that version 1.0 of the
/// app reads. Otherwise a few large requests would hide all the others.
pub const MAX_REQUEST: usize = 32_000;
/// Longest path in a request. A longer one is refused, never cut: its end tells
/// which folder it is.
pub const MAX_PATH: usize = 4096;
const MAX_CONNECTIONS: usize = 8;
const WRAP_INFO: &str = "openvault-wrap-v1:";
const APPROVE_INFO: &[u8] = b"openvault-approve-v1";
const SIGN_PREFIX: &[u8] = b"openvault-approval-sig-v1\0";

type HAead = hpke::aead::ChaCha20Poly1305;
type HKdf = hpke::kdf::HkdfSha256;
type WrapKem = hpke::kem::DhP256HkdfSha256;
type ReplyKem = hpke::kem::X25519HkdfSha256;
type ReplySecret = <ReplyKem as hpke::Kem>::PrivateKey;

// ------------------------------------------------------------ paired phone

/// `phone/phone.json`: local to this Mac (git-ignored), mode 0600.
#[derive(Serialize, Deserialize, Clone)]
pub struct Record {
    pub version: u32,
    pub device: String,
    /// Uncompressed SEC1 points, hex.
    pub sign_pk: String,
    pub seal_pk: String,
    /// Channel key shared through the pairing QR code, hex.
    pub pair_key: String,
    pub addr: SocketAddr,
    pub enrolled: String,
    /// Shell command run (without any details) when an approval is waiting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<String>,
    /// HMAC over the phone's keys under a key derived from the value key, so
    /// nobody can swap in another phone without the value key.
    pub mac: String,
}

fn dir(v: &Vault) -> PathBuf {
    v.home.join("phone")
}

fn record_path(v: &Vault) -> PathBuf {
    dir(v).join("phone.json")
}

/// The paired phone, if there is one.
pub fn load(v: &Vault) -> Result<Option<Record>> {
    let p = record_path(v);
    if !p.exists() {
        return Ok(None);
    }
    platform::check_private(&dir(v), "phone directory")?;
    platform::check_private(&p, "phone record")?;
    let r: Record = serde_json::from_slice(&fs::read(&p)?)
        .context("corrupt phone/phone.json; pair the phone again")?;
    if r.version != 1 {
        bail!("unsupported phone record version {}", r.version);
    }
    check_addr(&r.addr)?;
    Ok(Some(r))
}

pub fn save(v: &Vault, r: &Record) -> Result<()> {
    util::create_private_dir(&dir(v))?;
    util::write_atomic(&record_path(v), &serde_json::to_vec_pretty(r)?)?;
    Ok(())
}

/// Forget the phone and delete every wrap made for it.
pub fn remove(v: &Vault) -> Result<bool> {
    match fs::remove_dir_all(dir(v)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Only loopback and Tailscale addresses: never a LAN or public interface.
pub fn check_addr(a: &SocketAddr) -> Result<()> {
    let ok = match a.ip() {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            ip.is_loopback() || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(ip) => ip.is_loopback() || ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    };
    if !ok {
        bail!("refusing to listen on {a}: only Tailscale (100.64.0.0/10) and loopback addresses are allowed");
    }
    Ok(())
}

fn record_mac(v: &Vault, vk: &x25519::Identity, sign_pk: &str, seal_pk: &str) -> Hmac<Sha256> {
    let mut kdf = <Hmac<Sha256> as Mac>::new_from_slice(vk.to_string().expose_secret().as_bytes())
        .expect("hmac key");
    kdf.update(b"openvault-phone-record-v1");
    let k = Zeroizing::new(kdf.finalize().into_bytes().to_vec());
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&k).expect("hmac key");
    mac.update(format!("{}\n{sign_pk}\n{seal_pk}", v.cfg.id).as_bytes());
    mac
}

/// Build the record for a phone whose pairing code the owner has confirmed.
pub fn new_record(
    v: &Vault,
    vk: &x25519::Identity,
    p: &Paired,
    pair_key: &str,
    addr: SocketAddr,
    notify: Option<String>,
) -> Record {
    let mac = record_mac(v, vk, &p.sign_pk, &p.seal_pk);
    Record {
        version: 1,
        device: p.device.clone(),
        sign_pk: p.sign_pk.clone(),
        seal_pk: p.seal_pk.clone(),
        pair_key: pair_key.to_string(),
        addr,
        enrolled: util::now_utc(),
        notify,
        mac: util::hex(&mac.finalize().into_bytes()),
    }
}

/// The vault got new keys: keep the pairing, if it was made with the old ones.
pub fn rekey(v: &Vault, old: &x25519::Identity, new: &x25519::Identity) -> Result<()> {
    let Some(mut r) = load(v)? else { return Ok(()) };
    let want = unhex(&r.mac).unwrap_or_default();
    if record_mac(v, old, &r.sign_pk, &r.seal_pk)
        .verify_slice(&want)
        .is_err()
    {
        bail!("the phone record was not made with this vault's key (tampered?); run `openvault phone remove` first");
    }
    let mac = record_mac(v, new, &r.sign_pk, &r.seal_pk);
    r.mac = util::hex(&mac.finalize().into_bytes());
    save(v, &r)
}

// ------------------------------------------------------------------- wraps

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Wrap {
    pub confirm: bool,
    /// Hash of the value ciphertext this wrap belongs to.
    pub value_hash: String,
    pub enc: String,
    pub ct: String,
}

fn wrap_info(vault_id: &str) -> String {
    format!("{WRAP_INFO}{vault_id}")
}

fn wrap_aad(name: &str, confirm: bool) -> String {
    format!("{}:{name}", u8::from(confirm))
}

fn seal_wrap(
    vault_id: &str,
    seal_pk: &str,
    name: &str,
    confirm: bool,
    file_key: &[u8],
) -> Result<(String, String)> {
    let pk = unhex(seal_pk)
        .and_then(|b| <WrapKem as hpke::Kem>::PublicKey::from_bytes(&b).ok())
        .context("bad phone public key")?;
    let (enc, ct) = hpke::single_shot_seal::<HAead, HKdf, WrapKem, _>(
        &OpModeS::Base,
        &pk,
        wrap_info(vault_id).as_bytes(),
        file_key,
        wrap_aad(name, confirm).as_bytes(),
        &mut OsRng,
    )
    .map_err(|e| anyhow!("cannot seal to the phone: {e}"))?;
    Ok((util::hex(&enc.to_bytes()), util::hex(&ct)))
}

fn wrap_path(v: &Vault, mk: &MetaKeys, name: &str) -> PathBuf {
    dir(v).join("w").join(format!("{}.json", mk.file_id(name)))
}

fn read_wrap(v: &Vault, mk: &MetaKeys, name: &str) -> Option<Wrap> {
    serde_json::from_slice(&fs::read(wrap_path(v, mk, name)).ok()?).ok()
}

fn is_confirm(m: &Meta) -> bool {
    m.needs_confirm(&[])
}

/// A wrap that matches the secret's current value and `confirm` tag.
pub fn current_wrap(v: &Vault, mk: &MetaKeys, m: &Meta) -> Option<Wrap> {
    let hash = v.value_ciphertext_hash(mk, &m.name)?;
    read_wrap(v, mk, &m.name).filter(|w| w.value_hash == hash && w.confirm == is_confirm(m))
}

/// Bring the phone's wraps up to date. Needs the value key, i.e. a human who
/// just unlocked at the Mac. Returns how many wraps were (re)made.
pub fn sync(v: &Vault, mk: &MetaKeys, vk: &x25519::Identity) -> Result<usize> {
    let Some(r) = load(v)? else { return Ok(0) };
    let want = unhex(&r.mac).unwrap_or_default();
    if record_mac(v, vk, &r.sign_pk, &r.seal_pk)
        .verify_slice(&want)
        .is_err()
    {
        bail!("the phone record was not made with this vault's key (tampered?); run `openvault phone remove` and pair again");
    }
    let wdir = dir(v).join("w");
    util::create_private_dir(&wdir)?;
    let all = v.all_meta(mk)?;
    let mut n = 0;
    for m in &all {
        if current_wrap(v, mk, m).is_some() {
            continue;
        }
        let Some(value_hash) = v.value_ciphertext_hash(mk, &m.name) else {
            continue;
        };
        let fk = v.file_key(mk, vk, &m.name)?;
        let confirm = is_confirm(m);
        let (enc, ct) = seal_wrap(&v.cfg.id, &r.seal_pk, &m.name, confirm, fk.as_bytes())?;
        let w = Wrap {
            confirm,
            value_hash,
            enc,
            ct,
        };
        util::write_atomic(&wrap_path(v, mk, &m.name), &serde_json::to_vec(&w)?)?;
        n += 1;
    }
    // Wraps of deleted secrets.
    let keep: std::collections::HashSet<String> = all
        .iter()
        .map(|m| format!("{}.json", mk.file_id(&m.name)))
        .collect();
    for e in fs::read_dir(&wdir)?.flatten() {
        if !keep.contains(&e.file_name().to_string_lossy().to_string()) {
            let _ = fs::remove_file(e.path());
        }
    }
    Ok(n)
}

// ---------------------------------------------------------------- requests

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Item {
    pub name: String,
    /// Sealed into the wrap: the Mac cannot understate it.
    pub confirm: bool,
    /// Approved for a single use whatever window is chosen (also covers a
    /// project's `confirm_tags`; enforced by the agent).
    pub once: bool,
    /// The owner's description of the secret. Unlike the name, only the Mac's word.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub enc: String,
    pub ct: String,
}

/// The command that gets the secrets, as the requesting openvault process says it.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct CommandLine {
    pub argv: Vec<String>,
    /// Its working directory.
    pub dir: String,
    /// Characters at the end that did not fit. The phone must say so.
    #[serde(default)]
    pub cut: u64,
}

impl CommandLine {
    pub fn new(argv: &[String], dir: &Path, cut: u64) -> Self {
        Self::within(MAX_COMMAND, argv, dir, cut)
    }

    fn within(max: usize, argv: &[String], dir: &Path, cut: u64) -> Self {
        let (mut left, mut cut, mut out) = (max, cut, vec![]);
        for a in argv {
            let mut end = a.len().min(left);
            while !a.is_char_boundary(end) {
                end -= 1;
            }
            // Also limits the number of (empty) arguments.
            left -= end.max(left.min(1));
            let missing = a[end..].chars().count() as u64;
            cut = cut.saturating_add(missing);
            if end > 0 || (a.is_empty() && left > 0) {
                out.push(a[..end].to_string());
            } else if missing == 0 {
                cut = cut.saturating_add(1);
            }
        }
        CommandLine {
            argv: out,
            dir: dir.display().to_string(),
            cut,
        }
    }
}

/// What the phone shows and signs. Sent as an exact string, whose hash binds
/// the approval.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Request {
    pub v: u32,
    pub id: String,
    pub vault: String,
    /// One-time X25519 public key that the approval is sealed to.
    pub eph: String,
    pub items: Vec<Item>,
    pub default_ttl: u64,
    /// 0: only "once" can be approved.
    pub max_ttl: u64,
    /// Reported by the Mac; the phone labels them as such.
    pub project: Option<String>,
    pub process: String,
    /// The agent or app that asked, as far as the Mac can tell from the processes, and
    /// the app that runs in. Version 1.0 of the phone app ignores these four.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<CommandLine>,
    /// Why, in the requester's own words. Nobody checked it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub created: u64,
    pub expires: u64,
}

impl Request {
    /// The exact text for the phone. A command that is too large in this form (control
    /// characters take seven times their size) is cut further, which the phone says.
    pub fn text(&mut self) -> Result<String> {
        let mut max = MAX_COMMAND;
        loop {
            let text = serde_json::to_string(self)?;
            if serde_json::to_string(&text)?.len() <= MAX_REQUEST {
                return Ok(text);
            }
            max /= 2;
            match &mut self.command {
                Some(c) if max >= 256 => {
                    *c = CommandLine::within(max, &c.argv, Path::new(&c.dir), c.cut)
                }
                _ => bail!("this request is too large for the phone; approve it at the Mac"),
            }
        }
    }
}

pub struct RequestKey(ReplySecret);

/// A fresh key pair for one request; the public half as hex.
pub fn request_key() -> (RequestKey, String) {
    let (sk, pk) = <ReplyKem as hpke::Kem>::gen_keypair(&mut OsRng);
    (RequestKey(sk), util::hex(&pk.to_bytes()))
}

pub struct Approval {
    /// Zero means "once".
    pub ttl: u64,
    /// File keys in the order of the request's items.
    pub keys: Vec<SecretBuf>,
}

/// Verify and open an approval for exactly `request` (the string that was sent).
pub fn open_approval(
    sign_pk: &str,
    sk: &RequestKey,
    request: &str,
    msg: &Value,
) -> Result<Approval> {
    let field = |k: &str| {
        msg[k]
            .as_str()
            .and_then(unhex)
            .with_context(|| format!("bad approval: {k}"))
    };
    let (enc, ct, sig) = (field("enc")?, field("ct")?, field("sig")?);
    let hash = Sha256::digest(request.as_bytes());

    let pk = unhex(sign_pk)
        .and_then(|b| p256::ecdsa::VerifyingKey::from_sec1_bytes(&b).ok())
        .context("bad phone signing key")?;
    let sig = p256::ecdsa::Signature::from_slice(&sig).map_err(|_| anyhow!("bad signature"))?;
    let signed = [SIGN_PREFIX, &hash, &enc, &ct].concat();
    pk.verify(&signed, &sig)
        .map_err(|_| anyhow!("the approval is not signed by the paired phone for this request"))?;

    let enc = <ReplyKem as hpke::Kem>::EncappedKey::from_bytes(&enc)
        .map_err(|_| anyhow!("bad approval: enc"))?;
    let pt = Zeroizing::new(
        hpke::single_shot_open::<HAead, HKdf, ReplyKem>(
            &OpModeR::Base,
            &sk.0,
            &enc,
            APPROVE_INFO,
            &ct,
            &hash,
        )
        .map_err(|_| anyhow!("the approval was made for a different request"))?,
    );
    // Layout: u32 ttl (big endian), then one 16-byte file key per item.
    let (ttl, keys) = pt
        .split_first_chunk::<4>()
        .context("bad approval payload")?;
    if keys.is_empty() || !keys.len().is_multiple_of(FILE_KEY_LEN) {
        bail!("bad approval payload");
    }
    Ok(Approval {
        ttl: u32::from_be_bytes(*ttl).into(),
        keys: keys
            .chunks(FILE_KEY_LEN)
            .map(|k| SecretBuf::new(k.to_vec()))
            .collect(),
    })
}

// ----------------------------------------------------------- sealed channel

#[derive(Clone, Copy)]
pub enum Dir {
    ToMac,
    ToPhone,
}

fn chan_aad(d: Dir, vault_id: &str) -> String {
    let d = match d {
        Dir::ToMac => "to-mac",
        Dir::ToPhone => "to-phone",
    };
    format!("openvault-chan-v1:{d}:{vault_id}")
}

fn chan_cipher(pair_key: &str) -> Result<ChaCha20Poly1305> {
    let k = Zeroizing::new(
        unhex(pair_key)
            .filter(|k| k.len() == 32)
            .context("bad pairing key")?,
    );
    Ok(ChaCha20Poly1305::new(Key::from_slice(&k)))
}

pub fn chan_seal(pair_key: &str, vault_id: &str, d: Dir, msg: &Value) -> Result<String> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| anyhow!("OS RNG failed: {e}"))?;
    let ct = chan_cipher(pair_key)?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &serde_json::to_vec(msg)?,
                aad: chan_aad(d, vault_id).as_bytes(),
            },
        )
        .map_err(|_| anyhow!("seal failed"))?;
    Ok(util::hex(&[&nonce[..], &ct].concat()))
}

pub fn chan_open(pair_key: &str, vault_id: &str, d: Dir, line: &str) -> Result<Value> {
    let raw = unhex(line.trim())
        .filter(|r| r.len() > 12)
        .context("bad message")?;
    let pt = chan_cipher(pair_key)?
        .decrypt(
            Nonce::from_slice(&raw[..12]),
            Payload {
                msg: &raw[12..],
                aad: chan_aad(d, vault_id).as_bytes(),
            },
        )
        .map_err(|_| anyhow!("message is not from the paired device"))?;
    Ok(serde_json::from_slice(&pt)?)
}

/// Answer sealed one-line requests on `listener` until `stop` says so. Peers
/// without the pairing key get no answer at all.
pub fn serve(
    listener: &TcpListener,
    pair_key: &str,
    vault_id: &str,
    stop: &dyn Fn() -> bool,
    handler: &(dyn Fn(Value) -> Value + Sync),
) -> Result<()> {
    listener.set_nonblocking(true)?;
    let active = AtomicUsize::new(0);
    std::thread::scope(|sc| {
        while !stop() {
            let Ok((s, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            };
            if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                continue;
            }
            active.fetch_add(1, Ordering::SeqCst);
            let active = &active;
            sc.spawn(move || {
                let _ = answer(s, pair_key, vault_id, handler);
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok(())
}

/// Reads at most until an absolute deadline, so a peer that trickles bytes
/// cannot hold a connection slot.
struct Deadline<'a>(&'a TcpStream, Instant);

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.1.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.0.set_read_timeout(Some(left))?;
        self.0.read(buf)
    }
}

fn answer(
    mut s: TcpStream,
    pair_key: &str,
    vault_id: &str,
    handler: &(dyn Fn(Value) -> Value + Sync),
) -> Result<()> {
    s.set_nonblocking(false)?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut line = String::new();
    let until = Instant::now() + Duration::from_secs(5);
    BufReader::new(Deadline(&s, until).take(MAX_LINE)).read_line(&mut line)?;
    let req = chan_open(pair_key, vault_id, Dir::ToMac, &line)?;
    let resp = handler(req);
    let mut out = chan_seal(pair_key, vault_id, Dir::ToPhone, &resp)?;
    out.push('\n');
    s.write_all(out.as_bytes())?;
    Ok(())
}

// ----------------------------------------------------------------- pairing

#[derive(Clone, Debug, PartialEq)]
pub struct Paired {
    pub device: String,
    pub sign_pk: String,
    pub seal_pk: String,
}

/// Shown on both screens. 64 bits over both public keys and the pairing key, so
/// a machine in the middle cannot pick keys that show the same code.
pub fn pairing_code(pair_key: &str, p: &Paired) -> String {
    let h = util::sha256_hex(
        format!(
            "openvault-pair-v1\n{pair_key}\n{}\n{}",
            p.sign_pk, p.seal_pk
        )
        .as_bytes(),
    );
    [&h[0..4], &h[4..8], &h[8..12], &h[12..16]].join(" ")
}

pub fn pairing_link(vault_id: &str, addr: &SocketAddr, pair_key: &str) -> String {
    json!({"v": 1, "vault": vault_id, "addr": addr.to_string(), "key": pair_key,
        "name": computer_name()})
    .to_string()
}

/// What the owner calls this Mac, so a phone paired with several can tell them apart.
pub fn computer_name() -> &'static str {
    // The app asks every two seconds while a request waits.
    static NAME: OnceLock<String> = OnceLock::new();
    NAME.get_or_init(|| {
        let out = |bin: &str, args: &[&str]| {
            let o = std::process::Command::new(bin).args(args).output().ok()?;
            let name = clean_label(String::from_utf8_lossy(&o.stdout).trim(), 40);
            (o.status.success() && !name.is_empty()).then_some(name)
        };
        out("/usr/sbin/scutil", &["--get", "ComputerName"])
            .or_else(|| out("hostname", &[]))
            .unwrap_or_default()
    })
}

/// Names this pairing in a push, so the app knows which of its Macs rang without
/// Apple learning a name. The app computes the same from the pairing key.
pub fn push_tag(pair_key: &str) -> String {
    util::sha256_hex(format!("openvault-push-tag-v1\n{pair_key}").as_bytes())[..16].to_string()
}

/// How a request ended, for the push that replaces its notification. Sealed with a key
/// that only this pairing knows and always equally long: Apple learns nothing from it.
pub fn seal_outcome(pair_key: &str, e: &crate::history::Event) -> Result<String> {
    let key = Sha256::digest(format!("openvault-push-seal-v1\n{pair_key}"));
    let text = json!({"result": e.result, "how": e.how, "ttl": e.ttl, "at": e.at}).to_string();
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| anyhow!("OS RNG failed: {e}"))?;
    let ct = ChaCha20Poly1305::new(&key)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: format!("{text:<160}").as_bytes(),
                aad: format!("openvault-push-outcome-v1:{}", e.id).as_bytes(),
            },
        )
        .map_err(|_| anyhow!("seal failed"))?;
    Ok(util::base64(&[&nonce[..], &ct].concat(), false, true))
}

pub fn render_qr(text: &str) -> Result<String> {
    let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::L)?;
    let (width, modules) = (code.width(), code.to_colors());
    Ok(draw_qr(width, |x, y| {
        modules[y * width + x] == qrcode::Color::Dark
    }))
}

/// Two rows of modules per line, in black and white of the 256-colour cube, which
/// themes do not change: the code is never inverted, whatever the terminal looks like.
/// Cells of one colour are blanks, whose background also fills the space between
/// lines.
fn draw_qr(width: usize, dark: impl Fn(usize, usize) -> bool) -> String {
    const QUIET: usize = 4;
    let size = width + 2 * QUIET;
    let dark = |x: usize, y: usize| {
        let inside = |v: usize| (QUIET..QUIET + width).contains(&v);
        inside(x) && inside(y) && dark(x - QUIET, y - QUIET)
    };
    let colour = |d: bool| if d { 16 } else { 231 };
    let mut out = String::new();
    for y in (0..size).step_by(2) {
        for x in 0..size {
            let (top, bottom) = (colour(dark(x, y)), colour(dark(x, y + 1)));
            let glyph = if top == bottom { ' ' } else { '\u{2580}' };
            out += &format!("\x1b[38;5;{top};48;5;{bottom}m{glyph}");
        }
        out += "\x1b[0m\n";
    }
    out
}

fn valid_point(hex: &str) -> bool {
    unhex(hex)
        .is_some_and(|b| b.len() == 65 && p256::ecdsa::VerifyingKey::from_sec1_bytes(&b).is_ok())
}

/// For text that somebody decides by: single line, and whatever is missing or not
/// printable leaves a mark, like those of the app (ios/OpenVault/Shown.swift).
pub fn marked(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars().take(max) {
        match c {
            '\n' => out += "⟨⏎⟩",
            '\t' => out += "⟨⇥⟩",
            c if c.is_control() => out += &format!("⟨U+{:04X}⟩", c as u32),
            c => out.push(c),
        }
    }
    match s.chars().skip(max).count() {
        0 => out,
        n => out + &format!("⟨+{n}⟩"),
    }
}

/// Printable, short, single line: for text that came from the other device.
pub fn clean_label(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Wait for a phone that scanned the QR code to send its public keys.
pub fn wait_for_pairing(
    listener: &TcpListener,
    pair_key: &str,
    vault_id: &str,
    timeout: Duration,
) -> Result<Paired> {
    let got = std::sync::Mutex::new(None::<Paired>);
    let until = Instant::now() + timeout;
    serve(
        listener,
        pair_key,
        vault_id,
        &|| Instant::now() >= until || got.lock().map(|g| g.is_some()).unwrap_or(true),
        &|m| {
            let s = |k: &str| m[k].as_str().unwrap_or_default().to_string();
            let p = Paired {
                device: clean_label(&s("device"), 40),
                sign_pk: s("sign_pk"),
                seal_pk: s("seal_pk"),
            };
            if m["op"] != "pair" || !valid_point(&p.sign_pk) || !valid_point(&p.seal_pk) {
                return json!({"ok": false, "error": "not a pairing message"});
            }
            match got.lock() {
                Ok(mut g) if g.is_none() => {
                    *g = Some(p);
                    json!({"ok": true})
                }
                _ => json!({"ok": false, "error": "another phone already answered"}),
            }
        },
    )?;
    got.into_inner()
        .ok()
        .flatten()
        .context("no phone answered in time; nothing was paired")
}

/// This Mac's Tailscale IPv4 address, from the tailscale CLI.
pub fn tailscale_ip() -> Result<IpAddr> {
    for bin in [
        "tailscale",
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    ] {
        let Ok(o) = std::process::Command::new(bin).args(["ip", "-4"]).output() else {
            continue;
        };
        if let Some(ip) = String::from_utf8_lossy(&o.stdout)
            .lines()
            .next()
            .and_then(|l| l.trim().parse().ok())
        {
            return Ok(ip);
        }
    }
    bail!("could not find this Mac's Tailscale address; is Tailscale running? (or pass --addr IP:PORT)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tailnet_and_loopback_addresses() {
        for ok in [
            "127.0.0.1:1",
            "100.64.0.1:1",
            "100.127.9.9:1",
            "[::1]:1",
            "[fd7a:115c:a1e0::5]:1",
        ] {
            assert!(check_addr(&ok.parse().unwrap()).is_ok(), "{ok}");
        }
        for bad in [
            "0.0.0.0:1",
            "192.168.0.2:1",
            "100.63.0.1:1",
            "100.128.0.1:1",
            "8.8.8.8:1",
            "[::]:1",
        ] {
            assert!(check_addr(&bad.parse().unwrap()).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_qr_code_sets_both_colours_of_every_cell() {
        // One dark module at the top left of the code, after a margin of 4.
        let out = draw_qr(1, |_, _| true);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 5);
        let (white, black) = ("\x1b[38;5;231;48;5;231m ", "\x1b[38;5;16;48;5;231m\u{2580}");
        assert_eq!(lines[0], format!("{}\x1b[0m", white.repeat(9)));
        let middle = format!("{}{black}{}\x1b[0m", white.repeat(4), white.repeat(4));
        assert_eq!(lines[2], middle);
    }

    #[test]
    fn channel_rejects_wrong_key_direction_and_vault() {
        let (k, other) = (util::random_hex(32), util::random_hex(32));
        let m = json!({"op": "deny"});
        let line = chan_seal(&k, "v1", Dir::ToMac, &m).unwrap();
        assert_eq!(chan_open(&k, "v1", Dir::ToMac, &line).unwrap(), m);
        assert!(chan_open(&other, "v1", Dir::ToMac, &line).is_err());
        assert!(chan_open(&k, "v1", Dir::ToPhone, &line).is_err());
        assert!(chan_open(&k, "v2", Dir::ToMac, &line).is_err());
    }

    #[test]
    fn a_wrap_only_opens_under_its_own_name_and_confirm_flag() {
        let (sk, pk) = <WrapKem as hpke::Kem>::gen_keypair(&mut OsRng);
        let (enc, ct) = seal_wrap(
            "vid",
            &util::hex(&pk.to_bytes()),
            "aws/prod",
            true,
            &[7; 16],
        )
        .unwrap();
        let open = |vault: &str, name: &str, confirm: bool| {
            hpke::single_shot_open::<HAead, HKdf, WrapKem>(
                &OpModeR::Base,
                &sk,
                &Deserializable::from_bytes(&unhex(&enc).unwrap()).unwrap(),
                wrap_info(vault).as_bytes(),
                &unhex(&ct).unwrap(),
                wrap_aad(name, confirm).as_bytes(),
            )
        };
        assert_eq!(open("vid", "aws/prod", true).unwrap(), vec![7; 16]);
        assert!(open("vid", "github/token", true).is_err());
        assert!(open("vid", "aws/prod", false).is_err());
        assert!(open("other", "aws/prod", true).is_err());
    }
}
