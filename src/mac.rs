//! Adding Macs to a synced vault, and removing them.
//!
//! **Joining.** The new Mac makes its own Secure Enclave key and a random 100-bit
//! *join code*. It leaves a request (name, public key) in the shared folder,
//! authenticated with the code, and shows the code. The owner types the code on a
//! Mac that already has the vault. That Mac now knows the request is genuine, and
//! after Touch ID it seals the vault's keys to the new Mac's Secure Enclave and
//! authenticates this *grant* with the same code. So somebody who can write to the
//! folder but was not told the code can neither get their own Mac approved nor hand
//! the new Mac a vault of theirs.
//!
//! No private key travels: the value key arrives sealed to the new Mac's chip.
//!
//! **Removing.** A removed Mac still has the keys it was given, so removal makes new
//! ones and encrypts everything again for this Mac only. Others join again.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use age::secrecy::{ExposeSecret, SecretString};
use age::x25519;
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::audit;
use crate::phone;
use crate::platform;
use crate::session;
use crate::sync::{self, Clock, MacInfo, SyncConfig};
use crate::unlock;
use crate::util;
use crate::vault::{decode_hex_pub as unhex, Config, MetaKeys, Vault};

const JOIN_DIR: &str = "join";
const POLL: Duration = Duration::from_secs(2);

// --------------------------------------------------------------- join code

/// 20 characters of 5 bits each, without I, L, O and U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_LEN: usize = 20;

fn new_code() -> Zeroizing<String> {
    let mut b = [0u8; CODE_LEN];
    getrandom::fill(&mut b).expect("OS RNG failed");
    let s = b
        .iter()
        .map(|x| ALPHABET[usize::from(x & 31)] as char)
        .collect();
    b.zeroize();
    Zeroizing::new(s)
}

/// `ABCDE-FGHJK-…` for reading aloud and typing.
fn show_code(c: &str) -> String {
    let parts: Vec<String> = c
        .as_bytes()
        .chunks(5)
        .map(|p| String::from_utf8_lossy(p).to_string())
        .collect();
    parts.join("-")
}

fn parse_code(s: &str) -> Result<Zeroizing<String>> {
    let c: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect();
    if c.len() != CODE_LEN || !c.bytes().all(|b| ALPHABET.contains(&b)) {
        bail!("that is not a join code; type the {CODE_LEN} characters shown on the new Mac");
    }
    Ok(Zeroizing::new(c))
}

/// A message only someone who knows the join code can have written.
#[derive(Serialize, Deserialize)]
struct Envelope {
    body: String,
    mac: String,
}

fn code_mac(code: &str, label: &str, body: &str) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(code.as_bytes()).expect("hmac key");
    m.update(format!("openvault-join-v1:{label}\0").as_bytes());
    m.update(body.as_bytes());
    m
}

fn authenticate(code: &str, label: &str, body: String) -> Result<Vec<u8>> {
    let mac = util::hex(&code_mac(code, label, &body).finalize().into_bytes());
    Ok(serde_json::to_vec(&Envelope { body, mac })?)
}

fn check(code: &str, label: &str, bytes: &[u8]) -> Option<String> {
    let e: Envelope = serde_json::from_slice(bytes).ok()?;
    code_mac(code, label, &e.body)
        .verify_slice(&unhex(&e.mac)?)
        .ok()?;
    Some(e.body)
}

// ---------------------------------------------------------------- messages

#[derive(Serialize, Deserialize, Clone)]
struct Request {
    id: String,
    name: String,
    /// The new Mac's public key.
    recipient: String,
}

/// Everything a Mac needs to know about the vault. Sealed to its Secure Enclave.
#[derive(Serialize, Deserialize)]
struct Grant {
    vault: String,
    key_id: Option<String>,
    epoch: String,
    created: String,
    session_ttl: Option<String>,
    value_key: String,
    meta_key: String,
    /// `keys/recovery.age`, hex: the paper key is the same on every Mac.
    recovery: String,
    /// What the folder must show at least; anything less is reported.
    expect: BTreeMap<String, Clock>,
}

impl Drop for Grant {
    fn drop(&mut self) {
        self.value_key.zeroize();
        self.meta_key.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct GrantBody {
    /// Hash of the request this answers.
    request: String,
    sealed: String,
}

/// `keys/join.json`: a join that waits for approval. Local, 0600.
#[derive(Serialize, Deserialize)]
struct Pending {
    code: String,
    dir: PathBuf,
    unlock: String,
    request: String,
}

fn request_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(JOIN_DIR).join(format!("{id}.request"))
}

fn grant_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(JOIN_DIR).join(format!("{id}.grant"))
}

// ------------------------------------------------------------ the new Mac

pub struct JoinOptions {
    pub name: Option<String>,
    pub dir: Option<PathBuf>,
    pub unlock: Option<String>,
    pub se_access_control: String,
    pub wait: Duration,
}

/// Ask to be added and wait. Can be interrupted and run again.
pub fn join(home: &Path, o: JoinOptions) -> Result<()> {
    if home.join("vault.json").exists() {
        bail!(
            "this Mac already has a vault at {0}. To use the shared one instead, move it aside first: mv '{0}' '{0}.previous'",
            home.display()
        );
    }
    util::create_private_dir(home)?;
    let keys = home.join("keys");
    util::create_private_dir(&keys)?;
    platform::check_private(home, "vault directory")?;
    platform::check_private(&keys, "key directory")?;

    let file = keys.join("join.json");
    let wait = o.wait;
    let p: Pending = if file.exists() {
        serde_json::from_slice(&fs::read(&file)?)
            .with_context(|| format!("corrupt {}; delete it and run this again", file.display()))?
    } else {
        let p = new_request(&keys, o)?;
        util::write_atomic(&file, &serde_json::to_vec(&p)?)?;
        p
    };
    wait_for_grant(home, &p, wait)
}

fn new_request(keys: &Path, o: JoinOptions) -> Result<Pending> {
    let dir = sync::resolve_dir(o.dir)?;
    let method = match o.unlock.as_deref() {
        Some(m @ ("se" | "passphrase")) => m.to_string(),
        Some(m) => bail!("unknown unlock method {m:?} (use se or passphrase)"),
        None if unlock::se_available() => "se".into(),
        None => bail!("this needs `age-plugin-se` on PATH (brew install age-plugin-se); or pass --unlock passphrase"),
    };
    let recipient = if method == "se" {
        unlock::se_keygen(keys, &o.se_access_control)?;
        unlock::se_recipient(keys)?
    } else {
        // Sealed with the new passphrase until the grant replaces it.
        let id = x25519::Identity::generate();
        unlock::wrap_passphrase(keys, &unlock::new_passphrase()?, &id)?;
        id.to_public().to_string()
    };
    let r = Request {
        id: util::random_hex(16),
        name: o
            .name
            .map(|n| phone::clean_label(&n, 40))
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(sync::this_mac_name),
        recipient,
    };
    Ok(Pending {
        code: new_code().to_string(),
        dir,
        unlock: method,
        request: serde_json::to_string(&r)?,
    })
}

fn wait_for_grant(home: &Path, p: &Pending, wait: Duration) -> Result<()> {
    let r: Request = serde_json::from_str(&p.request)?;
    if !p.dir.parent().is_some_and(Path::is_dir) {
        bail!("{} is not available (is iCloud Drive on?)", p.dir.display());
    }
    let (req, grant) = (request_path(&p.dir, &r.id), grant_path(&p.dir, &r.id));
    if !grant.exists() {
        util::write_atomic(&req, &authenticate(&p.code, "request", p.request.clone())?)
            .with_context(|| format!("cannot write to {}", p.dir.display()))?;
        eprintln!(
            "openvault: on a Mac that already has the vault, run `openvault mac approve` and enter this code:\n\n    {}\n\n\
             Enter it nowhere else: it proves that this Mac is yours. Waiting \
             (you can stop with Ctrl-C and run `openvault mac join` again later)…",
            show_code(&p.code)
        );
    }
    let until = Instant::now() + wait;
    let mut warned = false;
    let body = loop {
        // Listing the folder is what makes iCloud notice new files.
        let _ = sync::list_shared(&p.dir.join(JOIN_DIR), Instant::now() + POLL * 5);
        if let Ok(b) = sync::read_shared(&grant, Instant::now() + POLL * 5) {
            let good = check(&p.code, "grant", &b)
                .and_then(|b| serde_json::from_str::<GrantBody>(&b).ok())
                .filter(|g| g.request == util::sha256_hex(p.request.as_bytes()));
            if let Some(g) = good {
                break g;
            }
            if !warned {
                eprintln!("openvault: warning: ignoring an answer that was not made with this code (someone else can write to the folder)");
                warned = true;
            }
        }
        if Instant::now() >= until {
            bail!("not approved yet; run `openvault mac join` again to keep waiting");
        }
        std::thread::sleep(POLL.min(until.saturating_duration_since(Instant::now())));
    };
    finish(home, p, &r, &body.sealed)?;
    for f in [&req, &grant] {
        let _ = fs::remove_file(f);
    }
    Ok(())
}

fn finish(home: &Path, p: &Pending, r: &Request, sealed: &str) -> Result<()> {
    let keys = home.join("keys");
    let ct = unhex(sealed).context("bad grant")?;
    eprintln!("openvault: approved. Unlocking the vault's key for this Mac…");
    let mut pass = None;
    let pt = if p.unlock == "se" {
        unlock::open_se(&keys, &ct)?
    } else {
        let (pw, _) = unlock::passphrase(false)?;
        let id = unlock::open_passphrase(&keys, pw.clone())?;
        pass = Some(pw);
        Zeroizing::new(age::decrypt(&id, &ct)?)
    };
    let g: Grant = serde_json::from_slice(&pt).context("bad grant")?;
    let value: x25519::Identity = g
        .value_key
        .parse()
        .map_err(|_| anyhow::anyhow!("bad grant"))?;
    let mk = MetaKeys::parse(&g.meta_key)?;

    let cfg = Config {
        version: 2,
        id: g.vault.clone(),
        // From the keys themselves, not from anything that was claimed about them.
        value_recipient: value.to_public().to_string(),
        meta_recipient: mk.recipient().to_string(),
        unlock: p.unlock.clone(),
        created: g.created.clone(),
        session_ttl: g.session_ttl.clone(),
        key_id: g.key_id.clone(),
        sync: Some(SyncConfig {
            dir: p.dir.clone(),
            epoch: g.epoch.clone(),
            mac: r.id.clone(),
            paused: false,
        }),
    };
    for d in ["v", "m"] {
        util::create_private_dir(&home.join(d))?;
    }
    util::write_atomic(
        &keys.join("recovery.age"),
        &unhex(&g.recovery).context("bad grant")?,
    )?;
    unlock::write_meta_key(&keys, &value, &mk)?;
    unlock::store_meta_cache(home, &cfg, &mk)?;
    for l in ["audit.log", "keys/meta.key", "phone/", "sync/"] {
        sync::ignore_in_git(home, l)?;
    }
    // vault.json makes it a vault. In passphrase mode passphrase.age held the join
    // key until now, so a crash in between needs a new join; nothing is lost by that.
    match &pass {
        None => unlock::wrap_se(&keys, &value)?,
        Some(pw) => unlock::wrap_passphrase(&keys, pw, &value)?,
    }
    sync::start_empty(&Vault::from_config(home, cfg.clone())?, g.expect.clone())?;
    sync::write_config(home, &cfg)?;
    let _ = fs::remove_file(keys.join("join.json"));
    let v = Vault::open_at(home)?;
    let what = Some(r.name.clone());
    audit::record(home, "mac-join", &[], true, what, "cli")?;

    eprintln!("openvault: this Mac can now use the vault. Fetching secrets…");
    match sync::run(&v, &mk, sync::PATIENT) {
        Ok(rep) => {
            for w in rep.warnings() {
                eprintln!("openvault: warning: {w}");
            }
            eprintln!("openvault: {} secret(s) here", v.all_meta(&mk)?.len());
        }
        Err(e) => eprintln!("openvault: warning: {e:#}. The next command tries again"),
    }
    Ok(())
}

// ------------------------------------------------------- a Mac with the vault

/// Approve the Mac that shows `code`. Returns its name.
pub fn approve(v: &Vault, mk: &MetaKeys, code: &str, wait: Duration) -> Result<String> {
    let c = v.cfg.sync.as_ref().context(
        "this vault is not synced yet; run `openvault sync on` here first, then approve the new Mac",
    )?;
    let code = parse_code(code)?;
    // The new Mac is told exactly what it must find, so know all of it ourselves.
    sync::run_complete(v, mk)?;

    let (text, r) = find_request(&c.dir, &code, wait)?;
    if sync::macs(v)?.iter().any(|m| m.id == r.id) {
        bail!("{} is in the list already", r.name);
    }
    eprintln!(
        "openvault: the code matches {:?}. Your approval lets that Mac open every secret in this vault",
        r.name
    );
    let vk = unlock::value_key(v, false)?;
    let g = Grant {
        vault: v.cfg.id.clone(),
        key_id: v.cfg.key_id.clone(),
        epoch: c.epoch.clone(),
        created: v.cfg.created.clone(),
        session_ttl: v.cfg.session_ttl.clone(),
        value_key: vk.identity.to_string().expose_secret().to_string(),
        meta_key: mk.serialize().to_string(),
        recovery: util::hex(&fs::read(v.keys_dir().join("recovery.age"))?),
        expect: sync::manifest(v)?,
    };
    let plain = Zeroizing::new(serde_json::to_vec(&g)?);
    let body = GrantBody {
        request: util::sha256_hex(text.as_bytes()),
        sealed: util::hex(&unlock::encrypt_to(&r.recipient, &plain)?),
    };
    let info = MacInfo {
        id: r.id.clone(),
        name: r.name.clone(),
        added: util::now_utc(),
    };
    sync::add_mac(v, mk, info)?;
    sync::run(v, mk, sync::PATIENT)?;
    let msg = authenticate(&code, "grant", serde_json::to_string(&body)?)?;
    util::write_atomic(&grant_path(&c.dir, &r.id), &msg)?;
    let what = Some(format!("{} ({})", r.name, r.recipient));
    audit::record(&v.home, "mac-approve", &[], true, what, "cli")?;
    Ok(r.name)
}

/// The request that was made with this code. Others are none of our business.
fn find_request(dir: &Path, code: &str, wait: Duration) -> Result<(String, Request)> {
    let until = Instant::now() + wait;
    let jd = dir.join(JOIN_DIR);
    let mut told = false;
    loop {
        let names = sync::list_shared(&jd, Instant::now() + POLL * 5).unwrap_or_default();
        for n in names.iter().filter(|n| n.ends_with(".request")) {
            let Ok(b) = sync::read_shared(&jd.join(n), Instant::now() + POLL * 5) else {
                continue;
            };
            if let Some(text) = check(code, "request", &b) {
                let mut r: Request = serde_json::from_str(&text).context("bad join request")?;
                if r.id.len() != 32 || !r.id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!("bad join request");
                }
                r.name = phone::clean_label(&r.name, 40);
                return Ok((text, r));
            }
        }
        if Instant::now() >= until {
            bail!("no Mac is asking with this code. Check the code, and that both Macs use the same iCloud account; iCloud may also need another minute");
        }
        if !told {
            eprintln!("openvault: waiting for the new Mac's request to arrive through iCloud…");
            told = true;
        }
        std::thread::sleep(POLL.min(until.saturating_duration_since(Instant::now())));
    }
}

/// Find an approved Mac by name or id prefix.
fn find_mac(v: &Vault, which: &str) -> Result<MacInfo> {
    let hits: Vec<MacInfo> = sync::macs(v)?
        .into_iter()
        .filter(|m| m.name == which || (which.len() >= 4 && m.id.starts_with(which)))
        .collect();
    match hits.len() {
        1 => Ok(hits[0].clone()),
        0 => bail!("no Mac called {which:?}; see `openvault mac list`"),
        _ => bail!("several Macs are called {which:?}; use the id from `openvault mac list`"),
    }
}

pub struct Removed {
    pub name: String,
    pub others: Vec<String>,
    pub old: PathBuf,
}

/// Remove a Mac: new keys, everything encrypted again. `show_recovery` gets the new
/// paper key before anything is replaced; if it fails, nothing is.
pub fn remove(
    v: &Vault,
    mk: &MetaKeys,
    which: &str,
    show_recovery: &dyn Fn(&SecretString) -> Result<()>,
) -> Result<Removed> {
    let c = v
        .cfg
        .sync
        .as_ref()
        .context("this vault is not synced; there are no other Macs")?;
    let gone = find_mac(v, which)?;
    if gone.id == c.mac {
        bail!("this is the Mac you are on; run this on another Mac");
    }
    sync::run_complete(v, mk)?;
    let old = sync::sibling(&v.home, "old")?;
    let frozen = sync::freeze(v)?;
    // What is carried over. Should anything else turn up, its Mac will be told.
    let carried = sync::manifest(v)?;
    let names = sync::checked_inventory(v, mk)?;
    eprintln!(
        "openvault: removing {:?} changes the vault's keys",
        gone.name
    );
    let old_vk = unlock::value_key(v, false)?.identity;

    // Build the new vault next to the old one.
    let new_home = sync::sibling(&v.home, "new")?;
    let built = rebuild(v, mk, &old_vk, &names, &new_home)
        .and_then(|(nv, recovery)| show_recovery(&recovery).inspect_err(|_| unpublish(&nv)));
    if let Err(e) = built {
        let _ = fs::remove_dir_all(&new_home);
        return Err(e.context("nothing was changed"));
    }
    session::lock(v)?;
    fs::rename(&v.home, &old)?;
    if let Err(e) = fs::rename(&new_home, &v.home) {
        fs::rename(&old, &v.home)?;
        return Err(e).context("nothing was changed");
    }

    drop(frozen);
    let what = Some(format!("{}; keys changed", gone.name));
    audit::record(&v.home, "mac-remove", &[], true, what, "cli")?;
    let ov = Vault::open_at(&old)?;
    if let Err(e) = sync::close(&ov, mk, carried) {
        eprintln!("openvault: warning: the old records are still in the shared folder: {e:#}");
    }
    let others = sync::macs(&ov)?
        .into_iter()
        .filter(|m| m.id != c.mac && m.id != gone.id)
        .map(|m| m.name)
        .collect();
    Ok(Removed {
        name: gone.name,
        others,
        old,
    })
}

fn rebuild(
    v: &Vault,
    mk: &MetaKeys,
    old_vk: &x25519::Identity,
    names: &[String],
    new_home: &Path,
) -> Result<(Vault, SecretString)> {
    sync::copy_dir(&v.home, new_home)?;
    // Encrypted with the old keys. Import undo records contain old ciphertexts.
    for d in ["v", "m", "sync", "imports", "phone/w"] {
        match fs::remove_dir_all(new_home.join(d)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    let keys = new_home.join("keys");
    let (value, meta) = (x25519::Identity::generate(), MetaKeys::generate());
    let recovery = unlock::write_recovery(&keys, &value, &meta)?;
    unlock::write_meta_key(&keys, &value, &meta)?;
    if v.cfg.unlock == "se" {
        unlock::wrap_se(&keys, &value)?;
    } else {
        unlock::wrap_passphrase(&keys, &unlock::new_passphrase()?, &value)?;
    }
    let old_sync = v.cfg.sync.as_ref().context("not synced")?;
    let mut cfg = v.cfg.clone();
    cfg.value_recipient = value.to_public().to_string();
    cfg.meta_recipient = meta.recipient().to_string();
    cfg.key_id = Some(util::random_hex(16));
    cfg.sync = Some(SyncConfig {
        epoch: util::random_hex(16),
        ..old_sync.clone()
    });
    let _ = fs::remove_file(keys.join("meta.key"));
    unlock::store_meta_cache(new_home, &cfg, &meta)?;
    sync::write_config(new_home, &cfg)?;
    let nv = Vault::open_at(new_home)?;

    let mut items = vec![];
    for n in names {
        let val = v.read_value(mk, old_vk, n)?;
        let m = v.read_meta(mk, n)?.context("secret vanished")?;
        let (vc, mc) = nv.encrypt(&m, val.as_bytes())?;
        items.push((meta.file_id(n), vc, mc));
    }
    let me = sync::macs(v)?
        .into_iter()
        .find(|m| m.id == old_sync.mac)
        .context("this Mac is not in the list")?;
    let published = sync::publish(&nv, &meta, items, me).and_then(|_| {
        for n in names {
            let (a, b) = (
                v.read_value(mk, old_vk, n)?,
                nv.read_value(&meta, &value, n)?,
            );
            if a.as_bytes() != b.as_bytes() {
                bail!("{n} did not survive re-encryption");
            }
        }
        phone::rekey(&nv, old_vk, &value)?;
        phone::sync(&nv, &meta, &value)
    });
    if let Err(e) = published {
        unpublish(&nv);
        return Err(e);
    }
    Ok((nv, recovery))
}

/// Drop a generation of records that never came into use.
fn unpublish(v: &Vault) {
    if let Some(s) = &v.cfg.sync {
        let _ = fs::remove_dir_all(s.dir.join(&s.epoch));
    }
}

pub fn list(v: &Vault) -> Result<Vec<Vec<String>>> {
    let me = v
        .cfg
        .sync
        .as_ref()
        .context("this vault is only on this Mac; run `openvault sync on` to share it")?;
    Ok(sync::macs(v)?
        .into_iter()
        .map(|m| {
            let here = if m.id == me.mac { "this Mac" } else { "" };
            vec![m.name, m.added, m.id[..8].to_string(), here.to_string()]
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_survive_reading_and_typing() {
        let c = new_code();
        let shown = show_code(&c);
        assert_eq!(shown.len(), 23);
        assert_eq!(*parse_code(&shown).unwrap(), *c);
        assert_eq!(
            *parse_code(&shown.to_lowercase().replace('-', " ")).unwrap(),
            *c
        );
        assert_eq!(
            *parse_code("oOiIl-00000-00000-00000").unwrap(),
            "00111000000000000000"
        );
        for bad in [
            "",
            "ABC",
            "UUUUU-00000-00000-00000",
            "00000-00000-00000-000000",
        ] {
            assert!(parse_code(bad).is_err(), "{bad}");
        }
        assert_ne!(*new_code(), *c);
    }

    #[test]
    fn envelopes_need_the_code_and_the_right_kind() {
        let (c, other) = (new_code(), new_code());
        let b = authenticate(&c, "request", "hello".into()).unwrap();
        assert_eq!(check(&c, "request", &b).unwrap(), "hello");
        assert!(check(&other, "request", &b).is_none());
        assert!(check(&c, "grant", &b).is_none());
        let t = String::from_utf8(b).unwrap().replace("hello", "hullo");
        assert!(check(&c, "request", t.as_bytes()).is_none());
        assert!(check(&c, "request", b"junk").is_none());
    }
}
