//! One vault on several Macs, through a folder such as iCloud Drive.
//!
//! Every Mac keeps a **complete local vault** and works from that. The folder only
//! carries *records*: small sealed files, one per change. There is no server and
//! no daemon; every command first looks for new records and hands over its own.
//!
//! * **The folder is not trusted.** A record is sealed (ChaCha20-Poly1305) with a
//!   key derived from the vault's name key, which never enters the folder. A record
//!   made by anyone else does not open and is ignored. What new secrets are
//!   encrypted to comes from the local `vault.json`, never from the folder.
//! * **Records are never modified**, only added and, once superseded, deleted. Their
//!   names are unique, so iCloud has nothing to make conflict copies of.
//! * **Nothing is overwritten silently.** A record carries a version vector, so "newer"
//!   (its author had seen the other version) and "changed on two Macs at once" are
//!   told apart. In the second case both versions stay until the owner picks one.
//! * **Deletions are records too.** A file that is merely missing from the folder
//!   (evicted, deleted by someone, not downloaded yet) never deletes a secret; the
//!   Macs that have it put it back.
//!
//! ```text
//! <home>/sync/state.json   which records are current (local, trusted)
//! <home>/sync/r/*.ov       the current records; v/ and m/ are unpacked from them
//! <folder>/<epoch>/*.ov    the same records, for the other Macs
//! <folder>/join/           Macs asking to be added (see mac.rs)
//! ```

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};

use crate::audit;
use crate::platform;
use crate::util;
use crate::vault::{Config, MetaKeys, Vault};

const MAX_RECORD: u64 = 8 * 1024 * 1024;
const READERS: usize = 8;
/// How long an ordinary command waits for the folder before it carries on.
const QUICK: Duration = Duration::from_millis(1500);
/// How long commands that are about syncing wait for downloads.
pub const PATIENT: Duration = Duration::from_secs(120);

/// `sync` in vault.json. Local to this Mac, like all of vault.json.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SyncConfig {
    /// The shared folder, e.g. `~/Library/Mobile Documents/com~apple~CloudDocs/openvault`.
    pub dir: PathBuf,
    /// Names this generation of the vault's keys, and its subfolder.
    pub epoch: String,
    /// This Mac's id.
    pub mac: String,
    #[serde(default)]
    pub paused: bool,
}

/// Mac id → when (ms, always increasing) that Mac last changed the secret.
pub type Clock = BTreeMap<String, u64>;

/// Had the author of `a` seen `b`?
fn covers(a: &Clock, b: &Clock) -> bool {
    b.iter().all(|(k, n)| a.get(k).is_some_and(|m| m >= n))
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct MacInfo {
    pub id: String,
    pub name: String,
    pub added: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Entry {
    /// Followed by the value ciphertext (`value_len` bytes) and the metadata ciphertext.
    Put {
        id: String,
        clock: Clock,
        by: String,
        value_len: usize,
    },
    Del {
        id: String,
        clock: Clock,
        by: String,
    },
    Mac {
        info: MacInfo,
    },
    /// The keys were changed; these versions were carried over.
    Closed {
        by: String,
        carried: BTreeMap<String, Clock>,
    },
}

/// The current version of a secret, or one of several made at the same time.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Head {
    pub file: String,
    pub clock: Clock,
    pub by: String,
    pub deleted: bool,
    /// Hash of the ciphertexts.
    content: String,
}

impl Head {
    /// Names this version in `sync status` and `sync pick`, on every Mac.
    fn label(&self) -> &str {
        self.file.get(33..39).unwrap_or(&self.file)
    }

    /// Milliseconds since the epoch, by its author's clock. Display and tie-break only.
    pub fn when(&self) -> u64 {
        self.clock.get(&self.by).copied().unwrap_or(0)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Listed {
    file: String,
    info: MacInfo,
}

/// `sync/state.json`
#[derive(Serialize, Deserialize, Default, Debug)]
pub struct State {
    /// Secret id → current versions, the one in use first.
    heads: BTreeMap<String, Vec<Head>>,
    macs: BTreeMap<String, Listed>,
    /// Versions that existed when this Mac was added but have not arrived yet.
    #[serde(default)]
    expect: BTreeMap<String, Clock>,
    /// Ids whose files in v/ and m/ still have to be written (crash safety).
    #[serde(default)]
    dirty: BTreeSet<String>,
    /// Files that did not authenticate and are already in the audit log.
    #[serde(default)]
    rejected: BTreeSet<String>,
    /// Set once the vault got new keys that this Mac does not have.
    #[serde(default)]
    closed: Option<Closed>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Closed {
    file: String,
    by: String,
    /// Ids whose version on this Mac was not carried over.
    left_behind: Vec<String>,
}

/// Add `new` to the current versions. False: it was known or superseded already.
fn merge(heads: &mut Vec<Head>, new: Head) -> bool {
    let older = |a: &Head, b: &Head| a.clock != b.clock && covers(&b.clock, &a.clock);
    if heads.iter().any(|h| h.file == new.file || older(&new, h)) {
        return false;
    }
    heads.retain(|h| !older(h, &new));
    heads.push(new);
    // Same order on every Mac. An edit beats a simultaneous deletion.
    heads.sort_by(|a, b| (a.deleted, b.when(), &b.file).cmp(&(b.deleted, a.when(), &a.file)));
    true
}

/// More than one live version with different contents.
fn in_conflict(heads: &[Head]) -> bool {
    let live: BTreeSet<&str> = heads
        .iter()
        .filter(|h| !h.deleted)
        .map(|h| h.content.as_str())
        .collect();
    live.len() > 1
}

fn cfg(v: &Vault) -> Result<&SyncConfig> {
    v.cfg
        .sync
        .as_ref()
        .context("this vault is not synced; run `openvault sync on` first")
}

fn local(v: &Vault) -> PathBuf {
    v.home.join("sync")
}

fn local_record(v: &Vault, file: &str) -> PathBuf {
    local(v).join("r").join(file)
}

fn shared(c: &SyncConfig) -> PathBuf {
    c.dir.join(&c.epoch)
}

// ----------------------------------------------------------------- records

struct Record {
    entry: Entry,
    value: Vec<u8>,
    meta: Vec<u8>,
}

struct Sealed {
    file: String,
    bytes: Vec<u8>,
    rec: Record,
}

fn is_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn aad(epoch: &str) -> String {
    format!("openvault-sync-v1:{epoch}")
}

fn cipher(mk: &MetaKeys, epoch: &str) -> ChaCha20Poly1305 {
    let k = mk.derive(&format!("openvault-sync-seal-v1:{epoch}"));
    ChaCha20Poly1305::new(Key::from_slice(&k[..]))
}

fn file_name(mk: &MetaKeys, epoch: &str, entry: &Entry, plain: &[u8]) -> String {
    let tag = mk.tag(&format!("openvault-sync-name-v1:{epoch}"), plain);
    let id = match entry {
        Entry::Put { id, .. } | Entry::Del { id, .. } => id,
        Entry::Mac { info } => &info.id,
        Entry::Closed { .. } => "closed",
    };
    format!("{id}-{}.ov", util::hex(&tag[..16]))
}

fn seal(mk: &MetaKeys, epoch: &str, rec: Record) -> Result<Sealed> {
    let mut plain = serde_json::to_vec(&rec.entry)?;
    plain.push(b'\n');
    plain.extend_from_slice(&rec.value);
    plain.extend_from_slice(&rec.meta);
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| anyhow!("OS RNG failed: {e}"))?;
    let ct = cipher(mk, epoch)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: aad(epoch).as_bytes(),
            },
        )
        .map_err(|_| anyhow!("seal failed"))?;
    Ok(Sealed {
        file: file_name(mk, epoch, &rec.entry, &plain),
        bytes: [&nonce[..], &ct].concat(),
        rec,
    })
}

/// Open a record. Fails for everything not made with this vault's current keys.
fn open(mk: &MetaKeys, epoch: &str, bytes: Vec<u8>) -> Result<Sealed> {
    let (nonce, ct) = bytes.split_at_checked(12).context("truncated record")?;
    let plain = cipher(mk, epoch)
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: aad(epoch).as_bytes(),
            },
        )
        .map_err(|_| anyhow!("not written by one of your Macs"))?;
    let nl = plain
        .iter()
        .position(|b| *b == b'\n')
        .context("bad record")?;
    let entry: Entry = serde_json::from_slice(&plain[..nl]).context("bad record")?;
    let body = &plain[nl + 1..];
    let (value, meta) = match &entry {
        Entry::Put { value_len, .. } => body.split_at_checked(*value_len).context("bad record")?,
        _ => (&[][..], &[][..]),
    };
    let ids_ok = match &entry {
        Entry::Put { id, .. } | Entry::Del { id, .. } => is_id(id),
        Entry::Mac { info } => is_id(&info.id),
        Entry::Closed { .. } => true,
    };
    if !ids_ok {
        bail!("bad record");
    }
    let (value, meta) = (value.to_vec(), meta.to_vec());
    Ok(Sealed {
        file: file_name(mk, epoch, &entry, &plain),
        bytes,
        rec: Record { entry, value, meta },
    })
}

fn content_hash(value: &[u8], meta: &[u8]) -> String {
    let parts = format!("{} {}", util::sha256_hex(value), util::sha256_hex(meta));
    util::sha256_hex(parts.as_bytes())
}

impl Sealed {
    /// As the version of a secret: its id and head.
    fn head(&self) -> Option<(&str, Head)> {
        let (id, clock, by, deleted) = match &self.rec.entry {
            Entry::Put { id, clock, by, .. } => (id, clock, by, false),
            Entry::Del { id, clock, by } => (id, clock, by, true),
            _ => return None,
        };
        let content = content_hash(&self.rec.value, &self.rec.meta);
        Some((
            id,
            Head {
                file: self.file.clone(),
                clock: clock.clone(),
                by: by.clone(),
                deleted,
                content,
            },
        ))
    }
}

// ------------------------------------------------------------- local state

struct Lock(File);

fn lock(v: &Vault) -> Result<Lock> {
    util::create_private_dir(&local(v).join("r"))?;
    let mut o = fs::OpenOptions::new();
    o.create(true).truncate(false).write(true);
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let f = o.open(local(v).join("lock"))?;
    f.lock()?;
    Ok(Lock(f))
}

/// Keep every other local process from changing the vault.
pub fn freeze(v: &Vault) -> Result<impl Drop> {
    let l = lock(v)?;
    still_current(v)?;
    Ok(l)
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// After waiting for the lock: another command may have replaced the vault's keys.
/// Writing with the old ones would damage it.
fn still_current(v: &Vault) -> Result<()> {
    let now = Vault::open_at(&v.home)?;
    if now.cfg.sync.map(|c| c.epoch) != v.cfg.sync.as_ref().map(|c| c.epoch.clone()) {
        bail!("another command just changed the vault's keys; run this again");
    }
    Ok(())
}

fn load(v: &Vault) -> Result<State> {
    platform::check_private(&local(v), "sync directory")?;
    let b = fs::read(local(v).join("state.json"))
        .context("sync/state.json is missing; restore it from a backup of this vault")?;
    serde_json::from_slice(&b).context("corrupt sync/state.json")
}

fn save(v: &Vault, st: &State) -> Result<()> {
    Ok(util::write_atomic(
        &local(v).join("state.json"),
        &serde_json::to_vec(st)?,
    )?)
}

/// A secret that a record from another Mac changed here.
#[derive(Debug)]
pub struct Change {
    pub name: String,
    pub deleted: bool,
    by: String,
}

/// Take in records: remember them, then unpack the versions in use into v/ and m/.
/// A crash at any point is repaired by the next call (`dirty`).
fn commit(v: &Vault, mk: &MetaKeys, st: &mut State, recs: &[&Sealed]) -> Result<Vec<Change>> {
    for r in recs {
        match &r.rec.entry {
            Entry::Mac { info } => {
                if !st.macs.contains_key(&info.id) {
                    util::write_atomic(&local_record(v, &r.file), &r.bytes)?;
                    let (file, info) = (r.file.clone(), info.clone());
                    st.macs.insert(info.id.clone(), Listed { file, info });
                }
            }
            Entry::Closed { by, carried } => {
                let behind = st.heads.iter().filter(|(id, hs)| {
                    hs.iter()
                        .any(|h| !carried.get(*id).is_some_and(|c| covers(c, &h.clock)))
                });
                st.closed = Some(Closed {
                    file: r.file.clone(),
                    by: by.clone(),
                    left_behind: behind.map(|(id, _)| id.clone()).collect(),
                });
            }
            Entry::Put { .. } | Entry::Del { .. } => {
                let (id, head) = r.head().context("bad record")?;
                let heads = st.heads.entry(id.to_string()).or_default();
                let before = heads.first().map(|h| h.file.clone());
                if merge(heads, head) {
                    util::write_atomic(&local_record(v, &r.file), &r.bytes)?;
                    if heads.first().map(|h| &h.file) != before.as_ref() {
                        st.dirty.insert(id.to_string());
                    }
                }
            }
        }
    }
    let heads = &st.heads;
    st.expect.retain(|id, want| {
        !heads
            .get(id)
            .is_some_and(|hs| covers(&joined_clock(hs), want))
    });
    save(v, st)?;
    unpack_dirty(v, mk, st)
}

fn unpack_dirty(v: &Vault, mk: &MetaKeys, st: &mut State) -> Result<Vec<Change>> {
    let c = cfg(v)?;
    let mut out = vec![];
    if st.dirty.is_empty() {
        return Ok(out);
    }
    for id in &st.dirty {
        let Some(h) = st.heads.get(id).and_then(|h| h.first()) else {
            continue;
        };
        // The name is only readable from the metadata, so look before deleting it.
        let before = v.name_of(mk, id);
        if h.deleted {
            v.write_raw(id, None)?;
        } else {
            let r = open(mk, &c.epoch, fs::read(local_record(v, &h.file))?)
                .with_context(|| format!("damaged local record {}", h.file))?;
            v.write_raw(id, Some((&r.rec.value, &r.rec.meta)))?;
        }
        if let Some(name) = v.name_of(mk, id).or(before) {
            out.push(Change {
                name,
                deleted: h.deleted,
                by: mac_name(st, &h.by),
            });
        }
    }
    st.dirty.clear();
    save(v, st)?;
    // Superseded local records.
    let keep: BTreeSet<&String> = current_files(st).collect();
    for e in fs::read_dir(local(v).join("r"))?.flatten() {
        if !keep.contains(&e.file_name().to_string_lossy().to_string()) {
            let _ = fs::remove_file(e.path());
        }
    }
    Ok(out)
}

/// Every record the other Macs need from us.
fn current_files(st: &State) -> impl Iterator<Item = &String> {
    let heads = st.heads.values().flatten().map(|h| &h.file);
    heads.chain(st.macs.values().map(|m| &m.file))
}

fn joined_clock(heads: &[Head]) -> Clock {
    let mut c = Clock::new();
    for h in heads {
        for (k, n) in &h.clock {
            let e = c.entry(k.clone()).or_default();
            *e = (*e).max(*n);
        }
    }
    c
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}

/// A new version by this Mac that supersedes everything it has seen. Using the
/// time keeps the counter increasing even if this Mac is restored from a backup.
fn next_clock(heads: &[Head], me: &str) -> Clock {
    let mut c = joined_clock(heads);
    let n = c.entry(me.to_string()).or_default();
    *n = (*n + 1).max(now_ms());
    c
}

fn secret_record(id: &str, clock: Clock, by: &str, data: Option<(Vec<u8>, Vec<u8>)>) -> Record {
    let (id, by) = (id.to_string(), by.to_string());
    match data {
        Some((value, meta)) => Record {
            entry: Entry::Put {
                id,
                clock,
                by,
                value_len: value.len(),
            },
            value,
            meta,
        },
        None => Record {
            entry: Entry::Del { id, clock, by },
            value: vec![],
            meta: vec![],
        },
    }
}

/// A local change to one secret: new ciphertexts, or `None` to delete it.
pub fn change(v: &Vault, mk: &MetaKeys, id: &str, data: Option<(Vec<u8>, Vec<u8>)>) -> Result<()> {
    change_with(v, mk, id, |heads| {
        if in_conflict(heads) {
            bail!("it was changed on two Macs at the same time; see `openvault sync status` and choose with `openvault sync pick` first");
        }
        Ok(data)
    })
}

type Data = Option<(Vec<u8>, Vec<u8>)>;

fn change_with(
    v: &Vault,
    mk: &MetaKeys,
    id: &str,
    data: impl FnOnce(&[Head]) -> Result<Data>,
) -> Result<()> {
    let c = cfg(v)?;
    let _l = freeze(v)?;
    let mut st = load(v)?;
    unpack_dirty(v, mk, &mut st)?;
    if let Some(cl) = &st.closed {
        bail!("{}", closed_text(&cl.by));
    }
    let heads = st.heads.get(id).map(Vec::as_slice).unwrap_or(&[]);
    let data = data(heads)?;
    let rec = secret_record(id, next_clock(heads, &c.mac), &c.mac, data);
    let s = seal(mk, &c.epoch, rec)?;
    commit(v, mk, &mut st, &[&s])?;
    Ok(())
}

fn closed_text(by: &str) -> String {
    format!(
        "the vault's keys were changed on {by}, so this Mac has to be added again: move this vault \
         aside (`mv ~/.openvault ~/.openvault.previous`) and run `openvault mac join`"
    )
}

// ------------------------------------------------------------- the folder

/// iCloud can block for as long as it likes: a permission dialog, a download, no
/// network. So the folder is only read on helper threads, with a deadline.
static READING: AtomicUsize = AtomicUsize::new(0);

fn with_deadline<T: Send + 'static>(
    until: Instant,
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T> {
    if READING.load(Ordering::SeqCst) >= 4 * READERS {
        bail!("the folder does not answer");
    }
    READING.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let r = f();
        READING.fetch_sub(1, Ordering::SeqCst);
        let _ = tx.send(r);
    });
    match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
        Ok(r) => Ok(r?),
        Err(_) => bail!(
            "the folder does not answer (still downloading, or macOS is asking for permission)"
        ),
    }
}

fn read_regular(p: &Path) -> io::Result<Vec<u8>> {
    let md = fs::symlink_metadata(p).inspect_err(|_| request_download(p))?;
    if !md.is_file() || md.len() > MAX_RECORD {
        let why = "not a plain file of a sensible size";
        return Err(io::Error::new(io::ErrorKind::InvalidData, why));
    }
    let mut b = vec![];
    File::open(p)?.take(MAX_RECORD).read_to_end(&mut b)?;
    Ok(b)
}

/// Read one file of the shared folder, waiting for its download until `until`.
pub fn read_shared(p: &Path, until: Instant) -> Result<Vec<u8>> {
    let p = p.to_path_buf();
    with_deadline(until, move || read_regular(&p))
}

/// Names in a shared directory. Older macOS versions show a file that is not
/// downloaded as `.NAME.icloud`: it exists.
fn list(dir: &Path) -> io::Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let n = e.file_name().to_string_lossy().to_string();
        if let Some(n) = n.strip_prefix('.') {
            if let Some(real) = n.strip_suffix(".icloud") {
                out.insert(real.to_string());
            }
            continue;
        }
        out.insert(n);
    }
    Ok(out)
}

/// Ask for the content of a file that exists only as `.NAME.icloud`.
fn request_download(real: &Path) {
    let Some(n) = real.file_name() else { return };
    let p = real.with_file_name(format!(".{}.icloud", n.to_string_lossy()));
    if cfg!(target_os = "macos") && p.exists() {
        let _ = std::process::Command::new("/usr/bin/brctl")
            .arg("download")
            .arg(p)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

pub fn list_shared(dir: &Path, until: Instant) -> Result<BTreeSet<String>> {
    let d = dir.to_path_buf();
    with_deadline(until, move || list(&d))
}

/// The folder we were given must be there; never recreate a whole missing iCloud Drive.
fn ensure_shared(root: &Path, sub: &Path, until: Instant) -> Result<()> {
    let (root, sub) = (root.to_path_buf(), sub.to_path_buf());
    with_deadline(until, move || {
        let parent = root.parent().unwrap_or(&root);
        if !parent.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "{} is not available (is iCloud Drive on?)",
                    parent.display()
                ),
            ));
        }
        for d in [&root, &sub] {
            if fs::symlink_metadata(d).is_ok_and(|m| !m.is_dir()) {
                return Err(io::Error::other(format!("{} is not a folder", d.display())));
            }
        }
        util::create_private_dir(&sub)
    })
}

struct Fetched {
    names: BTreeSet<String>,
    read: Vec<(String, Vec<u8>)>,
    /// Links, folders, huge files: not ours without looking further.
    odd: Vec<String>,
    waiting: Vec<String>,
}

fn fetch(c: &SyncConfig, known: &BTreeSet<String>, wait: Duration) -> Result<Fetched> {
    let until = Instant::now() + wait;
    let dir = shared(c);
    ensure_shared(&c.dir, &dir, until)?;
    let names = list_shared(&dir, until)?;
    let unknown: Vec<String> = names
        .iter()
        .filter(|n| n.ends_with(".ov") && !known.contains(*n))
        .cloned()
        .collect();
    let mut waiting: BTreeSet<String> = unknown.iter().cloned().collect();
    let (mut read, mut odd) = (vec![], vec![]);
    let queue = Arc::new(Mutex::new(VecDeque::from(unknown)));
    let (tx, rx) = mpsc::channel();
    for _ in 0..READERS.min(waiting.len()) {
        if READING.load(Ordering::SeqCst) >= 4 * READERS {
            break;
        }
        READING.fetch_add(1, Ordering::SeqCst);
        let (queue, tx, dir) = (Arc::clone(&queue), tx.clone(), dir.clone());
        std::thread::spawn(move || {
            loop {
                let next = queue.lock().map(|mut q| q.pop_front()).unwrap_or(None);
                let Some(n) = next else { break };
                let r = read_regular(&dir.join(&n));
                if tx.send((n, r)).is_err() {
                    break;
                }
            }
            READING.fetch_sub(1, Ordering::SeqCst);
        });
    }
    drop(tx);
    while let Ok((n, r)) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
        match r {
            Ok(b) => {
                waiting.remove(&n);
                read.push((n, b));
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                waiting.remove(&n);
                odd.push(n);
            }
            // Vanished meanwhile, or no network to download it: try again next time.
            Err(_) => {}
        }
    }
    Ok(Fetched {
        names,
        read,
        odd,
        waiting: waiting.into_iter().collect(),
    })
}

/// What a sync pass did and what the owner should know.
#[derive(Default, Debug)]
pub struct Report {
    pub changes: Vec<Change>,
    /// Records that are in the folder but could not be read yet.
    pub waiting: usize,
    /// Files that no Mac of this vault has written.
    pub rejected: Vec<String>,
    /// Names changed on two Macs at once.
    pub conflicts: Vec<String>,
    /// Secrets that existed when this Mac was added and have not arrived.
    pub missing: usize,
    pub closed: Option<String>,
}

/// Exchange records with the folder.
pub fn run(v: &Vault, mk: &MetaKeys, wait: Duration) -> Result<Report> {
    let c = cfg(v)?;
    if c.paused {
        bail!("syncing is off; turn it on with `openvault sync on`");
    }
    let known: BTreeSet<String> = {
        let st = load(v)?;
        if st.closed.is_some() {
            return Ok(report(v, mk, &st));
        }
        current_files(&st).cloned().collect()
    };
    let f = fetch(c, &known, wait).with_context(|| format!("cannot use {}", c.dir.display()))?;

    let _l = freeze(v)?;
    let mut st = load(v)?;
    let mut changes = unpack_dirty(v, mk, &mut st)?;
    let (mut opened, mut rejected) = (vec![], f.odd);
    for (name, bytes) in f.read {
        match open(mk, &c.epoch, bytes) {
            Ok(s) => opened.push((name, s)),
            Err(_) => rejected.push(name),
        }
    }
    if !opened.is_empty() {
        let recs: Vec<&Sealed> = opened.iter().map(|(_, s)| s).collect();
        changes.extend(commit(v, mk, &mut st, &recs)?);
    }
    if st.closed.is_none() {
        let dir = shared(c);
        for file in current_files(&st).filter(|n| !f.names.contains(*n)) {
            util::write_atomic(&dir.join(file), &fs::read(local_record(v, file))?)
                .with_context(|| format!("cannot write to {}", dir.display()))?;
        }
        // Superseded records and copies under another name. Only ever our own files.
        let keep: BTreeSet<&String> = current_files(&st).collect();
        for (name, _) in opened.iter().filter(|(n, _)| !keep.contains(n)) {
            let _ = fs::remove_file(dir.join(name));
        }
    }
    for ch in &changes {
        let op = if ch.deleted { "sync-rm" } else { "sync" };
        let from = Some(format!("from {}", ch.by));
        audit::record(
            &v.home,
            op,
            std::slice::from_ref(&ch.name),
            true,
            from,
            "sync",
        )?;
    }
    let new: Vec<String> = rejected
        .iter()
        .filter(|n| !st.rejected.contains(*n))
        .cloned()
        .collect();
    if !new.is_empty() || st.rejected.len() != rejected.len() {
        st.rejected = rejected.iter().cloned().collect();
        save(v, &st)?;
    }
    if !new.is_empty() {
        let why = "not written by one of your Macs; ignored".to_string();
        let some = &new[..new.len().min(20)];
        audit::record(&v.home, "sync-reject", some, false, Some(why), "sync")?;
    }
    Ok(Report {
        changes,
        waiting: f.waiting.len(),
        rejected,
        ..report(v, mk, &st)
    })
}

fn report(v: &Vault, mk: &MetaKeys, st: &State) -> Report {
    let conflicts = st.heads.iter().filter(|(_, h)| in_conflict(h));
    let closed = st.closed.as_ref().map(|c| {
        let mut s = closed_text(&c.by);
        if !c.left_behind.is_empty() {
            let names: Vec<String> = c
                .left_behind
                .iter()
                .map(|id| v.name_of(mk, id).unwrap_or_else(|| "(deleted here)".into()))
                .collect();
            s.push_str(&format!(
                ". Changes made on this Mac that did NOT reach the new vault: {}. Add them again after joining",
                names.join(", ")
            ));
        }
        s
    });
    Report {
        conflicts: conflicts
            .map(|(id, _)| v.name_of(mk, id).unwrap_or_else(|| id.clone()))
            .collect(),
        missing: st.expect.len(),
        closed,
        ..Default::default()
    }
}

impl Report {
    pub fn warnings(&self) -> Vec<String> {
        let mut w = vec![];
        if let Some(c) = &self.closed {
            w.push(c.clone());
            return w;
        }
        if self.waiting > 0 {
            w.push(format!(
                "{} change(s) from your other Macs are still downloading; using the last version this Mac has",
                self.waiting
            ));
        }
        if self.missing > 0 {
            w.push(format!(
                "{} secret(s) have not arrived on this Mac yet, or only in an older version",
                self.missing
            ));
        }
        if !self.rejected.is_empty() {
            w.push(format!(
                "ignoring {} file(s) in the shared folder that none of your Macs wrote (damaged, or someone else can write there); see `openvault sync status`",
                self.rejected.len()
            ));
        }
        if !self.conflicts.is_empty() {
            w.push(format!(
                "changed on two Macs at the same time: {}. Both versions are kept; see `openvault sync status`",
                self.conflicts.join(", ")
            ));
        }
        w
    }
}

/// Around an ordinary command: sync if possible, never fail because of it.
pub fn auto(v: &Vault, mk: &MetaKeys, quiet: bool) {
    if v.cfg.sync.as_ref().is_none_or(|c| c.paused) {
        return;
    }
    let warnings = match run(v, mk, QUICK) {
        Ok(r) => r.warnings(),
        Err(e) => vec![format!("not synced: {e:#}. Working with this Mac's copy")],
    };
    if !quiet {
        for w in warnings {
            eprintln!("openvault: warning: {w}");
        }
    }
}

// --------------------------------------------------------- on, off, status

/// iCloud Drive's own folder, if this is a Mac that has one.
pub fn default_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("$HOME is not set")?;
    let drive = PathBuf::from(home).join("Library/Mobile Documents/com~apple~CloudDocs");
    if !cfg!(target_os = "macos") {
        bail!("pass --dir FOLDER (the default, iCloud Drive, only exists on a Mac)");
    }
    if !drive.is_dir() {
        bail!("iCloud Drive is not turned on for this Mac (System Settings → your name → iCloud → Drive); or pass --dir FOLDER");
    }
    Ok(drive.join("openvault"))
}

/// Absolute, with the parent resolved; the folder itself may not exist yet.
pub fn resolve_dir(dir: Option<PathBuf>) -> Result<PathBuf> {
    let d = match dir {
        Some(d) => d,
        None => default_dir()?,
    };
    let name = d.file_name().context("--dir must name a folder")?;
    let parent = match d.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent = parent
        .canonicalize()
        .with_context(|| format!("{} does not exist", parent.display()))?;
    Ok(parent.join(name))
}

/// This Mac's name as shown in System Settings.
pub fn this_mac_name() -> String {
    let run = |cmd: &str, args: &[&str]| {
        let o = std::process::Command::new(cmd).args(args).output().ok()?;
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        (o.status.success() && !s.is_empty()).then_some(s)
    };
    let n = run("/usr/sbin/scutil", &["--get", "ComputerName"]).or_else(|| run("hostname", &[]));
    crate::phone::clean_label(&n.unwrap_or_else(|| "this Mac".into()), 40)
}

/// Id, value ciphertext, metadata ciphertext.
pub type Item = (String, Vec<u8>, Vec<u8>);

/// Every secret as (id, value ciphertext, metadata ciphertext), or an error if the
/// vault is not in perfect order. Used before anything that moves the vault.
fn inventory(v: &Vault, mk: &MetaKeys) -> Result<Vec<Item>> {
    let ids = |sub: &str| -> Result<BTreeSet<String>> {
        let rd = match fs::read_dir(v.home.join(sub)) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
            Err(e) => return Err(e.into()),
        };
        Ok(rd
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(String::from))
            .filter(|n| !n.starts_with('.'))
            .filter_map(|n| n.strip_suffix(".age").map(String::from))
            .collect())
    };
    let (vs, ms) = (ids("v")?, ids("m")?);
    if vs != ms {
        bail!(
            "{} secret(s) have a value but no metadata, or the reverse; fix or remove those first",
            vs.symmetric_difference(&ms).count()
        );
    }
    let mut out = vec![];
    for id in vs {
        if v.name_of(mk, &id).is_none() {
            bail!("the metadata of {id} is damaged; fix or remove that secret first");
        }
        let (value, meta) = v.read_raw(&id)?;
        out.push((id, value, meta));
    }
    Ok(out)
}

/// Fill `sync/` of a vault whose config already names the folder, publish it and
/// read everything back.
pub fn publish(v: &Vault, mk: &MetaKeys, items: Vec<Item>, me: MacInfo) -> Result<usize> {
    let c = cfg(v)?;
    let n = items.len();
    let _l = lock(v)?;
    let mut st = State::default();
    let clock = Clock::from([(c.mac.clone(), now_ms())]);
    let mut recs = vec![Record {
        entry: Entry::Mac { info: me },
        value: vec![],
        meta: vec![],
    }];
    for (id, value, meta) in items {
        recs.push(secret_record(
            &id,
            clock.clone(),
            &c.mac,
            Some((value, meta)),
        ));
    }
    let sealed = recs
        .into_iter()
        .map(|r| seal(mk, &c.epoch, r))
        .collect::<Result<Vec<_>>>()?;
    commit(v, mk, &mut st, &sealed.iter().collect::<Vec<_>>())?;

    let until = Instant::now() + PATIENT;
    let dir = shared(c);
    ensure_shared(&c.dir, &dir, until)?;
    for s in &sealed {
        util::write_atomic(&dir.join(&s.file), &s.bytes)?;
    }
    for s in &sealed {
        let back = open(mk, &c.epoch, read_shared(&dir.join(&s.file), until)?)?;
        if back.rec.value != s.rec.value || back.rec.meta != s.rec.meta {
            bail!("{} reads back differently from the folder", s.file);
        }
    }
    Ok(n)
}

pub struct TurnedOn {
    pub secrets: usize,
    pub backup: PathBuf,
    pub dir: PathBuf,
}

/// Start syncing an existing vault. The vault stays where it is; its records are
/// copied to the folder. Nothing changes unless every step worked.
pub fn turn_on(v: &Vault, mk: &MetaKeys, dir: PathBuf, name: String) -> Result<TurnedOn> {
    if v.cfg.sync.is_some() {
        bail!("this vault is synced already");
    }
    let home = v.home.canonicalize()?;
    if dir.starts_with(&home) || home.starts_with(&dir) {
        bail!("the shared folder and the vault must not contain each other");
    }
    let until = Instant::now() + PATIENT;
    if dir.exists() && list_shared(&dir, until)?.iter().any(|n| is_id(n)) {
        bail!(
            "{} already holds a vault. To use that one on this Mac, move ~/.openvault aside and run \
             `openvault mac join`. To start over with this Mac's vault, delete that folder first",
            dir.display()
        );
    }
    let items = inventory(v, mk)?;
    let backup = sibling(&v.home, "backup")?;
    copy_dir(&v.home, &backup)?;

    let sc = SyncConfig {
        dir: dir.clone(),
        epoch: util::random_hex(16),
        mac: util::random_hex(16),
        paused: false,
    };
    let me = MacInfo {
        id: sc.mac.clone(),
        name,
        added: util::now_utc(),
    };
    let mut nv = Vault::open_at(&v.home)?;
    nv.cfg.version = 2;
    nv.cfg.sync = Some(sc.clone());
    let done = publish(&nv, mk, items, me).and_then(|n| {
        ignore_in_git(&v.home, "sync/")?;
        // Last: from here on the vault is a synced one.
        write_config(&v.home, &nv.cfg)?;
        Ok(n)
    });
    match done {
        Ok(secrets) => {
            // Another process may have changed something while we copied.
            for (id, value, meta) in inventory(&nv, mk)? {
                let known = current_content(&nv, &id)?;
                if known.as_deref() != Some(&content_hash(&value, &meta)) {
                    change(&nv, mk, &id, Some((value, meta)))?;
                }
            }
            Ok(TurnedOn {
                secrets,
                backup,
                dir,
            })
        }
        Err(e) => {
            // Only what this call created.
            let _ = fs::remove_dir_all(local(v));
            let _ = fs::remove_dir_all(shared(&sc));
            Err(e.context(format!(
                "nothing was changed (a backup is at {})",
                backup.display()
            )))
        }
    }
}

fn current_content(v: &Vault, id: &str) -> Result<Option<String>> {
    let st = load(v)?;
    Ok(st
        .heads
        .get(id)
        .and_then(|h| Some(h.first()?.content.clone())))
}

pub fn set_paused(v: &Vault, paused: bool) -> Result<()> {
    let mut c = v.cfg.clone();
    c.sync
        .as_mut()
        .context("this vault is not synced; run `openvault sync on` first")?
        .paused = paused;
    write_config(&v.home, &c)
}

pub fn write_config(home: &Path, c: &Config) -> Result<()> {
    Ok(util::write_atomic(
        &home.join("vault.json"),
        &serde_json::to_vec_pretty(c)?,
    )?)
}

/// Rewrite v/ and m/ from the current records, repairing damaged or missing files.
pub fn repair(v: &Vault, mk: &MetaKeys) -> Result<()> {
    let _l = freeze(v)?;
    let mut st = load(v)?;
    st.dirty = st.heads.keys().cloned().collect();
    unpack_dirty(v, mk, &mut st)?;
    Ok(())
}

pub fn status(v: &Vault, mk: &MetaKeys) -> Result<()> {
    let c = cfg(v)?;
    let r = if c.paused {
        println!("syncing is off (`openvault sync on` resumes)");
        report(v, mk, &load(v)?)
    } else {
        match run(v, mk, Duration::from_secs(20)) {
            Ok(r) => r,
            Err(e) => {
                println!("problem: {e:#}");
                report(v, mk, &load(v)?)
            }
        }
    };
    let st = load(v)?;
    let live = st.heads.values().filter(|h| !h[0].deleted).count();
    println!("folder:  {}", c.dir.display());
    println!("this Mac: {}", mac_name(&st, &c.mac));
    println!("secrets: {live}");
    for w in r.warnings() {
        println!("note: {w}");
    }
    for f in &r.rejected {
        // Whoever put it there chose the name: print it escaped.
        println!("  ignored file: {f:?} in {}", shared(c).display());
    }
    if !r.rejected.is_empty() {
        println!("  These can be deleted. If one replaced a real change, the Mac that made it delivers it again.");
    }
    for (id, heads) in st.heads.iter().filter(|(_, h)| in_conflict(h)) {
        let name = v.name_of(mk, id).unwrap_or_else(|| id.clone());
        println!("\n{name}: choose with `openvault sync pick {name} VERSION`");
        for (i, h) in heads.iter().filter(|h| !h.deleted).enumerate() {
            println!(
                "  {}  changed {} on {}{}",
                h.label(),
                util::format_utc((h.when() / 1000) as i64),
                mac_name(&st, &h.by),
                if i == 0 { "  (in use)" } else { "" }
            );
        }
        println!("  compare them with `openvault get {name} --version VERSION`");
    }
    Ok(())
}

/// The ciphertexts of one version, as listed by `sync status`.
pub fn version(v: &Vault, mk: &MetaKeys, name: &str, label: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    cfg(v)?;
    let st = load(v)?;
    let id = mk.file_id(name);
    let heads = st.heads.get(&id).map(Vec::as_slice).unwrap_or(&[]);
    find_version(v, mk, heads, label)
}

fn find_version(
    v: &Vault,
    mk: &MetaKeys,
    heads: &[Head],
    label: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let h = heads
        .iter()
        .find(|h| !h.deleted && h.label() == label)
        .with_context(|| format!("there is no version {label:?}; see `openvault sync status`"))?;
    let r = open(mk, &cfg(v)?.epoch, fs::read(local_record(v, &h.file))?)?;
    Ok((r.rec.value, r.rec.meta))
}

/// Settle a conflict: the chosen version becomes the only one.
pub fn pick(v: &Vault, mk: &MetaKeys, name: &str, label: &str) -> Result<()> {
    change_with(v, mk, &mk.file_id(name), |heads| {
        if !in_conflict(heads) {
            bail!("{name} has only one version");
        }
        find_version(v, mk, heads, label).map(Some)
    })
}

// ------------------------------------------------------------ for mac.rs

fn mac_name(st: &State, id: &str) -> String {
    st.macs
        .get(id)
        .map(|m| m.info.name.clone())
        .unwrap_or_else(|| "another Mac".into())
}

/// The approved Macs: only entries sealed with this vault's keys get here.
pub fn macs(v: &Vault) -> Result<Vec<MacInfo>> {
    let mut l: Vec<MacInfo> = load(v)?.macs.into_values().map(|m| m.info).collect();
    l.sort_by(|a, b| a.added.cmp(&b.added));
    Ok(l)
}

pub fn add_mac(v: &Vault, mk: &MetaKeys, info: MacInfo) -> Result<()> {
    let c = cfg(v)?;
    let _l = freeze(v)?;
    let mut st = load(v)?;
    let rec = Record {
        entry: Entry::Mac { info },
        value: vec![],
        meta: vec![],
    };
    commit(v, mk, &mut st, &[&seal(mk, &c.epoch, rec)?])?;
    Ok(())
}

/// Everything current, deletions included, so that a new Mac can tell whether the
/// folder shows it all of it.
pub fn manifest(v: &Vault) -> Result<BTreeMap<String, Clock>> {
    let st = load(v)?;
    Ok(st
        .heads
        .iter()
        .map(|(id, h)| (id.clone(), joined_clock(h)))
        .collect())
}

/// First state of a Mac that was just added.
pub fn start_empty(v: &Vault, expect: BTreeMap<String, Clock>) -> Result<()> {
    let _l = lock(v)?;
    save(
        v,
        &State {
            expect,
            ..Default::default()
        },
    )
}

/// Sync completely, or say why this Mac does not have everything.
pub fn run_complete(v: &Vault, mk: &MetaKeys) -> Result<()> {
    let r = run(v, mk, PATIENT)?;
    if let Some(c) = r.closed {
        bail!(c);
    }
    if r.waiting > 0 || r.missing > 0 {
        bail!("this Mac does not have every secret yet (iCloud is still downloading); try again in a moment");
    }
    if !r.conflicts.is_empty() {
        bail!(
            "changed on two Macs at the same time: {}; choose with `openvault sync pick` first",
            r.conflicts.join(", ")
        );
    }
    Ok(())
}

pub fn checked_inventory(v: &Vault, mk: &MetaKeys) -> Result<Vec<String>> {
    let mut names = vec![];
    for (id, _, _) in inventory(v, mk)? {
        names.push(v.name_of(mk, &id).context("damaged metadata")?);
    }
    Ok(names)
}

/// Tell the other Macs that this generation of keys has ended, and drop its records.
pub fn close(v: &Vault, mk: &MetaKeys, carried: BTreeMap<String, Clock>) -> Result<()> {
    let c = cfg(v)?;
    let by = mac_name(&load(v)?, &c.mac);
    let rec = Record {
        entry: Entry::Closed { by, carried },
        value: vec![],
        meta: vec![],
    };
    let s = seal(mk, &c.epoch, rec)?;
    let dir = shared(c);
    util::write_atomic(&dir.join(&s.file), &s.bytes)?;
    for n in list_shared(&dir, Instant::now() + PATIENT)? {
        if n.ends_with(".ov") && n != s.file {
            let _ = fs::remove_file(dir.join(n));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ files

/// `~/.openvault` → `~/.openvault.<what>-20261230-101500`
pub fn sibling(home: &Path, what: &str) -> Result<PathBuf> {
    let mut n = home.file_name().context("bad vault path")?.to_os_string();
    n.push(format!(".{what}-{}", util::compact_utc()));
    let p = home.with_file_name(n);
    if p.exists() {
        bail!("{} exists already; try again", p.display());
    }
    Ok(p)
}

/// Copy a vault and compare every byte. Plain files and directories only.
pub fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    util::create_private_dir(to)?;
    for e in fs::read_dir(from)? {
        let e = e?;
        let (src, dst) = (e.path(), to.join(e.file_name()));
        let t = e.file_type()?;
        if t.is_dir() {
            // `.git` and the like included: a backup is a backup.
            copy_dir(&src, &dst)?;
        } else if t.is_file() {
            let b = fs::read(&src)?;
            util::write_atomic(&dst, &b)?;
            if fs::read(&dst)? != b {
                bail!("{} was not copied correctly", src.display());
            }
        }
    }
    Ok(())
}

/// Add a line to the vault's .gitignore (older vaults lack the newer entries).
pub fn ignore_in_git(home: &Path, line: &str) -> Result<()> {
    let p = home.join(".gitignore");
    let mut s = fs::read_to_string(&p).unwrap_or_default();
    if !s.lines().any(|l| l == line) {
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str(line);
        s.push('\n');
        util::write_atomic(&p, s.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clock(c: &[(&str, u64)]) -> Clock {
        c.iter().map(|(k, n)| (k.to_string(), *n)).collect()
    }

    fn head(file: &str, by: &str, c: &[(&str, u64)], deleted: bool) -> Head {
        Head {
            file: file.into(),
            clock: clock(c),
            by: by.into(),
            deleted,
            content: file.into(),
        }
    }

    /// Every order of arrival, with repeats, must give the same result.
    fn all_orders(hs: &[Head]) -> Vec<String> {
        fn perms(n: usize) -> Vec<Vec<usize>> {
            if n == 0 {
                return vec![vec![]];
            }
            let mut out = vec![];
            for p in perms(n - 1) {
                for i in 0..=p.len() {
                    let mut q = p.clone();
                    q.insert(i, n - 1);
                    out.push(q);
                }
            }
            out
        }
        let mut result: Option<Vec<String>> = None;
        for p in perms(hs.len()) {
            let mut cur = vec![];
            for i in p.iter().chain(p.iter()) {
                merge(&mut cur, hs[*i].clone());
            }
            let files: Vec<String> = cur.iter().map(|h| h.file.clone()).collect();
            if let Some(r) = &result {
                assert_eq!(r, &files, "order {p:?}");
            }
            result = Some(files);
        }
        result.unwrap()
    }

    #[test]
    fn newer_versions_win_even_when_one_in_between_was_never_seen() {
        let a = head("1", "a", &[("a", 1)], false);
        let b = head("2", "b", &[("a", 1), ("b", 5)], false);
        let c = head("3", "a", &[("a", 9), ("b", 5)], false);
        assert_eq!(all_orders(&[a.clone(), b.clone(), c.clone()]), ["3"]);
        assert_eq!(all_orders(&[a, c]), ["3"]);
    }

    #[test]
    fn simultaneous_edits_are_both_kept() {
        let base = head("0", "a", &[("a", 1)], false);
        let a = head("1", "a", &[("a", 7)], false);
        let b = head("2", "b", &[("a", 1), ("b", 9)], false);
        let hs = all_orders(&[base, a.clone(), b.clone()]);
        assert_eq!(hs, ["2", "1"], "latest first");
        let mut both = vec![a, b];
        assert!(in_conflict(&both));
        both[0].content = both[1].content.clone();
        assert!(!in_conflict(&both), "same content is no conflict");
    }

    #[test]
    fn deletions_win_over_what_they_saw_and_lose_to_what_they_did_not() {
        let put = head("1", "a", &[("a", 1)], false);
        let del = head("2", "b", &[("a", 1), ("b", 5)], true);
        assert_eq!(all_orders(&[put.clone(), del.clone()]), ["2"]);
        // Edited on `a` while `b` deleted it: the edit stays in use.
        let edit = head("3", "a", &[("a", 2)], false);
        assert_eq!(all_orders(&[put, del.clone(), edit.clone()]), ["3", "2"]);
        assert!(!in_conflict(&[edit, del]));
    }

    #[test]
    fn a_reused_clock_after_a_restore_is_a_conflict_not_a_loss() {
        let a = head("1", "a", &[("a", 4)], false);
        let b = head("2", "a", &[("a", 4)], false);
        assert_eq!(all_orders(&[a, b]).len(), 2);
        let later = next_clock(&[head("1", "a", &[("a", 4)], false)], "a");
        assert!(later["a"] > 1_700_000_000_000, "follows the time");
        let ahead = next_clock(&[head("1", "a", &[("a", u64::MAX / 2)], false)], "a");
        assert_eq!(ahead["a"], u64::MAX / 2 + 1);
    }

    #[test]
    fn records_open_only_with_the_right_keys_and_epoch_and_unmodified() {
        let mk = MetaKeys::generate();
        let id = mk.file_id("a/b");
        let rec = || secret_record(&id, clock(&[("m", 1)]), "m", Some((vec![1; 9], vec![2; 5])));
        let s = seal(&mk, "e1", rec()).unwrap();
        let back = open(&mk, "e1", s.bytes.clone()).unwrap();
        assert_eq!((back.rec.value, back.rec.meta), (vec![1; 9], vec![2; 5]));
        assert_eq!(back.file, s.file);
        assert_eq!(seal(&mk, "e1", rec()).unwrap().file, s.file, "stable name");
        assert!(open(&mk, "e2", s.bytes.clone()).is_err());
        assert!(open(&MetaKeys::generate(), "e1", s.bytes.clone()).is_err());
        for i in 0..s.bytes.len() {
            let mut b = s.bytes.clone();
            b[i] ^= 1;
            assert!(open(&mk, "e1", b).is_err());
        }
        for n in 0..s.bytes.len() {
            assert!(open(&mk, "e1", s.bytes[..n].to_vec()).is_err());
        }
    }

    #[test]
    fn files_that_are_not_downloaded_count_as_present() {
        let d = tempfile::tempdir().unwrap();
        for n in ["aa-1.ov", ".bb-2.ov.icloud", ".DS_Store", ".x.tmp-1-2"] {
            fs::write(d.path().join(n), "").unwrap();
        }
        let l: Vec<String> = list(d.path()).unwrap().into_iter().collect();
        assert_eq!(l, ["aa-1.ov", "bb-2.ov"]);
    }

    #[test]
    fn a_blocking_folder_does_not_block_us() {
        let d = tempfile::tempdir().unwrap();
        let t = Instant::now();
        let r = with_deadline(t + Duration::from_millis(100), || {
            std::thread::sleep(Duration::from_secs(2));
            Ok(())
        });
        assert!(r.is_err() && t.elapsed() < Duration::from_secs(1));
        std::os::unix::fs::symlink("/etc/hosts", d.path().join("l")).unwrap();
        assert!(read_regular(&d.path().join("l")).is_err(), "no symlinks");
    }
}
