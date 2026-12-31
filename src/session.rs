//! Grants: an approved item stays usable for a limited time — that item only.
//!
//! A short-lived per-user **session agent** (`openvault __agent`) remembers what
//! was approved. It never holds the vault's value key. A grant is the age *file
//! key* of one secret, so the agent is not merely unwilling but unable to
//! decrypt anything that was not approved.
//!
//! * grants are per item and per project (the directory of the governing
//!   `.openvault.toml`); the agent checks project policy, scopes and `confirm`
//!   itself, so talking to the socket directly skips nothing;
//! * approval comes from Touch ID / passphrase at the Mac, or from the paired
//!   iPhone ([`crate::phone`]); every approval must supply file keys that
//!   really open the items, so it cannot be faked;
//! * `confirm` items are released once, to the connection that asked, and are
//!   never stored;
//! * grants end after their TTL, on `openvault lock` and when the machine
//!   sleeps. Those approved at the Mac also end when the screen locks; those
//!   approved on the phone do not (that is the point of them);
//! * socket `0600` inside a `0700` per-user runtime dir, kernel-checked peer
//!   uid, hardened process, keys `mlock`ed and zeroized;
//! * every request, grant and denial is in the audit log.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use age::x25519;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::apns;
use crate::audit;
use crate::names;
use crate::phone;
use crate::platform::{self, SecretBuf};
use crate::policy;
use crate::run;
use crate::unlock::{self, Auth};
use crate::util;
use crate::vault::{self, Meta, MetaKeys, Vault};

pub const DEFAULT_TTL: Duration = Duration::from_secs(15 * 60);
/// Hard limit for any grant.
pub const MAX_TTL: Duration = Duration::from_secs(24 * 3600);
const MAX_REQUEST: u64 = 4 * 1024 * 1024;
const MAX_NAMES: usize = 256;
const MAX_PENDING: usize = 16;
const MAX_CONNECTIONS: usize = 64;
/// How long the owner has to answer on the phone.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);
/// The agent exits when it has held no grant and no request for this long.
const IDLE_EXIT: Duration = Duration::from_secs(3);

/// Parse `90`, `90s`, `15m`, `2h`. `0` disables sessions.
pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let (num, mult) = match s.char_indices().last() {
        Some((i, 's')) => (&s[..i], 1),
        Some((i, 'm')) => (&s[..i], 60),
        Some((i, 'h')) => (&s[..i], 3600),
        _ => (s, 1),
    };
    let n: u64 = num
        .parse()
        .with_context(|| format!("invalid duration {s:?} (use e.g. 90s, 15m, 1h)"))?;
    let secs = n.checked_mul(mult).context("duration too large")?;
    if secs > 24 * 3600 {
        bail!("grants are capped at 24h");
    }
    Ok(Duration::from_secs(secs))
}

/// How long a Touch ID / passphrase approval lasts: `OPENVAULT_SESSION_TTL`, then
/// `session_ttl` in vault.json, then 15 minutes.
pub fn configured_ttl(v: &Vault) -> Result<Duration> {
    if let Ok(s) = std::env::var("OPENVAULT_SESSION_TTL") {
        return parse_duration(&s);
    }
    match &v.cfg.session_ttl {
        Some(s) => parse_duration(s),
        None => Ok(DEFAULT_TTL),
    }
}

pub fn runtime_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("OPENVAULT_RUNTIME_DIR") {
        return PathBuf::from(d);
    }
    if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(d).join("openvault");
    }
    PathBuf::from(format!("/tmp/openvault-{}", platform::euid()))
}

pub fn socket_path(v: &Vault) -> PathBuf {
    let id: String = v.cfg.id.chars().take(16).collect();
    runtime_dir().join(format!("{id}.sock"))
}

/// Reject peers that are not the same user. Pure so it can be unit-tested.
pub fn authorize_peer(peer_uid: u32, my_uid: u32) -> Result<()> {
    if peer_uid != my_uid {
        bail!("peer uid {peer_uid} is not the session owner (uid {my_uid})");
    }
    Ok(())
}

// ------------------------------------------------------------------ client

pub struct Client {
    path: PathBuf,
}

/// One request/response exchange on the agent's socket.
struct Conn(BufReader<UnixStream>);

impl Conn {
    fn read(&mut self, timeout: Duration) -> Result<Value> {
        // macOS refuses this (EINVAL) once the agent has answered and hung up; the
        // answer is then already there to read.
        let _ = self.0.get_ref().set_read_timeout(Some(timeout));
        let mut resp = Zeroizing::new(String::new());
        (&mut self.0)
            .take(16 * 1024 * 1024)
            .read_line(&mut resp)
            .context("no answer from the session agent")?;
        if resp.is_empty() {
            bail!("the session ended before the request was answered (locked or asleep?)");
        }
        serde_json::from_str(&resp).context("bad session response")
    }
}

impl Client {
    /// Connect to the live agent for this vault, if any.
    pub fn connect(v: &Vault) -> Option<Client> {
        let path = socket_path(v);
        if !path.exists() {
            return None;
        }
        if platform::check_private(path.parent()?, "session directory").is_err() {
            return None;
        }
        let c = Client { path };
        match c.request(&json!({"op": "status"})) {
            Ok(r) if r["ok"] == true => Some(c),
            _ => None,
        }
    }

    fn open(&self, req: &Value) -> Result<Conn> {
        let mut s = UnixStream::connect(&self.path)?;
        check_server(&s)?;
        let mut line = Zeroizing::new(serde_json::to_vec(req)?);
        line.push(b'\n');
        s.write_all(&line)?;
        Ok(Conn(BufReader::new(s)))
    }

    fn request(&self, req: &Value) -> Result<Value> {
        self.open(req)?.read(Duration::from_secs(10))
    }

    fn checked(&self, req: &Value) -> Result<Value> {
        let r = self.request(req)?;
        if r["ok"] != true {
            bail!("{}", error_text(&r));
        }
        Ok(r)
    }

    /// Live grants: `[{name, project, expires_in, via}]`.
    pub fn grants(&self) -> Result<Vec<Value>> {
        let r = self.checked(&json!({"op": "status"}))?;
        Ok(r["grants"].as_array().cloned().unwrap_or_default())
    }

    pub fn lock(&self) -> Result<()> {
        let _ = self.request(&json!({"op": "lock"}));
        Ok(())
    }
}

fn error_text(r: &Value) -> &str {
    r["error"]
        .as_str()
        .unwrap_or("the session agent refused the request")
}

/// The socket must be served by this very program: file keys go through it.
/// (macOS; on Linux a hardened process hides its path even from its owner.)
#[cfg(target_os = "macos")]
fn check_server(s: &UnixStream) -> Result<()> {
    let (uid, pid) = platform::peer_credentials(s.as_raw_fd())?;
    authorize_peer(uid, platform::euid())?;
    let theirs = pid
        .and_then(platform::process_path)
        .and_then(|p| p.canonicalize().ok());
    let mine = std::env::current_exe()?.canonicalize()?;
    // `ov` and `openvault` are the same program installed side by side.
    let ok = theirs.as_ref().is_some_and(|t| {
        t == &mine
            || (t.parent() == mine.parent()
                && ["ov", "openvault"].iter().any(|n| t.ends_with(n))
                && ["ov", "openvault"].iter().any(|n| mine.ends_with(n)))
    });
    if !ok {
        bail!("the session socket is served by a different program (another openvault install, or an impostor); not using it");
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn check_server(s: &UnixStream) -> Result<()> {
    let (uid, _) = platform::peer_credentials(s.as_raw_fd())?;
    authorize_peer(uid, platform::euid())
}

/// Stop the agent for this vault. Returns whether one was running.
pub fn lock(v: &Vault) -> Result<bool> {
    match Client::connect(v) {
        Some(c) => {
            c.lock()?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Connect to the agent, starting one if needed. A new agent holds no grants.
fn ensure_agent(v: &Vault, mk: &MetaKeys) -> Result<Client> {
    if let Some(c) = Client::connect(v) {
        return Ok(c);
    }
    let started = spawn_agent(v, mk);
    // Another process may have won the race to start it.
    for _ in 0..20 {
        if let Some(c) = Client::connect(v) {
            return Ok(c);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    started?;
    // Say why connecting fails (e.g. a foreign server on the socket).
    let c = Client {
        path: socket_path(v),
    };
    c.request(&json!({"op": "status"}))?;
    bail!("the session agent does not answer")
}

/// The `openvault` installed next to `ov`, if this is `ov`. The Keychain tells the
/// two apart, so the agent runs as `openvault` whoever starts it. A link to some other
/// place does not count: `check_server` would refuse that agent.
fn main_program(me: &Path) -> Option<PathBuf> {
    let me = me.canonicalize().ok()?;
    let main = me.with_file_name("openvault");
    (me.ends_with("ov") && main.canonicalize().ok()? == main).then_some(main)
}

fn spawn_agent(v: &Vault, mk: &MetaKeys) -> Result<()> {
    let me = std::env::current_exe()?;
    if let Some(main) = main_program(&me) {
        if start_agent(&main, v, mk, Duration::from_secs(5)).is_ok() {
            return Ok(());
        }
    }
    start_agent(&me, v, mk, Duration::MAX)
}

fn start_agent(exe: &Path, v: &Vault, mk: &MetaKeys, limit: Duration) -> Result<()> {
    let mut cmd = Command::new(exe);
    // The agent gets a minimal environment: nothing secret, and no agent markers
    // from whoever started it (its audit entries describe the *requester*).
    cmd.env_clear();
    for k in [
        "PATH",
        "HOME",
        "OPENVAULT_RUNTIME_DIR",
        "XDG_RUNTIME_DIR",
        #[cfg(debug_assertions)]
        apns::TEST_SERVER,
    ] {
        if let Some(val) = std::env::var_os(k) {
            cmd.env(k, val);
        }
    }
    let mut child = cmd
        .arg("__agent")
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .context("could not start the session agent")?;
    let started = greet_agent(&mut child, exe, v, mk, limit);
    if started.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    started
}

fn greet_agent(
    child: &mut Child,
    exe: &Path,
    v: &Vault,
    mk: &MetaKeys,
    limit: Duration,
) -> Result<()> {
    // A script would run as its interpreter: tell it nothing.
    #[cfg(target_os = "macos")]
    if platform::process_path(child.id()).and_then(|p| p.canonicalize().ok())
        != exe.canonicalize().ok()
    {
        bail!("{} is not a program", exe.display());
    }
    #[cfg(not(target_os = "macos"))]
    let _ = exe;
    {
        let mut stdin = child.stdin.take().context("agent stdin")?;
        // Only the metadata key: names, never values.
        let msg = Zeroizing::new(format!("{}\n{}", v.home.display(), *mk.serialize()));
        stdin.write_all(msg.as_bytes())?;
    }
    let out = child.stdout.take().context("agent stdout")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(out.take(64)).read_line(&mut line);
        let _ = tx.send(line);
    });
    if rx.recv_timeout(limit).unwrap_or_default().trim() != "ready" {
        bail!("the session agent failed to start");
    }
    Ok(())
}

// ------------------------------------------------------------------ values

fn hex_keys(keys: &[(String, SecretBuf)]) -> Value {
    keys.iter()
        .map(|(n, k)| (n.clone(), Value::String(util::hex(k.as_bytes()))))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

fn parse_values(r: &Value, n: usize) -> Result<Vec<SecretBuf>> {
    let vals = r["values"].as_array().context("bad session response")?;
    if vals.len() != n {
        bail!("bad session response");
    }
    vals.iter()
        .map(|h| {
            vault::decode_hex_pub(h.as_str().unwrap_or_default())
                .map(SecretBuf::new)
                .context("bad session response")
        })
        .collect()
}

/// Store grants for items whose file keys a human just unlocked.
/// `cwd: None` makes them usable from any project (`openvault unlock`).
pub fn grant(
    v: &Vault,
    mk: &MetaKeys,
    vk: &x25519::Identity,
    names: &[String],
    cwd: Option<&Path>,
    ttl: Duration,
) -> Result<()> {
    let keys = file_keys(v, mk, vk, names)?;
    ensure_agent(v, mk)?.checked(&json!({
        "op": "grant", "keys": hex_keys(&keys), "cwd": cwd, "ttl": ttl.as_secs()
    }))?;
    Ok(())
}

fn file_keys(
    v: &Vault,
    mk: &MetaKeys,
    vk: &x25519::Identity,
    names: &[String],
) -> Result<Vec<(String, SecretBuf)>> {
    names
        .iter()
        .map(|n| Ok((n.clone(), v.file_key(mk, vk, n)?)))
        .collect()
}

/// After a human unlock at the Mac: refresh what the phone can approve.
pub fn sync_phone(v: &Vault, mk: &MetaKeys, vk: &x25519::Identity) {
    if let Err(e) = phone::sync(v, mk, vk) {
        eprintln!("openvault: warning: phone approval not updated: {e:#}");
    }
}

/// Decrypt `names` for use in `cwd`: with the root key from the environment,
/// else from live grants, else after a fresh approval at the Mac (Touch ID /
/// passphrase) or on the paired iPhone. `confirm` says that at least one item
/// must be approved for every single use.
pub fn values(
    v: &Vault,
    mk: &MetaKeys,
    names: &[String],
    cwd: &Path,
    confirm: bool,
) -> Result<(Vec<SecretBuf>, Auth)> {
    let env_key = std::env::var_os(unlock::ENV_IDENTITY).is_some()
        || (v.cfg.unlock == "passphrase" && std::env::var_os(unlock::ENV_PASSPHRASE).is_some());
    let read_all = |vk: &unlock::ValueKey| -> Result<Vec<SecretBuf>> {
        names
            .iter()
            .map(|n| v.read_value(mk, &vk.identity, n))
            .collect()
    };
    if env_key && !confirm {
        let live = std::env::var_os(unlock::ENV_IDENTITY)
            .is_none()
            .then(|| Client::connect(v))
            .flatten();
        if let Some(c) = live {
            let r = c.request(&request_msg(names, cwd, false, false))?;
            if r["ok"] == true {
                return Ok((parse_values(&r, names.len())?, Auth::Session));
            }
        }
        let vk = unlock::value_key(v, false)?;
        return Ok((read_all(&vk)?, vk.auth));
    }

    let has_phone = phone::load(v)?.is_some();
    let at_mac = can_prompt(v);
    let mut need = names.to_vec();
    // With a passphrase prompt in front of the user there is no need to wait
    // for the phone (and two prompts cannot share a terminal).
    let use_phone = has_phone && !(at_mac && v.cfg.unlock == "passphrase");
    let client = if use_phone {
        Some(ensure_agent(v, mk)?)
    } else {
        Client::connect(v)
    };
    if let Some(c) = client {
        let mut conn = c.open(&request_msg(names, cwd, use_phone, at_mac))?;
        let mut r = conn.read(Duration::from_secs(10))?;
        if let Some(id) = r["pending"].as_str() {
            r = wait_for_approval(&mut conn, id, &r, at_mac)?;
        }
        if r["ok"] == true {
            return Ok((parse_values(&r, names.len())?, Auth::Session));
        }
        match r["need"].as_array() {
            Some(n) => {
                need = n
                    .iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            }
            None => bail!("{}", error_text(&r)),
        }
        if let Some(why) = r["phone_error"].as_str() {
            eprintln!("openvault: the phone cannot approve this: {why}");
        }
    }

    // Approve here. This process then holds the value key for a moment.
    let vk = unlock::value_key(v, true)?;
    let out = read_all(&vk)?;
    sync_phone(v, mk, &vk.identity);
    let ttl = configured_ttl(v)?;
    let project = policy::find(cwd)?;
    let mut keep = Vec::new();
    for n in need {
        let m = v.read_meta(mk, &n)?.context("secret vanished")?;
        if !needs_confirm(&m, project.as_ref()) {
            keep.push(n);
        }
    }
    if !ttl.is_zero() && !keep.is_empty() {
        match grant(v, mk, &vk.identity, &keep, Some(cwd), ttl) {
            Ok(()) => eprintln!(
                "openvault: {} approved for {} (openvault lock to end early)",
                keep.join(", "),
                human(ttl)
            ),
            Err(e) => eprintln!(
                "openvault: warning: could not remember the approval ({e:#}); you will be asked again next time"
            ),
        }
    }
    Ok((out, vk.auth))
}

/// Could a human at this Mac be asked right now?
fn can_prompt(v: &Vault) -> bool {
    if std::env::var_os("OPENVAULT_NO_PROMPT").is_some() {
        return false;
    }
    match v.cfg.unlock.as_str() {
        "se" => unlock::se_available() && !screen_locked(),
        _ => util::stdin_is_tty(),
    }
}

fn request_msg(names: &[String], cwd: &Path, phone: bool, at_mac: bool) -> Value {
    let wait = std::env::var("OPENVAULT_PHONE_TIMEOUT")
        .ok()
        .and_then(|s| parse_duration(&s).ok())
        .unwrap_or(APPROVAL_TIMEOUT);
    json!({"op": "request", "names": names, "cwd": cwd, "phone": phone, "at_mac": at_mac, "wait": wait.as_secs()})
}

/// The request is on the phone. Offer Touch ID here at the same time (whichever
/// comes first wins) and wait for the agent's verdict.
fn wait_for_approval(conn: &mut Conn, id: &str, r: &Value, at_mac: bool) -> Result<Value> {
    let need: Vec<&str> = r["need"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    eprintln!(
        "openvault: waiting for approval of {}: open OpenVault on your iPhone{}",
        need.join(", "),
        if at_mac { ", or use Touch ID here" } else { "" }
    );
    let wait = Duration::from_secs(r["wait"].as_u64().unwrap_or(0) + 10);
    let mut child = if at_mac {
        spawn_touch_id(id, &need)
            .inspect_err(|e| eprintln!("openvault: warning: no Touch ID prompt: {e:#}"))
            .ok()
    } else {
        None
    };
    let res = conn.read(wait);
    if let Some(c) = &mut child {
        let here = matches!(&res, Ok(r) if r["by"] == "mac");
        if !here {
            // Take the Touch ID sheet (and age-plugin-se) down with it.
            platform::kill_group(c.id());
        }
        let _ = c.wait();
    }
    res
}

/// Touch ID runs in a child process in its own process group, so its prompt can
/// be withdrawn when the phone answers first.
fn spawn_touch_id(id: &str, names: &[&str]) -> Result<Child> {
    let mut c = Command::new(std::env::current_exe()?)
        .arg("__approve")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .process_group(0)
        .spawn()?;
    let mut msg = format!("{id}\n");
    for n in names {
        msg.push_str(n);
        msg.push('\n');
    }
    c.stdin.take().context("stdin")?.write_all(msg.as_bytes())?;
    Ok(c)
}

/// Body of the hidden `openvault __approve`: Touch ID for one pending request.
pub fn approve_pending() -> Result<()> {
    let mut input = String::new();
    std::io::stdin()
        .take(MAX_REQUEST)
        .read_to_string(&mut input)?;
    let mut lines = input.lines().map(String::from);
    let id = lines.next().context("request id")?;
    let names: Vec<String> = lines.collect();
    let v = Vault::open()?;
    let mk = unlock::meta_keys(&v)?;
    let ttl = configured_ttl(&v)?;
    let vk = unlock::value_key(&v, true)?;
    let keys = file_keys(&v, &mk, &vk.identity, &names)?;
    let c = Client::connect(&v).context("the session agent is gone")?;
    c.checked(&json!({"op": "approve", "id": id, "keys": hex_keys(&keys), "ttl": ttl.as_secs()}))?;
    sync_phone(&v, &mk, &vk.identity);
    Ok(())
}

pub fn human(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 && s.is_multiple_of(3600) {
        format!("{}h", s / 3600)
    } else if s >= 60 && s.is_multiple_of(60) {
        format!("{}m", s / 60)
    } else {
        format!("{s}s")
    }
}

// ------------------------------------------------------------------- state

/// Where a grant may be used.
#[derive(Clone, PartialEq, Debug)]
enum Scope {
    /// Any project (explicit `openvault unlock`).
    Any,
    /// The project rooted here; `None` for directories without a project file.
    Project(Option<PathBuf>),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum By {
    Mac,
    Phone,
}

impl By {
    fn label(self) -> &'static str {
        match self {
            By::Mac => "mac",
            By::Phone => "phone",
        }
    }
}

struct Grant {
    name: String,
    scope: Scope,
    by: By,
    key: SecretBuf,
    /// Both clocks: the monotonic one stops during sleep, the wall clock can be set.
    until: Instant,
    until_wall: SystemTime,
}

impl Grant {
    fn live(&self) -> bool {
        Instant::now() < self.until && SystemTime::now() < self.until_wall
    }
}

type Keys = HashMap<String, SecretBuf>;

enum Outcome {
    Approved(Keys, By),
    Denied(String),
}

struct Pending {
    id: String,
    /// Items that need approval, with their `confirm` flag.
    items: Vec<(String, bool)>,
    scope: Scope,
    deadline: Instant,
    max_ttl: u64,
    /// The exact request string shown on the phone, and its private key.
    request: String,
    key: phone::RequestKey,
    outcome: Option<Outcome>,
}

struct State {
    grants: Vec<Grant>,
    pending: Vec<Pending>,
    active: Instant,
}

impl State {
    fn new() -> Self {
        State {
            grants: vec![],
            pending: vec![],
            active: Instant::now(),
        }
    }

    fn find(&self, name: &str, project: &Option<PathBuf>) -> Option<&Grant> {
        self.grants.iter().find(|g| {
            g.name == name
                && g.live()
                && match &g.scope {
                    Scope::Any => true,
                    Scope::Project(p) => p == project,
                }
        })
    }

    fn add(&mut self, name: &str, scope: &Scope, by: By, key: &SecretBuf, ttl: Duration) {
        self.grants
            .retain(|g| !(g.name == name && &g.scope == scope && g.by == by));
        self.grants.push(Grant {
            name: name.into(),
            scope: scope.clone(),
            by,
            key: copy(key),
            until: Instant::now() + ttl,
            until_wall: SystemTime::now() + ttl,
        });
    }

    fn expire(&mut self) {
        self.grants.retain(Grant::live);
    }

    /// The screen locked: whoever approved at the Mac has left it. Phone grants stay.
    fn screen_locked(&mut self) -> Vec<String> {
        let mut gone = vec![];
        self.grants.retain(|g| {
            if g.by == By::Mac {
                gone.push(g.name.clone());
            }
            g.by != By::Mac
        });
        gone
    }

    /// Undecided, unexpired request by id.
    fn open_request(&mut self, id: &str) -> Result<&mut Pending> {
        self.pending
            .iter_mut()
            .find(|p| p.id == id && p.outcome.is_none() && Instant::now() < p.deadline)
            .context("no such request (already answered, expired or cancelled)")
    }

    /// Apply verified file keys to a pending request. All or nothing.
    /// `check` must confirm that a key really opens the named item.
    fn approve(
        &mut self,
        id: &str,
        mut keys: Keys,
        ttl: u64,
        by: By,
        check: &dyn Fn(&str, &SecretBuf) -> Result<()>,
    ) -> Result<Vec<String>> {
        let p = self.open_request(id)?;
        if ttl > p.max_ttl {
            bail!("the approved time is longer than this request allows");
        }
        if keys.len() != p.items.len() {
            bail!("the approval does not cover exactly the requested items");
        }
        for (n, _) in &p.items {
            let k = keys
                .get(n)
                .with_context(|| format!("the approval does not cover {n}"))?;
            check(n, k)?;
        }
        let (items, scope) = (p.items.clone(), p.scope.clone());
        let names = items.iter().map(|i| i.0.clone()).collect();
        if ttl > 0 {
            for (n, confirm) in &items {
                if !confirm {
                    self.add(n, &scope, by, &keys[n], Duration::from_secs(ttl));
                }
            }
        }
        self.open_request(id)?.outcome = Some(Outcome::Approved(std::mem::take(&mut keys), by));
        self.settle_covered();
        Ok(names)
    }

    /// Requests that a new grant already covers need no second answer.
    fn settle_covered(&mut self) {
        let mut done = vec![];
        for (i, p) in self.pending.iter().enumerate() {
            if p.outcome.is_some() {
                continue;
            }
            let Scope::Project(project) = &p.scope else {
                continue;
            };
            let found: Option<Vec<(&str, &Grant)>> = p
                .items
                .iter()
                .map(|(n, confirm)| {
                    (!confirm)
                        .then(|| self.find(n, project))
                        .flatten()
                        .map(|g| (n.as_str(), g))
                })
                .collect();
            if let Some(f) = found.filter(|f| !f.is_empty()) {
                let by = f[0].1.by;
                let keys = f.iter().map(|(n, g)| (n.to_string(), copy(&g.key)));
                done.push((i, Outcome::Approved(keys.collect(), by)));
            }
        }
        for (i, o) in done {
            self.pending[i].outcome = Some(o);
        }
    }
}

fn copy(k: &SecretBuf) -> SecretBuf {
    SecretBuf::new(k.as_bytes().to_vec())
}

fn needs_confirm(m: &Meta, project: Option<&policy::Project>) -> bool {
    m.needs_confirm(project.map(|p| p.confirm_tags.as_slice()).unwrap_or(&[]))
}

// ------------------------------------------------------------------- agent

struct Agent {
    v: Vault,
    mk: MetaKeys,
    socket: PathBuf,
    state: Mutex<State>,
    changed: Condvar,
    listening: AtomicBool,
    connections: AtomicUsize,
}

impl Agent {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn audit(&self, op: &str, refs: &[String], ok: bool, detail: String) {
        let _ = audit::record(&self.v.home, op, refs, ok, Some(detail), "session");
    }

    fn shutdown(&self, why: &str) -> ! {
        let _ = std::fs::remove_file(&self.socket);
        // Dropping zeroizes and munlocks every key.
        let mut st = self.state();
        let names: Vec<String> = st.grants.drain(..).map(|g| g.name).collect();
        let open = st.pending.drain(..).filter(|p| p.outcome.is_none());
        let open: Vec<String> = open.flat_map(|p| p.items).map(|i| i.0).collect();
        if !names.is_empty() {
            self.audit("grants-end", &names, true, why.into());
        }
        if !open.is_empty() {
            self.audit("deny", &open, false, format!("cancelled: {why}"));
        }
        std::process::exit(0)
    }

    /// Policy, scope and `confirm` for one item, decided here and not by the client.
    fn authorize(&self, name: &str, cwd: &Path) -> Result<(Meta, Option<PathBuf>, bool)> {
        names::validate(name)?;
        let meta = self
            .v
            .read_meta(&self.mk, name)?
            .with_context(|| format!("no secret named {name}"))?;
        let project = policy::find(cwd)?;
        run::check_access(&meta, project.as_ref(), cwd)?;
        let confirm = needs_confirm(&meta, project.as_ref());
        Ok((meta, project.map(|p| p.root), confirm))
    }

    fn check_key(&self, name: &str, key: &SecretBuf) -> Result<()> {
        self.v
            .read_value_with_file_key(&self.mk, key.as_bytes(), name)
            .map(drop)
            .with_context(|| format!("the approval does not open {name}"))
    }
}

/// Body of the hidden `openvault __agent` subcommand.
pub fn serve_agent() -> Result<()> {
    platform::ignore_hangup();
    platform::ignore_terminal_signals();
    let mut input = Zeroizing::new(String::new());
    std::io::stdin().take(4096).read_to_string(&mut input)?;
    let (home, mk) = input.split_once('\n').context("home")?;
    let v = Vault::open_at(Path::new(home))?;
    let mk = MetaKeys::parse(mk)?;
    drop(input);

    let dir = runtime_dir();
    util::create_private_dir(&dir)?;
    platform::check_private(&dir, "session directory")?;
    let sock = socket_path(&v);
    if sock.exists() {
        if UnixStream::connect(&sock).is_ok() {
            bail!("a session agent is already running");
        }
        std::fs::remove_file(&sock)?;
    }
    let listener = UnixListener::bind(&sock)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
    }
    let agent = Arc::new(Agent {
        v,
        mk,
        socket: sock,
        state: Mutex::new(State::new()),
        changed: Condvar::new(),
        listening: AtomicBool::new(false),
        connections: AtomicUsize::new(0),
    });
    {
        let mut out = std::io::stdout().lock();
        out.write_all(b"ready\n")?;
        out.flush()?;
    }
    let a = Arc::clone(&agent);
    std::thread::spawn(move || watchdog(&a));

    let me = platform::euid();
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let Ok((uid, pid)) = platform::peer_credentials(stream.as_raw_fd()) else {
            continue;
        };
        if authorize_peer(uid, me).is_err() {
            agent.audit(
                "session",
                &[],
                false,
                format!("rejected connection from uid {uid}"),
            );
            continue;
        }
        if agent.connections.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            continue;
        }
        agent.connections.fetch_add(1, Ordering::SeqCst);
        let a = Arc::clone(&agent);
        std::thread::spawn(move || {
            handle(&a, &stream, pid);
            a.connections.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

/// The requesting process and its ancestors, e.g. `openvault < zsh < claude`.
fn describe(pid: Option<u32>) -> String {
    let mut chain = vec![];
    let mut cur = pid;
    while let Some(p) = cur.filter(|p| *p > 1 && chain.len() < 5) {
        chain.push(platform::process_name(p).unwrap_or_else(|| "?".into()));
        cur = platform::parent_of(p);
    }
    phone::clean_label(&chain.join(" < "), 160)
}

fn send(mut stream: &UnixStream, resp: &Value) -> bool {
    let mut out = Zeroizing::new(serde_json::to_vec(resp).unwrap_or_default());
    out.push(b'\n');
    stream.write_all(&out).is_ok()
}

fn refuse(e: &anyhow::Error) -> Value {
    json!({"ok": false, "error": format!("{e:#}")})
}

fn handle(a: &Arc<Agent>, stream: &UnixStream, pid: Option<u32>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut line = Zeroizing::new(String::new());
    if BufReader::new(stream.take(MAX_REQUEST))
        .read_line(&mut line)
        .is_err()
    {
        return;
    }
    let Ok(req) = serde_json::from_str::<Value>(&line) else {
        return;
    };
    let who = format!(
        "pid {} ({})",
        pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into()),
        describe(pid)
    );
    match req["op"].as_str() {
        Some("status") => {
            let mut st = a.state();
            st.expire();
            let grants: Vec<Value> = st
                .grants
                .iter()
                .map(|g| {
                    let project = match &g.scope {
                        Scope::Any => json!("*"),
                        Scope::Project(p) => json!(p),
                    };
                    let left = g.until.saturating_duration_since(Instant::now());
                    json!({"name": g.name, "project": project, "expires_in": left.as_secs(), "via": g.by.label()})
                })
                .collect();
            drop(st);
            send(stream, &json!({"ok": true, "grants": grants}));
        }
        Some("lock") => {
            a.audit("lock", &[], true, format!("by {who}"));
            send(stream, &json!({"ok": true}));
            a.shutdown("locked");
        }
        Some("request") => {
            let names: Vec<String> = req["names"]
                .as_array()
                .map(|n| {
                    n.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let resp = request(a, stream, &req, &names, &who, pid).unwrap_or_else(|e| {
                a.audit("session-read", &names, false, format!("for {who}: {e:#}"));
                refuse(&e)
            });
            send(stream, &resp);
        }
        Some("grant") => {
            let (names, res) = local_grant(a, &req, &who);
            if let Err(e) = &res {
                a.audit("grant", &names, false, format!("for {who}: {e:#}"));
            }
            send(
                stream,
                &res.map_or_else(|e| refuse(&e), |_| json!({"ok": true})),
            );
        }
        Some("approve") => {
            let res = local_approve(a, &req);
            if let Err(e) = &res {
                a.audit("grant", &[], false, format!("for {who}: {e:#}"));
            }
            send(
                stream,
                &res.map_or_else(|e| refuse(&e), |_| json!({"ok": true})),
            );
        }
        _ => {
            send(
                stream,
                &json!({"ok": false, "error": "unknown request; if you just updated openvault, run `openvault lock` once"}),
            );
        }
    }
}

fn parse_keys(req: &Value) -> Result<Keys> {
    let m = req["keys"].as_object().context("no keys")?;
    if m.is_empty() || m.len() > 100_000 {
        bail!("bad request");
    }
    m.iter()
        .map(|(n, k)| {
            let k = k
                .as_str()
                .and_then(vault::decode_hex_pub)
                .context("bad key")?;
            Ok((n.clone(), SecretBuf::new(k)))
        })
        .collect()
}

/// Install grants for items unlocked at the Mac. The proof is the file keys.
fn local_grant(a: &Agent, req: &Value, who: &str) -> (Vec<String>, Result<()>) {
    let keys = match parse_keys(req) {
        Ok(k) => k,
        Err(e) => return (vec![], Err(e)),
    };
    let mut names: Vec<String> = keys.keys().cloned().collect();
    names.sort();
    let res = (|| {
        let ttl = Duration::from_secs(req["ttl"].as_u64().context("ttl")?);
        if ttl.is_zero() || ttl > MAX_TTL {
            bail!("bad grant length");
        }
        let cwd = req["cwd"]
            .as_str()
            .map(|d| Path::new(d).canonicalize().context("cwd"))
            .transpose()?;
        let mut scoped = vec![];
        for n in &names {
            let (confirm, scope) = match &cwd {
                Some(d) => {
                    let (_, project, confirm) = a.authorize(n, d)?;
                    (confirm, Scope::Project(project))
                }
                None => {
                    let m = a.v.read_meta(&a.mk, n)?.context("no such secret")?;
                    (needs_confirm(&m, None), Scope::Any)
                }
            };
            if confirm {
                bail!("{n} is tagged `confirm`: it needs a fresh approval every time");
            }
            a.check_key(n, &keys[n])?;
            scoped.push((n, scope));
        }
        let mut st = a.state();
        for (n, scope) in &scoped {
            st.add(n, scope, By::Mac, &keys[*n], ttl);
        }
        st.settle_covered();
        drop(st);
        a.changed.notify_all();
        a.audit(
            "grant",
            &names,
            true,
            format!("at the Mac for {}, for {who}", human(ttl)),
        );
        Ok(())
    })();
    (names, res)
}

/// Touch ID answered a request that is also waiting on the phone.
fn local_approve(a: &Agent, req: &Value) -> Result<()> {
    let id = req["id"].as_str().context("id")?;
    let keys = parse_keys(req)?;
    let ttl = req["ttl"].as_u64().context("ttl")?.min(MAX_TTL.as_secs());
    let mut st = a.state();
    let ttl = ttl.min(st.open_request(id)?.max_ttl);
    let names = st.approve(id, keys, ttl, By::Mac, &|n, k| a.check_key(n, k))?;
    drop(st);
    a.changed.notify_all();
    a.audit(
        "grant",
        &names,
        true,
        format!("at the Mac for {}", window(ttl)),
    );
    Ok(())
}

fn window(ttl: u64) -> String {
    if ttl == 0 {
        "this use only".into()
    } else {
        human(Duration::from_secs(ttl))
    }
}

/// Serve a request from grants, or put it on the phone and wait.
fn request(
    a: &Arc<Agent>,
    stream: &UnixStream,
    req: &Value,
    names: &[String],
    who: &str,
    pid: Option<u32>,
) -> Result<Value> {
    if names.is_empty() || names.len() > MAX_NAMES {
        bail!("bad request");
    }
    let cwd = PathBuf::from(req["cwd"].as_str().context("cwd is required")?);
    if !cwd.is_absolute() {
        bail!("cwd must be absolute");
    }
    let cwd = cwd.canonicalize().context("cwd")?;
    let mut project = None;
    let mut need: Vec<(Meta, bool)> = vec![];
    let mut have = Keys::new();
    {
        let mut checked = vec![];
        for n in names {
            let (meta, root, confirm) = a.authorize(n, &cwd)?;
            project = root;
            checked.push((meta, confirm));
        }
        let st = a.state();
        for (meta, confirm) in checked {
            // A grant for a value that was replaced since (here or on another Mac)
            // is worth nothing: ask again.
            let live = |g: &&Grant| !confirm && a.check_key(&meta.name, &g.key).is_ok();
            match st.find(&meta.name, &project).filter(live) {
                Some(g) => {
                    have.insert(meta.name, copy(&g.key));
                }
                None if need.iter().any(|(m, _)| m.name == meta.name) => {}
                None => need.push((meta, confirm)),
            }
        }
    }
    let mut by = None;
    if !need.is_empty() {
        let want = json!(need.iter().map(|(m, _)| &m.name).collect::<Vec<_>>());
        let not_granted = |phone_error: Option<String>| {
            let confirm = need.iter().any(|(_, c)| *c);
            let why = if confirm {
                "tagged `confirm`: a fresh Touch ID or phone approval is required every time"
            } else {
                "a fresh Touch ID or phone approval is required"
            };
            a.audit(
                "session-read",
                names,
                false,
                format!("for {who}: not approved yet"),
            );
            json!({"ok": false, "need": want, "error": format!("{want}: {why}"), "phone_error": phone_error})
        };
        if req["phone"] != true {
            return Ok(not_granted(None));
        }
        let p = match new_request(a, &need, &project, req, pid) {
            Ok(p) => p,
            // Touch ID can still do it; without that the reason is the answer.
            Err(e) if req["at_mac"] == true => return Ok(not_granted(Some(format!("{e:#}")))),
            Err(e) => return Err(e),
        };
        let (id, deadline) = (p.id.clone(), p.deadline);
        {
            let mut st = a.state();
            if st.pending.len() >= MAX_PENDING {
                bail!("too many requests are waiting for approval already");
            }
            st.pending.push(p);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        send(
            stream,
            &json!({"pending": id, "need": want, "wait": left.as_secs()}),
        );
        listen_for_phone(a);
        let (keys, b) = wait_for_outcome(a, stream, &id, deadline).inspect_err(|e| {
            let refs: Vec<String> = need.iter().map(|(m, _)| m.name.clone()).collect();
            a.audit("deny", &refs, false, format!("for {who}: {e:#}"));
        })?;
        by = Some(b.label());
        have.extend(keys);
    }
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        let val =
            a.v.read_value_with_file_key(&a.mk, have[n].as_bytes(), n)
                .context("the secret changed since it was approved; approve it again")?;
        out.push(Value::String(util::hex(val.as_bytes())));
    }
    a.audit("session-read", names, true, format!("for {who}"));
    a.state().active = Instant::now();
    Ok(json!({"ok": true, "values": out, "by": by}))
}

/// Build the request for the phone. Fails if the phone cannot approve it.
fn new_request(
    a: &Agent,
    need: &[(Meta, bool)],
    project: &Option<PathBuf>,
    req: &Value,
    pid: Option<u32>,
) -> Result<Pending> {
    if need.len() > phone::MAX_ITEMS {
        bail!("more than {} secrets at once", phone::MAX_ITEMS);
    }
    let mut items = vec![];
    for (m, confirm) in need {
        let w = phone::current_wrap(&a.v, &a.mk, m).with_context(|| {
            format!(
                "{} is new or changed since the last Touch ID at the Mac; approve it once there (or run `openvault phone sync`)",
                m.name
            )
        })?;
        items.push(phone::Item {
            name: m.name.clone(),
            confirm: w.confirm,
            once: *confirm,
            enc: w.enc,
            ct: w.ct,
        });
    }
    // vault.json decides, not the requester's environment.
    let ttl = match &a.v.cfg.session_ttl {
        Some(s) => parse_duration(s)?,
        None => DEFAULT_TTL,
    };
    let only_once = ttl.is_zero() || need.iter().all(|(_, c)| *c);
    let max_ttl = if only_once {
        0
    } else {
        phone::MAX_TTL.as_secs()
    };
    let wait = Duration::from_secs(
        req["wait"]
            .as_u64()
            .unwrap_or(APPROVAL_TIMEOUT.as_secs())
            .clamp(1, 900),
    );
    let (key, eph) = phone::request_key();
    let now = util::unix_now();
    let r = phone::Request {
        v: 1,
        id: util::random_hex(16),
        vault: a.v.cfg.id.clone(),
        eph,
        items,
        default_ttl: ttl.as_secs().min(max_ttl),
        max_ttl,
        project: project
            .as_ref()
            .map(|p| phone::clean_label(&p.display().to_string(), 200)),
        process: describe(pid),
        created: now,
        expires: now + wait.as_secs(),
    };
    Ok(Pending {
        id: r.id.clone(),
        items: need.iter().map(|(m, c)| (m.name.clone(), *c)).collect(),
        scope: Scope::Project(project.clone()),
        deadline: Instant::now() + wait,
        max_ttl,
        request: serde_json::to_string(&r)?,
        key,
        outcome: None,
    })
}

/// Did the other side close the connection? (It never sends a second line.)
fn hung_up(mut s: &UnixStream) -> bool {
    let _ = s.set_nonblocking(true);
    let gone =
        !matches!(s.read(&mut [0u8; 1]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock);
    let _ = s.set_nonblocking(false);
    gone
}

/// Fails closed: denial, timeout and a vanished requester are all errors.
fn wait_for_outcome(
    a: &Agent,
    stream: &UnixStream,
    id: &str,
    deadline: Instant,
) -> Result<(Keys, By)> {
    let mut st = a.state();
    loop {
        let i = st
            .pending
            .iter()
            .position(|p| p.id == id)
            .context("the request is gone")?;
        let failed = if st.pending[i].outcome.is_some() {
            None
        } else if Instant::now() >= deadline {
            Some("nobody approved it in time")
        } else if hung_up(stream) {
            Some("the requester went away")
        } else {
            st = a
                .changed
                .wait_timeout(st, Duration::from_millis(500))
                .unwrap_or_else(|e| e.into_inner())
                .0;
            continue;
        };
        let p = st.pending.swap_remove(i);
        st.active = Instant::now();
        return match (p.outcome, failed) {
            (Some(Outcome::Approved(k, by)), _) => Ok((k, by)),
            (Some(Outcome::Denied(why)), _) => bail!(why),
            (None, why) => bail!(why.unwrap_or("not approved")),
        };
    }
}

// ------------------------------------------------------------- phone side

/// Listen on the tailnet address, but only while something waits for the phone.
fn listen_for_phone(a: &Arc<Agent>) {
    if a.listening.swap(true, Ordering::SeqCst) {
        return;
    }
    let a = Arc::clone(a);
    std::thread::spawn(move || {
        let waiting = || !a.state().pending.is_empty();
        let notified = Mutex::new(std::collections::HashSet::new());
        while waiting() {
            // Unpaired meanwhile, or the address is not up (yet): try again.
            let listener = phone::load(&a.v)
                .ok()
                .flatten()
                .and_then(|rec| Some((TcpListener::bind(rec.addr).ok()?, rec)));
            let Some((l, rec)) = listener else {
                std::thread::sleep(Duration::from_millis(500));
                continue;
            };
            // Linger a moment so the phone hears back about its last answer.
            let last = Mutex::new(Instant::now());
            let stop = || {
                let mut last = last.lock().unwrap_or_else(|e| e.into_inner());
                if waiting() {
                    *last = Instant::now();
                    let mut seen = notified.lock().unwrap_or_else(|e| e.into_inner());
                    notify(&a, &rec, &mut seen);
                }
                last.elapsed() > Duration::from_secs(2)
            };
            let on_msg = |m| from_phone(&a, &rec, &m);
            let _ = phone::serve(&l, &rec.pair_key, &a.v.cfg.id, &stop, &on_msg);
        }
        a.listening.store(false, Ordering::SeqCst);
        // A request may have arrived between the last check and the flag.
        if waiting() {
            listen_for_phone(&a);
        }
    });
}

/// Tell the owner that something new is waiting: a push to the phone and/or their
/// own command. Neither can answer the request, and nobody waits for them.
fn notify(a: &Arc<Agent>, rec: &phone::Record, seen: &mut std::collections::HashSet<String>) {
    let mut fresh = None;
    for p in a.state().pending.iter().filter(|p| p.outcome.is_none()) {
        if seen.insert(p.id.clone()) {
            fresh = Some((p.id.clone(), p.deadline));
        }
    }
    let Some((id, deadline)) = fresh else { return };
    let (agent, phone) = (Arc::clone(a), rec.sign_pk.clone());
    let tag = phone::push_tag(&rec.pair_key);
    std::thread::spawn(move || {
        let left = deadline.saturating_duration_since(Instant::now());
        let until = util::unix_now() + left.as_secs();
        if let Err(e) = apns::wake(&agent.v, &phone, &tag, &id, until) {
            agent.audit("push", &[], false, format!("{e:#}"));
        }
    });
    let Some(cmd) = &rec.notify else { return };
    if let Ok(mut c) = Command::new("/bin/sh")
        .args(["-c", cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
    {
        std::thread::spawn(move || c.wait());
    }
}

/// One authenticated message from the paired phone.
fn from_phone(a: &Agent, rec: &phone::Record, m: &Value) -> Value {
    let id = m["id"].as_str().unwrap_or_default();
    match m["op"].as_str() {
        Some("pending") => {
            match apns::remember(&a.v, &rec.sign_pk, &m["push"]) {
                Ok(true) => a.audit("push-address", &[], true, "from the phone".into()),
                Ok(false) => {}
                Err(e) => a.audit("push-address", &[], false, format!("{e:#}")),
            }
            let st = a.state();
            let open = st
                .pending
                .iter()
                .filter(|p| p.outcome.is_none() && Instant::now() < p.deadline);
            let requests = open.map(|p| &p.request).collect::<Vec<_>>();
            json!({"ok": true, "requests": requests, "name": phone::computer_name()})
        }
        Some("deny") => {
            let mut st = a.state();
            match st.open_request(id) {
                Ok(p) => {
                    p.outcome = Some(Outcome::Denied("denied on the phone".into()));
                    drop(st);
                    a.changed.notify_all();
                    json!({"ok": true})
                }
                Err(e) => refuse(&e),
            }
        }
        Some("approve") => {
            let mut st = a.state();
            let known = st.open_request(id).is_ok();
            let res = (|| {
                let p = st.open_request(id)?;
                let ap = phone::open_approval(&rec.sign_pk, &p.key, &p.request, m)?;
                if ap.keys.len() != p.items.len() {
                    bail!("the approval does not cover exactly the requested items");
                }
                let keys = p.items.iter().map(|i| i.0.clone()).zip(ap.keys).collect();
                st.approve(id, keys, ap.ttl, By::Phone, &|n, k| a.check_key(n, k))
                    .map(|n| (n, ap.ttl))
            })();
            drop(st);
            match res {
                Ok((names, ttl)) => {
                    a.changed.notify_all();
                    let how = format!("on the phone ({}) for {}", rec.device, window(ttl));
                    a.audit("grant", &names, true, how);
                    json!({"ok": true})
                }
                Err(e) => {
                    if known {
                        a.audit(
                            "grant",
                            &[],
                            false,
                            format!("phone approval rejected: {e:#}"),
                        );
                    }
                    refuse(&e)
                }
            }
        }
        _ => json!({"ok": false, "error": "unknown request"}),
    }
}

/// End grants on TTL expiry, system sleep and (macOS) screen lock, and the
/// agent itself once it has nothing left to remember.
fn watchdog(a: &Agent) {
    let mut last_mono = Instant::now();
    let mut last_wall = SystemTime::now();
    let mut tick = 0u64;
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let now = Instant::now();
        // The monotonic clock stops while the machine sleeps; the wall clock does not.
        let wall = SystemTime::now();
        let wall_dt = wall.duration_since(last_wall).unwrap_or_default();
        let mono_dt = now.duration_since(last_mono);
        if wall_dt > mono_dt + Duration::from_secs(10) {
            a.shutdown("the machine slept");
        }
        last_mono = now;
        last_wall = wall;
        tick += 1;
        if !a.socket.exists() {
            a.shutdown("socket removed");
        }
        let mut st = a.state();
        st.expire();
        if !st.grants.is_empty() || !st.pending.is_empty() {
            st.active = now;
        }
        let idle = now.duration_since(st.active) > IDLE_EXIT;
        let at_mac = st.grants.iter().any(|g| g.by == By::Mac);
        drop(st);
        if idle && !a.listening.load(Ordering::SeqCst) {
            a.shutdown("idle");
        }
        if tick.is_multiple_of(6) && at_mac && screen_locked() {
            let gone = a.state().screen_locked();
            a.audit("grants-end", &gone, true, "the screen locked".into());
        }
    }
}

#[cfg(target_os = "macos")]
fn screen_locked() -> bool {
    let Ok(out) = Command::new("/usr/sbin/ioreg")
        .args(["-n", "Root", "-d1", "-a"])
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let flag = |key: &str| {
        text.find(&format!("<key>{key}</key>"))
            .map(|i| {
                text[i..]
                    .lines()
                    .nth(1)
                    .unwrap_or_default()
                    .contains("<true/>")
            })
            .unwrap_or(false)
    };
    flag("IOConsoleLocked") || flag("CGSSessionScreenIsLocked")
}

#[cfg(not(target_os = "macos"))]
fn screen_locked() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("90").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_duration("0").unwrap(), Duration::ZERO);
        assert!(parse_duration("25h").is_err());
        assert!(parse_duration("abc").is_err());
        assert_eq!(human(Duration::from_secs(900)), "15m");
    }

    fn state_with(items: &[(&str, bool)], max_ttl: u64) -> State {
        let mut st = State::new();
        st.pending.push(Pending {
            id: "r1".into(),
            items: items.iter().map(|(n, c)| (n.to_string(), *c)).collect(),
            scope: Scope::Project(None),
            deadline: Instant::now() + Duration::from_secs(60),
            max_ttl,
            request: String::new(),
            key: phone::request_key().0,
            outcome: None,
        });
        st
    }

    fn keys(names: &[&str]) -> Keys {
        names
            .iter()
            .map(|n| (n.to_string(), SecretBuf::new(vec![1; 16])))
            .collect()
    }

    #[test]
    fn grants_are_per_item_and_project() {
        let mut st = State::new();
        let k = SecretBuf::new(vec![1; 16]);
        let (p, q) = (Some(PathBuf::from("/p")), Some(PathBuf::from("/q")));
        let min = Duration::from_secs(60);
        st.add("a/b", &Scope::Project(p.clone()), By::Phone, &k, min);
        assert!(st.find("a/b", &p).is_some());
        assert!(st.find("a/c", &p).is_none());
        assert!(st.find("a/b", &q).is_none());
        assert!(st.find("a/b", &None).is_none());
        st.add("x/y", &Scope::Any, By::Mac, &k, min);
        assert!(st.find("x/y", &q).is_some() && st.find("x/y", &None).is_some());
        st.add("z/z", &Scope::Any, By::Mac, &k, Duration::ZERO);
        assert!(st.find("z/z", &p).is_none(), "expired");
    }

    #[test]
    fn screen_lock_ends_mac_grants_but_not_phone_grants() {
        let mut st = State::new();
        let k = SecretBuf::new(vec![1; 16]);
        let min = Duration::from_secs(60);
        st.add("a/b", &Scope::Any, By::Phone, &k, min);
        st.add("c/d", &Scope::Any, By::Mac, &k, min);
        assert_eq!(st.screen_locked(), ["c/d"]);
        assert!(st.find("a/b", &None).is_some());
        assert!(st.find("c/d", &None).is_none());
    }

    #[test]
    fn approval_must_match_items_ttl_and_keys() {
        let ok = |_: &str, _: &SecretBuf| Ok(());
        let mut st = state_with(&[("a/b", false), ("p/q", true)], 100);
        let both = || keys(&["a/b", "p/q"]);
        assert!(st.approve("r2", both(), 10, By::Phone, &ok).is_err());
        assert!(st.approve("r1", both(), 101, By::Phone, &ok).is_err());
        assert!(st
            .approve("r1", keys(&["a/b"]), 10, By::Phone, &ok)
            .is_err());
        let extra = keys(&["a/b", "z/z"]);
        assert!(st.approve("r1", extra, 10, By::Phone, &ok).is_err());
        let bad = |_: &str, _: &SecretBuf| bail!("does not open");
        assert!(st.approve("r1", both(), 10, By::Phone, &bad).is_err());
        assert!(st.grants.is_empty());
        st.approve("r1", both(), 10, By::Phone, &ok).unwrap();
        assert!(st.find("a/b", &None).is_some());
        assert!(st.find("p/q", &None).is_none(), "confirm is never stored");
        assert!(
            st.approve("r1", both(), 10, By::Phone, &ok).is_err(),
            "twice"
        );
    }

    #[test]
    fn expired_requests_cannot_be_approved() {
        let mut st = state_with(&[("a/b", false)], 100);
        st.pending[0].deadline = Instant::now();
        assert!(st
            .approve("r1", keys(&["a/b"]), 10, By::Phone, &|_, _| Ok(()))
            .is_err());
    }

    #[test]
    fn peer_uid_must_match() {
        assert!(authorize_peer(501, 501).is_ok());
        assert!(authorize_peer(0, 501).is_err());
        assert!(authorize_peer(502, 501).is_err());
    }

    #[test]
    fn peer_credentials_of_a_socketpair_are_ours() {
        let (a, _b) = UnixStream::pair().unwrap();
        let (uid, pid) = platform::peer_credentials(a.as_raw_fd()).unwrap();
        assert_eq!(uid, platform::euid());
        assert_eq!(pid, Some(std::process::id()));
    }
}
