//! Push notifications for the paired iPhone, sent by this Mac straight to Apple.
//!
//! A push only wakes the owner: it says that *something* is waiting and carries
//! the random id of the request, so the app can open it. The request itself still
//! comes over the paired channel ([`crate::phone`]) and is approved with Face ID.
//! Whoever controls the push gains nothing but the ability to ring the phone.
//!
//! * The APNs signing key is in this Mac's login Keychain, like the metadata key:
//!   readable by openvault without a prompt, never in a file, never synced.
//! * The phone's push address (`phone/push.json`) comes from the app over the
//!   paired channel, is refreshed whenever the app talks to this Mac, and is
//!   deleted with the pairing.
//! * HTTP/2 is done by macOS's own curl. Everything goes to it through stdin, so
//!   nothing shows up in process arguments.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::DecodePrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::util;
use crate::vault::{decode_hex_pub as unhex, Vault};

/// Apple wants a token reused for at least 20 minutes and refuses it after 60.
const TOKEN_AGE: u64 = 50 * 60;

/// Debug builds only: URL of a fake APNs server. Keys then live in the (temporary)
/// vault directory, so tests never touch the Keychain or Apple.
#[cfg(debug_assertions)]
pub const TEST_SERVER: &str = "OPENVAULT_TEST_APNS";

fn test_server() -> Option<String> {
    #[cfg(debug_assertions)]
    return std::env::var(TEST_SERVER).ok();
    #[cfg(not(debug_assertions))]
    None
}

// ---------------------------------------------------------------- Keychain

/// Per vault: a signing key and its current provider token, and optionally a
/// second pair for production only (`phone push --production`). Apple limits a key
/// for one app to one of its two push services.
#[derive(Clone, Copy)]
// Only the Keychain reads which one, and that is macOS.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
enum Slot {
    Key { production: bool },
    Token { production: bool },
}

#[cfg(target_os = "macos")]
mod keychain {
    use super::*;
    use security_framework::passwords as kc;

    const SERVICE: &str = "openvault.apns";
    const NOT_FOUND: i32 = -25300; // errSecItemNotFound

    fn account(v: &Vault, s: Slot) -> String {
        let (production, suffix) = match s {
            Slot::Key { production } => (production, ""),
            Slot::Token { production } => (production, ".token"),
        };
        let env = if production { ".production" } else { "" };
        format!("{}{env}{suffix}", v.cfg.id)
    }

    fn test_file(v: &Vault, s: Slot) -> Option<PathBuf> {
        test_server().map(|_| v.home.join(format!("test-apns-{}", account(v, s))))
    }

    pub fn get(v: &Vault, s: Slot) -> Result<Option<Zeroizing<String>>> {
        if let Some(p) = test_file(v, s) {
            return Ok(fs::read_to_string(p).ok().map(Zeroizing::new));
        }
        match kc::generic_password(kc::PasswordOptions::new_generic_password(
            SERVICE,
            &account(v, s),
        )) {
            Ok(b) => Ok(String::from_utf8(b).ok().map(Zeroizing::new)),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(e).context("cannot read the APNs key from the login Keychain"),
        }
    }

    /// Creates the item or updates it in place. In place, because only the very
    /// build that made an item may delete it without macOS asking; any build with
    /// the same signature may rewrite it.
    pub fn set(v: &Vault, s: Slot, data: &str) -> Result<()> {
        if let Some(p) = test_file(v, s) {
            return Ok(util::write_atomic(&p, data.as_bytes())?);
        }
        kc::set_generic_password(SERVICE, &account(v, s), data.as_bytes())
            .context("cannot write to the login Keychain")
    }

    pub fn delete(v: &Vault, s: Slot) -> Result<()> {
        if let Some(p) = test_file(v, s) {
            let _ = fs::remove_file(p);
            return Ok(());
        }
        match kc::delete_generic_password(SERVICE, &account(v, s)) {
            Err(e) if e.code() != NOT_FOUND => {
                Err(e).context("cannot delete the APNs key from the login Keychain")
            }
            _ => Ok(()),
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod keychain {
    use super::*;

    pub fn get(_: &Vault, _: Slot) -> Result<Option<Zeroizing<String>>> {
        Ok(None)
    }
    pub fn set(_: &Vault, _: Slot, _: &str) -> Result<()> {
        bail!("push notifications are only available on macOS")
    }
    pub fn delete(_: &Vault, _: Slot) -> Result<()> {
        Ok(())
    }
}

// ------------------------------------------------------------- signing key

/// Key id, team id and the private key (X9.63, hex), one per line.
fn parse_key(pem: &str, key_id: &str, team_id: &str) -> Result<Zeroizing<String>> {
    for (what, id) in [("key", key_id), ("team", team_id)] {
        if id.len() != 10 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            bail!("the {what} id must be 10 letters and digits");
        }
    }
    let k = p256::SecretKey::from_pkcs8_pem(pem.trim())
        .ok()
        .context("this is not an APNs signing key (.p8)")?;
    let public = util::hex(k.public_key().to_encoded_point(false).as_bytes());
    let secret = Zeroizing::new(k.to_bytes());
    let secret = Zeroizing::new(util::hex(secret.as_slice()));
    Ok(Zeroizing::new(format!(
        "{key_id}\n{team_id}\n{public}{}",
        *secret
    )))
}

pub fn import_key(
    v: &Vault,
    file: &Path,
    key_id: &str,
    team_id: &str,
    production: bool,
) -> Result<()> {
    let mut pem = Zeroizing::new(String::with_capacity(16 * 1024));
    fs::File::open(file)
        .and_then(|f| f.take(16 * 1024).read_to_string(&mut pem))
        .with_context(|| format!("cannot read {}", file.display()))?;
    let key = parse_key(&pem, key_id, team_id)?;
    // A person is here, so replace the item: updating would keep the old one's access
    // list, whoever made it. A new item trusts only this program.
    keychain::delete(v, Slot::Key { production })?;
    keychain::set(v, Slot::Key { production }, &key)?;
    // The same for the token: a planted one would keep its access list.
    keychain::delete(v, Slot::Token { production })?;
    drop_token(v, production)
}

/// Make the cached token unusable without deleting it, which an agent of a newer
/// build could not do quietly.
fn drop_token(v: &Vault, production: bool) -> Result<()> {
    keychain::set(v, Slot::Token { production }, "")
}

pub fn has_key(v: &Vault) -> Result<bool> {
    Ok(keychain::get(v, Slot::Key { production: false })?.is_some()
        || keychain::get(v, Slot::Key { production: true })?.is_some())
}

pub fn forget_key(v: &Vault) -> Result<()> {
    for production in [false, true] {
        keychain::delete(v, Slot::Key { production })?;
        keychain::delete(v, Slot::Token { production })?;
    }
    Ok(())
}

/// The key for the push service the app is on, and whether it is the
/// production-only one. The other key serves development, and production too
/// while there is no production-only key.
fn key_for(v: &Vault, env: &str) -> Result<Option<(Zeroizing<String>, bool)>> {
    if env == "production" {
        if let Some(k) = keychain::get(v, Slot::Key { production: true })? {
            return Ok(Some((k, true)));
        }
    }
    Ok(keychain::get(v, Slot::Key { production: false })?.map(|k| (k, false)))
}

#[cfg(target_os = "macos")]
fn sign(key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let der = crate::platform::sign_p256(key, msg)?;
    let sig = p256::ecdsa::Signature::from_der(&der).context("bad signature")?;
    Ok(sig.to_bytes().to_vec())
}

#[cfg(not(target_os = "macos"))]
fn sign(_: &[u8], _: &[u8]) -> Result<Vec<u8>> {
    bail!("push notifications are only available on macOS")
}

/// The JSON web token that authorizes this Mac at APNs.
fn make_token(key: &str, now: u64) -> Result<Zeroizing<String>> {
    let mut l = key.lines();
    let (Some(kid), Some(team), Some(k)) = (l.next(), l.next(), l.next()) else {
        bail!("the APNs key in the Keychain is damaged; import it again");
    };
    let k = Zeroizing::new(unhex(k).context("the APNs key in the Keychain is damaged")?);
    let b64 = |b: &[u8]| util::base64(b, true, false);
    let head = b64(json!({"alg": "ES256", "kid": kid}).to_string().as_bytes());
    let claims = b64(json!({"iss": team, "iat": now}).to_string().as_bytes());
    let signed = format!("{head}.{claims}");
    let sig = b64(&sign(&k, signed.as_bytes())?);
    Ok(Zeroizing::new(format!("{signed}.{sig}")))
}

/// A fresh or still valid token. The agent is short-lived, so the token is kept in
/// the Keychain next to the key: Apple rejects providers that renew it too often.
fn provider_token(v: &Vault, key: &str, production: bool) -> Result<Zeroizing<String>> {
    let now = util::unix_now();
    // One that cannot be read (say, the owner refused) is replaced.
    if let Some(s) = keychain::get(v, Slot::Token { production }).unwrap_or_default() {
        if let Some((iat, t)) = s.split_once('\n') {
            let age = iat.parse().ok().and_then(|i| now.checked_sub(i));
            if age.is_some_and(|a| a < TOKEN_AGE) {
                return Ok(Zeroizing::new(t.to_string()));
            }
        }
    }
    let t = make_token(key, now)?;
    let entry = Zeroizing::new(format!("{now}\n{}", *t));
    keychain::set(v, Slot::Token { production }, &entry)?;
    Ok(t)
}

// ----------------------------------------------------- the phone's address

/// `phone/push.json`: local to this Mac, mode 0600, deleted with the pairing.
#[derive(Serialize, Deserialize, PartialEq)]
struct Address {
    /// Signing key of the phone it belongs to: useless after pairing another one.
    phone: String,
    /// APNs device token, hex.
    token: String,
    /// Bundle id of the app.
    topic: String,
    /// `development` or `production`, as the app was signed.
    env: String,
}

impl Address {
    fn valid(&self) -> bool {
        // Apple: do not assume a size for device tokens.
        let topic = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-';
        (2..=512).contains(&self.token.len())
            && unhex(&self.token).is_some()
            && (1..=200).contains(&self.topic.len())
            && self.topic.bytes().all(topic)
            && matches!(self.env.as_str(), "development" | "production")
    }
}

fn address_path(v: &Vault) -> PathBuf {
    v.home.join("phone/push.json")
}

fn address(v: &Vault, phone: &str) -> Option<Address> {
    let a: Address = serde_json::from_slice(&fs::read(address_path(v)).ok()?).ok()?;
    (a.phone == phone && a.valid()).then_some(a)
}

/// Keep the address that the paired phone just sent. Says whether it is new.
pub fn remember(v: &Vault, phone: &str, msg: &Value) -> Result<bool> {
    if msg.is_null() {
        return Ok(false);
    }
    let s = |k: &str| msg[k].as_str().unwrap_or_default().to_string();
    let a = Address {
        phone: phone.into(),
        token: s("token"),
        topic: s("topic"),
        env: s("env"),
    };
    if !a.valid() {
        bail!("the phone sent an invalid push address");
    }
    if address(v, phone).as_ref() == Some(&a) {
        return Ok(false);
    }
    util::write_atomic(&address_path(v), &serde_json::to_vec(&a)?)?;
    Ok(true)
}

pub fn status(v: &Vault, phone: &str) -> Result<&'static str> {
    Ok(match (has_key(v)?, address(v, phone).is_some()) {
        (true, true) => "on",
        (true, false) => "the phone is not connected yet (run `openvault phone push`)",
        (false, _) => "off",
    })
}

// ----------------------------------------------------------------- sending

/// Ring the phone for request `id`, which waits until `until`. Does nothing if
/// push was not set up.
pub fn wake(v: &Vault, phone: &str, tag: &str, id: &str, until: u64) -> Result<()> {
    let Some(a) = address(v, phone) else {
        return Ok(());
    };
    let Some(key) = key_for(v, &a.env)? else {
        if has_key(v)? {
            bail!(
                "there is no APNs key on this Mac for the app's {} build",
                a.env
            );
        }
        return Ok(());
    };
    let mut p = payload("Your Mac is waiting for your approval.", tag);
    p["id"] = json!(id);
    send(v, key, a, &p, until)
}

/// Replace the notification of request `id`, which was answered elsewhere or is over.
/// Quiet: no sound, and the screen stays dark.
pub fn settle(v: &Vault, phone: &str, tag: &str, id: &str, outcome: &str) -> Result<()> {
    let Some(a) = address(v, phone) else {
        return Ok(());
    };
    let Some(key) = key_for(v, &a.env)? else {
        return Ok(());
    };
    let p = json!({"aps": {"alert": {"title": "OpenVault",
        "body": "Nothing to do: this request is no longer waiting."},
        "interruption-level": "passive", "mutable-content": 1},
        "mac": tag, "id": id, "outcome": outcome});
    // Long enough to reach a phone that was off for a while.
    send(v, key, a, &p, util::unix_now() + 3600)
}

/// A notification that says it is only a test.
pub fn test(v: &Vault, phone: &str, tag: &str) -> Result<()> {
    let a = address(v, phone).context("the phone is not connected")?;
    let key = key_for(v, &a.env)?.with_context(|| {
        format!(
            "there is no APNs key on this Mac for the app's {} build",
            a.env
        )
    })?;
    let p = payload("Notifications from your Mac work.", tag);
    send(v, key, a, &p, util::unix_now() + 300)
}

/// All that Apple sees of a request: a fixed text and which pairing rang. `mutable-content`
/// lets the app's extension add the Mac's name on the phone.
fn payload(body: &str, tag: &str) -> Value {
    json!({"aps": {"alert": {"title": "OpenVault", "body": body}, "sound": "default",
        "mutable-content": 1}, "mac": tag})
}

fn send(
    v: &Vault,
    (key, production): (Zeroizing<String>, bool),
    a: Address,
    payload: &Value,
    until: u64,
) -> Result<()> {
    let token = provider_token(v, &key, production)?;
    let (status, reason) = post(&a, &token, payload, until)?;
    match status {
        200 => return Ok(()),
        // The token itself is the problem: make a new one next time.
        403 => drop_token(v, production)?,
        // The app is gone from the phone, or has a new address that it will send
        // when it is opened.
        410 if address(v, &a.phone).as_ref() == Some(&a) => {
            let _ = fs::remove_file(address_path(v));
        }
        _ => {}
    }
    bail!("Apple refused the notification: {status} {reason}")
}

/// One HTTP/2 request with macOS's curl. Returns the status and Apple's reason.
fn post(a: &Address, token: &str, payload: &Value, until: u64) -> Result<(u16, String)> {
    let base = test_server().unwrap_or_else(|| {
        match a.env.as_str() {
            "production" => "https://api.push.apple.com",
            _ => "https://api.sandbox.push.apple.com",
        }
        .into()
    });
    let http2 = if base.starts_with("https:") {
        "http2"
    } else {
        "http2-prior-knowledge"
    };
    let body = payload
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    // The notification of a request is replaced by what became of it, and by nothing else.
    let collapse = payload["id"].as_str().unwrap_or("openvault");
    let config = Zeroizing::new(format!(
        r#"url = "{base}/3/device/{device}"
{http2}
header = "authorization: bearer {token}"
header = "apns-topic: {topic}"
header = "apns-push-type: alert"
header = "apns-priority: 10"
header = "apns-expiration: {until}"
header = "apns-collapse-id: {collapse}"
header = "content-type: application/json"
data-raw = "{body}"
connect-timeout = 10
max-time = 20
max-filesize = 65536
silent
write-out = "\n%{{http_code}}"
"#,
        device = a.token,
        topic = a.topic,
    ));
    // `-q` first: ignore ~/.curlrc. No environment, so no proxy or key log either.
    let mut c = Command::new("/usr/bin/curl")
        .args(["-q", "--config", "-"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("cannot run /usr/bin/curl")?;
    let written = match c.stdin.take() {
        Some(mut i) => i.write_all(config.as_bytes()),
        None => Ok(()),
    };
    let out = c.wait_with_output()?;
    written?;
    if !out.status.success() {
        let code = out.status.code().unwrap_or(-1);
        bail!("could not reach Apple's push service (curl error {code})");
    }
    let out = String::from_utf8_lossy(&out.stdout);
    let (body, status) = out.rsplit_once('\n').context("bad answer from curl")?;
    let reason = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|b| b["reason"].as_str().map(String::from))
        .unwrap_or_default();
    let reason = reason.chars().filter(char::is_ascii_alphanumeric);
    Ok((status.trim().parse()?, reason.take(60).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_p256_keys_with_plausible_ids_are_accepted() {
        use p256::pkcs8::{EncodePrivateKey, LineEnding};
        let k = p256::SecretKey::random(&mut rand_core::OsRng);
        let pem = k.to_pkcs8_pem(LineEnding::LF).unwrap();
        let s = parse_key(&pem, "ABC123DEFG", "DEF123GHIJ").unwrap();
        assert!(s.starts_with("ABC123DEFG\nDEF123GHIJ\n04"));
        assert_eq!(s.lines().nth(2).unwrap().len(), 2 * (65 + 32));
        assert!(parse_key(&pem, "ABC123DEF", "DEF123GHIJ").is_err());
        assert!(parse_key(&pem, "ABC123DEFG", "DEF123GH\nJ").is_err());
        let e = parse_key("PRIVATE junk", "ABC123DEFG", "DEF123GHIJ").unwrap_err();
        assert!(!format!("{e:#}").contains("junk"));
    }

    #[test]
    fn addresses_cannot_smuggle_anything_into_the_request() {
        let a = |token: &str, topic: &str, env: &str| {
            Address {
                phone: String::new(),
                token: token.into(),
                topic: topic.into(),
                env: env.into(),
            }
            .valid()
        };
        assert!(a("00ff", "io.example.app-1", "development"));
        assert!(!a("", "io.example.app", "development"));
        assert!(!a("00/../ff", "io.example.app", "development"));
        assert!(!a("00ff", "io.example\"\nurl = \"x", "development"));
        assert!(!a("00ff", "io.example.app", "staging"));
    }
}
