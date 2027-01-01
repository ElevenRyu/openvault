//! A stable code signature, so that macOS keeps recognising openvault.
//!
//! cargo builds are signed ad hoc: the Keychain knows such a program only by the
//! hash of its code, and asks for the login password again after every build.
//! Signed with a certificate that Apple issued, a free one included, the program is
//! known by its team and identifier instead, which the next build shares.
//!
//! The identity is never picked for the owner: a Mac often has several, and the
//! name of a certificate does not say which team it belongs to.

use std::path::Path;
use std::process::Command;

use crate::platform;
use anyhow::{bail, Context, Result};

/// The same for `openvault` and `ov`, so both reach the same Keychain items.
pub const IDENTIFIER: &str = "io.github.elevenryu.openvault";

#[derive(Debug, PartialEq)]
pub struct Signature {
    pub team: String,
    /// The certificate's name, as `security find-identity` shows it.
    pub authority: String,
}

pub(crate) fn run(program: &str, args: &[&str], path: Option<&Path>) -> Result<(bool, String)> {
    let mut c = Command::new(program);
    // The caller's environment has no say: `CODESIGN_ALLOCATE` makes codesign run
    // a program of the caller's choice, and `HOME` decides which keychains count.
    c.env_clear()
        .env("HOME", platform::account_home()?)
        .env("PATH", "/usr/bin:/bin")
        .args(args);
    if let Some(user) = std::env::var_os("USER") {
        c.env("USER", user);
    }
    if let Some(p) = path {
        c.arg(p);
    }
    let o = c
        .output()
        .with_context(|| format!("could not run {program}"))?;
    let text = [o.stdout, o.stderr].concat();
    Ok((o.status.success(), String::from_utf8_lossy(&text).into()))
}

fn parse_signature(text: &str) -> Option<Signature> {
    let field = |k: &str| text.lines().find_map(|l| l.strip_prefix(k));
    let team = field("TeamIdentifier=")?;
    let valid = team.len() == 10 && team.bytes().all(|b| b.is_ascii_alphanumeric());
    valid.then_some(Signature {
        team: team.into(),
        authority: field("Authority=")?.into(),
    })
}

/// The Apple-issued signature of a program; `None` for ad hoc and unsigned ones.
pub fn signature(path: &Path) -> Result<Option<Signature>> {
    let (ok, text) = run("/usr/bin/codesign", &["-d", "-vv"], Some(path))?;
    Ok(if ok { parse_signature(&text) } else { None })
}

fn parse_identity(list: &str, name: &str) -> Option<String> {
    let quoted = format!("\"{name}\"");
    list.lines()
        .filter(|l| l.trim_end().ends_with(&quoted))
        .find_map(|l| l.split_whitespace().nth(1))
        .map(String::from)
}

/// The signing identity of this Mac with exactly that certificate name.
pub fn identity(name: &str) -> Result<String> {
    let args = ["find-identity", "-v", "-p", "codesigning"];
    let (_, list) = run("/usr/bin/security", &args, None)?;
    parse_identity(&list, name).with_context(|| {
        format!("the signing identity {name:?} is not in the Keychain any more; run `openvault sign` with another one")
    })
}

/// Sign the program at `path` in place, so that any later build signed by the same
/// team satisfies what the Keychain remembers about this one.
pub fn sign(path: &Path, identity: &str) -> Result<Signature> {
    let codesign = |requirement: Option<&str>| {
        let mut args = vec!["--force", "--sign", identity, "--identifier", IDENTIFIER];
        // Hardened runtime: nothing can be injected to borrow the signature.
        args.extend(["--options", "runtime", "--timestamp=none"]);
        args.extend(requirement.iter().flat_map(|r| ["--requirements", r]));
        let (ok, text) = run("/usr/bin/codesign", &args, Some(path))?;
        if !ok {
            bail!("codesign failed: {}", text.trim());
        }
        Ok(())
    };
    codesign(None)?;
    let Some(s) = signature(path)? else {
        bail!("this certificate has no Apple team, so the Keychain would still ask after every build; use an Apple Development or Developer ID certificate");
    };
    // The default requirement names one certificate; the team outlives it.
    codesign(Some(&format!(
        "=designated => identifier \"{IDENTIFIER}\" and anchor apple generic and certificate leaf[subject.OU] = \"{}\"",
        s.team
    )))?;
    let (ok, text) = run("/usr/bin/codesign", &["--verify", "--strict"], Some(path))?;
    if !ok {
        bail!("the signature does not verify: {}", text.trim());
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_apple_signatures_count() {
        let apple = "Identifier=x\nAuthority=Apple Development: A (B)\nAuthority=Apple Root CA\nTeamIdentifier=ABCDE12345\n";
        let s = parse_signature(apple).unwrap();
        assert_eq!(s.team, "ABCDE12345");
        assert_eq!(s.authority, "Apple Development: A (B)");
        assert!(parse_signature("Signature=adhoc\nTeamIdentifier=not set\n").is_none());
    }

    #[test]
    fn an_identity_is_found_only_by_its_whole_name() {
        let list = "  1) AAAA \"Apple Development: A (B)\"\n  2) BBBB \"Apple Distribution: A (B)\"\n     2 valid identities found\n";
        assert_eq!(
            parse_identity(list, "Apple Distribution: A (B)").unwrap(),
            "BBBB"
        );
        assert!(parse_identity(list, "A (B)").is_none());
    }
}
