//! The published macOS program: download it, and find out whether it is ours.
//!
//! The publisher's Mac builds, signs and notarizes a release (`scripts/publish.sh`);
//! every other Mac only downloads it. Whoever can change the download (GitHub, the
//! repository's account, the network) must not be able to change the program, so
//! nothing here trusts where the file came from, only what Apple and the
//! publisher's key say about it. The file is not run before that.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::sign;
use crate::update::{self, is_commit, short};

/// Whether there is a published program for this kind of computer.
pub const AVAILABLE: bool = cfg!(all(target_os = "macos", target_arch = "aarch64"));

/// How many commits lead to the one this binary was built from; 0 if not known.
pub const BUILD: &str = env!("OPENVAULT_BUILD");

/// Far more than the program needs, and little enough to refuse a flood.
const MAX_BYTES: &str = "67108864";

/// Where the published program comes from. The command line always uses
/// [`Channel::official`]; no flag, environment variable or file changes it.
pub struct Channel {
    pub url: String,
    /// The only protocol curl may use, redirects included.
    pub protocol: &'static str,
}

impl Channel {
    pub fn official() -> Self {
        Channel {
            url: "https://github.com/ElevenRyu/openvault/releases/latest/download/openvault-macos-arm64"
                .into(),
            protocol: "https",
        }
    }
}

/// Who must have signed a program.
pub struct Publisher {
    /// For messages.
    pub name: String,
    /// In Apple's code signing requirement language, without the notarization.
    pub requirement: String,
}

/// The Apple team that publishes openvault.
pub const TEAM: &str = "5KN84G3HTQ";

impl Publisher {
    /// A "Developer ID Application" certificate of `team`. The two fields are Apple's
    /// markers of its Developer ID authority and of such a certificate: a development
    /// certificate of the same team, which Xcode hands out freely, does not have them.
    pub fn developer_id(team: &str, identifier: &str) -> Self {
        Publisher {
            name: format!("Developer ID of team {team}, as {identifier}"),
            requirement: format!(
                "identifier \"{identifier}\" and anchor apple generic \
                 and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
                 and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
                 and certificate leaf[subject.OU] = \"{team}\""
            ),
        }
    }

    pub fn official() -> Self {
        Self::developer_id(TEAM, sign::IDENTIFIER)
    }

    /// `scripts/publish.sh --rehearse`: the same key and the same notarization, under a
    /// name that no installed openvault accepts as an update or for its Keychain items.
    pub fn rehearsal() -> Self {
        Self::developer_id(TEAM, &format!("{}.rehearsal", sign::IDENTIFIER))
    }
}

/// Fetch the latest published program to `to`. An incomplete download is an error.
pub fn download(channel: &Channel, to: &Path) -> Result<()> {
    let only = format!("={}", channel.protocol);
    // `-q` first: ignore ~/.curlrc. No environment, so no proxy and no CA file of
    // the caller's. GitHub redirects to its storage, hence `--location`.
    let out = Command::new("/usr/bin/curl")
        .env_clear()
        .args(["-q", "--silent", "--show-error", "--fail", "--location"])
        .args(["--proto", &only, "--proto-redir", &only])
        .args(["--max-redirs", "5", "--connect-timeout", "20"])
        .args(["--max-time", "600", "--max-filesize", MAX_BYTES])
        .arg("--output")
        .arg(to)
        .args(["--url", &channel.url])
        .output()
        .context("could not run /usr/bin/curl")?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr);
        bail!("could not download {}: {}", channel.url, why.trim());
    }
    Ok(())
}

fn codesign(args: &[&str], file: &Path) -> Result<(bool, String)> {
    let all = [&["--verify", "--strict", "--all-architectures"], args].concat();
    sign::run("/usr/bin/codesign", &all, Some(file))
}

/// Is `file` intact, signed by `publisher`, and notarized by Apple? Asks Apple
/// online: a ticket cannot be stapled to a bare program. Does not run the file.
pub fn verify(file: &Path, publisher: &Publisher) -> Result<()> {
    let (ok, text) = codesign(&[], file)?;
    if !ok {
        bail!(
            "its code signature is missing or broken, so it was changed or damaged: {}",
            text.trim()
        );
    }
    if !signed_by(file, publisher)? {
        let by = match sign::signature(file)? {
            Some(s) => format!("{} (team {})", s.authority, s.team),
            None => "nobody that Apple knows".into(),
        };
        bail!(
            "it is not signed by its publisher ({}), but by {by}",
            publisher.name
        );
    }
    if !notarized(file)? {
        bail!("Apple does not confirm that it is notarized (this needs the internet; try again later)");
    }
    Ok(())
}

/// `--check-notarization` only makes codesign ask online; on its own it succeeds
/// without a ticket too. The requirement is what decides.
fn notarized(file: &Path) -> Result<bool> {
    Ok(codesign(&["--check-notarization", "-R=notarized"], file)?.0)
}

/// Whether `file` is intact and has the signature of `publisher`. Works offline, and
/// says nothing about notarization: whoever has the key can sign any build.
pub fn signed_by(file: &Path, publisher: &Publisher) -> Result<bool> {
    let signed = format!("-R={}", publisher.requirement);
    Ok(cfg!(target_os = "macos") && codesign(&[&signed], file)?.0)
}

/// Whether the program at `path` is a version that `publisher` published, and not
/// just something built with the same key. Asks Apple online.
pub fn is_published(path: &Path, publisher: &Publisher) -> Result<bool> {
    Ok(signed_by(path, publisher)? && notarized(path)?)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Version {
    pub commit: String,
    pub build: u64,
}

impl Version {
    pub fn installed() -> Self {
        Version {
            commit: update::COMMIT.into(),
            build: BUILD.parse().unwrap_or(0),
        }
    }

    /// From `openvault 0.1.0 build 23 (<commit>)`.
    fn parse(text: &str) -> Option<Self> {
        let (rest, commit) = text.trim().strip_suffix(')')?.rsplit_once(" (")?;
        let build = rest.rsplit_once(" build ")?.1.parse().ok()?;
        (is_commit(commit) && build > 0).then(|| Version {
            commit: commit.into(),
            build,
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.build {
            0 => write!(f, "{}", self.commit),
            n => write!(f, "{} (build {n})", self.commit),
        }
    }
}

/// What a program says it is. Runs it: only after [`verify`].
pub fn version(file: &Path) -> Result<Version> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o700))?;
    let out = Command::new(file)
        .env_clear()
        .arg("--version")
        .output()
        .context("could not run the new binary")?;
    let text = String::from_utf8_lossy(&out.stdout);
    Version::parse(&text)
        .filter(|_| out.status.success())
        .with_context(|| format!("the new binary does not say which build it is: {text:?}"))
}

/// Finds out whether a file is a genuine published program, without running it.
pub type Check = fn(&Path) -> Result<()>;

/// The only check the command line uses.
pub fn official(file: &Path) -> Result<()> {
    verify(file, &Publisher::official())
}

/// A downloaded program that is genuine and newer than the installed one. Only
/// [`find`] makes one, so nothing else can be installed as an update.
pub struct Update {
    file: PathBuf,
    check: Check,
    pub version: Version,
}

/// Download the latest published program to `to` and decide whether it is an update.
/// `None`: it is installed already. Whatever is wrong with it is an error, and comes
/// before the file is run.
pub fn find(
    channel: &Channel,
    check: Check,
    installed: &Version,
    published: bool,
    to: &Path,
) -> Result<Option<Update>> {
    download(channel, to)?;
    check(to).context("the downloaded program is not installed")?;
    let new = version(to)?;
    Ok(is_update(installed, published, &new)?.then(|| Update {
        file: to.into(),
        check,
        version: new,
    }))
}

impl Update {
    /// Swap it in for `exe`. Time has passed since [`find`]: somebody had to answer.
    /// So the copy that is about to get its name is checked once more.
    pub fn install(&self, exe: &Path) -> Result<()> {
        update::install(&self.file, exe, |copy| {
            (self.check)(copy)?;
            if version(copy)? != self.version {
                bail!("it is not the version you were asked about");
            }
            Ok(())
        })
    }
}

/// Whether `new` should replace the installed program. An old release is signed and
/// notarized as well as a new one, so somebody who controls the download could offer
/// one with a known hole: that is an error, not an update.
pub fn is_update(installed: &Version, published: bool, new: &Version) -> Result<bool> {
    if installed.commit == new.commit {
        // The same source, built here: take the published program in its place.
        return Ok(!published);
    }
    if new.build <= installed.build {
        bail!(
            "the latest release (build {}, {}) is not newer than the installed version (build {}, {}), \
             so it is not installed. If you built openvault from a newer commit yourself, wait for the next release",
            new.build,
            short(&new.commit),
            installed.build,
            short(&installed.commit)
        );
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(c: char, build: u64) -> Version {
        Version {
            commit: c.to_string().repeat(40),
            build,
        }
    }

    #[test]
    fn this_program_says_which_build_it_is() {
        let commit = "a".repeat(40);
        let ok = format!("openvault 0.1.0 build 23 ({commit})\n");
        assert_eq!(Version::parse(&ok), Some(v('a', 23)));
        for bad in [
            format!("openvault 0.1.0 ({commit})"),
            format!("openvault 0.1.0 build 0 ({commit})"),
            format!("openvault 0.1.0 build -1 ({commit})"),
            "openvault 0.1.0 build 23 (unknown)".into(),
            String::new(),
        ] {
            assert_eq!(Version::parse(&bad), None, "{bad}");
        }
    }

    /// The installer has to check what `update` checks, with a copy of the rule.
    #[test]
    fn the_installer_asks_for_the_same_signature() {
        let words = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        let rule = format!(
            "requirement='{} and notarized'",
            Publisher::official().requirement
        );
        let installer = include_str!("../install.sh");
        assert!(words(installer).contains(&words(&rule)));
        assert!(installer.contains(&Channel::official().url));
    }

    #[test]
    fn an_older_or_equally_old_release_is_refused() {
        assert!(is_update(&v('a', 5), true, &v('b', 6)).unwrap());
        for n in [1, 4, 5] {
            let e = is_update(&v('a', 5), true, &v('b', n)).unwrap_err();
            assert!(e.to_string().contains("not newer"), "{e}");
        }
    }

    #[test]
    fn the_same_commit_is_only_replaced_when_it_was_built_here() {
        assert!(!is_update(&v('a', 5), true, &v('a', 5)).unwrap());
        assert!(is_update(&v('a', 5), false, &v('a', 5)).unwrap());
    }
}
