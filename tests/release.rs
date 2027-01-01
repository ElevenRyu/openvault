//! Published versions: what `openvault update` refuses to install. The downloads
//! come from this test; the signatures are checked by macOS itself.
#![cfg(target_os = "macos")]

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use assert_cmd::Command as Cli;
use openvault::release::{
    download, find, is_published, official, signed_by, verify, Channel, Publisher, Version, TEAM,
};
use openvault::sign::IDENTIFIER;
use predicates::str::contains;

fn codesign(args: &[&str], file: &Path) -> String {
    let o = Command::new("/usr/bin/codesign")
        .args(args)
        .arg(file)
        .output()
        .unwrap();
    assert!(o.status.success(), "codesign {args:?}: {o:?}");
    String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into()
}

/// This very program, signed ad hoc with our identifier: what anybody can make.
fn ad_hoc(dir: &Path) -> PathBuf {
    let file = dir.join("published");
    fs::copy(assert_cmd::cargo::cargo_bin("openvault"), &file).unwrap();
    let args = ["--force", "--sign", "-", "--identifier", IDENTIFIER];
    codesign(&args, &file);
    file
}

fn offer(file: &Path) -> Channel {
    Channel {
        url: format!("file://{}", file.display()),
        protocol: "file",
    }
}

fn v(c: char, build: u64) -> Version {
    Version {
        commit: c.to_string().repeat(40),
        build,
    }
}

/// Offer `file` the way a release is offered, and return why it is refused.
fn refused(file: &Path) -> String {
    let to = file.with_extension("downloaded");
    let found = find(&offer(file), official, &v('a', 1), true, &to);
    format!("{:#}", found.err().expect("it was accepted"))
}

#[test]
fn an_ad_hoc_signature_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let file = ad_hoc(d.path());
    let e = refused(&file);
    assert!(e.contains("not signed by its publisher"), "{e}");
    assert!(!is_published(&file, &Publisher::official()).unwrap());
}

/// The right signature is not enough: a build that was only signed with the
/// publisher's key is no published version. Here the "publisher" is anybody who uses
/// our identifier, so that an ad hoc signature is the right one.
#[test]
fn a_program_that_is_not_notarized_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let file = ad_hoc(d.path());
    let anybody = Publisher {
        name: "anybody".into(),
        requirement: format!("identifier \"{IDENTIFIER}\""),
    };
    assert!(signed_by(&file, &anybody).unwrap());
    let e = verify(&file, &anybody).unwrap_err().to_string();
    assert!(e.contains("notarized"), "{e}");
    assert!(!is_published(&file, &anybody).unwrap());
}

/// A stand-in for a genuine program, for the steps after the signature check.
fn program(path: &Path, v: &Version) {
    let text = format!(
        "#!/bin/sh\n# genuine\necho 'openvault 0.1.0 build {} ({})'\n",
        v.build, v.commit
    );
    fs::write(path, text).unwrap();
}

fn genuine(file: &Path) -> anyhow::Result<()> {
    let text = fs::read_to_string(file)?;
    anyhow::ensure!(text.contains("# genuine"), "not genuine");
    Ok(())
}

#[test]
fn a_genuine_but_older_release_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let (file, to) = (d.path().join("published"), d.path().join("to"));
    let look = |installed: &Version, published| {
        find(&offer(&file), genuine, installed, published, &to).map(|u| u.is_some())
    };
    program(&file, &v('b', 5));
    for installed in [v('a', 6), v('a', 5)] {
        let e = look(&installed, true).unwrap_err().to_string();
        assert!(e.contains("not newer"), "{e}");
    }
    assert!(look(&v('a', 4), true).unwrap());
    assert!(!look(&v('b', 5), true).unwrap());
    assert!(look(&v('b', 5), false).unwrap(), "built here: switch");
}

/// Between the check and the answer to "install this?" the file can change.
#[test]
fn what_is_installed_is_checked_again() {
    let d = tempfile::tempdir().unwrap();
    let (file, to) = (d.path().join("published"), d.path().join("to"));
    let bin = d.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let exe = bin.join("openvault");
    fs::write(&exe, "old").unwrap();
    program(&file, &v('b', 5));
    let update = find(&offer(&file), genuine, &v('a', 4), true, &to)
        .unwrap()
        .unwrap();

    fs::write(&to, "#!/bin/sh\n").unwrap();
    let e = format!("{:#}", update.install(&exe).unwrap_err());
    assert!(e.contains("not genuine"), "{e}");
    program(&to, &v('c', 3));
    let e = format!("{:#}", update.install(&exe).unwrap_err());
    assert!(e.contains("not the version you were asked about"), "{e}");
    assert_eq!(fs::read_to_string(&exe).unwrap(), "old");
    assert_eq!(fs::read_dir(&bin).unwrap().count(), 1);

    program(&to, &v('b', 5));
    update.install(&exe).unwrap();
    assert!(fs::read_to_string(&exe).unwrap().contains("# genuine"));
}

#[test]
fn a_changed_cut_or_unsigned_program_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let file = ad_hoc(d.path());
    let whole = fs::read(&file).unwrap();

    let mut changed = whole.clone();
    changed[whole.len() / 2] ^= 1;
    let mut longer = whole.clone();
    longer.extend(b"more");
    let cut = whole[..whole.len() / 2].to_vec();
    for bytes in [changed, longer, cut, Vec::new()] {
        fs::write(&file, bytes).unwrap();
        let e = refused(&file);
        assert!(e.contains("changed or damaged"), "{e}");
    }

    fs::write(&file, &whole).unwrap();
    codesign(&["--remove-signature"], &file);
    let e = refused(&file);
    assert!(e.contains("changed or damaged"), "{e}");
}

/// A real Developer ID program of some other company, notarized by Apple.
fn someone_elses() -> Option<(PathBuf, String, String)> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    let intact = |p: &PathBuf| {
        let mut c = Command::new("/usr/bin/codesign");
        let o = c.args(["--verify", "--strict"]).arg(p).output().unwrap();
        o.status.success()
    };
    let found = [
        PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        "/Applications/Firefox.app/Contents/MacOS/firefox".into(),
        "/Applications/Visual Studio Code.app/Contents/MacOS/Electron".into(),
        home.join(".npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"),
    ]
    .into_iter()
    .find(intact)?;
    let text = codesign(&["-d", "-vv"], &found);
    let field = |k: &str| {
        let line = text.lines().find_map(|l| l.strip_prefix(k));
        line.unwrap().to_string()
    };
    Some((
        found.clone(),
        field("TeamIdentifier="),
        field("Identifier="),
    ))
}

#[test]
fn another_developers_notarized_program_is_refused() {
    let Some((file, team, identifier)) = someone_elses() else {
        assert!(std::env::var_os("CI").is_none(), "CI must run this test");
        return;
    };
    // The same checks accept it for its own publisher: so what refuses it below is
    // the team or the identifier, not a check that nothing can pass.
    let its_own = Publisher::developer_id(&team, &identifier);
    verify(&file, &its_own).unwrap();
    assert!(is_published(&file, &its_own).unwrap());

    let e = official(&file).unwrap_err().to_string();
    assert!(e.contains(&format!("(team {team})")), "{e}");
    for (team, identifier) in [(TEAM, identifier.as_str()), (team.as_str(), IDENTIFIER)] {
        let e = verify(&file, &Publisher::developer_id(team, identifier)).unwrap_err();
        assert!(e.to_string().contains("not signed by"), "{e}");
    }
}

/// `openvault __verify-release` is what the publisher's script uses; like `update`,
/// it must not run a program before it knows whose it is.
#[test]
fn nothing_is_run_before_it_is_verified() {
    let d = tempfile::tempdir().unwrap();
    let mark = d.path().join("ran");
    let file = d.path().join("published");
    let script = format!("#!/bin/sh\ntouch '{}'\n", mark.display());
    fs::write(&file, script).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
    Cli::cargo_bin("openvault")
        .unwrap()
        .arg("__verify-release")
        .arg(&file)
        .assert()
        .failure()
        .stderr(contains("changed or damaged"));
    refused(&file);
    assert!(!mark.exists());
}

/// A server that promises 1000 bytes, sends 10 and hangs up.
#[test]
fn an_interrupted_download_is_an_error() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/openvault", server.local_addr().unwrap());
    let thread = std::thread::spawn(move || {
        let (mut s, _) = server.accept().unwrap();
        let _ = s.read(&mut [0; 4096]).unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n0123456789")
            .unwrap();
    });
    let d = tempfile::tempdir().unwrap();
    let channel = Channel {
        url,
        protocol: "http",
    };
    let e = download(&channel, &d.path().join("openvault")).unwrap_err();
    assert!(e.to_string().contains("could not download"), "{e}");
    thread.join().unwrap();
}

#[test]
fn a_release_comes_only_over_https_from_the_official_repository() {
    let official = Channel::official();
    assert!(official
        .url
        .starts_with("https://github.com/ElevenRyu/openvault/releases/latest/"));
    assert_eq!(official.protocol, "https");
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("file");
    fs::write(&file, "x").unwrap();
    for url in [
        format!("file://{}", file.display()),
        "http://127.0.0.1:9/x".into(),
    ] {
        let channel = Channel {
            url,
            protocol: "https",
        };
        let e = download(&channel, &d.path().join("to")).unwrap_err();
        assert!(e.to_string().contains("rotocol"), "{e}");
    }
}
