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
use openvault::release::{download, fetch, is_published, verify, Channel, Publisher, OFFICIAL};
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
    let args = [
        "--force",
        "--sign",
        "-",
        "--identifier",
        OFFICIAL.identifier,
    ];
    codesign(&args, &file);
    file
}

/// Offer `file` the way a release is offered, and return why it is refused.
fn refused(file: &Path) -> String {
    let channel = Channel {
        url: format!("file://{}", file.display()),
        protocol: "file",
    };
    let to = file.with_extension("downloaded");
    format!("{:#}", fetch(&channel, &OFFICIAL, &to).unwrap_err())
}

#[test]
fn an_ad_hoc_signature_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let file = ad_hoc(d.path());
    let e = refused(&file);
    assert!(e.contains("not signed by openvault's publisher"), "{e}");
    assert!(!is_published(&file).unwrap());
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
    let its_own = Publisher {
        team: &team,
        identifier: &identifier,
    };
    verify(&file, &its_own).unwrap();

    let e = verify(&file, &OFFICIAL).unwrap_err().to_string();
    assert!(e.contains(&format!("(team {team})")), "{e}");
    for (team, identifier) in [
        (OFFICIAL.team, identifier.as_str()),
        (team.as_str(), OFFICIAL.identifier),
    ] {
        let e = verify(&file, &Publisher { team, identifier }).unwrap_err();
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
