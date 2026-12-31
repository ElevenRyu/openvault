//! Whoever starts `openvault update` chooses its environment, its `~/.cargo` and
//! the folders around the build. None of that may change what gets built. In a
//! test binary of its own, because it changes this process's environment.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use openvault::update::{build, fetch, Source, Workspace};

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .status()
        .unwrap();
    assert!(ok.success(), "git {args:?}");
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

#[test]
fn the_callers_settings_do_not_reach_the_build() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let repo = root.join("repo");
    write(
        &repo.join("Cargo.toml"),
        "[package]\nname = \"openvault\"\nversion = \"9.9.9\"\nedition = \"2021\"\n",
    );
    write(
        &repo.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"openvault\"\nversion = \"9.9.9\"\n",
    );
    write(
        &repo.join("src/main.rs"),
        r#"fn main() {
            let tampered = if cfg!(tampered) { "tampered " } else { "" };
            println!("openvault {tampered}({})", env!("OPENVAULT_BUILD_COMMIT"));
        }"#,
    );
    git(&repo, &["init", "--quiet", "--initial-branch=main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "--quiet", "-m", "first"]);

    // A program that would leave a mark if anything ran it.
    let mark = root.join("ran");
    let trap = root.join("trap");
    for name in ["cargo", "rustc", "git", "cc", "wrapper"] {
        let p = trap.join(name);
        write(
            &p,
            &format!("#!/bin/sh\ntouch '{}'\nexit 1\n", mark.display()),
        );
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let config = format!(
        "[build]\nrustc-wrapper = \"{}\"\nrustflags = [\"--cfg\", \"tampered\"]\n",
        trap.join("wrapper").display()
    );
    // ~/.cargo, CARGO_HOME, and above the workspace.
    for p in [
        "home/.cargo/config.toml",
        "cargo-home/config.toml",
        ".cargo/config.toml",
    ] {
        write(&root.join(p), &config);
    }
    // A cargo workspace above, which would otherwise adopt the checkout.
    write(&root.join("Cargo.toml"), "[workspace]\nmembers = []\n");

    let source = Source {
        url: format!("file://{}", repo.display()),
        protocol: "file",
    };
    std::env::set_var("PATH", &trap);
    std::env::set_var("HOME", root.join("home"));
    std::env::set_var("CARGO_HOME", root.join("cargo-home"));
    std::env::set_var("RUSTC", trap.join("rustc"));
    std::env::set_var("RUSTC_WRAPPER", trap.join("wrapper"));
    std::env::set_var("RUSTFLAGS", "--cfg tampered");

    let work = Workspace::new(&root.join("cache")).unwrap();
    let fetched = fetch(&source, &work).unwrap();
    let built = build(&source, &work, &fetched).unwrap();

    let out = Command::new(built).output().unwrap();
    let out = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.trim(), format!("openvault ({})", fetched.head));
    assert!(!mark.exists(), "a program of the caller's choice ran");
}
