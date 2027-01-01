//! Records the git commit this binary is built from, and how many commits lead to
//! it, so `openvault update` can tell what is installed and which of two builds is
//! the newer one.

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn main() {
    println!("cargo:rerun-if-env-changed=OPENVAULT_BUILD_COMMIT");
    println!("cargo:rerun-if-changed=build.rs");
    // Only ask git about our own checkout, never about a repository further up.
    let own = std::path::Path::new(".git").exists();
    if own {
        for p in ["HEAD", "logs/HEAD"] {
            if let Some(path) = git(&["rev-parse", "--git-path", p]) {
                println!("cargo:rerun-if-changed={path}");
            }
        }
    }
    let commit = std::env::var("OPENVAULT_BUILD_COMMIT")
        .ok()
        .or_else(|| own.then(|| git(&["rev-parse", "HEAD"])).flatten())
        .filter(|c| c.len() == 40 && c.bytes().all(|b| b.is_ascii_hexdigit()));
    // The build number. A commit always has more commits behind it than any of its
    // ancestors, so along `main` a higher number is a newer version. 0: not known
    // (no git, or a shallow clone, which would count too few).
    let build = commit
        .as_ref()
        .filter(|_| {
            own && git(&["rev-parse", "--is-shallow-repository"]).as_deref() == Some("false")
        })
        .and_then(|c| git(&["rev-list", "--count", c]))
        .and_then(|n| n.parse::<u64>().ok())
        .unwrap_or(0);
    let commit = commit.unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=OPENVAULT_COMMIT={commit}");
    println!("cargo:rustc-env=OPENVAULT_BUILD={build}");
}
