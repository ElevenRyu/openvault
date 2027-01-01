//! What became of each request: approved, denied, expired or cancelled.
//!
//! An [`Event`] is part of its line in the audit log ([`crate::audit`]), so the hash
//! chain covers it and there is no second store. The paired phone asks for the recent
//! ones over the paired channel and keeps its own copy. An event names the secrets, the
//! program and the folder, but never a value and never the command's arguments: those
//! may contain a secret that somebody typed there.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit;

/// Most events in one answer to the phone.
pub const MAX_EVENTS: usize = 200;
/// Only the end of a long audit log is read.
const TAIL: u64 = 2 * 1024 * 1024;

pub const APPROVED: &str = "approved";
pub const DENIED: &str = "denied";
pub const EXPIRED: &str = "expired";
pub const CANCELLED: &str = "cancelled";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Event {
    /// The id of the request, the same as in a push.
    pub id: String,
    pub result: String,
    /// `touch-id`, `passphrase`, `iphone`, or `earlier`: covered by an approval that
    /// was given for another request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how: Option<String>,
    /// The phone that answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Seconds; zero is a single use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u64>,
    /// Empty: every secret (`openvault unlock` without names).
    pub items: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    /// Project folder, or the working directory outside a project. None: anywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
    /// The name of the program, without its arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    pub asked: u64,
    pub at: u64,
}

/// How the owner unlocks at the Mac, as an event says it.
pub fn at_mac(unlock: &str) -> Option<String> {
    Some(
        if unlock == "se" {
            "touch-id"
        } else {
            "passphrase"
        }
        .into(),
    )
}

impl Event {
    /// Logging must not turn an answer around, so a failure is not an error here.
    pub fn record(&self, home: &Path, via: &str) {
        let _ = audit::record_event(home, self, via);
    }
}

/// The events since `since` (Unix time), oldest first, at most [`MAX_EVENTS`].
pub fn since(home: &Path, since: u64) -> Vec<Event> {
    let read = || -> std::io::Result<Vec<u8>> {
        let mut f = fs::File::open(home.join("audit.log"))?;
        let len = f.seek(SeekFrom::End(0))?;
        f.seek(SeekFrom::Start(len.saturating_sub(TAIL)))?;
        let mut b = vec![];
        f.take(TAIL).read_to_end(&mut b)?;
        Ok(b)
    };
    let log = read().unwrap_or_default();
    let mut out: Vec<Event> = log
        .split(|b| *b == b'\n')
        .rev()
        // The first line may be cut, and a broken one is for `audit verify` to report.
        .filter_map(|l| serde_json::from_slice::<Value>(l).ok())
        .filter_map(|mut l| serde_json::from_value::<Event>(l["event"].take()).ok())
        .filter(|e| e.at >= since)
        .take(MAX_EVENTS)
        // The app reads at most 4 MiB, requests included, and all of it is sent as hex.
        .scan(0, |size, e| {
            *size += serde_json::to_vec(&e).map_or(0, |b| b.len());
            (*size < 256 * 1024).then_some(e)
        })
        .collect();
    out.reverse();
    out
}

/// The file name of the program a command starts.
pub fn program(argv: &[String]) -> Option<String> {
    let p = Path::new(argv.first()?).file_name()?.to_string_lossy();
    Some(crate::phone::marked(&p, 40))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_come_back_from_the_audit_log_in_order() {
        let d = tempfile::tempdir().unwrap();
        for at in 1..=(MAX_EVENTS as u64 + 5) {
            let e = Event {
                id: format!("r{at}"),
                result: APPROVED.into(),
                items: vec!["a/b".into()],
                at,
                ..Default::default()
            };
            audit::record(d.path(), "get", &[], true, None, "cli").unwrap();
            e.record(d.path(), "session");
        }
        let all = since(d.path(), 0);
        assert_eq!(all.len(), MAX_EVENTS);
        assert_eq!(all[0].id, "r6");
        assert_eq!(since(d.path(), 204).len(), 2);
        assert_eq!(audit::verify(d.path()).unwrap(), 2 * (MAX_EVENTS + 5));
        assert!(since(&d.path().join("none"), 0).is_empty());
    }

    #[test]
    fn a_program_is_named_without_path_or_arguments() {
        let argv = ["/usr/bin/curl", "-H", "Authorization: Bearer abc"].map(String::from);
        assert_eq!(program(&argv).as_deref(), Some("curl"));
        assert_eq!(program(&[]), None);
    }
}
