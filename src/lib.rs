//! openvault — an agent-safe secrets vault.
//!
//! `unsafe` is denied everywhere except the single audited `platform` module.
#![deny(unsafe_code)]

pub mod apns;
pub mod audit;
pub mod cli;
pub mod discover;
pub mod history;
pub mod import;
pub mod mac;
pub mod mcp;
pub mod names;
pub mod phone;
pub mod platform;
pub mod policy;
pub mod redact;
pub mod release;
pub mod run;
pub mod session;
pub mod sign;
pub mod sync;
pub mod unlock;
pub mod update;
pub mod util;
pub mod vault;
