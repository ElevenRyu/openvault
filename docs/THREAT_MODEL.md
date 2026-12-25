# openvault threat model

openvault stores secrets so that **programs and AI agents can use them without
ever seeing them**, and so that a copy of the vault (disk image, backup, git
remote) is worthless without a human-held key. This document lists what we
defend against, how, and — just as important — what we do not.

## Assets

| Asset | Where it lives |
|---|---|
| Secret values | `v/<id>.age`, encrypted to the **value key** |
| Secret metadata (name, env var, description, tags, scope) | `m/<id>.age`, encrypted to the **metadata key** |
| Value key (X25519) | wrapped by the Secure Enclave (`keys/se.age`) or an scrypt passphrase (`keys/passphrase.age`), and by the recovery key |
| Metadata key (X25519 + 256-bit HMAC name key) | wrapped by the value key (`keys/meta.age`) and the recovery key; cached in the macOS login Keychain (or a 0600 local file on Linux) |
| Phone keys (two P-256: open wraps, sign approvals) | in the iPhone's Secure Enclave, Face ID for every use. The Mac has only the public halves (`phone/phone.json`) |
| Phone wraps | `phone/w/<id>.json`: the age *file key* of one secret, sealed to the phone |
| Recovery key (X25519) | on paper, offline. Never stored by openvault |

All encryption is [age](https://age-encryption.org) (X25519 + ChaCha20-Poly1305,
scrypt for passphrases) via the audited `age` crate. Phone approval uses HPKE
(RFC 9180), ECDSA P-256 and ChaCha20-Poly1305 from the `hpke`, `p256` and
`chacha20poly1305` crates and Apple's CryptoKit. openvault implements no
cryptographic primitive itself; how these are combined for phone approval is
openvault's own design and has not been independently audited.

## Attackers and mitigations

### 1. A malicious or compromised agent / prompt injection

The agent runs commands as you, in your shell, and may have been told by a
web page or a README to exfiltrate your keys.

| Attack | Mitigation | Test |
|---|---|---|
| `openvault get x` and read stdout | `get` refuses non-terminals; `--reveal` additionally requires a terminal on stdin **and** a fresh Touch ID / typed passphrase (or `OPENVAULT_IDENTITY`, i.e. the root key itself) | `get_refuses_non_tty_without_reveal`, `reveal_requires_terminal_or_root_key` |
| MCP tool that returns a value | No such tool exists. `search`/`list_env` return metadata; `run` returns redacted output | `mcp_server_searches_and_runs_without_returning_values` |
| `run -- sh -c 'echo $TOKEN'` | Streaming redaction of stdout/stderr: raw value, base64 (std/url, padded or not, at all three byte alignments so it is caught inside larger blobs), hex (lower/upper), percent-encoding; matches split across reads are caught | `run_redacts_encodings_and_split_writes`, `redact::*`, `fuzz/redact` |
| `run --no-redact` | Requires stdin **and** stdout to be a terminal | `no_redact_requires_a_terminal` |
| Child reads unrelated secrets from env | Only requested vars are injected; `OPENVAULT_*` (incl. `OPENVAULT_IDENTITY`) and unresolved `secret://` refs are stripped; MCP children (and `--clean-env`) get a minimal env (PATH, HOME, LANG, …) | `child_env_is_scrubbed_and_clean_env_is_minimal` |
| Using secrets outside the project | `.openvault.toml` allowlist enforced for `run`/`get`/MCP; per-secret `--scope` directories | `project_policy_maps_env_and_blocks_others`, `scoped_secret_cannot_be_used_elsewhere` |
| Widening policy by editing `.openvault.toml` | Refused if writable by group/other. **An agent that can write your files can edit it** — see limits | `world_writable_policy_file_is_refused` |
| Silent use of high-value secrets | Tag `confirm` (or a project's `confirm_tags`) forces a fresh Touch ID / passphrase even when `OPENVAULT_IDENTITY` is set | `confirm_tag_rejects_non_interactive_unlock` |
| Covering tracks | Hash-chained audit log of every read/denial with pid, parent process, uid, cwd and agent markers (`CLAUDECODE`, `CODEX_*`, `CURSOR_*`, …); `openvault audit verify` | `audit_log_is_hash_chained`, `audit::chain_detects_tampering` |
| Attaching a debugger to read plaintext from memory | `PT_DENY_ATTACH` (macOS) / `PR_SET_DUMPABLE=0` (Linux), no core dumps (`RLIMIT_CORE=0`, inherited by children), plaintext in `mlock`ed buffers that are zeroed on drop | `child_runs_without_core_dumps`, `platform::*` |

**Limits (be honest):** redaction is a seatbelt, not a sandbox. A child process
*has* the plaintext; a hostile command can encrypt, compress, reverse or
slowly leak it through the network. In Secure Enclave mode every `run`/`get` of a secret that is not currently approved needs your fingerprint or face —
that is the real boundary.
An agent with write access to your home directory can also replace the
`openvault` binary or edit shell rc files; no CLI can defend against that.

### 2. Another local user

Vault directories are `0700`, files `0600`, written atomically. openvault
**refuses to run** if the vault or key directory is group/other-accessible,
not owned by you, or a symlink (`loose_permissions_are_refused`). The audit log
is `0600` and opened `O_APPEND`.

### 3. Stolen disk, laptop, or backup

* Values need the value key, which is sealed by the **Secure Enclave** (a
  non-exportable P-256 key created with `any-biometry` access control by
  `age-plugin-se`; it cannot be extracted from the chip or used on another
  Mac) or by an **scrypt** passphrase (memory-hard; we enforce ≥ 12
  characters and warn loudly that passphrase mode is offline-attackable).
* Names and metadata are encrypted too. The metadata key is cached in the
  macOS **login Keychain** (encrypted with your login password); on Linux it is
  cached in `keys/meta.key` (0600, git-ignored) — a stolen Linux disk without
  full-disk encryption reveals *names*, never values. Set
  `OPENVAULT_META_CACHE=none` at `init` to require an unlock for metadata too.
* No plaintext ever touches disk: values go from stdin straight into an
  encrypted file; temp files hold only ciphertext; core dumps are disabled.

### 4. Compromised git remote / sync folder

Everything outside `audit.log`, `keys/meta.key` and `phone/` (git-ignored) is
safe to sync. A remote attacker sees:

* the **number** of secrets and their sizes rounded up to 256 bytes;
* file ids that are `HMAC-SHA256(name_key, name)` — no names, no grouping;
* public recipients in `vault.json`.

Integrity: an attacker with push access can delete or roll back files, and
can swap ciphertexts between ids. Swaps are detected — every value is bound
to its name inside the encryption, and metadata ids are re-derived and
checked on read (`swapped_ciphertexts_are_detected`). Rollback to an older
*valid* ciphertext of the same secret is **not** detected; review vault
history like any other code.

### 5. A malicious import file

Exports come from elsewhere and are parsed by code that holds your keys:

* hard caps: 64 MiB input, 256 MiB decompressed `export.data` (zip bombs),
  100 000 items, 1 MiB per value; zip entries are never extracted to disk;
* all parsers are written without indexing panics and are fuzzed
  (`fuzz/fuzz_targets/import.rs` in CI, plus a stable-toolchain mutation test
  `parsers_never_panic_on_garbage`);
* values are never echoed — `--dry-run` previews show names and sources only;
* names are slugged to `[a-z0-9._-]` so no path traversal is possible;
* `--shred` overwrites and deletes the plaintext export after a successful
  import (and openvault offers to on a terminal). On SSDs and copy-on-write
  file systems this is best effort.

### 6. Supply chain

* Small, mainstream dependency set; `Cargo.lock` committed; `--locked` builds.
* `cargo deny` (licenses, advisories, sources: crates.io only) and
  `cargo audit` run in CI. Ignored advisories are listed with justification
  in `deny.toml`.
* `#![deny(unsafe_code)]` crate-wide; the only exception is
  `src/platform.rs` (libc calls for hardening), enforced by a CI grep.
* Release builds are checked for reproducibility in CI (two builds from
  different paths must be byte-identical). Linux builds are static (musl).
* Secure Enclave support uses the external `age-plugin-se` binary from your
  `PATH`; its integrity is your package manager's responsibility.

## Grants (approve an item once, use it for a while)

Approving a secret opens **that secret, in that project, for a limited time**.
A short-lived per-user process, `openvault __agent`, remembers grants and
decrypts on request over a Unix socket. It starts with the first request and
exits a few seconds after the last grant ended.

**The agent does not hold the value key.** A grant is the age *file key* of one
secret, taken from the approval. The agent is therefore unable, not just
unwilling, to open anything that was not approved, and replacing a secret's
value ends its grants.

Why not a Keychain item with an `LAContext` reuse window? The reuse window lives
inside one process, so a CLI that exits after every command cannot share it, and
caching keys in the Keychain would put key material on disk.

| Control | Detail |
|---|---|
| Per item, per project | a grant names one secret and the directory of the governing `.openvault.toml` (or "no project"). `openvault unlock` without names is the explicit exception: all secrets not tagged `confirm`, in any project |
| Enforced in the agent | allowlist, `--scope`, `confirm` and `confirm_tags` are checked by the agent, so a direct socket client gets no more than the CLI |
| Proof of approval | a grant is only stored if its file key really opens the item. Claiming "approved" without having unlocked it achieves nothing |
| `confirm` secrets | released once, to the connection that asked; never stored |
| Expiry | TTL (default 15 min: `session_ttl`, `OPENVAULT_SESSION_TTL`, `--for`; at most 24 h at the Mac and 8 h from the phone), `openvault lock`, system sleep. Grants approved at the Mac also end when its screen locks; **grants approved on the phone do not** |
| Socket | `0600` in a `0700` per-user dir; kernel-provided peer uid must equal ours; on macOS clients also check that the server is the openvault executable |
| Process hardening | no core dumps, `PT_DENY_ATTACH` / non-dumpable, minimal environment, `mlock`ed zeroized keys |
| Attribution | requests, grants, denials, timeouts and reads are audited with the requesting pid and its parent processes |

**Remaining risk:** while an item is granted, any process running as you can get
*that item* by naming the same project directory. The project of a request is the
caller's claim: a same-user process can `cd` anywhere, so project scoping
prevents accidents, not a determined local attacker. For the strictest setup set
`"session_ttl": "0"`: then every use needs an approval.

Tests: `tests/session.rs`, `session::tests`.

## Approval from the iPhone (Face ID)

`openvault phone enroll` pairs one iPhone running the app in `ios/`. From then on
a request that is not covered by a grant goes to the phone (and, if someone could
be at the Mac, to Touch ID at the same time; the first answer wins).

**How an approval works.** At a Touch ID unlock on the Mac, the file key of each
secret is HPKE-sealed to the phone's Secure Enclave key with the secret's name
and `confirm` flag as authenticated data (a *wrap*). A request carries a random
id, the wraps, the limits and a one-time public key made by the agent. After
Face ID the phone opens the wraps of exactly the items on screen, seals their
file keys and the chosen duration to the one-time key, and signs that together
with the hash of the whole request.

| Attack | Why it fails | Test |
|---|---|---|
| Same-user process forges an approval | it knows neither the file keys nor the signing key | `forged_and_replayed_approvals_are_rejected` |
| Replay of an old approval | the one-time key is gone and the signed hash differs | same |
| Asking for `aws/prod` while the phone shows `github/token`, or hiding `confirm` | the wrap does not open under another name or flag; the phone refuses | `a_lying_mac_process_cannot_get_another_item` |
| Longer duration or more items than shown | both are inside the signed, sealed answer; the agent enforces the maximum | `forged_and_replayed…`, `approval_must_match_items_ttl_and_keys` |
| Late, denied or unanswered request | fails closed after 5 minutes | `unanswered_requests_fail_closed_and_cannot_be_approved_late` |
| Transport attacker (tailnet, relay, LAN) | never sees a value or a usable key; names and denials are sealed with the pairing key; strangers get no reply | `channel_rejects_wrong_key_direction_and_vault` |
| Substituting another phone | wraps are only made with the value key, for a phone record authenticated by it; at pairing the owner compares a 64-bit code | `pairing_needs_the_same_code_and_the_record_cannot_be_swapped` |
| Stolen phone | keys need the enrolled face for each use, not the passcode, and are destroyed if Face ID is re-enrolled. Run `openvault phone remove` | (device property) |

**Network.** The agent listens only while a request is waiting, only on the Mac's
Tailscale address (other than loopback nothing else is accepted, so never a LAN
or public interface), and needs no `tailscale serve` or `funnel`. No third-party service is
involved. The optional `--notify` command is told nothing about the request.

**Why an app and not a web page with a passkey.** A page would have to be served
by the Mac, and an agent running as the same user could serve a changed one:
showing `github/token` while collecting the passkey's PRF output, which unlocks
everything. The Face ID sheet for a passkey names the web site, not the secret.
Hosting the page elsewhere only moves the problem to whoever can publish there.

**What remains.**
* *Project* and *process* on the phone are the Mac's claims. A same-user process
  can ask for an item under a false pretext; if you approve, it gets **that item**.
  Deny what you did not expect.
* A file key received by an attacker through such a request stays valid until the
  secret's value is replaced, just like the value itself.
* Someone who controls your Mac account *and* your Xcode signing identity could
  install a modified app on a paired development iPhone.
* The Mac's Touch ID prompt (from `age-plugin-se`) does not say what it is for, and
  one touch yields the value key. A malicious same-user process that gets you to touch
  the sensor at the wrong moment can take everything, or pair its own "phone". Do not
  confirm a prompt you did not expect. Approving on the phone does not have this
  problem.
* Tags can be edited without an unlock (`openvault add --meta-only`), so a same-user
  process can drop `confirm`. The phone then refuses the item until the next unlock at
  the Mac; after that it is an ordinary item, still needing approval.
* A same-user process can block approvals (occupy the port, delete `phone/`). It
  gains nothing by it.
* Secrets added or changed since the last Touch ID cannot be approved on the phone
  until you unlock once at the Mac.

## Out of scope

* Root / kernel compromise, malware running as you with write access to your
  home directory or binaries, hardware attacks on the Secure Enclave.
* Keyloggers capturing a typed passphrase (use Secure Enclave mode).
* Values once handed to a child process — that program is trusted with them.
* Truncation of the tail of the audit log (the chain proves the prefix is
  intact; anchor `openvault audit verify` output elsewhere if you need more).
* Memory that `std` or `age` allocate internally (we zero and lock our own
  buffers; the copies inside `std::process::Command`'s environment cannot be).
