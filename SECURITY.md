# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub security advisories](https://github.com/ElevenRyu/openvault/security/advisories/new).
Do not open a public issue. We aim to acknowledge within 72 hours and to ship
a fix or mitigation within 14 days for high-severity issues.

Useful details: openvault version (`openvault --version`), OS, unlock mode
(Secure Enclave or passphrase), and a minimal reproduction.

## Supported versions

Only the latest release receives security fixes while openvault is pre-1.0.

## Design and threat model

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for attackers, mitigations,
the tests that prove each property, and the explicit non-goals.

## Security checklist

| Property | How it is enforced | Test |
|---|---|---|
| No plaintext on disk | values go stdin → age ciphertext; atomic 0600 writes; core dumps off | `nothing_in_the_vault_reveals_names_or_values`, `child_runs_without_core_dumps` |
| Names and metadata encrypted at rest | separate metadata key; HMAC file ids; 256-byte padding | `nothing_in_the_vault_reveals_names_or_values` |
| Strict permissions | 0700 dirs / 0600 files; refuse loose perms, foreign owner, symlinks | `loose_permissions_are_refused`, `platform::rejects_world_readable_dir` |
| No tool returns a value | `get` needs a terminal; `--reveal` needs a terminal + fresh auth; MCP has no value tool | `get_refuses_non_tty_without_reveal`, `reveal_requires_terminal_or_root_key`, `mcp_server_*` |
| Output redaction | raw, base64 (all alignments), hex, URL-encoded; across chunk boundaries | `run_redacts_encodings_and_split_writes`, `redact::*`, fuzz target `redact` |
| Minimal child env | only requested vars; `OPENVAULT_*` stripped; `--clean-env`; MCP always clean | `child_env_is_scrubbed_and_clean_env_is_minimal` |
| Project allowlist | `.openvault.toml` `allow` / `[env]`; refuse world-writable policy | `project_policy_maps_env_and_blocks_others`, `world_writable_policy_file_is_refused` |
| Per-secret confirmation | tag `confirm` / `confirm_tags` ⇒ fresh Touch ID | `confirm_tag_rejects_non_interactive_unlock` |
| Tamper-evident audit | SHA-256 hash chain; who/what/where, never values | `audit_log_is_hash_chained` |
| Tamper-evident storage | values bound to names inside the ciphertext | `swapped_ciphertexts_are_detected` |
| Memory hygiene | `zeroize`, `mlock`, `RLIMIT_CORE=0`, `PT_DENY_ATTACH` / `PR_SET_DUMPABLE` | `platform::*`, `child_runs_without_core_dumps` |
| Hostile imports | size caps, zip-bomb cap, no panics, fuzzed, `--shred` | `import_rejects_*`, `parsers_never_panic_on_garbage`, `import_shred_removes_plaintext_export` |
| Per-item grants, no value key in the agent | the agent holds file keys of approved secrets only, in memory; 0600 socket in 0700 dir, peer-uid check; policy, scope and `confirm` enforced by the agent; TTL/lock/sleep/screen-lock expiry; everything audited | `tests/session.rs`, `session::tests` |
| Phone approval bound to one request | names authenticated by per-item HPKE wraps, answer sealed to a one-time key and signed after Face ID; fails closed; tailnet address only | `tests/phone.rs`, `phone::tests` |
| Push only wakes | fixed text and a random id; never delays or answers a request; key in the login Keychain, not in files, arguments or logs | `a_push_carries_only_the_request_id_and_a_valid_token`, `a_slow_or_refused_push_does_not_affect_the_approval`, `the_push_address_follows_the_pairing` |
| Synced folder is untrusted | sealed records, local trust anchors, version vectors, explicit deletions; conflicts are kept | `tests/sync.rs`, `sync::tests` |
| Only approved Macs | one-time code authenticates both directions, Touch ID to approve, keys sealed to the new Mac's Secure Enclave; removal changes all keys | `nobody_joins_without_the_code_and_a_swapped_key_is_refused`, `a_new_mac_does_not_accept_a_vault_from_someone_else`, `removing_a_mac_changes_every_key` |
| Self-update is safe to fail and human only | Mac: Developer ID of one team, notarization and a newer build number, all checked before the download is run; from source: exact commit built locally; atomic swap; terminal + Touch ID of the account's vault; the caller's environment and cargo config are ignored | `tests/release.rs`, `release::tests`, `tests/update.rs`, `tests/update_env.rs` |
| Supply chain | `cargo deny`, `cargo audit`, unsafe confined, reproducible build, static musl binary | CI jobs `supply-chain`, `reproducible`, `static-linux` |

## Verifying a build

```sh
git clone https://github.com/ElevenRyu/openvault && cd openvault
RUSTFLAGS="--remap-path-prefix=$PWD=/build --remap-path-prefix=$HOME/.cargo=/cargo" \
  cargo build --release --locked
sha256sum target/release/openvault
```

CI builds the same commit twice from different directories and requires
byte-identical output.

A published Mac version also carries a signature, so its checksum (`SHA256SUMS` in the
release) is not that of your own build. Check it like `openvault update` does:

```sh
codesign --verify --strict --check-notarization -R='identifier "io.github.elevenryu.openvault"
  and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists
  and certificate leaf[field.1.2.840.113635.100.6.1.13] exists
  and certificate leaf[subject.OU] = "5KN84G3HTQ" and notarized' -v "$(which openvault)"
```
