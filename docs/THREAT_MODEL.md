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
| APNs signing key (optional) | this Mac's login Keychain (`openvault.apns`). It can only send notifications to your own app |
| Other Macs | each has the value key sealed to its own Secure Enclave, and the metadata key in its own Keychain |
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

### 4. Someone who can write to the synced folder

`openvault sync on` shares a vault between your Macs through iCloud Drive. Assume the
folder is hostile: somebody got into the iCloud account, or malware can write to it.

**Design.** Each Mac has a complete local vault. The folder holds *records*, one small
file per change, sealed with ChaCha20-Poly1305 under a key derived from the vault's name
key. That key is never in the folder. What a Mac trusts is all local:
`vault.json` (what new secrets are encrypted to), its own wrapped keys, and
`sync/state.json` (the version of every secret it has seen, and the approved Macs).
Nothing in the folder can change a key, a recipient or a setting.

| Attack | Why it fails | Test |
|---|---|---|
| Add their own Mac to the list | entries that are not sealed with the vault's keys are ignored and reported | `files_by_others_are_ignored_and_reported` |
| Get new secrets encrypted to their key | the recipient comes from the local `vault.json`, and is checked against the real key at every unlock | same, `a_changed_recipient_in_vault_json_is_noticed` |
| Ask to join, or put their key into your new Mac's request | requests are authenticated with a 100-bit one-time code that is only shown on the new Mac's screen; approving needs that code and Touch ID | `nobody_joins_without_the_code_and_a_swapped_key_is_refused` |
| Give the new Mac a vault of theirs, so that it encrypts to them | the answer is authenticated with the same code | `a_new_mac_does_not_accept_a_vault_from_someone_else` |
| Change or forge a secret, its env var, tags or scope | authenticated encryption; ids are bound to names | `a_modified_record_is_ignored_and_the_original_is_kept` |
| Bring back an old value or a deleted secret | every record has a version vector; a Mac ignores what it knows to be superseded | `rolling_the_folder_back_changes_nothing_on_macs_that_know_better` |
| Show a *new* Mac an old folder | the approving Mac tells it, sealed, which versions exist; it warns until all have arrived | `a_new_mac_notices_an_old_or_incomplete_folder` |
| Delete files to delete secrets | only a sealed deletion record deletes; missing files are put back by the Macs that have them | `missing_and_not_downloaded_files_never_delete_a_secret` |

**What a folder writer still can do**
* *Withhold.* A Mac cannot know about a change that it is not shown. It keeps using
  the previous value, for as long as the attacker likes, without a warning.
* *Delete or block* the shared copy, and slow openvault down with junk files. Every Mac
  continues with its own copy, but they no longer hear of each other. If only one Mac
  has a new secret and is lost before syncing, that secret is lost.
* *Watch:* the number of secrets and Macs, sizes rounded up to 256 bytes, which record
  ids change and when, and which records are deletions. While a Mac is joining also its
  name and public key. No names, values or recipients of the vault.
* *Keep* old records. They stay readable for whoever later gets the old keys.

**Adding a Mac.** The new Mac creates its own Secure Enclave key. The approving Mac
unlocks with Touch ID and seals the vault's keys to that key; the result, useless on any
other machine, travels through the folder. No private key is ever exported, and iCloud
Keychain is not used. The code must stay between your two screens until the Mac has
joined: whoever knows it *and* can write to the folder could answer in the other's place.

**Removing a Mac** (`openvault mac remove`) makes new keys, encrypts every secret again for
the Mac you are on, prints a new recovery key and starts a new folder. Test:
`removing_a_mac_changes_every_key`.
* It **does** keep the removed Mac, the old recovery key and old copies of the folder
  from opening anything stored afterwards, and from writing to the vault.
* It **does not** take back what that Mac had. It holds a full local copy and the old
  keys. If you do not control it any more, replace the secrets where they were issued.
* Other Macs must join again. They cannot be moved over automatically, because a removed
  Mac knows the old keys and could fake such a message. They are told which of their
  changes did not make it into the new vault.
* The old vault stays in `~/.openvault.old-…` (and iCloud keeps deleted files for a
  while). Delete it when all is well.

**What sharing adds to your risk.** All Macs are equal. `add`, `rm` and metadata changes
have never needed Touch ID, so a program running as you on one Mac can now overwrite or
delete a secret, or drop its `confirm` tag, on all of them. It cannot read values without
an approval. As with the phone, the Touch ID prompt does not say what it is for: a
malicious program that gets you to touch the sensor at the wrong moment could approve its
own "Mac".

The cryptographic parts are standard (age, ChaCha20-Poly1305, HMAC-SHA256); their
combination for syncing and joining is openvault's own and has not been independently audited.

**Syncing `~/.openvault` itself** (git, Dropbox) is not protected like this: `vault.json`
would then come from the remote, and with it what new secrets are encrypted to. openvault
notices at the next unlock, not before. Use `openvault sync` instead.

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

### Updating (`openvault update`)

An update replaces the program that opens your secrets, so it is the sharpest edge of
the supply chain. On a Mac there are two ways, and they trust different people.

**A published version (the default).** The publisher's Mac builds a commit of `main`, signs
it with Developer ID and has Apple notarize it; your Mac downloads the result. **You no
longer build what you can read: you trust the publisher that the program is the public
source.** In detail:

| Who | What they could do alone |
|---|---|
| Holder of the signing key (team `5KN84G3HTQ`) **and** of an App Store Connect key or password of that team, which notarization needs | make a program that passes every check. They still have to get it to you: as a release, so with the GitHub account, or through somebody else's hold on the download |
| The GitHub account of the repository | merge code that the publisher then publishes; offer no release, or stop offering them. **Not** change a published program, offer one of their own, or go back to an older one |
| GitHub's hosting, the network, a false TLS certificate | the same as the account, minus merging |
| Apple | vouch for a false certificate or ticket; revoke the real ones, which stops updates and may stop the installed program from starting |
| Whoever controls the publisher's Mac while it builds | everything: its compiler, the crates it downloads (checked against `Cargo.lock`) and the signing key are there |

| Control | Detail |
|---|---|
| Nothing unverified runs | signature, publisher and notarization are checked by `/usr/bin/codesign` first; only then is the file asked for its version |
| One publisher | Apple's Developer ID authority, a *Developer ID Application* certificate of team `5KN84G3HTQ`, and the identifier `io.github.elevenryu.openvault`, all compiled in. The team's development and App Store certificates do not count |
| Notarized | a ticket cannot be stapled to a bare program, so Apple is asked online each time; no answer means no update. Apple keeps a list of everything notarized for the team, so a program signed with a stolen key leaves a trace there |
| No silent downgrade | the program carries its build number (how many commits lead to it) inside the signature; a release that is not newer than the installed version is refused, whoever offers it. A build that does not know its number (made from a shallow clone or without git) is told so instead |
| One source | a fixed HTTPS URL, also after redirects; no flag, environment variable or `~/.curlrc` changes it |
| Checked twice | before you are asked, and again on the copy in the install folder just before the rename, which must also be the version you were asked about |
| Fail closed | an interrupted download or a failed check leaves the installed version; the swap is a rename, and `ov` is a link to `openvault` |

The signing key is in the login Keychain of the publisher's Mac, where `codesign` may use it
without asking: code running there as the publisher can sign at any time. Notarizing needs the
App Store Connect key, which is in openvault. **Between releases such code cannot get it
without an approval by Touch ID or the phone; around a release it can:**

- *The grant.* Like for every secret, an approval holds for a while (15 minutes, or what was
  chosen on the phone). Until then any process of the same user can ask openvault for the key
  and gets it. Tag the key `confirm`, and each use needs its own approval.
- *The script.* Such code can change `scripts/`, the checkout or the `openvault` on the `PATH`
  beforehand and wait for the approval. Nothing here prevents that; look at what you approve.
- *The moment of use.* `openvault run` gives the key only to a `/bin/sh` that writes it into an
  unnamed pipe and ends. macOS does not show the environment of that system program in `ps -E`,
  which it does for other programs of the same user. `notarize.py` signs all tokens it may need
  (1 to 2 seconds) and drops the key. In that time it is in the memory of openvault, the shell,
  Python and openssl, and a debugger allowed on this Mac could read it from Python.
- *The tokens* stay in the memory of `notarize.py` until Apple answers, a day at most. Each is
  good for 20 minutes of that day, for everything the key may do. They are in no file, argument
  or environment.

Whoever gets the key has it until it is revoked in App Store Connect. Neither key is given to
GitHub Actions. `scripts/publish.sh` publishes only commits on `main` with green CI,
and checks the public file again the way your Mac does. This is discipline of the publisher,
not something your Mac can verify. If you want to verify it: build the commit that
`openvault --version` names, or stay with `--from-source`.

`scripts/publish.sh --rehearse` signs and notarizes commits that are not merged. It uses the
identifier `io.github.elevenryu.openvault.rehearsal`, which neither `update` nor the Keychain
items accept. What remains: such a file is a working, notarized program of the publisher's
team, so macOS runs it without a warning if somebody is given it by other means; and only
the script chooses the identifier, so whoever changes the script and gets the publisher to
approve the notarization can make a real update out of any commit.

`install.sh`, for the first installation, makes the same checks except for the age of the
version. But it comes from `main` itself: that first time, you trust GitHub and its account.

**Built here (`--from-source`; the only way on Linux and Intel Macs).**

**What you trust:** GitHub's TLS certificate and hosting, whoever can push to `main` of
`ElevenRyu/openvault` (there is no separate signature or review gate on your Mac), crates.io
with the versions and checksums pinned in `Cargo.lock`, and the system's `git` and your
installed `cargo` and `rustc`.

| Control | Detail |
|---|---|
| One source | a fixed HTTPS URL; no flag or environment variable changes it; user and system git config (`url.insteadOf`) is ignored |
| Exact commit | the commit shown is the one checked out and built (`cargo build --locked`); no binaries are downloaded |
| No silent downgrade | `main` must contain the installed commit, so rewritten history is refused |
| Fail closed | the new binary must run and report that commit; only then a rename replaces the old one, and `ov` is a link to it |
| Fixed programs | `/usr/bin/git`; `cargo` and `rustc` from `~/.cargo/bin`, Homebrew, `/usr/local/bin` or `/usr/bin`; the caller's `PATH` is not searched |
| Private build | a 0700 directory under `~/.cache/openvault` with an empty `CARGO_HOME` and `HOME`; nothing else of the environment is passed on; cargo runs from `/` and the checkout is its own workspace, so no user's `.cargo/config.toml`, profile or wrapper applies |
| System tools first | the linker and everything else come from `/usr/bin` and `/bin`; the `xcrun` lookup cache is not used |

**Both ways:**

| Control | Detail |
|---|---|
| A person decides | needs a terminal, a typed `y` and Touch ID / passphrase **of the vault in the account's `~/.openvault`** (not `OPENVAULT_HOME` or `HOME`; without that vault it refuses); `openvault sign` is gated the same way; both, and failed unlocks, are logged; there is no MCP tool |
| One at a time | `update` and `sign` take a lock; session agents are stopped before and after the swap |

**The gate needs a vault in `~/.openvault` to mean something.** An account that has none
(you keep it elsewhere with `OPENVAULT_HOME`, or never ran `openvault init`) is one where
an agent can create it, with a passphrase it chose, and then pass. `update` still installs
only the latest release or the official `main`; `sign` signs with a certificate of your Keychain that the agent
picks.

**Not covered.** A malicious merge ships to you with the next release, or the next time you
build from source; a stolen GitHub account is enough for the latter. Protect `main` (2FA,
required reviews and checks), and read the listed changes before you answer. **Code already running as you is not stopped by any of this**; the gate
only keeps an agent from getting there through openvault's own commands. Such code can:

- overwrite the installed binary, or `openvault` somewhere else on your `PATH`, directly;
- replace `cargo` or `rustc` where they live (`~/.cargo/bin` and Homebrew are yours to
  write), add one earlier in the search order, or point rustup's default toolchain
  (`~/.rustup`) at its own compiler;
- put its own `age-plugin-se` on your `PATH`: it cannot unlock without you, but it sees
  the value key when you do;
- edit the sources or the built binary under `~/.cache/openvault` during an update;
- move `~/.openvault` aside for a moment, create a vault of its own there with a
  passphrase it knows, pass the gate of `update` or `sign`, and put yours back. Your
  having a vault does not prevent this; only a check that depends on no file would
  (macOS LocalAuthentication, not implemented). It gains what the previous paragraph
  says: the latest release or the official `main`, or a certificate of the agent's choice;
- inject a library (`DYLD_INSERT_LIBRARIES`, `LD_PRELOAD`) into a build that is not
  signed, and so has no hardened runtime. Published versions, and builds signed with
  `openvault sign`, have it.

### A stable signature (`openvault sign`)

This is for versions you build yourself. macOS lets a program use openvault's Keychain items
(the metadata key, the push notification key) without asking if it matches what the item
remembers. For a published version that is its identifier and the publisher's Developer ID:
the publisher can make a program that reads those items (names and descriptions of secrets,
the push key) without a prompt, and of your secrets' values only what you then approve. For
an ad hoc build that is the hash of its code, hence a password prompt after every build. After
`openvault sign` it is the identifier `io.github.elevenryu.openvault` and your Apple team.

**The price:** the trust is as wide as the **whole team**. Whoever can use any signing key
of that team, on any Mac — every member of a company team, or a CI server that holds one —
can make a program that passes as openvault, and `codesign` usually does not ask. Use your
own personal team. Code running as you could so read the metadata key (secret names and
descriptions) and the push key without a prompt. It still cannot read a secret's value:
that needs Touch ID, your passphrase or the phone. The hardened runtime keeps other code
from being injected into the signed program. If names matter more to you than the prompts,
do not sign.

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

`openvault phone enroll` pairs one iPhone running the app in `ios/`; that iPhone can be
paired with several Macs, each with its own Secure Enclave keys, pairing key and address.
An answer is signed with the keys of the Mac that asked and sent only to it. The app names
a Mac as it called itself at pairing (for a pairing made by an earlier version, at its first
answer), or as you rename it, and adds the address when two names are equal. A Mac cannot
rename itself later. From then on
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

**Network.** The agent listens only while a request is waiting and for ten minutes after that
(so the phone can ask how it ended; without the pairing key there is no answer), only on the Mac's
Tailscale address (other than loopback nothing else is accepted, so never a LAN
or public interface), and needs no `tailscale serve` or `funnel`. No third-party service is
involved in an approval. The optional `--notify` command is told nothing about the request.

**Push notifications (optional).** The agent tells Apple's push service (APNs) directly
that something is waiting. A push only wakes you: the app takes the request id from it, asks
the paired Mac for the open requests, and shows that one or says that it is gone. Nothing in
a push is displayed as a request or can approve one.

| Question | Answer | Test |
|---|---|---|
| What does Apple see? | a fixed text, a random request id, a tag that stays the same for one pairing (a hash of its pairing key), when it expires, the app's bundle id, the phone's push address and the time; this Mac's public IP address; the version of `curl` (User-Agent); your key id and team id (in the token). No names, project, command or requester | `a_push_carries_only_the_request_id_and_a_valid_token` |
| What does the second push add? | when a request ended other than by this phone: a fixed text and 252 characters that only the phone can open (result, means, duration, time; sealed with a key derived from the pairing key and bound to the request id). It replaces the first through `apns-collapse-id`. Apple learns when the request ended, not how | `approved_on_the_mac_first_then_the_push_is_opened`, `the_push_of_an_expired_request_is_replaced_too` |
| Can a push hold up or weaken an approval? | no: it is sent on its own thread, with a time limit, after the request is already available to the phone. Failures only go to the audit log | `a_slow_or_refused_push_does_not_affect_the_approval` |
| Who can change where pushes go? | the phone's address arrives with the app's messages, sealed with the pairing key, and is tied to the paired phone's signing key. Unpairing deletes it; one that Apple reports as gone is dropped | `the_push_address_follows_the_pairing` |

* *Key storage.* The `.p8` key is in the login Keychain, like the metadata key: openvault
  reads it without a prompt, other programs need your permission. macOS recognises the exact
  binary, so it asks again after each update (unless it is a published version or [signed](#a-stable-signature-openvault-sign)), and `ov` counts as another program. The agent
  therefore runs as `openvault` if that is installed next to `ov`, and `ov phone push` is
  refused. Importing replaces the item, so permissions given to
  an older one do not carry over. It is not a vault secret,
  because reading one needs the very approval that the push is for, and the vault may be
  synced. It is not in the Secure Enclave, which cannot import keys. The key signs a token
  for Apple (valid for an hour, kept next to it) inside this process, with
  Security.framework; only that token goes to macOS's `curl`, through stdin.
* *If the key leaks,* its holder still needs the phone's address to send it notifications
  that look like openvault's. They lead to the app, which shows what the Mac really asks.
  Use a key restricted to this app, and revoke it in your Apple developer account.
* *Same-user processes* can read or change the phone's address in `phone/` and so keep pushes
  from arriving. Somebody who recorded the app's messages on the network could bring back
  an old address until the app is next opened during a request. Either way you miss a
  notification; no approval is gained.
* *One Mac sends:* the one where the request was made. Requests, the pairing and the key are
  all local to a Mac and never in the synced folder.

**What the phone shows, and how sure it is.** Only the secrets' names, `confirm` and the
duration are verified or enforced; they carry a seal. The app, the command, the folder and
your description of a secret are what the Mac reports: the command from the requesting openvault
process, the app from the paths of its parent processes. A same-user process can fake all
of them. A `--reason` is the requester's own text and is shown in quotes as not checked.
Invisible and direction-changing characters become visible marks, right-to-left letters are
shown in the order typed, and text that the Mac shortens ends in a mark. Folders are shown
with their whole path; the Mac refuses one of more than 4 KB. Letters of different scripts
that look the same are not told apart. A command that does not fit says how much is missing,
and its details must be opened before the approve button appears; nothing checks that they
were read to the end. One request is at most 32 KB, so all that can wait fit into one answer
and a large one cannot hide another (`large_requests_do_not_hide_others`). The
whole request text is hashed into the signature, new fields included. Approving for a
time opens the secret to every program in that project, and the screen says so.

**History.** One line of the audit log per request (`answer`): id, result, means, phone,
duration, names, app, program name, folder, times. Arguments are left out, because a secret
can be typed there. The phone gets these lines over the paired channel and keeps
90 days in a file that iOS encrypts while it is locked. Like the log itself, they are
the Mac's word: a same-user process can add false ones or truncate them. They approve nothing.
Tests: `the_history_tells_how_every_request_ended_but_not_the_arguments`,
`a_request_says_who_wants_what_and_marks_what_is_missing`,
`paths_are_whole_and_shortened_words_say_so`.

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
