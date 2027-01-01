# openvault

**Secrets your AI agents can use but never see.** Age-encrypted, Touch ID gated,
one static binary, no daemon, ~6 ms per read.

```sh
brew install age-plugin-se          # macOS: Secure Enclave + Touch ID (optional; passphrase otherwise)
curl -fsSL https://raw.githubusercontent.com/ElevenRyu/openvault/main/install.sh | sh   # Mac with Apple silicon: `openvault` and `ov`
# Linux, Intel Macs, or to build it yourself:
#   cargo install --locked --git https://github.com/ElevenRyu/openvault openvault
openvault init                      # write down the recovery key it prints
openvault add github/token --env GITHUB_TOKEN --desc "GitHub PAT"     # hidden prompt
openvault run --env GITHUB_TOKEN -- gh api user                       # injected + redacted
```

## Why openvault

1Password's `op`, Bitwarden's `bw` and `pass` were built for humans copying
passwords. Agents changed the problem: a coding agent runs commands as you, reads
everything they print, and can be prompt-injected. openvault is built for that.

| | openvault | `op` | `bw` | `pass` |
|---|---|---|---|---|
| Agent can **use** a secret without **seeing** it | ✅ `run` injects + redacts output (raw/base64/hex/URL) | partial: `op run` masks exact values | ❌ | ❌ |
| Refuses to print secrets to pipes/agents | ✅ | ❌ | ❌ | ❌ |
| Discovery without decryption (search, env vars per project) | ✅ `search`, `env`, MCP | partial | ❌ | ❌ |
| MCP server for agents | ✅ built in | ❌ | ❌ | ❌ |
| Hardware-bound root key | ✅ Secure Enclave + Touch ID | Touch ID unlocks the app | ❌ | GPG smartcard |
| Secret names hidden in the store | ✅ HMAC file ids | n/a (cloud) | n/a (cloud) | ❌ paths are names |
| Tamper-evident audit log | ✅ hash-chained, local | server-side (business plans) | server-side (paid plans) | ❌ |
| Daemon / account / network | none | desktop app + account | Node.js + account | gpg-agent |
| Standard, no lock-in format | ✅ plain [age](https://age-encryption.org) files | ❌ | ❌ | ✅ GPG |
| Import from the others | ✅ 1Password, Bitwarden, Apple, LastPass, .env | — | — | — |

### Benchmarks

Measured with [`bench/bench.sh`](bench/bench.sh) (hyperfine, 200+ runs, warm,
vault of 100 secrets, Apple M1 Max, macOS, release build, value key from
`OPENVAULT_IDENTITY` — Touch ID is human time and is excluded):

| Command | Mean |
|---|---:|
| `openvault --version` (cold start) | 5.3 ms |
| `openvault get --reveal github/token` | **5.7 ms** |
| `openvault run --only github/token -- true` (spawn + inject + redact) | 9.4 ms |
| `openvault ls` (decrypts 100 metadata files) | 7.9 ms |
| `openvault search token` | 7.9 ms |

About 3.5 ms of every invocation on macOS is the OS loading `Security.framework`
(for the Keychain); `/usr/bin/true` takes 1.2 ms on the same machine.

`op`, `bw` and `pass` were **not installed on the benchmark machine**, so we have
not measured them and do not quote numbers for them. `bench/bench.sh` benchmarks
`pass` automatically when `pass` and `gpg` are installed, and `op`/`bw` when you
export `OV_BENCH_OP_REF` / `OV_BENCH_BW_ID` — please send results. Structurally:
`bw` starts a Node.js runtime per call, `op` talks to the 1Password app over IPC,
and `pass` spawns `gpg`; openvault is one small native process (1.8 MB binary,
static on Linux).

## How it works

```
~/.openvault/            (OPENVAULT_HOME)          stays on this Mac; to share it, see below
  vault.json             public recipients, unlock mode
  keys/se.age            value key, sealed by the Secure Enclave (Touch ID)
  keys/passphrase.age    …or by an scrypt passphrase (Linux/CI)
  keys/recovery.age      everything, sealed to your paper recovery key
  keys/meta.age          metadata key, sealed by the value key
  v/9f2c…e1.age          a secret value     (file id = HMAC(name); padded to 256 B)
  m/9f2c…e1.age          its metadata: name, env var, description, tags, scope
  phone/                 paired iPhone: public keys, per-secret keys sealed to it, push address
  audit.log              hash-chained log of every use (never values)
  sync/                  if synced: the current change files and what this Mac has seen
```

* **Two keys, two privileges.** The *metadata key* (cached in the macOS login
  Keychain) lets you and your agents search and list without a prompt. The
  *value key* only comes out of the Secure Enclave after Touch ID (or a typed
  passphrase), and is dropped again right after.
* **No lock-in.** Every file is plain age. With the recovery key,
  `age -d -i recovery.txt keys/recovery.age` gives you all keys back.
* **No crypto written here.** X25519, ChaCha20-Poly1305 and scrypt come from the
  [`age`](https://crates.io/crates/age) crate; the Secure Enclave via
  [`age-plugin-se`](https://github.com/remko/age-plugin-se).

## Commands

| Command | What it does |
|---|---|
| `openvault init [--unlock se\|passphrase] [--se-access-control …]` | Create the vault; prints the paper recovery key. Defaults to Secure Enclave when `age-plugin-se` is installed, with `any-biometry` (Touch ID required; use `any-biometry-or-passcode` on Macs without Touch ID). |
| `openvault add NAME [--env VAR] [--desc D] [--tag T] [--scope DIR] [--force\|--meta-only]` | Store a value from stdin or a hidden prompt (never argv). |
| `openvault get NAME [--reveal]` | Show a value to a human at a terminal. |
| `openvault ls [PREFIX] [--json]` | List names. |
| `openvault search QUERY [--json]` | Fuzzy search names, env vars, descriptions, tags. |
| `openvault env [--for DIR] [--json]` | Env vars a project can use. |
| `openvault run [--env VARS] [--only REFS] [--clean-env] -- CMD…` | Run with secrets injected; output redacted. |
| `openvault rm NAME…` | Delete. |
| `openvault import FILE [--dry-run] [--on-conflict skip\|overwrite\|rename] [--prefix P] [--shred]` | Import; `--undo ID\|last` reverts. |
| `openvault audit [verify]` | Show / verify the audit log. |
| `openvault unlock [NAME…] [--for 15m]` / `openvault lock` | Approve secrets ahead of time (no names: all not tagged `confirm`) / end every grant. |
| `openvault grants` | What is approved right now, where, and for how long. |
| `openvault phone enroll\|status\|sync\|push\|notify\|remove` | Approve from your iPhone with Face ID. |
| `openvault sync …`, `openvault mac …` | [Use the vault on all your Macs](#use-it-on-all-your-macs-icloud-drive). |
| `openvault mcp` | MCP stdio server for agents. |
| `openvault update [--check] [--from-source]` | [Update](#updating) to the latest release. Humans only. |

`ov` is a short alias for `openvault`.

## Approve once, per secret

The first use of a secret asks for Touch ID. That secret then stays open in that
project for 15 minutes; every other secret still asks for itself.

```sh
openvault run --env GITHUB_TOKEN -- gh pr list   # Touch ID
openvault run --env GITHUB_TOKEN -- gh pr view   # no prompt
openvault unlock github/token --for 1h           # approve ahead of time
openvault grants                                 # what is open now
openvault lock                                   # end everything
```

* Grants end after their time (`"session_ttl": "15m"` in `vault.json`, `0` disables
  them), on `openvault lock`, when the Mac sleeps, and (if approved at the Mac) when
  its screen locks.
* `openvault unlock` without names opens every secret not tagged `confirm`.
* Secrets tagged `confirm` need a fresh approval for every single use.
* A small per-user process remembers grants. It holds keys for the approved secrets
  only, never the vault's key, and never writes them to disk.
  See the [threat model](docs/THREAT_MODEL.md#grants-approve-an-item-once-use-it-for-a-while).

## Approve from your iPhone

Away from the Mac, approve with Face ID: the phone shows which app wants which secrets for
which command, and you choose how long (once, 15 minutes … 8 hours) or deny. Its history
says how earlier requests ended, also those you answered with Touch ID at the Mac.
These grants stay valid while the Mac's screen is locked, but the Mac must be awake.

1. Install the app from [`ios/`](ios/README.md) with Xcode (no App Store; needs iOS 17,
   Face ID, and Tailscale on both devices).
2. At the Mac: `openvault phone enroll`, scan the code in the app, check that both
   show the same code, type `yes`, Touch ID.

When something needs approval, open the app; requests wait 5 minutes. To be told, set up
[push notifications](#push-notifications), or any command of your own that reaches your
phone: `openvault phone notify 'my-notify "openvault"'`. It gets no details. New or changed secrets can be approved on the phone after the next
Touch ID at the Mac (`openvault phone sync` does it right away).

No approval goes through a server: the phone talks to the Mac's Tailscale address, and only
while a request is waiting and for ten minutes after it. Approvals are cryptographically bound to one request, and
values never leave the Mac. [How and why](docs/THREAT_MODEL.md#approval-from-the-iphone-face-id).

One iPhone can be paired with several Macs: run `openvault phone enroll` on each and add it
under *Macs* in the app. Every Mac gets its own keys, and requests say which Mac they are
from (notifications too, in an app built as in [ios/README.md](ios/README.md#push-notifications)
on the command line). To remove one, remove it in the app and run `openvault phone remove`
on that Mac.

### Push notifications

Optional. Your Mac tells Apple's push service directly that something is waiting; tapping
the notification opens that request. Without this, everything works as before.

This needs a paid Apple Developer Program membership, because the app and the key must
belong to the same team. Once:

1. Build the app [with push notifications](ios/README.md#push-notifications).
2. In your [developer account](https://developer.apple.com/account/resources/authkeys/list),
   *Keys* → **+** → *Apple Push Notifications service* → *Configure*: environment **Sandbox**
   (for an app installed from Xcode), *Topic Specific*, the app's bundle identifier.
   Download the `.p8` file and note the key id and your team id.
3. At the Mac, with the app open on the phone:

   ```sh
   openvault phone push AuthKey_XXXXXXXXXX.p8 --key-id XXXXXXXXXX --team-id YYYYYYYYYY
   ```

   This puts the key into the login Keychain without showing it, connects the phone and
   sends a test notification. Then move the file to a safe place or delete it.

An app from TestFlight or the App Store is on Apple's production service. For that, create a
second key with environment **Production** and import it with `--production`; the first one
stays in use for builds from Xcode. Push only works for an app signed by your own team, so
the App Store build of OpenVault cannot be rung with a key of yours.

If somebody can use Touch ID at the Mac, the phone rings only after eight seconds. When a
request is answered at the Mac, expires or is cancelled, its notification is replaced quietly
by one that says so.

`openvault phone push` alone connects and tests again (after pairing another phone, say);
`openvault phone push --off` deletes the keys from this Mac. While
`openvault phone push` waits for the phone (2 minutes at most), new requests do not reach the
phone; they do when it ends. A push that fails never holds up an approval; the reason is in
`openvault audit`.

Apple sees a fixed text, a random request id and a tag for the pairing (the app turns it
into the Mac's name on the phone), and [what any sender
shows](docs/THREAT_MODEL.md#approval-from-the-iphone-face-id): no names, project, command or
requester.
The Mac where the request was made sends the push, and only if it has the key and is paired
with the phone, so two Macs that share a vault never send twice. The key does not sync.

## Use it on all your Macs (iCloud Drive)

Every Mac keeps a complete vault and unlocks it with its own Secure Enclave key. iCloud
Drive only carries sealed change files between them. No server, no daemon: each openvault
command first picks up what the other Macs did.

**On the Mac that has the vault:**

```sh
openvault sync on        # saves a backup, copies the secrets to iCloud Drive/openvault, checks them
```

**On the new Mac** (same iCloud account, iCloud Drive on):

```sh
brew install age-plugin-se
cargo install --locked --git https://github.com/ElevenRyu/openvault openvault
openvault mac join       # shows a code and waits
```

**Back on the first Mac:** run `openvault mac approve`, enter that code, Touch ID. The new
Mac asks for its own Touch ID and is ready. The same recovery key works for both.

| Command | What it does |
|---|---|
| `openvault sync` | Sync now and wait for downloads. Also repairs damaged local files. |
| `openvault sync status` | Folder, problems, and secrets that were changed on two Macs at once. |
| `openvault sync pick NAME VERSION` | Settle such a conflict. Compare first: `openvault get NAME --version VERSION`. |
| `openvault sync off` / `on` | Stop / resume on this Mac. The vault stays complete here. |
| `openvault mac list` | The approved Macs. |
| `openvault mac remove MAC` | Change the vault's keys and lock that Mac out of everything new. |

* **Nothing is overwritten silently.** If two Macs change a secret before they hear of each
  other, both versions are kept until you pick one. An edit wins over a simultaneous delete.
* **Offline, not downloaded yet, files missing from the folder:** openvault says so and works
  with this Mac's copy. Only `openvault rm` deletes a secret on the other Macs.
* **Per Mac, never synced:** the audit log, the phone pairing, the push notification key, grants, unlock settings and
  import undo records. `--scope` directories are absolute paths, so a scoped secret
  only works on Macs that have the same path.
* **Removing a Mac** prints a **new recovery key** (the old one stops working), and any third
  Mac has to join again. It cannot take back what that Mac already had: if it was lost or
  stolen, also replace the secrets themselves where they were issued.
* **To go back:** `openvault sync off` on every Mac, then delete the iCloud folder. Or restore
  the backup that `sync on` made (`~/.openvault.backup-…`).
* Do not sync, commit or copy `~/.openvault` itself to another Mac (Migration Assistant
  does that too): move such a copy aside and use `mac join`.

What somebody who can write to the folder can and cannot do:
[threat model](docs/THREAT_MODEL.md#4-someone-who-can-write-to-the-synced-folder).

## Using it with agents

**Projects** declare what they need in a committed `.openvault.toml` (refs, never values):

```toml
allow = ["github/*", "openai/key"]   # optional; defaults to the [env] refs
confirm_tags = ["prod"]              # these always need a fresh Touch ID

[env]
GITHUB_TOKEN = "secret://github/token"
OPENAI_API_KEY = "secret://openai/key"
```

Then `openvault run -- npm test` just works, `openvault env` shows the agent what
is available, and anything not listed is refused (and the denial is audited).

**Agent instructions:** copy [`skills/openvault/SKILL.md`](skills/openvault/SKILL.md)
into your agent's skills (e.g. `~/.claude/skills/openvault/`). It tells agents to
discover with `search`/`env`, inject with `run`, never ask you to paste a secret,
and never use `--reveal`.

**MCP:** add the server to your agent, e.g. for Claude Code:

```sh
claude mcp add openvault -- openvault mcp
```

Tools: `search`, `list_env`, `run` (argv + env names/refs, cwd, timeout). No tool
returns a value; `run` returns redacted stdout/stderr and the exit code, and its
child gets a minimal environment.

**What an agent sees:**

```console
$ openvault get github/token | cat
openvault: refusing to print a secret to a non-terminal (pipe, file or agent). Secrets are never printed for programs or agents: use `openvault run --only github/token -- <cmd>` to inject it instead
$ openvault run --env GITHUB_TOKEN -- sh -c 'echo $GITHUB_TOKEN; echo -n $GITHUB_TOKEN | base64'
[REDACTED:github/token]
[REDACTED:github/token]
```

## Importing

Every import shows a preview, never prints values, is undoable, and names things
deterministically (`slug(title)/field`, `-2` for duplicates):

```sh
openvault import export.1pux --dry-run          # preview table: ACTION NAME SOURCE
openvault import export.1pux --prefix 1p        # writes; prints a batch id
openvault import --undo last                    # or --undo 20261124-101500-ab12
```

| Source | How to export | Format flag (auto-detected) |
|---|---|---|
| 1Password | File → Export → `.1pux` (or CSV) | `1pux`, `1password-csv` |
| Bitwarden | Tools → Export vault → `.json` (**unencrypted**) | `bitwarden` |
| Apple Passwords | File → Export All Passwords → CSV | `apple-csv` |
| LastPass | Advanced options → Export → CSV | `lastpass-csv` |
| `.env` | — | `--from-env-file .env` (keeps `KEY` as the env var) |

Conflicts with existing names: `--on-conflict skip` (default), `overwrite`
(undo restores the old value), or `rename` (`name-2`). Imported exports are
plaintext — `--shred` overwrites and deletes the file afterwards.

## Updating

At the Mac, in a terminal:

```sh
openvault update            # shows the installed and latest version, asks, then Touch ID
openvault update --check    # only shows them
```

`update` downloads the latest [release](https://github.com/ElevenRyu/openvault/releases)
and installs it only if all of this holds, checked before the new program is run:

- its code signature is intact;
- it was signed with Developer ID by openvault's publisher (Apple team `5KN84G3HTQ`);
- Apple confirms, online, that it notarized exactly this program;
- it is newer than the installed version.

Otherwise the installed version stays. You need no Xcode, Rust or Apple account, and macOS
does not ask for the Keychain again: every release has the same signature.

Only a person can do it: it refuses to run without a terminal (so agents and the MCP
server can't), and asks for Touch ID or the passphrase of the vault in `~/.openvault`,
whatever `OPENVAULT_HOME` says. Without a vault there it refuses; run the install command
instead. `ov` becomes a link to `openvault`, so both are always the same version.

After an update, restart agent sessions that were already running; their MCP servers are
still the old version. What you trust when you update:
[threat model](docs/THREAT_MODEL.md#updating-openvault-update).

### Switch from a version you built yourself

Once on each Mac, in a terminal:

```sh
curl -fsSL https://raw.githubusercontent.com/ElevenRyu/openvault/main/install.sh | sh
openvault ls                # if macOS asks: login password, Always Allow
openvault phone push        # only with push notifications: the same
```

It replaces the `openvault` on your `PATH`, after the same checks of signature and
notarization. Your vault, the Secure Enclave key, the paired iPhone and the other Macs stay
as they are. macOS asks one last time for the Keychain items `openvault.meta` and, with push
notifications, `openvault.apns`; it does not if your build was signed with a certificate
of team `5KN84G3HTQ`.

### Build it yourself instead

```sh
openvault update --from-source
```

This fetches `main` over HTTPS, builds that exact commit on your computer with the committed
`Cargo.lock`, checks that the new binary runs and reports the commit, and only then swaps it
in. On Linux plain `openvault update` does this, and on Intel Macs it is the only way. It uses
`/usr/bin/git`, and `cargo` with `rustc` from `~/.cargo/bin`, Homebrew (its `rustup` too),
`/usr/local/bin` or `/usr/bin` — not from your `PATH`. Your cargo configuration and
environment are ignored and crates are downloaded afresh, so it takes about a minute.

On a Mac such a build is signed ad hoc, so macOS takes every new one for a new program and
asks for your login password again (**Always Allow**). Signing it with a certificate that
Apple issued ends that. A free Apple account is enough: Xcode → *Settings* → *Accounts* →
*Manage Certificates* → *Apple Development*. Then, once on each Mac:

```sh
security find-identity -v -p codesigning          # lists your certificates
openvault sign "Apple Development: …"             # the one you pick; asks, then Touch ID
openvault ls                                      # Always Allow, one last time
openvault phone push                              # only with push notifications: the same
```

`openvault update --from-source` signs every new build with the same certificate and installs
nothing if that fails. A certificate name need not say which team it belongs to, so openvault
never picks one itself. Prefer a certificate of your **own personal team**: everyone who holds
a signing key of the chosen team can make a program the Keychain takes for openvault.
`sign` needs the vault (`openvault init` first). After `cargo install` by hand, run
`openvault sign` again (no prompt follows). What this trades away:
[threat model](docs/THREAT_MODEL.md#a-stable-signature-openvault-sign).

Plain `openvault update` goes back to the published version, without your signature; a
published version is never signed again, and `openvault sign` refuses it. (It asks Apple
whether the version is a published one. Offline it cannot tell and would sign it; the next
`openvault update` puts the published version back.)

### Publish a release

For the publisher's Mac only, after the merge, once CI is green on `main`:

```sh
scripts/publish.sh             # the head of main
scripts/publish.sh --rehearse  # everything but the release
```

It refuses a commit that is not on `main` or whose CI is not green, builds it from a clean
checkout with the committed `Cargo.lock`, signs and notarizes it, uploads a draft, compares
what GitHub stored, publishes, and then downloads and checks the public file the way
`update` does. It asks once for Touch ID or the iPhone, to use the App Store Connect key held
in openvault. The Developer ID certificate runs out on 2028-01-31; releases signed before
stay valid, and a new certificate of the same team needs no change here.

## Threat model (summary)

Full version: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Security checklist and
reporting: [SECURITY.md](SECURITY.md).

* **Malicious/prompt-injected agent:** cannot print values (`get` refuses
  non-terminals; `--reveal` needs a terminal + Touch ID), output of `run` is
  redacted in several encodings, child env is minimal, per-project allowlist and
  scopes are enforced, every use is in a tamper-evident audit log, and in Secure
  Enclave mode every secret needs your fingerprint or face before it opens. Redaction is a seatbelt, not a
  sandbox: a command you let run *has* the secret.
* **Other local users:** 0700/0600, and openvault refuses to run on loose permissions.
* **Stolen disk / backup / iCloud folder:** sees ciphertext only — not even names.
  Values need the Secure Enclave (non-exportable) or an scrypt passphrase.
* **Someone who can write to the iCloud folder:** cannot add a Mac, read anything, or change
  what secrets are encrypted to; can withhold updates or delete the shared copy.
* **Malicious import file:** size and zip-bomb caps, fuzzed panic-free parsers.
* **Supply chain:** cargo-deny + cargo-audit, `unsafe` confined to one module,
  reproducible and static release builds; on a Mac, updates must carry the publisher's
  Developer ID signature and Apple's notarization.

## Building

```sh
cargo build --release      # target/release/openvault and target/release/ov
cargo test                 # unit + end-to-end tests
bench/bench.sh             # needs hyperfine
```

License: MIT OR Apache-2.0.
