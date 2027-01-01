# iPhone app 1.1: what you approve, what already happened, what was approved

## Why the three complaints happened

| Complaint | Cause | Evidence |
|---|---|---|
| No history | The Mac's audit log had grants and denials as free text, without request id, project or command, and nothing sent it to the phone. The phone stored nothing | read in code |
| "Approved on the Mac, then a push, and nothing says so" | **Mostly the Mac.** It rang the phone at the same moment as it offered Touch ID, never took the push back, stopped listening two seconds after the answer and kept no result. **The phone** could then only say "does not answer" (from the push) or "Nothing to approve" (from the icon) | reproduced: unchanged app in the Simulator, unchanged Mac program, throwaway vault. The tap was simulated, and the Mac's approval used the passphrase in place of Touch ID |
| Approval is hard to read | The request carried only names, duration, project path and a chain such as `openvault < python3.12 < zsh < claude.exe < …`, cut after five. No command, no app name, no description. The screen never said that "15 minutes" opens the key to **every** program in the project | real request |

Before: ![before](images/app-redesign/0-before.png)

## Approval screen

**A (recommended, built):** four facts, always in the same order and place: who, which key, which command, how
long. Rows are found without reading, work for several keys, and need no Korean particles after names.

![A](images/app-redesign/1-approval-A-recommended.png)

**B:** one sentence, and the duration chosen by the button. It is friendlier for one key, but the eye has to find
the facts in a sentence, and it has two approve buttons. The picture also shows the danger: the layout cut the
command off. A never does that.

![B](images/app-redesign/2-approval-B.png)

- A seal marks what the iPhone verified (key names). The rest "is what the Mac reports".
- The requester's own words (`--reason`) are quoted in a dashed frame: "not checked".
- The folder is shown in full, its own name in bold, because `v2/evil/website` is not `website`. The Mac refuses a
  path it cannot send whole.
- A command (or path) too long for the screen says in orange how much is missing, and the approve button appears
  only after the details were opened. Invisible characters and shortened words leave marks: `⟨U+202E⟩`, `⟨+37⟩`.
  Hebrew and Arabic letters stay in the order typed, so they cannot turn around what is next to them.

## Requests that are over, and history

![handled](images/app-redesign/3-handled.png)
![history](images/app-redesign/4-history.png)
![home, offline, mixed versions](images/app-redesign/5-home-offline-old-versions.png)

- **The push:** with somebody at the Mac it is sent only after 8 seconds. If a request then ends at the Mac,
  expires or is cancelled, a second, silent push replaces the first (same `apns-collapse-id`). Apple documents this
  replacement. It documents background pushes, which could delete a notification, as not guaranteed
  and dropped after a force quit, so they are not used.
- **An answer that comes too late** shows how the request really ended, never just "not approved". After a late
  denial the app says how to end the approval.
- **Cancelling Touch ID is not a denial:** the phone can still answer. Only the phone can deny.
- **Two Macs:** each keeps and sends only its own history; the phone merges them and says how current each is.
  A Mac answers while a request waits and for ten minutes after, so later events arrive next time.

## What is stored and sent

| Where | New | Never |
|---|---|---|
| Mac, `audit.log` (0600, hash chain, not synced) | one line per request: id, result, means, phone, duration, key names, app, program name, folder, times | values, arguments |
| iPhone, one file (encrypted while locked, no backup) | a copy, 90 days, 500 per Mac; *Clear* deletes it | values, arguments, descriptions |
| Apple | *that* and *when* a request ended, and a sealed blob of constant length | names, result, project, command |

Arguments are left out because people type secrets there. The live request does show them, over the sealed channel.

## Protocol: additions only

Signing and verification are unchanged, and the signature covers the new fields because it covers the whole
text. The request stays `v: 1` with optional fields, and events are sent only when asked for.

| | Old Mac (build 23) | New Mac |
|---|---|---|
| **App 1.0** | as today | as today, plus: fewer pushes, the silent replacement, and "Not waiting any more" in place of "does not answer" |
| **App 1.1** | approves; says that the command is unknown; history holds only this phone's answers; after Touch ID at the Mac still "cannot be reached" | everything |

`YES-GRANT.md` fits: its requests are `v: 2`, which both app versions refuse, and a second approver needs only a
new value of `how` in the history.

## Release

1. **Mac first** (`scripts/publish.sh`, then `openvault update` on each Mac), **then app 1.1 (build 3)** on
   TestFlight. The other order is safe too, but shows little that is new.
2. **Roll back the Mac:** set the release back to a draft, then run the install command again: it fetches the latest
   public release, build 23. `openvault update` itself never installs an older build. Old programs
   read the new audit log. The app needs no rollback.
3. 1.0 (build 2) in App Store review is not touched.

Limits: a program running as you on the Mac can fake everything without a seal, and the history. If the Mac sleeps
or is locked with `openvault lock` while a request waits, no second push is sent.
