# OpenVault for iPhone

Approves requests of `openvault` on your Mac with Face ID. Protocol and reasoning:
[threat model](../docs/THREAT_MODEL.md#approval-from-the-iphone-face-id).

## Install

Needs Xcode 16 or later, an iPhone with Face ID, a passcode and iOS 17 or later, and
Tailscale on both devices.

1. Connect the iPhone and open `OpenVault.xcodeproj`.
2. Targets *OpenVault* and *Notify* → *Signing & Capabilities*: choose your team. If the
   bundle identifier is taken, set the project's build setting `OPENVAULT_ID` to your own.
3. Select your iPhone and press Run. iOS may ask you to turn on Developer Mode and to
   trust the developer under *Settings → General → VPN & Device Management*.
4. On the Mac run `openvault phone enroll` and follow it. For another Mac, do the same there
   and add it under *Macs* in the app.

With a free Apple account the app stops opening after 7 days until you press Run again
(the pairing survives); with a paid membership it lasts a year.

## Push notifications

Optional; needs a paid Apple Developer Program membership (Apple does not offer push to free
accounts). Under *Signing & Capabilities* choose the paid team, press **+ Capability** and add
*Push Notifications*. Xcode then registers the bundle identifier as an explicit App ID with
that capability and renews the profile. Press Run, then continue
[on the Mac](../README.md#push-notifications).

On the command line, `PUSH_ENTITLEMENTS=OpenVault.entitlements` does the same as the
capability button, and also lets the notification extension (`Notify/`) read the names of
your Macs, so a notification says which one it is from:

```sh
xcodebuild -project OpenVault.xcodeproj -scheme OpenVault -destination generic/platform=iOS \
  -allowProvisioningUpdates DEVELOPMENT_TEAM=<team id> PUSH_ENTITLEMENTS=OpenVault.entitlements
```

Without it (the capability button alone) notifications work, but carry no Mac name. It is
not on by default because the app could then not be signed with a free account. A bundle
identifier of your own goes into the build setting `OPENVAULT_ID`. A script that passed
`CODE_SIGN_ENTITLEMENTS` must use `PUSH_ENTITLEMENTS` instead: the former would also give the
notification extension the app's private Keychain group.
If you switch to another team, the app loses its pairings: `openvault phone remove` on
each Mac, then pair again.

## Files

* `OpenVault/Protocol.swift`, `Transport.swift`: the protocol, tested against the real
  binary by `tests/phone.rs` through `harness/main.swift` (software keys, macOS).
* `OpenVault/Keys.swift`: Secure Enclave keys and Face ID. The Simulator does not support
  Face ID-bound Secure Enclave keys, so pairing works on a real iPhone only.
* `OpenVault/Push.swift`: registers with Apple's push service, once the Mac can send, and
  remembers which notification was tapped.
* `OpenVault/MacsView.swift`: the paired Macs. `Shared/MacNames.swift`, `Notify/`: the Mac's
  name on a notification.
* `OpenVault/RequestView.swift`: one request. `HistoryView.swift`, `History.swift`: how
  earlier ones ended. `Shown.swift` makes text from a Mac safe to read.
  `Shared/PushOutcome.swift`: how a request ended, from a push.
* `Shared/ko.lproj`: the Korean texts of the app and the extension. English is in the code.
* `OpenVault/Style.swift`: the look shared by all screens and the mark. The app icon is
  drawn from the same mark by `harness/icon.swift` (how to run it is in the file).
