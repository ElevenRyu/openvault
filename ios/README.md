# OpenVault for iPhone

Approves requests of `openvault` on your Mac with Face ID. Protocol and reasoning:
[threat model](../docs/THREAT_MODEL.md#approval-from-the-iphone-face-id).

## Install

Needs Xcode 16 or later, an iPhone with Face ID, a passcode and iOS 17 or later, and
Tailscale on both devices.

1. Connect the iPhone and open `OpenVault.xcodeproj`.
2. Target *OpenVault* → *Signing & Capabilities*: choose your team. If the bundle
   identifier is taken, change it to one of your own.
3. Select your iPhone and press Run. iOS may ask you to turn on Developer Mode and to
   trust the developer under *Settings → General → VPN & Device Management*.
4. On the Mac run `openvault phone enroll` and follow it.

With a free Apple account the app stops opening after 7 days until you press Run again
(the pairing survives); with a paid membership it lasts a year.

## Push notifications

Optional; needs a paid Apple Developer Program membership (Apple does not offer push to free
accounts). Under *Signing & Capabilities* choose the paid team, press **+ Capability** and add
*Push Notifications*. Xcode then registers the bundle identifier as an explicit App ID with
that capability and renews the profile. Press Run, then continue
[on the Mac](../README.md#push-notifications).

On the command line, `CODE_SIGN_ENTITLEMENTS=OpenVault.entitlements` does the same as the
capability button:

```sh
xcodebuild -project OpenVault.xcodeproj -scheme OpenVault -destination generic/platform=iOS \
  -allowProvisioningUpdates DEVELOPMENT_TEAM=<team id> CODE_SIGN_ENTITLEMENTS=OpenVault.entitlements
```

It is not on by default because the app could then not be signed with a free account.
If you switch to another team, the app loses its pairing: `openvault phone remove`, then
pair again.

## Files

* `OpenVault/Protocol.swift`, `Transport.swift`: the protocol, tested against the real
  binary by `tests/phone.rs` through `harness/main.swift` (software keys, macOS).
* `OpenVault/Keys.swift`: Secure Enclave keys and Face ID. The Simulator does not support
  Face ID-bound Secure Enclave keys, so pairing works on a real iPhone only.
* `OpenVault/Push.swift`: registers with Apple's push service, once the Mac can send, and
  remembers which notification was tapped.
* `OpenVault/Style.swift`: the look shared by all screens and the mark. The app icon is
  drawn from the same mark by `harness/icon.swift` (how to run it is in the file).
