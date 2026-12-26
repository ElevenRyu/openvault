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

## Files

* `OpenVault/Protocol.swift`, `Transport.swift`: the protocol, tested against the real
  binary by `tests/phone.rs` through `harness/main.swift` (software keys, macOS).
* `OpenVault/Keys.swift`: Secure Enclave keys and Face ID. The Simulator does not support
  Face ID-bound Secure Enclave keys, so pairing works on a real iPhone only.
* `OpenVault/Style.swift`: the look shared by all screens and the mark. The app icon is
  drawn from the same mark by `harness/icon.swift` (how to run it is in the file).
