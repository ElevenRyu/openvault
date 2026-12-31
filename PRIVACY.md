# Privacy

OpenVault for iPhone and the `openvault` command do not collect any data. There is no
account, no server of ours, no analytics, no advertising and no third-party code in the app.

## What stays on your devices

* **Pairing.** The iPhone keeps, in its Keychain, the address of each paired Mac, a pairing
  key and two keys made in the Secure Enclave. Removing a Mac in the app deletes them.
  They are not backed up or synced.
* **Names of secrets.** A request from your Mac lists the names of the secrets it wants to
  use, the project folder and the program. The app shows them and does not store them.
* **Secret values** never leave the Mac.
* **Face ID** is handled by iOS. The app never sees biometric data.
* **Camera** is used only to scan the pairing code. No image is kept or sent.

## What travels over the network

* The app talks only to your own Macs, directly, over your private network (Tailscale is a
  separate product with its own privacy policy). Messages are encrypted with the pairing key.
* Notifications are optional. If you set them up, the app gives your Mac its Apple push
  address, and your Mac asks Apple's push service to ring the phone. Apple receives a fixed
  sentence, a random request id and a tag for the pairing; never a secret, a secret's name, a
  project or a command.

We receive none of this.

## Contact

Open an issue at <https://github.com/ElevenRyu/openvault/issues>. Please do not put secrets
in an issue. For security reports see [SECURITY.md](SECURITY.md).
