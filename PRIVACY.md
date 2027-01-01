# Privacy

OpenVault for iPhone and the `openvault` command do not collect any data. There is no
account, no server of ours, no analytics, no advertising and no third-party code in the app.

## What stays on your devices

* **Pairing.** The iPhone keeps, in its Keychain, the address and name of each paired Mac, a
  pairing key and two keys made in the Secure Enclave. They are not backed up or synced.
  Removing a Mac in the app deletes them; deleting the app alone may leave them in the iOS
  Keychain. When pairing, the iPhone tells your Mac its device name.
* **Names of secrets.** A request from your Mac lists the names of the secrets it wants to
  use, your description of them, the project folder, the program and its command. The app
  shows the command and the description and does not store them.
* **History.** The Mac's audit log records how each request ended: the names of the secrets,
  the program, the folder, when, and whether you used Touch ID or the iPhone. The app copies
  that from your Macs and keeps it for 90 days, readable only while the iPhone is unlocked
  and not part of a backup. Never a value, never the arguments of a command. *Clear* in
  the history deletes the copy, and so does removing the Mac.
* **Secret values** are never sent to the iPhone. They stay on the Mac, unless you turn on
  `openvault sync`: then encrypted copies go to your own iCloud Drive.
* **Face ID** is handled by iOS. The app never sees biometric data.
* **Camera** is used only to scan the pairing code. No image is kept or sent.

## What travels over the network

* The app talks only to your own Macs, directly, over your private network (Tailscale is a
  separate product with its own privacy policy). Messages are encrypted with the pairing key.
* Notifications are optional. If you set them up, the app gives your Mac its Apple push
  address, and your Mac asks Apple's push service to ring the phone. Apple receives a fixed
  sentence, a random request id, a tag for the pairing and what any push sender shows: the
  phone's push address, the app's identifier, when the request expires, your developer key and
  team ids and your Mac's internet address. Never a secret, a secret's name, a project or a
  command. When the request is over, Apple receives a second fixed sentence and how it ended,
  encrypted for your iPhone.

We receive none of this.

## Contact

Open an issue at <https://github.com/ElevenRyu/openvault/issues>. Please do not put secrets
in an issue. For security reports see [SECURITY.md](SECURITY.md).
