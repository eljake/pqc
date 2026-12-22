# Privacy Policy

**pqc** (the command line program and the desktop app) · Last updated: 22 December 2026

pqc encrypts, decrypts and signs files on your own computer. It does not collect, send or share any information about you.

## What pqc does with your data

- **Everything happens on your device.** The files, folders and text you encrypt, decrypt or sign, your passphrases and your keys are processed locally and are never sent anywhere.
- **No network connection.** pqc does not connect to the internet. It has no accounts, no sign-in, no analytics, no telemetry, no crash reports, no advertising and no automatic update check.
- **No data is collected.** The developer receives nothing from your use of the app and has no way to see your files, keys or passphrases.

## What pqc stores on your device

pqc stores only the following, in a folder for your user account (on Windows, `%APPDATA%\pqc`):

- **Your keys**, in the key folder (`keys`, or a folder you choose). In the Microsoft Store version the default key folder is `Documents\pqc\keys`, so that uninstalling the app does not delete your keys. A secret key can be protected with a passphrase. You decide whether to back up, share or delete these files. Never share a secret key (`.sec`); a public key (`.pub`) is meant to be shared.
- **One setting**: the location of the key folder, if you changed it (`gui-settings.txt`).

Files that pqc creates (encrypted files, decrypted files, signatures) are saved only where you tell it to. Passphrases are held in memory only while they are needed and are not written to disk.

## Sharing

pqc shares nothing. Files you encrypt or sign, and public keys you export, leave your device only if you send them yourself, for example by e-mail.

The Help tab contains a link to the project page. It opens in your web browser only if you click it, and the website's own privacy practices then apply.

## Children

pqc collects no personal information from anyone, including children.

## Your rights

Because pqc holds no data about you on any server, there is nothing for the developer to access, correct or delete. You control all of your data on your own device. Uninstalling pqc and deleting its folder removes everything it stored. Deleting your secret keys is permanent and cannot be undone.

## Changes to this policy

If this policy changes, the new version will be published with a new date at the top, in the project repository.

## Contact

Questions about this policy: open an issue at <https://github.com/eljake/pqc/issues>. To report a security problem privately, see [SECURITY.md](SECURITY.md).

The source code is open (GPL-3.0), so every statement above can be checked: <https://github.com/eljake/pqc>.
