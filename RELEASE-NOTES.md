# Sonic Frameworks Keyring Release Notes

Sonic Frameworks Keyring is SonicDE's secure, desktop-wide store for your passwords.

## Unreleased

- The keyring can take on your new login password when you change it in System Settings, so it keeps opening by itself when you log in. A keyring with a password of its own is left alone.
- When logging in no longer opens your keyring, for example after your login password was changed somewhere else, you're asked once for the keyring's old password and it then opens with your login password again. Choose **Keep Separate Password** to keep the two apart; you won't be asked again.
- The wallet setup assistant speaks your language: its texts are translated into every language SonicDE ships, including 30 languages that had no translation for it before.
- Sandboxed apps that ask the keyring for their secret are told when it can't be handed over, instead of being told it worked when they received nothing.
- The keyring now records its messages through SonicDE's unified logging system, and `kwallet-query --verbose` keeps its output on the terminal so the secrets it handles never reach a log file.
- Behind the scenes: builds without compiler warnings, including against current GPGME releases.

## 6.31.0 (2026-10-20)

No SonicDE-specific changes in this release; it brings the package up to date with upstream.

## 6.30.0 (2026-09-12)

No SonicDE-specific changes in this release; it brings the package up to date with upstream.

## 6.29.0 (2026-08-07)

- Behind the scenes: better support for code editors and restored the project's code formatting rules.
