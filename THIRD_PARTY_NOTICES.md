# Third-party notices

Bimmhacks Pocket for iPhone is a standalone Swift re-implementation of the Bimmhacks MGU tooling.
Its protocol logic and bundled assets are derived from the following upstream projects. Each
contribution keeps its original licence; this document records provenance as the ports land.

## idrive7-8-ssh-root (root over ENET, flash, HSFZ/UDS, SSH enrolment, coding read/write)

- Upstream: the `idrive7-8-ssh-root` project (`mgu7/` package: `hsfz.py`, `flash.py`, `enroll.py`,
  `diag.py`, `discovery.py`, `identity.py`, `preflight.py`) and `data/assets/` (SecurityAccess
  keys/certificate and the flash payload).
- Licence: **The Unlicense / public domain.** "This is free and unencumbered software released into
  the public domain." Freely portable; attribution retained here as a courtesy.
- Ported into: `Core/Enet.swift`, `Core/Flash.swift`, `Core/Enroll.swift`, `Core/Coding.swift`
  (read path), and the bundled flash assets.

## mgu-store (on-car App Store installer + style/source catalogue)

- Upstream: the `mgu-store` project — `mgu-install.js` and `sources.json`.
- Licence: **GNU General Public License v3.0 (GPL-3.0).** The Store-install orchestration ported
  into `Core/Store.swift` is a derivative work, so this repository is distributed under GPL-3.0
  (see `LICENSE`).
- Ported into: `Core/Store.swift`, `Core/Ssh.swift` (install over SSH on a rooted unit).

## Bimmhacks desktop/box (coding backup/restore protocol, signer seam, gates)

- Upstream: the Bimmhacks installer (`installer/coding_backup.py`, `installer/srec.py`,
  `installer/signer/`). The `27 02` signing credential is **not** included and is never bundled —
  it lives only in the maintainer's personal signed build (iOS Keychain / an uncommitted file).
- Ported into: `Core/Coding.swift` (restore path), `Core/Signer.swift` (bench-key path for tests
  only).

## Swift dependencies

- `swift-nio-ssh` (Apache-2.0), added in the Store-install milestone for the on-device SSH client.
