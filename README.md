# AcclientDatMerging (the AC Overlay client patch)

Lets a **stock, unmodified retail `acclient.exe` and retail DATs** show world content that only a custom
server has. Nothing in the player's DATs is ever written, so they can still log into every other server.

Version 7. Status: pre-release, used by one server (Aelrynth). MIT licence.

## For players

Run `setup.exe` and press **Install / Repair**. That is all: from then on, **any participating server works without
anything else to set up**. The first time you start the game for one, the patch recognises it (from a signed list it keeps
up to date) and creates its own folder. It finds your game folder, checks that `acclient.exe` and
`zlib1.dll` are the stock retail files, and adds a few small files. **Uninstall** puts the game's files back exactly (one tiny file, `acoverlay.ver`, stays on purpose, so that an old installer cannot take a newer patch back).

- Your `.dat` files and `acclient.exe` are never opened for writing.
- The patch changes nothing in the game unless you start it for a participating server: one named in the project's
  **signed list** (see [SERVERS.md](SERVERS.md)) or in your own `overlay\servers.txt`. Every other server sees a normal
  game: no request to it and no records. All the patch does for such a launch is look for a newer copy of that signed list
  on a background thread, at most once an hour (once a day while you play a listed server): one small download that says
  nothing about which server you are joining. That lookup keeps two small files in `overlay\` (`servers.signed`,
  `servers.check`) and writes to `acoverlay.log` only when the list changes or a list does not verify.
- If anything goes wrong (server down, bad download, unexpected client) the game just runs as stock.
- Windows may warn about an unsigned download ("Windows protected your PC" → *More info* → *Run anyway*), and some
  antivirus tools dislike any program that replaces a DLL. The installer and DLLs are not code-signed (see
  [SECURITY.md](SECURITY.md)); the release comes with `SHA256SUMS` so you can check the file you downloaded. If Windows
  Smart App Control blocks it, that is the cause; there is nothing to configure in the patch.

## What it is

A stand-in `zlib1.dll` (the *loader*) placed next to `acclient.exe`. It forwards every zlib call to the original
(`zlib1_real.dll`) and, only for listed servers, loads `acoverlay.dll` (the *logic*), which hooks the client's DAT record
loader and answers requests for the records the server has added from a local cache it keeps in `overlay\cache\`.
Built for the 11.6096 client (SHA-256 of `acclient.exe` `bca95bbebed4b9ed1ff09d0da83144e2fc4208f63ad7ada5cb47c3ca207ccba9`);
on any other build it does nothing.

The logic can be replaced by the server, but **only by a release signed with the publisher's key**; see
[SECURITY.md](SECURITY.md) for exactly what is and is not trusted.

## For server owners

- [SERVER-GUIDE.md](SERVER-GUIDE.md): what to host, how to build the files from your supplementary DATs
  (`tools/build_overlay.py`, no game server needed), how to build a setup.exe with your server list.
- [PROTOCOL.md](PROTOCOL.md): the wire format, in full.

## What is in this repository

| | |
|---|---|
| `loader.c`, `zlib1_stubs.h`, `zlib1.def`, `loader.rc` | the loader (`zlib1.dll`) |
| `acoverlay.c`, `acoverlay.rc` | the logic (`acoverlay.dll`) |
| `common.h`, `releasekey.h` | shared code (SHA-256, signature check, `-h`/servers.txt parsing, the signed server list); the release **public** key |
| `servers/` | the list of participating servers (source of the signed list) and how a server gets on it |
| `installer/` | `setup.exe`: Install / Repair / Uninstall, with the DLLs and your server list inside |
| `tools/` | `build_overlay.py` (static files from DATs), `New-ReleaseKey.ps1`, `Sign-Release.ps1`, `Make-Release.ps1` |
| `tests/` | end-to-end tests: a fake client, a mock server, 66 + 19 scenarios (`run_tests.py`, `test_installer.py`) |

Build (Visual Studio C++ tools, x86): `build.cmd`, then `installer\build.cmd <servers.txt> setup.exe`.
Test: `tests\build-tests.cmd`, then `python tests\run_tests.py` and `python tests\test_installer.py`
(the signing tests use PowerShell 7 and the deliberately public test key `tests/testkey.pem`).
Builds are deterministic (`/Brepro`), so a rebuild of a tag reproduces the released hashes with the same compiler.

## Licence

MIT, see `LICENSE`. The protocol is documented so a server can implement it independently; the reference
implementation inside the Aelrynth server is AGPL (it is part of that server) and is not in this repository.
