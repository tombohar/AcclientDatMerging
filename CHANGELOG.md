# Changelog

## 8 (pre-release)

From an independent review of 7, aimed at what an end user could hit.

- **setup.exe carries the signed list** that was current at build time, so a new player's very first launch for a
  participating server needs no lookup, and old lists are never accepted below that floor.
- **Hello only when the hook is in place.** On a client the patch cannot hook, it no longer tells the server "patched".
- **Switching on while the game runs is sturdier:** a fresh thread list on every try, threads that exit or cannot be opened
  mean "try again", only the threads that were stopped are resumed.
- **Ordinary servers are safer still:** the logic is not started for a list lookup while a new logic is on trial, and not at all
  after it crashed two lookup launches in a row (`acoverlay.lookup`), until a launch for a known server completes. Loading the
  logic can no longer raise a system dialog.
- Two clients refreshing the list at once cannot roll it back one step; over-long list entries are refused, not cut short.
- `tools/Sign-List.ps1` chooses a date-based SEQ and refuses one that clients would ignore.
- Docs and installer text corrected (what the lookup leaves on disk, what is replaced, Smart App Control).

## 7 (pre-release)

**Servers are recognised automatically.** A player installs the patch once; after that every participating server just
works, with no `servers.txt` to edit and no installer per server.

- **Signed list of participating servers** (`overlay\servers.signed`, format in PROTOCOL.md): published by the project,
  signed with the release key, never rolled back (`SEQ`), data addresses must be https. `tools/Sign-List.ps1` makes it;
  `servers/servers.list.txt` is its source; admission is described in SERVERS.md.
- **Automatic refresh.** The logic looks for a newer list at most once an hour when the game is started for a server it does
  not know (so a brand-new server works at the player's very first launch for it) and once a day for a server it works for.
  The look is a single GET of one small file, on a background thread; a failed look is not repeated at every launch.
- **Switching on while the game runs.** A server that turns out to be on the list only after the game has started is hooked
  at that moment, with every other thread stopped for the instant of the write and none inside the bytes being replaced.
- **Generic installer.** `setup.exe` no longer needs any server baked in (`tools/servers.generic.txt`); it does not create
  or touch `servers.txt` then. A servers file can still be baked in for a server that is not on the list.
- The loader starts the logic for an unknown server only when a list lookup is due; the logic does nothing to the game for it.
- Tests: 60 + 18 scenarios (list verification, rollback, replay of an older list, wrong key, edited or cut-off list, CRLF copy,
  daily and hourly timing, failed lookups, removal, and switching on under a thread that calls the hooked function non-stop).

## 6 (pre-release)

Security and robustness release, prepared for public use. (Version 5 was an internal build on the way here.)

- **Signed code updates.** A downloaded `acoverlay.dll` is installed only if it carries a valid ECDSA P-256 signature by
  the publisher's key (checked by the logic and again by the loader), and is newer than anything installed before.
  The old unsigned self-update (a network-path code-execution risk) is gone. New tools: `tools/New-ReleaseKey.ps1`,
  `tools/Sign-Release.ps1`.
- **HTTPS data.** `overlay\servers.txt` lines may carry a base URL (`host:port https://example.org/overlay`); the data is
  then fetched from it over TLS, redirects are refused, and a manifest must be complete (`END <count>`).
- **The loader decides.** It reads `-h` and `servers.txt` itself; for an unlisted server it does nothing at all.
  Values after `-a`, `-v`, `-p` are skipped when finding `-h`; BOM, spaces and `#` comments in `servers.txt` are tolerated.
- **The game thread no longer hangs on the network.** Bounded waits (manifest once ~4 s, a record ~2.5 s), a circuit
  breaker after repeated failures, overall time and size budgets per download, Content-Length must match.
- **Trial logic fixed.** A launch that quits normally clears the trial immediately; the timer is 5 minutes and only runs
  for an active server. Version high-water mark (`acoverlay.ver`) stops downgrades.
- **Records.** ID-keyed table with in-place replacement and a size cap that is logged, instead of a silent 16,384 limit.
- **Hook safety.** Checks the executable's PE timestamp and image size and the bytes of all three functions used;
  trampoline is never writable and executable at once.
- **Safer code.** Bounded string formatting everywhere, stack cookies, control-flow guard, deterministic builds,
  version resources, a message instead of a crash when `zlib1_real.dll` is missing.
- **Files.** PID-suffixed temp files, appended and size-capped log shared by all clients, stale cache temp files cleaned.
- **New `setup.exe`** (Install / Repair / Uninstall, finds the game, atomic with rollback, merges `servers.txt`, works
  without PowerShell). `Install-Patch.ps1` is gone.
- **Server side.** The reference server code is no longer in this repository (it is AGPL, this is MIT).
  `PROTOCOL.md` documents the protocol; `tools/build_overlay.py` builds the same files from DATs without a game server.
  `GET /ac-overlay/hello` added; v4 clients and servers keep working against v5.
- **From an independent review:** `setup.exe` carries the logic version it was built with, refuses to install an older logic
  than the machine has had, and keeps the version floor across an uninstall; the `servers.txt` merge is overflow-proof and
  never overwrites a list it cannot read; an install that was cut off is finished or undone; the installer no longer
  loads system DLLs from its own folder. The game thread waits for the network at most 5 s per minute; a manifest cannot
  reserve memory by its line count; replaced records count against a 96 MiB cap. The loader installs the very bytes it
  verified, refuses a release that was taken back, and counts a logic DLL that cannot start as a strike even when the game
  then exits cleanly; downloads and swaps share one lock. The server-side list of patched addresses is capped and keyed
  by IPv6 /64.
- Tests: 43 end-to-end scenarios + 17 installer scenarios, including upgrades from the committed v4 build.

## 4

First published version: SHA-256 manifest and record hashes, on-demand record fetch, previous-logic rollback.

## 1–3

Prototype: stand-in zlib1.dll, hook of `DiskController::LoadDataEx`, plain-HTTP records, unsigned self-update.
