# Security

## Reporting a problem

Please use GitHub's private vulnerability reporting for this repository (Security tab → *Report a vulnerability*).
Do not open a public issue for something exploitable. There is no bounty; there is gratitude and a credit in the
changelog if you want one.

## What the patch is, security-wise

It is a DLL loaded into the game process, so it can do anything the game can. The design goal is that it does as
little as possible, for as few servers as possible, and that nobody can make it do more.

**What it touches.** Two DLLs next to `acclient.exe` (`zlib1.dll`, `acoverlay.dll`), the original kept as
`zlib1_real.dll`, a few small bookkeeping files, and the `overlay\` folder. It never opens a `.dat` file or `acclient.exe`
for writing, and never touches anything outside the game folder.

**When it acts.** Only when the game is started with `-h host:port` for a server that is in the player's own
`overlay\servers.txt` or in the **signed list of participating servers** (`overlay\servers.signed`). For any other server
it does nothing to the game: no records, no hook, no cache, no request to that server. (Exceptions: the list lookup below; and if `zlib1_real.dll` is missing or is not the original, the loader says so in a
message and in `acoverlay-loader.log`, for any server, because the game cannot run without it.)

**The signed list.** So that players need nothing else, the patch keeps a list of participating servers
(`host:port` and where each one's data lives). It is a text file published by the project and signed with the same release
key as the code (message `ACOVERLAY-LIST-1\n` + the file up to the `SIG` line). The patch accepts it only if the signature
verifies, and never replaces a list with one that has a lower `SEQ`, so a stale copy cannot bring back a server that was
removed (`setup.exe` carries the list that was current when it was built, which is the floor for a new install; a player who
has deleted the list and has no such floor would accept any older list the project once signed: nobody can forge one). Data addresses from the list must be `https://` (the data itself; the "hello" that tells a server this address runs a patched
client is a plain-HTTP GET to the game server's own port, and is sent only when the hook is really in place). Fetching it is the one request the patch makes when you start the
game for a server it does not work for: at most once an hour (once a day for a server it already works for), a plain GET of
one small file from the address compiled into the logic. The request carries no server name, account or command line; the
host of the list sees your IP address and the time, like any web request. If you do not want even that request, uninstall the patch. **Being on the list is the project vouching for a server:**
it means that server may supply records to the game's data loader on every patched machine, so admission is deliberate
(see [SERVERS.md](SERVERS.md)), and a server is removed by publishing a newer list.

**What the network can do.**

| | Trust |
|---|---|
| Records (data) | As trustworthy as the connection to the listed server. Each is checked against a SHA-256 in the manifest, which catches damage; an attacker who can rewrite the connection can rewrite the manifest. With an `https://` address in `servers.txt` nobody on the path can (Windows' own TLS validation, no overrides). Records are parsed by the game's own loader, so a malicious server could try to feed it malformed records: only list servers you trust. |
| Code (a new `acoverlay.dll`) | Installed only with a valid ECDSA P-256 signature by the publisher's release key, over its version and SHA-256, whatever the transport, and only if newer than anything installed before (the high-water mark survives an uninstall, and `setup.exe` refuses to install an older logic than the machine has had). A server, or someone controlling the network, cannot ship code. The signature is checked by the logic before it saves the file and again by the loader, on the very bytes it installs, before it installs it. |
| Redirects, oversized or truncated bodies, slow servers | Redirects are never followed; every download has a size and time budget and must match its `Content-Length` when one is sent; memory for records is capped (96 MiB) whatever a manifest claims; the game's thread waits for the network at most 5 s per minute in total, and not at all for 30 s after repeated failures. A hostile server can make its own content absent or stale, never hang or crash the game. |

**Failure behaviour.** A new logic DLL starts on probation: if the game dies on two launches in a row, or the DLL cannot
even start, it is set aside and the previous one comes back. It does not leave the game unplayable.

**The installer.** `setup.exe` loads only system DLLs from the system folder (it usually runs from Downloads), never
overwrites an existing `zlib1_real.dll`, never opens a `.dat` file or `acclient.exe` for writing, finishes or undoes an
install that was cut off, and refuses to touch a `servers.txt` it cannot read.

## The release key

The private key signs releases and lives on one machine, outside this repository (`*.pem` is git-ignored). Its public
half, `releasekey.h`, is compiled into the loader. Consequences:

- **If the key leaks**, someone could ship code to every patched player. The fix is a new key and a new `setup.exe` for
  everyone (the loader is the one part that cannot update itself).
- **If the key is lost**, no further logic updates can ship until players reinstall a loader with a new key.

`tests/testkey.pem` is a *test* key, public on purpose; only the test builds trust it.

## Honest limits

- **Local access beats everything.** Anyone who can write to the game folder can replace the DLLs directly. The patch
  does not defend against that, nor against malware already running as the player.
- **The installer and DLLs are not Authenticode-signed.** Windows SmartScreen / Smart App Control and some antivirus
  tools may warn or block. If Smart App Control is switched on *after* the patch is installed it can block `zlib1.dll`, and
  then the game will not start for any server: run `setup.exe` and press Uninstall (or turn Smart App Control off). Verify downloads against the release's `SHA256SUMS`. (Code signing costs money and is not
  planned; if that changes the changelog will say so.)
- **The login gate in the Aelrynth server** (`require_patched_client`) is an honest-player check, not authentication:
  fetching the manifest by hand passes it, and players behind one address share one answer. It keeps a list of IP
  addresses and last-seen times for 24 hours in `patched-clients.txt` on the server and nothing else; nothing leaves
  the server.
- The patch supports exactly one client build (11.6096). It checks the executable's PE timestamp, image size and the
  bytes of every function it uses before it hooks anything.
- No telemetry. The log (`acoverlay.log`, capped, in the game folder) contains server names, record ids and errors; it
  never contains the command line, account names or passwords.
