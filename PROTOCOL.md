# Overlay protocol, version 1 (client patch v5 and later)

A server that wants patched clients to see records its DATs do not hold publishes up to four things. Everything is
a plain HTTP GET; every response must be `200` with a `Content-Length`; **redirects are never followed**.

Servers should send a `Content-Length` (every static web server does). A client that is sent one checks the body against
it; a response without one is accepted but cannot be checked for truncation that way, only by the hashes and `END`.

Where they live is chosen by the player's `overlay\servers.txt` line:

    host:port                                  the game server (what the client passes to -h)
    host:port https://example.org/overlay      same, with the data at that base URL

Without a URL the base is `http://host:port/ac-overlay` (the game's TCP port; the game itself only uses UDP).
With a URL (`https` strongly recommended) the base is that URL. `<base>` below means either.

| Request | Response |
|---|---|
| `GET <base>/manifest` | text, see below |
| `GET <base>/rec/<ID>` | `<ID>` = 8 hex digits (upper case). Binary: `u16 flags (0)`, `u16 version`, `u32 iteration` (little endian), then the record's bytes exactly as stored in the DAT (uncompressed) |
| `GET <base>/patch` | the raw `acoverlay.dll` of the release the manifest's `PATCH` line describes (optional) |
| `GET http://host:port/ac-overlay/hello` | optional, game port only: `200 OK`. A server with a login gate (the Aelrynth server's `require_patched_client`) learns from it that this address has the patch when the data itself is served by a web server that cannot tell |

## Manifest

    AC-OVERLAY 1
    PATCH <version> <length> <sha256 hex> <signature hex>       (optional, at most one)
    <ID hex8> <version> <iteration> <length> <sha256 hex>        (one per record)
    ...
    END <number of record lines>

- Lines end in `\n` (`\r\n` is tolerated). Order of record lines is free; an id must not appear twice.
- `<length>` is the record's data length, i.e. `/rec/<ID>` is `<length> + 8` bytes. `<sha256 hex>` is of **everything**
  `/rec/<ID>` sends, header included. `<iteration>` and `<version>` are the DAT's.
- `END <n>` closes the manifest. A client treats a manifest whose `END` is missing or whose count differs as cut off
  or damaged and ignores it (it keeps what it has cached). **It is required when the player's servers.txt line has a
  URL**; for a game-port server without it (patch v4 servers) it is tolerated, and records absent from such a manifest
  are not deleted from the client's cache.
- Hashes are required with a URL, optional without. A record that is downloaded is only kept if its hash matches. If a
  newer version of a record cannot be fetched in time (the server is slow or down), the version already in the client's
  cache, which did match the hash it was fetched with, is still served rather than the game's own data; offline, the whole
  cache is served the same way.
- Limits a client applies: manifest ≤ 4 MiB, ≤ 65,536 records, one record ≤ 8 MiB, all record data held in memory
  (superseded copies included) ≤ 96 MiB; records beyond that are not used and the client says so in its log.

### What a client does with it

It compares the manifest with its cache (a cached record is current only if iteration, length **and hash** match),
downloads what is new or changed on four connections, serves a record the game needs right now first, writes each to
`overlay\cache\<host_port>\<ID>.rec` atomically, and deletes cached records a complete manifest no longer lists.
The game's own thread waits at most about 4 s once for the manifest and about 2.5 s for a record it needs, at most 5 s in
total per minute, and stops waiting for 30 s after five failed downloads or three waits that ran out in a row; whatever
is not there is simply the client's own data.

## Code updates (`PATCH`)

`<version>` is the logic DLL's integer release number. `<signature hex>` is 128 hex digits: an ECDSA P-256 signature
(IEEE P1363: `r || s`, 32 bytes each, over SHA-256) of the message

    "ACOVERLAY-PATCH-1\n"  ||  version as 4 bytes little endian  ||  SHA-256 of the DLL  (32 bytes)

made with the publisher's release key, whose public half is compiled into every loader and logic (`releasekey.h`).
A client acts only if all of these hold. The logic checks all of them before it saves a download; the loader, which is the
part that actually installs it at the next launch, checks 1, 3, 4 and 5 again on the bytes it installs (not on the file on
disk, which could change in between):

1. the signature verifies, 2. the downloaded bytes match `<length>` and the SHA-256 of the `PATCH` line (logic only),
3. `<version>` is higher than any release this machine has installed before (`acoverlay.ver`, which an uninstall keeps),
4. the file is a loadable patch DLL (loader only), 5. it is not a release this machine already had to take back.

A manifest with a `PATCH` line but no signature is ignored. Nobody but the key holder can ship code to patched
clients, whatever server or connection the manifest came from. See [SECURITY.md](SECURITY.md).

The release files are produced by `tools/Sign-Release.ps1`: `acoverlay.dll`, `version.txt`, `acoverlay.sig`.

## Compatibility

The v4 format (no `END`, no signature, three-field `PATCH`) is still accepted by v5 clients over the game port, and
v4 clients read a v5 manifest (they ignore the extra field and the `END` line), so a v5 server serves both.

## The signed list of participating servers

How a patched client learns, without any action by the player, which servers it should work for. One small text file,
published by the project (not by each server) at an address compiled into the patch:

    AC-OVERLAY-LIST 1
    SEQ 12
    SERVER 144.217.84.148:9020 https://aelrynth.com/overlay Aelrynth
    END 1
    SIG <128 hex digits>

- `SEQ` rises with every edit. A client never replaces the list it has with one that has a lower `SEQ`.
- `SERVER <host:port> <base URL> [name]`: `host:port` is what the player gives the game after `-h`; the base URL (`https://`
  only) is where `<base>/manifest` and `<base>/rec/<ID>` of that server live, exactly as for a `servers.txt` line.
- `END <n>` is the number of `SERVER` lines. Unknown line types are ignored by clients that do not know them.
- `SIG` is ECDSA P-256 (IEEE P1363, 64 bytes) with the release key over `"ACOVERLAY-LIST-1\n"` followed by every byte of
  the file before the `SIG` line, **after removing all carriage returns** (so a copy that was converted to CRLF still
  verifies). Nothing may follow the `SIG` line.

A client keeps the verified file as `overlay\servers.signed`, and the time it last looked as the modification time of
`overlay\servers.check`. It looks again when that is more than a day old for a server it already works for, more than an
hour old for a server it does not know, and whenever there is no list. A failed lookup counts as a look, so a broken network
is not retried at every launch. A server found only in the list works exactly like a `servers.txt` line with a URL; a line in
`servers.txt` for the same `host:port` wins.

**Contract.** The loader (`zlib1.dll`) cannot be updated in the field and reads `overlay\servers.signed` itself, so version 1 of this
file, its address and its on-disk format are permanent. Extend it only with new line types (clients ignore lines they do not
know); publish anything incompatible at a different address.

A server that appears in the list while the game is already running (the player's first launch for it) is switched on at that
moment: the logic stops the game's other threads for an instant, writes its hook, and resumes them.
