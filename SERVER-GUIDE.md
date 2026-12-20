# Server guide

How to give patched players your server's extra records. You need: supplementary DATs (same file names as the
retail ones, holding **only** what you added or changed), a place to put static files (any web server), and a
`setup.exe` with your server in it.

Your game server keeps merging the supplementary DATs for its own use as before. Keep the DAT iterations it reports
at the retail values so unpatched clients can still log in (they simply do not see the extra content); in ACRealms
that is `SupplementaryDatsChangeIterations: false`.

To be recognised by every patched player automatically, get your server on the signed list: see [SERVERS.md](SERVERS.md).
Until then players can add it themselves (a `servers.txt` line) or use an installer built with your server in it.

## 1. Build the files

    python tools/build_overlay.py --dat client_cell_1.dat --dat client_portal.dat --out ./overlay --patch-dir ./ClientPatch

writes `overlay/manifest`, `overlay/rec/<ID>` and, if you give `--patch-dir`, `overlay/patch`. Re-run it whenever
your DATs change; it only rewrites what changed and replaces the manifest last. (The Aelrynth server does the same
itself: set `OverlayExportDirectory` and it writes the same files.)

## 2. Publish them

Serve that folder over **HTTPS**, e.g. nginx:

    location /overlay/ { alias /var/www/site/overlay/; add_header Cache-Control "no-cache"; }

No redirects (clients refuse them). Any CDN or static host works. Keep `Cache-Control: no-cache` (or a short max-age)
on `manifest`; `rec/*` files are fine to cache since a changed record has a new hash.

## 3. Tell players where it is

Build the installer with your server list, one `host:port [https://base-url]` per line:

    play.example.org:9000 https://play.example.org/overlay

    build.cmd
    installer\build.cmd servers.txt setup.exe

`host:port` is exactly what players' clients are started with (`-h host:port`); the patch matches it literally.

## 4. Optional: code updates

Releases of the client patch itself are signed by the publisher (see [SECURITY.md](SECURITY.md)); you do not sign
anything. To offer a release to your players, copy the three files of the release (`acoverlay.dll`, `version.txt`,
`acoverlay.sig`) into the `--patch-dir` folder and re-run step 1. Clients install it at their next launch if it is
newer. If you do not offer one, players keep the logic their installer came with.

## 5. Optional: only patched clients may log in

A server can refuse logins from addresses that have not fetched the manifest (or `/ac-overlay/hello`) recently. That
is an honest-player check, not authentication; see the notes in [SECURITY.md](SECURITY.md). In the Aelrynth server it
is the `require_patched_client` property. If your data is on a web server, answer `GET /ac-overlay/hello` on the game
TCP port (the patch calls it after fetching the manifest) so your game server learns who is patched.
