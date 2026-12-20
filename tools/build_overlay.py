#!/usr/bin/env python3
"""
Builds the static files a server publishes for the client patch (see PROTOCOL.md) straight from supplementary DATs,
with no game server involved. Put the output folder behind any web server (nginx, a CDN, GitHub Pages ...) and give
players a servers.txt line like:   play.example.org:9000 https://play.example.org/overlay

    python build_overlay.py --dat client_cell_1.dat --dat client_portal.dat --out ./overlay [--patch-dir ./ClientPatch]

--dat          a supplementary DAT: a normal AC .dat file that holds ONLY the records you added or changed
               (repeat for each file; a record id found in an earlier file wins)
--out          where to write: manifest, rec/<ID> and (with --patch-dir) patch
--patch-dir    optional: a folder with acoverlay.dll, version.txt and acoverlay.sig from the client patch release you
               want to offer (omit it and the server offers no code update)
--stats        only print what would be written

MIT licensed, like the rest of this repository. Needs Python 3.8+, no packages.
"""
import argparse, hashlib, os, struct, sys


class Dat:
    """Just enough of the AC DAT container to list and read every file in it."""

    def __init__(self, path):
        self.f = open(path, 'rb')
        self.f.seek(0x140)
        h = struct.unpack('<9I', self.f.read(36))
        self.block, self.root = h[1], h[8]
        if self.block < 64 or self.block > 1 << 20 or not self.root:
            raise ValueError(f'{path}: not an AC dat file')

    def read(self, offset, size):
        """size bytes starting at a block; blocks are chained, each starts with the offset of the next."""
        out = bytearray()
        while offset and len(out) < size:
            self.f.seek(offset)
            blk = self.f.read(self.block)
            if len(blk) < 4: raise ValueError('dat file is cut off')
            nxt = struct.unpack_from('<I', blk)[0]
            out += blk[4:4 + min(self.block - 4, size - len(out))]
            offset = nxt
        if len(out) != size: raise ValueError('dat file is damaged (short chain)')
        return bytes(out)

    def entries(self, node=None, seen=None):
        """Every file entry: (bit_flags, id, offset, size, date, iteration)."""
        node = self.root if node is None else node
        seen = set() if seen is None else seen
        if node in seen: raise ValueError('dat directory loops')
        seen.add(node)
        raw = self.read(node, 62 * 4 + 4 + 61 * 24)
        branches = struct.unpack_from('<62I', raw, 0)
        count = struct.unpack_from('<I', raw, 248)[0]
        if count > 61: raise ValueError('dat directory node is damaged')
        for i in range(count):
            if branches[0]: yield from self.entries(branches[i], seen)
            yield struct.unpack_from('<6I', raw, 252 + i * 24)
        if branches[0]: yield from self.entries(branches[count], seen)


def build(dats):
    records, lines = {}, []
    for path in dats:
        d = Dat(path)
        for flags, fid, offset, size, _date, iteration in d.entries():
            key = f'{fid:08X}'
            if key in records or fid == 0xFFFF0001: continue      # FFFF0001 is the dat's own iteration record, not content
            if flags & 1:
                print(f'skipping {key}: stored compressed', file=sys.stderr); continue
            version = max(1, flags >> 16)
            body = struct.pack('<HHI', 0, version, iteration) + d.read(offset, size)
            records[key] = body
            lines.append(f'{key} {version} {iteration} {size} {hashlib.sha256(body).hexdigest()}')
    return records, lines


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--dat', action='append', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--patch-dir')
    ap.add_argument('--stats', action='store_true')
    a = ap.parse_args()

    records, lines = build(a.dat)
    head = ['AC-OVERLAY 1']
    patch = None
    if a.patch_dir:
        try:
            dll = open(os.path.join(a.patch_dir, 'acoverlay.dll'), 'rb').read()
            ver = int(open(os.path.join(a.patch_dir, 'version.txt')).read().strip())
            sigp = os.path.join(a.patch_dir, 'acoverlay.sig')
            sig = open(sigp).read().strip().lower() if os.path.exists(sigp) else ''
        except (OSError, ValueError) as e:
            sys.exit(f'cannot read the client patch files in {a.patch_dir}: {e}')
        if sig and (len(sig) != 128 or any(c not in '0123456789abcdef' for c in sig)): sys.exit('acoverlay.sig must be 128 hex digits')
        if not sig: print('warning: no acoverlay.sig, so current clients will not install this patch', file=sys.stderr)
        head.append(f'PATCH {ver} {len(dll)} {hashlib.sha256(dll).hexdigest()}' + (f' {sig}' if sig else ''))
        patch = dll
    manifest = '\n'.join(head + lines + [f'END {len(lines)}']) + '\n'
    print(f'{len(records)} records, manifest {len(manifest)} bytes' + (f', patch v{ver}' if patch else ''))
    if a.stats: return

    os.makedirs(os.path.join(a.out, 'rec'), exist_ok=True)
    for key, body in records.items():
        p = os.path.join(a.out, 'rec', key)
        if not os.path.exists(p) or open(p, 'rb').read() != body:
            open(p, 'wb').write(body)
    for stale in os.listdir(os.path.join(a.out, 'rec')):
        if stale not in records: os.remove(os.path.join(a.out, 'rec', stale))
    pp = os.path.join(a.out, 'patch')
    if patch is not None: open(pp, 'wb').write(patch)
    elif os.path.exists(pp): os.remove(pp)
    tmp = os.path.join(a.out, 'manifest.tmp')       # the manifest goes last, in one step
    open(tmp, 'w', newline='\n').write(manifest)
    os.replace(tmp, os.path.join(a.out, 'manifest'))


if __name__ == '__main__':
    main()
