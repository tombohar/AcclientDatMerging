#!/usr/bin/env python3
"""
End-to-end tests for the AC Overlay client patch, with no real client and no real server.

    build.cmd                    (repo root)  -> zlib1.dll, acoverlay.dll   (release builds)
    tests\\build-tests.cmd                     -> tests\\build\\*             (test builds, see that file)
    python tests\\run_tests.py [name-filter]

hooktest.exe plays the part of acclient.exe (it fakes the one client function the patch hooks), a mock overlay
server plays the part of the game server, and every scenario runs in its own scratch folder.
Signing uses tools\\Sign-Release.ps1 (pwsh) with tests\\testkey.pem, a key that is public on purpose: the test builds
of the loader and logic trust it, the release builds do not.
tests\\fixtures\\v4 holds the previous release (rebuilt from commit 3e60b3b) for the upgrade scenarios.
"""
import hashlib, os, shutil, socket, struct, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BUILD = os.path.join(HERE, 'build')
HOOKTEST = os.path.join(BUILD, 'hooktest.exe')
FAKEZLIB = os.path.join(BUILD, 'zlib1_real.dll')
LOADER = os.path.join(BUILD, 'zlib1-test.dll')            # release loader code, test key
BASE = os.path.join(BUILD, 'acoverlay-base.dll')          # logic v5, any client, healthy after 1.5 s
NEW = os.path.join(BUILD, 'acoverlay-test.dll')           # logic v9: the "new release"
OLD = os.path.join(BUILD, 'acoverlay-old.dll')            # logic v3
CRASHY = os.path.join(BUILD, 'crashy.dll')
FAILSTART = os.path.join(BUILD, 'failstart.dll')
RELEASE_LOGIC = os.path.join(ROOT, 'acoverlay.dll')       # the real thing: must refuse a client that is not acclient.exe
V4 = os.path.join(HERE, 'fixtures', 'v4')
TESTKEY = os.path.join(HERE, 'testkey.pem')
OTHERKEY = os.path.join(BUILD, 'otherkey.pem')
SIGN = os.path.join(ROOT, 'tools', 'Sign-Release.ps1')
SIGNLIST = os.path.join(ROOT, 'tools', 'Sign-List.ps1')
NEWKEY = os.path.join(ROOT, 'tools', 'New-ReleaseKey.ps1')
BASE_ID = 0x0100F000


# ------------------------------------------------------------------ signing
_sigs = {}
def sign(dll, ver, key=TESTKEY):
    k = (dll, ver, key, os.path.getmtime(dll))
    if k not in _sigs:
        out = tempfile.mkdtemp(prefix='acovl_sig_')
        subprocess.run(['pwsh', '-NoProfile', '-File', SIGN, '-KeyFile', key, '-Dll', dll, '-Version', str(ver), '-OutDir', out],
                       check=True, capture_output=True)
        _sigs[k] = open(os.path.join(out, 'acoverlay.sig')).read().strip()
        shutil.rmtree(out, ignore_errors=True)
    return _sigs[k]


# ------------------------------------------------------------------ mock server
class Cfg:
    def __init__(self):
        self.count = 300
        self.gen = 0               # changes every record's bytes but not its length or iteration
        self.delay = 0.0           # seconds per record response
        self.manifest_delay = 0.0
        self.corrupt = set()       # ids (index) whose served bytes do not match the manifest hash
        self.corrupt_all = False
        self.nohash = False        # old-style manifest
        self.drop = set()          # ids the manifest does not list
        self.patch = None          # dict(ver, data, hash=None(correct), sig=None(none))
        self.end = True            # send the closing END line
        self.end_count = None      # lie about the count
        self.truncate = False      # promise more manifest bytes than are sent
        self.redirect = False      # answer record requests with a 302
        self.stall = set()         # indexes whose record request never finishes in a useful time
        self.junk_lines = 0        # blank lines in the manifest
        self.prefixes = ('/ac-overlay',)
        self.hits = []
        self.list = None           # bytes served at /list/servers.signed (None: 404)


def rec_id(i): return BASE_ID + i
def rec_body(i, gen):
    n = 200 + (i % 50) * 20
    return bytes(((rec_id(i) * 31 + k * 7 + gen * 13) & 0xFF) for k in range(n))
def rec_full(i, gen): return struct.pack('<HHI', 0, 1, 2079) + rec_body(i, gen)
def body_sum(b): return sum(x * (k % 251 + 1) for k, x in enumerate(b)) & 0xFFFFFFFF
def sha(b): return hashlib.sha256(b).hexdigest()


class Server:
    def __init__(self, cfg, port):
        self.cfg = cfg
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.0'
            def log_message(self, *a): pass
            def do_GET(self):
                c = outer.cfg; c.hits.append(self.path)
                pre = next((p for p in c.prefixes if self.path.startswith(p + '/')), None)
                rest = self.path[len(pre):] if pre else None
                body = None; claim = None
                if self.path == '/list/servers.signed':
                    body = c.list
                elif self.path == '/ac-overlay/hello':
                    body = b'OK\n'
                elif rest == '/manifest':
                    time.sleep(c.manifest_delay)
                    lines = ['AC-OVERLAY 1']
                    if c.patch:
                        p = c.patch
                        lines.append(f'PATCH {p["ver"]} {len(p["data"])} {p.get("hash") or sha(p["data"])}' + (f' {p["sig"]}' if p.get('sig') else ''))
                    n = 0
                    for i in range(c.count):
                        if rec_id(i) in c.drop: continue
                        full = rec_full(i, c.gen); n += 1
                        lines.append(f'{rec_id(i):08X} 1 2079 {len(full) - 8}' + ('' if c.nohash else ' ' + sha(full)))
                    lines.extend([''] * c.junk_lines)
                    if c.end: lines.append(f'END {c.end_count if c.end_count is not None else n}')
                    body = ('\n'.join(lines) + '\n').encode()
                    if c.truncate: claim = len(body); body = body[:len(body) // 2]
                elif rest == '/patch' and c.patch:
                    body = c.patch['data']
                elif rest and rest.startswith('/rec/'):
                    i = int(rest[5:], 16) - BASE_ID
                    if c.redirect:
                        self.send_response(302); self.send_header('Location', f'http://127.0.0.1:1/x'); self.send_header('Content-Length', '0'); self.end_headers(); return
                    if 0 <= i < c.count:
                        if i in c.stall: time.sleep(20)
                        time.sleep(c.delay)
                        body = rec_full(i, c.gen)
                        if c.corrupt_all or i in c.corrupt:
                            body = body[:20] + bytes([body[20] ^ 0xFF]) + body[21:]
                if body is None:
                    self.send_response(404); self.send_header('Content-Length', '0'); self.end_headers(); return
                self.send_response(200); self.send_header('Content-Length', str(claim if claim is not None else len(body))); self.end_headers()
                try: self.wfile.write(body)
                except OSError: pass

        class Quiet(ThreadingHTTPServer):
            def handle_error(self, request, client_address): pass     # a client that exits mid-download is normal here

        self.httpd = Quiet(('127.0.0.1', port), H)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self): self.thread.start(); return self
    def __exit__(self, *a): self.httpd.shutdown(); self.httpd.server_close()


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p
PORT = free_port()


# ------------------------------------------------------------------ helpers
def make_game(root, loader=LOADER, logic=BASE, servers=True, real=FAKEZLIB, server_line=None, servers_raw=None):
    os.makedirs(os.path.join(root, 'overlay'), exist_ok=True)
    shutil.copy(loader, os.path.join(root, 'zlib1.dll'))
    shutil.copy(real, os.path.join(root, 'zlib1_real.dll'))
    if logic: shutil.copy(logic, os.path.join(root, 'acoverlay.dll'))
    if servers:
        if servers_raw is not None: open(os.path.join(root, 'overlay', 'servers.txt'), 'wb').write(servers_raw)
        else: open(os.path.join(root, 'overlay', 'servers.txt'), 'w').write((server_line or f'127.0.0.1:{PORT}') + '\n')
    return root


def stage(g, dll, ver, key=TESTKEY, sig=None, tamper=False):
    """Put a downloaded release next to the game the way the logic does: acoverlay.dll.new + .new.sig."""
    data = open(dll, 'rb').read()
    s = sig if sig is not None else sign(dll, ver, key)
    if tamper: data += b'\0'
    open(os.path.join(g, 'acoverlay.dll.new'), 'wb').write(data)
    if s is not False: open(os.path.join(g, 'acoverlay.dll.new.sig'), 'w').write(f'{ver} {s}\n')


def run(game, ids=(), delay=0, linger=0, timeout=90, port=PORT, wait=True, pre=(), list_url=None):
    env = dict(os.environ)
    env.pop('ACOVERLAY_TEST_LIST_URL', None)
    if list_url: env['ACOVERLAY_TEST_LIST_URL'] = list_url
    cmd = [HOOKTEST, game, str(delay), ','.join(f'{rec_id(i):08X}' for i in ids) or '-', str(linger), *pre, '-h', f'127.0.0.1:{port}']
    if not wait: return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    return parse(p.stdout, p.returncode)


def parse(out, code):
    res = {'code': code, 'recs': {}, 'raw': out}
    for line in out.splitlines():
        if line.startswith('R '):
            f = line.split()
            kv = dict(x.split('=') for x in f[2:])
            res['recs'][int(f[1], 16) - BASE_ID] = {k: int(v) for k, v in kv.items()}
    return res


def rd(game, name):
    p = os.path.join(game, name)
    return open(p, errors='replace').read() if os.path.exists(p) else ''
def log_of(game): return rd(game, 'acoverlay.log')
def loader_log(game): return rd(game, 'acoverlay-loader.log')
def has(game, name): return os.path.exists(os.path.join(game, name))
def cache_dir(game): return os.path.join(game, 'overlay', 'cache', f'127.0.0.1_{PORT}')
def cached(game):
    d = cache_dir(game)
    return sorted(os.listdir(d)) if os.path.isdir(d) else []
def fsha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()
def installed(game): return fsha(os.path.join(game, 'acoverlay.dll'))
def served_ok(r, i, gen=0):
    x = r['recs'].get(i)
    return bool(x) and x['ret'] == 1 and x['len'] == len(rec_body(i, gen)) and x['sum'] == body_sum(rec_body(i, gen))


def check(cond, msg):
    if not cond: raise AssertionError(msg)


# ------------------------------------------------------------------ records and the manifest
def t_cold_start_fetches_on_demand(tmp):
    """First launch, nothing cached, slow downloads: what the game asks for is fetched on the spot (and first)."""
    g = make_game(tmp); cfg = Cfg(); cfg.delay = 0.04
    with Server(cfg, PORT):
        r = run(g, ids=[299, 0, 150], linger=6000)
    check(all(served_ok(r, i) for i in (299, 0, 150)), f'records not served correctly: {r["raw"]}')
    check(max(x['ms'] for x in r['recs'].values()) < 2500, f'on-demand fetch too slow: {r["recs"]}')
    check(len([f for f in cached(g) if f.endswith('.rec')]) == 300, f'cache has {len(cached(g))} files')
    check(' fetched,' in log_of(g), log_of(g))


def t_first_request_waits_for_manifest(tmp):
    """The manifest takes 1.5 s: the game's first request waits for it instead of being told 'not here'."""
    g = make_game(tmp); cfg = Cfg(); cfg.manifest_delay = 1.5
    with Server(cfg, PORT):
        r = run(g, ids=[5], linger=500)
    check(served_ok(r, 5), r['raw'])
    check(r['recs'][5]['ms'] >= 1200, f'did not wait for the manifest: {r["recs"]}')


def t_manifest_wait_is_bounded(tmp):
    """A manifest that takes 9 s holds the game's first request for about 4 s, not longer."""
    g = make_game(tmp); cfg = Cfg(); cfg.manifest_delay = 9
    with Server(cfg, PORT):
        r = run(g, ids=[5, 6], linger=200)
    check(r['recs'][5]['ms'] < 5500 and r['recs'][6]['ms'] < 500, f'game thread waited too long: {r["recs"]}')


def t_offline_uses_cache(tmp):
    """Server down, records cached from an earlier launch: they are still served, without a long stall."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 20
    with Server(cfg, PORT):
        run(g, ids=[1], linger=1500)
    check(len(cached(g)) == 20, cached(g))
    t0 = time.time(); r = run(g, ids=[3, 19], linger=300)       # no server now
    check(served_ok(r, 3) and served_ok(r, 19), r['raw'])
    check(time.time() - t0 < 8, 'stalled too long with the server down')


def t_offline_nothing_cached(tmp):
    """Server down and no cache: the client's own data is used and nothing hangs."""
    g = make_game(tmp)
    t0 = time.time(); r = run(g, ids=[3], linger=200)
    check(r['recs'][3]['ret'] == 0, r['raw'])
    check(time.time() - t0 < 10, 'stalled too long')


def t_corrupt_record_rejected(tmp):
    """A record whose bytes do not match the manifest hash is never used or cached."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 10; cfg.corrupt = {4}
    with Server(cfg, PORT):
        r = run(g, ids=[4, 5], linger=1000)
    check(r['recs'][4]['ret'] == 0, f'corrupt record was served: {r["raw"]}')
    check(served_ok(r, 5), r['raw'])
    check(f'{rec_id(4):08X}.rec' not in cached(g), 'corrupt record was cached')
    check('hash does not match' in log_of(g), log_of(g))


def t_changed_content_same_stamp_is_refetched(tmp):
    """Content changed but iteration and length did not: the hash notices and the cache is replaced."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 10
    with Server(cfg, PORT):
        run(g, ids=[2], linger=800)
        cfg.gen = 1
        r = run(g, ids=[2, 7], linger=800)
    check(served_ok(r, 2, gen=1) and served_ok(r, 7, gen=1), f'old content served: {r["raw"]}')
    check(open(os.path.join(cache_dir(g), f'{rec_id(2):08X}.rec'), 'rb').read() == rec_full(2, 1), 'cache file not replaced')


def t_dropped_record_not_served(tmp):
    """The server stops offering a record: it is no longer served, even though it is still cached this launch."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 10
    with Server(cfg, PORT):
        run(g, ids=[2], linger=800)
        cfg.drop = {rec_id(2)}
        r = run(g, ids=[2, 3], linger=800)
    check(r['recs'][2]['ret'] == 0 and served_ok(r, 3), r['raw'])
    check(f'{rec_id(2):08X}.rec' not in cached(g), 'dropped record still cached')


def t_old_manifest_without_hashes_or_end(tmp):
    """A v4-style server (no hashes, no END line) still works over the game port, as before."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 10; cfg.nohash = True; cfg.end = False
    with Server(cfg, PORT):
        r = run(g, ids=[1, 9], linger=500)
    check(served_ok(r, 1) and served_ok(r, 9), r['raw'])


def t_truncated_manifest_is_not_trusted(tmp):
    """A manifest cut short must not make the patch forget or delete what it has: the cache stays, records still serve."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 20
    with Server(cfg, PORT):
        run(g, ids=[1], linger=1500)
        check(len(cached(g)) == 20, cached(g))
        cfg.truncate = True
        r = run(g, ids=[3, 19], linger=800)
    check(len(cached(g)) == 20, f'cache was damaged by a truncated manifest: {len(cached(g))}')
    check(served_ok(r, 3) and served_ok(r, 19), r['raw'])
    check('no usable overlay' in log_of(g), log_of(g))


def t_end_count_mismatch_is_not_trusted(tmp):
    g = make_game(tmp); cfg = Cfg(); cfg.count = 20
    with Server(cfg, PORT):
        run(g, ids=[1], linger=1500)
        cfg.end_count = 25
        run(g, ids=[1], linger=500)
    check(len(cached(g)) == 20, f'cache changed: {len(cached(g))}')
    check('truncated or damaged' in log_of(g), log_of(g))


def t_redirect_is_refused(tmp):
    """A record request answered with a redirect is a failure, not something to follow."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 10; cfg.redirect = True
    with Server(cfg, PORT):
        r = run(g, ids=[4], linger=800)
    check(r['recs'][4]['ret'] == 0, r['raw'])
    check(not [f for f in cached(g) if f.endswith('.rec')], 'a record came in through a redirect')


def t_stalled_record_does_not_hang_the_game(tmp):
    """A server that never finishes one record costs the game about 2.5 s, not the download's own timeout."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 10; cfg.stall = {4}
    with Server(cfg, PORT):
        r = run(g, ids=[4, 5], linger=300)
    check(r['recs'][4]['ret'] == 0 and r['recs'][4]['ms'] < 4500, f'game waited too long: {r["recs"]}')
    check(served_ok(r, 5), r['raw'])


def t_failures_open_the_breaker(tmp):
    """When every record fails the patch stops waiting for them (and says so)."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 40; cfg.corrupt_all = True
    t0 = time.time()
    with Server(cfg, PORT):
        r = run(g, ids=list(range(1, 16)), linger=500)
    check(all(r['recs'][i]['ret'] == 0 for i in r['recs']), r['raw'])
    check('pausing downloads' in log_of(g), log_of(g))
    check(time.time() - t0 < 30, 'too slow with a failing server')


def t_address_in_servers_txt(tmp):
    """servers.txt 'host:port http://...' takes the data from that address; the game port only gets the hello."""
    g = make_game(tmp, server_line=f'127.0.0.1:{PORT} http://127.0.0.1:{PORT}/ov'); cfg = Cfg(); cfg.count = 10; cfg.prefixes = ('/ov',)
    with Server(cfg, PORT):
        r = run(g, ids=[1, 9], linger=800)
    check(served_ok(r, 1) and served_ok(r, 9), r['raw'])
    check('/ov/manifest' in cfg.hits and '/ac-overlay/hello' in cfg.hits and '/ac-overlay/manifest' not in cfg.hits, cfg.hits[:6])
    check(os.path.isdir(cache_dir(g)), 'cache folder is named after the game server')


def t_address_requires_end_and_hashes(tmp):
    g = make_game(tmp, server_line=f'127.0.0.1:{PORT} http://127.0.0.1:{PORT}/ov'); cfg = Cfg(); cfg.count = 5; cfg.prefixes = ('/ov',); cfg.end = False
    with Server(cfg, PORT):
        r = run(g, ids=[1], linger=500)
    check(r['recs'][1]['ret'] == 0 and 'END line' in log_of(g), log_of(g))


def t_inactive_for_other_servers(tmp):
    """Started for a server that is not listed: no request, no log, no loader work."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 5
    other = free_port()
    stage(g, NEW, 9)
    with Server(cfg, other):
        r = run(g, ids=[1], linger=500, port=other)
    check(r['recs'][1]['ret'] == 0 and not cfg.hits and not log_of(g) and not loader_log(g), f'the patch acted for an unlisted server: {cfg.hits}')
    check(has(g, 'acoverlay.dll.new') and installed(g) == fsha(BASE), 'the loader swapped a patch in for an unlisted server')
    check(not os.path.exists(os.path.join(g, 'overlay', 'cache')), 'a cache folder was made for an unlisted server')


def t_release_logic_refuses_a_foreign_client(tmp):
    """The real acoverlay.dll checks the PE stamp and code bytes: the test stand-in is not acclient.exe, so no hook."""
    g = make_game(tmp, logic=RELEASE_LOGIC); cfg = Cfg(); cfg.count = 5
    with Server(cfg, PORT):
        r = run(g, ids=[1], linger=500)
    check(r['recs'][1]['ret'] == 0, r['raw'])
    check('hook skipped' in log_of(g) and not [h for h in cfg.hits if '/rec/' in h], log_of(g) + str(cfg.hits))


def t_account_values_are_not_mistaken_for_options(tmp):
    """An account named '-h' (value of -a) must not be taken for the -h option."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 5
    with Server(cfg, PORT):
        r = run(g, ids=[1], linger=500, pre=('-a', '-h', '-v', 'secret', '-p', '-h'))
    check(served_ok(r, 1), r['raw'])
    check('secret' not in log_of(g) and 'secret' not in loader_log(g), 'the command line leaked into a log')


def t_servers_txt_tolerates_bom_comments_crlf(tmp):
    raw = b'\xef\xbb\xbf# my servers\r\n\r\n   other.example.org:1  \r\n' + f'  127.0.0.1:{PORT}   # this one\r\n'.encode()
    g = make_game(tmp, servers_raw=raw); cfg = Cfg(); cfg.count = 5
    with Server(cfg, PORT):
        r = run(g, ids=[2], linger=500)
    check(served_ok(r, 2), r['raw'] + log_of(g))


def t_servers_txt_match_is_exact(tmp):
    """127.0.0.1:PORT listed as 127.0.0.1:PORT0 or a prefix must not match."""
    g = make_game(tmp, server_line=f'127.0.0.1:{PORT}0'); cfg = Cfg(); cfg.count = 5
    with Server(cfg, PORT):
        r = run(g, ids=[2], linger=300)
    check(r['recs'][2]['ret'] == 0 and not cfg.hits, cfg.hits)


# ------------------------------------------------------------------ code updates
def t_patch_signed_download_then_install(tmp):
    """The server offers v9 with a good signature: it is downloaded, the loader installs it at the next launch."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 3; data = open(NEW, 'rb').read(); cfg.patch = dict(ver=9, data=data, sig=sign(NEW, 9))
    with Server(cfg, PORT):
        run(g, linger=1500)
        check(has(g, 'acoverlay.dll.new') and has(g, 'acoverlay.dll.new.sig') and fsha(os.path.join(g, 'acoverlay.dll.new')) == sha(data), 'verified patch not saved\n' + log_of(g))
        run(g, linger=300)
    check(installed(g) == fsha(NEW), 'v9 not installed\n' + loader_log(g))
    check(fsha(os.path.join(g, 'acoverlay.dll.prev')) == fsha(BASE), 'previous logic not kept')
    check(rd(g, 'acoverlay.ver').strip() == '9', 'high-water version not recorded')
    check(not has(g, 'acoverlay.dll.new') and not has(g, 'acoverlay.dll.new.sig'), 'staged files left behind')
    check('patch logic v9 loaded' in log_of(g) or has(g, 'acoverlay.trial'), log_of(g))


def t_patch_without_signature_ignored(tmp):
    g = make_game(tmp); cfg = Cfg(); cfg.count = 3; cfg.patch = dict(ver=9, data=open(NEW, 'rb').read())
    with Server(cfg, PORT): run(g, linger=1200)
    check(not has(g, 'acoverlay.dll.new') and 'without a signature' in log_of(g), log_of(g))
    check('/ac-overlay/patch' not in cfg.hits, 'the unsigned patch was even downloaded')


def t_patch_signed_by_another_key_ignored(tmp):
    g = make_game(tmp); cfg = Cfg(); cfg.count = 3; cfg.patch = dict(ver=9, data=open(NEW, 'rb').read(), sig=sign(NEW, 9, OTHERKEY))
    with Server(cfg, PORT): run(g, linger=1200)
    check(not has(g, 'acoverlay.dll.new') and 'does not verify' in log_of(g), log_of(g))


def t_patch_signature_for_another_version_ignored(tmp):
    """A genuine signature for v8 does not make the same file acceptable as v9."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 3; cfg.patch = dict(ver=9, data=open(NEW, 'rb').read(), sig=sign(NEW, 8))
    with Server(cfg, PORT): run(g, linger=1200)
    check(not has(g, 'acoverlay.dll.new') and 'does not verify' in log_of(g), log_of(g))


def t_patch_body_not_matching_signed_hash_discarded(tmp):
    g = make_game(tmp); cfg = Cfg(); cfg.count = 3
    data = open(NEW, 'rb').read(); decoy = bytearray(data); decoy[-1] ^= 0xFF
    dp = os.path.join(BUILD, 'decoy.dll'); open(dp, 'wb').write(bytes(decoy))
    cfg.patch = dict(ver=9, data=data, hash=sha(bytes(decoy)), sig=sign(dp, 9))
    with Server(cfg, PORT): run(g, linger=1200)
    check(not has(g, 'acoverlay.dll.new') and 'hash does not match' in log_of(g), log_of(g))


def t_patch_taken_back_is_not_offered_again(tmp):
    g = make_game(tmp); cfg = Cfg(); cfg.count = 3; data = open(NEW, 'rb').read(); cfg.patch = dict(ver=9, data=data, sig=sign(NEW, 9))
    open(os.path.join(g, 'acoverlay.dll.bad'), 'wb').write(data)
    with Server(cfg, PORT): run(g, linger=1200)
    check(not has(g, 'acoverlay.dll.new') and 'taken back' in log_of(g), log_of(g))


def t_older_patch_is_not_downloaded(tmp):
    g = make_game(tmp); cfg = Cfg(); cfg.count = 3; cfg.patch = dict(ver=4, data=open(OLD, 'rb').read(), sig=sign(OLD, 4))
    with Server(cfg, PORT): run(g, linger=1000)
    check('/ac-overlay/patch' not in cfg.hits, cfg.hits)


def t_loader_refuses_unsigned_staged_file(tmp):
    g = make_game(tmp); stage(g, NEW, 9, sig=False)
    run(g, linger=300)
    check(installed(g) == fsha(BASE) and not has(g, 'acoverlay.dll.new'), 'unsigned logic was installed')
    check('no signature' in loader_log(g), loader_log(g))


def t_loader_refuses_wrong_key(tmp):
    g = make_game(tmp); stage(g, NEW, 9, key=OTHERKEY)
    run(g, linger=300)
    check(installed(g) == fsha(BASE) and not has(g, 'acoverlay.dll.new'), 'logic signed by another key was installed')
    check('does not verify' in loader_log(g), loader_log(g))


def t_loader_refuses_tampered_file(tmp):
    g = make_game(tmp); stage(g, NEW, 9, tamper=True)
    run(g, linger=300)
    check(installed(g) == fsha(BASE), 'a file that no longer matches its signature was installed')


def t_loader_refuses_downgrade(tmp):
    """A genuine, signed, but older release (v3) must not replace v5; the version file is the high-water mark."""
    g = make_game(tmp); open(os.path.join(g, 'acoverlay.ver'), 'w').write('5\n'); stage(g, OLD, 3)
    run(g, linger=300)
    check(installed(g) == fsha(BASE), 'a downgrade was installed')
    check('not newer' in loader_log(g), loader_log(g))


def t_trickling_server_cannot_freeze_the_game(tmp):
    """Every record stalls. The game asks for 20: it may wait for the first few, then the breaker opens and nothing waits."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 30; cfg.stall = set(range(30))
    with Server(cfg, PORT):
        r = run(g, ids=list(range(1, 21)), linger=300)
    total = sum(x['ms'] for x in r['recs'].values())
    check(len(r['recs']) == 20 and total < 9500, f'the game waited {total} ms in total for 20 records (a stalled server must not add up)')
    check('waits ran out' in log_of(g) or 'not waiting any more' in log_of(g), log_of(g))


def t_manifest_cannot_reserve_unbounded_memory(tmp):
    """A manifest that is nothing but newlines must not make the patch allocate by its line count."""
    g = make_game(tmp); cfg = Cfg(); cfg.count = 5
    cfg.junk_lines = 3000000
    with Server(cfg, PORT):
        r = run(g, ids=[1], linger=500)
    check(r['code'] == 0 and served_ok(r, 1), r['raw'] + log_of(g))


def t_taken_back_release_is_refused_by_the_loader_too(tmp):
    g = make_game(tmp); stage(g, NEW, 9)
    shutil.copy(NEW, os.path.join(g, 'acoverlay.dll.bad'))
    run(g, linger=300)
    check(installed(g) == fsha(BASE) and 'taken back' in loader_log(g), loader_log(g))


def t_a_logic_that_cannot_start_is_taken_back_even_after_a_tidy_exit(tmp):
    """Its start-up throws but the game goes on and quits normally: that must still count against it."""
    g = make_game(tmp); stage(g, FAILSTART, 9)
    r1 = run(g, linger=300); check(r1['code'] == 0, r1['raw'])
    check(installed(g) == fsha(FAILSTART) and has(g, 'acoverlay.trial'), 'the failure should be on record\n' + loader_log(g))
    run(g, linger=300)
    check(installed(g) == fsha(BASE) and has(g, 'acoverlay.dll.bad'), 'not taken back\n' + loader_log(g))


def t_installed_bytes_are_the_verified_bytes(tmp):
    """The installed file is exactly the signed one (staged through a private copy), and no stage files are left behind."""
    g = make_game(tmp); stage(g, NEW, 9)
    run(g, linger=300)
    check(installed(g) == fsha(NEW), 'not the signed bytes')
    check(not [f for f in os.listdir(g) if f.endswith('.stage')], 'stage file left behind')


def t_swap_keeps_previous_and_clean_exit_clears_trial(tmp):
    """A new logic DLL goes in, the old one is kept as .prev, and a launch that quits normally ends the trial at once."""
    g = make_game(tmp); stage(g, NEW, 9)
    r = run(g, linger=300)
    check(r['code'] == 0, r['raw'])
    check(installed(g) == fsha(NEW), 'new logic not in place\n' + loader_log(g))
    check(fsha(os.path.join(g, 'acoverlay.dll.prev')) == fsha(BASE), 'previous logic not kept')
    check(not has(g, 'acoverlay.trial'), 'a clean exit should clear the trial')


def t_dying_logic_is_rolled_back(tmp):
    """A new logic DLL that kills the client on two launches in a row is replaced by the previous one."""
    g = make_game(tmp); stage(g, CRASHY, 9)
    r1 = run(g, linger=1500); check(r1['code'] != 0, f'launch 1 should die: {r1}')
    check(installed(g) == fsha(CRASHY), 'crashy logic should be in place after launch 1')
    r2 = run(g, linger=1500); check(r2['code'] != 0, f'launch 2 should die: {r2}')
    r3 = run(g, linger=1800)
    check(r3['code'] == 0, f'launch 3 should be fine (rolled back): {r3}')
    check(installed(g) == fsha(BASE), 'previous logic not restored')
    check(fsha(os.path.join(g, 'acoverlay.dll.bad')) == fsha(CRASHY), 'bad logic not set aside')
    check(not has(g, 'acoverlay.trial'), 'trial left behind')


def t_one_early_kill_does_not_roll_back(tmp):
    """A single killed launch is not enough to throw a new logic DLL away; a good launch afterwards confirms it."""
    g = make_game(tmp); stage(g, NEW, 9)
    p = run(g, linger=10000, wait=False); time.sleep(0.8); p.kill(); p.wait()
    check(has(g, 'acoverlay.trial'), 'trial should still be there after a killed launch')
    r = run(g, linger=300); check(r['code'] == 0, r)
    check(installed(g) == fsha(NEW), 'logic was rolled back after one killed launch')
    check(not has(g, 'acoverlay.trial'), 'trial should be cleared by the good launch')


def t_second_client_does_not_count_a_strike(tmp):
    """While the first client is still testing a new logic DLL, a second client must not count against it."""
    g = make_game(tmp); stage(g, NEW, 9)
    a = run(g, linger=6000, wait=False); time.sleep(0.5)
    for _ in range(3): run(g, linger=100)
    a.kill(); a.wait()
    check(not has(g, 'acoverlay.dll.bad'), 'logic was rolled back while a client was still running')
    check(installed(g) == fsha(NEW), 'logic changed')


# ------------------------------------------------------------------ upgrades from the previous release
def v4_game(tmp):
    return make_game(tmp, loader=os.path.join(V4, 'zlib1.dll'), logic=os.path.join(V4, 'acoverlay.dll'))


def t_v4_install_takes_the_v5_logic_from_a_v5_server(tmp):
    """An installed v4 patch (old loader, old logic) against a v5 server: records work, and it fetches the signed v9 logic."""
    g = v4_game(tmp); cfg = Cfg(); cfg.count = 20; data = open(NEW, 'rb').read(); cfg.patch = dict(ver=9, data=data, sig=sign(NEW, 9))
    with Server(cfg, PORT):
        r0 = run(g, ids=[1], linger=1500)
        check(served_ok(r0, 1), 'v4 logic does not work against the v5 manifest\n' + r0['raw'] + log_of(g))
        check(has(g, 'acoverlay.dll.new'), 'v4 logic did not download the new logic\n' + log_of(g))
        r = run(g, ids=[1, 2], linger=1500)
    check('patch logic v9 loaded' in log_of(g), log_of(g))
    check(served_ok(r, 1) and served_ok(r, 2), r['raw'])


def t_v5_loader_runs_the_v4_logic(tmp):
    """The v4 logic still works under the v5 loader (and against the v5 server)."""
    g = make_game(tmp, logic=os.path.join(V4, 'acoverlay.dll')); cfg = Cfg(); cfg.count = 20
    with Server(cfg, PORT):
        run(g, ids=[1], linger=1500)
        r = run(g, ids=[1, 2], linger=500)
    check(served_ok(r, 1) and served_ok(r, 2), r['raw'])



# ------------------------------------------------------------------ the signed list of participating servers
_lists = {}
def make_list(servers, seq, key=TESTKEY):
    """A signed list (bytes), made by tools\\Sign-List.ps1. servers = [(host:port, url, name), ...]"""
    k = (tuple(servers), seq, key)
    if k not in _lists:
        d = tempfile.mkdtemp(prefix='acovl_lst_')
        src, out = os.path.join(d, 'src.txt'), os.path.join(d, 'servers.signed')
        open(src, 'w').write('\n'.join(' '.join(x) for x in servers) + '\n')
        subprocess.run(['pwsh', '-NoProfile', '-File', SIGNLIST, '-KeyFile', key, '-Servers', src, '-Out', out, '-Seq', str(seq), '-AllowHttp'], check=True, capture_output=True)
        _lists[k] = open(out, 'rb').read()
        shutil.rmtree(d, ignore_errors=True)
    return _lists[k]

def mine(name='Test server'): return [(f'127.0.0.1:{PORT}', f'http://127.0.0.1:{PORT}/ac-overlay', name)]
def put_list(g, data):
    os.makedirs(os.path.join(g, 'overlay'), exist_ok=True)
    open(os.path.join(g, 'overlay', 'servers.signed'), 'wb').write(data)
def list_file(g): return os.path.join(g, 'overlay', 'servers.signed')
def check_file(g): return os.path.join(g, 'overlay', 'servers.check')
def list_url(): return f'http://127.0.0.1:{PORT}/list/servers.signed'
def age_check(g, seconds):
    t = time.time() - seconds; os.utime(check_file(g), (t, t))
def list_hits(cfg): return [h for h in cfg.hits if h.startswith('/list/')]


def t_list_server_is_recognised_at_start(tmp):
    """No servers.txt entry at all: a server on the signed list in the game folder gets the patch, like a listed one."""
    g = make_game(tmp, servers=False); put_list(g, make_list(mine(), 1)); cfg = Cfg(); cfg.count = 20
    with Server(cfg, PORT):
        r = run(g, ids=[3, 19], linger=800)
    check(served_ok(r, 3) and served_ok(r, 19), r['raw'])
    check(os.path.isdir(cache_dir(g)), 'cache folder was not made automatically')


def t_list_with_crlf_line_endings_still_verifies(tmp):
    g = make_game(tmp, servers=False); put_list(g, make_list(mine(), 1).replace(b'\n', b'\r\n')); cfg = Cfg(); cfg.count = 5
    with Server(cfg, PORT):
        r = run(g, ids=[2], linger=500)
    check(served_ok(r, 2), r['raw'])


def t_list_signed_by_another_key_is_ignored(tmp):
    g = make_game(tmp, servers=False); put_list(g, make_list(mine(), 1, key=OTHERKEY)); cfg = Cfg(); cfg.count = 5
    with Server(cfg, PORT):
        r = run(g, ids=[2], linger=500)
    check(r['recs'][2]['ret'] == 0 and not cfg.hits and not log_of(g), f'a list with the wrong signature was used: {cfg.hits}')


def t_list_edited_after_signing_is_ignored(tmp):
    other = free_port()
    data = make_list([(f'127.0.0.1:{other}', f'http://127.0.0.1:{other}/ac-overlay', 'Someone else')], 1)
    data = data.replace(f'127.0.0.1:{other}'.encode(), f'127.0.0.1:{PORT}'.encode()).replace(f':{other}/ac-overlay'.encode(), f':{PORT}/ac-overlay'.encode())
    g = make_game(tmp, servers=False); put_list(g, data); cfg = Cfg(); cfg.count = 5
    with Server(cfg, PORT):
        r = run(g, ids=[2], linger=500)
    check(r['recs'][2]['ret'] == 0 and not cfg.hits, f'an edited list was used: {cfg.hits}')


def t_list_truncated_is_ignored(tmp):
    data = make_list(mine(), 1); g = make_game(tmp, servers=False); put_list(g, data[:len(data) // 2]); cfg = Cfg(); cfg.count = 5
    with Server(cfg, PORT):
        r = run(g, ids=[2], linger=500)
    check(r['recs'][2]['ret'] == 0 and not cfg.hits, 'a cut-off list was used')


def t_list_does_not_name_other_servers(tmp):
    """A list that has other servers but not this one: nothing happens for this one."""
    other = free_port()
    g = make_game(tmp, servers=False)
    put_list(g, make_list([(f'127.0.0.1:{other}', f'http://127.0.0.1:{other}/ac-overlay', 'Elsewhere')], 1)); cfg = Cfg(); cfg.count = 5
    with Server(cfg, PORT):
        r = run(g, ids=[2], linger=500)
    check(r['recs'][2]['ret'] == 0 and not cfg.hits and not log_of(g), f'acted for a server that is not on the list: {cfg.hits}')


def t_list_is_downloaded_and_the_server_switched_on_late(tmp):
    """The player's very first launch for a new server: no list yet, no servers.txt. The list is fetched in the
    background, the server is on it, and the patch switches on while the game runs - nothing for the player to do."""
    g = make_game(tmp, servers=False); cfg = Cfg(); cfg.count = 20; cfg.list = make_list(mine(), 1)
    with Server(cfg, PORT):
        r = run(g, ids=[4, 17], delay=2500, linger=800, list_url=list_url())
    check(served_ok(r, 4) and served_ok(r, 17), f'records not served after a late start: {r["raw"]}\n{log_of(g)}')
    check('recognised after the game started' in log_of(g) and 'hook installed' in log_of(g), log_of(g))
    check(has(g, 'overlay/servers.signed') and has(g, 'overlay/servers.check'), 'list not saved')
    check(os.path.isdir(cache_dir(g)), 'cache folder was not made automatically')


def t_late_switch_on_then_next_launch_uses_the_saved_list(tmp):
    g = make_game(tmp, servers=False); cfg = Cfg(); cfg.count = 10; cfg.list = make_list(mine(), 1)
    with Server(cfg, PORT):
        run(g, ids=[1], delay=2500, linger=500, list_url=list_url())
        n = len(list_hits(cfg))
        r = run(g, ids=[5], linger=500)                      # no list address at all: the saved list is enough
    check(served_ok(r, 5), r['raw'])
    check(len(list_hits(cfg)) == n, 'the saved list was fetched again')


def t_list_from_the_network_must_verify(tmp):
    g = make_game(tmp, servers=False); cfg = Cfg(); cfg.count = 5; cfg.list = make_list(mine(), 1, key=OTHERKEY)
    with Server(cfg, PORT):
        r = run(g, ids=[2], delay=2000, linger=500, list_url=list_url())
    check(r['recs'][2]['ret'] == 0 and not has(g, 'overlay/servers.signed'), 'a list with the wrong signature was accepted')
    check('does not verify' in log_of(g), log_of(g))
    check([h for h in cfg.hits if not h.startswith('/list/')] == [], f'the server was contacted anyway: {cfg.hits}')


def t_older_list_never_replaces_a_newer_one(tmp):
    g = make_game(tmp, servers=False); new = make_list(mine('new'), 5); put_list(g, new); cfg = Cfg(); cfg.count = 5
    cfg.list = make_list(mine('old'), 3)
    with Server(cfg, PORT):
        run(g, ids=[1], delay=1500, linger=500, list_url=list_url())
    check(open(list_file(g), 'rb').read() == new, 'an older list replaced a newer one')
    check('already in place' in log_of(g), log_of(g))


def t_newer_list_replaces_and_removal_takes_effect(tmp):
    """The project removes a server from the list: its players lose the patch at their next refresh."""
    other = free_port()
    g = make_game(tmp, servers=False); put_list(g, make_list(mine(), 1)); cfg = Cfg(); cfg.count = 5
    cfg.list = make_list([(f'127.0.0.1:{other}', f'http://127.0.0.1:{other}/ac-overlay', 'Other')], 2)
    with Server(cfg, PORT):
        open(check_file(g), 'w').write('1'); age_check(g, 3 * 86400)        # a day passed
        r = run(g, ids=[1], delay=2000, linger=500, list_url=list_url())    # still on the old list at this launch
        check(served_ok(r, 1), 'this launch should still have used the list it started with')
        r = run(g, ids=[1], linger=500)                                      # next launch: the new list, without us
    check(r['recs'][1]['ret'] == 0, 'a server removed from the list kept the patch')


def t_list_is_not_fetched_while_fresh(tmp):
    g = make_game(tmp, servers=False); cfg = Cfg(); cfg.count = 5; cfg.list = make_list(mine(), 1); put_list(g, make_list(mine(), 1))
    open(check_file(g), 'w').write('1')                                      # looked a moment ago
    with Server(cfg, PORT):
        run(g, ids=[1], delay=800, linger=500, list_url=list_url())
    check(not list_hits(cfg), f'the list was fetched although it was fresh: {cfg.hits}')


def t_list_is_fetched_daily_for_a_known_server(tmp):
    g = make_game(tmp, servers=False); cfg = Cfg(); cfg.count = 5; cfg.list = make_list(mine(), 2); put_list(g, make_list(mine(), 1))
    open(check_file(g), 'w').write('1'); age_check(g, 2 * 86400)
    with Server(cfg, PORT):
        run(g, ids=[1], delay=1500, linger=500, list_url=list_url())
    check(list_hits(cfg), 'a two-day-old list was not refreshed')
    check(open(list_file(g), 'rb').read() == cfg.list, 'the refreshed list was not saved')


def t_unlisted_server_looks_hourly_not_every_launch(tmp):
    """Started for some other server: at most one look per hour, and the other server is never contacted."""
    g = make_game(tmp, servers=False); cfg = Cfg(); cfg.count = 5; cfg.list = make_list(mine(), 1)
    other = free_port()
    with Server(cfg, PORT):
        run(g, ids=[1], delay=1200, linger=300, port=other, list_url=list_url())
        n1 = len(list_hits(cfg))
        run(g, ids=[1], delay=600, linger=300, port=other, list_url=list_url())
        n2 = len(list_hits(cfg))
        age_check(g, 2 * 3600)
        run(g, ids=[1], delay=1200, linger=300, port=other, list_url=list_url())
        n3 = len(list_hits(cfg))
    check(n1 == 1 and n2 == 1 and n3 == 2, f'list fetches per launch: {n1}, {n2}, {n3}')
    check(all(h.startswith('/list/') for h in cfg.hits), f'something other than the list was requested: {cfg.hits}')


def t_failed_list_lookup_is_not_repeated_at_every_launch(tmp):
    g = make_game(tmp, servers=False); cfg = Cfg(); cfg.count = 5                  # no list on the server: 404
    with Server(cfg, PORT):
        run(g, ids=[1], delay=1200, linger=300, list_url=list_url())
        run(g, ids=[1], delay=600, linger=300, list_url=list_url())
    check(len(list_hits(cfg)) == 1, f'a failing lookup was repeated: {cfg.hits}')


def t_switching_on_while_the_game_is_busy_is_safe(tmp):
    """A thread calls the hooked client function non-stop while the patch switches itself on: no crash, hook in place, records served."""
    g = make_game(tmp, servers=False); cfg = Cfg(); cfg.count = 20; cfg.list = make_list(mine(), 1)
    with Server(cfg, PORT):
        r = run(g, ids=[4, 17], delay=2500, linger=800, list_url=list_url(), pre=['-spin'])
    check(r['code'] == 0 and 'DONE' in r['raw'], f'the game process did not survive: {r["code"]} {r["raw"]}')
    spin = int(next(l.split()[1] for l in r['raw'].splitlines() if l.startswith('SPIN ')))
    check(spin > 1000, f'the busy thread barely ran ({spin} calls)')
    check(served_ok(r, 4) and served_ok(r, 17) and 'hook installed' in log_of(g), f'{r["raw"]}\n{log_of(g)}')

def t_a_hook_that_could_not_be_placed_does_not_claim_to_be_patched(tmp):
    """On a client the patch cannot hook it must not tell the server 'patched': the server's gate would then let in a player who sees the wrong world."""
    g = make_game(tmp, server_line=f'127.0.0.1:{PORT} http://127.0.0.1:{PORT}/ov'); cfg = Cfg(); cfg.count = 5; cfg.prefixes = ('/ov',)
    with Server(cfg, PORT):
        r = run(g, ids=[1], linger=800, pre=['-badprologue'])
    check(r['recs'][1]['ret'] == 0 and 'prologue mismatch' in log_of(g), log_of(g))
    check('/ac-overlay/hello' not in cfg.hits, f'hello was sent although the hook is not in place: {cfg.hits}')


def t_unlisted_server_never_runs_a_logic_that_keeps_crashing(tmp):
    """A logic that dies during a list lookup on an ordinary server is given two chances, then kept out until a known server launches cleanly."""
    g = make_game(tmp, logic=CRASHY, servers=False); other = free_port()
    r1 = run(g, linger=1500, port=other, list_url=list_url()); check(r1['code'] != 0, f'launch 1 should die: {r1["code"]}')
    r2 = run(g, linger=1500, port=other, list_url=list_url()); check(r2['code'] != 0, f'launch 2 should die: {r2["code"]}')
    r3 = run(g, linger=1500, port=other, list_url=list_url()); check(r3['code'] == 0, f'launch 3 must be left alone: {r3["code"]}')
    check(has(g, 'acoverlay.lookup'), 'the marker that keeps the logic out is missing')


def t_a_clean_lookup_launch_leaves_no_marker(tmp):
    g = make_game(tmp, servers=False); other = free_port(); cfg = Cfg(); cfg.list = make_list(mine(), 1)
    with Server(cfg, PORT):
        r = run(g, linger=800, delay=1500, port=other, list_url=list_url())
    check(r['code'] == 0 and not has(g, 'acoverlay.lookup'), 'lookup marker left behind after a clean exit')


def t_ordinary_server_waits_while_a_new_logic_is_on_trial(tmp):
    g = make_game(tmp, servers=False); other = free_port(); cfg = Cfg(); cfg.list = make_list(mine(), 1)
    open(os.path.join(g, 'acoverlay.trial'), 'w').write('1 0\n')
    with Server(cfg, PORT):
        run(g, linger=500, delay=1200, port=other, list_url=list_url())
    check(not list_hits(cfg), 'the logic ran for an ordinary server while a new logic was on trial')


def t_overlong_list_entries_are_refused(tmp):
    long_url = f'http://127.0.0.1:{PORT}/' + 'a' * 300
    g = make_game(tmp, servers=False); put_list(g, make_list([(f'127.0.0.1:{PORT}', long_url, 'x')], 1)); cfg = Cfg(); cfg.count = 5
    with Server(cfg, PORT):
        r = run(g, ids=[1], linger=400)
    check(r['recs'][1]['ret'] == 0 and not cfg.hits, 'an over-long list entry was cut short and used')


def t_list_signer_refuses_a_seq_clients_would_ignore(tmp):
    src = os.path.join(tmp, 's.txt'); out = os.path.join(tmp, 'o.signed'); open(src, 'w').write('h.example.org:9000 https://h.example.org/ov x\n')
    def sign_list(*extra):
        return subprocess.run(['pwsh', '-NoProfile', '-File', SIGNLIST, '-KeyFile', TESTKEY, '-Servers', src, '-Out', out, *extra], capture_output=True, text=True)
    p = sign_list(); check(p.returncode == 0, p.stderr)
    seq = int(next(l.split()[1] for l in open(out) if l.startswith('SEQ ')))
    check(seq >= 2026010100, f'the automatic SEQ should be date based, got {seq}')
    check(sign_list('-Seq', '1').returncode != 0, 'a lower SEQ was signed over a higher one')
    check(sign_list('-Seq', '2145000000').returncode != 0, 'an absurd SEQ was signed')
    p = sign_list(); check(p.returncode == 0, p.stderr)
    check(int(next(l.split()[1] for l in open(out) if l.startswith('SEQ '))) == seq + 1, 'the next automatic SEQ must be one higher')

def t_servers_txt_still_works_without_any_list(tmp):
    g = make_game(tmp); cfg = Cfg(); cfg.count = 5
    with Server(cfg, PORT):
        r = run(g, ids=[1], linger=500)
    check(served_ok(r, 1), r['raw'])
    check(not has(g, 'overlay/servers.check'), 'the list was looked for although none is configured')

TESTS = [v for k, v in sorted(globals().items()) if k.startswith('t_')]


def main():
    flt = sys.argv[1] if len(sys.argv) > 1 else ''
    for p in (HOOKTEST, LOADER, BASE, NEW, OLD, CRASHY, FAKEZLIB, RELEASE_LOGIC):
        if not os.path.exists(p): sys.exit(f'missing {p} - run build.cmd and tests\\build-tests.cmd first')
    if not os.path.exists(OTHERKEY):
        subprocess.run(['pwsh', '-NoProfile', '-File', NEWKEY, '-KeyFile', OTHERKEY, '-Header', os.path.join(BUILD, 'otherkey.h')], check=True, capture_output=True)
    failed = 0
    for t in TESTS:
        if flt not in t.__name__: continue
        tmp = tempfile.mkdtemp(prefix='acovl_')
        t0 = time.time()
        try:
            t(tmp); print(f'PASS  {t.__name__}  ({time.time() - t0:.1f}s)')
        except Exception as e:
            failed += 1; print(f'FAIL  {t.__name__}: {e}')
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    print('ALL PASSED' if not failed else f'{failed} FAILED')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
