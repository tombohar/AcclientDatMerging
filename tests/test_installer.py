#!/usr/bin/env python3
"""
Tests for the installer (installer\\setup-test.exe, built with: installer\\build.cmd <servers-file> setup-test.exe test).
The "test" build skips only the stock-client hash checks; everything else is the real installer.
It runs against throw-away game folders; the payload is the repo's own zlib1.dll / acoverlay.dll.

    python tests\\test_installer.py [name-filter]
"""
import hashlib, os, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SETUP = os.path.join(ROOT, 'installer', 'setup-test.exe')
LOADER = os.path.join(ROOT, 'zlib1.dll')
LOGIC = os.path.join(ROOT, 'acoverlay.dll')
SERVERS = os.path.join(HERE, 'servers.test.txt')
HOOKTEST = os.path.join(HERE, 'build', 'hooktest.exe')
STOCK_ZLIB = b'STOCK-ZLIB-BYTES' * 100
EXE = b'FAKE-ACCLIENT' * 50
VERSION = os.environ.get('ACOVERLAY_VERSION', '8')      # the logic version the test installer was built with


def h(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()
def check(c, m):
    if not c: raise AssertionError(m)


def game(tmp, servers=None):
    g = os.path.join(tmp, "Asheron's Call"); os.makedirs(g)
    open(os.path.join(g, 'acclient.exe'), 'wb').write(EXE)
    open(os.path.join(g, 'zlib1.dll'), 'wb').write(STOCK_ZLIB)
    open(os.path.join(g, 'client_portal.dat'), 'wb').write(b'DAT' * 1000)
    if servers is not None:
        os.makedirs(os.path.join(g, 'overlay')); open(os.path.join(g, 'overlay', 'servers.txt'), 'w').write(servers)
    return g


def setup(g, *args):
    p = subprocess.run([SETUP, '/silent', f'/folder:{g}', *args], capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout


def payload_servers():
    return [l.split()[0] for l in open(SERVERS) if l.strip() and not l.startswith('#')]


def untouched(g):
    check(open(os.path.join(g, 'acclient.exe'), 'rb').read() == EXE, 'acclient.exe was changed')
    check(open(os.path.join(g, 'client_portal.dat'), 'rb').read() == b'DAT' * 1000, 'a .dat file was changed')


def t_install_puts_everything_in_place(tmp):
    g = game(tmp, servers='# my own\nother.example.org:9000\n')
    code, out = setup(g, '/install')
    check(code == 0, out)
    check(h(os.path.join(g, 'zlib1.dll')) == h(LOADER), 'loader not in place')
    check(open(os.path.join(g, 'zlib1_real.dll'), 'rb').read() == STOCK_ZLIB, 'original zlib not kept byte for byte')
    check(h(os.path.join(g, 'acoverlay.dll')) == h(LOGIC), 'logic not in place')
    check(open(os.path.join(g, 'acoverlay.ver')).read().strip() == VERSION, 'version file')
    check(os.path.exists(os.path.join(g, 'acoverlay-patch.txt')), 'marker')
    s = open(os.path.join(g, 'overlay', 'servers.txt')).read()
    check('other.example.org:9000' in s and '# my own' in s, 'their servers.txt lines were lost: ' + s)
    untouched(g)
    check(not [f for f in os.listdir(g) if f.endswith('.inst')], 'temporary files left behind')


def t_generic_installer_adds_no_servers_and_does_not_make_a_servers_file(tmp):
    """The generic installer carries no servers (they come from the signed list): it must not create or touch servers.txt."""
    generic = os.path.join(ROOT, 'installer', 'setup-generic-test.exe')
    r = subprocess.run(['cmd', '/c', os.path.join(ROOT, 'installer', 'build.cmd'), os.path.join(ROOT, 'tools', 'servers.generic.txt'), generic, 'test'],
                       capture_output=True, text=True, cwd=os.path.join(ROOT, 'installer'))
    check(os.path.exists(generic), 'could not build the generic installer: ' + r.stdout + r.stderr)
    try:
        g = game(tmp)
        p = subprocess.run([generic, '/silent', f'/folder:{g}', '/install'], capture_output=True, text=True, timeout=60)
        check(p.returncode == 0, p.stdout)
        check(h(os.path.join(g, 'acoverlay.dll')) == h(LOGIC) and not os.path.exists(os.path.join(g, 'overlay', 'servers.txt')), 'a servers.txt appeared')
        g2 = game(os.path.join(tmp, 'b'), servers='mine.example.org:9000\n') if os.makedirs(os.path.join(tmp, 'b')) is None else None
        p = subprocess.run([generic, '/silent', f'/folder:{g2}', '/install'], capture_output=True, text=True, timeout=60)
        check(p.returncode == 0 and open(os.path.join(g2, 'overlay', 'servers.txt')).read() == 'mine.example.org:9000\n', 'their servers.txt was changed')
    finally:
        try: os.remove(generic)
        except OSError: pass

def t_installer_carries_the_signed_list_and_never_lowers_it(tmp):
    """A new player gets the current list from setup.exe (so the first launch needs no lookup); an installed newer list is never replaced by it."""
    def make(seq, name):
        src = os.path.join(tmp, f'{name}.src'); out = os.path.join(tmp, f'{name}.signed')
        open(src, 'w').write('127.0.0.1:9020 http://127.0.0.1:9020/ov Test\n')
        subprocess.run(['pwsh', '-NoProfile', '-File', os.path.join(ROOT, 'tools', 'Sign-List.ps1'), '-KeyFile', os.path.join(HERE, 'testkey.pem'),
                        '-Servers', src, '-Out', out, '-Seq', str(seq), '-AllowHttp'], check=True, capture_output=True)
        return out
    lst = make(7, 'l7'); old = make(3, 'l3'); newer = make(9, 'l9')
    exe = os.path.join(ROOT, 'installer', 'setup-list-test.exe')
    r = subprocess.run(['cmd', '/c', os.path.join(ROOT, 'installer', 'build.cmd'), SERVERS, exe, 'test', lst], capture_output=True, text=True, cwd=os.path.join(ROOT, 'installer'))
    check(os.path.exists(exe), 'could not build: ' + r.stdout + r.stderr)
    try:
        def inst(g): 
            p = subprocess.run([exe, '/silent', f'/folder:{g}', '/install'], capture_output=True, text=True, timeout=60); check(p.returncode == 0, p.stdout)
        g = game(os.path.join(tmp, 'a')) if os.makedirs(os.path.join(tmp, 'a')) is None else None
        inst(g)
        check(open(os.path.join(g, 'overlay', 'servers.signed'), 'rb').read() == open(lst, 'rb').read(), 'the list was not put in place')
        g2 = game(os.path.join(tmp, 'b')) if os.makedirs(os.path.join(tmp, 'b')) is None else None
        os.makedirs(os.path.join(g2, 'overlay'), exist_ok=True); shutil.copy(newer, os.path.join(g2, 'overlay', 'servers.signed'))
        inst(g2)
        check(open(os.path.join(g2, 'overlay', 'servers.signed'), 'rb').read() == open(newer, 'rb').read(), 'a newer list was replaced by the older one in the installer')
        g3 = game(os.path.join(tmp, 'c')) if os.makedirs(os.path.join(tmp, 'c')) is None else None
        os.makedirs(os.path.join(g3, 'overlay'), exist_ok=True); open(os.path.join(g3, 'overlay', 'servers.signed'), 'wb').write(b'garbage')
        inst(g3)
        check(open(os.path.join(g3, 'overlay', 'servers.signed'), 'rb').read() == open(lst, 'rb').read(), 'a damaged list was not replaced')
    finally:
        try: os.remove(exe)
        except OSError: pass

def t_install_twice_is_a_repair(tmp):
    g = game(tmp)
    check(setup(g, '/install')[0] == 0, 'first')
    open(os.path.join(g, 'zlib1.dll'), 'wb').write(b'damaged')            # something broke the loader
    os.remove(os.path.join(g, 'acoverlay.dll'))
    code, out = setup(g, '/install')
    check(code == 0, out)
    check(h(os.path.join(g, 'zlib1.dll')) == h(LOADER) and h(os.path.join(g, 'acoverlay.dll')) == h(LOGIC), 'not repaired')
    check(open(os.path.join(g, 'zlib1_real.dll'), 'rb').read() == STOCK_ZLIB, 'the original was disturbed by the repair')


def t_uninstall_restores_the_game(tmp):
    g = game(tmp)
    setup(g, '/install')
    code, out = setup(g, '/uninstall')
    check(code == 0, out)
    check(open(os.path.join(g, 'zlib1.dll'), 'rb').read() == STOCK_ZLIB, 'original zlib1.dll not back')
    left = sorted(os.listdir(g))
    check(left == ['acclient.exe', 'acoverlay.ver', 'client_portal.dat', 'zlib1.dll'], f'leftovers: {left}')      # the version floor stays on purpose
    untouched(g)


def t_uninstall_can_keep_downloaded_data(tmp):
    g = game(tmp); setup(g, '/install')
    os.makedirs(os.path.join(g, 'overlay', 'cache', 'x')); open(os.path.join(g, 'overlay', 'cache', 'x', '1.rec'), 'wb').write(b'1')
    check(setup(g, '/uninstall', '/keepdata')[0] == 0, 'uninstall')
    check(os.path.exists(os.path.join(g, 'overlay', 'cache', 'x', '1.rec')), 'data was deleted')


def t_install_refuses_when_real_zlib_exists_unrecorded(tmp):
    g = game(tmp); open(os.path.join(g, 'zlib1_real.dll'), 'wb').write(b'someone elses')
    code, out = setup(g, '/install')
    check(code == 1 and 'already exists' in out, out)
    check(open(os.path.join(g, 'zlib1.dll'), 'rb').read() == STOCK_ZLIB and open(os.path.join(g, 'zlib1_real.dll'), 'rb').read() == b'someone elses', 'files changed')


def t_install_refuses_a_folder_without_the_game(tmp):
    g = os.path.join(tmp, 'empty'); os.makedirs(g)
    code, out = setup(g, '/install')
    check(code == 1 and 'acclient.exe' in out, out)
    check(os.listdir(g) == [], 'wrote into a folder that is not a game folder')


def t_install_is_undone_when_it_cannot_finish(tmp):
    """The logic file cannot be put in place (a folder is in the way): the loader step is rolled back completely."""
    g = game(tmp); os.makedirs(os.path.join(g, 'acoverlay.dll'))
    code, out = setup(g, '/install')
    check(code == 1, out)
    check(open(os.path.join(g, 'zlib1.dll'), 'rb').read() == STOCK_ZLIB, 'original zlib1.dll was not put back')
    check(not os.path.exists(os.path.join(g, 'zlib1_real.dll')), 'zlib1_real.dll left behind')
    check(not [f for f in os.listdir(g) if f.endswith('.inst')], 'temporary files left behind')
    check(not os.path.exists(os.path.join(g, 'acoverlay-patch.txt')), 'marker written for a failed install')


def t_an_older_installer_does_not_lower_the_floor(tmp):
    """A machine that has had a newer logic must not be taken back by an old setup.exe."""
    g = game(tmp); os.makedirs(os.path.join(g, 'overlay'))
    open(os.path.join(g, 'acoverlay.ver'), 'w').write('99\n')
    code, out = setup(g, '/install')
    check(code == 1 and 'newer version' in out, out)
    check(open(os.path.join(g, 'zlib1.dll'), 'rb').read() == STOCK_ZLIB and not os.path.exists(os.path.join(g, 'acoverlay.dll')), 'something was changed')
    check(open(os.path.join(g, 'acoverlay.ver')).read().strip() == '99', 'floor lowered')


def t_the_floor_survives_uninstall_and_reinstall(tmp):
    g = game(tmp); setup(g, '/install'); setup(g, '/uninstall')
    check(open(os.path.join(g, 'acoverlay.ver')).read().strip() == VERSION, 'floor forgotten by uninstall')
    check(setup(g, '/install')[0] == 0, 'reinstall of the same version should work')


def t_a_cut_off_install_is_finished(tmp):
    """Power failed after the game's zlib1.dll was moved aside: the original is zlib1_real.dll, zlib1.dll is gone."""
    g = game(tmp); os.rename(os.path.join(g, 'zlib1.dll'), os.path.join(g, 'zlib1_real.dll'))
    code, out = setup(g, '/install')
    check(code == 0, out)
    check(h(os.path.join(g, 'zlib1.dll')) == h(LOADER) and open(os.path.join(g, 'zlib1_real.dll'), 'rb').read() == STOCK_ZLIB, 'not finished')
    check(os.path.exists(os.path.join(g, 'acoverlay-patch.txt')), 'marker')
    # ... and the same when the loader was already in place but the marker was not written
    g2 = os.path.join(tmp, 'second'); os.makedirs(g2); g2 = game(os.path.join(tmp, 'second'))
    os.rename(os.path.join(g2, 'zlib1.dll'), os.path.join(g2, 'zlib1_real.dll')); shutil.copy(LOADER, os.path.join(g2, 'zlib1.dll'))
    code, out = setup(g2, '/install')
    check(code == 0, out)
    check(open(os.path.join(g2, 'zlib1_real.dll'), 'rb').read() == STOCK_ZLIB and os.path.exists(os.path.join(g2, 'acoverlay-patch.txt')), 'second state not finished')


def t_a_cut_off_install_can_be_undone(tmp):
    g = game(tmp); os.rename(os.path.join(g, 'zlib1.dll'), os.path.join(g, 'zlib1_real.dll'))
    code, out = setup(g, '/uninstall')
    check(code == 0, out)
    check(open(os.path.join(g, 'zlib1.dll'), 'rb').read() == STOCK_ZLIB, 'original not back')


def t_a_large_servers_file_does_not_overflow(tmp):
    """The review's case: tens of thousands of short LF-only lines used to overrun the merge buffer."""
    big = b'#\n' * 100000 + b'mine.example.org:1\n'                      # LF only: every kept line grows by a byte
    g = game(tmp, servers='')
    open(os.path.join(g, 'overlay', 'servers.txt'), 'wb').write(big)
    code, out = setup(g, '/install')
    check(code == 0, out)
    s = open(os.path.join(g, 'overlay', 'servers.txt')).read()
    check('mine.example.org:1' in s and s.count('#') == 100000 and payload_servers()[0] in s, 'lines lost')


def t_a_servers_file_that_cannot_be_read_is_not_overwritten(tmp):
    big = 'x.example.org:1\n' + '#' * 400000 + '\n'
    g = game(tmp, servers='')
    open(os.path.join(g, 'overlay', 'servers.txt'), 'w', newline='').write(big)
    code, out = setup(g, '/install')
    check(code == 1, out)
    check(open(os.path.join(g, 'overlay', 'servers.txt'), newline='').read() == big, 'their file was changed')
    check(open(os.path.join(g, 'zlib1.dll'), 'rb').read() == STOCK_ZLIB, 'the game was changed although the install refused')


def t_nothing_happens_while_the_game_runs(tmp):
    g = game(tmp)
    shutil.copy(HOOKTEST, os.path.join(g, 'acclient.exe'))               # a "game" really running from this folder
    p = subprocess.Popen([os.path.join(g, 'acclient.exe'), g, '0', '-', '6000'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        time.sleep(1)
        code, out = setup(g, '/install')
        check(code == 1 and 'running' in out, out)
        check(open(os.path.join(g, 'zlib1.dll'), 'rb').read() == STOCK_ZLIB, 'changed while the game ran')
    finally:
        p.kill(); p.wait()


def t_a_game_running_elsewhere_does_not_block(tmp):
    g = game(tmp)
    other = os.path.join(tmp, 'other'); os.makedirs(other)
    shutil.copy(HOOKTEST, os.path.join(other, 'acclient.exe'))
    p = subprocess.Popen([os.path.join(other, 'acclient.exe'), other, '0', '-', '6000'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        time.sleep(1)
        code, out = setup(g, '/install')
        check(code == 0, out)
    finally:
        p.kill(); p.wait()


def t_servers_line_is_updated_not_duplicated(tmp):
    g = game(tmp)
    srv = payload_servers()[0] if payload_servers() else None
    if not srv: print('    (skipped: the test installer has no servers)'); return
    game_dir = g
    os.makedirs(os.path.join(game_dir, 'overlay')); open(os.path.join(game_dir, 'overlay', 'servers.txt'), 'w').write(f'{srv} https://old.example.org/x\nkeep.example.org:1\n')
    check(setup(g, '/install')[0] == 0, 'install')
    lines = [l.strip() for l in open(os.path.join(g, 'overlay', 'servers.txt')) if l.strip()]
    check(sum(1 for l in lines if l.split()[0].lower() == srv.lower()) == 1, f'duplicated: {lines}')
    check('keep.example.org:1' in lines, f'lost a line: {lines}')


def t_uninstall_without_install_changes_nothing(tmp):
    g = game(tmp)
    code, out = setup(g, '/uninstall')
    check(code == 1 and 'not installed' in out, out)
    check(open(os.path.join(g, 'zlib1.dll'), 'rb').read() == STOCK_ZLIB, 'changed')


TESTS = [v for k, v in sorted(globals().items()) if k.startswith('t_')]


def main():
    flt = sys.argv[1] if len(sys.argv) > 1 else ''
    for p in (SETUP, LOADER, LOGIC, HOOKTEST):
        if not os.path.exists(p): sys.exit(f'missing {p}')
    failed = 0
    for t in TESTS:
        if flt not in t.__name__: continue
        tmp = tempfile.mkdtemp(prefix='acsetup_')
        try:
            t(tmp); print(f'PASS  {t.__name__}')
        except Exception as e:
            failed += 1; print(f'FAIL  {t.__name__}: {e}')
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    print('ALL PASSED' if not failed else f'{failed} FAILED')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
