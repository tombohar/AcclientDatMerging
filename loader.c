/*
 * AC Overlay client patch, loader half: the stand-in zlib1.dll for the stock acclient.exe (11.6096).
 *
 * It does a few small things and then gets out of the way:
 *   1. forwards every zlib call to zlib1_real.dll (the original, renamed). If that file is missing it says so in a
 *      message box instead of letting the game crash with no explanation;
 *   2. decides, from the command line (-h host:port) and overlay\servers.txt, whether this launch is for a server the
 *      patch serves. If not, it does NOTHING else: no swap, no logic DLL, no trial bookkeeping. Every other server
 *      sees a game that behaves exactly as without the patch;
 *   3. if acoverlay.dll.new exists (downloaded earlier), it installs it ONLY if it carries a valid release signature
 *      (acoverlay.dll.new.sig, checked against the public key compiled into this file), is newer than anything
 *      installed before (acoverlay.ver is the high-water mark), and looks like a DLL. The DLL in place is kept as
 *      acoverlay.dll.prev;
 *   4. looks after the new DLL's trial (acoverlay.trial = "<pid> <strikes>"): a launch that quits normally clears it,
 *      so does a DLL that has run for HEALTHY_MS. If the trial is still there, left by a process that is gone (a crash,
 *      a kill), on two launches in a row, the new DLL is set aside as acoverlay.dll.bad and .prev comes back;
 *   5. loads acoverlay.dll and calls AcOverlayStart. If anything is missing or fails, the game simply runs as stock.
 *
 * This file is deliberately small and rarely changes: it is the one part a server cannot update.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "common.h"
#include "zlib1_stubs.h"

typedef void (__cdecl *Start_fn)(const char* dir, int realZlibFound);

static char g_dir[MAX_PATH];
static int  g_active;                 /* this launch is for a listed server */

/* ---------------------------------------------------------------- small log (acoverlay-loader.log, capped) */
static void LLog(const char* fmt, ...)
{
    char path[MAX_PATH], line[512]; va_list ap; int n; HANDLE h; DWORD w, disp = OPEN_ALWAYS; WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!Fmt(path, sizeof path, "%s\\acoverlay-loader.log", g_dir)) return;
    n = _snprintf(line, sizeof line - 2, "[%lu] ", (unsigned long)GetCurrentProcessId());
    va_start(ap, fmt); n += _vsnprintf(line + n, sizeof line - 2 - n, fmt, ap); va_end(ap);
    if (n < 0 || n > (int)sizeof line - 2) n = sizeof line - 2;
    line[n++] = '\n';
    if (GetFileAttributesExA(path, GetFileExInfoStandard, &fa) && fa.nFileSizeLow > 32 * 1024) disp = CREATE_ALWAYS;
    h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    WriteFile(h, line, (DWORD)n, &w, NULL);
    CloseHandle(h);
}

static void Fatal(const char* text)
{
    typedef int (WINAPI *MsgBox_fn)(HWND, LPCSTR, LPCSTR, UINT);
    HMODULE u = GetModuleHandleA("user32.dll");           /* the game has user32 loaded already */
    MsgBox_fn f = u ? (MsgBox_fn)GetProcAddress(u, "MessageBoxA") : NULL;
    LLog("%s", text);
    if (f) f(NULL, text, "Asheron's Call client patch", MB_OK | MB_ICONERROR | MB_TOPMOST);
    ExitProcess(1);
}

/* ---------------------------------------------------------------- tiny file helpers */
static int ReadInt(const char* f)
{
    uint32_t n = 0; uint8_t* t = ReadFileAll(f, 64, &n); int v = 0;
    if (t) { v = atoi((const char*)t); free(t); }
    return v;
}

static int WriteText(const char* f, const char* text)
{
    char tmp[MAX_PATH]; HANDLE h; DWORD w = 0; int ok;
    if (!Fmt(tmp, sizeof tmp, "%s.%lu.tmp", f, (unsigned long)GetCurrentProcessId())) return 0;
    h = CreateFileA(tmp, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, text, (DWORD)strlen(text), &w, NULL) && w == (DWORD)strlen(text);
    CloseHandle(h);
    if (!ok || !MoveFileExA(tmp, f, MOVEFILE_REPLACE_EXISTING)) { DeleteFileA(tmp); return 0; }
    return 1;
}

/* our own private copy of the bytes that were verified; nobody else can hold it open while it is written */
static int WriteBytes(const char* f, const uint8_t* d, uint32_t n)
{
    HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL); DWORD w = 0; int ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, d, n, &w, NULL) && w == n;
    CloseHandle(h);
    if (!ok) DeleteFileA(f);
    return ok;
}

static int g_lookup;            /* this process owns acoverlay.lookup (it started the logic only to look for the list) */
static int g_startFailed;       /* the logic DLL on trial could not even start: its trial marker must outlive a clean exit */

static int LooksLikePatch(const char* file)
{
    int ok = 0;
    __try {
        HMODULE m = LoadLibraryExA(file, NULL, DONT_RESOLVE_DLL_REFERENCES);   /* nothing runs: DllMain is not called */
        if (m) { ok = GetProcAddress(m, "AcOverlayStart") != NULL; FreeLibrary(m); }
    } __except (EXCEPTION_EXECUTE_HANDLER) { ok = 0; }
    return ok;
}

/* ---------------------------------------------------------------- trial marker */
static DWORD ReadTrial(const char* f, DWORD* strikes)
{
    uint32_t n = 0; uint8_t* t = ReadFileAll(f, 64, &n); unsigned pid = 0, st = 0;
    *strikes = 0;
    if (!t) return 0;
    if (sscanf((const char*)t, "%u %u", &pid, &st) < 1) pid = 0;
    free(t);
    *strikes = st;
    return pid;
}

static void WriteTrial(const char* f, DWORD pid, DWORD strikes)
{
    char text[48];
    if (Fmt(text, sizeof text, "%lu %lu\n", (unsigned long)pid, (unsigned long)strikes)) WriteText(f, text);
}

static int PidAlive(DWORD pid)
{
    HANDLE h; int alive;
    if (!pid) return 0;
    h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) return 0;
    alive = (WaitForSingleObject(h, 0) == WAIT_TIMEOUT);
    CloseHandle(h);
    return alive;
}

/* ---------------------------------------------------------------- the staged patch */
/* acoverlay.dll.new.sig holds "<version> <128 hex digits>". Everything is checked here, whatever the logic DLL that
 * downloaded the file did or did not check: this is the one place a code update becomes the code that runs.
 * Returns the verified bytes (caller frees) or NULL. Only these in-memory bytes are ever installed: the file on disk may
 * be rewritten by another client at any moment. */
static uint8_t* StagedOk(const char* neu, const char* sigf, const char* verf, const char* badf, int* ver, uint32_t* outN)
{
    uint32_t n = 0, sn = 0; uint8_t* data = ReadFileAll(neu, 8 * 1024 * 1024, &n); uint8_t* st = ReadFileAll(sigf, 512, &sn);
    uint8_t h[32], sig[64]; int ok = 0, v = 0;
    if (!data) { LLog("staged patch unreadable or too large"); }
    else if (!st) { LLog("staged patch has no signature file: refused"); }
    else {
        char* sp = strchr((char*)st, ' ');
        v = atoi((const char*)st);
        if (!sp || v < 1 || !HexDecode(sp + 1, 64, sig)) LLog("staged patch: signature file is malformed: refused");
        else {
            Sha256(data, n, h);
            if (!PatchSigOk(v, h, sig)) LLog("staged patch v%d: signature does not verify: refused", v);
            else if (v <= ReadInt(verf)) LLog("staged patch v%d is not newer than v%d: refused", v, ReadInt(verf));
            else {
                uint32_t bn = 0; uint8_t* bd = FileExists(badf) ? ReadFileAll(badf, 8 * 1024 * 1024, &bn) : NULL;     /* a release that was taken back stays back */
                if (bd) { uint8_t bh[32]; Sha256(bd, bn, bh); if (!memcmp(bh, h, 32)) LLog("staged patch v%d is the release that was taken back: refused", v); else ok = 1; free(bd); }
                else ok = 1;
            }
        }
    }
    free(st);
    *ver = v; *outN = n;
    if (!ok) { free(data); return NULL; }
    return data;
}

/* Swap in a verified logic DLL and decide whether the one in place has earned its keep. Whatever happens,
 * acoverlay.dll is then whichever DLL should run (or absent, which means a stock game). */
static void Settle(const char* dir)
{
    char logic[MAX_PATH], neu[MAX_PATH], neusig[MAX_PATH], prev[MAX_PATH], bad[MAX_PATH], trial[MAX_PATH], verf[MAX_PATH], stage[MAX_PATH];
    HANDLE mtx; int swapped = 0; DWORD pid, strikes;

    if (!Fmt(logic, sizeof logic, "%s\\acoverlay.dll", dir) || !Fmt(neu, sizeof neu, "%s\\acoverlay.dll.new", dir) ||
        !Fmt(neusig, sizeof neusig, "%s\\acoverlay.dll.new.sig", dir) || !Fmt(prev, sizeof prev, "%s\\acoverlay.dll.prev", dir) ||
        !Fmt(bad, sizeof bad, "%s\\acoverlay.dll.bad", dir) || !Fmt(trial, sizeof trial, "%s\\acoverlay.trial", dir) ||
        !Fmt(verf, sizeof verf, "%s\\acoverlay.ver", dir) || !Fmt(stage, sizeof stage, "%s\\acoverlay.dll.%lu.stage", dir, (unsigned long)GetCurrentProcessId())) return;
    if (!FileExists(neu) && !FileExists(trial)) return;      /* the usual case: nothing to do */

    /* several clients can start at once; do the swap and the bookkeeping one at a time */
    mtx = CreateMutexA(NULL, FALSE, "Local\\AcOverlaySwap");
    if (mtx) {
        DWORD w = WaitForSingleObject(mtx, 3000);
        if (w != WAIT_OBJECT_0 && w != WAIT_ABANDONED) { CloseHandle(mtx); return; }     /* someone else is busy with them: next launch */
    }

    if (FileExists(neu)) {
        int v = 0; uint32_t dn = 0; uint8_t* good = StagedOk(neu, neusig, verf, bad, &v, &dn);
        if (!good) { DeleteFileA(neu); DeleteFileA(neusig); }
        else {
            int staged = WriteBytes(stage, good, dn) && LooksLikePatch(stage);      /* what is checked and what is installed are the same bytes */
            free(good);
            if (!staged) { DeleteFileA(stage); LLog("staged patch v%d is not a loadable patch DLL: refused", v); DeleteFileA(neu); DeleteFileA(neusig); }
            else {
                int hadOld = FileExists(logic);
                /* a rename works even while another client has the DLL loaded; an overwrite would not */
                if (hadOld && !MoveFileExA(logic, prev, MOVEFILE_REPLACE_EXISTING)) { DeleteFileA(stage); /* prev is busy: try again next launch */ }
                else if (MoveFileExA(stage, logic, MOVEFILE_REPLACE_EXISTING)) {
                    char text[24]; swapped = 1;
                    if (!Fmt(text, sizeof text, "%d\n", v) || !WriteText(verf, text)) LLog("could not record version %d (acoverlay.ver)", v);
                    DeleteFileA(neu); DeleteFileA(neusig);
                    LLog("patch logic v%d installed (signature verified); the previous one is kept as acoverlay.dll.prev", v);
                }
                else { DeleteFileA(stage); if (hadOld) MoveFileExA(prev, logic, MOVEFILE_REPLACE_EXISTING); }   /* put the old one back */
            }
        }
    }

    pid = ReadTrial(trial, &strikes);
    if (swapped) {
        WriteTrial(trial, GetCurrentProcessId(), 0);
    } else if (pid && !PidAlive(pid)) {
        /* the process that was testing this DLL is gone and never cleared its trial */
        strikes++;
        if (strikes >= 2) {
            if (MoveFileExA(logic, bad, MOVEFILE_REPLACE_EXISTING)) {
                if (FileExists(prev)) MoveFileExA(prev, logic, MOVEFILE_REPLACE_EXISTING);   /* else: no DLL = stock game */
                DeleteFileA(trial);
                LLog("the new patch logic failed on two launches in a row: set aside as acoverlay.dll.bad, previous one restored");
            } else WriteTrial(trial, GetCurrentProcessId(), strikes);
        } else WriteTrial(trial, GetCurrentProcessId(), strikes);
    }
    /* pid still alive: another client is testing it right now, leave its marker alone */

    if (mtx) { ReleaseMutex(mtx); CloseHandle(mtx); }
}

static void ClearOwnTrial(void)
{
    char trial[MAX_PATH]; DWORD st;
    if (g_startFailed) return;           /* a DLL that could not start does not get cleared by a tidy exit */
    if (!Fmt(trial, sizeof trial, "%s\\acoverlay.trial", g_dir)) return;
    if (ReadTrial(trial, &st) == GetCurrentProcessId()) DeleteFileA(trial);
    {   /* a launch for a known server got through cleanly: lookups for other servers may run again */
        char look[MAX_PATH];
        if (Fmt(look, sizeof look, "%s\\acoverlay.lookup", g_dir)) { ReadTrial(look, &st); if (st >= 2) DeleteFileA(look); }
    }
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
    if (reason == DLL_PROCESS_ATTACH) {
        char real[MAX_PATH], logic[MAX_PATH], trial[MAX_PATH], hostport[200];
        ServerEntry se; HMODULE hr, hl; char* sl; int i, missing = 0;
        DisableThreadLibraryCalls(h);
        GetModuleFileNameA(h, g_dir, MAX_PATH);
        sl = strrchr(g_dir, '\\'); if (!sl) return TRUE; *sl = 0;

        if (!Fmt(real, sizeof real, "%s\\zlib1_real.dll", g_dir)) return TRUE;
        hr = LoadLibraryA(real);
        if (!hr) Fatal("The Asheron's Call client patch is installed, but the original zlib1_real.dll is missing from the game folder, so the game cannot start.\n\nRun the patch installer and choose Repair (or Uninstall).");
        for (i = 0; i < NSTUB; i++) { g_real[i] = (void*)GetProcAddress(hr, g_names[i]); if (!g_real[i]) missing++; }
        if (missing) Fatal("The Asheron's Call client patch found a zlib1_real.dll that is not the original game file.\n\nRun the patch installer and choose Repair (or Uninstall).");

        /* Only a launch for a listed server (servers.txt, or the signed list of participating servers) gets any further
         * than this, with one exception: when it is time to look for a newer signed list the logic DLL is started so
         * it can, in the background. It decides again for itself, and does nothing to the game for a server it does not know. */
        if (!CmdHostPort(hostport, sizeof hostport)) return TRUE;
        if (LookupServer(g_dir, hostport, &se)) {
            g_active = 1;
            __try { Settle(g_dir); } __except (EXCEPTION_EXECUTE_HANDLER) { }
        } else {
            /* an ordinary server: the logic only runs for a list lookup, and never while a new logic is still on trial or has
             * already crashed two such launches in a row (a bad logic must not be able to harm a player's other servers) */
            char look[MAX_PATH]; DWORD lp, ls;
            if (!ListDue(g_dir, 3600)) return TRUE;
            if (!Fmt(trial, sizeof trial, "%s\\acoverlay.trial", g_dir) || FileExists(trial)) return TRUE;
            if (!Fmt(look, sizeof look, "%s\\acoverlay.lookup", g_dir)) return TRUE;
            lp = ReadTrial(look, &ls);
            if (lp && !PidAlive(lp)) { ls++; WriteTrial(look, 0, ls); }          /* a lookup launch that never finished */
            if (ls >= 2) return TRUE;                                              /* stay out until a known-server launch succeeds */
            WriteTrial(look, GetCurrentProcessId(), ls);
            g_lookup = 1;
        }

        if (!Fmt(logic, sizeof logic, "%s\\acoverlay.dll", g_dir)) return TRUE;
        if (FileExists(logic)) {
            int failed = 1;
            DWORD oldMode = 0;
            SetThreadErrorMode(SEM_FAILCRITICALERRORS, &oldMode);     /* a damaged DLL must not raise a system dialog */
            hl = LoadLibraryA(logic);
            SetThreadErrorMode(oldMode, NULL);
            if (hl) {
                Start_fn start = (Start_fn)GetProcAddress(hl, "AcOverlayStart");
                if (start) { __try { start(g_dir, 1); failed = 0; } __except (EXCEPTION_EXECUTE_HANDLER) { } }
            }
            if (failed) {
                /* it would not load or crashed while starting: a strike against it if it is on trial, and a tidy exit must not clear that */
                DWORD st, pid;
                g_startFailed = 1;
                LLog("the patch logic could not start");
                if (Fmt(trial, sizeof trial, "%s\\acoverlay.trial", g_dir)) {
                    pid = ReadTrial(trial, &st);
                    if (pid == GetCurrentProcessId()) WriteTrial(trial, pid, 1);
                }
            }
        }
    } else if (reason == DLL_PROCESS_DETACH && r != NULL && g_active) {
        /* the process is exiting normally (a crash or a kill never gets here): a new logic DLL on trial passed */
        ClearOwnTrial();
    } else if (reason == DLL_PROCESS_DETACH && r != NULL && g_lookup) {
        char look[MAX_PATH]; DWORD st;
        if (Fmt(look, sizeof look, "%s\\acoverlay.lookup", g_dir) && ReadTrial(look, &st) == GetCurrentProcessId()) DeleteFileA(look);
    }
    return TRUE;
}
