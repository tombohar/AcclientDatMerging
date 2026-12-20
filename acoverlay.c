/*
 * AC Overlay client patch, logic half (acoverlay.dll). Loaded by the small stand-in zlib1.dll (loader.c), so this
 * file can be replaced by a newer release downloaded from the server, provided the release is signed (see below).
 *
 * The patch only does anything when the client is started for a server listed in overlay\servers.txt or in the signed
 * list of participating servers (overlay\servers.signed, see common.h; this DLL keeps that list up to date). Then it:
 *   1. asks that server (HTTPS if the servers.txt line gives an address, otherwise plain HTTP on the game port) for the
 *      records the server has added to the world,
 *   2. keeps them in overlay\cache\<server>\ so they are there next time even offline, and
 *   3. serves them from DiskController::LoadDataEx (0x00671B60) when the client asks for those record ids.
 * No .dat file and no acclient.exe is ever written. Anything unexpected falls back to the client's own data.
 *
 * Trust, in one place:
 *   - DATA (records) is as trustworthy as the connection to the server: every record is checked against the SHA-256
 *     in the manifest, so damage is caught; an attacker who can rewrite the connection can rewrite the manifest too.
 *     Use an https:// address in servers.txt and nobody on the path can.
 *   - CODE (a newer acoverlay.dll) is only ever installed if it carries the publisher's ECDSA signature over its
 *     version and hash. The public key is compiled in (releasekey.h). The transport does not matter for that.
 *   - Redirects are never followed; a response must match its Content-Length; every download has a size and a time
 *     budget.
 *
 * The game's own thread never waits on the network for long: it waits a bounded time (once) for the manifest and a
 * bounded time for a record it needs right now, and after repeated failures it stops waiting at all.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "common.h"
#include <share.h>
#include <tlhelp32.h>
#include <winhttp.h>

#pragma comment(lib, "winhttp.lib")

#ifndef ACOVERLAY_VERSION
#define ACOVERLAY_VERSION 8   /* bumped for every release; the server offers newer ones, signed */
#endif
#ifndef HEALTHY_MS
#define HEALTHY_MS        300000  /* a freshly swapped-in logic DLL that has run this long is considered good */
#endif
#define MANIFEST_WAIT_MS  4000    /* the game's first request waits at most this long for the manifest (once) */
#define RECORD_WAIT_MS    2500    /* ... and at most this long for a record it needs right now */
#define RETRY_FAILED_MS   30000   /* a record that failed is tried again, on demand, after this long */
#define BREAKER_FAILS     5       /* this many failures in a row open the circuit breaker ... */
#define BREAKER_MS        30000   /* ... for this long: nobody waits, workers pause */
#define WAIT_TIMEOUTS     3       /* this many game-thread waits in a row that ran out also open the breaker */
#define WAIT_BUDGET_MS    5000    /* the game thread waits at most this much in total ... */
#define WAIT_WINDOW_MS    60000   /* ... per window of this length (a trickling server cannot freeze the client) */
#define WORKERS           4
#define MAX_RECORDS       65536
#define TABLE_SIZE        (1 << 17)
#define MAX_RECORD_BYTES  (8u * 1024 * 1024)
#define MAX_TOTAL_BYTES   (96u * 1024 * 1024)    /* all record buffers resident in this 32-bit process, superseded copies included */
#define MAX_MANIFEST      (4u * 1024 * 1024)
#define MAX_PATCH_BYTES   (4u * 1024 * 1024)

#define LOADDATAEX_ADDR 0x00671B60u
#define EXPECT_STAMP    0x557A956Cu    /* acclient.exe 11.6096: PE TimeDateStamp and SizeOfImage */
#define EXPECT_IMAGE    0x0056D000u
static const uint8_t k_prologue[7]  = { 0x83,0xEC,0x20, 0x8B,0x54,0x24,0x24 };
#ifndef ACOVERLAY_TEST_ANY_CLIENT
static const uint8_t k_reconf[12]   = { 0x8A,0x44,0x24,0x08, 0xA8,0x08, 0x53,0x55,0x56, 0x8B,0xF1, 0xBB };
static const uint8_t k_getbuf[13]   = { 0x8B,0x41,0x08, 0x85,0xC0, 0x74,0x06, 0x8B,0x40,0x08, 0x03,0x01, 0xC3 };
#endif

typedef uint8_t (__fastcall *LoadDataEx_fn)(void* self, void* edx, uint32_t id, void* pack, void* entry, uint32_t flags);
static LoadDataEx_fn g_orig;

typedef void     (__fastcall *Reconf_fn)(void* sb, void* edx, uint32_t size, uint32_t k);
typedef uint8_t* (__fastcall *GetBuf_fn)(void* sb, void* edx);
#define SB_RECONF_ADDR 0x004074B0u    /* SmartBuffer::ReconfigureAllocation(uint,ulong) */
#define SB_GETBUF_ADDR 0x00406D80u    /* SmartBuffer::GetBuffer() const */
#define SB_RECONF ((Reconf_fn)SB_RECONF_ADDR)
#define SB_GETBUF ((GetBuf_fn)SB_GETBUF_ADDR)

/* ---------------------------------------------------------------- log (acoverlay.log, appended; one file for all clients) */
static FILE* g_log;
static LONG  g_lines;
static void Log(const char* fmt, ...)
{
    va_list ap;
    if (!g_log || g_lines > 5000) return;
    InterlockedIncrement(&g_lines);
    fprintf(g_log, "[%lu] ", (unsigned long)GetCurrentProcessId());
    va_start(ap, fmt); vfprintf(g_log, fmt, ap); va_end(ap);
    fputc('\n', g_log);
    fflush(g_log);
}

/* ---------------------------------------------------------------- records in memory */
/* buf = the record exactly as the server sends it: u16 flags, u16 version, u32 iteration, then the data. */
typedef struct { uint32_t id, iter, len, ver; uint8_t* buf; } Rec;
static Rec* g_tab;                   /* open-addressing table, id 0 = empty */
static LONG g_nrecs;
static uint64_t g_bytes;
static CRITICAL_SECTION g_cs;
static int g_capLogged;

static uint32_t Slot(uint32_t id) { return (id * 2654435761u) >> 15; }   /* TABLE_SIZE = 2^17 */

static int GetRec(uint32_t id, Rec* out)
{
    uint32_t i; int found = 0;
    if (!g_tab || !id) return 0;
    EnterCriticalSection(&g_cs);
    for (i = Slot(id); g_tab[i].id; i = (i + 1) & (TABLE_SIZE - 1)) if (g_tab[i].id == id) { *out = g_tab[i]; found = 1; break; }
    LeaveCriticalSection(&g_cs);
    return found;
}

/* Takes ownership of buf. A record that is already known is replaced in place. The old buffer is deliberately not
 * freed (the game thread may be copying from it), so it stays counted in g_bytes: replacements are held to the same cap. */
static int AddRec(uint32_t id, uint8_t* buf, uint32_t n)
{
    uint32_t i; int ok = 0;
    if (n <= 8 || !id || n - 8 > MAX_RECORD_BYTES) { free(buf); return 0; }
    EnterCriticalSection(&g_cs);
    for (i = Slot(id); g_tab[i].id && g_tab[i].id != id; i = (i + 1) & (TABLE_SIZE - 1)) {}
    if (g_bytes + (n - 8) <= MAX_TOTAL_BYTES && (g_tab[i].id == id || g_nrecs < MAX_RECORDS)) {
        if (g_tab[i].id != id) g_nrecs++;
        g_bytes += n - 8; ok = 1;
    } else if (!g_capLogged) { g_capLogged = 1; Log("record limit reached (%ld records, %u MB): further records are not used", g_nrecs, (unsigned)(g_bytes >> 20)); }
    if (ok) {
        g_tab[i].id = id; g_tab[i].ver = *(uint16_t*)(buf + 2); g_tab[i].iter = *(uint32_t*)(buf + 4);
        g_tab[i].len = n - 8; g_tab[i].buf = buf;
    }
    LeaveCriticalSection(&g_cs);
    if (!ok) free(buf);
    return ok;
}

/* ---------------------------------------------------------------- where is this server's data */
static char g_dir[MAX_PATH];         /* folder of this dll / acclient.exe */
static char g_hostport[160];         /* as given after -h, e.g. play.example.org:9000 */
static char g_host[128];
static int  g_port = 9000;
static char g_cache[MAX_PATH];       /* overlay\cache\<host_port> */
static int  g_secure;                /* data comes from https:// */
static char g_dataHost[128];
static int  g_dataPort;
static char g_prefix[200];           /* "/ac-overlay" or the path of the https address, no trailing slash */
static int  g_hasUrl;

static int HostOk(const char* h)
{
    size_t i, n = strlen(h);
    if (!n || n > 120) return 0;
    for (i = 0; i < n; i++) { char c = h[i]; if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '.' || c == '-')) return 0; }
    return 1;
}

/* http(s)://host[:port][/path] -> secure, host, port, path (no trailing slash). Touches no globals, so it can run on any thread. */
static int ParseUrl(const char* u, int* secure, char* host, size_t hostCap, int* port, char* path, size_t pathCap)
{
    const char* p; size_t i, n;
    if (!_strnicmp(u, "https://", 8)) { *secure = 1; p = u + 8; *port = 443; }
    else if (!_strnicmp(u, "http://", 7)) { *secure = 0; p = u + 7; *port = 80; }
    else return 0;
    for (i = 0; p[i] && p[i] != ':' && p[i] != '/' && i < hostCap - 1; i++) host[i] = p[i];
    host[i] = 0;
    if (!HostOk(host)) return 0;
    p += i;
    if (*p == ':') { int v = atoi(p + 1); if (v < 1 || v > 65535) return 0; *port = v; while (*p && *p != '/') p++; }
    n = strlen(p);
    if (n >= pathCap) return 0;
    for (i = 0; i < n; i++) { char c = p[i]; if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '.' || c == '_' || c == '~' || c == '/')) return 0; }
    strcpy(path, p);
    while (n && path[n - 1] == '/') path[--n] = 0;
    return 1;
}

/* the same, into the server's own settings */
static int ParseBaseUrl(const char* u) { return ParseUrl(u, &g_secure, g_dataHost, sizeof g_dataHost, &g_dataPort, g_prefix, sizeof g_prefix); }

/* ---------------------------------------------------------------- what the server offers (from the manifest) */
#define OFF_TODO   0   /* not here yet (or stale), nobody is fetching it */
#define OFF_BUSY   1   /* a worker is fetching it */
#define OFF_DONE   2   /* usable as it is */
#define OFF_FAILED 3   /* the last attempt failed; the game may retry it on demand after RETRY_FAILED_MS */
typedef struct { uint32_t id, iter, len; uint8_t hash[32]; int hasHash; volatile LONG state; volatile DWORD failTick; } Off;
static Off* g_off;                  /* sorted by id; only valid once g_phase == 1 */
static int  g_noff;
static volatile LONG g_phase;       /* 0 waiting for the manifest, 1 manifest read, 2 no usable manifest (offline) */
static HANDLE g_phaseEv;
static volatile LONG g_waitDeadlineSet;
static DWORD g_waitDeadline;
static HINTERNET g_ses;
static volatile LONG g_nfetched, g_nfailed, g_failStreak;
static volatile DWORD g_breakerUntil;
static volatile LONG g_waitTimeouts, g_waitSpent;
static volatile DWORD g_waitWindow;
static int g_hookOk;

static int OffCmp(const void* a, const void* b) { uint32_t x = ((const Off*)a)->id, y = ((const Off*)b)->id; return x < y ? -1 : x > y; }
static Off* FindOff(uint32_t id)
{
    Off key; key.id = id;
    return g_off ? (Off*)bsearch(&key, g_off, g_noff, sizeof(Off), OffCmp) : NULL;
}
static void SetPhase(LONG p) { InterlockedExchange(&g_phase, p); SetEvent(g_phaseEv); }
static int BreakerOpen(void) { DWORD u = g_breakerUntil; return u && (LONG)(u - GetTickCount()) > 0; }
static void OpenBreaker(const char* why)
{
    InterlockedExchange(&g_failStreak, 0); InterlockedExchange(&g_waitTimeouts, 0);
    g_breakerUntil = (GetTickCount() + BREAKER_MS) | 1;
    Log("%s: pausing downloads for %d s", why, BREAKER_MS / 1000);
}
/* may the game thread wait for the network now? A budget per window, so that no server can add up to a long freeze */
static int WaitBudgetLeft(void)
{
    DWORD now = GetTickCount();
    static volatile LONG logged;
    if (now - g_waitWindow > WAIT_WINDOW_MS) { g_waitWindow = now; InterlockedExchange(&g_waitSpent, 0); InterlockedExchange(&logged, 0); }
    if (g_waitSpent < WAIT_BUDGET_MS) return 1;
    if (InterlockedCompareExchange(&logged, 1, 0) == 0) Log("the game has waited %d ms for the network: not waiting any more for %d s", WAIT_BUDGET_MS, WAIT_WINDOW_MS / 1000);
    return 0;
}

/* ---------------------------------------------------------------- HTTP */
/* One GET with a size budget and a time budget. Redirects are refused. A body that does not match its
 * Content-Length is a failure. Returns 1 and a malloc'd, zero-terminated buffer on success. */
static int HttpGet(HINTERNET conn, int secure, const char* path, uint32_t maxBytes, DWORD budgetMs, uint8_t** out, uint32_t* outLen)
{
    int ok = 0; uint32_t cap = 0, len = 0; uint8_t* buf = NULL; DWORD t0 = GetTickCount(), clen = 0, csz = sizeof clen; int haveLen = 0;
    wchar_t wpath[400]; HINTERNET req; DWORD pol = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (!MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, 400)) return 0;
    req = WinHttpOpenRequest(conn, L"GET", wpath, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0);
    if (!req) return 0;
    WinHttpSetOption(req, WINHTTP_OPTION_REDIRECT_POLICY, &pol, sizeof pol);
    if (WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) && WinHttpReceiveResponse(req, NULL)) {
        DWORD status = 0, sz = sizeof status;
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &sz, NULL);
        if (status == 200) {
            DWORD avail;
            haveLen = WinHttpQueryHeaders(req, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, NULL, &clen, &csz, NULL);
            ok = !(haveLen && clen > maxBytes);
            while (ok && WinHttpQueryDataAvailable(req, &avail) && avail) {
                DWORD got = 0;
                if (GetTickCount() - t0 > budgetMs) { ok = 0; break; }
                if ((uint64_t)len + avail > maxBytes) { ok = 0; break; }
                if (len + avail + 1 > cap) {
                    uint8_t* nb; cap = (len + avail + 1) * 2; if (cap > maxBytes + 1) cap = maxBytes + 1;
                    nb = (uint8_t*)realloc(buf, cap); if (!nb) { ok = 0; break; } buf = nb;
                }
                if (!WinHttpReadData(req, buf + len, avail, &got) || !got) { ok = 0; break; }
                len += got;
            }
            if (ok && haveLen && len != clen) ok = 0;            /* truncated */
            if (ok && GetTickCount() - t0 > budgetMs) ok = 0;
        }
    }
    WinHttpCloseHandle(req);
    if (!ok) { free(buf); return 0; }
    if (!buf) buf = (uint8_t*)malloc(1);
    if (!buf) return 0;
    buf[len] = 0;
    *out = buf; *outLen = len;
    return 1;
}

static HINTERNET OpenConnOn(HINTERNET ses, const char* host, int port)
{
    wchar_t whost[160];
    if (!ses || !MultiByteToWideChar(CP_ACP, 0, host, -1, whost, 160)) return NULL;
    return WinHttpConnect(ses, whost, (INTERNET_PORT)port, 0);
}
static HINTERNET OpenConn(const char* host, int port) { return OpenConnOn(g_ses, host, port); }

static HINTERNET OpenSession(void)
{
    HINTERNET ses = WinHttpOpen(L"ACOverlayPatch/7", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!ses) return NULL;
    WinHttpSetTimeouts(ses, 3000, 3000, 3000, 4000);
    {   DWORD protos = 0x00000800 /*TLS1.2*/ | 0x00002000 /*TLS1.3*/; WinHttpSetOption(ses, WINHTTP_OPTION_SECURE_PROTOCOLS, &protos, sizeof protos); }
    return ses;
}

static void MakeDirs(void)
{
    char p[MAX_PATH];
    if (Fmt(p, sizeof p, "%s\\overlay", g_dir)) CreateDirectoryA(p, NULL);
    if (Fmt(p, sizeof p, "%s\\overlay\\cache", g_dir)) CreateDirectoryA(p, NULL);
    CreateDirectoryA(g_cache, NULL);
}

static int ParseRecName(const char* name, uint32_t* id)
{
    int i; uint32_t v = 0;
    for (i = 0; i < 8; i++) {
        char c = name[i]; int d;
        if (c >= '0' && c <= '9') d = c - '0'; else if (c >= 'A' && c <= 'F') d = c - 'A' + 10; else if (c >= 'a' && c <= 'f') d = c - 'a' + 10; else return 0;
        v = v * 16 + (uint32_t)d;
    }
    if (_stricmp(name + 8, ".rec") != 0) return 0;
    *id = v;
    return v != 0;
}

static int LoadDir(const char* dir)
{
    char pat[MAX_PATH]; WIN32_FIND_DATAA fd; HANDLE h; int n = 0;
    if (!Fmt(pat, sizeof pat, "%s\\*.rec", dir)) return 0;
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char file[MAX_PATH]; uint32_t id, len = 0; uint8_t* buf;
        if (!ParseRecName(fd.cFileName, &id) || !Fmt(file, sizeof file, "%s\\%s", dir, fd.cFileName)) continue;
        buf = ReadFileAll(file, MAX_RECORD_BYTES + 8, &len);
        if (buf && AddRec(id, buf, len)) n++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

/* ---------------------------------------------------------------- fetching records */
static int FetchRecord(HINTERNET conn, Off* o)
{
    char path[300]; uint8_t* rec = NULL; uint32_t n = 0;
    if (!Fmt(path, sizeof path, "%s/rec/%08X", g_prefix, o->id)) return 0;
    if (HttpGet(conn, g_secure, path, o->len + 8, 12000, &rec, &n) && n == o->len + 8) {
        char file[MAX_PATH], tmp[MAX_PATH];
        if (o->hasHash) {
            uint8_t h[32]; Sha256(rec, n, h);
            if (memcmp(h, o->hash, 32) != 0) { Log("record %08X: hash does not match the manifest, not used", o->id); free(rec); return 0; }
        }
        if (Fmt(file, sizeof file, "%s\\%08X.rec", g_cache, o->id) && Fmt(tmp, sizeof tmp, "%s\\%08X.%lu.tmp", g_cache, o->id, (unsigned long)GetCurrentProcessId())) {
            HANDLE f = CreateFileA(tmp, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                DWORD w = 0; BOOL okw = WriteFile(f, rec, n, &w, NULL) && w == n;
                CloseHandle(f);
                if (!okw || !MoveFileExA(tmp, file, MOVEFILE_REPLACE_EXISTING)) DeleteFileA(tmp);
            }
        }
        return AddRec(o->id, rec, n);    /* takes the buffer */
    }
    free(rec);
    return 0;
}

static void NoteFetch(Off* o, int ok)
{
    if (ok) { InterlockedExchange(&g_failStreak, 0); InterlockedIncrement(&g_nfetched); InterlockedExchange(&o->state, OFF_DONE); }
    else {
        o->failTick = GetTickCount(); InterlockedIncrement(&g_nfailed); InterlockedExchange(&o->state, OFF_FAILED);
        if (InterlockedIncrement(&g_failStreak) >= BREAKER_FAILS) OpenBreaker("5 failures in a row");
    }
}

/* work queue: a semaphore counts wake-ups; priority (the game wants it now) before the bulk list */
static HANDLE g_sem;
static CRITICAL_SECTION g_qcs;
static Off* g_prio[256];
static int g_nprio;
static volatile LONG g_next;

static void Want(Off* o)
{
    EnterCriticalSection(&g_qcs);
    if (g_nprio < 256) { g_prio[g_nprio++] = o; ReleaseSemaphore(g_sem, 1, NULL); }
    LeaveCriticalSection(&g_qcs);
}

static Off* TakeWork(void)
{
    Off* o = NULL;
    EnterCriticalSection(&g_qcs);
    if (g_nprio) o = g_prio[--g_nprio];
    LeaveCriticalSection(&g_qcs);
    if (!o) { LONG i = InterlockedIncrement(&g_next) - 1; if (i < g_noff) o = &g_off[i]; }
    return o;
}

static DWORD WINAPI Worker(LPVOID unused)
{
    HINTERNET conn = NULL;
    (void)unused;
    for (;;) {
        Off* o;
        WaitForSingleObject(g_sem, INFINITE);
        while (BreakerOpen()) Sleep(300);
        o = TakeWork();
        if (!o) continue;
        if (InterlockedCompareExchange(&o->state, OFF_BUSY, OFF_TODO) != OFF_TODO) continue;
        if (!conn) conn = g_secure ? OpenConn(g_dataHost, g_dataPort) : OpenConn(g_host, g_port);
        if (!conn) { NoteFetch(o, 0); Sleep(500); continue; }
        if (!FetchRecord(conn, o)) { NoteFetch(o, 0); WinHttpCloseHandle(conn); conn = NULL; }   /* a fresh connection next time */
        else NoteFetch(o, 1);
    }
}

/* ---------------------------------------------------------------- code updates (signed) */
static int ReadIntFile(const char* f)
{
    uint32_t n = 0; uint8_t* t = ReadFileAll(f, 64, &n); int v = 0;
    if (t) { v = atoi((const char*)t); free(t); }
    return v;
}

/* "PATCH <version> <length> <sha256> <signature>" in the manifest. The release is saved as acoverlay.dll.new with its
 * signature in acoverlay.dll.new.sig, and the loader checks both again before it puts the file in place. */
static void DownloadPatch(HINTERNET conn, int version, uint32_t len, const uint8_t hash[32], const uint8_t sig[64], int haveSig)
{
    char neu[MAX_PATH], neusig[MAX_PATH], part[MAX_PATH], bad[MAX_PATH], verf[MAX_PATH], path[300];
    uint8_t* data = NULL; uint32_t n = 0; uint8_t h[32];
    if (!Fmt(neu, sizeof neu, "%s\\acoverlay.dll.new", g_dir) || !Fmt(neusig, sizeof neusig, "%s\\acoverlay.dll.new.sig", g_dir) ||
        !Fmt(part, sizeof part, "%s\\acoverlay.dll.%lu.part", g_dir, (unsigned long)GetCurrentProcessId()) ||
        !Fmt(bad, sizeof bad, "%s\\acoverlay.dll.bad", g_dir) || !Fmt(verf, sizeof verf, "%s\\acoverlay.ver", g_dir) ||
        !Fmt(path, sizeof path, "%s/patch", g_prefix)) return;
    if (!haveSig) { Log("patch %d is offered without a signature: ignored (code updates must be signed)", version); return; }
    if (!PatchSigOk(version, hash, sig)) { Log("patch %d: the signature in the manifest does not verify: ignored", version); return; }
    if (version <= ReadIntFile(verf)) { Log("patch %d is not newer than what was installed before: ignored", version); return; }
    if (FileExists(neu)) { Log("patch %d already downloaded, waiting for the next launch", version); return; }
    /* a release the loader already had to take back is not offered to this machine again */
    {
        uint32_t bn = 0; uint8_t* b = ReadFileAll(bad, 8 * 1024 * 1024, &bn);
        if (b) { Sha256(b, bn, h); free(b); if (memcmp(h, hash, 32) == 0) { Log("patch %d was tried here and taken back; not downloading it again", version); return; } }
    }
    if (len < 4096 || len > MAX_PATCH_BYTES) { Log("patch %d has an unreasonable size (%u)", version, len); return; }
    if (HttpGet(conn, g_secure, path, MAX_PATCH_BYTES, 60000, &data, &n) && n == len) {
        HANDLE f, mtx; DWORD w = 0, mw; char text[160];
        Sha256(data, n, h);
        if (memcmp(h, hash, 32) != 0) { Log("patch %d: hash does not match the manifest, discarded", version); free(data); return; }
        /* the loader swaps files under this mutex: take it too, so that no two clients ever write the staged files at once */
        mtx = CreateMutexA(NULL, FALSE, "Local\\AcOverlaySwap");
        mw = mtx ? WaitForSingleObject(mtx, 3000) : WAIT_FAILED;
        if (mw != WAIT_OBJECT_0 && mw != WAIT_ABANDONED) { if (mtx) CloseHandle(mtx); Log("patch %d: another client is busy with the patch files, not saved now", version); free(data); return; }
        if (FileExists(neu)) { Log("patch %d already downloaded by another client", version); goto unlock; }
        {   /* signature file first: the loader acts on the .new file, so that must appear last */
            int i; char hex[129];
            for (i = 0; i < 64; i++) _snprintf(hex + i * 2, 3, "%02x", sig[i]);
            hex[128] = 0;
            if (!Fmt(text, sizeof text, "%d %s\n", version, hex)) goto unlock;
            f = CreateFileA(neusig, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f == INVALID_HANDLE_VALUE) { Log("patch %d: could not save the signature", version); goto unlock; }
            WriteFile(f, text, (DWORD)strlen(text), &w, NULL); CloseHandle(f);
        }
        f = CreateFileA(part, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            BOOL okw = WriteFile(f, data, n, &w, NULL) && w == n;
            CloseHandle(f);
            if (okw && MoveFileExA(part, neu, MOVEFILE_REPLACE_EXISTING)) Log("patch %d downloaded and signature verified (%u bytes); it takes effect at the next launch", version, n);
            else { DeleteFileA(part); Log("patch %d could not be saved", version); }
        }
    unlock:
        ReleaseMutex(mtx); CloseHandle(mtx);
    } else Log("patch %d download failed or wrong size", version);
    free(data);
}

/* ---------------------------------------------------------------- the manifest */
typedef struct { int pv; unsigned plen; uint8_t phash[32]; uint8_t psig[64]; int havePatch, haveSig; int endSeen; unsigned endCount; } ManInfo;

/* "AC-OVERLAY 1", an optional PATCH line, one line per record, and (v5 servers) a closing "END <count>" line so a
 * cut-off download is recognised. Returns 1 if usable; fills g_off / g_noff. */
static int ParseManifest(char* man, uint32_t manLen, ManInfo* mi)
{
    char* line; int nl = 0, count = 0; char* p; char* end = man + manLen;
    memset(mi, 0, sizeof *mi);
    if (manLen < 13 || strncmp(man, "AC-OVERLAY 1\n", 13) != 0) { Log("manifest: not an overlay manifest"); return 0; }
    for (p = man; p < end; p++) if (*p == '\n') nl++;
    g_off = (Off*)calloc((size_t)(nl < MAX_RECORDS ? nl : MAX_RECORDS) + 1, sizeof(Off));      /* sized by what is allowed, not by what the server sends */
    if (!g_off) return 0;
    for (line = man + 13; line < end && *line; ) {
        char* eol = strchr(line, '\n'); size_t L;
        if (eol) *eol = 0;
        L = strlen(line); if (L && line[L - 1] == '\r') line[L - 1] = 0;
        if (mi->endSeen && line[0]) { Log("manifest: text after the END line"); return 0; }
        if (!strncmp(line, "PATCH ", 6)) {
            char hx[80], sx[200]; int k; hx[0] = sx[0] = 0;
            k = sscanf(line + 6, "%d %u %72s %190s", &mi->pv, &mi->plen, hx, sx);
            if (k >= 3 && HexDecode(hx, 32, mi->phash)) { mi->havePatch = 1; mi->haveSig = (k == 4 && HexDecode(sx, 64, mi->psig)); }
        } else if (!strncmp(line, "END ", 4)) {
            if (sscanf(line + 4, "%u", &mi->endCount) == 1) mi->endSeen = 1;
        } else if (line[0]) {
            unsigned id, ver, iter, len; char hex[80]; int k; hex[0] = 0;
            k = sscanf(line, "%x %u %u %u %72s", &id, &ver, &iter, &len, hex);
            if ((k == 4 || k == 5) && id && len <= MAX_RECORD_BYTES) {
                if (count >= MAX_RECORDS) { Log("manifest lists more than %d records: the rest are ignored", MAX_RECORDS); }
                else {
                    Off* o = &g_off[count++];
                    o->id = id; o->iter = iter; o->len = len;
                    o->hasHash = (k == 5) && HexDecode(hex, 32, o->hash);
                    o->state = OFF_TODO;
                    if (g_hasUrl && !o->hasHash) { Log("manifest: record %08X has no hash (required for an https address)", id); return 0; }
                }
            }
        }
        if (!eol) break;
        line = eol + 1;
    }
    if (mi->endSeen && mi->endCount != (unsigned)count) { Log("manifest: END says %u records but %d were listed: truncated or damaged", mi->endCount, count); return 0; }
    if (g_hasUrl && !mi->endSeen) { Log("manifest has no END line (required for an address in servers.txt): not used"); return 0; }
    g_noff = count;
    qsort(g_off, g_noff, sizeof(Off), OffCmp);
    {   int i; for (i = 1; i < g_noff; i++) if (g_off[i].id == g_off[i - 1].id) { Log("manifest lists record %08X twice: not used", g_off[i].id); return 0; } }
    return 1;
}

static void Hello(void)
{
    /* a server that wants to know which addresses have the patch (its login gate) is told with a plain request to its
     * game port; best effort, short */
    HINTERNET c = OpenConn(g_host, g_port); uint8_t* b = NULL; uint32_t n = 0;
    if (!c) return;
    if (HttpGet(c, 0, "/ac-overlay/hello", 256, 2500, &b, &n)) free(b);
    WinHttpCloseHandle(c);
}

static void CleanCache(int complete)
{
    char pat[MAX_PATH]; WIN32_FIND_DATAA fd; HANDLE h; FILETIME now; ULARGE_INTEGER nu;
    GetSystemTimeAsFileTime(&now); nu.LowPart = now.dwLowDateTime; nu.HighPart = now.dwHighDateTime;
    if (!Fmt(pat, sizeof pat, "%s\\*.*", g_cache)) return;
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        const char* dot = strrchr(fd.cFileName, '.'); char file[MAX_PATH]; uint32_t id;
        if (!dot || (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !Fmt(file, sizeof file, "%s\\%s", g_cache, fd.cFileName)) continue;
        if (!_stricmp(dot, ".rec")) { if (complete && ParseRecName(fd.cFileName, &id) && !FindOff(id)) DeleteFileA(file); }
        else if (!_stricmp(dot, ".tmp")) {      /* leftovers of an interrupted save (another client may be writing one right now) */
            ULARGE_INTEGER ft; ft.LowPart = fd.ftLastWriteTime.dwLowDateTime; ft.HighPart = fd.ftLastWriteTime.dwHighDateTime;
            if (nu.QuadPart > ft.QuadPart && (nu.QuadPart - ft.QuadPart) > 10ull * 60 * 10000000ull) DeleteFileA(file);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

static DWORD WINAPI FetchThread(LPVOID unused)
{
    HINTERNET conn; uint8_t* man = NULL; uint32_t manLen = 0; ManInfo mi; char path[300]; int ok = 0;
    (void)unused;
    g_ses = OpenSession();
    if (!g_ses) { SetPhase(2); return 0; }
    conn = g_secure ? OpenConn(g_dataHost, g_dataPort) : OpenConn(g_host, g_port);
    if (conn && Fmt(path, sizeof path, "%s/manifest", g_prefix) && HttpGet(conn, g_secure, path, MAX_MANIFEST, 20000, &man, &manLen))
        ok = ParseManifest((char*)man, manLen, &mi);
    if (!ok) {
        free(g_off); g_off = NULL; g_noff = 0;
        SetPhase(2);
        Log("server %s offers no usable overlay (or did not answer): using cached records only", g_hostport);
    } else {
        int i, kept = 0; DWORD t0;
        /* which cached records are still exactly what the server has? (a changed hash means fetch it again) */
        for (i = 0; i < g_noff; i++) {
            Off* o = &g_off[i]; Rec have;
            if (GetRec(o->id, &have) && have.iter == o->iter && have.len == o->len) {
                int same = 1;
                if (o->hasHash) { uint8_t h[32]; Sha256(have.buf, have.len + 8, h); same = (memcmp(h, o->hash, 32) == 0); }
                if (same) { o->state = OFF_DONE; kept++; }
            }
        }
        MemoryBarrier();
        if (g_hookOk) {
            for (i = 0; i < WORKERS; i++) CloseHandle(CreateThread(NULL, 0, Worker, NULL, 0, NULL));
            if (g_noff > 0) ReleaseSemaphore(g_sem, g_noff, NULL);
        }
        SetPhase(1);                         /* from here the game's requests use the list */
        if (g_hasUrl && g_hookOk) Hello();      /* "patched" is only true if the hook is really in place */
        if (mi.havePatch && mi.pv > ACOVERLAY_VERSION) DownloadPatch(conn, mi.pv, mi.plen, mi.phash, mi.psig, mi.haveSig);

        /* wait (up to 5 minutes) for the bulk download, then tidy up and report */
        t0 = GetTickCount();
        while (g_hookOk && GetTickCount() - t0 < 300000) {
            int pending = 0;
            for (i = 0; i < g_noff; i++) if (g_off[i].state == OFF_TODO || g_off[i].state == OFF_BUSY) { pending = 1; break; }
            if (!pending) break;
            Sleep(250);
        }
        CleanCache(mi.endSeen);
        Log("server %s offers %d records: %ld fetched, %d already cached, %ld failed", g_hostport, g_noff, g_nfetched, kept, g_nfailed);
    }
    free(man);
    if (conn) WinHttpCloseHandle(conn);
    return 0;
}

/* ---------------------------------------------------------------- the hook */
static LONG g_served;

/* Is this record one the overlay should answer? Makes sure it is on hand first, within a bounded wait. */
static int Prepare(uint32_t id)
{
    __try {
        if (g_phase == 0) {
            DWORD now = GetTickCount();
            if (InterlockedCompareExchange(&g_waitDeadlineSet, 1, 0) == 0) g_waitDeadline = now + MANIFEST_WAIT_MS;
            { LONG left = (LONG)(g_waitDeadline - now); if (left > 0) WaitForSingleObject(g_phaseEv, (DWORD)left); }
        }
        if (g_phase == 1) {
            Off* o = FindOff(id);
            if (!o) return 0;                       /* not offered: the client's own data */
            if (o->state != OFF_DONE && !BreakerOpen()) {
                DWORD t0 = GetTickCount();
                if (o->state == OFF_FAILED && t0 - o->failTick > RETRY_FAILED_MS) InterlockedCompareExchange(&o->state, OFF_TODO, OFF_FAILED);
                if (o->state == OFF_TODO) Want(o);
                if (WaitBudgetLeft()) {
                    DWORD used;
                    while ((o->state == OFF_TODO || o->state == OFF_BUSY) && GetTickCount() - t0 < RECORD_WAIT_MS && !BreakerOpen()) Sleep(2);
                    used = GetTickCount() - t0; InterlockedExchangeAdd(&g_waitSpent, (LONG)used);
                    if (o->state == OFF_TODO || o->state == OFF_BUSY) {          /* ran out: the server is too slow to be worth waiting for */
                        if (InterlockedIncrement(&g_waitTimeouts) >= WAIT_TIMEOUTS) OpenBreaker("3 waits ran out");
                    } else InterlockedExchange(&g_waitTimeouts, 0);
                }
            }
            return 1;
        }
        return g_nrecs != 0;                         /* no manifest (yet or at all): whatever is cached */
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

static int Serve(const Rec* r, uint32_t id, void* pack, void* entry, uint32_t flags)
{
    __try {
        uint32_t* e = (uint32_t*)entry;
        e[0] = (uint32_t)r->ver << 16; e[1] = id; e[2] = 0; e[3] = r->len; e[4] = 0x5552682Bu; e[5] = r->iter;
        if (!(flags & 2) && (flags & 5) != 5) {
            uint32_t* p = (uint32_t*)pack;
            p[1] = r->ver;
            SB_RECONF(p + 2, 0, r->len + 4, 1);
            memcpy(SB_GETBUF(p + 2, 0) + 4, r->buf + 8, r->len);
        }
        return 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

static uint8_t __fastcall Hook_LoadDataEx(void* self, void* edx, uint32_t id, void* pack, void* entry, uint32_t flags)
{
    if (Prepare(id)) {
        Rec r;
        if (GetRec(id, &r) && Serve(&r, id, pack, entry, flags)) {
            LONG n = InterlockedIncrement(&g_served);
            if (n <= 40) Log("OVERLAY SERVED id=%08X flags=%X (%u bytes)", id, flags, r.len);
            else if (n % 100 == 0) Log("served %ld records so far (latest id=%08X)", n, id);
            return 1;
        }
    }
    return g_orig(self, edx, id, pack, entry, flags);
}

/* Write the 7-byte jump over the start of LoadDataEx. At start-up (DllMain) no game thread is running yet. When the
 * server only turns out to be a participating one later (the list was refreshed after launch), the game is already
 * running: every other thread is stopped, none of them may be inside those 7 bytes, and between stopping and resuming
 * nothing here touches the heap (a stopped thread might hold its lock). Handles are collected first. */
static int WriteJump(uint8_t* target, int late)
{
    int tries, i, done = 0;
    if (!late) {        /* no other thread exists yet */
        target[0] = 0xE9;
        *(int32_t*)(target + 1) = (int32_t)((uint8_t*)Hook_LoadDataEx - (target + 5));
        target[5] = 0x90; target[6] = 0x90;
        return 1;
    }
    for (tries = 0; tries < 200 && !done; tries++) {
        HANDLE th[256]; int n = 0, ok = 1, nsusp = 0, busy = 0; DWORD me = GetCurrentThreadId();
        /* a fresh list of the game's threads on every try (threads come and go while the game starts); anything that
         * allocates happens here, before a single thread is stopped */
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); THREADENTRY32 te; te.dwSize = sizeof te;
        if (snap == INVALID_HANDLE_VALUE) { Sleep(2); continue; }
        if (Thread32First(snap, &te)) do {
            if (te.th32OwnerProcessID == GetCurrentProcessId() && te.th32ThreadID != me) {
                HANDLE h; DWORD code;
                if (n == 256) { ok = 0; break; }
                h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
                if (!h) { ok = 0; break; }                     /* it may just have exited: try again with a new list */
                if (!GetExitCodeThread(h, &code) || code != STILL_ACTIVE) { CloseHandle(h); continue; }
                th[n++] = h;
            }
        } while (Thread32Next(snap, &te));
        CloseHandle(snap);
        if (ok) {
            for (i = 0; i < n; i++) { if (SuspendThread(th[i]) == (DWORD)-1) { ok = 0; break; } nsusp++; }
            /* from here until the resumes below: no heap, no lock, no CRT, no log */
            for (i = 0; ok && i < n; i++) {
                CONTEXT c; c.ContextFlags = CONTEXT_CONTROL;
                if (!GetThreadContext(th[i], &c) || (c.Eip >= (DWORD)(uintptr_t)target && c.Eip < (DWORD)(uintptr_t)target + 7)) busy = 1;
            }
            if (ok && !busy) {
                target[0] = 0xE9;
                *(int32_t*)(target + 1) = (int32_t)((uint8_t*)Hook_LoadDataEx - (target + 5));
                target[5] = 0x90; target[6] = 0x90;
                done = 1;
            }
            for (i = 0; i < nsusp; i++) ResumeThread(th[i]);     /* only the ones that were stopped */
        }
        for (i = 0; i < n; i++) CloseHandle(th[i]);
        if (!done) Sleep(2);
    }
    if (!done) Log("the game never left LoadDataEx long enough to hook it: hook skipped");
    return done;
}

/* Is the running executable the client build this patch was written for? */
static int ClientIsExpected(void)
{
#ifdef ACOVERLAY_TEST_ANY_CLIENT
    return 1;      /* the test stand-in for acclient.exe: only for the test build of this DLL */
#else
    const uint8_t* base = (const uint8_t*)GetModuleHandleA(NULL);
    const IMAGE_DOS_HEADER* d; const IMAGE_NT_HEADERS32* nt;
    if (base != (const uint8_t*)0x400000) return 0;
    d = (const IMAGE_DOS_HEADER*)base;
    if (d->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (const IMAGE_NT_HEADERS32*)(base + d->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.TimeDateStamp != EXPECT_STAMP || nt->OptionalHeader.SizeOfImage != EXPECT_IMAGE) return 0;
    if (memcmp((const void*)SB_RECONF_ADDR, k_reconf, sizeof k_reconf) != 0 || memcmp((const void*)SB_GETBUF_ADDR, k_getbuf, sizeof k_getbuf) != 0) return 0;
    return 1;
#endif
}

static int InstallDetour(int late)
{
    uint8_t* target = (uint8_t*)(uintptr_t)LOADDATAEX_ADDR;
    MEMORY_BASIC_INFORMATION mbi; uint8_t* tramp; DWORD old;
    __try {
        if (!ClientIsExpected()) { Log("this is not the client build the patch is written for (11.6096): hook skipped"); return 0; }
        if (!VirtualQuery(target, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT || mbi.RegionSize < 16) { Log("client code not present at the expected address, hook skipped"); return 0; }
        if (memcmp(target, k_prologue, sizeof k_prologue) != 0) { Log("prologue mismatch: hook skipped"); return 0; }
    } __except (EXCEPTION_EXECUTE_HANDLER) { Log("could not inspect the client: hook skipped"); return 0; }

    tramp = (uint8_t*)VirtualAlloc(NULL, 32, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!tramp) return 0;
    memcpy(tramp, target, 7);
    tramp[7] = 0xE9;
    *(int32_t*)(tramp + 8) = (int32_t)((target + 7) - (tramp + 12));
    if (!VirtualProtect(tramp, 32, PAGE_EXECUTE_READ, &old)) { VirtualFree(tramp, 0, MEM_RELEASE); return 0; }
    FlushInstructionCache(GetCurrentProcess(), tramp, 32);
    g_orig = (LoadDataEx_fn)tramp;

    if (!VirtualProtect(target, 7, PAGE_EXECUTE_READWRITE, &old)) return 0;
    if (!WriteJump(target, late)) { VirtualProtect(target, 7, old, &old); return 0; }
    VirtualProtect(target, 7, old, &old);
    FlushInstructionCache(GetCurrentProcess(), target, 7);
    return 1;
}

/* ---------------------------------------------------------------- start-up gate */
/* The patch only acts for servers listed in overlay\servers.txt (no default: with no list the patch is inactive). */
static int ServerAllowed(void)
{
    ServerEntry se; int i; char* c; const char* s;
    g_hostport[0] = 0;
    if (!CmdHostPort(g_hostport, sizeof g_hostport)) return 0;
    if (!LookupServer(g_dir, g_hostport, &se)) return 0;
    if (strlen(g_hostport) >= sizeof g_host) return 0;
    strcpy(g_host, g_hostport);
    c = strrchr(g_host, ':');
    if (c) { *c = 0; g_port = atoi(c + 1); }
    if (!HostOk(g_host) || g_port < 1 || g_port > 65535) return 0;
    if (se.fromList) {       /* a server the project vouches for: its data must come over https */
#ifndef ACOVERLAY_TEST_ANY_CLIENT
        if (_strnicmp(se.url, "https://", 8) != 0) return 0;
#endif
        if (!se.url[0]) return 0;
    }
    if (se.url[0]) { if (!ParseBaseUrl(se.url)) return 0; g_hasUrl = 1; }
    else { g_secure = 0; strcpy(g_dataHost, g_host); g_dataPort = g_port; strcpy(g_prefix, "/ac-overlay"); }
    if (!Fmt(g_cache, sizeof g_cache, "%s\\overlay\\cache\\", g_dir)) return 0;
    i = (int)strlen(g_cache);
    for (s = g_hostport; *s && i < MAX_PATH - 2; s++) g_cache[i++] = ((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || *s == '.' || *s == '-') ? *s : '_';
    g_cache[i] = 0;
    return 1;
}

/* ---------------------------------------------------------------- trial marker (see loader.c) */
/* When the loader puts a freshly downloaded logic DLL in place it writes acoverlay.trial ("<pid> <strikes>") and
 * keeps the old DLL as acoverlay.dll.prev. A process that quits normally, or is still alive HEALTHY_MS later, removes
 * its own marker. If the marker is still there, belonging to a process that is gone, on two launches in a row, the
 * loader goes back to the previous DLL. */
static void ClearTrial(void)
{
    char f[MAX_PATH]; uint32_t n = 0; uint8_t* t; unsigned pid = 0;
    if (!Fmt(f, sizeof f, "%s\\acoverlay.trial", g_dir)) return;
    t = ReadFileAll(f, 64, &n);
    if (!t) return;
    sscanf((const char*)t, "%u", &pid);
    free(t);
    if (pid == GetCurrentProcessId()) DeleteFileA(f);
}

static DWORD WINAPI HealthThread(LPVOID unused)
{
    (void)unused;
    Sleep(HEALTHY_MS);
    ClearTrial();
    Log("still running after %d s: this logic version is considered good", HEALTHY_MS / 1000);
    return 0;
}

static CRITICAL_SECTION g_logcs;
static void OpenLog(void)
{
    char logpath[MAX_PATH], old[MAX_PATH]; WIN32_FILE_ATTRIBUTE_DATA fa;
    if (g_log) return;
    if (!Fmt(logpath, sizeof logpath, "%s\\acoverlay.log", g_dir) || !Fmt(old, sizeof old, "%s\\acoverlay.log.old", g_dir)) return;
    if (GetFileAttributesExA(logpath, GetFileExInfoStandard, &fa) && fa.nFileSizeLow > 256 * 1024) MoveFileExA(logpath, old, MOVEFILE_REPLACE_EXISTING);
    EnterCriticalSection(&g_logcs);
    if (!g_log) g_log = _fsopen(logpath, "a", _SH_DENYNO);
    LeaveCriticalSection(&g_logcs);
}

/* ---------------------------------------------------------------- the signed list of participating servers */
/* Where the list lives. More than one address can be given (a mirror): they are tried in order. The test build takes
 * its address from the environment instead, so the tests can run their own list server. */
#ifndef ACOVERLAY_TEST_ANY_CLIENT
static const char* const kListUrls[] = { "https://aelrynth.com/acoverlay/servers.signed", NULL };
#endif
#define LIST_FRESH_SEC   (24u * 3600)    /* a server we already work for: look again after a day */
#define LIST_RETRY_SEC   (1u * 3600)     /* a server not on the list: look again after an hour (it may be new) */

static void ListLog(const char* fmt, ...)
{
    char text[300]; va_list ap;
    va_start(ap, fmt); vsnprintf(text, sizeof text, fmt, ap); va_end(ap);
    text[sizeof text - 1] = 0;
    OpenLog();
    Log("server list: %s", text);
}

/* Fetch one address; returns 1 if the list in place is now a verified list at least as new as before. */
static int FetchList(HINTERNET ses, const char* url)
{
    int secure, port; char host[128], path[200]; HINTERNET conn; uint8_t* data = NULL; uint32_t n = 0; int got = 0;
    if (!ParseUrl(url, &secure, host, sizeof host, &port, path, sizeof path)) return 0;
    conn = OpenConnOn(ses, host, port);
    if (!conn) return 0;
    if (HttpGet(conn, secure, path, LIST_MAX_BYTES, 8000, &data, &n)) {
        int seq = 0, cur = ListCurrentSeq(g_dir); const char* why = NULL; char* text = ListVerify(data, n, &seq, &why);
        if (!text) ListLog("what %s sent does not verify (%s): ignored", host, why ? why : "?");
        else {
            free(text);
            if (seq < cur) ListLog("%s offered list %d but %d is already in place: ignored", host, seq, cur);
            else {
                got = 1;
                if (seq > cur) {
                    char f[MAX_PATH], tmp[MAX_PATH]; HANDLE h, mtx; DWORD w = 0; int ok = 0;
                    mtx = CreateMutexA(NULL, FALSE, "Local\\AcOverlayList");      /* two clients refreshing at once: the newer list must win */
                    if (mtx) WaitForSingleObject(mtx, 3000);
                    if (seq <= ListCurrentSeq(g_dir)) ok = 1;
                    else if (ListPath(g_dir, f, sizeof f) && Fmt(tmp, sizeof tmp, "%s.%lu.tmp", f, (unsigned long)GetCurrentProcessId())) {
                        h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                        if (h != INVALID_HANDLE_VALUE) { ok = WriteFile(h, data, n, &w, NULL) && w == n; CloseHandle(h); }
                        ok = ok && MoveFileExA(tmp, f, MOVEFILE_REPLACE_EXISTING);
                        if (!ok) DeleteFileA(tmp);
                    }
                    if (mtx) { ReleaseMutex(mtx); CloseHandle(mtx); }
                    if (ok) ListLog("updated to list %d (it was %d)", seq, cur); else { got = 0; ListLog("could not save the list"); }
                }
            }
        }
        free(data);
    }
    WinHttpCloseHandle(conn);
    return got;
}

/* Look for the list now. Whatever happens, remember that we looked, so a failing network is not retried at every launch. */
static int RefreshList(void)
{
    HINTERNET ses; int ok = 0; size_t i; const char* urls[4]; int nurl = 0;
#ifdef ACOVERLAY_TEST_ANY_CLIENT
    static char env[300];
    if (GetEnvironmentVariableA("ACOVERLAY_TEST_LIST_URL", env, sizeof env) && env[0]) urls[nurl++] = env;
#else
    for (i = 0; kListUrls[i] && nurl < 4; i++) urls[nurl++] = kListUrls[i];
#endif
    (void)i;
    if (!nurl) return 0;
    ListTouch(g_dir);
    ses = OpenSession();
    if (!ses) return 0;
    for (i = 0; i < (size_t)nurl && !ok; i++) ok = FetchList(ses, urls[i]);
    WinHttpCloseHandle(ses);
    return ok;
}

static int ListConfigured(void)
{
#ifdef ACOVERLAY_TEST_ANY_CLIENT
    char env[8]; return GetEnvironmentVariableA("ACOVERLAY_TEST_LIST_URL", env, sizeof env) != 0;
#else
    return kListUrls[0] != NULL;
#endif
}

static volatile LONG g_active;

/* The patch is on for this server: open the log, load what is cached, hook the client, start downloading.
 * late = the game is already running (see WriteJump). */
static int Activate(int late)
{
    if (InterlockedCompareExchange(&g_active, 1, 0) != 0) return 1;
    g_tab = (Rec*)calloc(TABLE_SIZE, sizeof(Rec));
    g_phaseEv = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_sem = CreateSemaphoreA(NULL, 0, 1 << 20, NULL);
    if (!g_tab || !g_phaseEv || !g_sem) return 0;
    OpenLog();
    Log("patch logic v%d loaded, real zlib found%s", ACOVERLAY_VERSION, late ? " (the server was recognised after the game started)" : "");
    Log("server %s: patch ACTIVE (data from %s://%s:%d%s)", g_hostport, g_secure ? "https" : "http", g_dataHost, g_dataPort, g_prefix);
    MakeDirs();
    Log("cached records loaded: %d", LoadDir(g_cache));
    g_hookOk = InstallDetour(late);
    Log("hook %s", g_hookOk ? "installed" : "NOT installed (the patch will only look for updates)");
    CloseHandle(CreateThread(NULL, 0, HealthThread, NULL, 0, NULL));
    CloseHandle(CreateThread(NULL, 0, FetchThread, NULL, 0, NULL));
    return 1;
}

static DWORD WINAPI ListThread(LPVOID unused)
{
    (void)unused;
    __try {
        int ok = RefreshList();
        /* a server the list has only just learnt about: switch on now rather than at the next launch */
        if (ok && !g_active && ServerAllowed()) Activate(1);
    } __except (EXCEPTION_EXECUTE_HANDLER) { }
    return 0;
}

/* Called by the loader (zlib1.dll) once the real zlib is in place. `dir` is the game folder. */
__declspec(dllexport) void __cdecl AcOverlayStart(const char* dir, int realZlibFound)
{
    int known;
    (void)realZlibFound;
    if (!Fmt(g_dir, sizeof g_dir, "%s", dir)) return;
    InitializeCriticalSection(&g_cs);
    InitializeCriticalSection(&g_qcs);
    InitializeCriticalSection(&g_logcs);
    known = ServerAllowed();               /* decided quietly: no log file unless the patch is active */
    if (known) Activate(0);
    /* Keep the list of participating servers up to date: daily while we work for this server, hourly while we do not
     * (a server that is new to the list should work as soon as its player starts the game). Never on the game's thread. */
    if (ListConfigured() && ListDue(g_dir, known ? LIST_FRESH_SEC : LIST_RETRY_SEC))
        CloseHandle(CreateThread(NULL, 0, ListThread, NULL, 0, NULL));
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(h);
    return TRUE;
}
