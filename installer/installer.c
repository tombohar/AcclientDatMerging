/*
 * AC Overlay client patch: installer. One small program, no dependencies. Install / Repair / Uninstall.
 *
 * What it changes in the game folder (and nothing else; no .dat file and no acclient.exe is ever touched):
 *   zlib1.dll          the patch loader replaces the game's zlib1.dll ...
 *   zlib1_real.dll     ... which is kept under this name (the original, byte for byte)
 *   acoverlay.dll      the patch logic, which the game server can update later (signed releases only)
 *   acoverlay.ver, acoverlay-patch.txt   bookkeeping
 *   overlay\servers.txt   the servers the patch works for (merged with any lines already there)
 *
 * It refuses to run unless acclient.exe and zlib1.dll are the stock files it was written for, it does nothing while the
 * game is running, and an install that cannot finish puts everything back.
 *
 * Command line (for scripts; with no arguments a small window opens):
 *   /install | /uninstall   [/folder:"C:\Turbine\Asheron's Call"] [/silent] [/keepdata]
 * Exit code 0 = done, 1 = could not (the reason is printed), 2 = bad command line.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "../common.h"
#include <shlobj.h>
#include <tlhelp32.h>
#include <commctrl.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "gdi32.lib")

#ifndef LOGIC_VERSION
#error LOGIC_VERSION must be given (build.cmd passes the release number of the logic DLL inside this installer)
#endif
#define STOCK_EXE_SHA256  "bca95bbebed4b9ed1ff09d0da83144e2fc4208f63ad7ada5cb47c3ca207ccba9"   /* acclient.exe 11.6096 */
#define STOCK_ZLIB_SHA256 "f0ee8a37f458ddd6c56640f58e3c1b6c36a8c84cd6c4512036d7eed632093c4d"   /* its zlib1.dll, 55,808 bytes */
enum { RES_LOADER = 101, RES_LOGIC = 102, RES_SERVERS = 103, RES_LIST = 104 };

static int  g_silent;
static char g_err[1500];

/* ---------------------------------------------------------------- reporting */
static void Out(const char* text)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD w;
    if (h && h != INVALID_HANDLE_VALUE) { WriteFile(h, text, (DWORD)strlen(text), &w, NULL); WriteFile(h, "\r\n", 2, &w, NULL); }
}

static void Tell(int isError, const char* text)
{
    if (g_silent) Out(text);
    else MessageBoxA(NULL, text, "Asheron's Call client patch", MB_OK | (isError ? MB_ICONERROR : MB_ICONINFORMATION));
}

static int Fail(const char* fmt, ...)
{
    va_list ap; va_start(ap, fmt); _vsnprintf(g_err, sizeof g_err - 1, fmt, ap); va_end(ap);
    g_err[sizeof g_err - 1] = 0;
    return 0;
}

/* ---------------------------------------------------------------- helpers */
static int Resource(int id, const uint8_t** p, DWORD* n)
{
    HRSRC r = FindResourceA(NULL, MAKEINTRESOURCEA(id), (LPCSTR)RT_RCDATA); HGLOBAL g;
    if (!r) return 0;
    g = LoadResource(NULL, r);
    if (!g) return 0;
    *p = (const uint8_t*)LockResource(g); *n = SizeofResource(NULL, r);
    return *p != NULL && *n > 0;
}

static void HexOf(const uint8_t h[32], char out[65]) { int i; for (i = 0; i < 32; i++) sprintf(out + i * 2, "%02x", h[i]); out[64] = 0; }

static int FileHashHex(const char* path, char out[65])
{
    uint32_t n = 0; uint8_t* d = ReadFileAll(path, 64u * 1024 * 1024, &n); uint8_t h[32];
    if (!d) return 0;
    Sha256(d, n, h); free(d); HexOf(h, out);
    return 1;
}

/* write a file and read it back to make sure it is what was meant */
static int WriteVerified(const char* path, const uint8_t* data, DWORD n)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL); DWORD w = 0; BOOL ok; uint8_t h1[32]; char a[65], b[65];
    if (f == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(f, data, n, &w, NULL) && w == n;
    CloseHandle(f);
    if (!ok) { DeleteFileA(path); return 0; }
    Sha256(data, n, h1); HexOf(h1, a);
    if (!FileHashHex(path, b) || strcmp(a, b) != 0) { DeleteFileA(path); return 0; }
    return 1;
}

static void WriteText(const char* path, const char* text)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL); DWORD w;
    if (f == INVALID_HANDLE_VALUE) return;
    WriteFile(f, text, (DWORD)strlen(text), &w, NULL); CloseHandle(f);
}

static int DirWritable(const char* dir)
{
    char t[MAX_PATH]; HANDLE f;
    if (!Fmt(t, sizeof t, "%s\\acoverlay-write-test.tmp", dir)) return 0;
    f = CreateFileA(t, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    CloseHandle(f);
    return 1;
}

/* Is a copy of the game running from THIS folder? (A game running from another folder cannot be using these files.
 * If a process cannot be inspected, it is assumed to be in the way.) */
static int GameRunning(const char* dir)
{
    PROCESSENTRY32 pe; HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); int found = 0; size_t dl = strlen(dir);
    if (s == INVALID_HANDLE_VALUE) return 0;
    pe.dwSize = sizeof pe;
    if (Process32First(s, &pe)) do {
        HANDLE ph; char path[MAX_PATH]; DWORD n = sizeof path;
        if (_stricmp(pe.szExeFile, "acclient.exe") != 0) continue;
        ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
        if (!ph || !QueryFullProcessImageNameA(ph, 0, path, &n)) { if (ph) CloseHandle(ph); found = 1; break; }
        CloseHandle(ph);
        if (_strnicmp(path, dir, dl) == 0 && (path[dl] == '\\' || path[dl] == '/')) { found = 1; break; }
    } while (Process32Next(s, &pe));
    CloseHandle(s);
    return found;
}

static void DeletePrefixed(const char* dir, const char* pattern)
{
    char pat[MAX_PATH]; WIN32_FIND_DATAA fd; HANDLE h;
    if (!Fmt(pat, sizeof pat, "%s\\%s", dir, pattern)) return;
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do { char f[MAX_PATH]; if (Fmt(f, sizeof f, "%s\\%s", dir, fd.cFileName)) DeleteFileA(f); } while (FindNextFileA(h, &fd));
    FindClose(h);
}

static void RemoveTree(const char* dir)
{
    char pat[MAX_PATH]; WIN32_FIND_DATAA fd; HANDLE h;
    if (!Fmt(pat, sizeof pat, "%s\\*", dir)) return;
    h = FindFirstFileA(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            char f[MAX_PATH];
            if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..") || !Fmt(f, sizeof f, "%s\\%s", dir, fd.cFileName)) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) RemoveTree(f); else RemoveDirectoryA(f); }
            else DeleteFileA(f);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryA(dir);
}

/* Where is the game? The registry entries of the retail installer, then the usual folders. */
static int IsGameFolder(const char* d) { char e[MAX_PATH]; return Fmt(e, sizeof e, "%s\\acclient.exe", d) && FileExists(e); }

static int FindGameFolder(char* out, size_t cap)
{
    static const char* keys[] = { "SOFTWARE\\WOW6432Node\\Microsoft\\Microsoft Games\\Asheron's Call\\1.00", "SOFTWARE\\Microsoft\\Microsoft Games\\Asheron's Call\\1.00",
                                  "SOFTWARE\\WOW6432Node\\Turbine\\Asheron's Call\\1.00.0000", "SOFTWARE\\Turbine\\Asheron's Call\\1.00.0000" };
    char pf[MAX_PATH], c[MAX_PATH]; size_t k; int i;
    for (k = 0; k < sizeof keys / sizeof *keys; k++) {
        HKEY hk;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, keys[k], 0, KEY_READ, &hk) != ERROR_SUCCESS) continue;
        for (i = 0; ; i++) {
            char name[128], val[MAX_PATH]; DWORD nl = sizeof name, vl = sizeof val - 1, type;
            if (RegEnumValueA(hk, i, name, &nl, NULL, &type, (LPBYTE)val, &vl) != ERROR_SUCCESS) break;
            if (type != REG_SZ) continue;
            val[vl < sizeof val ? vl : sizeof val - 1] = 0;
            { size_t L = strlen(val); while (L > 1 && (val[L - 1] == '\\' || val[L - 1] == '/')) val[--L] = 0; }
            if (IsGameFolder(val) && strlen(val) < cap) { strcpy(out, val); RegCloseKey(hk); return 1; }
        }
        RegCloseKey(hk);
    }
    {
        const char* rel[] = { "Turbine\\Asheron's Call", "Asheron's Call", "Microsoft Games\\Asheron's Call" };
        const char* roots[3]; int r;
        roots[0] = "C:"; if (SHGetFolderPathA(NULL, CSIDL_PROGRAM_FILESX86, NULL, 0, pf) == S_OK) roots[1] = pf; else roots[1] = "C:\\Program Files (x86)"; roots[2] = "C:\\Games";
        for (r = 0; r < 3; r++) for (i = 0; i < 3; i++)
            if (Fmt(c, sizeof c, "%s\\%s", roots[r], rel[i]) && IsGameFolder(c) && strlen(c) < cap) { strcpy(out, c); return 1; }
    }
    return 0;
}

/* ---------------------------------------------------------------- servers.txt */
/* Our lines win over an existing line for the same host:port (so an updated address arrives); everything else stays. */
#define SERVERS_MAX (256u * 1024)
static int MergeServers(const char* file, const char* ours, size_t oursLen)
{
    char* mine = (char*)malloc(oursLen + 1); uint32_t n = 0; uint8_t* have = FileExists(file) ? ReadFileAll(file, SERVERS_MAX, &n) : NULL; char* out; size_t cap, len = 0; char* line;
    if (!mine) { free(have); return 0; }
    if (FileExists(file) && !have) { free(mine); return 0; }          /* never overwrite a list we could not read */
    memcpy(mine, ours, oursLen); mine[oursLen] = 0;
    /* every line, however short, grows by at most 2 bytes ("\r\n"), and ends in at least one byte of its own: 2x is always enough */
    cap = 2 * (size_t)(have ? n : 0) + 2 * oursLen + 64; out = (char*)malloc(cap);
    if (!out) { free(mine); free(have); return 0; }
    out[0] = 0;
    if (have) {   /* keep their lines, except those we are replacing */
        line = (char*)have; if (n >= 3 && (uint8_t)line[0] == 0xEF && (uint8_t)line[1] == 0xBB && (uint8_t)line[2] == 0xBF) line += 3;
        while (*line) {
            char* eol = strpbrk(line, "\r\n"); char tok[200]; const char* p = line; int replaced = 0; char* m;
            if (eol) *eol = 0;
            if (NextToken(&p, tok, sizeof tok) && tok[0] != '#') {
                for (m = mine; *m && !replaced; ) {
                    char* me = strpbrk(m, "\r\n"); char mt[200]; const char* mp = m;
                    if (me) *me = 0;
                    if (NextToken(&mp, mt, sizeof mt) && mt[0] != '#' && !_stricmp(mt, tok)) replaced = 1;
                    if (me) { *me = '\n'; m = me + 1; } else break;
                }
            }
            if (!replaced) len += (size_t)_snprintf(out + len, cap - len, "%s\r\n", line);
            if (!eol) break;
            line += strlen(line) + 1; while (*line == '\r' || *line == '\n') line++;
        }
    }
    for (line = mine; *line; ) {      /* then ours, comments and blank lines dropped */
        char* eol = strpbrk(line, "\r\n"); const char* p; char tok[200];
        if (eol) *eol = 0;
        p = line;
        if (NextToken(&p, tok, sizeof tok) && tok[0] != '#') len += (size_t)_snprintf(out + len, cap - len, "%s\r\n", line);
        if (!eol) break;
        line += strlen(line) + 1; while (*line == '\r' || *line == '\n') line++;
    }
    out[len < cap ? len : cap - 1] = 0;
    WriteText(file, out);
    free(out); free(mine); free(have);
    return 1;
}

/* Does this text name at least one server (a line that is not blank and not a comment)? */
static int HasEntries(const char* text, size_t n)
{
    size_t i = 0;
    while (i < n) {
        while (i < n && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r' || text[i] == '\n')) i++;
        if (i < n && text[i] != '#') return 1;
        while (i < n && text[i] != '\n') i++;
    }
    return 0;
}

/* The installer carries the signed list of participating servers that was current when it was built. It is put in place if it
 * verifies and is newer than the list already there: a new player then recognises every server from the very first launch,
 * and has a floor under which no older list is ever accepted. */
static void InstallList(const char* dir, const uint8_t* res, DWORD n)
{
    uint8_t* copy = (uint8_t*)malloc((size_t)n + 1); int seq = 0; char* text; char f[MAX_PATH], tmp[MAX_PATH];
    if (!copy) return;
    memcpy(copy, res, n); copy[n] = 0;
    text = ListVerify(copy, n, &seq, NULL);
    if (text) {
        free(text);
        if (seq > ListCurrentSeq(dir) && ListPath(dir, f, sizeof f) && Fmt(tmp, sizeof tmp, "%s.inst", f)) {
            HANDLE h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL); DWORD w = 0; int ok = 0;
            if (h != INVALID_HANDLE_VALUE) { ok = WriteFile(h, copy, n, &w, NULL) && w == n; CloseHandle(h); }
            if (!ok || !MoveFileExA(tmp, f, MOVEFILE_REPLACE_EXISTING)) DeleteFileA(tmp);
        }
    }
    free(copy);
}

/* ---------------------------------------------------------------- the operations */
typedef struct { char dir[MAX_PATH], exe[MAX_PATH], zlib[MAX_PATH], real[MAX_PATH], marker[MAX_PATH], logic[MAX_PATH], ver[MAX_PATH], overlay[MAX_PATH], servers[MAX_PATH]; } Paths;

static int MakePaths(Paths* p, const char* dir)
{
    size_t L = strlen(dir); char d[MAX_PATH];
    if (L == 0 || L >= MAX_PATH - 40) return Fail("That folder name is not usable.");
    strcpy(d, dir); while (L > 3 && (d[L - 1] == '\\' || d[L - 1] == '/')) d[--L] = 0;
    strcpy(p->dir, d);
    return Fmt(p->exe, sizeof p->exe, "%s\\acclient.exe", d) && Fmt(p->zlib, sizeof p->zlib, "%s\\zlib1.dll", d) && Fmt(p->real, sizeof p->real, "%s\\zlib1_real.dll", d) &&
           Fmt(p->marker, sizeof p->marker, "%s\\acoverlay-patch.txt", d) && Fmt(p->logic, sizeof p->logic, "%s\\acoverlay.dll", d) && Fmt(p->ver, sizeof p->ver, "%s\\acoverlay.ver", d) &&
           Fmt(p->overlay, sizeof p->overlay, "%s\\overlay", d) && Fmt(p->servers, sizeof p->servers, "%s\\overlay\\servers.txt", d);
}

static int CheckCommon(const Paths* p)
{
    if (!FileExists(p->exe)) return Fail("There is no acclient.exe in that folder.\r\n\r\nChoose your Asheron's Call game folder (usually C:\\Turbine\\Asheron's Call).");
#ifndef INSTALLER_ANY_CLIENT
    {
        char h[65];
        if (!FileHashHex(p->exe, h) || strcmp(h, STOCK_EXE_SHA256) != 0)
            return Fail("This acclient.exe is not the standard retail client (build 11.6096) that the patch is written for.\r\n\r\nNothing was changed. The patch only works with the unmodified retail client; if you use a modified one, you do not need this patch.");
    }
#endif
    if (GameRunning(p->dir)) return Fail("Asheron's Call is running. Close every copy of the game, then try again.");
    if (!DirWritable(p->dir))
        return Fail("The installer cannot write to this folder:\r\n%s\r\n\r\nIf it is under Program Files, right-click the installer and choose \"Run as administrator\", or move the game to a folder like C:\\Turbine.", p->dir);
    return 1;
}

static int InstalledHere(const Paths* p) { return FileExists(p->marker); }

/* An earlier install that was cut off (power loss, killed) after it had moved the game's zlib1.dll aside but before it wrote
 * the marker: the original is there as zlib1_real.dll, and zlib1.dll is either missing or already our loader. */
static int Interrupted(const Paths* p, const uint8_t* loader, DWORD nl)
{
    if (!FileExists(p->real)) return 0;
#ifndef INSTALLER_ANY_CLIENT
    { char h[65]; if (!FileHashHex(p->real, h) || strcmp(h, STOCK_ZLIB_SHA256) != 0) return 0; }
#endif
    if (!FileExists(p->zlib)) return 1;
    { char a[65], b[65]; uint8_t d[32]; Sha256(loader, nl, d); HexOf(d, a); return FileHashHex(p->zlib, b) && strcmp(a, b) == 0; }
}

/* the highest logic version this machine has ever had installed (acoverlay.ver survives an uninstall on purpose) */
static int InstalledFloor(const Paths* p)
{
    uint32_t n = 0; uint8_t* v = FileExists(p->ver) ? ReadFileAll(p->ver, 32, &n) : NULL; int f = v ? atoi((const char*)v) : 0;
    free(v);
    return f;
}

static int DoInstall(const char* dir)
{
    Paths p; const uint8_t *loader, *logic, *servers; DWORD nl, ng, ns; char loaderInst[MAX_PATH], logicInst[MAX_PATH], t[MAX_PATH], text[200];
    int installed, movedReal = 0, putLoader = 0;
    if (!MakePaths(&p, dir) || !CheckCommon(&p)) return 0;
    if (!Resource(RES_LOADER, &loader, &nl) || !Resource(RES_LOGIC, &logic, &ng) || !Resource(RES_SERVERS, &servers, &ns)) return Fail("This installer is damaged (its files are missing). Download it again.");
    installed = InstalledHere(&p);
    { int fl = InstalledFloor(&p);
      if (fl > LOGIC_VERSION) return Fail("A newer version of the patch (version %d) has been installed on this computer before. This installer carries version %d, so it will not put the older one back.\r\n\r\nDownload the latest installer instead. Nothing was changed.", fl, LOGIC_VERSION); }
    if (FileExists(p.servers)) {      /* never touch a server list we cannot read: check before anything changes */
        uint32_t sn = 0; uint8_t* sv = ReadFileAll(p.servers, SERVERS_MAX, &sn);
        if (!sv) return Fail("The list of servers in\r\n%s\r\ncannot be read (or is unusually large), so nothing was changed.", p.servers);
        free(sv);
    }
    if (!installed && Interrupted(&p, loader, nl)) installed = 1;      /* finish an install that was cut off */

    if (!installed) {
        char h[65];
        if (!FileExists(p.zlib)) return Fail("There is no zlib1.dll in the game folder, so this is not the game folder the patch expects.");
#ifndef INSTALLER_ANY_CLIENT
        if (!FileHashHex(p.zlib, h) || strcmp(h, STOCK_ZLIB_SHA256) != 0) return Fail("The game's zlib1.dll is not the standard file the patch expects, so nothing was changed.\r\n\r\n(If another tool already replaced it, remove that tool first.)");
#else
        (void)h;
#endif
        if (FileExists(p.real)) return Fail("zlib1_real.dll already exists in the game folder, but the patch is not recorded as installed here. Nothing was changed.\r\n\r\nIf an earlier install was interrupted, delete the patch's zlib1.dll, rename zlib1_real.dll back to zlib1.dll, then run this installer again.");
    } else if (!FileExists(p.real)) {
        return Fail("The patch is installed, but the original zlib1_real.dll is missing from the game folder. It cannot be repaired from here.\r\n\r\nRestore the game's own zlib1.dll (for example from another copy of the game), delete acoverlay-patch.txt, and install again.");
    }

    if (!Fmt(loaderInst, sizeof loaderInst, "%s\\zlib1.dll.inst", p.dir) || !Fmt(logicInst, sizeof logicInst, "%s\\acoverlay.dll.inst", p.dir)) return Fail("Folder name too long.");
    if (!WriteVerified(loaderInst, loader, nl) || !WriteVerified(logicInst, logic, ng)) { DeleteFileA(loaderInst); DeleteFileA(logicInst); return Fail("Could not write the patch files into the game folder (disk full, or a security program blocked it)."); }

    if (!installed) {
        if (!MoveFileExA(p.zlib, p.real, 0)) { DeleteFileA(loaderInst); DeleteFileA(logicInst); return Fail("Could not rename the game's zlib1.dll (error %lu). Nothing was changed.", GetLastError()); }
        movedReal = 1;
    }
    if (!MoveFileExA(loaderInst, p.zlib, MOVEFILE_REPLACE_EXISTING)) {
        DWORD e = GetLastError();
        if (movedReal) MoveFileExA(p.real, p.zlib, 0);
        DeleteFileA(loaderInst); DeleteFileA(logicInst);
        return Fail("Could not put the patch loader in place (error %lu). Everything was put back as it was.", e);
    }
    putLoader = 1;
    if (!MoveFileExA(logicInst, p.logic, MOVEFILE_REPLACE_EXISTING)) {
        DWORD e = GetLastError();
        if (movedReal && putLoader) { DeleteFileA(p.zlib); MoveFileExA(p.real, p.zlib, 0); }
        DeleteFileA(logicInst);
        return Fail("Could not put the patch logic in place (error %lu). Everything was put back as it was.", e);
    }

    /* a fresh start: leftovers of earlier updates, rollbacks and trials do not carry over */
    { static const char* gone[] = { "acoverlay.dll.new", "acoverlay.dll.new.sig", "acoverlay.dll.prev", "acoverlay.dll.bad", "acoverlay.trial" }; size_t i;
      for (i = 0; i < sizeof gone / sizeof *gone; i++) if (Fmt(t, sizeof t, "%s\\%s", p.dir, gone[i])) DeleteFileA(t); }
    DeletePrefixed(p.dir, "zlib1.dll.old*"); DeletePrefixed(p.dir, "acoverlay.dll.old*"); DeletePrefixed(p.dir, "acoverlay.dll.*.part");
    if (Fmt(text, sizeof text, "%d\r\n", LOGIC_VERSION)) WriteText(p.ver, text);
    CreateDirectoryA(p.overlay, NULL);
    if (HasEntries((const char*)servers, ns) && !MergeServers(p.servers, (const char*)servers, ns)) Fail("The patch is installed, but the list of servers could not be updated. Run the installer again.");
    { const uint8_t* lst; DWORD ln; if (Resource(RES_LIST, &lst, &ln)) InstallList(p.dir, lst, ln); }
    if (Fmt(text, sizeof text, "Installed logic v%d\r\n", LOGIC_VERSION)) WriteText(p.marker, text);
    return 1;
}

static int DoUninstall(const char* dir, int keepData)
{
    Paths p; char gone[MAX_PATH], t[MAX_PATH]; size_t i;
    static const char* files[] = { "acoverlay.dll", "acoverlay.dll.new", "acoverlay.dll.new.sig", "acoverlay.dll.prev", "acoverlay.dll.bad", "acoverlay.trial",
                                   "acoverlay.log", "acoverlay.log.old", "acoverlay-loader.log", "acoverlay-patch.txt" };
    if (!MakePaths(&p, dir)) return 0;
    if (!FileExists(p.exe)) return Fail("There is no acclient.exe in that folder.");
    if (GameRunning(p.dir)) return Fail("Asheron's Call is running. Close every copy of the game, then try again.");
    { const uint8_t* loader; DWORD nl;
      if (!InstalledHere(&p) && !(Resource(RES_LOADER, &loader, &nl) && Interrupted(&p, loader, nl)))
          return Fail("The patch is not installed in this folder (there is no acoverlay-patch.txt). Nothing was changed."); }
    if (!FileExists(p.real)) return Fail("The original zlib1_real.dll is missing from the game folder, so it cannot be put back automatically. Nothing was changed.");
    if (!DirWritable(p.dir)) return Fail("The installer cannot write to this folder. If it is under Program Files, run the installer as administrator.");
    if (!Fmt(gone, sizeof gone, "%s\\zlib1.dll.removed", p.dir)) return Fail("Folder name too long.");

    DeleteFileA(gone);
    if (FileExists(p.zlib) && !MoveFileExA(p.zlib, gone, MOVEFILE_REPLACE_EXISTING)) return Fail("Could not remove the patch loader (error %lu). Nothing was changed.", GetLastError());
    if (!MoveFileExA(p.real, p.zlib, 0)) {
        DWORD e = GetLastError();
        if (FileExists(gone)) MoveFileExA(gone, p.zlib, 0);
        return Fail("Could not put the game's original zlib1.dll back (error %lu). Everything was left as it was.", e);
    }
    DeleteFileA(gone);
    for (i = 0; i < sizeof files / sizeof *files; i++) if (Fmt(t, sizeof t, "%s\\%s", p.dir, files[i])) DeleteFileA(t);
    DeletePrefixed(p.dir, "zlib1.dll.old*"); DeletePrefixed(p.dir, "acoverlay.dll.old*"); DeletePrefixed(p.dir, "acoverlay.dll.*.part");
    if (!keepData) RemoveTree(p.overlay);
    return 1;
}

/* "Not installed" / "Installed (logic v5)" for the window */
static void Describe(const char* dir, char* out, size_t cap)
{
    Paths p;
    if (!dir[0] || !MakePaths(&p, dir) || !FileExists(p.exe)) { _snprintf(out, cap, "Choose your Asheron's Call game folder."); out[cap - 1] = 0; return; }
    if (!InstalledHere(&p)) { _snprintf(out, cap, "The patch is not installed in this folder."); out[cap - 1] = 0; return; }
    _snprintf(out, cap, "The patch is installed in this folder (version %d).", InstalledFloor(&p)); out[cap - 1] = 0;
}

/* ---------------------------------------------------------------- window */
enum { ID_EDIT = 201, ID_BROWSE, ID_INSTALL, ID_UNINSTALL, ID_STATUS, ID_INFO };
static HWND g_wnd, g_edit, g_status;
static HFONT g_font;
static int g_dpi = 96;
#define S(x) MulDiv((x), g_dpi, 96)

static void Refresh(void)
{
    char dir[MAX_PATH], msg[300];
    GetWindowTextA(g_edit, dir, sizeof dir);
    Describe(dir, msg, sizeof msg);
    SetWindowTextA(g_status, msg);
}

static void Act(int uninstall)
{
    char dir[MAX_PATH]; int ok;
    GetWindowTextA(g_edit, dir, sizeof dir);
    SetCursor(LoadCursor(NULL, IDC_WAIT));
    if (uninstall) {
        if (MessageBoxA(g_wnd, "Remove the patch from this game folder?\n\nThe game's original zlib1.dll is put back and the patch's files are deleted. Your game data is not touched.", "Uninstall", MB_YESNO | MB_ICONQUESTION) != IDYES) return;
        ok = DoUninstall(dir, 0);
    } else ok = DoInstall(dir);
    if (ok) Tell(0, uninstall ? "The patch was removed. The game is back to exactly how it was before." : "Done. Start Asheron's Call as usual.\n\nThe patch only acts for the servers it lists; every other server plays exactly as before.");
    else Tell(1, g_err);
    Refresh();
}

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_COMMAND:
        switch (LOWORD(w)) {
        case ID_BROWSE: {
            BROWSEINFOA bi; LPITEMIDLIST id; char path[MAX_PATH];
            memset(&bi, 0, sizeof bi); bi.hwndOwner = h; bi.lpszTitle = "Choose your Asheron's Call game folder (the one with acclient.exe)"; bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
            id = SHBrowseForFolderA(&bi);
            if (id) { if (SHGetPathFromIDListA(id, path)) SetWindowTextA(g_edit, path); CoTaskMemFree(id); }
            return 0; }
        case ID_INSTALL: Act(0); return 0;
        case ID_UNINSTALL: Act(1); return 0;
        case IDCANCEL: DestroyWindow(h); return 0;
        case ID_EDIT: if (HIWORD(w) == EN_CHANGE) Refresh(); return 0;
        }
        break;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcA(h, m, w, l);
}

static void MakeControl(const char* cls, const char* text, DWORD style, int x, int y, int w, int h, int id, DWORD ex)
{
    HWND c = CreateWindowExA(ex, cls, text, WS_CHILD | WS_VISIBLE | style, S(x), S(y), S(w), S(h), g_wnd, (HMENU)(INT_PTR)id, GetModuleHandleA(NULL), NULL);
    if (c) SendMessageA(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    if (id == ID_EDIT) g_edit = c; else if (id == ID_STATUS) g_status = c;
}

static int RunWindow(HINSTANCE inst)
{
    WNDCLASSA wc; MSG msg; NONCLIENTMETRICSA ncm; char dir[MAX_PATH], info[1200]; const uint8_t* srv; DWORD sn; HDC dc; RECT r;
    InitCommonControls(); CoInitialize(NULL);
    dc = GetDC(NULL); g_dpi = GetDeviceCaps(dc, LOGPIXELSX); ReleaseDC(NULL, dc);
    ncm.cbSize = sizeof ncm; SystemParametersInfoA(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0); g_font = CreateFontIndirectA(&ncm.lfMessageFont);
    memset(&wc, 0, sizeof wc); wc.lpfnWndProc = WndProc; wc.hInstance = inst; wc.hCursor = LoadCursor(NULL, IDC_ARROW); wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); wc.lpszClassName = "AcPatchSetup";
    wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    RegisterClassA(&wc);
    r.left = 0; r.top = 0; r.right = S(540); r.bottom = S(290); AdjustWindowRect(&r, WS_CAPTION | WS_SYSMENU, FALSE);
    g_wnd = CreateWindowExA(0, "AcPatchSetup", "Asheron's Call client patch", WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top, NULL, NULL, inst, NULL);

    strcpy(info, "This installs the client patch. It works for every server on the project's signed list of participating servers, with nothing more to set up.\r\n");
    if (Resource(RES_SERVERS, &srv, &sn) && HasEntries((const char*)srv, sn)) {
        strcpy(info, "This installs the client patch. It works for every server on the project's signed list of participating servers, and for these:\r\n");
        char* s = (char*)malloc(sn + 1); char* line;
        if (s) { memcpy(s, srv, sn); s[sn] = 0; for (line = s; *line; ) { char* eol = strpbrk(line, "\r\n"); const char* p; char tok[200]; if (eol) *eol = 0; p = line;
                 if (NextToken(&p, tok, sizeof tok) && tok[0] != '#' && strlen(info) + strlen(tok) < 900) { strcat(info, "    "); strcat(info, tok); strcat(info, "\r\n"); }
                 if (!eol) break; line += strlen(line) + 1; while (*line == '\r' || *line == '\n') line++; } free(s); }
    }
    strcat(info, "\r\nIt replaces zlib1.dll in your game folder (the original is kept as zlib1_real.dll) and adds a few small files and an overlay folder. It never changes your game data (.dat files) or acclient.exe, and every other server plays exactly as before. Uninstall removes it again.");
    MakeControl("STATIC", info, SS_LEFT, 16, 14, 508, 130, ID_INFO, 0);
    MakeControl("STATIC", "Game folder:", SS_LEFT, 16, 152, 120, 18, 0, 0);
    dir[0] = 0; FindGameFolder(dir, sizeof dir);
    MakeControl("EDIT", dir, ES_AUTOHSCROLL | WS_TABSTOP, 16, 172, 400, 24, ID_EDIT, WS_EX_CLIENTEDGE);
    MakeControl("BUTTON", "Browse...", BS_PUSHBUTTON | WS_TABSTOP, 426, 171, 98, 26, ID_BROWSE, 0);
    MakeControl("STATIC", "", SS_LEFT, 16, 204, 508, 20, ID_STATUS, 0);
    MakeControl("BUTTON", "Install / Repair", BS_DEFPUSHBUTTON | WS_TABSTOP, 16, 240, 150, 32, ID_INSTALL, 0);
    MakeControl("BUTTON", "Uninstall", BS_PUSHBUTTON | WS_TABSTOP, 176, 240, 110, 32, ID_UNINSTALL, 0);
    MakeControl("BUTTON", "Close", BS_PUSHBUTTON | WS_TABSTOP, 414, 240, 110, 32, IDCANCEL, 0);
    Refresh();
    ShowWindow(g_wnd, SW_SHOW);
    while (GetMessageA(&msg, NULL, 0, 0) > 0) { if (!IsDialogMessageA(g_wnd, &msg)) { TranslateMessage(&msg); DispatchMessageA(&msg); } }
    return 0;
}

/* ---------------------------------------------------------------- entry */
int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show)
{
    int argc, i, doInstall = 0, doUninstall = 0, keep = 0; wchar_t** argv; char folder[MAX_PATH] = "", dir[MAX_PATH]; int ok;
    (void)prev; (void)cmd; (void)show;
    { /* a setup.exe usually sits in Downloads: never load a system DLL from there */
      typedef BOOL (WINAPI *SetDirs)(DWORD); HMODULE k = GetModuleHandleA("kernel32.dll"); SetDirs f = k ? (SetDirs)GetProcAddress(k, "SetDefaultDllDirectories") : NULL;
      if (f) f(0x00000800 /* LOAD_LIBRARY_SEARCH_SYSTEM32 */); }
    argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (i = 1; argv && i < argc; i++) {
        char a[MAX_PATH + 16];
        a[0] = 0;
        if (!WideCharToMultiByte(CP_ACP, 0, argv[i], -1, a, sizeof a, NULL, NULL)) { Tell(1, "A command-line argument is too long."); return 2; }
        a[sizeof a - 1] = 0;
        if (!_stricmp(a, "/install")) doInstall = 1;
        else if (!_stricmp(a, "/uninstall")) doUninstall = 1;
        else if (!_stricmp(a, "/silent")) g_silent = 1;
        else if (!_stricmp(a, "/keepdata")) keep = 1;
        else if (!_strnicmp(a, "/folder:", 8)) strncpy(folder, a + 8, sizeof folder - 1);
        else { Tell(1, "Usage: setup.exe [/install | /uninstall] [/folder:\"path\"] [/silent] [/keepdata]"); return 2; }
    }
    if (doInstall == doUninstall) return RunWindow(inst);       /* no action (or both): the window */
    if (g_silent && !GetStdHandle(STD_OUTPUT_HANDLE)) AttachConsole(ATTACH_PARENT_PROCESS);
    if (folder[0]) strcpy(dir, folder);
    else if (!FindGameFolder(dir, sizeof dir)) { Tell(1, "Could not find the game folder. Use /folder:\"C:\\path\\to\\Asheron's Call\"."); return 1; }
    ok = doInstall ? DoInstall(dir) : DoUninstall(dir, keep);
    if (!ok) { Tell(1, g_err); return 1; }
    Tell(0, doInstall ? "Installed." : "Removed.");
    return 0;
}
