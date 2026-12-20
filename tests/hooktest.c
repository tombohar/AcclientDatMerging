/*
 * Test stand-in for acclient.exe. It fakes just enough of the client for the patch to hook:
 *   - a LoadDataEx at 0x00671B60 with the real prologue whose "original" always says "not found" (returns 0),
 *   - SmartBuffer::ReconfigureAllocation / GetBuffer at their real addresses, backed by a plain buffer.
 * Then it loads the patch loader (zlib1.dll) from <gamedir>, asks for the given record ids the way the client would
 * and prints what came back.
 *
 *   hooktest.exe <gamedir> <delay-ms-before-calls> <id,id,...|-> <linger-ms> [-h host:port]
 *
 * Output lines:  LOADED 1 | R <id> ret=<0|1> len=<n> sum=<checksum> ms=<elapsed> | DONE
 * (sum = sum over the record bytes of byte * (index % 251 + 1), modulo 2^32)
 *
 * Like the real acclient.exe this image is linked at 0x400000 (so that address range is really ours), and it is
 * built without the C runtime so that its own code stays small and leaves the addresses above free for the fakes.
 * Build with tests\build-tests.cmd.
 */
#include <windows.h>
#include <stdint.h>

/* one big uninitialised executable section: it makes the image cover 0x400000 .. past 0x672000 */
#pragma bss_seg(".fake")
static char g_area[0x280000];
#pragma bss_seg()

static uint8_t g_buf[1 << 20];
static volatile LONG g_spin;
typedef uint8_t (__fastcall *LoadDataEx_fn)(void*, void*, uint32_t, void*, void*, uint32_t);

static void Put(const char* s)
{
    DWORD n = 0, w; while (s[n]) n++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, n, &w, NULL);
}
static void Copy(void* dst, const void* src, int n) { int i; for (i = 0; i < n; i++) ((uint8_t*)dst)[i] = ((const uint8_t*)src)[i]; }
static uint32_t Hex(const char* s) { uint32_t v = 0; for (; *s; s++) { char c = *s; v = v * 16 + (uint32_t)(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10); } return v; }
static uint32_t Dec(const char* s) { uint32_t v = 0; for (; *s >= '0' && *s <= '9'; s++) v = v * 10 + (uint32_t)(*s - '0'); return v; }

/* split the command line into words (a "quoted path" is one word) */
static int Split(char* cl, char** av, int max)
{
    int n = 0;
    while (*cl && n < max) {
        while (*cl == ' ') cl++;
        if (!*cl) break;
        if (*cl == '"') { av[n++] = ++cl; while (*cl && *cl != '"') cl++; }
        else { av[n++] = cl; while (*cl && *cl != ' ') cl++; }
        if (*cl) *cl++ = 0;
    }
    return n;
}

/* -spin: a second thread that calls the client function non-stop, the way a busy game thread would. It makes the
 * switch-on-while-the-game-runs case (the patch stops all other threads before it writes its jump) really happen. */
static DWORD WINAPI Spinner(LPVOID unused)
{
    uint32_t pack[16], entry[8], k;
    (void)unused;
    for (;;) {
        for (k = 0; k < 16; k++) pack[k] = 0;
        for (k = 0; k < 8; k++) entry[k] = 0;
        ((LoadDataEx_fn)(uintptr_t)0x00671B60)(NULL, NULL, 0x0200ABCDu, pack, entry, 0);
        InterlockedIncrement(&g_spin);
    }
}

void start(void)
{
    static const uint8_t fakeLoad[] = { 0x83,0xEC,0x20, 0x8B,0x54,0x24,0x24,  0x83,0xC4,0x20,  0x31,0xC0,  0xC2,0x10,0x00 };  /* prologue, undo it, return 0 */
    static const uint8_t fakeReconf[] = { 0xC2,0x08,0x00 };
    uint8_t fakeGetBuf[6]; char dll[MAX_PATH + 20], line[160], cl[1024], *av[16]; int ac; HMODULE h;
    DWORD delay, linger, i; char* p; char* ids;

    SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    lstrcpynA(cl, GetCommandLineA(), sizeof cl);
    ac = Split(cl, av, 16);
    if (ac < 5) { Put("usage: hooktest <gamedir> <delay> <ids|-> <linger> [-h host:port]\n"); ExitProcess(2); }
    delay = Dec(av[2]); ids = av[3]; linger = Dec(av[4]);

    if ((uintptr_t)GetModuleHandleA(NULL) != 0x400000 || (uintptr_t)g_area > 0x406D80 || (uintptr_t)g_area + sizeof g_area < 0x672000) {
        wsprintfA(line, "ERR image layout unusable: base %p area %p\n", GetModuleHandleA(NULL), g_area); Put(line); ExitProcess(90);
    }
    Copy((void*)0x00671B60, fakeLoad, sizeof fakeLoad);
    Copy((void*)0x004074B0, fakeReconf, sizeof fakeReconf);
    fakeGetBuf[0] = 0xB8; *(uint32_t*)(fakeGetBuf + 1) = (uint32_t)(uintptr_t)g_buf; fakeGetBuf[5] = 0xC3;
    Copy((void*)0x00406D80, fakeGetBuf, sizeof fakeGetBuf);

    for (i = 5; i < (DWORD)ac; i++) if (!lstrcmpA(av[i], "-badprologue")) *(uint8_t*)(0x00671B60 + 6) = 0x25;      /* an unexpected client: the patch must not hook it */
    for (i = 5; i < (DWORD)ac; i++) if (!lstrcmpA(av[i], "-spin")) CloseHandle(CreateThread(NULL, 0, Spinner, NULL, 0, NULL));
    lstrcpyA(dll, av[1]); lstrcatA(dll, "\\zlib1.dll");
    h = LoadLibraryA(dll);
    wsprintfA(line, "LOADED %d\n", h != NULL); Put(line);
    Sleep(delay);

    if (!(ids[0] == '-' && !ids[1])) {
        p = ids;
        while (*p) {
            char tok[16]; uint32_t id, pack[16], entry[8], sum = 0, k; int t = 0; DWORD t0, ms; uint8_t ret;
            while (*p && *p != ',' && t < 15) tok[t++] = *p++;
            tok[t] = 0; if (*p == ',') p++;
            id = Hex(tok);
            for (k = 0; k < 16; k++) pack[k] = 0;
            for (k = 0; k < 8; k++) entry[k] = 0;
            for (k = 0; k < 4096; k++) g_buf[k] = 0;
            t0 = GetTickCount();
            ret = ((LoadDataEx_fn)(uintptr_t)0x00671B60)(NULL, NULL, id, pack, entry, 0);
            ms = GetTickCount() - t0;
            if (ret) for (k = 0; k < entry[3]; k++) sum += (uint32_t)g_buf[4 + k] * (k % 251 + 1);
            wsprintfA(line, "R %08X ret=%d len=%u sum=%u ms=%u\n", id, (int)ret, ret ? entry[3] : 0, sum, ms); Put(line);
        }
    }
    for (i = 0; i < linger; i += 100) Sleep(100);
    wsprintfA(line, "SPIN %d\n", (int)g_spin); Put(line);
    Put("DONE\n");
    ExitProcess(0);
}
