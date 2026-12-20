/*
 * Shared by loader.c (zlib1.dll) and acoverlay.c. Everything here is `static`, so each DLL carries its own copy.
 *
 *   - SHA-256 (no dependency, so a damaged system crypto provider cannot change what we hash),
 *   - the release-signature check (ECDSA P-256 through Windows' own bcrypt.dll; the public key is compiled in),
 *   - the ONE parser for "which server did the player start the game for, and is it on the allowlist", so the
 *     loader and the logic can never disagree about it,
 *   - the signed list of participating servers (overlay\servers.signed): verification, lookup and the "is it time to
 *     look again" bookkeeping,
 *   - small safe-formatting and file helpers (no unchecked sprintf into a fixed buffer).
 */
#ifndef ACOVERLAY_COMMON_H
#define ACOVERLAY_COMMON_H

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

#pragma comment(lib, "bcrypt.lib")

#ifndef RELEASE_KEY_HEADER
#define RELEASE_KEY_HEADER "releasekey.h"
#endif
#include RELEASE_KEY_HEADER   /* kReleasePubKey[72]: BCRYPT_ECCPUBLIC_BLOB of the release signing key */

/* ---------------------------------------------------------------- formatting */
/* snprintf that reports truncation: returns 1 if everything fit, otherwise 0 and an empty string. */
static int Fmt(char* dst, size_t cap, const char* fmt, ...)
{
    int n; va_list ap;
    va_start(ap, fmt);
    n = vsnprintf(dst, cap, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap) { if (cap) dst[0] = 0; return 0; }
    return 1;
}

/* ---------------------------------------------------------------- SHA-256 */
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void ShaBlock(uint32_t* h, const uint8_t* p)
{
    uint32_t w[64], a, b, c, d, e, f, g, hh, t1, t2; int i;
    for (i = 0; i < 16; i++) w[i] = ((uint32_t)p[4*i] << 24) | ((uint32_t)p[4*i+1] << 16) | ((uint32_t)p[4*i+2] << 8) | p[4*i+3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (i = 0; i < 64; i++) {
        t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void Sha256(const void* data, size_t n, uint8_t out[32])
{
    uint32_t h[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    const uint8_t* p = (const uint8_t*)data;
    size_t rem = n % 64, full = n - rem, tl, i; uint8_t tail[128]; uint64_t bits = (uint64_t)n * 8;
    for (i = 0; i < full; i += 64) ShaBlock(h, p + i);
    memset(tail, 0, sizeof tail);
    if (rem) memcpy(tail, p + full, rem);
    tail[rem] = 0x80;
    tl = (rem < 56) ? 64 : 128;
    for (i = 0; i < 8; i++) tail[tl - 1 - i] = (uint8_t)(bits >> (8 * i));
    ShaBlock(h, tail);
    if (tl == 128) ShaBlock(h, tail + 64);
    for (i = 0; i < 8; i++) { out[4*i] = (uint8_t)(h[i] >> 24); out[4*i+1] = (uint8_t)(h[i] >> 16); out[4*i+2] = (uint8_t)(h[i] >> 8); out[4*i+3] = (uint8_t)h[i]; }
}

/* exactly 2*n hex digits, then space / newline / end of string */
static int HexDecode(const char* s, size_t n, uint8_t* out)
{
    size_t i;
    for (i = 0; i < n * 2; i++) {
        char c = s[i]; int v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else return 0;
        if (i & 1) out[i/2] |= (uint8_t)v; else out[i/2] = (uint8_t)(v << 4);
    }
    return s[n*2] == 0 || s[n*2] == ' ' || s[n*2] == '\r' || s[n*2] == '\n';
}

/* ---------------------------------------------------------------- files */
/* Whole file into a malloc'd buffer (one spare byte, zero-filled). NULL if missing, empty or bigger than maxBytes. */
static uint8_t* ReadFileAll(const char* path, uint32_t maxBytes, uint32_t* outLen)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    LARGE_INTEGER sz; uint8_t* buf = NULL; DWORD got = 0;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart <= maxBytes) {
        buf = (uint8_t*)malloc((size_t)sz.QuadPart + 1);
        if (buf && (!ReadFile(h, buf, (DWORD)sz.QuadPart, &got, NULL) || got != (DWORD)sz.QuadPart)) { free(buf); buf = NULL; }
        if (buf) { buf[got] = 0; if (outLen) *outLen = got; }
    }
    CloseHandle(h);
    return buf;
}

static int FileExists(const char* f) { return GetFileAttributesA(f) != INVALID_FILE_ATTRIBUTES; }

/* ---------------------------------------------------------------- release signature */
/* A patch release is signed over: "ACOVERLAY-PATCH-1\n" + version (4 bytes, little endian) + SHA-256 of the DLL.
 * Signing the version as well as the DLL means a validly signed old DLL cannot be passed off as a new release. */
/* ECDSA P-256 over a 32-byte digest, with the compiled-in release key. */
static int SigOkDigest(const uint8_t digest[32], const uint8_t sig[64])
{
    BCRYPT_ALG_HANDLE alg = NULL; BCRYPT_KEY_HANDLE key = NULL; int ok = 0;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) != 0) return 0;
    if (BCryptImportKeyPair(alg, NULL, BCRYPT_ECCPUBLIC_BLOB, &key, (PUCHAR)kReleasePubKey, (ULONG)sizeof kReleasePubKey, 0) == 0) {
        ok = (BCryptVerifySignature(key, NULL, (PUCHAR)digest, 32, (PUCHAR)sig, 64, 0) == 0);
        BCryptDestroyKey(key);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static int PatchSigOk(int version, const uint8_t hash[32], const uint8_t sig[64])
{
    static const char pfx[] = "ACOVERLAY-PATCH-1\n";
    uint8_t msg[sizeof pfx - 1 + 4 + 32], digest[32]; size_t n = sizeof pfx - 1;

    memcpy(msg, pfx, n);
    msg[n++] = (uint8_t)version; msg[n++] = (uint8_t)(version >> 8); msg[n++] = (uint8_t)(version >> 16); msg[n++] = (uint8_t)(version >> 24);
    memcpy(msg + n, hash, 32); n += 32;
    Sha256(msg, n, digest);
    return SigOkDigest(digest, sig);
}

/* ---------------------------------------------------------------- which server is this launch for? */
/* One token of a command line: whitespace separates, double quotes group. Returns 0 at the end. */
static int NextToken(const char** pp, char* out, size_t cap)
{
    const char* p = *pp; size_t n = 0; int quoted = 0;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p) return 0;
    while (*p && (quoted || (*p != ' ' && *p != '\t'))) {
        if (*p == '"') { quoted = !quoted; p++; continue; }
        if (n + 1 < cap) out[n++] = *p;
        p++;
    }
    out[n] = 0;
    *pp = p;
    return 1;
}

/* The value after "-h" on the command line (host:port). The values of -a, -v and -p are skipped, so an account name
 * or password can never be mistaken for an option. Returns 0 if there is no -h. */
static int CmdHostPort(char* out, size_t cap)
{
    const char* p = GetCommandLineA(); char tok[512], val[512];
    out[0] = 0;
    if (!NextToken(&p, tok, sizeof tok)) return 0;                 /* the executable itself */
    while (NextToken(&p, tok, sizeof tok)) {
        if (!strcmp(tok, "-h")) {
            if (!NextToken(&p, val, sizeof val) || strlen(val) >= cap) return 0;
            strcpy(out, val);
            return out[0] != 0;
        }
        if (!strcmp(tok, "-a") || !strcmp(tok, "-v") || !strcmp(tok, "-p")) NextToken(&p, val, sizeof val);
    }
    return 0;
}

/* One line of overlay\servers.txt:   host:port [https://where.the.data.lives/path]   (# starts a comment) */
typedef struct { char hostport[160]; char url[256]; int fromList; } ServerEntry;   /* fromList: the entry came from the signed list, not from servers.txt */

static int LookupSigned(const char* gameDir, const char* hostport, ServerEntry* e);

/* The player's own servers.txt first, then the signed list of participating servers. */
static int LookupServer(const char* gameDir, const char* hostport, ServerEntry* e)
{
    char file[MAX_PATH]; uint32_t n = 0; uint8_t* txt; char* line; int found = 0;
    memset(e, 0, sizeof *e);
    if (!hostport[0] || !Fmt(file, sizeof file, "%s\\overlay\\servers.txt", gameDir)) return 0;
    txt = ReadFileAll(file, 64 * 1024, &n);
    if (!txt) return LookupSigned(gameDir, hostport, e);      /* no servers.txt (the usual case from now on) */
    line = (char*)txt;
    if (n >= 3 && (uint8_t)line[0] == 0xEF && (uint8_t)line[1] == 0xBB && (uint8_t)line[2] == 0xBF) line += 3;   /* UTF-8 BOM */
    while (*line && !found) {
        char* eol = strpbrk(line, "\r\n"); char* p = line; char a[200], b[300];
        if (eol) { *eol = 0; }
        while (*p == ' ' || *p == '\t') p++;
        if (*p && *p != '#' && NextToken((const char**)&p, a, sizeof a) && _stricmp(a, hostport) == 0) {
            found = 1;
            strncpy(e->hostport, a, sizeof e->hostport - 1);
            if (NextToken((const char**)&p, b, sizeof b) && b[0] != '#') strncpy(e->url, b, sizeof e->url - 1);
        }
        if (!eol) break;
        line = eol + 1;
        while (*line == '\r' || *line == '\n') line++;
    }
    free(txt);
    if (!found) found = LookupSigned(gameDir, hostport, e);
    return found;
}

/* ---------------------------------------------------------------- the signed list of participating servers */
/* overlay\servers.signed is a text file the project publishes and signs with the release key:
 *
 *     AC-OVERLAY-LIST 1
 *     SEQ 12                                  (rises with every edit: an older list is never taken over a newer one)
 *     SERVER host:port https://where.the.data.lives/path   free text: the server's name
 *     END 3                                   (number of SERVER lines)
 *     SIG <128 hex digits>                    (ECDSA P-256 over "ACOVERLAY-LIST-1\n" + every byte before this line)
 *
 * Carriage returns are removed before hashing, so a copy that went through a Windows text editor still verifies. */
#define LIST_MAX_BYTES (256 * 1024)

/* Returns a malloc'd, CR-free copy of the signed part (zero-terminated) if the signature verifies and the file is
 * well formed; *seq gets the SEQ. NULL otherwise. */
static char* ListVerify(const uint8_t* data, uint32_t n, int* seq, const char** why)
{
    static const char pfx[] = "ACOVERLAY-LIST-1\n";
    char *t = NULL, *msg = NULL, *s, *p, *line; uint32_t i, k = 0, signedLen; uint8_t sig[64], digest[32];
    int sq = 0, servers = 0, endN = -1; const char* w = NULL;

    if (!data || !n) { if (why) *why = "empty"; return NULL; }
    if (strlen((const char*)data) != n) { if (why) *why = "contains a zero byte"; return NULL; }
    t = (char*)malloc((size_t)n + 1);
    if (!t) return NULL;
    for (i = 0; i < n; i++) if (data[i] != '\r') t[k++] = (char)data[i];
    t[k] = 0;
    for (s = NULL, p = t; (p = strstr(p, "\nSIG ")) != NULL; p++) s = p;       /* the last one */
    if (!s) { w = "no signature line"; goto bad; }
    signedLen = (uint32_t)(s - t) + 1;
    if (!HexDecode(s + 5, 64, sig)) { w = "malformed signature"; goto bad; }
    for (p = s + 5 + 128; *p == ' ' || *p == '\n'; p++) {}
    if (*p) { w = "text after the signature"; goto bad; }
    msg = (char*)malloc(sizeof pfx - 1 + signedLen);
    if (!msg) goto bad;
    memcpy(msg, pfx, sizeof pfx - 1); memcpy(msg + sizeof pfx - 1, t, signedLen);
    Sha256(msg, sizeof pfx - 1 + signedLen, digest);
    free(msg); msg = NULL;
    if (!SigOkDigest(digest, sig)) { w = "signature does not verify"; goto bad; }
    t[signedLen] = 0;

    if (strncmp(t, "AC-OVERLAY-LIST 1\n", 18) != 0) { w = "not a list this version understands"; goto bad; }
    for (line = t + 18; *line; ) {
        char* eol = strchr(line, '\n'); if (eol) *eol = 0;
        if (!strncmp(line, "SEQ ", 4)) sq = atoi(line + 4);
        else if (!strncmp(line, "SERVER ", 7)) servers++;
        else if (!strncmp(line, "END ", 4)) endN = atoi(line + 4);
        if (!eol) break;
        *eol = '\n'; line = eol + 1;
    }
    if (sq < 1) { w = "no SEQ"; goto bad; }
    if (endN != servers) { w = "END does not match the number of servers"; goto bad; }
    *seq = sq;
    return t;
bad:
    if (why) *why = w;
    free(msg); free(t);
    return NULL;
}

static int ListFind(const char* text, const char* hostport, ServerEntry* e)
{
    char* copy = _strdup(text); char* line; int found = 0;
    if (!copy) return 0;
    for (line = copy + 18; *line && !found; ) {
        char* eol = strchr(line, '\n'); char a[200], b[300]; const char* p = line + 7;
        if (eol) *eol = 0;
        if (!strncmp(line, "SERVER ", 7) && NextToken(&p, a, sizeof a) && _stricmp(a, hostport) == 0 && NextToken(&p, b, sizeof b) &&
            strlen(a) < sizeof e->hostport && strlen(b) < sizeof e->url) {       /* over-long entries are refused, not cut short */
            memset(e, 0, sizeof *e);
            strncpy(e->hostport, a, sizeof e->hostport - 1);
            strncpy(e->url, b, sizeof e->url - 1);
            e->fromList = 1;
            found = 1;
        }
        if (!eol) break;
        line = eol + 1;
    }
    free(copy);
    return found;
}

static int ListPath(const char* gameDir, char* out, size_t cap) { return Fmt(out, cap, "%s\\overlay\\servers.signed", gameDir); }

static int LookupSigned(const char* gameDir, const char* hostport, ServerEntry* e)
{
    char f[MAX_PATH]; uint32_t n = 0; uint8_t* d; char* t; int seq = 0, found = 0;
    if (!hostport[0] || !ListPath(gameDir, f, sizeof f)) return 0;
    d = ReadFileAll(f, LIST_MAX_BYTES, &n);
    if (!d) return 0;
    t = ListVerify(d, n, &seq, NULL);
    free(d);
    if (t) { found = ListFind(t, hostport, e); free(t); }
    return found;
}

/* The SEQ of the list in place, or 0 if there is none (or it does not verify). */
static int ListCurrentSeq(const char* gameDir)
{
    char f[MAX_PATH]; uint32_t n = 0; uint8_t* d; char* t; int seq = 0;
    if (!ListPath(gameDir, f, sizeof f)) return 0;
    d = ReadFileAll(f, LIST_MAX_BYTES, &n);
    if (!d) return 0;
    t = ListVerify(d, n, &seq, NULL);
    free(d);
    if (!t) return 0;
    free(t);
    return seq;
}

/* overlay\servers.check: its last-write time is when the list was last looked for (found or not). */
static int ListDue(const char* gameDir, unsigned maxAgeSec)
{
    char f[MAX_PATH]; WIN32_FILE_ATTRIBUTE_DATA fa; FILETIME now; ULARGE_INTEGER a, b;
    if (!Fmt(f, sizeof f, "%s\\overlay\\servers.check", gameDir)) return 0;
    if (!GetFileAttributesExA(f, GetFileExInfoStandard, &fa)) return 1;
    GetSystemTimeAsFileTime(&now);
    a.LowPart = now.dwLowDateTime; a.HighPart = now.dwHighDateTime;
    b.LowPart = fa.ftLastWriteTime.dwLowDateTime; b.HighPart = fa.ftLastWriteTime.dwHighDateTime;
    if (b.QuadPart > a.QuadPart) return 1;                 /* the clock went backwards */
    return (a.QuadPart - b.QuadPart) / 10000000ull > maxAgeSec;
}

static void ListTouch(const char* gameDir)
{
    char d[MAX_PATH], f[MAX_PATH]; HANDLE h; DWORD w;
    if (!Fmt(d, sizeof d, "%s\\overlay", gameDir) || !Fmt(f, sizeof f, "%s\\overlay\\servers.check", gameDir)) return;
    CreateDirectoryA(d, NULL);
    h = CreateFileA(f, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, "1\n", 2, &w, NULL); CloseHandle(h); }
}

#endif
