// fuzz_parsers.cpp - Fuzz-Test (libFuzzer) der Parser fuer Daten, die von aussen kommen: Sicherungsdatei
// (nach dem Entschluesseln), Release-JSON von GitHub, SHA256SUMS.txt, Statusantwort des Dienstes und
// Tunnel-Konfiguration im Editor (Schluessel verbergen/einsetzen).
// Windows (x64):  build.cmd fuzz [sekunden]   (libFuzzer + AddressSanitizer, Startbeispiele in tests\fuzz_corpus)
//
// Das erste Byte der Eingabe waehlt den Parser, der Rest sind seine Daten. Jede Eingabe wird in einen eigenen
// HeapAlloc-Puffer genau passender Groesse kopiert (mit NUL, wo der Parser eine Zeichenkette erwartet), damit
// AddressSanitizer (windows_hook_rtl_allocators=true, siehe build.cmd) jedes Lesen hinter dem Ende meldet.
// Neben Speicherfehlern prueft der Test einfache Zusagen der Parser (z. B. Anzahl im Rahmen, Texte mit NUL).
#include "../src/common.h"
#include "../src/update.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace wgas;

namespace {

#define FUZZ_ASSERT(cond) do { if (!(cond)) { std::fprintf(stderr, "Zusage verletzt %s:%d: %s\n", __FILE__, __LINE__, #cond); std::abort(); } } while (0)

constexpr size_t kMaxInput = 256 * 1024;   // groessere Eingaben bringen nichts Neues, kosten nur Zeit

// terminate: mit NUL am Ende (fuer Parser, die eine Zeichenkette erwarten), sonst genau n Bytes.
BYTE* CopyBytes(const uint8_t* d, size_t n, bool terminate) {
    const size_t cap = n + (terminate ? 1 : 0);
    BYTE* b = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), 0, cap ? cap : 1));
    if (!b) return nullptr;
    if (n) std::memcpy(b, d, n);
    if (terminate) b[n] = 0;
    return b;
}

// Bytepaare als UTF-16 (little endian), mit NUL am Ende; ein ungerades letztes Byte entfaellt.
wchar_t* CopyWide(const uint8_t* d, size_t n) {
    const size_t chars = n / 2;
    wchar_t* w = static_cast<wchar_t*>(HeapAlloc(GetProcessHeap(), 0, (chars + 1) * sizeof(wchar_t)));
    if (!w) return nullptr;
    for (size_t i = 0; i < chars; ++i) w[i] = static_cast<wchar_t>(d[2 * i] | (d[2 * i + 1] << 8));
    w[chars] = 0;
    return w;
}

void Free(void* p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

template <size_t N> bool Terminated(const wchar_t (&s)[N]) { return wcsnlen(s, N) < N; }

bool IsHexDigit(wchar_t c) { return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F'); }

void FuzzBackup(const uint8_t* d, size_t n) {
    // Ohne NUL: der Container hat eigene Laengenangaben, jedes Lesen dahinter ist ein Fehler.
    BYTE* b = CopyBytes(d, n, false);
    if (!b) return;
    static BackupEntry e[kBackupMaxEntries];
    int count = -1;
    const bool ok = BackupParse(b, static_cast<DWORD>(n), e, kBackupMaxEntries, count);
    if (!ok) {
        FUZZ_ASSERT(count == 0);
    } else {
        FUZZ_ASSERT(count >= 1 && count <= kBackupMaxEntries);
        int configs = 0;
        for (int i = 0; i < count; ++i) {
            FUZZ_ASSERT(e[i].type == kBackupConfig || e[i].type == kBackupTunnel);
            FUZZ_ASSERT(Terminated(e[i].name) && e[i].name[0] != 0);
            FUZZ_ASSERT(e[i].len > 0 && e[i].data >= b && e[i].data + e[i].len <= b + n);
            if (e[i].type == kBackupConfig) ++configs;
            else FUZZ_ASSERT(IsValidTunnelName(e[i].name) && e[i].len <= kMaxTunnelBytes);
        }
        FUZZ_ASSERT(configs == 1);
    }
    Free(b);
}

void FuzzReleaseJson(const uint8_t* d, size_t n, bool arm64) {
    char* js = reinterpret_cast<char*>(CopyBytes(d, n, true));
    if (!js) return;
    static UpdateInfo u;
    ZeroMemory(&u, sizeof u);
    ParseReleaseJson(js, n, arm64 ? L"arm64" : L"x64", u);
    FUZZ_ASSERT(Terminated(u.tag) && Terminated(u.pageUrl) && Terminated(u.pkgUrl) && Terminated(u.pkgName));
    FUZZ_ASSERT(Terminated(u.sumsUrl) && Terminated(u.sigUrl) && Terminated(u.notes));
    Free(js);
}

void FuzzSha256Sums(const uint8_t* d, size_t n) {
    char* t = reinterpret_cast<char*>(CopyBytes(d, n, true));
    if (!t) return;
    const wchar_t* names[] = { L"wg-autoswitch-1.8.0-windows-x64.msi", L"SHA256SUMS.txt", L"a" };
    for (const wchar_t* name : names) {
        wchar_t hex[80];
        if (ParseSha256Sums(t, name, hex, _countof(hex))) {
            FUZZ_ASSERT(wcslen(hex) == 64);
            for (int i = 0; i < 64; ++i) FUZZ_ASSERT(IsHexDigit(hex[i]));
        }
    }
    Free(t);
}

void FuzzStatus(const uint8_t* d, size_t n) {
    wchar_t* w = CopyWide(d, n);
    if (!w) return;
    static StatusModel m;
    ParseStatus(w, m);   // Modell wird in der Oberflaeche wiederverwendet: absichtlich nicht geleert
    FUZZ_ASSERT(m.nIf >= 0 && m.nIf <= kMaxIfs);
    FUZZ_ASSERT(m.nTun >= 0 && m.nTun <= kMaxKnown);
    FUZZ_ASSERT(Terminated(m.mode) && Terminated(m.manualTunnel) && Terminated(m.cfgErr) && Terminated(m.target));
    FUZZ_ASSERT(Terminated(m.why) && Terminated(m.svcVersion) && Terminated(m.healthTunnel) && Terminated(m.fallbackFrom));
    for (int i = 0; i < m.nTun; ++i) FUZZ_ASSERT(Terminated(m.tun[i].name));
    for (int i = 0; i < m.nIf; ++i) FUZZ_ASSERT(Terminated(m.ifRule[i]));
    Free(w);
}

void FuzzHiddenKeys(const uint8_t* d, size_t n) {
    wchar_t* w = CopyWide(d, n);
    if (!w) return;
    static HiddenKeys k;
    wchar_t* shown = HideTunnelKeys(w, k);
    if (shown) {
        FUZZ_ASSERT(k.nPeers >= 0 && k.nPeers <= kHiddenMaxPeers);
        FUZZ_ASSERT(Terminated(k.priv));
        bool unknown = false;
        wchar_t* back = RestoreTunnelKeys(shown, k, unknown);
        Free(back);
        back = RestoreTunnelKeys(w, k, unknown);   // auch Text, der nicht aus HideTunnelKeys stammt
        Free(back);
        Free(shown);
    }
    Free(w);
}

// Felder des Pipe-Protokolls (Tab-getrennt) und Bereinigung fuer die Antwort des Dienstes.
void FuzzFields(const uint8_t* d, size_t n) {
    wchar_t* w = CopyWide(d, n);
    if (!w) return;
    const wchar_t* end = w + wcslen(w);
    wchar_t* p = w;
    while (*p) {
        wchar_t* const before = p;
        wchar_t* f = NextField(p);
        FUZZ_ASSERT(p > before);   // jedes Feld kommt voran (sonst Endlosschleife)
        FUZZ_ASSERT(f >= w && p <= end);
        wchar_t clean[32];
        SanitizeField(f, clean, _countof(clean));
        FUZZ_ASSERT(Terminated(clean));
        for (const wchar_t* c = clean; *c; ++c) FUZZ_ASSERT(*c >= 0x20 && *c != 0x7F);
    }
    FUZZ_ASSERT(*p == 0);
    unsigned ver[3] = {};
    ParseMsiPackageName(w, L"x64", ver);
    Free(w);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > kMaxInput) return 0;
    const uint8_t sel = data[0];
    const uint8_t* d = data + 1;
    const size_t n = size - 1;
    switch (sel & 0x0F) {
    case 0: FuzzBackup(d, n); break;
    case 1: FuzzReleaseJson(d, n, (sel & 0x80) != 0); break;
    case 2: FuzzSha256Sums(d, n); break;
    case 3: FuzzStatus(d, n); break;
    case 4: FuzzHiddenKeys(d, n); break;
    case 5: FuzzFields(d, n); break;
    default: break;
    }
    return 0;
}
