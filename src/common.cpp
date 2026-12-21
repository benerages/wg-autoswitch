// common.cpp - gemeinsamer Code von wgas.exe und wgas-gui.exe (siehe common.h).
#include "common.h"
#include <wincrypt.h>
#include <bcrypt.h>
#include <shlwapi.h>
#include "release_key.h"

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wlanapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shlwapi.lib")

namespace wgas {

namespace {
Paths g_pathsStore;   // nur InitPaths schreibt; alle anderen lesen ueber g_paths
constexpr wchar_t kTrustedInstallerSid[] =
    L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
}

const Paths& g_paths = g_pathsStore;

// =====================================================================================
// Pfade und Text
// =====================================================================================

bool InitPaths() {
    Paths& p = g_pathsStore;
    wchar_t pf[MAX_PATH], pd[MAX_PATH];
    const DWORD a = ExpandEnvironmentStringsW(L"%ProgramFiles%", pf, MAX_PATH);
    const DWORD b = ExpandEnvironmentStringsW(L"%ProgramData%", pd, MAX_PATH);
    if (!a || a > MAX_PATH || !b || b > MAX_PATH || pf[0] == L'%' || pd[0] == L'%') return false;
    // Das WireGuard-MSI installiert fest nach %ProgramFiles%\WireGuard (kein waehlbarer Ordner);
    // %ProgramFiles% zeigt auch dann richtig, wenn Windows nicht auf C: liegt.
    return FormatExact(p.progDir, MAX_PATH, L"%ls\\WgAutoSwitch", pf) &&
           FormatExact(p.exe,     MAX_PATH, L"%ls\\WgAutoSwitch\\wgas.exe", pf) &&
           FormatExact(p.guiExe,  MAX_PATH, L"%ls\\WgAutoSwitch\\wgas-gui.exe", pf) &&
           FormatExact(p.dataDir, MAX_PATH, L"%ls\\WgAutoSwitch", pd) &&
           FormatExact(p.cfg,     MAX_PATH, L"%ls\\WgAutoSwitch\\config.ini", pd) &&
           FormatExact(p.tunDir,  MAX_PATH, L"%ls\\WgAutoSwitch\\tunnels", pd) &&
           FormatExact(p.wgExe,   MAX_PATH, L"%ls\\WireGuard\\wireguard.exe", pf);
}

void FormatBuf(wchar_t* buf, size_t cap, _In_z_ _Printf_format_string_ const wchar_t* fmt, ...) {
    if (!cap) return;
    buf[0] = 0;
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(buf, cap, _TRUNCATE, fmt, ap);
    va_end(ap);
}

bool FormatExact(wchar_t* buf, size_t cap, _In_z_ _Printf_format_string_ const wchar_t* fmt, ...) {
    if (!cap) return false;
    buf[0] = 0;
    va_list ap;
    va_start(ap, fmt);
    const int n = _vsnwprintf_s(buf, cap, _TRUNCATE, fmt, ap);
    va_end(ap);
    return n >= 0;
}

void Appendf(wchar_t* buf, size_t cap, _In_z_ _Printf_format_string_ const wchar_t* fmt, ...) {
    const size_t used = wcslen(buf);
    if (used + 1 >= cap) return;
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(buf + used, cap - used, _TRUNCATE, fmt, ap);
    va_end(ap);
}

void MacToStr(const unsigned char* m, wchar_t* out, size_t cap) {
    FormatBuf(out, cap, L"%02x:%02x:%02x:%02x:%02x:%02x",
              static_cast<unsigned>(m[0]), static_cast<unsigned>(m[1]), static_cast<unsigned>(m[2]),
              static_cast<unsigned>(m[3]), static_cast<unsigned>(m[4]), static_cast<unsigned>(m[5]));
}

void SanitizeField(const wchar_t* in, wchar_t* out, size_t cap) {
    size_t i = 0;
    for (; in[i] && i + 1 < cap; ++i) out[i] = (in[i] < 0x20 || in[i] == 0x7F) ? L'?' : in[i];
    out[i] = 0;
}

wchar_t* NextField(wchar_t*& p) {
    wchar_t* start = p;
    while (*p && *p != L'\t') ++p;
    if (*p) *p++ = 0;
    return start;
}

const wchar_t* KindName(IfKind k) {
    switch (k) {
    case IfKind::Ethernet: return T(L"LAN");
    case IfKind::Wifi:     return T(L"WLAN");
    case IfKind::Mobile:   return T(L"Mobilfunk");
    default:               return T(L"Andere");
    }
}

const wchar_t* KindKey(IfKind k) {
    switch (k) {
    case IfKind::Ethernet: return L"ethernet";
    case IfKind::Wifi:     return L"wifi";
    case IfKind::Mobile:   return L"mobile";
    default:               return L"other";
    }
}

const wchar_t* ConnName(Connectivity c) {
    switch (c) {
    case Connectivity::None:        return T(L"keine");
    case Connectivity::Local:       return T(L"nur lokal");
    case Connectivity::Constrained: return T(L"eingeschränkt (Captive Portal)");
    case Connectivity::Internet:    return L"Internet";
    default:                        return T(L"unbekannt");
    }
}

bool ParseKind(const wchar_t* s, IfKind& k) {
    if (StrIEq(s, L"ethernet") || StrIEq(s, L"lan"))     { k = IfKind::Ethernet; return true; }
    if (StrIEq(s, L"wifi") || StrIEq(s, L"wlan"))        { k = IfKind::Wifi;     return true; }
    if (StrIEq(s, L"mobile") || StrIEq(s, L"mobilfunk")) { k = IfKind::Mobile;   return true; }
    if (StrIEq(s, L"other"))                             { k = IfKind::Other;    return true; }
    return false;
}

const wchar_t* TunnelLabel(const Config& c, int idx) {
    return (idx >= 0 && idx < c.tunnelCount) ? c.tunnels[idx] : T(L"kein Tunnel");
}

bool FileExists(const wchar_t* path) {
    const DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

ULONGLONG NowFileTime() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return (static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

void FormatLocalTime(ULONGLONG t, wchar_t* out, size_t cap) {
    FILETIME ft;
    ft.dwLowDateTime  = static_cast<DWORD>(t & 0xFFFFFFFFull);
    ft.dwHighDateTime = static_cast<DWORD>(t >> 32);
    SYSTEMTIME utc, loc;
    if (!FileTimeToSystemTime(&ft, &utc) || !SystemTimeToTzSpecificLocalTime(nullptr, &utc, &loc)) {
        FormatBuf(out, cap, L"?");
        return;
    }
    // Uhrzeit nach dem Gebietsschema (12/24 h); Ersatz HH:MM.
    if (cap > 0 && cap <= 0x7FFFFFFF &&
        GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, TIME_NOSECONDS, &loc, nullptr, out, static_cast<int>(cap)) > 0)
        return;
    FormatBuf(out, cap, L"%02d:%02d", static_cast<int>(loc.wHour), static_cast<int>(loc.wMinute));
}

// =====================================================================================
// Registry (HKLM\SOFTWARE\WgAutoSwitch): Fail-safe-Tunnel. Schreiben nur als Admin.
// =====================================================================================

bool RegWrite(const wchar_t* name, DWORD type, const void* data, DWORD bytes) {
    HKEY k;
    LSTATUS rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kRegKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr);
    if (rc == ERROR_SUCCESS) {
        rc = RegSetValueExW(k, name, 0, type, static_cast<const BYTE*>(data), bytes);
        RegCloseKey(k);
    }
    if (rc != ERROR_SUCCESS) { SetLastError(static_cast<DWORD>(rc)); return false; }
    return true;
}

bool RegReadFailsafe(wchar_t* out, DWORD cap) {
    DWORD cb = cap * sizeof(wchar_t);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kRegKey, L"FailsafeTunnel", RRF_RT_REG_SZ, nullptr, out, &cb) != ERROR_SUCCESS)
        return false;
    return IsValidTunnelName(out);
}

bool RegWriteFailsafe(const wchar_t* name) {
    return RegWrite(L"FailsafeTunnel", REG_SZ, name, static_cast<DWORD>((wcslen(name) + 1) * sizeof(wchar_t)));
}

// =====================================================================================
// Konfiguration
// =====================================================================================

namespace {

// Kommentar am Zeilenende (" ; ..." / " # ...") und Leerraum entfernen.
// "..." schuetzt Werte mit ; oder # (z. B. SSIDs) und fuehrende/abschliessende Leerzeichen.
void CleanValue(wchar_t* v) {
    wchar_t* s = v;
    while (*s == L' ' || *s == L'\t') ++s;
    if (*s == L'"') {
        ++s;
        wchar_t* e = s;
        while (*e && *e != L'"') ++e;
        *e = 0;
    } else {
        for (wchar_t* p = s; *p; ++p) {
            if ((*p == L';' || *p == L'#') && (p == s || p[-1] == L' ' || p[-1] == L'\t')) { *p = 0; break; }
        }
        size_t n = wcslen(s);
        while (n && (s[n - 1] == L' ' || s[n - 1] == L'\t')) s[--n] = 0;
    }
    if (s != v) memmove(v, s, (wcslen(s) + 1) * sizeof(wchar_t));
}

constexpr DWORD kSecBufChars   = 16384;
constexpr DWORD kNamesBufChars = 8192;

bool LoadSection(const wchar_t* path, const wchar_t* sec, wchar_t* secBuf, wchar_t* err, size_t errCap) {
    const DWORD n = GetPrivateProfileSectionW(sec, secBuf, kSecBufChars, path);
    if (n >= kSecBufChars - 2) {
        FormatBuf(err, errCap, T(L"Sektion [%ls] ist zu gross."), sec);
        return false;
    }
    if (n == 0) secBuf[0] = secBuf[1] = 0;
    return true;
}

// Zerlegt eine Zeile in Schluessel und Rohwert: 0 = Kommentar/Leerzeile, 1 = ok, -1 = fehlendes '=' / zu langer Schluessel.
int SplitLine(const wchar_t* line, wchar_t* key, int keyCap, const wchar_t*& value) {
    const wchar_t* q = line;
    while (*q == L' ' || *q == L'\t') ++q;
    if (*q == L';' || *q == L'#' || *q == 0) return 0;
    int k = 0;
    while (*q && *q != L'=' && k < keyCap - 1) key[k++] = *q++;
    if (*q != L'=') return -1;
    while (k && (key[k - 1] == L' ' || key[k - 1] == L'\t')) --k;
    key[k] = 0;
    if (k == 0) return -1;
    value = q + 1;
    return 1;
}

bool CheckKeys(const wchar_t* sec, const wchar_t* secBuf, const wchar_t* const* allowed, int nAllowed, wchar_t* err, size_t errCap) {
    bool seen[16] = {};
    for (const wchar_t* p = secBuf; *p; p += wcslen(p) + 1) {
        wchar_t key[64];
        const wchar_t* value = nullptr;
        const int sp = SplitLine(p, key, 64, value);
        if (sp == 0) continue;
        if (sp < 0) {
            FormatBuf(err, errCap, T(L"Ungültige Zeile in [%ls] (erwartet: schluessel = wert)."), sec);
            return false;
        }
        int idx = -1;
        for (int i = 0; i < nAllowed; ++i) if (StrIEq(key, allowed[i])) { idx = i; break; }
        if (idx < 0) {
            FormatBuf(err, errCap, T(L"Unbekannter Schlüssel «%ls» in [%ls]."), key, sec);
            return false;
        }
        if (idx < static_cast<int>(_countof(seen)) && seen[idx]) {
            FormatBuf(err, errCap, T(L"Doppelter Schlüssel «%ls» in [%ls]."), key, sec);
            return false;
        }
        if (idx < static_cast<int>(_countof(seen))) seen[idx] = true;
    }
    return true;
}

// 0 = fehlt, 1 = gelesen, -1 = zu lang. Liest aus der zuletzt geladenen Sektion.
int ReadKey(const wchar_t* secBuf, const wchar_t* key, wchar_t* out, int cap) {
    for (const wchar_t* p = secBuf; *p; p += wcslen(p) + 1) {
        wchar_t k[64];
        const wchar_t* value = nullptr;
        if (SplitLine(p, k, 64, value) != 1 || !StrIEq(k, key)) continue;
        wchar_t raw[512];
        if (StrLen(value) >= 511) { out[0] = 0; return -1; }
        StrCopy(raw, 512, value);
        CleanValue(raw);
        if (StrLen(raw) >= cap) { out[0] = 0; return -1; }
        StrCopy(out, static_cast<SizeT>(cap), raw);
        return 1;
    }
    out[0] = 0;
    return 0;
}

} // namespace

int AddTunnel(Config& c, const wchar_t* name) {
    for (int i = 0; i < c.tunnelCount; ++i)
        if (StrIEq(c.tunnels[i], name)) return i;
    if (c.tunnelCount >= kMaxTunnels) return -2;
    StrCopy(c.tunnels[c.tunnelCount], kNameLen, name);
    return c.tunnelCount++;
}

bool LoadConfig(const wchar_t* path, Config& c, wchar_t* err, size_t errCap) {
    ResetConfig(c);
    err[0] = 0;

    // Absoluten Pfad aufloesen: GetPrivateProfile* sucht blosse Dateinamen sonst in %SystemRoot%.
    wchar_t fullPath[MAX_PATH];
    const DWORD fp = GetFullPathNameW(path, MAX_PATH, fullPath, nullptr);
    if (!fp || fp >= MAX_PATH) {
        FormatBuf(err, errCap, T(L"%ls nicht gefunden (Fehler %lu)."), path, fp ? ERROR_FILENAME_EXCED_RANGE : GetLastError());
        return false;
    }

    // Lesbarkeit pruefen: die Profile-API meldet fehlenden Zugriff nicht.
    HANDLE f = CreateFileW(fullPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (e == ERROR_ACCESS_DENIED) FormatBuf(err, errCap, T(L"Kein Lesezugriff auf %ls (als Administrator ausführen)."), fullPath);
        else FormatBuf(err, errCap, T(L"%ls nicht gefunden (Fehler %lu)."), fullPath, e);
        return false;
    }
    unsigned char bom[3] = {};
    DWORD bomRead = 0;
    const BOOL gotBom = ReadFile(f, bom, sizeof bom, &bomRead, nullptr);
    CloseHandle(f);
    if (gotBom && bomRead >= 3 && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF) {
        FormatBuf(err, errCap, T(L"config.ini ist als UTF-8 mit BOM gespeichert. Bitte als UTF-16 LE speichern."));
        return false;
    }

    HANDLE heap = GetProcessHeap();
    wchar_t* secBuf = static_cast<wchar_t*>(HeapAlloc(heap, 0, kSecBufChars * sizeof(wchar_t)));
    wchar_t* names = static_cast<wchar_t*>(HeapAlloc(heap, 0, kNamesBufChars * sizeof(wchar_t)));
    if (!secBuf || !names) {
        if (secBuf) HeapFree(heap, 0, secBuf);
        if (names) HeapFree(heap, 0, names);
        FormatBuf(err, errCap, T(L"Nicht genug Speicher."));
        return false;
    }
    auto done = [&](bool ok) {
        HeapFree(heap, 0, secBuf);
        HeapFree(heap, 0, names);
        return ok;
    };

    static const wchar_t* const kGeneralKeys[] = { L"default_tunnel", L"debounce_ms", L"no_network", L"captive_portal",
                                                   L"health_check", L"fallback_tunnel", L"leak_protection" };
    static const wchar_t* const kRuleKeys[] = { L"type", L"ssid", L"bssid", L"gateway_mac", L"dns_suffix", L"tunnel" };

    if (!LoadSection(fullPath, L"general", secBuf, err, errCap) ||
        !CheckKeys(L"general", secBuf, kGeneralKeys, static_cast<int>(_countof(kGeneralKeys)), err, errCap))
        return done(false);
    wchar_t v[kDnsLen];
    int r = ReadKey(secBuf, L"default_tunnel", v, kNameLen);
    if (r != 1 || !IsValidTunnelName(v)) {
        FormatBuf(err, errCap, T(L"[general] default_tunnel fehlt oder ist ungültig (A-Z a-z 0-9 _ = + . -, max. 32 Zeichen, nicht «none»)."));
        return done(false);
    }
    c.defaultTunnel = AddTunnel(c, v);
    if ((r = ReadKey(secBuf, L"debounce_ms", v, 16)) != 0) {
        unsigned ms = 0;
        if (r < 0 || !ParseUInt(v, ms) || ms < kDebounceMinMs || ms > kDebounceMaxMs) {
            FormatBuf(err, errCap, T(L"[general] debounce_ms muss zwischen 500 und 10000 liegen."));
            return done(false);
        }
        c.debounceMs = ms;
    }
    if ((r = ReadKey(secBuf, L"no_network", v, 8)) != 0) {
        if (r > 0 && StrIEq(v, L"on")) c.noNetworkOn = true;
        else if (r < 0 || !StrIEq(v, L"off")) { FormatBuf(err, errCap, T(L"[general] no_network: on oder off.")); return done(false); }
    }
    if ((r = ReadKey(secBuf, L"captive_portal", v, 8)) != 0) {
        if (r > 0 && StrIEq(v, L"ignore")) c.captiveWait = false;
        else if (r > 0 && StrIEq(v, L"wait")) c.captiveWait = true;
        else { FormatBuf(err, errCap, T(L"[general] captive_portal: wait oder ignore.")); return done(false); }
    }
    if ((r = ReadKey(secBuf, L"health_check", v, 8)) != 0) {
        if (r > 0 && StrIEq(v, L"on")) c.healthCheck = true;
        else if (r > 0 && StrIEq(v, L"off")) c.healthCheck = false;
        else { FormatBuf(err, errCap, T(L"[general] health_check: on oder off.")); return done(false); }
    }
    // Ersatztunnel: leer oder "none" = keiner. Ob er installiert ist, prueft wgas check (wie bei Regeln).
    if ((r = ReadKey(secBuf, L"fallback_tunnel", v, kNameLen)) != 0 && !(r > 0 && (!v[0] || StrIEq(v, L"none")))) {
        if (r < 0 || !IsValidTunnelName(v)) {
            FormatBuf(err, errCap, T(L"[general] fallback_tunnel: ungültiger Tunnelname (A-Z a-z 0-9 _ = + . -, max. 32 Zeichen) oder none."));
            return done(false);
        }
        c.fallbackTunnel = AddTunnel(c, v);
        if (c.fallbackTunnel < 0) { FormatBuf(err, errCap, T(L"Mehr als %d Tunnel."), kMaxTunnels); return done(false); }
    }
    // Schutz vor Datenlecks
    if ((r = ReadKey(secBuf, L"leak_protection", v, 16)) != 0) {
        if (r > 0 && StrIEq(v, L"switching")) c.leakMode = LeakMode::Switching;
        else if (r > 0 && StrIEq(v, L"strict")) c.leakMode = LeakMode::Strict;
        else if (r > 0 && StrIEq(v, L"off")) c.leakMode = LeakMode::Off;
        else { FormatBuf(err, errCap, T(L"[general] leak_protection: switching, strict oder off.")); return done(false); }
    }

    const DWORD n = GetPrivateProfileSectionNamesW(names, kNamesBufChars, fullPath);
    if (n >= kNamesBufChars - 2) { FormatBuf(err, errCap, T(L"Zu viele Sektionen.")); return done(false); }
    if (n == 0) names[0] = names[1] = 0;

    bool seenGeneral = false;
    for (const wchar_t* sec = names; *sec; sec += wcslen(sec) + 1) {
        if (StrIEq(sec, L"general")) {
            if (seenGeneral) { FormatBuf(err, errCap, T(L"Doppelte Sektion [%ls]."), sec); return done(false); }
            seenGeneral = true;
            continue;
        }
        if (!StartsWithI(sec, L"network.")) {
            FormatBuf(err, errCap, T(L"Unbekannte Sektion [%ls] (erlaubt: [general], [network.<name>])."), sec);
            return done(false);
        }
        const wchar_t* rname = sec + 8;
        if (!IsValidRuleName(rname)) { FormatBuf(err, errCap, T(L"Ungültiger Regelname [%ls]."), sec); return done(false); }
        for (int i = 0; i < c.ruleCount; ++i) {
            if (StrIEq(c.rules[i].name, rname)) {
                FormatBuf(err, errCap, T(L"Doppelte Sektion [%ls]."), sec);
                return done(false);
            }
        }
        if (c.ruleCount >= kMaxRules) { FormatBuf(err, errCap, T(L"Mehr als %d Regeln."), kMaxRules); return done(false); }
        if (!LoadSection(fullPath, sec, secBuf, err, errCap) ||
            !CheckKeys(sec, secBuf, kRuleKeys, 6, err, errCap))
            return done(false);

        Rule& rule = c.rules[c.ruleCount];
        ZeroBytes(&rule, sizeof rule);
        StrCopy(rule.name, kRuleLen, rname);
        rule.tunnel = kNoTunnel;

        if ((r = ReadKey(secBuf, L"type", v, 16)) != 0) {
            if (r < 0 || !ParseKind(v, rule.kind)) { FormatBuf(err, errCap, T(L"[%ls] type: ethernet, wifi, mobile oder other."), sec); return done(false); }
            rule.hasKind = true;
        }
        if ((r = ReadKey(secBuf, L"gateway_mac", v, 32)) != 0) {
            if (r < 0 || !ParseMac(v, rule.gwMac) || MacIsZero(rule.gwMac)) {
                FormatBuf(err, errCap, T(L"[%ls] gateway_mac: Format 00:11:22:33:44:55."), sec);
                return done(false);
            }
            rule.hasMac = true;
        }
        if ((r = ReadKey(secBuf, L"bssid", v, 32)) != 0) {
            if (r < 0 || !ParseMac(v, rule.bssid) || MacIsZero(rule.bssid)) {
                FormatBuf(err, errCap, T(L"[%ls] bssid: Format 00:11:22:33:44:55."), sec);
                return done(false);
            }
            rule.hasBssid = true;
        }
        r = ReadKey(secBuf, L"dns_suffix", v, kDnsLen);
        if (r < 0 || (r > 0 && v[0])) {
            if (r < 0 || !IsValidDnsSuffix(v)) { FormatBuf(err, errCap, T(L"[%ls] dns_suffix ungültig (A-Z a-z 0-9 . -)."), sec); return done(false); }
            StrCopy(rule.dnsSuffix, kDnsLen, v);
            rule.hasDns = true;
        }
        r = ReadKey(secBuf, L"ssid", v, kSsidLen);
        if (r < 0 || (r > 0 && v[0])) {
            const int utf8 = r > 0 ? WideCharToMultiByte(CP_UTF8, 0, v, -1, nullptr, 0, nullptr, nullptr) : 0;
            if (r < 0 || utf8 <= 1 || utf8 - 1 > 32) { FormatBuf(err, errCap, T(L"[%ls] ssid: 1-32 Byte."), sec); return done(false); }
            StrCopy(rule.ssid, kSsidLen, v);
            rule.hasSsid = true;
        }
        if (ReadKey(secBuf, L"tunnel", v, kNameLen) != 1) {
            FormatBuf(err, errCap, T(L"[%ls] tunnel fehlt (Tunnelname oder none)."), sec);
            return done(false);
        }
        if (!StrIEq(v, L"none")) {
            if (!IsValidTunnelName(v)) { FormatBuf(err, errCap, T(L"[%ls] tunnel: ungültiger Name."), sec); return done(false); }
            rule.tunnel = AddTunnel(c, v);
            if (rule.tunnel < 0) { FormatBuf(err, errCap, T(L"Mehr als %d Tunnel."), kMaxTunnels); return done(false); }
        }
        if (!RuleStrongEnough(rule)) {
            FormatBuf(err, errCap,
                      rule.tunnel == kNoTunnel
                          ? T(L"[%ls] tunnel = none braucht gateway_mac UND dns_suffix, ssid oder bssid (eine SSID allein ist fälschbar).")
                          : T(L"[%ls] braucht mindestens ein Merkmal (type, ssid, bssid, gateway_mac, dns_suffix)."),
                      sec);
            return done(false);
        }
        ++c.ruleCount;
    }
    return done(true);
}

bool BuildFailsafeConfig(Config& c) {
    ResetConfig(c);
    wchar_t name[kNameLen];
    if (!RegReadFailsafe(name, kNameLen)) return false;
    c.defaultTunnel = AddTunnel(c, name);
    return c.defaultTunnel >= 0;
}

namespace {
// Wert fuer config.ini: in "..." setzen, wenn noetig. false, wenn nicht darstellbar.
bool AppendValue(wchar_t* out, size_t cap, const wchar_t* key, const wchar_t* v) {
    bool quote = v[0] == L' ' || (v[0] && v[StrLen(v) - 1] == L' ');
    for (const wchar_t* p = v; *p; ++p) {
        if (*p == L'"' || *p < 0x20) return false;
        if (*p == L';' || *p == L'#') quote = true;
    }
    if (quote) Appendf(out, cap, L"%ls = \"%ls\"\r\n", key, v);
    else       Appendf(out, cap, L"%ls = %ls\r\n", key, v);
    return true;
}
} // namespace

bool WriteConfigText(const Config& c, wchar_t* out, size_t cap) {
    out[0] = 0;
    if (c.defaultTunnel < 0 || c.defaultTunnel >= c.tunnelCount) return false;
    Appendf(out, cap,
            L"; WG-AutoSwitch configuration (written by WG-AutoSwitch)\r\n; Features of the current network: wgas check   Apply: wgas reload\r\n\r\n[general]\r\ndefault_tunnel = %ls\r\ndebounce_ms = %u\r\nno_network = %ls\r\ncaptive_portal = %ls\r\n",
            c.tunnels[c.defaultTunnel], c.debounceMs, c.noNetworkOn ? L"on" : L"off",
            c.captiveWait ? L"wait" : L"ignore");
    // Neue Schluessel nur abweichend von der Voreinstellung schreiben (aeltere Versionen lehnen sie ab).
    if (!c.healthCheck) Appendf(out, cap, L"health_check = off\r\n");
    if (c.fallbackTunnel != kNoTunnel) {
        if (c.fallbackTunnel < 0 || c.fallbackTunnel >= c.tunnelCount) return false;
        Appendf(out, cap, L"fallback_tunnel = %ls\r\n", c.tunnels[c.fallbackTunnel]);
    }
    if (c.leakMode == LeakMode::Off) Appendf(out, cap, L"leak_protection = off\r\n");
    else if (c.leakMode == LeakMode::Strict) Appendf(out, cap, L"leak_protection = strict\r\n");
    else if (c.leakMode != LeakMode::Switching) return false;
    for (int i = 0; i < c.ruleCount; ++i) {
        const Rule& r = c.rules[i];
        if (!IsValidRuleName(r.name)) return false;
        if (r.tunnel != kNoTunnel && (r.tunnel < 0 || r.tunnel >= c.tunnelCount)) return false;
        if (r.hasDns && !IsValidDnsSuffix(r.dnsSuffix)) return false;
        Appendf(out, cap, L"\r\n[network.%ls]\r\n", r.name);
        if (r.hasKind) Appendf(out, cap, L"type = %ls\r\n", KindKey(r.kind));
        if (r.hasSsid && !AppendValue(out, cap, L"ssid", r.ssid)) return false;
        wchar_t mac[24];
        if (r.hasBssid) { MacToStr(r.bssid, mac, _countof(mac)); Appendf(out, cap, L"bssid = %ls\r\n", mac); }
        if (r.hasMac)   { MacToStr(r.gwMac, mac, _countof(mac)); Appendf(out, cap, L"gateway_mac = %ls\r\n", mac); }
        if (r.hasDns) Appendf(out, cap, L"dns_suffix = %ls\r\n", r.dnsSuffix);
        Appendf(out, cap, L"tunnel = %ls\r\n", r.tunnel == kNoTunnel ? L"none" : c.tunnels[r.tunnel]);
    }
    return wcslen(out) + 2 < cap;   // sonst abgeschnitten
}

bool WriteUtf16File(const wchar_t* path, const wchar_t* text, bool createNew) {
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, nullptr, createNew ? CREATE_NEW : CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    const wchar_t bom = 0xFEFF;   // UTF-16 LE: so liest die Profile-API Umlaute korrekt
    const DWORD bytes = static_cast<DWORD>(wcslen(text) * sizeof(wchar_t));
    DWORD w1 = 0, w2 = 0;
    const bool ok = WriteFile(f, &bom, sizeof bom, &w1, nullptr) && w1 == sizeof bom &&
                    (bytes == 0 || (WriteFile(f, text, bytes, &w2, nullptr) && w2 == bytes)) &&
                    FlushFileBuffers(f) != FALSE;
    CloseHandle(f);
    return ok;
}

// =====================================================================================
// Dateirechte
// =====================================================================================

namespace {
bool IsTrustedSid(PSID sid) {
    if (IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) return true;
    PSID ti = nullptr;
    bool eq = false;
    if (ConvertStringSidToSidW(kTrustedInstallerSid, &ti)) {
        eq = EqualSid(sid, ti) != FALSE;
        LocalFree(ti);
    }
    return eq;
}
} // namespace

bool IsReparsePoint(const wchar_t* path) {
    const DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

// Sicher = kein Reparse-Point, Besitzer ist SYSTEM/Administratoren/TrustedInstaller und nur diese duerfen schreiben.
bool IsSecureObject(const wchar_t* path) {
    HANDLE h = CreateFileW(path, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    FILE_BASIC_INFO bi;
    ZeroMemory(&bi, sizeof bi);
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof bi) ||
        (bi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        CloseHandle(h);
        return false;
    }
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD se = GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                     &owner, nullptr, &dacl, nullptr, &sd);
    CloseHandle(h);
    if (se != ERROR_SUCCESS) return false;
    bool ok = owner && dacl && IsTrustedSid(owner);
    const ACCESS_MASK kWrite = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                               FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    for (DWORD i = 0; ok && i < dacl->AceCount; ++i) {
        ACE_HEADER* ah = nullptr;
        if (!GetAce(dacl, i, reinterpret_cast<LPVOID*>(&ah))) { ok = false; break; }
        if (ah->AceFlags & INHERIT_ONLY_ACE) continue;
        if (ah->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (ah->AceType != ACCESS_ALLOWED_ACE_TYPE) { ok = false; break; }
        ACCESS_ALLOWED_ACE* a = reinterpret_cast<ACCESS_ALLOWED_ACE*>(ah);
        if ((a->Mask & kWrite) && !IsTrustedSid(reinterpret_cast<PSID>(&a->SidStart))) ok = false;
    }
    LocalFree(sd);
    return ok;
}

bool ConfigIsSecure(const Paths& p, wchar_t* err, size_t errCap) {
    if (!IsSecureObject(p.dataDir) || !IsSecureObject(p.cfg)) {
        FormatBuf(err, errCap, T(L"Unsichere Dateirechte auf %ls (andere als SYSTEM/Administratoren dürfen schreiben). Bitte Datei prüfen und als Administrator mit «wgas setconfig <Datei>» neu übernehmen; das setzt auch die Rechte neu."), p.cfg);
        return false;
    }
    return true;
}

namespace {
bool ApplySddlHandle(HANDLE h, const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) return false;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    PSID owner = nullptr;
    DWORD err = ERROR_INVALID_PARAMETER;
    if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) &&
        GetSecurityDescriptorOwner(sd, &owner, &defaulted)) {
        err = SetSecurityInfo(h, SE_FILE_OBJECT,
                              OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
                                  PROTECTED_DACL_SECURITY_INFORMATION,
                              owner, nullptr, dacl, nullptr);
    }
    LocalFree(sd);
    if (err != ERROR_SUCCESS) { SetLastError(err); return false; }
    return true;
}
} // namespace

bool ApplySddl(const wchar_t* path, const wchar_t* sddl) {
    HANDLE h = CreateFileW(path, READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    FILE_BASIC_INFO bi;
    ZeroMemory(&bi, sizeof bi);
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof bi) ||
        (bi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        CloseHandle(h);
        SetLastError(ERROR_ACCESS_DENIED);
        return false;
    }
    const bool ok = ApplySddlHandle(h, sddl);
    const DWORD e = ok ? NO_ERROR : GetLastError();
    CloseHandle(h);
    if (!ok) SetLastError(e);
    return ok;
}

bool CreateSecureDir(const wchar_t* path, const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) return false;
    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof sa);
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = sd;
    const BOOL created = CreateDirectoryW(path, &sa);
    const DWORD ce = created ? NO_ERROR : GetLastError();
    LocalFree(sd);
    if (!created && ce != ERROR_ALREADY_EXISTS) { SetLastError(ce); return false; }
    HANDLE h = CreateFileW(path, READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    FILE_BASIC_INFO bi;
    ZeroMemory(&bi, sizeof bi);
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof bi) ||
        !(bi.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (bi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        CloseHandle(h);
        SetLastError(ERROR_ACCESS_DENIED);
        return false;
    }
    // Bereits vorhandener Ordner darf keinem unpriviligierten Konto gehoeren (Schutz vor Vorab-Anlage).
    if (!created) {
        PSID owner = nullptr;
        PSECURITY_DESCRIPTOR curSd = nullptr;
        const DWORD se = GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                                         &owner, nullptr, nullptr, nullptr, &curSd);
        const bool trusted = se == ERROR_SUCCESS && owner && IsTrustedSid(owner);
        if (curSd) LocalFree(curSd);
        if (!trusted) {
            CloseHandle(h);
            SetLastError(ERROR_ACCESS_DENIED);
            return false;
        }
    }
    const bool ok = ApplySddlHandle(h, sddl);
    const DWORD e = ok ? NO_ERROR : GetLastError();
    CloseHandle(h);
    if (!ok) SetLastError(e);
    return ok;
}

bool IsElevatedAdmin() {
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD cb = sizeof sid;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &cb)) return false;
    BOOL member = FALSE;
    return CheckTokenMembership(nullptr, sid, &member) && member;
}

bool WipeFile(const wchar_t* path) {
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (f != INVALID_HANDLE_VALUE) {
        FILE_BASIC_INFO bi;
        ZeroMemory(&bi, sizeof bi);
        if (GetFileInformationByHandleEx(f, FileBasicInfo, &bi, sizeof bi) &&
            !(bi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            LARGE_INTEGER size;
            if (GetFileSizeEx(f, &size) && size.QuadPart > 0 && size.QuadPart < 1024 * 1024) {
                static const BYTE zero[4096] = {};
                LONGLONG left = size.QuadPart;
                DWORD w = 0;
                while (left > 0) {
                    const DWORD chunk = static_cast<DWORD>(left > 4096 ? 4096 : left);
                    if (!WriteFile(f, zero, chunk, &w, nullptr) || w != chunk) break;
                    left -= chunk;
                }
                FlushFileBuffers(f);
            }
        }
        CloseHandle(f);
    }
    if (DeleteFileW(path)) return true;
    const DWORD e = GetLastError();
    return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND;
}

bool ProtectTunnelData(const BYTE* plain, DWORD plainLen, const wchar_t* tunnelName, BYTE*& out, DWORD& outLen) {
    out = nullptr;
    outLen = 0;
    if (!plain || plainLen == 0 || !tunnelName || !tunnelName[0]) { SetLastError(ERROR_INVALID_PARAMETER); return false; }
    DATA_BLOB in = { plainLen, const_cast<BYTE*>(plain) };
    DATA_BLOB blob = {};
    // CRYPTPROTECT_LOCAL_MACHINE: wgas import laeuft als Admin, WireGuardTunnel$* liest als LocalSystem.
    // szDataDescr = tunnelName: WireGuard fuer Windows prueft diesen Namen beim Entschluesseln.
    if (!CryptProtectData(&in, tunnelName, nullptr, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &blob))
        return false;
    out = blob.pbData;
    outLen = blob.cbData;
    return true;
}

bool UnprotectTunnelData(const BYTE* enc, DWORD encLen, const wchar_t* tunnelName, BYTE*& out, DWORD& outLen) {
    out = nullptr;
    outLen = 0;
    if (!enc || encLen == 0 || !tunnelName || !tunnelName[0]) { SetLastError(ERROR_INVALID_PARAMETER); return false; }
    DATA_BLOB in = { encLen, const_cast<BYTE*>(enc) };
    DATA_BLOB blob = {};
    LPWSTR descr = nullptr;
    if (!CryptUnprotectData(&in, &descr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &blob))
        return false;
    const bool nameOk = descr && wcscmp(descr, tunnelName) == 0;
    if (descr) LocalFree(descr);
    if (!nameOk) {
        if (blob.pbData) { SecureZeroMemory(blob.pbData, blob.cbData); LocalFree(blob.pbData); }
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    out = blob.pbData;
    outLen = blob.cbData;
    return true;
}

DWORD RunProcessWait(const wchar_t* exe, wchar_t* cmd, DWORD timeoutMs, bool terminateOnTimeout, bool* started) {
    if (started) *started = false;
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(exe, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return GetLastError();
    if (started) *started = true;
    DWORD code = ERROR_TIMEOUT;
    if (WaitForSingleObject(pi.hProcess, timeoutMs) == WAIT_OBJECT_0) {
        if (!GetExitCodeProcess(pi.hProcess, &code)) code = GetLastError();
    } else if (terminateOnTimeout) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

bool ReadSmallFile(const wchar_t* path, DWORD maxBytes, bool strict, BYTE*& out, DWORD& outLen) {
    out = nullptr;
    outLen = 0;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           strict ? FILE_FLAG_OPEN_REPARSE_POINT : 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION fi;
    ZeroMemory(&fi, sizeof fi);
    DWORD err = NO_ERROR;
    if (!GetFileInformationByHandle(f, &fi)) err = GetLastError();
    else if ((fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
             (strict && ((fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || fi.nNumberOfLinks != 1)))
        err = ERROR_ACCESS_DENIED;
    else if (fi.nFileSizeHigh != 0 || fi.nFileSizeLow == 0 || fi.nFileSizeLow > maxBytes)
        err = ERROR_INVALID_DATA;
    BYTE* buf = nullptr;
    if (err == NO_ERROR) {
        buf = static_cast<BYTE*>(LocalAlloc(LMEM_FIXED, fi.nFileSizeLow));
        if (!buf) err = ERROR_NOT_ENOUGH_MEMORY;
    }
    DWORD got = 0;
    if (err == NO_ERROR) {
        if (!ReadFile(f, buf, fi.nFileSizeLow, &got, nullptr)) err = GetLastError();
        else if (got != fi.nFileSizeLow) err = ERROR_READ_FAULT;
    }
    CloseHandle(f);
    if (err != NO_ERROR) {
        if (buf) {
            SecureZeroMemory(buf, fi.nFileSizeLow);
            LocalFree(buf);
        }
        SetLastError(err);
        return false;
    }
    out = buf;
    outLen = got;
    return true;
}

bool TunnelFilePath(const Paths& p, const wchar_t* name, bool dpapi, wchar_t* out, size_t cap) {
    if (!name || !IsValidTunnelName(name)) { SetLastError(ERROR_INVALID_NAME); return false; }
    if (!FormatExact(out, cap, L"%ls\\%ls%ls", p.tunDir, name, dpapi ? kDpapiSuffix : kPlainSuffix)) {
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return false;
    }
    return true;
}

bool ReadTunnelConfig(const Paths& p, const wchar_t* name, BYTE*& out, DWORD& outLen) {
    out = nullptr;
    outLen = 0;
    wchar_t path[MAX_PATH];
    if (!TunnelFilePath(p, name, true, path, MAX_PATH)) return false;
    BYTE* enc = nullptr;
    DWORD encLen = 0;
    if (ReadSmallFile(path, kMaxTunnelFileBytes, true, enc, encLen)) {
        const bool ok = UnprotectTunnelData(enc, encLen, name, out, outLen);
        const DWORD e = ok ? NO_ERROR : GetLastError();
        SecureZeroMemory(enc, encLen);
        LocalFree(enc);
        if (!ok) SetLastError(e != NO_ERROR ? e : ERROR_INVALID_DATA);
        return ok;
    }
    DWORD e = GetLastError();
    if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND) { SetLastError(e); return false; }
    // Altbestand (<= 1.5.2): Klartext
    if (!TunnelFilePath(p, name, false, path, MAX_PATH)) return false;
    if (ReadSmallFile(path, kMaxTunnelBytes, true, out, outLen)) return true;
    e = GetLastError();
    SetLastError(e == ERROR_PATH_NOT_FOUND ? ERROR_FILE_NOT_FOUND : e);
    return false;
}

bool TunnelConfigExists(const Paths& p, const wchar_t* name) {
    wchar_t path[MAX_PATH];
    return (TunnelFilePath(p, name, true, path, MAX_PATH) && FileExists(path)) ||
           (TunnelFilePath(p, name, false, path, MAX_PATH) && FileExists(path));
}

bool GetServiceSidString(wchar_t* out, size_t cap) {
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD cbSid = sizeof sid;
    wchar_t dom[256];
    DWORD cchDom = static_cast<DWORD>(_countof(dom));
    SID_NAME_USE use;
    if (!LookupAccountNameW(nullptr, kSvcAccount, sid, &cbSid, dom, &cchDom, &use)) return false;
    LPWSTR s = nullptr;
    if (!ConvertSidToStringSidW(sid, &s)) return false;
    const bool ok = FormatExact(out, cap, L"%ls", s);
    LocalFree(s);
    return ok;
}

// Datenordner: SYSTEM + Admins Vollzugriff, Dienstkonto nur Lesen.
// Tunnelordner (private Schluessel): nur SYSTEM + Admins.
bool SecureDataDir(const Paths& p, const wchar_t* svcSid) {
    wchar_t sddl[256];
    if (!svcSid || !svcSid[0] || !AdminSddl(true, svcSid, sddl, _countof(sddl))) return false;
    bool ok = ApplySddl(p.dataDir, sddl);
    if (FileExists(p.cfg))
        ok = AdminSddl(false, svcSid, sddl, _countof(sddl)) && ApplySddl(p.cfg, sddl) && ok;
    ok = ApplySddl(p.tunDir, kSddlAdminDir) && ok;
    return ok;
}

bool AdminSddl(bool dir, const wchar_t* svcSid, wchar_t* out, size_t cap) {
    if (svcSid && svcSid[0])
        return FormatExact(out, cap, dir ? kSddlAdminDirSvcRead : kSddlAdminFileSvcRead, svcSid);
    return FormatExact(out, cap, L"%ls", dir ? kSddlAdminDir : kSddlAdminFile);
}

// =====================================================================================
// Netzmerkmale
// =====================================================================================

namespace {

bool IsManagedAlias(const Config& c, const wchar_t* alias) {
    for (int i = 0; i < c.tunnelCount; ++i)
        if (StrIEq(c.tunnels[i], alias)) return true;
    return false;
}

bool GatewayMac(const NET_LUID& luid, const SOCKADDR* sa, unsigned char mac[6], bool resolve) {
    if (!sa || (sa->sa_family != AF_INET && sa->sa_family != AF_INET6)) return false;
    MIB_IPNET_ROW2 row;
    for (int attempt = 0; attempt < (resolve ? 2 : 1); ++attempt) {
        ZeroMemory(&row, sizeof row);
        row.InterfaceLuid = luid;
        if (sa->sa_family == AF_INET) row.Address.Ipv4 = *reinterpret_cast<const SOCKADDR_IN*>(sa);
        else                          row.Address.Ipv6 = *reinterpret_cast<const SOCKADDR_IN6*>(sa);
        // 1. Nachbar-Cache lesen (kein Netzverkehr), 2. nur falls leer: aktiv aufloesen (ARP/ND).
        const DWORD rc = attempt == 0 ? GetIpNetEntry2(&row) : ResolveIpNetEntry2(&row, nullptr);
        if (rc == NO_ERROR && row.PhysicalAddressLength == 6 && row.State > NlnsIncomplete &&
            !MacIsZero(row.PhysicalAddress)) {
            memcpy(mac, row.PhysicalAddress, 6);
            return true;
        }
    }
    return false;
}

// SSID und BSSID sind optional: Unter Windows 11 24H2+ kann die WLAN-API ohne
// Standortfreigabe leer bleiben.
void QueryWlan(HANDLE& wlan, const NET_LUID& luid, IfInfo& f) {
    GUID guid;
    if (ConvertInterfaceLuidToGuid(&luid, &guid) != NO_ERROR) return;
    if (!wlan) {
        DWORD ver = 0;
        if (WlanOpenHandle(2, nullptr, &ver, &wlan) != ERROR_SUCCESS) { wlan = nullptr; return; }
    }
    DWORD size = 0;
    PWLAN_CONNECTION_ATTRIBUTES ca = nullptr;
    WLAN_OPCODE_VALUE_TYPE vt;
    if (WlanQueryInterface(wlan, &guid, wlan_intf_opcode_current_connection, nullptr, &size,
                           reinterpret_cast<PVOID*>(&ca), &vt) != ERROR_SUCCESS || !ca)
        return;
    if (ca->isState == wlan_interface_state_connected) {
        const DOT11_SSID& s = ca->wlanAssociationAttributes.dot11Ssid;
        const int len = static_cast<int>(s.uSSIDLength > 32 ? 32 : s.uSSIDLength);
        const LPCCH raw = reinterpret_cast<LPCCH>(s.ucSSID);
        // Nur gueltiges UTF-8 taugt zum Vergleich: ungueltige Bytes wuerden zu U+FFFD, sodass z. B. "Caf\xE9"
        // und "Caf\xE8" gleich aussaehen. Dann nur eine Anzeige behalten (ssidLossy), hasSsid bleibt false.
        int n = len ? MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw, len, f.ssid, kSsidLen - 1) : 0;
        if (n > 0) {
            f.ssid[n] = 0;
            f.hasSsid = true;
        } else if (len) {
            n = MultiByteToWideChar(CP_UTF8, 0, raw, len, f.ssid, kSsidLen - 1);
            f.ssid[n > 0 ? n : 0] = 0;
            f.ssidLossy = n > 0;
        }
        const unsigned char* b = ca->wlanAssociationAttributes.dot11Bssid;
        if (!MacIsZero(b)) { memcpy(f.bssid, b, 6); f.hasBssid = true; }
    }
    WlanFreeMemory(ca);
}

} // namespace

bool CollectInterfaces(const Config* cfg, Snapshot& s, bool resolveMac) {
    s.ok = false;
    s.n = 0;
    // Kein GAA_FLAG_SKIP_DNS_SERVER: damit bleibt DnsSuffix leer, wenn das Netz den Suffix nur per
    // IPv6-Router-Advertisement (DNSSL, RFC 8106) statt per DHCPv4-Option 15 verteilt.
    const ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    HANDLE heap = GetProcessHeap();
    ULONG size = 24 * 1024;
    IP_ADAPTER_ADDRESSES* buf = nullptr;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int i = 0; i < 3 && rc == ERROR_BUFFER_OVERFLOW; ++i) {
        if (buf) HeapFree(heap, 0, buf);
        buf = static_cast<IP_ADAPTER_ADDRESSES*>(HeapAlloc(heap, 0, size));
        if (!buf) return false;
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, buf, &size);
    }
    if (rc == ERROR_NO_DATA) { HeapFree(heap, 0, buf); s.ok = true; return true; }
    if (rc != NO_ERROR) { HeapFree(heap, 0, buf); return false; }

    HANDLE wlan = nullptr;
    for (IP_ADAPTER_ADDRESSES* a = buf; a && s.n < kMaxIfs; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfType == IF_TYPE_TUNNEL) continue;
        if (!a->FirstGatewayAddress) continue;
        if (a->Description && ContainsI(a->Description, L"WireGuard")) continue;  // eigene Tunnel-Adapter sind kein Netz
        if (cfg && a->FriendlyName && IsManagedAlias(*cfg, a->FriendlyName)) continue;

        IfInfo& f = s.ifs[s.n];
        ZeroBytes(&f, sizeof f);
        switch (a->IfType) {
        case IF_TYPE_ETHERNET_CSMACD: f.kind = IfKind::Ethernet; break;
        case IF_TYPE_IEEE80211:       f.kind = IfKind::Wifi;     break;
        case IF_TYPE_WWANPP:
        case IF_TYPE_WWANPP2:         f.kind = IfKind::Mobile;   break;
        default:                      f.kind = IfKind::Other;    break;
        }
        StrCopy(f.alias, kAliasLen, a->FriendlyName ? a->FriendlyName : L"?");
        StrCopy(f.dnsSuffix, kDnsLen, a->DnsSuffix ? a->DnsSuffix : L"");
        // IPv4-Gateway bevorzugen; schlaegt ARP fehl, uebrige Gateways (IPv6) versuchen.
        // Mobilfunk-/Point-to-Point-Adapter ohne 6-Byte-MAC ueberspringen (vermeidet ARP-Timeouts).
        if (f.kind != IfKind::Mobile && a->PhysicalAddressLength == 6) {
            for (int pass = 0; pass < 2 && !f.hasMac; ++pass) {
                for (const IP_ADAPTER_GATEWAY_ADDRESS_LH* g = a->FirstGatewayAddress; g && !f.hasMac; g = g->Next) {
                    if (!g->Address.lpSockaddr) continue;
                    const bool isV4 = g->Address.lpSockaddr->sa_family == AF_INET;
                    if ((pass == 0) == isV4) f.hasMac = GatewayMac(a->Luid, g->Address.lpSockaddr, f.gwMac, resolveMac);
                }
            }
        }
        if (f.kind == IfKind::Wifi) QueryWlan(wlan, a->Luid, f);
        ++s.n;
    }
    if (wlan) WlanCloseHandle(wlan, nullptr);
    HeapFree(heap, 0, buf);
    s.ok = true;
    return true;
}

Connectivity QueryConnectivity() {
    NL_NETWORK_CONNECTIVITY_HINT h;
    ZeroMemory(&h, sizeof h);
    if (GetNetworkConnectivityHint(&h) != NO_ERROR) return Connectivity::Unknown;
    switch (h.ConnectivityLevel) {
    case NetworkConnectivityLevelHintNone:                      return Connectivity::None;
    case NetworkConnectivityLevelHintLocalAccess:               return Connectivity::Local;
    case NetworkConnectivityLevelHintInternetAccess:            return Connectivity::Internet;
    case NetworkConnectivityLevelHintConstrainedInternetAccess: return Connectivity::Constrained;
    default:                                                    return Connectivity::Unknown;
    }
}

// =====================================================================================
// Tunnel-Dienste
// =====================================================================================

void TunnelSvcName(const wchar_t* tunnel, wchar_t* out, size_t cap) {
    FormatBuf(out, cap, L"%ls%ls", kTunnelPrefix, tunnel);
}

namespace {
TState StateOf(DWORD s) {
    switch (s) {
    case SERVICE_STOPPED:       return TState::Stopped;
    case SERVICE_START_PENDING: return TState::StartPending;
    case SERVICE_STOP_PENDING:  return TState::StopPending;
    default:                    return TState::Running;
    }
}
} // namespace

TState QueryTunnel(SC_HANDLE scm, const wchar_t* tunnel) {
    wchar_t name[64];
    TunnelSvcName(tunnel, name, _countof(name));
    SC_HANDLE h = OpenServiceW(scm, name, SERVICE_QUERY_STATUS);
    if (!h) return GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST ? TState::Missing : TState::Error;
    SERVICE_STATUS ss;
    const BOOL ok = QueryServiceStatus(h, &ss);
    CloseServiceHandle(h);
    return ok ? StateOf(ss.dwCurrentState) : TState::Error;
}

// Kurzes, begrenztes Warten nur waehrend eines Umschaltvorgangs (nie im Leerlauf).
bool WaitWhile(SC_HANDLE h, DWORD pendingState, DWORD timeoutMs) {
    SERVICE_STATUS ss;
    for (DWORD waited = 0; waited < timeoutMs; waited += 100) {
        if (!QueryServiceStatus(h, &ss)) return false;
        if (ss.dwCurrentState != pendingState) return true;
        Sleep(100);
    }
    return QueryServiceStatus(h, &ss) && ss.dwCurrentState != pendingState;
}

DWORD StopTunnel(SC_HANDLE scm, const wchar_t* tunnel, DWORD waitMs) {
    wchar_t name[64];
    TunnelSvcName(tunnel, name, _countof(name));
    SC_HANDLE h = OpenServiceW(scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!h) return GetLastError();
    SERVICE_STATUS ss;
    ZeroMemory(&ss, sizeof ss);
    DWORD e = NO_ERROR;
    if (!ControlService(h, SERVICE_CONTROL_STOP, &ss)) {
        e = GetLastError();
        if (e == ERROR_SERVICE_NOT_ACTIVE) {
            e = NO_ERROR;
        } else if (e == ERROR_SERVICE_CANNOT_ACCEPT_CTRL && QueryServiceStatus(h, &ss) &&
                   ss.dwCurrentState == SERVICE_STOP_PENDING) {
            e = WaitWhile(h, SERVICE_STOP_PENDING, waitMs) && QueryServiceStatus(h, &ss) &&
                        ss.dwCurrentState == SERVICE_STOPPED
                    ? NO_ERROR
                    : ERROR_TIMEOUT;
        }
    } else {
        if (!WaitWhile(h, SERVICE_STOP_PENDING, waitMs) || !QueryServiceStatus(h, &ss) ||
            ss.dwCurrentState != SERVICE_STOPPED)
            e = ERROR_TIMEOUT;
    }
    CloseServiceHandle(h);
    return e;
}

DWORD StartTunnel(SC_HANDLE scm, const wchar_t* tunnel) {
    wchar_t name[64];
    TunnelSvcName(tunnel, name, _countof(name));
    SC_HANDLE h = OpenServiceW(scm, name, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!h) return GetLastError();
    if (!WaitWhile(h, SERVICE_STOP_PENDING, kTunnelWaitMs)) {
        CloseServiceHandle(h);
        return ERROR_TIMEOUT;
    }
    DWORD e = NO_ERROR;
    if (!StartServiceW(h, 0, nullptr)) {
        e = GetLastError();
        if (e == ERROR_SERVICE_ALREADY_RUNNING) e = NO_ERROR;
    }
    if (e == NO_ERROR) {
        SERVICE_STATUS ss;
        ZeroMemory(&ss, sizeof ss);
        if (!WaitWhile(h, SERVICE_START_PENDING, kTunnelWaitMs) || !QueryServiceStatus(h, &ss)) {
            e = ERROR_SERVICE_REQUEST_TIMEOUT;
        } else if (ss.dwCurrentState != SERVICE_RUNNING) {
            e = ss.dwWin32ExitCode != NO_ERROR ? ss.dwWin32ExitCode : ERROR_SERVICE_REQUEST_TIMEOUT;
        }
    }
    CloseServiceHandle(h);
    return e;
}

int FindKnown(const KnownTunnels& k, const wchar_t* name) {
    for (int i = 0; i < k.n; ++i)
        if (StrIEq(k.names[i], name)) return i;
    return -1;
}

namespace {
void AddKnown(KnownTunnels& k, const wchar_t* name) {
    if (k.n < kMaxKnown && IsValidTunnelName(name) && FindKnown(k, name) < 0)
        StrCopy(k.names[k.n++], kNameLen, name);
}
} // namespace

bool EnumTunnels(SC_HANDLE scm, const Config* cfg, KnownTunnels& k) {
    k.n = 0;
    if (cfg)
        for (int i = 0; i < cfg->tunnelCount; ++i) AddKnown(k, cfg->tunnels[i]);
    if (!scm) return false;
    HANDLE heap = GetProcessHeap();
    DWORD need = 0, count = 0, resume = 0;
    BYTE probe[8];
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, probe, 0, &need, &count,
                              &resume, nullptr))
        return true;
    if (GetLastError() != ERROR_MORE_DATA || !need) return false;
    DWORD cap = need + 4096;
    BYTE* buf = nullptr;
    BOOL ok = FALSE;
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (buf) HeapFree(heap, 0, buf);
        buf = static_cast<BYTE*>(HeapAlloc(heap, 0, cap));
        if (!buf) return false;
        resume = 0;
        count = 0;
        need = 0;
        ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf, cap, &need,
                                   &count, &resume, nullptr);
        if (ok || GetLastError() != ERROR_MORE_DATA) break;
        cap += need + 4096;
    }
    if (ok) {
        const ENUM_SERVICE_STATUS_PROCESSW* e = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buf);
        const size_t plen = wcslen(kTunnelPrefix);
        for (DWORD i = 0; i < count; ++i)
            if (StartsWithI(e[i].lpServiceName, kTunnelPrefix)) AddKnown(k, e[i].lpServiceName + plen);
    }
    if (buf) HeapFree(heap, 0, buf);
    return ok != FALSE;
}

bool TunnelTraffic(const wchar_t* tunnel, ULONG64& rx, ULONG64& tx, ULONG64* outDiscards) {
    rx = tx = 0;
    if (outDiscards) *outDiscards = 0;
    NET_LUID luid;
    if (ConvertInterfaceAliasToLuid(tunnel, &luid) != NO_ERROR) return false;
    MIB_IF_ROW2 r;
    ZeroMemory(&r, sizeof r);
    r.InterfaceLuid = luid;
    if (GetIfEntry2(&r) != NO_ERROR) return false;
    rx = r.InOctets;
    tx = r.OutOctets;
    if (outDiscards) *outDiscards = r.OutDiscards;
    return true;
}

DWORD ServiceProcessId() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    DWORD pid = 0;
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_QUERY_STATUS);
    if (svc) {
        SERVICE_STATUS_PROCESS ssp;
        DWORD need = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof ssp, &need) &&
            ssp.dwCurrentState == SERVICE_RUNNING)
            pid = ssp.dwProcessId;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return pid;
}

// =====================================================================================
// Named Pipe (Client + Statusmodell)
// =====================================================================================

namespace {
// Aufzaehlungswerte aus der Statusantwort: unbekannte (neuerer Dienst, defekte Antwort) auf einen sicheren Wert.
int StatusEnum(const wchar_t* s, int maxValid, int fallback) {
    const int v = _wtoi(s);
    return v >= 0 && v <= maxValid ? v : fallback;
}
} // namespace

void ParseStatus(wchar_t* rsp, StatusModel& m) {
    m.protoMajor = 0;   // sehr alte Dienste senden V nicht
    m.protoNewer = false;
    m.nIf = m.nTun = 0;
    m.mode[0] = m.manualTunnel[0] = m.cfgErr[0] = m.target[0] = m.why[0] = m.svcVersion[0] = 0;
    m.pausedUntil = 0;
    m.cfgValid = m.captive = m.failsafe = m.conflict = false;
    m.portal = m.captiveExpired = false;
    m.portalLoginLeft = m.portalEndReason = 0;   // aeltere Dienste senden PLOGIN/PLEND nicht
    m.portalEndSeq = 0;
    m.healthSeq = 0;   // aeltere Dienste senden HEALTH/OPT2 nicht
    m.healthEvent = 0;
    m.healthTunnel[0] = 0;
    m.fallbackActive = false;
    m.fallbackFrom[0] = 0;
    m.guardKnown = m.guardActive = m.guardFailed = false;   // aeltere Dienste senden GUARD nicht
    m.guardSeq = 0;
    m.guardEvent = 0;
    m.snapOk = m.tunListOk = true;   // aeltere Dienste senden SNAP/TUNOK nicht
    m.conn = 0;
    ResetConfig(m.cfg);

    wchar_t* line = rsp;
    while (*line) {
        wchar_t* end = line;
        while (*end && *end != L'\n') ++end;
        const bool last = *end == 0;
        *end = 0;
        wchar_t* p = line;
        const wchar_t* tag = NextField(p);
        if (StrEq(tag, L"V")) {
            m.protoMajor = static_cast<unsigned>(wcstoul(NextField(p), nullptr, 10));   // "2" oder "2.1": Hauptversion
            m.protoNewer = m.protoMajor > kStatusProtoMajor;
        } else if (StrEq(tag, L"SEQ")) {
            m.stateSeq = _wcstoui64(NextField(p), nullptr, 10);
        } else if (StrEq(tag, L"SVC")) {
            StrCopy(m.mode, _countof(m.mode), NextField(p));
            m.pausedUntil = _wcstoui64(NextField(p), nullptr, 10);
            StrCopy(m.manualTunnel, _countof(m.manualTunnel), NextField(p));
        } else if (StrEq(tag, L"VER")) {
            StrCopy(m.svcVersion, _countof(m.svcVersion), NextField(p));
        } else if (StrEq(tag, L"CFG")) {
            m.cfgValid = _wtoi(NextField(p)) == 1;
            StrCopy(m.cfgErr, _countof(m.cfgErr), NextField(p));
        } else if (StrEq(tag, L"OPT")) {
            m.cfg.debounceMs = static_cast<unsigned>(_wtoi(NextField(p)));
            m.cfg.noNetworkOn = _wtoi(NextField(p)) == 1;
            m.cfg.captiveWait = _wtoi(NextField(p)) == 1;
            const wchar_t* def = NextField(p);
            if (IsValidTunnelName(def)) m.cfg.defaultTunnel = AddTunnel(m.cfg, def);
        } else if (StrEq(tag, L"OPT2")) {
            m.cfg.healthCheck = _wtoi(NextField(p)) == 1;
            const wchar_t* fb = NextField(p);
            if (IsValidTunnelName(fb)) m.cfg.fallbackTunnel = AddTunnel(m.cfg, fb);
        } else if (StrEq(tag, L"HEALTH")) {
            m.healthSeq = static_cast<unsigned>(wcstoul(NextField(p), nullptr, 10));
            m.healthEvent = _wtoi(NextField(p));
            StrCopy(m.healthTunnel, _countof(m.healthTunnel), NextField(p));
        } else if (StrEq(tag, L"GUARD")) {
            m.guardKnown = true;
            m.guardActive = _wtoi(NextField(p)) == 1;
            const int mode = _wtoi(NextField(p));
            if (mode >= 0 && mode <= 2) m.cfg.leakMode = static_cast<LeakMode>(mode);
            m.guardSeq = static_cast<unsigned>(wcstoul(NextField(p), nullptr, 10));
            m.guardEvent = _wtoi(NextField(p));
            m.guardFailed = _wtoi(NextField(p)) == 1;   // fehlt bei aelteren Diensten: 0
        } else if (StrEq(tag, L"FALLBACK")) {
            m.fallbackActive = _wtoi(NextField(p)) == 1;
            StrCopy(m.fallbackFrom, _countof(m.fallbackFrom), NextField(p));
        } else if (StrEq(tag, L"TARGET")) {
            StrCopy(m.target, _countof(m.target), NextField(p));
            m.captive = _wtoi(NextField(p)) == 1;
            m.failsafe = _wtoi(NextField(p)) == 1;
            m.conflict = _wtoi(NextField(p)) == 1;
        } else if (StrEq(tag, L"PLOGIN")) {
            m.portalLoginLeft = _wtoi(NextField(p));
            if (m.portalLoginLeft < 0) m.portalLoginLeft = 0;
        } else if (StrEq(tag, L"PLEND")) {
            m.portalEndSeq = static_cast<unsigned>(wcstoul(NextField(p), nullptr, 10));
            m.portalEndReason = _wtoi(NextField(p));
        } else if (StrEq(tag, L"CONN")) {
            m.conn = StatusEnum(NextField(p), static_cast<int>(Connectivity::Internet), static_cast<int>(Connectivity::Unknown));
        } else if (StrEq(tag, L"SNAP")) {
            m.snapOk = _wtoi(NextField(p)) == 1;
        } else if (StrEq(tag, L"PORTAL")) {
            m.portal = _wtoi(NextField(p)) == 1;
        } else if (StrEq(tag, L"CAPTIVETO")) {
            m.captiveExpired = _wtoi(NextField(p)) == 1;
        } else if (StrEq(tag, L"TUNOK")) {
            m.tunListOk = _wtoi(NextField(p)) == 1;
        } else if (StrEq(tag, L"WHY")) {
            StrCopy(m.why, _countof(m.why), NextField(p));
        } else if (StrEq(tag, L"IF") && m.nIf < kMaxIfs) {
            IfInfo& f = m.ifs[m.nIf];
            ZeroBytes(&f, sizeof f);
            f.kind = static_cast<IfKind>(StatusEnum(NextField(p), static_cast<int>(IfKind::Mobile), static_cast<int>(IfKind::Other)));
            StrCopy(f.alias, kAliasLen, NextField(p));
            f.hasMac = ParseMac(NextField(p), f.gwMac);
            StrCopy(f.dnsSuffix, kDnsLen, NextField(p));
            const wchar_t* ssid = NextField(p);
            if (ssid[0]) { f.hasSsid = true; StrCopy(f.ssid, kSsidLen, ssid); }
            f.hasBssid = ParseMac(NextField(p), f.bssid);
            StrCopy(m.ifRule[m.nIf], kRuleLen, NextField(p));
            // Optionales Feld (ab 1.9.0): WLAN-Name ohne gueltiges UTF-8, nur zur Anzeige.
            const wchar_t* lossy = NextField(p);
            if (!f.hasSsid && lossy[0]) { f.ssidLossy = true; StrCopy(f.ssid, kSsidLen, lossy); }
            ++m.nIf;
        } else if (StrEq(tag, L"TUN") && m.nTun < kMaxKnown) {
            TunInfo& t = m.tun[m.nTun++];
            StrCopy(t.name, kNameLen, NextField(p));
            t.state = StatusEnum(NextField(p), static_cast<int>(TState::Error), static_cast<int>(TState::Error));
            t.rx = _wcstoui64(NextField(p), nullptr, 10);
            t.tx = _wcstoui64(NextField(p), nullptr, 10);
        } else if (StrEq(tag, L"RULE") && m.cfg.ruleCount < kMaxRules) {
            Rule& r = m.cfg.rules[m.cfg.ruleCount];
            ZeroBytes(&r, sizeof r);
            StrCopy(r.name, kRuleLen, NextField(p));
            const int kind = _wtoi(NextField(p));   // -1 = beliebig
            if (kind >= 0) {
                r.hasKind = true;
                r.kind = kind <= static_cast<int>(IfKind::Mobile) ? static_cast<IfKind>(kind) : IfKind::Other;
            }
            const wchar_t* ssid = NextField(p);
            if (ssid[0]) { r.hasSsid = true; StrCopy(r.ssid, kSsidLen, ssid); }
            r.hasBssid = ParseMac(NextField(p), r.bssid);
            r.hasMac = ParseMac(NextField(p), r.gwMac);
            const wchar_t* dns = NextField(p);
            if (dns[0]) { r.hasDns = true; StrCopy(r.dnsSuffix, kDnsLen, dns); }
            const wchar_t* tun = NextField(p);
            r.tunnel = StrIEq(tun, L"none") ? kNoTunnel : AddTunnel(m.cfg, tun);
            if (r.tunnel >= -1) ++m.cfg.ruleCount;
        }
        if (last) break;
        line = end + 1;
    }
}

DWORD PipeTransact(const wchar_t* req, wchar_t* resp, DWORD respChars) {
    if (!resp || respChars == 0) return ERROR_INVALID_PARAMETER;
    resp[0] = 0;
    const DWORD pid = ServiceProcessId();
    if (!pid) return ERROR_SERVICE_NOT_ACTIVE;

    HANDLE h = INVALID_HANDLE_VALUE;
    const ULONGLONG busyDeadline = GetTickCount64() + kPipeClientTimeoutMs;   // eine Frist fuer alle Versuche
    for (int attempt = 0; attempt < 2; ++attempt) {
        // SECURITY_IDENTIFICATION: ein fremder Server koennte uns hoechstens identifizieren, nicht imitieren.
        h = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        const DWORD e = GetLastError();
        const ULONGLONG nowMs = GetTickCount64();
        if (e != ERROR_PIPE_BUSY || nowMs >= busyDeadline) return e;
        if (!WaitNamedPipeW(kPipeName, static_cast<DWORD>(busyDeadline - nowMs))) {
            const DWORD we = GetLastError();
            return we == ERROR_SEM_TIMEOUT ? ERROR_TIMEOUT : we;
        }
    }
    if (h == INVALID_HANDLE_VALUE) return ERROR_PIPE_BUSY;

    ULONG serverPid = 0;
    if (!GetNamedPipeServerProcessId(h, &serverPid) || serverPid != pid) {
        CloseHandle(h);
        return ERROR_ACCESS_DENIED;   // Pipe gehoert nicht dem Dienst
    }
    DWORD mode = PIPE_READMODE_MESSAGE;
    SetNamedPipeHandleState(h, &mode, nullptr, nullptr);

    OVERLAPPED ov;
    ZeroMemory(&ov, sizeof ov);
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) { CloseHandle(h); return GetLastError(); }
    DWORD n = 0, e = NO_ERROR;
    const DWORD reqBytes = static_cast<DWORD>(wcslen(req) * sizeof(wchar_t));
    if (!TransactNamedPipe(h, const_cast<wchar_t*>(req), reqBytes, resp, static_cast<DWORD>((respChars - 1) * sizeof(wchar_t)), &n, &ov)) {
        e = GetLastError();
        if (e == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ov.hEvent, kPipeClientTimeoutMs) == WAIT_OBJECT_0) {   // Client-Zeitlimit, siehe Zeitbudgets in common.h
                e = GetOverlappedResult(h, &ov, &n, FALSE) ? NO_ERROR : GetLastError();
            } else {
                CancelIo(h);
                GetOverlappedResult(h, &ov, &n, TRUE);
                e = ERROR_TIMEOUT;
            }
        }
    }
    CloseHandle(ov.hEvent);
    CloseHandle(h);
    if (e != NO_ERROR) { resp[0] = 0; return e; }
    resp[n / sizeof(wchar_t)] = 0;
    return NO_ERROR;
}

// =====================================================================================
// Version, Signatur, Pruefsummen (Update)
// =====================================================================================

void CurrentVersion(unsigned out[3]) {
    out[0] = WGAS_VERSION_MAJOR;
    out[1] = WGAS_VERSION_MINOR;
    out[2] = WGAS_VERSION_PATCH;
}

bool VerifyEcdsaP256(const unsigned char pub[64], const BYTE* data, DWORD size, const BYTE* sig, DWORD sigSize) {
    if (!pub || (!data && size) || !sig || sigSize != 64) return false;
    BYTE digest[32];
    BCRYPT_ALG_HANDLE sha = nullptr, ecdsa = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    bool ok = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&sha, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) &&
              BCRYPT_SUCCESS(BCryptHash(sha, nullptr, 0, const_cast<BYTE*>(data), size, digest, sizeof digest));
    // BCRYPT_ECCKEY_BLOB, dahinter X und Y
    BYTE blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    BCRYPT_ECCKEY_BLOB* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob);
    hdr->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    hdr->cbKey = 32;
    memcpy(blob + sizeof(BCRYPT_ECCKEY_BLOB), pub, 64);
    ok = ok && BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&ecdsa, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0)) &&
         BCRYPT_SUCCESS(BCryptImportKeyPair(ecdsa, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, blob, static_cast<ULONG>(sizeof blob), 0)) &&
         BCRYPT_SUCCESS(BCryptVerifySignature(key, nullptr, digest, sizeof digest, const_cast<BYTE*>(sig), sigSize, 0));
    if (key) BCryptDestroyKey(key);
    if (ecdsa) BCryptCloseAlgorithmProvider(ecdsa, 0);
    if (sha) BCryptCloseAlgorithmProvider(sha, 0);
    return ok;
}

bool VerifyReleaseSignature(const BYTE* data, DWORD size, const BYTE* sig, DWORD sigSize) {
    for (const auto& k : kReleaseKeys)
        if (VerifyEcdsaP256(k, data, size, sig, sigSize)) return true;
    return false;
}

bool ParseMsiPackageName(const wchar_t* name, const wchar_t* arch, unsigned ver[3]) {
    static constexpr wchar_t kPrefix[] = L"wg-autoswitch-";
    if (!name || !arch || !StartsWithI(name, kPrefix)) return false;
    const wchar_t* v = name + _countof(kPrefix) - 1;
    const wchar_t* dash = wcschr(v, L'-');
    if (!dash || dash - v >= 24) return false;
    wchar_t verText[24], tail[48];
    StrCopy(verText, static_cast<size_t>(dash - v) + 1, v);
    if (!ParseVersion(verText, ver) || verText[0] == L'v' || verText[0] == L'V') return false;
    if (!FormatExact(tail, _countof(tail), L"-windows-%ls.msi", arch)) return false;
    return StrEq(dash, tail);   // genau ein Paketname, keine weiteren Zeichen (Kleinschreibung wie im Release)
}

bool Sha256File(const wchar_t* path, wchar_t* hex, size_t cap) {
    if (cap < 65) return false;
    hex[0] = 0;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    HANDLE heap = GetProcessHeap();
    constexpr DWORD kBufBytes = 64 * 1024;
    BYTE* buf = static_cast<BYTE*>(HeapAlloc(heap, 0, kBufBytes));
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    bool ok = buf != nullptr &&
              BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) &&
              BCRYPT_SUCCESS(BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0));
    while (ok) {
        DWORD n = 0;
        if (!ReadFile(f, buf, kBufBytes, &n, nullptr)) { ok = false; break; }
        if (n == 0) break;
        ok = BCRYPT_SUCCESS(BCryptHashData(h, buf, n, 0));
    }
    BYTE digest[32] = {};
    ok = ok && BCRYPT_SUCCESS(BCryptFinishHash(h, digest, sizeof digest, 0));
    if (h) BCryptDestroyHash(h);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    if (buf) HeapFree(heap, 0, buf);
    CloseHandle(f);
    if (!ok) return false;
    for (int i = 0; i < 32; ++i) FormatBuf(hex + i * 2, cap - static_cast<size_t>(i) * 2, L"%02x", static_cast<unsigned>(digest[i]));
    return true;
}

namespace {
bool IsHexDigitA(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
} // namespace

bool ParseSha256Sums(const char* text, const wchar_t* fileName, wchar_t* hexOut, size_t hexCap) {
    if (!text || !fileName || !hexOut || hexCap < 65) return false;
    hexOut[0] = 0;
    // Optionales UTF-8-BOM am Dateianfang ueberspringen
    const unsigned char* u = reinterpret_cast<const unsigned char*>(text);
    if (u[0] == 0xEF && u[1] == 0xBB && u[2] == 0xBF) text += 3;

    char nameA[128] = "";
    WideCharToMultiByte(CP_UTF8, 0, fileName, -1, nameA, sizeof nameA, nullptr, nullptr);
    const size_t nameLen = strlen(nameA);
    if (!nameLen) return false;

    for (const char* line = text; *line;) {
        const char* end = line;
        while (*end && *end != '\n') ++end;
        const char* sp = line;
        while (sp < end && *sp != ' ' && *sp != '\t') ++sp;
        const char* name = sp;
        while (name < end && (*name == ' ' || *name == '\t')) ++name;
        if (name < end && *name == '*') ++name;   // sha256sum-Binaermodus
        size_t nl = static_cast<size_t>(end - name);
        while (nl && (name[nl - 1] == '\r' || name[nl - 1] == ' ')) --nl;
        if (sp - line == 64 && nl == nameLen && memcmp(name, nameA, nl) == 0) {
            bool allHex = true;
            for (int i = 0; i < 64; ++i) {
                if (!IsHexDigitA(line[i])) { allHex = false; break; }
                hexOut[i] = static_cast<wchar_t>(line[i]);
            }
            if (allHex) {
                hexOut[64] = 0;
                return true;
            }
            hexOut[0] = 0;
        }
        line = *end ? end + 1 : end;
    }
    return false;
}

// =====================================================================================
// Sicherung (.wgasbackup, siehe common.h)
// =====================================================================================

namespace {
constexpr DWORD kBackupMaxPlain = kBackupMaxFileBytes - kBackupHeaderBytes - kBackupTagBytes;
constexpr DWORD kBackupAadBytes = 8 + 4;   // Magic + Iterationen
constexpr DWORD kBackupKeyBytes = 32;
constexpr NTSTATUS kStatusAuthTagMismatch = static_cast<NTSTATUS>(0xC000A002UL);

void PutU16(BYTE* p, unsigned v) {
    p[0] = static_cast<BYTE>(v & 0xFFu);
    p[1] = static_cast<BYTE>((v >> 8) & 0xFFu);
}
void PutU32(BYTE* p, DWORD v) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<BYTE>((v >> (8 * i)) & 0xFFu);
}
unsigned GetU16(const BYTE* p) { return static_cast<unsigned>(p[0]) | (static_cast<unsigned>(p[1]) << 8); }
DWORD GetU32(const BYTE* p) {
    return static_cast<DWORD>(p[0]) | (static_cast<DWORD>(p[1]) << 8) | (static_cast<DWORD>(p[2]) << 16) |
           (static_cast<DWORD>(p[3]) << 24);
}

// Vergroessert b auf mindestens need Byte. Neuer Puffer statt HeapReAlloc: der alte (Klartext) wird vor der
// Freigabe genullt.
bool BackupReserve(BackupBuf& b, DWORD need) {
    if (need <= b.cap) return true;
    DWORD cap = b.cap ? b.cap : 4096;
    while (cap < need) cap = cap > kBackupMaxPlain / 2 ? kBackupMaxPlain : cap * 2;
    HANDLE heap = GetProcessHeap();
    BYTE* p = static_cast<BYTE*>(HeapAlloc(heap, 0, cap));
    if (!p) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return false; }
    if (b.p) {
        memcpy(p, b.p, b.len);
        SecureZeroMemory(b.p, b.cap);
        HeapFree(heap, 0, b.p);
    }
    b.p = p;
    b.cap = cap;
    return true;
}

// Zufall ueber einen eigenen RNG-Anbieter (MinGW kennt die BCrypt-Pseudo-Handles nicht).
bool RandomBytes(BYTE* buf, DWORD n) {
    BCRYPT_ALG_HANDLE rng = nullptr;
    const bool ok = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&rng, BCRYPT_RNG_ALGORITHM, nullptr, 0)) &&
                    BCRYPT_SUCCESS(BCryptGenRandom(rng, buf, n, 0));
    if (rng) BCryptCloseAlgorithmProvider(rng, 0);
    return ok;
}

bool DeriveBackupKey(const BYTE* pw, DWORD pwLen, const BYTE* salt, DWORD iterations, BYTE* key) {
    BCRYPT_ALG_HANDLE hmac = nullptr;
    const bool ok =
        BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hmac, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)) &&
        BCRYPT_SUCCESS(BCryptDeriveKeyPBKDF2(hmac, const_cast<PUCHAR>(pw), pwLen, const_cast<PUCHAR>(salt), kBackupSaltBytes,
                                             iterations, key, kBackupKeyBytes, 0));
    if (hmac) BCryptCloseAlgorithmProvider(hmac, 0);
    return ok;
}

// AES-256-GCM ueber BCrypt. encrypt: in -> out, Tag nach tag; sonst out = Klartext, wenn tag passt.
NTSTATUS AesGcm(bool encrypt, const BYTE* key, const BYTE* nonce, const BYTE* aad, const BYTE* in, DWORD len, BYTE* out,
                BYTE* tag) {
    BCRYPT_ALG_HANDLE aes = nullptr;
    BCRYPT_KEY_HANDLE k = nullptr;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&aes, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (BCRYPT_SUCCESS(st))
        st = BCryptSetProperty(aes, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                               static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)), 0);
    if (BCRYPT_SUCCESS(st))
        st = BCryptGenerateSymmetricKey(aes, &k, nullptr, 0, const_cast<PUCHAR>(key), kBackupKeyBytes, 0);
    if (BCRYPT_SUCCESS(st)) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        ZeroMemory(&info, sizeof info);
        info.cbSize = sizeof info;
        info.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
        info.pbNonce = const_cast<PUCHAR>(nonce);
        info.cbNonce = kBackupNonceBytes;
        info.pbAuthData = const_cast<PUCHAR>(aad);
        info.cbAuthData = kBackupAadBytes;
        info.pbTag = tag;
        info.cbTag = kBackupTagBytes;
        ULONG done = 0;
        st = encrypt ? BCryptEncrypt(k, const_cast<PUCHAR>(in), len, &info, nullptr, 0, out, len, &done, 0)
                     : BCryptDecrypt(k, const_cast<PUCHAR>(in), len, &info, nullptr, 0, out, len, &done, 0);
        if (BCRYPT_SUCCESS(st) && done != len) st = static_cast<NTSTATUS>(0xC0000001UL);   // STATUS_UNSUCCESSFUL
    }
    if (k) BCryptDestroyKey(k);
    if (aes) BCryptCloseAlgorithmProvider(aes, 0);
    return st;
}
} // namespace

bool BackupAddEntry(BackupBuf& b, BYTE type, const wchar_t* name, const BYTE* data, DWORD dataLen) {
    const int nameLen = name ? StrLen(name) : 0;
    const DWORD maxData = type == kBackupConfig ? kMaxConfigBytes : kMaxTunnelBytes;
    if ((type != kBackupConfig && type != kBackupTunnel) || nameLen <= 0 || nameLen > kBackupNameMax || !data ||
        dataLen == 0 || dataLen > maxData || (type == kBackupTunnel && !IsValidTunnelName(name)) ||
        (b.len && GetU32(b.p) >= static_cast<DWORD>(kBackupMaxEntries))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    const ULONGLONG base = b.len ? b.len : 4;
    const ULONGLONG entry = 1ull + 2ull + 2ull * static_cast<ULONGLONG>(nameLen) + 4ull + dataLen;
    if (base + entry > kBackupMaxPlain) { SetLastError(ERROR_FILE_TOO_LARGE); return false; }
    const DWORD need = static_cast<DWORD>(base + entry);
    if (!BackupReserve(b, need)) return false;
    if (!b.len) {
        PutU32(b.p, 0);
        b.len = 4;
    }
    BYTE* p = b.p + b.len;
    *p++ = type;
    PutU16(p, static_cast<unsigned>(nameLen));
    p += 2;
    for (int i = 0; i < nameLen; ++i, p += 2) PutU16(p, static_cast<unsigned>(name[i]));
    PutU32(p, dataLen);
    p += 4;
    memcpy(p, data, dataLen);
    b.len = need;
    PutU32(b.p, GetU32(b.p) + 1);
    return true;
}

void BackupBufFree(BackupBuf& b) {
    if (b.p) {
        SecureZeroMemory(b.p, b.cap);
        HeapFree(GetProcessHeap(), 0, b.p);
    }
    b.p = nullptr;
    b.len = b.cap = 0;
}

bool BackupParse(const BYTE* plain, DWORD len, BackupEntry* out, int cap, int& count) {
    count = 0;
    if (!plain || !out || cap <= 0 || len < 4) { SetLastError(ERROR_INVALID_DATA); return false; }
    const DWORD n = GetU32(plain);
    if (n == 0 || n > static_cast<DWORD>(kBackupMaxEntries) || n > static_cast<DWORD>(cap)) {
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    DWORD pos = 4;   // Invariante: pos <= len; jede Laenge wird gegen den Rest (len - pos) geprueft
    int configs = 0;
    bool ok = true;
    for (DWORD i = 0; i < n && ok; ++i) {
        BackupEntry& e = out[i];
        ZeroMemory(&e, sizeof e);
        if (len - pos < 3) { ok = false; break; }
        e.type = plain[pos];
        const unsigned nameLen = GetU16(plain + pos + 1);
        pos += 3;
        if (nameLen == 0 || nameLen > static_cast<unsigned>(kBackupNameMax) || (len - pos) / 2 < nameLen) { ok = false; break; }
        for (unsigned k = 0; k < nameLen; ++k) e.name[k] = static_cast<wchar_t>(GetU16(plain + pos + 2 * k));
        e.name[nameLen] = 0;
        pos += 2 * nameLen;
        if (len - pos < 4) { ok = false; break; }
        e.len = GetU32(plain + pos);
        pos += 4;
        if (e.len > len - pos) { ok = false; break; }
        e.data = plain + pos;
        pos += e.len;
        if (static_cast<unsigned>(StrLen(e.name)) != nameLen || e.len == 0) { ok = false; break; }   // kein NUL im Namen
        if (e.type == kBackupConfig) {
            ok = ++configs == 1 && e.len <= kMaxConfigBytes;
        } else if (e.type == kBackupTunnel) {
            ok = IsValidTunnelName(e.name) && e.len <= kMaxTunnelBytes;
            for (DWORD j = 0; j < i && ok; ++j)
                if (out[j].type == kBackupTunnel && StrIEq(out[j].name, e.name)) ok = false;
        } else {
            ok = false;
        }
    }
    if (!ok || pos != len || configs != 1) {
        ZeroMemory(out, sizeof(BackupEntry) * static_cast<SizeT>(cap));
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    count = static_cast<int>(n);
    return true;
}

bool BackupEncrypt(const BYTE* plain, DWORD plainLen, const BYTE* pw, DWORD pwLen, DWORD iterations, BYTE*& out,
                   DWORD& outLen) {
    out = nullptr;
    outLen = 0;
    if (!plain || plainLen < 4 || plainLen > kBackupMaxPlain || !pw || pwLen == 0 ||
        iterations < kBackupMinIterations || iterations > kBackupMaxIterations) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    const DWORD total = kBackupHeaderBytes + plainLen + kBackupTagBytes;
    BYTE* buf = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), 0, total));
    if (!buf) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return false; }
    memcpy(buf, kBackupMagic, 8);
    PutU32(buf + 8, iterations);
    BYTE* salt = buf + kBackupAadBytes;
    BYTE* nonce = salt + kBackupSaltBytes;
    BYTE key[kBackupKeyBytes];
    const bool ok = RandomBytes(salt, kBackupSaltBytes + kBackupNonceBytes) &&
                    DeriveBackupKey(pw, pwLen, salt, iterations, key) &&
                    BCRYPT_SUCCESS(AesGcm(true, key, nonce, buf, plain, plainLen, buf + kBackupHeaderBytes,
                                          buf + kBackupHeaderBytes + plainLen));
    SecureZeroMemory(key, sizeof key);
    if (!ok) {
        BackupFreeBytes(buf, total);
        SetLastError(ERROR_ENCRYPTION_FAILED);
        return false;
    }
    out = buf;
    outLen = total;
    return true;
}

bool BackupDecrypt(const BYTE* file, DWORD fileLen, const BYTE* pw, DWORD pwLen, BYTE*& plain, DWORD& plainLen) {
    plain = nullptr;
    plainLen = 0;
    if (!file || fileLen < kBackupHeaderBytes + 4 + kBackupTagBytes || fileLen > kBackupMaxFileBytes ||
        memcmp(file, kBackupMagic, 8) != 0) {
        SetLastError(ERROR_BAD_FORMAT);
        return false;
    }
    const DWORD iterations = GetU32(file + 8);
    if (iterations < kBackupMinIterations || iterations > kBackupMaxIterations) {
        SetLastError(ERROR_BAD_FORMAT);
        return false;
    }
    if (!pw || pwLen == 0) { SetLastError(ERROR_INVALID_PASSWORD); return false; }
    const DWORD n = fileLen - kBackupHeaderBytes - kBackupTagBytes;
    BYTE* buf = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), 0, n));
    if (!buf) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return false; }
    const BYTE* salt = file + kBackupAadBytes;
    const BYTE* nonce = salt + kBackupSaltBytes;
    BYTE key[kBackupKeyBytes];
    BYTE tag[kBackupTagBytes];
    memcpy(tag, file + kBackupHeaderBytes + n, kBackupTagBytes);
    DWORD err = NO_ERROR;
    if (!DeriveBackupKey(pw, pwLen, salt, iterations, key)) {
        err = ERROR_DECRYPTION_FAILED;
    } else {
        const NTSTATUS st = AesGcm(false, key, nonce, file, file + kBackupHeaderBytes, n, buf, tag);
        if (st == kStatusAuthTagMismatch) err = ERROR_INVALID_PASSWORD;
        else if (!BCRYPT_SUCCESS(st)) err = ERROR_DECRYPTION_FAILED;
    }
    SecureZeroMemory(key, sizeof key);
    if (err != NO_ERROR) {
        BackupFreeBytes(buf, n);
        SetLastError(err);
        return false;
    }
    plain = buf;
    plainLen = n;
    return true;
}

void BackupFreeBytes(BYTE*& p, DWORD len) {
    if (!p) return;
    SecureZeroMemory(p, len);
    HeapFree(GetProcessHeap(), 0, p);
    p = nullptr;
}

// =====================================================================================
// Tunnel-Export als ZIP mit AES-256 (WinZip AE-2, siehe common.h)
namespace {
constexpr DWORD kZipKeyBytes    = 32;                                // AES-256
constexpr DWORD kZipDerivBytes  = 2 * kZipKeyBytes + 2;              // Schluessel, HMAC-Schluessel, Pruefwert
constexpr DWORD kZipIterations  = 1000;                              // Vorgabe des Formats
constexpr DWORD kZipMacBytes    = 10;                                // HMAC-SHA1, gekuerzt
constexpr DWORD kZipOverhead    = kZipAesSaltBytes + 2 + kZipMacBytes;
constexpr DWORD kZipLocalHead   = 30;
constexpr DWORD kZipCentralHead = 46;
constexpr DWORD kZipEndRecord   = 22;
constexpr DWORD kZipExtraBytes  = 11;                                // AES-Extrafeld 0x9901
constexpr int   kZipMaxName     = 255;
constexpr unsigned kZipMethodAes = 99, kZipVersion = 51, kZipFlagEncrypted = 1;

// Name: druckbares ASCII ohne Pfad- und Laufwerksteile, nicht "." oder "..". Ein Punkt am Anfang ist erlaubt
// (WireGuard-Tunnelnamen duerfen so beginnen); ohne "/", "\" und ":" fuehrt kein Name aus dem Zielordner.
bool ZipNameOk(const wchar_t* s) {
    if (!s || !s[0] || StrEq(s, L".") || StrEq(s, L"..")) return false;
    int n = 0;
    for (; s[n]; ++n) {
        const wchar_t c = s[n];
        if (c < 0x21 || c > 0x7E || c == L'/' || c == L'\\' || c == L':' || n >= kZipMaxName) return false;
    }
    return true;
}

// Schluessel aus Passwort und Salz (PBKDF2-HMAC-SHA1, 1000 Runden): [0,32) AES, [32,64) HMAC, [64,66) Pruefwert.
bool ZipDerive(const BYTE* pw, DWORD pwLen, const BYTE* salt, BYTE* out) {
    BCRYPT_ALG_HANDLE hmac = nullptr;
    const bool ok = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hmac, BCRYPT_SHA1_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)) &&
                    BCRYPT_SUCCESS(BCryptDeriveKeyPBKDF2(hmac, const_cast<PUCHAR>(pw), pwLen, const_cast<PUCHAR>(salt),
                                                         kZipAesSaltBytes, kZipIterations, out, kZipDerivBytes, 0));
    if (hmac) BCryptCloseAlgorithmProvider(hmac, 0);
    return ok;
}

// AES-256-CTR wie WinZip: 16-Byte-Zaehler, little endian, beginnt bei 1. Ver- und Entschluesseln sind dasselbe.
bool ZipCtr(const BYTE* key, const BYTE* in, BYTE* out, DWORD len) {
    const DWORD blocks = (len + 15) / 16;
    BYTE* stream = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), 0, blocks * 16));
    if (!stream) return false;
    BYTE ctr[16] = {};
    for (DWORD b = 0; b < blocks; ++b) {
        for (int i = 0; i < 16 && ++ctr[i] == 0; ++i) {}
        memcpy(stream + b * 16, ctr, 16);
    }
    BCRYPT_ALG_HANDLE aes = nullptr;
    BCRYPT_KEY_HANDLE k = nullptr;
    ULONG done = 0;
    bool ok = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&aes, BCRYPT_AES_ALGORITHM, nullptr, 0)) &&
              BCRYPT_SUCCESS(BCryptSetProperty(aes, BCRYPT_CHAINING_MODE,
                                               reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_ECB)),
                                               static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_ECB)), 0)) &&
              BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(aes, &k, nullptr, 0, const_cast<PUCHAR>(key), kZipKeyBytes, 0)) &&
              BCRYPT_SUCCESS(BCryptEncrypt(k, stream, blocks * 16, nullptr, nullptr, 0, stream, blocks * 16, &done, 0)) &&
              done == blocks * 16;
    if (ok)
        for (DWORD i = 0; i < len; ++i) out[i] = static_cast<BYTE>(in[i] ^ stream[i]);
    if (k) BCryptDestroyKey(k);
    if (aes) BCryptCloseAlgorithmProvider(aes, 0);
    SecureZeroMemory(stream, blocks * 16);
    HeapFree(GetProcessHeap(), 0, stream);
    return ok;
}

// HMAC-SHA1 ueber die verschluesselten Daten, die ersten 10 Byte.
bool ZipMac(const BYTE* key, const BYTE* data, DWORD len, BYTE* mac) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    BYTE full[20];
    const bool ok = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)) &&
                    BCRYPT_SUCCESS(BCryptCreateHash(alg, &h, nullptr, 0, const_cast<PUCHAR>(key), kZipKeyBytes, 0)) &&
                    BCRYPT_SUCCESS(BCryptHashData(h, const_cast<PUCHAR>(data), len, 0)) &&
                    BCRYPT_SUCCESS(BCryptFinishHash(h, full, sizeof full, 0));
    if (ok) memcpy(mac, full, kZipMacBytes);
    if (h) BCryptDestroyHash(h);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    SecureZeroMemory(full, sizeof full);
    return ok;
}

// Extrafeld "AE-2, AES-256, gespeichert".
void ZipPutExtra(BYTE* p) {
    PutU16(p, 0x9901);
    PutU16(p + 2, 7);
    PutU16(p + 4, 2);
    p[6] = 'A';
    p[7] = 'E';
    p[8] = 3;
    PutU16(p + 9, 0);
}

// Gemeinsamer Teil von lokalem und zentralem Kopf ab "Version benoetigt".
void ZipPutCommon(BYTE* p, unsigned dosTime, unsigned dosDate, DWORD packed, DWORD plain, unsigned nameLen) {
    PutU16(p, kZipVersion);
    PutU16(p + 2, kZipFlagEncrypted);
    PutU16(p + 4, kZipMethodAes);
    PutU16(p + 6, dosTime);
    PutU16(p + 8, dosDate);
    PutU32(p + 10, 0);   // AE-2: keine CRC
    PutU32(p + 14, packed);
    PutU32(p + 18, plain);
    PutU16(p + 22, nameLen);
    PutU16(p + 24, kZipExtraBytes);
}
} // namespace

bool ZipAesPasswordOk(const BYTE* pw, DWORD pwLen) {
    if (!pw || pwLen == 0) return false;
    for (DWORD i = 0; i < pwLen; ++i)
        if (pw[i] < 0x20 || pw[i] > 0x7E) return false;
    return true;
}

bool ZipAesBuild(const ZipFileIn* files, int n, const BYTE* pw, DWORD pwLen, BYTE*& out, DWORD& outLen, const BYTE* fixedSalt) {
    out = nullptr;
    outLen = 0;
    if (!files || n <= 0 || n > static_cast<int>(kZipAesMaxFiles) || !ZipAesPasswordOk(pw, pwLen)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    ULONGLONG total = kZipEndRecord;
    for (int i = 0; i < n; ++i) {
        if (!ZipNameOk(files[i].name) || !files[i].data || files[i].len == 0 || files[i].len > kMaxTunnelBytes) {
            SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        for (int j = 0; j < i; ++j)   // doppelte Namen (Windows unterscheidet Gross/Klein nicht)
            if (StrIEq(files[i].name, files[j].name)) {
                SetLastError(ERROR_INVALID_PARAMETER);
                return false;
            }
        const ULONGLONG nl = static_cast<ULONGLONG>(StrLen(files[i].name));
        total += kZipLocalHead + kZipCentralHead + 2 * (nl + kZipExtraBytes) + kZipOverhead + files[i].len;
    }
    BYTE* buf = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), 0, static_cast<SIZE_T>(total)));
    if (!buf) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return false; }
    SYSTEMTIME st;
    GetLocalTime(&st);
    const unsigned dosTime = (st.wHour << 11) | (st.wMinute << 5) | (st.wSecond / 2);
    const unsigned dosDate = ((st.wYear > 1980 ? st.wYear - 1980 : 0) << 9) | (st.wMonth << 5) | st.wDay;
    DWORD offsets[kZipAesMaxFiles];
    DWORD p = 0;
    bool ok = true;
    for (int i = 0; ok && i < n; ++i) {
        const ZipFileIn& f = files[i];
        const unsigned nl = static_cast<unsigned>(StrLen(f.name));
        offsets[i] = p;
        PutU32(buf + p, 0x04034b50);
        ZipPutCommon(buf + p + 4, dosTime, dosDate, f.len + kZipOverhead, f.len, nl);
        p += kZipLocalHead;
        for (unsigned c = 0; c < nl; ++c) buf[p + c] = static_cast<BYTE>(f.name[c]);
        p += nl;
        ZipPutExtra(buf + p);
        p += kZipExtraBytes;
        BYTE* salt = buf + p;
        if (fixedSalt) memcpy(salt, fixedSalt + static_cast<SIZE_T>(i) * kZipAesSaltBytes, kZipAesSaltBytes);
        else ok = RandomBytes(salt, kZipAesSaltBytes);
        BYTE keys[kZipDerivBytes];
        ok = ok && ZipDerive(pw, pwLen, salt, keys);
        if (ok) {
            memcpy(buf + p + kZipAesSaltBytes, keys + 2 * kZipKeyBytes, 2);
            BYTE* enc = buf + p + kZipAesSaltBytes + 2;
            ok = ZipCtr(keys, f.data, enc, f.len) && ZipMac(keys + kZipKeyBytes, enc, f.len, enc + f.len);
        }
        SecureZeroMemory(keys, sizeof keys);
        p += kZipOverhead + f.len;
    }
    const DWORD central = p;
    for (int i = 0; ok && i < n; ++i) {
        const ZipFileIn& f = files[i];
        const unsigned nl = static_cast<unsigned>(StrLen(f.name));
        PutU32(buf + p, 0x02014b50);
        PutU16(buf + p + 4, 63);   // erstellt mit: ZIP 6.3, MS-DOS
        ZipPutCommon(buf + p + 6, dosTime, dosDate, f.len + kZipOverhead, f.len, nl);
        PutU16(buf + p + 32, 0);   // Kommentar
        PutU16(buf + p + 34, 0);   // Datentraeger
        PutU16(buf + p + 36, 0);   // interne Attribute
        PutU32(buf + p + 38, 0);   // externe Attribute
        PutU32(buf + p + 42, offsets[i]);
        p += kZipCentralHead;
        for (unsigned c = 0; c < nl; ++c) buf[p + c] = static_cast<BYTE>(f.name[c]);
        p += nl;
        ZipPutExtra(buf + p);
        p += kZipExtraBytes;
    }
    if (ok) {
        PutU32(buf + p, 0x06054b50);
        PutU16(buf + p + 4, 0);
        PutU16(buf + p + 6, 0);
        PutU16(buf + p + 8, static_cast<unsigned>(n));
        PutU16(buf + p + 10, static_cast<unsigned>(n));
        PutU32(buf + p + 12, p - central);
        PutU32(buf + p + 16, central);
        PutU16(buf + p + 20, 0);
        p += kZipEndRecord;
    }
    if (!ok || p != total) {
        BackupFreeBytes(buf, static_cast<DWORD>(total));
        SetLastError(ok ? ERROR_INTERNAL_ERROR : ERROR_ENCRYPTION_FAILED);
        return false;
    }
    out = buf;
    outLen = p;
    return true;
}

bool ZipAesVerify(const BYTE* zip, DWORD zipLen, const ZipFileIn* files, int n, const BYTE* pw, DWORD pwLen) {
    auto bad = [](DWORD e) { SetLastError(e); return false; };
    if (!zip || !files || n <= 0 || n > static_cast<int>(kZipAesMaxFiles) || !ZipAesPasswordOk(pw, pwLen))
        return bad(ERROR_INVALID_DATA);
    DWORD offsets[kZipAesMaxFiles];
    DWORD p = 0;
    for (int i = 0; i < n; ++i) {
        const ZipFileIn& f = files[i];
        if (!ZipNameOk(f.name) || !f.data || f.len == 0 || f.len > kMaxTunnelBytes) return bad(ERROR_INVALID_DATA);
        const DWORD nl = static_cast<DWORD>(StrLen(f.name));
        if (p > zipLen || zipLen - p < kZipLocalHead) return bad(ERROR_INVALID_DATA);
        offsets[i] = p;
        const BYTE* h = zip + p;
        if (GetU32(h) != 0x04034b50 || GetU16(h + 4) != kZipVersion || GetU16(h + 8) != kZipMethodAes ||
            (GetU16(h + 6) & kZipFlagEncrypted) == 0 || GetU32(h + 14) != 0 || GetU32(h + 18) != f.len + kZipOverhead ||
            GetU32(h + 22) != f.len || GetU16(h + 26) != nl || GetU16(h + 28) != kZipExtraBytes)
            return bad(ERROR_INVALID_DATA);
        const ULONGLONG need = static_cast<ULONGLONG>(kZipLocalHead) + nl + kZipExtraBytes + kZipOverhead + f.len;
        if (need > zipLen - p) return bad(ERROR_INVALID_DATA);
        for (DWORD c = 0; c < nl; ++c)
            if (h[kZipLocalHead + c] != static_cast<BYTE>(f.name[c]) || f.name[c] > 0x7E) return bad(ERROR_INVALID_DATA);
        const BYTE* ex = h + kZipLocalHead + nl;
        if (GetU16(ex) != 0x9901 || GetU16(ex + 2) != 7 || GetU16(ex + 4) != 2 || ex[6] != 'A' || ex[7] != 'E' || ex[8] != 3 ||
            GetU16(ex + 9) != 0)
            return bad(ERROR_INVALID_DATA);
        const BYTE* salt = ex + kZipExtraBytes;
        const BYTE* enc = salt + kZipAesSaltBytes + 2;
        BYTE keys[kZipDerivBytes], mac[kZipMacBytes];
        if (!ZipDerive(pw, pwLen, salt, keys)) {
            SecureZeroMemory(keys, sizeof keys);
            return bad(ERROR_INVALID_DATA);
        }
        DWORD err = NO_ERROR;
        if (memcmp(keys + 2 * kZipKeyBytes, salt + kZipAesSaltBytes, 2) != 0) err = ERROR_INVALID_PASSWORD;
        else if (!ZipMac(keys + kZipKeyBytes, enc, f.len, mac) || memcmp(mac, enc + f.len, kZipMacBytes) != 0) err = ERROR_INVALID_DATA;
        if (err == NO_ERROR) {
            BYTE* plain = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), 0, f.len));
            if (!plain || !ZipCtr(keys, enc, plain, f.len) || memcmp(plain, f.data, f.len) != 0) err = ERROR_INVALID_DATA;
            if (plain) BackupFreeBytes(plain, f.len);
        }
        SecureZeroMemory(keys, sizeof keys);
        if (err != NO_ERROR) return bad(err);
        p += static_cast<DWORD>(need);
    }
    // Zentrales Verzeichnis: je Eintrag dieselben Angaben, derselbe Name und dasselbe Extrafeld wie im lokalen Kopf,
    // keine Kommentare/Attribute, Offset auf den lokalen Kopf. Entpackprogramme lesen zuerst dieses Verzeichnis.
    const DWORD central = p;
    for (int i = 0; i < n; ++i) {
        const DWORD nl = static_cast<DWORD>(StrLen(files[i].name));
        if (p > zipLen || zipLen - p < kZipCentralHead + nl + kZipExtraBytes) return bad(ERROR_INVALID_DATA);
        const BYTE* c = zip + p;
        const BYTE* h = zip + offsets[i];
        static const BYTE kZero[10] = {};
        if (GetU32(c) != 0x02014b50 || memcmp(c + 6, h + 4, 26) != 0 || memcmp(c + 32, kZero, sizeof kZero) != 0 ||
            GetU32(c + 42) != offsets[i] || memcmp(c + kZipCentralHead, h + kZipLocalHead, nl + kZipExtraBytes) != 0)
            return bad(ERROR_INVALID_DATA);
        p += kZipCentralHead + nl + kZipExtraBytes;
    }
    // Ende: Anzahl und Lage muessen stimmen, kein Kommentar, ein Datentraeger.
    if (p > zipLen || zipLen - p != kZipEndRecord) return bad(ERROR_INVALID_DATA);
    p = central;
    const BYTE* end = zip + zipLen - kZipEndRecord;
    if (GetU32(end) != 0x06054b50 || GetU16(end + 4) != 0 || GetU16(end + 6) != 0 || GetU16(end + 8) != static_cast<unsigned>(n) || GetU16(end + 10) != static_cast<unsigned>(n) ||
        GetU32(end + 16) != p || static_cast<ULONGLONG>(p) + GetU32(end + 12) + kZipEndRecord != zipLen || GetU16(end + 20) != 0)
        return bad(ERROR_INVALID_DATA);
    return true;
}

// =====================================================================================
// Tunnel-Editor: Schluessel verbergen (siehe common.h)
namespace {
// Eine Zeile einer WireGuard-Konfiguration: Abschnitt "[...]" oder "Schluessel = Wert" (Wert ohne Kommentar).
struct ConfLine {
    enum Kind { Other, Interface, Peer, OtherSection, KeyValue } kind;
    const wchar_t* key;
    int keyLen;
    const wchar_t* val;   // erstes Zeichen des Werts (getrimmt)
    int valLen;
};

bool IsBlank(wchar_t c) { return c == L' ' || c == L'\t'; }

bool EqKey(const ConfLine& l, const wchar_t* name) {
    const int n = StrLen(name);
    if (l.keyLen != n) return false;
    for (int i = 0; i < n; ++i)
        if (AsciiLower(l.key[i]) != AsciiLower(name[i])) return false;
    return true;
}

bool EqVal(const ConfLine& l, const wchar_t* v) {
    const int n = StrLen(v);
    return l.valLen == n && wcsncmp(l.val, v, static_cast<size_t>(n)) == 0;
}

ConfLine ParseConfLine(const wchar_t* b, const wchar_t* e) {
    ConfLine l = { ConfLine::Other, nullptr, 0, nullptr, 0 };
    while (b < e && IsBlank(*b)) ++b;
    while (e > b && (IsBlank(e[-1]) || e[-1] == L'\r')) --e;
    if (b >= e || *b == L'#') return l;
    if (*b == L'[') {
        const int n = static_cast<int>(e - b);
        auto is = [&](const wchar_t* t) {
            const int tn = StrLen(t);
            if (n != tn) return false;
            for (int i = 0; i < n; ++i) if (AsciiLower(b[i]) != AsciiLower(t[i])) return false;
            return true;
        };
        l.kind = is(L"[interface]") ? ConfLine::Interface : is(L"[peer]") ? ConfLine::Peer : ConfLine::OtherSection;
        return l;
    }
    const wchar_t* eq = b;
    while (eq < e && *eq != L'=') ++eq;
    if (eq >= e) return l;
    const wchar_t* ke = eq;
    while (ke > b && IsBlank(ke[-1])) --ke;
    const wchar_t* v = eq + 1;
    while (v < e && IsBlank(*v)) ++v;
    const wchar_t* ve = v;
    while (ve < e && *ve != L'#') ++ve;
    while (ve > v && IsBlank(ve[-1])) --ve;
    l.kind = ConfLine::KeyValue;
    l.key = b;
    l.keyLen = static_cast<int>(ke - b);
    l.val = v;
    l.valLen = static_cast<int>(ve - v);
    return l;
}

// Ruft fn(zeilenanfang, zeilenende_ohne_lf, peerIndex, ConfLine) fuer jede Zeile auf; peerIndex = -1 ausserhalb
// von [Peer], -2 in [Interface].
template <typename Fn> void ForEachConfLine(const wchar_t* text, Fn fn) {
    int section = -3, peer = -1;
    for (const wchar_t* p = text; *p;) {
        const wchar_t* e = p;
        while (*e && *e != L'\n') ++e;
        const ConfLine l = ParseConfLine(p, e);
        if (l.kind == ConfLine::Interface) section = -2;
        else if (l.kind == ConfLine::Peer) section = ++peer;
        else if (l.kind == ConfLine::OtherSection) section = -3;
        fn(p, e, section, l);
        p = *e ? e + 1 : e;
    }
}

void AppendN(wchar_t* out, size_t cap, size_t& o, const wchar_t* src, size_t n) {
    for (size_t i = 0; i < n && o + 1 < cap; ++i) out[o++] = src[i];
    out[o] = 0;
}

} // namespace

// Anzahl Zeilen (fuer die Puffergroesse beim Ein-/Ausblenden der Schluessel).
static size_t ConfLineCount(const wchar_t* text) {
    size_t n = 1;
    for (const wchar_t* q = text; *q; ++q)
        if (*q == L'\n') ++n;
    return n;
}

// Ersetzt PrivateKey und die PresharedKeys (nur bei Peers mit PublicKey) durch "(hidden)" und merkt sich die
// Werte. Rueckgabe: neuer Text (HeapAlloc) oder nullptr.
wchar_t* HideTunnelKeys(const wchar_t* text, HiddenKeys& k) {
    ZeroBytes(&k, sizeof k);
    ForEachConfLine(text, [&](const wchar_t*, const wchar_t*, int section, const ConfLine& l) {
        if (l.kind != ConfLine::KeyValue || l.valLen <= 0 || l.valLen >= kHiddenKeyChars || EqVal(l, kHiddenKey)) return;
        if (section == -2 && EqKey(l, L"PrivateKey")) {
            StrCopy(k.priv, static_cast<size_t>(l.valLen) + 1, l.val);
        } else if (section >= 0 && section < kHiddenMaxPeers) {
            if (EqKey(l, L"PublicKey")) StrCopy(k.peerPub[section], static_cast<size_t>(l.valLen) + 1, l.val);
            else if (EqKey(l, L"PresharedKey")) StrCopy(k.peerPsk[section], static_cast<size_t>(l.valLen) + 1, l.val);
            if (section + 1 > k.nPeers) k.nPeers = section + 1;
        }
    });
    // Jede Zeile kann hoechstens einen Schluessel enthalten: Platz fuer "(hidden)" je Zeile reicht immer
    // (frueher fest 512 Zeichen Reserve: viele kurze Schluessel wurden still abgeschnitten).
    const size_t cap = wcslen(text) + ConfLineCount(text) * _countof(kHiddenKey) + 1;
    wchar_t* out = static_cast<wchar_t*>(HeapAlloc(GetProcessHeap(), 0, cap * sizeof(wchar_t)));
    if (!out) return nullptr;
    size_t o = 0;
    out[0] = 0;
    ForEachConfLine(text, [&](const wchar_t* b, const wchar_t* e, int section, const ConfLine& l) {
        bool hide = false;
        if (l.kind == ConfLine::KeyValue && l.valLen > 0 && l.valLen < kHiddenKeyChars && !EqVal(l, kHiddenKey)) {
            if (section == -2 && EqKey(l, L"PrivateKey")) hide = true;
            else if (section >= 0 && section < kHiddenMaxPeers && EqKey(l, L"PresharedKey") && k.peerPub[section][0]) hide = true;
        }
        if (hide) {
            AppendN(out, cap, o, b, static_cast<size_t>(l.val - b));
            AppendN(out, cap, o, kHiddenKey, _countof(kHiddenKey) - 1);
            const wchar_t* rest = l.val + l.valLen;
            AppendN(out, cap, o, rest, static_cast<size_t>(e - rest));
        } else {
            AppendN(out, cap, o, b, static_cast<size_t>(e - b));
        }
        if (*e) AppendN(out, cap, o, L"\n", 1);
    });
    return out;
}

// Setzt fuer jedes "(hidden)" den gemerkten Schluessel wieder ein. PresharedKeys werden ueber den PublicKey
// ihres Peers zugeordnet (Reihenfolge der Peers darf sich aendern). Rueckgabe: neuer Text (HeapAlloc),
// nullptr bei Speichermangel; unknown = true, wenn ein "(hidden)" keinem gemerkten Schluessel zuzuordnen ist.
wchar_t* RestoreTunnelKeys(const wchar_t* text, const HiddenKeys& k, bool& unknown) {
    unknown = false;
    wchar_t pubs[kHiddenMaxPeers][kHiddenKeyChars] = {};
    ForEachConfLine(text, [&](const wchar_t*, const wchar_t*, int section, const ConfLine& l) {
        if (l.kind == ConfLine::KeyValue && section >= 0 && section < kHiddenMaxPeers && EqKey(l, L"PublicKey") &&
            l.valLen > 0 && l.valLen < kHiddenKeyChars)
            StrCopy(pubs[section], static_cast<size_t>(l.valLen) + 1, l.val);
    });
    const size_t cap = wcslen(text) + ConfLineCount(text) * kHiddenKeyChars + 1;   // je Zeile hoechstens ein Schluessel
    wchar_t* out = static_cast<wchar_t*>(HeapAlloc(GetProcessHeap(), 0, cap * sizeof(wchar_t)));
    if (!out) return nullptr;
    size_t o = 0;
    out[0] = 0;
    ForEachConfLine(text, [&](const wchar_t* b, const wchar_t* e, int section, const ConfLine& l) {
        const wchar_t* real = nullptr;
        if (l.kind == ConfLine::KeyValue && EqVal(l, kHiddenKey)) {
            if (section == -2 && EqKey(l, L"PrivateKey")) {
                real = k.priv[0] ? k.priv : nullptr;
            } else if (section >= 0 && EqKey(l, L"PresharedKey")) {
                for (int i = 0; section < kHiddenMaxPeers && pubs[section][0] && i < k.nPeers && !real; ++i)
                    if (k.peerPsk[i][0] && StrEq(k.peerPub[i], pubs[section])) real = k.peerPsk[i];
            }
            if (!real) unknown = true;
        }
        if (real) {
            AppendN(out, cap, o, b, static_cast<size_t>(l.val - b));
            AppendN(out, cap, o, real, wcslen(real));
            const wchar_t* rest = l.val + l.valLen;
            AppendN(out, cap, o, rest, static_cast<size_t>(e - rest));
        } else {
            AppendN(out, cap, o, b, static_cast<size_t>(e - b));
        }
        if (*e) AppendN(out, cap, o, L"\n", 1);
    });
    return out;
}

const wchar_t* NativeArch() {
    USHORT process = 0, native = 0;
    if (IsWow64Process2(GetCurrentProcess(), &process, &native) && native == IMAGE_FILE_MACHINE_ARM64) return L"arm64";
#if defined(_M_ARM64)
    return L"arm64";
#else
    return L"x64";
#endif
}

// =====================================================================================
// Portal-Anmeldung: Browser
namespace {
struct KnownBrowser { const wchar_t* exe; PortalBrowser kind; };
constexpr KnownBrowser kKnownBrowsers[] = {
    { L"msedge.exe",    PortalBrowser::Edge },
    { L"chrome.exe",    PortalBrowser::Chromium },
    { L"brave.exe",     PortalBrowser::Chromium },
    { L"vivaldi.exe",   PortalBrowser::Chromium },
    { L"firefox.exe",   PortalBrowser::Firefox },
    { L"librewolf.exe", PortalBrowser::Firefox },
    { L"waterfox.exe",  PortalBrowser::Firefox },
};
} // namespace

PortalBrowser PortalBrowserKind(const wchar_t* path) {
    if (!path) return PortalBrowser::Unknown;
    const wchar_t* base = path;
    for (const wchar_t* p = path; *p; ++p)
        if (*p == L'\\' || *p == L'/') base = p + 1;
    for (const KnownBrowser& k : kKnownBrowsers)
        if (StrIEq(base, k.exe)) return k.kind;
    return PortalBrowser::Unknown;
}

bool DefaultBrowserPath(wchar_t* out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = 0;
    if (cap > MAX_PATH) cap = MAX_PATH;
    DWORD cch = static_cast<DWORD>(cap);
    const HRESULT hr = AssocQueryStringW(ASSOCF_IS_PROTOCOL | ASSOCF_NOTRUNCATE, ASSOCSTR_EXECUTABLE, L"https",
                                         L"open", out, &cch);
    if (FAILED(hr) || !out[0]) { out[0] = 0; return false; }
    return true;
}

bool PortalBrowserCmdLine(const wchar_t* path, wchar_t* out, size_t cap) {
    switch (PortalBrowserKind(path)) {
    case PortalBrowser::Edge:     return FormatExact(out, cap, L"\"%ls\" --inprivate --new-window %ls", path, kPortalUrl);
    case PortalBrowser::Chromium: return FormatExact(out, cap, L"\"%ls\" --incognito --new-window %ls", path, kPortalUrl);
    case PortalBrowser::Firefox:  return FormatExact(out, cap, L"\"%ls\" -private-window %ls", path, kPortalUrl);
    case PortalBrowser::Unknown:  break;
    }
    return false;
}

bool LaunchPortalBrowser(const wchar_t* path, DWORD& err) {
    err = ERROR_BAD_PATHNAME;
    // Nur Laufwerkspfade wie C:\... (keine UNC-, Geraete- oder relativen Pfade)
    if (!path || !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
        path[1] != L':' || path[2] != L'\\')
        return false;
    const DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        err = ERROR_FILE_NOT_FOUND;
        return false;
    }
    wchar_t cmd[MAX_PATH + 128];
    if (!PortalBrowserCmdLine(path, cmd, _countof(cmd))) return false;
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof pi);
    if (!CreateProcessW(path, cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        err = GetLastError();
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    err = NO_ERROR;
    return true;
}

} // namespace wgas
