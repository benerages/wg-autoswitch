#pragma once
// decide.h - reine Entscheidungslogik von WG-AutoSwitch.
//
// Keine Windows-Header, keine STL, keine Allokationen: Die Datei ist mit jedem
// C++20-Compiler uebersetzbar und wird in tests/test_decide.cpp ohne Windows getestet.
//
// Modell
//   * Jede aktive Netzschnittstelle (mit Standard-Gateway) liefert Merkmale (IfInfo).
//   * Regeln [network.<name>] aus config.ini ordnen einem Netz einen Tunnel zu
//     oder "none" (= vertrautes Netz, kein Tunnel). Erste passende Regel gewinnt.
//   * Unbekannte Netze bekommen den Standardtunnel (default_tunnel).
//   * Es laeuft hoechstens EIN Tunnel gleichzeitig (verhindert Routing-Konflikte
//     bei AllowedIPs = 0.0.0.0/0).

namespace wgas {

constexpr int kNameLen    = 33;   // Tunnelname: max. 32 Zeichen (Vorgabe WireGuard fuer Windows)
constexpr int kSsidLen    = 33;   // SSID: max. 32 Byte -> max. 32 UTF-16-Einheiten
constexpr int kDnsLen     = 256;  // DNS-Suffix: max. 255 Zeichen
constexpr int kRuleLen    = 48;   // Regelname (Teil nach "network.")
constexpr int kAliasLen   = 64;   // Anzeigename der Schnittstelle
constexpr int kMaxTunnels = 16;
constexpr int kMaxRules   = 32;
constexpr int kMaxIfs     = 16;
constexpr int kNoTunnel   = -1;   // "kein Tunnel"

enum class IfKind : unsigned char { Other, Ethernet, Wifi, Mobile };
enum class Connectivity : unsigned char { Unknown, None, Local, Constrained, Internet };
// Schutz vor Datenlecks (B2), Werte wie in der Statuszeile GUARD: 0 aus, 1 beim Umschalten, 2 streng
enum class LeakMode : unsigned char { Off = 0, Switching = 1, Strict = 2 };

// Bewusst ohne Default-Member-Initialisierer: globale Instanzen landen so in .bss
// statt als initialisierte Daten im Binary (Groessenziel < 100 KB).
struct IfInfo {
    IfKind        kind;
    bool          hasMac;
    unsigned char gwMac[6];
    bool          hasSsid;
    wchar_t       ssid[kSsidLen];
    // SSID ist kein gueltiges UTF-8: ssid enthaelt dann nur eine Anzeige mit Ersatzzeichen, hasSsid bleibt
    // false. Verschiedene Netze koennten sonst dieselbe Anzeige ergeben - nie fuer Vergleiche oder Regeln.
    bool          ssidLossy;
    bool          hasBssid;              // MAC des WLAN-Access-Points
    unsigned char bssid[6];
    wchar_t       dnsSuffix[kDnsLen];
    wchar_t       alias[kAliasLen];      // nur fuer Anzeige/Protokoll
};

struct Rule {
    wchar_t       name[kRuleLen];
    bool          hasKind;  IfKind kind;
    bool          hasMac;   unsigned char gwMac[6];
    bool          hasDns;   wchar_t dnsSuffix[kDnsLen];
    bool          hasSsid;  wchar_t ssid[kSsidLen];
    bool          hasBssid; unsigned char bssid[6];
    int           tunnel;                // Index in Config::tunnels oder kNoTunnel
};

struct Config {
    unsigned debounceMs;
    int      defaultTunnel;              // fuer unbekannte Netze und Fail-safe
    bool     noNetworkOn;                // no_network = on -> Tunnel auch ohne Netz an
    bool     captiveWait;                // captive_portal = wait
    bool     healthCheck;                // health_check = on -> toten Tunnel erkennen und neu starten
    int      fallbackTunnel;             // fallback_tunnel: Index oder kNoTunnel
    LeakMode leakMode;                   // leak_protection = off|switching|strict
    int      tunnelCount;
    wchar_t  tunnels[kMaxTunnels][kNameLen];
    int      ruleCount;
    Rule     rules[kMaxRules];
};

struct Decision {
    int  tunnel;        // Index oder kNoTunnel
    bool captiveHold;   // Tunnel wegen Captive Portal zurueckgehalten
    bool failSafe;      // Zustand nicht bestimmbar -> Standardtunnel
    bool conflict;      // Schnittstellen verlangen verschiedene Tunnel -> Standardtunnel
};

// ------------------------------------------------------------ kleine Helfer

using SizeT = decltype(sizeof 0);   // size_t ohne Header

inline void ZeroBytes(void* p, SizeT n) {
    unsigned char* b = static_cast<unsigned char*>(p);
    while (n--) *b++ = 0;
}

inline void ResetConfig(Config& c) {
    ZeroBytes(&c, sizeof c);
    c.debounceMs    = 2500;
    c.defaultTunnel = kNoTunnel;
    c.noNetworkOn   = false;
    c.captiveWait   = false;
    c.healthCheck   = true;
    c.fallbackTunnel = kNoTunnel;
    c.leakMode      = LeakMode::Switching;
}

inline int StrLen(const wchar_t* s) { int n = 0; while (s[n]) ++n; return n; }

inline void StrCopy(wchar_t* dst, SizeT cap, const wchar_t* src) {
    if (cap == 0) return;
    SizeT i = 0;
    for (; i < cap - 1 && src[i]; ++i) dst[i] = src[i];
    dst[i] = 0;
}

inline wchar_t AsciiLower(wchar_t c) {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
}

inline bool StrEq(const wchar_t* a, const wchar_t* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

inline bool StrIEq(const wchar_t* a, const wchar_t* b) {
    while (*a && AsciiLower(*a) == AsciiLower(*b)) { ++a; ++b; }
    return AsciiLower(*a) == AsciiLower(*b);
}

inline bool StartsWithI(const wchar_t* s, const wchar_t* prefix) {
    while (*prefix) {
        if (AsciiLower(*s) != AsciiLower(*prefix)) return false;
        ++s; ++prefix;
    }
    return true;
}

inline int HexVal(wchar_t c) {
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
    return -1;
}

// "00:11:22:aa:bb:cc" oder "00-11-22-AA-BB-CC"
inline bool ParseMac(const wchar_t* s, unsigned char out[6]) {
    for (int i = 0; i < 6; ++i) {
        const int hi = HexVal(s[0]);
        const int lo = hi < 0 ? -1 : HexVal(s[1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<unsigned char>(hi * 16 + lo);
        s += 2;
        if (i < 5) {
            if (*s != L':' && *s != L'-') return false;
            ++s;
        }
    }
    return *s == 0;
}

inline bool MacEq(const unsigned char* a, const unsigned char* b) {
    for (int i = 0; i < 6; ++i) if (a[i] != b[i]) return false;
    return true;
}

inline bool MacIsZero(const unsigned char* m) {
    for (int i = 0; i < 6; ++i) if (m[i]) return false;
    return true;
}

// Nur Ziffern, max. 9 Stellen (kein Ueberlauf moeglich).
inline bool ParseUInt(const wchar_t* s, unsigned& out) {
    unsigned v = 0; int n = 0;
    for (; s[n]; ++n) {
        if (s[n] < L'0' || s[n] > L'9' || n >= 9) return false;
        v = v * 10 + static_cast<unsigned>(s[n] - L'0');
    }
    if (n == 0) return false;
    out = v;
    return true;
}

// "2,5", "2.5", "3" -> Millisekunden. Hoechstens drei Nachkommastellen, sonst false.
inline bool ParseSeconds(const wchar_t* s, unsigned& ms) {
    while (*s == L' ') ++s;
    unsigned whole = 0, frac = 0, scale = 1000;
    int digits = 0;
    for (; *s >= L'0' && *s <= L'9'; ++s, ++digits) {
        whole = whole * 10 + static_cast<unsigned>(*s - L'0');
        if (whole > 100) return false;
    }
    if (*s == L',' || *s == L'.') {
        ++s;
        for (int n = 0; *s >= L'0' && *s <= L'9'; ++s, ++n, ++digits) {
            if (n >= 3) return false;
            scale /= 10;
            frac += static_cast<unsigned>(*s - L'0') * scale;
        }
    }
    while (*s == L' ') ++s;
    if (*s || digits == 0) return false;
    ms = whole * 1000 + frac;
    return true;
}

inline bool ContainsI(const wchar_t* s, const wchar_t* needle) {
    if (!s || !needle) return false;
    if (!*needle) return true;
    for (; *s; ++s)
        if (StartsWithI(s, needle)) return true;
    return false;
}

inline bool IsReservedDosName(const wchar_t* s) {
    // Basisname vor dem ersten Punkt (z. B. "NUL" oder "CON.txt")
    wchar_t base[8];
    int n = 0;
    while (s[n] && s[n] != L'.') {
        if (n >= 5) return false;
        base[n] = AsciiLower(s[n]);
        ++n;
    }
    base[n] = 0;
    if (n == 3)
        return StrEq(base, L"con") || StrEq(base, L"prn") || StrEq(base, L"aux") || StrEq(base, L"nul");
    if (n == 4 && base[3] >= L'1' && base[3] <= L'9')
        return (base[0] == L'c' && base[1] == L'o' && base[2] == L'm') ||
               (base[0] == L'l' && base[1] == L'p' && base[2] == L't');
    return false;
}

// Erlaubte Zeichen fuer Tunnelnamen von WireGuard fuer Windows: [A-Za-z0-9_=+.-], 1..32
// Ohne ".", "..", abschliessenden Punkt und reservierte Windows-Geraetenamen (CON, NUL, ...).
inline bool IsValidTunnelName(const wchar_t* s) {
    int n = 0;
    for (; s[n]; ++n) {
        const wchar_t c = s[n];
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                        (c >= L'0' && c <= L'9') || c == L'_' || c == L'=' ||
                        c == L'+' || c == L'.' || c == L'-';
        if (!ok || n >= kNameLen - 1) return false;
    }
    if (n == 0 || StrIEq(s, L"none")) return false;
    if (s[n - 1] == L'.') return false;   // schliesst ".", ".." und "foo." aus
    if (IsReservedDosName(s)) return false;
    return true;
}

inline bool IsValidRuleName(const wchar_t* s) {
    int n = 0;
    for (; s[n]; ++n) {
        const wchar_t c = s[n];
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                        (c >= L'0' && c <= L'9') || c == L'_' || c == L'.' || c == L'-';
        if (!ok || n >= kRuleLen - 1) return false;
    }
    return n > 0;
}

inline bool IsValidDnsSuffix(const wchar_t* s) {
    int n = 0;
    for (; s[n]; ++n) {
        const wchar_t c = s[n];
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                        (c >= L'0' && c <= L'9') || c == L'.' || c == L'-';
        if (!ok || n >= kDnsLen - 1) return false;
    }
    return n > 0;
}

// ------------------------------------------------------------ Versionen

// "1.2.3" oder "v1.2.3" -> {1,2,3}. Genau drei Zahlen, jeweils hoechstens 5 Stellen.
inline bool ParseVersion(const wchar_t* s, unsigned out[3]) {
    if (*s == L'v' || *s == L'V') ++s;
    for (int i = 0; i < 3; ++i) {
        unsigned v = 0;
        int digits = 0;
        while (*s >= L'0' && *s <= L'9') {
            if (++digits > 5) return false;
            v = v * 10 + static_cast<unsigned>(*s - L'0');
            ++s;
        }
        if (!digits) return false;
        out[i] = v;
        if (i < 2) {
            if (*s != L'.') return false;
            ++s;
        }
    }
    return *s == 0;
}

// <0: a aelter, 0: gleich, >0: a neuer
inline int CompareVersion(const unsigned a[3], const unsigned b[3]) {
    for (int i = 0; i < 3; ++i)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}

// ------------------------------------------------------------ Regeln

// Alle in der Regel angegebenen Merkmale muessen passen. Eine Regel ohne
// Merkmal passt nie (wird beim Laden ohnehin abgelehnt).
inline bool RuleMatches(const Rule& r, const IfInfo& f) {
    int criteria = 0;
    if (r.hasKind) { ++criteria; if (r.kind != f.kind) return false; }
    if (r.hasMac)  { ++criteria; if (!f.hasMac || !MacEq(r.gwMac, f.gwMac)) return false; }
    if (r.hasDns)  { ++criteria; if (!StrIEq(r.dnsSuffix, f.dnsSuffix)) return false; }
    if (r.hasSsid) { ++criteria; if (!f.hasSsid || !StrEq(r.ssid, f.ssid)) return false; }
    if (r.hasBssid) { ++criteria; if (!f.hasBssid || !MacEq(r.bssid, f.bssid)) return false; }
    return criteria > 0;
}

// Sicherheitsregel: Eine Regel, die den Tunnel AUSSCHALTET (tunnel = none),
// braucht die Gateway-MAC plus mindestens ein weiteres Merkmal (DNS-Suffix, SSID
// oder BSSID). Eine SSID allein kann jeder faelschen. Regeln, die einen Tunnel
// EINSCHALTEN, sind unkritisch und duerfen ein einzelnes Merkmal haben.
inline bool RuleStrongEnough(const Rule& r) {
    if (!(r.hasKind || r.hasMac || r.hasDns || r.hasSsid || r.hasBssid)) return false;
    if (r.tunnel != kNoTunnel) return true;
    return r.hasMac && (r.hasDns || r.hasSsid || r.hasBssid);
}

inline int MatchRule(const Config& c, const IfInfo& f) {
    for (int i = 0; i < c.ruleCount; ++i)
        if (RuleMatches(c.rules[i], f)) return i;
    return -1;
}

// Fingerabdruck der verbundenen Netze (FNV-1a, 64 Bit, reihenfolgeunabhaengig).
// Manuelles Schalten gilt, bis sich dieser Wert aendert. Die BSSID fliesst bewusst NICHT
// ein: WLAN-Roaming zwischen Access Points ist kein Netzwechsel.
inline unsigned long long NetFingerprint(const IfInfo* ifs, int n) {
    unsigned long long acc = 14695981039346656037ull ^ (static_cast<unsigned long long>(n) * 0x9e3779b97f4a7c15ull);
    for (int i = 0; i < n; ++i) {
        const IfInfo& f = ifs[i];
        unsigned long long h = 14695981039346656037ull;
        auto mix = [&h](unsigned v) { h ^= v; h *= 1099511628211ull; };
        mix(static_cast<unsigned>(f.kind) + 1u);
        mix(f.hasMac ? 1u : 0u);
        if (f.hasMac) for (int k = 0; k < 6; ++k) mix(f.gwMac[k]);
        mix(0xFDu);
        for (const wchar_t* p = f.dnsSuffix; *p; ++p) mix(static_cast<unsigned>(AsciiLower(*p)));
        mix(0xFFu);
        mix(f.hasSsid ? 1u : 0u);
        if (f.hasSsid) for (const wchar_t* p = f.ssid; *p; ++p) mix(static_cast<unsigned>(*p));
        mix(0xFEu);
        // Kommutative Kombination ohne XOR-Ausloeschung identischer Schnittstellen
        h ^= h >> 33;
        h *= 0xff51afd7ed558ccdull;
        h ^= h >> 33;
        acc += h;
    }
    return acc;
}

// Kernentscheid (F2-F5, Captive Portal).
//   stateKnown = false  -> Netzwerk- oder Konfigurationszustand unklar -> Fail-safe (F4)
//   n == 0              -> kein Netz -> Tunnel aus (F3), ausser no_network = on
//   mehrere Schnittstellen (F5): Tunnel nur aus, wenn ALLE ein "none" ergeben.
//     Verlangen Schnittstellen verschiedene Tunnel -> Standardtunnel (Konflikt = Fail-safe).
//   captiveExpired = true -> die begrenzte Wartezeit auf die Portal-Anmeldung ist in dieser
//     Episode abgelaufen (siehe CaptiveEpisode): Tunnel wird nicht mehr zurueckgehalten.
inline Decision Decide(const Config& c, const IfInfo* ifs, int n, Connectivity conn, bool stateKnown,
                       bool captiveExpired = false) {
    Decision d{ kNoTunnel, false, false, false };
    if (!stateKnown || n < 0) {
        d.tunnel = c.defaultTunnel;
        d.failSafe = true;
        return d;
    }
    if (n == 0) {
        d.tunnel = c.noNetworkOn ? c.defaultTunnel : kNoTunnel;
        return d;
    }
    int chosen = kNoTunnel;
    bool conflict = false;
    for (int i = 0; i < n; ++i) {
        const int r = MatchRule(c, ifs[i]);
        const int want = (r >= 0) ? c.rules[r].tunnel : c.defaultTunnel;
        if (want == kNoTunnel) continue;
        if (chosen == kNoTunnel) chosen = want;
        else if (chosen != want) conflict = true;
    }
    d.conflict = conflict;
    d.tunnel = conflict ? c.defaultTunnel : chosen;

    // Captive Portal (Hotel, Zug), nur mit captive_portal = wait: Anmeldung ist nur ohne Tunnel
    // moeglich. Die Meldung "eingeschraenkt" kann ein fremdes Netz faelschen, deshalb ist das
    // Warten zeitlich begrenzt (captiveExpired) und standardmaessig aus.
    if (d.tunnel != kNoTunnel && conn == Connectivity::Constrained && c.captiveWait && !captiveExpired) {
        d.tunnel = kNoTunnel;
        d.captiveHold = true;
    }
    return d;
}

// Captive-Portal-Episode: begrenzt das Zurueckhalten des Tunnels auf timeoutMs je Netz.
// Eine Episode endet, wenn sich das Netz aendert (Fingerabdruck) oder Windows vollen
// Internetzugang meldet; kurze Zwischenzustaende (unbekannt, lokal) beenden sie nicht,
// sonst liesse sich die Grenze durch Flattern der Meldung beliebig verlaengern.
struct CaptiveEpisode {
    unsigned long long fp;        // Netz der laufenden Episode
    unsigned long long sinceMs;   // Beginn des Zurueckhaltens (0 = haelt nicht zurueck)
    bool               expired;   // Wartezeit in dieser Episode abgelaufen
};

// Vor Decide aufrufen (nur mit gueltigem Netzwerkzustand). Liefert true, wenn die Wartezeit
// gerade eben abgelaufen ist (fuer Protokoll/Benachrichtigung).
inline bool CaptiveUpdate(CaptiveEpisode& e, unsigned long long fp, Connectivity conn,
                          unsigned long long nowMs, unsigned long long timeoutMs) {
    if (fp != e.fp || conn == Connectivity::Internet) {
        e.fp = fp;
        e.sinceMs = 0;
        e.expired = false;
    }
    if (e.sinceMs && !e.expired && nowMs - e.sinceMs >= timeoutMs) {
        e.expired = true;
        return true;
    }
    return false;
}

// Nach Decide aufrufen: merkt den Beginn des Zurueckhaltens und liefert die verbleibende
// Wartezeit in ms (0 = kein Zurueckhalten, kein Zeitgeber noetig).
inline unsigned long long CaptiveRemaining(CaptiveEpisode& e, bool hold, unsigned long long nowMs,
                                           unsigned long long timeoutMs) {
    if (!hold) return 0;
    if (!e.sinceMs) e.sinceMs = nowMs ? nowMs : 1;
    const unsigned long long elapsed = nowMs >= e.sinceMs ? nowMs - e.sinceMs : 0;
    return elapsed >= timeoutMs ? 1 : timeoutMs - elapsed;
}

// ------------------------------------------------------------ Toter Tunnel (B1)
//
// Der Dienst liest alle kHealthTickMs die Zaehler des Tunnel-Adapters (Bytes empfangen/gesendet).
// "Tot" heisst: seit mindestens kHealthDeadMs kommt nichts mehr an (rx unveraendert), obwohl in dieser
// Zeit mindestens kHealthTxBytes gesendet wurden. Ein ruhender Tunnel (tx unveraendert) ist nie tot.
// Ohne Handshake (Netz blockiert den WireGuard-Port) zaehlt WireGuardNT nichts als gesendet: Pakete warten
// in einer Warteschlange und landen beim Ueberlauf oder nach 90 s Handshake-Versuchen in ifOutDiscards.
// Darum gelten mindestens kHealthDiscardPkts verworfene ausgehende Pakete ebenfalls als "gesendet";
// ist der Tunnel nur deshalb tot, ist unreachable gesetzt (Hinweis: Port gesperrt oder Portal-Anmeldung).
// Die ersten kHealthGraceMs nach dem (Neu-)Start fuehren nie zu "tot" (Handshake).
// Ablauf: HealthReset beim (Neu-)Start, gleich danach eine Basismessung (HealthUpdate liefert Wait),
// dann je Takt HealthUpdate.

constexpr unsigned long long kHealthTickMs   = 10000;
constexpr unsigned long long kHealthGraceMs  = 15000;
constexpr unsigned long long kHealthDeadMs   = 30000;
constexpr unsigned long long kHealthTxBytes  = 512;
constexpr unsigned long long kHealthDiscardPkts = 8;
// Verworfene Pakete zaehlen erst, wenn die erste Verwerfung so alt ist: Ein ruhender, gesunder Tunnel mit
// abgelaufenem Schluessel kann bei einem Schwall kurz ueberlaufen, bevor die Handshake-Antwort (1 RTT) da ist.
constexpr unsigned long long kHealthDiscardWaitMs = 15000;
constexpr unsigned long long kHealthGapMs    = 3 * kHealthTickMs;   // laengere Messluecke (Standby) -> neue Basis
constexpr int                kHealthRestarts = 2;     // Neustarts, bevor Ersatztunnel/Backoff greift

enum class HealthVerdict : unsigned char {
    Wait,    // Anlaufzeit oder erste Messung: noch kein Urteil
    Quiet,   // nichts empfangen, aber (noch) nicht tot
    Alive,   // seit der letzten Messung Daten empfangen
    Dead,
};

struct TunnelHealth {
    unsigned long long startMs;     // (Neu-)Start des Tunnels bzw. Beginn der Ueberwachung
    unsigned long long rxSinceMs;   // Zeitpunkt der letzten rx-Zunahme (bzw. der Basismessung)
    unsigned long long lastMs;      // Zeitpunkt der letzten Messung
    unsigned long long lastRx, lastTx, lastDisc;
    unsigned long long txAtRx;      // tx zum Zeitpunkt rxSinceMs
    unsigned long long discAtRx;    // verworfene ausgehende Pakete zum Zeitpunkt rxSinceMs
    unsigned long long discSinceMs; // Beginn des aktuellen Verwerfungs-Schwalls (gueltig, wenn discSeen)
    unsigned long long discLastMs;  // letzte Zunahme der verworfenen Pakete
    bool               discSeen;
    bool               have;        // Basismessung vorhanden
    bool               unreachable; // letztes "tot" nur wegen verworfener Pakete (kein Handshake)
};

inline void HealthReset(TunnelHealth& h, unsigned long long nowMs) {
    ZeroBytes(&h, sizeof h);
    h.startMs = nowMs;
}

inline HealthVerdict HealthUpdate(TunnelHealth& h, unsigned long long nowMs, unsigned long long rx,
                                  unsigned long long tx, unsigned long long disc = 0) {
    // Erste Messung oder Zaehler kleiner geworden (Adapter neu angelegt): neue Basis, kein Urteil.
    // Grosse Messluecke (Standby: GetTickCount64 laeuft weiter, Netz kommt erst wieder): neue Basis
    // samt neuer Anlaufzeit, sonst wuerde die Schlafenszeit als "nichts empfangen" gezaehlt.
    const bool gap = h.have && (nowMs < h.lastMs || nowMs - h.lastMs > kHealthGapMs);
    if (gap) h.startMs = nowMs;
    h.lastMs = nowMs;
    if (!h.have || gap || rx < h.lastRx || tx < h.lastTx || disc < h.lastDisc) {
        h.have = true;
        h.rxSinceMs = nowMs;
        h.lastRx = rx;
        h.lastTx = tx;
        h.lastDisc = disc;
        h.txAtRx = tx;
        h.discAtRx = disc;
        h.discSeen = false;
        h.unreachable = false;
        return HealthVerdict::Wait;
    }
    const bool rxGrew = rx > h.lastRx;
    const bool discGrew = disc > h.lastDisc;
    h.lastRx = rx;
    h.lastTx = tx;
    h.lastDisc = disc;
    if (rxGrew) {
        h.rxSinceMs = nowMs;
        h.txAtRx = tx;
        h.discAtRx = disc;
        h.discSeen = false;
        h.unreachable = false;
        return HealthVerdict::Alive;   // Lebenszeichen zaehlt auch in der Anlaufzeit
    }
    // Ein Schwall beginnt neu, wenn vorher laenger als kHealthDeadMs nichts verworfen wurde: Alte, vereinzelte
    // Verwerfungen duerfen die Wartezeit fuer einen spaeteren Schwall nicht verkuerzen.
    if (discGrew) {
        if (!h.discSeen || nowMs - h.discLastMs > kHealthDeadMs) h.discSinceMs = nowMs;
        h.discSeen = true;
        h.discLastMs = nowMs;
    }
    if (nowMs - h.startMs < kHealthGraceMs) return HealthVerdict::Wait;
    if (nowMs - h.rxSinceMs < kHealthDeadMs) return HealthVerdict::Quiet;
    const bool sent = tx - h.txAtRx >= kHealthTxBytes;
    const bool dropped = disc - h.discAtRx >= kHealthDiscardPkts && h.discSeen &&
                         nowMs - h.discSinceMs >= kHealthDiscardWaitMs;
    if (!sent && !dropped) return HealthVerdict::Quiet;
    h.unreachable = !sent;
    return HealthVerdict::Dead;
}

// Was tun nach dem fails-ten Ausfall in Folge (1, 2, ...)? Die ersten kHealthRestarts Ausfaelle: Neustart.
// Danach einmal auf den Ersatztunnel (wenn moeglich), sonst Neustart mit Wartezeit (HealthBackoffMs).
enum class HealthAction : unsigned char { Restart, Fallback, Backoff };

inline HealthAction HealthOnDead(int fails, bool canFallback) {
    if (fails <= kHealthRestarts) return HealthAction::Restart;
    return canFallback ? HealthAction::Fallback : HealthAction::Backoff;
}

// Wartezeit vor dem naechsten Neustart im Backoff: 1 min, 5 min, danach alle 15 min.
inline unsigned long long HealthBackoffMs(int fails) {
    const int stage = fails - kHealthRestarts;   // 1, 2, 3, ...
    return stage <= 1 ? 60000ull : stage == 2 ? 300000ull : 900000ull;
}

// ------------------------------------------------------------ Schutz vor Datenlecks (B2)
//
// Ein WFP-Filtersatz ("Guard") sperrt in nicht vertrauten Netzen allen Verkehr ausser Infrastruktur
// (Loopback, DHCP, DNS zum Netz, IPv6-Nachbarerkennung), wireguard.exe und dem laufenden Tunnel-Adapter.
//   switching: nur waehrend des Umschaltens zu einem Tunnel, hoechstens kGuardSwitchMs; laeuft der Tunnel
//              dann noch nicht, wird der Schutz aufgehoben (Ereignis "ungeschuetzt").
//   strict:    immer, wenn die Entscheidung ein Tunnel ist - auch waehrend der Tunnel laeuft (dann ist
//              der Tunnel-Adapter freigegeben) und wenn er ausfaellt; ohne Zeitgrenze.
// Pause, manuelles Trennen (Soll leer) und die Portal-Anmeldung heben ihn immer auf.

constexpr unsigned long long kGuardSwitchMs = 30000;

struct GuardInput {
    LeakMode mode;
    bool     wantTunnel;   // Soll ist ein Tunnel (leer: vertrautes Netz, kein Netz, Captive-Wartezeit, manuell getrennt)
    bool     untrusted;    // die automatische Entscheidung fuer das Netz ist ein Tunnel
    bool     tunnelUp;     // der Soll-Tunnel laeuft
    bool     paused;
    bool     manualOff;    // manuell getrennt
    bool     portal;       // Portal-Anmeldung (deren eigene Filter haben Vorrang)
    bool     switching;    // Umschaltung zum Tunnel laeuft (nur switching)
    bool     capExpired;   // Zeitgrenze der Umschaltung abgelaufen
};

struct GuardWant {
    bool on;             // Filtersatz aktiv
    bool tunnelPermit;   // Tunnel-Adapter (LUID) freigeben
};

inline GuardWant GuardDecide(const GuardInput& in) {
    GuardWant w{ false, false };
    if (in.mode == LeakMode::Off || in.paused || in.portal || in.manualOff || !in.wantTunnel || !in.untrusted)
        return w;
    if (in.mode == LeakMode::Strict) {
        w.on = true;
        w.tunnelPermit = in.tunnelUp;
        return w;
    }
    // switching: nur bis der Tunnel laeuft, hoechstens bis zur Zeitgrenze
    w.on = in.switching && !in.capExpired && !in.tunnelUp;
    return w;
}

// Beginnt eine Umschaltung (nur switching)? cappedHere: in diesem Netz ist die Zeitgrenze schon einmal
// abgelaufen, ohne dass der Tunnel lief - dann keine neue Sperre bis zum naechsten Netzwechsel (sonst
// sperrte jede Startwiederholung erneut bis zu 30 s).
inline bool GuardBeginSwitch(LeakMode mode, bool wantTunnel, bool untrusted, bool tunnelUp, bool paused, bool portal,
                             bool cappedHere) {
    return mode == LeakMode::Switching && wantTunnel && untrusted && !tunnelUp && !paused && !portal && !cappedHere;
}

// ------------------------------------------------------------ Hinweis bei Tunnelwechsel (B4, nur Oberflaeche)
//
// Die Oberflaeche meldet per Sprechblase, wenn die Automatik den Soll-Tunnel (Statuszeile TARGET) wechselt.
// Kein Hinweis fuer den ersten Stand nach dem Start bzw. nach dem (Wieder-)Verbinden mit dem Dienst, fuer
// Wechsel von Hand, Pause, Portal-Anmeldung und Captive-Warten (auch nicht beim Uebergang zurueck in die
// Automatik) und fuer das Umschalten auf den Ersatztunnel (dafuer gibt es den Hinweis der Ueberwachung).
// Entprellt: Eine Aenderung wartet kSwitchNoteSettleMs und mindestens bis kSwitchNoteGapMs nach dem letzten
// Hinweis; gemeldet wird nur der Endstand, und nichts, wenn er wieder dem zuletzt gemeldeten entspricht.

constexpr unsigned long long kSwitchNoteGapMs    = 10000;   // hoechstens ein Hinweis je 10 s
constexpr unsigned long long kSwitchNoteSettleMs = 3000;    // kurz warten, damit Zwischenstaende entfallen

struct SwitchView {
    bool               connected;   // Dienst erreichbar, Stand gueltig
    bool               automatic;   // Modus auto, keine Portal-Anmeldung, kein Captive-Warten
    bool               fallback;    // Ersatztunnel aktiv (FALLBACK)
    unsigned long long seq;         // SEQ des Dienstes; kleiner als zuletzt = Dienst neu gestartet
    const wchar_t*     target;      // Soll-Tunnel, leer = kein Tunnel
};

struct SwitchNotifier {
    bool               have;            // Vergleichsstand bekannt
    bool               prevAutomatic;   // letzter Stand war automatisch
    bool               prevFallback;    // letzter Stand mit Ersatztunnel
    bool               pending;         // Aenderung wartet bis dueMs
    bool               shownAny;        // schon ein Hinweis gezeigt (lastShownMs gueltig)
    unsigned long long seq, dueMs, lastShownMs;
    wchar_t            base[kNameLen];  // zuletzt gemeldeter bzw. Ausgangs-Soll-Tunnel
};

// Neuer Statusstand. true = Zeitgeber auf dueMs stellen (neu wartende Aenderung). Ist danach pending == false,
// kann ein laufender Zeitgeber entfallen.
inline bool SwitchNoteOnStatus(SwitchNotifier& n, const SwitchView& v, unsigned long long nowMs) {
    if (!v.connected) {   // Dienst weg: beim Wiederverbinden neuer Ausgangsstand
        n.have = n.pending = false;
        return false;
    }
    const bool restarted = n.have && v.seq < n.seq;
    const bool intoFallback = v.fallback && !(n.have && n.prevFallback);
    const bool rebase = !n.have || restarted || !v.automatic || !n.prevAutomatic || intoFallback;
    n.seq = v.seq;
    n.prevAutomatic = v.automatic;
    n.prevFallback = v.fallback;
    if (rebase) {
        n.have = true;
        n.pending = false;
        StrCopy(n.base, kNameLen, v.target);
        return false;
    }
    if (StrIEq(v.target, n.base)) {   // zurueck beim gemeldeten Stand: nichts melden
        n.pending = false;
        return false;
    }
    if (n.pending) return false;      // Zeitgeber laeuft schon; gemeldet wird der Stand bei Ablauf
    n.pending = true;
    n.dueMs = nowMs + kSwitchNoteSettleMs;
    if (n.shownAny && n.lastShownMs + kSwitchNoteGapMs > n.dueMs) n.dueMs = n.lastShownMs + kSwitchNoteGapMs;
    return true;
}

// Zeitgeber abgelaufen (v = aktueller Stand). true = Hinweis fuer v.target zeigen.
inline bool SwitchNoteOnTimer(SwitchNotifier& n, const SwitchView& v, unsigned long long nowMs) {
    if (!n.pending) return false;
    n.pending = false;
    if (!n.have || !v.connected || !v.automatic || StrIEq(v.target, n.base)) return false;
    StrCopy(n.base, kNameLen, v.target);
    n.shownAny = true;
    n.lastShownMs = nowMs;
    return true;
}

enum class SwitchReason : unsigned char {
    TunnelOn,       // "Tunnel X an – <Regel>" bzw. "unbekanntes Netz" (ifIdx < 0)
    OffTrusted,     // "Tunnel aus – <Regel> (vertrautes Netz)"
    OffNoNetwork,   // "Tunnel aus – kein Netz"
    OffUnknown,     // "Tunnel aus – unbekanntes Netz" (kein Standardtunnel)
};

// Grund des Stands: Regel (Name in ifRule[ifIdx], wie der Dienst sie je Schnittstelle meldet), deren Tunnel
// dem Soll entspricht bzw. die "none" verlangt. ifIdx = -1, wenn keine Regel ihn erklaert.
inline SwitchReason SwitchNoteReason(const Config& c, const wchar_t (*ifRule)[kRuleLen], int nIf, const wchar_t* target,
                                     int& ifIdx) {
    ifIdx = -1;
    const bool on = target[0] != 0;
    if (!on && nIf <= 0) return SwitchReason::OffNoNetwork;
    for (int k = 0; k < nIf && ifIdx < 0; ++k) {
        if (!ifRule[k][0]) continue;
        for (int ri = 0; ri < c.ruleCount; ++ri) {
            const Rule& r = c.rules[ri];
            if (!StrIEq(r.name, ifRule[k])) continue;
            const bool match = on ? (r.tunnel >= 0 && r.tunnel < c.tunnelCount && StrIEq(c.tunnels[r.tunnel], target))
                                  : r.tunnel == kNoTunnel;
            if (match) ifIdx = k;
            break;
        }
    }
    if (on) return SwitchReason::TunnelOn;
    return ifIdx >= 0 ? SwitchReason::OffTrusted : SwitchReason::OffUnknown;
}

// ------------------------------------------------------------ Standorthinweis (B5, nur Oberflaeche)
//
// Ohne Standortzugriff liefert Windows 11 24H2+ fuer WLAN weder SSID noch BSSID. Die Statusliste enthaelt nur
// Schnittstellen, die verbunden sind (Betriebszustand "up" mit Standard-Gateway). Eine WLAN-Schnittstelle dort
// ohne SSID und ohne BSSID gilt als Anzeichen; kurz beim Verbinden oder Roaming kann das auch so aussehen,
// deshalb muss der Zustand kLocationHintMs lang bestehen, bevor der Hinweis erscheint.

constexpr unsigned long long kLocationHintMs = 10000;

inline bool WifiNameMissing(const IfInfo* ifs, int n) {
    for (int i = 0; i < n; ++i)
        if (ifs[i].kind == IfKind::Wifi && !ifs[i].hasSsid && !ifs[i].hasBssid) return true;
    return false;
}

struct LocationHint {
    bool               seen;       // Anzeichen im letzten Stand
    unsigned long long sinceMs;    // erstes Auftreten (ununterbrochen seitdem)
};

// valid = Dienst erreichbar. true = Hinweis zeigen.
inline bool LocationHintUpdate(LocationHint& h, bool valid, bool missing, unsigned long long nowMs) {
    if (!valid || !missing) {
        h.seen = false;
        return false;
    }
    if (!h.seen) {
        h.seen = true;
        h.sinceMs = nowMs;
    }
    return nowMs - h.sinceMs >= kLocationHintMs;
}

} // namespace wgas
