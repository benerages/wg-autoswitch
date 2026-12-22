#pragma once
// decide.h - reine Entscheidungslogik von WG-AutoSwitch.
//
// Keine Windows-Header, keine STL, keine Allokationen: Die Datei ist mit jedem
// C++20-Compiler uebersetzbar und wird in tests/test_decide.cpp ohne Windows getestet.
// Seit 1.10 steckt die Logik in Rust (rust/wgas-core, Schnittstelle wgas_core.h): Konstanten, Typen und
// Funktionsnamen bleiben hier, die Funktionen leiten weiter. Nur kleine Text-/Speicherhelfer bleiben in C++.
//
// Modell
//   * Jede aktive Netzschnittstelle (mit Standard-Gateway) liefert Merkmale (IfInfo).
//   * Regeln [network.<name>] aus config.ini ordnen einem Netz einen Tunnel zu
//     oder "none" (= vertrautes Netz, kein Tunnel). Erste passende Regel gewinnt.
//   * Unbekannte Netze bekommen den Standardtunnel (default_tunnel).
//   * Es laeuft hoechstens EIN Tunnel gleichzeitig (verhindert Routing-Konflikte
//     bei AllowedIPs = 0.0.0.0/0).

#include "wgas_core.h"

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
// Schutz vor Datenlecks, Werte wie in der Statuszeile GUARD: 0 aus, 1 beim Umschalten, 2 streng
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
extern "C" Decision wgas_decide(const Config* c, const IfInfo* ifs, int n, Connectivity conn, bool stateKnown,
                               bool captiveExpired);   // wgas_core.h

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

// "00:11:22:aa:bb:cc" oder "00-11-22-AA-BB-CC"
inline bool ParseMac(const wchar_t* s, unsigned char out[6]) { return wgas_parse_mac(s, out); }

inline bool MacEq(const unsigned char* a, const unsigned char* b) {
    for (int i = 0; i < 6; ++i) if (a[i] != b[i]) return false;
    return true;
}

inline bool MacIsZero(const unsigned char* m) {
    for (int i = 0; i < 6; ++i) if (m[i]) return false;
    return true;
}

// Nur Ziffern, max. 9 Stellen (kein Ueberlauf moeglich).
inline bool ParseUInt(const wchar_t* s, unsigned& out) { return wgas_parse_uint(s, &out); }

// "2,5", "2.5", "3" -> Millisekunden. Hoechstens drei Nachkommastellen, sonst false.
inline bool ParseSeconds(const wchar_t* s, unsigned& ms) { return wgas_parse_seconds(s, &ms); }

inline bool ContainsI(const wchar_t* s, const wchar_t* needle) {
    if (!s || !needle) return false;
    if (!*needle) return true;
    for (; *s; ++s)
        if (StartsWithI(s, needle)) return true;
    return false;
}

// Basisname vor dem ersten Punkt ist ein Windows-Geraetename (CON, PRN, AUX, NUL, COM1-9, LPT1-9).
inline bool IsReservedDosName(const wchar_t* s) { return wgas_is_reserved_dos_name(s); }

// Erlaubte Zeichen fuer Tunnelnamen von WireGuard fuer Windows: [A-Za-z0-9_=+.-], 1..32
// Ohne ".", "..", abschliessenden Punkt und reservierte Windows-Geraetenamen (CON, NUL, ...).
inline bool IsValidTunnelName(const wchar_t* s) { return wgas_is_valid_tunnel_name(s); }

// [A-Za-z0-9_.-], 1..kRuleLen-1
inline bool IsValidRuleName(const wchar_t* s) { return wgas_is_valid_rule_name(s); }

// [A-Za-z0-9.-], 1..kDnsLen-1
inline bool IsValidDnsSuffix(const wchar_t* s) { return wgas_is_valid_dns_suffix(s); }

// ------------------------------------------------------------ Versionen

// "1.2.3" oder "v1.2.3" -> {1,2,3}. Genau drei Zahlen, jeweils hoechstens 5 Stellen.
inline bool ParseVersion(const wchar_t* s, unsigned out[3]) { return wgas_parse_version(s, out); }

// <0: a aelter, 0: gleich, >0: a neuer
inline int CompareVersion(const unsigned a[3], const unsigned b[3]) {
    for (int i = 0; i < 3; ++i)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}

// ------------------------------------------------------------ Regeln

// Alle in der Regel angegebenen Merkmale muessen passen. Eine Regel ohne
// Merkmal passt nie (wird beim Laden ohnehin abgelehnt).
inline bool RuleMatches(const Rule& r, const IfInfo& f) { return wgas_rule_matches(&r, &f); }

// Sicherheitsregel: Eine Regel, die den Tunnel AUSSCHALTET (tunnel = none),
// braucht die Gateway-MAC plus mindestens ein weiteres Merkmal (DNS-Suffix, SSID
// oder BSSID). Eine SSID allein kann jeder faelschen. Regeln, die einen Tunnel
// EINSCHALTEN, sind unkritisch und duerfen ein einzelnes Merkmal haben.
inline bool RuleStrongEnough(const Rule& r) { return wgas_rule_strong_enough(&r); }

// Index der ersten passenden Regel, sonst -1.
inline int MatchRule(const Config& c, const IfInfo& f) { return wgas_match_rule(&c, &f); }

// Fingerabdruck der verbundenen Netze (FNV-1a, 64 Bit, reihenfolgeunabhaengig).
// Manuelles Schalten gilt, bis sich dieser Wert aendert. Die BSSID fliesst bewusst NICHT
// ein: WLAN-Roaming zwischen Access Points ist kein Netzwechsel.
inline unsigned long long NetFingerprint(const IfInfo* ifs, int n) { return wgas_net_fingerprint(ifs, n); }

// Kernentscheid (Regeln, Fail-safe, mehrere Schnittstellen, Captive Portal).
//   stateKnown = false  -> Netzwerk- oder Konfigurationszustand unklar -> Fail-safe
//   n == 0              -> kein Netz -> Tunnel aus, ausser no_network = on
//   mehrere Schnittstellen: Tunnel nur aus, wenn ALLE ein "none" ergeben.
//     Verlangen Schnittstellen verschiedene Tunnel -> Standardtunnel (Konflikt = Fail-safe).
//   captiveExpired = true -> die begrenzte Wartezeit auf die Portal-Anmeldung ist in dieser
//     Episode abgelaufen (siehe CaptiveEpisode): Tunnel wird nicht mehr zurueckgehalten.
inline Decision Decide(const Config& c, const IfInfo* ifs, int n, Connectivity conn, bool stateKnown,
                       bool captiveExpired = false) {
    // Captive Portal (Hotel, Zug), nur mit captive_portal = wait: Anmeldung ist nur ohne Tunnel
    // moeglich. Die Meldung "eingeschraenkt" kann ein fremdes Netz faelschen, deshalb ist das
    // Warten zeitlich begrenzt (captiveExpired) und standardmaessig aus.
    return wgas_decide(&c, ifs, n, conn, stateKnown, captiveExpired);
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
    return wgas_captive_update(&e, fp, conn, nowMs, timeoutMs);
}

// Nach Decide aufrufen: merkt den Beginn des Zurueckhaltens und liefert die verbleibende
// Wartezeit in ms (0 = kein Zurueckhalten, kein Zeitgeber noetig).
inline unsigned long long CaptiveRemaining(CaptiveEpisode& e, bool hold, unsigned long long nowMs,
                                           unsigned long long timeoutMs) {
    return wgas_captive_remaining(&e, hold, nowMs, timeoutMs);
}

// ------------------------------------------------------------ Toter Tunnel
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

inline void HealthReset(TunnelHealth& h, unsigned long long nowMs) { wgas_health_reset(&h, nowMs); }

// Erste Messung, kleiner gewordene Zaehler (Adapter neu angelegt) und grosse Messluecken (Standby) ergeben eine
// neue Basis ohne Urteil; eine Verwerfung zaehlt erst nach kHealthDiscardWaitMs (siehe oben).
inline HealthVerdict HealthUpdate(TunnelHealth& h, unsigned long long nowMs, unsigned long long rx,
                                  unsigned long long tx, unsigned long long disc = 0) {
    return wgas_health_update(&h, nowMs, rx, tx, disc);
}

// Was tun nach dem fails-ten Ausfall in Folge (1, 2, ...)? Die ersten kHealthRestarts Ausfaelle: Neustart.
// Danach einmal auf den Ersatztunnel (wenn moeglich), sonst Neustart mit Wartezeit (HealthBackoffMs).
enum class HealthAction : unsigned char { Restart, Fallback, Backoff };

inline HealthAction HealthOnDead(int fails, bool canFallback) { return wgas_health_on_dead(fails, canFallback); }

// Wartezeit vor dem naechsten Neustart im Backoff: 1 min, 5 min, danach alle 15 min.
inline unsigned long long HealthBackoffMs(int fails) { return wgas_health_backoff_ms(fails); }

// ------------------------------------------------------------ Schutz vor Datenlecks
//
// Ein WFP-Filtersatz ("Guard") sperrt in nicht vertrauten Netzen allen Verkehr ausser Infrastruktur
// (Loopback, DHCP, DNS zum Netz, IPv6-Nachbarerkennung), den Tunneldiensten und dem laufenden Tunnel-Adapter.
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
extern "C" GuardWant wgas_guard_decide(const GuardInput* in);   // wgas_core.h

// switching: nur bis der Tunnel laeuft, hoechstens bis zur Zeitgrenze; strict: immer, Adapter frei wenn er laeuft.
inline GuardWant GuardDecide(const GuardInput& in) { return wgas_guard_decide(&in); }

// Beginnt eine Umschaltung (nur switching)? cappedHere: in diesem Netz ist die Zeitgrenze schon einmal
// abgelaufen, ohne dass der Tunnel lief - dann keine neue Sperre bis zum naechsten Netzwechsel (sonst
// sperrte jede Startwiederholung erneut bis zu 30 s).
inline bool GuardBeginSwitch(LeakMode mode, bool wantTunnel, bool untrusted, bool tunnelUp, bool paused, bool portal,
                             bool cappedHere) {
    return wgas_guard_begin_switch(mode, wantTunnel, untrusted, tunnelUp, paused, portal, cappedHere);
}

// ------------------------------------------------------------ Hinweis bei Tunnelwechsel (nur Oberflaeche)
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
    return wgas_switch_note_on_status(&n, &v, nowMs);
}

// Zeitgeber abgelaufen (v = aktueller Stand). true = Hinweis fuer v.target zeigen.
inline bool SwitchNoteOnTimer(SwitchNotifier& n, const SwitchView& v, unsigned long long nowMs) {
    return wgas_switch_note_on_timer(&n, &v, nowMs);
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
    return wgas_switch_note_reason(&c, ifRule ? ifRule[0] : nullptr, nIf, target, &ifIdx);
}

// ------------------------------------------------------------ Standorthinweis (nur Oberflaeche)
//
// Ohne Standortzugriff liefert Windows 11 24H2+ fuer WLAN weder SSID noch BSSID. Die Statusliste enthaelt nur
// Schnittstellen, die verbunden sind (Betriebszustand "up" mit Standard-Gateway). Eine WLAN-Schnittstelle dort
// ohne SSID und ohne BSSID gilt als Anzeichen; kurz beim Verbinden oder Roaming kann das auch so aussehen,
// deshalb muss der Zustand kLocationHintMs lang bestehen, bevor der Hinweis erscheint.

constexpr unsigned long long kLocationHintMs = 10000;

inline bool WifiNameMissing(const IfInfo* ifs, int n) { return wgas_wifi_name_missing(ifs, n); }

struct LocationHint {
    bool               seen;       // Anzeichen im letzten Stand
    unsigned long long sinceMs;    // erstes Auftreten (ununterbrochen seitdem)
};

// valid = Dienst erreichbar. true = Hinweis zeigen.
inline bool LocationHintUpdate(LocationHint& h, bool valid, bool missing, unsigned long long nowMs) {
    return wgas_location_hint_update(&h, valid, missing, nowMs);
}

} // namespace wgas
