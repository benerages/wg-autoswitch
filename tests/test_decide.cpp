// test_decide.cpp - Unit-Tests der reinen Entscheidungslogik (ohne Windows-APIs).
// Windows:  build.cmd test
// Linux:    (cd rust && cargo build --release -p wgas-core) &&
//           g++ -std=c++20 -Wall -Wextra -Werror tests/test_decide.cpp rust/target/release/libwgas_core.a
//               -lpthread -ldl -lm -o test && ./test   (eine Zeile; kein "\" am Kommentarende: -Wcomment)
#include "../src/decide.h"
#include "../src/wgas_core.h"
#include <cstddef>
#include <cstdio>
#include <cstring>

using namespace wgas;

static int g_fail = 0, g_run = 0;
#define CHECK(cond) do { ++g_run; if (!(cond)) { std::printf("FEHLER %s:%d: %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

static const unsigned char kHomeMac[6]   = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
static const unsigned char kOfficeMac[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
static const unsigned char kOtherMac[6]  = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };

static void Mac(unsigned char* dst, const unsigned char* src) { for (int i = 0; i < 6; ++i) dst[i] = src[i]; }

// Grundkonfiguration der Tests: Tunnel 0 = wg-home (Standard), 1 = wg-office.
// Jeder Block, der etwas daran aendert, baut sich mit FreshConfig() eine frische Kopie; die gemeinsame
// Grundkonfiguration ist nur lesend erreichbar (const). So kann keine Aenderung in spaetere Bloecke
// durchsickern, auch wenn ein Block das Zuruecksetzen vergisst oder vorzeitig endet.
static void MakeBaseConfig(Config& c) {
    ResetConfig(c);
    StrCopy(c.tunnels[0], kNameLen, L"wg-home");
    StrCopy(c.tunnels[1], kNameLen, L"wg-office");
    c.tunnelCount = 2;
    c.defaultTunnel = 0;

    Rule& lan = c.rules[0];             // Zuhause LAN -> kein Tunnel
    StrCopy(lan.name, kRuleLen, L"home-lan");
    lan.hasKind = true; lan.kind = IfKind::Ethernet;
    lan.hasMac = true;  Mac(lan.gwMac, kHomeMac);
    lan.hasDns = true;  StrCopy(lan.dnsSuffix, kDnsLen, L"home.lan");
    lan.tunnel = kNoTunnel;

    Rule& wlan = c.rules[1];            // Zuhause WLAN -> kein Tunnel
    StrCopy(wlan.name, kRuleLen, L"home-wlan");
    wlan.hasKind = true; wlan.kind = IfKind::Wifi;
    wlan.hasSsid = true; StrCopy(wlan.ssid, kSsidLen, L"MeinWLAN");
    wlan.hasMac = true;  Mac(wlan.gwMac, kHomeMac);
    wlan.tunnel = kNoTunnel;

    Rule& office = c.rules[2];          // Buero -> wg-office
    StrCopy(office.name, kRuleLen, L"office");
    office.hasMac = true; Mac(office.gwMac, kOfficeMac);
    office.hasDns = true; StrCopy(office.dnsSuffix, kDnsLen, L"corp.example");
    office.tunnel = 1;

    c.ruleCount = 3;
}

// Config ist gross (Regeln mit Textfeldern): statischer Speicher statt je Block eine Kopie auf dem Stack.
static Config g_baseStore, g_freshStore;
static const Config& BaseConfig() { return g_baseStore; }
static Config& FreshConfig() {
    MakeBaseConfig(g_freshStore);
    return g_freshStore;
}

static IfInfo MakeIf(IfKind k, const unsigned char* mac, const wchar_t* dns, const wchar_t* ssid) {
    IfInfo f;
    ZeroBytes(&f, sizeof f);
    f.kind = k;
    if (mac) { f.hasMac = true; Mac(f.gwMac, mac); }
    StrCopy(f.dnsSuffix, kDnsLen, dns ? dns : L"");
    if (ssid) { f.hasSsid = true; StrCopy(f.ssid, kSsidLen, ssid); }
    return f;
}

// Speicherlayout: wgas-core (Rust) muss die Typen aus decide.h exakt gleich sehen - Groessen und jedes Feld.
static void TestLayout() {
    WgasLayout l;
    std::memset(&l, 0xFF, sizeof l);
    wgas_core_layout(&l);
    const unsigned sizes[] = { sizeof(IfInfo), sizeof(Rule), sizeof(Config), sizeof(Decision), sizeof(CaptiveEpisode),
                               sizeof(TunnelHealth), sizeof(GuardInput), sizeof(GuardWant), sizeof(SwitchView),
                               sizeof(SwitchNotifier), sizeof(LocationHint) };
#define O(T, f) static_cast<unsigned>(offsetof(T, f))
    const unsigned offsets[] = {
        O(IfInfo, kind), O(IfInfo, hasMac), O(IfInfo, gwMac), O(IfInfo, hasSsid), O(IfInfo, ssid), O(IfInfo, ssidLossy),
        O(IfInfo, hasBssid), O(IfInfo, bssid), O(IfInfo, dnsSuffix), O(IfInfo, alias),
        O(Rule, name), O(Rule, hasKind), O(Rule, kind), O(Rule, hasMac), O(Rule, gwMac), O(Rule, hasDns),
        O(Rule, dnsSuffix), O(Rule, hasSsid), O(Rule, ssid), O(Rule, hasBssid), O(Rule, bssid), O(Rule, tunnel),
        O(Config, debounceMs), O(Config, defaultTunnel), O(Config, noNetworkOn), O(Config, captiveWait),
        O(Config, healthCheck), O(Config, fallbackTunnel), O(Config, leakMode), O(Config, tunnelCount),
        O(Config, tunnels), O(Config, ruleCount), O(Config, rules),
        O(Decision, tunnel), O(Decision, captiveHold), O(Decision, failSafe), O(Decision, conflict),
        O(CaptiveEpisode, fp), O(CaptiveEpisode, sinceMs), O(CaptiveEpisode, expired),
        O(TunnelHealth, startMs), O(TunnelHealth, rxSinceMs), O(TunnelHealth, lastMs), O(TunnelHealth, lastRx),
        O(TunnelHealth, lastTx), O(TunnelHealth, lastDisc), O(TunnelHealth, txAtRx), O(TunnelHealth, discAtRx),
        O(TunnelHealth, discSinceMs), O(TunnelHealth, discLastMs), O(TunnelHealth, discSeen), O(TunnelHealth, have),
        O(TunnelHealth, unreachable),
        O(GuardInput, mode), O(GuardInput, wantTunnel), O(GuardInput, untrusted), O(GuardInput, tunnelUp),
        O(GuardInput, paused), O(GuardInput, manualOff), O(GuardInput, portal), O(GuardInput, switching),
        O(GuardInput, capExpired),
        O(GuardWant, on), O(GuardWant, tunnelPermit),
        O(SwitchView, connected), O(SwitchView, automatic), O(SwitchView, fallback), O(SwitchView, seq),
        O(SwitchView, target),
        O(SwitchNotifier, have), O(SwitchNotifier, prevAutomatic), O(SwitchNotifier, prevFallback),
        O(SwitchNotifier, pending), O(SwitchNotifier, shownAny), O(SwitchNotifier, seq), O(SwitchNotifier, dueMs),
        O(SwitchNotifier, lastShownMs), O(SwitchNotifier, base),
        O(LocationHint, seen), O(LocationHint, sinceMs),
    };
#undef O
    static_assert(sizeof sizes / sizeof sizes[0] == sizeof l.size / sizeof l.size[0], "size[] passt nicht");
    static_assert(sizeof offsets / sizeof offsets[0] == sizeof l.offset / sizeof l.offset[0], "offset[] passt nicht");
    for (unsigned i = 0; i < sizeof sizes / sizeof sizes[0]; ++i) {
        CHECK(l.size[i] == sizes[i]);
        if (l.size[i] != sizes[i]) std::printf("  Typ %u: Rust %u, C++ %u\n", i, l.size[i], sizes[i]);
    }
    for (unsigned i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
        CHECK(l.offset[i] == offsets[i]);
        if (l.offset[i] != offsets[i]) std::printf("  Feld %u: Rust %u, C++ %u\n", i, l.offset[i], offsets[i]);
    }
}

int main() {
    CHECK(wgas_core_abi_version() == 1u);   // Rust-Bibliothek wgas-core ist gelinkt
    TestLayout();
    MakeBaseConfig(g_baseStore);
    const Config& base = BaseConfig();
    const auto Inet = Connectivity::Internet;

    // Kein Netz -> aus; no_network=on -> an
    {
        Decision d = Decide(base, nullptr, 0, Connectivity::None, true);
        CHECK(d.tunnel == kNoTunnel);
        Config& c = FreshConfig();
        c.noNetworkOn = true;
        d = Decide(c, nullptr, 0, Connectivity::None, true);
        CHECK(d.tunnel == 0);
    }
    // Zuhause LAN -> aus
    {
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr) };
        CHECK(Decide(base, f, 1, Inet, true).tunnel == kNoTunnel);
    }
    // DNS-Suffix ohne Gross-/Kleinschreibung
    {
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kHomeMac, L"HOME.Lan", nullptr) };
        CHECK(Decide(base, f, 1, Inet, true).tunnel == kNoTunnel);
    }
    // Gefaelschtes Netz: gleicher DNS-Suffix, andere Gateway-MAC -> Standardtunnel
    {
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kOtherMac, L"home.lan", nullptr) };
        CHECK(Decide(base, f, 1, Inet, true).tunnel == 0);
    }
    // Gefaelschte SSID ohne passende MAC -> Standardtunnel
    {
        IfInfo f[1] = { MakeIf(IfKind::Wifi, kOtherMac, L"", L"MeinWLAN") };
        CHECK(Decide(base, f, 1, Inet, true).tunnel == 0);
    }
    // MAC nicht ermittelbar -> Standardtunnel
    {
        IfInfo f[1] = { MakeIf(IfKind::Wifi, nullptr, L"", L"MeinWLAN") };
        CHECK(Decide(base, f, 1, Inet, true).tunnel == 0);
    }
    // SSID ist case-sensitiv
    {
        IfInfo f[1] = { MakeIf(IfKind::Wifi, kHomeMac, L"", L"meinwlan") };
        CHECK(Decide(base, f, 1, Inet, true).tunnel == 0);
    }
    // Zuhause WLAN -> aus
    {
        IfInfo f[1] = { MakeIf(IfKind::Wifi, kHomeMac, L"", L"MeinWLAN") };
        CHECK(Decide(base, f, 1, Inet, true).tunnel == kNoTunnel);
    }
    // Docking zuhause (LAN + WLAN vertraut) -> aus
    {
        IfInfo f[2] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr),
                        MakeIf(IfKind::Wifi, kHomeMac, L"", L"MeinWLAN") };
        CHECK(Decide(base, f, 2, Inet, true).tunnel == kNoTunnel);
    }
    // LAN vertraut + WLAN unbekannt -> Standardtunnel
    {
        IfInfo f[2] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr),
                        MakeIf(IfKind::Wifi, kOtherMac, L"", L"Hotel") };
        CHECK(Decide(base, f, 2, Inet, true).tunnel == 0);
    }
    // Buero -> wg-office
    {
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kOfficeMac, L"corp.example", nullptr) };
        CHECK(Decide(base, f, 1, Inet, true).tunnel == 1);
    }
    // Buero + vertrautes Heimnetz -> wg-office
    {
        IfInfo f[2] = { MakeIf(IfKind::Ethernet, kOfficeMac, L"corp.example", nullptr),
                        MakeIf(IfKind::Wifi, kHomeMac, L"", L"MeinWLAN") };
        CHECK(Decide(base, f, 2, Inet, true).tunnel == 1);
    }
    // Konflikt Buero + unbekannt -> Standardtunnel (conflict == true)
    {
        IfInfo f[2] = { MakeIf(IfKind::Ethernet, kOfficeMac, L"corp.example", nullptr),
                        MakeIf(IfKind::Mobile, kOtherMac, L"", nullptr) };
        Decision d = Decide(base, f, 2, Inet, true);
        CHECK(d.tunnel == 0 && d.conflict && !d.failSafe);
    }
    // Zustand unbekannt -> Standardtunnel, failSafe
    {
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr) };
        Decision d = Decide(base, f, 1, Inet, false);
        CHECK(d.tunnel == 0 && d.failSafe);
    }
    // Captive Portal: Vorgabe "ignore" -> Tunnel bleibt auch bei eingeschraenkter Konnektivitaet an
    {
        Config def;
        ResetConfig(def);
        CHECK(!def.captiveWait);
        IfInfo f[1] = { MakeIf(IfKind::Wifi, kOtherMac, L"", L"Hotel-Gast") };
        CHECK(!base.captiveWait);
        Decision d = Decide(base, f, 1, Connectivity::Constrained, true);
        CHECK(d.tunnel == 0 && !d.captiveHold);
    }
    // Captive Portal mit "wait": unbekanntes Netz, eingeschraenkt -> warten, aber nur bis zum Ablauf
    {
        Config& c = FreshConfig();
        c.captiveWait = true;
        IfInfo f[1] = { MakeIf(IfKind::Wifi, kOtherMac, L"", L"Hotel-Gast") };
        Decision d = Decide(c, f, 1, Connectivity::Constrained, true);
        CHECK(d.tunnel == kNoTunnel && d.captiveHold);
        d = Decide(c, f, 1, Connectivity::Internet, true);
        CHECK(d.tunnel == 0 && !d.captiveHold);
        d = Decide(c, f, 1, Connectivity::Constrained, true, true);   // Wartezeit abgelaufen
        CHECK(d.tunnel == 0 && !d.captiveHold);
        c.captiveWait = false;
        d = Decide(c, f, 1, Connectivity::Constrained, true);
        CHECK(d.tunnel == 0 && !d.captiveHold);
    }
    // Captive-Status ist irrelevant, wenn Tunnel ohnehin aus
    {
        Config& c = FreshConfig();
        c.captiveWait = true;
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr) };
        Decision d = Decide(c, f, 1, Connectivity::Constrained, true);
        CHECK(d.tunnel == kNoTunnel && !d.captiveHold);
    }
    // Captive-Episode: hoechstens 5 Minuten je Netz, Ende bei Netzwechsel oder Internet
    {
        const unsigned long long kTo = 5ull * 60 * 1000;
        CaptiveEpisode e;
        ZeroBytes(&e, sizeof e);
        const auto C = Connectivity::Constrained;
        CHECK(!CaptiveUpdate(e, 111, C, 1000, kTo) && !e.expired);
        CHECK(CaptiveRemaining(e, true, 1000, kTo) == kTo);              // Beginn des Wartens
        CHECK(!CaptiveUpdate(e, 111, C, 1000 + kTo - 1, kTo) && !e.expired);
        CHECK(CaptiveRemaining(e, true, 1000 + kTo - 1, kTo) == 1);
        CHECK(!CaptiveUpdate(e, 111, Connectivity::Unknown, 2000, kTo));  // Flattern beendet nicht
        CHECK(CaptiveUpdate(e, 111, C, 1000 + kTo, kTo) && e.expired);    // abgelaufen
        CHECK(!CaptiveUpdate(e, 111, C, 1000 + 2 * kTo, kTo) && e.expired);  // bleibt abgelaufen
        CHECK(CaptiveRemaining(e, false, 1000 + 2 * kTo, kTo) == 0);
        CHECK(!CaptiveUpdate(e, 222, C, 1000 + 2 * kTo, kTo) && !e.expired && e.sinceMs == 0);  // Netzwechsel
        CaptiveRemaining(e, true, 5000 + 2 * kTo, kTo);
        CHECK(e.sinceMs != 0);
        CHECK(!CaptiveUpdate(e, 222, Connectivity::Internet, 6000 + 2 * kTo, kTo) && e.sinceMs == 0);  // Anmeldung ok
        CHECK(CaptiveRemaining(e, false, 6000 + 2 * kTo, kTo) == 0 && e.sinceMs == 0);
    }
    // Hotspot vom Handy (Mobilfunk/USB) -> unbekannt -> Standardtunnel
    {
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kOtherMac, L"", nullptr) };
        CHECK(Decide(base, f, 1, Connectivity::Local, true).tunnel == 0);
    }
    // ParseMac
    {
        unsigned char m[6];
        CHECK(ParseMac(L"00:11:22:33:44:55", m) && MacEq(m, kHomeMac));
        CHECK(ParseMac(L"AA-BB-CC-DD-EE-FF", m) && MacEq(m, kOfficeMac));
        CHECK(!ParseMac(L"00:11:22:33:44", m));
        CHECK(!ParseMac(L"00:11:22:33:44:55:66", m));
        CHECK(!ParseMac(L"00:11:22:33:44:5g", m));
        CHECK(!ParseMac(L"", m));
    }
    // RuleStrongEnough
    {
        Rule r; ZeroBytes(&r, sizeof r); r.tunnel = kNoTunnel;
        r.hasSsid = true;                 CHECK(!RuleStrongEnough(r));  // nur SSID
        r.hasSsid = false; r.hasMac = true; CHECK(!RuleStrongEnough(r)); // nur MAC
        r.hasSsid = true;                 CHECK(RuleStrongEnough(r));   // MAC + SSID
        r.hasSsid = false; r.hasDns = true; CHECK(RuleStrongEnough(r));  // MAC + DNS
        r.hasMac = false; r.hasSsid = true; CHECK(!RuleStrongEnough(r)); // DNS + SSID ohne MAC
        r.tunnel = 1;                     CHECK(RuleStrongEnough(r));   // Tunnel-Regel
        Rule e; ZeroBytes(&e, sizeof e); e.tunnel = 1; CHECK(!RuleStrongEnough(e)); // leer
    }
    // Namen und Zahlen
    {
        CHECK(IsValidTunnelName(L"wg-home"));
        CHECK(IsValidTunnelName(L"a_b=c+d.e-f"));
        CHECK(!IsValidTunnelName(L""));
        CHECK(!IsValidTunnelName(L"none"));
        CHECK(!IsValidTunnelName(L"mit leerzeichen"));
        CHECK(!IsValidTunnelName(L"..\\x"));
        CHECK(!IsValidTunnelName(L"."));
        CHECK(!IsValidTunnelName(L".."));
        CHECK(!IsValidTunnelName(L"wg-home."));
        CHECK(!IsValidTunnelName(L"CON"));
        CHECK(!IsValidTunnelName(L"nul"));
        CHECK(!IsValidTunnelName(L"Aux.1"));
        CHECK(!IsValidTunnelName(L"COM1"));
        CHECK(!IsValidTunnelName(L"lpt9.conf"));
        CHECK(IsValidTunnelName(L"com10"));
        CHECK(IsValidTunnelName(L"console"));
        CHECK(ContainsI(L"WireGuard Tunnel", L"wireguard"));
        CHECK(!ContainsI(L"Intel Ethernet", L"wireguard"));
        CHECK(!IsValidTunnelName(L"123456789012345678901234567890123")); // 33 Zeichen
        CHECK(IsValidTunnelName(L"12345678901234567890123456789012"));   // 32 Zeichen
        CHECK(IsValidDnsSuffix(L"home.lan") && !IsValidDnsSuffix(L"home lan"));
        unsigned v = 0;
        CHECK(ParseUInt(L"2500", v) && v == 2500);
        CHECK(!ParseUInt(L"25x", v) && !ParseUInt(L"", v) && !ParseUInt(L"1234567890", v));
        unsigned ms = 0;
        CHECK(ParseSeconds(L"2,5", ms) && ms == 2500);
        CHECK(ParseSeconds(L"2.5", ms) && ms == 2500);
        CHECK(ParseSeconds(L" 0,5 ", ms) && ms == 500);
        CHECK(ParseSeconds(L"10", ms) && ms == 10000);
        CHECK(ParseSeconds(L"1.025", ms) && ms == 1025);
        CHECK(!ParseSeconds(L"1.0005", ms));
        CHECK(!ParseSeconds(L"", ms) && !ParseSeconds(L".", ms) && !ParseSeconds(L"101", ms));
    }

    // BSSID als zweites Merkmal
    {
        static const unsigned char kAp[6] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 };
        Rule r; ZeroBytes(&r, sizeof r); r.tunnel = kNoTunnel;
        r.hasMac = true; Mac(r.gwMac, kHomeMac);
        r.hasBssid = true; Mac(r.bssid, kAp);
        CHECK(RuleStrongEnough(r));
        IfInfo f = MakeIf(IfKind::Wifi, kHomeMac, L"", L"X");
        CHECK(!RuleMatches(r, f));                 // BSSID fehlt
        f.hasBssid = true; Mac(f.bssid, kAp);
        CHECK(RuleMatches(r, f));
        f.bssid[5] = 0x61;
        CHECK(!RuleMatches(r, f));                 // anderer Access Point
    }
    // SSID kein gueltiges UTF-8 (nur Anzeige mit Ersatzzeichen): passt nie auf eine SSID-Regel
    {
        Rule r; ZeroBytes(&r, sizeof r); r.tunnel = kNoTunnel;
        r.hasMac = true; Mac(r.gwMac, kHomeMac);
        r.hasSsid = true; StrCopy(r.ssid, kSsidLen, L"Caf\xFFFD");
        IfInfo f = MakeIf(IfKind::Wifi, kHomeMac, L"", nullptr);
        StrCopy(f.ssid, kSsidLen, L"Caf\xFFFD");
        f.ssidLossy = true;
        CHECK(!RuleMatches(r, f));
        f.hasSsid = true; f.ssidLossy = false;     // dieselbe SSID gueltig gelesen: passt
        CHECK(RuleMatches(r, f));
    }
    // Fingerabdruck: Roaming (andere BSSID) aendert ihn nicht, anderes Netz schon
    {
        IfInfo a[1] = { MakeIf(IfKind::Wifi, kHomeMac, L"home.lan", L"MeinWLAN") };
        IfInfo b[1] = { a[0] };
        b[0].hasBssid = true; b[0].bssid[0] = 1;
        CHECK(NetFingerprint(a, 1) == NetFingerprint(b, 1));
        IfInfo c[1] = { MakeIf(IfKind::Wifi, kOtherMac, L"home.lan", L"MeinWLAN") };
        CHECK(NetFingerprint(a, 1) != NetFingerprint(c, 1));
        IfInfo d[1] = { MakeIf(IfKind::Wifi, kHomeMac, L"HOME.LAN", L"MeinWLAN") };
        CHECK(NetFingerprint(a, 1) == NetFingerprint(d, 1));  // DNS-Suffix ohne Gross/Klein
        CHECK(NetFingerprint(a, 1) != NetFingerprint(a, 0));
        // Reihenfolgeunabhaengig bei mehreren Schnittstellen
        IfInfo ab[2] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr),
                         MakeIf(IfKind::Wifi, kOfficeMac, L"corp.example", L"Office") };
        IfInfo ba[2] = { ab[1], ab[0] };
        CHECK(NetFingerprint(ab, 2) == NetFingerprint(ba, 2));
        // Zwei identische Schnittstellen heben sich nicht auf
        IfInfo aa[2] = { a[0], a[0] };
        CHECK(NetFingerprint(aa, 2) != NetFingerprint(a, 0));
        CHECK(NetFingerprint(aa, 2) != NetFingerprint(a, 1));
    }

    // Versionen (Update-Pruefung, Schutz vor Downgrade)
    {
        unsigned a[3], b[3];
        CHECK(ParseVersion(L"v1.3.0", a) && a[0] == 1 && a[1] == 3 && a[2] == 0);
        CHECK(ParseVersion(L"1.10.2", b) && b[1] == 10);
        CHECK(CompareVersion(b, a) > 0);            // 1.10.2 > 1.3.0 (numerisch, nicht alphabetisch)
        CHECK(CompareVersion(a, a) == 0);
        CHECK(CompareVersion(a, b) < 0);
        CHECK(!ParseVersion(L"1.3", a));
        CHECK(!ParseVersion(L"1.3.0-beta", a));
        CHECK(!ParseVersion(L"v1..0", a));
        CHECK(!ParseVersion(L"123456.0.0", a));
        CHECK(!ParseVersion(L"", a));
    }

    // Toter Tunnel: Voreinstellungen
    {
        Config c;
        ResetConfig(c);
        CHECK(c.healthCheck);
        CHECK(c.fallbackTunnel == kNoTunnel);
    }

    // Toter Tunnel: ruhender Tunnel (tx unveraendert) ist nie tot, auch nach langer Zeit
    {
        TunnelHealth h;
        HealthReset(h, 1000);
        CHECK(HealthUpdate(h, 1000, 0, 0) == HealthVerdict::Wait);   // Basismessung
        bool dead = false;
        for (unsigned long long t = 11000; t <= 3600000; t += 10000)
            if (HealthUpdate(h, t, 5000, 7000 + (t > 500000 ? 100 : 0)) == HealthVerdict::Dead) dead = true;
        CHECK(!dead);   // tx waechst insgesamt nur um 100 Byte (< 512)
    }

    // Toter Tunnel: nur tx waechst -> tot nach >= 30 s ohne rx (nicht vorher)
    {
        TunnelHealth h;
        HealthReset(h, 0);
        CHECK(HealthUpdate(h, 0, 100, 100) == HealthVerdict::Wait);
        CHECK(HealthUpdate(h, 10000, 100, 400) == HealthVerdict::Wait);    // Anlaufzeit (15 s)
        CHECK(HealthUpdate(h, 20000, 100, 800) == HealthVerdict::Quiet);   // erst 20 s ohne rx
        CHECK(HealthUpdate(h, 29999, 100, 900) == HealthVerdict::Quiet);   // knapp unter 30 s
        CHECK(HealthUpdate(h, 30000, 100, 1000) == HealthVerdict::Dead);
    }

    // Toter Tunnel: Schwelle 512 Byte tx seit der letzten rx-Zunahme
    {
        TunnelHealth h;
        HealthReset(h, 0);
        HealthUpdate(h, 0, 0, 1000);
        for (unsigned long long t = 10000; t <= 30000; t += 10000) HealthUpdate(h, t, 0, 1200);
        CHECK(HealthUpdate(h, 40000, 0, 1511) == HealthVerdict::Quiet);   // 511 Byte
        CHECK(HealthUpdate(h, 50000, 0, 1512) == HealthVerdict::Dead);    // 512 Byte
    }

    // Toter Tunnel: Anlaufzeit 15 s - vorher nie tot, auch wenn alles andere passt
    {
        TunnelHealth h;
        HealthReset(h, 100000);
        HealthUpdate(h, 100000, 0, 0);
        h.rxSinceMs = 60000;   // kuenstlich alte rx-Zeit: nur die Anlaufzeit darf schuetzen
        CHECK(HealthUpdate(h, 114999, 0, 100000) == HealthVerdict::Wait);
        CHECK(HealthUpdate(h, 115000, 0, 100100) == HealthVerdict::Dead);
    }

    // Toter Tunnel: rx kommt wieder -> lebendig, Zeitfenster beginnt neu
    {
        TunnelHealth h;
        HealthReset(h, 0);
        HealthUpdate(h, 0, 0, 0);
        CHECK(HealthUpdate(h, 20000, 0, 600) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 30000, 50, 700) == HealthVerdict::Alive);
        CHECK(HealthUpdate(h, 40000, 50, 2000) == HealthVerdict::Quiet);   // erst 10 s seit rx
        CHECK(HealthUpdate(h, 59999, 50, 3000) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 60000, 50, 3000) == HealthVerdict::Dead);   // 30 s seit rx, 2300 Byte tx
        // Lebenszeichen auch in der Anlaufzeit (Antwort gleich nach dem Neustart)
        HealthReset(h, 100000);
        HealthUpdate(h, 100000, 0, 0);
        CHECK(HealthUpdate(h, 105000, 10, 10) == HealthVerdict::Alive);
    }

    // Toter Tunnel: Zaehler kleiner (Adapter neu angelegt) -> neue Basis statt falscher Differenz
    {
        TunnelHealth h;
        HealthReset(h, 0);
        HealthUpdate(h, 0, 900000, 900000);
        CHECK(HealthUpdate(h, 20000, 900000, 901000) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 30000, 0, 200) == HealthVerdict::Wait);     // Reset erkannt
        CHECK(HealthUpdate(h, 50000, 0, 1000) == HealthVerdict::Quiet);   // 20 s seit neuer Basis
        CHECK(HealthUpdate(h, 60000, 0, 1000) == HealthVerdict::Dead);    // 30 s, 800 Byte
        // nur tx zurueckgesetzt, rx nicht: ebenfalls neue Basis
        HealthReset(h, 0);
        HealthUpdate(h, 0, 10, 5000);
        CHECK(HealthUpdate(h, 40000, 10, 100) == HealthVerdict::Wait);
    }

    // Toter Tunnel: Messluecke (Standby) -> neue Basis und neue Anlaufzeit
    {
        TunnelHealth h;
        HealthReset(h, 0);
        HealthUpdate(h, 0, 100, 100);
        CHECK(HealthUpdate(h, 20000, 100, 300) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 3620000, 100, 5000) == HealthVerdict::Wait);   // 1 h spaeter: Luecke
        CHECK(HealthUpdate(h, 3630000, 100, 6000) == HealthVerdict::Wait);   // Anlaufzeit neu
        CHECK(HealthUpdate(h, 3640000, 100, 7000) == HealthVerdict::Quiet);  // 20 s seit neuer Basis
        CHECK(HealthUpdate(h, 3650000, 100, 8000) == HealthVerdict::Dead);   // 30 s, 3000 Byte
        // normale Taktabweichung (Toleranz, verzoegerter Takt) ist keine Luecke
        HealthReset(h, 0);
        HealthUpdate(h, 0, 0, 0);
        CHECK(HealthUpdate(h, 25000, 0, 600) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 55000, 0, 700) == HealthVerdict::Dead);       // Abstand 30 s = kHealthGapMs
    }

    // Kein Handshake (Netz blockiert den Port): WireGuardNT zaehlt dann nichts als gesendet, sondern verwirft
    // Pakete (ifOutDiscards). Verworfene Pakete zaehlen wie Senden -> tot, als "unerreichbar" markiert.
    {
        TunnelHealth h;
        HealthReset(h, 0);
        CHECK(HealthUpdate(h, 0, 500, 900, 10) == HealthVerdict::Wait);
        CHECK(HealthUpdate(h, 10000, 500, 900, 200) == HealthVerdict::Wait);    // Anlaufzeit
        CHECK(HealthUpdate(h, 20000, 500, 900, 400) == HealthVerdict::Quiet);   // erst 20 s ohne rx
        CHECK(HealthUpdate(h, 30000, 500, 900, 600) == HealthVerdict::Dead);
        CHECK(h.unreachable);
        // Schwelle: weniger als kHealthDiscardPkts verworfene Pakete reichen nicht
        HealthReset(h, 0);
        HealthUpdate(h, 0, 0, 0, 100);
        CHECK(HealthUpdate(h, 20000, 0, 0, 100 + kHealthDiscardPkts - 1) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 30000, 0, 0, 100 + kHealthDiscardPkts - 1) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 40000, 0, 0, 100 + kHealthDiscardPkts) == HealthVerdict::Dead);
        // tot durch gesendete Bytes: nicht "unerreichbar"
        HealthReset(h, 0);
        HealthUpdate(h, 0, 0, 0, 0);
        CHECK(HealthUpdate(h, 30000, 0, 1000, 0) == HealthVerdict::Dead);
        CHECK(!h.unreachable);
        // gesendet UND verworfen: tot, aber nicht "unerreichbar" (es kam etwas durch)
        HealthReset(h, 0);
        HealthUpdate(h, 0, 0, 0, 0);
        CHECK(HealthUpdate(h, 20000, 0, 600, 50) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 30000, 0, 1000, 100) == HealthVerdict::Dead);
        CHECK(!h.unreachable);
    }

    // Ruhender, gesunder Tunnel: Schluessel abgelaufen, dann ein Schwall Pakete -> die Warteschlange laeuft
    // ueber, bevor die Handshake-Antwort da ist. Kein "tot", solange die Verwerfungen juenger als
    // kHealthDiscardWaitMs sind; kommt die Antwort (rx), ist alles gut.
    {
        TunnelHealth h;
        HealthReset(h, 0);
        HealthUpdate(h, 0, 1000, 0, 0);
        for (unsigned long long t = 10000; t < 200000; t += 10000) HealthUpdate(h, t, 1000, 0, 0);
        CHECK(HealthUpdate(h, 200000, 1000, 0, 0) == HealthVerdict::Quiet);    // 200 s Ruhe
        CHECK(HealthUpdate(h, 210000, 1000, 0, 40) == HealthVerdict::Quiet);   // Schwall: erst gerade verworfen
        CHECK(HealthUpdate(h, 220000, 1100, 500, 40) == HealthVerdict::Alive); // Handshake-Antwort
        // ohne Antwort: tot, sobald die Verwerfungen kHealthDiscardWaitMs alt sind
        HealthReset(h, 0);
        HealthUpdate(h, 0, 1000, 0, 0);
        for (unsigned long long t = 10000; t < 200000; t += 10000) HealthUpdate(h, t, 1000, 0, 0);
        CHECK(HealthUpdate(h, 200000, 1000, 0, 0) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 210000, 1000, 0, 40) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 210000 + kHealthDiscardWaitMs - 1, 1000, 0, 60) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 210000 + kHealthDiscardWaitMs, 1000, 0, 80) == HealthVerdict::Dead);
        CHECK(h.unreachable);
        // nach rx gilt "unerreichbar" nicht mehr
        CHECK(HealthUpdate(h, 240000, 1200, 0, 80) == HealthVerdict::Alive);
        CHECK(!h.unreachable);
    }

    // Alte, vereinzelte Verwerfung (unter der Schwelle) darf die Wartezeit fuer einen spaeteren Schwall
    // nicht verkuerzen: laenger als kHealthDeadMs keine neue Verwerfung -> der neue Schwall beginnt neu.
    {
        TunnelHealth h;
        HealthReset(h, 0);
        HealthUpdate(h, 0, 1000, 0, 0);
        CHECK(HealthUpdate(h, 10000, 1000, 0, 2) == HealthVerdict::Wait);   // 2 verworfen, dann Ruhe
        for (unsigned long long t = 20000; t < 200000; t += 10000) HealthUpdate(h, t, 1000, 0, 2);
        CHECK(HealthUpdate(h, 200000, 1000, 0, 60) == HealthVerdict::Quiet);  // neuer Schwall: Wartezeit neu
        CHECK(HealthUpdate(h, 210000, 1100, 0, 60) == HealthVerdict::Alive);  // Handshake-Antwort
        // bleibt die Antwort aus: tot erst kHealthDiscardWaitMs nach Beginn des neuen Schwalls
        HealthReset(h, 0);
        HealthUpdate(h, 0, 1000, 0, 0);
        HealthUpdate(h, 10000, 1000, 0, 2);
        for (unsigned long long t = 20000; t < 200000; t += 10000) HealthUpdate(h, t, 1000, 0, 2);
        CHECK(HealthUpdate(h, 200000, 1000, 0, 60) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 210000, 1000, 0, 70) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 220000, 1000, 0, 80) == HealthVerdict::Dead);
        // seltene Verwerfungen (alle 90 s, wie beim Aufgeben des Handshakes) werden trotzdem erkannt
        HealthReset(h, 0);
        HealthUpdate(h, 0, 0, 0, 0);
        bool dead = false;
        for (unsigned long long t = 10000; t <= 400000 && !dead; t += 10000)
            dead = HealthUpdate(h, t, 0, 0, (t / 90000) * 5) == HealthVerdict::Dead;
        CHECK(dead);
    }

    // Standby-Luecke: Verwerfungen waehrend des Schlafs zaehlen nicht; nach einem Zaehler-Reset gilt die neue Basis
    {
        TunnelHealth h;
        HealthReset(h, 0);
        HealthUpdate(h, 0, 0, 0, 0);
        CHECK(HealthUpdate(h, 3600000, 0, 0, 900) == HealthVerdict::Wait);    // Luecke: neue Basis bei 900
        CHECK(HealthUpdate(h, 3610000, 0, 0, 900) == HealthVerdict::Wait);    // Anlaufzeit
        CHECK(HealthUpdate(h, 3640000, 0, 0, 900) == HealthVerdict::Quiet);   // 40 s, aber nichts Neues verworfen
        HealthReset(h, 0);
        HealthUpdate(h, 0, 0, 0, 5000);
        CHECK(HealthUpdate(h, 10000, 0, 0, 3) == HealthVerdict::Wait);        // Reset: Basis 3
        CHECK(HealthUpdate(h, 40000, 0, 0, 3 + kHealthDiscardPkts - 1) == HealthVerdict::Quiet);
        // rx kommt (Handshake-Antwort/Keepalive): lebendig, verworfene Pakete davor zaehlen nicht mehr
        HealthReset(h, 0);
        HealthUpdate(h, 0, 0, 0, 0);
        CHECK(HealthUpdate(h, 20000, 0, 0, 300) == HealthVerdict::Quiet);
        CHECK(HealthUpdate(h, 30000, 64, 0, 300) == HealthVerdict::Alive);
        CHECK(HealthUpdate(h, 60000, 64, 0, 300) == HealthVerdict::Quiet);   // 30 s still, nichts verworfen
        // Zaehler der verworfenen Pakete kleiner (Adapter neu): neue Basis
        HealthReset(h, 0);
        HealthUpdate(h, 0, 0, 0, 5000);
        CHECK(HealthUpdate(h, 20000, 0, 0, 3) == HealthVerdict::Wait);
    }

    // Toter Tunnel: Vorgehen nach dem n-ten Ausfall in Folge
    {
        CHECK(HealthOnDead(1, true) == HealthAction::Restart);
        CHECK(HealthOnDead(2, true) == HealthAction::Restart);
        CHECK(HealthOnDead(3, true) == HealthAction::Fallback);
        CHECK(HealthOnDead(1, false) == HealthAction::Restart);
        CHECK(HealthOnDead(2, false) == HealthAction::Restart);
        CHECK(HealthOnDead(3, false) == HealthAction::Backoff);
        CHECK(HealthOnDead(9, false) == HealthAction::Backoff);
        CHECK(HealthBackoffMs(3) == 60000ull);
        CHECK(HealthBackoffMs(4) == 300000ull);
        CHECK(HealthBackoffMs(5) == 900000ull);
        CHECK(HealthBackoffMs(50) == 900000ull);
    }

    // Schutz vor Datenlecks: Voreinstellung
    {
        Config c;
        ResetConfig(c);
        CHECK(c.leakMode == LeakMode::Switching);
        CHECK(static_cast<int>(LeakMode::Off) == 0 && static_cast<int>(LeakMode::Switching) == 1 &&
              static_cast<int>(LeakMode::Strict) == 2);   // Werte der Statuszeile GUARD
    }

    // Schutz vor Datenlecks: GuardDecide
    {
        // Grundfall: fremdes Netz, Tunnel gewollt, laeuft noch nicht, Umschaltung laeuft
        GuardInput b{ LeakMode::Switching, true, true, false, false, false, false, true, false };
        GuardInput in = b;
        GuardWant w = GuardDecide(in);
        CHECK(w.on && !w.tunnelPermit);
        // switching: Tunnel laeuft -> aus
        in = b; in.tunnelUp = true;
        CHECK(!GuardDecide(in).on);
        // switching: Zeitgrenze abgelaufen -> aus (Tunnel laeuft noch nicht)
        in = b; in.capExpired = true;
        CHECK(!GuardDecide(in).on);
        // switching: keine Umschaltung -> aus
        in = b; in.switching = false;
        CHECK(!GuardDecide(in).on);
        // vertrautes Netz / kein Tunnel gewollt -> aus (beide Modi)
        in = b; in.wantTunnel = false;
        CHECK(!GuardDecide(in).on);
        in.mode = LeakMode::Strict;
        CHECK(!GuardDecide(in).on);
        // manuell verbunden in einem vertrauten Netz: keine Sperre (beide Modi)
        in = b; in.untrusted = false;
        CHECK(!GuardDecide(in).on);
        in.mode = LeakMode::Strict;
        CHECK(!GuardDecide(in).on);
        // Pause, manuelles Trennen, Portal-Anmeldung heben immer auf (beide Modi)
        for (int m = 1; m <= 2; ++m) {
            const LeakMode mode = static_cast<LeakMode>(m);
            in = b; in.mode = mode; in.paused = true;
            CHECK(!GuardDecide(in).on);
            in = b; in.mode = mode; in.manualOff = true;
            CHECK(!GuardDecide(in).on);
            in = b; in.mode = mode; in.portal = true;
            CHECK(!GuardDecide(in).on);
        }
        // off: nie
        in = b; in.mode = LeakMode::Off;
        CHECK(!GuardDecide(in).on);
        // strict: an, solange der Tunnel startet (ohne Freigabe), auch ohne Umschaltung
        in = b; in.mode = LeakMode::Strict; in.switching = false;
        w = GuardDecide(in);
        CHECK(w.on && !w.tunnelPermit);
        // strict: Tunnel laeuft -> an, mit Freigabe des Tunnel-Adapters
        in.tunnelUp = true;
        w = GuardDecide(in);
        CHECK(w.on && w.tunnelPermit);
        // strict: keine Zeitgrenze
        in.tunnelUp = false; in.switching = true; in.capExpired = true;
        w = GuardDecide(in);
        CHECK(w.on && !w.tunnelPermit);
        // switching braucht nie die Freigabe (aus, sobald der Tunnel laeuft)
        in = b;
        CHECK(!GuardDecide(in).tunnelPermit);
    }

    // Schutz vor Datenlecks: Beginn einer Umschaltung
    {
        const LeakMode S = LeakMode::Switching;
        CHECK(GuardBeginSwitch(S, true, true, false, false, false, false));
        CHECK(!GuardBeginSwitch(LeakMode::Strict, true, true, false, false, false, false));   // strict: ohne Zeitgrenze
        CHECK(!GuardBeginSwitch(LeakMode::Off, true, true, false, false, false, false));
        CHECK(!GuardBeginSwitch(S, false, true, false, false, false, false));   // kein Tunnel gewollt
        CHECK(!GuardBeginSwitch(S, true, false, false, false, false, false));   // vertrautes Netz
        CHECK(!GuardBeginSwitch(S, true, true, true, false, false, false));     // Tunnel laeuft schon
        CHECK(!GuardBeginSwitch(S, true, true, false, true, false, false));     // Pause
        CHECK(!GuardBeginSwitch(S, true, true, false, false, true, false));     // Portal-Anmeldung
        CHECK(!GuardBeginSwitch(S, true, true, false, false, false, true));     // Zeitgrenze in diesem Netz abgelaufen
        CHECK(kGuardSwitchMs == 30000ull);
    }

    // Hinweis bei Tunnelwechsel: Ausgangsstand, Entprellung, Endstand
    {
        auto view = [](const wchar_t* target, unsigned long long seq = 5, bool automatic = true, bool fallback = false) {
            SwitchView v{ true, automatic, fallback, seq, target };
            return v;
        };
        SwitchNotifier n;
        ZeroBytes(&n, sizeof n);
        // erster Stand nach dem Start: kein Hinweis
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-home"), 1000));
        CHECK(!n.pending);
        CHECK(!SwitchNoteOnTimer(n, view(L"wg-home"), 1000));
        // gleicher Stand: nichts
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-home"), 2000));
        CHECK(!n.pending);
        // automatischer Wechsel: Zeitgeber, danach Hinweis
        CHECK(SwitchNoteOnStatus(n, view(L""), 3000));
        CHECK(n.pending && n.dueMs == 3000 + kSwitchNoteSettleMs);
        CHECK(SwitchNoteOnTimer(n, view(L""), 6000));
        CHECK(!n.pending && n.base[0] == 0);
        // naechster Wechsel innerhalb von 10 s: wartet bis 10 s nach dem letzten Hinweis
        CHECK(SwitchNoteOnStatus(n, view(L"wg-home"), 7000));
        CHECK(n.dueMs == 6000 + kSwitchNoteGapMs);
        // weitere Aenderungen waehrend des Wartens: kein neuer Zeitgeber, gemeldet wird der Endstand
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-office"), 8000));
        CHECK(n.pending && n.dueMs == 16000);
        CHECK(SwitchNoteOnTimer(n, view(L"wg-office"), 16000));
        CHECK(StrEq(n.base, L"wg-office"));
        // Wechsel und zurueck vor Ablauf: nichts (auch nicht, wenn der Zeitgeber noch kommt)
        CHECK(SwitchNoteOnStatus(n, view(L"wg-home"), 30000));
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-office"), 31000));
        CHECK(!n.pending);
        CHECK(!SwitchNoteOnTimer(n, view(L"wg-office"), 33000));
        // Zeitgeber laeuft ab, Stand inzwischen wieder wie gemeldet: nichts
        CHECK(SwitchNoteOnStatus(n, view(L"wg-home"), 40000));
        CHECK(!SwitchNoteOnTimer(n, view(L"WG-OFFICE"), 43000));   // Gross-/Kleinschreibung egal
        // von Hand geschaltet: kein Hinweis, auch nicht beim Zurueck zur Automatik
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-home", 6, false), 50000));
        CHECK(!n.pending);
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-backup", 7, true), 51000));
        CHECK(!n.pending && StrEq(n.base, L"wg-backup"));
        // Wechsel wartet, dann manuell: verworfen
        CHECK(SwitchNoteOnStatus(n, view(L"", 8), 60000));
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-home", 9, false), 61000));
        CHECK(!n.pending);
        CHECK(!SwitchNoteOnTimer(n, view(L"wg-home", 9, false), 63000));
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-home", 10), 64000));
        // Ersatztunnel: Umschalten darauf ohne Hinweis; Netzwechsel danach (Ersatz aufgehoben) mit Hinweis
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-backup", 11, true, true), 70000));
        CHECK(!n.pending && StrEq(n.base, L"wg-backup"));
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-backup", 12, true, true), 71000));
        CHECK(SwitchNoteOnStatus(n, view(L"", 13), 80000));
        CHECK(SwitchNoteOnTimer(n, view(L"", 13), 83000));
        // Dienst getrennt und wieder verbunden: neuer Ausgangsstand, kein Hinweis
        SwitchView off = view(L"");
        off.connected = false;
        CHECK(!SwitchNoteOnStatus(n, off, 90000));
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-home", 1), 91000));
        CHECK(!n.pending && StrEq(n.base, L"wg-home"));
        // Wechsel wartet, Dienst bricht weg: verworfen
        CHECK(SwitchNoteOnStatus(n, view(L"", 2), 100000));
        CHECK(!SwitchNoteOnStatus(n, off, 101000));
        CHECK(!SwitchNoteOnTimer(n, view(L"", 2), 103000));
        CHECK(!SwitchNoteOnStatus(n, view(L"", 3), 104000));
        // Dienst neu gestartet ohne beobachtete Trennung (SEQ kleiner): neuer Ausgangsstand
        CHECK(!SwitchNoteOnStatus(n, view(L"wg-home", 1), 110000));
        CHECK(!n.pending && StrEq(n.base, L"wg-home"));
        CHECK(SwitchNoteOnStatus(n, view(L"", 2), 120000));
    }

    // Hinweis bei Tunnelwechsel: Grund aus den Regeln je Schnittstelle
    {
        wchar_t ifRule[3][kRuleLen] = {};
        int idx = 99;
        // Tunnel an: Regel, deren Tunnel dem Soll entspricht
        StrCopy(ifRule[0], kRuleLen, L"office");
        CHECK(SwitchNoteReason(base, ifRule, 1, L"wg-office", idx) == SwitchReason::TunnelOn && idx == 0);
        CHECK(SwitchNoteReason(base, ifRule, 1, L"WG-Office", idx) == SwitchReason::TunnelOn && idx == 0);
        // Tunnel an, Regel verlangt einen anderen Tunnel (z. B. Konflikt -> Standardtunnel): unbekanntes Netz
        CHECK(SwitchNoteReason(base, ifRule, 1, L"wg-home", idx) == SwitchReason::TunnelOn && idx == -1);
        // Tunnel an ohne Regel
        ifRule[0][0] = 0;
        CHECK(SwitchNoteReason(base, ifRule, 1, L"wg-home", idx) == SwitchReason::TunnelOn && idx == -1);
        // Tunnel aus: vertrautes Netz (zweite Schnittstelle)
        StrCopy(ifRule[1], kRuleLen, L"home-lan");
        CHECK(SwitchNoteReason(base, ifRule, 2, L"", idx) == SwitchReason::OffTrusted && idx == 1);
        // Tunnel aus ohne Netz
        CHECK(SwitchNoteReason(base, ifRule, 0, L"", idx) == SwitchReason::OffNoNetwork && idx == -1);
        // Tunnel aus, Regel "none" fehlt (kein Standardtunnel): unbekanntes Netz
        ifRule[1][0] = 0;
        CHECK(SwitchNoteReason(base, ifRule, 2, L"", idx) == SwitchReason::OffUnknown && idx == -1);
        // Regelname, den die Konfiguration nicht kennt (Status unvollstaendig)
        StrCopy(ifRule[0], kRuleLen, L"gibt-es-nicht");
        CHECK(SwitchNoteReason(base, ifRule, 1, L"", idx) == SwitchReason::OffUnknown && idx == -1);
        CHECK(SwitchNoteReason(base, ifRule, 1, L"wg-office", idx) == SwitchReason::TunnelOn && idx == -1);
    }

    // Standorthinweis: WLAN ohne SSID und BSSID, erst nach 10 s ununterbrochen
    {
        IfInfo f[2] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr), MakeIf(IfKind::Wifi, kOtherMac, L"", nullptr) };
        CHECK(WifiNameMissing(f, 2));
        CHECK(!WifiNameMissing(f, 1));                  // nur LAN
        CHECK(!WifiNameMissing(nullptr, 0));            // kein Netz
        f[1].hasBssid = true;                           // BSSID lesbar: Standortzugriff ist es nicht
        CHECK(!WifiNameMissing(f, 2));
        f[1].hasBssid = false;
        StrCopy(f[1].ssid, kSsidLen, L"MeinWLAN"); f[1].hasSsid = true;
        CHECK(!WifiNameMissing(f, 2));
        IfInfo m = MakeIf(IfKind::Mobile, nullptr, L"", nullptr);
        CHECK(!WifiNameMissing(&m, 1));                 // Mobilfunk hat keine SSID

        LocationHint h;
        ZeroBytes(&h, sizeof h);
        CHECK(!LocationHintUpdate(h, true, true, 1000));          // erstes Auftreten
        CHECK(!LocationHintUpdate(h, true, true, 1000 + kLocationHintMs - 1));
        CHECK(LocationHintUpdate(h, true, true, 1000 + kLocationHintMs));
        CHECK(LocationHintUpdate(h, true, true, 60000));
        CHECK(!LocationHintUpdate(h, true, false, 61000));        // SSID wieder lesbar
        CHECK(!LocationHintUpdate(h, true, true, 62000));         // neu: Frist beginnt von vorn
        CHECK(!LocationHintUpdate(h, true, true, 70000));
        CHECK(LocationHintUpdate(h, true, true, 72000));
        CHECK(!LocationHintUpdate(h, false, true, 73000));        // Dienst weg: kein Hinweis, Frist von vorn
        CHECK(!LocationHintUpdate(h, true, true, 74000));
    }

    // Die lesend genutzte Grundkonfiguration ist nach allen Bloecken noch dieselbe wie eine frisch gebaute.
    CHECK(std::memcmp(&base, &FreshConfig(), sizeof(Config)) == 0);

    std::printf("%d Pruefungen, %d Fehler\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
