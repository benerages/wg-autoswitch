// test_decide.cpp - Unit-Tests der reinen Entscheidungslogik (ohne Windows-APIs).
// Windows:  build.cmd test
// Linux:    g++ -std=c++20 -Wall -Wextra -Werror tests/test_decide.cpp -o test && ./test
#include "../src/decide.h"
#include <cstdio>

using namespace wgas;

static int g_fail = 0, g_run = 0;
#define CHECK(cond) do { ++g_run; if (!(cond)) { std::printf("FEHLER %s:%d: %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

static const unsigned char kHomeMac[6]   = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
static const unsigned char kOfficeMac[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
static const unsigned char kOtherMac[6]  = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };

static Config g_cfg;

static void Mac(unsigned char* dst, const unsigned char* src) { for (int i = 0; i < 6; ++i) dst[i] = src[i]; }

// Tunnel 0 = wg-home (Standard), 1 = wg-office
static void SetupConfig() {
    ResetConfig(g_cfg);
    StrCopy(g_cfg.tunnels[0], kNameLen, L"wg-home");
    StrCopy(g_cfg.tunnels[1], kNameLen, L"wg-office");
    g_cfg.tunnelCount = 2;
    g_cfg.defaultTunnel = 0;

    Rule& lan = g_cfg.rules[0];             // Zuhause LAN -> kein Tunnel
    StrCopy(lan.name, kRuleLen, L"home-lan");
    lan.hasKind = true; lan.kind = IfKind::Ethernet;
    lan.hasMac = true;  Mac(lan.gwMac, kHomeMac);
    lan.hasDns = true;  StrCopy(lan.dnsSuffix, kDnsLen, L"home.lan");
    lan.tunnel = kNoTunnel;

    Rule& wlan = g_cfg.rules[1];            // Zuhause WLAN -> kein Tunnel
    StrCopy(wlan.name, kRuleLen, L"home-wlan");
    wlan.hasKind = true; wlan.kind = IfKind::Wifi;
    wlan.hasSsid = true; StrCopy(wlan.ssid, kSsidLen, L"MeinWLAN");
    wlan.hasMac = true;  Mac(wlan.gwMac, kHomeMac);
    wlan.tunnel = kNoTunnel;

    Rule& office = g_cfg.rules[2];          // Buero -> wg-office
    StrCopy(office.name, kRuleLen, L"office");
    office.hasMac = true; Mac(office.gwMac, kOfficeMac);
    office.hasDns = true; StrCopy(office.dnsSuffix, kDnsLen, L"corp.example");
    office.tunnel = 1;

    g_cfg.ruleCount = 3;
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

int main() {
    SetupConfig();
    const auto Inet = Connectivity::Internet;

    // F3: kein Netz -> aus; no_network=on -> an
    {
        Decision d = Decide(g_cfg, nullptr, 0, Connectivity::None, true);
        CHECK(d.tunnel == kNoTunnel);
        g_cfg.noNetworkOn = true;
        d = Decide(g_cfg, nullptr, 0, Connectivity::None, true);
        CHECK(d.tunnel == 0);
        g_cfg.noNetworkOn = false;
    }
    // Zuhause LAN -> aus
    {
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr) };
        CHECK(Decide(g_cfg, f, 1, Inet, true).tunnel == kNoTunnel);
    }
    // DNS-Suffix ohne Gross-/Kleinschreibung
    {
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kHomeMac, L"HOME.Lan", nullptr) };
        CHECK(Decide(g_cfg, f, 1, Inet, true).tunnel == kNoTunnel);
    }
    // Gefaelschtes Netz: gleicher DNS-Suffix, andere Gateway-MAC -> Standardtunnel
    {
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kOtherMac, L"home.lan", nullptr) };
        CHECK(Decide(g_cfg, f, 1, Inet, true).tunnel == 0);
    }
    // Gefaelschte SSID ohne passende MAC -> Standardtunnel
    {
        IfInfo f[1] = { MakeIf(IfKind::Wifi, kOtherMac, L"", L"MeinWLAN") };
        CHECK(Decide(g_cfg, f, 1, Inet, true).tunnel == 0);
    }
    // MAC nicht ermittelbar (F4) -> Standardtunnel
    {
        IfInfo f[1] = { MakeIf(IfKind::Wifi, nullptr, L"", L"MeinWLAN") };
        CHECK(Decide(g_cfg, f, 1, Inet, true).tunnel == 0);
    }
    // SSID ist case-sensitiv
    {
        IfInfo f[1] = { MakeIf(IfKind::Wifi, kHomeMac, L"", L"meinwlan") };
        CHECK(Decide(g_cfg, f, 1, Inet, true).tunnel == 0);
    }
    // Zuhause WLAN -> aus
    {
        IfInfo f[1] = { MakeIf(IfKind::Wifi, kHomeMac, L"", L"MeinWLAN") };
        CHECK(Decide(g_cfg, f, 1, Inet, true).tunnel == kNoTunnel);
    }
    // F5: Docking zuhause (LAN + WLAN vertraut) -> aus
    {
        IfInfo f[2] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr),
                        MakeIf(IfKind::Wifi, kHomeMac, L"", L"MeinWLAN") };
        CHECK(Decide(g_cfg, f, 2, Inet, true).tunnel == kNoTunnel);
    }
    // F5: LAN vertraut + WLAN unbekannt -> Standardtunnel
    {
        IfInfo f[2] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr),
                        MakeIf(IfKind::Wifi, kOtherMac, L"", L"Hotel") };
        CHECK(Decide(g_cfg, f, 2, Inet, true).tunnel == 0);
    }
    // Buero -> wg-office
    {
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kOfficeMac, L"corp.example", nullptr) };
        CHECK(Decide(g_cfg, f, 1, Inet, true).tunnel == 1);
    }
    // Buero + vertrautes Heimnetz -> wg-office
    {
        IfInfo f[2] = { MakeIf(IfKind::Ethernet, kOfficeMac, L"corp.example", nullptr),
                        MakeIf(IfKind::Wifi, kHomeMac, L"", L"MeinWLAN") };
        CHECK(Decide(g_cfg, f, 2, Inet, true).tunnel == 1);
    }
    // Konflikt Buero + unbekannt -> Standardtunnel (conflict == true)
    {
        IfInfo f[2] = { MakeIf(IfKind::Ethernet, kOfficeMac, L"corp.example", nullptr),
                        MakeIf(IfKind::Mobile, kOtherMac, L"", nullptr) };
        Decision d = Decide(g_cfg, f, 2, Inet, true);
        CHECK(d.tunnel == 0 && d.conflict && !d.failSafe);
    }
    // F4: Zustand unbekannt -> Standardtunnel, failSafe
    {
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr) };
        Decision d = Decide(g_cfg, f, 1, Inet, false);
        CHECK(d.tunnel == 0 && d.failSafe);
    }
    // Captive Portal: Vorgabe "ignore" -> Tunnel bleibt auch bei eingeschraenkter Konnektivitaet an
    {
        Config def;
        ResetConfig(def);
        CHECK(!def.captiveWait);
        IfInfo f[1] = { MakeIf(IfKind::Wifi, kOtherMac, L"", L"Hotel-Gast") };
        CHECK(!g_cfg.captiveWait);
        Decision d = Decide(g_cfg, f, 1, Connectivity::Constrained, true);
        CHECK(d.tunnel == 0 && !d.captiveHold);
    }
    // Captive Portal mit "wait": unbekanntes Netz, eingeschraenkt -> warten, aber nur bis zum Ablauf
    {
        g_cfg.captiveWait = true;
        IfInfo f[1] = { MakeIf(IfKind::Wifi, kOtherMac, L"", L"Hotel-Gast") };
        Decision d = Decide(g_cfg, f, 1, Connectivity::Constrained, true);
        CHECK(d.tunnel == kNoTunnel && d.captiveHold);
        d = Decide(g_cfg, f, 1, Connectivity::Internet, true);
        CHECK(d.tunnel == 0 && !d.captiveHold);
        d = Decide(g_cfg, f, 1, Connectivity::Constrained, true, true);   // Wartezeit abgelaufen
        CHECK(d.tunnel == 0 && !d.captiveHold);
        g_cfg.captiveWait = false;
        d = Decide(g_cfg, f, 1, Connectivity::Constrained, true);
        CHECK(d.tunnel == 0 && !d.captiveHold);
    }
    // Captive-Status ist irrelevant, wenn Tunnel ohnehin aus
    {
        g_cfg.captiveWait = true;
        IfInfo f[1] = { MakeIf(IfKind::Ethernet, kHomeMac, L"home.lan", nullptr) };
        Decision d = Decide(g_cfg, f, 1, Connectivity::Constrained, true);
        CHECK(d.tunnel == kNoTunnel && !d.captiveHold);
        g_cfg.captiveWait = false;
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
        CHECK(Decide(g_cfg, f, 1, Connectivity::Local, true).tunnel == 0);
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

    // Toter Tunnel (B1): Voreinstellungen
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

    // Schutz vor Datenlecks (B2): Voreinstellung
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

    std::printf("%d Pruefungen, %d Fehler\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
