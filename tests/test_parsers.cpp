// test_parsers.cpp - Unit-Tests fuer Konfiguration, Status-Protokoll, Release-JSON, SHA256SUMS und Sicherungsdatei.
// Windows:  build.cmd test
#include "../src/common.h"
#include "../src/update.h"
#include <cstddef>
#include <cstdio>
#include <cstring>

using namespace wgas;

static int g_fail = 0, g_run = 0;
#define CHECK(cond) do { ++g_run; if (!(cond)) { std::printf("FEHLER %s:%d: %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

static bool WriteRawFile(const wchar_t* path, const void* data, DWORD bytes) {
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    const BOOL ok = WriteFile(f, data, bytes, &w, nullptr) && w == bytes;
    CloseHandle(f);
    return ok != FALSE;
}

static void MakeTempIni(wchar_t* out, size_t cap, const wchar_t* tag) {
    wchar_t dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    FormatExact(out, cap, L"%lswgas-test-%ls-%lu.ini", dir, tag, GetCurrentProcessId());
}

static void TestConfigRoundTrip() {
    Config c;
    ResetConfig(c);
    c.debounceMs = 3250;
    c.noNetworkOn = true;
    c.captiveWait = true;   // nicht die Voreinstellung (ignore), damit der Rundweg etwas prueft
    c.defaultTunnel = AddTunnel(c, L"wg-home");
    const int office = AddTunnel(c, L"wg-office");

    Rule& r0 = c.rules[0];
    StrCopy(r0.name, kRuleLen, L"home-wifi");
    r0.hasKind = true;  r0.kind = IfKind::Wifi;
    r0.hasSsid = true;  StrCopy(r0.ssid, kSsidLen, L" Café #1; Gast ");
    r0.hasMac  = true;  ParseMac(L"00:11:22:33:44:55", r0.gwMac);
    r0.hasBssid = true; ParseMac(L"aa:bb:cc:dd:ee:ff", r0.bssid);
    r0.hasDns  = true;  StrCopy(r0.dnsSuffix, kDnsLen, L"home.lan");
    r0.tunnel  = kNoTunnel;

    Rule& r1 = c.rules[1];
    StrCopy(r1.name, kRuleLen, L"office");
    r1.hasKind = true; r1.kind = IfKind::Ethernet;
    r1.hasDns  = true; StrCopy(r1.dnsSuffix, kDnsLen, L"corp.example");
    r1.tunnel  = office;
    c.ruleCount = 2;

    wchar_t text[16384];
    CHECK(WriteConfigText(c, text, _countof(text)));
    // Genauer Text (seit 1.9.1 unveraendert; derselbe Text steht in rust/wgas-core/tests/config.rs)
    CHECK(StrEq(text,
                L"; WG-AutoSwitch configuration (written by WG-AutoSwitch)\r\n"
                L"; Features of the current network: wgas check   Apply: wgas reload\r\n\r\n"
                L"[general]\r\ndefault_tunnel = wg-home\r\ndebounce_ms = 3250\r\nno_network = on\r\ncaptive_portal = wait\r\n"
                L"\r\n[network.home-wifi]\r\ntype = wifi\r\nssid = \" Café #1; Gast \"\r\nbssid = aa:bb:cc:dd:ee:ff\r\n"
                L"gateway_mac = 00:11:22:33:44:55\r\ndns_suffix = home.lan\r\ntunnel = none\r\n"
                L"\r\n[network.office]\r\ntype = ethernet\r\ndns_suffix = corp.example\r\ntunnel = wg-office\r\n"));
    // Genau passender Puffer: Text + 2 Zeichen Reserve muessen hineinpassen, sonst false
    const int need = StrLen(text);
    CHECK(!WriteConfigText(c, text, static_cast<size_t>(need) + 2));
    CHECK(WriteConfigText(c, text, static_cast<size_t>(need) + 3));

    wchar_t path[MAX_PATH];
    MakeTempIni(path, _countof(path), L"roundtrip");
    CHECK(WriteUtf16File(path, text, false));

    Config loaded;
    wchar_t err[256];
    CHECK(LoadConfig(path, loaded, err, _countof(err)));
    CHECK(loaded.debounceMs == 3250);
    CHECK(loaded.noNetworkOn == true);
    CHECK(loaded.captiveWait == true);
    CHECK(loaded.ruleCount == 2);
    CHECK(loaded.defaultTunnel >= 0 && StrEq(loaded.tunnels[loaded.defaultTunnel], L"wg-home"));
    CHECK(StrEq(loaded.rules[0].name, L"home-wifi"));
    CHECK(loaded.rules[0].hasSsid && StrEq(loaded.rules[0].ssid, L" Café #1; Gast "));
    CHECK(loaded.rules[0].hasMac && MacEq(loaded.rules[0].gwMac, r0.gwMac));
    CHECK(loaded.rules[0].hasBssid && MacEq(loaded.rules[0].bssid, r0.bssid));
    CHECK(loaded.rules[0].hasDns && StrEq(loaded.rules[0].dnsSuffix, L"home.lan"));
    CHECK(loaded.rules[0].tunnel == kNoTunnel);
    CHECK(loaded.rules[1].tunnel >= 0 && StrEq(loaded.tunnels[loaded.rules[1].tunnel], L"wg-office"));
    DeleteFileW(path);

    // Ungueltige Tunnel-Indizes muessen in WriteConfigText abgewiesen werden
    c.rules[1].tunnel = 99;
    CHECK(!WriteConfigText(c, text, _countof(text)));
}

static void TestConfigErrors() {
    wchar_t path[MAX_PATH], err[256];
    Config c;

    // 1. UTF-8 mit BOM muss klar abgelehnt werden
    MakeTempIni(path, _countof(path), L"bom");
    const char bomIni[] = "\xEF\xBB\xBF[general]\r\ndefault_tunnel = wg-home\r\n";
    CHECK(WriteRawFile(path, bomIni, static_cast<DWORD>(sizeof(bomIni) - 1)));
    CHECK(!LoadConfig(path, c, err, _countof(err)));
    CHECK(ContainsI(err, L"BOM"));
    DeleteFileW(path);

    // 2. Zeile ohne '=' darf nicht still ignoriert werden
    MakeTempIni(path, _countof(path), L"noeq");
    CHECK(WriteUtf16File(path, L"[general]\r\ndefault_tunnel = wg-home\r\n\r\n[network.x]\r\ndns_suffix\r\ntype = wifi\r\ntunnel = wg-home\r\n", false));
    CHECK(!LoadConfig(path, c, err, _countof(err)));
    DeleteFileW(path);

    // 3. Doppelter Schluessel
    MakeTempIni(path, _countof(path), L"dupkey");
    CHECK(WriteUtf16File(path, L"[general]\r\ndefault_tunnel = wg-home\r\ndefault_tunnel = wg-other\r\n", false));
    CHECK(!LoadConfig(path, c, err, _countof(err)));
    CHECK(ContainsI(err, L"default_tunnel") && ContainsI(err, L"[general]"));
    DeleteFileW(path);

    // 4. Meldungen nennen Sektion und Schluessel wie in der Datei
    MakeTempIni(path, _countof(path), L"unkkey");
    CHECK(WriteUtf16File(path, L"[general]\r\ndefault_tunnel = wg-home\r\n\r\n[network.Office]\r\ntypo = 1\r\ntunnel = wg-home\r\n", false));
    CHECK(!LoadConfig(path, c, err, _countof(err)));
    CHECK(ContainsI(err, L"typo") && ContainsI(err, L"[network.Office]"));
    DeleteFileW(path);
    MakeTempIni(path, _countof(path), L"unksec");
    CHECK(WriteUtf16File(path, L"[general]\r\ndefault_tunnel = wg-home\r\n\r\n[wifi.home]\r\ntype = wifi\r\n", false));
    CHECK(!LoadConfig(path, c, err, _countof(err)));
    CHECK(ContainsI(err, L"[wifi.home]"));
    DeleteFileW(path);

    // 5. Zu grosse Sektion: gemeldet mit ihrem Namen (erst nach der Pruefung des Namens)
    static wchar_t big[40000];
    StrCopy(big, _countof(big), L"[general]\r\ndefault_tunnel = wg-home\r\n\r\n[network.big]\r\n");
    for (int i = 0; i < 1200; ++i) Appendf(big, _countof(big), L"k%04d = 0123456789\r\n", i);   // Kommentare laesst die Profile-API weg
    Appendf(big, _countof(big), L"type = wifi\r\ntunnel = wg-home\r\n");
    MakeTempIni(path, _countof(path), L"bigsec");
    CHECK(WriteUtf16File(path, big, false));
    CHECK(!LoadConfig(path, c, err, _countof(err)));
    CHECK(ContainsI(err, L"[network.big]"));
    DeleteFileW(path);
}

// Schreibt text in eine eigene Temp-Datei (je Fall ein eigener Name: die Profile-API cached Dateien)
// und laedt sie mit LoadConfig.
static bool LoadIniText(const wchar_t* tag, const wchar_t* text, Config& c) {
    wchar_t path[MAX_PATH], err[256];
    MakeTempIni(path, _countof(path), tag);
    CHECK(WriteUtf16File(path, text, false));
    const bool ok = LoadConfig(path, c, err, _countof(err));
    DeleteFileW(path);
    return ok;
}

// captive_portal: Voreinstellung ignore (1.5.3); "wait" muss ausdruecklich gesetzt werden.
static void TestConfigCaptiveDefault() {
    Config c;
    ResetConfig(c);
    CHECK(c.captiveWait == false);

    CHECK(LoadIniText(L"captive-none", L"[general]\r\ndefault_tunnel = wg-home\r\n", c));
    CHECK(c.captiveWait == false);

    CHECK(LoadIniText(L"captive-wait", L"[general]\r\ndefault_tunnel = wg-home\r\ncaptive_portal = wait\r\n", c));
    CHECK(c.captiveWait == true);

    CHECK(LoadIniText(L"captive-ignore", L"[general]\r\ndefault_tunnel = wg-home\r\ncaptive_portal = ignore\r\n", c));
    CHECK(c.captiveWait == false);

    CHECK(!LoadIniText(L"captive-bad", L"[general]\r\ndefault_tunnel = wg-home\r\ncaptive_portal = sometimes\r\n", c));
}

// health_check (Voreinstellung on) und fallback_tunnel (optional, gueltiger Tunnelname).
static void TestConfigHealth() {
    Config c;
    CHECK(LoadIniText(L"health-none", L"[general]\r\ndefault_tunnel = wg-home\r\n", c));
    CHECK(c.healthCheck == true);
    CHECK(c.fallbackTunnel == kNoTunnel);
    CHECK(c.tunnelCount == 1);

    CHECK(LoadIniText(L"health-off", L"[general]\r\ndefault_tunnel = wg-home\r\nhealth_check = off\r\n", c));
    CHECK(c.healthCheck == false);
    CHECK(LoadIniText(L"health-on", L"[general]\r\ndefault_tunnel = wg-home\r\nhealth_check = ON\r\n", c));
    CHECK(c.healthCheck == true);
    CHECK(!LoadIniText(L"health-bad", L"[general]\r\ndefault_tunnel = wg-home\r\nhealth_check = yes\r\n", c));
    CHECK(!LoadIniText(L"health-empty", L"[general]\r\ndefault_tunnel = wg-home\r\nhealth_check =\r\n", c));
    CHECK(!LoadIniText(L"health-dup", L"[general]\r\ndefault_tunnel = wg-home\r\nhealth_check = on\r\nhealth_check = off\r\n", c));

    CHECK(LoadIniText(L"fb-ok", L"[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel = wg-backup\r\n", c));
    CHECK(c.fallbackTunnel >= 0 && c.fallbackTunnel < c.tunnelCount && StrEq(c.tunnels[c.fallbackTunnel], L"wg-backup"));
    CHECK(c.fallbackTunnel != c.defaultTunnel);
    // gleich dem Standardtunnel: erlaubt (wirkt nur, wenn ein anderer Tunnel ausfaellt)
    CHECK(LoadIniText(L"fb-def", L"[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel = WG-HOME\r\n", c));
    CHECK(c.fallbackTunnel == c.defaultTunnel && c.tunnelCount == 1);
    // derselbe Tunnel wie in einer Regel: ein Eintrag in der Tunnelliste
    CHECK(LoadIniText(L"fb-rule",
                      L"[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel = wg-office\r\n\r\n"
                      L"[network.office]\r\ndns_suffix = corp.example\r\ntunnel = wg-office\r\n", c));
    CHECK(c.tunnelCount == 2 && c.rules[0].tunnel == c.fallbackTunnel);
    CHECK(LoadIniText(L"fb-none", L"[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel = none\r\n", c));
    CHECK(c.fallbackTunnel == kNoTunnel && c.tunnelCount == 1);
    CHECK(LoadIniText(L"fb-empty", L"[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel =\r\n", c));
    CHECK(c.fallbackTunnel == kNoTunnel);
    // ungueltige Namen
    CHECK(!LoadIniText(L"fb-bad", L"[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel = wg home!\r\n", c));
    CHECK(!LoadIniText(L"fb-dos", L"[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel = CON\r\n", c));
    CHECK(!LoadIniText(L"fb-dot", L"[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel = wg.\r\n", c));
    CHECK(!LoadIniText(L"fb-long", L"[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel = abcdefghijklmnopqrstuvwxyz0123456\r\n", c));
    CHECK(!LoadIniText(L"fb-dup", L"[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel = a\r\nfallback_tunnel = b\r\n", c));
    // unbekannte Schluessel bleiben abgelehnt
    CHECK(!LoadIniText(L"fb-unknown", L"[general]\r\ndefault_tunnel = wg-home\r\nfallback = wg-backup\r\n", c));

    // Rundweg ueber WriteConfigText; Voreinstellungen werden nicht geschrieben
    Config w;
    ResetConfig(w);
    w.defaultTunnel = AddTunnel(w, L"wg-home");
    wchar_t text[4096];
    CHECK(WriteConfigText(w, text, _countof(text)));
    CHECK(!ContainsI(text, L"health_check") && !ContainsI(text, L"fallback_tunnel"));
    w.healthCheck = false;
    w.fallbackTunnel = AddTunnel(w, L"wg-backup");
    CHECK(WriteConfigText(w, text, _countof(text)));
    wchar_t path[MAX_PATH], err[256];
    MakeTempIni(path, _countof(path), L"health-rt");
    CHECK(WriteUtf16File(path, text, false));
    CHECK(LoadConfig(path, c, err, _countof(err)));
    DeleteFileW(path);
    CHECK(c.healthCheck == false);
    CHECK(c.fallbackTunnel >= 0 && StrEq(c.tunnels[c.fallbackTunnel], L"wg-backup"));
    w.fallbackTunnel = 7;   // ungueltiger Index
    CHECK(!WriteConfigText(w, text, _countof(text)));
}

// leak_protection (Voreinstellung switching); geschrieben nur abweichend von der Voreinstellung.
static void TestConfigLeak() {
    Config c;
    CHECK(LoadIniText(L"leak-none", L"[general]\r\ndefault_tunnel = wg-home\r\n", c));
    CHECK(c.leakMode == LeakMode::Switching);
    CHECK(LoadIniText(L"leak-off", L"[general]\r\ndefault_tunnel = wg-home\r\nleak_protection = off\r\n", c));
    CHECK(c.leakMode == LeakMode::Off);
    CHECK(LoadIniText(L"leak-strict", L"[general]\r\ndefault_tunnel = wg-home\r\nleak_protection = STRICT\r\n", c));
    CHECK(c.leakMode == LeakMode::Strict);
    CHECK(LoadIniText(L"leak-sw", L"[general]\r\ndefault_tunnel = wg-home\r\nleak_protection = switching\r\n", c));
    CHECK(c.leakMode == LeakMode::Switching);
    CHECK(!LoadIniText(L"leak-bad", L"[general]\r\ndefault_tunnel = wg-home\r\nleak_protection = on\r\n", c));
    CHECK(!LoadIniText(L"leak-empty", L"[general]\r\ndefault_tunnel = wg-home\r\nleak_protection =\r\n", c));
    CHECK(!LoadIniText(L"leak-dup", L"[general]\r\ndefault_tunnel = wg-home\r\nleak_protection = off\r\nleak_protection = strict\r\n", c));
    CHECK(!LoadIniText(L"leak-unknown", L"[general]\r\ndefault_tunnel = wg-home\r\nleak_guard = off\r\n", c));

    Config w;
    ResetConfig(w);
    w.defaultTunnel = AddTunnel(w, L"wg-home");
    wchar_t text[4096];
    CHECK(WriteConfigText(w, text, _countof(text)));
    CHECK(!ContainsI(text, L"leak_protection"));   // Voreinstellung: nicht schreiben (aeltere Versionen)
    const LeakMode modes[2] = { LeakMode::Off, LeakMode::Strict };
    for (LeakMode m : modes) {
        w.leakMode = m;
        CHECK(WriteConfigText(w, text, _countof(text)));
        CHECK(ContainsI(text, L"leak_protection"));
        wchar_t path[MAX_PATH], err[256];
        MakeTempIni(path, _countof(path), L"leak-rt");
        CHECK(WriteUtf16File(path, text, false));
        CHECK(LoadConfig(path, c, err, _countof(err)));
        DeleteFileW(path);
        CHECK(c.leakMode == m);
    }
    w.leakMode = static_cast<LeakMode>(7);   // ungueltig
    CHECK(!WriteConfigText(w, text, _countof(text)));
}

// wgas-core (Rust) muss TunInfo und StatusModel exakt gleich sehen: Groessen und jedes Feld.
static void TestStatusLayout() {
#define OFF(t, f) static_cast<unsigned>(offsetof(t, f))
    const unsigned want[] = {
        OFF(TunInfo, name), OFF(TunInfo, state), OFF(TunInfo, rx), OFF(TunInfo, tx),
        OFF(StatusModel, connected), OFF(StatusModel, err), OFF(StatusModel, protoMajor), OFF(StatusModel, protoNewer),
        OFF(StatusModel, installed), OFF(StatusModel, mode), OFF(StatusModel, pausedUntil), OFF(StatusModel, manualTunnel),
        OFF(StatusModel, cfgValid), OFF(StatusModel, cfgErr), OFF(StatusModel, target), OFF(StatusModel, captive),
        OFF(StatusModel, failsafe), OFF(StatusModel, conflict), OFF(StatusModel, snapOk), OFF(StatusModel, portal),
        OFF(StatusModel, captiveExpired), OFF(StatusModel, tunListOk), OFF(StatusModel, portalLoginLeft),
        OFF(StatusModel, portalEndSeq), OFF(StatusModel, portalEndReason), OFF(StatusModel, healthSeq),
        OFF(StatusModel, healthEvent), OFF(StatusModel, healthTunnel), OFF(StatusModel, fallbackActive),
        OFF(StatusModel, fallbackFrom), OFF(StatusModel, guardKnown), OFF(StatusModel, guardActive),
        OFF(StatusModel, guardFailed), OFF(StatusModel, guardSeq), OFF(StatusModel, guardEvent),
        OFF(StatusModel, startErr), OFF(StatusModel, startRetry), OFF(StatusModel, conn),
        OFF(StatusModel, why), OFF(StatusModel, nIf), OFF(StatusModel, ifs), OFF(StatusModel, ifRule),
        OFF(StatusModel, nTun), OFF(StatusModel, tun), OFF(StatusModel, cfg), OFF(StatusModel, svcVersion),
        OFF(StatusModel, stateSeq),
    };
#undef OFF
    WgasStatusLayout l;
    ZeroBytes(&l, sizeof l);
    wgas_status_layout(&l);
    static_assert(_countof(want) == _countof(l.offset), "alle Felder");
    CHECK(l.size[0] == sizeof(TunInfo) && l.size[1] == sizeof(StatusModel));
    for (size_t i = 0; i < _countof(want); ++i)
        if (l.offset[i] != want[i]) {
            std::printf("  Feld %zu: Rust %u, C++ %u\n", i, l.offset[i], want[i]);
            CHECK(l.offset[i] == want[i]);
        }
}

static void TestParseStatus() {
    wchar_t buf[2048];
    StrCopy(buf, _countof(buf),
            L"V\t2\n"
            L"SEQ\t42\n"
            L"VER\t1.5.1\n"
            L"SVC\tmanual\t0\twg-office\n"
            L"CFG\t1\t\n"
            L"OPT\t3000\t1\t0\twg-home\n"
            L"TARGET\twg-home\t0\t0\t1\n"
            L"CONN\t4\n"
            L"WHY\ttest reason\n"
            L"IF\t2\tWLAN\t00:11:22:33:44:55\thome.lan\tMeinWLAN\taa:bb:cc:dd:ee:ff\thome\n"
            L"TUN\twg-home\t3\t1024\t2048\n"
            L"RULE\thome\t2\tMeinWLAN\taa:bb:cc:dd:ee:ff\t00:11:22:33:44:55\thome.lan\tnone\n");
    StatusModel m;
    ZeroBytes(&m, sizeof m);
    ParseStatus(buf, m);
    CHECK(m.stateSeq == 42);
    CHECK(StrEq(m.svcVersion, L"1.5.1"));
    CHECK(StrEq(m.mode, L"manual") && StrEq(m.manualTunnel, L"wg-office"));
    CHECK(m.cfgValid && m.cfg.debounceMs == 3000 && m.cfg.noNetworkOn && !m.cfg.captiveWait);
    CHECK(StrEq(m.target, L"wg-home") && !m.captive && !m.failsafe && m.conflict);
    CHECK(m.conn == 4);
    CHECK(m.nIf == 1 && m.ifs[0].hasSsid && StrEq(m.ifs[0].ssid, L"MeinWLAN") && StrEq(m.ifRule[0], L"home"));
    CHECK(m.nTun == 1 && StrEq(m.tun[0].name, L"wg-home") && m.tun[0].rx == 1024 && m.tun[0].tx == 2048);
    CHECK(m.cfg.ruleCount == 1 && m.cfg.rules[0].tunnel == kNoTunnel);
    // Antwort eines aelteren Dienstes ohne SNAP/PORTAL/CAPTIVETO: Netzbild gilt als gueltig, kein Portal.
    CHECK(m.snapOk && !m.portal && !m.captiveExpired);
}

// 1.5.3: neue Statuszeilen SNAP, PORTAL und CAPTIVETO (Captive Portal mit 5-Minuten-Grenze).
static void TestParseStatusCaptiveTags() {
    wchar_t buf[1024];
    StrCopy(buf, _countof(buf),
            L"V\t2\n"
            L"SVC\tauto\t0\t\n"
            L"OPT\t2500\t0\t1\twg-home\n"
            L"TARGET\t\t1\t0\t0\n"
            L"CONN\t3\n"
            L"SNAP\t0\n"
            L"PORTAL\t1\n"
            L"CAPTIVETO\t1\n");
    StatusModel m;
    ZeroBytes(&m, sizeof m);
    ParseStatus(buf, m);
    CHECK(m.cfg.captiveWait);
    CHECK(m.captive);
    CHECK(!m.snapOk);
    CHECK(m.portal);
    CHECK(m.captiveExpired);

    // Werte 0 werden als false gelesen
    StrCopy(buf, _countof(buf), L"V\t2\nSNAP\t1\nPORTAL\t0\nCAPTIVETO\t0\n");
    ParseStatus(buf, m);
    CHECK(m.snapOk && !m.portal && !m.captiveExpired);

    // Felder muessen bei jedem Aufruf zurueckgesetzt werden (Modell wird in der GUI wiederverwendet)
    StrCopy(buf, _countof(buf), L"V\t2\nSNAP\t0\nPORTAL\t1\nCAPTIVETO\t1\nTARGET\twg-home\t1\t0\t0\n");
    ParseStatus(buf, m);
    CHECK(m.portal && m.captiveExpired && m.captive && !m.snapOk);
    StrCopy(buf, _countof(buf), L"V\t2\nTARGET\twg-home\t0\t0\t0\n");
    ParseStatus(buf, m);
    CHECK(!m.portal);
    CHECK(!m.captiveExpired);
    CHECK(!m.captive);
    CHECK(m.snapOk);
}

// OPT2 <health> <ersatztunnel> und HEALTH <seq> <ereignis> <tunnel>.
static void TestParseStatusHealth() {
    wchar_t buf[512];
    StatusModel m;
    ZeroBytes(&m, sizeof m);

    // Aelterer Dienst ohne die Zeilen: Voreinstellungen, kein Ereignis
    StrCopy(buf, _countof(buf), L"V\t2\nOPT\t2500\t0\t0\twg-home\n");
    ParseStatus(buf, m);
    CHECK(m.cfg.healthCheck && m.cfg.fallbackTunnel == kNoTunnel);
    CHECK(m.healthSeq == 0 && m.healthEvent == 0 && m.healthTunnel[0] == 0);

    StrCopy(buf, _countof(buf), L"V\t2\nOPT\t2500\t0\t0\twg-home\nOPT2\t0\twg-backup\nHEALTH\t3\t2\twg-backup\n");
    ParseStatus(buf, m);
    CHECK(!m.cfg.healthCheck);
    CHECK(m.cfg.fallbackTunnel >= 0 && StrEq(m.cfg.tunnels[m.cfg.fallbackTunnel], L"wg-backup"));
    CHECK(m.cfg.defaultTunnel >= 0 && StrEq(m.cfg.tunnels[m.cfg.defaultTunnel], L"wg-home"));
    CHECK(m.healthSeq == 3 && m.healthEvent == 2 && StrEq(m.healthTunnel, L"wg-backup"));

    // Ohne Ersatztunnel (leeres Feld); wiederverwendetes Modell wird zurueckgesetzt
    StrCopy(buf, _countof(buf), L"V\t2\nOPT2\t1\t\nHEALTH\t0\t0\t\n");
    ParseStatus(buf, m);
    CHECK(m.cfg.healthCheck && m.cfg.fallbackTunnel == kNoTunnel);
    CHECK(m.healthSeq == 0 && m.healthEvent == 0 && m.healthTunnel[0] == 0);
    CHECK(!m.fallbackActive && m.fallbackFrom[0] == 0);
    StrCopy(buf, _countof(buf), L"V\t2\nHEALTH\t9\t4\twg-home\nFALLBACK\t1\twg-home\n");
    ParseStatus(buf, m);
    CHECK(m.healthSeq == 9 && m.healthEvent == 4 && StrEq(m.healthTunnel, L"wg-home"));
    CHECK(m.fallbackActive && StrEq(m.fallbackFrom, L"wg-home"));
    StrCopy(buf, _countof(buf), L"V\t2\nCONN\t4\n");
    ParseStatus(buf, m);
    CHECK(m.healthSeq == 0 && m.healthEvent == 0 && m.healthTunnel[0] == 0);
    CHECK(!m.fallbackActive && m.fallbackFrom[0] == 0);
}

// Grund des Tunnelwechsels und Standorthinweis aus einer echten Statusantwort (IF- und RULE-Zeilen).
static void TestParseStatusSwitchNote() {
    wchar_t buf[2048];
    StatusModel m;
    ZeroBytes(&m, sizeof m);
    // WLAN ohne SSID und BSSID (Standortzugriff aus), LAN mit Regel "office" -> wg-office
    StrCopy(buf, _countof(buf),
            L"V\t2\nSEQ\t7\nSVC\tauto\t0\t\nCFG\t1\t\nOPT\t2500\t0\t0\twg-home\n"
            L"TARGET\twg-office\t0\t0\t0\n"
            L"IF\t2\tWLAN\t00:11:22:33:44:55\t\t\t\t\n"
            L"IF\t1\tEthernet\taa:bb:cc:dd:ee:ff\tcorp.example\t\t\toffice\n"
            L"RULE\thome\t2\tMeinWLAN\t\t00:11:22:33:44:55\t\tnone\n"
            L"RULE\toffice\t-1\t\t\taa:bb:cc:dd:ee:ff\tcorp.example\twg-office\n");
    ParseStatus(buf, m);
    CHECK(m.nIf == 2 && m.ifs[0].kind == IfKind::Wifi && !m.ifs[0].hasSsid && !m.ifs[0].hasBssid);
    CHECK(WifiNameMissing(m.ifs, m.nIf));
    int k = -1;
    CHECK(SwitchNoteReason(m.cfg, m.ifRule, m.nIf, m.target, k) == SwitchReason::TunnelOn && k == 1);
    CHECK(StrEq(m.ifRule[k], L"office"));

    // WLAN mit SSID (Regel home, vertraut): kein Hinweis, Tunnel aus mit Regelname
    StrCopy(buf, _countof(buf),
            L"V\t2\nSVC\tauto\t0\t\nCFG\t1\t\nOPT\t2500\t0\t0\twg-home\n"
            L"TARGET\t\t0\t0\t0\n"
            L"IF\t2\tWLAN\t00:11:22:33:44:55\t\tMeinWLAN\t02:00:00:00:00:09\thome\n"
            L"RULE\thome\t2\tMeinWLAN\t\t00:11:22:33:44:55\t\tnone\n");
    ParseStatus(buf, m);
    CHECK(!WifiNameMissing(m.ifs, m.nIf));
    CHECK(SwitchNoteReason(m.cfg, m.ifRule, m.nIf, m.target, k) == SwitchReason::OffTrusted && k == 0);

    // WLAN-Name ohne gueltiges UTF-8 (optionales letztes Feld): nur Anzeige, nie hasSsid, kein Standorthinweis
    StrCopy(buf, _countof(buf),
            L"V\t2\nSVC\tauto\t0\t\nTARGET\twg-home\t0\t0\t0\n"
            L"IF\t2\tWLAN\t00:11:22:33:44:55\t\t\t02:00:00:00:00:09\t\tCaf\xFFFD\n");
    ParseStatus(buf, m);
    CHECK(m.nIf == 1);
    CHECK(!m.ifs[0].hasSsid);
    CHECK(m.ifs[0].ssidLossy);
    CHECK(StrEq(m.ifs[0].ssid, L"Caf\xFFFD"));
    CHECK(!WifiNameMissing(m.ifs, m.nIf));

    // kein Netz
    StrCopy(buf, _countof(buf), L"V\t2\nSVC\tauto\t0\t\nTARGET\t\t0\t0\t0\n");
    ParseStatus(buf, m);
    CHECK(!WifiNameMissing(m.ifs, m.nIf));
    CHECK(SwitchNoteReason(m.cfg, m.ifRule, m.nIf, m.target, k) == SwitchReason::OffNoNetwork);
}

// Protokollseite: erster Satz (fett) und Eintraege "Tunnelwechsel" in beiden Sprachen.
static void TestLogText() {
    auto head = [](const wchar_t* text, const wchar_t* want) {
        const int n = LogHeadLen(text);
        return n == StrLen(want) && wcsncmp(text, want, static_cast<size_t>(n)) == 0;
    };
    CHECK(head(L"Tunnel «wg-sg» eingeschaltet. WLAN «GastB50»: Regel GastB50. Schaltdauer: 5300 ms.", L"Tunnel «wg-sg» eingeschaltet."));
    CHECK(head(L"Tunnel \"a. B\" switched on. X", L"Tunnel \"a. B\" switched on."));   // Punkt in Anfuehrungszeichen
    CHECK(head(L"WLAN «Cafe Nr. Zwei» gefunden. Rest", L"WLAN «Cafe Nr. Zwei» gefunden."));
    CHECK(head(L"Wartet max. 5 Min. auf den 24. Dezember.", L"Wartet max. 5 Min. auf den 24. Dezember."));   // Abkuerzungen, Datum
    CHECK(head(L"Ohne Punkt", L"Ohne Punkt"));
    CHECK(head(L"Automatik pausiert bis 14:30. Benutzer: x", L"Automatik pausiert bis 14:30."));
    CHECK(head(L"Zeile eins\r\nZeile zwei", L"Zeile eins"));
    CHECK(head(L"Offen «ohne Ende. Rest", L"Offen «ohne Ende. Rest"));
    CHECK(LogHeadLen(L"") == 0);

    CHECK(LogIsSwitch(L"Tunnel «wg-sg» eingeschaltet. WLAN «x»: unbekanntes Netz. Schaltdauer: 12 ms."));
    CHECK(LogIsSwitch(L"Tunnel «wg-sg» ausgeschaltet. (manuell)"));
    CHECK(LogIsSwitch(L"Tunnel \"wg-sg\" switched off. (manual)"));
    CHECK(LogIsSwitch(L"Manuell verbunden: «a» (gilt bis zum nächsten Netzwechsel). Benutzer: PC\\x"));
    CHECK(LogIsSwitch(L"Manuell getrennt (gilt bis zum nächsten Netzwechsel). Benutzer: PC\\x"));
    CHECK(!LogIsSwitch(L"Tunnel «wg-sg» konnte nicht gestartet werden (Fehler 11001). Neue Versuche nach 30 s, 2 min, 10 min. x"));
    CHECK(!LogIsSwitch(L"Tunnel «wg-sg» antwortet wieder."));
    CHECK(!LogIsSwitch(L"Pause beendet."));
    CHECK(!LogIsSwitch(L""));
}

// GUARD <aktiv> <modus> <seq> <ereignis>.
static void TestParseStatusGuard() {
    wchar_t buf[512];
    StatusModel m;
    ZeroBytes(&m, sizeof m);

    // Aelterer Dienst ohne GUARD: unbekannt, nicht aktiv, Voreinstellung des Modus
    StrCopy(buf, _countof(buf), L"V\t2\nOPT\t2500\t0\t0\twg-home\n");
    ParseStatus(buf, m);
    CHECK(!m.guardKnown && !m.guardActive && m.guardSeq == 0 && m.guardEvent == 0);
    CHECK(m.cfg.leakMode == LeakMode::Switching);

    StrCopy(buf, _countof(buf), L"V\t2\nGUARD\t1\t2\t5\t1\n");
    ParseStatus(buf, m);
    CHECK(m.guardKnown && m.guardActive && m.cfg.leakMode == LeakMode::Strict);
    CHECK(m.guardSeq == 5 && m.guardEvent == kGuardUnprotected);
    CHECK(!m.guardFailed);   // 5. Feld fehlt (aelterer Dienst): nicht ausgefallen

    // Sperre noetig, aber nicht setzbar
    StrCopy(buf, _countof(buf), L"V\t2\nGUARD\t0\t2\t6\t2\t1\n");
    ParseStatus(buf, m);
    CHECK(m.guardKnown && !m.guardActive && m.guardFailed && m.guardSeq == 6 && m.guardEvent == kGuardFailed);

    StrCopy(buf, _countof(buf), L"V\t2\nGUARD\t0\t0\t0\t0\n");
    ParseStatus(buf, m);
    CHECK(m.guardKnown && !m.guardActive && m.cfg.leakMode == LeakMode::Off && m.guardSeq == 0);

    // Ungueltiger Modus: Voreinstellung bleibt
    StrCopy(buf, _countof(buf), L"V\t2\nGUARD\t0\t9\t1\t1\n");
    ParseStatus(buf, m);
    CHECK(m.cfg.leakMode == LeakMode::Switching && m.guardSeq == 1);

    // Wiederverwendetes Modell wird zurueckgesetzt
    StrCopy(buf, _countof(buf), L"V\t2\nCONN\t4\n");
    ParseStatus(buf, m);
    CHECK(!m.guardKnown && !m.guardActive && !m.guardFailed && m.guardSeq == 0 && m.guardEvent == 0);
}

// Zeile V (Hauptversion des Statusprotokolls) und Bereichspruefung der Aufzaehlungswerte.
static void TestParseStatusVersionAndRanges() {
    wchar_t buf[512];
    StatusModel m;
    ZeroBytes(&m, sizeof m);

    StrCopy(buf, _countof(buf), L"V\t2\nCONN\t4\n");
    ParseStatus(buf, m);
    CHECK(m.protoMajor == 2 && !m.protoNewer && m.conn == 4);

    // Neueres Protokoll: Oberflaeche sperrt das Bearbeiten; auch "3.1" zaehlt als Hauptversion 3
    StrCopy(buf, _countof(buf), L"V\t3.1\nCONN\t4\n");
    ParseStatus(buf, m);
    CHECK(m.protoMajor == 3 && m.protoNewer);

    // Ohne V (sehr alter Dienst): nicht neuer; wiederverwendetes Modell wird zurueckgesetzt
    StrCopy(buf, _countof(buf), L"CONN\t2\n");
    ParseStatus(buf, m);
    CHECK(m.protoMajor == 0 && !m.protoNewer && m.conn == 2);

    // Unbekannte Werte: Konnektivitaet unbekannt, Schnittstelle "Andere", Tunnelzustand Fehler
    StrCopy(buf, _countof(buf),
            L"V\t2\nCONN\t9\n"
            L"IF\t7\tX\t\t\t\t\t\n"
            L"IF\t-1\tY\t\t\t\t\t\n"
            L"TUN\twg-a\t42\t0\t0\n"
            L"TUN\twg-b\t-3\t0\t0\n"
            L"TUN\twg-c\t3\t0\t0\n"
            L"RULE\tr1\t5\t\t\t\t\tnone\n"
            L"RULE\tr2\t-1\t\t\t\t\tnone\n");
    ParseStatus(buf, m);
    CHECK(m.conn == static_cast<int>(Connectivity::Unknown));
    CHECK(m.nIf == 2 && m.ifs[0].kind == IfKind::Other && m.ifs[1].kind == IfKind::Other);
    CHECK(m.nTun == 3 && m.tun[0].state == static_cast<int>(TState::Error) &&
          m.tun[1].state == static_cast<int>(TState::Error) && m.tun[2].state == static_cast<int>(TState::Running));
    CHECK(m.cfg.ruleCount == 2 && m.cfg.rules[0].hasKind && m.cfg.rules[0].kind == IfKind::Other && !m.cfg.rules[1].hasKind);
}

// Portal-Anmeldemodus: PLOGIN <Restsekunden> und PLEND <seq> <grund>.
static void TestParseStatusPortalLogin() {
    wchar_t buf[512];
    StatusModel m;
    ZeroBytes(&m, sizeof m);

    // Aelterer Dienst ohne die Zeilen: alles 0
    StrCopy(buf, _countof(buf), L"V\t2\nCONN\t4\n");
    ParseStatus(buf, m);
    CHECK(m.portalLoginLeft == 0);
    CHECK(m.portalEndSeq == 0);
    CHECK(m.portalEndReason == 0);

    // Modus aktiv, ein frueheres Ende (Zeitablauf)
    StrCopy(buf, _countof(buf), L"V\t2\nPLOGIN\t287\nPLEND\t3\t2\n");
    ParseStatus(buf, m);
    CHECK(m.portalLoginLeft == 287);
    CHECK(m.portalEndSeq == 3);
    CHECK(m.portalEndReason == 2);

    // Inaktiv, letztes Ende: Internet erreicht
    StrCopy(buf, _countof(buf), L"V\t2\nPLOGIN\t0\nPLEND\t4\t1\n");
    ParseStatus(buf, m);
    CHECK(m.portalLoginLeft == 0);
    CHECK(m.portalEndSeq == 4 && m.portalEndReason == 1);

    // Wiederverwendetes Modell: fehlende Zeilen setzen auf 0 zurueck
    StrCopy(buf, _countof(buf), L"V\t2\nPLOGIN\t120\nPLEND\t7\t4\n");
    ParseStatus(buf, m);
    CHECK(m.portalLoginLeft == 120 && m.portalEndSeq == 7 && m.portalEndReason == 4);
    StrCopy(buf, _countof(buf), L"V\t2\nTARGET\twg-home\t0\t0\t0\n");
    ParseStatus(buf, m);
    CHECK(m.portalLoginLeft == 0);
    CHECK(m.portalEndSeq == 0);
    CHECK(m.portalEndReason == 0);
}

// --- Release-JSON (Update-Pruefung) -------------------------------------------------
// Jeder Angriff wird fuer sich geprueft; pkgUrl/sumsUrl werden exakt verglichen.

#define REL_BASE "https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/"
static const wchar_t kRealPkgX64[]   = L"https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi";
static const wchar_t kRealPkgArm64[] = L"https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-arm64.msi";
static const wchar_t kRealSums[]     = L"https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/SHA256SUMS.txt";
static const wchar_t kRealSig[]      = L"https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/SHA256SUMS.txt.sig";
static const wchar_t kRealPage[]     = L"https://github.com/benerages/wg-autoswitch/releases/tag/v1.6.0";

static void ParseJson(const char* js, const wchar_t* arch, UpdateInfo& u) {
    ZeroBytes(&u, sizeof u);
    ParseReleaseJson(js, std::strlen(js), arch, u);
}

// Verirrtes '}' im assets-Array lief frueher endlos (vom Fuzzer gefunden): muss enden, Rest wird gelesen.
static void TestReleaseJsonStrayBrace() {
    const char json[] =
        "{\"tag_name\": \"v1.6.0\", \"assets\":[ \"x\": \"y\" } , }"
        " {\"browser_download_url\": \"" REL_BASE "SHA256SUMS.txt\"} ]}";
    UpdateInfo u;
    ParseJson(json, L"x64", u);
    CHECK(StrEq(u.tag, L"v1.6.0"));
    CHECK(StrEq(u.sumsUrl, kRealSums));
}

static void TestReleaseJsonValid() {
    const char json[] =
        "{"
        "  \"tag_name\": \"v1.6.0\","
        "  \"html_url\": \"https://github.com/benerages/wg-autoswitch/releases/tag/v1.6.0\","
        "  \"body\": \"Fix \\u00fc & \\uD83D\\uDE80 & nul\\u0000tail\","
        "  \"assets\": ["
        "    {\"name\": \"wg-autoswitch-1.6.0-windows-arm64.msi\", \"size\": 123, \"uploader\": {\"login\": \"x\"},"
        "     \"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-arm64.msi\"},"
        "    {\"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-x64.msi\", \"state\": \"uploaded\"},"
        "    {\"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-x64.zip\"},"
        "    {\"browser_download_url\": \"" REL_BASE "SHA256SUMS.txt\"},"
        "    {\"browser_download_url\": \"" REL_BASE "SHA256SUMS.txt.sig\"}"
        "  ]"
        "}";
    UpdateInfo u;
    ParseJson(json, L"x64", u);
    CHECK(StrEq(u.sigUrl, kRealSig));
    CHECK(StrEq(u.tag, L"v1.6.0"));
    CHECK(StrEq(u.pageUrl, kRealPage));
    CHECK(IsProjectUrl(u.pageUrl));
    CHECK(StrEq(u.pkgUrl, kRealPkgX64));
    CHECK(StrEq(u.pkgName, L"wg-autoswitch-1.6.0-windows-x64.msi"));
    CHECK(StrEq(u.sumsUrl, kRealSums));
    // \u0000 darf den String nicht vorzeitig abschneiden
    CHECK(ContainsI(u.notes, L"tail"));
    CHECK(ContainsI(u.notes, L"Fix ü"));

    ParseJson(json, L"arm64", u);
    CHECK(StrEq(u.pkgUrl, kRealPkgArm64));
    CHECK(StrEq(u.pkgName, L"wg-autoswitch-1.6.0-windows-arm64.msi"));
    CHECK(StrEq(u.sumsUrl, kRealSums));
}

// Fremde Paketadressen fuer DIESELBE Architektur vor und nach der echten: es zaehlt nur die Projektadresse.
static void TestReleaseJsonForeignZipSameArch() {
    const char json[] =
        "{"
        "  \"tag_name\": \"v1.6.0\","
        "  \"assets\": ["
        "    {\"browser_download_url\": \"https://evil.example/x/wg-autoswitch-1.6.0-windows-x64.msi\"},"
        "    {\"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-x64.msi\"},"
        "    {\"browser_download_url\": \"https://evil.example/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi\"},"
        "    {\"browser_download_url\": \"https://github.com.evil.example/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi\"},"
        "    {\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch-evil/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi\"},"
        "    {\"browser_download_url\": \"http://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi\"},"
        "    {\"browser_download_url\": \"" REL_BASE "SHA256SUMS.txt\"}"
        "  ]"
        "}";
    UpdateInfo u;
    ParseJson(json, L"x64", u);
    CHECK(StrEq(u.pkgUrl, kRealPkgX64));
    CHECK(StrEq(u.pkgName, L"wg-autoswitch-1.6.0-windows-x64.msi"));
    CHECK(StrEq(u.sumsUrl, kRealSums));
}

// Nur fremde Adressen (Paket und Pruefsummen): nichts darf uebernommen werden.
static void TestReleaseJsonOnlyForeign() {
    const char json[] =
        "{"
        "  \"tag_name\": \"v1.6.0\","
        "  \"assets\": ["
        "    {\"browser_download_url\": \"https://evil.example/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi\"},"
        "    {\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch-evil/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi\"},"
        "    {\"browser_download_url\": \"https://evil.example/benerages/wg-autoswitch/releases/download/v1.6.0/SHA256SUMS.txt\"}"
        "  ]"
        "}";
    UpdateInfo u;
    ParseJson(json, L"x64", u);
    CHECK(u.pkgUrl[0] == 0);
    CHECK(u.pkgName[0] == 0);
    CHECK(u.sumsUrl[0] == 0);
}

// Fremde SHA256SUMS.txt vor und nach der echten: es zaehlt nur die Projektadresse.
static void TestReleaseJsonForeignSums() {
    const char json[] =
        "{"
        "  \"tag_name\": \"v1.6.0\","
        "  \"assets\": ["
        "    {\"browser_download_url\": \"https://evil.example/v1.6.0/SHA256SUMS.txt\"},"
        "    {\"browser_download_url\": \"" REL_BASE "SHA256SUMS.txt\"},"
        "    {\"browser_download_url\": \"https://github.com.evil.example/benerages/wg-autoswitch/releases/download/v1.6.0/SHA256SUMS.txt\"},"
        "    {\"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-x64.msi\"}"
        "  ]"
        "}";
    UpdateInfo u;
    ParseJson(json, L"x64", u);
    CHECK(StrEq(u.sumsUrl, kRealSums));
    CHECK(StrEq(u.pkgUrl, kRealPkgX64));
}

// Verschachtelte Objekte stehen HINTER den echten Feldern: ein Parser, der verschachtelte Schluessel
// uebernimmt, wuerde sie mit falschen Werten ueberschreiben.
static void TestReleaseJsonNestedIgnored() {
    const char json[] =
        "{"
        "  \"tag_name\": \"v1.6.0\","
        "  \"html_url\": \"https://github.com/benerages/wg-autoswitch/releases/tag/v1.6.0\","
        "  \"body\": \"echte Notizen\","
        "  \"assets\": ["
        "    {\"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-x64.msi\","
        "     \"uploader\": {\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/v9.9.9/wg-autoswitch-9.9.9-windows-x64.msi\"}},"
        "    {\"browser_download_url\": \"" REL_BASE "SHA256SUMS.txt\","
        "     \"uploader\": {\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/v9.9.9/SHA256SUMS.txt\"}}"
        "  ],"
        "  \"author\": {\"html_url\": \"https://evil.example/fake\", \"tag_name\": \"v9.9.9\", \"body\": \"gefaelscht\","
        "              \"assets\": [{\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/v9.9.9/wg-autoswitch-9.9.9-windows-x64.msi\"}]},"
        "  \"reactions\": [{\"tag_name\": \"v9.9.8\"}, \"x\", 1, true, null]"
        "}";
    UpdateInfo u;
    ParseJson(json, L"x64", u);
    CHECK(StrEq(u.tag, L"v1.6.0"));
    CHECK(StrEq(u.pageUrl, kRealPage));
    CHECK(StrEq(u.notes, L"echte Notizen"));
    CHECK(StrEq(u.pkgUrl, kRealPkgX64));
    CHECK(StrEq(u.pkgName, L"wg-autoswitch-1.6.0-windows-x64.msi"));
    CHECK(StrEq(u.sumsUrl, kRealSums));
}

// Pfadtricks innerhalb der Projektadresse: ".." / "." als Segment, kodierte Punkte und Schraegstriche
// (%2e, %2f, %5c in beliebiger Schreibung), Backslashes, zusaetzliche oder leere Segmente, Query/Fragment.
// Jede boese Adresse steht HINTER der echten und darf sie nicht ersetzen; allein darf sie nichts liefern.
static void TestReleaseJsonPathTricks() {
    static const char* const bad[] = {
        "v1.6.0/../../../other/repo/releases/download/v1/wg-autoswitch-1.6.0-windows-x64.msi",
        "../../../../other/repo/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi",
        "./wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/./wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/../wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/%2e%2e/wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/%2E%2E/wg-autoswitch-1.6.0-windows-x64.msi",
        "%2e%2e/wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0%2F..%2Fx/wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/x%2fwg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/x%5Cwg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0%5c..%5cother/wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0\\\\..\\\\wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/x\\\\wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/extra/wg-autoswitch-1.6.0-windows-x64.msi",
        "/wg-autoswitch-1.6.0-windows-x64.msi",
        "wg-autoswitch-1.6.0-windows-x64.msi",
        "v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi?x=1",
        "v1.6.0/wg-autoswitch-1.6.0-windows-x64.msi#f",
        "v1.6.0/../x/SHA256SUMS.txt",
        "v1.6.0/%2e%2e/SHA256SUMS.txt",
        "v1.6.0/extra/SHA256SUMS.txt",
        "v1.6.0\\\\SHA256SUMS.txt",
        "../SHA256SUMS.txt",
        "/SHA256SUMS.txt",
        "v1.6.0/x/../SHA256SUMS.txt",
    };
    static char json[2048];
    for (const char* b : bad) {
        UpdateInfo u;
        std::snprintf(json, sizeof json,
                      "{\"tag_name\": \"v1.6.0\", \"assets\": ["
                      "{\"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-x64.msi\"},"
                      "{\"browser_download_url\": \"" REL_BASE "SHA256SUMS.txt\"},"
                      "{\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/%s\"}]}",
                      b);
        ParseJson(json, L"x64", u);
        CHECK(StrEq(u.pkgUrl, kRealPkgX64));
        CHECK(StrEq(u.pkgName, L"wg-autoswitch-1.6.0-windows-x64.msi"));
        CHECK(StrEq(u.sumsUrl, kRealSums));

        std::snprintf(json, sizeof json,
                      "{\"tag_name\": \"v1.6.0\", \"assets\": ["
                      "{\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/%s\"}]}",
                      b);
        ParseJson(json, L"x64", u);
        CHECK(u.pkgUrl[0] == 0);
        CHECK(u.pkgName[0] == 0);
        CHECK(u.sumsUrl[0] == 0);
    }
}

// wgas-core (Rust) muss UpdateInfo exakt gleich sehen.
static void TestUpdateLayout() {
    unsigned l[10] = {};
    wgas_update_layout(l);
    const unsigned want[10] = {
        static_cast<unsigned>(sizeof(UpdateInfo)),         static_cast<unsigned>(offsetof(UpdateInfo, available)),
        static_cast<unsigned>(offsetof(UpdateInfo, version)), static_cast<unsigned>(offsetof(UpdateInfo, tag)),
        static_cast<unsigned>(offsetof(UpdateInfo, pageUrl)), static_cast<unsigned>(offsetof(UpdateInfo, pkgUrl)),
        static_cast<unsigned>(offsetof(UpdateInfo, pkgName)), static_cast<unsigned>(offsetof(UpdateInfo, sumsUrl)),
        static_cast<unsigned>(offsetof(UpdateInfo, sigUrl)),  static_cast<unsigned>(offsetof(UpdateInfo, notes)),
    };
    for (int i = 0; i < 10; ++i) CHECK(l[i] == want[i]);
}

// Abgeschnittenes JSON und Escapes am Eingabeende: nichts uebernehmen, kein Absturz.
static void TestReleaseJsonTruncated() {
    const char full[] = "{\"tag_name\": \"v1.6.0\", \"body\": \"x\\uD83D\\uDE80\", \"assets\": [{\"browser_download_url\": \""
                        REL_BASE "SHA256SUMS.txt\"}]}";
    for (size_t n = 0; n < sizeof full - 1; ++n) {
        UpdateInfo u;
        ZeroBytes(&u, sizeof u);
        ParseReleaseJson(full, n, L"x64", u);
        CHECK(u.sumsUrl[0] == 0 || StrEq(u.sumsUrl, kRealSums));
    }
    UpdateInfo u;
    ParseJson("{\"body\": \"a\\u12", L"x64", u);
    CHECK(u.notes[0] == 0);
    ParseJson("{\"body\": \"a\\uD83D\"}", L"x64", u);
    CHECK(StrEq(u.notes, L"a?"));
    ParseJson("{\"body\": \"a\\uD83D\\u0041\"}", L"x64", u);
    CHECK(StrEq(u.notes, L"a?A"));
}

static void TestIsProjectUrl() {
    CHECK(IsProjectUrl(kRealPage));
    CHECK(IsProjectUrl(L"https://github.com/benerages/wg-autoswitch/releases"));
    CHECK(!IsProjectUrl(L"https://github.com/benerages/wg-autoswitch-evil/releases"));
    CHECK(!IsProjectUrl(L"https://github.com.evil.example/benerages/wg-autoswitch/releases"));
    CHECK(!IsProjectUrl(L"http://github.com/benerages/wg-autoswitch/releases"));
    CHECK(!IsProjectUrl(L"https://evil.example/fake"));
    CHECK(!IsProjectUrl(L""));
}

static void TestSha256Sums() {
    // SHA256SUMS mit UTF-8 BOM, Binaer-Stern und CRLF
    const char sums[] =
        "\xEF\xBB\xBF"
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  wg-autoswitch-1.6.0-windows-arm64.msi\r\n"
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *wg-autoswitch-1.6.0-windows-x64.msi\r\n"
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  bad.zip\r\n";
    wchar_t hex[80];
    CHECK(ParseSha256Sums(sums, L"wg-autoswitch-1.6.0-windows-arm64.msi", hex, _countof(hex)));
    CHECK(StrEq(hex, L"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    CHECK(ParseSha256Sums(sums, L"wg-autoswitch-1.6.0-windows-x64.msi", hex, _countof(hex)));
    CHECK(StrEq(hex, L"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"));
    CHECK(!ParseSha256Sums(sums, L"bad.zip", hex, _countof(hex)));
    CHECK(!ParseSha256Sums(sums, L"missing.zip", hex, _countof(hex)));
}

// 1.7.1: Tunnel-Editor zeigt private Schluessel und PresharedKeys als "(hidden)" und setzt sie beim Speichern ein.
// 1.8.0: Sicherungsdatei - Rundweg, falsches Passwort, gekuerzte/defekte/veraenderte Dateien.
namespace {
const char kPw[] = "richtiges Pferd 9";
const char kTun1[] = "[Interface]\nPrivateKey = aaaa\n\n[Peer]\nPublicKey = bbbb\nAllowedIPs = 0.0.0.0/0\n";
const char kTun2[] = "[Interface]\r\nPrivateKey = cccc\r\n[Peer]\r\nPublicKey = dddd\r\n";
const wchar_t kCfg[] = L"\xFEFF[general]\r\ndefault_tunnel = wg-home\r\n";

DWORD PwLen(const char* s) { return static_cast<DWORD>(std::strlen(s)); }
const BYTE* Bytes(const void* p) { return static_cast<const BYTE*>(p); }

bool BuildSample(BackupBuf& b) {
    return BackupAddEntry(b, kBackupConfig, L"config.ini", Bytes(kCfg), static_cast<DWORD>(sizeof kCfg - sizeof(wchar_t))) &&
           BackupAddEntry(b, kBackupTunnel, L"wg-home", Bytes(kTun1), static_cast<DWORD>(sizeof kTun1 - 1)) &&
           BackupAddEntry(b, kBackupTunnel, L"wg-office.2", Bytes(kTun2), static_cast<DWORD>(sizeof kTun2 - 1));
}

// Container von Hand schreiben (auch ungueltige), little endian.
struct Raw {
    BYTE  b[1024];
    DWORD n;
    void U8(unsigned v) { if (n < sizeof b) b[n++] = static_cast<BYTE>(v); }
    void U16(unsigned v) { U8(v & 0xFFu); U8((v >> 8) & 0xFFu); }
    void U32(DWORD v) { for (int i = 0; i < 4; ++i) U8((v >> (8 * i)) & 0xFFu); }
    void Name(const wchar_t* s) { U16(static_cast<unsigned>(StrLen(s))); for (const wchar_t* p = s; *p; ++p) U16(static_cast<unsigned>(*p)); }
    void Entry(unsigned type, const wchar_t* name, const char* data) {
        U8(type);
        Name(name);
        const DWORD len = static_cast<DWORD>(std::strlen(data));
        U32(len);
        for (DWORD i = 0; i < len; ++i) U8(static_cast<unsigned char>(data[i]));
    }
};

bool ParseRaw(const Raw& r) {
    static BackupEntry e[kBackupMaxEntries];
    int count = -1;
    const bool ok = BackupParse(r.b, r.n, e, kBackupMaxEntries, count);
    if (!ok && (count != 0 || GetLastError() != ERROR_INVALID_DATA)) return true;   // Fehlschlag muss sauber sein
    return ok;
}
} // namespace

static void TestBackupContainer() {
    BackupBuf b = {};
    CHECK(BuildSample(b));
    CHECK(b.len == 4 + (1 + 2 + 20 + 4 + (sizeof kCfg - 2)) + (1 + 2 + 14 + 4 + (sizeof kTun1 - 1)) +
                   (1 + 2 + 22 + 4 + (sizeof kTun2 - 1)));
    CHECK(b.p[0] == 3 && b.p[1] == 0 && b.p[2] == 0 && b.p[3] == 0);
    CHECK(b.p[4] == kBackupConfig && b.p[5] == 10 && b.p[6] == 0 && b.p[7] == 'c' && b.p[8] == 0);

    static BackupEntry e[kBackupMaxEntries];
    int count = 0;
    const bool parsed = BackupParse(b.p, b.len, e, kBackupMaxEntries, count);
    CHECK(parsed);
    CHECK(count == 3);
    CHECK(e[0].type == kBackupConfig);
    CHECK(StrEq(e[0].name, L"config.ini"));
    CHECK(e[0].len == sizeof kCfg - 2);
    CHECK(e[0].len == sizeof kCfg - 2 && std::memcmp(e[0].data, kCfg, e[0].len) == 0);
    CHECK(e[1].type == kBackupTunnel);
    CHECK(StrEq(e[1].name, L"wg-home"));
    CHECK(e[1].len == sizeof kTun1 - 1);
    CHECK(e[1].len == sizeof kTun1 - 1 && std::memcmp(e[1].data, kTun1, e[1].len) == 0);
    CHECK(e[2].type == kBackupTunnel);
    CHECK(StrEq(e[2].name, L"wg-office.2"));
    CHECK(e[2].len == sizeof kTun2 - 1);
    CHECK(e[2].len == sizeof kTun2 - 1 && std::memcmp(e[2].data, kTun2, e[2].len) == 0);
    BackupBufFree(b);
    CHECK(b.p == nullptr && b.len == 0);

    // Ungueltige Eintraege lehnt schon BackupAddEntry ab (keine Sicherung, die sich nicht einspielen laesst).
    BackupBuf c = {};
    CHECK(!BackupAddEntry(c, kBackupTunnel, L"Büro", Bytes(kTun2), 4));
    CHECK(BackupAddEntry(c, kBackupConfig, L"config.ini", Bytes(kCfg), 8));
    CHECK(!BackupAddEntry(c, kBackupTunnel, L"", Bytes(kTun1), 4));
    CHECK(!BackupAddEntry(c, kBackupTunnel, L"wg-x", Bytes(kTun1), 0));
    CHECK(!BackupAddEntry(c, kBackupTunnel, L"wg-x", nullptr, 4));
    CHECK(!BackupAddEntry(c, 3, L"wg-x", Bytes(kTun1), 4));
    CHECK(!BackupAddEntry(c, kBackupTunnel, L"wg-x", Bytes(kTun1), kMaxTunnelBytes + 1));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    for (int i = 0; i < kBackupMaxEntries - 1; ++i) {
        wchar_t name[16];
        FormatBuf(name, _countof(name), L"t%d", i);
        CHECK(BackupAddEntry(c, kBackupTunnel, name, Bytes(kTun1), 4));
    }
    CHECK(!BackupAddEntry(c, kBackupTunnel, L"zu-viele", Bytes(kTun1), 4));   // Anzahl begrenzt
    CHECK(BackupParse(c.p, c.len, e, kBackupMaxEntries, count) && count == kBackupMaxEntries);
    CHECK(!BackupParse(c.p, c.len, e, kBackupMaxEntries - 1, count) && count == 0);   // passt nicht in out
    BackupBufFree(c);

    // Gueltiger Container von Hand, dann jede Abweichung
    Raw r = {};
    r.U32(2); r.Entry(1, L"config.ini", "cfg"); r.Entry(2, L"wg-a", "conf");
    CHECK(ParseRaw(r));
    Raw t = r; t.n -= 1;                       CHECK(!ParseRaw(t));   // gekuerzt (Daten)
    t = r; t.U8(0);                             CHECK(!ParseRaw(t));   // Byte am Ende
    t = r; t.b[0] = 3;                          CHECK(!ParseRaw(t));   // Anzahl groesser als Inhalt
    t = r; t.b[0] = 1;                          CHECK(!ParseRaw(t));   // Anzahl kleiner (Rest bleibt uebrig)
    t = r; t.b[0] = 0;                          CHECK(!ParseRaw(t));   // keine Eintraege
    t = r; t.b[0] = t.b[1] = t.b[2] = t.b[3] = 0xFF;  CHECK(!ParseRaw(t));   // Anzahl-Ueberlauf
    t = r; t.b[0] = static_cast<BYTE>(kBackupMaxEntries + 1); CHECK(!ParseRaw(t));
    t = r; t.b[5] = 0xFF; t.b[6] = 0xFF;        CHECK(!ParseRaw(t));   // Namenslaenge 65535
    t = r; t.b[5] = 0;                          CHECK(!ParseRaw(t));   // Namenslaenge 0
    t = r; t.b[5] = static_cast<BYTE>(kBackupNameMax + 1);         CHECK(!ParseRaw(t));   // Name zu lang
    {
        const DWORD lenPos = 4 + 3 + 20;        // Datenlaenge des ersten Eintrags
        t = r; t.b[lenPos] = t.b[lenPos + 1] = t.b[lenPos + 2] = t.b[lenPos + 3] = 0xFF;  CHECK(!ParseRaw(t));
        t = r; t.b[lenPos + 3] = 0x80;          CHECK(!ParseRaw(t));   // Datenlaenge > 2 GB
        t = r; t.b[lenPos] = 0;                 CHECK(!ParseRaw(t));   // Datenlaenge 0
    }
    t = r; t.b[4] = 7;                          CHECK(!ParseRaw(t));   // unbekannter Typ
    t = r; t.b[4] = 2;                          CHECK(!ParseRaw(t));   // keine config.ini mehr (und "config.ini" ist ein gueltiger Tunnelname -> 2 Tunnel)
    t = r; t.b[7] = 0;                          CHECK(!ParseRaw(t));   // NUL im Namen
    for (DWORD cut = 0; cut < r.n; ++cut) {     // jede Kuerzung scheitert sauber
        t = r; t.n = cut;
        CHECK(!ParseRaw(t));
    }
    Raw d = {}; d.U32(2); d.Entry(1, L"config.ini", "a"); d.Entry(1, L"config.ini", "b");  CHECK(!ParseRaw(d));   // zwei config.ini
    d = {}; d.U32(1); d.Entry(2, L"wg-a", "a");                                            CHECK(!ParseRaw(d));   // keine config.ini
    d = {}; d.U32(3); d.Entry(1, L"c", "a"); d.Entry(2, L"wg-a", "a"); d.Entry(2, L"WG-A", "b");  CHECK(!ParseRaw(d));   // doppelt
    d = {}; d.U32(2); d.Entry(1, L"c", "a"); d.Entry(2, L"..\\x", "a");                    CHECK(!ParseRaw(d));   // ungueltiger Name
    d = {}; d.U32(2); d.Entry(2, L"wg-b", "a"); d.Entry(1, L"c", "a");                     CHECK(ParseRaw(d));    // Reihenfolge egal
    CHECK(!BackupParse(nullptr, 0, e, kBackupMaxEntries, count));
    CHECK(!BackupParse(r.b, 3, e, kBackupMaxEntries, count));
}

static void TestBackupCrypto() {
    BackupBuf b = {};
    CHECK(BackupAddEntry(b, kBackupConfig, L"config.ini", Bytes(kCfg), static_cast<DWORD>(sizeof kCfg - sizeof(wchar_t))));
    CHECK(BackupAddEntry(b, kBackupTunnel, L"wg-home", Bytes(kTun1), static_cast<DWORD>(sizeof kTun1 - 1)));
    CHECK(BackupAddEntry(b, kBackupTunnel, L"wg-office", Bytes(kTun2), static_cast<DWORD>(sizeof kTun2 - 1)));

    // Rundweg mit der echten Iterationszahl
    BYTE* file = nullptr;
    DWORD fileLen = 0;
    CHECK(BackupEncrypt(b.p, b.len, Bytes(kPw), PwLen(kPw), kBackupIterations, file, fileLen));
    if (!file) { BackupBufFree(b); return; }
    CHECK(fileLen == kBackupHeaderBytes + b.len + kBackupTagBytes);
    CHECK(std::memcmp(file, "WGASBK01", 8) == 0);
    CHECK(file[8] == 0xC0 && file[9] == 0x27 && file[10] == 0x09 && file[11] == 0x00);   // 600000 little endian
    CHECK(std::memcmp(file + kBackupHeaderBytes, b.p, b.len) != 0);                      // kein Klartext
    BYTE* plain = nullptr;
    DWORD plainLen = 0;
    CHECK(BackupDecrypt(file, fileLen, Bytes(kPw), PwLen(kPw), plain, plainLen));
    CHECK(plain != nullptr);
    CHECK(plainLen == b.len);
    CHECK(plain && plainLen == b.len && std::memcmp(plain, b.p, b.len) == 0);
    static BackupEntry e[kBackupMaxEntries];
    int count = 0;
    const bool parsed = plain && BackupParse(plain, plainLen, e, kBackupMaxEntries, count);
    CHECK(parsed);
    CHECK(count == 3);
    CHECK(parsed && StrEq(e[2].name, L"wg-office"));
    CHECK(parsed && e[2].len == sizeof kTun2 - 1);
    CHECK(parsed && e[2].len == sizeof kTun2 - 1 && std::memcmp(e[2].data, kTun2, e[2].len) == 0);
    BackupFreeBytes(plain, plainLen);
    CHECK(plain == nullptr);

    // Falsches Passwort (auch nur ein Zeichen anders bzw. kuerzer)
    const char wrong[] = "richtiges Pferd 8";
    CHECK(!BackupDecrypt(file, fileLen, Bytes(wrong), PwLen(wrong), plain, plainLen) && GetLastError() == ERROR_INVALID_PASSWORD);
    CHECK(plain == nullptr && plainLen == 0);
    CHECK(!BackupDecrypt(file, fileLen, Bytes(kPw), PwLen(kPw) - 1, plain, plainLen) && GetLastError() == ERROR_INVALID_PASSWORD);
    CHECK(!BackupDecrypt(file, fileLen, Bytes(kPw), 0, plain, plainLen) && GetLastError() == ERROR_INVALID_PASSWORD);
    BackupFreeBytes(file, fileLen);

    // Veraenderungen (schneller mit der kleinsten zulaessigen Iterationszahl)
    CHECK(BackupEncrypt(b.p, b.len, Bytes(kPw), PwLen(kPw), kBackupMinIterations, file, fileLen));
    BYTE* other = nullptr;
    DWORD otherLen = 0;
    CHECK(BackupEncrypt(b.p, b.len, Bytes(kPw), PwLen(kPw), kBackupMinIterations, other, otherLen));
    CHECK(file && other && otherLen == fileLen &&
          std::memcmp(file + 12, other + 12, kBackupSaltBytes + kBackupNonceBytes) != 0);   // Salz/Nonce zufaellig
    BackupFreeBytes(other, otherLen);
    if (!file) { BackupBufFree(b); return; }
    static BYTE t[4096];
    CHECK(fileLen <= sizeof t);
    auto tampered = [&](DWORD at, BYTE x, DWORD expectErr) {
        std::memcpy(t, file, fileLen);
        t[at] = static_cast<BYTE>(t[at] ^ x);
        BYTE* p = nullptr;
        DWORD n = 0;
        const bool ok = BackupDecrypt(t, fileLen, Bytes(kPw), PwLen(kPw), p, n);
        const DWORD err = GetLastError();
        if (p) BackupFreeBytes(p, n);
        return !ok && err == expectErr && p == nullptr;
    };
    CHECK(tampered(fileLen - 1, 0x01, ERROR_INVALID_PASSWORD));                       // Tag
    CHECK(tampered(fileLen - kBackupTagBytes, 0x80, ERROR_INVALID_PASSWORD));         // Tag, erstes Byte
    CHECK(tampered(kBackupHeaderBytes + 5, 0x01, ERROR_INVALID_PASSWORD));            // Chiffrat
    CHECK(tampered(8, 0x01, ERROR_INVALID_PASSWORD));                                 // AAD: Iterationen 100001
    CHECK(tampered(12, 0x01, ERROR_INVALID_PASSWORD));                                // Salz
    CHECK(tampered(12 + kBackupSaltBytes, 0x01, ERROR_INVALID_PASSWORD));             // Nonce
    CHECK(tampered(0, 0x01, ERROR_BAD_FORMAT));                                       // Magic
    CHECK(tampered(7, 0x03, ERROR_BAD_FORMAT));                                       // Version "WGASBK02"
    CHECK(tampered(11, 0x80, ERROR_BAD_FORMAT));                                      // Iterationen > Obergrenze
    {
        std::memcpy(t, file, fileLen);
        t[8] = t[9] = t[10] = t[11] = 0;                                              // 0 Iterationen
        BYTE* p = nullptr;
        DWORD n = 0;
        CHECK(!BackupDecrypt(t, fileLen, Bytes(kPw), PwLen(kPw), p, n) && GetLastError() == ERROR_BAD_FORMAT);
    }
    // Gekuerzt oder verlaengert
    const DWORD cuts[] = { 0, 1, 8, 12, kBackupHeaderBytes, kBackupHeaderBytes + 3 + kBackupTagBytes };
    for (DWORD cut : cuts) {
        BYTE* p = nullptr;
        DWORD n = 0;
        CHECK(!BackupDecrypt(file, cut, Bytes(kPw), PwLen(kPw), p, n) && GetLastError() == ERROR_BAD_FORMAT && !p);
    }
    {
        BYTE* p = nullptr;
        DWORD n = 0;
        CHECK(!BackupDecrypt(file, fileLen - 1, Bytes(kPw), PwLen(kPw), p, n) && GetLastError() == ERROR_INVALID_PASSWORD);
        std::memcpy(t, file, fileLen);
        t[fileLen] = 0;
        CHECK(!BackupDecrypt(t, fileLen + 1, Bytes(kPw), PwLen(kPw), p, n) && GetLastError() == ERROR_INVALID_PASSWORD);
        CHECK(!BackupDecrypt(file, kBackupMaxFileBytes + 1, Bytes(kPw), PwLen(kPw), p, n) && GetLastError() == ERROR_BAD_FORMAT);
        CHECK(!BackupDecrypt(nullptr, fileLen, Bytes(kPw), PwLen(kPw), p, n) && GetLastError() == ERROR_BAD_FORMAT);
    }
    BackupFreeBytes(file, fileLen);

    // Verschluesseln: ungueltige Parameter
    CHECK(!BackupEncrypt(b.p, b.len, Bytes(kPw), 0, kBackupIterations, file, fileLen) && !file);
    CHECK(!BackupEncrypt(b.p, b.len, Bytes(kPw), PwLen(kPw), kBackupMinIterations - 1, file, fileLen) && !file);
    CHECK(!BackupEncrypt(b.p, 3, Bytes(kPw), PwLen(kPw), kBackupIterations, file, fileLen) && !file);
    BackupBufFree(b);
}

static void TestHiddenKeys() {
    static HiddenKeys k;
    const wchar_t conf[] =
        L"[Interface]\r\n"
        L"privatekey=PRIVPRIVPRIVPRIVPRIVPRIVPRIVPRIVPRIVPRIVPRI=  # Kommentar\r\n"
        L"Address = 10.0.0.2/32\r\n"
        L"\r\n"
        L"[Peer]\r\n"
        L"PresharedKey = PSKAPSKAPSKAPSKAPSKAPSKAPSKAPSKAPSKAPSKAPSK=\r\n"
        L"PublicKey = PUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUB=\r\n"
        L"[Peer]\r\n"
        L"PublicKey = PUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUB=\r\n"
        L"PresharedKey = PSKBPSKBPSKBPSKBPSKBPSKBPSKBPSKBPSKBPSKBPSK=\r\n"
        L"[Peer]\r\n"
        L"PresharedKey = PSKCPSKCPSKCPSKCPSKCPSKCPSKCPSKCPSKCPSKCPSK=\r\n";   // ohne PublicKey: nicht verbergen
    wchar_t* shown = HideTunnelKeys(conf, k);
    CHECK(shown != nullptr);
    if (!shown) return;
    CHECK(!ContainsI(shown, L"PRIVPRIV"));
    CHECK(!ContainsI(shown, L"PSKAPSKA"));
    CHECK(!ContainsI(shown, L"PSKBPSKB"));
    CHECK(ContainsI(shown, L"PSKCPSKC"));
    CHECK(ContainsI(shown, L"privatekey=(hidden)  # Kommentar\r\n"));
    CHECK(ContainsI(shown, L"PublicKey = PUBAPUBA"));

    // Unveraendert speichern: exakt der urspruengliche Text
    bool unknown = true;
    wchar_t* back = RestoreTunnelKeys(shown, k, unknown);
    CHECK(back && !unknown && StrEq(back, conf));
    if (back) HeapFree(GetProcessHeap(), 0, back);

    // Peers vertauscht: PSKs folgen ihrem PublicKey
    const wchar_t swapped[] =
        L"[Interface]\nPrivateKey = (hidden)\n"
        L"[Peer]\nPublicKey = PUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUB=\nPresharedKey = (hidden)\n"
        L"[Peer]\nPresharedKey = (hidden)\nPublicKey = PUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUB=\n";
    back = RestoreTunnelKeys(swapped, k, unknown);
    CHECK(back && !unknown);
    if (back) {
        const wchar_t* b = wcsstr(back, L"PSKBPSKB");
        const wchar_t* a = wcsstr(back, L"PSKAPSKA");
        CHECK(b && a && b < a);
        CHECK(ContainsI(back, L"PrivateKey = PRIVPRIV"));
        HeapFree(GetProcessHeap(), 0, back);
    }

    // Viele kurze Schluessel: nichts darf abgeschnitten werden (frueher feste Reserve von 512 Zeichen)
    {
        static wchar_t many[2048];
        StrCopy(many, _countof(many), L"[Interface]\n");
        for (int i = 0; i < 100; ++i) wcscat_s(many, _countof(many), L"PrivateKey = a\n");
        HiddenKeys k2;
        wchar_t* h = HideTunnelKeys(many, k2);
        CHECK(h != nullptr);
        if (h) {
            CHECK(wcslen(h) == wcslen(L"[Interface]\n") + 100 * wcslen(L"PrivateKey = (hidden)\n"));
            HeapFree(GetProcessHeap(), 0, h);
        }
    }

    // Neuer Schluessel eingetragen: bleibt, wie er ist
    back = RestoreTunnelKeys(L"[Interface]\nPrivateKey = NEWKEY=\n", k, unknown);
    CHECK(back && !unknown && StrEq(back, L"[Interface]\nPrivateKey = NEWKEY=\n"));
    if (back) HeapFree(GetProcessHeap(), 0, back);

    // PublicKey geaendert: PSK nicht zuzuordnen
    back = RestoreTunnelKeys(L"[Peer]\nPublicKey = OTHER=\nPresharedKey = (hidden)\n", k, unknown);
    CHECK(back && unknown);
    if (back) HeapFree(GetProcessHeap(), 0, back);

    // Neue Konfiguration ohne gemerkten Schluessel
    static HiddenKeys empty;
    ZeroBytes(&empty, sizeof empty);
    back = RestoreTunnelKeys(L"[Interface]\nPrivateKey = (hidden)\n", empty, unknown);
    CHECK(back && unknown);
    if (back) HeapFree(GetProcessHeap(), 0, back);

    // Leerer Schluessel und "(hidden)" in der Quelle werden nicht gemerkt
    wchar_t* s2 = HideTunnelKeys(L"[Interface]\nPrivateKey = \n", empty);
    CHECK(s2 && StrEq(s2, L"[Interface]\nPrivateKey = \n") && empty.priv[0] == 0);
    if (s2) HeapFree(GetProcessHeap(), 0, s2);
    HeapFree(GetProcessHeap(), 0, shown);
}

// 1.7.0: Paketname des MSI - nur exakt "wg-autoswitch-X.Y.Z-windows-<arch>.msi".
static void TestMsiPackageName() {
    unsigned v[3] = {};
    CHECK(ParseMsiPackageName(L"wg-autoswitch-1.7.0-windows-x64.msi", L"x64", v) && v[0] == 1 && v[1] == 7 && v[2] == 0);
    CHECK(ParseMsiPackageName(L"wg-autoswitch-1.10.12-windows-arm64.msi", L"arm64", v) && v[1] == 10 && v[2] == 12);
    CHECK(!ParseMsiPackageName(L"wg-autoswitch-1.7.0-windows-x64.msi", L"arm64", v));
    CHECK(!ParseMsiPackageName(L"wg-autoswitch-1.7.0-windows-arm64.msi", L"x64", v));
    CHECK(!ParseMsiPackageName(L"wg-autoswitch-1.7.0-windows-x64.zip", L"x64", v));
    CHECK(!ParseMsiPackageName(L"wg-autoswitch-1.7.0-windows-x64.msi.exe", L"x64", v));
    CHECK(!ParseMsiPackageName(L"wg-autoswitch-1.7-windows-x64.msi", L"x64", v));
    CHECK(!ParseMsiPackageName(L"wg-autoswitch-v1.7.0-windows-x64.msi", L"x64", v));
    CHECK(!ParseMsiPackageName(L"wg-autoswitch-1.7.0-dev-abc-windows-x64.msi", L"x64", v));
    CHECK(!ParseMsiPackageName(L"evil-wg-autoswitch-1.7.0-windows-x64.msi", L"x64", v));
    CHECK(!ParseMsiPackageName(L"wg-autoswitch-1.7.0-windows-x64.msi ", L"x64", v));
    CHECK(!ParseMsiPackageName(L"", L"x64", v));
    CHECK(!ParseMsiPackageName(nullptr, L"x64", v));
}

// ECDSA P-256 (Testschluessel, mit openssl erzeugt; NICHT der Release-Schluessel).
static void TestEcdsaSignature() {
    static const unsigned char pub[64] = {
        0x85, 0x11, 0xa4, 0x09, 0xda, 0x41, 0x19, 0x61, 0x61, 0x5b, 0xf5, 0x07, 0x0e, 0x28, 0xf5, 0xb6,
        0x73, 0xfb, 0x5b, 0x92, 0xa4, 0xf2, 0xb5, 0xfc, 0x39, 0x30, 0x1b, 0xde, 0x70, 0x78, 0xee, 0xfa,
        0xed, 0x09, 0xa2, 0x35, 0x08, 0x1d, 0xc0, 0x25, 0x64, 0x8e, 0x14, 0x2d, 0x8e, 0x06, 0x8b, 0x4f,
        0x8a, 0xd6, 0x5a, 0x6c, 0x3d, 0xd9, 0xb3, 0x4e, 0xe9, 0x9a, 0x14, 0xa8, 0xe8, 0x1f, 0x68, 0xe9 };
    static const BYTE sig[64] = {
        0x1b, 0x81, 0x75, 0x6a, 0x95, 0x81, 0x9e, 0x6e, 0x40, 0xa9, 0xeb, 0x9c, 0x62, 0x75, 0x2b, 0x10,
        0x4f, 0xf2, 0xf7, 0x9e, 0x9d, 0x90, 0xb5, 0xad, 0x92, 0xcc, 0x64, 0xf6, 0xd4, 0x92, 0x0b, 0x1c,
        0x20, 0xb0, 0x90, 0x8d, 0x6f, 0x36, 0x87, 0x64, 0x25, 0x49, 0x4e, 0x55, 0x65, 0x54, 0x48, 0xc1,
        0xb3, 0xe7, 0xd8, 0x47, 0x1e, 0xd4, 0x85, 0xb1, 0xab, 0x64, 0x85, 0xcb, 0xb8, 0xbd, 0xd4, 0x3e };
    char msg[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  wg-autoswitch-1.7.0-windows-x64.msi\n";
    const BYTE* m = reinterpret_cast<const BYTE*>(msg);
    const DWORD n = static_cast<DWORD>(std::strlen(msg));
    CHECK(VerifyEcdsaP256(pub, m, n, sig, 64));
    CHECK(!VerifyEcdsaP256(pub, m, n, sig, 63));             // falsche Laenge
    CHECK(!VerifyEcdsaP256(pub, m, n - 1, sig, 64));         // Nachricht gekuerzt
    msg[0] = '1';                                            // eine Ziffer der Pruefsumme geaendert
    CHECK(!VerifyEcdsaP256(pub, m, n, sig, 64));
    msg[0] = '0';
    BYTE bad[64];
    std::memcpy(bad, sig, 64);
    bad[63] ^= 1;
    CHECK(!VerifyEcdsaP256(pub, m, n, bad, 64));             // Signatur veraendert
    unsigned char otherPub[64];
    std::memcpy(otherPub, pub, 64);
    otherPub[10] ^= 1;                                       // kein Punkt der Kurve bzw. anderer Schluessel
    CHECK(!VerifyEcdsaP256(otherPub, m, n, sig, 64));
    // Mit dem Testschluessel signiert -> mit den eingebauten Release-Schluesseln ungueltig.
    CHECK(!VerifyReleaseSignature(m, n, sig, 64));
    CHECK(!VerifyReleaseSignature(m, n, nullptr, 0));
}

// 1.6.1: Browser fuer die Portal-Anmeldung - nur bekannte Browser, passende Schalter fuer das private Fenster.
void TestPortalBrowser() {
    CHECK(PortalBrowserKind(L"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe") == PortalBrowser::Edge);
    CHECK(PortalBrowserKind(L"C:\\Program Files\\Google\\Chrome\\Application\\CHROME.EXE") == PortalBrowser::Chromium);
    CHECK(PortalBrowserKind(L"C:\\Program Files\\Mozilla Firefox\\firefox.exe") == PortalBrowser::Firefox);
    CHECK(PortalBrowserKind(L"C:\\Program Files\\Opera\\launcher.exe") == PortalBrowser::Unknown);
    CHECK(PortalBrowserKind(L"C:\\Windows\\System32\\curl.exe") == PortalBrowser::Unknown);
    CHECK(PortalBrowserKind(L"C:\\x\\firefox.exe.bak") == PortalBrowser::Unknown);
    CHECK(PortalBrowserKind(L"") == PortalBrowser::Unknown);
    CHECK(PortalBrowserKind(nullptr) == PortalBrowser::Unknown);

    wchar_t cmd[512];
    CHECK(PortalBrowserCmdLine(L"C:\\E\\msedge.exe", cmd, 512) &&
          StrEq(cmd, L"\"C:\\E\\msedge.exe\" --inprivate --new-window http://www.msftconnecttest.com/redirect"));
    CHECK(PortalBrowserCmdLine(L"C:\\B\\brave.exe", cmd, 512) &&
          StrEq(cmd, L"\"C:\\B\\brave.exe\" --incognito --new-window http://www.msftconnecttest.com/redirect"));
    CHECK(PortalBrowserCmdLine(L"C:\\F\\firefox.exe", cmd, 512) &&
          StrEq(cmd, L"\"C:\\F\\firefox.exe\" -private-window http://www.msftconnecttest.com/redirect"));
    CHECK(!PortalBrowserCmdLine(L"C:\\O\\launcher.exe", cmd, 512));
    CHECK(!PortalBrowserCmdLine(L"C:\\E\\msedge.exe", cmd, 20));   // zu klein -> false statt gekuerzt

    DWORD e = 0;
    CHECK(!LaunchPortalBrowser(L"\\\\server\\share\\firefox.exe", e) && e == ERROR_BAD_PATHNAME);
    CHECK(!LaunchPortalBrowser(L"firefox.exe", e) && e == ERROR_BAD_PATHNAME);
    CHECK(!LaunchPortalBrowser(L"C:\\does-not-exist\\firefox.exe", e) && e == ERROR_FILE_NOT_FOUND);
}

// Sicherheitsrelevante Hilfsfunktionen: Pfade der Tunneldateien, Felder des Pipe-Protokolls, DPAPI,
// Dateirechte und das strikte Lesen von Dateien aus fremd beschreibbaren Ordnern.

// Unter Wine stimmen Dateirechte, Besitzer und Reparse-Points nicht mit Windows ueberein: Diese Pruefungen
// laufen nur auf echtem Windows (CI-Runner).
static bool RunningOnWine() {
    const HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    return nt && GetProcAddress(nt, "wine_get_version") != nullptr;
}

static void Skipped(const char* what) { std::printf("Hinweis: %s uebersprungen\n", what); }

static void MakeTempPath(wchar_t* out, size_t cap, const wchar_t* tag) {
    wchar_t dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    FormatExact(out, cap, L"%lswgas-test-%ls-%lu", dir, tag, GetCurrentProcessId());
}

static void TestTunnelFilePath() {
    Paths p;
    ZeroMemory(&p, sizeof p);
    StrCopy(p.tunDir, MAX_PATH, L"C:\\ProgramData\\WgAutoSwitch\\tunnels");
    wchar_t out[MAX_PATH];
    CHECK(TunnelFilePath(p, L"wg-home", true, out, _countof(out)));
    CHECK(StrEq(out, L"C:\\ProgramData\\WgAutoSwitch\\tunnels\\wg-home.conf.dpapi"));
    CHECK(TunnelFilePath(p, L"wg_office.2", false, out, _countof(out)));
    CHECK(StrEq(out, L"C:\\ProgramData\\WgAutoSwitch\\tunnels\\wg_office.2.conf"));
    // Namen, die aus dem Tunnelordner hinausfuehren oder Windows-Sonderfaelle sind, ergeben keinen Pfad.
    const wchar_t* bad[] = { L"..\\x", L"..", L".", L"a/b", L"a\\b", L"C:x", L"wg:stream", L"wg home", L"wg.",
                             L"", L"none", L"CON", L"nul.txt", L"COM1", L"Büro",
                             L"a234567890123456789012345678901234567890123456789012345678901234" };
    for (const wchar_t* name : bad) {
        out[0] = L'X';
        SetLastError(0);
        const bool ok = TunnelFilePath(p, name, true, out, _countof(out));
        CHECK(!ok);
        CHECK(GetLastError() == ERROR_INVALID_NAME);
    }
    CHECK(!TunnelFilePath(p, nullptr, true, out, _countof(out)));
    // Zu kleiner Puffer: Fehler statt gekuerzter Pfad
    CHECK(!TunnelFilePath(p, L"wg-home", true, out, 20));
    CHECK(GetLastError() == ERROR_FILENAME_EXCED_RANGE);
}

static void TestSanitizeField() {
    wchar_t out[64];
    SanitizeField(L"a\tb\r\nc\x7F" L"d", out, _countof(out));
    CHECK(StrEq(out, L"a?b??c?d"));                 // Tab/Zeilenumbruch koennen keine Felder/Zeilen einschleusen
    SanitizeField(L"Caf\u00e9 \u00ab1\u00bb", out, _countof(out));
    CHECK(StrEq(out, L"Caf\u00e9 \u00ab1\u00bb"));  // Nicht-ASCII bleibt
    SanitizeField(L"\x01\x1F", out, _countof(out));
    CHECK(StrEq(out, L"??"));
    SanitizeField(L"abcdef", out, 4);
    CHECK(StrEq(out, L"abc"));                      // gekuerzt, immer mit NUL
    SanitizeField(L"abcdef", out, 1);
    CHECK(out[0] == 0);
    SanitizeField(L"", out, _countof(out));
    CHECK(out[0] == 0);
}

static void TestNextField() {
    wchar_t line[] = L"STATUS\tauto\t\tlast";
    wchar_t* p = line;
    CHECK(StrEq(NextField(p), L"STATUS"));
    CHECK(StrEq(NextField(p), L"auto"));
    CHECK(StrEq(NextField(p), L""));                // leeres Feld zwischen zwei Tabs
    CHECK(StrEq(NextField(p), L"last"));
    const wchar_t* end = p;
    CHECK(*end == 0);
    CHECK(StrEq(NextField(p), L""));                // nach dem Ende: leer, kein Lesen hinter dem NUL
    CHECK(p == end);
    wchar_t one[] = L"x";
    p = one;
    CHECK(StrEq(NextField(p), L"x"));
    CHECK(*p == 0);
    wchar_t tabEnd[] = L"a\t";
    p = tabEnd;
    CHECK(StrEq(NextField(p), L"a"));
    CHECK(StrEq(NextField(p), L""));
    CHECK(*p == 0);
}

static void TestDpapi() {
    const char conf[] = "[Interface]\nPrivateKey = aaaa\n";
    const BYTE* plain = reinterpret_cast<const BYTE*>(conf);
    const DWORD plainLen = static_cast<DWORD>(sizeof conf - 1);
    BYTE* enc = nullptr;
    DWORD encLen = 0;
    CHECK(ProtectTunnelData(plain, plainLen, L"wg-home", enc, encLen));
    CHECK(enc != nullptr);
    if (!enc) return;
    CHECK(encLen > plainLen);
    BYTE* dec = nullptr;
    DWORD decLen = 0;
    CHECK(UnprotectTunnelData(enc, encLen, L"wg-home", dec, decLen));
    CHECK(dec != nullptr);
    CHECK(decLen == plainLen);
    CHECK(dec && decLen == plainLen && std::memcmp(dec, conf, plainLen) == 0);
    if (dec) { SecureZeroMemory(dec, decLen); LocalFree(dec); dec = nullptr; }

    // Datei eines anderen Tunnels (umbenannt oder untergeschoben): abgelehnt, nichts zurueckgegeben
    decLen = 123;
    SetLastError(0);
    CHECK(!UnprotectTunnelData(enc, encLen, L"wg-office", dec, decLen));
    CHECK(GetLastError() == ERROR_INVALID_DATA);
    CHECK(dec == nullptr);
    CHECK(decLen == 0);
    CHECK(!UnprotectTunnelData(enc, encLen, L"WG-HOME", dec, decLen));   // Name exakt, nicht nur ohne Gross/klein

    // Veraendertes Chiffrat
    enc[encLen - 1] = static_cast<BYTE>(enc[encLen - 1] ^ 0x01);
    CHECK(!UnprotectTunnelData(enc, encLen, L"wg-home", dec, decLen));
    CHECK(dec == nullptr);
    enc[encLen - 1] = static_cast<BYTE>(enc[encLen - 1] ^ 0x01);
    CHECK(!UnprotectTunnelData(enc, encLen / 2, L"wg-home", dec, decLen));   // gekuerzt
    CHECK(dec == nullptr);

    // Ungueltige Parameter
    BYTE* out = nullptr;
    DWORD outLen = 0;
    SetLastError(0);
    CHECK(!ProtectTunnelData(plain, 0, L"wg-home", out, outLen));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!ProtectTunnelData(plain, plainLen, L"", out, outLen));
    CHECK(!ProtectTunnelData(nullptr, plainLen, L"wg-home", out, outLen));
    CHECK(!UnprotectTunnelData(enc, encLen, nullptr, out, outLen));
    CHECK(!UnprotectTunnelData(nullptr, encLen, L"wg-home", out, outLen));
    CHECK(out == nullptr);
    LocalFree(enc);
}

static void TestSecureObject() {
    // Frisch angelegte Datei im Temp-Ordner: der Benutzer darf schreiben (bzw. ist Besitzer) -> unsicher.
    wchar_t file[MAX_PATH];
    MakeTempPath(file, _countof(file), L"acl.ini");
    const char data[] = "x";
    CHECK(WriteRawFile(file, data, 1));
    CHECK(!IsSecureObject(L"C:\\does-not-exist\\wgas-test.ini"));
    if (RunningOnWine()) {
        Skipped("Dateirechte (Wine)");
        DeleteFileW(file);
        return;
    }
    CHECK(!IsSecureObject(file));
    if (!IsElevatedAdmin()) {
        // Besitzer "Administratoren" setzen geht nur mit Adminrechten (CI-Runner haben sie).
        Skipped("Dateirechte mit Besitzer Administratoren (keine Adminrechte)");
        DeleteFileW(file);
        return;
    }
    const wchar_t kAdminOnly[] = L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    CHECK(ApplySddl(file, kAdminOnly));
    CHECK(IsSecureObject(file));
    CHECK(ApplySddl(file, L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)"));   // Lesen fuer alle: sicher
    CHECK(IsSecureObject(file));
    CHECK(ApplySddl(file, L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;WD)"));   // Schreiben fuer alle
    CHECK(!IsSecureObject(file));
    CHECK(ApplySddl(file, L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x00010000;;;BU)"));   // nur DELETE fuer Benutzer
    CHECK(!IsSecureObject(file));
    // Besitzer ist das eigene Konto (weder SYSTEM noch Administratoren). Eine fremde Gruppe wie "Benutzer"
    // als Besitzer setzen verlangt SeRestorePrivilege, das auch Administratoren nicht aktiv haben.
    {
        wchar_t sddl[256] = L"";
        HANDLE tok = nullptr;
        alignas(8) BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
        DWORD len = 0;
        LPWSTR sid = nullptr;
        const bool haveSid = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) &&
                             GetTokenInformation(tok, TokenUser, buf, sizeof buf, &len) &&
                             ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, &sid);
        if (tok) CloseHandle(tok);
        CHECK(haveSid);
        if (haveSid) {
            CHECK(FormatExact(sddl, _countof(sddl), L"O:%lsD:P(A;;FA;;;SY)(A;;FA;;;BA)", sid));
            LocalFree(sid);
            CHECK(ApplySddl(file, sddl));
            CHECK(!IsSecureObject(file));
        }
    }

    // ConfigIsSecure: Datenordner und config.ini muessen beide sicher sein.
    Paths p;
    ZeroMemory(&p, sizeof p);
    MakeTempPath(p.dataDir, MAX_PATH, L"acldir");
    CHECK(CreateSecureDir(p.dataDir, L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
    CHECK(FormatExact(p.cfg, MAX_PATH, L"%ls\\config.ini", p.dataDir));
    CHECK(WriteRawFile(p.cfg, data, 1));
    CHECK(ApplySddl(p.cfg, kAdminOnly));
    wchar_t err[512] = L"";
    CHECK(ConfigIsSecure(p, err, _countof(err)));
    CHECK(err[0] == 0);
    CHECK(ApplySddl(p.cfg, L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;WD)"));
    CHECK(!ConfigIsSecure(p, err, _countof(err)));
    CHECK(wcsstr(err, p.cfg) != nullptr);           // Meldung nennt die Datei
    CHECK(ApplySddl(p.cfg, kAdminOnly));
    CHECK(ApplySddl(p.dataDir, L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;AU)"));   // Ordner unsicher
    err[0] = 0;
    CHECK(!ConfigIsSecure(p, err, _countof(err)));
    CHECK(err[0] != 0);
    DeleteFileW(p.cfg);
    RemoveDirectoryW(p.dataDir);
    DeleteFileW(file);
}

static void TestReadSmallFileStrict() {
    wchar_t file[MAX_PATH], link[MAX_PATH], sym[MAX_PATH], empty[MAX_PATH], dir[MAX_PATH];
    MakeTempPath(file, _countof(file), L"read.conf");
    MakeTempPath(link, _countof(link), L"read-hardlink.conf");
    MakeTempPath(sym, _countof(sym), L"read-symlink.conf");
    MakeTempPath(empty, _countof(empty), L"read-empty.conf");
    MakeTempPath(dir, _countof(dir), L"read-dir");
    DeleteFileW(link);
    DeleteFileW(sym);
    const char data[] = "[Interface]\n";
    const DWORD n = static_cast<DWORD>(sizeof data - 1);
    CHECK(WriteRawFile(file, data, n));
    CHECK(WriteRawFile(empty, data, 0));
    CHECK(CreateDirectoryW(dir, nullptr));

    BYTE* out = nullptr;
    DWORD outLen = 0;
    CHECK(ReadSmallFile(file, 1024, true, out, outLen));
    CHECK(outLen == n);
    CHECK(out && outLen == n && std::memcmp(out, data, n) == 0);
    if (out) { LocalFree(out); out = nullptr; }
    // Groessengrenzen: leer und zu gross sind ungueltig, genau maxBytes passt
    CHECK(!ReadSmallFile(file, n - 1, true, out, outLen));
    CHECK(GetLastError() == ERROR_INVALID_DATA);
    CHECK(out == nullptr);
    CHECK(outLen == 0);
    CHECK(ReadSmallFile(file, n, true, out, outLen));
    if (out) { LocalFree(out); out = nullptr; }
    CHECK(!ReadSmallFile(empty, 1024, false, out, outLen));
    CHECK(GetLastError() == ERROR_INVALID_DATA);
    CHECK(!ReadSmallFile(dir, 1024, false, out, outLen));
    CHECK(!ReadSmallFile(L"C:\\does-not-exist\\wgas.conf", 1024, false, out, outLen));
    CHECK(out == nullptr);

    // Harter Link: dieselbe Datei unter zweitem Namen (z. B. von einem Benutzer auf eine geschuetzte Datei
    // gesetzt) - strikt abgelehnt, sonst lesbar. Harte Links gehen auf NTFS immer (Temp-Ordner).
    const bool linked = CreateHardLinkW(link, file, nullptr) != FALSE;
    CHECK(linked);
    if (linked) {
        SetLastError(0);
        CHECK(!ReadSmallFile(file, 1024, true, out, outLen));
        CHECK(GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(!ReadSmallFile(link, 1024, true, out, outLen));
        CHECK(out == nullptr);
        CHECK(ReadSmallFile(link, 1024, false, out, outLen));
        if (out) { LocalFree(out); out = nullptr; }
        DeleteFileW(link);
        CHECK(ReadSmallFile(file, 1024, true, out, outLen));   // wieder nur ein Link
        if (out) { LocalFree(out); out = nullptr; }
    }

    // Symbolischer Link (Reparse-Point): strikt abgelehnt, ohne strict folgt das Lesen dem Ziel.
    // Anlegen braucht Adminrechte oder den Entwicklermodus.
    if (RunningOnWine()) {
        Skipped("Reparse-Points (Wine)");
    } else if (CreateSymbolicLinkW(sym, file, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        CHECK(IsReparsePoint(sym));
        CHECK(!IsReparsePoint(file));
        SetLastError(0);
        CHECK(!ReadSmallFile(sym, 1024, true, out, outLen));
        CHECK(GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(out == nullptr);
        CHECK(ReadSmallFile(sym, 1024, false, out, outLen));
        CHECK(outLen == n);
        if (out) { LocalFree(out); out = nullptr; }
        DeleteFileW(sym);
    } else {
        Skipped("Reparse-Points (symbolischer Link nicht erlaubt)");
    }
    RemoveDirectoryW(dir);
    DeleteFileW(empty);
    DeleteFileW(file);
}

// 1.9.2: Tunnel-Export als ZIP mit AES-256 (WinZip AE-2). Aufbau, Rundweg, falsches Passwort, Manipulation,
// ungueltige Namen; dazu Dateien fuer die Gegenprobe mit 7-Zip (build.cmd test).
namespace {
unsigned U16At(const BYTE* p) { return p[0] | (p[1] << 8); }
DWORD U32At(const BYTE* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | (static_cast<DWORD>(p[3]) << 24); }
const char kZipPw[] = "WG-AutoSwitch test 9";
const char kZipPwUmlaut[] = "P\xC3\xA4sswort-\xC3\xBC 1";   // "Pässwort-ü 1" als UTF-8

bool WriteBytes(const wchar_t* path, const void* data, DWORD len) {
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    const bool ok = WriteFile(f, data, len, &w, nullptr) && w == len;
    CloseHandle(f);
    return ok;
}
} // namespace

static void TestZipAes() {
    const DWORD l1 = static_cast<DWORD>(sizeof kTun1 - 1), l2 = static_cast<DWORD>(sizeof kTun2 - 1);
    const ZipFileIn files[] = { { L"wg-home.conf", Bytes(kTun1), l1 }, { L"wg-office.conf", Bytes(kTun2), l2 } };
    BYTE salt[2 * kZipAesSaltBytes];
    for (DWORD i = 0; i < sizeof salt; ++i) salt[i] = static_cast<BYTE>(i);
    BYTE* z = nullptr;
    DWORD zl = 0;
    CHECK(ZipAesBuild(files, 2, Bytes(kZipPw), PwLen(kZipPw), z, zl, salt));
    CHECK(z && zl > 30);
    if (!z || zl <= 30) return;
    // Lokaler Kopf der ersten Datei: verschluesselt, Methode 99 (AES), AE-2 ohne CRC, Groessen, Name, Extrafeld 0x9901
    CHECK(U32At(z) == 0x04034b50u);
    CHECK((U16At(z + 6) & 1u) == 1u);
    CHECK(U16At(z + 8) == 99u);
    CHECK(U32At(z + 14) == 0u);
    CHECK(U32At(z + 18) == l1 + kZipAesSaltBytes + 2 + 10);
    CHECK(U32At(z + 22) == l1);
    CHECK(U16At(z + 26) == 12u && U16At(z + 28) == 11u);
    CHECK(std::memcmp(z + 30, "wg-home.conf", 12) == 0);
    const BYTE* ex = z + 42;
    CHECK(U16At(ex) == 0x9901u && U16At(ex + 2) == 7u && U16At(ex + 4) == 2u && ex[6] == 'A' && ex[7] == 'E' && ex[8] == 3 &&
          U16At(ex + 9) == 0u);
    CHECK(std::memcmp(z + 53, salt, kZipAesSaltBytes) == 0);   // Salz der ersten Datei
    CHECK(std::memcmp(z + 53 + kZipAesSaltBytes + 2, kTun1, 16) != 0);   // Inhalt nicht im Klartext
    // Ende des zentralen Verzeichnisses: 2 Eintraege, keine Kommentare
    CHECK(U32At(z + zl - 22) == 0x06054b50u && U16At(z + zl - 12) == 2u && U16At(z + zl - 2) == 0u);
    // Rundweg, falsches Passwort, Manipulation
    CHECK(ZipAesVerify(z, zl, files, 2, Bytes(kZipPw), PwLen(kZipPw)));
    SetLastError(0);
    CHECK(!ZipAesVerify(z, zl, files, 2, Bytes(kPw), PwLen(kPw)) && GetLastError() == ERROR_INVALID_PASSWORD);
    CHECK(!ZipAesVerify(z, zl, files, 1, Bytes(kZipPw), PwLen(kZipPw)));   // Anzahl stimmt nicht
    CHECK(!ZipAesVerify(z, zl, files, 2, nullptr, 8));                     // kein Passwort
    // Zentrales Verzeichnis wird mitgeprueft: Name, Offset und Extrafeld je Eintrag
    const DWORD cd = U32At(z + zl - 6);
    CHECK(cd < zl && U32At(z + cd) == 0x02014b50u);
    const DWORD cdChecks[] = { cd + 46, cd + 42, cd + 46 + 12, cd + 16 };   // Name, Offset, Extrafeld, CRC
    for (DWORD off : cdChecks) {
        z[off] ^= 1;
        SetLastError(0);
        CHECK(!ZipAesVerify(z, zl, files, 2, Bytes(kZipPw), PwLen(kZipPw)) && GetLastError() == ERROR_INVALID_DATA);
        z[off] ^= 1;
    }
    CHECK(ZipAesVerify(z, zl, files, 2, Bytes(kZipPw), PwLen(kZipPw)));
    z[53 + kZipAesSaltBytes + 2 + 5] ^= 1;
    SetLastError(0);
    CHECK(!ZipAesVerify(z, zl, files, 2, Bytes(kZipPw), PwLen(kZipPw)) && GetLastError() == ERROR_INVALID_DATA);
    BackupFreeBytes(z, zl);
    // Festes Salz: gleiche Ausgabe; zufaelliges Salz: verschieden, beide gueltig
    BYTE *a = nullptr, *b = nullptr;
    DWORD al = 0, bl = 0;
    CHECK(ZipAesBuild(files, 2, Bytes(kZipPw), PwLen(kZipPw), a, al, salt) && ZipAesBuild(files, 2, Bytes(kZipPw), PwLen(kZipPw), b, bl, salt));
    CHECK(al == bl && al > 0 && std::memcmp(a, b, al) == 0);
    BackupFreeBytes(a, al);
    BackupFreeBytes(b, bl);
    CHECK(ZipAesBuild(files, 2, Bytes(kZipPw), PwLen(kZipPw), a, al) && ZipAesBuild(files, 2, Bytes(kZipPw), PwLen(kZipPw), b, bl));
    CHECK(al == bl && std::memcmp(a, b, al) != 0);
    CHECK(ZipAesVerify(a, al, files, 2, Bytes(kZipPw), PwLen(kZipPw)) && ZipAesVerify(b, bl, files, 2, Bytes(kZipPw), PwLen(kZipPw)));
    BackupFreeBytes(a, al);
    BackupFreeBytes(b, bl);
    // Ungueltig: Pfad, Nicht-ASCII, leerer Name, kein Passwort, keine Datei, leere Datei
    const ZipFileIn badPath[] = { { L"..\\x.conf", Bytes(kTun1), l1 } };
    const ZipFileIn badChar[] = { { L"B\xFCro.conf", Bytes(kTun1), l1 } };
    const ZipFileIn badEmpty[] = { { L"", Bytes(kTun1), l1 } };
    const ZipFileIn noData[] = { { L"x.conf", nullptr, 0 } };
    CHECK(!ZipAesBuild(badPath, 1, Bytes(kZipPw), PwLen(kZipPw), a, al) && !a);
    CHECK(!ZipAesBuild(badChar, 1, Bytes(kZipPw), PwLen(kZipPw), a, al) && !a);
    CHECK(!ZipAesBuild(badEmpty, 1, Bytes(kZipPw), PwLen(kZipPw), a, al) && !a);
    CHECK(!ZipAesBuild(noData, 1, Bytes(kZipPw), PwLen(kZipPw), a, al) && !a);
    CHECK(!ZipAesBuild(files, 2, Bytes(kZipPw), 0, a, al) && !a);
    CHECK(!ZipAesBuild(files, 0, Bytes(kZipPw), PwLen(kZipPw), a, al) && !a);
    // Tunnelnamen duerfen mit "." beginnen (WireGuard erlaubt das); "." und ".." und doppelte Namen nicht.
    const ZipFileIn dotName[] = { { L".home.conf", Bytes(kTun1), l1 } };
    const ZipFileIn dot1[] = { { L".", Bytes(kTun1), l1 } };
    const ZipFileIn dot2[] = { { L"..", Bytes(kTun1), l1 } };
    const ZipFileIn dup[] = { { L"wg-home.conf", Bytes(kTun1), l1 }, { L"WG-Home.conf", Bytes(kTun2), l2 } };
    CHECK(ZipAesBuild(dotName, 1, Bytes(kZipPw), PwLen(kZipPw), a, al) && ZipAesVerify(a, al, dotName, 1, Bytes(kZipPw), PwLen(kZipPw)));
    BackupFreeBytes(a, al);
    CHECK(!ZipAesBuild(dot1, 1, Bytes(kZipPw), PwLen(kZipPw), a, al) && !a);
    CHECK(!ZipAesBuild(dot2, 1, Bytes(kZipPw), PwLen(kZipPw), a, al) && !a);
    CHECK(!ZipAesBuild(dup, 2, Bytes(kZipPw), PwLen(kZipPw), a, al) && !a);
    // Gegenprobe mit 7-Zip (build.cmd test): Archiv plus erwartete Inhalte nach build\zip-interop\.
    // Die dritte Datei ist laenger als 4096 Byte: der AES-Zaehler laeuft ueber das erste Byte hinaus.
    static BYTE big[5000];
    for (DWORD i = 0; i < sizeof big; ++i) big[i] = static_cast<BYTE>(i % 61 == 60 ? '\n' : 'A' + i % 26);
    const ZipFileIn interop[] = { files[0], files[1], { L"wg-big.conf", big, static_cast<DWORD>(sizeof big) } };
    CreateDirectoryW(L"build\\zip-interop", nullptr);
    CHECK(ZipAesBuild(interop, 3, Bytes(kZipPw), PwLen(kZipPw), a, al) && ZipAesVerify(a, al, interop, 3, Bytes(kZipPw), PwLen(kZipPw)));
    CHECK(WriteBytes(L"build\\zip-interop\\expected-wg-big.conf", big, static_cast<DWORD>(sizeof big)));
    CHECK(WriteBytes(L"build\\zip-interop\\tunnels.zip", a, al));
    BackupFreeBytes(a, al);
    // Passwort nur druckbares ASCII: 7-Zip kodiert es in der Windows-Codepage des Rechners (geprueft: CP1252), andere
    // Programme in UTF-8 - Umlaute wuerden nur auf manchen Rechnern passen.
    SetLastError(0);
    CHECK(!ZipAesBuild(files, 2, Bytes(kZipPwUmlaut), PwLen(kZipPwUmlaut), a, al) && !a && GetLastError() == ERROR_INVALID_PARAMETER);
    const char ctrl[] = "abc\tdefgh";
    CHECK(!ZipAesBuild(files, 2, Bytes(ctrl), PwLen(ctrl), a, al) && !a);
    CHECK(ZipAesPasswordOk(Bytes(kZipPw), PwLen(kZipPw)) && !ZipAesPasswordOk(Bytes(kZipPwUmlaut), PwLen(kZipPwUmlaut)));
    CHECK(WriteBytes(L"build\\zip-interop\\expected-wg-home.conf", kTun1, l1));
    CHECK(WriteBytes(L"build\\zip-interop\\expected-wg-office.conf", kTun2, l2));
    // Sicherung mit denselben Tunneln: Referenz fuer rust/wgas/tests/crypto.rs (Kopie in tests/fixtures)
    BackupBuf plain = {};
    CHECK(BackupAddEntry(plain, kBackupConfig, L"config.ini", Bytes(kCfg), static_cast<DWORD>(sizeof kCfg - sizeof(wchar_t))));
    CHECK(BackupAddEntry(plain, kBackupTunnel, L"wg-home", Bytes(kTun1), l1));
    CHECK(BackupAddEntry(plain, kBackupTunnel, L"wg-office", Bytes(kTun2), l2));
    CHECK(BackupEncrypt(plain.p, plain.len, Bytes(kPw), PwLen(kPw), kBackupIterations, a, al));
    CHECK(WriteBytes(L"build\\zip-interop\\backup.wgasbackup", a, al));
    BackupFreeBytes(a, al);
    BackupBufFree(plain);
}

int main() {
    // Sprache bewusst NICHT aus Registry/System lesen (InitLanguage): die Tests laufen fest auf Englisch
    // (Voreinstellung in i18n.cpp) und haengen so nicht von der Rechnereinstellung ab.
    TestConfigRoundTrip();
    TestConfigErrors();
    TestConfigCaptiveDefault();
    TestConfigHealth();
    TestConfigLeak();
    TestStatusLayout();
    TestParseStatus();
    TestParseStatusCaptiveTags();
    TestParseStatusPortalLogin();
    TestParseStatusHealth();
    TestParseStatusGuard();
    TestLogText();
    TestParseStatusVersionAndRanges();
    TestParseStatusSwitchNote();
    TestReleaseJsonValid();
    TestReleaseJsonStrayBrace();
    TestReleaseJsonForeignZipSameArch();
    TestReleaseJsonOnlyForeign();
    TestReleaseJsonForeignSums();
    TestReleaseJsonNestedIgnored();
    TestReleaseJsonPathTricks();
    TestUpdateLayout();
    TestReleaseJsonTruncated();
    TestIsProjectUrl();
    TestSha256Sums();
    TestPortalBrowser();
    TestMsiPackageName();
    TestEcdsaSignature();
    TestHiddenKeys();
    TestBackupContainer();
    TestBackupCrypto();
    TestZipAes();
    TestTunnelFilePath();
    TestSanitizeField();
    TestNextField();
    TestDpapi();
    TestSecureObject();
    TestReadSmallFileStrict();
    std::printf("%d Parser-Pruefungen, %d Fehler\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
