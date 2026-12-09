// test_parsers.cpp - Unit-Tests fuer Konfiguration, Status-Protokoll, Release-JSON und SHA256SUMS.
// Windows:  build.cmd test
#include "../src/common.h"
#include "../src/update.h"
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

// captive_portal: Voreinstellung ignore (1.5.3, H3); "wait" muss ausdruecklich gesetzt werden.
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
// Jeder Angriff wird fuer sich geprueft; zipUrl/sumsUrl werden exakt verglichen.

#define REL_BASE "https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/"
static const wchar_t kRealZipX64[]   = L"https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.zip";
static const wchar_t kRealZipArm64[] = L"https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-arm64.zip";
static const wchar_t kRealSums[]     = L"https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/SHA256SUMS.txt";
static const wchar_t kRealPage[]     = L"https://github.com/benerages/wg-autoswitch/releases/tag/v1.6.0";

static void ParseJson(const char* js, const wchar_t* arch, UpdateInfo& u) {
    ZeroBytes(&u, sizeof u);
    ParseReleaseJson(js, std::strlen(js), arch, u);
}

static void TestReleaseJsonValid() {
    const char json[] =
        "{"
        "  \"tag_name\": \"v1.6.0\","
        "  \"html_url\": \"https://github.com/benerages/wg-autoswitch/releases/tag/v1.6.0\","
        "  \"body\": \"Fix \\u00fc & \\uD83D\\uDE80 & nul\\u0000tail\","
        "  \"assets\": ["
        "    {\"name\": \"wg-autoswitch-1.6.0-windows-arm64.zip\", \"size\": 123, \"uploader\": {\"login\": \"x\"},"
        "     \"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-arm64.zip\"},"
        "    {\"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-x64.zip\", \"state\": \"uploaded\"},"
        "    {\"browser_download_url\": \"" REL_BASE "SHA256SUMS.txt\"}"
        "  ]"
        "}";
    UpdateInfo u;
    ParseJson(json, L"x64", u);
    CHECK(StrEq(u.tag, L"v1.6.0"));
    CHECK(StrEq(u.pageUrl, kRealPage));
    CHECK(IsProjectUrl(u.pageUrl));
    CHECK(StrEq(u.zipUrl, kRealZipX64));
    CHECK(StrEq(u.zipName, L"wg-autoswitch-1.6.0-windows-x64.zip"));
    CHECK(StrEq(u.sumsUrl, kRealSums));
    // \u0000 darf den String nicht vorzeitig abschneiden
    CHECK(ContainsI(u.notes, L"tail"));
    CHECK(ContainsI(u.notes, L"Fix ü"));

    ParseJson(json, L"arm64", u);
    CHECK(StrEq(u.zipUrl, kRealZipArm64));
    CHECK(StrEq(u.zipName, L"wg-autoswitch-1.6.0-windows-arm64.zip"));
    CHECK(StrEq(u.sumsUrl, kRealSums));
}

// Fremde Paketadressen fuer DIESELBE Architektur vor und nach der echten: es zaehlt nur die Projektadresse.
static void TestReleaseJsonForeignZipSameArch() {
    const char json[] =
        "{"
        "  \"tag_name\": \"v1.6.0\","
        "  \"assets\": ["
        "    {\"browser_download_url\": \"https://evil.example/x/wg-autoswitch-1.6.0-windows-x64.zip\"},"
        "    {\"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-x64.zip\"},"
        "    {\"browser_download_url\": \"https://evil.example/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.zip\"},"
        "    {\"browser_download_url\": \"https://github.com.evil.example/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.zip\"},"
        "    {\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch-evil/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.zip\"},"
        "    {\"browser_download_url\": \"http://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.zip\"},"
        "    {\"browser_download_url\": \"" REL_BASE "SHA256SUMS.txt\"}"
        "  ]"
        "}";
    UpdateInfo u;
    ParseJson(json, L"x64", u);
    CHECK(StrEq(u.zipUrl, kRealZipX64));
    CHECK(StrEq(u.zipName, L"wg-autoswitch-1.6.0-windows-x64.zip"));
    CHECK(StrEq(u.sumsUrl, kRealSums));
}

// Nur fremde Adressen (Paket und Pruefsummen): nichts darf uebernommen werden.
static void TestReleaseJsonOnlyForeign() {
    const char json[] =
        "{"
        "  \"tag_name\": \"v1.6.0\","
        "  \"assets\": ["
        "    {\"browser_download_url\": \"https://evil.example/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.zip\"},"
        "    {\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch-evil/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.zip\"},"
        "    {\"browser_download_url\": \"https://evil.example/benerages/wg-autoswitch/releases/download/v1.6.0/SHA256SUMS.txt\"}"
        "  ]"
        "}";
    UpdateInfo u;
    ParseJson(json, L"x64", u);
    CHECK(u.zipUrl[0] == 0);
    CHECK(u.zipName[0] == 0);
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
        "    {\"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-x64.zip\"}"
        "  ]"
        "}";
    UpdateInfo u;
    ParseJson(json, L"x64", u);
    CHECK(StrEq(u.sumsUrl, kRealSums));
    CHECK(StrEq(u.zipUrl, kRealZipX64));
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
        "    {\"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-x64.zip\","
        "     \"uploader\": {\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/v9.9.9/wg-autoswitch-9.9.9-windows-x64.zip\"}},"
        "    {\"browser_download_url\": \"" REL_BASE "SHA256SUMS.txt\","
        "     \"uploader\": {\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/v9.9.9/SHA256SUMS.txt\"}}"
        "  ],"
        "  \"author\": {\"html_url\": \"https://evil.example/fake\", \"tag_name\": \"v9.9.9\", \"body\": \"gefaelscht\","
        "              \"assets\": [{\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/v9.9.9/wg-autoswitch-9.9.9-windows-x64.zip\"}]},"
        "  \"reactions\": [{\"tag_name\": \"v9.9.8\"}, \"x\", 1, true, null]"
        "}";
    UpdateInfo u;
    ParseJson(json, L"x64", u);
    CHECK(StrEq(u.tag, L"v1.6.0"));
    CHECK(StrEq(u.pageUrl, kRealPage));
    CHECK(StrEq(u.notes, L"echte Notizen"));
    CHECK(StrEq(u.zipUrl, kRealZipX64));
    CHECK(StrEq(u.zipName, L"wg-autoswitch-1.6.0-windows-x64.zip"));
    CHECK(StrEq(u.sumsUrl, kRealSums));
}

// Pfadtricks innerhalb der Projektadresse: ".." / "." als Segment, kodierte Punkte und Schraegstriche
// (%2e, %2f, %5c in beliebiger Schreibung), Backslashes, zusaetzliche oder leere Segmente, Query/Fragment.
// Jede boese Adresse steht HINTER der echten und darf sie nicht ersetzen; allein darf sie nichts liefern.
static void TestReleaseJsonPathTricks() {
    static const char* const bad[] = {
        "v1.6.0/../../../other/repo/releases/download/v1/wg-autoswitch-1.6.0-windows-x64.zip",
        "../../../../other/repo/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.zip",
        "./wg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0/./wg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0/../wg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0/%2e%2e/wg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0/%2E%2E/wg-autoswitch-1.6.0-windows-x64.zip",
        "%2e%2e/wg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0%2F..%2Fx/wg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0/x%2fwg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0/x%5Cwg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0%5c..%5cother/wg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0\\\\..\\\\wg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0/x\\\\wg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0/extra/wg-autoswitch-1.6.0-windows-x64.zip",
        "/wg-autoswitch-1.6.0-windows-x64.zip",
        "wg-autoswitch-1.6.0-windows-x64.zip",
        "v1.6.0/wg-autoswitch-1.6.0-windows-x64.zip?x=1",
        "v1.6.0/wg-autoswitch-1.6.0-windows-x64.zip#f",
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
                      "{\"browser_download_url\": \"" REL_BASE "wg-autoswitch-1.6.0-windows-x64.zip\"},"
                      "{\"browser_download_url\": \"" REL_BASE "SHA256SUMS.txt\"},"
                      "{\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/%s\"}]}",
                      b);
        ParseJson(json, L"x64", u);
        CHECK(StrEq(u.zipUrl, kRealZipX64));
        CHECK(StrEq(u.zipName, L"wg-autoswitch-1.6.0-windows-x64.zip"));
        CHECK(StrEq(u.sumsUrl, kRealSums));

        std::snprintf(json, sizeof json,
                      "{\"tag_name\": \"v1.6.0\", \"assets\": ["
                      "{\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/%s\"}]}",
                      b);
        ParseJson(json, L"x64", u);
        CHECK(u.zipUrl[0] == 0);
        CHECK(u.zipName[0] == 0);
        CHECK(u.sumsUrl[0] == 0);
    }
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
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  wg-autoswitch-1.6.0-windows-arm64.zip\r\n"
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *wg-autoswitch-1.6.0-windows-x64.zip\r\n"
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  bad.zip\r\n";
    wchar_t hex[80];
    CHECK(ParseSha256Sums(sums, L"wg-autoswitch-1.6.0-windows-arm64.zip", hex, _countof(hex)));
    CHECK(StrEq(hex, L"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    CHECK(ParseSha256Sums(sums, L"wg-autoswitch-1.6.0-windows-x64.zip", hex, _countof(hex)));
    CHECK(StrEq(hex, L"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"));
    CHECK(!ParseSha256Sums(sums, L"bad.zip", hex, _countof(hex)));
    CHECK(!ParseSha256Sums(sums, L"missing.zip", hex, _countof(hex)));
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

int main() {
    // Sprache bewusst NICHT aus Registry/System lesen (InitLanguage): die Tests laufen fest auf Englisch
    // (Voreinstellung in i18n.cpp) und haengen so nicht von der Rechnereinstellung ab.
    TestConfigRoundTrip();
    TestConfigErrors();
    TestConfigCaptiveDefault();
    TestParseStatus();
    TestParseStatusCaptiveTags();
    TestParseStatusPortalLogin();
    TestReleaseJsonValid();
    TestReleaseJsonForeignZipSameArch();
    TestReleaseJsonOnlyForeign();
    TestReleaseJsonForeignSums();
    TestReleaseJsonNestedIgnored();
    TestReleaseJsonPathTricks();
    TestIsProjectUrl();
    TestSha256Sums();
    TestPortalBrowser();
    std::printf("%d Parser-Pruefungen, %d Fehler\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
