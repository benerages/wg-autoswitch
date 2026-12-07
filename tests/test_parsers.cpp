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
    c.captiveWait = false;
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
    CHECK(loaded.captiveWait == false);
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
}

static void TestUpdateParsers() {
    const char json[] =
        "{"
        "  \"author\": {\"html_url\": \"https://evil.example/fake\", \"tag_name\": \"v9.9.9\"},"
        "  \"tag_name\": \"v1.6.0\","
        "  \"html_url\": \"https://github.com/benerages/wg-autoswitch/releases/tag/v1.6.0\","
        "  \"body\": \"Fix \\u00fc & \\uD83D\\uDE80 & nul\\u0000tail\","
        "  \"assets\": ["
        "    {\"browser_download_url\": \"https://evil.example/wg-autoswitch-1.6.0-windows-arm64.zip\"},"
        "    {\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-arm64.zip\"},"
        "    {\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/wg-autoswitch-1.6.0-windows-x64.zip\"},"
        "    {\"browser_download_url\": \"https://github.com/benerages/wg-autoswitch/releases/download/v1.6.0/SHA256SUMS.txt\"}"
        "  ]"
        "}";
    UpdateInfo u;
    ZeroBytes(&u, sizeof u);
    ParseReleaseJson(json, sizeof(json) - 1, L"x64", u);
    CHECK(StrEq(u.tag, L"v1.6.0"));
    CHECK(IsProjectUrl(u.pageUrl));
    CHECK(StrEq(u.zipName, L"wg-autoswitch-1.6.0-windows-x64.zip"));
    CHECK(ContainsI(u.sumsUrl, L"SHA256SUMS.txt"));
    // \u0000 darf den String nicht vorzeitig abschneiden
    CHECK(ContainsI(u.notes, L"tail"));
    CHECK(ContainsI(u.notes, L"Fix \u00FC"));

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

int main() {
    InitLanguage(false);
    TestConfigRoundTrip();
    TestConfigErrors();
    TestParseStatus();
    TestUpdateParsers();
    std::printf("%d Parser-Pruefungen, %d Fehler\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
