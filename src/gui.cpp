// gui.cpp - WG-AutoSwitch Oberflaeche (wgas-gui.exe): Tray-Symbol und Fenster.
//
// Zwei Rollen in einem Programm:
//   wgas-gui.exe [--tray]           normale Oberflaeche OHNE Adminrechte. Liest den Zustand ueber
//                                   die Named Pipe des Dienstes; verbinden/trennen/pausieren ebenso.
//   wgas-gui.exe --edit <tunnel>    Tunnel-Editor, nur per UAC (Admin) gestartet: liest/schreibt
//   wgas-gui.exe --new [<datei>]    die .conf im geschuetzten Ordner und importiert ueber
//   wgas-gui.exe --clip             "wgas.exe --gui import". Private Schluessel verlassen nie
//                                   den Admin-Prozess.
// Konfigurationsaenderungen (Regeln) laufen als "wgas.exe --gui setconfig <datei>" per UAC.
//
// Bedienung: Linksklick aufs Tray-Symbol oeffnet das Flyout (Zustand, eine Hauptaktion, Tunnel,
// Pausieren); Rechtsklick das Menue; "Regeln und Tunnel verwalten …" das Verwaltungsfenster.
//
// Energie: Sind Fenster und Flyout verborgen, wartet die Oberflaeche nur auf Fensternachrichten und
// das Signal "Global\WgAutoSwitchState" des Dienstes - kein Timer. Nur solange eines sichtbar ist,
// aktualisiert ein 2-s-Timer die Datenzaehler.

#include "common.h"
#include "update.h"
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <shellscalingapi.h>
#include <uxtheme.h>
#include <vssym32.h>
#include <stdlib.h>
#include <math.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "dwmapi.lib")    // abgerundete Ecken des Flyouts (Windows 11)
#pragma comment(lib, "shcore.lib")    // GetDpiForMonitor
#pragma comment(lib, "uxtheme.lib")   // dunkles Design der Steuerelemente, Kontrollkaestchen zeichnen
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

using namespace wgas;

namespace {

// =====================================================================================
// Konstanten
// =====================================================================================

constexpr wchar_t kMainClass[]   = L"WgAutoSwitchGui";
constexpr wchar_t kFormClass[]   = L"WgAutoSwitchForm";
constexpr wchar_t kRunKey[]      = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kRunValue[]    = L"WgAutoSwitchGui";
constexpr wchar_t kUserKey[]     = L"Software\\WgAutoSwitch";
constexpr wchar_t kTitle[]       = L"WG-AutoSwitch";

enum : UINT { WM_APP_TRAY = WM_APP + 1, WM_APP_SHOW, WM_APP_ELEVDONE, WM_APP_UPDCHECK, WM_APP_UPDREADY };
enum : UINT_PTR { TIMER_REFRESH = 1, TIMER_RECONNECT = 2, TIMER_UPDATE = 3 };
constexpr UINT kNinBalloonUserClick = WM_USER + 5;   // NIN_BALLOONUSERCLICK

enum : int {
    IDC_STATUS = 100, IDC_INSTALL, IDC_TUNLIST, IDC_CONNECT, IDC_DISCONNECT, IDC_AUTO,
    IDC_IMPORT, IDC_CLIP, IDC_EDIT, IDC_REMOVE,
    IDC_NETINFO, IDC_TRUST, IDC_RULES, IDC_RNEW, IDC_RDEL, IDC_RUP, IDC_RDOWN,
    IDC_DEFLBL, IDC_DEFAULT, IDC_NONET, IDC_CAPTIVE, IDC_DEBLBL, IDC_DEBOUNCE, IDC_APPLY,
    IDC_F_NAME = 300, IDC_F_TYPE, IDC_F_SSID, IDC_F_BSSID, IDC_F_MAC, IDC_F_DNS, IDC_F_TUNNEL, IDC_F_TEXT, IDC_F_HINT,
};
enum : UINT {
    ID_TRAY_OPEN = 1000, ID_TRAY_DISCONNECT, ID_TRAY_AUTO, ID_TRAY_PAUSE15, ID_TRAY_PAUSE60, ID_TRAY_PAUSE480,
    ID_TRAY_RESUME, ID_TRAY_AUTOSTART, ID_TRAY_EXIT, ID_TRAY_LANG_AUTO, ID_TRAY_LANG_DE, ID_TRAY_LANG_EN,
    ID_TRAY_UPDATE_CHECK, ID_TRAY_UPDATE_AUTO, ID_TRAY_UPDATE_INSTALL, ID_TRAY_ABOUT,
    ID_TRAY_WG_DOWNLOAD, ID_TRAY_THEME_AUTO, ID_TRAY_THEME_LIGHT, ID_TRAY_THEME_DARK,
    ID_TRAY_TUNNEL0 = 1100,
};

// =====================================================================================
// Zustand vom Dienst (Antwort auf "status", Format siehe wgas.cpp BuildStatus)
// =====================================================================================

struct TunInfo {
    wchar_t name[kNameLen];
    int     state;          // TState
    ULONG64 rx, tx;
};

struct Model {
    bool      connected;    // Pipe erreichbar
    DWORD     err;
    bool      installed;    // Dienst vorhanden
    wchar_t   mode[16];     // auto | paused | manual
    ULONGLONG pausedUntil;
    wchar_t   manualTunnel[kNameLen];
    bool      cfgValid;
    wchar_t   cfgErr[512];
    wchar_t   target[kNameLen];
    bool      captive, failsafe;
    int       conn;
    wchar_t   why[768];
    int       nIf;
    IfInfo    ifs[kMaxIfs];
    wchar_t   ifRule[kMaxIfs][kRuleLen];
    int       nTun;
    TunInfo   tun[kMaxKnown];
    Config    cfg;          // Regeln und Optionen, wie der Dienst sie verwendet
    wchar_t   svcVersion[16];
};

Model  g_m;
Config g_edit;          // in der Oberflaeche bearbeitete Kopie von g_m.cfg
bool   g_dirty;         // g_edit weicht ab und ist noch nicht uebernommen

// =====================================================================================
// Fenster, Schrift, DPI
// =====================================================================================

HINSTANCE g_inst;
HWND      g_main;
int       g_dpi = 96;
HFONT     g_font, g_mono;
HICON     g_icons[4];   // 0 aus (grau), 1 an (blau mit Haken), 2 Hinweis (orange), 3 Fehler (rot)
int       g_iconDpi;     // Groesse der erzeugten Symbole in Pixel
int       g_iconTheme;   // 1 helle, 2 dunkle Taskleiste
NOTIFYICONDATAW g_nid;
UINT      g_taskbarCreated;
HANDLE    g_stateEv;
int       g_page;       // Verwaltungsfenster: 0 Tunnel, 1 Regeln, 2 Verhalten
HANDLE    g_mutex;      // Einzelinstanz; beim Sprachwechsel vor dem Neustart freigegeben
UpdateInfo g_upd;       // Ergebnis der letzten Update-Pruefung
bool      g_updChecking, g_updDownloading;
bool      g_inMenu;     // Kontextmenue offen (Tray oder Zahnrad)

int S(int v) { return MulDiv(v, g_dpi, 96); }

void CreateFonts() {
    if (g_font) DeleteObject(g_font);
    if (g_mono) DeleteObject(g_mono);
    NONCLIENTMETRICSW ncm;
    ZeroMemory(&ncm, sizeof ncm);
    ncm.cbSize = sizeof ncm;
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0, static_cast<UINT>(g_dpi));
    g_font = CreateFontIndirectW(&ncm.lfMessageFont);
    LOGFONTW lf = ncm.lfMessageFont;
    lf.lfPitchAndFamily = FIXED_PITCH | FF_MODERN;
    swprintf_s(lf.lfFaceName, LF_FACESIZE, L"Consolas");
    g_mono = CreateFontIndirectW(&lf);
}

BOOL CALLBACK SetFontProc(HWND h, LPARAM font) {
    const int id = GetDlgCtrlID(h);
    SendMessageW(h, WM_SETFONT, static_cast<WPARAM>(id == IDC_F_TEXT ? reinterpret_cast<LPARAM>(g_mono) : font), TRUE);
    return TRUE;
}

HWND Ctl(HWND parent, const wchar_t* cls, const wchar_t* text, DWORD style, int id, DWORD ex = 0) {
    HWND h = CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, parent,
                             reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), g_inst, nullptr);
    SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
    return h;
}

HWND Item(int id) { return GetDlgItem(g_main, id); }
void Move(int id, int x, int y, int w, int h) { MoveWindow(Item(id), x, y, w, h, FALSE); }

// Tray-Symbol: Schild wie die Android-App (ic_stat_shield / Launcher-Symbol), gefuellt in der
// Zustandsfarbe. Vorberechnet mit 4x4-Unterabtastung (weiche Kanten). Kein Icon-Ressourcenfile noetig.
enum class Mark { None, Check, Cross };

// Schild im 24er-Raster der Android-Vorlage: M12,3 L19,6 L19,11 C19,15.5 16,19.5 12,21 C8,19.5 5,15.5 5,11 L5,6 Z
struct Pt { float x, y; };
int ShieldOutline(Pt* out) {
    int n = 0;
    out[n++] = { 12.0f, 3.0f };
    out[n++] = { 19.0f, 6.0f };
    out[n++] = { 19.0f, 11.0f };
    auto bez = [&](Pt a, Pt b, Pt c, Pt d) {   // kubische Bezierkurve als 12 Strecken
        for (int i = 1; i <= 12; ++i) {
            const float t = static_cast<float>(i) / 12.0f, u = 1.0f - t;
            out[n++] = { u * u * u * a.x + 3 * u * u * t * b.x + 3 * u * t * t * c.x + t * t * t * d.x,
                         u * u * u * a.y + 3 * u * u * t * b.y + 3 * u * t * t * c.y + t * t * t * d.y };
        }
    };
    bez({ 19.0f, 11.0f }, { 19.0f, 15.5f }, { 16.0f, 19.5f }, { 12.0f, 21.0f });
    bez({ 12.0f, 21.0f }, { 8.0f, 19.5f }, { 5.0f, 15.5f }, { 5.0f, 11.0f });
    out[n++] = { 5.0f, 6.0f };
    return n;
}

bool InPolygon(const Pt* p, int n, float x, float y) {
    bool in = false;
    for (int i = 0, j = n - 1; i < n; j = i++)
        if ((p[i].y > y) != (p[j].y > y) && x < (p[j].x - p[i].x) * (y - p[i].y) / (p[j].y - p[i].y) + p[i].x) in = !in;
    return in;
}

float SegDist(float x, float y, Pt a, Pt b) {
    const float dx = b.x - a.x, dy = b.y - a.y;
    float t = ((x - a.x) * dx + (y - a.y) * dy) / (dx * dx + dy * dy);
    t = t < 0.0f ? 0.0f : t > 1.0f ? 1.0f : t;
    const float ex = a.x + t * dx - x, ey = a.y + t * dy - y;
    return sqrtf(ex * ex + ey * ey);
}

HICON MakeShieldIcon(COLORREF c, int size, Mark mark) {
    BITMAPV5HEADER bi;
    ZeroMemory(&bi, sizeof bi);
    bi.bV5Size = sizeof bi;
    bi.bV5Width = size;
    bi.bV5Height = -size;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;
    void* bits = nullptr;
    HDC dc = GetDC(nullptr);
    HBITMAP color = CreateDIBSection(dc, reinterpret_cast<BITMAPINFO*>(&bi), DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, dc);
    if (!color || !bits) return nullptr;
    Pt shield[40];
    const int ns = ShieldOutline(shield);
    // Haken bzw. Kreuz (aus dem Launcher-Symbol, ins 24er-Raster umgerechnet), Strichstaerke 1.6
    const Pt check[] = { { 8.9f, 12.1f }, { 11.0f, 14.3f }, { 15.1f, 10.1f } };
    const Pt cross[] = { { 9.6f, 9.3f }, { 14.4f, 14.1f }, { 14.4f, 9.3f }, { 9.6f, 14.1f } };
    const float half = 0.8f;
    // Schild (y 3..21) fuellt das Symbol: 24er-Raster 2.5..21.5 -> 0..size
    const float scale = 19.0f / static_cast<float>(size), ox = 2.5f, oy = 2.5f;
    DWORD* px = static_cast<DWORD*>(bits);
    for (int y = 0; y < size; ++y) {
        for (int x = 0; x < size; ++x) {
            float cov = 0.0f, white = 0.0f;
            for (int sy = 0; sy < 4; ++sy) {
                for (int sx = 0; sx < 4; ++sx) {
                    const float gx = ox + (static_cast<float>(x) + (static_cast<float>(sx) + 0.5f) / 4.0f) * scale;
                    const float gy = oy + (static_cast<float>(y) + (static_cast<float>(sy) + 0.5f) / 4.0f) * scale;
                    if (!InPolygon(shield, ns, gx, gy)) continue;
                    cov += 1.0f / 16.0f;
                    bool m = false;
                    if (mark == Mark::Check)
                        m = SegDist(gx, gy, check[0], check[1]) < half || SegDist(gx, gy, check[1], check[2]) < half;
                    else if (mark == Mark::Cross)
                        m = SegDist(gx, gy, cross[0], cross[1]) < half || SegDist(gx, gy, cross[2], cross[3]) < half;
                    if (m) white += 1.0f / 16.0f;
                }
            }
            // vormultipliziertes Alpha: Farbanteil (cov - white) plus weisser Anteil
            const float base = cov - white;
            const float cr = static_cast<float>(GetRValue(c)) * base + 255.0f * white;
            const float cg = static_cast<float>(GetGValue(c)) * base + 255.0f * white;
            const float cb = static_cast<float>(GetBValue(c)) * base + 255.0f * white;
            px[y * size + x] = (static_cast<DWORD>(cov * 255.0f + 0.5f) << 24) | (static_cast<DWORD>(cr + 0.5f) << 16) |
                               (static_cast<DWORD>(cg + 0.5f) << 8) | static_cast<DWORD>(cb + 0.5f);
        }
    }
    HBITMAP mask = CreateBitmap(size, size, 1, 1, nullptr);
    ICONINFO ii;
    ii.fIcon = TRUE;
    ii.xHotspot = ii.yHotspot = 0;
    ii.hbmMask = mask;
    ii.hbmColor = color;
    HICON icon = CreateIconIndirect(&ii);
    DeleteObject(mask);
    DeleteObject(color);
    return icon;
}

// Helle oder dunkle Taskleiste (Einstellungen › Personalisierung › Farben)
bool TaskbarLight() {
    DWORD v = 0, cb = sizeof v;
    return RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                        L"SystemUsesLightTheme", RRF_RT_REG_DWORD, nullptr, &v, &cb) == ERROR_SUCCESS && v != 0;
}

// Farben wie die Android-App: blau = Tunnel an, grau = aus, orange = Hinweis, rot = Fehler.
// Je Taskleisten-Design die Fassung mit genug Kontrast (helles bzw. dunkles Theme der App).
void CreateIcons() {
    const int size = GetSystemMetricsForDpi(SM_CXSMICON, static_cast<UINT>(g_dpi));
    const int theme = TaskbarLight() ? 1 : 2;
    if (size == g_iconDpi && theme == g_iconTheme) return;
    for (HICON& i : g_icons) if (i) DestroyIcon(i);
    const bool light = theme == 1;
    g_icons[0] = MakeShieldIcon(light ? RGB(0x6B, 0x72, 0x80) : RGB(0x8A, 0x91, 0x9C), size, Mark::None);
    g_icons[1] = MakeShieldIcon(light ? RGB(0x1D, 0x4E, 0xD8) : RGB(0x4C, 0x8D, 0xFF), size, Mark::Check);
    g_icons[2] = MakeShieldIcon(light ? RGB(0xC2, 0x41, 0x0C) : RGB(0xF5, 0x9E, 0x0B), size, Mark::None);
    g_icons[3] = MakeShieldIcon(light ? RGB(0xB9, 0x1C, 0x1C) : RGB(0xF8, 0x71, 0x71), size, Mark::Cross);
    g_iconDpi = size;
    g_iconTheme = theme;
}

// =====================================================================================
// Hilfsfunktionen
// =====================================================================================

void Msg(HWND owner, const wchar_t* text, UINT icon = MB_ICONINFORMATION) {
    MessageBoxW(owner, text, kTitle, MB_OK | icon);
}

bool GetText(HWND h, wchar_t* out, int cap) {
    GetWindowTextW(h, out, cap);
    // Leerzeichen am Rand entfernen
    int n = StrLen(out);
    while (n && (out[n - 1] == L' ' || out[n - 1] == L'\t')) out[--n] = 0;
    int s = 0;
    while (out[s] == L' ' || out[s] == L'\t') ++s;
    if (s) memmove(out, out + s, (static_cast<size_t>(n - s) + 1) * sizeof(wchar_t));
    return out[0] != 0;
}

bool OwnDir(wchar_t* out, size_t cap) {
    const DWORD n = GetModuleFileNameW(nullptr, out, static_cast<DWORD>(cap));
    if (!n || n >= cap) return false;
    wchar_t* slash = wcsrchr(out, L'\\');
    if (!slash) return false;
    slash[1] = 0;
    return true;
}

// wgas.exe: installierte Fassung bevorzugen, sonst die neben wgas-gui.exe.
void WgasExe(wchar_t* out, size_t cap) {
    if (FileExists(g_paths.exe)) { swprintf_s(out, cap, L"%ls", g_paths.exe); return; }
    wchar_t dir[MAX_PATH];
    if (OwnDir(dir, MAX_PATH)) swprintf_s(out, cap, L"%lswgas.exe", dir);
    else swprintf_s(out, cap, L"%ls", g_paths.exe);
}

bool IsElevatedAdmin() {
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD cb = sizeof sid;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &cb)) return false;
    BOOL member = FALSE;
    return CheckTokenMembership(nullptr, sid, &member) && member;
}

bool ServiceInstalled() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_QUERY_STATUS);
    const bool ok = svc != nullptr;
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

// ---- Autostart beim Anmelden (HKCU, kein Adminrecht noetig)
bool AutostartEnabled() {
    wchar_t v[MAX_PATH + 32];
    DWORD cb = sizeof v;
    return RegGetValueW(HKEY_CURRENT_USER, kRunKey, kRunValue, RRF_RT_REG_SZ, nullptr, v, &cb) == ERROR_SUCCESS;
}

void SetAutostart(bool on) {
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kRunKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS) return;
    if (on) {
        // Installierte Kopie bevorzugen (bleibt nach dem Loeschen des Build-Ordners gueltig).
        wchar_t exe[MAX_PATH], cmd[MAX_PATH + 32];
        if (FileExists(g_paths.guiExe)) StrCopy(exe, MAX_PATH, g_paths.guiExe);
        else GetModuleFileNameW(nullptr, exe, MAX_PATH);
        swprintf_s(cmd, _countof(cmd), L"\"%ls\" --tray", exe);
        RegSetValueExW(k, kRunValue, 0, REG_SZ, reinterpret_cast<const BYTE*>(cmd),
                       static_cast<DWORD>((wcslen(cmd) + 1) * sizeof(wchar_t)));
    } else {
        RegDeleteValueW(k, kRunValue);
    }
    RegCloseKey(k);
}

void FirstRunDefaults() {
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kUserKey, 0, nullptr, 0, KEY_READ | KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS)
        return;
    DWORD v = 0, cb = sizeof v;
    if (RegQueryValueExW(k, L"FirstRunDone", nullptr, nullptr, reinterpret_cast<BYTE*>(&v), &cb) != ERROR_SUCCESS) {
        SetAutostart(true);   // wie WG Tunnel: Tray startet mit der Anmeldung
        v = 1;
        RegSetValueExW(k, L"FirstRunDone", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&v), sizeof v);
    }
    RegCloseKey(k);
}

// ---- Admin-Aktionen per UAC. Ende wird ueber einen Threadpool-Wait gemeldet.
enum class Op { None, Generic, SetConfig, Update };
struct Pending {
    HANDLE process;
    HANDLE wait;
    Op     op;
    wchar_t tmp[MAX_PATH];
};
Pending g_pending[4];

VOID CALLBACK OnElevatedDone(PVOID ctx, BOOLEAN) {
    PostMessageW(g_main, WM_APP_ELEVDONE, reinterpret_cast<WPARAM>(ctx), 0);
}

bool RunElevated(HWND owner, const wchar_t* exe, const wchar_t* params, int show, Op op, const wchar_t* tmp = nullptr) {
    SHELLEXECUTEINFOW sei;
    ZeroMemory(&sei, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    sei.hwnd = owner;
    sei.lpVerb = L"runas";
    sei.lpFile = exe;
    sei.lpParameters = params;
    sei.nShow = show;
    if (!ShellExecuteExW(&sei)) {
        if (GetLastError() != ERROR_CANCELLED) Msg(owner, T(L"Die Aktion konnte nicht mit Adminrechten gestartet werden."), MB_ICONERROR);
        return false;
    }
    if (!sei.hProcess) return true;
    for (Pending& p : g_pending) {
        if (p.process) continue;
        p.process = sei.hProcess;
        p.op = op;
        StrCopy(p.tmp, MAX_PATH, tmp ? tmp : L"");
        if (!RegisterWaitForSingleObject(&p.wait, p.process, OnElevatedDone, &p, INFINITE, WT_EXECUTEONLYONCE))
            p.wait = nullptr;
        return true;
    }
    CloseHandle(sei.hProcess);   // mehr als 4 gleichzeitige Aktionen: Ende nicht verfolgen
    return true;
}

void RunWgasElevated(HWND owner, const wchar_t* params, Op op = Op::Generic, const wchar_t* tmp = nullptr) {
    wchar_t exe[MAX_PATH], full[1024];
    WgasExe(exe, MAX_PATH);
    if (!FileExists(exe)) { Msg(owner, T(L"wgas.exe wurde nicht gefunden (gehört in denselben Ordner wie wgas-gui.exe)."), MB_ICONERROR); return; }
    swprintf_s(full, _countof(full), L"--gui %ls", params);
    RunElevated(owner, exe, full, SW_HIDE, op, tmp);
}

void RunSelfElevated(HWND owner, const wchar_t* params) {
    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    RunElevated(owner, exe, params, SW_SHOWNORMAL, Op::Generic);
}

// =====================================================================================
// Statusabfrage
// =====================================================================================

void ParseStatus(wchar_t* rsp) {
    Model& m = g_m;
    m.nIf = m.nTun = 0;
    m.mode[0] = m.manualTunnel[0] = m.cfgErr[0] = m.target[0] = m.why[0] = 0;
    m.pausedUntil = 0;
    m.cfgValid = m.captive = m.failsafe = false;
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
        if (StrEq(tag, L"SVC")) {
            StrCopy(m.mode, 16, NextField(p));
            m.pausedUntil = _wcstoui64(NextField(p), nullptr, 10);
            StrCopy(m.manualTunnel, kNameLen, NextField(p));
        } else if (StrEq(tag, L"VER")) {
            StrCopy(m.svcVersion, 16, NextField(p));
        } else if (StrEq(tag, L"CFG")) {
            m.cfgValid = _wtoi(NextField(p)) == 1;
            StrCopy(m.cfgErr, 512, NextField(p));
        } else if (StrEq(tag, L"OPT")) {
            m.cfg.debounceMs = static_cast<unsigned>(_wtoi(NextField(p)));
            m.cfg.noNetworkOn = _wtoi(NextField(p)) == 1;
            m.cfg.captiveWait = _wtoi(NextField(p)) == 1;
            const wchar_t* def = NextField(p);
            if (IsValidTunnelName(def)) m.cfg.defaultTunnel = AddTunnel(m.cfg, def);
        } else if (StrEq(tag, L"TARGET")) {
            StrCopy(m.target, kNameLen, NextField(p));
            m.captive = _wtoi(NextField(p)) == 1;
            m.failsafe = _wtoi(NextField(p)) == 1;
        } else if (StrEq(tag, L"CONN")) {
            m.conn = _wtoi(NextField(p));
        } else if (StrEq(tag, L"WHY")) {
            StrCopy(m.why, 768, NextField(p));
        } else if (StrEq(tag, L"IF") && m.nIf < kMaxIfs) {
            IfInfo& f = m.ifs[m.nIf];
            ZeroBytes(&f, sizeof f);
            f.kind = static_cast<IfKind>(_wtoi(NextField(p)));
            StrCopy(f.alias, kAliasLen, NextField(p));
            f.hasMac = ParseMac(NextField(p), f.gwMac);
            StrCopy(f.dnsSuffix, kDnsLen, NextField(p));
            const wchar_t* ssid = NextField(p);
            if (ssid[0]) { f.hasSsid = true; StrCopy(f.ssid, kSsidLen, ssid); }
            f.hasBssid = ParseMac(NextField(p), f.bssid);
            StrCopy(m.ifRule[m.nIf], kRuleLen, NextField(p));
            ++m.nIf;
        } else if (StrEq(tag, L"TUN") && m.nTun < kMaxKnown) {
            TunInfo& t = m.tun[m.nTun++];
            StrCopy(t.name, kNameLen, NextField(p));
            t.state = _wtoi(NextField(p));
            t.rx = _wcstoui64(NextField(p), nullptr, 10);
            t.tx = _wcstoui64(NextField(p), nullptr, 10);
        } else if (StrEq(tag, L"RULE") && m.cfg.ruleCount < kMaxRules) {
            Rule& r = m.cfg.rules[m.cfg.ruleCount];
            ZeroBytes(&r, sizeof r);
            StrCopy(r.name, kRuleLen, NextField(p));
            const int kind = _wtoi(NextField(p));
            if (kind >= 0) { r.hasKind = true; r.kind = static_cast<IfKind>(kind); }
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

bool AnyRunning() {
    for (int i = 0; i < g_m.nTun; ++i)
        if (g_m.tun[i].state == static_cast<int>(TState::Running)) return true;
    return false;
}

void UpdateUi();
void UpdateTray(DWORD action);
void FlyoutUpdate();
void HideFlyout();

void Refresh() {
    static wchar_t rsp[kPipeRspChars];
    const DWORD e = PipeTransact(L"status", rsp, kPipeRspChars);
    g_m.connected = e == NO_ERROR;
    g_m.err = e;
    g_m.installed = g_m.connected || ServiceInstalled();
    if (g_m.connected) {
        ParseStatus(rsp);
        if (!g_dirty) g_edit = g_m.cfg;
    }
    if (!g_stateEv) g_stateEv = OpenEventW(SYNCHRONIZE, FALSE, kStateEvent);
    // Dienst nicht erreichbar: alle 30 s neu versuchen (nur dann).
    if (!g_m.connected || !g_stateEv) SetTimer(g_main, TIMER_RECONNECT, 30000, nullptr);
    else KillTimer(g_main, TIMER_RECONNECT);
    UpdateUi();
    UpdateTray(NIM_MODIFY);
    FlyoutUpdate();
}

DWORD SendCommand(const wchar_t* req) {
    wchar_t rsp[512];
    const DWORD e = PipeTransact(req, rsp, _countof(rsp));
    if (e != NO_ERROR) {
        Msg(g_main, T(L"Der Dienst WG-AutoSwitch ist nicht erreichbar."), MB_ICONERROR);
        return e;
    }
    if (StartsWithI(rsp, L"ERR\t")) { Msg(g_main, rsp + 4, MB_ICONERROR); return ERROR_INVALID_FUNCTION; }
    Refresh();
    return NO_ERROR;
}

// =====================================================================================
// Tray
// =====================================================================================

void UpdateTray(DWORD action) {
    CreateIcons();
    int icon = 0;
    wchar_t tip[128];
    if (!g_m.connected) {
        icon = 3;
        swprintf_s(tip, _countof(tip), T(L"%ls – Dienst nicht erreichbar"), kTitle);
    } else {
        const bool running = AnyRunning();
        const bool special = !StrEq(g_m.mode, L"auto") || g_m.captive;
        icon = running ? 1 : special ? 2 : 0;
        const wchar_t* modeText = StrEq(g_m.mode, L"paused") ? T(L" (pausiert)")
                                : StrEq(g_m.mode, L"manual") ? T(L" (manuell)")
                                : g_m.captive ? T(L" (Captive Portal)") : L"";
        swprintf_s(tip, _countof(tip), L"%ls – %ls%ls", kTitle, g_m.target[0] ? g_m.target : T(L"kein Tunnel"), modeText);
    }
    g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE | NIF_SHOWTIP;
    g_nid.hIcon = g_icons[icon];
    StrCopy(g_nid.szTip, _countof(g_nid.szTip), tip);
    if (action == NIM_ADD) {
        Shell_NotifyIconW(NIM_ADD, &g_nid);
        g_nid.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &g_nid);
    } else {
        Shell_NotifyIconW(action, &g_nid);
    }
    SendMessageW(g_main, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(g_icons[icon]));
}

void ShowMain() {
    HideFlyout();
    ShowWindow(g_main, SW_SHOWNORMAL);
    SetForegroundWindow(g_main);
    Refresh();
    SetTimer(g_main, TIMER_REFRESH, 2000, nullptr);
}

void HideMain() {
    ShowWindow(g_main, SW_HIDE);
    KillTimer(g_main, TIMER_REFRESH);
}

bool AutoUpdateEnabled();

// Offizielle WireGuard-Installation vorhanden? Ohne sie kann der Dienst keine Tunnel schalten.
bool WireGuardInstalled() { return FileExists(g_paths.wgExe); }

// Feste Adresse (kein Wert aus Konfiguration oder Netz) - die Download-Seite bietet ARM64 und x64 an.
void OpenWireGuardDownload() {
    ShellExecuteW(nullptr, L"open", L"https://www.wireguard.com/install/", nullptr, nullptr, SW_SHOWNORMAL);
}

DWORD GetUserDword(const wchar_t* name, DWORD def);
void SetUserDword(const wchar_t* name, DWORD v);

// Beim Start: fehlt WireGuard, darauf hinweisen. Knoepfe "Download-Seite oeffnen" und "OK",
// dazu "Diesen Hinweis nicht mehr anzeigen" (HKCU\Software\WgAutoSwitch\HideWireGuardNotice).
// Tray-Eintrag und Statuszeile bleiben auch dann sichtbar.
void CheckWireGuardOnStart() {
    if (WireGuardInstalled()) {
        // Wieder vorhanden: Abschaltung zuruecksetzen, damit eine spaetere Deinstallation wieder auffaellt.
        if (GetUserDword(L"HideWireGuardNotice", 0)) SetUserDword(L"HideWireGuardNotice", 0);
        return;
    }
    if (GetUserDword(L"HideWireGuardNotice", 0)) return;

    const wchar_t* head = T(L"WireGuard für Windows ist nicht installiert.");
    const wchar_t* body = T(L"WG-AutoSwitch schaltet die Tunnel über die offizielle WireGuard-Installation und kann ohne sie nichts tun. Ihre importierten Tunnel bleiben erhalten.");
    int button = 0;
    BOOL hide = FALSE;

    // TaskDialogIndirect gibt es nur in comctl32 v6; zur Laufzeit holen statt importieren,
    // damit das Programm auch ohne aktives Manifest startet (dann einfache MessageBox).
    using TaskDialogIndirectFn = HRESULT(WINAPI*)(const TASKDIALOGCONFIG*, int*, int*, BOOL*);
    HMODULE cc = GetModuleHandleW(L"comctl32.dll");
    auto tdi = cc ? reinterpret_cast<TaskDialogIndirectFn>(
                        reinterpret_cast<void*>(GetProcAddress(cc, "TaskDialogIndirect"))) : nullptr;
    TASKDIALOG_BUTTON buttons[] = { { IDYES, T(L"Download-Seite öffnen") } };
    TASKDIALOGCONFIG tc;
    ZeroMemory(&tc, sizeof tc);
    tc.cbSize = sizeof tc;
    tc.hwndParent = IsWindowVisible(g_main) ? g_main : nullptr;
    tc.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION;
    tc.dwCommonButtons = TDCBF_OK_BUTTON;
    tc.pszWindowTitle = kTitle;
    tc.pszMainIcon = TD_WARNING_ICON;
    tc.pszMainInstruction = head;
    tc.pszContent = body;
    tc.pButtons = buttons;
    tc.cButtons = _countof(buttons);
    tc.nDefaultButton = IDOK;
    tc.pszVerificationText = T(L"Diesen Hinweis nicht mehr anzeigen");
    if (!tdi || FAILED(tdi(&tc, &button, nullptr, &hide))) {
        wchar_t text[700];
        swprintf_s(text, _countof(text), L"%ls\n\n%ls\n\n%ls", head, body, T(L"Download-Seite von WireGuard jetzt öffnen?"));
        button = MessageBoxW(g_main, text, kTitle, MB_YESNO | MB_ICONWARNING | MB_SETFOREGROUND);
    }
    if (hide) SetUserDword(L"HideWireGuardNotice", 1);
    if (button == IDYES) OpenWireGuardDownload();
}

// owner: Fenster, das die Befehle erhaelt (Hauptfenster oder Flyout); at: Position, sonst Mauszeiger.
void TrayMenu(HWND owner, const POINT* at) {
    HMENU menu = CreatePopupMenu();
    HMENU pause = CreatePopupMenu();
    if (!WireGuardInstalled()) {
        AppendMenuW(menu, MF_STRING, ID_TRAY_WG_DOWNLOAD, T(L"WireGuard herunterladen …"));
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    }
    if (g_m.connected) {
        for (int i = 0; i < g_m.nTun && i < 64; ++i) {
            const TunInfo& t = g_m.tun[i];
            if (t.state == static_cast<int>(TState::Missing)) continue;
            const bool on = t.state == static_cast<int>(TState::Running);
            AppendMenuW(menu, MF_STRING | (on ? MF_CHECKED : 0), ID_TRAY_TUNNEL0 + static_cast<UINT>(i), t.name);
        }
        AppendMenuW(menu, MF_STRING | (AnyRunning() ? 0 : MF_GRAYED), ID_TRAY_DISCONNECT, T(L"Trennen"));
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        if (!StrEq(g_m.mode, L"auto"))
            AppendMenuW(menu, MF_STRING, StrEq(g_m.mode, L"paused") ? ID_TRAY_RESUME : ID_TRAY_AUTO, T(L"Automatik fortsetzen"));
        AppendMenuW(pause, MF_STRING, ID_TRAY_PAUSE15, T(L"15 Minuten"));
        AppendMenuW(pause, MF_STRING, ID_TRAY_PAUSE60, T(L"1 Stunde"));
        AppendMenuW(pause, MF_STRING, ID_TRAY_PAUSE480, T(L"8 Stunden"));
        AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(pause), T(L"Automatik pausieren"));
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    } else {
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, T(L"Dienst nicht erreichbar"));
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        DestroyMenu(pause);
        pause = nullptr;
    }
    // Sprache: zweisprachig beschriftet, damit man sie auch in der falschen Sprache findet.
    HMENU lang = CreatePopupMenu();
    const wchar_t* ov = LanguageOverride();
    AppendMenuW(lang, MF_STRING | (!ov ? MF_CHECKED : 0), ID_TRAY_LANG_AUTO, T(L"Automatisch (Windows)"));
    AppendMenuW(lang, MF_STRING | (ov && StrIEq(ov, L"de") ? MF_CHECKED : 0), ID_TRAY_LANG_DE, L"Deutsch");
    AppendMenuW(lang, MF_STRING | (ov && StrIEq(ov, L"en") ? MF_CHECKED : 0), ID_TRAY_LANG_EN, L"English");
    AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(lang), CurrentLanguage() == Lang::De ? L"Sprache / Language" : L"Language / Sprache");
    // Design: wie Windows oder fest hell/dunkel (HKCU\Software\WgAutoSwitch\Theme: 0 auto, 1 hell, 2 dunkel)
    HMENU theme = CreatePopupMenu();
    const DWORD tm = GetUserDword(L"Theme", 0);
    AppendMenuW(theme, MF_STRING | (tm != 1 && tm != 2 ? MF_CHECKED : 0), ID_TRAY_THEME_AUTO, T(L"Automatisch (Windows)"));
    AppendMenuW(theme, MF_STRING | (tm == 1 ? MF_CHECKED : 0), ID_TRAY_THEME_LIGHT, T(L"Hell"));
    AppendMenuW(theme, MF_STRING | (tm == 2 ? MF_CHECKED : 0), ID_TRAY_THEME_DARK, T(L"Dunkel"));
    AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(theme), T(L"Design"));
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    if (g_upd.available) {
        wchar_t item[96];
        swprintf_s(item, _countof(item), T(L"Update auf %ls installieren …"), g_upd.tag);
        AppendMenuW(menu, MF_STRING | (g_updDownloading ? MF_GRAYED : 0), ID_TRAY_UPDATE_INSTALL, item);
    }
    AppendMenuW(menu, MF_STRING | (g_updChecking ? MF_GRAYED : 0), ID_TRAY_UPDATE_CHECK, T(L"Nach Updates suchen"));
    AppendMenuW(menu, MF_STRING | (AutoUpdateEnabled() ? MF_CHECKED : 0), ID_TRAY_UPDATE_AUTO, T(L"Automatisch nach Updates suchen"));
    AppendMenuW(menu, MF_STRING, ID_TRAY_ABOUT, T(L"Über WG-AutoSwitch …"));
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN, T(L"Öffnen"));
    AppendMenuW(menu, MF_STRING | (AutostartEnabled() ? MF_CHECKED : 0), ID_TRAY_AUTOSTART, T(L"Beim Anmelden starten"));
    AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, T(L"Beenden"));
    SetMenuDefaultItem(menu, ID_TRAY_OPEN, FALSE);

    POINT pt;
    if (at) pt = *at;
    else GetCursorPos(&pt);
    SetForegroundWindow(owner);
    g_inMenu = true;   // waehrend das Menue offen ist, nichts umordnen (sonst verschwindet es hinter dem Flyout)
    TrackPopupMenuEx(menu, TPM_RIGHTBUTTON | (at ? TPM_RIGHTALIGN | TPM_TOPALIGN : TPM_BOTTOMALIGN), pt.x, pt.y, owner, nullptr);
    g_inMenu = false;
    PostMessageW(owner, WM_NULL, 0, 0);
    DestroyMenu(menu);   // zerstoert auch das Untermenue
}

// =====================================================================================
// Kleine Formulare (Regel-Editor, Tunnel-Editor): Popup-Fenster mit eigener Nachrichtenschleife
// =====================================================================================

struct Form {
    HWND hwnd;
    bool done;
    bool ok;
    bool (*onOk)(Form&);   // Pruefen/Speichern; false = Fenster bleibt offen
    void* data;
};

LRESULT CALLBACK FormProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    Form* f = reinterpret_cast<Form*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
    case WM_NCCREATE:
        SetWindowLongPtrW(hwnd, GWLP_USERDATA,
                          reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams));
        break;
    case WM_COMMAND:
        if (!f) break;
        if (LOWORD(wp) == IDOK) {
            if (f->onOk(*f)) { f->ok = true; f->done = true; }
            return 0;
        }
        if (LOWORD(wp) == IDCANCEL) { f->done = true; return 0; }
        break;
    case WM_CLOSE:
        if (f) f->done = true;
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

HWND CreateForm(Form& f, HWND owner, const wchar_t* title, int w, int h) {
    RECT rc = { 0, 0, S(w), S(h) };
    AdjustWindowRectExForDpi(&rc, WS_CAPTION | WS_SYSMENU, FALSE, WS_EX_DLGMODALFRAME, static_cast<UINT>(g_dpi));
    int x = CW_USEDEFAULT, y = CW_USEDEFAULT;
    if (owner && IsWindowVisible(owner)) {
        RECT o;
        GetWindowRect(owner, &o);
        x = o.left + ((o.right - o.left) - (rc.right - rc.left)) / 2;
        y = o.top + ((o.bottom - o.top) - (rc.bottom - rc.top)) / 2;
    }
    f.hwnd = CreateWindowExW(WS_EX_DLGMODALFRAME, kFormClass, title, WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN, x, y,
                             rc.right - rc.left, rc.bottom - rc.top, owner, nullptr, g_inst, &f);
    return f.hwnd;
}

bool RunForm(Form& f, HWND owner, int firstFocus) {
    if (owner) EnableWindow(owner, FALSE);
    ShowWindow(f.hwnd, SW_SHOW);
    SetFocus(GetDlgItem(f.hwnd, firstFocus));
    MSG msg;
    while (!f.done && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(f.hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (owner) { EnableWindow(owner, TRUE); SetForegroundWindow(owner); }
    DestroyWindow(f.hwnd);
    return f.ok;
}

// ---- Tunnel-Editor (nur im Admin-Prozess) --------------------------------------------

struct TunnelForm {
    bool    isNew;
    bool    fromClipboard;
    wchar_t sourceFile[MAX_PATH];
};

void SecureDelete(const wchar_t* path) {
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER size;
        if (GetFileSizeEx(f, &size) && size.QuadPart > 0 && size.QuadPart < 1024 * 1024) {
            static const BYTE zero[4096] = {};
            LONGLONG left = size.QuadPart;
            DWORD w = 0;
            while (left > 0) {
                const DWORD chunk = static_cast<DWORD>(left > 4096 ? 4096 : left);
                if (!WriteFile(f, zero, chunk, &w, nullptr)) break;
                left -= chunk;
            }
            FlushFileBuffers(f);
        }
        CloseHandle(f);
    }
    DeleteFileW(path);
}

bool TunnelFormOk(Form& f) {
    TunnelForm& tf = *static_cast<TunnelForm*>(f.data);
    HWND h = f.hwnd;
    wchar_t name[64];
    if (!GetText(GetDlgItem(h, IDC_F_NAME), name, _countof(name)) || !IsValidTunnelName(name)) {
        Msg(h, T(L"Tunnelname: 1–32 Zeichen aus A–Z, a–z, 0–9, _ = + . -"), MB_ICONWARNING);
        return false;
    }
    HWND edit = GetDlgItem(h, IDC_F_TEXT);
    const int len = GetWindowTextLengthW(edit);
    if (len <= 0 || len > 60000) { Msg(h, T(L"Die Konfiguration ist leer oder zu gross."), MB_ICONWARNING); return false; }

    if (tf.isNew) {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        const bool exists = scm && QueryTunnel(scm, name) != TState::Missing;
        if (scm) CloseServiceHandle(scm);
        if (exists && MessageBoxW(h, T(L"Ein Tunnel mit diesem Namen existiert bereits. Ersetzen?"), kTitle,
                                  MB_YESNO | MB_ICONQUESTION) != IDYES)
            return false;
    }

    HANDLE heap = GetProcessHeap();
    wchar_t* text = static_cast<wchar_t*>(HeapAlloc(heap, 0, (static_cast<size_t>(len) + 1) * sizeof(wchar_t)));
    char* utf8 = static_cast<char*>(HeapAlloc(heap, 0, static_cast<size_t>(len) * 3 + 1));
    bool ok = false;
    if (text && utf8) {
        GetWindowTextW(edit, text, len + 1);
        const int bytes = WideCharToMultiByte(CP_UTF8, 0, text, len, utf8, len * 3, nullptr, nullptr);
        // Arbeitskopie im geschuetzten Tunnelordner (nur SYSTEM/Admins), dann importieren.
        wchar_t dir[MAX_PATH], path[MAX_PATH];
        swprintf_s(dir, _countof(dir), L"%ls\\edit", g_paths.tunDir);
        CreateDirectoryW(g_paths.dataDir, nullptr);
        CreateDirectoryW(g_paths.tunDir, nullptr);
        CreateDirectoryW(dir, nullptr);
        ApplySddl(dir, L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        swprintf_s(path, _countof(path), L"%ls\\%ls.conf", dir, name);
        HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD w = 0;
        const bool wrote = file != INVALID_HANDLE_VALUE && bytes > 0 &&
                           WriteFile(file, utf8, static_cast<DWORD>(bytes), &w, nullptr) && w == static_cast<DWORD>(bytes);
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        SecureZeroMemory(text, (static_cast<size_t>(len) + 1) * sizeof(wchar_t));
        SecureZeroMemory(utf8, static_cast<size_t>(len) * 3 + 1);
        if (wrote) {
            wchar_t exe[MAX_PATH], cmd[MAX_PATH * 2 + 64];
            WgasExe(exe, MAX_PATH);
            swprintf_s(cmd, _countof(cmd), L"\"%ls\" --gui import \"%ls\"", exe, path);
            STARTUPINFOW si;
            ZeroMemory(&si, sizeof si);
            si.cb = sizeof si;
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE;
            PROCESS_INFORMATION pi;
            SetCursor(LoadCursorW(nullptr, IDC_WAIT));
            if (CreateProcessW(exe, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
                WaitForSingleObject(pi.hProcess, 120000);
                DWORD code = 1;
                GetExitCodeProcess(pi.hProcess, &code);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                ok = code == 0;   // Fehlermeldungen zeigt wgas.exe selbst an
            } else {
                Msg(h, T(L"wgas.exe konnte nicht gestartet werden."), MB_ICONERROR);
            }
            SetCursor(LoadCursorW(nullptr, IDC_ARROW));
        } else {
            Msg(h, T(L"Die Arbeitskopie konnte nicht geschrieben werden."), MB_ICONERROR);
        }
        SecureDelete(path);
    }
    if (text) HeapFree(heap, 0, text);
    if (utf8) HeapFree(heap, 0, utf8);
    if (!ok) return false;

    if (tf.fromClipboard && OpenClipboard(h)) {   // privaten Schluessel nicht in der Zwischenablage lassen
        EmptyClipboard();
        CloseClipboard();
    }
    if (tf.sourceFile[0] &&
        MessageBoxW(h, T(L"Tunnel importiert.\n\nDie Quelldatei enthält den privaten Schlüssel. Jetzt löschen?"), kTitle,
                    MB_YESNO | MB_ICONQUESTION) == IDYES)
        SecureDelete(tf.sourceFile);
    return true;
}

// Liest eine Datei (UTF-8 oder ANSI) als Text. Rueckgabe: HeapAlloc-Puffer oder nullptr.
wchar_t* ReadTextFile(const wchar_t* path) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return nullptr;
    LARGE_INTEGER size;
    wchar_t* out = nullptr;
    if (GetFileSizeEx(f, &size) && size.QuadPart > 0 && size.QuadPart <= 64 * 1024) {
        HANDLE heap = GetProcessHeap();
        const DWORD n = static_cast<DWORD>(size.QuadPart);
        char* raw = static_cast<char*>(HeapAlloc(heap, 0, n));
        DWORD got = 0;
        if (raw && ReadFile(f, raw, n, &got, nullptr) && got == n) {
            int skip = (n >= 3 && static_cast<unsigned char>(raw[0]) == 0xEF && static_cast<unsigned char>(raw[1]) == 0xBB &&
                        static_cast<unsigned char>(raw[2]) == 0xBF) ? 3 : 0;
            UINT cp = CP_UTF8;
            int wlen = MultiByteToWideChar(cp, MB_ERR_INVALID_CHARS, raw + skip, static_cast<int>(n) - skip, nullptr, 0);
            if (wlen <= 0) { cp = CP_ACP; wlen = MultiByteToWideChar(cp, 0, raw + skip, static_cast<int>(n) - skip, nullptr, 0); }
            if (wlen > 0) {
                out = static_cast<wchar_t*>(HeapAlloc(heap, 0, (static_cast<size_t>(wlen) + 1) * sizeof(wchar_t)));
                if (out) {
                    MultiByteToWideChar(cp, 0, raw + skip, static_cast<int>(n) - skip, out, wlen);
                    out[wlen] = 0;
                }
            }
            SecureZeroMemory(raw, n);
        }
        if (raw) HeapFree(heap, 0, raw);
    }
    CloseHandle(f);
    return out;
}

// Einzelne \n in \r\n wandeln (Edit-Steuerelement braucht CRLF).
wchar_t* ToCrLf(const wchar_t* in) {
    size_t n = 0, lf = 0;
    for (; in[n]; ++n) if (in[n] == L'\n' && (n == 0 || in[n - 1] != L'\r')) ++lf;
    HANDLE heap = GetProcessHeap();
    wchar_t* out = static_cast<wchar_t*>(HeapAlloc(heap, 0, (n + lf + 1) * sizeof(wchar_t)));
    if (!out) return nullptr;
    size_t o = 0;
    for (size_t i = 0; i < n; ++i) {
        if (in[i] == L'\n' && (i == 0 || in[i - 1] != L'\r')) out[o++] = L'\r';
        out[o++] = in[i];
    }
    out[o] = 0;
    return out;
}

// Vorschlag fuer den Tunnelnamen aus einem Dateinamen.
void SuggestName(const wchar_t* path, wchar_t* out) {
    const wchar_t* base = path;
    for (const wchar_t* p = path; *p; ++p) if (*p == L'\\' || *p == L'/') base = p + 1;
    int o = 0;
    for (const wchar_t* p = base; *p && o < kNameLen - 1; ++p) {
        if (*p == L'.' && StrIEq(p, L".conf")) break;
        const wchar_t c = *p;
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') ||
                        c == L'_' || c == L'=' || c == L'+' || c == L'.' || c == L'-';
        out[o++] = ok ? c : L'-';
    }
    out[o] = 0;
}

int RunTunnelEditor(const wchar_t* mode, const wchar_t* arg) {
    if (!IsElevatedAdmin()) { Msg(nullptr, T(L"Der Tunnel-Editor braucht Adminrechte."), MB_ICONERROR); return 1; }
    TunnelForm tf;
    ZeroBytes(&tf, sizeof tf);
    wchar_t name[kNameLen] = L"";
    wchar_t* text = nullptr;
    HANDLE heap = GetProcessHeap();

    if (StrEq(mode, L"--edit")) {
        if (!arg || !IsValidTunnelName(arg)) return 2;
        StrCopy(name, kNameLen, arg);
        wchar_t path[MAX_PATH];
        swprintf_s(path, _countof(path), L"%ls\\%ls.conf", g_paths.tunDir, arg);
        text = ReadTextFile(path);
        if (!text) { Msg(nullptr, T(L"Die Konfiguration dieses Tunnels liegt nicht im WG-AutoSwitch-Ordner (nicht über WG-AutoSwitch importiert)."), MB_ICONERROR); return 1; }
    } else if (StrEq(mode, L"--clip")) {
        tf.isNew = tf.fromClipboard = true;
        if (OpenClipboard(nullptr)) {
            HANDLE data = GetClipboardData(CF_UNICODETEXT);
            const wchar_t* src = data ? static_cast<const wchar_t*>(GlobalLock(data)) : nullptr;
            if (src) {
                const size_t n = wcslen(src);
                if (n < 60000) {
                    text = static_cast<wchar_t*>(HeapAlloc(heap, 0, (n + 1) * sizeof(wchar_t)));
                    if (text) StrCopy(text, static_cast<int>(n + 1), src);
                }
                GlobalUnlock(data);
            }
            CloseClipboard();
        }
        if (!text || !wcsstr(text, L"[Interface]")) {
            Msg(nullptr, T(L"Die Zwischenablage enthält keine WireGuard-Konfiguration ([Interface] fehlt).\n\nIn OPNsense: VPN › WireGuard › Peer generator, Konfiguration kopieren."), MB_ICONWARNING);
            if (text) HeapFree(heap, 0, text);
            return 1;
        }
        StrCopy(name, kNameLen, L"wg-");
    } else {   // --new [datei]
        tf.isNew = true;
        if (arg && arg[0]) {
            text = ReadTextFile(arg);
            if (!text) { Msg(nullptr, T(L"Die Datei konnte nicht gelesen werden (leer, zu gross oder kein Zugriff)."), MB_ICONERROR); return 1; }
            StrCopy(tf.sourceFile, MAX_PATH, arg);
            SuggestName(arg, name);
        }
    }
    wchar_t* crlf = text ? ToCrLf(text) : nullptr;
    if (text) { SecureZeroMemory(text, wcslen(text) * sizeof(wchar_t)); HeapFree(heap, 0, text); }

    Form f;
    ZeroBytes(&f, sizeof f);
    f.onOk = TunnelFormOk;
    f.data = &tf;
    CreateFonts();
    wchar_t title[96];
    swprintf_s(title, _countof(title), tf.isNew ? T(L"Tunnel importieren – %ls") : T(L"Tunnel bearbeiten – %ls"), kTitle);
    if (!CreateForm(f, nullptr, title, 620, 560)) return 1;
    HWND h = f.hwnd;
    HWND lbl = Ctl(h, L"STATIC", T(L"Tunnelname:"), SS_LEFT, -1);
    MoveWindow(lbl, S(12), S(15), S(100), S(20), FALSE);
    HWND nameEdit = Ctl(h, WC_EDITW, name, ES_AUTOHSCROLL | WS_TABSTOP | (tf.isNew ? 0 : ES_READONLY), IDC_F_NAME, WS_EX_CLIENTEDGE);
    MoveWindow(nameEdit, S(116), S(12), S(250), S(24), FALSE);
    HWND edit = Ctl(h, WC_EDITW, crlf ? crlf : L"[Interface]\r\nPrivateKey = \r\nAddress = \r\nDNS = \r\n\r\n[Peer]\r\nPublicKey = \r\nAllowedIPs = 0.0.0.0/0, ::/0\r\nEndpoint = \r\n",
                    ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_WANTRETURN | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP,
                    IDC_F_TEXT, WS_EX_CLIENTEDGE);
    SendMessageW(edit, WM_SETFONT, reinterpret_cast<WPARAM>(g_mono), TRUE);
    MoveWindow(edit, S(12), S(46), S(596), S(420), FALSE);
    if (crlf) { SecureZeroMemory(crlf, wcslen(crlf) * sizeof(wchar_t)); HeapFree(heap, 0, crlf); }
    HWND hint = Ctl(h, L"STATIC",
                    T(L"Der Schlüssel wird nur im geschützten Ordner gespeichert (SYSTEM/Administratoren). Für einen Kill-Switch AllowedIPs = 0.0.0.0/0, ::/0 verwenden."),
                    SS_LEFT, IDC_F_HINT);
    MoveWindow(hint, S(12), S(474), S(596), S(36), FALSE);
    HWND ok = Ctl(h, WC_BUTTONW, T(L"Speichern"), BS_DEFPUSHBUTTON | WS_TABSTOP, IDOK);
    HWND cancel = Ctl(h, WC_BUTTONW, T(L"Abbrechen"), BS_PUSHBUTTON | WS_TABSTOP, IDCANCEL);
    MoveWindow(ok, S(418), S(520), S(92), S(28), FALSE);
    MoveWindow(cancel, S(516), S(520), S(92), S(28), FALSE);
    const bool saved = RunForm(f, nullptr, tf.isNew ? IDC_F_NAME : IDC_F_TEXT);
    return saved ? 0 : 1;
}

// =====================================================================================
// Listen-Hilfen (Verwaltungsfenster)
// =====================================================================================

void SetColumns(HWND lv, const wchar_t* const* titles, const int* widths, int n) {
    while (SendMessageW(lv, LVM_DELETECOLUMN, 0, 0)) {}
    for (int i = 0; i < n; ++i) {
        LVCOLUMNW c;
        ZeroMemory(&c, sizeof c);
        c.mask = LVCF_TEXT | LVCF_WIDTH;
        c.pszText = const_cast<LPWSTR>(titles[i]);
        c.cx = S(widths[i]);
        SendMessageW(lv, LVM_INSERTCOLUMNW, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&c));
    }
}

int SelectedIndex(int id) {
    return static_cast<int>(SendMessageW(Item(id), LVM_GETNEXTITEM, static_cast<WPARAM>(-1), LVNI_SELECTED));
}

void SetCell(HWND lv, int row, int col, const wchar_t* text) {
    LVITEMW it;
    ZeroMemory(&it, sizeof it);
    it.iSubItem = col;
    it.pszText = const_cast<LPWSTR>(text);
    SendMessageW(lv, LVM_SETITEMTEXTW, static_cast<WPARAM>(row), reinterpret_cast<LPARAM>(&it));
}

// Fuellt eine Liste; Zeilen werden nur ergaenzt/entfernt, wenn sich die Anzahl aendert (kein Flackern).
void EnsureRows(HWND lv, int n) {
    int have = static_cast<int>(SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0));
    while (have > n) SendMessageW(lv, LVM_DELETEITEM, static_cast<WPARAM>(--have), 0);
    while (have < n) {
        LVITEMW it;
        ZeroMemory(&it, sizeof it);
        it.mask = LVIF_TEXT;
        it.iItem = have++;
        it.pszText = const_cast<LPWSTR>(L"");
        SendMessageW(lv, LVM_INSERTITEMW, 0, reinterpret_cast<LPARAM>(&it));
    }
}

const wchar_t* StateText(int s) {
    switch (static_cast<TState>(s)) {
    case TState::Running:      return T(L"● verbunden");
    case TState::StartPending: return T(L"verbindet …");
    case TState::StopPending:  return T(L"trennt …");
    case TState::Stopped:      return T(L"getrennt");
    case TState::Missing:      return T(L"nicht installiert");
    default:                   return L"?";
    }
}

// =====================================================================================
// Version und Updates
// =====================================================================================

DWORD GetUserDword(const wchar_t* name, DWORD def) {
    DWORD v = 0, cb = sizeof v;
    return RegGetValueW(HKEY_CURRENT_USER, kUserKey, name, RRF_RT_REG_DWORD, nullptr, &v, &cb) == ERROR_SUCCESS ? v : def;
}

void SetUserValue(const wchar_t* name, DWORD type, const void* data, DWORD bytes) {
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kUserKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS) return;
    RegSetValueExW(k, name, 0, type, static_cast<const BYTE*>(data), bytes);
    RegCloseKey(k);
}

void SetUserDword(const wchar_t* name, DWORD v) { SetUserValue(name, REG_DWORD, &v, sizeof v); }

// Automatische Pruefung: standardmaessig an, im Tray-Menue abschaltbar (siehe PRIVACY.md).
bool AutoUpdateEnabled() { return GetUserDword(L"AutoUpdateCheck", 1) != 0; }

// Datenschutzhinweis zur Update-Pruefung: einmal je Benutzer (SignPath-Bedingung).
void ShowPrivacyNoticeOnce() {
    if (GetUserDword(L"PrivacyNoticeShown", 0)) return;
    SetUserDword(L"PrivacyNoticeShown", 1);
    wchar_t text[900];
    swprintf_s(text, _countof(text),
               T(L"WG-AutoSwitch sucht einmal täglich auf GitHub nach einer neuen Version (api.github.com).\n\nÜbertragen werden dabei nur die üblichen Daten einer HTTPS-Anfrage (IP-Adresse, Programmversion) – keine Netz- oder Konfigurationsdaten. Updates werden erst nach Ihrer Bestätigung installiert.\n\nAbschalten: Tray-Menü › Automatisch nach Updates suchen.\nDatenschutz: https://github.com/%ls/blob/master/PRIVACY.md"),
               WGAS_REPO_WSTR);
    MessageBoxW(g_main, text, kTitle, MB_OK | MB_ICONINFORMATION);
}

void ShowAbout() {
    wchar_t text[600];
    swprintf_s(text, _countof(text),
               T(L"WG-AutoSwitch %ls\nDienst: %ls\n\nSchaltet WireGuard-Tunnel je nach Netz automatisch.\nhttps://github.com/%ls\n\nLizenz: MIT · geschrieben mit Claude (Anthropic)"),
               WGAS_VERSION_WSTR, g_m.svcVersion[0] ? g_m.svcVersion : L"–", WGAS_REPO_WSTR);
    MessageBoxW(g_main, text, kTitle, MB_OK | MB_ICONINFORMATION);
}

void OpenReleasePage() {
    wchar_t url[256];
    if (IsProjectUrl(g_upd.pageUrl)) StrCopy(url, 256, g_upd.pageUrl);
    else swprintf_s(url, _countof(url), L"https://github.com/%ls/releases", WGAS_REPO_WSTR);
    ShellExecuteW(nullptr, L"open", url, nullptr, nullptr, SW_SHOWNORMAL);
}

// Ergebnisse der Hintergrund-Threads; der Hauptthread liest sie erst nach der Meldung.
UpdateInfo g_updTmp;
wchar_t g_updDir[MAX_PATH], g_updMsg[512], g_updSigner[256];

DWORD WINAPI CheckThread(LPVOID manual) {
    const DWORD e = CheckLatest(g_updTmp);
    PostMessageW(g_main, WM_APP_UPDCHECK, reinterpret_cast<WPARAM>(manual), static_cast<LPARAM>(e));
    return 0;
}

DWORD WINAPI DownloadThread(LPVOID) {
    const DWORD e = DownloadUpdate(g_upd, g_updDir, _countof(g_updDir), g_updMsg, _countof(g_updMsg), g_updSigner,
                                   _countof(g_updSigner));
    PostMessageW(g_main, WM_APP_UPDREADY, 0, static_cast<LPARAM>(e));
    return 0;
}

void StartUpdateCheck(bool manual) {
    if (g_updChecking) return;
    g_updChecking = true;
    HANDLE t = CreateThread(nullptr, 0, CheckThread, reinterpret_cast<LPVOID>(static_cast<INT_PTR>(manual ? 1 : 0)), 0, nullptr);
    if (t) CloseHandle(t);
    else g_updChecking = false;
}

void StartUpdateInstall() {
    if (g_updDownloading) return;
    if (!FileExists(g_paths.exe)) {
        Msg(g_main, T(L"Für Updates muss WG-AutoSwitch installiert sein (Dienst installieren)."), MB_ICONWARNING);
        return;
    }
    g_updDownloading = true;
    StrCopy(g_nid.szTip, _countof(g_nid.szTip), T(L"Update wird heruntergeladen …"));
    g_nid.uFlags = NIF_TIP | NIF_SHOWTIP;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
    HANDLE t = CreateThread(nullptr, 0, DownloadThread, nullptr, 0, nullptr);
    if (t) CloseHandle(t);
    else g_updDownloading = false;
}

void ShowUpdateDialog() {
    if (!g_upd.available) return;
    wchar_t ver[24], notes[620], text[1600];
    swprintf_s(ver, _countof(ver), L"%u.%u.%u", g_upd.version[0], g_upd.version[1], g_upd.version[2]);
    StrCopy(notes, 600, g_upd.notes);
    if (StrLen(g_upd.notes) > 599) Appendf(notes, _countof(notes), L" …");
    swprintf_s(text, _countof(text),
               T(L"WG-AutoSwitch %ls ist verfügbar (installiert: %ls).\n\n%ls\n\nJa = herunterladen und installieren\nNein = Release-Seite öffnen\nAbbrechen = später"),
               ver, WGAS_VERSION_WSTR, notes);
    const int r = MessageBoxW(g_main, text, kTitle, MB_YESNOCANCEL | MB_ICONINFORMATION | MB_SETFOREGROUND);
    if (r == IDYES) StartUpdateInstall();
    else if (r == IDNO) OpenReleasePage();
}

void OnUpdateChecked(bool manual, DWORD e) {
    g_updChecking = false;
    wchar_t text[400];
    if (e) {
        if (manual) {
            swprintf_s(text, _countof(text), T(L"Die Update-Prüfung ist fehlgeschlagen (Fehler %lu)."), e);
            Msg(g_main, text, MB_ICONWARNING);
        }
        return;
    }
    g_upd = g_updTmp;
    const ULONGLONG now = NowFileTime();
    SetUserValue(L"LastUpdateCheck", REG_QWORD, &now, sizeof now);
    if (!g_upd.available) {
        if (manual) {
            swprintf_s(text, _countof(text), T(L"Sie verwenden die neueste Version (%ls)."), WGAS_VERSION_WSTR);
            Msg(g_main, text);
        }
        return;
    }
    if (manual) { ShowUpdateDialog(); return; }
    // Automatisch: einmal je Version eine Tray-Meldung
    wchar_t notified[32] = L"";
    DWORD cb = sizeof notified;
    RegGetValueW(HKEY_CURRENT_USER, kUserKey, L"NotifiedVersion", RRF_RT_REG_SZ, nullptr, notified, &cb);
    if (StrEq(notified, g_upd.tag)) return;
    SetUserValue(L"NotifiedVersion", REG_SZ, g_upd.tag, static_cast<DWORD>((wcslen(g_upd.tag) + 1) * sizeof(wchar_t)));
    g_nid.uFlags = NIF_INFO;
    g_nid.dwInfoFlags = NIIF_INFO;
    StrCopy(g_nid.szInfoTitle, _countof(g_nid.szInfoTitle), T(L"Update verfügbar"));
    swprintf_s(g_nid.szInfo, _countof(g_nid.szInfo), T(L"WG-AutoSwitch %ls ist verfügbar. Klicken zum Anzeigen."), g_upd.tag);
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

void OnUpdateDownloaded(DWORD e) {
    g_updDownloading = false;
    UpdateTray(NIM_MODIFY);
    wchar_t text[800];
    if (e == kUpdateUnsigned) {
        swprintf_s(text, _countof(text),
                   T(L"Dieses Release ist nicht signiert oder nicht von %ls signiert (gefunden: %ls).\n\nAutomatisch installiert werden nur signierte Releases. Release-Seite öffnen?"),
                   WGAS_PUBLISHER_WSTR, g_updSigner[0] ? g_updSigner : L"–");
        if (MessageBoxW(g_main, text, kTitle, MB_YESNO | MB_ICONWARNING) == IDYES) OpenReleasePage();
        return;
    }
    if (e) {
        wchar_t code[32];
        swprintf_s(code, _countof(code), L"%lu", e);
        swprintf_s(text, _countof(text), T(L"Das Update konnte nicht heruntergeladen oder geprüft werden: %ls"),
                   g_updMsg[0] ? g_updMsg : code);
        Msg(g_main, text, MB_ICONERROR);
        return;
    }
    wchar_t params[MAX_PATH + 32];
    swprintf_s(params, _countof(params), L"update \"%ls\"", g_updDir);
    RunWgasElevated(g_main, params, Op::Update);
}

// Automatische Pruefung: hoechstens alle 20 Stunden; Timer laeuft danach im 24-h-Takt.
void OnUpdateTimer() {
    KillTimer(g_main, TIMER_UPDATE);
    if (AutoUpdateEnabled()) {
        ULONGLONG last = 0;
        DWORD cb = sizeof last;
        RegGetValueW(HKEY_CURRENT_USER, kUserKey, L"LastUpdateCheck", RRF_RT_REG_QWORD, nullptr, &last, &cb);
        const ULONGLONG twentyHours = 20ull * 3600ull * 10000000ull;
        if (NowFileTime() - last >= twentyHours) StartUpdateCheck(false);
    }
    SetTimer(g_main, TIMER_UPDATE, 24u * 3600u * 1000u, nullptr);
}

// Oberflaeche neu starten (nach Sprachwechsel oder Update). exe = nullptr: dieselbe Datei.
void RestartGui(const wchar_t* path) {
    wchar_t exe[MAX_PATH], cmd[MAX_PATH + 8];
    if (path) StrCopy(exe, MAX_PATH, path);
    else GetModuleFileNameW(nullptr, exe, MAX_PATH);
    swprintf_s(cmd, _countof(cmd), L"\"%ls\"", exe);
    if (g_mutex) { CloseHandle(g_mutex); g_mutex = nullptr; }   // neue Instanz darf starten
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    if (CreateProcessW(exe, cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DestroyWindow(g_main);
}

// Sprache speichern und die Oberflaeche auf Wunsch neu starten (Texte werden beim Start gesetzt).
void ChangeLanguage(const wchar_t* code) {
    SetLanguageOverride(code);
    InitLanguage(false);
    if (MessageBoxW(g_main, T(L"Die Sprache wird nach einem Neustart der Oberfläche übernommen. Jetzt neu starten?"),
                    kTitle, MB_YESNO | MB_ICONQUESTION) == IDYES)
        RestartGui(nullptr);
}

bool WantDark();
void ApplyPalette(bool dark);
void ApplyTheme();

// Designwahl speichern und sofort anwenden.
void SetThemeChoice(DWORD choice) {
    SetUserDword(L"Theme", choice);
    ApplyPalette(WantDark());
    ApplyTheme();
}

void OnTrayCommand(UINT id) {
    wchar_t req[64];
    if (id >= ID_TRAY_TUNNEL0 && id < ID_TRAY_TUNNEL0 + kMaxKnown) {
        const int i = static_cast<int>(id - ID_TRAY_TUNNEL0);
        if (i < g_m.nTun) {
            if (g_m.tun[i].state == static_cast<int>(TState::Running)) SendCommand(L"disconnect");
            else { swprintf_s(req, _countof(req), L"connect\t%ls", g_m.tun[i].name); SendCommand(req); }
        }
        return;
    }
    switch (id) {
    case ID_TRAY_OPEN:       ShowMain(); break;
    case ID_TRAY_DISCONNECT: SendCommand(L"disconnect"); break;
    case ID_TRAY_AUTO:       SendCommand(L"auto"); break;
    case ID_TRAY_RESUME:     SendCommand(L"resume"); break;
    case ID_TRAY_PAUSE15:    SendCommand(L"pause\t15"); break;
    case ID_TRAY_PAUSE60:    SendCommand(L"pause\t60"); break;
    case ID_TRAY_PAUSE480:   SendCommand(L"pause\t480"); break;
    case ID_TRAY_AUTOSTART:  SetAutostart(!AutostartEnabled()); break;
    case ID_TRAY_EXIT:       DestroyWindow(g_main); break;
    case ID_TRAY_LANG_AUTO:  ChangeLanguage(nullptr); break;
    case ID_TRAY_LANG_DE:    ChangeLanguage(L"de"); break;
    case ID_TRAY_LANG_EN:    ChangeLanguage(L"en"); break;
    case ID_TRAY_UPDATE_CHECK:   StartUpdateCheck(true); break;
    case ID_TRAY_UPDATE_AUTO:    SetUserDword(L"AutoUpdateCheck", AutoUpdateEnabled() ? 0 : 1); break;
    case ID_TRAY_UPDATE_INSTALL: ShowUpdateDialog(); break;
    case ID_TRAY_ABOUT:          ShowAbout(); break;
    case ID_TRAY_WG_DOWNLOAD:    OpenWireGuardDownload(); break;
    case ID_TRAY_THEME_AUTO:     SetThemeChoice(0); break;
    case ID_TRAY_THEME_LIGHT:    SetThemeChoice(1); break;
    case ID_TRAY_THEME_DARK:     SetThemeChoice(2); break;
    default: break;
    }
}

// =====================================================================================
// Tray-Flyout (Layout A): kleines Fenster ueber der Taskleiste fuer den Alltag
// =====================================================================================
//
// Linksklick aufs Tray-Symbol oeffnet es; es schliesst bei Fokusverlust oder Esc. Inhalt wie die
// Status-Seite der Android-App: Status-Karte mit genau einer Hauptaktion, aktuelles Netz, Tunnel,
// Pausieren und der Weg ins Verwaltungsfenster.
//
// Flaechen und Texte zeichnet WM_PAINT (doppelt gepuffert, ohne Flackern). Alles Bedienbare sind
// echte Schaltflaechen (BS_OWNERDRAW): Tastatur (Tab, Leertaste, Enter, Esc) und Bildschirmleser
// funktionieren damit wie bei Standardsteuerelementen.
// Energie: Ein 2-s-Timer fuer die Datenzaehler laeuft nur, solange das Flyout sichtbar ist.

constexpr wchar_t kFlyoutClass[] = L"WgAutoSwitchFlyout";
constexpr UINT_PTR kFlyTimer = 1;
constexpr int kFlyW = 360;          // Breite in DIP
constexpr int kFlyMaxTun = 6;       // so viele Tunnel zeigt das Flyout, der Rest im Verwaltungsfenster

enum : int {
    IDF_GEAR = 400, IDF_MAIN, IDF_TRUST, IDF_P15, IDF_P60, IDF_P480, IDF_MANAGE,
    IDF_TUN0 = 420,   // IDF_TUN0 .. IDF_TUN0 + kFlyMaxTun - 1
};

// Farben wie die Android-App (ui/theme/Theme.kt). Hell oder dunkel nach der Windows-Einstellung
// "App-Modus" (Einstellungen › Personalisierung › Farben); ApplyPalette setzt die Werte.
namespace fc {
COLORREF Bg, Surface, Border, Divider, Text, Text2, Blue, BlueSoft, Gray, GrayDot, Orange, Pressed;
}
bool g_darkUi;

// Windows-Einstellung fuer Apps: dunkel?
bool AppsDark() {
    DWORD v = 1, cb = sizeof v;
    RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                 L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &v, &cb);
    return v == 0;
}

// Gewaehltes Design: fest hell/dunkel (Tray-Menue › Design) oder wie Windows.
bool WantDark() {
    const DWORD choice = GetUserDword(L"Theme", 0);
    return choice == 2 || (choice != 1 && AppsDark());
}

void ApplyPalette(bool dark) {
    g_darkUi = dark;
    if (!dark) {
        fc::Bg = RGB(0xF3, 0xF4, 0xF6);       fc::Surface = RGB(0xFF, 0xFF, 0xFF);
        fc::Border = RGB(0xD9, 0xDD, 0xE3);   fc::Divider = RGB(0xE5, 0xE7, 0xEB);
        fc::Text = RGB(0x11, 0x18, 0x27);     fc::Text2 = RGB(0x4B, 0x55, 0x63);    // >= 4.5:1 auf Weiss
        fc::Blue = RGB(0x1D, 0x4E, 0xD8);     fc::BlueSoft = RGB(0xDB, 0xEA, 0xFE); // an / geschuetzt
        fc::Gray = RGB(0x4B, 0x55, 0x63);     fc::GrayDot = RGB(0x9C, 0xA3, 0xAF);  // aus
        fc::Orange = RGB(0xC2, 0x41, 0x0C);   fc::Pressed = RGB(0xE5, 0xE7, 0xEB);  // Hinweis / Fehler
    } else {   // dunkles Design der App; Hintergrund Windows-Grau statt OLED-Schwarz
        fc::Bg = RGB(0x11, 0x13, 0x17);       fc::Surface = RGB(0x1C, 0x1F, 0x24);
        fc::Border = RGB(0x36, 0x3A, 0x42);   fc::Divider = RGB(0x2A, 0x2E, 0x35);
        fc::Text = RGB(0xF2, 0xF4, 0xF7);     fc::Text2 = RGB(0xA3, 0xAA, 0xB5);    // ~7.5:1 auf Surface
        fc::Blue = RGB(0x4C, 0x8D, 0xFF);     fc::BlueSoft = RGB(0x10, 0x20, 0x3F);
        fc::Gray = RGB(0x2A, 0x2E, 0x35);     fc::GrayDot = RGB(0x8A, 0x91, 0x9C);
        fc::Orange = RGB(0xFF, 0xB0, 0x20);   fc::Pressed = RGB(0x2A, 0x2E, 0x35);
    }
}

// Schrift auf einer Zustandsfarbe: schwarz auf hellen (dunkles Design), weiss auf dunklen Flaechen.
COLORREF CardFg(COLORREF card) {
    const int l = (GetRValue(card) * 299 + GetGValue(card) * 587 + GetBValue(card) * 114) / 1000;
    return l > 120 ? RGB(0x00, 0x00, 0x00) : RGB(0xFF, 0xFF, 0xFF);   // dunkles Blau #4C8DFF -> schwarz (~6.6:1)
}

struct FlyState {
    COLORREF card;
    wchar_t  head[96];
    wchar_t  reason[200];
    wchar_t  stats[64];          // leer = keine Zeile
    wchar_t  action[64];
    int      actionCmd;          // 0 keine, 1 disconnect, 2 connect, 3 resume, 4 auto, 5 Fenster
    wchar_t  connectName[kNameLen];
    wchar_t  netTitle[160];
    wchar_t  netConn[48];
    wchar_t  netSub[160];
    bool     showTrust;
    int      nTun;
    int      tunIdx[kFlyMaxTun]; // Index in g_m.tun
    int      tunState[kFlyMaxTun];
    bool     showPause;
};

HWND      g_flyout;
FlyState  g_fs;
int       g_fdpi = 96;
HFONT     g_ffNormal, g_ffSmall, g_ffBold, g_ffHead, g_ffIcon;
ULONGLONG g_flyHiddenAt;     // Zeitpunkt des letzten Schliessens (Klick aufs Symbol bei offenem Flyout)
POINT     g_flyClick;        // Klickpunkt als Ersatz, falls die Lage des Symbols nicht ermittelbar ist
// Flaechen in Client-Koordinaten (von FlyoutLayout gesetzt, von WM_PAINT gezeichnet)
RECT      g_rcCard, g_rcNet, g_rcTun, g_rcPause, g_rcFoot;

int FS(int v) { return MulDiv(v, g_fdpi, 96); }

bool FlyoutVisible() { return g_flyout && IsWindowVisible(g_flyout); }

void CreateFlyoutFonts() {
    HFONT* all[] = { &g_ffNormal, &g_ffSmall, &g_ffBold, &g_ffHead, &g_ffIcon };
    for (HFONT* f : all) if (*f) { DeleteObject(*f); *f = nullptr; }
    NONCLIENTMETRICSW ncm;
    ZeroMemory(&ncm, sizeof ncm);
    ncm.cbSize = sizeof ncm;
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0, static_cast<UINT>(g_fdpi));
    LOGFONTW lf = ncm.lfMessageFont;   // Segoe UI in der Groesse der Benutzereinstellung
    const LONG base = lf.lfHeight;     // negativ = Zeichenhoehe
    g_ffNormal = CreateFontIndirectW(&lf);
    lf.lfHeight = MulDiv(base, 11, 12);
    g_ffSmall = CreateFontIndirectW(&lf);
    lf.lfHeight = base;
    lf.lfWeight = FW_SEMIBOLD;
    g_ffBold = CreateFontIndirectW(&lf);
    lf.lfHeight = MulDiv(base, 19, 12);
    lf.lfWeight = FW_BOLD;
    g_ffHead = CreateFontIndirectW(&lf);
    lf.lfHeight = MulDiv(base, 16, 12);
    lf.lfWeight = FW_NORMAL;
    swprintf_s(lf.lfFaceName, LF_FACESIZE, L"Segoe Fluent Icons");   // Teil von Windows 11
    g_ffIcon = CreateFontIndirectW(&lf);
}

// ---- Zeichenhilfen
void FillRound(HDC dc, const RECT& r, int radius, COLORREF fill, COLORREF border) {
    HBRUSH b = CreateSolidBrush(fill);
    HPEN p = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ ob = SelectObject(dc, b), op = SelectObject(dc, p);
    RoundRect(dc, r.left, r.top, r.right, r.bottom, 2 * radius, 2 * radius);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(b);
    DeleteObject(p);
}

void FillDot(HDC dc, int cx, int cy, int radius, COLORREF c) {
    const RECT r = { cx - radius, cy - radius, cx + radius + 1, cy + radius + 1 };
    FillRound(dc, r, radius, c, c);
}

void DrawTextIn(HDC dc, HFONT f, COLORREF c, RECT r, const wchar_t* s, UINT flags) {
    HGDIOBJ of = SelectObject(dc, f);
    SetTextColor(dc, c);
    SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, s, -1, &r, flags | DT_NOPREFIX);
    SelectObject(dc, of);
}

int TextHeight(HFONT f, int width, const wchar_t* s) {
    HDC dc = GetDC(nullptr);
    HGDIOBJ of = SelectObject(dc, f);
    RECT r = { 0, 0, width, 0 };
    DrawTextW(dc, s, -1, &r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(dc, of);
    ReleaseDC(nullptr, dc);
    return r.bottom;
}

// Schild-Symbol als Umriss (Segoe-Fluent-Glyphen haben keins in passender Form)
void DrawShield(HDC dc, int x, int y, int size, COLORREF c) {
    auto P = [&](int px, int py) { POINT p = { x + MulDiv(px, size, 24), y + MulDiv(py, size, 24) }; return p; };
    POINT pts[] = { P(12, 2), P(20, 5), P(20, 11), P(18, 16), P(12, 22), P(6, 16), P(4, 11), P(4, 5), P(12, 2) };
    const int pw = MulDiv(2, size, 24);
    HPEN p = CreatePen(PS_SOLID, pw < 2 ? 2 : pw, c);
    HGDIOBJ op = SelectObject(dc, p);
    Polyline(dc, pts, _countof(pts));
    SelectObject(dc, op);
    DeleteObject(p);
}

const TunInfo* RunningTunnel() {
    for (int i = 0; i < g_m.nTun; ++i)
        if (g_m.tun[i].state == static_cast<int>(TState::Running)) return &g_m.tun[i];
    return nullptr;
}

// ---- Zustand fuer die Anzeige aus g_m ableiten (reine Logik, keine Fenster)
void BuildFlyState(FlyState& s) {
    ZeroBytes(&s, sizeof s);
    if (!g_m.connected) {
        s.card = fc::Orange;
        StrCopy(s.head, _countof(s.head), T(L"Dienst nicht erreichbar"));
        StrCopy(s.reason, _countof(s.reason), g_m.installed ? T(L"Dienst gestoppt? Details in der Ereignisanzeige.")
                                                           : T(L"Der Dienst ist nicht installiert."));
        StrCopy(s.action, _countof(s.action), T(L"Öffnen"));
        s.actionCmd = 5;
    } else {
        const TunInfo* run = RunningTunnel();
        const bool paused = StrEq(g_m.mode, L"paused");
        const bool manual = StrEq(g_m.mode, L"manual");
        if (run) {
            s.card = fc::Blue;
            swprintf_s(s.head, _countof(s.head), T(L"Geschützt – %ls"), run->name);
            wchar_t rx[32], tx[32];
            FormatBytes(run->rx, rx, _countof(rx));
            FormatBytes(run->tx, tx, _countof(tx));
            swprintf_s(s.stats, _countof(s.stats), L"↓ %ls    ↑ %ls", rx, tx);
        } else if (g_m.captive) {
            s.card = fc::Orange;
            StrCopy(s.head, _countof(s.head), T(L"Wartet auf Captive Portal"));
        } else {
            s.card = fc::Gray;
            StrCopy(s.head, _countof(s.head), g_m.target[0] || manual || paused ? T(L"Ungeschützt") : T(L"Kein Tunnel nötig"));
        }
        // Grund
        if (paused) {
            wchar_t t[16];
            FormatLocalTime(g_m.pausedUntil, t, _countof(t));
            swprintf_s(s.reason, _countof(s.reason), T(L"Automatik pausiert bis %ls"), t);
        } else if (manual) {
            StrCopy(s.reason, _countof(s.reason), T(L"Von dir geschaltet bis zum nächsten Netzwechsel."));
        } else if (g_m.captive && !run) {
            StrCopy(s.reason, _countof(s.reason), T(L"Melde dich im Browser an, danach startet der Tunnel."));
        } else if (g_m.failsafe) {
            StrCopy(s.reason, _countof(s.reason), T(L"Zustand unklar – Tunnel zur Sicherheit an."));
        } else if (g_m.nIf == 0) {
            StrCopy(s.reason, _countof(s.reason), T(L"Automatik · kein Netz verbunden"));
        } else if (g_m.ifRule[0][0]) {
            swprintf_s(s.reason, _countof(s.reason), T(L"Automatik · Regel «%ls»"), g_m.ifRule[0]);
        } else {
            StrCopy(s.reason, _countof(s.reason), T(L"Automatik · unbekanntes Netz"));
        }
        // Genau eine Hauptaktion, passend zum Zustand
        if (paused) {
            StrCopy(s.action, _countof(s.action), T(L"Automatik fortsetzen"));
            s.actionCmd = 3;
        } else if (manual) {
            StrCopy(s.action, _countof(s.action), T(L"Zurück zur Automatik"));
            s.actionCmd = 4;
        } else if (run) {
            StrCopy(s.action, _countof(s.action), T(L"Tunnel ausschalten"));
            s.actionCmd = 1;
        } else {
            // Einschalten: Zieltunnel, sonst Standardtunnel, sonst der erste installierte
            const wchar_t* name = g_m.target[0] ? g_m.target : nullptr;
            if (!name && g_m.cfg.defaultTunnel >= 0) name = g_m.cfg.tunnels[g_m.cfg.defaultTunnel];
            for (int i = 0; i < g_m.nTun && !name; ++i)
                if (g_m.tun[i].state != static_cast<int>(TState::Missing)) name = g_m.tun[i].name;
            if (name && name[0]) {
                StrCopy(s.connectName, kNameLen, name);
                StrCopy(s.action, _countof(s.action), T(L"Trotzdem einschalten"));
                s.actionCmd = 2;
            }
        }
        // Aktuelles Netz (erste Schnittstelle; weitere als Hinweis)
        if (g_m.nIf == 0) {
            StrCopy(s.netTitle, _countof(s.netTitle), T(L"Kein Netz verbunden"));
        } else {
            const IfInfo& f = g_m.ifs[0];
            swprintf_s(s.netTitle, _countof(s.netTitle), L"%ls · %ls", KindName(f.kind), f.hasSsid ? f.ssid : f.alias);
            if (g_m.nIf > 1) {
                wchar_t more[32];
                swprintf_s(more, _countof(more), T(L"+%d weitere"), g_m.nIf - 1);
                Appendf(s.netTitle, _countof(s.netTitle), L"  %ls", more);
            }
            StrCopy(s.netConn, _countof(s.netConn), ConnName(static_cast<Connectivity>(g_m.conn)));
            if (g_m.ifRule[0][0]) {
                swprintf_s(s.netSub, _countof(s.netSub), T(L"Regel «%ls»"), g_m.ifRule[0]);
            } else {
                StrCopy(s.netSub, _countof(s.netSub), T(L"Unbekanntes Netz → Standardtunnel"));
                s.showTrust = true;
            }
        }
        // Tunnel
        for (int i = 0; i < g_m.nTun && s.nTun < kFlyMaxTun; ++i)
            if (g_m.tun[i].state != static_cast<int>(TState::Missing)) {
                s.tunIdx[s.nTun] = i;
                s.tunState[s.nTun++] = g_m.tun[i].state;
            }
        s.showPause = !paused;
    }
}

// Position: am Tray-Symbol, innerhalb des Arbeitsbereichs, auf der Seite der Taskleiste.
void PlaceFlyout(int w, int h) {
    RECT icon = { g_flyClick.x, g_flyClick.y, g_flyClick.x + 1, g_flyClick.y + 1 };
    NOTIFYICONIDENTIFIER nii;
    ZeroMemory(&nii, sizeof nii);
    nii.cbSize = sizeof nii;
    nii.hWnd = g_main;
    nii.uID = g_nid.uID;
    RECT r;
    if (SUCCEEDED(Shell_NotifyIconGetRect(&nii, &r)) && r.right > r.left) icon = r;
    MONITORINFO mi;
    ZeroMemory(&mi, sizeof mi);
    mi.cbSize = sizeof mi;
    GetMonitorInfoW(MonitorFromRect(&icon, MONITOR_DEFAULTTONEAREST), &mi);
    const RECT wa = mi.rcWork, mon = mi.rcMonitor;
    const int gap = FS(12);
    const int cx = (icon.left + icon.right) / 2, cy = (icon.top + icon.bottom) / 2;
    auto clamp = [](int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; };
    int x = clamp(cx - w / 2, wa.left + gap, wa.right - gap - w);
    int y = wa.bottom - gap - h;                                   // Taskleiste unten (Standard)
    if (wa.top > mon.top) y = wa.top + gap;                        // oben
    else if (wa.left > mon.left || wa.right < mon.right) {         // links oder rechts
        x = wa.left > mon.left ? wa.left + gap : wa.right - gap - w;
        y = clamp(cy - h / 2, wa.top + gap, wa.bottom - gap - h);
    }
    // Z-Reihenfolge nur beim Oeffnen setzen: spaeter wuerde das Flyout ueber ein offenes Menue springen.
    SetWindowPos(g_flyout, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE | (FlyoutVisible() ? SWP_NOZORDER : 0));
}

// Anordnung und Texte aus g_fs; setzt die Fenstergroesse.
void FlyoutLayout() {
    const int W = FS(kFlyW), pad = FS(16), gap = FS(12);
    const int inner = W - 2 * pad;
    auto place = [](int id, int x, int y, int w, int h, bool show) {
        HWND c = GetDlgItem(g_flyout, id);
        SetWindowPos(c, nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE | (show ? SWP_SHOWWINDOW : SWP_HIDEWINDOW));
    };
    int y = pad;
    // Kopfzeile: Name links (gezeichnet), Zahnrad rechts
    place(IDF_GEAR, W - pad - FS(32), y, FS(32), FS(32), true);
    y += FS(32) + gap;

    // Status-Karte
    const int cp = FS(16), cw = inner - 2 * cp;
    const int reasonH = g_fs.reason[0] ? TextHeight(g_ffNormal, cw, g_fs.reason) : 0;
    int ch = cp + FS(30) + FS(6) + reasonH;
    if (g_fs.stats[0]) ch += FS(8) + FS(18);
    const int btnY = y + ch + FS(14);
    if (g_fs.actionCmd) ch += FS(14) + FS(40);
    ch += cp;
    g_rcCard = { pad, y, pad + inner, y + ch };
    place(IDF_MAIN, pad + cp, btnY, cw, FS(40), g_fs.actionCmd != 0);
    SetDlgItemTextW(g_flyout, IDF_MAIN, g_fs.action);
    y += ch + gap;

    // Aktuelles Netz
    if (g_m.connected) {
        int nh = FS(12) + FS(20) + FS(4) + (g_fs.netSub[0] ? FS(18) : 0);
        const int trustY = y + nh + FS(4);
        if (g_fs.showTrust) nh += FS(4) + FS(26);
        nh += FS(12);
        g_rcNet = { pad, y, pad + inner, y + nh };
        place(IDF_TRUST, pad + FS(8), trustY, FS(200), FS(26), g_fs.showTrust);
        y += nh + gap;
    } else {
        SetRectEmpty(&g_rcNet);
        place(IDF_TRUST, 0, 0, 0, 0, false);
    }

    // Tunnel
    if (g_m.connected) {
        const int head = FS(30), row = FS(40);
        const int rows = g_fs.nTun ? g_fs.nTun : 1;
        g_rcTun = { pad, y, pad + inner, y + head + rows * row };
        for (int i = 0; i < kFlyMaxTun; ++i) {
            const bool show = i < g_fs.nTun;
            place(IDF_TUN0 + i, pad + FS(4), y + head + i * row, inner - FS(8), row - (i + 1 == g_fs.nTun ? FS(4) : 0), show);
            if (show) {
                const TunInfo& t = g_m.tun[g_fs.tunIdx[i]];
                const bool on = t.state == static_cast<int>(TState::Running);
                wchar_t label[kNameLen + 48];
                swprintf_s(label, _countof(label), L"%ls – %ls", t.name, on ? T(L"verbunden") : StateText(t.state));
                SetDlgItemTextW(g_flyout, IDF_TUN0 + i, label);
            }
        }
        y = g_rcTun.bottom + gap;
    } else {
        SetRectEmpty(&g_rcTun);
        for (int i = 0; i < kFlyMaxTun; ++i) place(IDF_TUN0 + i, 0, 0, 0, 0, false);
    }

    // Pausieren
    const bool pause = g_m.connected && g_fs.showPause;
    if (pause) {
        const int ph = FS(30), pw[] = { 64, 52, 52 };
        g_rcPause = { pad, y, pad + inner, y + ph };
        int px = pad + inner;
        const int ids[] = { IDF_P480, IDF_P60, IDF_P15 };
        for (int i = 0; i < 3; ++i) {
            px -= FS(pw[2 - i]);
            place(ids[i], px, y, FS(pw[2 - i]), ph, true);
            px -= FS(6);
        }
        y += ph + gap;
    } else {
        SetRectEmpty(&g_rcPause);
        place(IDF_P15, 0, 0, 0, 0, false);
        place(IDF_P60, 0, 0, 0, 0, false);
        place(IDF_P480, 0, 0, 0, 0, false);
    }

    // Fusszeile
    const int fh = FS(42);
    g_rcFoot = { 0, y, W, y + fh };
    place(IDF_MANAGE, 0, y + 1, W, fh - 1, true);
    y += fh;

    // Fenstertitel = Zustand (wird von Bildschirmlesern beim Oeffnen vorgelesen)
    wchar_t title[320];
    swprintf_s(title, _countof(title), L"%ls – %ls. %ls", kTitle, g_fs.head, g_fs.reason);
    SetWindowTextW(g_flyout, title);
    PlaceFlyout(W, y);
}

void FlyoutUpdate() {
    if (!FlyoutVisible() || g_inMenu) return;
    FlyState n;
    BuildFlyState(n);
    if (memcmp(&n, &g_fs, sizeof n) == 0) return;   // nichts geaendert: nicht neu zeichnen (kein Flackern)
    g_fs = n;
    FlyoutLayout();
    RedrawWindow(g_flyout, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

void HideFlyout() {
    if (!FlyoutVisible()) return;
    KillTimer(g_flyout, kFlyTimer);
    ShowWindow(g_flyout, SW_HIDE);
    g_flyHiddenAt = GetTickCount64();
}

void ShowFlyout() {
    if (!g_flyout) return;
    GetCursorPos(&g_flyClick);
    // DPI des Monitors, auf dem das Flyout erscheint (kann vom Hauptfenster abweichen)
    UINT dx = 96, dy = 96;
    if (FAILED(GetDpiForMonitor(MonitorFromPoint(g_flyClick, MONITOR_DEFAULTTONEAREST), MDT_EFFECTIVE_DPI, &dx, &dy))) dx = 96;
    if (static_cast<int>(dx) != g_fdpi || !g_ffNormal) {
        g_fdpi = static_cast<int>(dx);
        CreateFlyoutFonts();   // die Schaltflaechen zeichnen selbst und verwenden diese Schriften direkt
    }
    Refresh();   // aktueller Zustand vom Dienst (ruft FlyoutUpdate nur bei sichtbarem Flyout)
    BuildFlyState(g_fs);
    FlyoutLayout();
    // Tastaturhinweise erst zeigen, wenn mit der Tastatur bedient wird
    SendMessageW(g_flyout, WM_CHANGEUISTATE, MAKEWPARAM(UIS_SET, UISF_HIDEFOCUS | UISF_HIDEACCEL), 0);
    ShowWindow(g_flyout, SW_SHOW);
    SetForegroundWindow(g_flyout);
    SetFocus(GetDlgItem(g_flyout, g_fs.actionCmd ? IDF_MAIN : IDF_MANAGE));
    SetTimer(g_flyout, kFlyTimer, 2000, nullptr);
}

void ToggleFlyout() {
    if (FlyoutVisible()) { HideFlyout(); return; }
    // Der Klick aufs Symbol hat das offene Flyout eben erst geschlossen (Fokusverlust) - nicht gleich wieder oeffnen.
    if (GetTickCount64() - g_flyHiddenAt < 500) return;
    ShowFlyout();
}

void OnFlyoutCommand(int id) {
    wchar_t req[64];
    switch (id) {
    case IDF_GEAR: {
        RECT r;
        GetWindowRect(GetDlgItem(g_flyout, IDF_GEAR), &r);
        const POINT pt = { r.right, r.bottom };
        TrayMenu(g_flyout, &pt);
        return;
    }
    case IDF_MAIN:
        switch (g_fs.actionCmd) {
        case 1: SendCommand(L"disconnect"); break;
        case 2: swprintf_s(req, _countof(req), L"connect\t%ls", g_fs.connectName); SendCommand(req); break;
        case 3: SendCommand(L"resume"); break;
        case 4: SendCommand(L"auto"); break;
        case 5: HideFlyout(); ShowMain(); break;
        default: break;
        }
        return;
    case IDF_TRUST:
        HideFlyout();
        ShowMain();
        PostMessageW(g_main, WM_COMMAND, MAKEWPARAM(IDC_TRUST, BN_CLICKED), 0);
        return;
    case IDF_P15:  SendCommand(L"pause\t15"); return;
    case IDF_P60:  SendCommand(L"pause\t60"); return;
    case IDF_P480: SendCommand(L"pause\t480"); return;
    case IDF_MANAGE:
        HideFlyout();
        ShowMain();
        return;
    default:
        break;
    }
    if (id >= IDF_TUN0 && id < IDF_TUN0 + g_fs.nTun) {
        const TunInfo& t = g_m.tun[g_fs.tunIdx[id - IDF_TUN0]];
        if (t.state == static_cast<int>(TState::Running)) SendCommand(L"disconnect");
        else { swprintf_s(req, _countof(req), L"connect\t%ls", t.name); SendCommand(req); }
    }
}

// Selbst gezeichnete Schaltflaechen. Hintergrund = Flaeche, auf der die Schaltflaeche liegt.
void DrawFlyButton(const DRAWITEMSTRUCT* d) {
    HDC dc = d->hDC;
    const RECT r = d->rcItem;
    const int id = static_cast<int>(d->CtlID);
    const bool pressed = (d->itemState & ODS_SELECTED) != 0;
    const bool focus = (d->itemState & ODS_FOCUS) && !(d->itemState & ODS_NOFOCUSRECT);
    const bool onSurface = id == IDF_TRUST || (id >= IDF_TUN0 && id < IDF_TUN0 + kFlyMaxTun);
    const COLORREF behind = id == IDF_MAIN ? g_fs.card : onSurface ? fc::Surface : fc::Bg;
    HBRUSH bb = CreateSolidBrush(behind);
    FillRect(dc, &r, bb);
    DeleteObject(bb);
    wchar_t text[160];
    GetWindowTextW(d->hwndItem, text, _countof(text));
    RECT tr = r;

    if (id == IDF_MAIN) {
        const COLORREF pill = pressed ? fc::Pressed : CardFg(g_fs.card);   // hell: weiss, dunkel: schwarz wie die App
        FillRound(dc, r, (r.bottom - r.top) / 2, pill, pill);
        DrawTextIn(dc, g_ffBold, g_fs.card, tr, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else if (id == IDF_P15 || id == IDF_P60 || id == IDF_P480) {
        FillRound(dc, r, (r.bottom - r.top) / 2, pressed ? fc::Pressed : fc::Surface, fc::Border);
        DrawTextIn(dc, g_ffNormal, fc::Text, tr, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else if (id == IDF_GEAR) {
        if (pressed) FillRound(dc, r, FS(6), fc::Pressed, fc::Pressed);
        DrawTextIn(dc, g_ffIcon, fc::Text, tr, L"\xE713", DT_CENTER | DT_VCENTER | DT_SINGLELINE);   // Zahnrad
    } else if (id == IDF_TRUST) {
        if (pressed) FillRound(dc, r, FS(6), fc::BlueSoft, fc::BlueSoft);
        tr.left += FS(6);
        DrawTextIn(dc, g_ffBold, fc::Blue, tr, text, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    } else if (id == IDF_MANAGE) {
        if (pressed) { HBRUSH pb = CreateSolidBrush(fc::Pressed); FillRect(dc, &r, pb); DeleteObject(pb); }
        DrawTextIn(dc, g_ffBold, fc::Blue, tr, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else if (id >= IDF_TUN0 && id < IDF_TUN0 + g_fs.nTun) {
        const TunInfo& t = g_m.tun[g_fs.tunIdx[id - IDF_TUN0]];
        const bool on = t.state == static_cast<int>(TState::Running);
        if (pressed) { HBRUSH pb = CreateSolidBrush(fc::Pressed); FillRect(dc, &r, pb); DeleteObject(pb); }
        HPEN lp = CreatePen(PS_SOLID, 1, fc::Divider);   // Trennlinie oben
        HGDIOBJ op = SelectObject(dc, lp);
        MoveToEx(dc, r.left, r.top, nullptr);
        LineTo(dc, r.right, r.top);
        SelectObject(dc, op);
        DeleteObject(lp);
        const int midY = (r.top + r.bottom) / 2;
        FillDot(dc, r.left + FS(17), midY, FS(4), on ? fc::Blue : fc::GrayDot);
        RECT nr = { r.left + FS(32), r.top, r.right - FS(110), r.bottom };
        DrawTextIn(dc, on ? g_ffBold : g_ffNormal, fc::Text, nr, t.name, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        RECT sr = { r.right - FS(110), r.top, r.right - FS(14), r.bottom };
        DrawTextIn(dc, g_ffSmall, on ? fc::Blue : fc::Text2, sr, on ? T(L"verbunden") : StateText(t.state),
                   DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    }
    if (focus) {
        RECT fr = r;
        InflateRect(&fr, -FS(2), -FS(2));
        DrawFocusRect(dc, &fr);
    }
}

void PaintFlyout(HDC dc, const RECT& client) {
    HBRUSH bg = CreateSolidBrush(fc::Bg);
    FillRect(dc, &client, bg);
    DeleteObject(bg);
    const int pad = FS(16);

    // Kopfzeile
    FillDot(dc, pad + FS(6), pad + FS(16), FS(6), g_fs.card);
    RECT hr = { pad + FS(20), pad, client.right - pad - FS(40), pad + FS(32) };
    DrawTextIn(dc, g_ffBold, fc::Text, hr, kTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Status-Karte
    FillRound(dc, g_rcCard, FS(14), g_fs.card, g_fs.card);
    const int cp = FS(16);
    int y = g_rcCard.top + cp;
    const COLORREF fg = CardFg(g_fs.card);
    DrawShield(dc, g_rcCard.left + cp, y + FS(3), FS(24), fg);
    RECT r = { g_rcCard.left + cp + FS(34), y, g_rcCard.right - cp, y + FS(30) };
    DrawTextIn(dc, g_ffHead, fg, r, g_fs.head, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    y += FS(30) + FS(6);
    if (g_fs.reason[0]) {
        const int h = TextHeight(g_ffNormal, g_rcCard.right - g_rcCard.left - 2 * cp, g_fs.reason);
        r = { g_rcCard.left + cp, y, g_rcCard.right - cp, y + h };
        DrawTextIn(dc, g_ffNormal, fg, r, g_fs.reason, DT_LEFT | DT_WORDBREAK);
        y += h;
    }
    if (g_fs.stats[0]) {
        y += FS(8);
        r = { g_rcCard.left + cp, y, g_rcCard.right - cp, y + FS(18) };
        DrawTextIn(dc, g_ffSmall, fg, r, g_fs.stats, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }

    // Aktuelles Netz
    if (!IsRectEmpty(&g_rcNet)) {
        FillRound(dc, g_rcNet, FS(10), fc::Surface, fc::Border);
        const int np = FS(14);
        y = g_rcNet.top + FS(12);
        r = { g_rcNet.left + np, y, g_rcNet.right - np - FS(90), y + FS(20) };
        DrawTextIn(dc, g_ffBold, fc::Text, r, g_fs.netTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        r = { g_rcNet.right - np - FS(90), y, g_rcNet.right - np, y + FS(20) };
        DrawTextIn(dc, g_ffSmall, fc::Text2, r, g_fs.netConn, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        if (g_fs.netSub[0]) {
            y += FS(24);
            r = { g_rcNet.left + np, y, g_rcNet.right - np, y + FS(18) };
            DrawTextIn(dc, g_ffNormal, fc::Text2, r, g_fs.netSub, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
    }

    // Tunnel
    if (!IsRectEmpty(&g_rcTun)) {
        FillRound(dc, g_rcTun, FS(10), fc::Surface, fc::Border);
        r = { g_rcTun.left + FS(14), g_rcTun.top, g_rcTun.right - FS(14), g_rcTun.top + FS(30) };
        DrawTextIn(dc, g_ffSmall, fc::Text2, r, T(L"Tunnel"), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        if (g_fs.nTun == 0) {
            r = { g_rcTun.left + FS(14), g_rcTun.top + FS(30), g_rcTun.right - FS(14), g_rcTun.bottom };
            DrawTextIn(dc, g_ffNormal, fc::Text2, r, T(L"Noch kein Tunnel – im Verwaltungsfenster importieren."),
                       DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
    }

    // Pausieren
    if (!IsRectEmpty(&g_rcPause)) {
        r = { g_rcPause.left, g_rcPause.top, g_rcPause.left + FS(150), g_rcPause.bottom };
        DrawTextIn(dc, g_ffNormal, fc::Text2, r, T(L"Automatik pausieren"), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    // Trennlinie ueber der Fusszeile
    RECT line = { 0, g_rcFoot.top, client.right, g_rcFoot.top + 1 };
    HBRUSH lb = CreateSolidBrush(fc::Border);
    FillRect(dc, &line, lb);
    DeleteObject(lb);
}

LRESULT CALLBACK FlyoutProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_ACTIVATE:
        if (LOWORD(wp) == WA_INACTIVE) { HideFlyout(); return 0; }   // Klick daneben oder anderes Fenster
        break;
    case WM_ERASEBKGND:
        return 1;   // WM_PAINT deckt alles ab
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        // Doppelt gepuffert: erst in ein Speicherbild, dann in einem Schritt auf den Schirm
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
        HGDIOBJ ob = SelectObject(mem, bmp);
        PaintFlyout(mem, rc);
        BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, ob);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_DRAWITEM:
        DrawFlyButton(reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_COMMAND:
        if (lp == 0 && HIWORD(wp) == 0 && LOWORD(wp) >= ID_TRAY_OPEN) {   // Menue des Zahnrads
            HideFlyout();
            OnTrayCommand(LOWORD(wp));
            return 0;
        }
        if (LOWORD(wp) == IDCANCEL) { HideFlyout(); return 0; }          // Esc
        if (LOWORD(wp) == IDOK) {                                         // Enter: fokussierte Schaltflaeche
            HWND f = GetFocus();
            if (f && IsChild(hwnd, f)) SendMessageW(f, BM_CLICK, 0, 0);
            return 0;
        }
        if (HIWORD(wp) == BN_CLICKED) OnFlyoutCommand(LOWORD(wp));
        return 0;
    case WM_TIMER:
        if (wp == kFlyTimer) Refresh();
        return 0;
    case WM_DPICHANGED:
        HideFlyout();   // Monitorwechsel waehrend offen: beim naechsten Oeffnen neu berechnet
        return 0;
    case WM_CLOSE:
        HideFlyout();
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

bool CreateFlyout() {
    // Eigentuemer = Hauptfenster: kein eigener Taskleisteneintrag, wird mit ihm zerstoert.
    g_flyout = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, kFlyoutClass, kTitle, WS_POPUP | WS_CLIPCHILDREN,
                               0, 0, 100, 100, g_main, nullptr, g_inst, nullptr);
    if (!g_flyout) return false;
    // Windows 11: abgerundete Ecken und feiner Rahmen (aeltere Versionen ignorieren das)
    const DWORD corner = 2;                                  // DWMWCP_ROUND
    DwmSetWindowAttribute(g_flyout, 33, &corner, sizeof corner);   // DWMWA_WINDOW_CORNER_PREFERENCE
    const COLORREF border = fc::Border;
    DwmSetWindowAttribute(g_flyout, 34, &border, sizeof border);   // DWMWA_BORDER_COLOR
    // Erzeugungsreihenfolge = Tab-Reihenfolge = Reihenfolge auf dem Schirm
    auto make = [](int id, const wchar_t* text) {
        CreateWindowExW(0, WC_BUTTONW, text, WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 0, 0, g_flyout,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), g_inst, nullptr);
    };
    make(IDF_GEAR, T(L"Einstellungen und mehr"));
    make(IDF_MAIN, L"");
    make(IDF_TRUST, T(L"Als vertraut speichern …"));
    for (int i = 0; i < kFlyMaxTun; ++i) make(IDF_TUN0 + i, L"");
    make(IDF_P15, L"15 min");
    make(IDF_P60, L"1 h");
    make(IDF_P480, L"8 h");
    make(IDF_MANAGE, T(L"Regeln und Tunnel verwalten …"));
    return true;
}

// =====================================================================================
// Verwaltungsfenster (Layout C): Navigation links, Seiten Tunnel / Regeln / Verhalten
// =====================================================================================
//
// Aufbau wie die Windows-11-Einstellungen: links eine Status-Kachel und die Navigation, rechts die
// Seite. Regeln werden direkt im Fenster bearbeitet (Liste + Formular statt Dialog); jede Eingabe
// wird sofort geprueft. Uebernommen wird erst mit "Übernehmen (Admin)" (UAC), "Verwerfen" setzt
// auf den Stand des Dienstes zurueck.
//
// Flaechen, Ueberschriften und Karten zeichnet WM_PAINT (doppelt gepuffert). Bedienelemente sind
// Standard-Steuerelemente; Navigation und Regelliste zeichnen sich selbst (BS_OWNERDRAW bzw.
// LBS_OWNERDRAWFIXED) und bleiben damit fuer Tastatur und Bildschirmleser normale Elemente.

constexpr int kNavW = 240;   // Breite der Navigation in DIP

enum : int {
    IDC_NAV_TUN = 500, IDC_NAV_RULES, IDC_NAV_OPTS, IDC_NAV_LOG, IDC_DISCARD, IDC_LOG, IDC_LOGTEXT, IDC_LOG_OPEN,
    IDC_L_NAME = 360, IDC_L_TYPE, IDC_L_SSID, IDC_L_BSSID, IDC_L_MAC, IDC_L_DNS, IDC_L_TUNNEL,
};

bool    g_built;              // Steuerelemente erzeugt (WM_SIZE vorher ignorieren)
int     g_ruleSel = -1;       // gewaehlte Regel in g_edit
bool    g_filling;            // Felder werden gerade programmgesteuert gesetzt (EN_CHANGE ignorieren)
wchar_t g_ruleErr[320];       // Pruefergebnis der gewaehlten Regel; leer = gueltig
HFONT   g_fontBold, g_fontHead, g_fontSmall;
HBRUSH  g_brBg, g_brSurface;
// Flaechen in Client-Koordinaten (Layout setzt sie, WM_PAINT zeichnet sie)
RECT    g_rcTile, g_rcHead, g_rcDefCard, g_rcListCard, g_rcDetail, g_rcOptCard, g_rcNetCard, g_rcBar, g_rcLogCard;

// ---- Protokoll: Eintraege des Dienstes aus dem Windows-Ereignisprotokoll (Anwendung, Quelle WgAutoSwitch).
// Gelesen wird nur, solange die Seite offen ist, und nur, wenn das Protokoll neue Eintraege hat.
constexpr int kLogMax = 100;
struct LogEntry {
    FILETIME time;
    WORD     type;          // EVENTLOG_INFORMATION_TYPE, _WARNING_TYPE, _ERROR_TYPE
    wchar_t  text[800];
};
LogEntry* g_log;            // erst beim ersten Oeffnen der Seite angelegt
int       g_logN;
DWORD     g_logStamp = 0xFFFFFFFF;   // neueste Satznummer beim letzten Lesen

void CreateMainFonts() {
    HFONT* all[] = { &g_fontBold, &g_fontHead, &g_fontSmall };
    for (HFONT* f : all) if (*f) { DeleteObject(*f); *f = nullptr; }
    NONCLIENTMETRICSW ncm;
    ZeroMemory(&ncm, sizeof ncm);
    ncm.cbSize = sizeof ncm;
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0, static_cast<UINT>(g_dpi));
    LOGFONTW lf = ncm.lfMessageFont;
    const LONG base = lf.lfHeight;
    lf.lfWeight = FW_SEMIBOLD;
    g_fontBold = CreateFontIndirectW(&lf);
    lf.lfHeight = MulDiv(base, 22, 12);
    g_fontHead = CreateFontIndirectW(&lf);
    lf.lfHeight = MulDiv(base, 11, 12);
    lf.lfWeight = FW_NORMAL;
    g_fontSmall = CreateFontIndirectW(&lf);
    if (!g_brBg) g_brBg = CreateSolidBrush(fc::Bg);
    if (!g_brSurface) g_brSurface = CreateSolidBrush(fc::Surface);
}

void SetupColumns() {
    static const wchar_t* const tunCols[] = { T(L"Tunnel"), T(L"Status"), T(L"Empfangen"), T(L"Gesendet"), T(L"Verwendung") };
    static const int tunW[] = { 150, 110, 100, 100, 230 };
    SetColumns(Item(IDC_TUNLIST), tunCols, tunW, 5);
}

// Text nur setzen, wenn er sich aendert: sonst springt die Schreibmarke und es flackert.
void SetTextIfChanged(HWND h, const wchar_t* text) {
    wchar_t cur[512];
    GetWindowTextW(h, cur, _countof(cur));
    if (wcscmp(cur, text) != 0) SetWindowTextW(h, text);
}

// Auswahlliste mit Tunnelnamen fuellen (installierte + in der Konfiguration genannte). Neu befuellt
// wird nur, wenn sich die Namen geaendert haben - eine offene Liste schliesst sich sonst alle 2 s.
void FillTunnelChoices(HWND combo, const Config& cfg, bool withNone, const wchar_t* selected) {
    KnownTunnels names;
    names.n = 0;
    for (int i = 0; i < g_m.nTun; ++i)
        if (g_m.tun[i].state != static_cast<int>(TState::Missing) && names.n < kMaxKnown) StrCopy(names.names[names.n++], kNameLen, g_m.tun[i].name);
    for (int i = 0; i < cfg.tunnelCount; ++i)
        if (FindKnown(names, cfg.tunnels[i]) < 0 && names.n < kMaxKnown) StrCopy(names.names[names.n++], kNameLen, cfg.tunnels[i]);
    const int first = withNone ? 1 : 0;
    bool same = static_cast<int>(SendMessageW(combo, CB_GETCOUNT, 0, 0)) == names.n + first;
    wchar_t item[kNameLen + 64];
    for (int i = 0; i < names.n && same; ++i) {
        if (SendMessageW(combo, CB_GETLBTEXTLEN, static_cast<WPARAM>(i + first), 0) >= static_cast<LRESULT>(_countof(item))) { same = false; break; }
        SendMessageW(combo, CB_GETLBTEXT, static_cast<WPARAM>(i + first), reinterpret_cast<LPARAM>(item));
        same = wcscmp(item, names.names[i]) == 0;
    }
    if (!same) {
        SendMessageW(combo, CB_RESETCONTENT, 0, 0);
        if (withNone) SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(T(L"Kein Tunnel (vertrautes Netz)")));
        for (int i = 0; i < names.n; ++i) SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(names.names[i]));
    }
    int sel = withNone ? 0 : -1;
    if (selected && selected[0])
        for (int i = 0; i < names.n; ++i) if (StrIEq(names.names[i], selected)) sel = i + first;
    if (SendMessageW(combo, CB_GETCURSEL, 0, 0) != sel) SendMessageW(combo, CB_SETCURSEL, static_cast<WPARAM>(sel), 0);
}

// Wartezeit nach Netzwechsel (intern debounce_ms) als Sekunden anzeigen: 2500 -> "2,5" (Deutsch) bzw. "2.5".
void FormatSeconds(unsigned ms, wchar_t* out, size_t cap) {
    const wchar_t sep = CurrentLanguage() == Lang::De ? L',' : L'.';
    unsigned frac = ms % 1000, digits = 3;
    while (frac && frac % 10 == 0) { frac /= 10; --digits; }   // 2500 -> 5 (eine Stelle), 2550 -> 55
    if (frac) swprintf_s(out, cap, L"%u%lc%0*u", ms / 1000, sep, static_cast<int>(digits), frac);
    else swprintf_s(out, cap, L"%u", ms / 1000);
}

// "2,5", "2.5", "3" -> Millisekunden. Hoechstens drei Nachkommastellen, sonst false.
bool ParseSeconds(const wchar_t* s, unsigned& ms) {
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

const IfKind kKinds[4] = { IfKind::Ethernet, IfKind::Wifi, IfKind::Mobile, IfKind::Other };

// Liest die Regel-Felder (gleiche IDs im Fenster) nach out. Rueckgabe: Fehlertext oder nullptr.
// cfg erhaelt neu gewaehlte Tunnelnamen; editIndex = eigene Position (Namensvergleich).
const wchar_t* ReadRuleFields(HWND h, Config& cfg, int editIndex, Rule& out) {
    Rule r;
    ZeroBytes(&r, sizeof r);
    wchar_t v[kDnsLen];
    if (!GetText(GetDlgItem(h, IDC_F_NAME), v, kRuleLen) || !IsValidRuleName(v)) return T(L"Name: 1–47 Zeichen aus A–Z, a–z, 0–9, _ . -");
    for (int i = 0; i < cfg.ruleCount; ++i)
        if (i != editIndex && StrIEq(cfg.rules[i].name, v)) return T(L"Es gibt bereits eine Regel mit diesem Namen.");
    StrCopy(r.name, kRuleLen, v);
    const LRESULT type = SendMessageW(GetDlgItem(h, IDC_F_TYPE), CB_GETCURSEL, 0, 0);
    if (type >= 1 && type <= 4) { r.hasKind = true; r.kind = kKinds[type - 1]; }
    if (GetText(GetDlgItem(h, IDC_F_SSID), v, kDnsLen)) {
        const int utf8 = WideCharToMultiByte(CP_UTF8, 0, v, -1, nullptr, 0, nullptr, nullptr);
        if (utf8 - 1 > 32 || wcschr(v, L'"')) return T(L"SSID: höchstens 32 Byte, ohne Anführungszeichen.");
        r.hasSsid = true;
        StrCopy(r.ssid, kSsidLen, v);
    }
    if (GetText(GetDlgItem(h, IDC_F_BSSID), v, kDnsLen)) {
        if (!ParseMac(v, r.bssid) || MacIsZero(r.bssid)) return T(L"BSSID: Format aa:bb:cc:dd:ee:ff");
        r.hasBssid = true;
    }
    if (GetText(GetDlgItem(h, IDC_F_MAC), v, kDnsLen)) {
        if (!ParseMac(v, r.gwMac) || MacIsZero(r.gwMac)) return T(L"Gateway-MAC: Format aa:bb:cc:dd:ee:ff");
        r.hasMac = true;
    }
    if (GetText(GetDlgItem(h, IDC_F_DNS), v, kDnsLen)) {
        if (!IsValidDnsSuffix(v)) return T(L"DNS-Suffix: nur A–Z, a–z, 0–9, Punkt und Bindestrich.");
        r.hasDns = true;
        StrCopy(r.dnsSuffix, kDnsLen, v);
    }
    const LRESULT sel = SendMessageW(GetDlgItem(h, IDC_F_TUNNEL), CB_GETCURSEL, 0, 0);
    if (sel <= 0) {
        r.tunnel = kNoTunnel;
    } else {
        wchar_t name[kNameLen];
        if (SendMessageW(GetDlgItem(h, IDC_F_TUNNEL), CB_GETLBTEXTLEN, static_cast<WPARAM>(sel), 0) >= kNameLen) return T(L"Zu viele Tunnel.");
        SendMessageW(GetDlgItem(h, IDC_F_TUNNEL), CB_GETLBTEXT, static_cast<WPARAM>(sel), reinterpret_cast<LPARAM>(name));
        r.tunnel = AddTunnel(cfg, name);
        if (r.tunnel < 0) return T(L"Zu viele Tunnel.");
    }
    if (!RuleStrongEnough(r))
        return r.tunnel == kNoTunnel
                   ? T(L"Ein vertrautes Netz (kein Tunnel) braucht die Gateway-MAC und zusätzlich DNS-Suffix, SSID oder BSSID. Ein WLAN-Name allein kann von jedem nachgeahmt werden.")
                   : T(L"Bitte mindestens ein Merkmal angeben.");
    out = r;
    return nullptr;
}

// Prueft eine gespeicherte Regel (fuer "Übernehmen"): gleiche Regeln wie das Formular.
bool RuleValid(const Config& c, int i) {
    if (!IsValidRuleName(c.rules[i].name) || !RuleStrongEnough(c.rules[i])) return false;
    for (int k = 0; k < c.ruleCount; ++k)
        if (k != i && StrIEq(c.rules[k].name, c.rules[i].name)) return false;
    return true;
}

// Eindeutiger Name: bei Kollision -2, -3, ... anhaengen.
void MakeUniqueName(Rule& r, const Config& c) {
    if (!r.name[0]) StrCopy(r.name, kRuleLen, L"regel");
    wchar_t base[kRuleLen];
    StrCopy(base, kRuleLen, r.name);
    for (int n = 2; n < 100; ++n) {
        bool taken = false;
        for (int i = 0; i < c.ruleCount && !taken; ++i) taken = StrIEq(c.rules[i].name, r.name);
        if (!taken) return;
        wchar_t suffix[8];
        swprintf_s(suffix, _countof(suffix), L"-%d", n);
        base[kRuleLen - 1 - StrLen(suffix)] = 0;   // Platz fuer die Endung
        swprintf_s(r.name, kRuleLen, L"%ls%ls", base, suffix);
    }
}

// Neueste Satznummer des Anwendungsprotokolls (aendert sich bei jedem neuen Eintrag) - billig.
DWORD LogNewestRecord() {
    HANDLE h = OpenEventLogW(nullptr, L"Application");
    if (!h) return 0;
    DWORD oldest = 0, count = 0;
    GetOldestEventLogRecord(h, &oldest);
    GetNumberOfEventLogRecords(h, &count);
    CloseEventLog(h);
    return oldest + count;
}

// Liest die neuesten kLogMax Eintraege der Quelle WgAutoSwitch (rueckwaerts, hoechstens 20000 Saetze).
void ReadServiceLog() {
    if (!g_log) g_log = static_cast<LogEntry*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(LogEntry) * kLogMax));
    if (!g_log) return;
    g_logN = 0;
    HANDLE h = OpenEventLogW(nullptr, L"Application");
    if (!h) return;
    DWORD cap = 64 * 1024;
    BYTE* buf = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), 0, cap));
    int scanned = 0;
    while (buf && g_logN < kLogMax && scanned < 20000) {
        DWORD read = 0, needed = 0;
        if (!ReadEventLogW(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_BACKWARDS_READ, 0, buf, cap, &read, &needed)) {
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed > 1024 * 1024) break;
            BYTE* bigger = static_cast<BYTE*>(HeapReAlloc(GetProcessHeap(), 0, buf, needed));
            if (!bigger) break;
            buf = bigger;
            cap = needed;
            continue;
        }
        for (DWORD off = 0; off + sizeof(EVENTLOGRECORD) <= read && g_logN < kLogMax; ++scanned) {
            const EVENTLOGRECORD* r = reinterpret_cast<const EVENTLOGRECORD*>(buf + off);
            if (r->Length < sizeof(EVENTLOGRECORD) || off + r->Length > read) { off = read; break; }
            const wchar_t* source = reinterpret_cast<const wchar_t*>(buf + off + sizeof(EVENTLOGRECORD));
            if (StrIEq(source, L"WgAutoSwitch") && r->NumStrings >= 1 && r->StringOffset < r->Length) {
                LogEntry& e = g_log[g_logN++];
                // TimeGenerated: Sekunden seit 1970 (UTC) -> FILETIME
                const ULONGLONG ft = (static_cast<ULONGLONG>(r->TimeGenerated) + 11644473600ull) * 10000000ull;
                e.time.dwLowDateTime = static_cast<DWORD>(ft);
                e.time.dwHighDateTime = static_cast<DWORD>(ft >> 32);
                e.type = r->EventType;
                // Der Dienst schreibt den ganzen Text als einzigen Einfuegestring (%1), siehe wgas_msg.mc.
                const wchar_t* text = reinterpret_cast<const wchar_t*>(buf + off + r->StringOffset);
                const size_t maxChars = (r->Length - r->StringOffset) / sizeof(wchar_t);
                size_t n = 0;
                while (n < maxChars && n < _countof(e.text) - 1 && text[n]) { e.text[n] = text[n]; ++n; }
                e.text[n] = 0;
            }
            off += r->Length;
        }
    }
    if (buf) HeapFree(GetProcessHeap(), 0, buf);
    CloseEventLog(h);
}

void FormatLogTime(const FILETIME& ft, wchar_t* out, int cap) {
    FILETIME local;
    SYSTEMTIME st;
    FileTimeToLocalFileTime(&ft, &local);
    FileTimeToSystemTime(&local, &st);
    wchar_t d[32] = L"", t[32] = L"";
    GetDateFormatEx(LOCALE_NAME_USER_DEFAULT, DATE_SHORTDATE, &st, nullptr, d, _countof(d), nullptr);
    GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, 0, &st, nullptr, t, _countof(t));
    swprintf_s(out, static_cast<size_t>(cap), L"%ls %ls", d, t);
}

const wchar_t* LogTypeName(WORD type) {
    return type == EVENTLOG_ERROR_TYPE ? T(L"Fehler") : type == EVENTLOG_WARNING_TYPE ? T(L"Warnung") : T(L"Info");
}

void ShowLogDetail() {
    const int i = SelectedIndex(IDC_LOG);
    wchar_t text[900] = L"";
    if (i >= 0 && i < g_logN) {
        wchar_t when[64];
        FormatLogTime(g_log[i].time, when, _countof(when));
        swprintf_s(text, _countof(text), L"%ls  ·  %ls\r\n%ls", when, LogTypeName(g_log[i].type), g_log[i].text);
    } else {
        StrCopy(text, _countof(text), g_logN ? T(L"Eintrag auswählen, um den ganzen Text zu sehen.")
                                             : T(L"Noch keine Einträge. Der Dienst schreibt nur Zustandswechsel ins Protokoll."));
    }
    SetTextIfChanged(Item(IDC_LOGTEXT), text);
}

// Liste neu fuellen, wenn das Protokoll neue Eintraege hat (oder force).
void FillLog(bool force) {
    const DWORD stamp = LogNewestRecord();
    if (!force && stamp == g_logStamp) return;
    g_logStamp = stamp;
    ReadServiceLog();
    HWND lv = Item(IDC_LOG);
    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    EnsureRows(lv, g_logN);
    for (int i = 0; i < g_logN; ++i) {
        wchar_t when[64];
        FormatLogTime(g_log[i].time, when, _countof(when));
        SetCell(lv, i, 0, when);
        SetCell(lv, i, 1, LogTypeName(g_log[i].type));
        SetCell(lv, i, 2, g_log[i].text);
    }
    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(lv, nullptr, TRUE);
    ShowLogDetail();
}

// ---- Seiten, Sichtbarkeit

const int kTunnelIds[] = { IDC_STATUS, IDC_INSTALL, IDC_TUNLIST, IDC_CONNECT, IDC_DISCONNECT, IDC_AUTO,
                           IDC_IMPORT, IDC_CLIP, IDC_EDIT, IDC_REMOVE };
const int kRuleIds[] = { IDC_DEFLBL, IDC_DEFAULT, IDC_RULES, IDC_RNEW, IDC_TRUST, IDC_RUP, IDC_RDOWN };
const int kDetailIds[] = { IDC_RDEL, IDC_L_NAME, IDC_F_NAME, IDC_L_TYPE, IDC_F_TYPE, IDC_L_SSID, IDC_F_SSID,
                           IDC_L_BSSID, IDC_F_BSSID, IDC_L_MAC, IDC_F_MAC, IDC_L_DNS, IDC_F_DNS, IDC_L_TUNNEL, IDC_F_TUNNEL };
const int kOptIds[] = { IDC_NONET, IDC_CAPTIVE, IDC_DEBLBL, IDC_DEBOUNCE, IDC_NETINFO };
const int kBarIds[] = { IDC_DISCARD, IDC_APPLY };
const int kLogIds[] = { IDC_LOG, IDC_LOGTEXT, IDC_LOG_OPEN };

// Steuerelemente, die auf einer weissen Karte liegen (Hintergrund fuer WM_CTLCOLORSTATIC)
bool OnCard(int id) {
    if (id == IDC_DEFLBL || id == IDC_DEFAULT || id == IDC_F_HINT || id == IDC_LOGTEXT) return true;
    for (int k : kDetailIds) if (k == id) return true;
    for (int k : kOptIds) if (k == id) return true;
    return false;
}

void UpdateButtons();
void LoadRuleFields(bool force);

void ShowPage(int page) {
    g_page = page;
    for (int id : kTunnelIds) ShowWindow(Item(id), page == 0 ? SW_SHOW : SW_HIDE);
    for (int id : kRuleIds) ShowWindow(Item(id), page == 1 ? SW_SHOW : SW_HIDE);
    const bool detail = page == 1 && g_ruleSel >= 0 && g_ruleSel < g_edit.ruleCount;
    for (int id : kDetailIds) ShowWindow(Item(id), detail ? SW_SHOW : SW_HIDE);
    ShowWindow(Item(IDC_F_HINT), page == 1 ? SW_SHOW : SW_HIDE);
    for (int id : kOptIds) ShowWindow(Item(id), page == 2 ? SW_SHOW : SW_HIDE);
    for (int id : kBarIds) ShowWindow(Item(id), page == 1 || page == 2 ? SW_SHOW : SW_HIDE);
    for (int id : kLogIds) ShowWindow(Item(id), page == 3 ? SW_SHOW : SW_HIDE);
    if (page == 3) FillLog(true);
    UpdateButtons();   // u. a. "Dienst installieren" nur auf der Tunnel-Seite
    RedrawWindow(g_main, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

// ---- Inhalt

void FillTunnels() {
    HWND lv = Item(IDC_TUNLIST);
    EnsureRows(lv, g_m.nTun);
    for (int i = 0; i < g_m.nTun; ++i) {
        const TunInfo& t = g_m.tun[i];
        wchar_t rx[32] = L"", tx[32] = L"", use[256] = L"";
        if (t.state == static_cast<int>(TState::Running)) { FormatBytes(t.rx, rx, _countof(rx)); FormatBytes(t.tx, tx, _countof(tx)); }
        const Config& c = g_m.cfg;
        if (c.defaultTunnel >= 0 && StrIEq(c.tunnels[c.defaultTunnel], t.name)) Appendf(use, _countof(use), T(L"Standard (unbekannte Netze)"));
        for (int r = 0; r < c.ruleCount; ++r)
            if (c.rules[r].tunnel >= 0 && StrIEq(c.tunnels[c.rules[r].tunnel], t.name))
                Appendf(use, _countof(use), T(L"%lsRegel %ls"), use[0] ? L", " : L"", c.rules[r].name);
        SetCell(lv, i, 0, t.name);
        SetCell(lv, i, 1, StateText(t.state));
        SetCell(lv, i, 2, rx);
        SetCell(lv, i, 3, tx);
        SetCell(lv, i, 4, use);
    }
}

// Regelliste: Eintraege nur aendern, wo sich der Name geaendert hat (kein Flackern, Auswahl bleibt).
void FillRules() {
    HWND lb = Item(IDC_RULES);
    int have = static_cast<int>(SendMessageW(lb, LB_GETCOUNT, 0, 0));
    while (have > g_edit.ruleCount) SendMessageW(lb, LB_DELETESTRING, static_cast<WPARAM>(--have), 0);
    for (int i = 0; i < g_edit.ruleCount; ++i) {
        wchar_t cur[kRuleLen + 8] = L"";
        if (i < have && SendMessageW(lb, LB_GETTEXTLEN, static_cast<WPARAM>(i), 0) < static_cast<LRESULT>(_countof(cur)))
            SendMessageW(lb, LB_GETTEXT, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(cur));
        if (i < have && wcscmp(cur, g_edit.rules[i].name) == 0) continue;
        if (i < have) SendMessageW(lb, LB_DELETESTRING, static_cast<WPARAM>(i), 0);
        SendMessageW(lb, LB_INSERTSTRING, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(g_edit.rules[i].name));
        if (i >= have) ++have;
    }
    if (g_ruleSel >= g_edit.ruleCount) g_ruleSel = g_edit.ruleCount - 1;
    if (g_ruleSel < 0 && g_edit.ruleCount > 0) g_ruleSel = 0;
    if (SendMessageW(lb, LB_GETCURSEL, 0, 0) != g_ruleSel) SendMessageW(lb, LB_SETCURSEL, static_cast<WPARAM>(g_ruleSel), 0);
    InvalidateRect(lb, nullptr, FALSE);   // Untertitel ("trifft jetzt zu") kann sich geaendert haben
}

void FillOptions() {
    const wchar_t* def = g_edit.defaultTunnel >= 0 ? g_edit.tunnels[g_edit.defaultTunnel] : L"";
    FillTunnelChoices(Item(IDC_DEFAULT), g_edit, false, def);
    SendMessageW(Item(IDC_NONET), BM_SETCHECK, g_edit.noNetworkOn ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(Item(IDC_CAPTIVE), BM_SETCHECK, g_edit.captiveWait ? BST_CHECKED : BST_UNCHECKED, 0);
    wchar_t v[16];
    FormatSeconds(g_edit.debounceMs, v, _countof(v));
    g_filling = true;
    SetTextIfChanged(Item(IDC_DEBOUNCE), v);
    g_filling = false;
}

void ShowRuleHint() {
    SetTextIfChanged(Item(IDC_F_HINT),
                     g_ruleErr[0] ? g_ruleErr
                     : (g_ruleSel >= 0 ? T(L"Alle ausgefüllten Merkmale müssen passen. Ein vertrautes Netz (kein Tunnel) braucht die Gateway-MAC und zusätzlich DNS-Suffix, SSID oder BSSID; die BSSID bindet an einen einzelnen Access Point.")
                                       : T(L"Regel links auswählen oder neu anlegen.")));
    InvalidateRect(Item(IDC_F_HINT), nullptr, TRUE);   // Farbe (Fehler orange) kann wechseln
}

// Felder der gewaehlten Regel setzen. force = auch wenn der Benutzer gerade bearbeitet.
void LoadRuleFields(bool force) {
    if (g_dirty && !force) return;
    const bool has = g_ruleSel >= 0 && g_ruleSel < g_edit.ruleCount;
    if (g_page == 1)
        for (int id : kDetailIds) ShowWindow(Item(id), has ? SW_SHOW : SW_HIDE);
    g_filling = true;
    if (has) {
        const Rule& r = g_edit.rules[g_ruleSel];
        wchar_t mac[24];
        SetTextIfChanged(Item(IDC_F_NAME), r.name);
        HWND type = Item(IDC_F_TYPE);
        int typeSel = 0;
        if (r.hasKind) for (int i = 0; i < 4; ++i) if (kKinds[i] == r.kind) typeSel = i + 1;
        if (SendMessageW(type, CB_GETCURSEL, 0, 0) != typeSel) SendMessageW(type, CB_SETCURSEL, static_cast<WPARAM>(typeSel), 0);
        SetTextIfChanged(Item(IDC_F_SSID), r.hasSsid ? r.ssid : L"");
        mac[0] = 0;
        if (r.hasBssid) MacToStr(r.bssid, mac, _countof(mac));
        SetTextIfChanged(Item(IDC_F_BSSID), mac);
        mac[0] = 0;
        if (r.hasMac) MacToStr(r.gwMac, mac, _countof(mac));
        SetTextIfChanged(Item(IDC_F_MAC), mac);
        SetTextIfChanged(Item(IDC_F_DNS), r.hasDns ? r.dnsSuffix : L"");
        FillTunnelChoices(Item(IDC_F_TUNNEL), g_edit, true, r.tunnel >= 0 ? g_edit.tunnels[r.tunnel] : nullptr);
        // gespeicherte Regel pruefen (eine neue, leere Regel zeigt gleich, was fehlt)
        Rule tmp;
        const wchar_t* err = ReadRuleFields(g_main, g_edit, g_ruleSel, tmp);
        StrCopy(g_ruleErr, _countof(g_ruleErr), err ? err : L"");
    } else {
        g_ruleErr[0] = 0;
    }
    g_filling = false;
    ShowRuleHint();
    InvalidateRect(g_main, &g_rcDetail, FALSE);   // Titel der Karte
}

void UpdateButtons() {
    const int t = SelectedIndex(IDC_TUNLIST);
    const bool conn = g_m.connected;
    const bool sel = t >= 0 && t < g_m.nTun;
    const bool selRunning = sel && g_m.tun[t].state == static_cast<int>(TState::Running);
    EnableWindow(Item(IDC_CONNECT), conn && sel && !selRunning && g_m.tun[t].state != static_cast<int>(TState::Missing));
    EnableWindow(Item(IDC_DISCONNECT), conn && AnyRunning());
    EnableWindow(Item(IDC_AUTO), conn && !StrEq(g_m.mode, L"auto"));
    SetTextIfChanged(Item(IDC_AUTO), StrEq(g_m.mode, L"paused") ? T(L"Pause beenden") : T(L"Automatik"));
    EnableWindow(Item(IDC_EDIT), sel);
    EnableWindow(Item(IDC_REMOVE), sel);
    const int r = g_ruleSel;
    const bool full = g_edit.ruleCount >= kMaxRules;
    EnableWindow(Item(IDC_RUP), r > 0);
    EnableWindow(Item(IDC_RDOWN), r >= 0 && r + 1 < g_edit.ruleCount);
    EnableWindow(Item(IDC_RNEW), !full);
    EnableWindow(Item(IDC_TRUST), !full && conn && g_m.nIf > 0);
    EnableWindow(Item(IDC_APPLY), g_dirty);
    EnableWindow(Item(IDC_DISCARD), g_dirty);
    ShowWindow(Item(IDC_INSTALL), (g_page == 0 && !g_m.installed) ? SW_SHOW : SW_HIDE);
    InvalidateRect(g_main, &g_rcBar, FALSE);   // Hinweis "Ungespeicherte Änderungen"
}

void UpdateUi() {
    // Statuszeile (Seite Tunnel)
    wchar_t s[1200] = L"";
    if (!WireGuardInstalled()) {
        Appendf(s, _countof(s), T(L"WireGuard für Windows fehlt – bitte installieren: https://www.wireguard.com/install/"));
    } else if (!g_m.installed) {
        Appendf(s, _countof(s), T(L"Der Dienst WG-AutoSwitch ist nicht installiert. Ohne Dienst gibt es keine Automatik."));
    } else if (!g_m.connected) {
        Appendf(s, _countof(s), T(L"Dienst nicht erreichbar (gestoppt?). Ereignisanzeige › Anwendung, Quelle WgAutoSwitch."));
    } else {
        Appendf(s, _countof(s), T(L"Aktiv: %ls"), g_m.target[0] ? g_m.target : T(L"kein Tunnel"));
        if (StrEq(g_m.mode, L"paused")) {
            wchar_t t[16];
            FormatLocalTime(g_m.pausedUntil, t, _countof(t));
            Appendf(s, _countof(s), T(L"   ·   Automatik pausiert bis %ls"), t);
        } else if (StrEq(g_m.mode, L"manual")) {
            Appendf(s, _countof(s), T(L"   ·   manuell bis zum nächsten Netzwechsel"));
        } else {
            Appendf(s, _countof(s), T(L"   ·   Automatik aktiv"));
        }
        if (g_m.captive) Appendf(s, _countof(s), T(L"   ·   wartet auf Captive-Portal-Anmeldung"));
        if (g_m.failsafe) Appendf(s, _countof(s), T(L"   ·   Fail-safe"));
    }
    SetTextIfChanged(Item(IDC_STATUS), s);

    // Erkannte Merkmale (Seite Verhalten)
    wchar_t n[2400] = L"";
    if (g_m.connected && !g_m.cfgValid) Appendf(n, _countof(n), T(L"⚠ Konfiguration ungültig: %ls\r\n"), g_m.cfgErr);
    if (g_m.connected && g_m.nIf == 0) Appendf(n, _countof(n), T(L"Kein Netz verbunden.\r\n"));
    for (int i = 0; i < g_m.nIf; ++i) {
        const IfInfo& f = g_m.ifs[i];
        wchar_t mac[24], bssid[24];
        MacToStr(f.gwMac, mac, _countof(mac));
        MacToStr(f.bssid, bssid, _countof(bssid));
        Appendf(n, _countof(n), L"%ls «%ls»", KindName(f.kind), f.alias);
        if (f.kind == IfKind::Wifi) Appendf(n, _countof(n), L"  ·  SSID %ls  ·  BSSID %ls", f.hasSsid ? f.ssid : T(L"(nicht lesbar)"), f.hasBssid ? bssid : L"–");
        Appendf(n, _countof(n), L"  ·  Gateway %ls  ·  DNS %ls\r\n      → %ls%ls\r\n", f.hasMac ? mac : T(L"(nicht ermittelbar)"),
                f.dnsSuffix[0] ? f.dnsSuffix : L"–", g_m.ifRule[i][0] ? T(L"Regel ") : T(L"unbekannt, Standardtunnel"),
                g_m.ifRule[i]);
    }
    if (g_m.connected) Appendf(n, _countof(n), T(L"Konnektivität: %ls"), ConnName(static_cast<Connectivity>(g_m.conn)));
    SetTextIfChanged(Item(IDC_NETINFO), n);

    FillTunnels();
    if (!g_dirty) { FillRules(); FillOptions(); LoadRuleFields(false); }
    if (g_page == 3) FillLog(false);   // nur bei neuen Eintraegen
    else InvalidateRect(Item(IDC_RULES), nullptr, FALSE);
    UpdateButtons();
    InvalidateRect(g_main, &g_rcTile, FALSE);   // Status-Kachel
}

// ---- Anordnung

void Layout() {
    RECT rc;
    GetClientRect(g_main, &rc);
    const int W = rc.right, H = rc.bottom;
    const int nav = S(kNavW), m = S(12);
    // Navigation
    g_rcTile = { m, m, nav - m, m + S(64) };
    const int navIds[] = { IDC_NAV_TUN, IDC_NAV_RULES, IDC_NAV_OPTS, IDC_NAV_LOG };
    for (int i = 0; i < 4; ++i) Move(navIds[i], m, g_rcTile.bottom + S(16) + i * S(44), nav - 2 * m, S(40));

    // Seite
    const int x = nav + S(16), w = W - x - S(28), top = S(16);
    g_rcHead = { x, top, x + w, top + S(44) };
    const int y0 = g_rcHead.bottom + S(12);
    const int bh = S(30), gap = S(8);
    g_rcBar = { x, H - S(20) - S(34), x + w, H - S(20) };
    Move(IDC_APPLY, x + w - S(170), g_rcBar.top + S(2), S(170), bh);
    Move(IDC_DISCARD, x + w - S(170) - gap - S(110), g_rcBar.top + S(2), S(110), bh);

    // Tunnel
    Move(IDC_STATUS, x, y0, w - S(176), S(40));
    Move(IDC_INSTALL, x + w - S(166), y0, S(166), bh);
    const int btnY = H - S(20) - bh, listY = y0 + S(48);
    Move(IDC_TUNLIST, x, listY, w, btnY - S(10) - listY);
    int bx = x;
    const int ids1[] = { IDC_CONNECT, IDC_DISCONNECT, IDC_AUTO };
    for (int id : ids1) { Move(id, bx, btnY, S(110), bh); bx += S(110) + gap; }
    bx = x + w;
    const int ids2[] = { IDC_REMOVE, IDC_EDIT, IDC_CLIP, IDC_IMPORT };
    const int w2[] = { 96, 110, 160, 120 };
    for (int i = 0; i < 4; ++i) { bx -= S(w2[i]); Move(ids2[i], bx, btnY, S(w2[i]), bh); bx -= gap; }

    // Regeln: Karte "Alle anderen Netze"
    g_rcDefCard = { x, y0, x + w, y0 + S(64) };
    Move(IDC_DEFAULT, x + w - S(16) - S(190), y0 + S(18), S(190), S(240));
    Move(IDC_DEFLBL, x + w - S(16) - S(190) - S(8) - S(120), y0 + S(22), S(120), S(20));
    // Liste und Formular nebeneinander
    const int cy = g_rcDefCard.bottom + S(12), ch = g_rcBar.top - S(12) - cy;
    const int lw = w * 2 / 5 > S(380) ? w * 2 / 5 : S(380);   // Platz fuer "Aus aktuellem Netz" / "From current network"
    g_rcListCard = { x, cy, x + lw, cy + ch };
    g_rcDetail = { x + lw + S(12), cy, x + w, cy + ch };
    const int lh = S(32);   // Kopfzeile der Liste
    Move(IDC_RULES, x + 1, cy + lh, lw - 2, ch - lh - S(48));
    SendMessageW(Item(IDC_RULES), LB_SETITEMHEIGHT, 0, S(52));
    const int rbY = cy + ch - S(40);
    Move(IDC_RDOWN, x + lw - S(10) - S(34), rbY, S(34), bh);
    Move(IDC_RUP, x + lw - S(10) - 2 * S(34) - S(6), rbY, S(34), bh);
    const int freeW = lw - S(20) - 2 * S(34) - S(6) - S(12) - gap;
    const int newW = freeW * 2 / 5;   // "+ Neue Regel" ist kuerzer
    Move(IDC_RNEW, x + S(10), rbY, newW, bh);
    Move(IDC_TRUST, x + S(10) + newW + gap, rbY, freeW - newW, bh);
    const int dx = g_rcDetail.left + S(18), dw = g_rcDetail.right - g_rcDetail.left - S(36);
    Move(IDC_RDEL, g_rcDetail.right - S(18) - S(96), cy + S(12), S(96), bh);
    const int labels[] = { IDC_L_NAME, IDC_L_TYPE, IDC_L_SSID, IDC_L_BSSID, IDC_L_MAC, IDC_L_DNS, IDC_L_TUNNEL };
    const int fields[] = { IDC_F_NAME, IDC_F_TYPE, IDC_F_SSID, IDC_F_BSSID, IDC_F_MAC, IDC_F_DNS, IDC_F_TUNNEL };
    const int lblW = S(150);
    int fy = cy + S(56);
    for (int i = 0; i < 7; ++i) {
        Move(labels[i], dx, fy + S(4), lblW - S(8), S(20));
        const bool combo = fields[i] == IDC_F_TYPE || fields[i] == IDC_F_TUNNEL;
        Move(fields[i], dx + lblW, fy, dw - lblW, combo ? S(240) : S(26));
        fy += S(36);
    }
    const int hintH = g_rcDetail.bottom - S(14) - fy - S(6);
    Move(IDC_F_HINT, dx, fy + S(6), dw, hintH > S(40) ? hintH : S(40));

    // Verhalten
    g_rcOptCard = { x, y0, x + w, y0 + S(140) };
    Move(IDC_NONET, x + S(18), y0 + S(16), w - S(36), S(24));
    Move(IDC_CAPTIVE, x + S(18), y0 + S(52), w - S(36), S(24));
    Move(IDC_DEBLBL, x + S(18), y0 + S(94), S(300), S(20));
    Move(IDC_DEBOUNCE, x + S(18) + S(300), y0 + S(90), S(70), S(26));
    g_rcNetCard = { x, g_rcOptCard.bottom + S(12) + S(28), x + w, g_rcBar.top - S(12) };
    Move(IDC_NETINFO, x + S(18), g_rcNetCard.top + S(14), w - S(36), g_rcNetCard.bottom - g_rcNetCard.top - S(28));

    // Protokoll: Liste oben, ganzer Text des gewaehlten Eintrags unten
    Move(IDC_LOG_OPEN, x + w - S(240), top + S(8), S(240), bh);
    g_rcLogCard = { x, H - S(20) - S(120), x + w, H - S(20) };
    Move(IDC_LOG, x, y0, w, g_rcLogCard.top - S(12) - y0);
    Move(IDC_LOGTEXT, x + S(18), g_rcLogCard.top + S(14), w - S(36), S(120) - S(28));
    {
        HWND lv = Item(IDC_LOG);
        const int tw = S(150), kw = S(80);
        LVCOLUMNW c;
        ZeroMemory(&c, sizeof c);
        c.mask = LVCF_WIDTH;
        c.cx = tw;
        SendMessageW(lv, LVM_SETCOLUMNW, 0, reinterpret_cast<LPARAM>(&c));
        c.cx = kw;
        SendMessageW(lv, LVM_SETCOLUMNW, 1, reinterpret_cast<LPARAM>(&c));
        c.cx = w - tw - kw - GetSystemMetricsForDpi(SM_CXVSCROLL, static_cast<UINT>(g_dpi)) - S(6);
        SendMessageW(lv, LVM_SETCOLUMNW, 2, reinterpret_cast<LPARAM>(&c));
    }

    // Verschoben wurde ohne Neuzeichnen; jetzt alles einmal neu, auch die Kindfenster.
    RedrawWindow(g_main, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
}

// ---- Zeichnen

void PaintMain(HDC dc, const RECT& client) {
    FillRect(dc, &client, g_brBg);

    // Status-Kachel (gleiche Ableitung wie das Flyout)
    FlyState fs;
    BuildFlyState(fs);
    FillRound(dc, g_rcTile, S(10), fs.card, fs.card);
    const COLORREF fg = CardFg(fs.card);
    DrawShield(dc, g_rcTile.left + S(12), g_rcTile.top + S(20), S(24), fg);
    RECT r = { g_rcTile.left + S(46), g_rcTile.top + S(10), g_rcTile.right - S(10), g_rcTile.top + S(34) };
    DrawTextIn(dc, g_fontBold, fg, r, fs.head, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    r = { g_rcTile.left + S(46), g_rcTile.top + S(34), g_rcTile.right - S(10), g_rcTile.bottom - S(8) };
    DrawTextIn(dc, g_fontSmall, fg, r, fs.reason, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // Ueberschrift
    const wchar_t* heads[] = { T(L"Tunnel"), T(L"Regeln"), T(L"Verhalten"), T(L"Protokoll") };
    DrawTextIn(dc, g_fontHead, fc::Text, g_rcHead, heads[g_page], DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    if (g_page == 1) {
        FillRound(dc, g_rcDefCard, S(8), fc::Surface, fc::Border);
        r = { g_rcDefCard.left + S(18), g_rcDefCard.top + S(12), g_rcDefCard.right - S(360), g_rcDefCard.top + S(32) };
        DrawTextIn(dc, g_fontBold, fc::Text, r, T(L"Alle anderen Netze"), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        r = { g_rcDefCard.left + S(18), g_rcDefCard.top + S(32), g_rcDefCard.right - S(360), g_rcDefCard.bottom - S(10) };
        DrawTextIn(dc, g_fontSmall, fc::Text2, r, T(L"Mobilfunk, Hotspots, offenes WLAN, jedes unbekannte Netz"),
                   DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        FillRound(dc, g_rcListCard, S(8), fc::Surface, fc::Border);
        r = { g_rcListCard.left + S(14), g_rcListCard.top, g_rcListCard.right - S(14), g_rcListCard.top + S(32) };
        DrawTextIn(dc, g_fontSmall, fc::Text2, r, T(L"Von oben nach unten · erste passende gilt"), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        RECT line = { g_rcListCard.left + 1, g_rcListCard.top + S(32) - 1, g_rcListCard.right - 1, g_rcListCard.top + S(32) };
        HBRUSH lb = CreateSolidBrush(fc::Divider);
        FillRect(dc, &line, lb);
        DeleteObject(lb);

        FillRound(dc, g_rcDetail, S(8), fc::Surface, fc::Border);
        const bool has = g_ruleSel >= 0 && g_ruleSel < g_edit.ruleCount;
        r = { g_rcDetail.left + S(18), g_rcDetail.top + S(12), g_rcDetail.right - S(130), g_rcDetail.top + S(42) };
        DrawTextIn(dc, g_fontBold, fc::Text, r, has ? g_edit.rules[g_ruleSel].name : T(L"Keine Regel ausgewählt"),
                   DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    } else if (g_page == 3) {
        FillRound(dc, g_rcLogCard, S(8), fc::Surface, fc::Border);
    } else if (g_page == 2) {
        FillRound(dc, g_rcOptCard, S(8), fc::Surface, fc::Border);
        r = { g_rcNetCard.left, g_rcNetCard.top - S(28), g_rcNetCard.right, g_rcNetCard.top - S(4) };
        DrawTextIn(dc, g_fontBold, fc::Text, r, T(L"Erkannte Merkmale des aktuellen Netzes"), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        FillRound(dc, g_rcNetCard, S(8), fc::Surface, fc::Border);
    }
    if (g_page != 0 && g_dirty) {
        r = { g_rcBar.left, g_rcBar.top, g_rcBar.right - S(300), g_rcBar.bottom };
        DrawTextIn(dc, g_font, fc::Orange, r, T(L"● Ungespeicherte Änderungen"), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }
}

// Navigation und Regelliste zeichnen sich selbst.
void DrawMainItem(const DRAWITEMSTRUCT* d) {
    HDC dc = d->hDC;
    const RECT r = d->rcItem;
    const int id = static_cast<int>(d->CtlID);
    const bool focus = (d->itemState & ODS_FOCUS) && !(d->itemState & ODS_NOFOCUSRECT);
    if (id == IDC_RULES) {
        const bool selected = (d->itemState & ODS_SELECTED) != 0;
        HBRUSH b = CreateSolidBrush(selected ? fc::BlueSoft : fc::Surface);
        FillRect(dc, &r, b);
        DeleteObject(b);
        if (d->itemID == static_cast<UINT>(-1) || static_cast<int>(d->itemID) >= g_edit.ruleCount) return;
        const Rule& rule = g_edit.rules[d->itemID];
        bool active = false;
        for (int k = 0; k < g_m.nIf; ++k) active = active || StrIEq(g_m.ifRule[k], rule.name);
        wchar_t sub[160];
        swprintf_s(sub, _countof(sub), L"%ls · %ls%ls", rule.hasKind ? KindName(rule.kind) : T(L"beliebig"),
                   rule.tunnel == kNoTunnel ? T(L"kein Tunnel") : g_edit.tunnels[rule.tunnel], active ? T(L" · trifft jetzt zu") : L"");
        RECT tr = { r.left + S(14), r.top + S(7), r.right - S(10), r.top + S(27) };
        DrawTextIn(dc, selected ? g_fontBold : g_font, fc::Text, tr, rule.name, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        tr = { r.left + S(14), r.top + S(27), r.right - S(10), r.bottom - S(6) };
        DrawTextIn(dc, g_fontSmall, active || selected ? fc::Blue : fc::Text2, tr, sub, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        RECT line = { r.left, r.bottom - 1, r.right, r.bottom };
        HBRUSH lb = CreateSolidBrush(fc::Divider);
        FillRect(dc, &line, lb);
        DeleteObject(lb);
    } else if (id >= IDC_NAV_TUN && id <= IDC_NAV_LOG) {   // Navigation
        const int page = id - IDC_NAV_TUN;
        const bool cur = page == g_page;
        const bool pressed = (d->itemState & ODS_SELECTED) != 0;
        FillRect(dc, &r, g_brBg);
        if (cur || pressed) FillRound(dc, r, S(6), fc::Divider, fc::Divider);
        if (cur) {   // blauer Balken links wie in den Windows-Einstellungen
            const int mid = (r.top + r.bottom) / 2;
            const RECT bar = { r.left, mid - S(8), r.left + S(3), mid + S(8) };
            FillRound(dc, bar, S(1), fc::Blue, fc::Blue);
        }
        wchar_t text[64];
        GetWindowTextW(d->hwndItem, text, _countof(text));
        RECT tr = { r.left + S(16), r.top, r.right - S(8), r.bottom };
        DrawTextIn(dc, cur ? g_fontBold : g_font, fc::Text, tr, text, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }
    if (focus) {
        RECT fr = r;
        InflateRect(&fr, -S(2), -S(2));
        DrawFocusRect(dc, &fr);
    }
}

// ---- Erzeugen

void CreateMainControls() {
    CreateMainFonts();
    // Erzeugungsreihenfolge = Tab-Reihenfolge
    Ctl(g_main, WC_BUTTONW, T(L"Tunnel"), BS_OWNERDRAW | WS_TABSTOP, IDC_NAV_TUN);
    Ctl(g_main, WC_BUTTONW, T(L"Regeln"), BS_OWNERDRAW | WS_TABSTOP, IDC_NAV_RULES);
    Ctl(g_main, WC_BUTTONW, T(L"Verhalten"), BS_OWNERDRAW | WS_TABSTOP, IDC_NAV_OPTS);
    Ctl(g_main, WC_BUTTONW, T(L"Protokoll"), BS_OWNERDRAW | WS_TABSTOP, IDC_NAV_LOG);

    const DWORD lvStyle = LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP;
    Ctl(g_main, L"STATIC", L"", SS_LEFT | SS_NOPREFIX, IDC_STATUS);
    Ctl(g_main, WC_BUTTONW, T(L"Dienst installieren …"), BS_PUSHBUTTON | WS_TABSTOP, IDC_INSTALL);
    HWND lv = Ctl(g_main, WC_LISTVIEWW, L"", lvStyle, IDC_TUNLIST, WS_EX_CLIENTEDGE);
    SendMessageW(lv, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    Ctl(g_main, WC_BUTTONW, T(L"Verbinden"), BS_PUSHBUTTON | WS_TABSTOP, IDC_CONNECT);
    Ctl(g_main, WC_BUTTONW, T(L"Trennen"), BS_PUSHBUTTON | WS_TABSTOP, IDC_DISCONNECT);
    Ctl(g_main, WC_BUTTONW, T(L"Automatik"), BS_PUSHBUTTON | WS_TABSTOP, IDC_AUTO);
    Ctl(g_main, WC_BUTTONW, T(L"Importieren …"), BS_PUSHBUTTON | WS_TABSTOP, IDC_IMPORT);
    Ctl(g_main, WC_BUTTONW, T(L"Aus Zwischenablage …"), BS_PUSHBUTTON | WS_TABSTOP, IDC_CLIP);
    Ctl(g_main, WC_BUTTONW, T(L"Bearbeiten …"), BS_PUSHBUTTON | WS_TABSTOP, IDC_EDIT);
    Ctl(g_main, WC_BUTTONW, T(L"Entfernen"), BS_PUSHBUTTON | WS_TABSTOP, IDC_REMOVE);

    Ctl(g_main, L"STATIC", T(L"Standardtunnel:"), SS_RIGHT, IDC_DEFLBL);
    Ctl(g_main, WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, IDC_DEFAULT);
    Ctl(g_main, WC_LISTBOXW, L"", LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | WS_VSCROLL | WS_TABSTOP, IDC_RULES);
    Ctl(g_main, WC_BUTTONW, T(L"+ Neue Regel"), BS_PUSHBUTTON | WS_TABSTOP, IDC_RNEW);
    Ctl(g_main, WC_BUTTONW, T(L"Aus aktuellem Netz"), BS_PUSHBUTTON | WS_TABSTOP, IDC_TRUST);
    Ctl(g_main, WC_BUTTONW, L"▲", BS_PUSHBUTTON | WS_TABSTOP, IDC_RUP);
    Ctl(g_main, WC_BUTTONW, L"▼", BS_PUSHBUTTON | WS_TABSTOP, IDC_RDOWN);
    Ctl(g_main, WC_BUTTONW, T(L"Löschen"), BS_PUSHBUTTON | WS_TABSTOP, IDC_RDEL);
    struct Row { int lbl, field; const wchar_t* text; };
    const Row rows[] = { { IDC_L_NAME, IDC_F_NAME, T(L"Name:") }, { IDC_L_TYPE, IDC_F_TYPE, T(L"Netztyp:") },
                         { IDC_L_SSID, IDC_F_SSID, T(L"WLAN-Name (SSID):") }, { IDC_L_BSSID, IDC_F_BSSID, T(L"Access Point (BSSID):") },
                         { IDC_L_MAC, IDC_F_MAC, T(L"Gateway-MAC:") }, { IDC_L_DNS, IDC_F_DNS, T(L"DNS-Suffix:") },
                         { IDC_L_TUNNEL, IDC_F_TUNNEL, T(L"Wenn passend:") } };
    for (const Row& row : rows) {
        Ctl(g_main, L"STATIC", row.text, SS_LEFT, row.lbl);
        if (row.field == IDC_F_TYPE || row.field == IDC_F_TUNNEL)
            Ctl(g_main, WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, row.field);
        else
            Ctl(g_main, WC_EDITW, L"", ES_AUTOHSCROLL | WS_TABSTOP, row.field, WS_EX_CLIENTEDGE);
    }
    const wchar_t* types[] = { T(L"(beliebig)"), T(L"LAN"), T(L"WLAN"), T(L"Mobilfunk"), T(L"Andere") };
    for (const wchar_t* t : types) SendMessageW(Item(IDC_F_TYPE), CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(t));
    Ctl(g_main, L"STATIC", L"", SS_LEFT | SS_NOPREFIX, IDC_F_HINT);

    Ctl(g_main, WC_BUTTONW, T(L"Ohne Netz Tunnel an"), BS_AUTOCHECKBOX | WS_TABSTOP, IDC_NONET);
    Ctl(g_main, WC_BUTTONW, T(L"Captive Portal abwarten"), BS_AUTOCHECKBOX | WS_TABSTOP, IDC_CAPTIVE);
    Ctl(g_main, L"STATIC", T(L"Wartezeit nach Netzwechsel (Sekunden):"), SS_LEFT, IDC_DEBLBL);
    Ctl(g_main, WC_EDITW, L"", ES_AUTOHSCROLL | WS_TABSTOP, IDC_DEBOUNCE, WS_EX_CLIENTEDGE);
    SendMessageW(Item(IDC_DEBOUNCE), EM_SETLIMITTEXT, 6, 0);
    Ctl(g_main, L"STATIC", L"", SS_LEFT | SS_NOPREFIX, IDC_NETINFO);

    Ctl(g_main, WC_BUTTONW, T(L"In der Ereignisanzeige öffnen"), BS_PUSHBUTTON | WS_TABSTOP, IDC_LOG_OPEN);
    lv = Ctl(g_main, WC_LISTVIEWW, L"", lvStyle, IDC_LOG, WS_EX_CLIENTEDGE);
    SendMessageW(lv, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_INFOTIP);
    {
        static const wchar_t* const logCols[] = { T(L"Zeit"), T(L"Art"), T(L"Meldung") };
        static const int logW[] = { 150, 80, 500 };
        SetColumns(lv, logCols, logW, 3);
    }
    Ctl(g_main, L"STATIC", L"", SS_LEFT | SS_NOPREFIX, IDC_LOGTEXT);

    Ctl(g_main, WC_BUTTONW, T(L"Verwerfen"), BS_PUSHBUTTON | WS_TABSTOP, IDC_DISCARD);
    Ctl(g_main, WC_BUTTONW, T(L"Übernehmen (Admin)"), BS_PUSHBUTTON | WS_TABSTOP, IDC_APPLY);
    SetupColumns();
    g_built = true;
}

// ---- Hell / dunkel

// Steuerelemente auf das Design umstellen. Die Designnamen "DarkMode_Explorer" (Schaltflaechen,
// Listen, Bildlaufleisten), "DarkMode_CFD" (Eingabefelder, Auswahllisten) und "DarkMode_ItemsView"
// (Spaltenkoepfe) nutzt auch Windows selbst (Explorer, Dateidialog); fehlen sie, bleibt das helle
// Standarddesign - kein Absturz, nur hellere Steuerelemente.
BOOL CALLBACK ThemeChildProc(HWND h, LPARAM) {
    wchar_t cls[32];
    GetClassNameW(h, cls, _countof(cls));
    const bool dark = g_darkUi;
    if (StrIEq(cls, L"Button") || StrIEq(cls, L"ListBox")) {
        SetWindowTheme(h, dark ? L"DarkMode_Explorer" : nullptr, nullptr);
    } else if (StrIEq(cls, L"Edit") || StrIEq(cls, L"ComboBox")) {
        SetWindowTheme(h, dark ? L"DarkMode_CFD" : nullptr, nullptr);
    } else if (StrIEq(cls, WC_LISTVIEWW)) {
        SetWindowTheme(h, dark ? L"DarkMode_Explorer" : nullptr, nullptr);
        HWND header = reinterpret_cast<HWND>(SendMessageW(h, LVM_GETHEADER, 0, 0));
        if (header) SetWindowTheme(header, dark ? L"DarkMode_ItemsView" : nullptr, nullptr);
        SendMessageW(h, LVM_SETBKCOLOR, 0, static_cast<LPARAM>(fc::Surface));
        SendMessageW(h, LVM_SETTEXTBKCOLOR, 0, static_cast<LPARAM>(fc::Surface));
        SendMessageW(h, LVM_SETTEXTCOLOR, 0, static_cast<LPARAM>(fc::Text));
    }
    return TRUE;
}

// Farben, Pinsel, Titelleiste und Steuerelemente nach g_darkUi setzen und alles neu zeichnen.
void ApplyTheme() {
    if (g_brBg) DeleteObject(g_brBg);
    if (g_brSurface) DeleteObject(g_brSurface);
    g_brBg = CreateSolidBrush(fc::Bg);
    g_brSurface = CreateSolidBrush(fc::Surface);
    const BOOL dark = g_darkUi ? TRUE : FALSE;
    DwmSetWindowAttribute(g_main, 20, &dark, sizeof dark);   // DWMWA_USE_IMMERSIVE_DARK_MODE: Titelleiste
    EnumChildWindows(g_main, ThemeChildProc, 0);
    RedrawWindow(g_main, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN);
    if (g_flyout) {
        const COLORREF border = fc::Border;
        DwmSetWindowAttribute(g_flyout, 34, &border, sizeof border);   // DWMWA_BORDER_COLOR
        RedrawWindow(g_flyout, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
    }
}

// Kontrollkaestchen selbst beschriften: Das Windows-Design zeichnet ihren Text immer schwarz.
// Kaestchen ueber das Design des Steuerelements (dunkel bzw. hell), Text in der Palettenfarbe.
// Das Steuerelement bleibt ein normales Kontrollkaestchen (Tastatur, Bildschirmleser).
LRESULT DrawCheckbox(const NMCUSTOMDRAW* cd) {
    if (cd->dwDrawStage != CDDS_PREPAINT) return CDRF_DODEFAULT;
    HWND h = cd->hdr.hwndFrom;
    HDC dc = cd->hdc;
    const RECT rc = cd->rc;
    const int id = GetDlgCtrlID(h);
    FillRect(dc, &rc, OnCard(id) ? g_brSurface : g_brBg);
    const bool checked = SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED;
    const bool disabled = (cd->uItemState & CDIS_DISABLED) != 0;
    int state = checked ? CBS_CHECKEDNORMAL : CBS_UNCHECKEDNORMAL;
    if (disabled) state += 3;
    else if (cd->uItemState & CDIS_SELECTED) state += 2;
    else if (cd->uItemState & CDIS_HOT) state += 1;
    HTHEME th = OpenThemeData(h, L"Button");
    SIZE box = { S(16), S(16) };
    if (th) GetThemePartSize(th, dc, BP_CHECKBOX, state, nullptr, TS_DRAW, &box);
    RECT br = { rc.left, (rc.top + rc.bottom - box.cy) / 2, rc.left + box.cx, (rc.top + rc.bottom - box.cy) / 2 + box.cy };
    if (th) {
        DrawThemeBackground(th, dc, BP_CHECKBOX, state, &br, nullptr);
        CloseThemeData(th);
    } else {
        DrawFrameControl(dc, &br, DFC_BUTTON, DFCS_BUTTONCHECK | (checked ? DFCS_CHECKED : 0) | (disabled ? DFCS_INACTIVE : 0));
    }
    wchar_t text[128];
    GetWindowTextW(h, text, _countof(text));
    HGDIOBJ of = SelectObject(dc, reinterpret_cast<HFONT>(SendMessageW(h, WM_GETFONT, 0, 0)));
    RECT tr = { br.right + S(8), rc.top, rc.right, rc.bottom };
    RECT calc = tr;
    DrawTextW(dc, text, -1, &calc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, disabled ? fc::Text2 : fc::Text);
    DrawTextW(dc, text, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    SelectObject(dc, of);
    const LRESULT ui = SendMessageW(h, WM_QUERYUISTATE, 0, 0);
    if ((cd->uItemState & CDIS_FOCUS) && !(ui & UISF_HIDEFOCUS)) {
        const int th2 = calc.bottom - calc.top;
        RECT fr = { tr.left - S(2), (rc.top + rc.bottom - th2) / 2 - S(1), tr.left + (calc.right - calc.left) + S(2),
                    (rc.top + rc.bottom + th2) / 2 + S(1) };
        DrawFocusRect(dc, &fr);
    }
    return CDRF_SKIPDEFAULT;
}

// =====================================================================================
// Verwaltungsfenster: Aktionen
// =====================================================================================

void MarkDirty() {
    g_dirty = true;
    FillRules();
    UpdateButtons();
    InvalidateRect(g_main, &g_rcDetail, FALSE);
}

// Vorlage aus der ersten verbundenen Schnittstelle (fuer "Aus aktuellem Netz" / Flyout "Als vertraut speichern").
Rule RuleFromCurrentNetwork(bool trusted) {
    Rule r;
    ZeroBytes(&r, sizeof r);
    const IfInfo* f = nullptr;
    for (int i = 0; i < g_m.nIf && !f; ++i) if (!g_m.ifRule[i][0]) f = &g_m.ifs[i];   // erstes unbekanntes Netz
    if (!f && g_m.nIf > 0) f = &g_m.ifs[0];
    r.tunnel = trusted ? kNoTunnel : g_edit.defaultTunnel;
    if (!f) return r;
    // Name: SSID bzw. DNS-Suffix in erlaubte Zeichen umwandeln
    const wchar_t* base = f->hasSsid ? f->ssid : f->dnsSuffix[0] ? f->dnsSuffix : (f->kind == IfKind::Ethernet ? L"lan" : L"netz");
    int o = 0;
    for (const wchar_t* p = base; *p && o < kRuleLen - 1; ++p) {
        const wchar_t c = *p;
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') || c == L'_' || c == L'.' || c == L'-';
        r.name[o++] = ok ? c : L'-';
    }
    r.name[o] = 0;
    r.hasKind = true;
    r.kind = f->kind;
    if (f->hasMac) { r.hasMac = true; memcpy(r.gwMac, f->gwMac, 6); }
    if (f->dnsSuffix[0] && IsValidDnsSuffix(f->dnsSuffix)) { r.hasDns = true; StrCopy(r.dnsSuffix, kDnsLen, f->dnsSuffix); }
    if (f->hasSsid) { r.hasSsid = true; StrCopy(r.ssid, kSsidLen, f->ssid); }
    return r;
}

// Ungueltige Eingabe in der gewaehlten Regel: erst korrigieren, dann woanders hin.
bool RuleFormBlocked() {
    if (!g_ruleErr[0]) return false;
    MessageBeep(MB_ICONWARNING);
    SetFocus(Item(IDC_F_NAME));
    return true;
}

void SelectRule(int i) {
    g_ruleSel = i;
    SendMessageW(Item(IDC_RULES), LB_SETCURSEL, static_cast<WPARAM>(i), 0);
    LoadRuleFields(true);
    UpdateButtons();
}

void AddRule(Rule r) {
    if (g_edit.ruleCount >= kMaxRules) { Msg(g_main, T(L"Maximal 32 Regeln."), MB_ICONWARNING); return; }
    if (RuleFormBlocked()) return;
    MakeUniqueName(r, g_edit);
    g_edit.rules[g_edit.ruleCount++] = r;
    g_dirty = true;
    if (g_page != 1) ShowPage(1);
    FillRules();
    SelectRule(g_edit.ruleCount - 1);
    SetFocus(Item(IDC_F_NAME));
    SendMessageW(Item(IDC_F_NAME), EM_SETSEL, 0, -1);
}

// Eingabe im Regel-Formular: sofort pruefen; gueltig -> in g_edit uebernehmen.
void OnRuleFieldChanged() {
    if (g_filling || g_ruleSel < 0 || g_ruleSel >= g_edit.ruleCount) return;
    g_dirty = true;   // auch bei ungueltiger Zwischeneingabe: die Aktualisierung ueberschreibt sie nicht
    Rule r;
    const wchar_t* err = ReadRuleFields(g_main, g_edit, g_ruleSel, r);
    if (!err) {
        g_edit.rules[g_ruleSel] = r;
        g_ruleErr[0] = 0;
        FillRules();   // Name in der Liste
    } else {
        StrCopy(g_ruleErr, _countof(g_ruleErr), err);
    }
    ShowRuleHint();
    UpdateButtons();
    InvalidateRect(g_main, &g_rcDetail, FALSE);
}

void OnRuleSelChange() {
    const int i = static_cast<int>(SendMessageW(Item(IDC_RULES), LB_GETCURSEL, 0, 0));
    if (i == g_ruleSel) return;
    if (RuleFormBlocked()) { SendMessageW(Item(IDC_RULES), LB_SETCURSEL, static_cast<WPARAM>(g_ruleSel), 0); return; }
    SelectRule(i);
}

void DiscardChanges() {
    g_dirty = false;
    g_ruleErr[0] = 0;
    g_edit = g_m.cfg;
    FillRules();
    FillOptions();
    LoadRuleFields(true);
    UpdateButtons();
    InvalidateRect(g_main, nullptr, FALSE);
}

void ApplyConfig() {
    if (g_ruleErr[0]) {
        ShowPage(1);
        Msg(g_main, g_ruleErr, MB_ICONWARNING);
        return;
    }
    for (int i = 0; i < g_edit.ruleCount; ++i)
        if (!RuleValid(g_edit, i)) {
            ShowPage(1);
            SelectRule(i);
            Msg(g_main, g_ruleErr[0] ? g_ruleErr : T(L"Die Konfiguration enthält ungültige Werte."), MB_ICONWARNING);
            return;
        }
    // Optionen aus den Steuerelementen
    wchar_t v[32];
    GetWindowTextW(Item(IDC_DEBOUNCE), v, _countof(v));
    unsigned ms = 0;
    if (!ParseSeconds(v, ms) || ms < 500 || ms > 10000) {
        ShowPage(2);
        Msg(g_main, T(L"Wartezeit nach Netzwechsel: 0,5 bis 10 Sekunden."), MB_ICONWARNING);
        return;
    }
    g_edit.debounceMs = ms;
    g_edit.noNetworkOn = SendMessageW(Item(IDC_NONET), BM_GETCHECK, 0, 0) == BST_CHECKED;
    g_edit.captiveWait = SendMessageW(Item(IDC_CAPTIVE), BM_GETCHECK, 0, 0) == BST_CHECKED;
    const LRESULT sel = SendMessageW(Item(IDC_DEFAULT), CB_GETCURSEL, 0, 0);
    if (sel < 0) { ShowPage(1); Msg(g_main, T(L"Bitte einen Standardtunnel wählen (zuerst einen Tunnel importieren)."), MB_ICONWARNING); return; }
    wchar_t def[kNameLen];
    if (SendMessageW(Item(IDC_DEFAULT), CB_GETLBTEXTLEN, static_cast<WPARAM>(sel), 0) >= kNameLen) return;
    SendMessageW(Item(IDC_DEFAULT), CB_GETLBTEXT, static_cast<WPARAM>(sel), reinterpret_cast<LPARAM>(def));
    g_edit.defaultTunnel = AddTunnel(g_edit, def);
    if (g_edit.defaultTunnel < 0) return;

    static wchar_t text[48 * 1024];
    if (!WriteConfigText(g_edit, text, _countof(text))) { Msg(g_main, T(L"Die Konfiguration enthält ungültige Werte."), MB_ICONERROR); return; }
    wchar_t dir[MAX_PATH], tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf_s(tmp, _countof(tmp), L"%lswgas-config-%lu.ini", dir, GetTickCount());
    if (!WriteUtf16File(tmp, text, false)) { Msg(g_main, T(L"Temporäre Datei konnte nicht geschrieben werden."), MB_ICONERROR); return; }
    wchar_t params[MAX_PATH + 32];
    swprintf_s(params, _countof(params), L"setconfig \"%ls\"", tmp);
    RunWgasElevated(g_main, params, Op::SetConfig, tmp);
}

void OnCommand(int id) {
    const int t = SelectedIndex(IDC_TUNLIST);
    const TunInfo* tun = (t >= 0 && t < g_m.nTun) ? &g_m.tun[t] : nullptr;
    wchar_t req[64], params[MAX_PATH + 64];
    switch (id) {
    case IDC_NAV_TUN:
    case IDC_NAV_RULES:
    case IDC_NAV_OPTS:
    case IDC_NAV_LOG:
        ShowPage(id - IDC_NAV_TUN);
        break;
    case IDC_LOG_OPEN:   // Windows-Ereignisanzeige, Protokoll "Anwendung"
        ShellExecuteW(g_main, L"open", L"eventvwr.exe", L"/c:Application", nullptr, SW_SHOWNORMAL);
        break;
    case IDC_INSTALL:
        RunWgasElevated(g_main, L"install");
        break;
    case IDC_CONNECT:
        if (tun) { swprintf_s(req, _countof(req), L"connect\t%ls", tun->name); SendCommand(req); }
        break;
    case IDC_DISCONNECT:
        SendCommand(L"disconnect");
        break;
    case IDC_AUTO:
        SendCommand(StrEq(g_m.mode, L"paused") ? L"resume" : L"auto");
        break;
    case IDC_IMPORT: {
        wchar_t file[MAX_PATH] = L"";
        OPENFILENAMEW ofn;
        ZeroMemory(&ofn, sizeof ofn);
        ofn.lStructSize = sizeof ofn;
        ofn.hwndOwner = g_main;
        ofn.lpstrFilter = T(L"WireGuard-Konfiguration (*.conf)\0*.conf\0Alle Dateien\0*.*\0");
        ofn.lpstrFile = file;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if (GetOpenFileNameW(&ofn)) {
            swprintf_s(params, _countof(params), L"--new \"%ls\"", file);
            RunSelfElevated(g_main, params);
        }
        break;
    }
    case IDC_CLIP:
        RunSelfElevated(g_main, L"--clip");
        break;
    case IDC_EDIT:
        if (tun) { swprintf_s(params, _countof(params), L"--edit %ls", tun->name); RunSelfElevated(g_main, params); }
        break;
    case IDC_REMOVE:
        if (tun) {
            wchar_t q[160];
            swprintf_s(q, _countof(q), T(L"Tunnel «%ls» wirklich entfernen? Die Konfiguration mit dem privaten Schlüssel wird gelöscht."), tun->name);
            if (MessageBoxW(g_main, q, kTitle, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES) {
                swprintf_s(params, _countof(params), L"remove %ls", tun->name);
                RunWgasElevated(g_main, params);
            }
        }
        break;
    case IDC_TRUST:   // auch vom Flyout ("Als vertraut speichern …")
        AddRule(RuleFromCurrentNetwork(true));
        break;
    case IDC_RNEW: {
        Rule r;
        ZeroBytes(&r, sizeof r);
        r.tunnel = kNoTunnel;
        StrCopy(r.name, kRuleLen, L"regel");
        AddRule(r);
        break;
    }
    case IDC_RDEL: {
        const int r = g_ruleSel;
        if (r < 0 || r >= g_edit.ruleCount) break;
        for (int i = r; i + 1 < g_edit.ruleCount; ++i) g_edit.rules[i] = g_edit.rules[i + 1];
        --g_edit.ruleCount;
        g_ruleErr[0] = 0;   // die fehlerhafte Regel ist weg
        g_dirty = true;
        FillRules();
        SelectRule(r < g_edit.ruleCount ? r : g_edit.ruleCount - 1);
        break;
    }
    case IDC_RUP:
    case IDC_RDOWN: {
        const int r = g_ruleSel;
        const int o = id == IDC_RUP ? r - 1 : r + 1;
        if (r < 0 || o < 0 || o >= g_edit.ruleCount || RuleFormBlocked()) break;
        const Rule tmp = g_edit.rules[r];
        g_edit.rules[r] = g_edit.rules[o];
        g_edit.rules[o] = tmp;
        g_ruleSel = o;
        MarkDirty();
        SendMessageW(Item(IDC_RULES), LB_SETCURSEL, static_cast<WPARAM>(o), 0);
        SetFocus(Item(id));
        break;
    }
    case IDC_DISCARD:
        DiscardChanges();
        break;
    case IDC_APPLY:
        ApplyConfig();
        break;
    default:
        break;
    }
}

// WM_COMMAND des Verwaltungsfensters
void OnMainCommand(WPARAM wp, LPARAM lp) {
    const int id = LOWORD(wp), code = HIWORD(wp);
    if (lp == 0 && code == 0 && id >= static_cast<int>(ID_TRAY_OPEN)) { OnTrayCommand(static_cast<UINT>(id)); return; }
    switch (id) {
    case IDC_RULES:
        if (code == LBN_SELCHANGE) OnRuleSelChange();
        return;
    case IDC_F_NAME: case IDC_F_SSID: case IDC_F_BSSID: case IDC_F_MAC: case IDC_F_DNS:
        if (code == EN_CHANGE) OnRuleFieldChanged();
        return;
    case IDC_F_TYPE: case IDC_F_TUNNEL:
        if (code == CBN_SELCHANGE) OnRuleFieldChanged();
        return;
    case IDC_DEFAULT:
        if (code == CBN_SELCHANGE) { g_dirty = true; UpdateButtons(); }
        return;
    case IDC_DEBOUNCE:
        if (code == EN_CHANGE && !g_filling) { g_dirty = true; UpdateButtons(); }
        return;
    case IDC_NONET: case IDC_CAPTIVE:
        if (code == BN_CLICKED) { g_dirty = true; UpdateButtons(); }
        return;
    default:
        break;
    }
    if (code == BN_CLICKED) OnCommand(id);
}

LRESULT CALLBACK MainProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == g_taskbarCreated && g_taskbarCreated) {   // Explorer neu gestartet
        UpdateTray(NIM_ADD);
        return 0;
    }
    switch (msg) {
    case WM_SIZE:
        // Minimiert ist der Client-Bereich 0x0 - dann nicht neu anordnen (ergaebe negative Groessen).
        if (g_built && wp != SIZE_MINIMIZED) Layout();
        return 0;
    case WM_SETTINGCHANGE:   // hell/dunkel umgestellt: Symbolfarben (Taskleiste) und Fenster (Apps) anpassen
        if (lp && wcscmp(reinterpret_cast<const wchar_t*>(lp), L"ImmersiveColorSet") == 0) {
            UpdateTray(NIM_MODIFY);
            if (WantDark() != g_darkUi) { ApplyPalette(!g_darkUi); ApplyTheme(); }
        }
        break;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* mm = reinterpret_cast<MINMAXINFO*>(lp);
        mm->ptMinTrackSize.x = S(920);
        mm->ptMinTrackSize.y = S(560);
        return 0;
    }
    case WM_DPICHANGED: {
        g_dpi = HIWORD(wp);
        CreateFonts();
        CreateMainFonts();
        EnumChildWindows(hwnd, SetFontProc, reinterpret_cast<LPARAM>(g_font));
        SetupColumns();
        UpdateUi();
        const RECT* r = reinterpret_cast<const RECT*>(lp);
        SetWindowPos(hwnd, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
        Layout();   // auch wenn die Pixelgroesse gleich bleibt (dann kommt kein WM_SIZE): neue Schrift neu anordnen
        UpdateTray(NIM_MODIFY);
        return 0;
    }
    case WM_COMMAND:
        OnMainCommand(wp, lp);
        return 0;
    case WM_ERASEBKGND:
        return 1;   // WM_PAINT deckt alles ab
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        HDC mem = CreateCompatibleDC(dc);   // doppelt gepuffert
        HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
        HGDIOBJ ob = SelectObject(mem, bmp);
        PaintMain(mem, rc);
        BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, ob);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_PRINTCLIENT: {   // Hintergrund fuer Steuerelemente mit Windows-Design (Ecken der Schaltflaechen)
        RECT rc;
        GetClientRect(hwnd, &rc);
        PaintMain(reinterpret_cast<HDC>(wp), rc);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = reinterpret_cast<HDC>(wp);
        const int id = GetDlgCtrlID(reinterpret_cast<HWND>(lp));
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, id == IDC_F_HINT && g_ruleErr[0] ? fc::Orange : id == IDC_F_HINT ? fc::Text2 : fc::Text);
        SetBkColor(dc, OnCard(id) ? fc::Surface : fc::Bg);
        return reinterpret_cast<LRESULT>(OnCard(id) ? g_brSurface : g_brBg);
    }
    case WM_CTLCOLORLISTBOX:
    case WM_CTLCOLOREDIT: {   // Listen der Auswahlfelder und Eingabefelder in den Palettenfarben
        HDC dc = reinterpret_cast<HDC>(wp);
        SetTextColor(dc, fc::Text);
        SetBkColor(dc, fc::Surface);
        return reinterpret_cast<LRESULT>(g_brSurface);
    }
    case WM_MEASUREITEM: {
        MEASUREITEMSTRUCT* mi = reinterpret_cast<MEASUREITEMSTRUCT*>(lp);
        if (mi->CtlID == IDC_RULES) mi->itemHeight = static_cast<UINT>(S(52));
        return TRUE;
    }
    case WM_DRAWITEM:
        DrawMainItem(reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_NOTIFY: {
        const NMHDR* nm = reinterpret_cast<const NMHDR*>(lp);
        if (nm->code == NM_CUSTOMDRAW && (nm->idFrom == IDC_NONET || nm->idFrom == IDC_CAPTIVE))
            return DrawCheckbox(reinterpret_cast<const NMCUSTOMDRAW*>(lp));
        if (nm->code == LVN_ITEMCHANGED) {
            if (nm->idFrom == IDC_LOG) ShowLogDetail();
            else UpdateButtons();
        } else if (nm->code == NM_DBLCLK) {
            if (nm->idFrom == IDC_TUNLIST) {
                const int t = SelectedIndex(IDC_TUNLIST);
                if (t >= 0 && t < g_m.nTun) OnCommand(g_m.tun[t].state == static_cast<int>(TState::Running) ? IDC_DISCONNECT : IDC_CONNECT);
            }
        }
        return 0;
    }
    case WM_TIMER:
        if (wp == TIMER_REFRESH || wp == TIMER_RECONNECT) Refresh();
        else if (wp == TIMER_UPDATE) OnUpdateTimer();
        return 0;
    case WM_APP_UPDCHECK:
        OnUpdateChecked(wp != 0, static_cast<DWORD>(lp));
        return 0;
    case WM_APP_UPDREADY:
        OnUpdateDownloaded(static_cast<DWORD>(lp));
        return 0;
    case WM_APP_TRAY:
        switch (LOWORD(lp)) {
        case kNinBalloonUserClick:
            ShowUpdateDialog();
            break;
        case NIN_SELECT:
        case NIN_KEYSELECT:
            ToggleFlyout();   // Verwaltungsfenster: ueber das Flyout oder Menue › Oeffnen
            break;
        case WM_CONTEXTMENU:
            HideFlyout();
            Refresh();
            TrayMenu(g_main, nullptr);
            break;
        default:
            break;
        }
        return 0;
    case WM_APP_SHOW:
        ShowMain();
        return 0;
    case WM_APP_ELEVDONE: {
        Pending* p = reinterpret_cast<Pending*>(wp);
        if (p && p->process) {
            DWORD code = 1;
            GetExitCodeProcess(p->process, &code);
            if (p->wait) UnregisterWait(p->wait);
            CloseHandle(p->process);
            const bool updated = p->op == Op::Update && code == 0;
            if (p->op == Op::SetConfig) {
                if (code == 0) g_dirty = false;
                if (p->tmp[0]) DeleteFileW(p->tmp);   // falls wgas.exe sie nicht schon geloescht hat
            }
            ZeroBytes(p, sizeof *p);
            if (updated) {   // neue Oberflaeche aus dem Programmordner starten
                RestartGui(g_paths.guiExe);
                return 0;
            }
        }
        Refresh();
        return 0;
    }
    case WM_CLOSE:   // Schliessen = in den Tray
        HideMain();
        return 0;
    case WM_DESTROY:
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

bool RegisterClasses() {
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = MainProc;
    wc.hInstance = g_inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;   // WM_PAINT zeichnet alles
    wc.lpszClassName = kMainClass;
    if (!RegisterClassExW(&wc)) return false;
    wc.lpfnWndProc = FormProc;
    wc.lpszClassName = kFormClass;
    wc.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);   // wie Standarddialoge: Beschriftungen ohne Kanten
    if (!RegisterClassExW(&wc)) return false;
    wc.lpfnWndProc = FlyoutProc;
    wc.lpszClassName = kFlyoutClass;
    wc.hbrBackground = nullptr;   // WM_PAINT zeichnet alles
    return RegisterClassExW(&wc) != 0;
}

int RunMain(bool startHidden) {
    // Nur eine Instanz je Benutzer; zweiter Start holt das Fenster nach vorn.
    g_mutex = CreateMutexW(nullptr, TRUE, L"Local\\WgAutoSwitchGui");
    if (g_mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND other = FindWindowW(kMainClass, nullptr);
        if (other && !startHidden) PostMessageW(other, WM_APP_SHOW, 0, 0);
        CloseHandle(g_mutex);
        return 0;
    }
    FirstRunDefaults();
    if (AutostartEnabled()) SetAutostart(true);   // Pfad aktualisieren (z. B. nach "Dienst installieren")

    wchar_t title[64];
    swprintf_s(title, _countof(title), L"%ls %ls", kTitle, WGAS_VERSION_WSTR);
    g_main = CreateWindowExW(0, kMainClass, title, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT,
                             100, 100, nullptr, nullptr, g_inst, nullptr);
    if (!g_main) return 1;
    g_dpi = static_cast<int>(GetDpiForWindow(g_main));
    ApplyPalette(WantDark());
    CreateFonts();
    CreateMainControls();
    SetWindowPos(g_main, nullptr, 0, 0, S(1040), S(660), SWP_NOMOVE | SWP_NOZORDER);
    Layout();
    ShowPage(0);
    CreateFlyout();   // verborgen; ohne Flyout bleiben Menue und Fenster nutzbar
    ApplyTheme();

    g_taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    ZeroMemory(&g_nid, sizeof g_nid);
    g_nid.cbSize = sizeof g_nid;
    g_nid.hWnd = g_main;
    g_nid.uID = 1;
    g_nid.uCallbackMessage = WM_APP_TRAY;
    Refresh();
    UpdateTray(NIM_ADD);
    if (!startHidden) ShowMain();
    CheckWireGuardOnStart();
    ShowPrivacyNoticeOnce();
    SetTimer(g_main, TIMER_UPDATE, 60u * 1000u, nullptr);   // erste automatische Pruefung nach 1 Minute

    // Nachrichtenschleife: wartet zusaetzlich auf das Zustandssignal des Dienstes.
    MSG msg;
    for (;;) {
        const DWORD n = g_stateEv ? 1 : 0;
        const DWORD r = MsgWaitForMultipleObjectsEx(n, &g_stateEv, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (n && r == WAIT_OBJECT_0) { Refresh(); continue; }
        if (r == WAIT_FAILED) { CloseHandle(g_stateEv); g_stateEv = nullptr; Sleep(100); }
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) {
                if (g_stateEv) CloseHandle(g_stateEv);
                if (g_mutex) CloseHandle(g_mutex);
                return static_cast<int>(msg.wParam);
            }
            // Tastaturbedienung (Tab, Esc, Enter) fuer das Fenster, zu dem die Nachricht gehoert
            HWND dlg = (g_flyout && (msg.hwnd == g_flyout || IsChild(g_flyout, msg.hwnd))) ? g_flyout : g_main;
            if (!IsDialogMessageW(dlg, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

} // namespace

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, LPWSTR, int) {
    g_inst = inst;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof icc;
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);
    if (!InitPaths(g_paths) || !RegisterClasses()) return 1;
    InitLanguage(false);

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int rc = 0;
    if (argv && argc >= 2 && (StrEq(argv[1], L"--edit") || StrEq(argv[1], L"--new") || StrEq(argv[1], L"--clip"))) {
        g_dpi = static_cast<int>(GetDpiForSystem());
        rc = RunTunnelEditor(argv[1], argc >= 3 ? argv[2] : nullptr);
    } else {
        rc = RunMain(argv && argc >= 2 && StrEq(argv[1], L"--tray"));
    }
    if (argv) LocalFree(argv);
    return rc;
}
