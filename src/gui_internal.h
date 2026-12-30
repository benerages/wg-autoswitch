#pragma once
// gui_internal.h - interne Deklarationen fuer die aufgeteilten GUI-Module von wgas-gui.exe.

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

namespace wgas::gui {

// =====================================================================================
// Konstanten und IDs
// =====================================================================================

inline constexpr wchar_t kMainClass[]   = L"WgAutoSwitchGui";
inline constexpr wchar_t kFormClass[]   = L"WgAutoSwitchForm";
inline constexpr wchar_t kFlyoutClass[] = L"WgAutoSwitchFlyout";
inline constexpr wchar_t kGuiMutex[]    = L"Local\\WgAutoSwitchGui";   // eine Oberflaeche je Sitzung
inline constexpr wchar_t kTitle[]       = L"WG-AutoSwitch";
inline constexpr WORD    kAppIcon       = 1;   // Symbol in gui.rc

enum : UINT {
    WM_APP_TRAY = WM_APP + 1,
    WM_APP_SHOW,
    WM_APP_ELEVDONE,
    WM_APP_UPDCHECK,
    WM_APP_UPDREADY,
    WM_APP_CMDDONE,
    WM_APP_STATUS,        // lParam: StatusResult* aus dem Status-Thread (Empfaenger gibt frei), 0 = Speicherfehler
};
enum : UINT_PTR { TIMER_REFRESH = 1, TIMER_RECONNECT = 2, TIMER_UPDATE = 3, TIMER_PENDING = 4, TIMER_ORPHAN = 5,
                   TIMER_PORTAL = 6,     // Sekundentakt fuer den Countdown der Portal-Anmeldung
                   TIMER_SWITCHNOTE = 7,     // Hinweis bei Tunnelwechsel: Entprellung
                   TIMER_RETRY = 8 };        // Sekundentakt: Zeit bis zum naechsten Startversuch
inline constexpr UINT kNinBalloonUserClick = WM_USER + 5;   // NIN_BALLOONUSERCLICK
inline constexpr int  kFlyMaxTun           = 6;

enum : int {
    IDC_STATUS = 100, IDC_INSTALL, IDC_TUNLIST, IDC_CONNECT, IDC_AUTO,
    IDC_IMPORT, IDC_CLIP, IDC_EXPORT, IDC_EDIT, IDC_REMOVE,
    IDC_TRUST, IDC_RULES, IDC_RNEW, IDC_RDEL, IDC_RUP, IDC_RDOWN,
    IDC_DEFLBL, IDC_DEFAULT, IDC_NONET, IDC_CAPTIVE, IDC_DEBLBL, IDC_DEBOUNCE, IDC_APPLY, IDC_HEALTH, IDC_FALLBACK, IDC_LEAK,
    IDC_BACKUP, IDC_RESTORE,
    IDC_LOCTEXT, IDC_LOCATION,   // Verhalten: Hinweis "WLAN-Name nicht lesbar" und "Standorteinstellungen oeffnen"
    IDC_F_NAME = 300, IDC_F_TYPE, IDC_F_SSID, IDC_F_BSSID, IDC_F_MAC, IDC_F_DNS, IDC_F_TUNNEL, IDC_F_TEXT, IDC_F_HINT,
    IDC_L_NAME = 360, IDC_L_TYPE, IDC_L_SSID, IDC_L_BSSID, IDC_L_MAC, IDC_L_DNS, IDC_L_TUNNEL,
    IDC_PW1 = 380, IDC_PW2,   // Passwortfelder (Sicherung)
    IDF_GEAR = 400, IDF_MAIN, IDF_TRUST, IDF_P15, IDF_P60, IDF_P480, IDF_MANAGE, IDF_LOCATION,
    IDF_MORE,         // "+N weitere": mehr Tunnel als kFlyMaxTun, oeffnet das Hauptfenster
    IDF_PORTAL,       // Netzkarte: "Anmeldeseite? Im Portal anmelden" (fremde Netze, auch ohne erkanntes Portal)
    IDF_TUN0 = 420,   // IDF_TUN0 .. IDF_TUN0 + kFlyMaxTun - 1
    IDC_NAV_TUN = 500, IDC_NAV_RULES, IDC_NAV_OPTS, IDC_NAV_LOG, IDC_DISCARD, IDC_LOG, IDC_LOGTEXT, IDC_LOG_OPEN,
    IDC_TILE, IDC_HEAD,
    IDC_OPTSCROLL,   // Verhalten: senkrechte Bildlaufleiste, nur wenn der Inhalt nicht passt
    IDC_TUNMORE,     // Tunnel: "..." im Kopf (Als ZIP exportieren)
    IDC_CURMORE,     // Tunnel: "..." in der Karte des laufenden Tunnels
    IDC_LOGF_ALL, IDC_LOGF_SWITCH, IDC_LOGF_ERROR,   // Protokoll: Filter
};

enum : UINT {
    ID_TRAY_OPEN = 1000, ID_TRAY_DISCONNECT, ID_TRAY_AUTO, ID_TRAY_PAUSE15, ID_TRAY_PAUSE60, ID_TRAY_PAUSE480,
    ID_TRAY_RESUME, ID_TRAY_AUTOSTART, ID_TRAY_EXIT, ID_TRAY_LANG_AUTO, ID_TRAY_LANG_DE, ID_TRAY_LANG_EN,
    ID_TRAY_UPDATE_CHECK, ID_TRAY_UPDATE_AUTO, ID_TRAY_UPDATE_INSTALL, ID_TRAY_ABOUT,
    ID_TRAY_THEME_AUTO, ID_TRAY_THEME_LIGHT, ID_TRAY_THEME_DARK,
    ID_TRAY_PORTAL,   // Portal-Anmeldung starten bzw. beenden
    ID_TRAY_NOTIFY_SWITCH,   // Benachrichtigung bei Tunnelwechsel an/aus
    ID_TRAY_STARTSVC,        // Dienst starten (UAC)
    ID_TRAY_TUNNEL0 = 1100,
};

// =====================================================================================
// Palette
// =====================================================================================

namespace fc {
extern COLORREF Bg, Surface, Border, Divider, Text, Text2, Blue, BlueSoft, Gray, GrayDot, Orange, Pressed;
extern COLORREF WarnBg, WarnBorder, WarnText, Danger;
}

// =====================================================================================
// Gemeinsamer Zustand
// =====================================================================================

// Hauptschaltflaeche des Flyouts
enum class FlyAction : int { None, Disconnect, Connect, Resume, Auto, OpenMain, PortalStart, PortalStop,
                             Retry, StartService, InstallService, Import, Wifi };

struct FlyState {
    COLORREF card;
    wchar_t  head[96];
    wchar_t  reason[360];
    wchar_t  stats[64];          // leer = keine Zeile
    wchar_t  action[64];
    FlyAction actionCmd;
    bool     actionOutline;      // Schutz abschalten: nur als Umriss, sichere Aktionen gefuellt
    bool     actionShield;       // braucht Administratorrechte: Schild vor der Beschriftung
    bool     actionOff;          // Knopf gesperrt (Aktion laeuft schon)
    wchar_t  connectName[kNameLen];
    wchar_t  netTitle[160];      // Netzname
    wchar_t  netSub[160];        // "WLAN, Internet verfuegbar"
    wchar_t  netRule[kRuleLen];  // passende Regel; leer = unbekanntes Netz
    int      nTun;
    wchar_t  tunName[kFlyMaxTun][kNameLen];   // Tunnelname (nicht Listenposition: g_m kann sich aendern)
    int      tunState[kFlyMaxTun];
    bool     tunDefault[kFlyMaxTun];          // Standardtunnel
    int      moreTun;            // weitere Tunnel, die nicht mehr in die Liste passen
    bool     showPause;
    bool     portalPrompt;       // Karte fordert zur Portal-Anmeldung auf
    bool     busy;               // ein Befehl an den Dienst laeuft: Schaltknoepfe gesperrt
    bool     trustOk;            // "Als vertraut speichern" moeglich
    bool     locHint;            // Standorthinweis in der Netzkarte
    bool     portalLink;         // Link "Im Portal anmelden" in der Netzkarte (fremdes Netz, Tunnel vorgesehen)
    // Hauptfenster: Statusfeld links (Titel, Tunnel und Netz, kurzer Grund) und Karte des laufenden Tunnels
    wchar_t  tileHead[96];
    wchar_t  tileNet[200];
    wchar_t  tileWhy[120];
    wchar_t  runWhy[360];
    wchar_t  startErr[300];      // Tunnel startet nicht: Ursache ohne Restzeit, "" = keiner
};

extern StatusModel     g_m;
extern Config          g_edit;
extern bool            g_dirty;
extern HINSTANCE       g_inst;
extern HWND            g_main;
extern HWND            g_flyout;
extern int             g_dpi;
extern HFONT           g_font, g_mono;
extern HFONT           g_fontBold, g_fontHead, g_fontSmall, g_fontTitle, g_fontIcon;
extern HBRUSH          g_brBg, g_brSurface, g_brWarn, g_brInfo;
extern HICON           g_icons[4];
extern NOTIFYICONDATAW g_nid;
extern int             g_page;
extern bool            g_darkUi;
extern bool            g_inMenu;

// =====================================================================================
// gui_theme.cpp - Design, Schriften, Zeichenhilfen, Symbole, Hover
// =====================================================================================

int      S(int v);
COLORREF Blend(COLORREF a, COLORREF b, int pct);
bool     TaskbarLight();
bool     AppsDark();
bool     WantDark();
void     ApplyPalette(bool dark);
COLORREF CardFg(COLORREF card);
void     CreateFonts();
void     CreateMainFonts();
void     CreateIcons();
HICON    TrayIcon(int i);    // g_icons[i] oder ein Systemsymbol, falls die Erzeugung scheiterte
BOOL CALLBACK SetFontProc(HWND h, LPARAM font);
BOOL CALLBACK ThemeChildProc(HWND h, LPARAM);
void     ApplyTheme();
LRESULT  DrawToggle(const NMCUSTOMDRAW* cd);   // Kontrollkaestchen als Schalter
LRESULT  DrawChip(const NMCUSTOMDRAW* cd);     // Optionsfeld als Filterknopf

void FillRound(HDC dc, const RECT& r, int radius, COLORREF fill, COLORREF border);
void FillDot(HDC dc, int cx, int cy, int radius, COLORREF c);
void FillRectColor(HDC dc, const RECT& r, COLORREF c);
void DrawTextIn(HDC dc, HFONT f, COLORREF c, RECT r, const wchar_t* s, UINT flags);
int  TextHeight(HFONT f, int width, const wchar_t* s);
// Groesse der Systemschrift ("Text vergroessern" in Windows): Masse wachsen mit der Schrift, bleiben aber
// bei Standardgroesse wie entworfen. FitHeight: max(px, Zeilenhoehe + padPx); FitWidth: max(px, Textbreite + padPx).
int  FontLineHeight(HFONT f);
int  FitHeight(int px, HFONT f, int padPx);
int  TextWidth(HFONT f, const wchar_t* s);
int  FitWidth(int px, HFONT f, const wchar_t* s, int padPx);
void FocusRing(HDC dc, RECT r, int inset, int thick, int radius);
// Kleines Schild ("Standard") links ab x, senkrecht mittig um cy. Rueckgabe: Breite.
int  TagWidth(HFONT f, const wchar_t* s, int pad);
int  DrawTag(HDC dc, HFONT f, int x, int cy, const wchar_t* s, int pad, COLORREF fill = fc::BlueSoft);
void DrawDots(HDC dc, const RECT& r, int radius, COLORREF c);   // "..." mittig in r
void DrawShield(HDC dc, int x, int y, int size, COLORREF c);
void DrawNavIcon(HDC dc, int page, int cx, int cy, COLORREF c, COLORREF bg);

LRESULT CALLBACK HoverSubclass(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR);
// Einzeiliges Eingabefeld: Text senkrecht mittig (SetWindowSubclass mit ID 3, danach SWP_FRAMECHANGED).
LRESULT CALLBACK CenterEditSubclass(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR);
LRESULT CALLBACK ListSubclass(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR);
bool IsHot(HWND h);
bool IsHotItem(HWND list, int i);

// =====================================================================================
// gui_editor.cpp - Modale Formulare und Admin-Tunnel-Editor
// =====================================================================================

LRESULT CALLBACK FormProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);
int RunTunnelEditor(const wchar_t* mode, const wchar_t* arg);
// Passwort fuer Sicherung (backup = true: zwei Felder, mindestens kMinBackupPasswordChars Zeichen) bzw.
// Wiederherstellung (ein Feld). out: UTF-16, nach Gebrauch mit SecureZeroMemory loeschen. false = abgebrochen.
// Passwortdialog: Sicherung (zweimal), Wiederherstellung (einmal), ZIP-Export (zweimal, nur ASCII).
enum class PwMode { Backup, Restore, ZipExport };
bool AskBackupPassword(HWND owner, PwMode mode, wchar_t* out, int cap);

// =====================================================================================
// gui_eventlog.cpp - Ereignisprotokoll des Dienstes
// =====================================================================================

void FillLog(bool force);
void LayoutLog();                                // Breite oder Schrift geaendert: Zeilenhoehen neu
void SetLogFilter(int id);                       // IDC_LOGF_ALL, _SWITCH, _ERROR
void DrawLogItem(const DRAWITEMSTRUCT* d);
const wchar_t* LogNote();                        // Hinweis ueber der Liste (Lesefehler, keine Eintraege), "" = keiner
LRESULT CALLBACK LogListProc(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR);
void FreeEventLog();

// =====================================================================================
// gui_flyout.cpp - Tray-Flyout
// =====================================================================================

const TunInfo* RunningTunnel();
void BuildFlyState(FlyState& s);
bool FlyoutVisible();
void FlyoutUpdate();
void HideFlyout();
void ShowFlyout();
void ToggleFlyout();
void FlyoutFontsChanged();   // Systemschrift geaendert: Flyout schliessen, Schriften beim naechsten Oeffnen neu
bool CreateFlyout();
LRESULT CALLBACK FlyoutProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);

// =====================================================================================
// gui.cpp - Hauptfenster, Tray, IPC, Updates (von den anderen Modulen aufgerufen)
// =====================================================================================

HWND  Ctl(HWND parent, const wchar_t* cls, const wchar_t* text, DWORD style, int id, DWORD ex = 0);
HWND  Item(int id);
void  Msg(HWND owner, const wchar_t* text, UINT icon = MB_ICONINFORMATION);
enum class TextRes { Empty, Ok, TooLong };
// Liest ein Eingabefeld ohne fuehrende/abschliessende Leerzeichen. TooLong: passt nicht in cap (out leer).
TextRes GetText(HWND h, wchar_t* out, int cap);
void  WgasExe(wchar_t* out, size_t cap);
DWORD GetUserDword(const wchar_t* name, DWORD def);
bool  SetUserDword(const wchar_t* name, DWORD v);
// Lesbarer Fehlertext ("<Windows-Meldung> (Fehler <n>)") in der Sprache der Oberflaeche, soweit vorhanden.
void  ErrorText(DWORD e, wchar_t* out, size_t cap);
// Datenmenge bzw. Uhrzeit (FILETIME, UTC) nach dem Gebietsschema des Benutzers.
void  FormatBytesUi(ULONG64 v, wchar_t* out, size_t cap);
void  FormatTimeUi(ULONGLONG fileTime, wchar_t* out, size_t cap);
const TunInfo* FindTun(const wchar_t* name);
bool  CommandBusy();
bool  StatusKnown();      // mindestens eine Statusabfrage ist abgeschlossen
// Zustand des Dienstes laut Dienstverwaltung bei der letzten Abfrage (nur ohne Verbindung von Belang)
enum class SvcState { Missing, Stopped, Starting, Running };
SvcState ServiceState();
bool  ServiceStarting();  // "Dienst starten" laeuft (UAC-Aktion oder Warten auf die erste Antwort)
void  StartService();
void  InstallService();
void  ImportTunnel();     // Dateiauswahl, dann Editor per UAC
void  OpenWifiList();     // WLAN-Liste von Windows
int   RetryLeft();        // Sekunden bis zum naechsten Startversuch des Dienstes, 0 = keiner geplant
// Portal-Anmeldung (nur der Browser hat Netzzugang, Tunnel aus): aktiv laut Dienst; Restzeit in Sekunden,
// lokal heruntergezaehlt seit der letzten Statusabfrage. Start/Stopp laufen ueber den Befehls-Thread.
bool  PortalLoginActive();
int   PortalLoginLeft();
void  StartPortalLogin();
void  StopPortalLogin();
// Schnittstelle, fuer die "Als vertraut speichern" eine gueltige Regel ergaebe (-1 = keine; why = Grund).
int   TrustCandidate(const wchar_t** why);
// Standorthinweis: eine verbundene WLAN-Schnittstelle liefert seit mindestens 10 s weder SSID noch BSSID.
bool  LocationHintActive();
const wchar_t* LocationHintText();
void  OpenLocationSettings();   // ms-settings:privacy-location
void  SetTextIfChanged(HWND h, const wchar_t* text);
const wchar_t* StateText(int s);
bool  OnCard(int id);
void  LogPageChanged();   // Protokoll: Hinweis ueber der Liste geaendert, neu anordnen
void  Refresh();          // fordert asynchron einen neuen Status an (Ergebnis: WM_APP_STATUS)
void  SendCommand(const wchar_t* req);
void  ShowMain();
void  TrayMenu(HWND owner, const POINT* at);
void  OnTrayCommand(UINT id);
void  ShowRuleByName(const wchar_t* name);

} // namespace wgas::gui
