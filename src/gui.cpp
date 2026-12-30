// gui.cpp - WG-AutoSwitch Oberflaeche (wgas-gui.exe): Hauptfenster, Tray, IPC und Updates.
//
// Zwei Rollen in einem Programm:
//   wgas-gui.exe [--tray]           normale Oberflaeche OHNE Adminrechte. Liest den Zustand ueber
//                                   die Named Pipe des Dienstes; verbinden/trennen/pausieren ebenso.
//   wgas-gui.exe --edit <tunnel>    Tunnel-Editor, nur per UAC (Admin) gestartet (siehe gui_editor.cpp).
//   wgas-gui.exe --new [<datei>]    Private Schluessel verlassen nie den Admin-Prozess.
//   wgas-gui.exe --clip
// Konfigurationsaenderungen (Regeln) laufen als "wgas.exe --gui setconfig <datei>" per UAC.

#include "gui_internal.h"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "shcore.lib")
#pragma comment(lib, "uxtheme.lib")
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace wgas::gui {

StatusModel     g_m;
Config          g_edit;          // in der Oberflaeche bearbeitete Kopie von g_m.cfg
bool            g_dirty;         // g_edit weicht ab und ist noch nicht uebernommen
HINSTANCE       g_inst;
HWND            g_main;
int             g_dpi = 96;
NOTIFYICONDATAW g_nid;
int             g_page;          // Verwaltungsfenster: 0 Tunnel, 1 Regeln, 2 Verhalten, 3 Protokoll
bool            g_inMenu;

namespace {

UINT       g_taskbarCreated;
HANDLE     g_stateEv[2];
HANDLE     g_mutex;
UpdateInfo g_upd;
bool       g_updChecking, g_updDownloading, g_cmdBusy;
bool       g_statusQueued;               // Refresh waehrend einer laufenden Abfrage: danach erneut abfragen
ULONGLONG  g_statusSince;                // Start der laufenden Abfrage (GetTickCount64)
bool       g_applyPending;               // ein "setconfig"-Lauf steht aus: Bearbeiten gesperrt
bool       g_haveStatus;                 // mindestens eine Statusabfrage ist abgeschlossen
bool       g_statusInFlight;             // Statusabfrage angefordert, Ergebnis steht noch aus
int        g_busyCount;                  // aufeinanderfolgende Antworten "Dienst beschaeftigt"
bool       g_lastPortal, g_lastCaptiveTo; // letzter bekannter Stand (Hinweise nur bei steigender Flanke)
ULONGLONG  g_portalDeadline;             // Ende der Portal-Anmeldung (GetTickCount64), 0 = nicht aktiv
bool       g_portalEndKnown;             // portalEndSeq schon einmal gesehen (erster Stand nach dem Start: kein Hinweis)
unsigned   g_lastPortalEnd;              // zuletzt gesehenes portalEndSeq
bool       g_healthKnown;                // healthSeq schon einmal gesehen (erster Stand nach dem Start: kein Hinweis)
unsigned   g_lastHealthSeq;              // zuletzt gesehenes healthSeq (Tunnel-Ueberwachung)
bool       g_guardSeqKnown;              // guardSeq schon einmal gesehen (erster Stand nach dem Start: kein Hinweis)
unsigned   g_lastGuardSeq;               // zuletzt gesehenes guardSeq (Schutz vor Datenlecks)
bool       g_iconic;                     // Hauptfenster minimiert
SvcState   g_svcState;                   // Dienstverwaltung: Zustand bei der letzten Abfrage
int        g_startPolls;                 // nach "Dienst starten": so oft noch im Sekundentakt nachfragen
ULONGLONG  g_retryDeadline;              // naechster Startversuch des Dienstes (GetTickCount64), 0 = keiner geplant
int        g_balloon;                    // letzter Tray-Hinweis: 0 keiner, 1 Update, 2 Captive Portal/Tunnel-Ueberwachung/-wechsel
SwitchNotifier g_switchNote;             // Hinweis bei Tunnelwechsel: Ausgangsstand und Entprellung
LocationHint   g_locTrack;               // Standorthinweis: seit wann SSID und BSSID fehlen
bool       g_locHint;                    // Standorthinweis wird angezeigt

// Hintergrund-Threads: Handles bleiben bis zum Ende bzw. bis zur Meldung erhalten (sauberes Beenden).
HANDLE     g_quitEv;                     // manuell zurueckgesetzt: Programmende / Abbruch fuer alle Threads
HANDLE     g_statusWake;                 // automatisch zurueckgesetzt: neue Statusabfrage anfordern
HANDLE     g_statusThread, g_checkThread, g_dlThread, g_cmdThread;

// Tunnelnamen der Eintraege im zuletzt aufgebauten Tray-Menue (ID_TRAY_TUNNEL0 + i).
wchar_t    g_trayTun[kMaxKnown][kNameLen];
int        g_trayTunN;

// Ergebnisse der Hintergrund-Threads; der Hauptthread liest sie erst nach der Meldung.
UpdateInfo g_updTmp;
wchar_t    g_updDir[MAX_PATH], g_updMsg[512];

struct CmdWork {
    wchar_t req[MAX_PATH + 32];   // "portal\tstart\t<Browser-Pfad>" ist der laengste Befehl
    wchar_t rsp[512];
};

// Ergebnis einer Statusabfrage aus dem Status-Thread (m.connected/err/installed sind gesetzt).
struct StatusResult {
    StatusModel m;
    SvcState    svc;                  // laut Dienstverwaltung
    wchar_t     rsp[kPipeRspChars];   // Rohantwort (nur im Status-Thread benutzt)
};
constexpr int kMaxBusy = 3;          // so oft "beschaeftigt" hintereinander, bevor "nicht erreichbar" gilt

// Admin-Aktionen per UAC. Ende wird ueber einen Threadpool-Wait gemeldet (Ersatz: Abfrage per Timer).
// Editor: Tunnel-Editor (Import, Zwischenablage, Bearbeiten); die Knoepfe einer laufenden Art sind gesperrt.
enum class Op { None, Install, Editor, Remove, SetConfig, Update, Backup, Restore, Export, StartSvc };
struct Pending {
    HANDLE  process;
    HANDLE  wait;
    Op      op;
    wchar_t tmp[MAX_PATH];
};
Pending g_pending[4];

bool OpRunning(Op op) {
    for (const Pending& p : g_pending)
        if (p.process && p.op == op) return true;
    return false;
}
bool UpdateRunning() { return OpRunning(Op::Update); }
bool BackupRunning() { return OpRunning(Op::Backup) || OpRunning(Op::Restore) || OpRunning(Op::Export); }
// Temporaere config.ini eines setconfig-Laufs bzw. Passwortordner einer Sicherung, deren Ende nicht ueberwacht
// werden kann: wird nach TIMER_ORPHAN (der Prozess liest die Datei gleich nach dem Start) oder beim Beenden geloescht.
wchar_t g_orphanTmp[MAX_PATH];
Op      g_orphanOp;
wchar_t g_backupFile[MAX_PATH];   // Zieldatei der laufenden Sicherung (Erfolgsmeldung)
constexpr wchar_t kPwFileName[] = L"pw.txt";

constexpr int kNavW    = 240;
constexpr int kNetCards = 3;     // Karten unter "Aktuelles Netz"; weitere Netze als "+N weitere"
constexpr int kTunRowH = 60;

bool    g_built;
// Letzte gueltige Konfiguration vom Dienst: wird angezeigt (gesperrt), solange er nicht erreichbar ist,
// statt Standardwerten, die wie echte Einstellungen aussaehen. Ohne sie bleiben die Felder leer.
Config  g_lastCfg;
bool    g_haveLastCfg;
int     g_ruleSel = -1;
bool    g_filling;
wchar_t g_ruleErr[320];
int     g_info;          // Hinweisbalken auf der Seite Tunnel: 0 keiner, 1 Problem, 2 Hinweis
int     g_hintW;         // Breite des Regel-Hinweises (IDC_F_HINT) laut Layout
int     g_hintNeed;      // Hoehe, die sein aktueller Text braucht (MinClientHeight)
RECT    g_rcTile, g_rcHead, g_rcDefCard, g_rcListCard, g_rcDetail, g_rcNetCard, g_rcBar;
bool    g_barShown;      // Leiste "Uebernehmen" bzw. Sperrhinweis gehoert zum aktuellen Layout
constexpr int kOptRows = 6;   // Verhalten: ohne Netz, Captive Portal, Wartezeit, Ueberwachung, Ersatztunnel, Leak-Schutz
constexpr int kLeakComboW = 230;   // Auswahlliste "Schutz vor Datenlecks" (unskaliert)
RECT    g_rcInfo, g_rcTunCard, g_rcOptRows[kOptRows], g_rcNetHead;
// Seite Verhalten: Zeilen nach Thema gruppiert (Reihenfolge der Anzeige; Nummern wie OptTitle)
constexpr int kOptGroups = 2;
constexpr int kOptOrder[kOptGroups][3] = { { 5, 3, 4 }, { 1, 2, 0 } };   // Schutz | Netzwechsel
RECT    g_rcOptHead[kOptGroups], g_rcOptCards[kOptGroups];
// Seite Tunnel: der laufende (oder schaltende) Tunnel hat eine eigene Karte, alle anderen stehen in der Liste
RECT    g_rcCurCard, g_rcTunLabel, g_rcTunNote;
int     g_curTun = -1;                // Index in g_m.tun, -1 = keiner
int     g_tunRow[kMaxKnown];          // Listenzeile -> Index in g_m.tun
int     g_tunRows;
wchar_t g_curWhy[360];                // Grund in der Karte
bool    g_startFailed;                // Hinweisbalken nennt einen Startfehler: Knopf "Jetzt erneut versuchen"
enum class TunPart { None, Connect, More };   // Knoepfe in einer Listenzeile
TunPart g_tunHot = TunPart::None, g_tunDown = TunPart::None;
int     g_tunDownRow = -1;
RECT    g_rcBackupCard;               // Verhalten: Abschnitt "Sicherung" unter den Optionen
constexpr int kBackupBtnW = 120, kRestoreBtnW = 170;   // unskaliert
RECT    g_rcLocBar;                   // Verhalten: Hinweisbalken "WLAN-Name nicht lesbar" (leer = keiner)
constexpr int kLocBtnW = 220;         // "Standorteinstellungen oeffnen" (unskaliert)
// Alle Masse unskaliert (DIP).
constexpr int kFieldH     = 30;       // Eingabefelder und geschlossene Auswahllisten: gleiche Hoehe
constexpr int kComboItemH = 24;       // Eintraege der aufgeklappten Auswahlliste
constexpr int kNetCardH   = 176;      // Karte unter "Aktuelles Netz" mit allen Zeilen
constexpr int kDebW = 70, kSecW = 80, kFallbackW = 170;   // Verhalten: Wartezeit, "Sekunden", Ersatztunnel
constexpr int kSwitchW = 48, kSwitchH = 28;   // Schalter (40 x 20) samt Platz fuer den Fokusrahmen
// Breite des Steuerelements rechts in jeder Zeile der Seite Verhalten.
constexpr int kOptCtlW[kOptRows] = { kSwitchW, kSwitchW, kDebW + 8 + kSecW, kSwitchW, kFallbackW, kLeakComboW };

// Masse, die mit der Systemschrift wachsen ("Text vergroessern" in Windows). Jedes Textband ist mindestens so
// hoch wie entworfen; was es darueber hinaus braucht, kommt auf die entworfene Gesamthoehe dazu - bei
// Standardgroesse bleibt alles pixelgleich. MeasureMain rechnet sie aus den aktuellen Schriften aus.
struct MainMetrics {
    int fieldH, comboItemH, btnH;     // Eingabefelder/Auswahllisten, Eintraege der offenen Liste, Knoepfe
    int ruleNameG, ruleSubG, ruleRowH;            // Regelliste: Zuwachs Name/Zusammenfassung, Zeilenhoehe
    int tunNameG, tunUseG, tunRowH;               // Tunnelliste: Zuwachs Name/Verwendung, Zeile
    int curNameH, curDataH, labelH;               // Karte des laufenden Tunnels: Name, Datenmenge; Gruppentitel
    int detailTitleG, detailSubG;                 // Regel-Detailkarte: Zuwachs Titel und Unterzeile
    int optTitleG, defTitleG;                     // Titel der Zeilen "Verhalten" bzw. "Alle anderen Netze"
    int netHeadG, netRowG, netCardH;              // "Aktuelles Netz": Ueberschrift, Merkmalzeilen, Kartenhoehe
};
MainMetrics g_mm;

// Zuwachs eines Textbands der Hoehe design (DIP) fuer Schrift f (0 bei Standardgroesse).
int Grow(int design, HFONT f) { return FitHeight(S(design), f, S(2)) - S(design); }

void MeasureMain() {
    g_mm.fieldH = FitHeight(S(kFieldH), g_font, S(10));
    g_mm.comboItemH = FitHeight(S(kComboItemH), g_font, S(6));
    g_mm.btnH = FitHeight(S(32), g_font, S(12));
    g_mm.ruleNameG = Grow(20, g_fontBold);
    g_mm.ruleSubG = Grow(19, g_fontSmall);
    g_mm.ruleRowH = S(52) + g_mm.ruleNameG + g_mm.ruleSubG;
    g_mm.tunNameG = Grow(20, g_fontBold);
    g_mm.tunUseG = Grow(22, g_fontSmall);
    g_mm.tunRowH = S(kTunRowH) + g_mm.tunNameG + g_mm.tunUseG;
    g_mm.curNameH = FitHeight(S(30), g_fontHead, S(2));
    g_mm.curDataH = FitHeight(S(20), g_fontBold, S(2)) + FitHeight(S(18), g_fontSmall, S(2));
    g_mm.labelH = FitHeight(S(24), g_fontBold, S(4));
    g_mm.detailTitleG = Grow(28, g_fontHead);
    g_mm.detailSubG = Grow(18, g_fontSmall);
    g_mm.optTitleG = Grow(22, g_font);
    g_mm.defTitleG = Grow(20, g_fontBold);
    g_mm.netHeadG = Grow(30, g_fontHead);
    g_mm.netRowG = Grow(22, g_font);
    g_mm.netCardH = S(kNetCardH) + 5 * g_mm.netRowG;
}

// Seite Verhalten rollt senkrecht, wenn ihr Inhalt nicht zwischen Kopf und Leiste passt. Steuerelemente, die
// nicht ganz im sichtbaren Bereich liegen, sind ausgeblendet (g_optInView); ShowOptControls entscheidet allein
// ueber ihre Sichtbarkeit (Seite, Standorthinweis, Bildlauf).
RECT    g_rcOptView;                  // sichtbarer Bereich (unter dem Kopf, ueber der Leiste)
int     g_optScroll;                  // Bildlaufposition in Pixeln (0 = oben)
int     g_optMax;                     // groesste Bildlaufposition (0 = alles passt)
int     g_wheelRem;                   // Mausrad: Rest unterhalb eines Pixels (in 1/WHEEL_DELTA)
constexpr int kOptPageIds[] = { IDC_NONET, IDC_CAPTIVE, IDC_DEBLBL, IDC_DEBOUNCE, IDC_HEALTH, IDC_FALLBACK, IDC_LEAK,
                                IDC_BACKUP, IDC_RESTORE, IDC_LOCTEXT, IDC_LOCATION };
constexpr int kOptPageN = static_cast<int>(sizeof kOptPageIds / sizeof kOptPageIds[0]);
bool    g_optInView[kOptPageN];       // Steuerelement liegt ganz im sichtbaren Bereich
RECT    g_optCtlRc[kOptPageN];        // sichtbare Flaeche (Auswahllisten geschlossen) in Fensterkoordinaten

const int kTunnelIds[] = { IDC_IMPORT, IDC_TUNMORE, IDC_TUNLIST };
const int kCurIds[]    = { IDC_CONNECT, IDC_CURMORE };
const int kInfoIds[]   = { IDC_STATUS, IDC_INSTALL, IDC_AUTO };
const int kRuleIds[]   = { IDC_DEFLBL, IDC_DEFAULT, IDC_RULES, IDC_RNEW, IDC_TRUST, IDC_RUP, IDC_RDOWN };
const int kDetailIds[] = { IDC_RDEL, IDC_L_NAME, IDC_F_NAME, IDC_L_TYPE, IDC_F_TYPE, IDC_L_SSID, IDC_F_SSID,
                           IDC_L_BSSID, IDC_F_BSSID, IDC_L_MAC, IDC_F_MAC, IDC_L_DNS, IDC_F_DNS, IDC_L_TUNNEL, IDC_F_TUNNEL };
const int kOptIds[]    = { IDC_NONET, IDC_CAPTIVE, IDC_DEBLBL, IDC_DEBOUNCE, IDC_HEALTH, IDC_FALLBACK, IDC_LEAK };
const int kLogIds[]    = { IDC_LOG, IDC_LOG_OPEN, IDC_LOGF_ALL, IDC_LOGF_SWITCH, IDC_LOGF_ERROR };
const int kBackupIds[] = { IDC_BACKUP, IDC_RESTORE };
const int kLocIds[]    = { IDC_LOCTEXT, IDC_LOCATION };

const IfKind kKinds[4] = { IfKind::Ethernet, IfKind::Wifi, IfKind::Mobile, IfKind::Other };

void Move(int id, int x, int y, int w, int h) { MoveWindow(Item(id), x, y, w, h, FALSE); }
int  TunSel() { return static_cast<int>(SendMessageW(Item(IDC_TUNLIST), LB_GETCURSEL, 0, 0)); }
// Tunnel in Listenzeile row (nullptr ausserhalb).
const TunInfo* RowTun(int row) {
    return row >= 0 && row < g_tunRows && g_tunRow[row] < g_m.nTun ? &g_m.tun[g_tunRow[row]] : nullptr;
}
const TunInfo* CurTun() { return g_curTun >= 0 && g_curTun < g_m.nTun ? &g_m.tun[g_curTun] : nullptr; }

bool OwnDir(wchar_t* out, size_t cap) {
    const DWORD n = GetModuleFileNameW(nullptr, out, static_cast<DWORD>(cap));
    if (!n || n >= cap) return false;
    wchar_t* slash = wcsrchr(out, L'\\');
    if (!slash) return false;
    slash[1] = 0;
    return true;
}

SvcState QueryServiceState() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return SvcState::Missing;
    SvcState st = SvcState::Missing;
    if (SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_QUERY_STATUS)) {
        SERVICE_STATUS ss;
        ZeroMemory(&ss, sizeof ss);
        if (!QueryServiceStatus(svc, &ss)) st = SvcState::Running;   // unklar: nicht "gestoppt" behaupten
        else st = ss.dwCurrentState == SERVICE_STOPPED ? SvcState::Stopped
                : ss.dwCurrentState == SERVICE_START_PENDING ? SvcState::Starting : SvcState::Running;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return st;
}

bool AutostartEnabled() {
    wchar_t v[MAX_PATH + 32];
    DWORD cb = sizeof v;
    return RegGetValueW(HKEY_CURRENT_USER, kRunKey, kRunValue, RRF_RT_REG_SZ, nullptr, v, &cb) == ERROR_SUCCESS;
}

bool SetAutostart(bool on) {
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kRunKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS) return false;
    bool ok = false;
    if (on) {
        wchar_t exe[MAX_PATH], cmd[MAX_PATH + 32];
        bool haveExe = false;
        if (FileExists(g_paths.guiExe)) {
            StrCopy(exe, MAX_PATH, g_paths.guiExe);
            haveExe = true;
        } else {
            const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
            haveExe = n > 0 && n < MAX_PATH;
        }
        if (haveExe && FormatExact(cmd, _countof(cmd), L"\"%ls\" --tray", exe)) {
            ok = RegSetValueExW(k, kRunValue, 0, REG_SZ, reinterpret_cast<const BYTE*>(cmd),
                                static_cast<DWORD>((wcslen(cmd) + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
        }
    } else {
        const LSTATUS rc = RegDeleteValueW(k, kRunValue);
        ok = rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND;
    }
    RegCloseKey(k);
    return ok;
}

void FirstRunDefaults() {
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kUserKey, 0, nullptr, 0, KEY_READ | KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS)
        return;
    DWORD v = 0, cb = sizeof v;
    if (RegQueryValueExW(k, L"FirstRunDone", nullptr, nullptr, reinterpret_cast<BYTE*>(&v), &cb) != ERROR_SUCCESS) {
        SetAutostart(true);
        v = 1;
        RegSetValueExW(k, L"FirstRunDone", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&v), sizeof v);
    }
    RegCloseKey(k);
}

// Passwortordner einer Sicherung: Datei ueberschreiben und loeschen (falls wgas.exe es nicht schon getan
// hat, z. B. nach UAC-Abbruch), dann den Ordner.
void CleanupPwDir(const wchar_t* dir) {
    wchar_t file[MAX_PATH];
    if (FormatExact(file, _countof(file), L"%ls\\%ls", dir, kPwFileName)) WipeFile(file);
    RemoveDirectoryW(dir);
}

// "wgas setconfig" loescht seine Quelldatei nicht; die Oberflaeche raeumt sie nach dem Ende
// des Admin-Prozesses (Erfolg, Fehler oder UAC-Abbruch) selbst weg. Ebenso den Passwortordner.
void CleanupOpTemp(Op op, const wchar_t* tmp) {
    if (!tmp || !tmp[0]) return;
    if (op == Op::SetConfig) DeleteFileW(tmp);
    else if (op == Op::Update) CleanupUpdateDir(tmp);
    else if (op == Op::Backup || op == Op::Restore || op == Op::Export) CleanupPwDir(tmp);
}

void DeleteOrphanTmp() {
    if (g_orphanTmp[0]) CleanupOpTemp(g_orphanOp, g_orphanTmp);
    g_orphanTmp[0] = 0;
    if (g_main) KillTimer(g_main, TIMER_ORPHAN);
}

VOID CALLBACK OnElevatedDone(PVOID ctx, BOOLEAN) {
    PostMessageW(g_main, WM_APP_ELEVDONE, reinterpret_cast<WPARAM>(ctx), 0);
}

// Startet exe per UAC. true nur, wenn der Prozess laeuft UND sein Ende gemeldet wird (WM_APP_ELEVDONE):
// ueber einen Threadpool-Wait oder, falls der nicht angelegt werden kann, ueber TIMER_PENDING.
bool RunElevated(HWND owner, const wchar_t* exe, const wchar_t* params, int show, Op op, const wchar_t* tmp = nullptr) {
    Pending* slot = nullptr;
    for (Pending& p : g_pending) if (!p.process) { slot = &p; break; }
    if (!slot) {   // vor dem Start pruefen: einen Prozess, dessen Ende niemand meldet, gar nicht erst starten
        Msg(owner, T(L"Es laufen bereits mehrere Admin-Aktionen. Bitte warte, bis sie fertig sind."), MB_ICONWARNING);
        CleanupOpTemp(op, tmp);
        return false;
    }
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
        const DWORD e = GetLastError();
        if (e != ERROR_CANCELLED) {
            wchar_t why[300], text[400];
            ErrorText(e, why, _countof(why));
            FormatBuf(text, _countof(text), T(L"Die Aktion konnte nicht mit Administratorrechten gestartet werden: %ls"), why);
            Msg(owner, text, MB_ICONERROR);
        }
        CleanupOpTemp(op, tmp);
        return false;
    }
    if (!sei.hProcess) {
        // Ende nicht ueberwachbar. Die temporaere config.ini liest der Prozess gleich nach dem Start:
        // verzoegert loeschen. Ein Update-Ordner bleibt liegen (die Installation kopiert ihn spaeter).
        if ((op == Op::SetConfig || op == Op::Backup || op == Op::Restore || op == Op::Export) && tmp && tmp[0]) {
            DeleteOrphanTmp();
            StrCopy(g_orphanTmp, _countof(g_orphanTmp), tmp);
            g_orphanOp = op;
            SetTimer(g_main, TIMER_ORPHAN, 60000, nullptr);
        }
        Msg(owner, T(L"Die Admin-Aktion wurde gestartet, ihr Ende kann aber nicht überwacht werden. Die Anzeige wird erst bei der nächsten Statusabfrage aktualisiert."), MB_ICONWARNING);
        return false;
    }
    slot->process = sei.hProcess;
    slot->op = op;
    StrCopy(slot->tmp, MAX_PATH, tmp ? tmp : L"");
    if (!RegisterWaitForSingleObject(&slot->wait, slot->process, OnElevatedDone, slot, INFINITE, WT_EXECUTEONLYONCE)) {
        slot->wait = nullptr;
        SetTimer(g_main, TIMER_PENDING, 1000, nullptr);   // Ersatz: Prozessende im Sekundentakt pruefen
    }
    return true;
}

bool RunWgasElevated(HWND owner, const wchar_t* params, Op op, const wchar_t* tmp = nullptr) {
    wchar_t exe[MAX_PATH], full[1024];
    WgasExe(exe, MAX_PATH);
    if (!FileExists(exe)) {
        CleanupOpTemp(op, tmp);
        Msg(owner, T(L"wgas.exe wurde nicht gefunden (gehört in denselben Ordner wie wgas-gui.exe)."), MB_ICONERROR);
        return false;
    }
    if (!FormatExact(full, _countof(full), L"--gui %ls", params)) {
        CleanupOpTemp(op, tmp);
        Msg(owner, T(L"Die Aktion konnte nicht mit Administratorrechten gestartet werden."), MB_ICONERROR);
        return false;
    }
    return RunElevated(owner, exe, full, SW_HIDE, op, tmp);
}

// Tunnel-Editor per UAC; true = laeuft und sein Ende wird gemeldet.
bool RunSelfElevated(HWND owner, const wchar_t* params) {
    wchar_t exe[MAX_PATH];
    const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (!n || n >= MAX_PATH) { Msg(owner, T(L"Die Aktion konnte nicht mit Administratorrechten gestartet werden."), MB_ICONERROR); return false; }
    return RunElevated(owner, exe, params, SW_SHOWNORMAL, Op::Editor);
}

bool AnyRunning() {
    for (int i = 0; i < g_m.nTun; ++i)
        if (g_m.tun[i].state == static_cast<int>(TState::Running)) return true;
    return false;
}

// Oeffnet eine Webseite bzw. ein Programm von Windows. what: Name fuer die Meldung ("Die Release-Seite").
// Scheitert das, meldet es die Ursache und bei Webseiten die Adresse zum Kopieren - sonst bliebe der Klick
// ohne jede Rueckmeldung.
void OpenExternal(const wchar_t* file, const wchar_t* params, const wchar_t* what) {
    SHELLEXECUTEINFOW sei;
    ZeroMemory(&sei, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.fMask = SEE_MASK_FLAG_NO_UI;
    sei.hwnd = g_main;
    sei.lpVerb = L"open";
    sei.lpFile = file;
    sei.lpParameters = params;
    sei.nShow = SW_SHOWNORMAL;
    if (ShellExecuteExW(&sei)) return;
    const DWORD e = GetLastError();
    if (e == ERROR_CANCELLED) return;
    wchar_t why[300], text[900];
    ErrorText(e, why, _countof(why));
    if (StartsWithI(file, L"https://"))
        FormatBuf(text, _countof(text), T(L"%ls konnte nicht geöffnet werden: %ls.\n\nAdresse zum Kopieren (Strg+C kopiert diese Meldung):\n%ls"),
                  what, why, file);
    else
        FormatBuf(text, _countof(text), T(L"%ls konnte nicht geöffnet werden: %ls."), what, why);
    Msg(g_main, text, MB_ICONWARNING);
}

bool SetUserValue(const wchar_t* name, DWORD type, const void* data, DWORD bytes) {
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kUserKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS) return false;
    const bool ok = RegSetValueExW(k, name, 0, type, static_cast<const BYTE*>(data), bytes) == ERROR_SUCCESS;
    RegCloseKey(k);
    return ok;
}

// Meldet eine Einstellung, die nicht gespeichert werden konnte (Registry HKCU\Software\WgAutoSwitch).
void SettingNotSaved() {
    Msg(g_main, T(L"Die Einstellung konnte nicht gespeichert werden (Registry nicht beschreibbar)."), MB_ICONWARNING);
}

bool AutoUpdateEnabled() { return GetUserDword(L"AutoUpdateCheck", 1) != 0; }

void UpdateUi();
void UpdateTray(DWORD action);
void UpdateButtons();
void LoadRuleFields(bool force);
void Layout();
void UpdateTunActions();
void SelectRule(int i);
void ShowOptControls();
void GrowToMinHeight();
int  BarHeight(int w);
bool BarWanted();
void LayoutLogPage();
void OnTunnelRow(const TunInfo* t);
void TunnelMenu(const TunInfo* t, const RECT* button, const POINT* at);

// Gateway-MAC und BSSID: eingetippte Werte in Festbreitenschrift, das leere Feld (Platzhalter "beliebig") aber in
// der normalen Schrift wie die anderen Felder - der Platzhalter verwendet immer die Schrift des Feldes.
void SyncMacFont(int id) {
    HWND e = GetDlgItem(g_main, id);
    if (!e) return;
    HFONT want = GetWindowTextLengthW(e) > 0 ? g_mono : g_font;
    if (reinterpret_cast<HFONT>(SendMessageW(e, WM_GETFONT, 0, 0)) != want)
        SendMessageW(e, WM_SETFONT, reinterpret_cast<WPARAM>(want), TRUE);
}

DWORD WINAPI CmdThread(LPVOID param) {
    CmdWork* w = static_cast<CmdWork*>(param);
    const DWORD e = PipeTransact(w->req, w->rsp, _countof(w->rsp));
    // Fenster schon zerstoert oder Warteschlange voll: Arbeitspuffer selbst freigeben.
    if (!PostMessageW(g_main, WM_APP_CMDDONE, static_cast<WPARAM>(e), reinterpret_cast<LPARAM>(w)))
        HeapFree(GetProcessHeap(), 0, w);
    return 0;
}

void CloseThread(HANDLE& h) {
    if (h) { CloseHandle(h); h = nullptr; }
}

constexpr wchar_t kPortalStart[] = L"portal\tstart";

// Startet den Browser fuer die Portal-Anmeldung im Kontext des Benutzers. Der Pfad kommt vom Dienst
// (dort geprueft) und wird von LaunchPortalBrowser trotzdem noch einmal geprueft.
bool LaunchBrowser(wchar_t* reply) {
    // Antwort "OK\t<pfad>" ohne Zeilenende; weitere Felder (Tab) gehoeren nicht zum Pfad.
    for (wchar_t* q = reply; *q; ++q)
        if (*q == L'\r' || *q == L'\n' || *q == L'\t') { *q = 0; break; }
    DWORD e = NO_ERROR;
    if (LaunchPortalBrowser(reply, e)) return true;
    if (e == ERROR_FILE_NOT_FOUND || e == ERROR_BAD_PATHNAME) {
        Msg(g_main, T(L"Der Browser für die Portal-Anmeldung wurde nicht gefunden. Die Portal-Anmeldung wird beendet."), MB_ICONERROR);
    } else {
        wchar_t why[300], msg[400];
        ErrorText(e, why, _countof(why));
        FormatBuf(msg, _countof(msg), T(L"Der Browser konnte nicht gestartet werden: %ls"), why);
        Msg(g_main, msg, MB_ICONERROR);
    }
    return false;
}

void OnCommandDone(DWORD e, CmdWork* w) {
    g_cmdBusy = false;
    CloseThread(g_cmdThread);
    wchar_t text[400];
    bool launchBrowser = false;
    switch (e) {
    case NO_ERROR:
        if (w && StartsWithI(w->rsp, L"ERR\t")) Msg(g_main, w->rsp + 4, MB_ICONERROR);
        else if (w && StartsWithI(w->req, kPortalStart) && StartsWithI(w->rsp, L"OK\t")) launchBrowser = true;
        break;
    case ERROR_TIMEOUT:
        Msg(g_main, T(L"Der Dienst hat nicht rechtzeitig geantwortet. Die Umschaltung läuft womöglich noch – die Anzeige wird aktualisiert, sobald sie fertig ist."), MB_ICONWARNING);
        break;
    case ERROR_PIPE_BUSY:
    case ERROR_SEM_TIMEOUT:
        Msg(g_main, T(L"Der Dienst ist gerade beschäftigt (er schaltet vermutlich einen Tunnel). Bitte gleich noch einmal versuchen."), MB_ICONWARNING);
        break;
    case ERROR_ACCESS_DENIED:
        Msg(g_main, T(L"Der Dienst hat die Anfrage abgelehnt (Zugriff verweigert)."), MB_ICONERROR);
        break;
    case ERROR_SERVICE_NOT_ACTIVE:
    case ERROR_FILE_NOT_FOUND:
        Msg(g_main, T(L"Der Dienst WG-AutoSwitch läuft nicht. Wähle «Dienst starten» im Fenster oder über das Tray-Symbol."), MB_ICONERROR);
        break;
    default: {
        wchar_t why[300];
        ErrorText(e, why, _countof(why));
        FormatBuf(text, _countof(text), T(L"Der Dienst WG-AutoSwitch ist nicht erreichbar: %ls"), why);
        Msg(g_main, text, MB_ICONERROR);
        break;
    }
    }
    // Portal-Anmeldung gestartet: Browser mit dem vom Dienst ermittelten Pfad oeffnen. Scheitert das,
    // die Anmeldung gleich wieder beenden - sonst bliebe der Tunnel ohne Nutzen bis zu 5 Minuten aus.
    if (launchBrowser && !LaunchBrowser(w->rsp + 3)) SendCommand(L"portal\tstop");
    if (w) HeapFree(GetProcessHeap(), 0, w);
    UpdateButtons();
    FlyoutUpdate();
    Refresh();
}

void UpdateTray(DWORD action) {
    CreateIcons();
    int icon = 0;
    wchar_t tip[128];
    if (!g_m.connected) {
        icon = g_haveStatus ? 3 : 0;
        if (g_haveStatus) FormatBuf(tip, _countof(tip), T(L"%ls – Dienst nicht erreichbar"), kTitle);
        else FormatBuf(tip, _countof(tip), L"%ls – %ls", kTitle, T(L"Status wird abgefragt …"));
    } else {
        const bool running = AnyRunning();
        const bool paused = StrEq(g_m.mode, kModePaused), manual = StrEq(g_m.mode, kModeManual);
        const bool portalLogin = PortalLoginActive();
        const bool special = paused || manual || g_m.captive || portalLogin;
        // Ein Tunnel ist vorgesehen, laeuft aber nicht: nicht wie ein vertrautes Netz (grau) anzeigen.
        const bool unprotected = !running && !special && g_m.target[0];
        icon = running ? 1 : (special || unprotected) ? 2 : 0;
        if (portalLogin) {
            FormatBuf(tip, _countof(tip), L"%ls – %ls", kTitle, T(L"Portal-Anmeldung (nur der Browser hat Netzzugang)"));
        } else if (unprotected) {
            FormatBuf(tip, _countof(tip), T(L"%ls – nicht verbunden – %ls"), kTitle, g_m.target);
        } else {
            const wchar_t* modeText = paused ? T(L" (pausiert)") : manual ? T(L" (manuell)")
                                    : g_m.captive ? T(L" (Captive Portal)") : L"";
            FormatBuf(tip, _countof(tip), L"%ls – %ls%ls", kTitle, g_m.target[0] ? g_m.target : T(L"kein Tunnel"), modeText);
        }
    }
    if (g_updDownloading) Appendf(tip, _countof(tip), L"\n%ls", T(L"Update wird heruntergeladen …"));
    else if (UpdateRunning()) Appendf(tip, _countof(tip), L"\n%ls", T(L"Update wird installiert …"));
    g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE | NIF_SHOWTIP;
    g_nid.hIcon = TrayIcon(icon);
    StrCopy(g_nid.szTip, _countof(g_nid.szTip), tip);
    if (action == NIM_ADD) {
        Shell_NotifyIconW(NIM_ADD, &g_nid);
        g_nid.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &g_nid);
    } else {
        Shell_NotifyIconW(action, &g_nid);
    }
    SendMessageW(g_main, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(TrayIcon(icon)));
}

// Tray-Hinweis (Sprechblase). kind: 1 Update (Klick zeigt den Update-Dialog), 2 Captive Portal,
// Tunnel-Ueberwachung oder Tunnelwechsel (Klick oeffnet das Flyout).
void ShowBalloon(int kind, const wchar_t* title, const wchar_t* text) {
    g_balloon = kind;
    g_nid.uFlags = NIF_INFO;
    g_nid.dwInfoFlags = NIIF_INFO;
    StrCopy(g_nid.szInfoTitle, _countof(g_nid.szInfoTitle), title);
    StrCopy(g_nid.szInfo, _countof(g_nid.szInfo), text);
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

bool MainVisible() { return IsWindowVisible(g_main) && !IsIconic(g_main); }

void HideMain() {
    ShowWindow(g_main, SW_HIDE);
    KillTimer(g_main, TIMER_REFRESH);
}

using TaskDialogIndirectFn = HRESULT(WINAPI*)(const TASKDIALOGCONFIG*, int*, int*, BOOL*);

// TaskDialogIndirect aus comctl32 v6 (Manifest); nullptr, falls nicht vorhanden (Aufrufer: MessageBox).
TaskDialogIndirectFn TaskDialogFn() {
    HMODULE cc = GetModuleHandleW(L"comctl32.dll");
    return cc ? reinterpret_cast<TaskDialogIndirectFn>(reinterpret_cast<void*>(GetProcAddress(cc, "TaskDialogIndirect")))
              : nullptr;
}

void ShowPrivacyNoticeOnce() {
    if (GetUserDword(L"PrivacyNoticeShown", 0)) return;
    SetUserDword(L"PrivacyNoticeShown", 1);   // scheitert das, erscheint der Hinweis beim naechsten Start erneut
    wchar_t text[900];
    FormatBuf(text, _countof(text),
              T(L"WG-AutoSwitch sucht einmal täglich auf GitHub nach einer neuen Version (api.github.com).\n\nÜbertragen werden dabei nur die üblichen Daten einer HTTPS-Anfrage (IP-Adresse, Programmversion) – keine Netz- oder Konfigurationsdaten. Updates werden erst nach deiner Bestätigung installiert.\n\nAbschalten: Tray-Menü › Automatisch nach Updates suchen.\nDatenschutz: https://github.com/%ls/blob/master/PRIVACY.md"),
              WGAS_REPO_WSTR);
    MessageBoxW(g_main, text, kTitle, MB_OK | MB_ICONINFORMATION);
}

void ShowAbout() {
    wchar_t text[1000];
    FormatBuf(text, _countof(text),
              T(L"WG-AutoSwitch %ls\nDienst: %ls\n\nSchaltet WireGuard-Tunnel je nach Netz automatisch.\nhttps://github.com/%ls\n\nLizenz: MIT · geschrieben mit Claude (Anthropic)"),
              WGAS_VERSION_WSTR, g_m.svcVersion[0] ? g_m.svcVersion : L"–", WGAS_REPO_WSTR);
    Appendf(text, _countof(text), L"\n\n%ls",
            T(L"WireGuard ist eine eingetragene Marke von Jason A. Donenfeld. WG-AutoSwitch ist nicht mit dem WireGuard-Projekt verbunden."));
    MessageBoxW(g_main, text, kTitle, MB_OK | MB_ICONINFORMATION);
}

void OpenReleasePage() {
    wchar_t url[256];
    if (IsProjectUrl(g_upd.pageUrl)) StrCopy(url, _countof(url), g_upd.pageUrl);
    else FormatBuf(url, _countof(url), L"https://github.com/%ls/releases", WGAS_REPO_WSTR);
    OpenExternal(url, nullptr, T(L"Die Release-Seite"));
}

bool Quitting() { return g_quitEv && WaitForSingleObject(g_quitEv, 0) == WAIT_OBJECT_0; }

// Fragt den Dienst ab (blockiert bis zu ~17 s, daher nie im Fenster-Thread). nullptr bei Speichermangel.
StatusResult* QueryStatus() {
    StatusResult* r = static_cast<StatusResult*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(StatusResult)));
    if (!r) return nullptr;
    const DWORD e = PipeTransact(L"status", r->rsp, kPipeRspChars);
    if (e == NO_ERROR) ParseStatus(r->rsp, r->m);
    else ResetConfig(r->m.cfg);
    r->m.connected = e == NO_ERROR;
    r->m.err = e;
    r->svc = r->m.connected ? SvcState::Running : QueryServiceState();
    r->m.installed = r->svc != SvcState::Missing;
    return r;
}

// Status-Thread: wartet auf g_statusWake (Anforderungen werden zusammengefasst, hoechstens eine Abfrage
// gleichzeitig) und liefert jedes Ergebnis per WM_APP_STATUS. Endet, sobald g_quitEv gesetzt ist.
DWORD WINAPI StatusThread(LPVOID) {
    const HANDLE waits[2] = { g_quitEv, g_statusWake };
    for (;;) {
        if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0 + 1) return 0;
        StatusResult* r = QueryStatus();
        if (Quitting() || !PostMessageW(g_main, WM_APP_STATUS, 0, reinterpret_cast<LPARAM>(r))) {
            if (r) HeapFree(GetProcessHeap(), 0, r);
            if (Quitting()) return 0;
        }
    }
}

DWORD WINAPI CheckThread(LPVOID manual) {
    const DWORD e = CheckLatest(g_updTmp);
    if (!Quitting()) PostMessageW(g_main, WM_APP_UPDCHECK, reinterpret_cast<WPARAM>(manual), static_cast<LPARAM>(e));
    return 0;
}

DWORD WINAPI DownloadThread(LPVOID param) {
    UpdateInfo* copy = static_cast<UpdateInfo*>(param);
    const DWORD e = DownloadUpdate(*copy, g_updDir, _countof(g_updDir), g_updMsg, _countof(g_updMsg));
    HeapFree(GetProcessHeap(), 0, copy);
    // Wird das Ergebnis nicht mehr abgeholt (Programmende), den angelegten Update-Ordner selbst loeschen.
    if (Quitting() || !PostMessageW(g_main, WM_APP_UPDREADY, 0, static_cast<LPARAM>(e))) {
        if (e == NO_ERROR) CleanupUpdateDir(g_updDir);
        g_updDir[0] = 0;
    }
    return 0;
}

void ShowThreadError(DWORD e) {
    wchar_t why[300], text[400];
    ErrorText(e, why, _countof(why));
    FormatBuf(text, _countof(text), T(L"Die Aktion konnte nicht gestartet werden: %ls"), why);
    Msg(g_main, text, MB_ICONERROR);
}

void StartUpdateCheck(bool manual) {
    if (g_updChecking || g_updDownloading) return;
    CloseThread(g_checkThread);
    g_updChecking = true;
    g_checkThread = CreateThread(nullptr, 0, CheckThread, reinterpret_cast<LPVOID>(static_cast<INT_PTR>(manual ? 1 : 0)), 0, nullptr);
    if (!g_checkThread) {
        const DWORD e = GetLastError();
        g_updChecking = false;
        if (manual) ShowThreadError(e);
    }
}

void StartUpdateInstall() {
    if (g_updDownloading || UpdateRunning()) return;
    if (!FileExists(g_paths.exe)) {
        Msg(g_main, T(L"Für Updates muss WG-AutoSwitch installiert sein (Dienst installieren)."), MB_ICONWARNING);
        return;
    }
    UpdateInfo* copy = static_cast<UpdateInfo*>(HeapAlloc(GetProcessHeap(), 0, sizeof(UpdateInfo)));
    if (!copy) { ShowThreadError(ERROR_NOT_ENOUGH_MEMORY); return; }
    *copy = g_upd;
    CloseThread(g_dlThread);
    g_updDir[0] = 0;
    g_updDownloading = true;
    g_dlThread = CreateThread(nullptr, 0, DownloadThread, copy, 0, nullptr);
    if (!g_dlThread) {
        const DWORD e = GetLastError();
        HeapFree(GetProcessHeap(), 0, copy);
        g_updDownloading = false;
        ShowThreadError(e);
    }
    UpdateTray(NIM_MODIFY);   // Tooltip zeigt den laufenden Download (UpdateTray beachtet g_updDownloading)
}

void ShowUpdateDialog() {
    if (!g_upd.available || g_updDownloading || UpdateRunning()) return;
    wchar_t ver[24], notes[620], head[160];
    FormatBuf(ver, _countof(ver), L"%u.%u.%u", g_upd.version[0], g_upd.version[1], g_upd.version[2]);
    StrCopy(notes, 600, g_upd.notes);
    if (StrLen(g_upd.notes) > 599) Appendf(notes, _countof(notes), L" …");
    // Knoepfe mit sprechender Beschriftung (eine MessageBox beschriftet Ja/Nein in der Sprache von Windows).
    enum : int { kInstall = 1001, kPage, kLater };
    FormatBuf(head, _countof(head), T(L"WG-AutoSwitch %ls ist verfügbar (installiert: %ls)."), ver, WGAS_VERSION_WSTR);
    TASKDIALOG_BUTTON buttons[] = { { kInstall, T(L"Herunterladen und installieren") },
                                    { kPage, T(L"Release-Seite öffnen") },
                                    { kLater, T(L"Später") } };
    TASKDIALOGCONFIG tc;
    ZeroMemory(&tc, sizeof tc);
    tc.cbSize = sizeof tc;
    tc.hwndParent = IsWindowVisible(g_main) ? g_main : nullptr;
    tc.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION;
    tc.pszWindowTitle = kTitle;
    tc.pszMainIcon = TD_INFORMATION_ICON;
    tc.pszMainInstruction = head;
    tc.pszContent = notes[0] ? notes : nullptr;
    tc.pButtons = buttons;
    tc.cButtons = _countof(buttons);
    tc.nDefaultButton = kInstall;
    int button = 0;
    const TaskDialogIndirectFn tdi = TaskDialogFn();
    if (!tdi || FAILED(tdi(&tc, &button, nullptr, nullptr))) {
        wchar_t text[1600];
        FormatBuf(text, _countof(text),
                  T(L"WG-AutoSwitch %ls ist verfügbar (installiert: %ls).\n\n%ls\n\nJa = herunterladen und installieren\nNein = Release-Seite öffnen\nAbbrechen = später"),
                  ver, WGAS_VERSION_WSTR, notes);
        const int r = MessageBoxW(g_main, text, kTitle, MB_YESNOCANCEL | MB_ICONINFORMATION | MB_SETFOREGROUND);
        button = r == IDYES ? kInstall : r == IDNO ? kPage : kLater;
    }
    if (button == kInstall) StartUpdateInstall();
    else if (button == kPage) OpenReleasePage();
}

// Verstaendliche Ursache eines Fehlers bei der Update-Pruefung bzw. beim Download (mit naechstem Schritt).
void UpdateErrorText(DWORD e, wchar_t* out, size_t cap) {
    if ((e & 0xFFFF0000u) == 0xE0020000u) {   // HTTP-Status (siehe update.cpp, HttpGet)
        const unsigned long status = e & 0xFFFFu;
        if (status == 403 || status == 429)
            StrCopy(out, cap, T(L"GitHub begrenzt gerade die Zahl der Anfragen. Bitte später erneut versuchen."));
        else if (status == 404)
            StrCopy(out, cap, T(L"Auf GitHub wurde kein Release gefunden."));
        else
            FormatBuf(out, cap, T(L"Der Server hat mit HTTP %lu geantwortet. Bitte später erneut versuchen."), status);
        return;
    }
    wchar_t why[300];
    ErrorText(e, why, _countof(why));
    switch (e) {
    case 12002:   // ERROR_WINHTTP_TIMEOUT
    case 12007:   // ERROR_WINHTTP_NAME_NOT_RESOLVED
    case 12029:   // ERROR_WINHTTP_CANNOT_CONNECT
    case 12030:   // ERROR_WINHTTP_CONNECTION_ERROR
        FormatBuf(out, cap, T(L"Keine Internetverbindung oder GitHub nicht erreichbar. Bitte die Verbindung prüfen. (%ls)"), why);
        break;
    case 12175:   // ERROR_WINHTTP_SECURE_FAILURE
        FormatBuf(out, cap, T(L"Die sichere Verbindung zu GitHub ist gescheitert. Häufige Ursachen: ein Proxy oder Virenschutz, der HTTPS-Verbindungen prüft, oder eine falsche Systemzeit. (%ls)"), why);
        break;
    case ERROR_INVALID_DATA:
        FormatBuf(out, cap, T(L"GitHub hat unerwartet geantwortet. Versuche es später erneut oder lade das Update von der Release-Seite. (%ls)"), why);
        break;
    default:
        FormatBuf(out, cap, T(L"%ls. Versuche es später erneut oder lade das Update von der Release-Seite."), why);
        break;
    }
}

// Datum und Uhrzeit (FILETIME, UTC) nach dem Gebietsschema des Benutzers.
void FormatDateTimeUi(ULONGLONG fileTime, wchar_t* out, size_t cap) {
    FILETIME ft;
    ft.dwLowDateTime = static_cast<DWORD>(fileTime & 0xFFFFFFFFull);
    ft.dwHighDateTime = static_cast<DWORD>(fileTime >> 32);
    SYSTEMTIME utc, loc;
    wchar_t d[32], t[32];
    if (FileTimeToSystemTime(&ft, &utc) && SystemTimeToTzSpecificLocalTime(nullptr, &utc, &loc) &&
        GetDateFormatEx(LOCALE_NAME_USER_DEFAULT, DATE_SHORTDATE, &loc, nullptr, d, _countof(d), nullptr) > 0) {
        FormatTimeUi(fileTime, t, _countof(t));
        FormatBuf(out, cap, L"%ls %ls", d, t);
        return;
    }
    FormatTimeUi(fileTime, out, cap);
}

void OnUpdateChecked(bool manual, DWORD e) {
    g_updChecking = false;
    CloseThread(g_checkThread);
    wchar_t text[700];
    if (e) {
        if (manual) {
            wchar_t why[400];
            UpdateErrorText(e, why, _countof(why));
            FormatBuf(text, _countof(text), T(L"Die Update-Prüfung ist fehlgeschlagen: %ls"), why);
            Appendf(text, _countof(text), L"\n\n%ls", T(L"Release-Seite öffnen?"));
            if (MessageBoxW(g_main, text, kTitle, MB_YESNO | MB_ICONWARNING) == IDYES) OpenReleasePage();
        } else {
            // Automatische Pruefung gescheitert (offline, Proxy, ...): in 2 Stunden erneut statt erst morgen, und
            // den Fehler fuer das Tray-Menue merken, damit ein dauerhaftes Problem nicht unbemerkt bleibt.
            const ULONGLONG failedAt = NowFileTime();
            SetUserValue(L"LastUpdateError", REG_DWORD, &e, sizeof e);
            SetUserValue(L"LastUpdateErrorTime", REG_QWORD, &failedAt, sizeof failedAt);
            SetTimer(g_main, TIMER_UPDATE, 2u * 3600u * 1000u, nullptr);
        }
        return;
    }
    if (!g_updDownloading) g_upd = g_updTmp;
    const ULONGLONG now = NowFileTime();
    SetUserValue(L"LastUpdateCheck", REG_QWORD, &now, sizeof now);
    if (GetUserDword(L"LastUpdateError", 0)) SetUserDword(L"LastUpdateError", 0);
    if (!g_upd.available) {
        if (manual) {
            FormatBuf(text, _countof(text), T(L"Du verwendest die neueste Version (%ls)."), WGAS_VERSION_WSTR);
            Msg(g_main, text);
        }
        return;
    }
    if (manual) { ShowUpdateDialog(); return; }
    wchar_t notified[32] = L"";
    DWORD cb = sizeof notified;
    RegGetValueW(HKEY_CURRENT_USER, kUserKey, L"NotifiedVersion", RRF_RT_REG_SZ, nullptr, notified, &cb);
    if (StrEq(notified, g_upd.tag)) return;
    SetUserValue(L"NotifiedVersion", REG_SZ, g_upd.tag, static_cast<DWORD>((wcslen(g_upd.tag) + 1) * sizeof(wchar_t)));
    wchar_t info[256];
    FormatBuf(info, _countof(info), T(L"WG-AutoSwitch %ls ist verfügbar. Klicken zum Anzeigen."), g_upd.tag);
    ShowBalloon(1, T(L"Update verfügbar"), info);
}

void OnUpdateDownloaded(DWORD e) {
    g_updDownloading = false;
    CloseThread(g_dlThread);
    UpdateTray(NIM_MODIFY);
    wchar_t text[800];
    if (e == kUpdateUnsigned) {
        FormatBuf(text, _countof(text), L"%ls",
                  T(L"Die Signatur dieses Releases fehlt oder ist ungültig.\n\nAutomatisch installiert werden nur Releases, deren Prüfsummen mit dem Schlüssel von WG-AutoSwitch signiert sind. Release-Seite öffnen?"));
        if (MessageBoxW(g_main, text, kTitle, MB_YESNO | MB_ICONWARNING) == IDYES) OpenReleasePage();
        return;
    }
    if (e) {
        wchar_t why[400];
        if (g_updMsg[0]) StrCopy(why, _countof(why), g_updMsg);
        else UpdateErrorText(e, why, _countof(why));
        FormatBuf(text, _countof(text), T(L"Das Update konnte nicht heruntergeladen oder geprüft werden: %ls"), why);
        Appendf(text, _countof(text), L"\n\n%ls", T(L"Release-Seite öffnen?"));
        if (MessageBoxW(g_main, text, kTitle, MB_YESNO | MB_ICONERROR) == IDYES) OpenReleasePage();
        return;
    }
    wchar_t params[MAX_PATH + 32];
    if (!FormatExact(params, _countof(params), L"update \"%ls\"", g_updDir)) {
        CleanupUpdateDir(g_updDir);
        FormatBuf(text, _countof(text), T(L"Das Update konnte nicht heruntergeladen oder geprüft werden: %ls"), T(L"Pfad zu lang"));
        Msg(g_main, text, MB_ICONERROR);
        return;
    }
    // raeumt den Ordner bei einem Fehler selbst auf
    if (!RunWgasElevated(g_main, params, Op::Update, g_updDir)) return;
    // Laeuft: Tooltip zeigt die Installation, das Tray-Menue sperrt "Update installieren" (UpdateRunning).
    // Nach Erfolg startet OnElevatedFinished die neue Oberflaeche; bei einem Fehler meldet sich wgas.exe
    // selbst (--gui), und OnElevatedFinished stellt den normalen Tooltip wieder her.
    UpdateTray(NIM_MODIFY);
    wchar_t ver[24], info[128];
    FormatBuf(ver, _countof(ver), L"%u.%u.%u", g_upd.version[0], g_upd.version[1], g_upd.version[2]);
    FormatBuf(info, _countof(info), T(L"Update auf %ls wird installiert …"), ver);
    ShowBalloon(0, kTitle, info);
}

// Erster Start nach einem Update: Hinweis mit der neuen Version. Die zuletzt gestartete Version steht
// in HKCU (LastRunVersion) und wird bei jedem Start aktualisiert; beim allerersten Start kein Hinweis.
void NoteVersionChange() {
    wchar_t last[32] = L"";
    DWORD cb = sizeof last;
    const bool haveLast = RegGetValueW(HKEY_CURRENT_USER, kUserKey, L"LastRunVersion", RRF_RT_REG_SZ, nullptr, last, &cb) == ERROR_SUCCESS;
    if (!StrEq(last, WGAS_VERSION_WSTR))
        SetUserValue(L"LastRunVersion", REG_SZ, WGAS_VERSION_WSTR, static_cast<DWORD>(sizeof(WGAS_VERSION_WSTR)));
    unsigned prev[3], cur[3];
    CurrentVersion(cur);
    if (!haveLast || !ParseVersion(last, prev) || CompareVersion(prev, cur) >= 0) return;
    wchar_t info[128];
    FormatBuf(info, _countof(info), T(L"WG-AutoSwitch wurde auf %ls aktualisiert."), WGAS_VERSION_WSTR);
    ShowBalloon(0, kTitle, info);
}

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

void RestartGui(const wchar_t* path) {
    wchar_t exe[MAX_PATH], cmd[MAX_PATH + 8];
    if (path) {
        StrCopy(exe, MAX_PATH, path);
    } else {
        const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
        if (!n || n >= MAX_PATH) return;
    }
    if (!FormatExact(cmd, _countof(cmd), L"\"%ls\"", exe)) return;
    if (g_mutex) { CloseHandle(g_mutex); g_mutex = nullptr; }
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    if (CreateProcessW(exe, cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        DestroyWindow(g_main);
    } else {
        g_mutex = CreateMutexW(nullptr, TRUE, kGuiMutex);
        Msg(g_main, T(L"Die Oberfläche konnte nicht neu gestartet werden."), MB_ICONWARNING);
    }
}

// Die laufende Oberflaeche bleibt in ihrer Sprache - sonst waeren Fenster und spaetere Meldungen gemischt, wenn
// der Neustart abgelehnt wird oder scheitert. Die Wahl gilt ab dem naechsten Start; nur die Frage steht schon
// in der neuen Sprache (beide Fassungen hier, T() liefert die laufende).
void ChangeLanguage(const wchar_t* code) {
    const Lang next = code ? (StrIEq(code, L"de") ? Lang::De : Lang::En)
                           : (PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_GERMAN ? Lang::De : Lang::En);
    if (!SetLanguageOverride(code)) { SettingNotSaved(); return; }
    if (next == CurrentLanguage()) return;   // angezeigte Sprache bleibt gleich: kein Neustart noetig
    const wchar_t* ask = next == Lang::De
        ? L"Die Sprache wird nach einem Neustart der Oberfläche übernommen. Jetzt neu starten?"
        : L"The language is applied after restarting the app. Restart now?";
    if (MessageBoxW(g_main, ask, kTitle, MB_YESNO | MB_ICONQUESTION) == IDYES) RestartGui(nullptr);
}

void SetThemeChoice(DWORD choice) {
    if (!SetUserDword(L"Theme", choice)) { SettingNotSaved(); return; }
    ApplyPalette(WantDark());
    ApplyTheme();
}

// withNone: erster Eintrag "kein Tunnel" (Text noneText, sonst "Kein Tunnel (vertrautes Netz)").
void FillTunnelChoices(HWND combo, const Config& cfg, bool withNone, const wchar_t* selected, const wchar_t* noneText = nullptr) {
    KnownTunnels names;
    names.n = 0;
    for (int i = 0; i < g_m.nTun; ++i)
        if (g_m.tun[i].state != static_cast<int>(TState::Missing) && names.n < kMaxKnown) StrCopy(names.names[names.n++], kNameLen, g_m.tun[i].name);
    for (int i = 0; i < cfg.tunnelCount; ++i)
        if (FindKnown(names, cfg.tunnels[i]) < 0 && names.n < kMaxKnown) StrCopy(names.names[names.n++], kNameLen, cfg.tunnels[i]);
    const int first = withNone ? 1 : 0;
    const wchar_t* none = noneText ? noneText : T(L"Kein Tunnel (vertrautes Netz)");
    bool same = static_cast<int>(SendMessageW(combo, CB_GETCOUNT, 0, 0)) == names.n + first;
    wchar_t item[kNameLen + 64];
    for (int i = 0; i < names.n && same; ++i) {
        if (SendMessageW(combo, CB_GETLBTEXTLEN, static_cast<WPARAM>(i + first), 0) >= static_cast<LRESULT>(_countof(item))) { same = false; break; }
        SendMessageW(combo, CB_GETLBTEXT, static_cast<WPARAM>(i + first), reinterpret_cast<LPARAM>(item));
        same = wcscmp(item, names.names[i]) == 0;
    }
    if (!same) {
        SendMessageW(combo, CB_RESETCONTENT, 0, 0);
        if (withNone) SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(none));
        for (int i = 0; i < names.n; ++i) SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(names.names[i]));
    }
    int sel = withNone ? 0 : -1;
    if (selected && selected[0])
        for (int i = 0; i < names.n; ++i) if (StrIEq(names.names[i], selected)) sel = i + first;
    if (SendMessageW(combo, CB_GETCURSEL, 0, 0) != sel) SendMessageW(combo, CB_SETCURSEL, static_cast<WPARAM>(sel), 0);
}

// Dezimaltrennzeichen des Benutzer-Gebietsschemas; nur ',' oder '.' (ParseSeconds versteht beide).
wchar_t DecimalSep() {
    wchar_t sep[8] = L"";
    return GetLocaleInfoEx(LOCALE_NAME_USER_DEFAULT, LOCALE_SDECIMAL, sep, _countof(sep)) > 0 && sep[0] == L',' ? L',' : L'.';
}

void FormatSeconds(unsigned ms, wchar_t* out, size_t cap) {
    const wchar_t sep = DecimalSep();
    unsigned frac = ms % 1000, digits = 3;
    while (frac && frac % 10 == 0) { frac /= 10; --digits; }
    if (frac) FormatBuf(out, cap, L"%u%lc%0*u", ms / 1000, sep, static_cast<int>(digits), frac);
    else FormatBuf(out, cap, L"%u", ms / 1000);
}

// SSID fuer eine Regel: 1-32 Byte UTF-8, ohne Anfuehrungszeichen und Steuerzeichen (sonst nicht in config.ini
// darstellbar, siehe AppendValue).
bool SsidUsable(const wchar_t* v) {
    for (const wchar_t* p = v; *p; ++p)
        if (*p == L'"' || *p < 0x20) return false;
    const int utf8 = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, v, -1, nullptr, 0, nullptr, nullptr);
    return utf8 > 1 && utf8 - 1 <= 32;
}

// SSID einer Schnittstelle taugt fuer "Aus aktuellem Netz": verlustfrei gelesen und in einer Regel darstellbar.
// U+FFFD: so liefern aeltere Dienste (vor 1.9.0) ungueltige Bytes - verschiedene Netze saehen gleich aus.
bool IfSsidUsable(const IfInfo& f) {
    return f.hasSsid && !f.ssidLossy && SsidUsable(f.ssid) && !wcschr(f.ssid, static_cast<wchar_t>(0xFFFD));
}

const wchar_t* ReadRuleFields(HWND h, Config& cfg, int editIndex, Rule& out) {
    Rule r;
    ZeroBytes(&r, sizeof r);
    wchar_t v[kDnsLen];
    if (GetText(GetDlgItem(h, IDC_F_NAME), v, kRuleLen) != TextRes::Ok || !IsValidRuleName(v)) return T(L"Name: 1–47 Zeichen aus A–Z, a–z, 0–9, _ . -");
    for (int i = 0; i < cfg.ruleCount; ++i)
        if (i != editIndex && StrIEq(cfg.rules[i].name, v)) return T(L"Es gibt bereits eine Regel mit diesem Namen.");
    StrCopy(r.name, kRuleLen, v);
    const LRESULT type = SendMessageW(GetDlgItem(h, IDC_F_TYPE), CB_GETCURSEL, 0, 0);
    if (type >= 1 && type <= 4) { r.hasKind = true; r.kind = kKinds[type - 1]; }
    if (GetWindowTextLengthW(GetDlgItem(h, IDC_F_SSID)) >= kDnsLen) return T(L"SSID: höchstens 32 Byte, ohne Anführungszeichen.");
    v[0] = 0;
    GetWindowTextW(GetDlgItem(h, IDC_F_SSID), v, kDnsLen);
    if (v[0]) {
        if (!SsidUsable(v)) return T(L"SSID: höchstens 32 Byte, ohne Anführungszeichen.");
        r.hasSsid = true;
        StrCopy(r.ssid, kSsidLen, v);
    }
    TextRes tr = GetText(GetDlgItem(h, IDC_F_BSSID), v, kDnsLen);
    if (tr != TextRes::Empty) {
        if (tr == TextRes::TooLong || !ParseMac(v, r.bssid) || MacIsZero(r.bssid)) return T(L"BSSID: Format aa:bb:cc:dd:ee:ff");
        r.hasBssid = true;
    }
    tr = GetText(GetDlgItem(h, IDC_F_MAC), v, kDnsLen);
    if (tr != TextRes::Empty) {
        if (tr == TextRes::TooLong || !ParseMac(v, r.gwMac) || MacIsZero(r.gwMac)) return T(L"Gateway-MAC: Format aa:bb:cc:dd:ee:ff");
        r.hasMac = true;
    }
    tr = GetText(GetDlgItem(h, IDC_F_DNS), v, kDnsLen);
    if (tr == TextRes::TooLong) return T(L"DNS-Suffix: höchstens 255 Zeichen.");
    if (tr == TextRes::Ok) {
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

bool RuleValid(const Config& c, int i) {
    if (!IsValidRuleName(c.rules[i].name) || !RuleStrongEnough(c.rules[i])) return false;
    if (c.rules[i].hasSsid && !SsidUsable(c.rules[i].ssid)) return false;   // sonst scheitert erst WriteConfigText
    for (int k = 0; k < c.ruleCount; ++k)
        if (k != i && StrIEq(c.rules[k].name, c.rules[i].name)) return false;
    return true;
}

void MakeUniqueName(Rule& r, const Config& c) {
    if (!r.name[0]) StrCopy(r.name, kRuleLen, T(L"regel"));
    wchar_t base[kRuleLen];
    StrCopy(base, kRuleLen, r.name);
    for (int n = 2; n < 100; ++n) {
        bool taken = false;
        for (int i = 0; i < c.ruleCount && !taken; ++i) taken = StrIEq(c.rules[i].name, r.name);
        if (!taken) return;
        wchar_t suffix[8];
        FormatBuf(suffix, _countof(suffix), L"-%d", n);
        base[kRuleLen - 1 - StrLen(suffix)] = 0;
        FormatBuf(r.name, kRuleLen, L"%ls%ls", base, suffix);
    }
}

void ShowPage(int page) {
    g_page = page;
    for (int id : kTunnelIds) ShowWindow(Item(id), page == 0 ? SW_SHOW : SW_HIDE);
    if (page == 0 && g_tunRows == 0) ShowWindow(Item(IDC_TUNLIST), SW_HIDE);
    for (int id : kInfoIds) ShowWindow(Item(id), SW_HIDE);
    for (int id : kRuleIds) ShowWindow(Item(id), page == 1 ? SW_SHOW : SW_HIDE);
    const bool detail = page == 1 && g_ruleSel >= 0 && g_ruleSel < g_edit.ruleCount;
    for (int id : kDetailIds) ShowWindow(Item(id), detail ? SW_SHOW : SW_HIDE);
    ShowWindow(Item(IDC_F_HINT), page == 1 ? SW_SHOW : SW_HIDE);
    // Seite Verhalten: Seitenwechsel beginnt oben; Sichtbarkeit haengt dort auch vom Bildlauf ab.
    // Layout immer: die Breite der Ueberschrift haengt von der Seite ab.
    g_optScroll = 0;
    g_wheelRem = 0;
    Layout();
    ShowOptControls();
    for (int id : kLogIds) ShowWindow(Item(id), page == 3 ? SW_SHOW : SW_HIDE);
    const wchar_t* heads[] = { T(L"Tunnel"), T(L"Regeln"), T(L"Verhalten"), T(L"Protokoll") };
    SetWindowTextW(Item(IDC_HEAD), heads[page]);
    if (page == 3) { FillLog(true); LayoutLogPage(); }
    else ShowWindow(Item(IDC_LOGTEXT), SW_HIDE);
    UpdateButtons();
    RedrawWindow(g_main, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

void JoinList(const wchar_t* const* parts, int n, wchar_t* out, size_t cap) {
    out[0] = 0;
    for (int i = 0; i < n; ++i) {
        if (i > 0) Appendf(out, cap, L"%ls", i == n - 1 ? T(L" und ") : L", ");
        Appendf(out, cap, L"%ls", parts[i]);
    }
}

void RuleSummary(const Rule& r, const Config& c, wchar_t* title, size_t tcap, wchar_t* sub, size_t scap) {
    wchar_t tun[kNameLen + 32];
    if (r.tunnel == kNoTunnel) StrCopy(tun, _countof(tun), T(L"kein Tunnel"));
    else FormatBuf(tun, _countof(tun), T(L"Tunnel %ls"), r.tunnel >= 0 && r.tunnel < c.tunnelCount ? c.tunnels[r.tunnel] : L"?");
    FormatBuf(title, tcap, L"%ls, %ls", r.hasKind ? KindName(r.kind) : T(L"Beliebiges Netz"), tun);
    if (!sub) return;
    const wchar_t* parts[4];
    int n = 0;
    if (r.hasMac) parts[n++] = T(L"Gateway-MAC");
    if (r.hasDns) parts[n++] = T(L"DNS-Suffix");
    if (r.hasSsid) parts[n++] = T(L"SSID");
    if (r.hasBssid) parts[n++] = T(L"BSSID");
    sub[0] = 0;
    if (!n) return;
    wchar_t list[160];
    JoinList(parts, n, list, _countof(list));
    FormatBuf(sub, scap, n == 1 ? T(L"%ls passt") : T(L"%ls passen"), list);
    if (r.tunnel == kNoTunnel) {
        wchar_t tmp[256];
        FormatBuf(tmp, _countof(tmp), T(L"Vertrautes Netz: %ls"), sub);
        StrCopy(sub, scap, tmp);
    }
}

bool IsDefaultTunnel(const TunInfo& t) {
    const Config& c = g_m.cfg;
    return c.defaultTunnel >= 0 && c.defaultTunnel < c.tunnelCount && StrIEq(c.tunnels[c.defaultTunnel], t.name);
}
bool IsFallbackTunnel(const TunInfo& t) {
    const Config& c = g_m.cfg;
    return c.fallbackTunnel >= 0 && c.fallbackTunnel < c.tunnelCount && StrIEq(c.tunnels[c.fallbackTunnel], t.name);
}

// Unterzeile: wofuer der Tunnel verwendet wird ("Standard" und "Ersatztunnel" stehen als Schild beim Namen).
void TunnelUsage(const TunInfo& t, wchar_t* out, size_t cap) {
    if (t.state == static_cast<int>(TState::Missing)) { StrCopy(out, cap, T(L"Nicht installiert")); return; }
    const Config& c = g_m.cfg;
    int rules = 0;
    const wchar_t* first = L"";
    for (int r = 0; r < c.ruleCount; ++r)
        if (c.rules[r].tunnel >= 0 && c.rules[r].tunnel < c.tunnelCount && StrIEq(c.tunnels[c.rules[r].tunnel], t.name)) {
            if (!rules++) first = c.rules[r].name;
        }
    wchar_t list[kRuleLen + 32] = L"";
    if (rules == 1) FormatBuf(list, _countof(list), T(L"Regel %ls"), first);
    else if (rules > 1) FormatBuf(list, _countof(list), T(L"%d Regeln"), rules);
    if (IsDefaultTunnel(t)) {
        StrCopy(out, cap, T(L"Für alle unbekannten Netze"));
        if (rules) Appendf(out, cap, L" · %ls", list);
    } else if (rules) {
        StrCopy(out, cap, list);
    } else if (IsFallbackTunnel(t)) {
        StrCopy(out, cap, T(L"Springt ein, wenn ein Tunnel ausfällt"));
    } else {
        StrCopy(out, cap, T(L"Von keiner Regel verwendet"));
    }
}

void SyncListNames(HWND lb, int count, const wchar_t* (*name)(int)) {
    int have = static_cast<int>(SendMessageW(lb, LB_GETCOUNT, 0, 0));
    while (have > count) SendMessageW(lb, LB_DELETESTRING, static_cast<WPARAM>(--have), 0);
    for (int i = 0; i < count; ++i) {
        wchar_t cur[320] = L"";
        if (i < have && SendMessageW(lb, LB_GETTEXTLEN, static_cast<WPARAM>(i), 0) < static_cast<LRESULT>(_countof(cur)))
            SendMessageW(lb, LB_GETTEXT, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(cur));
        if (i < have && wcscmp(cur, name(i)) == 0) continue;
        if (i < have) SendMessageW(lb, LB_DELETESTRING, static_cast<WPARAM>(i), 0);
        SendMessageW(lb, LB_INSERTSTRING, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(name(i)));
        if (i >= have) ++have;
    }
}

// Listentext (Bildschirmleser): Name und Verwendung
const wchar_t* TunRowText(int row) {
    static wchar_t text[300];
    text[0] = 0;
    if (const TunInfo* t = RowTun(row)) {
        wchar_t use[200];
        TunnelUsage(*t, use, _countof(use));
        FormatBuf(text, _countof(text), L"%ls, %ls", t->name, use);
    }
    return text;
}
const wchar_t* RuleName(int i) { return g_edit.rules[i].name; }

// Karte und Listenzeilen neu zuordnen. true: Anordnung aendert sich (Layout noetig).
bool SyncTunnelRows(const FlyState& fs) {
    int cur = -1;
    const TState order[] = { TState::Running, TState::StartPending, TState::StopPending };
    for (TState want : order)
        for (int i = 0; i < g_m.nTun && cur < 0; ++i)
            if (g_m.tun[i].state == static_cast<int>(want)) cur = i;
    int rows = 0;
    for (int i = 0; i < g_m.nTun; ++i)
        if (i != cur) g_tunRow[rows++] = i;
    const bool changed = (cur >= 0) != (g_curTun >= 0) || rows != g_tunRows || !StrEq(g_curWhy, fs.runWhy);
    g_curTun = cur;
    g_tunRows = rows;
    StrCopy(g_curWhy, _countof(g_curWhy), fs.runWhy);
    return changed;
}

void FillTunnels() {
    HWND lb = Item(IDC_TUNLIST);
    const int before = TunSel();
    wchar_t selText[320] = L"";
    if (before >= 0 && SendMessageW(lb, LB_GETTEXTLEN, static_cast<WPARAM>(before), 0) < static_cast<LRESULT>(_countof(selText)))
        SendMessageW(lb, LB_GETTEXT, static_cast<WPARAM>(before), reinterpret_cast<LPARAM>(selText));
    SyncListNames(lb, g_tunRows, TunRowText);
    int sel = -1;
    for (int i = 0; i < g_tunRows && selText[0]; ++i) if (StrIEq(TunRowText(i), selText)) sel = i;
    if (TunSel() != sel) SendMessageW(lb, LB_SETCURSEL, static_cast<WPARAM>(sel), 0);
    if (g_page == 0) ShowWindow(lb, g_tunRows ? SW_SHOW : SW_HIDE);
    InvalidateRect(lb, nullptr, FALSE);
    if (g_page == 0 && g_curTun >= 0) InvalidateRect(g_main, &g_rcCurCard, FALSE);
}

void FillRules() {
    HWND lb = Item(IDC_RULES);
    SyncListNames(lb, g_edit.ruleCount, RuleName);
    if (g_ruleSel >= g_edit.ruleCount) g_ruleSel = g_edit.ruleCount - 1;
    if (g_ruleSel < 0 && g_edit.ruleCount > 0) g_ruleSel = 0;
    if (SendMessageW(lb, LB_GETCURSEL, 0, 0) != g_ruleSel) SendMessageW(lb, LB_SETCURSEL, static_cast<WPARAM>(g_ruleSel), 0);
    InvalidateRect(lb, nullptr, FALSE);
}

void FillOptions() {
    // Einstellungen unbekannt (Dienst nie erreicht): Felder leer statt Standardwerten, die wie echte aussaehen.
    const bool blank = !g_m.connected && !g_haveLastCfg && !g_dirty;
    const wchar_t* def = !blank && g_edit.defaultTunnel >= 0 ? g_edit.tunnels[g_edit.defaultTunnel] : L"";
    FillTunnelChoices(Item(IDC_DEFAULT), g_edit, false, def);
    SendMessageW(Item(IDC_NONET), BM_SETCHECK, !blank && g_edit.noNetworkOn ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(Item(IDC_CAPTIVE), BM_SETCHECK, !blank && g_edit.captiveWait ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(Item(IDC_HEALTH), BM_SETCHECK, !blank && g_edit.healthCheck ? BST_CHECKED : BST_UNCHECKED, 0);
    const bool hasFb = g_edit.fallbackTunnel >= 0 && g_edit.fallbackTunnel < g_edit.tunnelCount;
    FillTunnelChoices(Item(IDC_FALLBACK), g_edit, true, hasFb ? g_edit.tunnels[g_edit.fallbackTunnel] : nullptr,
                      T(L"Kein Ersatztunnel"));
    if (blank) SendMessageW(Item(IDC_FALLBACK), CB_SETCURSEL, static_cast<WPARAM>(-1), 0);
    // Schutz vor Datenlecks: Eintraege in der Reihenfolge von LeakMode (0 aus, 1 beim Umschalten, 2 streng)
    HWND leak = Item(IDC_LEAK);
    if (SendMessageW(leak, CB_GETCOUNT, 0, 0) != 3) {
        SendMessageW(leak, CB_RESETCONTENT, 0, 0);
        SendMessageW(leak, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(T(L"Aus")));
        SendMessageW(leak, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(T(L"Beim Umschalten (empfohlen)")));
        SendMessageW(leak, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(T(L"Streng")));
    }
    SendMessageW(leak, CB_SETCURSEL, blank ? static_cast<WPARAM>(-1) : static_cast<WPARAM>(g_edit.leakMode), 0);
    wchar_t v[16] = L"";
    if (!blank) FormatSeconds(g_edit.debounceMs, v, _countof(v));
    g_filling = true;
    SetTextIfChanged(Item(IDC_DEBOUNCE), v);
    g_filling = false;
}

// Bearbeiten der Regeln und Optionen gesperrt: ohne gueltigen Dienststand ist g_m.cfg der Notbetrieb
// (oder leer) und darf nie als bearbeitbare Konfiguration gelten; waehrend "setconfig" laeuft ebenso.
bool EditLocked() { return !g_m.connected || !g_m.cfgValid || g_m.protoNewer || g_applyPending; }

// Angezeigte Konfiguration: die des Dienstes, ohne Verbindung die zuletzt bekannte (falls vorhanden).
const Config& ShownConfig() { return !g_m.connected && g_haveLastCfg ? g_lastCfg : g_m.cfg; }

const wchar_t* LockText() {
    if (g_applyPending) return T(L"Änderungen werden übernommen …");
    if (!g_haveStatus) return T(L"Status wird abgefragt …");
    if (!g_m.connected)
        return g_haveLastCfg ? T(L"Bearbeiten gesperrt: Der Dienst ist nicht erreichbar. Angezeigt wird der zuletzt bekannte Stand.")
                             : T(L"Bearbeiten gesperrt: Der Dienst ist nicht erreichbar.");
    if (g_m.protoNewer)
        return T(L"Bearbeiten gesperrt: Der Dienst ist neuer als diese Oberfläche. Bitte die Oberfläche neu starten.");
    if (!g_m.cfgValid) {
        // Uebernehmen ist gesperrt: die Auswege nennen, die wirklich gehen. "Notbetrieb" nur, wenn der Dienst
        // einen gespeicherten Fail-safe-Tunnel hat (sonst schaltet er gar keinen).
        static wchar_t text[700];
        const Config& c = g_m.cfg;
        const wchar_t* ways = T(L"Ausweg: Verhalten › Wiederherstellen, als Administrator «wgas setconfig <Datei> /force» oder die Datei reparieren (wgas check zeigt den Fehler) und «wgas reload».");
        if (c.defaultTunnel >= 0 && c.defaultTunnel < c.tunnelCount)
            FormatBuf(text, _countof(text), T(L"Bearbeiten gesperrt: config.ini ist ungültig. Der Dienst läuft im Notbetrieb (Tunnel %ls an); angezeigt wird dieser, nicht deine Regeln. %ls"),
                      c.tunnels[c.defaultTunnel], ways);
        else
            FormatBuf(text, _countof(text), T(L"Bearbeiten gesperrt: config.ini ist ungültig. Es gibt keinen Notbetrieb – der Dienst schaltet keinen Tunnel. %ls"), ways);
        return text;
    }
    return L"";
}

void ShowRuleHint() {
    wchar_t text[700];
    StrCopy(text, _countof(text),
            g_ruleErr[0] ? g_ruleErr
            : (g_ruleSel >= 0 ? T(L"Leere Felder gelten als beliebig. Ein vertrautes Netz braucht die Gateway-MAC und dazu DNS-Suffix, SSID oder BSSID.")
                              : T(L"Regel links auswählen oder neu anlegen.")));
    const wchar_t* why = L"";
    if (!g_ruleErr[0] && !EditLocked() && g_m.nIf > 0 && TrustCandidate(&why) < 0 && why[0]) {
        Appendf(text, _countof(text), L"\r\n\r\n");
        Appendf(text, _countof(text), T(L"«Aus aktuellem Netz» ist nicht möglich: %ls."), why);
    }
    HWND hint = Item(IDC_F_HINT);
    wchar_t cur[700];
    cur[0] = 0;
    GetWindowTextW(hint, cur, _countof(cur));
    if (wcscmp(cur, text) == 0) return;
    SetWindowTextW(hint, text);
    InvalidateRect(hint, nullptr, TRUE);
    // Laengerer Hinweis (Fehler, grosse Schrift): Mindesthoehe neu berechnen und das Fenster notfalls vergroessern.
    if (g_built && g_hintW > 0) {
        const int need = TextHeight(g_font, g_hintW, text);
        if (need != g_hintNeed) {
            g_hintNeed = need;
            RECT hr;
            GetClientRect(hint, &hr);
            if (need > hr.bottom && g_page == 1) GrowToMinHeight();
        }
    }
}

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
        SyncMacFont(IDC_F_BSSID);
        SyncMacFont(IDC_F_MAC);
        SetTextIfChanged(Item(IDC_F_DNS), r.hasDns ? r.dnsSuffix : L"");
        FillTunnelChoices(Item(IDC_F_TUNNEL), g_edit, true, r.tunnel >= 0 ? g_edit.tunnels[r.tunnel] : nullptr);
        Rule tmp;
        const wchar_t* err = ReadRuleFields(g_main, g_edit, g_ruleSel, tmp);
        StrCopy(g_ruleErr, _countof(g_ruleErr), err ? err : L"");
    } else {
        g_ruleErr[0] = 0;
    }
    g_filling = false;
    ShowRuleHint();
    InvalidateRect(g_main, &g_rcDetail, FALSE);
}

// Knoepfe der Karte des laufenden Tunnels
void UpdateTunActions() {
    const bool show = g_page == 0 && g_curTun >= 0;
    for (int id : kCurIds) ShowWindow(Item(id), show ? SW_SHOW : SW_HIDE);
    if (!show) return;
    SetTextIfChanged(Item(IDC_CONNECT), g_cmdBusy ? T(L"Schaltet …") : T(L"Trennen"));
    EnableWindow(Item(IDC_CONNECT), g_m.connected && !g_cmdBusy);
}

void UpdateButtons() {
    const bool conn = g_m.connected;
    const bool locked = EditLocked();
    const bool info = g_page == 0 && g_info != 0;
    ShowWindow(Item(IDC_STATUS), info ? SW_SHOW : SW_HIDE);
    const bool stopped = g_m.installed && !conn && g_svcState == SvcState::Stopped && !ServiceStarting();
    ShowWindow(Item(IDC_INSTALL), info && g_haveStatus && (!g_m.installed || stopped) ? SW_SHOW : SW_HIDE);
    SetTextIfChanged(Item(IDC_INSTALL), stopped ? T(L"Dienst starten") : T(L"Dienst installieren …"));
    // Admin-Aktionen: Knoepfe gesperrt, solange die gleiche Aktion noch laeuft (kein zweites UAC-Fenster).
    EnableWindow(Item(IDC_INSTALL), !OpRunning(Op::Install));
    EnableWindow(Item(IDC_IMPORT), !OpRunning(Op::Editor));
    ShowOptControls();   // u. a. Standorthinweis (nur auf der Seite Verhalten)
    const bool isAuto = StrEq(g_m.mode, kModeAuto);
    const bool autoBtn = info && conn && (!isAuto || g_startFailed);
    ShowWindow(Item(IDC_AUTO), autoBtn ? SW_SHOW : SW_HIDE);
    SetTextIfChanged(Item(IDC_AUTO), g_cmdBusy ? T(L"Schaltet …")
                                     : isAuto ? T(L"Jetzt erneut versuchen")
                                     : StrEq(g_m.mode, kModePaused) ? T(L"Automatik fortsetzen") : T(L"Zurück zur Automatik"));
    EnableWindow(Item(IDC_AUTO), !g_cmdBusy);
    UpdateTunActions();
    const int r = g_ruleSel;
    const bool full = g_edit.ruleCount >= kMaxRules;
    EnableWindow(Item(IDC_RUP), !locked && r > 0);
    EnableWindow(Item(IDC_RDOWN), !locked && r >= 0 && r + 1 < g_edit.ruleCount);
    EnableWindow(Item(IDC_RNEW), !locked && !full);
    EnableWindow(Item(IDC_TRUST), !locked && !full && conn && g_m.nIf > 0 && TrustCandidate(nullptr) >= 0);
    static const int kEditIds[] = { IDC_DEFAULT, IDC_RDEL, IDC_F_NAME, IDC_F_TYPE, IDC_F_SSID, IDC_F_BSSID, IDC_F_MAC,
                                    IDC_F_DNS, IDC_F_TUNNEL, IDC_NONET, IDC_CAPTIVE, IDC_DEBOUNCE, IDC_HEALTH,
                                    IDC_LEAK };
    for (int id : kEditIds) EnableWindow(Item(id), !locked);
    // Ersatztunnel nur mit Ueberwachung (ohne sie erkennt der Dienst keinen Ausfall)
    EnableWindow(Item(IDC_FALLBACK), !locked && SendMessageW(Item(IDC_HEALTH), BM_GETCHECK, 0, 0) == BST_CHECKED);
    // Sicherung: hoechstens ein Lauf; Wiederherstellen nicht waehrend Uebernehmen (ungueltige config.ini dagegen
    // ist gerade ein Grund zum Wiederherstellen und sperrt nicht).
    EnableWindow(Item(IDC_BACKUP), !BackupRunning());
    EnableWindow(Item(IDC_RESTORE), !BackupRunning() && !g_applyPending);
    // Leiste unten: offene Aenderungen oder Sperrhinweis. Uebernehmen nur ohne Sperre, Verwerfen nicht waehrend setconfig.
    const bool bar = BarWanted();
    ShowWindow(Item(IDC_APPLY), bar && g_dirty && !locked ? SW_SHOW : SW_HIDE);
    ShowWindow(Item(IDC_DISCARD), bar && g_dirty && !g_applyPending ? SW_SHOW : SW_HIDE);
    if (g_page == 1) ShowRuleHint();
    // Leistentext gewechselt (Sperrgrund, offene Aenderungen): Leiste so hoch, dass er ganz zu lesen ist.
    if (g_built && (bar != g_barShown || BarHeight(static_cast<int>(g_rcBar.right - g_rcBar.left)) != g_rcBar.bottom - g_rcBar.top)) {
        Layout();
        if (g_page == 1 || g_page == 2) GrowToMinHeight();
    }
    InvalidateRect(g_main, &g_rcBar, FALSE);
}

void UpdateUi() {
    wchar_t s[1200] = L"";
    int info = 0;
    FlyState fs;
    BuildFlyState(fs);
    if (!g_haveStatus) {
        info = 2;
        Appendf(s, _countof(s), L"%ls", T(L"Status wird abgefragt …"));
    } else if (!g_m.installed) {
        info = 1;
        Appendf(s, _countof(s), T(L"Der Dienst WG-AutoSwitch ist nicht installiert. Ohne Dienst gibt es keine Automatik."));
    } else if (!g_m.connected) {
        info = 1;
        Appendf(s, _countof(s), L"%ls", ServiceStarting() || g_svcState == SvcState::Starting ? T(L"Dienst startet …")
                                        : g_svcState == SvcState::Stopped ? T(L"Der Dienst läuft nicht. Die Automatik steht still, Tunnel werden nicht geschaltet.")
                                        : T(L"Dienst nicht erreichbar. Er läuft, antwortet aber nicht. Details im Protokoll."));
    } else if (!g_m.cfgValid) {
        info = 1;
        Appendf(s, _countof(s), T(L"Konfiguration ungültig: %ls"), g_m.cfgErr);
    } else if (StrEq(g_m.mode, kModePaused)) {
        info = 2;
        wchar_t t[32];
        FormatTimeUi(g_m.pausedUntil, t, _countof(t));
        Appendf(s, _countof(s), T(L"Automatik pausiert bis %ls. Danach entscheidet sie wieder selbst."), t);
    } else if (StrEq(g_m.mode, kModeManual)) {
        info = 2;
        Appendf(s, _countof(s), T(L"Von Hand geschaltet. Beim nächsten Netzwechsel entscheidet wieder die Automatik."));
    } else if (fs.startErr[0]) {
        info = 1;
        StrCopy(s, _countof(s), fs.startErr);
    } else if (g_m.captive) {
        info = 2;
        Appendf(s, _countof(s), T(L"Melde dich im Browser an, danach startet der Tunnel."));
    } else if (g_m.failsafe) {
        const bool on = RunningTunnel() != nullptr;
        info = on ? 2 : 1;
        Appendf(s, _countof(s), L"%ls", on ? T(L"Zustand unklar – Tunnel zur Sicherheit an.") : T(L"Zustand unklar, und es läuft kein Tunnel. Details im Protokoll."));
    } else if (g_m.conflict) {
        info = 2;
        Appendf(s, _countof(s), T(L"Regelkonflikt zwischen Netzen – der Standardtunnel schützt dich."));
    }
    // Hoehe des Hinweisbalkens folgt dem Text (Layout): bei neuem Text neu anordnen
    wchar_t old[1200];
    old[0] = 0;
    GetWindowTextW(Item(IDC_STATUS), old, _countof(old));
    const bool textChanged = wcscmp(old, s) != 0;
    SetTextIfChanged(Item(IDC_STATUS), s);
    g_startFailed = fs.startErr[0] != 0;
    const bool rowsChanged = SyncTunnelRows(fs);
    if (info != g_info || (info && textChanged) || rowsChanged) { g_info = info; Layout(); }
    wchar_t tt[500];
    FormatBuf(tt, _countof(tt), L"%ls. %ls. %ls", fs.tileHead, fs.tileNet, fs.reason);
    SetTextIfChanged(Item(IDC_TILE), tt);
    InvalidateRect(Item(IDC_TILE), nullptr, FALSE);

    FillTunnels();
    if (!g_dirty) { FillRules(); FillOptions(); LoadRuleFields(false); }
    else InvalidateRect(Item(IDC_RULES), nullptr, FALSE);
    if (g_page == 3) FillLog(false);
    if (g_page == 2) InvalidateRect(g_main, nullptr, FALSE);
    UpdateButtons();
}

// Texte der Seite "Verhalten" bzw. "Regeln", die umbrechen (Layout und Zeichnen muessen dieselben verwenden).
const wchar_t* OptTitle(int i) {
    return i == 0 ? T(L"Ohne Netz Tunnel an") : i == 1 ? T(L"Captive Portal abwarten (max. 5 Min.)")
         : i == 3 ? T(L"Tunnel überwachen und bei Ausfall neu starten") : i == 4 ? T(L"Ersatztunnel")
         : i == 5 ? T(L"Schutz vor Datenlecks") : nullptr;
}
const wchar_t* OptDesc(int i) {
    return i == 0 ? T(L"Normalerweise aus: ohne Netz bleibt der Tunnel aus und spart Strom.")
         : i == 1 ? T(L"Im Hotel oder Zug bleibt der Tunnel bis zur Anmeldung im Browser aus – höchstens 5 Minuten, danach ist er wieder an.")
         : i == 3 ? T(L"Kommt 30 Sekunden lang nichts an, obwohl gesendet wird, startet der Dienst den Tunnel neu.")
         : i == 4 ? T(L"Wird verwendet, wenn der Tunnel nach zwei Neustarts weiter nicht antwortet – bis zum nächsten Netzwechsel.")
         : i == 5 ? T(L"Sperrt in fremden Netzen alles ausser dem Tunnel, bis er steht (höchstens 30 Sekunden). Streng: immer, auch wenn er ausfällt.")
                  : T(L"Verhindert Hin- und Herschalten beim Wechsel zwischen Access Points oder beim Andocken.");
}
const wchar_t* OptGroupTitle(int g) { return g == 0 ? T(L"Schutz") : T(L"Netzwechsel"); }
const wchar_t* BackupDesc() {
    return T(L"Regeln, Einstellungen und Tunnel (mit privaten Schlüsseln) in einer passwortgeschützten Datei.");
}
int BackupDescWidth(int w) { return w - S(18) - S(kBackupBtnW) - S(8) - S(kRestoreBtnW) - S(18) - S(16); }
const wchar_t* NetIntro() {
    return T(L"Diese Merkmale vergleicht der Dienst mit deinen Regeln. «Aus aktuellem Netz» übernimmt sie in eine neue Regel.");
}
const wchar_t* DefCardSub() { return T(L"Mobilfunk, Hotspots, offenes WLAN und jedes Netz ohne passende Regel"); }
// Beschreibung einer Zeile der Seite Verhalten: vom linken Rand (18) bis vor das Steuerelement der Zeile
// (Abstand 16, rechter Rand 18). Layout und Zeichnen verwenden dieselbe Breite, damit umbrochener Text die
// Zeile hoeher macht statt unter das Steuerelement zu laufen.
int OptDescWidth(int w, int i) { return w - S(18) - S(16) - S(kOptCtlW[i]) - S(18); }
int LocTextWidth(int w) { return w - S(44) - S(kLocBtnW) - S(28); }
int DefSubWidth(int w) { return w - S(18) - S(370); }

int OptIndex(int id) {
    for (int k = 0; k < kOptPageN; ++k)
        if (kOptPageIds[k] == id) return k;
    return -1;
}

// Steuerelement k gehoert zur angezeigten Seite (unabhaengig vom Bildlauf).
bool OptWanted(int k) {
    if (g_page != 2 || k < 0 || k >= kOptPageN) return false;
    for (int id : kLocIds)
        if (id == kOptPageIds[k]) return g_locHint;
    return true;
}

// Durch den Bildlauf ausgeblendet: gehoert zur Seite, liegt aber nicht ganz im sichtbaren Bereich.
bool OptScrolledOut(int k) { return OptWanted(k) && !g_optInView[k]; }

void ShowOptControls() {
    for (int k = 0; k < kOptPageN; ++k)
        ShowWindow(Item(kOptPageIds[k]), OptWanted(k) && g_optInView[k] ? SW_SHOW : SW_HIDE);
    ShowWindow(Item(IDC_OPTSCROLL), g_page == 2 && g_optMax > 0 ? SW_SHOW : SW_HIDE);
}

// Geschlossene Auswahlliste genau h Pixel hoch (wie die Eingabefelder). Die Fensterhoehe ist die mit
// CB_SETITEMHEIGHT(-1) gesetzte Hoehe des Auswahlfelds plus Rahmen (ueblich 6); der Rahmen wird nachgemessen statt
// angenommen. CB_GETITEMHEIGHT(-1) taugt dafuer nicht: es liefert nicht immer den gesetzten Wert zurueck.
void FitCombo(HWND cb, int h) {
    if (!cb) return;
    const int item = g_mm.comboItemH;
    if (SendMessageW(cb, CB_GETITEMHEIGHT, 0, 0) != item) SendMessageW(cb, CB_SETITEMHEIGHT, 0, static_cast<LPARAM>(item));
    RECT wr;
    if (!GetWindowRect(cb, &wr) || wr.bottom - wr.top == h) return;
    int field = h - 6;
    for (int pass = 0; pass < 3 && field > 0; ++pass) {
        SendMessageW(cb, CB_SETITEMHEIGHT, static_cast<WPARAM>(-1), static_cast<LPARAM>(field));
        if (!GetWindowRect(cb, &wr)) return;
        const int cur = static_cast<int>(wr.bottom - wr.top);
        if (cur == h) return;
        field += h - cur;
    }
}

void FitCombos() {
    const int ids[] = { IDC_DEFAULT, IDC_F_TYPE, IDC_F_TUNNEL, IDC_FALLBACK, IDC_LEAK };
    for (int id : ids) FitCombo(Item(id), g_mm.fieldH);
}

// Seite Verhalten (Zeilen, Sicherung, "Aktuelles Netz"): rollt zwischen Kopf (g_rcHead) und Leiste (g_rcBar).
// Alle Flaechen und Steuerelemente in Fensterkoordinaten, um g_optScroll nach oben verschoben.
void LayoutOptions() {
    const int x = g_rcHead.left, w = g_rcHead.right - g_rcHead.left;
    const int y0 = g_rcHead.bottom + S(6);
    const int bh = g_mm.btnH, fh = g_mm.fieldH;
    RECT client;
    GetClientRect(g_main, &client);
    const int bottom = client.bottom - S(20);

    // 1. Flaechen ohne Bildlauf
    int oy = y0;
    for (int g = 0; g < kOptGroups; ++g) {
        g_rcOptHead[g] = { x, oy, x + w, oy + g_mm.labelH };
        oy += g_mm.labelH + S(4);
        const int cardTop = oy;
        for (int i : kOptOrder[g]) {
            const int dw = OptDescWidth(w, i);
            const int dh = dw > 0 ? TextHeight(g_fontSmall, dw, OptDesc(i)) : 0;
            const int rh = S(32) + g_mm.optTitleG + dh + S(10);
            g_rcOptRows[i] = { x, oy, x + w, oy + (rh > S(60) ? rh : S(60)) };
            oy = g_rcOptRows[i].bottom;
        }
        g_rcOptCards[g] = { x, cardTop, x + w, oy };
        oy += S(14);
    }
    {
        const int bdw = BackupDescWidth(w);
        const int bdh = bdw > 0 ? TextHeight(g_fontSmall, bdw, BackupDesc()) : 0;
        const int bh2 = S(32) + g_mm.optTitleG + bdh + S(10);
        g_rcBackupCard = { x, oy, x + w, oy + (bh2 > S(60) ? bh2 : S(60)) };
    }
    const int hy = g_rcBackupCard.bottom + S(18);
    const int headB = S(32) + g_mm.netHeadG;   // Ueberschrift "Aktuelles Netz" samt Abstand
    const int locW = LocTextWidth(w);
    int locH = 0;
    if (g_locHint) {
        // Standorthinweis statt des Einleitungstexts
        locH = locW > 0 ? TextHeight(g_font, locW, LocationHintText()) : 0;
        int barH = locH + S(16) > S(52) ? locH + S(16) : S(52);
        if (barH < bh + S(16)) barH = bh + S(16);
        g_rcLocBar = { x, hy + headB, x + w, hy + headB + barH };
        g_rcNetHead = { x, hy, x + w, g_rcLocBar.bottom };
    } else {
        SetRectEmpty(&g_rcLocBar);
        const int ih = TextHeight(g_font, w, NetIntro());
        g_rcNetHead = { x, hy, x + w, hy + headB + (ih > S(22) ? ih : S(22)) };
    }

    // 2. Sichtbarer Bereich und Bildlauf: die Netzkarten fuellen den Rest bis zur Leiste, sind aber nie
    //    niedriger als eine ganze Karte - reicht der Platz dafuer nicht, rollt die Seite.
    g_rcOptView = { x, y0, x + w, g_barShown ? static_cast<int>(g_rcBar.top) - S(12) : bottom };
    if (g_rcOptView.bottom < g_rcOptView.top) g_rcOptView.bottom = g_rcOptView.top;
    const int netTop = g_rcNetHead.bottom + S(10);
    const int netMin = netTop + g_mm.netCardH;
    g_optMax = netMin > g_rcOptView.bottom ? netMin - g_rcOptView.bottom : 0;
    g_rcNetCard = { x, netTop, x + w, g_optMax ? netMin : g_rcOptView.bottom };
    if (g_optScroll > g_optMax) g_optScroll = g_optMax;
    if (g_optScroll < 0) g_optScroll = 0;
    if (!g_optScroll) g_wheelRem = 0;
    const int dy = -g_optScroll;
    for (RECT& r : g_rcOptRows) OffsetRect(&r, 0, dy);
    RECT* const moved[] = { &g_rcOptHead[0], &g_rcOptHead[1], &g_rcOptCards[0], &g_rcOptCards[1], &g_rcBackupCard, &g_rcNetHead, &g_rcNetCard };
    for (RECT* r : moved) OffsetRect(r, 0, dy);
    if (!IsRectEmpty(&g_rcLocBar)) OffsetRect(&g_rcLocBar, 0, dy);

    // 3. Steuerelemente (senkrecht mittig in ihrer Zeile); nur ganz sichtbare werden angezeigt
    auto place = [&](int id, int px, int py, int pw, int ph, int moveH) {
        const int k = OptIndex(id);
        if (k < 0) return;
        Move(id, px, py, pw, moveH);
        g_optCtlRc[k] = { px, py, px + pw, py + ph };
        g_optInView[k] = py >= g_rcOptView.top && py + ph <= g_rcOptView.bottom;
    };
    auto mid = [](const RECT& r, int h) { return static_cast<int>(r.top) + (static_cast<int>(r.bottom - r.top) - h) / 2; };
    const int right = x + w - S(18), sww = S(kSwitchW), swh = S(kSwitchH);
    auto toggle = [&](int id, int row) { place(id, right + S(4) - sww, mid(g_rcOptRows[row], swh), sww, swh, swh); };   // Schalter endet 4 vor dem Rand
    toggle(IDC_NONET, 0);
    toggle(IDC_CAPTIVE, 1);
    const int titleH = S(22) + g_mm.optTitleG;
    place(IDC_DEBLBL, x + S(18), g_rcOptRows[2].top + S(10), OptDescWidth(w, 2), titleH, titleH);   // wie die gezeichneten Titel
    place(IDC_DEBOUNCE, right - S(kSecW) - S(8) - S(kDebW), mid(g_rcOptRows[2], fh), S(kDebW), fh, fh);
    toggle(IDC_HEALTH, 3);
    place(IDC_FALLBACK, right - S(kFallbackW), mid(g_rcOptRows[4], fh), S(kFallbackW), fh, S(240));
    place(IDC_LEAK, right - S(kLeakComboW), mid(g_rcOptRows[5], fh), S(kLeakComboW), fh, S(240));
    const int btnY = mid(g_rcBackupCard, bh);
    place(IDC_RESTORE, right - S(kRestoreBtnW), btnY, S(kRestoreBtnW), bh, bh);
    place(IDC_BACKUP, right - S(kRestoreBtnW) - S(8) - S(kBackupBtnW), btnY, S(kBackupBtnW), bh, bh);
    if (!IsRectEmpty(&g_rcLocBar)) {
        place(IDC_LOCTEXT, x + S(44), mid(g_rcLocBar, locH), locW, locH, locH);
        place(IDC_LOCATION, x + w - S(14) - S(kLocBtnW), mid(g_rcLocBar, bh), S(kLocBtnW), bh, bh);
    } else {
        g_optInView[OptIndex(IDC_LOCTEXT)] = false;
        g_optInView[OptIndex(IDC_LOCATION)] = false;
    }

    // 4. Bildlaufleiste im rechten Rand neben den Karten: aendert die Breite des Inhalts nicht
    if (HWND sb = Item(IDC_OPTSCROLL)) {
        const int margin = S(28);   // wie in Layout: w = W - x - S(28)
        int sw = GetSystemMetricsForDpi(SM_CXVSCROLL, static_cast<UINT>(g_dpi));
        if (sw > margin - S(4)) sw = margin - S(4);
        const int vh = static_cast<int>(g_rcOptView.bottom - g_rcOptView.top);
        MoveWindow(sb, x + w + (margin - sw) / 2, g_rcOptView.top, sw, vh, TRUE);
        SCROLLINFO si;
        ZeroMemory(&si, sizeof si);
        si.cbSize = sizeof si;
        si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
        si.nMin = 0;
        si.nMax = vh + g_optMax - 1 > 0 ? vh + g_optMax - 1 : 0;
        si.nPage = static_cast<UINT>(vh);
        si.nPos = g_optScroll;
        SetScrollInfo(sb, SB_CTL, &si, TRUE);
    }
    ShowOptControls();
}

void SetOptScroll(int pos) {
    if (pos > g_optMax) pos = g_optMax;
    if (pos < 0) pos = 0;
    if (pos == g_optScroll) return;
    g_optScroll = pos;
    LayoutOptions();
    RedrawWindow(g_main, &g_rcOptView, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW);
}

// Steuerelement k (ausgeblendet, weil ausserhalb) samt etwas Umgebung in den sichtbaren Bereich rollen.
void OptReveal(int k) {
    if (k < 0 || k >= kOptPageN) return;
    const int top = static_cast<int>(g_optCtlRc[k].top) - S(18), bottom = static_cast<int>(g_optCtlRc[k].bottom) + S(18);
    int pos = g_optScroll;
    if (top < g_rcOptView.top) pos -= static_cast<int>(g_rcOptView.top) - top;
    else if (bottom > g_rcOptView.bottom) pos += bottom - static_cast<int>(g_rcOptView.bottom);
    SetOptScroll(pos);
}

// Bildlaufleiste der Seite Verhalten (WM_VSCROLL).
void OnOptScroll(int code) {
    HWND sb = Item(IDC_OPTSCROLL);
    SCROLLINFO si;
    ZeroMemory(&si, sizeof si);
    si.cbSize = sizeof si;
    si.fMask = SIF_ALL;
    if (!GetScrollInfo(sb, SB_CTL, &si)) return;
    const int line = S(40);
    const int page = static_cast<int>(si.nPage) > 2 * line ? static_cast<int>(si.nPage) - line : line;
    int pos = g_optScroll;
    switch (code) {
    case SB_LINEUP:        pos -= line; break;
    case SB_LINEDOWN:      pos += line; break;
    case SB_PAGEUP:        pos -= page; break;
    case SB_PAGEDOWN:      pos += page; break;
    case SB_THUMBTRACK:
    case SB_THUMBPOSITION: pos = si.nTrackPos; break;
    case SB_TOP:           pos = 0; break;
    case SB_BOTTOM:        pos = g_optMax; break;
    default:               return;
    }
    SetOptScroll(pos);
}

// Direktes Kind von g_main, zu dem h gehoert (h selbst oder ein Vorfahr); nullptr, wenn h nicht im Hauptfenster liegt.
HWND MainChildOf(HWND h) {
    while (h && h != g_main) {
        HWND parent = GetParent(h);
        if (parent == g_main) return h;
        if (!parent || !IsChild(g_main, parent)) return nullptr;
        h = parent;
    }
    return nullptr;
}

// Mausrad ueber dem Hauptfenster (auch ueber Steuerelementen) rollt die Seite Verhalten. Eine aufgeklappte
// Auswahlliste behaelt ihr eigenes Verhalten (ihre Liste ist kein Kind des Hauptfensters). true = verarbeitet.
bool OptWheel(const MSG& m) {
    if (m.message != WM_MOUSEWHEEL || g_page != 2 || g_optMax <= 0 || !IsWindowVisible(g_main)) return false;
    if (m.hwnd != g_main && !IsChild(g_main, m.hwnd)) return false;
    for (HWND h = m.hwnd; h && h != g_main; h = GetParent(h)) {
        wchar_t cls[16];
        if (GetClassNameW(h, cls, _countof(cls)) && StrIEq(cls, WC_COMBOBOXW) && SendMessageW(h, CB_GETDROPPEDSTATE, 0, 0))
            return false;
    }
    UINT lines = 3;
    SystemParametersInfoW(SPI_GETWHEELSCROLLLINES, 0, &lines, 0);
    const int vh = static_cast<int>(g_rcOptView.bottom - g_rcOptView.top);
    const int step = lines == WHEEL_PAGESCROLL ? (vh > S(40) ? vh - S(40) : S(40))
                   : static_cast<int>(lines > 20 ? 20 : lines) * S(20);
    const int total = g_wheelRem + GET_WHEEL_DELTA_WPARAM(m.wParam) * step;
    const int px = total / WHEEL_DELTA;
    g_wheelRem = total - px * WHEEL_DELTA;
    SetOptScroll(g_optScroll - px);
    return true;
}

// Tastatur auf der Seite Verhalten, vor IsDialogMessage: ausgeblendete Steuerelemente sind fuer Tab unsichtbar.
// - Tab/Umschalt+Tab: ist das naechste Ziel in der Tab-Reihenfolge ein weggerolltes Steuerelement, zuerst
//   dorthin rollen (dann ist es sichtbar und IsDialogMessage waehlt es wie gewohnt).
// - andere Tasten an ein weggerolltes Steuerelement mit Fokus (z. B. nach Mausrad): erst sichtbar machen.
void OptBeforeKey(const MSG& m) {
    if (m.message != WM_KEYDOWN || g_page != 2 || g_optMax <= 0) return;
    HWND focus = GetFocus();
    HWND cur = focus == g_main ? g_main : MainChildOf(focus);
    if (!cur) return;
    if (m.wParam != VK_TAB) {
        const int k = cur == g_main ? -1 : OptIndex(GetDlgCtrlID(cur));
        if (k >= 0 && OptScrolledOut(k)) OptReveal(k);
        return;
    }
    if (GetKeyState(VK_CONTROL) < 0 || GetKeyState(VK_MENU) < 0) return;
    const bool back = GetKeyState(VK_SHIFT) < 0;
    HWND first = GetWindow(g_main, GW_CHILD);
    if (!first) return;
    HWND wrap = back ? GetWindow(first, GW_HWNDLAST) : first;
    HWND c = cur == g_main ? nullptr : cur;
    for (int guard = 0; guard < 512; ++guard) {
        HWND n = c ? GetWindow(c, back ? GW_HWNDPREV : GW_HWNDNEXT) : nullptr;
        c = n ? n : wrap;
        if (c == cur) return;
        if (!(GetWindowLongPtrW(c, GWL_STYLE) & WS_TABSTOP) || !IsWindowEnabled(c)) continue;
        const int k = OptIndex(GetDlgCtrlID(c));
        if (k >= 0 && OptScrolledOut(k)) { OptReveal(k); return; }
        if (IsWindowVisible(c)) return;   // naechstes Ziel ist sichtbar: Tab wie gewohnt
    }
}

// Benoetigte Client-Hoehe der Seite Regeln (die hoechste Seite ohne Bildlauf): Karte "Alle anderen Netze",
// Detailkarte mit Titel (64), 7 Feldzeilen (7 x 36), Hinweis (4 + mindestens 40 bzw. was sein Text braucht + 8),
// "Regel loeschen" (32 + 14), darunter Abstand (12), Leiste (52) und Rand (16). Masse wachsen mit der Schrift.
int MinClientHeight() {
    const int defBottom = g_rcDefCard.bottom > g_rcDefCard.top ? static_cast<int>(g_rcDefCard.bottom) : S(66) + S(64);
    const int hint = g_hintNeed > S(40) ? g_hintNeed : S(40);
    const int pitch = S(36) + (g_mm.fieldH - S(kFieldH));
    const int detail = S(64) + g_mm.detailTitleG + g_mm.detailSubG + 7 * pitch + S(4) + hint + S(8) + g_mm.btnH + S(14);
    const int barH = g_rcBar.bottom > g_rcBar.top ? static_cast<int>(g_rcBar.bottom - g_rcBar.top) : S(52);
    return defBottom + S(12) + detail + S(12) + barH + S(16);
}

// Ist der Client-Bereich niedriger als MinClientHeight (laengerer Hinweis, hoehere Leiste, groessere Schrift),
// das Fenster bis zur Arbeitsflaeche vergroessern - sonst waeren Texte abgeschnitten.
void GrowToMinHeight() {
    if (!IsWindowVisible(g_main) || IsIconic(g_main) || IsZoomed(g_main)) return;
    RECT rc, wr;
    if (!GetClientRect(g_main, &rc) || !GetWindowRect(g_main, &wr)) return;
    const int need = MinClientHeight();
    if (rc.bottom >= need) return;
    int h = static_cast<int>(wr.bottom - wr.top) + need - static_cast<int>(rc.bottom);
    int top = static_cast<int>(wr.top);
    MONITORINFO mi;
    ZeroMemory(&mi, sizeof mi);
    mi.cbSize = sizeof mi;
    if (GetMonitorInfoW(MonitorFromWindow(g_main, MONITOR_DEFAULTTONEAREST), &mi)) {
        const int wh = static_cast<int>(mi.rcWork.bottom - mi.rcWork.top);
        if (h > wh) h = wh;
        if (top + h > mi.rcWork.bottom) top = static_cast<int>(mi.rcWork.bottom) - h;
        if (top < mi.rcWork.top) top = static_cast<int>(mi.rcWork.top);
    }
    if (h > wr.bottom - wr.top)
        SetWindowPos(g_main, nullptr, wr.left, top, wr.right - wr.left, h, SWP_NOZORDER | SWP_NOACTIVATE);
}

const wchar_t* TunNote() { return T(L"Von Hand verbinden gilt bis zum nächsten Netzwechsel. Danach entscheidet wieder die Automatik."); }
bool BarWanted() { return (g_page == 1 || g_page == 2) && (g_dirty || EditLocked()); }

// Leiste unten (Seiten Regeln und Verhalten): Sperrgrund oder Hinweis auf offene Aenderungen.
const wchar_t* BarText() {
    return EditLocked() ? LockText() : T(L"Änderungen noch nicht übernommen. Übernehmen fragt einmal nach Administratorrechten.");
}
int ApplyBtnW() { return FitWidth(S(130), g_fontBold, T(L"Übernehmen"), S(28)); }
int DiscardBtnW() { return FitWidth(S(110), g_font, T(L"Verwerfen"), S(28)); }
// Platz rechts neben dem Leistentext, solange Uebernehmen/Verwerfen zu sehen sind
int BarTextReserve() {
    const int need = S(14) + ApplyBtnW() + S(8) + DiscardBtnW() + S(28);
    return need > S(290) ? need : S(290);
}

// Hoehe der Leiste bei Breite w: entworfen 52, mehr fuer hoehere Knoepfe oder laengeren Text.
int BarHeight(int w) {
    int h = S(52);
    if (g_mm.btnH + S(20) > h) h = g_mm.btnH + S(20);
    if (g_dirty || EditLocked()) {
        const int tw = w - S(16) - (g_dirty ? BarTextReserve() : S(16));
        const int th = tw > 0 ? TextHeight(g_font, tw, BarText()) + S(8) : 0;
        if (th > h) h = th;
    }
    return h;
}

// Breite der Knoepfe "Verbinden"/"Trennen" (Karte und Liste gleich)
int ConnectBtnW() {
    int w = S(104);
    const wchar_t* texts[] = { T(L"Verbinden"), T(L"Trennen"), T(L"Schaltet …") };
    for (const wchar_t* t : texts) w = FitWidth(w, g_font, t, S(24));
    return w;
}
// Textbreite in der Karte des laufenden Tunnels (Kartenbreite w): bis vor die Knoepfe
int CurTextWidth(int w) { return w - S(22) - S(16) - ConnectBtnW() - S(8) - S(40) - S(16); }

// Knoepfe einer Listenzeile (Rechtecke im Koordinatensystem von item). false: keine (nicht installiert).
bool TunRowButtons(const RECT& item, const TunInfo& t, RECT& connect, RECT& more) {
    if (t.state == static_cast<int>(TState::Missing)) return false;
    const int bh = g_mm.btnH, y = item.top + (item.bottom - item.top - bh) / 2;
    more = { item.right - S(15) - S(40), y, item.right - S(15), y + bh };
    connect = { more.left - S(8) - ConnectBtnW(), y, more.left - S(8), y + bh };
    return true;
}

void Layout() {
    MeasureMain();
    RECT rc;
    GetClientRect(g_main, &rc);
    const int W = rc.right, H = rc.bottom;
    const int nav = S(kNavW), m = S(12);
    // Statusfeld: Titel, Tunnel und Netz, Grund (bis zwei Zeilen); feste Hoehe, damit die Navigation nicht springt
    g_rcTile = { m, S(8), nav - m, S(8) + S(24) + FontLineHeight(g_fontBold) + 3 * (FontLineHeight(g_fontSmall) + S(1)) + S(4) };
    Move(IDC_TILE, g_rcTile.left, g_rcTile.top, g_rcTile.right - g_rcTile.left, g_rcTile.bottom - g_rcTile.top);
    const int navIds[] = { IDC_NAV_TUN, IDC_NAV_RULES, IDC_NAV_OPTS, IDC_NAV_LOG };
    for (int i = 0; i < 4; ++i) Move(navIds[i], m, g_rcTile.bottom + S(16) + i * S(42), nav - 2 * m, S(38));
    FitCombos();

    const int x = nav + S(16), w = W - x - S(28), top = S(8);
    g_rcHead = { x, top, x + w, top + S(48) };
    const int y0 = g_rcHead.bottom + S(10);
    const int bh = g_mm.btnH, gap = S(8), fh = g_mm.fieldH;
    const int barH = BarHeight(w);
    g_rcBar = { x, H - S(16) - barH, x + w, H - S(16) };
    const int applyW = ApplyBtnW(), discardW = DiscardBtnW(), barBtnY = g_rcBar.top + (barH - bh) / 2;
    Move(IDC_APPLY, x + w - S(14) - applyW, barBtnY, applyW, bh);
    Move(IDC_DISCARD, x + w - S(14) - applyW - gap - discardW, barBtnY, discardW, bh);

    g_barShown = BarWanted();
    // Knoepfe im Kopf: "Importieren" mit Menue und "..."
    const int importW = FitWidth(S(130), g_fontBold, T(L"Importieren"), S(46)), moreW = S(40);
    Move(IDC_TUNMORE, x + w - moreW, top + S(8), moreW, bh);
    Move(IDC_IMPORT, x + w - moreW - gap - importW, top + S(8), importW, bh);
    Move(IDC_HEAD, x, top, w / 2, S(48));
    int ty = y0;
    if (g_info) {
        // Hinweisbalken waechst mit dem Text; Text und Schaltflaeche senkrecht mittig (wie das Symbol)
        int btnW = S(190);
        const wchar_t* btnTexts[] = { T(L"Dienst installieren …"), T(L"Dienst starten"), T(L"Automatik fortsetzen"), T(L"Zurück zur Automatik"), T(L"Jetzt erneut versuchen") };
        for (const wchar_t* t : btnTexts) btnW = FitWidth(btnW, g_font, t, S(24));
        const int tw = w - S(44) - btnW - S(28);
        wchar_t st[1200];
        st[0] = 0;
        GetWindowTextW(Item(IDC_STATUS), st, _countof(st));
        const int th = tw > 0 && st[0] ? TextHeight(g_font, tw, st) : 0;
        int infoH = th + S(16) > S(52) ? th + S(16) : S(52);
        if (infoH < bh + S(16)) infoH = bh + S(16);
        g_rcInfo = { x, ty, x + w, ty + infoH };
        Move(IDC_STATUS, x + S(44), ty + (infoH - th) / 2, tw, th);
        Move(IDC_INSTALL, x + w - S(14) - btnW, ty + (infoH - bh) / 2, btnW, bh);
        Move(IDC_AUTO, x + w - S(14) - btnW, ty + (infoH - bh) / 2, btnW, bh);
        ty = g_rcInfo.bottom + S(12);
    } else {
        SetRectEmpty(&g_rcInfo);
    }
    if (g_curTun >= 0) {
        const int cw = CurTextWidth(w);
        const int whyH = cw > 0 && g_curWhy[0] ? TextHeight(g_fontSmall, cw, g_curWhy) : 0;
        const int curH = S(14) + g_mm.curNameH + S(2) + whyH + S(10) + g_mm.curDataH + S(14);
        g_rcCurCard = { x, ty, x + w, ty + curH };
        const int cm = S(40), cb = ConnectBtnW(), by = ty + (curH - bh) / 2;
        Move(IDC_CURMORE, x + w - S(16) - cm, by, cm, bh);
        Move(IDC_CONNECT, x + w - S(16) - cm - gap - cb, by, cb, bh);
        ty = g_rcCurCard.bottom + S(14);
    } else {
        SetRectEmpty(&g_rcCurCard);
    }
    if (g_curTun >= 0 && g_tunRows > 0) {
        g_rcTunLabel = { x, ty, x + w, ty + g_mm.labelH };
        ty = g_rcTunLabel.bottom + S(4);
    } else {
        SetRectEmpty(&g_rcTunLabel);
    }
    {   // Liste so hoch wie ihr Inhalt; reicht der Platz nicht, rollt sie. Darunter die Fussnote.
        const int noteH = TextHeight(g_fontSmall, w, TunNote());
        const int rowH = g_mm.tunRowH > 255 ? 255 : g_mm.tunRowH;
        const int room = H - S(20) - noteH - S(10) - ty;
        const int pad = S(4);   // ueber und unter der Liste: die runden Ecken der Karte bleiben frei
        int listH = g_tunRows > 0 ? g_tunRows * rowH + 2 * pad : g_m.nTun == 0 ? S(96) : 0;
        if (listH > room) listH = room > rowH ? room : rowH;
        g_rcTunCard = { x, ty, x + w, ty + listH };
        const int ny = listH ? static_cast<int>(g_rcTunCard.bottom) + S(10) : ty;
        g_rcTunNote = { x, ny, x + w, ny + noteH };
        SendMessageW(Item(IDC_TUNLIST), LB_SETITEMHEIGHT, 0, rowH);
        Move(IDC_TUNLIST, x + 1, ty + pad, w - 2, listH > 2 * pad ? listH - 2 * pad : 0);
    }

    {
        const int subW = DefSubWidth(w);
        const int subH = subW > 0 ? TextHeight(g_fontSmall, subW, DefCardSub()) : 0;
        const int defH = S(32) + g_mm.defTitleG + subH + S(10);
        g_rcDefCard = { x, y0, x + w, y0 + (defH > S(64) ? defH : S(64)) };
    }
    // Standardtunnel: Beschriftung und Auswahlliste gleich hoch, senkrecht mittig in der Karte
    const int defY = g_rcDefCard.top + (g_rcDefCard.bottom - g_rcDefCard.top - fh) / 2;
    Move(IDC_DEFAULT, x + w - S(16) - S(190), defY, S(190), S(240));
    Move(IDC_DEFLBL, x + w - S(16) - S(190) - S(10) - S(130), defY, S(130), fh);
    const int cy = g_rcDefCard.bottom + S(12), ch = (g_barShown ? static_cast<int>(g_rcBar.top) - S(12) : H - S(20)) - cy;
    // Liste mindestens so breit, dass "Neue Regel" (2/5 des freien Platzes) und "Aus aktuellem Netz" (3/5) passen;
    // der Rest bleibt den Feldern (hoechstens die halbe Breite)
    const int arrows = S(20) + 2 * S(34) + S(6) + S(8) + gap;   // Raender, Pfeilknoepfe und Abstaende
    int lw = w * 2 / 5 > S(340) ? w * 2 / 5 : S(340);
    {
        const int needNew = (TextWidth(g_font, T(L"Neue Regel")) + S(16)) * 5 / 2;
        const int needTrust = (TextWidth(g_font, T(L"Aus aktuellem Netz")) + S(16)) * 5 / 3;
        int needLw = (needNew > needTrust ? needNew : needTrust) + arrows;
        if (needLw > w / 2) needLw = w / 2;
        if (needLw > lw) lw = needLw;
    }
    g_rcListCard = { x, cy, x + lw, cy + ch };
    g_rcDetail = { x + lw + S(12), cy, x + w, cy + ch };
    const int lh = S(36);
    Move(IDC_RULES, x + 1, cy + lh, lw - 2, ch - lh - S(52) - (bh - S(32)));
    SendMessageW(Item(IDC_RULES), LB_SETITEMHEIGHT, 0, g_mm.ruleRowH);
    const int rbY = cy + ch - S(12) - bh;
    Move(IDC_RDOWN, x + lw - S(10) - S(34), rbY, S(34), bh);
    Move(IDC_RUP, x + lw - S(10) - 2 * S(34) - S(6), rbY, S(34), bh);
    const int freeW = lw - arrows;
    const int newW = freeW * 2 / 5;
    Move(IDC_RNEW, x + S(10), rbY, newW, bh);
    Move(IDC_TRUST, x + S(10) + newW + gap, rbY, freeW - newW, bh);
    const int dx = g_rcDetail.left + S(18), dw = g_rcDetail.right - g_rcDetail.left - S(36);
    const int labels[] = { IDC_L_NAME, IDC_L_TYPE, IDC_L_SSID, IDC_L_BSSID, IDC_L_MAC, IDC_L_DNS, IDC_L_TUNNEL };
    const int fields[] = { IDC_F_NAME, IDC_F_TYPE, IDC_F_SSID, IDC_F_BSSID, IDC_F_MAC, IDC_F_DNS, IDC_F_TUNNEL };
    // Beschriftungsspalte nach dem laengsten Text (Sprache), damit die Felder in schmalen Fenstern breit bleiben
    int lblW = S(100);
    {
        HDC dc = GetDC(nullptr);
        HGDIOBJ of = SelectObject(dc, g_font);
        for (int i = 0; i < 7; ++i) {
            wchar_t t[64];
            const int n = GetWindowTextW(Item(labels[i]), t, _countof(t));
            SIZE sz = { 0, 0 };
            if (n > 0) GetTextExtentPoint32W(dc, t, n, &sz);
            if (static_cast<int>(sz.cx) + S(16) > lblW) lblW = static_cast<int>(sz.cx) + S(16);
        }
        SelectObject(dc, of);
        ReleaseDC(nullptr, dc);
        if (lblW > S(170)) lblW = S(170);
    }
    int fy = cy + S(64) + g_mm.detailTitleG + g_mm.detailSubG;
    for (int i = 0; i < 7; ++i) {
        // Beschriftung so hoch wie das Feld (SS_CENTERIMAGE): gemeinsame senkrechte Mitte
        Move(labels[i], dx, fy, lblW - S(8), fh);
        const bool combo = fields[i] == IDC_F_TYPE || fields[i] == IDC_F_TUNNEL;
        Move(fields[i], dx + lblW, fy, dw - lblW, combo ? S(240) : fh);
        fy += S(36) + (fh - S(kFieldH));
    }
    const int delY = g_rcDetail.bottom - S(14) - bh;
    Move(IDC_RDEL, dx - S(8), delY, TextWidth(g_font, T(L"Regel löschen")) + S(16), bh);
    const int hintH = delY - S(8) - fy - S(4);
    Move(IDC_F_HINT, dx, fy + S(4), dw, hintH > S(40) ? hintH : S(40));
    {   // Hoehe, die der aktuelle Hinweis braucht (MinClientHeight)
        wchar_t ht[700];
        ht[0] = 0;
        GetWindowTextW(Item(IDC_F_HINT), ht, _countof(ht));
        g_hintW = dw;
        g_hintNeed = dw > 0 && ht[0] ? TextHeight(g_font, dw, ht) : 0;
    }

    LayoutOptions();

    LayoutLogPage();

    UpdateTunActions();
    RedrawWindow(g_main, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
}

// Seite Protokoll: Filter, ggf. Hinweis (Lesefehler, keine Eintraege), Liste bis zum unteren Rand.
void LayoutLogPage() {
    RECT rc;
    GetClientRect(g_main, &rc);
    const int x = g_rcHead.left, w = g_rcHead.right - g_rcHead.left, bh = g_mm.btnH;
    const int openW = FitWidth(S(240), g_font, T(L"In der Ereignisanzeige öffnen"), S(24));
    Move(IDC_LOG_OPEN, x + w - openW, g_rcHead.top + S(8), openW, bh);
    int cx = x, y = g_rcHead.bottom + S(6);
    const int chipH = FitHeight(S(30), g_fontBold, S(10));
    const int chips[] = { IDC_LOGF_ALL, IDC_LOGF_SWITCH, IDC_LOGF_ERROR };
    for (int id : chips) {
        wchar_t text[64];
        GetWindowTextW(Item(id), text, _countof(text));
        const int cw = FitWidth(S(60), g_fontBold, text, S(28));
        Move(id, cx, y, cw, chipH);
        cx += cw + S(8);
    }
    y += chipH + S(10);
    const wchar_t* note = LogNote();
    SetTextIfChanged(Item(IDC_LOGTEXT), note);
    ShowWindow(Item(IDC_LOGTEXT), g_page == 3 && note[0] ? SW_SHOW : SW_HIDE);
    if (note[0]) {
        const int nh = TextHeight(g_font, w, note);
        Move(IDC_LOGTEXT, x, y, w, nh);
        y += nh + S(10);
    }
    const int h = rc.bottom - S(20) - y;
    Move(IDC_LOG, x, y, w, h > 0 ? h : 0);
    LayoutLog();
}

void PaintNetCards(HDC dc) {
    const RECT area = g_rcNetCard;
    const int n = g_m.nIf ? (g_m.nIf < kNetCards ? g_m.nIf : kNetCards) : 1;
    const int cw = (area.right - area.left - (n - 1) * S(12)) / n;
    const int ch = g_mm.netCardH < area.bottom - area.top ? g_mm.netCardH : area.bottom - area.top;
    for (int k = 0; k < n; ++k) {
        const RECT c = { area.left + k * (cw + S(12)), area.top, area.left + k * (cw + S(12)) + cw, area.top + ch };
        FillRound(dc, c, S(8), fc::Surface, fc::Border);
        RECT r = { c.left + S(16), c.top + S(12), c.right - S(16), c.top + S(36) };
        if (!g_m.nIf) {
            DrawTextIn(dc, g_font, fc::Text2, r,
                       g_m.connected ? T(L"Kein Netz verbunden.") : g_haveStatus ? T(L"Dienst nicht erreichbar.") : T(L"Status wird abgefragt …"),
                       DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            break;
        }
        const IfInfo& f = g_m.ifs[k];
        DrawTextIn(dc, g_fontBold, fc::Text, r, KindName(f.kind), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        wchar_t badge[kRuleLen + 32];
        if (g_m.ifRule[k][0]) FormatBuf(badge, _countof(badge), T(L"Regel %ls"), g_m.ifRule[k]);
        else StrCopy(badge, _countof(badge), T(L"unbekannt"));
        HGDIOBJ of = SelectObject(dc, g_fontSmall);
        SIZE bs;
        GetTextExtentPoint32W(dc, badge, StrLen(badge), &bs);
        SelectObject(dc, of);
        const RECT br = { c.right - S(16) - bs.cx - S(20), c.top + S(13), c.right - S(16), c.top + S(35) };
        const bool known = g_m.ifRule[k][0] != 0;
        FillRound(dc, br, S(11), known ? fc::BlueSoft : fc::Divider, known ? fc::BlueSoft : fc::Divider);
        DrawTextIn(dc, g_fontSmall, known ? fc::Blue : fc::Text, br, badge, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        wchar_t mac[24], bssid[24];
        MacToStr(f.gwMac, mac, _countof(mac));
        MacToStr(f.bssid, bssid, _countof(bssid));
        const wchar_t* keys[5];
        const wchar_t* vals[5];
        bool mono[5];
        int rows = 0;
        if (f.kind == IfKind::Wifi) {
            keys[rows] = T(L"SSID"); vals[rows] = f.hasSsid || f.ssidLossy ? f.ssid : T(L"(nicht lesbar)"); mono[rows++] = false;
            keys[rows] = T(L"BSSID"); vals[rows] = f.hasBssid ? bssid : L"–"; mono[rows++] = true;
        }
        keys[rows] = T(L"Gateway-MAC"); vals[rows] = f.hasMac ? mac : T(L"(nicht ermittelbar)"); mono[rows++] = f.hasMac;
        keys[rows] = T(L"DNS-Suffix"); vals[rows] = f.dnsSuffix[0] ? f.dnsSuffix : L"–"; mono[rows++] = false;
        if (k == 0) { keys[rows] = T(L"Konnektivität"); vals[rows] = ConnName(static_cast<Connectivity>(g_m.conn)); mono[rows++] = false; }
        int y = c.top + S(46);
        const int rowH = S(22) + g_mm.netRowG;
        for (int i = 0; i < rows && y + rowH <= c.bottom - S(4); ++i, y += S(24) + g_mm.netRowG) {   // kleine Fenster: nur ganze Zeilen
            RECT kr = { c.left + S(16), y, c.left + S(16) + S(120), y + rowH };
            DrawTextIn(dc, g_fontSmall, fc::Text2, kr, keys[i], DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            RECT vr = { kr.right, y, c.right - S(16), y + rowH };
            DrawTextIn(dc, mono[i] ? g_mono : g_font, fc::Text, vr, vals[i], DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
    }
}

// Hinweisbalken (Seite Tunnel, Standorthinweis auf Verhalten): Flaeche und Symbol; der Text ist ein STATIC-Feld.
void PaintNoticeBar(HDC dc, const RECT& bar, bool warn) {
    FillRound(dc, bar, S(6), warn ? fc::WarnBg : fc::BlueSoft, warn ? fc::WarnBorder : fc::BlueSoft);
    const int cx = bar.left + S(22), cy = (bar.top + bar.bottom) / 2;
    const COLORREF ic = warn ? fc::WarnText : fc::Blue;
    HPEN p = CreatePen(PS_SOLID, S(2) > 1 ? S(2) - 1 : 1, ic);
    HGDIOBJ op = SelectObject(dc, p), ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
    Ellipse(dc, cx - S(9), cy - S(9), cx + S(9), cy + S(9));
    if (warn) { MoveToEx(dc, cx, cy - S(5), nullptr); LineTo(dc, cx, cy + S(1)); }
    else { MoveToEx(dc, cx, cy - S(1), nullptr); LineTo(dc, cx, cy + S(5)); }
    SelectObject(dc, op);
    SelectObject(dc, ob);
    DeleteObject(p);
    FillDot(dc, cx, warn ? cy + S(4) : cy - S(4), 1, ic);
}

// Karte des laufenden Tunnels: Name, Grund, Datenmenge; die Knoepfe sind Steuerelemente.
void PaintCurrentTunnel(HDC dc, const TunInfo& t) {
    const RECT& c = g_rcCurCard;
    const bool on = t.state == static_cast<int>(TState::Running);
    FillRound(dc, c, S(8), fc::Surface, fc::Border);
    {   // farbiger Rand links, in die runden Ecken eingepasst
        const int saved = SaveDC(dc);
        IntersectClipRect(dc, c.left, c.top, c.left + S(4), c.bottom);
        FillRound(dc, c, S(8), on ? fc::Blue : fc::GrayDot, on ? fc::Blue : fc::GrayDot);
        RestoreDC(dc, saved);
    }
    const int x = c.left + S(22), tw = CurTextWidth(c.right - c.left);
    int y = c.top + S(14);
    const wchar_t* state = on ? T(L"verbunden") : StateText(t.state);
    const int tagW = TagWidth(g_fontSmall, state, S(8)) + S(10);
    const int nw = TextWidth(g_fontHead, t.name), room = tw - tagW;
    RECT r = { x, y, x + (nw < room ? nw : room), y + g_mm.curNameH };
    DrawTextIn(dc, g_fontHead, fc::Text, r, t.name, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    DrawTag(dc, g_fontSmall, r.right + S(10), (r.top + r.bottom) / 2 + S(1), state, S(8));
    y = r.bottom + S(2);
    if (g_curWhy[0]) {
        const int h = TextHeight(g_fontSmall, tw, g_curWhy);
        r = { x, y, x + tw, y + h };
        DrawTextIn(dc, g_fontSmall, fc::Text2, r, g_curWhy, DT_LEFT | DT_WORDBREAK);
        y += h;
    }
    y += S(10);
    const int boldH = FitHeight(S(20), g_fontBold, S(2));
    const wchar_t* labels[] = { T(L"empfangen"), T(L"gesendet") };
    const ULONG64 bytes[] = { t.rx, t.tx };
    int cx = x;
    for (int i = 0; i < 2; ++i) {
        wchar_t v[32];
        if (on) FormatBytesUi(bytes[i], v, _countof(v));
        else StrCopy(v, _countof(v), L"–");
        const int colW = FitWidth(FitWidth(S(90), g_fontBold, v, 0), g_fontSmall, labels[i], 0);
        r = { cx, y, cx + colW, y + boldH };
        DrawTextIn(dc, g_fontBold, fc::Text, r, v, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        r = { cx, y + boldH, cx + colW, y + g_mm.curDataH };
        DrawTextIn(dc, g_fontSmall, fc::Text2, r, labels[i], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        cx += colW + S(20);
    }
}

void PaintMain(HDC dc, const RECT& client) {
    FillRect(dc, &client, g_brBg);
    RECT r;
    if (g_page == 0) {
        if (g_info) PaintNoticeBar(dc, g_rcInfo, g_info == 1);
        if (const TunInfo* t = CurTun()) PaintCurrentTunnel(dc, *t);
        if (!IsRectEmpty(&g_rcTunLabel))
            DrawTextIn(dc, g_fontBold, fc::Text, g_rcTunLabel, T(L"Weitere Tunnel"), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        if (!IsRectEmpty(&g_rcTunCard)) FillRound(dc, g_rcTunCard, S(8), fc::Surface, fc::Border);
        if (g_m.nTun == 0) {
            // Ohne Verbindung zum Dienst sind die Tunnel unbekannt: nicht wie "keine Tunnel" aussehen lassen.
            const wchar_t* empty = !g_haveStatus ? T(L"Status wird abgefragt …")
                                 : !g_m.connected ? T(L"Dienst nicht erreichbar – die installierten Tunnel können gerade nicht angezeigt werden.")
                                 : T(L"Noch kein Tunnel. Importiere eine WireGuard-Konfiguration (.conf) oder füge sie aus der Zwischenablage ein.");
            r = { g_rcTunCard.left + S(18), g_rcTunCard.top + S(16), g_rcTunCard.right - S(18), g_rcTunCard.bottom - S(8) };
            DrawTextIn(dc, g_font, fc::Text2, r, empty, DT_LEFT | DT_WORDBREAK);
        } else {
            DrawTextIn(dc, g_fontSmall, fc::Text2, g_rcTunNote, TunNote(), DT_LEFT | DT_WORDBREAK);
        }
    } else if (g_page == 1) {
        FillRound(dc, g_rcDefCard, S(8), fc::Surface, fc::Border);
        const int defTitleB = g_rcDefCard.top + S(32) + g_mm.defTitleG;
        r = { g_rcDefCard.left + S(18), g_rcDefCard.top + S(12), g_rcDefCard.right - S(370), defTitleB };
        DrawTextIn(dc, g_fontBold, fc::Text, r, T(L"Alle anderen Netze"), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        r = { g_rcDefCard.left + S(18), defTitleB, g_rcDefCard.right - S(370), g_rcDefCard.bottom - S(4) };
        DrawTextIn(dc, g_fontSmall, fc::Text2, r, DefCardSub(), DT_LEFT | DT_WORDBREAK);

        FillRound(dc, g_rcListCard, S(8), fc::Surface, fc::Border);
        r = { g_rcListCard.left + S(14), g_rcListCard.top, g_rcListCard.right - S(14), g_rcListCard.top + S(36) };
        DrawTextIn(dc, g_fontSmall, fc::Text2, r, T(L"Geprüft von oben nach unten. Die erste passende Regel gilt."),
                   DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        const RECT line = { g_rcListCard.left + 1, g_rcListCard.top + S(36) - 1, g_rcListCard.right - 1, g_rcListCard.top + S(36) };
        FillRectColor(dc, line, fc::Divider);

        FillRound(dc, g_rcDetail, S(8), fc::Surface, fc::Border);
        const bool has = g_ruleSel >= 0 && g_ruleSel < g_edit.ruleCount;
        wchar_t title[160] = L"", sub[220] = L"";
        if (has) RuleSummary(g_edit.rules[g_ruleSel], g_edit, title, _countof(title), sub, _countof(sub));
        else StrCopy(title, _countof(title), T(L"Keine Regel ausgewählt"));
        const int titleB = g_rcDetail.top + S(40) + g_mm.detailTitleG;
        r = { g_rcDetail.left + S(18), g_rcDetail.top + S(12), g_rcDetail.right - S(18), titleB };
        DrawTextIn(dc, g_fontHead, fc::Text, r, title, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        if (sub[0] && !g_ruleErr[0]) {
            r = { g_rcDetail.left + S(18), titleB, g_rcDetail.right - S(18), g_rcDetail.top + S(58) + g_mm.detailTitleG + g_mm.detailSubG };
            DrawTextIn(dc, g_fontSmall, fc::Text2, r, sub, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
    } else if (g_page == 2) {
        // Seite rollt: nur im sichtbaren Bereich zeichnen (Kopf und Leiste bleiben frei)
        const int saved = SaveDC(dc);
        IntersectClipRect(dc, g_rcOptView.left, g_rcOptView.top, g_rcOptView.right, g_rcOptView.bottom);
        for (int g = 0; g < kOptGroups; ++g) {
            DrawTextIn(dc, g_fontBold, fc::Text, g_rcOptHead[g], OptGroupTitle(g), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            FillRound(dc, g_rcOptCards[g], S(8), fc::Surface, fc::Border);
            const int cardW = g_rcOptCards[g].right - g_rcOptCards[g].left;
            for (int i : kOptOrder[g]) {
                const RECT& row = g_rcOptRows[i];
                const int dw = OptDescWidth(cardW, i);   // Titel und Beschreibung enden vor dem Steuerelement der Zeile
                if (i != kOptOrder[g][0]) { const RECT line = { row.left + 1, row.top, row.right - 1, row.top + 1 }; FillRectColor(dc, line, fc::Divider); }
                const int titleB = row.top + S(32) + g_mm.optTitleG;
                if (const wchar_t* title = OptTitle(i)) {
                    r = { row.left + S(18), row.top + S(10), row.left + S(18) + dw, titleB };
                    DrawTextIn(dc, g_font, fc::Text, r, title, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                }
                r = { row.left + S(18), titleB, row.left + S(18) + dw, row.bottom - S(4) };
                DrawTextIn(dc, g_fontSmall, fc::Text2, r, OptDesc(i), DT_LEFT | DT_WORDBREAK);
            }
        }
        {   // "Sekunden" rechts neben dem Feld, auf gleicher Hoehe
            const RECT& row = g_rcOptRows[2];
            const int ey = row.top + (row.bottom - row.top - g_mm.fieldH) / 2;
            r = { row.right - S(18) - S(kSecW), ey, row.right - S(18), ey + g_mm.fieldH };
            DrawTextIn(dc, g_font, fc::Text2, r, T(L"Sekunden"), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }

        FillRound(dc, g_rcBackupCard, S(8), fc::Surface, fc::Border);
        const int bdw = BackupDescWidth(g_rcBackupCard.right - g_rcBackupCard.left);
        const int bTitleB = g_rcBackupCard.top + S(32) + g_mm.optTitleG;
        r = { g_rcBackupCard.left + S(18), g_rcBackupCard.top + S(10), g_rcBackupCard.left + S(18) + bdw, bTitleB };
        DrawTextIn(dc, g_font, fc::Text, r, T(L"Sicherung"), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        r = { g_rcBackupCard.left + S(18), bTitleB, g_rcBackupCard.left + S(18) + bdw, g_rcBackupCard.bottom - S(4) };
        DrawTextIn(dc, g_fontSmall, fc::Text2, r, BackupDesc(), DT_LEFT | DT_WORDBREAK);

        r = { g_rcNetHead.left, g_rcNetHead.top, g_rcNetHead.right, g_rcNetHead.top + S(30) + g_mm.netHeadG };
        DrawTextIn(dc, g_fontHead, fc::Text, r, T(L"Aktuelles Netz"), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        if (g_m.nIf > kNetCards) {   // weitere Netze nicht still weglassen
            wchar_t more[32];
            FormatBuf(more, _countof(more), T(L"+%d weitere"), g_m.nIf - kNetCards);
            DrawTextIn(dc, g_font, fc::Text2, r, more, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        }
        if (!IsRectEmpty(&g_rcLocBar)) {
            PaintNoticeBar(dc, g_rcLocBar, true);
        } else {
            r = { g_rcNetHead.left, g_rcNetHead.top + S(32) + g_mm.netHeadG, g_rcNetHead.right, g_rcNetHead.bottom };
            DrawTextIn(dc, g_font, fc::Text2, r, NetIntro(), DT_LEFT | DT_WORDBREAK);
        }
        PaintNetCards(dc);
        RestoreDC(dc, saved);
    }
    if (g_barShown && BarWanted()) {
        FillRound(dc, g_rcBar, S(6), fc::WarnBg, fc::WarnBorder);
        const wchar_t* text = BarText();
        const int right = g_dirty ? g_rcBar.right - BarTextReserve() : g_rcBar.right - S(16);
        r = { g_rcBar.left + S(16), g_rcBar.top + S(4), right, g_rcBar.bottom - S(4) };
        const int th = TextHeight(g_font, r.right - r.left, text);
        if (th < r.bottom - r.top) { r.top += (r.bottom - r.top - th) / 2; r.bottom = r.top + th; }
        DrawTextIn(dc, g_font, fc::WarnText, r, text, DT_LEFT | DT_WORDBREAK | DT_END_ELLIPSIS);
    }
}

// Auswahllisten (CBS_OWNERDRAWFIXED | CBS_HASSTRINGS): Text selbst zeichnen, damit er im Feld wie in den
// Eingabefeldern senkrecht mittig steht (hell und dunkel); Rahmen und Pfeil zeichnet weiter das Design.
void DrawComboItem(const DRAWITEMSTRUCT* d) {
    HDC dc = d->hDC;
    const RECT r = d->rcItem;
    const bool field = (d->itemState & ODS_COMBOBOXEDIT) != 0;
    const bool disabled = (d->itemState & ODS_DISABLED) != 0;
    const bool selected = (d->itemState & ODS_SELECTED) != 0 && !disabled;
    // Feld mit Fokus: dezent hinterlegt; Eintrag unter der Maus bzw. ausgewaehlt in der offenen Liste: blau
    const COLORREF bg = !selected ? fc::Surface : field ? fc::BlueSoft : fc::Blue;
    const COLORREF fg = disabled ? fc::Text2 : selected && !field ? CardFg(fc::Blue) : fc::Text;
    FillRectColor(dc, r, bg);
    wchar_t text[kNameLen + 64];
    text[0] = 0;
    if (d->itemID != static_cast<UINT>(-1)) {
        const LRESULT len = SendMessageW(d->hwndItem, CB_GETLBTEXTLEN, d->itemID, 0);
        if (len >= 0 && len < static_cast<LRESULT>(_countof(text)))
            SendMessageW(d->hwndItem, CB_GETLBTEXT, d->itemID, reinterpret_cast<LPARAM>(text));
    }
    HFONT font = reinterpret_cast<HFONT>(SendMessageW(d->hwndItem, WM_GETFONT, 0, 0));
    RECT tr = { r.left + S(4), r.top, r.right - S(4), r.bottom };
    DrawTextIn(dc, font ? font : g_font, fg, tr, text, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
}

// Zweitrangiger Knopf (Rahmen, normale Schrift)
void DrawSecondary(HDC dc, const RECT& r, const wchar_t* text, bool hot, bool pressed, bool disabled) {
    const COLORREF fill = disabled ? fc::Surface : pressed ? fc::Divider : hot ? fc::Pressed : fc::Surface;
    FillRound(dc, r, S(4), fill, disabled ? fc::Border : Blend(fc::Border, fc::Text2, 45));
    DrawTextIn(dc, g_font, disabled ? fc::Text2 : fc::Text, r, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

void DrawMainItem(const DRAWITEMSTRUCT* d) {
    if (d->CtlType == ODT_COMBOBOX) { DrawComboItem(d); return; }
    HDC dc = d->hDC;
    const RECT r = d->rcItem;
    const int id = static_cast<int>(d->CtlID);
    const bool focus = (d->itemState & ODS_FOCUS) && !(d->itemState & ODS_NOFOCUSRECT);
    const bool pressed = d->CtlType == ODT_BUTTON && (d->itemState & ODS_SELECTED);
    const bool disabled = (d->itemState & ODS_DISABLED) != 0;
    const bool hot = d->CtlType == ODT_BUTTON && IsHot(d->hwndItem);

    if (id == IDC_TILE) {
        FillRect(dc, &r, g_brBg);
        FlyState fs;
        BuildFlyState(fs);
        FillRound(dc, r, S(8), fs.card, fs.card);
        const COLORREF fg = CardFg(fs.card);
        const int lh = FontLineHeight(g_fontSmall) + S(1);
        RECT tr = { r.left + S(14), r.top + S(12), r.right - S(12), r.top + S(12) + FontLineHeight(g_fontBold) };
        DrawTextIn(dc, g_fontBold, fg, tr, fs.tileHead, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        tr.top = tr.bottom + S(4);
        if (fs.tileNet[0]) {
            tr.bottom = tr.top + lh;
            DrawTextIn(dc, g_fontSmall, fg, tr, fs.tileNet, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            tr.top = tr.bottom;
        }
        tr.bottom = r.bottom - S(8);
        DrawTextIn(dc, g_fontSmall, fg, tr, fs.tileWhy, DT_LEFT | DT_WORDBREAK | DT_END_ELLIPSIS);
        return;
    }
    if (id == IDC_HEAD) {
        FillRect(dc, &r, g_brBg);
        wchar_t text[64];
        GetWindowTextW(d->hwndItem, text, _countof(text));
        DrawTextIn(dc, g_fontTitle, fc::Text, r, text, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        return;
    }
    if (id == IDC_LOG) { DrawLogItem(d); return; }
    if (id == IDC_RULES || id == IDC_TUNLIST) {
        const int i = static_cast<int>(d->itemID);
        const bool selected = (d->itemState & ODS_SELECTED) != 0;
        const bool hotItem = IsHotItem(d->hwndItem, i);
        if (id == IDC_RULES) {
            FillRectColor(dc, r, selected ? fc::BlueSoft : hotItem ? fc::Bg : fc::Surface);
            if (i < 0 || i >= g_edit.ruleCount) return;
            const Rule& rule = g_edit.rules[i];
            bool active = false;
            for (int k = 0; k < g_m.nIf; ++k) active = active || StrIEq(g_m.ifRule[k], rule.name);
            wchar_t sub[200];
            RuleSummary(rule, g_edit, sub, _countof(sub), nullptr, 0);
            if (active) Appendf(sub, _countof(sub), L"%ls", T(L" – trifft jetzt zu"));
            const int nameB = r.top + S(27) + g_mm.ruleNameG;
            RECT tr = { r.left + S(14), r.top + S(7), r.right - S(10), nameB };
            DrawTextIn(dc, selected ? g_fontBold : g_font, fc::Text, tr, rule.name, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            tr = { r.left + S(14), nameB, r.right - S(10), r.bottom - S(6) };
            DrawTextIn(dc, g_fontSmall, active || selected ? fc::Blue : fc::Text2, tr, sub, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        } else {
            const COLORREF rowBg = hotItem ? Blend(fc::Surface, fc::Bg, 60) : fc::Surface;
            FillRectColor(dc, r, rowBg);
            const TunInfo* tp = RowTun(i);
            if (!tp) return;
            const TunInfo& t = *tp;
            const int nameB = r.top + S(31) + g_mm.tunNameG, midY = (r.top + r.bottom) / 2;
            FillDot(dc, r.left + S(20), midY, S(4), fc::GrayDot);
            RECT cb, mb;
            const bool buttons = TunRowButtons(r, t, cb, mb);
            const int right = buttons ? cb.left - S(12) : r.right - S(16);
            wchar_t use[256];
            TunnelUsage(t, use, _countof(use));
            const wchar_t* tag = IsDefaultTunnel(t) ? T(L"Standard") : IsFallbackTunnel(t) ? T(L"Ersatztunnel") : nullptr;
            RECT tr = { r.left + S(38), r.top + S(11), right - (tag ? TagWidth(g_fontSmall, tag, S(8)) + S(8) : 0), nameB };
            DrawTextIn(dc, g_fontBold, fc::Text, tr, t.name, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            if (tag) {
                const int nw = TextWidth(g_fontBold, t.name), room = tr.right - tr.left;
                DrawTag(dc, g_fontSmall, tr.left + (nw < room ? nw : room) + S(8), (tr.top + tr.bottom) / 2 + S(1), tag, S(8));
            }
            tr = { r.left + S(38), nameB, right, r.bottom - S(8) };
            const bool stopped = t.state == static_cast<int>(TState::Stopped) || t.state == static_cast<int>(TState::Missing);
            DrawTextIn(dc, g_fontSmall, fc::Text2, tr, stopped ? use : StateText(t.state), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            if (buttons) {
                const TunPart hotPart = hotItem ? g_tunHot : TunPart::None;
                const TunPart down = i == g_tunDownRow ? g_tunDown : TunPart::None;
                const bool running = t.state == static_cast<int>(TState::Running);
                DrawSecondary(dc, cb, running ? T(L"Trennen") : T(L"Verbinden"), hotPart == TunPart::Connect, down == TunPart::Connect,
                              g_cmdBusy || !g_m.connected);
                if (hotPart == TunPart::More || down == TunPart::More) FillRound(dc, mb, S(4), fc::Pressed, fc::Pressed);
                DrawDots(dc, mb, S(1) > 1 ? S(1) : 1, fc::Text);
            }
        }
        if (id == IDC_TUNLIST && i == g_tunRows - 1) {   // letzte Zeile: die Karte hat dort ihren Rand
            if (focus) FocusRing(dc, r, S(2), S(2), S(4));
            return;
        }
        const RECT line = { r.left, r.bottom - 1, r.right, r.bottom };
        FillRectColor(dc, line, fc::Divider);
        if (focus) FocusRing(dc, r, S(2), S(2), S(4));
        return;
    }

    wchar_t text[96];
    GetWindowTextW(d->hwndItem, text, _countof(text));
    if (id >= IDC_NAV_TUN && id <= IDC_NAV_LOG) {
        const int page = id - IDC_NAV_TUN;
        const bool cur = page == g_page;
        FillRect(dc, &r, g_brBg);
        const COLORREF bg = cur || pressed ? fc::Divider : hot ? fc::Pressed : fc::Bg;
        if (bg != fc::Bg) FillRound(dc, r, S(6), bg, bg);
        if (cur) {
            const int mid = (r.top + r.bottom) / 2;
            const RECT bar = { r.left, mid - S(8), r.left + S(3), mid + S(8) };
            FillRound(dc, bar, S(1), fc::Blue, fc::Blue);
        }
        DrawNavIcon(dc, page, r.left + S(24), (r.top + r.bottom) / 2, cur ? fc::Text : fc::Text2, bg);
        RECT tr = { r.left + S(46), r.top, r.right - S(8), r.bottom };
        DrawTextIn(dc, cur ? g_fontBold : g_font, fc::Text, tr, text, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        if (focus) FocusRing(dc, r, S(1), S(2), S(6));
        return;
    }
    COLORREF behind = fc::Bg;
    if (id == IDC_APPLY) behind = fc::WarnBg;
    else if (id == IDC_RDEL || id == IDC_CONNECT || id == IDC_CURMORE) behind = fc::Surface;
    FillRectColor(dc, r, behind);
    if (id == IDC_CONNECT) {
        DrawSecondary(dc, r, text, hot, pressed, disabled);
        if (focus) FocusRing(dc, r, 0, S(2), S(4));
        return;
    }
    if (id == IDC_TUNMORE || id == IDC_CURMORE) {   // "..."; der Fenstertext nennt die Funktion
        if (id == IDC_TUNMORE) DrawSecondary(dc, r, L"", hot, pressed, disabled);
        else if (hot || pressed) FillRound(dc, r, S(4), fc::Pressed, fc::Pressed);
        DrawDots(dc, r, S(1) > 1 ? S(1) : 1, disabled ? fc::Text2 : fc::Text);
        if (focus) FocusRing(dc, r, 0, S(2), S(4));
        return;
    }
    const bool primary = id == IDC_IMPORT || id == IDC_APPLY;
    if (primary) {
        const COLORREF fill = disabled ? fc::Divider : pressed ? fc::Text2 : hot ? Blend(fc::Blue, fc::Text, 18) : fc::Blue;
        FillRound(dc, r, S(4), fill, fill);
        const COLORREF fg = disabled ? fc::Text2 : CardFg(fc::Blue);
        RECT tr = r;
        if (id == IDC_IMPORT) {   // oeffnet ein Menue: Pfeil nach unten
            tr.right -= S(20);
            const RECT ar = { r.right - S(30), r.top, r.right - S(8), r.bottom };
            DrawTextIn(dc, g_fontIcon, fg, ar, L"\xE70D", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
        DrawTextIn(dc, g_fontBold, fg, tr, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else {
        if (hot || pressed) FillRound(dc, r, S(4), fc::Pressed, fc::Pressed);
        const RECT tr = { r.left + S(8), r.top, r.right, r.bottom };   // buendig mit den Beschriftungen darueber
        DrawTextIn(dc, g_font, disabled ? fc::Text2 : fc::Danger, tr, text, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }
    if (focus) FocusRing(dc, r, 0, S(2), S(4));
}

// Knopf der Listenzeile unter pt (Client-Koordinaten der Liste); row = Zeile oder -1.
TunPart TunHit(HWND lb, POINT pt, int& row) {
    row = -1;
    const LRESULT hit = SendMessageW(lb, LB_ITEMFROMPOINT, 0, MAKELPARAM(pt.x, pt.y));
    if (HIWORD(hit)) return TunPart::None;
    const int i = LOWORD(hit);
    const TunInfo* t = RowTun(i);
    RECT r, cb, mb;
    if (!t || SendMessageW(lb, LB_GETITEMRECT, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&r)) == LB_ERR || !PtInRect(&r, pt))
        return TunPart::None;
    row = i;
    if (!TunRowButtons(r, *t, cb, mb)) return TunPart::None;
    return PtInRect(&cb, pt) ? TunPart::Connect : PtInRect(&mb, pt) ? TunPart::More : TunPart::None;
}

// Tunnelliste: Knoepfe in den Zeilen. Tastatur: Eingabe verbindet, Kontextmenuetaste oeffnet "...".
LRESULT CALLBACK TunListProc(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR) {
    const POINT pt = { static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp)) };
    int row = -1;
    switch (msg) {
    case WM_MOUSEMOVE: {
        const LRESULT r = DefSubclassProc(h, msg, wp, lp);   // zuerst: Zeile unter der Maus (ListSubclass)
        const TunPart part = TunHit(h, pt, row);
        if (part != g_tunHot) { g_tunHot = part; InvalidateRect(h, nullptr, FALSE); }
        return r;
    }
    case WM_MOUSELEAVE:
        g_tunHot = TunPart::None;
        break;
    case WM_LBUTTONDOWN:
    case WM_LBUTTONDBLCLK: {
        const TunPart part = TunHit(h, pt, row);
        if (part == TunPart::None) break;
        SetFocus(h);
        SendMessageW(h, LB_SETCURSEL, static_cast<WPARAM>(row), 0);
        g_tunDown = part;
        g_tunDownRow = row;
        SetCapture(h);
        InvalidateRect(h, nullptr, FALSE);
        return 0;
    }
    case WM_LBUTTONUP: {
        if (g_tunDown == TunPart::None) break;
        const TunPart down = g_tunDown;
        const int downRow = g_tunDownRow;
        ReleaseCapture();   // setzt g_tunDown zurueck (WM_CAPTURECHANGED)
        if (TunHit(h, pt, row) != down || row != downRow) return 0;
        const TunInfo* t = RowTun(row);
        if (!t) return 0;
        if (down == TunPart::Connect) {
            OnTunnelRow(t);
        } else {
            RECT r, cb, mb;
            SendMessageW(h, LB_GETITEMRECT, static_cast<WPARAM>(row), reinterpret_cast<LPARAM>(&r));
            if (TunRowButtons(r, *t, cb, mb)) {
                MapWindowPoints(h, nullptr, reinterpret_cast<POINT*>(&mb), 2);
                TunnelMenu(t, &mb, nullptr);
            }
        }
        return 0;
    }
    case WM_CAPTURECHANGED:
        if (g_tunDown != TunPart::None) { g_tunDown = TunPart::None; g_tunDownRow = -1; InvalidateRect(h, nullptr, FALSE); }
        break;
    case WM_CONTEXTMENU: {
        RECT r;
        if (lp == -1) {   // Tastatur: ausgewaehlte Zeile
            row = TunSel();
            const TunInfo* t = RowTun(row);
            if (!t || SendMessageW(h, LB_GETITEMRECT, static_cast<WPARAM>(row), reinterpret_cast<LPARAM>(&r)) == LB_ERR) return 0;
            MapWindowPoints(h, nullptr, reinterpret_cast<POINT*>(&r), 2);
            const POINT at = { r.left + S(38), r.bottom - S(8) };
            TunnelMenu(t, nullptr, &at);
        } else {
            POINT c = pt;
            ScreenToClient(h, &c);
            TunHit(h, c, row);
            if (const TunInfo* t = RowTun(row)) {
                SendMessageW(h, LB_SETCURSEL, static_cast<WPARAM>(row), 0);
                TunnelMenu(t, nullptr, &pt);
            }
        }
        return 0;
    }
    case WM_GETDLGCODE:
        if (wp == VK_RETURN) return DLGC_WANTMESSAGE | DefSubclassProc(h, msg, wp, lp);
        break;
    case WM_KEYDOWN:
        if (wp == VK_RETURN) {
            if (!(lp & (1 << 30))) OnTunnelRow(RowTun(TunSel()));   // nicht bei gehaltener Taste
            return 0;
        }
        break;
    case WM_NCDESTROY:
        RemoveWindowSubclass(h, TunListProc, id);
        break;
    default:
        break;
    }
    return DefSubclassProc(h, msg, wp, lp);
}

void CreateMainControls() {
    CreateMainFonts();
    MeasureMain();   // vor den Steuerelementen: WM_MEASUREITEM verwendet die Masse
    Ctl(g_main, L"STATIC", L"", SS_OWNERDRAW, IDC_TILE);
    Ctl(g_main, WC_BUTTONW, T(L"Tunnel"), BS_OWNERDRAW | WS_TABSTOP, IDC_NAV_TUN);
    Ctl(g_main, WC_BUTTONW, T(L"Regeln"), BS_OWNERDRAW | WS_TABSTOP, IDC_NAV_RULES);
    Ctl(g_main, WC_BUTTONW, T(L"Verhalten"), BS_OWNERDRAW | WS_TABSTOP, IDC_NAV_OPTS);
    Ctl(g_main, WC_BUTTONW, T(L"Protokoll"), BS_OWNERDRAW | WS_TABSTOP, IDC_NAV_LOG);
    Ctl(g_main, L"STATIC", T(L"Tunnel"), SS_OWNERDRAW, IDC_HEAD);

    Ctl(g_main, WC_BUTTONW, T(L"Importieren"), BS_OWNERDRAW | WS_TABSTOP, IDC_IMPORT);
    Ctl(g_main, WC_BUTTONW, T(L"Weitere Aktionen"), BS_OWNERDRAW | WS_TABSTOP, IDC_TUNMORE);
    Ctl(g_main, L"STATIC", L"", SS_LEFT | SS_NOPREFIX, IDC_STATUS);
    Ctl(g_main, WC_BUTTONW, T(L"Dienst installieren …"), BS_PUSHBUTTON | WS_TABSTOP, IDC_INSTALL);
    Ctl(g_main, WC_BUTTONW, T(L"Automatik fortsetzen"), BS_PUSHBUTTON | WS_TABSTOP, IDC_AUTO);
    Ctl(g_main, WC_BUTTONW, T(L"Trennen"), BS_OWNERDRAW | WS_TABSTOP, IDC_CONNECT);
    Ctl(g_main, WC_BUTTONW, T(L"Weitere Aktionen für diesen Tunnel"), BS_OWNERDRAW | WS_TABSTOP, IDC_CURMORE);
    Ctl(g_main, WC_LISTBOXW, L"", LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | WS_VSCROLL | WS_TABSTOP, IDC_TUNLIST);

    // Auswahllisten selbst gezeichnet (DrawComboItem), Hoehe wie die Eingabefelder (FitCombo in Layout)
    const DWORD comboStyle = CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS | WS_TABSTOP | WS_VSCROLL;
    // Beschriftungen: einzeilig, senkrecht mittig in der Hoehe des zugehoerigen Feldes
    const DWORD labelStyle = SS_CENTERIMAGE | SS_ENDELLIPSIS | SS_NOPREFIX;
    Ctl(g_main, L"STATIC", T(L"Standardtunnel"), SS_RIGHT | labelStyle, IDC_DEFLBL);
    Ctl(g_main, WC_COMBOBOXW, L"", comboStyle, IDC_DEFAULT);
    Ctl(g_main, WC_LISTBOXW, L"", LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | WS_VSCROLL | WS_TABSTOP, IDC_RULES);
    Ctl(g_main, WC_BUTTONW, T(L"Neue Regel"), BS_PUSHBUTTON | WS_TABSTOP, IDC_RNEW);
    Ctl(g_main, WC_BUTTONW, T(L"Aus aktuellem Netz"), BS_PUSHBUTTON | WS_TABSTOP, IDC_TRUST);
    Ctl(g_main, WC_BUTTONW, L"▲", BS_PUSHBUTTON | WS_TABSTOP, IDC_RUP);
    Ctl(g_main, WC_BUTTONW, L"▼", BS_PUSHBUTTON | WS_TABSTOP, IDC_RDOWN);
    struct Row { int lbl, field; const wchar_t* text; };
    const Row rows[] = { { IDC_L_NAME, IDC_F_NAME, T(L"Name") }, { IDC_L_TYPE, IDC_F_TYPE, T(L"Netztyp") },
                         { IDC_L_SSID, IDC_F_SSID, T(L"WLAN-Name (SSID)") }, { IDC_L_BSSID, IDC_F_BSSID, T(L"Access Point (BSSID)") },
                         { IDC_L_MAC, IDC_F_MAC, T(L"Gateway-MAC") }, { IDC_L_DNS, IDC_F_DNS, T(L"DNS-Suffix") },
                         { IDC_L_TUNNEL, IDC_F_TUNNEL, T(L"Wenn passend") } };
    for (const Row& row : rows) {
        Ctl(g_main, L"STATIC", row.text, SS_LEFT | labelStyle, row.lbl);
        if (row.field == IDC_F_TYPE || row.field == IDC_F_TUNNEL) {
            Ctl(g_main, WC_COMBOBOXW, L"", comboStyle, row.field);
        } else {
            HWND e = Ctl(g_main, WC_EDITW, L"", ES_AUTOHSCROLL | WS_TABSTOP, row.field, WS_EX_CLIENTEDGE);
            // Laengen wie in ReadRuleFields geprueft: Name 47, SSID 32, MAC/BSSID 17, DNS-Suffix 255 Zeichen.
            const int limit = row.field == IDC_F_NAME ? kRuleLen - 1 : row.field == IDC_F_SSID ? kSsidLen - 1
                            : row.field == IDC_F_DNS ? kDnsLen - 1 : 17;
            SendMessageW(e, EM_SETLIMITTEXT, static_cast<WPARAM>(limit), 0);
            if (row.field != IDC_F_NAME) SendMessageW(e, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(T(L"beliebig")));
        }
    }
    const wchar_t* types[] = { T(L"(beliebig)"), T(L"LAN"), T(L"WLAN"), T(L"Mobilfunk"), T(L"Andere") };
    for (const wchar_t* t : types) SendMessageW(Item(IDC_F_TYPE), CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(t));
    Ctl(g_main, L"STATIC", L"", SS_LEFT | SS_NOPREFIX, IDC_F_HINT);
    Ctl(g_main, WC_BUTTONW, T(L"Regel löschen"), BS_OWNERDRAW | WS_TABSTOP, IDC_RDEL);

    // Reihenfolge wie angezeigt (kOptOrder): sie bestimmt die Tabulatorfolge
    Ctl(g_main, WC_COMBOBOXW, L"", comboStyle, IDC_LEAK);
    Ctl(g_main, WC_BUTTONW, T(L"Tunnel überwachen und bei Ausfall neu starten"), BS_AUTOCHECKBOX | WS_TABSTOP, IDC_HEALTH);
    Ctl(g_main, WC_COMBOBOXW, L"", comboStyle, IDC_FALLBACK);
    Ctl(g_main, WC_BUTTONW, T(L"Captive Portal abwarten (max. 5 Min.)"), BS_AUTOCHECKBOX | WS_TABSTOP, IDC_CAPTIVE);
    Ctl(g_main, L"STATIC", T(L"Wartezeit nach Netzwechsel"), SS_LEFT | labelStyle, IDC_DEBLBL);
    Ctl(g_main, WC_EDITW, L"", ES_AUTOHSCROLL | ES_RIGHT | WS_TABSTOP, IDC_DEBOUNCE, WS_EX_CLIENTEDGE);
    SendMessageW(Item(IDC_DEBOUNCE), EM_SETLIMITTEXT, 6, 0);
    Ctl(g_main, WC_BUTTONW, T(L"Ohne Netz Tunnel an"), BS_AUTOCHECKBOX | WS_TABSTOP, IDC_NONET);
    Ctl(g_main, WC_BUTTONW, T(L"Sichern …"), BS_PUSHBUTTON | WS_TABSTOP, IDC_BACKUP);
    Ctl(g_main, WC_BUTTONW, T(L"Wiederherstellen …"), BS_PUSHBUTTON | WS_TABSTOP, IDC_RESTORE);
    Ctl(g_main, L"STATIC", LocationHintText(), SS_LEFT | SS_NOPREFIX, IDC_LOCTEXT);
    Ctl(g_main, WC_BUTTONW, T(L"Standorteinstellungen öffnen"), BS_PUSHBUTTON | WS_TABSTOP, IDC_LOCATION);
    ShowWindow(Ctl(g_main, WC_SCROLLBARW, L"", SBS_VERT, IDC_OPTSCROLL), SW_HIDE);   // Bildlauf Verhalten

    Ctl(g_main, WC_BUTTONW, T(L"In der Ereignisanzeige öffnen"), BS_PUSHBUTTON | WS_TABSTOP, IDC_LOG_OPEN);
    // Filter: Optionsfelder (Pfeiltasten, Bildschirmleser), gezeichnet als Knoepfe (DrawChip)
    const DWORD chip = BS_AUTORADIOBUTTON | BS_PUSHLIKE;
    Ctl(g_main, WC_BUTTONW, T(L"Alle"), chip | WS_GROUP | WS_TABSTOP, IDC_LOGF_ALL);
    Ctl(g_main, WC_BUTTONW, T(L"Tunnelwechsel"), chip, IDC_LOGF_SWITCH);
    Ctl(g_main, WC_BUTTONW, T(L"Fehler und Warnungen"), chip, IDC_LOGF_ERROR);
    SendMessageW(Item(IDC_LOGF_ALL), BM_SETCHECK, BST_CHECKED, 0);
    Ctl(g_main, L"STATIC", L"", SS_LEFT | SS_NOPREFIX | WS_GROUP, IDC_LOGTEXT);
    Ctl(g_main, WC_LISTBOXW, L"", LBS_OWNERDRAWVARIABLE | LBS_HASSTRINGS | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | WS_VSCROLL | WS_TABSTOP, IDC_LOG);
    SetWindowSubclass(Item(IDC_LOG), LogListProc, 5, 0);

    Ctl(g_main, WC_BUTTONW, T(L"Verwerfen"), BS_PUSHBUTTON | WS_TABSTOP, IDC_DISCARD);
    Ctl(g_main, WC_BUTTONW, T(L"Übernehmen"), BS_OWNERDRAW | WS_TABSTOP, IDC_APPLY);

    const int hover[] = { IDC_NAV_TUN, IDC_NAV_RULES, IDC_NAV_OPTS, IDC_NAV_LOG, IDC_IMPORT, IDC_TUNMORE, IDC_CONNECT, IDC_CURMORE, IDC_RDEL, IDC_APPLY };
    for (int id : hover) SetWindowSubclass(Item(id), HoverSubclass, 1, 0);
    // Einzeilige Felder sind hoeher als eine Textzeile: Text senkrecht mittig.
    const int centered[] = { IDC_F_NAME, IDC_F_SSID, IDC_F_BSSID, IDC_F_MAC, IDC_F_DNS, IDC_DEBOUNCE };
    for (int id : centered) {
        HWND e = Item(id);
        if (!e) continue;
        wchar_t cls[16];
        if (!GetClassNameW(e, cls, _countof(cls)) || !StrIEq(cls, WC_EDITW)) continue;
        SetWindowSubclass(e, CenterEditSubclass, 3, 0);
        SetWindowPos(e, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }
    SetWindowSubclass(Item(IDC_TUNLIST), ListSubclass, 2, 0);
    SetWindowSubclass(Item(IDC_TUNLIST), TunListProc, 4, 0);
    SetWindowSubclass(Item(IDC_RULES), ListSubclass, 2, 0);
    SetWindowSubclass(Item(IDC_LOG), ListSubclass, 2, 0);
    SyncMacFont(IDC_F_BSSID);
    SyncMacFont(IDC_F_MAC);
    g_built = true;
}

void MarkDirty() {
    g_dirty = true;
    FillRules();
    UpdateButtons();
    InvalidateRect(g_main, &g_rcDetail, FALSE);
}

// Regelentwurf "vertrautes Netz" (kein Tunnel) aus den Merkmalen einer Schnittstelle.
Rule RuleFromInterface(const IfInfo& f) {
    Rule r;
    ZeroBytes(&r, sizeof r);
    r.tunnel = kNoTunnel;
    // SSID nur, wenn sie in eine Regel passt (IfSsidUsable); sonst ohne sie - dann Gateway-MAC und DNS-Suffix,
    // fehlt das zweite Merkmal, meldet TrustCandidate es.
    const bool ssid = IfSsidUsable(f);
    const wchar_t* base = ssid ? f.ssid : f.dnsSuffix[0] ? f.dnsSuffix : (f.kind == IfKind::Ethernet ? L"lan" : T(L"netz"));
    int o = 0;
    for (const wchar_t* p = base; *p && o < kRuleLen - 1; ++p) {
        const wchar_t c = *p;
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') || c == L'_' || c == L'.' || c == L'-';
        r.name[o++] = ok ? c : L'-';
    }
    r.name[o] = 0;
    r.hasKind = true;
    r.kind = f.kind;
    if (f.hasMac) { r.hasMac = true; memcpy(r.gwMac, f.gwMac, 6); }
    if (f.dnsSuffix[0] && IsValidDnsSuffix(f.dnsSuffix)) { r.hasDns = true; StrCopy(r.dnsSuffix, kDnsLen, f.dnsSuffix); }
    if (ssid) { r.hasSsid = true; StrCopy(r.ssid, kSsidLen, f.ssid); }
    return r;
}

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
    if (EditLocked()) { if (g_page != 1) ShowPage(1); MessageBeep(MB_ICONWARNING); return; }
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

void OnRuleFieldChanged() {
    if (g_filling || EditLocked() || g_ruleSel < 0 || g_ruleSel >= g_edit.ruleCount) return;
    g_dirty = true;
    Rule r;
    const wchar_t* err = ReadRuleFields(g_main, g_edit, g_ruleSel, r);
    if (!err) {
        g_edit.rules[g_ruleSel] = r;
        g_ruleErr[0] = 0;
        FillRules();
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
    if (g_applyPending) return;
    g_dirty = false;
    g_ruleErr[0] = 0;
    g_edit = ShownConfig();
    FillRules();
    FillOptions();
    LoadRuleFields(true);
    UpdateButtons();
    InvalidateRect(g_main, nullptr, FALSE);
}

void ApplyConfig() {
    // Nie den Notbetrieb oder einen leeren Stand ueber die gespeicherte config.ini schreiben.
    if (EditLocked()) { MessageBeep(MB_ICONWARNING); UpdateButtons(); return; }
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
    wchar_t v[32];
    GetWindowTextW(Item(IDC_DEBOUNCE), v, _countof(v));
    unsigned ms = 0;
    if (!ParseSeconds(v, ms) || ms < kDebounceMinMs || ms > kDebounceMaxMs) {
        ShowPage(2);
        Msg(g_main, T(L"Wartezeit nach Netzwechsel: 0,5 bis 10 Sekunden."), MB_ICONWARNING);
        return;
    }
    g_edit.debounceMs = ms;
    g_edit.noNetworkOn = SendMessageW(Item(IDC_NONET), BM_GETCHECK, 0, 0) == BST_CHECKED;
    g_edit.captiveWait = SendMessageW(Item(IDC_CAPTIVE), BM_GETCHECK, 0, 0) == BST_CHECKED;
    g_edit.healthCheck = SendMessageW(Item(IDC_HEALTH), BM_GETCHECK, 0, 0) == BST_CHECKED;
    const LRESULT leakSel = SendMessageW(Item(IDC_LEAK), CB_GETCURSEL, 0, 0);
    g_edit.leakMode = leakSel == 0 ? LeakMode::Off : leakSel == 2 ? LeakMode::Strict : LeakMode::Switching;
    wchar_t fb[kNameLen] = L"";   // Ersatztunnel; Eintrag 0 = keiner
    const LRESULT fbSel = SendMessageW(Item(IDC_FALLBACK), CB_GETCURSEL, 0, 0);
    if (fbSel > 0) {
        if (SendMessageW(Item(IDC_FALLBACK), CB_GETLBTEXTLEN, static_cast<WPARAM>(fbSel), 0) >= kNameLen) {
            Msg(g_main, T(L"Zu viele Tunnel."), MB_ICONWARNING);
            return;
        }
        SendMessageW(Item(IDC_FALLBACK), CB_GETLBTEXT, static_cast<WPARAM>(fbSel), reinterpret_cast<LPARAM>(fb));
    }
    const LRESULT sel = SendMessageW(Item(IDC_DEFAULT), CB_GETCURSEL, 0, 0);
    if (sel < 0) { ShowPage(1); Msg(g_main, T(L"Bitte einen Standardtunnel wählen (zuerst einen Tunnel importieren)."), MB_ICONWARNING); return; }
    wchar_t def[kNameLen];
    if (SendMessageW(Item(IDC_DEFAULT), CB_GETLBTEXTLEN, static_cast<WPARAM>(sel), 0) >= kNameLen) {
        Msg(g_main, T(L"Zu viele Tunnel."), MB_ICONWARNING);
        return;
    }
    SendMessageW(Item(IDC_DEFAULT), CB_GETLBTEXT, static_cast<WPARAM>(sel), reinterpret_cast<LPARAM>(def));
    Config compacted = g_edit;
    compacted.tunnelCount = 0;
    compacted.defaultTunnel = AddTunnel(compacted, def);
    for (int i = 0; i < compacted.ruleCount && compacted.defaultTunnel >= 0; ++i) {
        const int oldIdx = compacted.rules[i].tunnel;
        if (oldIdx >= 0 && oldIdx < g_edit.tunnelCount) {
            compacted.rules[i].tunnel = AddTunnel(compacted, g_edit.tunnels[oldIdx]);
            if (compacted.rules[i].tunnel < 0) { Msg(g_main, T(L"Zu viele Tunnel."), MB_ICONWARNING); return; }
        }
    }
    if (compacted.defaultTunnel < 0) { Msg(g_main, T(L"Zu viele Tunnel."), MB_ICONWARNING); return; }
    compacted.fallbackTunnel = fb[0] ? AddTunnel(compacted, fb) : kNoTunnel;
    if (fb[0] && compacted.fallbackTunnel < 0) { Msg(g_main, T(L"Zu viele Tunnel."), MB_ICONWARNING); return; }
    g_edit = compacted;

    static wchar_t text[48 * 1024];
    if (!WriteConfigText(g_edit, text, _countof(text))) { Msg(g_main, T(L"Die Konfiguration enthält ungültige Werte."), MB_ICONERROR); return; }
    wchar_t dir[MAX_PATH], tmp[MAX_PATH], params[MAX_PATH + 32];
    const DWORD tn = GetTempPathW(MAX_PATH, dir);
    if (!tn || tn >= MAX_PATH ||
        !FormatExact(tmp, _countof(tmp), L"%lswgas-config-%lu-%llu.ini", dir, GetCurrentProcessId(), GetTickCount64()) ||
        !WriteUtf16File(tmp, text, false)) {
        Msg(g_main, T(L"Temporäre Datei konnte nicht geschrieben werden."), MB_ICONERROR);
        return;
    }
    if (!FormatExact(params, _countof(params), L"setconfig \"%ls\"", tmp)) {
        DeleteFileW(tmp);
        Msg(g_main, T(L"Temporäre Datei konnte nicht geschrieben werden."), MB_ICONERROR);
        return;
    }
    if (RunWgasElevated(g_main, params, Op::SetConfig, tmp)) {
        g_applyPending = true;   // bis WM_APP_ELEVDONE: Uebernehmen, Verwerfen und Felder gesperrt
        UpdateButtons();
        InvalidateRect(g_main, nullptr, FALSE);
    }
}

// Neuer Ordner unter %TEMP% nur fuer den angemeldeten Benutzer (dazu SYSTEM und Administratoren fuer den
// Admin-Prozess), darin pw.txt mit dem Passwort als UTF-8. dir/file: Pfade bei Erfolg; pw wird nicht veraendert.
bool WritePasswordFile(const wchar_t* pw, wchar_t* dir, wchar_t* file) {
    wchar_t tmp[MAX_PATH], sddl[256], userSid[128] = L"";
    HANDLE tok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        union { TOKEN_USER tu; BYTE raw[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } u;
        DWORD need = 0;
        LPWSTR str = nullptr;
        if (GetTokenInformation(tok, TokenUser, &u, sizeof u, &need) && ConvertSidToStringSidW(u.tu.User.Sid, &str)) {
            StrCopy(userSid, _countof(userSid), str);
            LocalFree(str);
        }
        CloseHandle(tok);
    }
    const DWORD tn = GetTempPathW(MAX_PATH, tmp);
    if (!userSid[0] || !tn || tn >= MAX_PATH ||
        !FormatExact(sddl, _countof(sddl), L"D:P(A;OICI;FA;;;%ls)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", userSid))
        return false;
    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof sa);
    sa.nLength = sizeof sa;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr)) return false;
    bool made = false;
    for (unsigned i = 0; i < 16 && !made; ++i) {   // neu anlegen, nie einen vorhandenen Ordner verwenden
        made = FormatExact(dir, MAX_PATH, L"%lswgas-pw-%lu-%llu-%u", tmp, GetCurrentProcessId(), GetTickCount64(), i) &&
               CreateDirectoryW(dir, &sa);
    }
    LocalFree(sa.lpSecurityDescriptor);
    if (!made) return false;
    const int wn = StrLen(pw);
    static char utf8[1100];
    const int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, pw, wn, utf8, static_cast<int>(sizeof utf8), nullptr, nullptr);
    bool ok = n > 0 && FormatExact(file, MAX_PATH, L"%ls\\%ls", dir, kPwFileName);
    if (ok) {
        HANDLE f = CreateFileW(file, GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD w = 0;
        ok = f != INVALID_HANDLE_VALUE && WriteFile(f, utf8, static_cast<DWORD>(n), &w, nullptr) && w == static_cast<DWORD>(n);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
    SecureZeroMemory(utf8, sizeof utf8);
    if (!ok) CleanupPwDir(dir);
    return ok;
}

// Sicherung bzw. Wiederherstellung: Datei waehlen, (Wiederherstellen: bestaetigen), Passwort, dann
// "wgas backup|restore <datei> /pwfile:<pw.txt>" per UAC. Den Passwortordner raeumt CleanupOpTemp in jedem Fall weg.
void StartBackupRestore(bool backup) {
    if (BackupRunning()) { MessageBeep(MB_ICONWARNING); return; }
    if (!backup && (g_dirty || g_applyPending)) {
        Msg(g_main, T(L"Bitte zuerst die offenen Änderungen übernehmen oder verwerfen."), MB_ICONINFORMATION);
        return;
    }
    wchar_t file[MAX_PATH] = L"";
    wchar_t filter[256];
    {
        wchar_t* p = filter;
        const wchar_t* end = filter + _countof(filter) - 1;
        auto addPart = [&](const wchar_t* s) {
            while (*s && p < end) *p++ = *s++;
            if (p < end) *p++ = 0;
        };
        addPart(T(L"WG-AutoSwitch-Sicherung (*.wgasbackup)"));
        addPart(L"*.wgasbackup");
        addPart(T(L"Alle Dateien"));
        addPart(L"*.*");
        *p = 0;
    }
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g_main;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"wgasbackup";
    if (backup) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        FormatBuf(file, _countof(file), L"wg-autoswitch-%04u-%02u-%02u.wgasbackup", static_cast<unsigned>(st.wYear),
                  static_cast<unsigned>(st.wMonth), static_cast<unsigned>(st.wDay));
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_NOREADONLYRETURN;
        if (!GetSaveFileNameW(&ofn)) return;
    } else {
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if (!GetOpenFileNameW(&ofn)) return;
        if (MessageBoxW(g_main, T(L"Regeln und Einstellungen werden ersetzt; Tunnel werden ergänzt bzw. überschrieben.\n\nFortfahren?"),
                        kTitle, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
            return;
    }
    static wchar_t pw[260];
    if (!AskBackupPassword(g_main, backup ? PwMode::Backup : PwMode::Restore, pw, _countof(pw))) return;
    wchar_t dir[MAX_PATH], pwFile[MAX_PATH], params[3 * MAX_PATH + 64];
    const bool written = WritePasswordFile(pw, dir, pwFile);
    SecureZeroMemory(pw, sizeof pw);
    if (!written) {
        Msg(g_main, T(L"Temporäre Datei konnte nicht geschrieben werden."), MB_ICONERROR);
        return;
    }
    if (!FormatExact(params, _countof(params), L"%ls \"%ls\" \"/pwfile:%ls\"", backup ? L"backup" : L"restore", file, pwFile)) {
        CleanupPwDir(dir);
        Msg(g_main, T(L"Die Aktion konnte nicht mit Administratorrechten gestartet werden."), MB_ICONERROR);
        return;
    }
    StrCopy(g_backupFile, _countof(g_backupFile), file);
    if (RunWgasElevated(g_main, params, backup ? Op::Backup : Op::Restore, dir)) UpdateButtons();
}

// Tunnel als ZIP mit AES-256 exportieren: Zieldatei, Passwort (zweimal, nur ASCII), dann
// "wgas export <datei> /pwfile:<pw.txt>" per UAC. Den Passwortordner raeumt CleanupOpTemp in jedem Fall weg.
void StartZipExport() {
    if (BackupRunning()) { MessageBeep(MB_ICONWARNING); return; }
    wchar_t file[MAX_PATH] = L"";
    wchar_t filter[160];
    {
        wchar_t* p = filter;
        const wchar_t* end = filter + _countof(filter) - 1;
        auto addPart = [&](const wchar_t* s) {
            while (*s && p < end) *p++ = *s++;
            if (p < end) *p++ = 0;
        };
        addPart(T(L"ZIP-Archiv (*.zip)"));
        addPart(L"*.zip");
        *p = 0;
    }
    SYSTEMTIME st;
    GetLocalTime(&st);
    FormatBuf(file, _countof(file), L"wg-autoswitch-tunnels-%04u-%02u-%02u.zip", static_cast<unsigned>(st.wYear),
              static_cast<unsigned>(st.wMonth), static_cast<unsigned>(st.wDay));
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g_main;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"zip";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_NOREADONLYRETURN;
    if (!GetSaveFileNameW(&ofn)) return;
    static wchar_t pw[260];
    if (!AskBackupPassword(g_main, PwMode::ZipExport, pw, _countof(pw))) return;
    wchar_t dir[MAX_PATH], pwFile[MAX_PATH], params[3 * MAX_PATH + 64];
    const bool written = WritePasswordFile(pw, dir, pwFile);
    SecureZeroMemory(pw, sizeof pw);
    if (!written) {
        Msg(g_main, T(L"Temporäre Datei konnte nicht geschrieben werden."), MB_ICONERROR);
        return;
    }
    if (!FormatExact(params, _countof(params), L"export \"%ls\" \"/pwfile:%ls\"", file, pwFile)) {
        CleanupPwDir(dir);
        Msg(g_main, T(L"Die Aktion konnte nicht mit Administratorrechten gestartet werden."), MB_ICONERROR);
        return;
    }
    StrCopy(g_backupFile, _countof(g_backupFile), file);
    if (RunWgasElevated(g_main, params, Op::Export, dir)) UpdateButtons();
}

// Klappmenue unter einem Knopf (items: hoechstens zwei Eintraege, nullptr = keiner). Rueckgabe: 1, 2 oder 0.
struct MenuItems { const wchar_t* a; const wchar_t* b; };
int PopupAt(HMENU menu, const RECT* button, const POINT* at) {
    const int x = button ? button->right : at->x, y = button ? button->bottom + S(2) : at->y;
    SetForegroundWindow(g_main);
    g_inMenu = true;
    const int pick = static_cast<int>(TrackPopupMenuEx(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTBUTTON | TPM_TOPALIGN |
                                                       (button ? TPM_RIGHTALIGN : TPM_LEFTALIGN), x, y, g_main, nullptr));
    g_inMenu = false;
    DestroyMenu(menu);
    return pick;
}
int ButtonMenu(int id, MenuItems items, bool disabled) {
    HMENU menu = CreatePopupMenu();
    if (!menu) return 0;
    const UINT gray = disabled ? static_cast<UINT>(MF_GRAYED) : 0u;
    AppendMenuW(menu, MF_STRING | gray, 1, items.a);
    if (items.b) AppendMenuW(menu, MF_STRING | gray, 2, items.b);
    RECT r;
    GetWindowRect(Item(id), &r);
    return PopupAt(menu, &r, nullptr);
}

// "Verbinden" bzw. "Trennen" einer Listenzeile
void OnTunnelRow(const TunInfo* t) {
    if (!t || !g_m.connected || t->state == static_cast<int>(TState::Missing)) return;
    if (t->state == static_cast<int>(TState::Running)) { SendCommand(L"disconnect"); return; }
    wchar_t req[64];
    FormatBuf(req, _countof(req), L"connect\t%ls", t->name);
    SendCommand(req);
}

// "..." eines Tunnels: Bearbeiten, Entfernen. button: unter dem Knopf; sonst at (Bildschirmkoordinaten).
void TunnelMenu(const TunInfo* t, const RECT* button, const POINT* at) {
    if (!t || t->state == static_cast<int>(TState::Missing)) return;
    wchar_t name[kNameLen], params[kNameLen + 32];
    StrCopy(name, kNameLen, t->name);   // g_m kann sich aendern, solange das Menue offen ist
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING | (OpRunning(Op::Editor) || OpRunning(Op::Remove) ? MF_GRAYED : 0), 1, T(L"Bearbeiten …"));
    AppendMenuW(menu, MF_STRING | (OpRunning(Op::Remove) ? MF_GRAYED : 0), 2, T(L"Entfernen …"));
    const int pick = PopupAt(menu, button, at);
    if (pick == 1) {
        if (FormatExact(params, _countof(params), L"--edit %ls", name) && RunSelfElevated(g_main, params)) UpdateButtons();
    } else if (pick == 2) {
        wchar_t q[200];
        FormatBuf(q, _countof(q), T(L"Tunnel «%ls» wirklich entfernen? Die Konfiguration mit dem privaten Schlüssel wird gelöscht."), name);
        if (MessageBoxW(g_main, q, kTitle, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES &&
            FormatExact(params, _countof(params), L"remove %ls", name) && RunWgasElevated(g_main, params, Op::Remove))
            UpdateButtons();
    }
}

void OnCommand(int id) {
    switch (id) {
    case IDC_NAV_TUN:
    case IDC_NAV_RULES:
    case IDC_NAV_OPTS:
    case IDC_NAV_LOG:
        ShowPage(id - IDC_NAV_TUN);
        break;
    case IDC_LOG_OPEN:
        OpenExternal(L"eventvwr.exe", L"/c:Application", T(L"Die Ereignisanzeige"));
        break;
    case IDC_INSTALL:
        if (g_m.installed) StartService();
        else InstallService();
        break;
    case IDC_LOCATION:
        OpenLocationSettings();
        break;
    case IDC_CONNECT:
        SendCommand(L"disconnect");
        break;
    case IDC_AUTO:
        SendCommand(StrEq(g_m.mode, kModePaused) ? L"resume" : L"auto");
        break;
    case IDC_IMPORT: {
        const int pick = ButtonMenu(IDC_IMPORT, { T(L"Aus Datei …"), T(L"Aus Zwischenablage") }, OpRunning(Op::Editor));
        if (pick == 1) ImportTunnel();
        else if (pick == 2 && RunSelfElevated(g_main, L"--clip")) UpdateButtons();
        break;
    }
    case IDC_TUNMORE:
        if (ButtonMenu(IDC_TUNMORE, { T(L"Als ZIP exportieren …"), nullptr }, BackupRunning()) == 1) StartZipExport();
        break;
    case IDC_CURMORE: {
        RECT r;
        GetWindowRect(Item(IDC_CURMORE), &r);
        TunnelMenu(CurTun(), &r, nullptr);
        break;
    }
    case IDC_BACKUP:
    case IDC_RESTORE:
        StartBackupRestore(id == IDC_BACKUP);
        break;
    case IDC_TRUST: {
        if (EditLocked()) { if (g_page != 1) ShowPage(1); MessageBeep(MB_ICONWARNING); break; }
        const wchar_t* why = L"";
        const int i = TrustCandidate(&why);
        if (i < 0) {
            wchar_t text[300];
            FormatBuf(text, _countof(text), T(L"«Aus aktuellem Netz» ist nicht möglich: %ls."), why[0] ? why : T(L"Kein Netz verbunden."));
            if (g_page != 1) ShowPage(1);
            Msg(g_main, text, MB_ICONINFORMATION);
            break;
        }
        AddRule(RuleFromInterface(g_m.ifs[i]));
        break;
    }
    case IDC_RNEW: {
        Rule r;
        ZeroBytes(&r, sizeof r);
        r.tunnel = kNoTunnel;
        StrCopy(r.name, kRuleLen, T(L"regel"));
        AddRule(r);
        break;
    }
    case IDC_RDEL: {
        const int r = g_ruleSel;
        if (EditLocked() || r < 0 || r >= g_edit.ruleCount) break;
        for (int i = r; i + 1 < g_edit.ruleCount; ++i) g_edit.rules[i] = g_edit.rules[i + 1];
        --g_edit.ruleCount;
        g_ruleErr[0] = 0;
        g_dirty = true;
        FillRules();
        SelectRule(r < g_edit.ruleCount ? r : g_edit.ruleCount - 1);
        break;
    }
    case IDC_RUP:
    case IDC_RDOWN: {
        const int r = g_ruleSel;
        const int o = id == IDC_RUP ? r - 1 : r + 1;
        if (EditLocked() || r < 0 || o < 0 || o >= g_edit.ruleCount || RuleFormBlocked()) break;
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

void OnMainCommand(WPARAM wp, LPARAM lp) {
    const int id = LOWORD(wp), code = HIWORD(wp);
    if (lp == 0 && code == 0 && id >= static_cast<int>(ID_TRAY_OPEN)) { OnTrayCommand(static_cast<UINT>(id)); return; }
    switch (id) {
    case IDC_RULES:
        if (code == LBN_SELCHANGE) OnRuleSelChange();
        return;
    case IDC_TUNLIST:
        if (code == LBN_DBLCLK) OnTunnelRow(RowTun(TunSel()));
        return;
    case IDC_LOG:   // Tastatur und Doppelklick: LogListProc
        return;
    case IDC_LOGF_ALL: case IDC_LOGF_SWITCH: case IDC_LOGF_ERROR:
        if (code == BN_CLICKED) SetLogFilter(id);
        return;
    case IDC_F_NAME: case IDC_F_SSID: case IDC_F_BSSID: case IDC_F_MAC: case IDC_F_DNS:
        if (code == EN_CHANGE) {
            if (id == IDC_F_BSSID || id == IDC_F_MAC) SyncMacFont(id);   // leer: Platzhalter in normaler Schrift
            OnRuleFieldChanged();
        }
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
    case IDC_NONET: case IDC_CAPTIVE: case IDC_HEALTH:
        if (code == BN_CLICKED) { g_dirty = true; UpdateButtons(); }
        return;
    case IDC_FALLBACK: case IDC_LEAK:
        if (code == CBN_SELCHANGE) { g_dirty = true; UpdateButtons(); }
        return;
    default:
        break;
    }
    if (code == BN_CLICKED) OnCommand(id);
}

// Stand aus Sicht des Hinweises bei Tunnelwechsel: automatisch nur im Modus auto, ohne Portal-Anmeldung und
// ohne Captive-Warten (beides hat eigene Hinweise).
SwitchView CurrentSwitchView() {
    SwitchView v;
    v.connected = g_m.connected;
    v.automatic = StrEq(g_m.mode, kModeAuto) && g_m.portalLoginLeft <= 0 && !g_m.captive;
    v.fallback = g_m.fallbackActive;
    v.seq = g_m.stateSeq;
    v.target = g_m.target;
    return v;
}

// Entprellzeit abgelaufen: Endstand melden, wenn er sich vom zuletzt gemeldeten unterscheidet.
void OnSwitchNoteTimer() {
    KillTimer(g_main, TIMER_SWITCHNOTE);
    if (!SwitchNoteOnTimer(g_switchNote, CurrentSwitchView(), GetTickCount64())) return;
    if (!GetUserDword(L"NotifySwitch", 1)) return;   // abgeschaltet: Stand trotzdem als gemeldet merken
    int k = -1;
    const SwitchReason why = SwitchNoteReason(g_m.cfg, g_m.ifRule, g_m.nIf, g_m.target, k);
    wchar_t text[256];
    switch (why) {
    case SwitchReason::TunnelOn:
        if (k >= 0) FormatBuf(text, _countof(text), T(L"Tunnel %ls an – %ls"), g_m.target, g_m.ifRule[k]);
        else FormatBuf(text, _countof(text), T(L"Tunnel %ls an – unbekanntes Netz"), g_m.target);
        break;
    case SwitchReason::OffTrusted:
        FormatBuf(text, _countof(text), T(L"Tunnel aus – %ls (vertrautes Netz)"), g_m.ifRule[k]);
        break;
    case SwitchReason::OffNoNetwork:
        StrCopy(text, _countof(text), T(L"Tunnel aus – kein Netz"));
        break;
    default:
        StrCopy(text, _countof(text), T(L"Tunnel aus – unbekanntes Netz"));
        break;
    }
    ShowBalloon(2, kTitle, text);
}

// Ergebnis einer Statusabfrage uebernehmen (Fenster-Thread). Gibt r frei.
void OnStatusResult(StatusResult* r) {
    g_statusInFlight = false;
    // Kam waehrend der Abfrage ein weiterer Anstoss (Zustandsereignis, Befehl), erneut abfragen -
    // die gerade gelieferte Antwort kann den Stand davor zeigen. Sequenz und Zustand werden so nach
    // jedem Wecken frisch gelesen; die Warteschleife wartet danach auf das Ereignis zu SEQ+1.
    const bool again = g_statusQueued;
    g_statusQueued = false;
    if (!r) { if (again) Refresh(); return; }   // Speichermangel im Status-Thread
    const DWORD e = r->m.err;
    const bool busy = e == ERROR_PIPE_BUSY || e == ERROR_SEM_TIMEOUT || e == ERROR_TIMEOUT;
    if (busy && (g_m.connected || !g_haveStatus) && g_busyCount < kMaxBusy) {
        // (deckt auch "again" ab: es wird ohnehin sofort erneut gefragt)
        // Der Dienst schaltet gerade (blockierende Umschaltung, eine Pipe-Instanz): letzten Stand behalten
        // statt kurz "nicht erreichbar" zu melden, und gleich erneut fragen.
        ++g_busyCount;
        HeapFree(GetProcessHeap(), 0, r);
        Refresh();
        return;
    }
    g_busyCount = 0;
    g_m = r->m;   // bei einem Fehler: Live-Daten verworfen (keine veralteten Tunnel, Netze, Regeln)
    g_svcState = r->svc;
    HeapFree(GetProcessHeap(), 0, r);
    g_haveStatus = true;
    // Portal-Anmeldung: Restzeit lokal herunterzaehlen (der Dienst meldet nur bei Zustandswechseln).
    if (g_m.connected && g_m.portalLoginLeft > 0) {
        g_portalDeadline = GetTickCount64() + static_cast<ULONGLONG>(g_m.portalLoginLeft) * 1000ull;
        SetTimer(g_main, TIMER_PORTAL, 1000, nullptr);
    } else {
        g_portalDeadline = 0;
        KillTimer(g_main, TIMER_PORTAL);
    }
    // Naechster Startversuch: ebenso lokal herunterzaehlen
    if (g_m.connected && g_m.startErr && g_m.startRetry > 0) {
        g_retryDeadline = GetTickCount64() + static_cast<ULONGLONG>(g_m.startRetry) * 1000ull;
        SetTimer(g_main, TIMER_RETRY, 1000, nullptr);
    } else {
        g_retryDeadline = 0;
        KillTimer(g_main, TIMER_RETRY);
    }
    if (g_m.connected || g_svcState == SvcState::Missing) g_startPolls = 0;
    else if (g_startPolls > 0) --g_startPolls;
    if (g_m.connected) {
        g_haveLastCfg = g_m.cfgValid;   // Notbetrieb (ungueltige config.ini) nie als "zuletzt bekannt" zeigen
        if (g_m.cfgValid) g_lastCfg = g_m.cfg;
    }
    if (!g_dirty) g_edit = ShownConfig();
    if (!g_m.connected) {
        // Dienst weg (z. B. Neustart, Update): Signale loslassen, damit der neue Dienst frische anlegt
        // und die Oberflaeche nicht auf Objekte wartet, die niemand mehr setzt.
        for (HANDLE& ev : g_stateEv) if (ev) { CloseHandle(ev); ev = nullptr; }
    } else {
        if (!g_stateEv[0]) g_stateEv[0] = OpenEventW(SYNCHRONIZE, FALSE, kStateEvent);
        if (!g_stateEv[1]) g_stateEv[1] = OpenEventW(SYNCHRONIZE, FALSE, kStateEvent1);
    }
    if (!g_m.connected || !g_stateEv[0] || !g_stateEv[1]) SetTimer(g_main, TIMER_RECONNECT, g_startPolls > 0 ? 1000 : 30000, nullptr);
    else KillTimer(g_main, TIMER_RECONNECT);
    // Standorthinweis: erst, wenn SSID und BSSID 10 s lang fehlen (nicht beim Verbinden oder Roaming)
    const ULONGLONG nowMs = GetTickCount64();
    const bool loc = LocationHintUpdate(g_locTrack, g_m.connected, g_m.connected && WifiNameMissing(g_m.ifs, g_m.nIf), nowMs);
    if (loc != g_locHint) {
        g_locHint = loc;
        if (g_built) Layout();
    }
    // Hinweis bei Tunnelwechsel: Ausgangsstand beim Start/Wiederverbinden, danach entprellt (TIMER_SWITCHNOTE)
    if (SwitchNoteOnStatus(g_switchNote, CurrentSwitchView(), nowMs))
        SetTimer(g_main, TIMER_SWITCHNOTE, static_cast<UINT>(g_switchNote.dueMs > nowMs ? g_switchNote.dueMs - nowMs : 1), nullptr);
    else if (!g_switchNote.pending)
        KillTimer(g_main, TIMER_SWITCHNOTE);
    if (MainVisible()) UpdateUi();   // unsichtbar/minimiert: ShowMain bzw. Wiederherstellen holt es nach
    UpdateTray(NIM_MODIFY);
    FlyoutUpdate();
    if (g_m.connected) {   // Hinweise nur bei steigender Flanke (letzter bekannter Stand bleibt ueber Verbindungsabbrueche)
        if (g_m.portal && !g_lastPortal && !g_m.captive && g_m.portalLoginLeft <= 0)
            ShowBalloon(2, kTitle, T(L"Captive Portal erkannt. Zum Anmelden «Im Portal anmelden» wählen – nur dein Browser erhält kurz Netzzugang."));
        if (g_m.captiveExpired && !g_lastCaptiveTo)
            ShowBalloon(2, kTitle, T(L"Captive-Portal-Anmeldung nicht abgeschlossen – der Tunnel ist nach 5 Minuten wieder aktiv."));
        // Ende der Portal-Anmeldung (neues portalEndSeq); selbst abgebrochen (kPortalEndCancel): kein Hinweis.
        if (g_portalEndKnown && g_m.portalEndSeq > g_lastPortalEnd) {
            if (g_m.portalEndReason == kPortalEndInternet)
                ShowBalloon(0, kTitle, T(L"Portal-Anmeldung erfolgreich – der Tunnel ist wieder aktiv."));
            else if (g_m.portalEndReason == kPortalEndTimeout)
                ShowBalloon(0, kTitle, T(L"Portal-Anmeldung nach 5 Minuten beendet – der Tunnel ist wieder aktiv."));
            else if (g_m.portalEndReason == kPortalEndNetwork)
                ShowBalloon(0, kTitle, T(L"Portal-Anmeldung beendet: Das Netz hat gewechselt."));
        }
        g_portalEndKnown = true;
        g_lastPortalEnd = g_m.portalEndSeq;   // auch kleiner (Dienst neu gestartet): nur merken
        // Tunnel-Ueberwachung: ein Hinweis je neuem Ereignis, nicht fuer den Stand beim Start der Oberflaeche.
        if (g_healthKnown && g_m.healthSeq > g_lastHealthSeq && g_m.healthTunnel[0]) {
            wchar_t text[256];
            const wchar_t* fmt = g_m.healthEvent == kHealthRestarted ? T(L"Tunnel %ls hat nicht geantwortet und wurde neu gestartet.")
                               : g_m.healthEvent == kHealthFallback ? T(L"Der Tunnel antwortet nicht – Ersatztunnel %ls ist jetzt aktiv.")
                               : g_m.healthEvent == kHealthStillDead ? T(L"Tunnel %ls antwortet weiterhin nicht. Der Dienst versucht es in Abständen erneut.")
                               : g_m.healthEvent == kHealthRecovered ? T(L"Tunnel %ls antwortet wieder.")
                               : g_m.healthEvent == kHealthUnreachable ? T(L"Tunnel %ls erreicht den Server nicht – blockiert das Netz den WireGuard-Port, oder ist eine Portal-Anmeldung nötig?")
                               : nullptr;
            if (fmt) {
                FormatBuf(text, _countof(text), fmt, g_m.healthTunnel);
                ShowBalloon(2, kTitle, text);
            }
        }
        g_healthKnown = true;
        g_lastHealthSeq = g_m.healthSeq;
        // Schutz vor Datenlecks: Hinweis je neuem Ereignis, nicht fuer den Stand beim Start der Oberflaeche.
        if (g_guardSeqKnown && g_m.guardSeq > g_lastGuardSeq && g_m.guardEvent == kGuardUnprotected) {
            wchar_t text[256];
            if (g_m.target[0])
                FormatBuf(text, _countof(text), T(L"Tunnel %ls steht nach 30 Sekunden noch nicht – die Sperre ist aufgehoben, der Datenverkehr ist ungeschützt."),
                          g_m.target);
            else
                StrCopy(text, _countof(text), T(L"Der Tunnel steht nach 30 Sekunden noch nicht – die Sperre ist aufgehoben, der Datenverkehr ist ungeschützt."));
            ShowBalloon(2, kTitle, text);
        } else if (g_guardSeqKnown && g_m.guardSeq > g_lastGuardSeq && g_m.guardEvent == kGuardFailed) {
            ShowBalloon(2, kTitle, T(L"Schutz vor Datenlecks ausgefallen – die Sperre lässt sich nicht setzen. Datenverkehr ausserhalb des Tunnels wird nicht blockiert. Details im Protokoll."));
        }
        g_guardSeqKnown = true;
        g_lastGuardSeq = g_m.guardSeq;
        g_lastPortal = g_m.portal;
        g_lastCaptiveTo = g_m.captiveExpired;
    }
    if (again) Refresh();
}

// Ende einer Admin-Aktion (Threadpool-Wait oder TIMER_PENDING).
void OnElevatedFinished(Pending* p) {
    if (!p || !p->process) { Refresh(); return; }
    DWORD code = 1;
    if (!GetExitCodeProcess(p->process, &code)) code = 1;
    if (p->wait) UnregisterWaitEx(p->wait, INVALID_HANDLE_VALUE);
    CloseHandle(p->process);
    const Op op = p->op;
    if (op == Op::SetConfig) {
        g_applyPending = false;
        if (code == 0) g_dirty = false;   // waehrend des Laufs war Bearbeiten gesperrt: keine spaeteren Aenderungen
    }
    CleanupOpTemp(op, p->tmp);
    ZeroBytes(p, sizeof *p);
    // Sicherung/Wiederherstellung: Fehler meldet wgas.exe selbst (--gui), den Erfolg die Oberflaeche.
    if (code == 0 && op == Op::Backup) {
        wchar_t text[MAX_PATH + 300];
        FormatBuf(text, _countof(text), T(L"Sicherung gespeichert:\n%ls\n\nSie enthält die privaten Schlüssel deiner Tunnel und ist nur durch das Passwort geschützt. Bewahre Datei und Passwort sicher auf."),
                  g_backupFile);
        Msg(g_main, text, MB_ICONINFORMATION);
    }
    if (code == 0 && op == Op::Export) {
        wchar_t text[MAX_PATH + 400];
        FormatBuf(text, _countof(text), T(L"Tunnel exportiert:\n%ls\n\nDas ZIP-Archiv enthält die privaten Schlüssel deiner Tunnel und ist nur durch das Passwort geschützt. Öffnen mit 7-Zip, WinRAR oder Keka – der Windows-Explorer kann es nicht entpacken."),
                  g_backupFile);
        Msg(g_main, text, MB_ICONINFORMATION);
    }
    if (op == Op::Restore && code == 0) {
        g_dirty = false;   // Wiederherstellen war nur ohne offene Aenderungen moeglich: Seiten neu aus dem Dienst fuellen
        Msg(g_main, T(L"Wiederherstellung abgeschlossen. Regeln und Einstellungen stammen jetzt aus der Sicherung, die Tunnel wurden ergänzt bzw. ersetzt."),
            MB_ICONINFORMATION);
    }
    if (op == Op::Backup || op == Op::Restore || op == Op::Export) g_backupFile[0] = 0;
    if (op == Op::StartSvc) {   // sc.exe start: Rueckgabewert ist der Win32-Fehler; danach auf die erste Antwort warten
        if (code == 0 || code == ERROR_SERVICE_ALREADY_RUNNING) {
            g_startPolls = 20;
        } else {
            wchar_t why[300], text[400];
            ErrorText(code, why, _countof(why));
            FormatBuf(text, _countof(text), T(L"Der Dienst konnte nicht gestartet werden: %ls"), why);
            Msg(g_main, text, MB_ICONERROR);
        }
    }
    if (code == 0 && op == Op::Update) {
        RestartGui(g_paths.guiExe);
        return;
    }
    if (op == Op::Update) UpdateTray(NIM_MODIFY);   // Fehler (meldet wgas.exe selbst): normaler Tooltip
    if (code == 0 && op == Op::Install) {
        // Autostart und Oberflaeche aus dem Programmordner statt aus dem entpackten Download-Ordner.
        if (AutostartEnabled() && !SetAutostart(true)) SettingNotSaved();
        wchar_t self[MAX_PATH];
        const DWORD n = GetModuleFileNameW(nullptr, self, MAX_PATH);
        if (n && n < MAX_PATH && FileExists(g_paths.guiExe) && !StrIEq(self, g_paths.guiExe)) {
            RestartGui(g_paths.guiExe);
            return;
        }
    }
    UpdateButtons();
    InvalidateRect(g_main, nullptr, FALSE);
    Refresh();
}

void OnPendingTimer() {
    bool open = false;
    for (Pending& p : g_pending) {
        if (!p.process || p.wait) continue;
        if (WaitForSingleObject(p.process, 0) == WAIT_OBJECT_0) OnElevatedFinished(&p);
        else open = true;
    }
    if (!open) KillTimer(g_main, TIMER_PENDING);
}

// Beim Beenden: Hintergrund-Threads abbrechen und (begrenzt) auf sie warten; liegengebliebene Update-Dateien loeschen.
void StopBackgroundThreads() {
    if (g_quitEv) SetEvent(g_quitEv);
    const HANDLE all[] = { g_statusThread, g_checkThread, g_dlThread, g_cmdThread };
    HANDLE running[4];
    DWORD n = 0;
    for (HANDLE h : all) if (h) running[n++] = h;
    if (n) WaitForMultipleObjects(n, running, TRUE, 3000);
    // Download fertig, Ergebnis aber nicht mehr verarbeitet (Meldung liegt noch in der Warteschlange).
    if (g_dlThread && WaitForSingleObject(g_dlThread, 0) == WAIT_OBJECT_0 && g_updDownloading && g_updDir[0]) {
        CleanupUpdateDir(g_updDir);
        g_updDir[0] = 0;
    }
    CloseThread(g_statusThread);
    CloseThread(g_checkThread);
    CloseThread(g_dlThread);
    CloseThread(g_cmdThread);
}

// Schriften des Hauptfensters neu anlegen (DPI oder Systemschrift geaendert) und allen Steuerelementen zuweisen.
void RebuildFonts() {
    CreateFonts();
    CreateMainFonts();
    EnumChildWindows(g_main, SetFontProc, reinterpret_cast<LPARAM>(g_font));
    SyncMacFont(IDC_F_MAC);
    SyncMacFont(IDC_F_BSSID);
    MeasureMain();
}

LRESULT CALLBACK MainProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == g_taskbarCreated && g_taskbarCreated) {
        UpdateTray(NIM_ADD);
        return 0;
    }
    switch (msg) {
    case WM_SIZE:
        if (wp == SIZE_MINIMIZED) {   // minimiert: keine regelmaessigen Abfragen (Akku), Tray/Flyout bleiben aktuell
            g_iconic = true;
            KillTimer(hwnd, TIMER_REFRESH);
            return 0;
        }
        if (g_built) Layout();
        if (g_iconic && IsWindowVisible(hwnd)) {   // wiederhergestellt: Stand nachholen
            g_iconic = false;
            UpdateUi();
            Refresh();
            SetTimer(hwnd, TIMER_REFRESH, 2000, nullptr);
        }
        return 0;
    case WM_SETTINGCHANGE:
        // Systemschrift geaendert ("Text vergroessern", Schriftgroesse): Schriften neu anlegen, neu anordnen.
        if (wp == SPI_SETNONCLIENTMETRICS || (lp && wcscmp(reinterpret_cast<const wchar_t*>(lp), L"WindowMetrics") == 0)) {
            FlyoutFontsChanged();
            if (g_built) { RebuildFonts(); UpdateUi(); Layout(); GrowToMinHeight(); }
        }
        if (lp && wcscmp(reinterpret_cast<const wchar_t*>(lp), L"ImmersiveColorSet") == 0) {
            UpdateTray(NIM_MODIFY);
            if (WantDark() != g_darkUi) {
                ApplyPalette(!g_darkUi);
                ApplyTheme();
                if (g_built) Layout();   // Rahmen der Auswahllisten kann sich mit dem Design aendern (FitCombo)
            }
        }
        break;
    case WM_GETMINMAXINFO: {
        // Mindesthoehe: was die Seite Regeln braucht (MinClientHeight); die Seite Verhalten rollt, wenn sie nicht
        // passt. Hoechstens so gross wie die Arbeitsflaeche: die Leiste "Uebernehmen" muss erreichbar bleiben.
        MINMAXINFO* mm = reinterpret_cast<MINMAXINFO*>(lp);
        int minW = S(940), minH = 0;
        if (g_dpi > 0) {   // Client-Hoehe plus Titelleiste und Rahmen
            RECT wr = { 0, 0, 0, MinClientHeight() };
            if (AdjustWindowRectExForDpi(&wr, static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_STYLE)), FALSE,
                                         static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_EXSTYLE)), static_cast<UINT>(g_dpi)))
                minH = static_cast<int>(wr.bottom - wr.top);
            else
                minH = MinClientHeight() + S(40);
        }
        MONITORINFO mi;
        ZeroMemory(&mi, sizeof mi);
        mi.cbSize = sizeof mi;
        if (GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mi)) {
            const int ww = static_cast<int>(mi.rcWork.right - mi.rcWork.left);
            const int wh = static_cast<int>(mi.rcWork.bottom - mi.rcWork.top);
            if (minW > ww) minW = ww;
            if (minH > wh) minH = wh;
        }
        mm->ptMinTrackSize.x = minW;
        mm->ptMinTrackSize.y = minH;
        return 0;
    }
    case WM_DPICHANGED: {
        if (g_dpi > 0) g_optScroll = MulDiv(g_optScroll, HIWORD(wp), g_dpi);   // gleiche Stelle der Seite Verhalten
        g_wheelRem = 0;
        g_dpi = HIWORD(wp);
        RebuildFonts();
        UpdateUi();
        const RECT* r = reinterpret_cast<const RECT*>(lp);
        SetWindowPos(hwnd, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
        Layout();
        UpdateTray(NIM_MODIFY);
        return 0;
    }
    case WM_COMMAND:
        OnMainCommand(wp, lp);
        return 0;
    case WM_VSCROLL:
        if (lp && reinterpret_cast<HWND>(lp) == Item(IDC_OPTSCROLL)) { OnOptScroll(LOWORD(wp)); return 0; }
        break;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        HDC mem = CreateCompatibleDC(dc);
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
    case WM_PRINTCLIENT: {
        RECT rc;
        GetClientRect(hwnd, &rc);
        PaintMain(reinterpret_cast<HDC>(wp), rc);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = reinterpret_cast<HDC>(wp);
        const int id = GetDlgCtrlID(reinterpret_cast<HWND>(lp));
        SetBkMode(dc, TRANSPARENT);
        if (id == IDC_STATUS) {
            SetTextColor(dc, g_info == 1 ? fc::WarnText : fc::Text);
            SetBkColor(dc, g_info == 1 ? fc::WarnBg : fc::BlueSoft);
            return reinterpret_cast<LRESULT>(g_info == 1 ? g_brWarn : g_brInfo);
        }
        if (id == IDC_LOCTEXT) {
            SetTextColor(dc, fc::WarnText);
            SetBkColor(dc, fc::WarnBg);
            return reinterpret_cast<LRESULT>(g_brWarn);
        }
        SetTextColor(dc, id == IDC_F_HINT && g_ruleErr[0] ? fc::Orange : id == IDC_F_HINT ? fc::Text2 : fc::Text);
        SetBkColor(dc, OnCard(id) ? fc::Surface : fc::Bg);
        return reinterpret_cast<LRESULT>(OnCard(id) ? g_brSurface : g_brBg);
    }
    case WM_CTLCOLORLISTBOX:
        if (reinterpret_cast<HWND>(lp) == Item(IDC_LOG)) return reinterpret_cast<LRESULT>(g_brBg);
        [[fallthrough]];
    case WM_CTLCOLOREDIT: {
        HDC dc = reinterpret_cast<HDC>(wp);
        SetTextColor(dc, fc::Text);
        SetBkColor(dc, fc::Surface);
        return reinterpret_cast<LRESULT>(g_brSurface);
    }
    case WM_MEASUREITEM: {
        MEASUREITEMSTRUCT* mi = reinterpret_cast<MEASUREITEMSTRUCT*>(lp);
        if (mi->CtlType == ODT_COMBOBOX)   // Feld (-1): vorlaeufig (Rahmen ueblich 6), FitCombo misst nach
            mi->itemHeight = static_cast<UINT>(mi->itemID == static_cast<UINT>(-1) ? g_mm.fieldH - 6 : g_mm.comboItemH);
        else if (mi->CtlID == IDC_RULES) mi->itemHeight = static_cast<UINT>(g_mm.ruleRowH);
        else if (mi->CtlID == IDC_TUNLIST) mi->itemHeight = static_cast<UINT>(g_mm.tunRowH > 255 ? 255 : g_mm.tunRowH);
        else if (mi->CtlID == IDC_LOG) mi->itemHeight = static_cast<UINT>(S(40));   // LayoutLog setzt die Hoehe je Zeile
        return TRUE;
    }
    case WM_DRAWITEM:
        DrawMainItem(reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_NOTIFY: {
        const NMHDR* nm = reinterpret_cast<const NMHDR*>(lp);
        if (nm->code == NM_CUSTOMDRAW && (nm->idFrom == IDC_NONET || nm->idFrom == IDC_CAPTIVE || nm->idFrom == IDC_HEALTH))
            return DrawToggle(reinterpret_cast<const NMCUSTOMDRAW*>(lp));
        if (nm->code == NM_CUSTOMDRAW && nm->idFrom >= IDC_LOGF_ALL && nm->idFrom <= IDC_LOGF_ERROR)
            return DrawChip(reinterpret_cast<const NMCUSTOMDRAW*>(lp));
        return 0;
    }
    case WM_TIMER:
        if (wp == TIMER_REFRESH || wp == TIMER_RECONNECT) Refresh();
        else if (wp == TIMER_UPDATE) OnUpdateTimer();
        else if (wp == TIMER_PENDING) OnPendingTimer();
        else if (wp == TIMER_ORPHAN) DeleteOrphanTmp();
        else if (wp == TIMER_SWITCHNOTE) OnSwitchNoteTimer();
        else if (wp == TIMER_RETRY) {    // Zeit bis zum naechsten Startversuch; abgelaufen: Stand abfragen
            if (!g_retryDeadline) KillTimer(hwnd, TIMER_RETRY);
            else if (RetryLeft() == 0) Refresh();
            FlyoutUpdate();
        }
        else if (wp == TIMER_PORTAL) {   // Countdown im Flyout; abgelaufen: Ende beim Dienst abfragen
            if (!PortalLoginActive()) KillTimer(hwnd, TIMER_PORTAL);
            else if (PortalLoginLeft() == 0) Refresh();
            FlyoutUpdate();
        }
        return 0;
    case WM_APP_STATUS:
        OnStatusResult(reinterpret_cast<StatusResult*>(lp));
        return 0;
    case WM_APP_UPDCHECK:
        OnUpdateChecked(wp != 0, static_cast<DWORD>(lp));
        return 0;
    case WM_APP_UPDREADY:
        OnUpdateDownloaded(static_cast<DWORD>(lp));
        return 0;
    case WM_APP_CMDDONE:
        OnCommandDone(static_cast<DWORD>(wp), reinterpret_cast<CmdWork*>(lp));
        return 0;
    case WM_APP_TRAY:
        switch (LOWORD(lp)) {
        case kNinBalloonUserClick:
            if (g_balloon == 1) ShowUpdateDialog();
            else if (g_balloon == 2) ShowFlyout();   // Captive Portal: "Trennen" im Flyout
            break;
        case NIN_SELECT:
        case NIN_KEYSELECT:
            ToggleFlyout();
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
    case WM_APP_ELEVDONE:
        OnElevatedFinished(reinterpret_cast<Pending*>(wp));
        return 0;
    case WM_SYSCOMMAND:
        // Schliessen durch den Benutzer (X, Alt+F4, Taskleiste): nur ausblenden, das Tray-Symbol bleibt.
        if ((wp & 0xFFF0) == SC_CLOSE) { HideMain(); return 0; }
        break;
    case WM_CLOSE:
        // Direkt gesendet (Installer, taskkill ohne /f): wirklich beenden.
        DestroyWindow(hwnd);
        return 0;
    case WM_QUERYENDSESSION:
        // Restart Manager (ENDSESSION_CLOSEAPP) waehrend eines eigenen Updates: ablehnen - diese Oberflaeche
        // wartet auf dessen Ende und startet danach die neue Version.
        return ((lp & ENDSESSION_CLOSEAPP) && UpdateRunning()) ? FALSE : TRUE;
    case WM_ENDSESSION:
        // Abmelden oder Restart Manager: beenden, sonst wartet ein Installer auf uns.
        if (wp) DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        StopBackgroundThreads();
        KillTimer(hwnd, TIMER_PENDING);
        for (Pending& p : g_pending) {
            if (p.wait) UnregisterWaitEx(p.wait, INVALID_HANDLE_VALUE);
            if (p.process) {
                // Laufendes setconfig bzw. backup/restore: kurz auf das Ende warten, dann die temporaere
                // config.ini bzw. den Passwortordner loeschen (die Quelle wird gleich nach dem Start gelesen).
                // Update-Ordner nicht anfassen.
                if (p.op == Op::SetConfig || p.op == Op::Backup || p.op == Op::Restore || p.op == Op::Export) {
                    WaitForSingleObject(p.process, 2000);
                    CleanupOpTemp(p.op, p.tmp);
                }
                CloseHandle(p.process);
            }
            ZeroBytes(&p, sizeof p);
        }
        DeleteOrphanTmp();
        FreeEventLog();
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
    // Grosses Symbol fuer Taskleiste und Alt+Tab; das kleine der Titelleiste setzt UpdateTray je nach Zustand.
    wc.hIcon = static_cast<HICON>(LoadImageW(g_inst, MAKEINTRESOURCEW(kAppIcon), IMAGE_ICON, GetSystemMetrics(SM_CXICON),
                                             GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
    wc.hbrBackground = nullptr;
    wc.lpszClassName = kMainClass;
    if (!RegisterClassExW(&wc)) return false;
    wc.lpfnWndProc = FormProc;
    wc.lpszClassName = kFormClass;
    wc.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);
    if (!RegisterClassExW(&wc)) return false;
    wc.lpfnWndProc = FlyoutProc;
    wc.lpszClassName = kFlyoutClass;
    wc.hbrBackground = nullptr;
    return RegisterClassExW(&wc) != 0;
}

int RunMain(bool startHidden) {
    g_mutex = CreateMutexW(nullptr, TRUE, kGuiMutex);
    if (g_mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND other = FindWindowW(kMainClass, nullptr);
        if (other && !startHidden) PostMessageW(other, WM_APP_SHOW, 0, 0);
        CloseHandle(g_mutex);
        return 0;
    }
    FirstRunDefaults();
    if (AutostartEnabled()) SetAutostart(true);

    wchar_t title[64];
    FormatBuf(title, _countof(title), L"%ls %ls", kTitle, WGAS_VERSION_WSTR);
    g_main = CreateWindowExW(0, kMainClass, title, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT,
                             100, 100, nullptr, nullptr, g_inst, nullptr);
    if (!g_main) return 1;
    g_dpi = static_cast<int>(GetDpiForWindow(g_main));
    ApplyPalette(WantDark());
    CreateFonts();
    CreateMainControls();
    {   // Startgroesse auf die Arbeitsflaeche begrenzen und das Fenster darin zentrieren
        int w = S(1060), h = S(800);
        MONITORINFO mi;
        ZeroMemory(&mi, sizeof mi);
        mi.cbSize = sizeof mi;
        if (GetMonitorInfoW(MonitorFromWindow(g_main, MONITOR_DEFAULTTONEAREST), &mi)) {
            const int ww = static_cast<int>(mi.rcWork.right - mi.rcWork.left);
            const int wh = static_cast<int>(mi.rcWork.bottom - mi.rcWork.top);
            if (w > ww) w = ww;
            if (h > wh) h = wh;
            SetWindowPos(g_main, nullptr, static_cast<int>(mi.rcWork.left) + (ww - w) / 2,
                         static_cast<int>(mi.rcWork.top) + (wh - h) / 2, w, h, SWP_NOZORDER);
        } else {
            SetWindowPos(g_main, nullptr, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER);
        }
    }
    Layout();
    ShowPage(0);
    CreateFlyout();
    ApplyTheme();
    Layout();   // nach dem Design: Hoehe der Auswahllisten (FitCombo) mit dem endgueltigen Rahmen

    g_taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    ZeroMemory(&g_nid, sizeof g_nid);
    g_nid.cbSize = sizeof g_nid;
    g_nid.hWnd = g_main;
    g_nid.uID = 1;
    g_nid.uCallbackMessage = WM_APP_TRAY;
    // Statusabfragen laufen in einem eigenen Thread (die Pipe kann waehrend einer Umschaltung lange blockieren).
    g_quitEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_statusWake = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    SetUpdateCancelEvent(g_quitEv);
    if (g_quitEv && g_statusWake) g_statusThread = CreateThread(nullptr, 0, StatusThread, nullptr, 0, nullptr);
    UpdateTray(NIM_ADD);
    NoteVersionChange();
    // Schliesst ein Installer die Oberflaeche ueber den Restart Manager, startet er sie danach wieder (nur Tray).
    RegisterApplicationRestart(L"--tray", RESTART_NO_CRASH | RESTART_NO_HANG | RESTART_NO_REBOOT);
    Refresh();
    if (!startHidden) ShowMain();
    ShowPrivacyNoticeOnce();
    SetTimer(g_main, TIMER_UPDATE, 60u * 1000u, nullptr);

    MSG msg;
    for (;;) {
        // Waehrend eine Abfrage laeuft, nicht auf das (manuell zurueckgesetzte) Ereignis warten: es bliebe gesetzt.
        HANDLE waitEv = (g_m.connected && !g_statusInFlight && g_stateEv[0] && g_stateEv[1])
                            ? g_stateEv[(g_m.stateSeq + 1ull) & 1ull]
                            : nullptr;
        const DWORD n = waitEv ? 1 : 0;
        const DWORD r = MsgWaitForMultipleObjectsEx(n, waitEv ? &waitEv : nullptr, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (n && r == WAIT_OBJECT_0) { Refresh(); continue; }
        if (r == WAIT_FAILED) {
            for (HANDLE& ev : g_stateEv) if (ev) { CloseHandle(ev); ev = nullptr; }
            Sleep(100);
        }
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) {
                for (HANDLE& ev : g_stateEv) if (ev) { CloseHandle(ev); ev = nullptr; }
                if (g_mutex) CloseHandle(g_mutex);
                return static_cast<int>(msg.wParam);
            }
            HWND dlg = (g_flyout && (msg.hwnd == g_flyout || IsChild(g_flyout, msg.hwnd))) ? g_flyout : g_main;
            if (dlg == g_main) {   // Seite Verhalten rollt: Mausrad und Tastatur vor der Dialogverarbeitung
                if (OptWheel(msg)) continue;
                OptBeforeKey(msg);
            }
            if (!IsDialogMessageW(dlg, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

} // namespace

// =====================================================================================
// Modul-Schnittstelle (gui_internal.h)
// =====================================================================================

HWND Ctl(HWND parent, const wchar_t* cls, const wchar_t* text, DWORD style, int id, DWORD ex) {
    HWND h = CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, parent,
                             reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), g_inst, nullptr);
    SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
    return h;
}

HWND Item(int id) { return GetDlgItem(g_main, id); }

void Msg(HWND owner, const wchar_t* text, UINT icon) {
    MessageBoxW(owner, text, kTitle, MB_OK | icon);
}

TextRes GetText(HWND h, wchar_t* out, int cap) {
    out[0] = 0;
    if (cap <= 0) return TextRes::TooLong;
    // Nicht still kuerzen: passt der Text nicht vollstaendig, gilt er als zu lang (Aufrufer meldet die Laenge).
    if (GetWindowTextLengthW(h) >= cap) return TextRes::TooLong;
    GetWindowTextW(h, out, cap);
    int n = StrLen(out);
    while (n && (out[n - 1] == L' ' || out[n - 1] == L'\t')) out[--n] = 0;
    int s = 0;
    while (out[s] == L' ' || out[s] == L'\t') ++s;
    if (s) memmove(out, out + s, (static_cast<size_t>(n - s) + 1) * sizeof(wchar_t));
    return out[0] ? TextRes::Ok : TextRes::Empty;
}

void WgasExe(wchar_t* out, size_t cap) {
    if (FileExists(g_paths.exe)) { FormatBuf(out, cap, L"%ls", g_paths.exe); return; }
    wchar_t dir[MAX_PATH];
    if (OwnDir(dir, MAX_PATH) && FormatExact(out, cap, L"%lswgas.exe", dir)) return;
    FormatBuf(out, cap, L"%ls", g_paths.exe);
}

DWORD GetUserDword(const wchar_t* name, DWORD def) {
    DWORD v = 0, cb = sizeof v;
    return RegGetValueW(HKEY_CURRENT_USER, kUserKey, name, RRF_RT_REG_DWORD, nullptr, &v, &cb) == ERROR_SUCCESS ? v : def;
}

bool SetUserDword(const wchar_t* name, DWORD v) { return SetUserValue(name, REG_DWORD, &v, sizeof v); }

void ErrorText(DWORD e, wchar_t* out, size_t cap) {
    wchar_t sys[300] = L"";
    // WinHTTP-Fehler (12000-12199) stehen in winhttp.dll, alle anderen in der Systemtabelle.
    HMODULE mod = (e >= 12000 && e < 12200) ? GetModuleHandleW(L"winhttp.dll") : nullptr;
    const DWORD flags = FORMAT_MESSAGE_IGNORE_INSERTS | (mod ? FORMAT_MESSAGE_FROM_HMODULE : FORMAT_MESSAGE_FROM_SYSTEM);
    const DWORD lang = CurrentLanguage() == Lang::De ? MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN)
                                                     : MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US);
    DWORD n = FormatMessageW(flags, mod, e, lang, sys, _countof(sys), nullptr);
    if (!n) n = FormatMessageW(flags, mod, e, 0, sys, _countof(sys), nullptr);   // Sprache nicht installiert
    if (n >= _countof(sys)) n = _countof(sys) - 1;
    sys[n] = 0;
    while (n && (sys[n - 1] == L'\r' || sys[n - 1] == L'\n' || sys[n - 1] == L' ' || sys[n - 1] == L'.')) sys[--n] = 0;
    if (n) FormatBuf(out, cap, T(L"%ls (Fehler %lu)"), sys, e);
    else FormatBuf(out, cap, T(L"Fehler %lu"), e);
}

void FormatBytesUi(ULONG64 v, wchar_t* out, size_t cap) {
    if (v < 1024ull) { FormatBuf(out, cap, L"%llu B", v); return; }
    static const wchar_t* const kUnits[] = { L"KB", L"MB", L"GB", L"TB" };
    int u = 0;
    double x = static_cast<double>(v) / 1024.0;
    while (u < 3 && x >= 1024.0) { x /= 1024.0; ++u; }
    const unsigned long long tenths = static_cast<unsigned long long>(x * 10.0 + 0.5);
    FormatBuf(out, cap, L"%llu%lc%llu %ls", tenths / 10ull, DecimalSep(), tenths % 10ull, kUnits[u]);
}

void FormatTimeUi(ULONGLONG fileTime, wchar_t* out, size_t cap) {
    FILETIME ft;
    ft.dwLowDateTime = static_cast<DWORD>(fileTime & 0xFFFFFFFFull);
    ft.dwHighDateTime = static_cast<DWORD>(fileTime >> 32);
    SYSTEMTIME utc, loc;
    if (cap > 0 && FileTimeToSystemTime(&ft, &utc) && SystemTimeToTzSpecificLocalTime(nullptr, &utc, &loc) &&
        GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, TIME_NOSECONDS, &loc, nullptr, out, static_cast<int>(cap)) > 0)
        return;
    FormatLocalTime(fileTime, out, cap);   // Ersatz: HH:MM
}

const TunInfo* FindTun(const wchar_t* name) {
    for (int i = 0; i < g_m.nTun; ++i)
        if (StrIEq(g_m.tun[i].name, name)) return &g_m.tun[i];
    return nullptr;
}

bool CommandBusy() { return g_cmdBusy; }
bool StatusKnown() { return g_haveStatus; }

SvcState ServiceState() { return g_svcState; }
bool ServiceStarting() { return OpRunning(Op::StartSvc) || g_startPolls > 0; }

// Dienst per UAC starten: sc.exe aus dem Systemordner (Bestandteil von Windows, das UAC-Fenster zeigt Microsoft).
void StartService() {
    if (OpRunning(Op::StartSvc)) return;
    wchar_t sys[MAX_PATH], exe[MAX_PATH], params[64];
    const UINT n = GetSystemDirectoryW(sys, MAX_PATH);
    if (!n || n >= MAX_PATH || !FormatExact(exe, _countof(exe), L"%ls\\sc.exe", sys)) return;
    FormatBuf(params, _countof(params), L"start %ls", kSvcName);
    if (RunElevated(g_main, exe, params, SW_HIDE, Op::StartSvc)) {
        if (MainVisible()) UpdateUi();
        FlyoutUpdate();
    }
}

void InstallService() {
    if (OpRunning(Op::Install)) return;
    if (RunWgasElevated(g_main, L"install", Op::Install)) UpdateButtons();
}

void ImportTunnel() {
    if (OpRunning(Op::Editor)) { MessageBeep(MB_ICONWARNING); return; }
    wchar_t file[MAX_PATH] = L"", params[MAX_PATH + 64];
    wchar_t filter[256];
    {
        wchar_t* p = filter;
        const wchar_t* end = filter + _countof(filter) - 1;
        auto addPart = [&](const wchar_t* s) {
            while (*s && p < end) *p++ = *s++;
            if (p < end) *p++ = 0;
        };
        addPart(T(L"WireGuard-Konfiguration (*.conf)"));
        addPart(L"*.conf");
        addPart(T(L"Alle Dateien"));
        addPart(L"*.*");
        *p = 0;
    }
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g_main;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&ofn) && FormatExact(params, _countof(params), L"--new \"%ls\"", file) && RunSelfElevated(g_main, params))
        UpdateButtons();
}

void OpenWifiList() { OpenExternal(L"ms-availablenetworks:", nullptr, T(L"Die WLAN-Liste")); }

int RetryLeft() {
    if (!g_m.connected || !g_retryDeadline) return 0;
    const ULONGLONG now = GetTickCount64();
    return now >= g_retryDeadline ? 0 : static_cast<int>((g_retryDeadline - now + 999ull) / 1000ull);
}

bool LocationHintActive() { return g_locHint; }

const wchar_t* LocationHintText() {
    return T(L"WLAN-Name nicht lesbar – vermutlich ist der Standortzugriff in Windows aus. WLAN-Regeln greifen dann nicht.");
}

void OpenLocationSettings() {
    OpenExternal(L"ms-settings:privacy-location", nullptr, T(L"Die Standorteinstellungen"));
}

bool PortalLoginActive() { return g_m.connected && g_portalDeadline != 0; }

int PortalLoginLeft() {
    if (!PortalLoginActive()) return 0;
    const ULONGLONG now = GetTickCount64();
    return now >= g_portalDeadline ? 0 : static_cast<int>((g_portalDeadline - now + 999ull) / 1000ull);
}

void StartPortalLogin() {
    if (!g_m.connected) { MessageBeep(MB_ICONWARNING); return; }
    // Standardbrowser mitschicken; der Dienst prueft ihn und nimmt sonst Edge. Start in OnCommandDone.
    wchar_t browser[MAX_PATH] = L"", req[MAX_PATH + 32];
    if (!DefaultBrowserPath(browser, _countof(browser)) ||
        !FormatExact(req, _countof(req), L"%ls\t%ls", kPortalStart, browser))
        StrCopy(req, _countof(req), kPortalStart);
    SendCommand(req);
}

void StopPortalLogin() { SendCommand(L"portal\tstop"); }

int TrustCandidate(const wchar_t** why) {
    if (why) *why = L"";
    if (!g_m.connected || g_m.nIf <= 0) return -1;
    // Wie im Hauptfenster: nicht anbieten, was AddRule ohnehin ablehnt (auch im Flyout).
    if (EditLocked()) {
        if (why) *why = g_applyPending ? T(L"Änderungen werden gerade übernommen")
                      : g_m.protoNewer ? T(L"der Dienst ist neuer als diese Oberfläche – bitte die Oberfläche neu starten")
                                       : T(L"Bearbeiten ist gesperrt (config.ini ungültig)");
        return -1;
    }
    if (g_edit.ruleCount >= kMaxRules) {
        if (why) *why = T(L"die Höchstzahl von 32 Regeln ist erreicht");
        return -1;
    }
    bool anyFree = false, anyMac = false, badSsid = false;
    for (int i = 0; i < g_m.nIf; ++i) {
        // Netze mit passender Regel (beim Dienst oder in den noch nicht uebernommenen Aenderungen) ueberspringen.
        if (g_m.ifRule[i][0] || MatchRule(g_edit, g_m.ifs[i]) >= 0) continue;
        anyFree = true;
        const Rule r = RuleFromInterface(g_m.ifs[i]);
        if (r.hasMac) anyMac = true;
        if ((g_m.ifs[i].hasSsid || g_m.ifs[i].ssidLossy) && !r.hasSsid) badSsid = true;
        if (RuleStrongEnough(r)) return i;
    }
    if (why) *why = !anyFree ? T(L"alle Netze haben schon eine Regel")
                  : !anyMac  ? T(L"Gateway-MAC nicht ermittelbar")
                  : badSsid  ? T(L"WLAN-Name enthält Zeichen, die eine Regel nicht speichern kann, und ein DNS-Suffix fehlt")
                             : T(L"zweites Merkmal fehlt (DNS-Suffix oder SSID)");
    return -1;
}

void SetTextIfChanged(HWND h, const wchar_t* text) {
    wchar_t cur[512];
    GetWindowTextW(h, cur, _countof(cur));
    if (wcscmp(cur, text) != 0) SetWindowTextW(h, text);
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

bool OnCard(int id) {
    if (id == IDC_DEFLBL || id == IDC_DEFAULT || id == IDC_F_HINT) return true;
    for (int k : kDetailIds) if (k == id) return true;
    for (int k : kOptIds) if (k == id) return true;
    for (int k : kBackupIds) if (k == id) return true;
    return false;
}

void LogPageChanged() { LayoutLogPage(); }

void Refresh() {
    // Hoechstens eine Abfrage gleichzeitig; ein Anstoss waehrend der Abfrage wird vorgemerkt und
    // nach deren Ergebnis nachgeholt (OnStatusResult), damit keine Zustandsaenderung verloren geht.
    // Schutz: ging ein Ergebnis verloren (PostMessage fehlgeschlagen), nach 60 s neu anstossen.
    if (g_statusInFlight && GetTickCount64() - g_statusSince < 60000) { g_statusQueued = true; return; }
    if (g_statusThread && g_statusWake) {
        if (SetEvent(g_statusWake)) { g_statusInFlight = true; g_statusSince = GetTickCount64(); }
        return;
    }
    // Ersatz, falls der Status-Thread nicht angelegt werden konnte: synchron im Fenster-Thread.
    {
        g_statusInFlight = true;
        OnStatusResult(QueryStatus());
    }
}

void SendCommand(const wchar_t* req) {
    if (g_cmdBusy) { MessageBeep(MB_ICONWARNING); return; }   // Knoepfe sind waehrenddessen gesperrt
    CmdWork* w = static_cast<CmdWork*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(CmdWork)));
    if (!w) { ShowThreadError(ERROR_NOT_ENOUGH_MEMORY); return; }
    StrCopy(w->req, _countof(w->req), req);
    CloseThread(g_cmdThread);
    g_cmdBusy = true;
    g_cmdThread = CreateThread(nullptr, 0, CmdThread, w, 0, nullptr);
    if (!g_cmdThread) {
        const DWORD e = GetLastError();
        g_cmdBusy = false;
        HeapFree(GetProcessHeap(), 0, w);
        ShowThreadError(e);
    }
    UpdateButtons();
    FlyoutUpdate();
}

void ShowMain() {
    HideFlyout();
    UpdateUi();   // war das Fenster verborgen, wurde die Anzeige nicht nachgefuehrt
    ShowWindow(g_main, SW_SHOWNORMAL);
    GrowToMinHeight();   // Textgroesse kann sich geaendert haben, waehrend das Fenster verborgen war
    SetForegroundWindow(g_main);
    g_iconic = false;
    Refresh();
    SetTimer(g_main, TIMER_REFRESH, 2000, nullptr);
}

void TrayMenu(HWND owner, const POINT* at) {
    HMENU menu = CreatePopupMenu();
    HMENU pause = CreatePopupMenu();
    g_trayTunN = 0;
    if (g_m.connected) {
        // Waehrend ein Befehl laeuft, sind die Schalteintraege gesperrt (sichtbar statt still verworfen).
        const UINT busy = g_cmdBusy ? static_cast<UINT>(MF_GRAYED) : 0u;
        for (int i = 0; i < g_m.nTun && g_trayTunN < kMaxKnown; ++i) {
            const TunInfo& t = g_m.tun[i];
            if (t.state == static_cast<int>(TState::Missing)) continue;
            const bool on = t.state == static_cast<int>(TState::Running);
            // ID -> Name merken: g_m kann sich aendern, solange das Menue offen ist.
            StrCopy(g_trayTun[g_trayTunN], kNameLen, t.name);
            AppendMenuW(menu, MF_STRING | busy | (on ? static_cast<UINT>(MF_CHECKED) : 0u), ID_TRAY_TUNNEL0 + static_cast<UINT>(g_trayTunN), t.name);
            ++g_trayTunN;
        }
        AppendMenuW(menu, MF_STRING | (AnyRunning() && !g_cmdBusy ? 0u : static_cast<UINT>(MF_GRAYED)), ID_TRAY_DISCONNECT, T(L"Trennen"));
        AppendMenuW(menu, MF_STRING | busy, ID_TRAY_PORTAL,
                    PortalLoginActive() ? T(L"Portal-Anmeldung beenden") : T(L"Im Portal anmelden"));
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        if (!StrEq(g_m.mode, kModeAuto))
            AppendMenuW(menu, MF_STRING | busy, StrEq(g_m.mode, kModePaused) ? ID_TRAY_RESUME : ID_TRAY_AUTO,
                        StrEq(g_m.mode, kModePaused) ? T(L"Automatik fortsetzen") : T(L"Zurück zur Automatik"));
        AppendMenuW(pause, MF_STRING, ID_TRAY_PAUSE15, T(L"15 Minuten"));
        AppendMenuW(pause, MF_STRING, ID_TRAY_PAUSE60, T(L"1 Stunde"));
        AppendMenuW(pause, MF_STRING, ID_TRAY_PAUSE480, T(L"8 Stunden"));
        AppendMenuW(menu, MF_POPUP | busy, reinterpret_cast<UINT_PTR>(pause), T(L"Automatik pausieren"));
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    } else {
        if (g_m.installed && g_svcState == SvcState::Stopped)
            AppendMenuW(menu, MF_STRING | (ServiceStarting() ? MF_GRAYED : 0), ID_TRAY_STARTSVC, T(L"Dienst starten"));
        else
            AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, T(L"Dienst nicht erreichbar"));
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        DestroyMenu(pause);
        pause = nullptr;
    }
    HMENU lang = CreatePopupMenu();
    const wchar_t* ov = LanguageOverride();
    AppendMenuW(lang, MF_STRING | (!ov ? MF_CHECKED : 0), ID_TRAY_LANG_AUTO, T(L"Automatisch (Windows)"));
    AppendMenuW(lang, MF_STRING | (ov && StrIEq(ov, L"de") ? MF_CHECKED : 0), ID_TRAY_LANG_DE, L"Deutsch");
    AppendMenuW(lang, MF_STRING | (ov && StrIEq(ov, L"en") ? MF_CHECKED : 0), ID_TRAY_LANG_EN, L"English");
    AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(lang), CurrentLanguage() == Lang::De ? L"Sprache / Language" : L"Language / Sprache");
    HMENU theme = CreatePopupMenu();
    const DWORD tm = GetUserDword(L"Theme", 0);
    AppendMenuW(theme, MF_STRING | (tm != 1 && tm != 2 ? MF_CHECKED : 0), ID_TRAY_THEME_AUTO, T(L"Automatisch (Windows)"));
    AppendMenuW(theme, MF_STRING | (tm == 1 ? MF_CHECKED : 0), ID_TRAY_THEME_LIGHT, T(L"Hell"));
    AppendMenuW(theme, MF_STRING | (tm == 2 ? MF_CHECKED : 0), ID_TRAY_THEME_DARK, T(L"Dunkel"));
    AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(theme), T(L"Design"));
    AppendMenuW(menu, MF_STRING | (GetUserDword(L"NotifySwitch", 1) ? MF_CHECKED : 0), ID_TRAY_NOTIFY_SWITCH,
                T(L"Benachrichtigung bei Tunnelwechsel"));
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    if (g_upd.available) {
        wchar_t item[96];
        FormatBuf(item, _countof(item), T(L"Update auf %ls installieren …"), g_upd.tag);
        AppendMenuW(menu, MF_STRING | (g_updDownloading || UpdateRunning() ? MF_GRAYED : 0), ID_TRAY_UPDATE_INSTALL, item);
    }
    AppendMenuW(menu, MF_STRING | (g_updChecking ? MF_GRAYED : 0), ID_TRAY_UPDATE_CHECK, T(L"Nach Updates suchen"));
    // Letzte automatische Pruefung gescheitert (OnUpdateChecked): sichtbar machen statt still zu schweigen.
    if (const DWORD ue = AutoUpdateEnabled() ? GetUserDword(L"LastUpdateError", 0) : 0) {
        ULONGLONG failedAt = 0;
        DWORD cb = sizeof failedAt;
        RegGetValueW(HKEY_CURRENT_USER, kUserKey, L"LastUpdateErrorTime", RRF_RT_REG_QWORD, nullptr, &failedAt, &cb);
        wchar_t when[64] = L"–", code[32], item[160];
        if (failedAt) FormatDateTimeUi(failedAt, when, _countof(when));
        if ((ue & 0xFFFF0000u) == 0xE0020000u) FormatBuf(code, _countof(code), L"HTTP %lu", static_cast<unsigned long>(ue & 0xFFFFu));
        else FormatBuf(code, _countof(code), T(L"Fehler %lu"), static_cast<unsigned long>(ue));
        FormatBuf(item, _countof(item), T(L"Letzte Update-Prüfung fehlgeschlagen: %ls (%ls)"), when, code);
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, item);
    }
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
    g_inMenu = true;
    TrackPopupMenuEx(menu, TPM_RIGHTBUTTON | (at ? TPM_RIGHTALIGN | TPM_TOPALIGN : TPM_BOTTOMALIGN), pt.x, pt.y, owner, nullptr);
    g_inMenu = false;
    PostMessageW(owner, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

void OnTrayCommand(UINT id) {
    wchar_t req[64];
    if (id >= ID_TRAY_TUNNEL0 && id < ID_TRAY_TUNNEL0 + kMaxKnown) {
        const int i = static_cast<int>(id - ID_TRAY_TUNNEL0);
        if (i < g_trayTunN) {
            const TunInfo* t = FindTun(g_trayTun[i]);   // Zustand ueber den Namen, nicht ueber die Position
            if (t && t->state == static_cast<int>(TState::Running)) SendCommand(L"disconnect");
            else if (t) { FormatBuf(req, _countof(req), L"connect\t%ls", g_trayTun[i]); SendCommand(req); }
        }
        return;
    }
    switch (id) {
    case ID_TRAY_OPEN:           ShowMain(); break;
    case ID_TRAY_DISCONNECT:     SendCommand(L"disconnect"); break;
    case ID_TRAY_PORTAL:         if (PortalLoginActive()) StopPortalLogin(); else StartPortalLogin(); break;
    case ID_TRAY_AUTO:           SendCommand(L"auto"); break;
    case ID_TRAY_STARTSVC:       StartService(); break;
    case ID_TRAY_RESUME:         SendCommand(L"resume"); break;
    case ID_TRAY_PAUSE15:        SendCommand(L"pause\t15"); break;
    case ID_TRAY_PAUSE60:        SendCommand(L"pause\t60"); break;
    case ID_TRAY_PAUSE480:       SendCommand(L"pause\t480"); break;
    case ID_TRAY_AUTOSTART:      if (!SetAutostart(!AutostartEnabled())) SettingNotSaved(); break;
    case ID_TRAY_EXIT:           DestroyWindow(g_main); break;
    case ID_TRAY_LANG_AUTO:      ChangeLanguage(nullptr); break;
    case ID_TRAY_LANG_DE:        ChangeLanguage(L"de"); break;
    case ID_TRAY_LANG_EN:        ChangeLanguage(L"en"); break;
    case ID_TRAY_UPDATE_CHECK:   StartUpdateCheck(true); break;
    case ID_TRAY_UPDATE_AUTO:    if (!SetUserDword(L"AutoUpdateCheck", AutoUpdateEnabled() ? 0 : 1)) SettingNotSaved(); break;
    case ID_TRAY_NOTIFY_SWITCH:  if (!SetUserDword(L"NotifySwitch", GetUserDword(L"NotifySwitch", 1) ? 0 : 1)) SettingNotSaved(); break;
    case ID_TRAY_UPDATE_INSTALL: ShowUpdateDialog(); break;
    case ID_TRAY_ABOUT:          ShowAbout(); break;
    case ID_TRAY_THEME_AUTO:     SetThemeChoice(0); break;
    case ID_TRAY_THEME_LIGHT:    SetThemeChoice(1); break;
    case ID_TRAY_THEME_DARK:     SetThemeChoice(2); break;
    default: break;
    }
}

void ShowRuleByName(const wchar_t* name) {
    if (g_dirty) { ShowPage(1); return; }
    g_edit = ShownConfig();
    FillRules();
    for (int i = 0; i < g_edit.ruleCount; ++i)
        if (StrIEq(g_edit.rules[i].name, name)) { ShowPage(1); SelectRule(i); return; }
    ShowPage(1);
}

} // namespace wgas::gui

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, LPWSTR, int) {
    using namespace wgas;
    using namespace wgas::gui;
    g_inst = inst;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof icc;
    icc.dwICC = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);
    if (!InitPaths() || !RegisterClasses()) return 1;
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
