// wgas.cpp - WG-AutoSwitch: Dienst und Kommandozeile.
// Ziel: Windows 11 ARM64 (Snapdragon / Surface), laeuft ebenso auf x64.
//
//   wgas.exe service             -> vom Dienststeuerungs-Manager (SCM) gestartet
//   wgas.exe <befehl>            -> CLI (siehe Usage)
//   wgas.exe --gui <befehl>      -> von wgas-gui.exe per UAC gestartet: keine Konsole,
//                                   Fehler und Warnungen erscheinen als Meldungsfenster
//
// Energie: Der Dienst-Thread blockiert in WaitForMultipleObjects OHNE Timeout. Geweckt wird
// er nur durch Windows-Benachrichtigungen (IP-Schnittstellen, IP-Adressen, Konnektivitaet,
// Energie), durch Anfragen ueber die Named Pipe oder durch einmalige Timer, die erst nach
// einem Ereignis gesetzt werden (Entprellung, Wiederholung, Pausenende, Pipe-Zeitlimit).
//
// Sicherheit: Der Dienst laeuft als virtuelles Konto "NT SERVICE\WgAutoSwitch" und darf auf den
// Tunnel-Diensten WireGuardTunnel$<name> nur Start/Stop/Status. Die Named Pipe ist lokal
// (PIPE_REJECT_REMOTE_CLIENTS, Netzwerkanmeldungen verweigert) und nur fuer SYSTEM,
// Administratoren und interaktiv angemeldete Benutzer offen. Benutzer duerfen den Status lesen,
// verbinden, trennen und pausieren - Konfiguration und Schluessel aendern nur Administratoren.

#include "common.h"
#include "portal_fw.h"
#include <io.h>
#include <fcntl.h>
#include <conio.h>
#include <stdlib.h>

#include "wgas_msg.h"   // von mc.exe aus wgas_msg.mc erzeugt: MSG_INFO, MSG_WARNING, MSG_ERROR

#pragma comment(lib, "user32.lib")

using namespace wgas;

namespace {

// =====================================================================================
// Konstanten und globaler Zustand
// =====================================================================================

// Schluessel fuer T(); uebersetzt erst bei der Installation (Sprache des Installierenden).
constexpr wchar_t kSvcDescription[] =
    L"Schaltet WireGuard-Tunnel je nach verbundenem Netz automatisch ein oder aus.";
constexpr wchar_t kEvtKey[] = L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\WgAutoSwitch";
constexpr DWORD    kCtrlReload   = 128;                          // benutzerdefinierter Steuercode
constexpr LONGLONG kRetryMs[3]   = { 30000, 120000, 600000 };    // Backoff: 30 s, 2 min, 10 min
constexpr LONGLONG kPipeIdleMs   = 5000;                         // Zeitlimit je Pipe-Verbindung
constexpr LONGLONG kPipeRetryMs  = 10000;                        // Pipe nicht anlegbar (Name belegt): erneut versuchen
constexpr DWORD    kAdminLockMs  = 30000;                        // Warten auf andere Admin-Aktion
constexpr ULONGLONG kKnownMaxAgeMs = 10000;                      // Statusabfrage: Dienstliste hoechstens so alt

Config       g_cfg;
Snapshot     g_snap;
KnownTunnels g_known;

SERVICE_STATUS_HANDLE g_ssh;
SERVICE_STATUS        g_ss;
HANDLE g_evStop, g_evNet, g_evReload, g_tmDebounce, g_tmRetry, g_tmPause, g_tmCaptive, g_tmPortal, g_tmPipe, g_evPipe;
HANDLE g_tmHealth;         // Tunnel-Ueberwachung: nur gestellt, solange ein vom Dienst gestarteter Tunnel laeuft
HANDLE g_tmGuard;          // Schutz vor Datenlecks: Zeitgrenze der Umschaltung bzw. erneute Suche des Tunnel-Adapters
HANDLE g_stateEv[2];       // Ping-Pong-Signale "Global\WgAutoSwitchState[1]" fuer wgas-gui.exe
ULONGLONG g_stateSeq;      // monotoner Zaehler; ev[seq & 1] ist gesetzt, ev[(seq+1) & 1] frei

// Ausgabe: Konsole, oder im --gui-Modus Sammelpuffer fuer ein Meldungsfenster (--silent: Puffer am Ende
// in der ANSI-Codepage nach stdout, z. B. ins MSI-Protokoll ueber WixQuietExec).
bool    g_guiMode;
bool    g_silentMode;
bool    g_hadError;        // Err/PrintError wurde benutzt -> Exitcode != 0, Meldungsfenster
bool    g_hadWarning;      // Warn wurde benutzt -> Meldungsfenster im --gui-Modus
wchar_t g_guiOut[8192];

// Nur ueber Interlocked-Funktionen zugreifbar: kein versehentlicher direkter (nicht atomarer) Zugriff.
class AtomicI64 {
    volatile LONG64 v_;
public:
    LONG64 Load() { return InterlockedCompareExchange64(&v_, 0, 0); }
    void Store(LONG64 x) { InterlockedExchange64(&v_, x); }
};

// Thread-sicherer Cache der aktiven WireGuard-Adapter-LUIDs fuer die IP-Helper-Callbacks
// (vermeidet GetIfEntry2 im Callback -> kein Deadlock, funktioniert auch bei MibDeleteInstance).
AtomicI64 g_wgLuids[kMaxKnown];
AtomicI64 g_applyingTunnel;
// Beenden: g_stopping wird nur unter g_stopLock gelesen/geschrieben. Rueckrufe und CtrlHandler
// pruefen das Flag und setzen ihr Ereignis unter derselben (geteilten) Sperre; ServiceMain setzt es
// exklusiv und schliesst die Handles erst danach.
SRWLOCK g_stopLock = SRWLOCK_INIT;
bool    g_stopping;

void OutV(FILE* stream, const wchar_t* fmt, va_list ap) {
    if (g_guiMode || g_silentMode) {
        const size_t used = wcslen(g_guiOut);
        if (used + 1 < _countof(g_guiOut))
            _vsnwprintf_s(g_guiOut + used, _countof(g_guiOut) - used, _TRUNCATE, fmt, ap);
    } else {
        vfwprintf(stream, fmt, ap);
    }
}
void Out(_In_z_ _Printf_format_string_ const wchar_t* fmt, ...) { va_list ap; va_start(ap, fmt); OutV(stdout, fmt, ap); va_end(ap); }
void Err(_In_z_ _Printf_format_string_ const wchar_t* fmt, ...) { g_hadError = true; va_list ap; va_start(ap, fmt); OutV(stderr, fmt, ap); va_end(ap); }
// Warnung: Text wie bisher ("WARNUNG: ..."), erkannt wird sie am Flag statt am Wortlaut.
void Warn(_In_z_ _Printf_format_string_ const wchar_t* fmt, ...) { g_hadWarning = true; va_list ap; va_start(ap, fmt); OutV(stdout, fmt, ap); va_end(ap); }

void Log(WORD type, _In_z_ _Printf_format_string_ const wchar_t* fmt, ...) {
    wchar_t msg[1024];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(msg, _countof(msg), _TRUNCATE, fmt, ap);
    va_end(ap);
    const DWORD id = type == EVENTLOG_ERROR_TYPE ? MSG_ERROR : type == EVENTLOG_WARNING_TYPE ? MSG_WARNING : MSG_INFO;
    HANDLE h = RegisterEventSourceW(nullptr, kSvcName);
    if (!h) return;
    LPCWSTR strs[1] = { msg };
    ReportEventW(h, type, 0, id, nullptr, 1, 0, strs, nullptr);
    DeregisterEventSource(h);
}

// Systemtext zu einem Fehlercode, einzeilig (ohne Zeilenumbrueche/Tabs, ohne Leerzeichen am Ende).
void SysMessage(DWORD err, wchar_t* out, size_t cap) {
    out[0] = 0;
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, err, 0, out,
                   static_cast<DWORD>(cap), nullptr);
    for (wchar_t* p = out; *p; ++p) if (*p == L'\r' || *p == L'\n' || *p == L'\t') *p = L' ';
    size_t n = wcslen(out);
    while (n > 0 && (out[n - 1] == L' ' || out[n - 1] == L'.')) out[--n] = 0;
}

void PrintError(const wchar_t* what, DWORD err) {
    wchar_t sys[256];
    SysMessage(err, sys, _countof(sys));
    Err(T(L"Fehler: %ls (%lu: %ls)\n"), what, err, sys);
}

// Antwort auf einen gescheiterten Schaltbefehl: Ursache + naechster Schritt, Code nur als Zusatz.
void SwitchErrorText(DWORD e, wchar_t* out, size_t cap) {
    switch (e) {
    case ERROR_SERVICE_DOES_NOT_EXIST:
        FormatBuf(out, cap, T(L"ERR\tDer Tunnel ist nicht (mehr) installiert. Bitte auf der Seite «Tunnel» importieren."));
        return;
    case ERROR_SERVICE_DISABLED:
        FormatBuf(out, cap, T(L"ERR\tDer WireGuard-Tunneldienst ist deaktiviert. Abhilfe: «wgas reload» als Administrator."));
        return;
    case ERROR_ACCESS_DENIED:
        FormatBuf(out, cap, T(L"ERR\tKeine Berechtigung für den Tunneldienst. Abhilfe: «wgas reload» als Administrator."));
        return;
    case ERROR_TIMEOUT:
    case ERROR_SERVICE_REQUEST_TIMEOUT:
        FormatBuf(out, cap, T(L"ERR\tDer Tunneldienst hat nicht rechtzeitig reagiert. Bitte erneut versuchen; Details auf der Seite «Protokoll»."));
        return;
    default: {
        wchar_t sys[256];
        SysMessage(e, sys, _countof(sys));
        FormatBuf(out, cap, T(L"ERR\tTunnel konnte nicht geschaltet werden: %ls (Fehler %lu). Details auf der Seite «Protokoll»."),
                  sys[0] ? sys : L"-", e);
        return;
    }
    }
}

// =====================================================================================
// Dienst: Zustand und Tunnelsteuerung
// =====================================================================================

struct SvcState {
    bool      cfgValid;
    wchar_t   cfgErr[512];
    ULONGLONG pausedUntil;               // 0 = keine Pause
    bool      captiveLogged;             // "wartet auf Portal-Anmeldung" schon protokolliert
    bool      portalLogged;              // "Portal erkannt, Tunnel bleibt an" schon protokolliert
    bool      lastPortal;                // Windows meldet Captive Portal (fuer PORTAL im Status)
    CaptiveEpisode captive;              // begrenzte Wartezeit je Netz
    bool      tunListOk;                 // letzte Dienstliste vollstaendig
    ULONGLONG knownAt;                   // GetTickCount64 der letzten Dienstliste (g_known); 0 = neu lesen
    int       retryStage;
    bool      manual;                    // Benutzer hat manuell geschaltet
    wchar_t   manualTunnel[kNameLen];    // "" = manuell getrennt
    unsigned long long manualFp;         // gilt bis sich dieses Netz aendert
    bool      manualFpPending;           // Netz beim Schalten unbekannt: naechstes bekanntes Netz uebernehmen
    // zuletzt bewertet (fuer "status")
    unsigned long long lastFp;
    bool         lastFpValid;            // lastFp stammt aus einer gelungenen Netzabfrage
    ULONGLONG    switchT0;               // GetTickCount64 des ausloesenden Netzereignisses; 0 = keins offen
    Connectivity lastConn;
    Decision     lastDecision;
    wchar_t      lastTarget[kNameLen];
    wchar_t      lastWhy[768];
    // Portal-Anmeldung: Tunnel aus, WFP-Filter lassen nur den Browser & Co. ins Netz (portal_fw.cpp)
    bool      portalActive;
    ULONGLONG portalUntil;               // GetTickCount64-Zeitpunkt des Zeitlimits
    unsigned long long portalFp;         // Netz beim Start; anderes Netz -> Ende (Grund 4)
    int       portalEndPending;          // Ende beschlossen, Filter noch aktiv (Grund 1..4)
    unsigned  portalEndSeq;              // PLEND: zaehlt jedes Ende
    int       portalEndReason;
    wchar_t   browserPath[MAX_PATH];
    // Tunnel-Ueberwachung: toten Tunnel erkennen, neu starten, ggf. Ersatztunnel
    wchar_t   healthTunnel[kNameLen];    // ueberwachter Tunnel; "" = keine Ueberwachung (Zeitgeber aus)
    TunnelHealth health;                 // Messwerte (decide.h)
    int       healthFails;               // Ausfaelle in Folge ohne Lebenszeichen
    bool      healthManual;              // manuell verbunden: Neustarts ja, Ersatztunnel nein
    bool      healthRestartDue;          // Backoff laeuft: naechster Takt startet den Tunnel neu
    unsigned long long healthFp;         // Netz, in dem die Ausfaelle gezaehlt werden
    unsigned  healthSeq;                 // HEALTH: zaehlt jedes Ereignis
    int       healthEvent;               // HealthEvent (common.h)
    wchar_t   healthEventTunnel[kNameLen];
    bool      fallbackActive;            // Ersatztunnel statt des Tunnels aus den Regeln
    unsigned long long fallbackFp;       // gilt bis sich dieses Netz aendert (wie manualFp)
    bool      fallbackFpPending;         // wie manualFpPending
    wchar_t   fallbackFrom[kNameLen];    // ausgefallener Tunnel (Protokoll, WHY)
    // Schutz vor Datenlecks. Sicht der Sperre auf den Soll-Zustand; gesetzt von Evaluate, der
    // Vorpruefung bei Netzereignissen, manuellem Schalten und Neustarts. GuardSync leitet daraus ab.
    wchar_t   guardTarget[kNameLen];     // Soll-Tunnel ("" = keiner)
    bool      guardUntrusted;            // automatische Entscheidung fuer das Netz ist ein Tunnel
    bool      guardTunnelUp;             // Soll-Tunnel laeuft
    bool      guardSwitch;               // switching: Umschaltung laeuft, Zeitgrenze g_tmGuard gestellt
    ULONGLONG guardSwitchUntil;          // GetTickCount64-Zeitpunkt der Zeitgrenze
    unsigned long long guardFp;          // Netz der laufenden Umschaltung
    bool      guardCapped;               // Zeitgrenze in Netz guardCapFp abgelaufen: dort keine neue Sperre
    unsigned long long guardCapFp;
    int       guardLuidTries;            // strict: Tunnel-Adapter (LUID) noch nicht gefunden, erneute Versuche
    bool      guardErrLogged;            // Fehler beim Setzen schon protokolliert (einmal je Fehlerphase)
    unsigned long long guardBeforeFp;    // Netz des letzten GuardBefore (Vorpruefung: nichts Neues -> nichts tun)
    unsigned  guardSeq;                  // GUARD: zaehlt Ereignisse
    int       guardEvent;                // GuardEvent (common.h)
};
SvcState g_st;

// Auch aus CtrlHandler (Thread des SCM) aufgerufen: g_ss und der Zaehler nur unter dieser Sperre.
SRWLOCK g_ssLock = SRWLOCK_INIT;
void SetSvcStatus(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    AcquireSRWLockExclusive(&g_ssLock);
    static DWORD checkpoint = 1;
    g_ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ss.dwCurrentState = state;
    g_ss.dwWin32ExitCode = exitCode;
    g_ss.dwWaitHint = waitHint;
    g_ss.dwControlsAccepted = state == SERVICE_RUNNING
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT) : 0;
    g_ss.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
    SetServiceStatus(g_ssh, &g_ss);
    ReleaseSRWLockExclusive(&g_ssLock);
}

// Einmaliger relativer Timer; 500 ms Toleranz erlauben Windows das Buendeln von Weckungen.
bool ArmTimer(HANDLE t, LONGLONG ms) {
    LARGE_INTEGER due;
    due.QuadPart = -ms * 10000LL;
    if (SetWaitableTimerEx(t, &due, 0, nullptr, nullptr, nullptr, 500)) return true;
    Log(EVENTLOG_ERROR_TYPE, T(L"Zeitgeber konnte nicht gesetzt werden (Fehler %lu)."), GetLastError());
    return false;
}

void PulseState() {
    const size_t prev = static_cast<size_t>(g_stateSeq & 1ull);
    ++g_stateSeq;
    const size_t next = static_cast<size_t>(g_stateSeq & 1ull);
    if (g_stateEv[prev]) ResetEvent(g_stateEv[prev]);
    if (g_stateEv[next]) SetEvent(g_stateEv[next]);
}

// Nur EcoQoS (effiziente Kerne, niedriger Takt), keine Hintergrund-Prioritaet (PROCESS_MODE_BACKGROUND_BEGIN):
// Unter Last kaemen Umschalten und Sperre sonst erst spaet zum Zug - gerade dann, wenn es auf Sekunden ankommt.
void EnterLowPowerMode() {
    PROCESS_POWER_THROTTLING_STATE p;
    ZeroMemory(&p, sizeof p);
    p.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    p.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;   // EcoQoS
#ifdef PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION
    p.ControlMask |= PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
#endif
    p.StateMask = p.ControlMask;
    SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &p, sizeof p);
}

void RefreshWireGuardLuids() {
    for (int i = 0; i < kMaxKnown; ++i) {
        LONG64 val = 0;
        if (i < g_known.n) {
            NET_LUID luid;
            ZeroMemory(&luid, sizeof luid);
            if (ConvertInterfaceAliasToLuid(g_known.names[i], &luid) == NO_ERROR)
                val = static_cast<LONG64>(luid.Value);
        }
        if (val != 0) g_wgLuids[i].Store(val);
    }
}

// Setzt den Soll-Zustand: hoechstens ein Tunnel aktiv. Protokolliert nur echte Wechsel.
// want == nullptr oder "" -> alle Tunnel aus. t0: Zeitpunkt des Ausloesers (Netzereignis, Anfrage) fuer die
// Schaltdauer im Protokoll; 0 = ab jetzt. Rueckgabe: Fehler beim Schalten selbst. Eine unvollstaendige
// Dienstliste ist KEIN Schaltfehler (der Soll-Tunnel kann laufen); sie steht in st.tunListOk (Wiederholung).
DWORD ApplyTunnel(SvcState& st, const wchar_t* want, const wchar_t* why, ULONGLONG t0 = 0) {
    if (!t0) t0 = GetTickCount64();
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return GetLastError();
    // Unvollstaendige Dienstliste: Protokoll + Wiederholung durch den Aufrufer. Der gewuenschte
    // Tunnel wird trotzdem geschaltet: Schutz geht vor; nicht gelistete Tunnel bleiben unberuehrt.
    st.tunListOk = EnumTunnels(scm, &g_cfg, g_known);
    st.knownAt = GetTickCount64();
    if (!st.tunListOk) {
        DWORD enumErr = GetLastError();
        if (enumErr == NO_ERROR) enumErr = ERROR_NOT_ENOUGH_MEMORY;
        Log(EVENTLOG_WARNING_TYPE, T(L"Liste der Tunnel-Dienste unvollständig (Fehler %lu)."), enumErr);
    }
    RefreshWireGuardLuids();
    g_applyingTunnel.Store(1);
    const bool wantAny = want && want[0];
    DWORD stopErr = NO_ERROR;
    // Erst alle Stopps anfordern (ohne Warten), dann mit EINER gemeinsamen Frist auf STOPPED warten:
    // die Stopp-Phase dauert so hoechstens kTunnelWaitMs, egal wie viele Tunnel laufen.
    bool stopping[kMaxKnown] = {};
    for (int i = 0; i < g_known.n; ++i) {
        if (wantAny && StrIEq(g_known.names[i], want)) continue;
        const TState s = QueryTunnel(scm, g_known.names[i]);
        if (s == TState::Running || s == TState::StartPending || s == TState::StopPending) {
            stopping[i] = true;
            StopTunnel(scm, g_known.names[i], 0);
        }
    }
    const ULONGLONG stopDeadline = GetTickCount64() + kTunnelWaitMs;
    for (int i = 0; i < g_known.n; ++i) {
        if (stopping[i]) {
            const ULONGLONG nowMs = GetTickCount64();
            const DWORD left = nowMs < stopDeadline ? static_cast<DWORD>(stopDeadline - nowMs) : 0;
            const DWORD e = StopTunnel(scm, g_known.names[i], left);
            if (e == NO_ERROR) Log(EVENTLOG_INFORMATION_TYPE, T(L"Tunnel «%ls» ausgeschaltet. %ls"), g_known.names[i], why);
            else {
                if (stopErr == NO_ERROR) stopErr = e;
                Log(EVENTLOG_WARNING_TYPE, T(L"Tunnel «%ls» liess sich nicht stoppen (Fehler %lu)."), g_known.names[i], e);
            }
        }
    }
    // Laeuft ein anderer Tunnel noch (Stopp gescheitert/abgelaufen), keinen zweiten starten.
    DWORD err = stopErr;
    if (wantAny && stopErr == NO_ERROR) {
        const TState s = QueryTunnel(scm, want);
        if (s == TState::Missing) err = ERROR_SERVICE_DOES_NOT_EXIST;
        else if (s == TState::Error) err = ERROR_ACCESS_DENIED;
        else if (s != TState::Running) {
            // StartTunnel wartet begrenzt auf RUNNING und meldet sonst den Fehler des Dienstes.
            err = StartTunnel(scm, want);
            if (err == NO_ERROR) {
                const ULONGLONG ms = GetTickCount64() - t0;
                Log(EVENTLOG_INFORMATION_TYPE, T(L"Tunnel «%ls» eingeschaltet. %ls Schaltdauer: %llu ms."), want, why, ms);
            }
        }
    }
    RefreshWireGuardLuids();
    g_applyingTunnel.Store(0);
    CloseServiceHandle(scm);
    return err;
}

// ------------------------------------------------------------ Tunnel-Ueberwachung
// Energie: Der Zeitgeber g_tmHealth laeuft nur, solange ein vom Dienst gestarteter Tunnel laeuft und der
// Dienst zustaendig ist (keine Pause, keine Portal-Anmeldung, health_check = on). Je Takt ein GetIfEntry2.

void HealthRaise(SvcState& st, int ev, const wchar_t* tunnel) {
    ++st.healthSeq;
    st.healthEvent = ev;
    StrCopy(st.healthEventTunnel, kNameLen, tunnel);
}

void HealthStop(SvcState& st) {
    CancelWaitableTimer(g_tmHealth);
    st.healthTunnel[0] = 0;
    st.healthFails = 0;
    st.healthRestartDue = false;
}

// Neue Messbasis nach (Neu-)Start: Anlaufzeit beginnt, Zaehler gleich lesen (Daten der ersten Sekunden zaehlen).
void HealthBaseline(SvcState& st) {
    HealthReset(st.health, GetTickCount64());
    ULONG64 rx = 0, tx = 0, disc = 0;
    if (TunnelTraffic(st.healthTunnel, rx, tx, &disc)) HealthUpdate(st.health, GetTickCount64(), rx, tx, disc);
}

void HealthArm(SvcState& st, ULONGLONG ms) {
    if (!ArmTimer(g_tmHealth, static_cast<LONGLONG>(ms))) HealthStop(st);   // ohne Zeitgeber keine Ueberwachung
}

// Nach jedem Schaltvorgang: tunnel = laufender Soll-Tunnel ("" = keiner). Bleibt es derselbe Tunnel im selben
// Netz, laeuft die Ueberwachung mit ihren Zaehlern weiter (Netz-Ereignisse setzen sie nicht zurueck).
void HealthFollow(SvcState& st, const wchar_t* tunnel, bool manual) {
    if (!tunnel || !tunnel[0] || !g_cfg.healthCheck || st.pausedUntil || st.portalActive) {
        HealthStop(st);
        return;
    }
    if (st.healthTunnel[0] && StrIEq(st.healthTunnel, tunnel) && st.healthFp == st.lastFp && st.healthManual == manual)
        return;
    StrCopy(st.healthTunnel, kNameLen, tunnel);
    st.healthManual = manual;
    st.healthFp = st.lastFp;
    st.healthFails = 0;
    st.healthRestartDue = false;
    HealthBaseline(st);
    HealthArm(st, kHealthTickMs);
}

// Ersatztunnel aufheben (Netzwechsel, manuelle Aktion, Pause, Portal-Anmeldung, neue Konfiguration).
void FallbackClear(SvcState& st) {
    if (!st.fallbackActive) return;
    st.fallbackActive = false;
    Log(EVENTLOG_INFORMATION_TYPE, T(L"Ersatztunnel aufgehoben (statt «%ls»): Automatik entscheidet wieder."), st.fallbackFrom);
    st.fallbackFrom[0] = 0;
}

// Stoppt und startet einen Tunnel neu. Wie ApplyTunnel: Netz-Ereignisse des Tunnel-Adapters ignorieren.
DWORD RestartTunnel(const wchar_t* name) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return GetLastError();
    g_applyingTunnel.Store(1);
    DWORD e = StopTunnel(scm, name);
    if (e == NO_ERROR) e = StartTunnel(scm, name);
    RefreshWireGuardLuids();
    g_applyingTunnel.Store(0);
    CloseServiceHandle(scm);
    return e;
}

// ------------------------------------------------------------ Schutz vor Datenlecks
// Ein Ort entscheidet: GuardSync leitet aus SvcState den Soll-Zustand ab (GuardDecide, decide.h) und setzt,
// aktualisiert oder entfernt den WFP-Filtersatz (portal_fw.cpp). Jeder Pfad, der Soll-Tunnel, Pause,
// manuelle Wahl oder Portal-Anmeldung aendert, ruft danach GuardSync (meist ueber GuardBefore/GuardAfter).
// Fehler beim Setzen: einmal protokollieren und ohne Sperre weiter schalten (nie den Tunnelwechsel aufhalten).
// Die Filter liegen in einer dynamischen WFP-Sitzung: endet der Dienst (auch durch Absturz), sind sie weg.

constexpr LONGLONG kGuardLuidRetryMs = 2000;
constexpr int      kGuardLuidTries   = 5;

bool TunnelRunning(const wchar_t* name) {
    if (!name || !name[0]) return false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    const bool run = QueryTunnel(scm, name) == TState::Running;
    CloseServiceHandle(scm);
    return run;
}

void GuardSwitchEnd(SvcState& st) {
    if (!st.guardSwitch) return;
    st.guardSwitch = false;
    CancelWaitableTimer(g_tmGuard);
}

void GuardSync(SvcState& st) {
    if (st.guardSwitch && g_cfg.leakMode != LeakMode::Switching) GuardSwitchEnd(st);   // Modus geaendert
    // switching: Zeitgrenze erreicht und der Tunnel laeuft noch nicht -> aufheben, melden und in diesem Netz
    // nicht erneut sperren. Hier statt nur im Zeitgeber: ein langer Startversuch kann die Grenze ueberschreiten.
    bool capHit = false;
    if (st.guardSwitch && !st.guardTunnelUp && GetTickCount64() >= st.guardSwitchUntil) {
        GuardSwitchEnd(st);
        st.guardCapped = true;
        st.guardCapFp = st.guardFp;
        capHit = GuardFwActive();   // nur melden, wenn wirklich gesperrt war
    }
    GuardInput in{};
    in.mode = g_cfg.leakMode;
    in.wantTunnel = st.guardTarget[0] != 0;
    in.untrusted = st.guardUntrusted;
    in.tunnelUp = st.guardTunnelUp;
    in.paused = st.pausedUntil != 0;
    in.manualOff = st.manual && !st.manualTunnel[0];
    in.portal = st.portalActive || st.portalEndPending != 0 || PortalFwActive();
    in.switching = st.guardSwitch;
    in.capExpired = st.guardSwitch && GetTickCount64() >= st.guardSwitchUntil;
    const GuardWant w = GuardDecide(in);
    const bool was = GuardFwActive();
    if (!w.on) {
        st.guardLuidTries = 0;
        st.guardErrLogged = false;
        if (was) {
            GuardFwStop();
            if (!capHit) Log(EVENTLOG_INFORMATION_TYPE, T(L"Schutz vor Datenlecks: Sperre aufgehoben."));
        }
        if (capHit) {
            Log(EVENTLOG_WARNING_TYPE, T(L"Schutz vor Datenlecks: Tunnel «%ls» läuft nach 30 s noch nicht. Sperre aufgehoben – der Datenverkehr ist ungeschützt, bis der Tunnel läuft. %ls"),
                st.guardTarget, st.lastWhy);
            ++st.guardSeq;
            st.guardEvent = kGuardUnprotected;
        }
        return;
    }
    UINT64 luid = 0;
    if (w.tunnelPermit) {
        NET_LUID l;
        ZeroMemory(&l, sizeof l);
        if (ConvertInterfaceAliasToLuid(st.guardTarget, &l) == NO_ERROR) luid = l.Value;
        if (luid) {
            st.guardLuidTries = 0;
        } else if (st.guardLuidTries < kGuardLuidTries && ArmTimer(g_tmGuard, kGuardLuidRetryMs)) {
            ++st.guardLuidTries;   // Adapter (noch) nicht sichtbar: Sperre ohne Freigabe, gleich erneut suchen
        } else {
            // Eine Sperre ohne Tunnel-Freigabe wuerde auch den laufenden Tunnel blockieren: fail-open.
            if (was) GuardFwStop();
            if (!st.guardErrLogged) {
                Log(EVENTLOG_WARNING_TYPE, T(L"Schutz vor Datenlecks: Adapter des Tunnels «%ls» nicht gefunden. Sperre aufgehoben, der Tunnel läuft ohne sie weiter."),
                    st.guardTarget);
                ++st.guardSeq;   // Oberflaeche: Hinweis, dass der Schutz ausgefallen ist (auch bei strict)
                st.guardEvent = kGuardFailed;
            }
            st.guardErrLogged = true;
            return;
        }
    } else {
        st.guardLuidTries = 0;
    }
    const DWORD e = GuardFwApply(g_paths.wgExe, luid);
    if (e != NO_ERROR) {   // GuardFwApply hat dann keinen Filtersatz aktiv gelassen
        if (!st.guardErrLogged) {
            Log(EVENTLOG_WARNING_TYPE, T(L"Schutz vor Datenlecks: Firewall-Regeln konnten nicht gesetzt werden (Fehler 0x%08lX). Es wird ohne Sperre weiter geschaltet.%ls"),
                e, e == ERROR_ACCESS_DENIED ? T(L" Abhilfe: «wgas install» als Administrator erneut ausführen.") : L"");
            ++st.guardSeq;
            st.guardEvent = kGuardFailed;
        }
        st.guardErrLogged = true;
        return;
    }
    st.guardErrLogged = false;
    if (!was) {
        if (g_cfg.leakMode == LeakMode::Strict)
            Log(EVENTLOG_INFORMATION_TYPE, T(L"Schutz vor Datenlecks (streng): Sperre aktiv, nur der Tunnel «%ls» darf ins Netz."), st.guardTarget);
        else
            Log(EVENTLOG_INFORMATION_TYPE, T(L"Schutz vor Datenlecks: Sperre aktiv, bis Tunnel «%ls» läuft (höchstens 30 s)."), st.guardTarget);
    }
}

// switching: Umschaltung zum Soll-Tunnel beginnt -> Zeitgrenze stellen. Laeuft schon eine, bleibt ihr Ende
// (hoechstens 30 s ab Beginn, auch wenn weitere Netzereignisse folgen).
void GuardSwitchStart(SvcState& st, unsigned long long fp) {
    if (st.guardCapped && fp != st.guardCapFp) st.guardCapped = false;   // anderes Netz: wieder schuetzen
    const bool portal = st.portalActive || st.portalEndPending != 0;
    if (!GuardBeginSwitch(g_cfg.leakMode, st.guardTarget[0] != 0, st.guardUntrusted, st.guardTunnelUp, st.pausedUntil != 0,
                          portal, st.guardCapped))
        return;
    st.guardFp = fp;
    if (st.guardSwitch) return;
    // Ende vor dem Stellen berechnen: der Zeitgeber feuert nie vor diesem Zeitpunkt (GuardTimer erzwingt ihn ohnehin).
    const ULONGLONG until = GetTickCount64() + kGuardSwitchMs;
    if (!ArmTimer(g_tmGuard, static_cast<LONGLONG>(kGuardSwitchMs))) return;   // nie eine Sperre ohne absehbares Ende
    st.guardSwitch = true;
    st.guardSwitchUntil = until;
}

// Vor dem Schalten: Sicht der Sperre setzen und - falls der Soll-Tunnel erst startet - sperren.
void GuardBefore(SvcState& st, const wchar_t* target, bool untrusted, unsigned long long fp) {
    st.guardBeforeFp = fp;
    StrCopy(st.guardTarget, kNameLen, target);
    st.guardUntrusted = untrusted;
    st.guardTunnelUp = TunnelRunning(target);
    GuardSwitchStart(st, fp);
    GuardSync(st);
}

// Nach dem Schalten: Laeuft der Soll-Tunnel (oder ist keiner gewollt), endet die Umschaltung;
// strict: Freigabe des Tunnel-Adapters mit seiner (neuen) LUID.
void GuardAfter(SvcState& st) {
    st.guardTunnelUp = TunnelRunning(st.guardTarget);
    if (st.guardTunnelUp || !st.guardTarget[0]) {
        GuardSwitchEnd(st);
        st.guardCapped = false;
    }
    GuardSync(st);
}

// Zeitgeber g_tmGuard: Zeitgrenze der Umschaltung (switching) oder erneute Suche des Tunnel-Adapters (strict).
void GuardTimer(SvcState& st) {
    if (st.guardSwitch) {
        st.guardTunnelUp = TunnelRunning(st.guardTarget);
        if (st.guardTunnelUp) {
            GuardSwitchEnd(st);
            st.guardCapped = false;
        } else {
            st.guardSwitchUntil = 0;   // Zeitgrenze erreicht: der Zeitgeber zaehlt, nicht die (grobe) Uhr
        }
    } else if (st.guardLuidTries == 0) {
        return;
    }
    GuardSync(st);
    PulseState();
}

// Vorpruefung bei jedem Netzereignis, VOR der Entprellung: schnell bestimmen, ob das Netz einen Tunnel
// verlangt, der noch nicht laeuft, und den Verkehr bis zum Schalten sperren. Schaltet nichts, verschaerft nur:
// Aufheben (vertrautes Netz) entscheidet Evaluate nach der Entprellung. strict: frischt zudem die
// DNS-Server-Freigabe und die LUID des Tunnels auf.
void GuardPreCheck(SvcState& st) {
    if (g_cfg.leakMode == LeakMode::Off || st.pausedUntil || st.portalActive || st.portalEndPending) return;
    static Snapshot snap;   // eigener Puffer: g_snap gehoert zur letzten Bewertung (Status)
    // Gateway-MAC nur aus dem Nachbar-Cache: keine blockierende ARP/ND-Aufloesung je Netzereignis. Fehlt sie, gilt
    // das Netz als unbekannt (Standardtunnel) - das verschaerft hoechstens; Evaluate entscheidet danach genau.
    const bool ok = CollectInterfaces(&g_cfg, snap, false);
    const Connectivity conn = QueryConnectivity();
    const int n = ok ? snap.n : 0;
    const unsigned long long fp = NetFingerprint(snap.ifs, n);
    const bool known = ok && st.cfgValid;
    const Decision d = Decide(g_cfg, snap.ifs, n, conn, known, fp == st.captive.fp && st.captive.expired);
    if (d.tunnel < 0) return;
    // Soll wie in Evaluate: manuelle Wahl und Ersatztunnel gelten nur im selben Netz.
    // Pending: Das Netz beim Schalten war unbekannt; Evaluate uebernimmt das naechste bekannte (also dieses).
    const bool useManual = st.manual && known && (st.manualFpPending || fp == st.manualFp);
    const bool useFallback = !useManual && st.fallbackActive && known && (st.fallbackFpPending || fp == st.fallbackFp) &&
                             g_cfg.fallbackTunnel >= 0;
    const wchar_t* target = useManual ? st.manualTunnel
                          : useFallback ? g_cfg.tunnels[g_cfg.fallbackTunnel] : g_cfg.tunnels[d.tunnel];
    if (!target[0]) return;   // manuell getrennt
    // Nichts Neues: Sperre fuer dieses Netz und diesen Tunnel steht schon. Laeuft der Tunnel schon, sperrt switching
    // nicht, und strict behaelt eine bestehende Sperre samt Freigabe (Evaluate gleicht nach der Entprellung an).
    const bool blockSet = GuardFwActive() && st.guardUntrusted && StrIEq(target, st.guardTarget);
    if (blockSet && fp == st.guardBeforeFp) return;
    if ((g_cfg.leakMode == LeakMode::Switching || blockSet) && TunnelRunning(target)) return;
    const bool was = GuardFwActive();
    const unsigned seq = st.guardSeq;
    GuardBefore(st, target, true, fp);
    if (GuardFwActive() != was || st.guardSeq != seq) PulseState();   // Oberflaeche: "Datenverkehr blockiert"
}

void Describe(const Config& c, const Snapshot& s, Connectivity conn, wchar_t* out, size_t cap) {
    out[0] = 0;
    if (!s.ok) Appendf(out, cap, T(L"Netzwerkzustand nicht lesbar. "));
    else if (s.n == 0) Appendf(out, cap, T(L"Kein Netz verbunden. "));
    for (int i = 0; i < s.n; ++i) {
        const int r = MatchRule(c, s.ifs[i]);
        if (r >= 0) Appendf(out, cap, T(L"%ls «%ls»: Regel %ls. "), KindName(s.ifs[i].kind), s.ifs[i].alias, c.rules[r].name);
        else        Appendf(out, cap, T(L"%ls «%ls»: unbekanntes Netz. "), KindName(s.ifs[i].kind), s.ifs[i].alias);
    }
    Appendf(out, cap, T(L"Konnektivität: %ls."), ConnName(conn));
}

// Ende der Portal-Anmeldung, Schritte 2-4 (Schritt 1, der Tunnelstart, ist schon gelaufen):
// Filter entfernen, protokollieren, PLEND hochzaehlen. PulseState folgt durch den Aufrufer.
void PortalFinish(SvcState& st) {
    const int reason = st.portalEndPending;
    st.portalEndPending = 0;
    PortalFwStop();
    Log(EVENTLOG_INFORMATION_TYPE, L"%ls",
        reason == kPortalEndInternet ? T(L"Portal-Anmeldung beendet: Internet erreichbar. Firewall-Regeln entfernt, Automatik aktiv.")
        : reason == kPortalEndTimeout ? T(L"Portal-Anmeldung nach 5 Minuten beendet (Zeitlimit). Firewall-Regeln entfernt, Automatik aktiv.")
        : reason == kPortalEndCancel ? T(L"Portal-Anmeldung abgebrochen. Firewall-Regeln entfernt, Automatik aktiv.")
        : T(L"Portal-Anmeldung beendet: Netzwechsel oder kein Netz. Firewall-Regeln entfernt, Automatik aktiv."));
    ++st.portalEndSeq;
    st.portalEndReason = reason;
}

void Evaluate(SvcState& st, bool fromRetry) {
    if (!fromRetry) {
        st.retryStage = 0;
        CancelWaitableTimer(g_tmRetry);
    }
    const bool ok = CollectInterfaces(&g_cfg, g_snap);
    const Connectivity conn = QueryConnectivity();
    const unsigned long long fp = NetFingerprint(g_snap.ifs, ok ? g_snap.n : 0);
    st.lastFp = fp;
    st.lastFpValid = ok;   // sonst ist fp nur der Fingerabdruck "kein Netz" und taugt nicht als Bezug
    st.lastConn = conn;
    // Schaltdauer: ab dem ersten Netzereignis seit der letzten Bewertung (sonst ab jetzt)
    const ULONGLONG t0 = st.switchT0;
    st.switchT0 = 0;
    Describe(g_cfg, g_snap, conn, st.lastWhy, _countof(st.lastWhy));

    // Captive Portal. Windows-Meldung unabhaengig vom Modus merken; mit "wait" den Tunnel
    // hoechstens kCaptiveTimeoutMs je Netz-Episode zurueckhalten, danach bleibt er an.
    const ULONGLONG now = GetTickCount64();
    const ULONGLONG captiveTo = static_cast<ULONGLONG>(kCaptiveTimeoutMs);
    const bool portal = ok && conn == Connectivity::Constrained;
    if (ok && fp != st.captive.fp) st.portalLogged = false;
    if (ok && CaptiveUpdate(st.captive, fp, conn, now, captiveTo))
        Log(EVENTLOG_WARNING_TYPE, T(L"Captive-Portal-Anmeldung nicht innerhalb von 5 Minuten abgeschlossen: Tunnel wird wieder eingeschaltet. %ls"),
            st.lastWhy);
    st.lastPortal = portal;
    // Portal-Anmeldung endet, sobald ein anderes oder gar kein Netz verbunden ist (Grund 4).
    // Tunnel-Adapter zaehlen nicht zum Fingerabdruck: das Abschalten des Tunnels beendet sie nicht.
    if (st.portalActive && ok && (g_snap.n == 0 || fp != st.portalFp)) {
        st.portalActive = false;
        CancelWaitableTimer(g_tmPortal);
        st.portalEndPending = kPortalEndNetwork;
    }
    const Decision d = Decide(g_cfg, g_snap.ifs, ok ? g_snap.n : 0, conn, ok && st.cfgValid, st.captive.expired);
    st.lastDecision = d;

    // Manuelle Wahl gilt bis zum naechsten echten Netzwechsel; bei unklarem Zustand gewinnt Fail-safe.
    const bool stateKnown = ok && st.cfgValid;
    // Manuelle Wahl bzw. Ersatztunnel ohne gueltigen Netzbezug (Netzabfrage beim Schalten gescheitert): das erste
    // bekannte Netz uebernehmen statt zu vergleichen - sonst hiesse das falsch "Netzwechsel".
    if (st.manual && stateKnown && st.manualFpPending) {
        st.manualFp = fp;
        st.manualFpPending = false;
    }
    if (st.fallbackActive && stateKnown && st.fallbackFpPending) {
        st.fallbackFp = fp;
        st.fallbackFpPending = false;
    }
    if (st.manual && stateKnown && fp != st.manualFp) {
        st.manual = false;
        Log(EVENTLOG_INFORMATION_TYPE, T(L"Netzwechsel: manuelle Wahl aufgehoben, Automatik entscheidet wieder."));
    }
    const bool useManual = st.manual && stateKnown && !st.portalActive;
    // Ersatztunnel gilt wie die manuelle Wahl bis zum naechsten echten Netzwechsel. Er ersetzt nur einen
    // Tunnel; "kein Tunnel" (vertrautes Netz, kein Netz, Captive-Wartezeit) bleibt "kein Tunnel".
    if (st.fallbackActive && stateKnown && fp != st.fallbackFp) FallbackClear(st);
    if (st.fallbackActive && (g_cfg.fallbackTunnel < 0 || g_cfg.fallbackTunnel >= g_cfg.tunnelCount)) FallbackClear(st);
    const bool useFallback = st.fallbackActive && !useManual && !st.portalActive && d.tunnel >= 0;
    // Portal-Anmeldung uebersteuert Regeln und manuelle Wahl: Tunnel aus (eigener Zustand, st.manual bleibt).
    const wchar_t* target = st.portalActive ? L""
                          : useManual ? st.manualTunnel
                          : useFallback ? g_cfg.tunnels[g_cfg.fallbackTunnel]
                          : (d.tunnel >= 0 ? g_cfg.tunnels[d.tunnel] : L"");
    StrCopy(st.lastTarget, kNameLen, target);
    if (useFallback)
        Appendf(st.lastWhy, _countof(st.lastWhy), T(L" Ersatztunnel, weil «%ls» nicht antwortet."), st.fallbackFrom);

    const bool hold = !useManual && !st.portalActive && d.captiveHold;
    const ULONGLONG remaining = CaptiveRemaining(st.captive, hold, now, captiveTo);
    if (hold) {
        if (!st.captiveLogged) {
            Log(EVENTLOG_WARNING_TYPE, T(L"Captive Portal erkannt: Tunnel wartet höchstens 5 Minuten auf die Anmeldung. %ls"), st.lastWhy);
            st.captiveLogged = true;
        }
        // Ablauf der Wartezeit weckt den Dienst (sonst kaeme ohne Netzereignis keine Neubewertung).
        ArmTimer(g_tmCaptive, static_cast<LONGLONG>(remaining) + 500);
    } else {
        st.captiveLogged = false;
        CancelWaitableTimer(g_tmCaptive);
        if (portal && !st.portalLogged && !st.captive.expired && target[0]) {
            Log(EVENTLOG_INFORMATION_TYPE, T(L"Captive Portal erkannt; der Tunnel bleibt an. Zum Anmelden «Im Portal anmelden» wählen (Tray-Menü oder wgas portal). %ls"),
                st.lastWhy);
        }
    }
    if (portal) st.portalLogged = true;

    // Vor dem Schalten sperren, wenn der Soll-Tunnel erst noch startet (bzw. strict: immer im fremden Netz).
    GuardBefore(st, target, d.tunnel >= 0, fp);
    const DWORD err = ApplyTunnel(st, target, st.portalActive ? T(L"Portal-Anmeldung")
                                              : useManual ? T(L"(manuell)") : st.lastWhy, t0);
    // Ende-Reihenfolge: erst Zieltunnel gestartet (wireguard.exe ist freigegeben), dann Filter weg.
    if (st.portalEndPending) PortalFinish(st);
    GuardAfter(st);   // nach PortalFinish: Portal-Filter und Sperre nie gleichzeitig
    if (err == NO_ERROR) HealthFollow(st, target, useManual);
    else HealthStop(st);   // Startfehler: Wiederholungen unten (g_tmRetry), danach erneut HealthFollow
    PulseState();
    if (err == NO_ERROR && st.tunListOk) { st.retryStage = 0; return; }
    // Wiederholen bei Startfehler und bei unvollstaendiger Dienstliste (nicht gelistete Tunnel koennten noch laufen);
    // gemeldet als Startfehler wird nur ein echter.
    if (st.retryStage < 3) {
        if (st.retryStage == 0 && err != NO_ERROR)
            Log(EVENTLOG_ERROR_TYPE, T(L"Tunnel «%ls» konnte nicht gestartet werden (Fehler %lu). Neue Versuche nach 30 s, 2 min, 10 min. %ls"),
                target, err, st.lastWhy);
        ArmTimer(g_tmRetry, kRetryMs[st.retryStage]);
        ++st.retryStage;
    } else if (err != NO_ERROR) {
        Log(EVENTLOG_ERROR_TYPE, T(L"Tunnel «%ls» weiterhin nicht startbar (Fehler %lu). Nächster Versuch beim nächsten Netzwechsel."),
            target, err);
    }
}

void LoadState(SvcState& st) {
    st.cfgErr[0] = 0;
    const bool ok = ConfigIsSecure(g_paths, st.cfgErr, _countof(st.cfgErr)) &&
                    LoadConfig(g_paths.cfg, g_cfg, st.cfgErr, _countof(st.cfgErr));
    if (!ok) {
        if (BuildFailsafeConfig(g_cfg)) {
            Log(EVENTLOG_ERROR_TYPE, T(L"Konfiguration nicht verwendbar: %ls Fail-safe: Tunnel «%ls» bleibt an."),
                st.cfgErr, TunnelLabel(g_cfg, g_cfg.defaultTunnel));
        } else {
            // Ohne gespeicherten Fail-safe-Tunnel kein Schutz vortaeuschen; Grund geht ueber CFG an die Oberflaeche.
            Appendf(st.cfgErr, _countof(st.cfgErr),
                    T(L" Kein Fail-safe-Tunnel gespeichert – ohne Tunnel! (Sicherung wiederherstellen oder als Administrator «wgas setconfig <Datei> /force» bzw. «wgas install» ausführen.)"));
            Log(EVENTLOG_ERROR_TYPE, T(L"Konfiguration nicht verwendbar: %ls"), st.cfgErr);
        }
    }
    st.cfgValid = ok;
}

// false: Zeitgeber nicht gesetzt -> Pause nicht aktiv (GetLastError()). who: anfragender Benutzer (Protokoll).
bool SetPause(SvcState& st, unsigned minutes, const wchar_t* who) {
    if (minutes == 0) {
        FallbackClear(st);   // Fortsetzen ist eine Benutzeraktion
        CancelWaitableTimer(g_tmPause);
        if (st.pausedUntil) Log(EVENTLOG_INFORMATION_TYPE, T(L"Pause aufgehoben. Benutzer: %ls"), who);
        st.pausedUntil = 0;
        return true;
    }
    const ULONGLONG until = NowFileTime() + static_cast<ULONGLONG>(minutes) * 60ull * 10000000ull;
    LARGE_INTEGER due;
    due.QuadPart = static_cast<LONGLONG>(until);   // positiv = absolute UTC-Zeit
    if (!SetWaitableTimerEx(g_tmPause, &due, 0, nullptr, nullptr, nullptr, 1000)) {
        const DWORD e = GetLastError();
        Log(EVENTLOG_ERROR_TYPE, T(L"Pause konnte nicht gesetzt werden (Fehler %lu)."), e);
        SetLastError(e);
        return false;
    }
    st.pausedUntil = until;
    CancelWaitableTimer(g_tmDebounce);
    CancelWaitableTimer(g_tmRetry);
    CancelWaitableTimer(g_tmCaptive);
    HealthStop(st);      // waehrend der Pause ist der Dienst nicht zustaendig
    FallbackClear(st);
    GuardSwitchEnd(st);
    GuardSync(st);       // Pause hebt die Sperre immer auf
    wchar_t t[32];
    FormatLocalTime(st.pausedUntil, t, _countof(t));
    Log(EVENTLOG_INFORMATION_TYPE, T(L"Automatik pausiert bis %ls. Benutzer: %ls"), t, who);
    return true;
}

// Beendet die Portal-Anmeldung (Gruende 1-3; Grund 4 erkennt Evaluate selbst). Evaluate startet den
// Zieltunnel, danach entfernt PortalFinish die Filter und signalisiert einmal.
void PortalEnd(SvcState& st, int reason) {
    if (!st.portalActive) return;
    st.portalActive = false;
    CancelWaitableTimer(g_tmPortal);
    st.portalEndPending = reason;
    Evaluate(st, false);
}

// Pipe "portal\tstart[\t<Browser>]": Filter -> Zeitlimit -> Tunnel aus -> Antwort "OK\t<Browser-Pfad>".
// <Browser> ist der Standardbrowser des Benutzers; ResolvePortalBrowser prueft ihn und nimmt sonst Edge.
void PortalStart(SvcState& st, const wchar_t* requested, const wchar_t* who, wchar_t* rsp, size_t cap) {
    if (st.portalActive) { FormatBuf(rsp, cap, L"OK\t%ls", st.browserPath); return; }   // idempotent
    wchar_t edge[MAX_PATH];
    if (!ResolvePortalBrowser(requested, edge, _countof(edge))) {
        FormatBuf(rsp, cap, L"ERR\t%ls", T(L"Kein geeigneter Browser gefunden. Für die Portal-Anmeldung wird Microsoft Edge oder ein für alle Benutzer installierter Browser (Chrome, Firefox, Brave, Vivaldi) benötigt."));
        return;
    }
    if (!CollectInterfaces(&g_cfg, g_snap) || g_snap.n == 0) {
        FormatBuf(rsp, cap, T(L"ERR\tKein Netz verbunden. Die Portal-Anmeldung braucht eine aktive WLAN- oder LAN-Verbindung."));
        return;
    }
    const unsigned long long fp = NetFingerprint(g_snap.ifs, g_snap.n);
    // Portal-Filter haben Vorrang: Sperre vorher aufheben, nie beide zugleich. Scheitert der Start,
    // stellt GuardSync sie wieder her (Zustand unveraendert).
    if (GuardFwActive()) {
        GuardFwStop();
        Log(EVENTLOG_INFORMATION_TYPE, T(L"Schutz vor Datenlecks: Sperre für die Portal-Anmeldung aufgehoben."));
    }
    GuardSwitchEnd(st);
    const DWORD e = PortalFwStart(edge, g_paths.wgExe);
    if (e != NO_ERROR) {
        GuardSync(st);
        Log(EVENTLOG_ERROR_TYPE, T(L"Portal-Anmeldung: Firewall-Regeln konnten nicht gesetzt werden (Fehler 0x%08lX)."), e);
        if (e == ERROR_ACCESS_DENIED) {   // Rechte fuer das Dienstkonto setzt "wgas install" (PortalFwGrantService)
            FormatBuf(rsp, cap, T(L"ERR\tKeine Berechtigung für Firewall-Regeln. Abhilfe: «wgas install» als Administrator erneut ausführen."));
        } else {
            wchar_t sys[256];
            SysMessage(e, sys, _countof(sys));
            FormatBuf(rsp, cap, T(L"ERR\tFirewall-Regeln für die Portal-Anmeldung konnten nicht gesetzt werden: %ls (Fehler 0x%08lX)."),
                      sys[0] ? sys : L"-", e);
        }
        return;
    }
    if (!ArmTimer(g_tmPortal, kPortalProbeMs)) {   // ohne Zeitgeber kein sicheres Ende -> nicht starten
        const DWORD te = GetLastError();
        PortalFwStop();
        GuardSync(st);
        FormatBuf(rsp, cap, T(L"ERR\tPortal-Anmeldung konnte nicht gestartet werden (Zeitgeber, Fehler %lu). Bitte erneut versuchen."), te);
        return;
    }
    if (st.pausedUntil) SetPause(st, 0, who);   // Pause wuerde Neubewertungen und damit das Ende blockieren
    FallbackClear(st);
    st.portalActive = true;
    st.portalEndPending = 0;
    st.portalFp = fp;
    st.portalUntil = GetTickCount64() + static_cast<ULONGLONG>(kCaptiveTimeoutMs);
    StrCopy(st.browserPath, _countof(st.browserPath), edge);
    Log(EVENTLOG_INFORMATION_TYPE, T(L"Portal-Anmeldung gestartet: Tunnel aus, nur %ls erhält höchstens 5 Minuten Netzzugang."),
        st.browserPath);
    Evaluate(st, false);
    FormatBuf(rsp, cap, L"OK\t%ls", st.browserPath);
}

// Zeitgeber der Portal-Anmeldung: Zeitlimit pruefen, sonst Internet testen und neu stellen.
void PortalTick(SvcState& st) {
    if (!st.portalActive) return;
    if (GetTickCount64() >= st.portalUntil) { PortalEnd(st, kPortalEndTimeout); return; }
    if (PortalProbeInternet()) { PortalEnd(st, kPortalEndInternet); return; }
    const ULONGLONG now = GetTickCount64();
    if (now >= st.portalUntil) { PortalEnd(st, kPortalEndTimeout); return; }
    const ULONGLONG left = st.portalUntil - now;
    const LONGLONG next = left < kPortalProbeMs ? static_cast<LONGLONG>(left) : static_cast<LONGLONG>(kPortalProbeMs);
    if (!ArmTimer(g_tmPortal, next)) PortalEnd(st, kPortalEndTimeout);   // nie Filter ohne absehbares Ende
}

int PortalSecondsLeft(const SvcState& st) {
    if (!st.portalActive) return 0;
    const ULONGLONG now = GetTickCount64();
    const ULONGLONG left = st.portalUntil > now ? (st.portalUntil - now + 999) / 1000 : 0;
    return left > 0 ? static_cast<int>(left) : 1;   // aktiv = mindestens 1
}

// Neustart durch die Ueberwachung ist auch ein Umschalten: switching sperrt bis der Tunnel wieder laeuft,
// strict behaelt die Sperre und gibt danach die (neue) LUID frei (GuardAfter).
void GuardBeforeRestart(SvcState& st) {
    if (g_cfg.leakMode != LeakMode::Switching) return;   // strict: Sperre bleibt einfach bestehen
    st.guardTunnelUp = false;
    GuardSwitchStart(st, st.lastFp);
    GuardSync(st);
}

// Takt der Tunnel-Ueberwachung (g_tmHealth). Ablauf je Tunnel: tot -> Neustart, tot -> Neustart,
// tot -> Ersatztunnel (nur Automatik, nur einmal) oder Neustarts mit Wartezeit 1 min, 5 min, dann alle 15 min.
void HealthTick(SvcState& st) {
    if (!st.healthTunnel[0] || st.pausedUntil || st.portalActive || !g_cfg.healthCheck) { HealthStop(st); return; }
    wchar_t name[kNameLen];
    StrCopy(name, kNameLen, st.healthTunnel);

    // Vor jedem Neustart (auch nach der Backoff-Wartezeit): von aussen beendet? Dann nicht wieder starten.
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    const TState ts = scm ? QueryTunnel(scm, name) : TState::Error;
    const bool fbInstalled = scm && g_cfg.fallbackTunnel >= 0 &&
                             QueryTunnel(scm, g_cfg.tunnels[g_cfg.fallbackTunnel]) != TState::Missing;
    if (scm) CloseServiceHandle(scm);
    if (ts == TState::Stopped || ts == TState::Missing) {
        // Von aussen beendet (WireGuard-Oberflaeche, Absturz): nicht eigenmaechtig wieder starten.
        Log(EVENTLOG_WARNING_TYPE, T(L"Tunnel «%ls» läuft nicht mehr (ausserhalb von WG-AutoSwitch beendet?). Überwachung ruht bis zum nächsten Schaltvorgang."),
            name);
        HealthStop(st);
        GuardAfter(st);   // strict: Sperre bleibt, aber ohne Freigabe des verschwundenen Adapters
        PulseState();
        return;
    }

    if (st.healthRestartDue) {   // Wartezeit des Backoffs vorbei
        // Gerade im Wechsel (z. B. ein Stopp von aussen laeuft): nicht dazwischenfahren, naechsten Takt abwarten.
        if (ts != TState::Running) {
            HealthArm(st, kHealthTickMs);
            return;
        }
        st.healthRestartDue = false;
        // Inzwischen wieder Daten empfangen (z. B. Handshake gelungen)? Dann nicht neu starten.
        ULONG64 rx = 0, tx = 0;
        if (TunnelTraffic(name, rx, tx) && st.health.have && rx > st.health.lastRx) {
            st.healthFails = 0;
            Log(EVENTLOG_INFORMATION_TYPE, T(L"Tunnel «%ls» antwortet wieder."), name);
            HealthRaise(st, kHealthRecovered, name);
            PulseState();
            HealthBaseline(st);
            HealthArm(st, kHealthTickMs);
            return;
        }
        GuardBeforeRestart(st);
        const DWORD e = RestartTunnel(name);
        GuardAfter(st);
        if (e != NO_ERROR) {
            Log(EVENTLOG_WARNING_TYPE, T(L"Tunnel «%ls» liess sich nicht neu starten (Fehler %lu)."), name, e);
            HealthStop(st);        // Evaluate startet die Ueberwachung nach erfolgreichem Start neu
            Evaluate(st, false);   // Startfehler: uebliche Wiederholungen (30 s, 2 min, 10 min)
            return;
        }
        Log(EVENTLOG_INFORMATION_TYPE, T(L"Tunnel «%ls» nach Wartezeit erneut neu gestartet (Ausfall %d in Folge)."), name,
            st.healthFails);
        HealthBaseline(st);
        HealthArm(st, kHealthTickMs);
        return;
    }
    ULONG64 rx = 0, tx = 0, disc = 0;
    if (ts != TState::Running || !TunnelTraffic(name, rx, tx, &disc)) {   // gerade im Wechsel oder nicht lesbar
        HealthArm(st, kHealthTickMs);
        return;
    }
    const HealthVerdict v = HealthUpdate(st.health, GetTickCount64(), rx, tx, disc);
    if (v == HealthVerdict::Alive && st.healthFails > 0) {
        st.healthFails = 0;
        Log(EVENTLOG_INFORMATION_TYPE, T(L"Tunnel «%ls» antwortet wieder."), name);
        HealthRaise(st, kHealthRecovered, name);
        PulseState();
    }
    if (v != HealthVerdict::Dead) { HealthArm(st, kHealthTickMs); return; }
    // Ohne Netz verwirft WireGuard ausgehende Pakete ebenfalls. Darum vor einem Urteil nur aus verworfenen
    // Paketen das Netz jetzt pruefen (nicht g_snap: kann veraltet oder fehlgeschlagen sein); ohne Netz kein
    // Urteil, die Messung beginnt neu. Nur in diesem seltenen Fall eine Netzabfrage, nicht je Takt.
    if (st.health.unreachable) {
        static Snapshot now;   // eigener Puffer: g_snap gehoert zur letzten Bewertung (Status)
        if (!CollectInterfaces(&g_cfg, now) || now.n == 0) {
            HealthBaseline(st);
            HealthArm(st, kHealthTickMs);
            return;
        }
    }

    ++st.healthFails;
    const wchar_t* fb = g_cfg.fallbackTunnel >= 0 ? g_cfg.tunnels[g_cfg.fallbackTunnel] : L"";
    const bool canFallback = !st.healthManual && !st.fallbackActive && fb[0] && !StrIEq(fb, name) && fbInstalled;
    switch (HealthOnDead(st.healthFails, canFallback)) {
    case HealthAction::Restart: {
        const bool unreachable = st.health.unreachable;
        if (unreachable)
            Log(EVENTLOG_WARNING_TYPE, T(L"Tunnel «%ls» erreicht den Server nicht (kein Handshake seit 30 s). Blockiert das Netz den WireGuard-Port (UDP), oder ist eine Portal-Anmeldung nötig? Neustart %d von 2."),
                name, st.healthFails);
        else
            Log(EVENTLOG_WARNING_TYPE, T(L"Tunnel «%ls» antwortet nicht (seit 30 s nichts empfangen, obwohl gesendet wurde): Neustart %d von 2."),
                name, st.healthFails);
        GuardBeforeRestart(st);
        const DWORD e = RestartTunnel(name);
        GuardAfter(st);
        if (e != NO_ERROR) {
            Log(EVENTLOG_WARNING_TYPE, T(L"Tunnel «%ls» liess sich nicht neu starten (Fehler %lu)."), name, e);
            HealthStop(st);
            Evaluate(st, false);   // Startfehler: uebliche Wiederholungen; signalisiert selbst
            return;
        }
        HealthRaise(st, unreachable ? kHealthUnreachable : kHealthRestarted, name);
        HealthBaseline(st);
        HealthArm(st, kHealthTickMs);
        PulseState();
        return;
    }
    case HealthAction::Fallback:
        Log(EVENTLOG_WARNING_TYPE, T(L"Tunnel «%ls» antwortet auch nach 2 Neustarts nicht: Ersatztunnel «%ls» wird verwendet (bis zum nächsten Netzwechsel)."),
            name, fb);
        st.fallbackActive = true;
        st.fallbackFp = st.lastFp;
        st.fallbackFpPending = !st.lastFpValid;
        StrCopy(st.fallbackFrom, kNameLen, name);
        HealthRaise(st, kHealthFallback, fb);
        HealthStop(st);
        Evaluate(st, false);   // schaltet um; HealthFollow ueberwacht dann den Ersatztunnel
        return;
    case HealthAction::Backoff:
    default: {
        const ULONGLONG wait = HealthBackoffMs(st.healthFails);
        if (st.healthFails == kHealthRestarts + 1) {   // einmal melden, danach nur noch protokollieren
            Log(EVENTLOG_ERROR_TYPE, T(L"Tunnel «%ls» antwortet auch nach 2 Neustarts nicht. Weitere Neustarts nach 1 min, 5 min, dann alle 15 min. %ls"),
                name, st.lastWhy);
            if (st.health.unreachable)
                Log(EVENTLOG_WARNING_TYPE, T(L"Tunnel «%ls» bekommt keinen Handshake mit dem Server. Das Netz blockiert vermutlich den WireGuard-Port (UDP) oder verlangt eine Portal-Anmeldung."),
                    name);
            if (fb[0] && !fbInstalled && !st.healthManual && !st.fallbackActive)
                Log(EVENTLOG_WARNING_TYPE, T(L"Ersatztunnel «%ls» ist nicht installiert (wgas import <datei>.conf)."), fb);
            HealthRaise(st, kHealthStillDead, name);
            PulseState();
        } else {
            Log(EVENTLOG_WARNING_TYPE, T(L"Tunnel «%ls» antwortet weiterhin nicht. Nächster Neustart in %u min."), name,
                static_cast<unsigned>(wait / 60000ull));
        }
        st.healthRestartDue = true;
        HealthArm(st, wait);
        return;
    }
    }
}

// =====================================================================================
// Dienst: Named Pipe (ein Thread, Overlapped-I/O im selben Warteaufruf)
// =====================================================================================

enum class PipeState { Off, Listening, Reading, Writing };
struct PipeSrv {
    HANDLE     h;
    OVERLAPPED ov;
    PipeState  state;
    wchar_t    req[kPipeReqChars];
    wchar_t    rsp[kPipeRspChars];
};
PipeSrv g_pipe;

bool CreateSa(const wchar_t* sddl, SECURITY_ATTRIBUTES& sa) {
    ZeroMemory(&sa, sizeof sa);
    sa.nLength = sizeof sa;
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr) != FALSE;
}

void PipeListen();

void PipeReset() {
    CancelWaitableTimer(g_tmPipe);
    if (g_pipe.h == INVALID_HANDLE_VALUE) return;
    if (g_pipe.state != PipeState::Off) {
        CancelIo(g_pipe.h);
        DWORD dummy = 0;
        GetOverlappedResult(g_pipe.h, &g_pipe.ov, &dummy, TRUE);
    }
    DisconnectNamedPipe(g_pipe.h);
    PipeListen();
}

void PipeListen() {
    ZeroMemory(&g_pipe.ov, sizeof g_pipe.ov);
    g_pipe.ov.hEvent = g_evPipe;
    ResetEvent(g_evPipe);
    g_pipe.state = PipeState::Listening;
    if (!ConnectNamedPipe(g_pipe.h, &g_pipe.ov)) {
        const DWORD e = GetLastError();
        if (e == ERROR_PIPE_CONNECTED) SetEvent(g_evPipe);
        else if (e != ERROR_IO_PENDING) {
            g_pipe.state = PipeState::Off;
            ArmTimer(g_tmPipe, kPipeIdleMs);   // spaeter erneut versuchen statt dauerhaft tot
        }
    }
}

void PipeStartRead() {
    ZeroMemory(&g_pipe.ov, sizeof g_pipe.ov);
    g_pipe.ov.hEvent = g_evPipe;
    ResetEvent(g_evPipe);
    g_pipe.state = PipeState::Reading;
    if (!ReadFile(g_pipe.h, g_pipe.req, (kPipeReqChars - 1) * sizeof(wchar_t), nullptr, &g_pipe.ov) &&
        GetLastError() != ERROR_IO_PENDING)
        PipeReset();
}

void PipeStartWrite() {
    ZeroMemory(&g_pipe.ov, sizeof g_pipe.ov);
    g_pipe.ov.hEvent = g_evPipe;
    ResetEvent(g_evPipe);
    g_pipe.state = PipeState::Writing;
    const DWORD bytes = static_cast<DWORD>(wcslen(g_pipe.rsp) * sizeof(wchar_t));
    if (!WriteFile(g_pipe.h, g_pipe.rsp, bytes, nullptr, &g_pipe.ov) && GetLastError() != ERROR_IO_PENDING)
        PipeReset();
}

// Benutzer der laufenden Pipe-Anfrage fuer das Protokoll: "DOMAENE\Benutzer", sonst die SID, sonst "?". Nie ein
// Grund, die Anfrage abzulehnen. Die Clients verbinden mit SECURITY_IDENTIFICATION: Das genuegt, um das Token zu
// lesen, und der Dienst kann damit nichts im Namen des Benutzers tun. Nur fuer Schaltbefehle, nicht fuer "status"
// (LookupAccountSid kann bei Domaenenkonten kurz dauern).
void PipeClientUser(wchar_t* out, size_t cap) {
    StrCopy(out, cap, L"?");
    if (g_pipe.h == INVALID_HANDLE_VALUE || !ImpersonateNamedPipeClient(g_pipe.h)) return;
    HANDLE tok = nullptr;
    const BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok);
    // Sofort zurueck zur eigenen Identitaet. Scheitert das, darf der Dienst-Thread keinesfalls als Benutzer
    // weiterlaufen: Prozess beenden (der SCM startet den Dienst neu).
    if (!RevertToSelf()) TerminateProcess(GetCurrentProcess(), ERROR_BAD_IMPERSONATION_LEVEL);
    if (!opened) return;
    alignas(8) BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD len = 0;
    const bool haveUser = GetTokenInformation(tok, TokenUser, buf, sizeof buf, &len) != FALSE;
    CloseHandle(tok);
    if (!haveUser) return;
    PSID sid = reinterpret_cast<TOKEN_USER*>(buf)->User.Sid;
    wchar_t name[128], dom[128];
    DWORD cn = static_cast<DWORD>(_countof(name)), cd = static_cast<DWORD>(_countof(dom));
    SID_NAME_USE use;
    if (LookupAccountSidW(nullptr, sid, name, &cn, dom, &cd, &use)) {
        if (dom[0]) FormatBuf(out, cap, L"%ls\\%ls", dom, name);
        else        StrCopy(out, cap, name);
        return;
    }
    LPWSTR s = nullptr;
    if (ConvertSidToStringSidW(sid, &s)) {
        StrCopy(out, cap, s);
        LocalFree(s);
    }
}

// Statusantwort: Tab-getrennte Zeilen (Format siehe common.cpp, ParseStatus).
void BuildStatus(SvcState& st, wchar_t* out, size_t cap) {
    out[0] = 0;
    const wchar_t* mode = st.pausedUntil ? kModePaused : st.manual ? kModeManual : kModeAuto;
    wchar_t f1[kDnsLen], f2[kDnsLen], f3[kDnsLen];
    // Eigene Puffer in voller Groesse: f1 (kDnsLen) wuerde Hinweise am Ende abschneiden (z. B. "Kein Fail-safe-Tunnel").
    wchar_t fErr[_countof(st.cfgErr)], fWhy[_countof(st.lastWhy)];
    Appendf(out, cap, L"V\t%u\nSEQ\t%llu\nVER\t%ls\nSVC\t%ls\t%llu\t%ls\n", kStatusProtoMajor, g_stateSeq, WGAS_VERSION_WSTR, mode,
            st.pausedUntil, st.manual ? st.manualTunnel : L"");
    SanitizeField(st.cfgErr, fErr, _countof(fErr));
    Appendf(out, cap, L"CFG\t%d\t%ls\n", st.cfgValid ? 1 : 0, fErr);
    Appendf(out, cap, L"OPT\t%u\t%d\t%d\t%ls\n", g_cfg.debounceMs, g_cfg.noNetworkOn ? 1 : 0, g_cfg.captiveWait ? 1 : 0,
            g_cfg.defaultTunnel >= 0 ? g_cfg.tunnels[g_cfg.defaultTunnel] : L"");
    // OPT2: eigene Zeile, damit aeltere Oberflaechen OPT unveraendert lesen
    Appendf(out, cap, L"OPT2\t%d\t%ls\n", g_cfg.healthCheck ? 1 : 0,
            g_cfg.fallbackTunnel >= 0 ? g_cfg.tunnels[g_cfg.fallbackTunnel] : L"");
    Appendf(out, cap, L"TARGET\t%ls\t%d\t%d\t%d\nCONN\t%d\n", st.lastTarget, st.lastDecision.captiveHold ? 1 : 0,
            st.lastDecision.failSafe ? 1 : 0, st.lastDecision.conflict ? 1 : 0, static_cast<int>(st.lastConn));
    // SNAP: Netzabfrage gelungen. PORTAL: Windows meldet Captive Portal. CAPTIVETO: Wartezeit abgelaufen.
    Appendf(out, cap, L"SNAP\t%d\nPORTAL\t%d\nCAPTIVETO\t%d\n", g_snap.ok ? 1 : 0, st.lastPortal ? 1 : 0,
            st.captive.expired ? 1 : 0);
    SanitizeField(st.lastWhy, fWhy, _countof(fWhy));
    Appendf(out, cap, L"WHY\t%ls\n", fWhy);
    // Portal-Anmeldung: Restsekunden (0 = aus); Ende-Zaehler und letzter Grund
    Appendf(out, cap, L"PLOGIN\t%d\nPLEND\t%u\t%d\n", PortalSecondsLeft(st), st.portalEndSeq, st.portalEndReason);
    // Tunnel-Ueberwachung: Ereigniszaehler, letztes Ereignis (HealthEvent) und betroffener Tunnel
    Appendf(out, cap, L"HEALTH\t%u\t%d\t%ls\n", st.healthSeq, st.healthEvent, st.healthEventTunnel);
    // Ersatztunnel aktiv (Soll-Tunnel in TARGET) und der ausgefallene Tunnel
    Appendf(out, cap, L"FALLBACK\t%d\t%ls\n", st.fallbackActive ? 1 : 0, st.fallbackActive ? st.fallbackFrom : L"");
    // Schutz vor Datenlecks: Sperre aktiv, Modus (0 aus, 1 beim Umschalten, 2 streng), Ereigniszaehler, Ereignis,
    // Sperre noetig, aber nicht setzbar (ausgefallen)
    Appendf(out, cap, L"GUARD\t%d\t%d\t%u\t%d\t%d\n", GuardFwActive() ? 1 : 0, static_cast<int>(g_cfg.leakMode), st.guardSeq,
            st.guardEvent, st.guardErrLogged ? 1 : 0);

    for (int i = 0; i < g_snap.n; ++i) {
        const IfInfo& f = g_snap.ifs[i];
        wchar_t mac[24] = L"", bssid[24] = L"";
        if (f.hasMac) MacToStr(f.gwMac, mac, _countof(mac));
        if (f.hasBssid) MacToStr(f.bssid, bssid, _countof(bssid));
        SanitizeField(f.alias, f1, _countof(f1));
        SanitizeField(f.hasSsid ? f.ssid : L"", f2, _countof(f2));
        SanitizeField(f.dnsSuffix, f3, _countof(f3));
        // WLAN-Name ohne gueltiges UTF-8: nur zur Anzeige, als eigenes letztes Feld. Das SSID-Feld bleibt leer,
        // damit auch aeltere Oberflaechen daraus keine Regel bauen.
        wchar_t lossy[kSsidLen] = L"";
        if (f.ssidLossy) SanitizeField(f.ssid, lossy, _countof(lossy));
        const int r = MatchRule(g_cfg, f);
        Appendf(out, cap, L"IF\t%d\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\n", static_cast<int>(f.kind), f1, mac, f3, f2,
                bssid, r >= 0 ? g_cfg.rules[r].name : L"", lossy);
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    // Dienstliste hoechstens alle kKnownMaxAgeMs neu lesen: Die Oberflaeche fragt alle 2 s, und EnumServicesStatusEx
    // ueber alle Dienste laeuft im einzigen Dienst-Thread. Schalten (ApplyTunnel, connect) liest immer frisch.
    const ULONGLONG nowMs = GetTickCount64();
    if (st.knownAt == 0 || nowMs - st.knownAt >= kKnownMaxAgeMs) {
        st.tunListOk = EnumTunnels(scm, &g_cfg, g_known);
        st.knownAt = nowMs;
    }
    Appendf(out, cap, L"TUNOK\t%d\n", st.tunListOk ? 1 : 0);   // Liste vollstaendig?
    for (int i = 0; i < g_known.n; ++i) {
        ULONG64 rx = 0, tx = 0;
        const TState s = scm ? QueryTunnel(scm, g_known.names[i]) : TState::Error;
        if (s == TState::Running) TunnelTraffic(g_known.names[i], rx, tx);
        Appendf(out, cap, L"TUN\t%ls\t%d\t%llu\t%llu\n", g_known.names[i], static_cast<int>(s), rx, tx);
    }
    if (scm) CloseServiceHandle(scm);

    if (st.cfgValid) {
        for (int i = 0; i < g_cfg.ruleCount; ++i) {
            const Rule& r = g_cfg.rules[i];
            wchar_t mac[24] = L"", bssid[24] = L"";
            if (r.hasMac) MacToStr(r.gwMac, mac, _countof(mac));
            if (r.hasBssid) MacToStr(r.bssid, bssid, _countof(bssid));
            SanitizeField(r.hasSsid ? r.ssid : L"", f2, _countof(f2));
            Appendf(out, cap, L"RULE\t%ls\t%d\t%ls\t%ls\t%ls\t%ls\t%ls\n", r.name, r.hasKind ? static_cast<int>(r.kind) : -1,
                    f2, bssid, mac, r.hasDns ? r.dnsSuffix : L"", r.tunnel == kNoTunnel ? L"none" : g_cfg.tunnels[r.tunnel]);
        }
    }
}

// Bearbeitet eine Anfrage. Erlaubt: status, connect <tunnel>, disconnect, auto, pause <min>, resume,
// portal start|stop.
void HandleRequest(SvcState& st, wchar_t* req, wchar_t* rsp, size_t cap) {
    wchar_t* p = req;
    const wchar_t* cmd = NextField(p);
    const wchar_t* arg = NextField(p);
    rsp[0] = 0;
    if (StrEq(cmd, L"status")) { BuildStatus(st, rsp, cap); return; }
    wchar_t who[260];   // fuer das Protokoll der Schaltbefehle
    PipeClientUser(who, _countof(who));

    if (StrEq(cmd, L"portal")) {
        if (StrEq(arg, L"start")) { PortalStart(st, NextField(p), who, rsp, cap); return; }
        if (StrEq(arg, L"stop")) {
            PortalEnd(st, kPortalEndCancel);   // nicht aktiv: nichts zu tun
            FormatBuf(rsp, cap, L"OK");
            return;
        }
        FormatBuf(rsp, cap, T(L"ERR\tUnbekannter Befehl."));
        return;
    }
    // Waehrend der Portal-Anmeldung keine anderen Schaltbefehle: der Tunnel muss aus bleiben.
    if (st.portalActive && (StrEq(cmd, L"connect") || StrEq(cmd, L"disconnect") || StrEq(cmd, L"auto") ||
                            StrEq(cmd, L"pause") || StrEq(cmd, L"resume"))) {
        FormatBuf(rsp, cap, T(L"ERR\tDie Portal-Anmeldung läuft noch. Bitte zuerst beenden."));
        return;
    }

    if (StrEq(cmd, L"connect") || StrEq(cmd, L"disconnect")) {
        const ULONGLONG t0 = GetTickCount64();
        const bool connect = StrEq(cmd, L"connect");
        if (connect) {
            SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
            EnumTunnels(scm, &g_cfg, g_known);
            if (scm) CloseServiceHandle(scm);
            if (!IsValidTunnelName(arg) || FindKnown(g_known, arg) < 0) {
                FormatBuf(rsp, cap, T(L"ERR\tUnbekannter Tunnel."));
                return;
            }
        }
        FallbackClear(st);
        st.manual = true;
        st.manualFp = st.lastFp;
        st.manualFpPending = !st.lastFpValid;
        StrCopy(st.manualTunnel, kNameLen, connect ? arg : L"");
        StrCopy(st.lastTarget, kNameLen, st.manualTunnel);
        if (connect) Log(EVENTLOG_INFORMATION_TYPE, T(L"Manuell verbunden: «%ls» (gilt bis zum nächsten Netzwechsel). Benutzer: %ls"),
                         st.manualTunnel, who);
        else         Log(EVENTLOG_INFORMATION_TYPE, T(L"Manuell getrennt (gilt bis zum nächsten Netzwechsel). Benutzer: %ls"), who);
        CancelWaitableTimer(g_tmCaptive);
        // Trennen hebt die Sperre auf; Verbinden sperrt im fremden Netz, bis der Tunnel laeuft (switching).
        GuardBefore(st, st.manualTunnel, st.lastDecision.tunnel >= 0, st.lastFp);
        const DWORD e = ApplyTunnel(st, st.manualTunnel, T(L"(manuell)"), t0);
        GuardAfter(st);
        if (e == NO_ERROR) HealthFollow(st, st.manualTunnel, true);
        else HealthStop(st);
        // Unvollstaendige Dienstliste: geschaltet ist trotzdem (OK), aber spaeter erneut, damit auch nicht gelistete
        // Tunnel sicher aus sind (Evaluate wendet die manuelle Wahl wieder an).
        if (e == NO_ERROR && !st.tunListOk && st.retryStage < 3) {
            ArmTimer(g_tmRetry, kRetryMs[st.retryStage]);
            ++st.retryStage;
        }
        if (e == NO_ERROR) FormatBuf(rsp, cap, L"OK");
        else SwitchErrorText(e, rsp, cap);
        PulseState();
        return;
    }
    if (StrEq(cmd, L"auto")) {
        Log(EVENTLOG_INFORMATION_TYPE, T(L"Zurück zur Automatik. Benutzer: %ls"), who);
        FallbackClear(st);
        st.manual = false;
        if (!st.pausedUntil) Evaluate(st, false);
        else PulseState();
        FormatBuf(rsp, cap, L"OK");
        return;
    }
    if (StrEq(cmd, L"pause") || StrEq(cmd, L"resume")) {
        unsigned minutes = 0;
        if (StrEq(cmd, L"pause") && (!ParseUInt(arg, minutes) || minutes > 1440)) {
            FormatBuf(rsp, cap, T(L"ERR\tMinuten 0..1440."));
            return;
        }
        if (!SetPause(st, minutes, who)) {
            const DWORD pe = GetLastError();
            wchar_t sys[256];
            SysMessage(pe, sys, _countof(sys));
            FormatBuf(rsp, cap, T(L"ERR\tPause konnte nicht gesetzt werden: %ls (Fehler %lu). Bitte erneut versuchen."), sys[0] ? sys : L"-", pe);
            return;
        }
        // Genau ein Zustandssignal je Anfrage (Evaluate signalisiert selbst).
        if (!st.pausedUntil) {
            st.manual = false;   // Automatik fortsetzen hebt auch eine manuelle Wahl auf
            Evaluate(st, false);
        } else {
            PulseState();
        }
        FormatBuf(rsp, cap, L"OK");
        return;
    }
    FormatBuf(rsp, cap, T(L"ERR\tUnbekannter Befehl."));
}

void PipeOnEvent(SvcState& st) {
    DWORD n = 0;
    const BOOL ok = GetOverlappedResult(g_pipe.h, &g_pipe.ov, &n, FALSE);
    switch (g_pipe.state) {
    case PipeState::Listening:
        if (!ok && GetLastError() != ERROR_PIPE_CONNECTED) { PipeReset(); return; }
        ArmTimer(g_tmPipe, kPipeIdleMs);
        PipeStartRead();
        return;
    case PipeState::Reading:
        if (!ok) { PipeReset(); return; }   // Client hat geschlossen, Nachricht zu gross, ...
        g_pipe.req[n / sizeof(wchar_t)] = 0;
        HandleRequest(st, g_pipe.req, g_pipe.rsp, _countof(g_pipe.rsp));
        ArmTimer(g_tmPipe, kPipeIdleMs);
        PipeStartWrite();
        return;
    case PipeState::Writing:
        PipeReset();                         // eine Transaktion pro Verbindung (verhindert Blockieren)
        return;
    default:
        return;
    }
}

bool PipeCreate() {
    // Lokal, nur SYSTEM, Administratoren und interaktive Benutzer; Netzwerkanmeldungen verweigert.
    SECURITY_ATTRIBUTES sa;
    if (!CreateSa(L"D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)", sa)) return false;
    g_pipe.h = CreateNamedPipeW(kPipeName, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
                                kPipeRspChars * sizeof(wchar_t), kPipeReqChars * sizeof(wchar_t), 0, &sa);
    const DWORD err = g_pipe.h == INVALID_HANDLE_VALUE ? GetLastError() : NO_ERROR;
    LocalFree(sa.lpSecurityDescriptor);
    if (g_pipe.h == INVALID_HANDLE_VALUE) { SetLastError(err); return false; }
    PipeListen();
    return true;
}

// Prozess-ID des Servers einer fremden Pipe gleichen Namens (0 = unbekannt). Verbindet anonym
// (SECURITY_ANONYMOUS): Der fremde Server kann den Dienst so weder imitieren noch identifizieren.
DWORD PipeSquatterPid() {
    const DWORD access[2] = { GENERIC_READ, FILE_READ_ATTRIBUTES };
    for (DWORD a : access) {
        HANDLE h = CreateFileW(kPipeName, a, 0, nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        ULONG pid = 0;
        if (!GetNamedPipeServerProcessId(h, &pid)) pid = 0;
        CloseHandle(h);
        if (pid) return pid;
    }
    return 0;
}

// Legt die Pipe an. Scheitert das (z. B. belegt ein anderer Prozess den Namen schon), einmal protokollieren und
// alle kPipeRetryMs erneut versuchen (g_tmPipe), bis es gelingt - sonst bliebe die Oberflaeche bis zum
// naechsten Dienststart ohne Verbindung.
bool g_pipeErrLogged;
void PipeTryCreate() {
    if (PipeCreate()) {
        if (g_pipeErrLogged) Log(EVENTLOG_INFORMATION_TYPE, T(L"Status-Pipe jetzt verfügbar."));
        g_pipeErrLogged = false;
        return;
    }
    const DWORD e = GetLastError();
    if (!g_pipeErrLogged) {
        const DWORD pid = PipeSquatterPid();
        if (pid)
            Log(EVENTLOG_WARNING_TYPE, T(L"Status-Pipe ist von Prozess %lu belegt (Fehler %lu); Oberfläche ohne Verbindung. Neuer Versuch alle 10 s."),
                pid, e);
        else
            Log(EVENTLOG_WARNING_TYPE, T(L"Status-Pipe nicht verfügbar (Fehler %lu); Oberfläche ohne Verbindung. Neuer Versuch alle 10 s."), e);
        g_pipeErrLogged = true;
    }
    ArmTimer(g_tmPipe, kPipeRetryMs);
}

// =====================================================================================
// Dienst: Rahmen
// =====================================================================================

// Kein GetIfEntry2 im IP-Helper-Callback (MSDN-Deadlock-Risiko): nur atomaren LUID-Cache pruefen.
bool IsWireGuardLuid(const NET_LUID& luid) {
    const LONG64 v = static_cast<LONG64>(luid.Value);
    if (v != 0) {
        for (int i = 0; i < kMaxKnown; ++i)
            if (g_wgLuids[i].Load() == v) return true;
    }
    return luid.Info.IfType == IF_TYPE_PROP_VIRTUAL && g_applyingTunnel.Load() != 0;
}

// Setzt ein Ereignis, solange der Dienst nicht beendet wird (Pruefung und SetEvent unter einer Sperre).
void SignalUnlessStopping(HANDLE* ev) {
    AcquireSRWLockShared(&g_stopLock);
    if (!g_stopping && *ev) SetEvent(*ev);
    ReleaseSRWLockShared(&g_stopLock);
}

// Benachrichtigungen laufen auf Threads des Systems: nur filtern und Ereignis setzen.
VOID WINAPI OnIpInterface(PVOID, PMIB_IPINTERFACE_ROW row, MIB_NOTIFICATION_TYPE) {
    if (row && IsWireGuardLuid(row->InterfaceLuid)) return;    // keine Rueckkopplung
    SignalUnlessStopping(&g_evNet);
}

VOID WINAPI OnUnicastAddress(PVOID, PMIB_UNICASTIPADDRESS_ROW row, MIB_NOTIFICATION_TYPE) {
    if (row) {
        if (row->SuffixOrigin == IpSuffixOriginRandom) return;   // temporaere IPv6-Adressen
        if (IsWireGuardLuid(row->InterfaceLuid)) return;
    }
    SignalUnlessStopping(&g_evNet);
}

VOID WINAPI OnConnectivityHint(PVOID, NL_NETWORK_CONNECTIVITY_HINT) {
    SignalUnlessStopping(&g_evNet);
}

DWORD WINAPI CtrlHandler(DWORD ctrl, DWORD type, LPVOID, LPVOID) {
    DWORD rc = NO_ERROR;
    AcquireSRWLockShared(&g_stopLock);
    if (!g_stopping) {
        switch (ctrl) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            // Sofort STOP_PENDING melden: Sonst sieht ein Aufrufer (z. B. wgas update) noch RUNNING, solange der
            // Hauptthread beschaeftigt ist, und haelt den Stopp faelschlich fuer gescheitert. Wartehinweis: Der
            // Hauptthread kann noch einen Schaltvorgang beenden (bis kSwitchBudgetMs), ohne den Checkpoint zu erhoehen.
            if (g_evStop) {
                SetSvcStatus(SERVICE_STOP_PENDING, NO_ERROR, kSvcWaitMs);
                SetEvent(g_evStop);
            }
            break;
        case SERVICE_CONTROL_INTERROGATE:
            break;
        case SERVICE_CONTROL_POWEREVENT:
            if (type == PBT_APMRESUMEAUTOMATIC && g_evNet) SetEvent(g_evNet);              // einmal neu bewerten
            else if (type == PBT_APMSUSPEND && g_tmDebounce) CancelWaitableTimer(g_tmDebounce); // im Standby nichts tun
            break;
        case kCtrlReload:
            if (g_evReload) SetEvent(g_evReload);
            break;
        default:
            rc = ERROR_CALL_NOT_IMPLEMENTED;
            break;
        }
    }
    ReleaseSRWLockShared(&g_stopLock);
    return rc;
}

void CloseServiceHandles() {
    HANDLE* all[] = { &g_evStop, &g_evNet, &g_evReload, &g_evPipe, &g_tmDebounce, &g_tmRetry, &g_tmPause,
                      &g_tmCaptive, &g_tmPortal, &g_tmHealth, &g_tmGuard, &g_tmPipe, &g_stateEv[0], &g_stateEv[1] };
    for (HANDLE* h : all) {
        if (*h) { CloseHandle(*h); *h = nullptr; }
    }
}

// Beendet den Dienst geordnet: g_stopping exklusiv setzen -> Rueckrufe abmelden
// (CancelMibChangeNotify2 wartet laufende ab) -> SERVICE_STOPPED -> Handles schliessen.
// exitCode != NO_ERROR loest die Wiederherstellungsaktion des SCM aus.
void ShutdownService(DWORD exitCode, HANDLE hIf, HANDLE hAddr, HANDLE hHint, bool wasRunning) {
    AcquireSRWLockExclusive(&g_stopLock);
    g_stopping = true;
    ReleaseSRWLockExclusive(&g_stopLock);
    SetSvcStatus(SERVICE_STOP_PENDING, NO_ERROR, 3000);
    if (hIf)   CancelMibChangeNotify2(hIf);
    if (hAddr) CancelMibChangeNotify2(hAddr);
    if (hHint) CancelMibChangeNotify2(hHint);
    if (g_pipe.h != INVALID_HANDLE_VALUE) { CancelIo(g_pipe.h); CloseHandle(g_pipe.h); g_pipe.h = INVALID_HANDLE_VALUE; }
    if (PortalFwActive()) {   // Portal-Anmeldung: Filter weg (die dynamische Sitzung raeumte sie ohnehin ab)
        PortalFwStop();
        g_st.portalActive = false;
        Log(EVENTLOG_INFORMATION_TYPE, T(L"Portal-Anmeldung beendet, weil der Dienst beendet wird. Firewall-Regeln entfernt."));
    }
    if (GuardFwActive()) {    // Schutz vor Datenlecks: ebenso (dynamische Sitzung), hier ausdruecklich
        GuardFwStop();
        Log(EVENTLOG_INFORMATION_TYPE, T(L"Schutz vor Datenlecks: Sperre aufgehoben, weil der Dienst beendet wird."));
    }
    if (wasRunning) {
        PulseState();
        Log(EVENTLOG_INFORMATION_TYPE, T(L"WG-AutoSwitch beendet."));
    }
    SetSvcStatus(SERVICE_STOPPED, exitCode);
    CloseServiceHandles();
}

VOID WINAPI ServiceMain(DWORD, LPWSTR*) {
    AcquireSRWLockExclusive(&g_stopLock);
    g_stopping = false;
    ReleaseSRWLockExclusive(&g_stopLock);
    g_pipe.h = INVALID_HANDLE_VALUE;
    g_ssh = RegisterServiceCtrlHandlerExW(kSvcName, CtrlHandler, nullptr);
    if (!g_ssh) return;
    SetSvcStatus(SERVICE_START_PENDING, NO_ERROR, 5000);
    InitLanguage(true);   // Ereignisprotokoll in der Systemsprache
    EnterLowPowerMode();

    if (!InitPaths()) {
        Log(EVENTLOG_ERROR_TYPE, T(L"Dienst kann nicht starten: %ls (Fehler %lu)."), T(L"Programmpfade"), ERROR_ENVVAR_NOT_FOUND);
        ShutdownService(ERROR_ENVVAR_NOT_FOUND, nullptr, nullptr, nullptr, false);
        return;
    }
    // Ohne Ereignisse/Zeitgeber/Zustandssignal ist der Dienst nutzlos -> Start abbrechen (echter Fehlercode).
    DWORD startErr = NO_ERROR;
    auto need = [&startErr](HANDLE h) {
        if (!h && startErr == NO_ERROR) {
            startErr = GetLastError();
            if (startErr == NO_ERROR) startErr = ERROR_NOT_ENOUGH_MEMORY;
        }
        return h;
    };
    g_evStop     = need(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    g_evNet      = need(CreateEventW(nullptr, FALSE, FALSE, nullptr));
    g_evReload   = need(CreateEventW(nullptr, FALSE, FALSE, nullptr));
    g_evPipe     = need(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    g_tmDebounce = need(CreateWaitableTimerW(nullptr, FALSE, nullptr));
    g_tmRetry    = need(CreateWaitableTimerW(nullptr, FALSE, nullptr));
    g_tmPause    = need(CreateWaitableTimerW(nullptr, FALSE, nullptr));
    g_tmCaptive  = need(CreateWaitableTimerW(nullptr, FALSE, nullptr));
    g_tmPortal   = need(CreateWaitableTimerW(nullptr, FALSE, nullptr));
    g_tmHealth   = need(CreateWaitableTimerW(nullptr, FALSE, nullptr));
    g_tmGuard    = need(CreateWaitableTimerW(nullptr, FALSE, nullptr));
    g_tmPipe     = need(CreateWaitableTimerW(nullptr, FALSE, nullptr));
    if (startErr == NO_ERROR) {
        // Zustandssignal fuer die Oberflaeche. Auch das Dienstkonto selbst bekommt Zugriff
        // (NT SERVICE\WgAutoSwitch ist weder SY noch BA): Haelt die Oberflaeche die Ereignisse ueber einen
        // Neustart des Dienstes offen, oeffnet der neue Dienst die bestehenden Objekte. Nur ein Komfort:
        // Ein Fehler hier (z. B. Objekte einer aelteren Version ohne diesen Eintrag) haelt den Dienst nicht auf.
        DWORD evErr = ERROR_INVALID_PARAMETER;
        SECURITY_ATTRIBUTES sa;
        wchar_t svcSid[128], evSddl[320];
        if (GetServiceSidString(svcSid, _countof(svcSid)) &&
            FormatExact(evSddl, _countof(evSddl), L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%ls)(A;;0x00100000;;;IU)", svcSid) &&
            CreateSa(evSddl, sa)) {   // IU: nur SYNCHRONIZE
            g_stateSeq = 0;
            g_stateEv[0] = CreateEventW(&sa, TRUE, TRUE, kStateEvent);    // seq=0 gesetzt
            if (!g_stateEv[0]) evErr = GetLastError();
            g_stateEv[1] = CreateEventW(&sa, TRUE, FALSE, kStateEvent1);  // seq=1 frei
            if (!g_stateEv[1]) evErr = GetLastError();
            LocalFree(sa.lpSecurityDescriptor);
            // Bestehende Objekte (Oberflaeche haelt sie noch offen) behalten ihren alten Zustand.
            if (g_stateEv[0]) SetEvent(g_stateEv[0]);
            if (g_stateEv[1]) ResetEvent(g_stateEv[1]);
        } else if (GetLastError() != NO_ERROR) {
            evErr = GetLastError();
        }
        if (!g_stateEv[0] || !g_stateEv[1]) {
            for (HANDLE& h : g_stateEv) {
                if (h) CloseHandle(h);
                h = nullptr;
            }
            Log(EVENTLOG_WARNING_TYPE, T(L"Zustandssignal für die Oberfläche nicht verfügbar (Fehler %lu); sie zeigt Änderungen etwas später an."), evErr);
        }
    }
    if (startErr != NO_ERROR) {
        Log(EVENTLOG_ERROR_TYPE, T(L"Dienst kann nicht starten: %ls (Fehler %lu)."), T(L"Ereignisse und Zeitgeber"), startErr);
        ShutdownService(startErr, nullptr, nullptr, nullptr, false);
        return;
    }

    SvcState& st = g_st;
    ZeroBytes(&st, sizeof st);
    st.tunListOk = true;
    LoadState(st);

    g_pipeErrLogged = false;
    PipeTryCreate();

    HANDLE hIf = nullptr, hAddr = nullptr, hHint = nullptr;
    const DWORD e1 = NotifyIpInterfaceChange(AF_UNSPEC, OnIpInterface, nullptr, FALSE, &hIf);
    const DWORD e2 = NotifyUnicastIpAddressChange(AF_UNSPEC, OnUnicastAddress, nullptr, FALSE, &hAddr);
    const DWORD e3 = NotifyNetworkConnectivityHintChange(OnConnectivityHint, nullptr, FALSE, &hHint);
    if (e1 != NO_ERROR || e2 != NO_ERROR || e3 != NO_ERROR) {
        // Ohne Netz-Benachrichtigungen bliebe der Tunnel bei jedem Netzwechsel im alten Zustand.
        Log(EVENTLOG_ERROR_TYPE, T(L"Netzwerk-Benachrichtigungen unvollständig (%lu/%lu/%lu)."), e1, e2, e3);
        ShutdownService(e1 != NO_ERROR ? e1 : e2 != NO_ERROR ? e2 : e3, hIf, hAddr, hHint, false);
        return;
    }

    SetSvcStatus(SERVICE_RUNNING);
    Log(EVENTLOG_INFORMATION_TYPE, T(L"WG-AutoSwitch gestartet. Regeln: %d, Standardtunnel «%ls»."),
        g_cfg.ruleCount, TunnelLabel(g_cfg, g_cfg.defaultTunnel));
    Evaluate(st, false);

    // Pipe-Handles immer mitwarten: ohne Pipe bleibt g_evPipe frei, und g_tmPipe weckt fuer den naechsten Versuch.
    HANDLE hs[12] = { g_evStop, g_evNet, g_evReload, g_tmDebounce, g_tmRetry, g_tmPause, g_tmCaptive, g_tmPortal,
                      g_tmHealth, g_tmGuard, g_evPipe, g_tmPipe };
    const DWORD count = _countof(hs);
    DWORD exitCode = NO_ERROR;
    bool run = true;
    while (run) {
        // Einziger Wartepunkt: ohne Timeout -> keine Weckungen im Leerlauf.
        const DWORD w = WaitForMultipleObjects(count, hs, FALSE, INFINITE);
        switch (w) {
        case WAIT_OBJECT_0 + 0: run = false; break;                                   // Stopp
        case WAIT_OBJECT_0 + 1:                                                       // entprellen
            if (!st.pausedUntil) {
                if (!st.switchT0) st.switchT0 = GetTickCount64();   // Beginn fuer die Schaltdauer im Protokoll
                GuardPreCheck(st);   // schon vor der Entprellung sperren, wenn gleich ein Tunnel startet
                if (!ArmTimer(g_tmDebounce, g_cfg.debounceMs)) Evaluate(st, false);
            }
            break;
        case WAIT_OBJECT_0 + 2:                                                       // SCM-Reload
            LoadState(st);   // Fehler protokolliert LoadState selbst
            st.knownAt = 0;  // Tunnel der neuen Konfiguration in die Liste aufnehmen
            if (st.cfgValid)
                Log(EVENTLOG_INFORMATION_TYPE, T(L"Konfiguration neu geladen. Regeln: %d, Standardtunnel «%ls»."),
                    g_cfg.ruleCount, TunnelLabel(g_cfg, g_cfg.defaultTunnel));
            st.manual = false;   // neue Regeln/Konfiguration direkt anwenden
            FallbackClear(st);
            CancelWaitableTimer(g_tmDebounce);
            if (!st.pausedUntil) Evaluate(st, false);   // Evaluate gleicht auch die Sperre an (neuer Modus)
            else { GuardSync(st); PulseState(); }
            break;
        case WAIT_OBJECT_0 + 3: if (!st.pausedUntil) Evaluate(st, false); break;     // Ruhe erreicht
        case WAIT_OBJECT_0 + 4: if (!st.pausedUntil) Evaluate(st, true); break;      // Wiederholung
        case WAIT_OBJECT_0 + 5:                                                       // Pause vorbei
            st.pausedUntil = 0;
            st.manual = false;
            Log(EVENTLOG_INFORMATION_TYPE, T(L"Pause beendet."));
            Evaluate(st, false);
            break;
        case WAIT_OBJECT_0 + 6: if (!st.pausedUntil) Evaluate(st, false); break;     // Captive-Wartezeit vorbei
        case WAIT_OBJECT_0 + 7: PortalTick(st); break;                                // Portal-Anmeldung: Probe/Zeitlimit
        case WAIT_OBJECT_0 + 8: HealthTick(st); break;                                // Tunnel-Ueberwachung
        case WAIT_OBJECT_0 + 9: GuardTimer(st); break;                                // Schutz vor Datenlecks
        case WAIT_OBJECT_0 + 10: PipeOnEvent(st); break;                              // Pipe
        case WAIT_OBJECT_0 + 11:                                                      // Pipe-Zeitlimit bzw. neuer Versuch
            if (g_pipe.h == INVALID_HANDLE_VALUE) PipeTryCreate();
            else PipeReset();
            break;
        default:   // WAIT_FAILED: mit echtem Fehlercode enden, damit der SCM neu startet
            exitCode = GetLastError();
            if (exitCode == NO_ERROR) exitCode = ERROR_INVALID_HANDLE;
            Log(EVENTLOG_ERROR_TYPE, T(L"Dienst kann nicht weiterlaufen: %ls (Fehler %lu)."), L"WaitForMultipleObjects", exitCode);
            run = false;
            break;
        }
    }
    ShutdownService(exitCode, hIf, hAddr, hHint, true);
}

int RunService() {
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kSvcName), ServiceMain },
        { nullptr, nullptr },
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        PrintError(T(L"«wgas service» wird nur vom Dienststeuerungs-Manager gestartet"), GetLastError());
        return 1;
    }
    return 0;
}

// =====================================================================================
// CLI-Helfer
// =====================================================================================

bool RequireAdmin() {
    if (IsElevatedAdmin()) return true;
    Err(T(L"Dieser Befehl braucht eine Eingabeaufforderung «Als Administrator ausführen».\n"));
    return false;
}

// Serialisiert aendernde Admin-Befehle systemweit. Nur SYSTEM und Administratoren duerfen das
// Objekt oeffnen; Standardbenutzer koennen im Global-Namensraum ohnehin keine Objekte vorab anlegen.
// nullptr = nicht erhalten (Meldung ist ausgegeben).
HANDLE AcquireAdminLock() {
    SECURITY_ATTRIBUTES sa;
    if (!CreateSa(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", sa)) {
        PrintError(T(L"Sperre für Admin-Aktionen"), GetLastError());
        return nullptr;
    }
    HANDLE h = CreateMutexW(&sa, FALSE, kAdminMutex);
    const DWORD ce = h ? NO_ERROR : GetLastError();
    LocalFree(sa.lpSecurityDescriptor);
    if (!h) { PrintError(T(L"Sperre für Admin-Aktionen"), ce); return nullptr; }
    const DWORD w = WaitForSingleObject(h, kAdminLockMs);
    if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED) return h;   // ABANDONED: Vorgaenger abgestuerzt
    const DWORD we = GetLastError();
    CloseHandle(h);
    if (w == WAIT_TIMEOUT)
        Err(T(L"Fehler: Eine andere Admin-Aktion von WG-AutoSwitch läuft noch. Bitte warten und erneut versuchen.\n"));
    else
        PrintError(T(L"Sperre für Admin-Aktionen"), we);
    return nullptr;
}

DWORD SendControl(DWORD code) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return GetLastError();
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_USER_DEFINED_CONTROL);
    DWORD e = NO_ERROR;
    if (!svc) e = GetLastError();
    else {
        SERVICE_STATUS ss;
        if (!ControlService(svc, code, &ss)) e = GetLastError();
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return e;
}

// false nur bei einem echten Fehler (Dienst nicht installiert/gestartet ist nur ein Hinweis).
bool NotifyService() {
    const DWORD e = SendControl(kCtrlReload);
    if (e == NO_ERROR) Out(T(L"Dienst hat die Änderung übernommen.\n"));
    else if (e == ERROR_SERVICE_NOT_ACTIVE) Out(T(L"Hinweis: Dienst läuft nicht («sc start WgAutoSwitch»).\n"));
    else if (e == ERROR_SERVICE_DOES_NOT_EXIST) Out(T(L"Hinweis: Dienst ist noch nicht installiert («wgas install»).\n"));
    else { PrintError(T(L"Dienst benachrichtigen"), e); return false; }
    return true;
}

DWORD RunWireGuard(const wchar_t* verb, const wchar_t* arg) {
    if (!FileExists(g_paths.wgExe)) return ERROR_FILE_NOT_FOUND;
    wchar_t cmd[MAX_PATH * 2 + 64];
    if (!FormatExact(cmd, _countof(cmd), L"\"%ls\" %ls \"%ls\"", g_paths.wgExe, verb, arg)) return ERROR_FILENAME_EXCED_RANGE;
    return RunProcessWait(g_paths.wgExe, cmd, 60000, false);
}

// Dienst-ACL des Tunnel-Dienstes um Start/Stop/Status fuer NT SERVICE\WgAutoSwitch ergaenzen.
bool GrantServiceControl(SC_HANDLE svc, const wchar_t* sid) {
    PSID psid = nullptr;
    if (!ConvertStringSidToSidW(sid, &psid)) return false;
    DWORD need = 0;
    BYTE probe[8];
    QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, probe, 0, &need);
    HANDLE heap = GetProcessHeap();
    PSECURITY_DESCRIPTOR sd = need ? HeapAlloc(heap, 0, need) : nullptr;
    bool ok = false;
    if (sd && QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd, need, &need)) {
        BOOL present = FALSE, defaulted = FALSE;
        PACL oldDacl = nullptr;
        if (GetSecurityDescriptorDacl(sd, &present, &oldDacl, &defaulted)) {
            EXPLICIT_ACCESSW ea;
            ZeroMemory(&ea, sizeof ea);
            ea.grfAccessPermissions = SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS;
            ea.grfAccessMode = GRANT_ACCESS;
            ea.grfInheritance = NO_INHERITANCE;
            ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
            ea.Trustee.ptstrName = static_cast<LPWSTR>(psid);
            PACL newDacl = nullptr;
            if (SetEntriesInAclW(1, &ea, present ? oldDacl : nullptr, &newDacl) == ERROR_SUCCESS) {
                SECURITY_DESCRIPTOR nsd;
                if (InitializeSecurityDescriptor(&nsd, SECURITY_DESCRIPTOR_REVISION) &&
                    SetSecurityDescriptorDacl(&nsd, TRUE, newDacl, FALSE)) {
                    ok = SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, &nsd) != FALSE;
                }
                LocalFree(newDacl);
            }
        }
    }
    if (sd) HeapFree(heap, 0, sd);
    LocalFree(psid);
    return ok;
}

// Tunnel-Dienst vorbereiten: Starttyp "Manuell" + Rechte fuer unseren Dienst.
bool PrepareTunnelService(SC_HANDLE scm, const wchar_t* tunnel, const wchar_t* svcSid) {
    wchar_t name[64];
    TunnelSvcName(tunnel, name, _countof(name));
    SC_HANDLE h = OpenServiceW(scm, name, READ_CONTROL | WRITE_DAC | SERVICE_CHANGE_CONFIG);
    if (!h) return false;
    bool ok = ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
                                   nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != FALSE;
    if (svcSid && svcSid[0]) ok = GrantServiceControl(h, svcSid) && ok;
    CloseServiceHandle(h);
    return ok;
}

// Alle installierten WireGuard-Tunnel vorbereiten. Fehler werden als Warnung gemeldet (false).
bool PrepareAllTunnels(const wchar_t* svcSid) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        Warn(T(L"WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), T(L"Dienststeuerung öffnen"), GetLastError());
        return false;
    }
    static Config cfg;
    wchar_t err[512];
    const bool cfgOk = LoadConfig(g_paths.cfg, cfg, err, _countof(err));
    bool ok = EnumTunnels(scm, cfgOk ? &cfg : nullptr, g_known);
    if (!ok) {
        const DWORD e = GetLastError();
        Warn(T(L"WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), T(L"Tunnel-Dienste auflisten"), e ? e : ERROR_NOT_ENOUGH_MEMORY);
    }
    for (int i = 0; i < g_known.n; ++i) {
        if (QueryTunnel(scm, g_known.names[i]) != TState::Missing && !PrepareTunnelService(scm, g_known.names[i], svcSid)) {
            Warn(T(L"WARNUNG: Rechte für «%ls» nicht vollständig gesetzt (erst «wgas install»?).\n"), g_known.names[i]);
            ok = false;
        }
    }
    CloseServiceHandle(scm);
    return ok;
}

// Vorlage fuer "wgas install" (Schluessel fuer T(): Kommentare in der Sprache des Installierenden).
// Inhalt wie config.example.ini, Regeln aber nur als auskommentiertes Beispiel.
constexpr wchar_t kExampleConfig[] =
    L"; WG-AutoSwitch - Konfiguration\r\n"
    L"; Am einfachsten in der Oberflaeche wgas-gui.exe bearbeiten (Seiten \"Regeln\" und \"Verhalten\").\r\n"
    L"; Von Hand: als UTF-16 LE speichern (Editor: Speichern unter > Codierung \"UTF-16 LE\"),\r\n"
    L";   sonst passen SSIDs mit Umlauten nicht. Danach: wgas reload (als Administrator)\r\n"
    L"\r\n"
    L"[general]\r\n"
    L"default_tunnel = wg-home      ; Tunnel fuer alle unbekannten Netze (und Fail-safe)\r\n"
    L"debounce_ms = 2500            ; Ruhezeit nach dem letzten Netzereignis\r\n"
    L"no_network = off              ; off = ohne Netz Tunnel aus (spart Akku)\r\n"
    L"captive_portal = ignore       ; ignore = Tunnel bleibt auch bei Captive Portal an (empfohlen);\r\n"
    L"                              ;   zum Anmelden: Tray > \"Im Portal anmelden\" (max. 5 Min. nur der Browser im Netz)\r\n"
    L"                              ; wait = bei Hotel-/Zug-Anmeldeseite Tunnel aus, hoechstens 5 Minuten lang\r\n"
    L";health_check = on            ; on = toten Tunnel erkennen (30 s nichts empfangen, obwohl gesendet wird)\r\n"
    L"                              ;   und neu starten; off = keine Ueberwachung\r\n"
    L";fallback_tunnel = wg-backup  ; optional: Ersatztunnel, wenn der Tunnel nach 2 Neustarts weiter ausfaellt\r\n"
    L"                              ;   (gilt bis zum naechsten Netzwechsel)\r\n"
    L";leak_protection = switching  ; Schutz vor Datenlecks in fremden Netzen (Tunnel-Netzen):\r\n"
    L"                              ;   switching = beim Umschalten alles ausser dem Tunnel sperren, bis er laeuft\r\n"
    L"                              ;   (hoechstens 30 s); strict = immer nur der Tunnel; off = keine Sperre\r\n"
    L"\r\n"
    L"; Regeln: Die erste passende Regel gewinnt; alle angegebenen Merkmale muessen passen.\r\n"
    L"; tunnel = none (kein Tunnel) verlangt gateway_mac UND dns_suffix, ssid oder bssid.\r\n"
    L"; Einfacher: Seite \"Regeln\" > \"Aus aktuellem Netz\", dann \"Uebernehmen\". Werte des aktuellen Netzes: wgas check\r\n"
    L";[network.home-lan]\r\n"
    L";type = ethernet\r\n"
    L";gateway_mac = 00:11:22:33:44:55\r\n"
    L";dns_suffix = home.lan\r\n"
    L";tunnel = none\r\n";

void PrintSnapshot(const Config* c, const Snapshot& s, Connectivity conn) {
    if (!s.ok) { Out(T(L"  Netzwerkzustand nicht lesbar.\n")); return; }
    if (s.n == 0) Out(T(L"  Keine verbundene Schnittstelle mit Gateway.\n"));
    for (int i = 0; i < s.n; ++i) {
        const IfInfo& f = s.ifs[i];
        wchar_t mac[24];
        Out(L"  [%ls] %ls\n", KindName(f.kind), f.alias);
        MacToStr(f.gwMac, mac, _countof(mac));
        Out(T(L"      Gateway-MAC : %ls\n"), f.hasMac ? mac : T(L"(nicht ermittelbar)"));
        Out(T(L"      DNS-Suffix  : %ls\n"), f.dnsSuffix[0] ? f.dnsSuffix : T(L"(keines)"));
        if (f.kind == IfKind::Wifi) {
            if (f.ssidLossy)
                Out(T(L"      SSID        : %ls (kein gültiges UTF-8 – für Regeln nicht verwendbar)\n"), f.ssid);
            else
                Out(L"      SSID        : %ls\n", f.hasSsid ? f.ssid : T(L"(nicht lesbar – Standortdienste?)"));
            MacToStr(f.bssid, mac, _countof(mac));
            Out(L"      BSSID       : %ls\n", f.hasBssid ? mac : T(L"(nicht lesbar)"));
        }
        if (c) {
            const int r = MatchRule(*c, f);
            if (r >= 0) Out(T(L"      Regel       : network.%ls -> %ls\n"), c->rules[r].name, TunnelLabel(*c, c->rules[r].tunnel));
            else        Out(T(L"      Regel       : keine passende -> Standard %ls\n"), TunnelLabel(*c, c->defaultTunnel));
        }
    }
    Out(T(L"  Konnektivität: %ls\n"), ConnName(conn));
}

void PrintSuggestions(const Config* c, const Snapshot& s) {
    int k = 0;
    for (int i = 0; i < s.n; ++i) {
        const IfInfo& f = s.ifs[i];
        if (c && MatchRule(*c, f) >= 0) continue;
        if (k++ == 0) Out(T(L"\nVorschlag für config.ini (Name anpassen; tunnel = none oder ein Tunnelname):\n"));
        Out(L"\n[network.net-%d]\ntype = %ls\n", k, KindKey(f.kind));   // neutraler Name in jeder Sprache
        if (f.hasSsid) Out(L"ssid = %ls\n", f.ssid);
        wchar_t mac[24];
        if (f.hasMac) { MacToStr(f.gwMac, mac, _countof(mac)); Out(L"gateway_mac = %ls\n", mac); }
        if (f.dnsSuffix[0]) Out(L"dns_suffix = %ls\n", f.dnsSuffix);
        Out(L"tunnel = none\n");
        if (!f.hasMac) Out(T(L"; ACHTUNG: Gateway-MAC nicht ermittelbar – dieses Netz kann nicht als vertraut gelten.\n"));
        else if (!f.dnsSuffix[0] && !f.hasSsid)
            Out(T(L"; ACHTUNG: nur Gateway-MAC vorhanden – für tunnel = none fehlt ein zweites Merkmal.\n"));
    }
}

// Warnt, wenn config.ini Nicht-ASCII enthaelt, aber nicht UTF-16 LE ist.
void CheckEncoding(const wchar_t* path) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    unsigned char b[4096];
    DWORD n = 0;
    const BOOL ok = ReadFile(f, b, sizeof b, &n, nullptr);
    CloseHandle(f);
    if (!ok || n < 2 || (b[0] == 0xFF && b[1] == 0xFE)) return;
    for (DWORD i = 0; i < n; ++i) {
        if (b[i] >= 0x80) {
            Warn(T(L"WARNUNG: config.ini enthält Sonderzeichen, ist aber nicht als UTF-16 LE gespeichert.\n         Umlaute in SSIDs werden falsch gelesen. Editor: Speichern unter > Codierung UTF-16 LE.\n"));
            return;
        }
    }
}

// Prueft eine Konfigurationsdatei und ob ihre Tunnel installiert sind; das Ergebnis steht in c.
// 0 = ungueltig, 1 = gueltig aber Tunnel fehlen, 2 = alles in Ordnung
int ValidateConfig(const wchar_t* path, Config& c) {
    wchar_t err[512];
    if (!LoadConfig(path, c, err, _countof(err))) {
        Out(T(L"Konfiguration UNGÜLTIG: %ls\n"), err);
        return 0;
    }
    Out(T(L"Konfiguration gültig. Regeln: %d, Standardtunnel «%ls».\n"), c.ruleCount, c.tunnels[c.defaultTunnel]);
    int result = 2;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    for (int i = 0; scm && i < c.tunnelCount; ++i) {
        if (QueryTunnel(scm, c.tunnels[i]) == TState::Missing) {
            Warn(T(L"WARNUNG: Tunnel «%ls» ist nicht installiert (wgas import <datei>.conf).\n"), c.tunnels[i]);
            result = 1;
        }
    }
    if (scm) CloseServiceHandle(scm);
    return result;
}

// Einzige Stelle, die den Fail-safe-Tunnel (Registry) aus einer gueltigen Konfiguration nachfuehrt.
// Nur ein installierter Standardtunnel wird uebernommen; sonst bleibt der bisherige Fail-safe stehen.
bool CommitFailsafe(const Config& c) {
    if (c.defaultTunnel < 0 || c.defaultTunnel >= c.tunnelCount) return false;
    const wchar_t* def = c.tunnels[c.defaultTunnel];
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { PrintError(T(L"Dienststeuerung öffnen"), GetLastError()); return false; }
    const TState s = QueryTunnel(scm, def);
    CloseServiceHandle(scm);
    if (s == TState::Missing) {
        Warn(T(L"WARNUNG: Fail-safe-Tunnel nicht geändert – Standardtunnel «%ls» ist nicht installiert.\n"), def);
        return true;
    }
    if (!RegWriteFailsafe(def)) {   // Schreibfehler ist ein Fehler, kein stiller Erfolg
        PrintError(T(L"Fail-safe-Tunnel speichern"), GetLastError());
        return false;
    }
    return true;
}

// true nur, wenn der Dienst wirklich STOPPED erreicht hat (sonst GetLastError()).
// Wartet, bis der Dienst wirklich SERVICE_STOPPED meldet - nicht nur, solange er STOP_PENDING meldet: Ein
// Dienst kann den Stopp annehmen und noch einen Moment RUNNING melden (aeltere wgas.exe als Dienst tat das).
bool WaitStopped(SC_HANDLE svc, DWORD timeoutMs) {
    SERVICE_STATUS ss;
    for (DWORD waited = 0;; waited += 100) {
        if (!QueryServiceStatus(svc, &ss)) return false;
        if (ss.dwCurrentState == SERVICE_STOPPED) return true;
        if (waited >= timeoutMs) { SetLastError(ERROR_TIMEOUT); return false; }
        Sleep(100);
    }
}

// stopAccepted: der Dienst hat den Stopp angenommen (oder stoppte schon) - auch wenn er nicht rechtzeitig endete.
bool StopAndWait(SC_HANDLE svc, DWORD timeoutMs, bool* stopAccepted = nullptr) {
    if (stopAccepted) *stopAccepted = false;
    SERVICE_STATUS ss;
    ZeroMemory(&ss, sizeof ss);
    if (!ControlService(svc, SERVICE_CONTROL_STOP, &ss)) {
        const DWORD e = GetLastError();
        if (e == ERROR_SERVICE_NOT_ACTIVE) { if (stopAccepted) *stopAccepted = true; return true; }
        if (e != ERROR_SERVICE_CANNOT_ACCEPT_CTRL) { SetLastError(e); return false; }
    }
    if (stopAccepted) *stopAccepted = true;
    return WaitStopped(svc, timeoutMs);
}

bool WaitServiceExists(SC_HANDLE scm, const wchar_t* tunnel, bool exists) {
    for (int i = 0; i < 100; ++i) {
        const TState s = QueryTunnel(scm, tunnel);
        if ((s != TState::Missing) == exists) return true;
        Sleep(100);
    }
    return false;
}

// Legt eine Datei neu an (CREATE_NEW, Rechte ab dem ersten Byte), schreibt sie vollstaendig und auf die Platte.
bool WriteNewSecureFile(const wchar_t* path, const void* data, DWORD len, const wchar_t* sddl) {
    SECURITY_ATTRIBUTES sa;
    if (!CreateSa(sddl, sa)) return false;
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    const DWORD ce = f == INVALID_HANDLE_VALUE ? GetLastError() : NO_ERROR;
    LocalFree(sa.lpSecurityDescriptor);
    if (f == INVALID_HANDLE_VALUE) { SetLastError(ce); return false; }
    DWORD written = 0, err = NO_ERROR;
    if (!WriteFile(f, data, len, &written, nullptr)) err = GetLastError();
    else if (written != len) err = ERROR_WRITE_FAULT;
    else if (!FlushFileBuffers(f)) err = GetLastError();
    CloseHandle(f);
    if (err != NO_ERROR) {
        DeleteFileW(path);
        SetLastError(err);
        return false;
    }
    return true;
}

// Alle Dateien eines Tunnels im Tunnelordner (verschluesselt, Altbestand, Sicherung, Zwischenstand).
const wchar_t* const kTunSuffixes[] = { L".conf.dpapi.bak", L".conf.dpapi.tmp", L".conf.dpapi", L".conf" };

// "<name><Endung>" -> name (nur gueltige Tunnelnamen).
bool TunnelStemFromFile(const wchar_t* file, wchar_t* stem, size_t cap) {
    const int n = StrLen(file);
    for (const wchar_t* sfx : kTunSuffixes) {
        const int m = StrLen(sfx);
        if (n > m && StrIEq(file + n - m, sfx)) {
            if (static_cast<size_t>(n - m) >= cap) return false;
            StrCopy(stem, static_cast<SizeT>(n - m + 1), file);
            return IsValidTunnelName(stem);
        }
    }
    return false;
}

const wchar_t* FindI(const wchar_t* s, const wchar_t* needle) {
    for (; *s; ++s)
        if (StartsWithI(s, needle)) return s;
    return nullptr;
}

// Konfigurationspfad aus dem Startbefehl des WireGuard-Tunneldienstes ("...wireguard.exe" /tunnelservice <pfad>).
bool TunnelServiceConfPath(SC_HANDLE scm, const wchar_t* tunnel, wchar_t* out, size_t cap) {
    out[0] = 0;
    wchar_t name[64];
    TunnelSvcName(tunnel, name, _countof(name));
    SC_HANDLE h = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG);
    if (!h) return false;
    DWORD need = 0;
    QueryServiceConfigW(h, nullptr, 0, &need);
    HANDLE heap = GetProcessHeap();
    QUERY_SERVICE_CONFIGW* qc = need ? static_cast<QUERY_SERVICE_CONFIGW*>(HeapAlloc(heap, 0, need)) : nullptr;
    bool ok = false;
    if (qc && QueryServiceConfigW(h, qc, need, &need) && qc->lpBinaryPathName) {
        const wchar_t* p = FindI(qc->lpBinaryPathName, L"/tunnelservice");
        if (p) {
            p += 14;   // wcslen(L"/tunnelservice")
            while (*p == L' ') ++p;
            const bool quoted = *p == L'"';
            if (quoted) ++p;
            const wchar_t stop = quoted ? L'"' : L' ';
            size_t i = 0;
            while (p[i] && p[i] != stop && i + 1 < cap) { out[i] = p[i]; ++i; }
            out[i] = 0;
            ok = i > 0 && (p[i] == 0 || p[i] == stop);
        }
    }
    if (qc) HeapFree(heap, 0, qc);
    CloseServiceHandle(h);
    if (!ok) out[0] = 0;
    return ok;
}

// Entfernt den WireGuard-Tunneldienst: stoppen, deinstallieren, Verschwinden abwarten.
DWORD UninstallTunnelService(SC_HANDLE scm, const wchar_t* name) {
    if (QueryTunnel(scm, name) == TState::Missing) return NO_ERROR;
    StopTunnel(scm, name);   // Ergebnis egal: /uninstalltunnelservice stoppt ebenfalls
    const DWORD rc = RunWireGuard(L"/uninstalltunnelservice", name);
    if (rc != 0) return rc;
    return WaitServiceExists(scm, name, false) ? NO_ERROR : ERROR_TIMEOUT;
}

// Ueberschreibt und loescht alle Dateien eines Tunnels. false, wenn eine Datei bleibt.
bool WipeTunnelFiles(const wchar_t* name) {
    bool ok = true;
    for (const wchar_t* sfx : kTunSuffixes) {
        wchar_t file[MAX_PATH];
        if (!FormatExact(file, _countof(file), L"%ls\\%ls%ls", g_paths.tunDir, name, sfx)) {
            PrintError(name, ERROR_FILENAME_EXCED_RANGE);
            ok = false;
        } else if (!WipeFile(file)) {
            PrintError(file, GetLastError());
            ok = false;
        }
    }
    return ok;
}

// Einziger Weg, einen Tunnel zu entfernen (remove und uninstall /purge). Dateien mit dem
// privaten Schluessel werden erst geloescht, wenn der Dienst sicher weg ist.
bool RemoveTunnel(SC_HANDLE scm, const wchar_t* name) {
    const DWORD e = UninstallTunnelService(scm, name);
    if (e != NO_ERROR) {
        PrintError(L"wireguard.exe /uninstalltunnelservice", e);
        return false;
    }
    return WipeTunnelFiles(name);
}

// Verschluesselt plain (DPAPI, Name = Tunnel) in die neue Datei path und prueft sie durch
// Zuruecklesen und Entschluesseln, bevor irgendwo Klartext geloescht wird.
bool WriteTunnelDpapi(const wchar_t* stem, const BYTE* plain, DWORD len, const wchar_t* path) {
    if (!WipeFile(path)) return false;   // Rest eines abgebrochenen Laufs
    BYTE* enc = nullptr;
    DWORD encLen = 0;
    if (!ProtectTunnelData(plain, len, stem, enc, encLen)) return false;
    const bool wrote = WriteNewSecureFile(path, enc, encLen, kSddlAdminFile);
    DWORD err = wrote ? NO_ERROR : GetLastError();
    LocalFree(enc);
    bool verified = false;
    if (wrote) {
        BYTE* raw = nullptr;
        DWORD rawLen = 0;
        if (!ReadSmallFile(path, kMaxTunnelFileBytes, true, raw, rawLen)) {
            err = GetLastError();
        } else {
            BYTE* back = nullptr;
            DWORD backLen = 0;
            if (!UnprotectTunnelData(raw, rawLen, stem, back, backLen)) {
                err = GetLastError();
            } else {
                verified = backLen == len && memcmp(back, plain, len) == 0;
                if (!verified) err = ERROR_INVALID_DATA;
                SecureZeroMemory(back, backLen);
                LocalFree(back);
            }
            LocalFree(raw);
        }
    }
    if (verified) return true;
    WipeFile(path);
    SetLastError(err != NO_ERROR ? err : ERROR_WRITE_FAULT);
    return false;
}

// Dateien eines Tunnels im Tunnelordner: <name>.conf.dpapi, Zwischenstand .tmp, Sicherung .bak, Altbestand .conf.
struct TunnelFiles {
    wchar_t finalPath[MAX_PATH], staged[MAX_PATH], bak[MAX_PATH], legacy[MAX_PATH];
};

bool GetTunnelFiles(const wchar_t* stem, TunnelFiles& f) {
    return TunnelFilePath(g_paths, stem, true, f.finalPath, MAX_PATH) &&
           TunnelFilePath(g_paths, stem, false, f.legacy, MAX_PATH) &&
           FormatExact(f.staged, _countof(f.staged), L"%ls.tmp", f.finalPath) &&
           FormatExact(f.bak, _countof(f.bak), L"%ls.bak", f.finalPath);
}

// Bisheriger Stand eines Tunnels, festgehalten von InstallTunnelTx: genug, um ihn zurueckzusetzen.
struct TunnelUndo {
    wchar_t stem[kNameLen];
    bool    hadFinal;            // <name>.conf.dpapi gab es schon; sie liegt jetzt als .bak daneben
    bool    hadService;
    bool    wasRunning;
    wchar_t oldConf[MAX_PATH];   // Konfigurationspfad des bisherigen Dienstes ("" = unbekannt)
};

// Eine liegengebliebene .bak stammt aus einem abgebrochenen Vorgang und kann die einzige Kopie des bisherigen
// Schluessels sein: nie ueberschreiben. true = vorhanden (Meldung ist ausgegeben, nichts geaendert).
bool LeftoverTunnelBak(const wchar_t* stem, const wchar_t* bak) {
    if (!FileExists(bak)) return false;
    Err(T(L"Fehler: %ls stammt von einem abgebrochenen Vorgang und enthält vielleicht die einzige Kopie des bisherigen Tunnels «%ls». Sie wird nicht überschrieben. Bitte prüfen: Wird sie noch gebraucht, kopiere sie in einen anderen Ordner, benenne sie in «%ls.conf.dpapi» um und importiere sie mit «wgas import»; sonst lösche sie. Danach erneut versuchen.\n"),
        bak, stem, stem);
    return true;
}

// Setzt einen Tunnel auf den Stand u zurueck: neuen Dienst und neue Datei entfernen, Sicherung zurueck,
// bisherigen Dienst wieder einrichten (Zustand wie vorher). moved: die neue Datei liegt schon an ihrem Platz,
// sonst nur der Zwischenstand. Meldet das Ergebnis selbst; false = nicht vollstaendig zurueckgesetzt.
bool RollbackTunnel(SC_HANDLE scm, const TunnelUndo& u, bool moved, const wchar_t* sid) {
    TunnelFiles f;
    if (!GetTunnelFiles(u.stem, f)) { PrintError(u.stem, ERROR_FILENAME_EXCED_RANGE); return false; }
    const bool wasNew = !u.hadFinal && !u.hadService;
    const wchar_t* keep = u.hadFinal ? f.bak : u.hadService ? (u.oldConf[0] ? u.oldConf : f.legacy) : g_paths.tunDir;
    bool restored = true;
    if (moved) {
        if (UninstallTunnelService(scm, u.stem) != NO_ERROR) restored = false;
        else WipeFile(f.finalPath);
    } else {
        WipeFile(f.staged);
    }
    if (restored && u.hadFinal) {
        if (MoveFileExW(f.bak, f.finalPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) keep = f.finalPath;
        else restored = false;
    }
    if (restored && u.hadService && QueryTunnel(scm, u.stem) == TState::Missing) {
        const wchar_t* conf = u.oldConf[0] ? u.oldConf : u.hadFinal ? f.finalPath : f.legacy;
        if (!FileExists(conf) || RunWireGuard(L"/installtunnelservice", conf) != 0 || !WaitServiceExists(scm, u.stem, true)) {
            restored = false;
        } else {
            PrepareTunnelService(scm, u.stem, sid);
            if (!u.wasRunning) StopTunnel(scm, u.stem);
        }
    }
    if (restored) Out(T(L"Der bisherige Stand von «%ls» wurde wiederhergestellt.\n"), u.stem);
    else if (wasNew) Err(T(L"Fehler: Der neue Tunnel «%ls» liess sich nicht wieder entfernen. Bitte mit «wgas remove %ls» entfernen.\n"), u.stem, u.stem);
    else Err(T(L"Fehler: Der bisherige Tunnel «%ls» konnte nicht vollständig wiederhergestellt werden. Die Konfiguration liegt in %ls.\n"),
             u.stem, keep);
    return restored;
}

// Abschluss nach Erfolg: Sicherung und Klartext-Altbestand sicher loeschen.
void FinishTunnelTx(const TunnelUndo& u) {
    TunnelFiles f;
    if (!GetTunnelFiles(u.stem, f)) return;
    if (u.hadFinal && !WipeFile(f.bak))
        Warn(T(L"WARNUNG: %ls liess sich nicht löschen (Fehler %lu).\n"), f.bak, GetLastError());
    if (FileExists(f.legacy) && !WipeFile(f.legacy))
        Warn(T(L"WARNUNG: %ls liess sich nicht löschen (Fehler %lu).\n"), f.legacy, GetLastError());
}

// Installiert bzw. ersetzt einen Tunnel transaktional. Bisherige Datei und bisheriger Dienst
// bleiben erhalten, bis der neue Dienst sicher installiert ist; jeder Fehler stellt sie wieder her.
// Gespeichert wird nur verschluesselt (<name>.conf.dpapi); ein Klartext-Altbestand wird erst
// nach Erfolg sicher geloescht.
// keepUndo: Sicherung (.bak) und Altbestand bleiben nach Erfolg liegen, *keepUndo beschreibt den bisherigen
// Stand. Der Aufrufer schliesst spaeter mit FinishTunnelTx ab oder setzt mit RollbackTunnel(.., true, ..) zurueck
// (Wiederherstellung einer Sicherung: alle Tunnel oder keiner).
bool InstallTunnelTx(SC_HANDLE scm, const wchar_t* stem, const BYTE* plain, DWORD len, const wchar_t* sid,
                     TunnelUndo* keepUndo = nullptr) {
    TunnelFiles f;
    if (!GetTunnelFiles(stem, f)) {
        PrintError(stem, ERROR_FILENAME_EXCED_RANGE);
        return false;
    }
    if (LeftoverTunnelBak(stem, f.bak)) return false;
    // 1. Neue Fassung verschluesselt und geprueft neben die bisherige legen.
    if (!WriteTunnelDpapi(stem, plain, len, f.staged)) { PrintError(f.staged, GetLastError()); return false; }

    // 2. Bisherigen Stand festhalten: Dienst, dessen Konfigurationspfad, Datei als Sicherung.
    const TState before = QueryTunnel(scm, stem);
    if (before == TState::Error) {
        WipeFile(f.staged);
        PrintError(stem, ERROR_ACCESS_DENIED);
        return false;
    }
    TunnelUndo u;
    ZeroMemory(&u, sizeof u);
    StrCopy(u.stem, kNameLen, stem);
    u.hadService = before != TState::Missing;
    u.wasRunning = before == TState::Running || before == TState::StartPending;
    if (u.hadService) TunnelServiceConfPath(scm, stem, u.oldConf, _countof(u.oldConf));
    u.hadFinal = FileExists(f.finalPath);
    if (u.hadFinal && !MoveFileExW(f.finalPath, f.bak, MOVEFILE_WRITE_THROUGH)) {   // nie eine .bak ersetzen
        const DWORD e = GetLastError();
        WipeFile(f.staged);
        PrintError(f.finalPath, e);
        return false;
    }

    // 3. Alten Dienst entfernen, neue Datei einsetzen, neuen Dienst installieren.
    DWORD err = NO_ERROR;
    const wchar_t* what = L"";
    bool moved = false;
    if (u.hadService) {
        Out(T(L"Bestehender Tunnel «%ls» wird ersetzt.\n"), stem);
        err = UninstallTunnelService(scm, stem);
        what = L"wireguard.exe /uninstalltunnelservice";
    }
    if (err == NO_ERROR) {
        if (!MoveFileExW(f.staged, f.finalPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            err = GetLastError();
            what = f.finalPath;
        } else {
            moved = true;
            what = L"wireguard.exe /installtunnelservice";
            const DWORD rc = RunWireGuard(L"/installtunnelservice", f.finalPath);
            if (rc != 0) err = rc;
            else if (!WaitServiceExists(scm, stem, true)) err = ERROR_SERVICE_DOES_NOT_EXIST;
        }
    }
    if (err != NO_ERROR) {
        PrintError(what, err);
        // Rueckabwicklung: neuen (evtl. halb installierten) Dienst und neue Datei entfernen, alten Stand zurueck.
        RollbackTunnel(scm, u, moved, sid);
        return false;
    }

    // 4. Erfolg: Starttyp/Rechte, Zustand wie vorher, Sicherung und Klartext-Altbestand sicher loeschen.
    if (!PrepareTunnelService(scm, stem, sid))
        Warn(T(L"WARNUNG: Rechte für «%ls» nicht vollständig gesetzt (erst «wgas install»?).\n"), stem);
    if (!u.wasRunning) {   // WireGuard startet den Tunnel sofort - ab jetzt entscheidet WG-AutoSwitch.
        const DWORD se = StopTunnel(scm, stem);
        if (se != NO_ERROR) Warn(T(L"WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), T(L"Tunnel anhalten"), se);
    }
    if (keepUndo) *keepUndo = u;
    else FinishTunnelTx(u);
    return true;
}

// Contract 2: Klartext-Tunneldateien aus <= 1.5.2 (<name>.conf) auf <name>.conf.dpapi umstellen.
// Nie ein Schluesselverlust: Dienste laufen ueber InstallTunnelTx (Rueckabwicklung bei Fehlern),
// Klartext wird erst nach gepruefter verschluesselter Kopie geloescht. false = nicht alles umgestellt.
bool MigrateLegacyTunnels(const wchar_t* sid) {
    wchar_t pattern[MAX_PATH];
    if (!FormatExact(pattern, _countof(pattern), L"%ls\\*.conf", g_paths.tunDir)) return false;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        PrintError(T(L"Dienststeuerung öffnen"), GetLastError());
        FindClose(h);
        return false;
    }
    bool ok = true;
    do {
        if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        wchar_t stem[MAX_PATH];
        StrCopy(stem, MAX_PATH, fd.cFileName);
        wchar_t* dot = wcsrchr(stem, L'.');
        if (!dot || !StrIEq(dot, kPlainSuffix)) continue;   // "*.conf" passt unter Windows auch auf Kurznamen
        *dot = 0;
        if (!IsValidTunnelName(stem)) continue;
        wchar_t legacy[MAX_PATH], finalPath[MAX_PATH];
        if (!TunnelFilePath(g_paths, stem, false, legacy, MAX_PATH) || !TunnelFilePath(g_paths, stem, true, finalPath, MAX_PATH)) {
            ok = false;
            continue;
        }
        BYTE* plain = nullptr;
        DWORD len = 0;
        if (!ReadSmallFile(legacy, kMaxTunnelBytes, true, plain, len)) {
            PrintError(legacy, GetLastError());
            ok = false;
            continue;
        }
        bool done = false;
        if (QueryTunnel(scm, stem) != TState::Missing) {
            wchar_t conf[MAX_PATH];
            if (TunnelServiceConfPath(scm, stem, conf, _countof(conf)) && _wcsicmp(conf, legacy) == 0) {
                done = InstallTunnelTx(scm, stem, plain, len, sid);
            } else {
                Warn(T(L"WARNUNG: Der Dienst von «%ls» verwendet nicht %ls – Datei nicht umgestellt.\n"), stem, legacy);
            }
        } else if (FileExists(finalPath)) {
            Warn(T(L"WARNUNG: Für «%ls» gibt es schon eine verschlüsselte Datei; %ls bleibt unverändert. Bitte prüfen.\n"), stem, legacy);
        } else if (!WriteTunnelDpapi(stem, plain, len, finalPath)) {
            PrintError(finalPath, GetLastError());
        } else {
            done = true;
            if (!WipeFile(legacy)) Warn(T(L"WARNUNG: %ls liess sich nicht löschen (Fehler %lu).\n"), legacy, GetLastError());
        }
        SecureZeroMemory(plain, len);
        LocalFree(plain);
        if (done) Out(T(L"Tunnel «%ls» wird jetzt verschlüsselt gespeichert (DPAPI).\n"), stem);
        else ok = false;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    CloseServiceHandle(scm);
    return ok;
}

// Uebernimmt neuen config.ini-Inhalt: Zwischenstand im geschuetzten Datenordner neu
// anlegen (Rechte ab dem ersten Byte, auf die Platte geschrieben), pruefen, bisherige Datei als
// config.ini.bak sichern, atomar mit Write-Through tauschen. Bei Erfolg steht die neue Konfiguration in cfg.
bool CommitConfigBytes(const BYTE* data, DWORD len, const wchar_t* sid, Config& cfg) {
    wchar_t staged[MAX_PATH], bak[MAX_PATH], sddl[256];
    const bool sddlOk = AdminSddl(false, sid, sddl, _countof(sddl));
    if (!sddlOk || !FormatExact(staged, _countof(staged), L"%ls.tmp", g_paths.cfg) ||
        !FormatExact(bak, _countof(bak), L"%ls.bak", g_paths.cfg)) {
        PrintError(T(L"config.ini schreiben"), ERROR_FILENAME_EXCED_RANGE);
        return false;
    }
    if (IsReparsePoint(g_paths.cfg) || IsReparsePoint(bak)) {
        PrintError(T(L"Dateirechte setzen"), ERROR_ACCESS_DENIED);
        return false;
    }
    if (!DeleteFileW(staged) && GetLastError() != ERROR_FILE_NOT_FOUND) {
        PrintError(T(L"config.ini schreiben"), GetLastError());
        return false;
    }
    if (!WriteNewSecureFile(staged, data, len, sddl)) {
        PrintError(T(L"config.ini schreiben"), GetLastError());
        return false;
    }
    if (ValidateConfig(staged, cfg) == 0) {
        DeleteFileW(staged);
        return false;
    }
    if (FileExists(g_paths.cfg) && !CopyFileW(g_paths.cfg, bak, FALSE)) {
        const DWORD e = GetLastError();
        DeleteFileW(staged);
        PrintError(T(L"Sicherung config.ini.bak anlegen"), e);
        return false;
    }
    if (!MoveFileExW(staged, g_paths.cfg, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD e = GetLastError();
        DeleteFileW(staged);
        PrintError(T(L"config.ini schreiben"), e);
        return false;
    }
    return true;
}

// Schreibt cfg als config.ini ueber denselben gepruefen Weg (UTF-16 LE mit BOM).
bool CommitConfig(Config& cfg, const wchar_t* sid) {
    static wchar_t text[65536];
    text[0] = L'\xFEFF';
    if (!WriteConfigText(cfg, text + 1, _countof(text) - 1)) {
        PrintError(T(L"config.ini schreiben"), ERROR_INVALID_DATA);
        return false;
    }
    const DWORD bytes = static_cast<DWORD>(wcslen(text) * sizeof(wchar_t));
    return CommitConfigBytes(reinterpret_cast<const BYTE*>(text), bytes, sid, cfg);
}

// =====================================================================================
// CLI-Befehle
// =====================================================================================


int CmdInstall() {
    if (!RequireAdmin()) return 1;
    bool hadFail = false;
    if (!FileExists(g_paths.wgExe))
        Warn(T(L"WARNUNG: WireGuard für Windows nicht gefunden (%ls).\n         Bitte zuerst installieren: https://www.wireguard.com/install/\n"), g_paths.wgExe);

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) { PrintError(T(L"Dienststeuerung öffnen"), GetLastError()); return 1; }
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_ALL_ACCESS);
    bool restartOnFail = false;   // lief die alte Version, startet ein Abbruch sie wieder
    auto fail = [&]() {
        if (svc) {
            if (restartOnFail) StartServiceW(svc, 0, nullptr);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        return 1;
    };
    // Aktualisierung: alte Version anhalten - Dateien erst ersetzen, wenn sie wirklich steht.
    if (svc) {
        SERVICE_STATUS ss0;
        ZeroMemory(&ss0, sizeof ss0);
        restartOnFail = QueryServiceStatus(svc, &ss0) && ss0.dwCurrentState != SERVICE_STOPPED;
        if (!StopAndWait(svc, kSvcWaitMs)) { PrintError(T(L"Dienst anhalten"), GetLastError()); return fail(); }
    }

    // 1. Programme nach %ProgramFiles%\WgAutoSwitch (nur Admins duerfen dort schreiben)
    wchar_t self[MAX_PATH];
    const DWORD n = GetModuleFileNameW(nullptr, self, MAX_PATH);
    if (!n || n >= MAX_PATH) { PrintError(T(L"Eigener Pfad"), GetLastError()); return fail(); }
    if (!CreateDirectoryW(g_paths.progDir, nullptr)) {
        const DWORD e = GetLastError();
        if (e != ERROR_ALREADY_EXISTS) { PrintError(T(L"Programmordner anlegen"), e); return fail(); }
    }
    if (_wcsicmp(self, g_paths.exe) != 0) {
        if (!CopyFileW(self, g_paths.exe, FALSE)) { PrintError(T(L"Kopieren nach Programme"), GetLastError()); return fail(); }
        // Oberflaeche aus demselben Ordner mitnehmen, falls vorhanden.
        wchar_t gui[MAX_PATH];
        StrCopy(gui, MAX_PATH, self);
        wchar_t* slash = wcsrchr(gui, L'\\');
        if (slash && FormatExact(slash + 1, static_cast<size_t>(MAX_PATH - (slash + 1 - gui)), L"wgas-gui.exe")) {
            if (FileExists(gui) && !CopyFileW(gui, g_paths.guiExe, FALSE))
                Warn(T(L"WARNUNG: wgas-gui.exe liess sich nicht kopieren (läuft sie noch? Im Tray beenden).\n"));
        }
    }

    // 2. Dienst anlegen: zuerst ohne Konto, dann Dienst-SID + virtuelles Konto
    wchar_t bin[MAX_PATH + 32];
    if (!FormatExact(bin, _countof(bin), L"\"%ls\" service", g_paths.exe)) { PrintError(T(L"Dienst anlegen"), ERROR_FILENAME_EXCED_RANGE); return fail(); }
    if (!svc) {
        svc = CreateServiceW(scm, kSvcName, kSvcDisplay, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                             SERVICE_ERROR_NORMAL, bin, nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!svc) { PrintError(T(L"Dienst anlegen"), GetLastError()); return fail(); }
    } else if (!ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, bin,
                                     nullptr, nullptr, nullptr, nullptr, nullptr, kSvcDisplay)) {
        PrintError(T(L"Dienst aktualisieren"), GetLastError());
        return fail();
    }
    SERVICE_SID_INFO sidInfo;
    sidInfo.dwServiceSidType = SERVICE_SID_TYPE_UNRESTRICTED;
    if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_SERVICE_SID_INFO, &sidInfo)) {
        PrintError(T(L"Dienst-SID setzen"), GetLastError());
        return fail();
    }
    if (!ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, nullptr, nullptr, nullptr,
                              nullptr, kSvcAccount, nullptr, nullptr)) {
        PrintError(T(L"Virtuelles Dienstkonto setzen"), GetLastError());
        return fail();
    }
    SERVICE_DESCRIPTIONW desc;
    desc.lpDescription = const_cast<LPWSTR>(T(kSvcDescription));
    if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc))
        Warn(T(L"WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), T(L"Dienstbeschreibung setzen"), GetLastError());
    // Mindestrechte; SeCreateGlobalPrivilege fuer das Zustandssignal an die Oberflaeche.
    SERVICE_REQUIRED_PRIVILEGES_INFOW priv;
    priv.pmszRequiredPrivileges = const_cast<LPWSTR>(L"SeChangeNotifyPrivilege\0SeCreateGlobalPrivilege\0");
    if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &priv))
        Warn(T(L"WARNUNG: Dienst-Privilegien konnten nicht eingeschränkt werden (Fehler %lu).\n"), GetLastError());
    // Neustart nach Absturz UND nach Beenden mit Fehlercode (z. B. fehlende Netz-Benachrichtigungen).
    SC_ACTION acts[2] = { { SC_ACTION_RESTART, 60000 }, { SC_ACTION_RESTART, 60000 } };
    SERVICE_FAILURE_ACTIONSW fa;
    ZeroMemory(&fa, sizeof fa);
    fa.dwResetPeriod = 86400;
    fa.cActions = 2;
    fa.lpsaActions = acts;
    SERVICE_FAILURE_ACTIONS_FLAG faFlag;
    faFlag.fFailureActionsOnNonCrashFailures = TRUE;
    // Fehler wie bei der Dienst-SID: ohne Neustart nach Fehlern bliebe ein abgestuerzter Dienst aus (MSI scheitert sichtbar).
    if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa) ||
        !ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &faFlag)) {
        PrintError(T(L"Neustart nach Fehlern einrichten"), GetLastError());
        return fail();
    }

    // 3. Ereignisquelle (Meldungstext steckt als Ressource in wgas.exe)
    HKEY k = nullptr;
    LSTATUS rs = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kEvtKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr);
    if (rs == ERROR_SUCCESS) {
        rs = RegSetValueExW(k, L"EventMessageFile", 0, REG_EXPAND_SZ, reinterpret_cast<const BYTE*>(g_paths.exe),
                            static_cast<DWORD>((wcslen(g_paths.exe) + 1) * sizeof(wchar_t)));
        const DWORD types = EVENTLOG_ERROR_TYPE | EVENTLOG_WARNING_TYPE | EVENTLOG_INFORMATION_TYPE;
        if (rs == ERROR_SUCCESS)
            rs = RegSetValueExW(k, L"TypesSupported", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&types), sizeof types);
        RegCloseKey(k);
    }
    if (rs != ERROR_SUCCESS)
        Warn(T(L"WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), T(L"Ereignisquelle registrieren"), static_cast<DWORD>(rs));
    rs = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kRegKey, 0, nullptr, 0, KEY_READ, nullptr, &k, nullptr);
    if (rs == ERROR_SUCCESS) RegCloseKey(k);
    else Warn(T(L"WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), kRegKey, static_cast<DWORD>(rs));

    // 4. Datenordner, Beispielkonfiguration, Dateirechte (Reparse-Points/fremde Besitzer ablehnen)
    wchar_t sid[128];
    if (!GetServiceSidString(sid, _countof(sid))) { PrintError(T(L"Dienst-SID ermitteln"), GetLastError()); return fail(); }
    wchar_t dataSddl[256];
    if (!AdminSddl(true, sid, dataSddl, _countof(dataSddl)) || !CreateSecureDir(g_paths.dataDir, dataSddl) ||
        !CreateSecureDir(g_paths.tunDir, kSddlAdminDir)) {
        PrintError(T(L"Dateirechte setzen"), GetLastError());
        return fail();
    }
    const bool cfgExisted = FileExists(g_paths.cfg);
    if (!cfgExisted) {
        if (IsReparsePoint(g_paths.cfg) || !WriteUtf16File(g_paths.cfg, T(kExampleConfig), true)) {
            PrintError(T(L"config.ini schreiben"), GetLastError());
            return fail();
        }
        Out(T(L"Beispielkonfiguration angelegt: %ls\n"), g_paths.cfg);
    }
    // Eine vorgefundene config.ini, die Nicht-Admins aendern konnten, wird nicht durch neue
    // Rechte "geheilt" und nicht uebernommen (der Dienst bleibt im Fail-safe, bis setconfig sie ersetzt).
    wchar_t secErr[512] = L"";
    const bool cfgSecure = !cfgExisted || ConfigIsSecure(g_paths, secErr, _countof(secErr));
    if (!cfgSecure) {
        Warn(T(L"WARNUNG: %ls\n"), secErr);
    } else if (!SecureDataDir(g_paths, sid)) {
        PrintError(T(L"Dateirechte setzen"), GetLastError());
        hadFail = true;
    }

    // 5. Tunnel: Klartext-Altbestand verschluesseln, Starttyp Manuell + Start/Stop-Recht fuer den Dienst
    if (!MigrateLegacyTunnels(sid))
        Warn(T(L"WARNUNG: Nicht alle Tunnel wurden auf verschlüsselte Speicherung umgestellt; die betroffenen Dateien und Dienste sind unverändert.\n"));
    PrepareAllTunnels(sid);   // meldet Probleme selbst als Warnung
    // Portal-Anmeldung: Das Dienstkonto darf WFP-Transaktionen oeffnen und eigene Filter anlegen
    // (die Standardrechte der Filter-Engine erlauben das nur Administratoren und Netzwerkdiensten).
    const DWORD fwe = PortalFwGrantService(sid, true);
    if (fwe != NO_ERROR)
        Warn(T(L"WARNUNG: Firewall-Rechte für die Portal-Anmeldung nicht gesetzt (Fehler 0x%08lX); die Portal-Anmeldung ist nicht verfügbar.\n"), fwe);
    int valid = 0;
    if (cfgSecure) {
        valid = ValidateConfig(g_paths.cfg, g_cfg);
        if (valid == 0) Warn(T(L"WARNUNG: Konfiguration ungültig – Fail-safe-Tunnel nicht gespeichert.\n"));
        else if (!CommitFailsafe(g_cfg)) hadFail = true;
    }

    // 6. Starten - Erfolg erst, wenn der Dienst wirklich laeuft
    DWORD se = NO_ERROR;
    if (!StartServiceW(svc, 0, nullptr)) {
        se = GetLastError();
        if (se == ERROR_SERVICE_ALREADY_RUNNING) se = NO_ERROR;
    }
    if (se == NO_ERROR) {
        SERVICE_STATUS ss;
        ZeroMemory(&ss, sizeof ss);
        if (!WaitWhile(svc, SERVICE_START_PENDING, kSvcWaitMs) || !QueryServiceStatus(svc, &ss))
            se = ERROR_SERVICE_REQUEST_TIMEOUT;
        else if (ss.dwCurrentState != SERVICE_RUNNING)
            se = ss.dwWin32ExitCode != NO_ERROR ? ss.dwWin32ExitCode : ERROR_SERVICE_REQUEST_TIMEOUT;
    }
    if (se != NO_ERROR) {
        PrintError(T(L"Dienst starten"), se);
        hadFail = true;
    } else {
        Out(T(L"Dienst «%ls» installiert und gestartet (startet automatisch mit Windows).\n"), kSvcName);
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    if (valid < 2 && !g_guiMode)
        Out(T(L"\nNächste Schritte:\n  1. %ls starten (Tray-Symbol)\n  2. Seite «Tunnel» › Importieren (z. B. Datei aus dem OPNsense-Peer-Generator)\n  3. Tray-Symbol anklicken › Als vertraut speichern (aktuelles Netz), oder Seite «Regeln» › Aus aktuellem Netz, dann Übernehmen\n"), g_paths.guiExe);
    return hadFail ? 1 : 0;
}

// Leert einen Ordner (Junctions werden nur entfernt, nie durchlaufen). wipe: Dateien ueberschreiben.
bool CleanDir(const wchar_t* dir, bool wipe) {
    if (IsReparsePoint(dir)) return RemoveDirectoryW(dir) != FALSE;
    wchar_t pat[MAX_PATH];
    if (!FormatExact(pat, _countof(pat), L"%ls\\*", dir)) return false;
    bool ok = true;
    WIN32_FIND_DATAW d;
    HANDLE h = FindFirstFileW(pat, &d);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            wchar_t child[MAX_PATH];
            if (!FormatExact(child, _countof(child), L"%ls\\%ls", dir, d.cFileName)) { ok = false; continue; }
            const bool gone = wipe ? WipeFile(child) : (DeleteFileW(child) || GetLastError() == ERROR_FILE_NOT_FOUND);
            if (!gone) { PrintError(child, GetLastError()); ok = false; }
        } while (FindNextFileW(h, &d));
        FindClose(h);
    }
    if (!RemoveDirectoryW(dir) && GetLastError() != ERROR_FILE_NOT_FOUND && GetLastError() != ERROR_PATH_NOT_FOUND) ok = false;
    return ok;
}

// uninstall /purge: alle Tunnel ueber denselben Weg wie "remove", Schluesseldateien
// ueberschrieben, dann Konfiguration und Ordner. false, wenn etwas zurueckbleibt.
bool PurgeData(SC_HANDLE scm) {
    bool ok = true;
    wchar_t pattern[MAX_PATH];
    if (!FormatExact(pattern, _countof(pattern), L"%ls\\*", g_paths.tunDir)) return false;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(pattern, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;   // "edit" folgt unten
            wchar_t stem[MAX_PATH];
            if (TunnelStemFromFile(fd.cFileName, stem, _countof(stem))) {
                const bool hadService = QueryTunnel(scm, stem) != TState::Missing;
                if (!RemoveTunnel(scm, stem)) ok = false;
                else if (hadService) Out(T(L"Tunnel «%ls» entfernt.\n"), stem);
            } else {
                wchar_t file[MAX_PATH];
                if (!FormatExact(file, _countof(file), L"%ls\\%ls", g_paths.tunDir, fd.cFileName)) ok = false;
                else if (!WipeFile(file)) { PrintError(file, GetLastError()); ok = false; }
            }
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    } else {
        const DWORD e = GetLastError();
        if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND) { PrintError(g_paths.tunDir, e); ok = false; }
    }
    wchar_t editDir[MAX_PATH], updDir[MAX_PATH], tmpCfg[MAX_PATH], bakCfg[MAX_PATH], updLog[MAX_PATH], msiLog[MAX_PATH];
    if (!FormatExact(editDir, _countof(editDir), L"%ls\\edit", g_paths.tunDir) || !CleanDir(editDir, true)) ok = false;
    if (!FormatExact(updDir, _countof(updDir), L"%ls\\update", g_paths.dataDir) || !CleanDir(updDir, false)) ok = false;
    // Konfiguration samt Sicherung/Zwischenstand und die Protokolle der Updates (sonst bliebe der Ordner stehen).
    const wchar_t* cfgFiles[5] = { g_paths.cfg, nullptr, nullptr, nullptr, nullptr };
    if (FormatExact(tmpCfg, _countof(tmpCfg), L"%ls.tmp", g_paths.cfg)) cfgFiles[1] = tmpCfg;
    if (FormatExact(bakCfg, _countof(bakCfg), L"%ls.bak", g_paths.cfg)) cfgFiles[2] = bakCfg;
    if (FormatExact(updLog, _countof(updLog), L"%ls\\update.log", g_paths.dataDir)) cfgFiles[3] = updLog;
    if (FormatExact(msiLog, _countof(msiLog), L"%ls\\update-msi.log", g_paths.dataDir)) cfgFiles[4] = msiLog;
    for (const wchar_t* file : cfgFiles) {
        if (file && !DeleteFileW(file) && GetLastError() != ERROR_FILE_NOT_FOUND) { PrintError(file, GetLastError()); ok = false; }
    }
    if (ok) {
        if (!RemoveDirectoryW(g_paths.tunDir) && GetLastError() != ERROR_FILE_NOT_FOUND) ok = false;
        if (!RemoveDirectoryW(g_paths.dataDir) && GetLastError() != ERROR_FILE_NOT_FOUND) ok = false;
        if (!ok) PrintError(g_paths.dataDir, GetLastError());
    }
    return ok;
}

// keepFiles (/nofiles): Programmdateien nicht anfassen - das MSI-Paket entfernt sie selbst. Sonst wuerde
// ein verzoegertes Loeschen beim Neustart eine bis dahin neu installierte wgas.exe treffen.
int CmdUninstall(bool purge, bool keepFiles) {
    if (!RequireAdmin()) return 1;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) { PrintError(T(L"Dienststeuerung öffnen"), GetLastError()); return 1; }
    bool hadFail = false;
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (svc) {
        if (!StopAndWait(svc, kSvcWaitMs)) { PrintError(T(L"Dienst anhalten"), GetLastError()); hadFail = true; }
        // Firewall-Rechte der Portal-Anmeldung zuruecknehmen, solange sich die Dienst-SID noch aufloesen laesst.
        wchar_t sid[128];
        const DWORD fwe = GetServiceSidString(sid, _countof(sid)) ? PortalFwGrantService(sid, false) : GetLastError();
        if (fwe != NO_ERROR)
            Warn(T(L"WARNUNG: Firewall-Rechte der Portal-Anmeldung nicht entfernt (Fehler 0x%08lX).\n"), fwe);
        if (!DeleteService(svc)) { PrintError(T(L"Dienst löschen"), GetLastError()); hadFail = true; }
        else Out(T(L"Dienst entfernt.\n"));
        CloseServiceHandle(svc);
    } else {
        const DWORD e = GetLastError();
        if (e != ERROR_SERVICE_DOES_NOT_EXIST) { PrintError(T(L"Dienst löschen"), e); hadFail = true; }
    }
    if (hadFail) {
        // Ohne entfernten Dienst keine Daten loeschen (der Dienst wuerde sonst ohne Konfiguration weiterlaufen).
        CloseServiceHandle(scm);
        return 1;
    }
    LSTATUS rs = RegDeleteKeyW(HKEY_LOCAL_MACHINE, kEvtKey);
    if (rs != ERROR_SUCCESS && rs != ERROR_FILE_NOT_FOUND)
        Warn(T(L"WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), kEvtKey, static_cast<DWORD>(rs));
    rs = RegDeleteKeyW(HKEY_LOCAL_MACHINE, kRegKey);
    if (rs != ERROR_SUCCESS && rs != ERROR_FILE_NOT_FOUND)
        Warn(T(L"WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), kRegKey, static_cast<DWORD>(rs));
    HKEY run;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_SET_VALUE, &run) == ERROR_SUCCESS) {
        RegDeleteValueW(run, kRunValue);
        RegCloseKey(run);
    }

    if (purge) {
        if (PurgeData(scm)) Out(T(L"Konfiguration und Tunnel-Dateien entfernt.\n"));
        else {
            Err(T(L"Fehler: Nicht alle Tunnel-Dateien konnten entfernt werden (siehe oben); %ls bitte prüfen.\n"), g_paths.dataDir);
            hadFail = true;
        }
    } else {
        Out(T(L"Konfiguration und Tunnel bleiben erhalten (%ls). Alles entfernen: wgas uninstall /purge\n"), g_paths.dataDir);
    }
    CloseServiceHandle(scm);
    if (keepFiles) return hadFail ? 1 : 0;

    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    auto deleteOrDefer = [](const wchar_t* path) {
        if (!DeleteFileW(path) && GetLastError() != ERROR_FILE_NOT_FOUND)
            MoveFileExW(path, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    };
    if (_wcsicmp(self, g_paths.exe) == 0) {
        MoveFileExW(g_paths.exe, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);   // laufende Datei: beim Neustart
        deleteOrDefer(g_paths.guiExe);
        MoveFileExW(g_paths.progDir, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        Out(T(L"%ls wird beim nächsten Neustart gelöscht.\n"), g_paths.progDir);
    } else {
        deleteOrDefer(g_paths.exe);
        deleteOrDefer(g_paths.guiExe);
        RemoveDirectoryW(g_paths.progDir);
    }
    return hadFail ? 1 : 0;
}

bool EqNoCase(const unsigned char* p, DWORD n, const char* lit) {
    DWORD i = 0;
    for (; i < n && lit[i]; ++i) {
        char c = static_cast<char>(p[i]);
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        if (c != lit[i]) return false;
    }
    return i == n && lit[i] == 0;
}

// Prueft eine wg-quick-/OPNsense-Konfiguration zeilenweise: Kommentare (#) zaehlen nicht,
// genau eine [Interface] mit PrivateKey, mindestens ein [Peer], jeder mit PublicKey. Endpoint ist optional.
bool CheckTunnelConf(const wchar_t* path, const unsigned char* buf, DWORD len) {
    if (len >= 2 && buf[0] == 0xFF && buf[1] == 0xFE) {
        Err(T(L"Fehler: %ls ist UTF-16. Bitte als UTF-8 oder ANSI speichern.\n"), path);
        return false;
    }
    int section = 0;   // 0 = keine, 1 = Interface, 2 = Peer, 3 = unbekannt
    int interfaces = 0, peers = 0, peersWithKey = 0;
    bool privateKey = false, peerKey = false;
    DWORD i = (len >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF) ? 3 : 0;
    while (i < len) {
        DWORD s = i;
        while (i < len && buf[i] != '\n') ++i;
        DWORD e = i;
        if (i < len) ++i;
        for (DWORD k = s; k < e; ++k)
            if (buf[k] == '#') { e = k; break; }
        while (s < e && (buf[s] == ' ' || buf[s] == '\t' || buf[s] == '\r')) ++s;
        while (e > s && (buf[e - 1] == ' ' || buf[e - 1] == '\t' || buf[e - 1] == '\r')) --e;
        if (s == e) continue;
        if (buf[s] == '[') {
            if (section == 2 && peerKey) ++peersWithKey;
            peerKey = false;
            if (EqNoCase(buf + s, e - s, "[interface]")) { section = 1; ++interfaces; }
            else if (EqNoCase(buf + s, e - s, "[peer]")) { section = 2; ++peers; }
            else section = 3;
            continue;
        }
        DWORD eq = s;
        while (eq < e && buf[eq] != '=') ++eq;
        if (eq == e) continue;
        DWORD keyEnd = eq;
        while (keyEnd > s && (buf[keyEnd - 1] == ' ' || buf[keyEnd - 1] == '\t')) --keyEnd;
        DWORD v = eq + 1;
        while (v < e && (buf[v] == ' ' || buf[v] == '\t')) ++v;
        if (v == e) continue;   // leerer Wert zaehlt nicht
        if (section == 1 && EqNoCase(buf + s, keyEnd - s, "privatekey")) privateKey = true;
        if (section == 2 && EqNoCase(buf + s, keyEnd - s, "publickey")) peerKey = true;
    }
    if (section == 2 && peerKey) ++peersWithKey;
    const char* missing = interfaces == 0 ? "[Interface]" : !privateKey ? "PrivateKey"
                        : peers == 0 ? "[Peer]" : peersWithKey < peers ? "PublicKey" : nullptr;
    if (interfaces > 1) {
        Err(T(L"Fehler: %ls enthält mehr als eine [Interface]-Sektion.\n"), path);
        return false;
    }
    if (missing) {
        Err(T(L"Fehler: %ls ist keine vollständige WireGuard-Konfiguration («%hs» fehlt).\n"), path, missing);
        return false;
    }
    return true;
}

bool ReadTunnelConf(const wchar_t* path, unsigned char* buf, DWORD& len) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) { PrintError(path, GetLastError()); return false; }
    LARGE_INTEGER size;
    const bool ok = GetFileSizeEx(f, &size) && size.QuadPart > 0 && size.QuadPart <= kMaxTunnelBytes &&
                    ReadFile(f, buf, static_cast<DWORD>(size.QuadPart), &len, nullptr) && len == size.QuadPart;
    CloseHandle(f);
    if (!ok) {
        SecureZeroMemory(buf, kMaxTunnelBytes);
        Err(T(L"Fehler: %ls ist leer, zu gross oder nicht lesbar.\n"), path);
        return false;
    }
    if (!CheckTunnelConf(path, buf, len)) {
        SecureZeroMemory(buf, kMaxTunnelBytes);
        return false;
    }
    return true;
}

// Gleiche Datei (gleiches Volume, gleiche Datei-ID) - unabhaengig von der Schreibweise des Pfads.
bool SameFile(const wchar_t* a, const wchar_t* b) {
    auto info = [](const wchar_t* path, BY_HANDLE_FILE_INFORMATION& fi) {
        ZeroMemory(&fi, sizeof fi);
        HANDLE h = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        const bool ok = GetFileInformationByHandle(h, &fi) != FALSE;
        CloseHandle(h);
        return ok;
    };
    BY_HANDLE_FILE_INFORMATION fa, fb;
    return info(a, fa) && info(b, fb) && fa.dwVolumeSerialNumber == fb.dwVolumeSerialNumber &&
           fa.nFileIndexHigh == fb.nFileIndexHigh && fa.nFileIndexLow == fb.nFileIndexLow;
}

// Wiederherstellung: liest eine von WG-AutoSwitch gespeicherte <name>.conf.dpapi (DPAPI dieses Rechners,
// Beschreibung = Tunnelname), entschluesselt sie nach buf und prueft den Inhalt wie eine .conf.
bool ReadTunnelDpapi(const wchar_t* path, const wchar_t* stem, unsigned char* buf, DWORD& len) {
    len = 0;
    BYTE* enc = nullptr;
    DWORD encLen = 0;
    if (!ReadSmallFile(path, kMaxTunnelFileBytes, false, enc, encLen)) { PrintError(path, GetLastError()); return false; }
    BYTE* plain = nullptr;
    DWORD plainLen = 0;
    const bool ok = UnprotectTunnelData(enc, encLen, stem, plain, plainLen);
    const DWORD ue = ok ? NO_ERROR : GetLastError();
    LocalFree(enc);
    if (!ok) {
        Err(T(L"Fehler: %ls lässt sich nicht entschlüsseln (Fehler %lu). Verschlüsselte Tunneldateien gelten nur auf dem Rechner, auf dem sie gespeichert wurden, und nur unter ihrem ursprünglichen Namen.\n"),
            path, ue);
        return false;
    }
    const bool fits = plainLen > 0 && plainLen <= kMaxTunnelBytes;
    if (fits) {
        memcpy(buf, plain, plainLen);
        len = plainLen;
    }
    SecureZeroMemory(plain, plainLen);
    LocalFree(plain);
    if (!fits) {
        Err(T(L"Fehler: %ls ist leer, zu gross oder nicht lesbar.\n"), path);
        return false;
    }
    if (!CheckTunnelConf(path, buf, len)) {
        SecureZeroMemory(buf, kMaxTunnelBytes);
        len = 0;
        return false;
    }
    return true;
}

// Quelle IST die gespeicherte Datei: nicht durch sich selbst ersetzen, nur den Dienst (neu) einrichten.
// Nutzt ein vorhandener Dienst gleichen Namens eine andere Datei, wird er transaktional umgestellt.
bool InstallFromStoredFile(SC_HANDLE scm, const wchar_t* stem, const wchar_t* stored, const BYTE* plain, DWORD len,
                           const wchar_t* sid) {
    const TState before = QueryTunnel(scm, stem);
    if (before == TState::Error) { PrintError(stem, ERROR_ACCESS_DENIED); return false; }
    if (before != TState::Missing) {
        wchar_t conf[MAX_PATH];
        if (!TunnelServiceConfPath(scm, stem, conf, _countof(conf)) || !SameFile(conf, stored))
            return InstallTunnelTx(scm, stem, plain, len, sid);
    } else {
        const DWORD rc = RunWireGuard(L"/installtunnelservice", stored);
        if (rc != 0 || !WaitServiceExists(scm, stem, true)) {
            PrintError(L"wireguard.exe /installtunnelservice", rc ? rc : ERROR_SERVICE_DOES_NOT_EXIST);
            return false;
        }
        const DWORD se = StopTunnel(scm, stem);   // ab jetzt entscheidet WG-AutoSwitch
        if (se != NO_ERROR) Warn(T(L"WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), T(L"Tunnel anhalten"), se);
    }
    if (!PrepareTunnelService(scm, stem, sid))
        Warn(T(L"WARNUNG: Rechte für «%ls» nicht vollständig gesetzt (erst «wgas install»?).\n"), stem);
    return true;
}

// Ist der Standardtunnel der Konfiguration nicht installiert (Beispielkonfiguration), den ersten Import
// eintragen - ueber denselben gepruefen, atomaren Weg wie setconfig. Danach Fail-safe nachfuehren.
bool AdoptImportedDefault(SC_HANDLE scm, const wchar_t* imported, const wchar_t* sid) {
    if (!FileExists(g_paths.cfg)) return true;
    wchar_t err[512];
    if (!ConfigIsSecure(g_paths, err, _countof(err))) {   // nichts aus einer unsicheren Datei uebernehmen
        Warn(T(L"WARNUNG: %ls\n"), err);
        return true;
    }
    static Config cfg;
    if (!LoadConfig(g_paths.cfg, cfg, err, _countof(err))) return true;   // fehlerhafte Benutzerkonfiguration nicht still ersetzen
    if (QueryTunnel(scm, cfg.tunnels[cfg.defaultTunnel]) == TState::Missing) {
        const int idx = AddTunnel(cfg, imported);
        if (idx < 0) {
            Err(T(L"Fehler: config.ini enthält schon %d Tunnel.\n"), kMaxTunnels);
            return false;
        }
        cfg.defaultTunnel = idx;
        if (!CommitConfig(cfg, sid)) return false;
        Out(T(L"default_tunnel = %ls in config.ini eingetragen.\n"), imported);
    }
    return CommitFailsafe(cfg);
}

int CmdImport(int count, wchar_t** files) {
    if (!RequireAdmin()) return 1;
    if (!FileExists(g_paths.wgExe)) { PrintError(T(L"WireGuard für Windows nicht installiert"), ERROR_FILE_NOT_FOUND); return 1; }
    wchar_t sid[128] = L"";
    const bool haveSid = GetServiceSidString(sid, _countof(sid));
    wchar_t dataSddl[256];
    const bool sddlOk = AdminSddl(true, haveSid ? sid : nullptr, dataSddl, _countof(dataSddl));
    if (!sddlOk || !CreateSecureDir(g_paths.dataDir, dataSddl) ||
        !CreateSecureDir(g_paths.tunDir, kSddlAdminDir)) {
        PrintError(T(L"Dateirechte setzen"), GetLastError());
        return 1;
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { PrintError(T(L"Dienststeuerung öffnen"), GetLastError()); return 1; }
    static unsigned char buf[kMaxTunnelBytes];
    wchar_t firstImported[kNameLen] = L"";
    int failures = 0;
    bool anyPlain = false;

    for (int i = 0; i < count; ++i) {
        const wchar_t* src = files[i];
        const wchar_t* base = src;
        for (const wchar_t* p = src; *p; ++p) if (*p == L'\\' || *p == L'/') base = p + 1;
        // <name>.conf (Klartext) oder <name>.conf.dpapi (Sicherung aus dem Tunnelordner dieses Rechners)
        const int bn = StrLen(base);
        const int dn = StrLen(kDpapiSuffix), pn = StrLen(kPlainSuffix);
        const bool isDpapi = bn > dn && StrIEq(base + bn - dn, kDpapiSuffix);
        const int sn = isDpapi ? dn : pn;
        if (!isDpapi && !(bn > pn && StrIEq(base + bn - pn, kPlainSuffix))) {
            Err(T(L"Fehler: %ls – erwartet wird eine .conf- oder .conf.dpapi-Datei.\n"), src);
            ++failures;
            continue;
        }
        wchar_t stem[MAX_PATH];
        StrCopy(stem, static_cast<SizeT>(bn - sn + 1 < MAX_PATH ? bn - sn + 1 : MAX_PATH), base);
        if (!IsValidTunnelName(stem)) {
            Err(T(L"Fehler: Dateiname «%ls» ist kein gültiger Tunnelname (A-Z a-z 0-9 _ = + . -, max. 32).\n"), base);
            ++failures;
            continue;
        }
        DWORD len = 0;
        if (!(isDpapi ? ReadTunnelDpapi(src, stem, buf, len) : ReadTunnelConf(src, buf, len))) { ++failures; continue; }
        const DWORD skip = (len >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF) ? 3 : 0;   // UTF-8-BOM
        wchar_t stored[MAX_PATH];
        const bool fromStore = isDpapi && TunnelFilePath(g_paths, stem, true, stored, MAX_PATH) && SameFile(src, stored);
        // Verschluesselt und transaktional - ein Fehler laesst den bisherigen Tunnel unangetastet.
        const bool ok = fromStore
            ? InstallFromStoredFile(scm, stem, stored, buf + skip, len - skip, haveSid ? sid : nullptr)
            : InstallTunnelTx(scm, stem, buf + skip, len - skip, haveSid ? sid : nullptr);
        SecureZeroMemory(buf, sizeof buf);
        if (ok && !isDpapi) anyPlain = true;
        if (!ok) { ++failures; continue; }
        if (!firstImported[0]) StrCopy(firstImported, kNameLen, stem);
        Out(T(L"Tunnel «%ls» importiert.\n"), stem);
    }

    if (firstImported[0]) {
        if (!AdoptImportedDefault(scm, firstImported, haveSid ? sid : nullptr)) ++failures;
        if (!g_guiMode && anyPlain)
            Out(T(L"\nSICHERHEIT: Die Quelldatei enthält den privaten Schlüssel. Bitte löschen,\n            die Kopie liegt geschützt in %ls.\n"), g_paths.tunDir);
        if (!NotifyService()) ++failures;
    }
    CloseServiceHandle(scm);
    return failures ? 1 : 0;
}

// force (/force): auch entfernen, wenn sich eine vorhandene config.ini nicht lesen laesst.
int CmdRemove(const wchar_t* name, bool force) {
    if (!RequireAdmin()) return 1;
    if (!IsValidTunnelName(name)) { Err(T(L"Ungültiger Tunnelname.\n")); return 2; }
    // Einen Tunnel, den config.ini oder der Fail-safe noch braucht, nicht entfernen.
    wchar_t err[512];
    static Config cfg;
    if (LoadConfig(g_paths.cfg, cfg, err, _countof(err))) {
        for (int i = 0; i < cfg.tunnelCount; ++i) {
            if (StrIEq(cfg.tunnels[i], name)) {
                Err(T(L"Fehler: config.ini verwendet «%ls» noch (Standardtunnel oder Regel). Bitte zuerst dort einen anderen Tunnel wählen.\n"), name);
                return 1;
            }
        }
    } else if (FileExists(g_paths.cfg) && !force) {
        // Ungueltige Datei: ob sie den Tunnel noch braucht, laesst sich nicht pruefen - nicht still entfernen.
        Err(T(L"Fehler: config.ini ist ungültig (%ls), daher lässt sich nicht prüfen, ob sie «%ls» noch verwendet. Bitte zuerst die Konfiguration korrigieren, oder trotzdem entfernen mit «wgas remove %ls /force».\n"),
            err, name, name);
        return 1;
    }
    wchar_t failsafe[kNameLen];
    if (RegReadFailsafe(failsafe, kNameLen) && StrIEq(failsafe, name)) {
        Err(T(L"Fehler: «%ls» ist der Fail-safe-Tunnel. Bitte zuerst einen anderen installierten Standardtunnel festlegen und übernehmen.\n"), name);
        return 1;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { PrintError(T(L"Dienststeuerung öffnen"), GetLastError()); return 1; }
    const bool removed = RemoveTunnel(scm, name);   // Dateien erst nach erfolgreicher Deinstallation
    CloseServiceHandle(scm);
    if (!removed) return 1;
    Out(T(L"Tunnel «%ls» entfernt.\n"), name);
    return NotifyService() ? 0 : 1;
}

// Uebernimmt eine von der Oberflaeche erzeugte Konfiguration (keine Geheimnisse darin).
// Die Quelle liegt im Temp-Ordner des Benutzers: einmal ueber ein Handle lesen (Reparse-Points
// und harte Links abgelehnt), nie loeschen - das Aufraeumen ist Sache der Oberflaeche.
// Eine vorhandene, aber ungueltige config.ini wird nur mit /force ersetzt; die bisherige Datei
// bleibt immer als config.ini.bak erhalten.
int CmdSetConfig(const wchar_t* src, bool force) {
    if (!RequireAdmin()) return 1;
    wchar_t sid[128] = L"";
    const bool haveSid = GetServiceSidString(sid, _countof(sid));
    wchar_t dataSddl[256];
    const bool sddlOk = AdminSddl(true, haveSid ? sid : nullptr, dataSddl, _countof(dataSddl));
    if (!sddlOk || !CreateSecureDir(g_paths.dataDir, dataSddl)) {
        PrintError(T(L"Dateirechte setzen"), GetLastError());
        return 1;
    }
    if (FileExists(g_paths.cfg) && !force) {
        static Config cur;
        wchar_t err[512];
        if (!LoadConfig(g_paths.cfg, cur, err, _countof(err))) {
            Err(T(L"Fehler: Die bisherige config.ini ist ungültig (%ls).\nSie wird nur mit «wgas setconfig <datei> /force» ersetzt; die alte Datei bleibt dann als config.ini.bak erhalten.\n"), err);
            return 1;
        }
    }
    BYTE* data = nullptr;
    DWORD len = 0;
    if (!ReadSmallFile(src, kMaxConfigBytes, true, data, len)) {
        PrintError(src, GetLastError());
        return 1;
    }
    const bool committed = CommitConfigBytes(data, len, haveSid ? sid : nullptr, g_cfg);
    LocalFree(data);
    if (!committed) return 1;
    const bool failsafeOk = CommitFailsafe(g_cfg);
    const bool notified = NotifyService();
    return failsafeOk && notified ? 0 : 1;
}

// =====================================================================================
// Sicherung und Wiederherstellung: wgas backup|restore <datei> [/pwfile:<pfad>]
// =====================================================================================

constexpr int   kMaxPwChars     = 256;
constexpr DWORD kMaxPwFileBytes = 4096;

// Passwort als UTF-8 (Eingabe fuer PBKDF2). Wird nach Gebrauch mit SecureZeroMemory geloescht.
struct Password {
    char  utf8[kMaxPwChars * 4 + 4];
    DWORD len;
};

// Zeichen (Codepunkte) einer UTF-16-Folge: niedrige Surrogate zaehlen nicht mit.
int CountChars(const wchar_t* s, int n) {
    int c = 0;
    for (int i = 0; i < n; ++i)
        if (s[i] < 0xDC00 || s[i] > 0xDFFF) ++c;
    return c;
}

DWORD g_savedConsoleMode;
bool  g_consoleModeSaved;

// Strg+C waehrend der Eingabe: Echo wieder einschalten, dann beendet Windows den Prozess wie gewohnt.
BOOL WINAPI RestoreEchoHandler(DWORD) {
    if (g_consoleModeSaved) SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), g_savedConsoleMode);
    return FALSE;
}

// Liest eine Zeile von der Konsole ohne Echo. out wird bei jedem Fehler geloescht.
bool PromptPassword(const wchar_t* prompt, wchar_t* out, int cap, int& n) {
    n = 0;
    out[0] = 0;
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (g_guiMode || g_silentMode || !in || in == INVALID_HANDLE_VALUE || !GetConsoleMode(in, &mode)) {
        Err(T(L"Fehler: Keine Konsole für die Passworteingabe. Passwort mit /pwfile:<datei> angeben.\n"));
        return false;
    }
    g_savedConsoleMode = mode;
    g_consoleModeSaved = true;
    SetConsoleCtrlHandler(RestoreEchoHandler, TRUE);
    SetConsoleMode(in, (mode & ~static_cast<DWORD>(ENABLE_ECHO_INPUT)) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    Out(L"%ls", prompt);
    fflush(stdout);
    DWORD got = 0;
    const BOOL ok = ReadConsoleW(in, out, static_cast<DWORD>(cap - 1), &got, nullptr);
    const DWORD re = ok ? NO_ERROR : GetLastError();
    SetConsoleMode(in, mode);
    SetConsoleCtrlHandler(RestoreEchoHandler, FALSE);
    g_consoleModeSaved = false;
    Out(L"\n");
    if (!ok) {
        SecureZeroMemory(out, static_cast<SizeT>(cap) * sizeof(wchar_t));
        PrintError(T(L"Passworteingabe"), re);
        return false;
    }
    int len = static_cast<int>(got < static_cast<DWORD>(cap - 1) ? got : static_cast<DWORD>(cap - 1));
    out[len] = 0;
    bool complete = false;   // ganze Zeile gelesen (Zeilenende dabei)?
    while (len > 0 && (out[len - 1] == L'\n' || out[len - 1] == L'\r')) {
        if (out[len - 1] == L'\n') complete = true;
        out[--len] = 0;
    }
    if (!complete || len > kMaxPwChars * 2) {
        FlushConsoleInputBuffer(in);
        SecureZeroMemory(out, static_cast<SizeT>(cap) * sizeof(wchar_t));
        Err(T(L"Fehler: Das Passwort ist zu lang (höchstens %d Zeichen).\n"), kMaxPwChars);
        return false;
    }
    n = len;
    return true;
}

// Gehoert die geoeffnete Datei dem aufrufenden Benutzer? Nur dann darf der Admin-Prozess sie ueberschreiben
// und loeschen: eine Datei des Benutzers kann er ohnehin selbst aendern (kein Umweg ueber Links/Junctions
// auf fremde Dateien).
bool OwnedByCaller(HANDLE f) {
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(f, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS)
        return false;
    bool mine = false;
    HANDLE tok = nullptr;
    if (owner && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        union { TOKEN_USER tu; BYTE raw[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } u;
        DWORD need = 0;
        if (GetTokenInformation(tok, TokenUser, &u, sizeof u, &need)) mine = EqualSid(owner, u.tu.User.Sid) != FALSE;
        CloseHandle(tok);
    }
    LocalFree(sd);
    return mine;
}

// /pwfile: UTF-8 (BOM und Zeilenende am Schluss werden ignoriert). Lesen, ueberschreiben und loeschen ueber
// EIN Handle (keine Reparse-Points, keine harten Links, nur eigene Dateien des Benutzers).
bool ReadPasswordFile(const wchar_t* path, Password& pw) {
    pw.len = 0;
    bool canWipe = true;
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE | DELETE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (f == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED) {
        canWipe = false;   // z. B. schreibgeschuetzt: nur lesen
        f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    }
    if (f == INVALID_HANDLE_VALUE) { PrintError(path, GetLastError()); return false; }
    BY_HANDLE_FILE_INFORMATION fi;
    ZeroMemory(&fi, sizeof fi);
    if (!GetFileInformationByHandle(f, &fi) || (fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        fi.nNumberOfLinks != 1) {
        CloseHandle(f);
        Err(T(L"Fehler: Die Passwortdatei %ls wird nicht gelesen (Verknüpfung, harter Link oder Verzeichnis).\n"), path);
        return false;
    }
    if (canWipe && !OwnedByCaller(f)) canWipe = false;
    static BYTE raw[kMaxPwFileBytes];
    DWORD got = 0;
    const bool sizeOk = fi.nFileSizeHigh == 0 && fi.nFileSizeLow > 0 && fi.nFileSizeLow <= kMaxPwFileBytes;
    const bool readOk = sizeOk && ReadFile(f, raw, fi.nFileSizeLow, &got, nullptr) && got == fi.nFileSizeLow;
    bool wiped = false;
    if (canWipe) {
        static const BYTE zero[kMaxPwFileBytes] = {};
        LARGE_INTEGER start;
        start.QuadPart = 0;
        DWORD w = 0;
        const DWORD n = sizeOk ? fi.nFileSizeLow : 0;
        if (n && SetFilePointerEx(f, start, nullptr, FILE_BEGIN) && WriteFile(f, zero, n, &w, nullptr)) FlushFileBuffers(f);
        FILE_DISPOSITION_INFO di;
        di.DeleteFile = TRUE;
        wiped = SetFileInformationByHandle(f, FileDispositionInfo, &di, sizeof di) != FALSE;
    }
    CloseHandle(f);
    if (!wiped)
        Warn(T(L"WARNUNG: Die Passwortdatei %ls wurde nicht gelöscht (sie gehört nicht dem aufrufenden Benutzer oder ist schreibgeschützt). Bitte selbst löschen.\n"), path);

    DWORD s = (got >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) ? 3 : 0;
    DWORD e = got;
    while (e > s && (raw[e - 1] == '\n' || raw[e - 1] == '\r')) --e;
    static wchar_t wide[kMaxPwFileBytes];
    const int wn = (readOk && e > s)
        ? MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char*>(raw + s), static_cast<int>(e - s), wide, _countof(wide))
        : 0;
    bool ok = wn > 0 && e - s < sizeof pw.utf8 && CountChars(wide, wn) <= kMaxPwChars;
    for (int i = 0; ok && i < wn; ++i) if (wide[i] == 0 || wide[i] == L'\r' || wide[i] == L'\n') ok = false;
    if (ok) {
        memcpy(pw.utf8, raw + s, e - s);
        pw.len = e - s;
    }
    SecureZeroMemory(raw, sizeof raw);
    SecureZeroMemory(wide, sizeof wide);
    if (!ok) {
        Err(T(L"Fehler: Die Passwortdatei %ls ist leer, zu gross oder kein UTF-8 (höchstens %d Zeichen, eine Zeile).\n"), path, kMaxPwChars);
        return false;
    }
    return true;
}

// Passwort aus /pwfile oder von der Konsole (Sicherung: zweimal, mindestens kMinBackupPasswordChars Zeichen).
// prompt: Text der ersten Abfrage (nullptr = Sicherung bzw. Wiederherstellung). asciiOnly: nur druckbares ASCII
// (ZIP-Export), geprueft vor der zweiten Abfrage.
bool PasswordAsciiOk(const wchar_t* s, int n) {
    for (int i = 0; i < n; ++i)
        if (s[i] < 0x20 || s[i] > 0x7E) return false;
    return true;
}

void ErrZipPasswordAscii() {
    Err(T(L"Fehler: Für das ZIP-Archiv nur Buchstaben ohne Umlaute, Ziffern, Leer- und Satzzeichen verwenden (ASCII). Andere Zeichen kodieren ZIP-Programme unterschiedlich; das Archiv liesse sich dann nicht überall öffnen.\n"));
}

bool GetBackupPassword(const wchar_t* pwfile, bool forBackup, Password& pw, const wchar_t* prompt = nullptr, bool asciiOnly = false) {
    ZeroMemory(&pw, sizeof pw);
    if (pwfile) {
        if (!ReadPasswordFile(pwfile, pw)) return false;
        // Codepunkte = Startbytes der (bereits geprueften) UTF-8-Folge
        int chars = 0;
        for (DWORD i = 0; i < pw.len; ++i) if ((static_cast<unsigned char>(pw.utf8[i]) & 0xC0u) != 0x80u) ++chars;
        if (forBackup && chars < kMinBackupPasswordChars) {
            SecureZeroMemory(&pw, sizeof pw);
            Err(T(L"Fehler: Das Passwort muss mindestens %d Zeichen lang sein.\n"), kMinBackupPasswordChars);
            return false;
        }
        if (asciiOnly && !ZipAesPasswordOk(reinterpret_cast<const BYTE*>(pw.utf8), pw.len)) {
            SecureZeroMemory(&pw, sizeof pw);
            ErrZipPasswordAscii();
            return false;
        }
        return true;
    }
    static wchar_t a[kMaxPwChars * 2 + 8], b[kMaxPwChars * 2 + 8];
    int an = 0, bn = 0;
    if (!prompt) prompt = forBackup ? T(L"Passwort für die Sicherung: ") : T(L"Passwort der Sicherung: ");
    bool ok = PromptPassword(prompt, a, _countof(a), an);
    if (ok && an == 0) {
        Err(T(L"Fehler: Kein Passwort angegeben.\n"));
        ok = false;
    } else if (ok && CountChars(a, an) > kMaxPwChars) {
        Err(T(L"Fehler: Das Passwort ist zu lang (höchstens %d Zeichen).\n"), kMaxPwChars);
        ok = false;
    } else if (ok && forBackup && CountChars(a, an) < kMinBackupPasswordChars) {
        Err(T(L"Fehler: Das Passwort muss mindestens %d Zeichen lang sein.\n"), kMinBackupPasswordChars);
        ok = false;
    } else if (ok && asciiOnly && !PasswordAsciiOk(a, an)) {
        ErrZipPasswordAscii();
        ok = false;
    }
    if (ok && forBackup) {
        ok = PromptPassword(T(L"Passwort wiederholen: "), b, _countof(b), bn);
        if (ok && (bn != an || memcmp(a, b, static_cast<SizeT>(an) * sizeof(wchar_t)) != 0)) {
            Err(T(L"Fehler: Die Passwörter stimmen nicht überein.\n"));
            ok = false;
        }
    }
    if (ok) {
        const int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, a, an, pw.utf8, static_cast<int>(sizeof pw.utf8), nullptr, nullptr);
        if (n <= 0) {
            Err(T(L"Fehler: Das Passwort enthält ungültige Zeichen.\n"));
            ok = false;
        } else {
            pw.len = static_cast<DWORD>(n);
        }
    }
    SecureZeroMemory(a, sizeof a);
    SecureZeroMemory(b, sizeof b);
    if (!ok) SecureZeroMemory(&pw, sizeof pw);
    return ok;
}

// Haengt «name» an eine Komma-Liste an (Meldungen mit mehreren Tunneln).
void AppendName(wchar_t* list, size_t cap, const wchar_t* name) {
    Appendf(list, cap, list[0] ? L", «%ls»" : L"«%ls»", name);
}

// Tunnel, die die Regeln verwenden oder als Dienst installiert sind, aber nicht unter den gespeicherten
// (saved) - z. B. in der WireGuard-App angelegt. Ihre Schluessel kennt WG-AutoSwitch nicht; die Sicherung
// soll sie nennen statt sie still wegzulassen.
void ListUnsavedTunnels(const wchar_t (*saved)[kNameLen], int n, wchar_t* out, size_t cap) {
    out[0] = 0;
    static Config cfg;
    wchar_t err[512];
    const bool cfgOk = LoadConfig(g_paths.cfg, cfg, err, _countof(err));
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    const DWORD scmErr = scm ? NO_ERROR : GetLastError();
    KnownTunnels k;
    if (!EnumTunnels(scm, cfgOk ? &cfg : nullptr, k)) {
        const DWORD e = scm ? GetLastError() : scmErr;
        Warn(T(L"WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), T(L"Tunnel-Dienste auflisten"), e ? e : ERROR_NOT_ENOUGH_MEMORY);
    }
    if (scm) CloseServiceHandle(scm);
    for (int i = 0; i < k.n; ++i) {
        bool found = false;
        for (int j = 0; j < n && !found; ++j) found = StrIEq(saved[j], k.names[i]);
        if (!found) AppendName(out, cap, k.names[i]);
    }
}

// Namen der von WG-AutoSwitch gespeicherten Tunnel: Dateien <name>.conf.dpapi bzw. Altbestand <name>.conf im
// Tunnelordner, je Name einmal. Kein Tunnelordner = keine Tunnel. false = Meldung ist ausgegeben.
bool ListSavedTunnels(wchar_t (*names)[kNameLen], int cap, int& n) {
    n = 0;
    wchar_t pattern[MAX_PATH];
    if (!FormatExact(pattern, _countof(pattern), L"%ls\\*", g_paths.tunDir)) { PrintError(g_paths.tunDir, ERROR_FILENAME_EXCED_RANGE); return false; }
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return true;
        PrintError(g_paths.tunDir, e);
        return false;
    }
    bool ok = true;
    do {
        if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        const int fl = StrLen(fd.cFileName);
        const int dn = StrLen(kDpapiSuffix), pn = StrLen(kPlainSuffix);
        int stemLen = 0;
        if (fl > dn && StrIEq(fd.cFileName + fl - dn, kDpapiSuffix)) stemLen = fl - dn;
        else if (fl > pn && StrIEq(fd.cFileName + fl - pn, kPlainSuffix)) stemLen = fl - pn;
        if (stemLen <= 0 || stemLen >= kNameLen) continue;
        wchar_t stem[kNameLen];
        StrCopy(stem, static_cast<SizeT>(stemLen + 1), fd.cFileName);
        if (!IsValidTunnelName(stem)) continue;
        bool dup = false;
        for (int i = 0; i < n && !dup; ++i) dup = StrIEq(names[i], stem);
        if (dup) continue;
        if (n >= cap) {
            Err(T(L"Fehler: Zu viele Tunnel (höchstens %d).\n"), cap);
            ok = false;
            break;
        }
        StrCopy(names[n++], kNameLen, stem);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return ok;
}

// Liest config.ini und alle von WG-AutoSwitch gespeicherten Tunnel (entschluesselt) in den Container.
// notSaved: Tunnel, die nicht hineinkommen (siehe ListUnsavedTunnels). false = Meldung ist ausgegeben.
bool CollectBackup(BackupBuf& b, int& tunnels, wchar_t* notSaved, size_t notSavedCap) {
    tunnels = 0;
    notSaved[0] = 0;
    if (!FileExists(g_paths.cfg)) {
        Err(T(L"Fehler: Keine config.ini vorhanden (%ls) – es gibt nichts zu sichern.\n"), g_paths.cfg);
        return false;
    }
    BYTE* cfg = nullptr;
    DWORD cfgLen = 0;
    if (!ReadSmallFile(g_paths.cfg, kMaxConfigBytes, true, cfg, cfgLen)) {
        PrintError(g_paths.cfg, GetLastError());
        return false;
    }
    const bool cfgOk = BackupAddEntry(b, kBackupConfig, L"config.ini", cfg, cfgLen);
    const DWORD ce = GetLastError();
    LocalFree(cfg);
    if (!cfgOk) { PrintError(g_paths.cfg, ce); return false; }

    static wchar_t names[kBackupMaxEntries][kNameLen];
    int n = 0;
    if (!ListSavedTunnels(names, kBackupMaxEntries - 1, n)) return false;
    bool ok = true;
    for (int i = 0; ok && i < n; ++i) {
        BYTE* plain = nullptr;
        DWORD len = 0;
        DWORD e = NO_ERROR;
        if (!ReadTunnelConfig(g_paths, names[i], plain, len)) e = GetLastError();
        else if (!BackupAddEntry(b, kBackupTunnel, names[i], plain, len)) e = len > kMaxTunnelBytes ? ERROR_FILE_TOO_LARGE : GetLastError();
        if (plain) {
            SecureZeroMemory(plain, len);
            LocalFree(plain);
        }
        if (e != NO_ERROR) {
            Err(T(L"Fehler: Tunnel «%ls» lässt sich nicht sichern (Fehler %lu). Die Sicherung wurde abgebrochen.\n"), names[i], e);
            ok = false;
        } else {
            ++tunnels;
        }
    }
    if (ok) ListUnsavedTunnels(names, n, notSaved, notSavedCap);
    return ok;
}

// Prueft die zurueckgelesene Datei (Inhalt, Laenge, Kontext des Aufrufers).
using VerifyWritten = bool (*)(const BYTE* data, DWORD len, const void* ctx);

// Schreibt atomar: neue Nachbardatei, auf die Platte, zuruecklesen und mit verify pruefen, dann per Umbenennen
// ersetzen. Bei jedem Fehler bleibt eine vorhandene Zieldatei unveraendert. failFmt: Meldung mit %lu (Fehler).
bool WriteVerifiedFile(const wchar_t* target, const BYTE* data, DWORD len, DWORD maxLen, VerifyWritten verify,
                       const void* ctx, const wchar_t* failFmt) {
    wchar_t tmp[MAX_PATH + 32];
    if (!FormatExact(tmp, _countof(tmp), L"%ls.%lu.tmp", target, GetCurrentProcessId()) || StrLen(tmp) >= MAX_PATH) {
        PrintError(target, ERROR_FILENAME_EXCED_RANGE);
        return false;
    }
    HANDLE f = CreateFileW(tmp, GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) { PrintError(tmp, GetLastError()); return false; }
    DWORD w = 0, err = NO_ERROR;
    if (!WriteFile(f, data, len, &w, nullptr)) err = GetLastError();
    else if (w != len) err = ERROR_WRITE_FAULT;
    else if (!FlushFileBuffers(f)) err = GetLastError();
    CloseHandle(f);
    if (err == NO_ERROR) {
        BYTE* back = nullptr;
        DWORD backLen = 0;
        if (!ReadSmallFile(tmp, maxLen, true, back, backLen)) {
            err = GetLastError();
        } else {
            if (backLen != len || memcmp(back, data, len) != 0 || !verify(back, backLen, ctx)) err = ERROR_INVALID_DATA;
            SecureZeroMemory(back, backLen);
            LocalFree(back);
        }
        if (err != NO_ERROR) {
            DeleteFileW(tmp);
            Err(failFmt, err);
            return false;
        }
    }
    if (err == NO_ERROR && !MoveFileExW(tmp, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) err = GetLastError();
    if (err != NO_ERROR) {
        DeleteFileW(tmp);
        PrintError(target, err);
        return false;
    }
    return true;
}

// Sicherung: zuruecklesen, mit dem Passwort entschluesseln und mit dem Klartext vergleichen.
struct BackupCheck {
    const BackupBuf* plain;
    const Password*  pw;
};

bool WriteBackupFile(const wchar_t* target, const BYTE* data, DWORD len, const BackupBuf& plain, const Password& pw) {
    const BackupCheck c = { &plain, &pw };
    auto verify = [](const BYTE* d, DWORD n, const void* ctx) {
        const BackupCheck& k = *static_cast<const BackupCheck*>(ctx);
        BYTE* check = nullptr;
        DWORD checkLen = 0;
        const bool ok = BackupDecrypt(d, n, reinterpret_cast<const BYTE*>(k.pw->utf8), k.pw->len, check, checkLen) &&
                        checkLen == k.plain->len && memcmp(check, k.plain->p, k.plain->len) == 0;
        BackupFreeBytes(check, checkLen);
        return ok;
    };
    return WriteVerifiedFile(target, data, len, kBackupMaxFileBytes, verify, &c,
                             T(L"Fehler: Die geschriebene Sicherung liess sich nicht prüfen (Fehler %lu) und wurde verworfen.\n"));
}

int CmdBackup(const wchar_t* file, const Password& pw) {
    BackupBuf b = {};
    int tunnels = 0;
    int rc = 1;
    wchar_t notSaved[kMaxKnown * (kNameLen + 4)];
    if (CollectBackup(b, tunnels, notSaved, _countof(notSaved))) {
        BYTE* enc = nullptr;
        DWORD encLen = 0;
        if (!BackupEncrypt(b.p, b.len, reinterpret_cast<const BYTE*>(pw.utf8), pw.len, kBackupIterations, enc, encLen)) {
            PrintError(T(L"Sicherung verschlüsseln"), GetLastError());
        } else if (WriteBackupFile(file, enc, encLen, b, pw)) {
            wchar_t full[MAX_PATH];
            const DWORD fn = GetFullPathNameW(file, MAX_PATH, full, nullptr);
            Out(T(L"Sicherung gespeichert: %ls\nInhalt: config.ini und %d Tunnel, verschlüsselt mit AES-256-GCM (Schlüssel aus dem Passwort, PBKDF2-HMAC-SHA256).\n"),
                fn && fn < MAX_PATH ? full : file, tunnels);
            if (tunnels > 0)
                Out(T(L"WICHTIG: Die Datei enthält die privaten Schlüssel der Tunnel und ist nur durch das Passwort geschützt. Ohne das Passwort lässt sie sich nicht wiederherstellen.\n"));
            if (notSaved[0])
                Warn(T(L"WARNUNG: Nicht in der Sicherung: %ls. Diese Tunnel sind nicht in WG-AutoSwitch gespeichert (zum Beispiel in der WireGuard-App angelegt) oder fehlen. Zum Mitsichern ihre .conf-Datei mit «wgas import» (oder Seite «Tunnel» › Importieren) übernehmen und die Sicherung wiederholen.\n"),
                     notSaved);
            rc = 0;
        }
        BackupFreeBytes(enc, encLen);
    }
    BackupBufFree(b);
    return rc;
}

// Tunnel-Export: alle gespeicherten Tunnel als <name>.conf in einem ZIP mit AES-256 (oeffnen mit 7-Zip, WinRAR,
// Keka). Geschrieben wird atomar mit Rueckleseprobe (Passwort, HMAC, Inhalt jeder Datei).
struct ExportCheck {
    const ZipFileIn* files;
    int              n;
    const Password*  pw;
};

int CmdExport(const wchar_t* file, const Password& pw) {
    if (!ZipAesPasswordOk(reinterpret_cast<const BYTE*>(pw.utf8), pw.len)) {
        ErrZipPasswordAscii();
        return 1;
    }
    static wchar_t names[kZipAesMaxFiles][kNameLen];
    static wchar_t zipNames[kZipAesMaxFiles][kNameLen + 8];
    static ZipFileIn files[kZipAesMaxFiles];
    BYTE* plains[kZipAesMaxFiles] = {};
    DWORD lens[kZipAesMaxFiles] = {};
    int n = 0;
    if (!ListSavedTunnels(names, static_cast<int>(kZipAesMaxFiles), n)) return 1;
    if (n == 0) {
        Err(T(L"Fehler: In WG-AutoSwitch sind keine Tunnel gespeichert – es gibt nichts zu exportieren.\n"));
        return 1;
    }
    int rc = 1;
    bool ok = true;
    for (int i = 0; ok && i < n; ++i) {
        DWORD e = NO_ERROR;
        if (!ReadTunnelConfig(g_paths, names[i], plains[i], lens[i])) e = GetLastError() ? GetLastError() : ERROR_INVALID_DATA;
        else if (lens[i] == 0) e = ERROR_INVALID_DATA;
        else if (lens[i] > kMaxTunnelBytes) e = ERROR_FILE_TOO_LARGE;
        else if (!FormatExact(zipNames[i], _countof(zipNames[i]), L"%ls.conf", names[i])) e = ERROR_FILENAME_EXCED_RANGE;
        if (e != NO_ERROR) {
            Err(T(L"Fehler: Tunnel «%ls» lässt sich nicht exportieren (Fehler %lu). Der Export wurde abgebrochen.\n"), names[i], e);
            ok = false;
            break;
        }
        files[i] = { zipNames[i], plains[i], lens[i] };
    }
    if (ok) {
        BYTE* zip = nullptr;
        DWORD zipLen = 0;
        if (!ZipAesBuild(files, n, reinterpret_cast<const BYTE*>(pw.utf8), pw.len, zip, zipLen)) {
            PrintError(T(L"ZIP-Archiv verschlüsseln"), GetLastError());
        } else {
            const ExportCheck c = { files, n, &pw };
            auto verify = [](const BYTE* d, DWORD len, const void* ctx) {
                const ExportCheck& k = *static_cast<const ExportCheck*>(ctx);
                return ZipAesVerify(d, len, k.files, k.n, reinterpret_cast<const BYTE*>(k.pw->utf8), k.pw->len);
            };
            if (WriteVerifiedFile(file, zip, zipLen, kBackupMaxFileBytes, verify, &c,
                                  T(L"Fehler: Das geschriebene ZIP-Archiv liess sich nicht prüfen (Fehler %lu) und wurde verworfen.\n"))) {
                wchar_t full[MAX_PATH];
                const DWORD fn = GetFullPathNameW(file, MAX_PATH, full, nullptr);
                Out(T(L"Tunnel exportiert: %ls\nInhalt: %d Tunnel als .conf-Dateien, verschlüsselt mit AES-256 (ZIP). Öffnen mit 7-Zip, WinRAR oder Keka – der Windows-Explorer kann solche ZIP-Archive nicht entpacken.\n"),
                    fn && fn < MAX_PATH ? full : file, n);
                Out(T(L"WICHTIG: Das Archiv enthält die privaten Schlüssel der Tunnel und ist nur durch das Passwort geschützt. Die Dateinamen (Tunnelnamen) sind darin lesbar.\n"));
                wchar_t notSaved[kMaxKnown * (kNameLen + 4)];
                ListUnsavedTunnels(names, n, notSaved, _countof(notSaved));
                if (notSaved[0])
                    Warn(T(L"WARNUNG: Nicht im Export: %ls. Diese Tunnel sind nicht in WG-AutoSwitch gespeichert (zum Beispiel in der WireGuard-App angelegt) oder fehlen.\n"),
                         notSaved);
                rc = 0;
            }
            BackupFreeBytes(zip, zipLen);
        }
    }
    for (int i = 0; i < n; ++i) {
        if (plains[i]) {
            SecureZeroMemory(plains[i], lens[i]);
            LocalFree(plains[i]);
        }
    }
    SecureZeroMemory(files, sizeof files);
    return rc;
}

// Prueft config.ini-Inhalt wie setconfig (gleicher Parser), ohne die aktive Datei anzufassen.
bool CheckRestoreConfig(const BYTE* data, DWORD len, const wchar_t* sid) {
    wchar_t staged[MAX_PATH], sddl[256];
    const bool sddlOk = AdminSddl(false, sid, sddl, _countof(sddl));
    if (!sddlOk || !FormatExact(staged, _countof(staged), L"%ls.restore.tmp", g_paths.cfg)) {
        PrintError(T(L"config.ini schreiben"), ERROR_FILENAME_EXCED_RANGE);
        return false;
    }
    if (!DeleteFileW(staged) && GetLastError() != ERROR_FILE_NOT_FOUND) { PrintError(staged, GetLastError()); return false; }
    if (!WriteNewSecureFile(staged, data, len, sddl)) { PrintError(staged, GetLastError()); return false; }
    static Config c;
    wchar_t err[512];
    const bool ok = LoadConfig(staged, c, err, _countof(err));
    DeleteFileW(staged);
    if (!ok) Err(T(L"Fehler: Die Konfiguration in der Sicherung ist ungültig: %ls\n"), err);
    return ok;
}

// Tunnel unveraendert (gleicher Inhalt, Dienst nutzt die gespeicherte Datei)? Dann nicht neu installieren:
// ein laufender Tunnel wird so nicht unterbrochen.
bool TunnelUnchanged(SC_HANDLE scm, const wchar_t* name, const BYTE* data, DWORD len) {
    wchar_t stored[MAX_PATH], conf[MAX_PATH];
    if (QueryTunnel(scm, name) == TState::Missing || !TunnelFilePath(g_paths, name, true, stored, MAX_PATH) ||
        !FileExists(stored) || !TunnelServiceConfPath(scm, name, conf, _countof(conf)) || !SameFile(conf, stored))
        return false;
    BYTE* cur = nullptr;
    DWORD curLen = 0;
    if (!ReadTunnelConfig(g_paths, name, cur, curLen)) return false;
    const bool same = curLen == len && memcmp(cur, data, len) == 0;
    SecureZeroMemory(cur, curLen);
    LocalFree(cur);
    return same;
}

// Reihenfolge: alles pruefen -> Tunnel ergaenzen/ersetzen -> config.ini ersetzen (verweist auf die Tunnel)
// -> Fail-safe -> Dienst neu laden. Alles oder nichts: Scheitert ein Tunnel oder config.ini, werden die schon
// eingespielten Tunnel aus ihren Sicherungen (.bak) zurueckgesetzt; die Sicherungen fallen erst am Ende weg.
int RestoreEntries(const BackupEntry* e, int n) {
    wchar_t sid[128] = L"";
    const bool haveSid = GetServiceSidString(sid, _countof(sid));
    const wchar_t* svcSid = haveSid ? sid : nullptr;
    wchar_t dataSddl[256];
    const bool sddlOk = AdminSddl(true, svcSid, dataSddl, _countof(dataSddl));
    if (!sddlOk || !CreateSecureDir(g_paths.dataDir, dataSddl) ||
        !CreateSecureDir(g_paths.tunDir, kSddlAdminDir)) {
        PrintError(T(L"Dateirechte setzen"), GetLastError());
        return 1;
    }
    const BackupEntry* cfg = nullptr;
    int tunnels = 0;
    for (int i = 0; i < n; ++i) {
        if (e[i].type == kBackupConfig) cfg = &e[i];
        else ++tunnels;
    }
    // 1. Pruefen, bevor irgendetwas geaendert wird (auch: keine liegengebliebene .bak eines Tunnels)
    bool valid = cfg && CheckRestoreConfig(cfg->data, cfg->len, svcSid);
    for (int i = 0; valid && i < n; ++i) {
        if (e[i].type != kBackupTunnel) continue;
        TunnelFiles f;
        if (!CheckTunnelConf(e[i].name, e[i].data, e[i].len)) valid = false;
        else if (!GetTunnelFiles(e[i].name, f)) { PrintError(e[i].name, ERROR_FILENAME_EXCED_RANGE); valid = false; }
        else if (LeftoverTunnelBak(e[i].name, f.bak)) valid = false;
    }
    if (valid && tunnels > 0 && !FileExists(g_paths.wgExe)) {
        PrintError(T(L"WireGuard für Windows nicht installiert"), ERROR_FILE_NOT_FOUND);
        valid = false;
    }
    if (!valid) {
        Out(T(L"Es wurde nichts geändert.\n"));
        return 1;
    }

    // 2. Tunnel ergaenzen bzw. gleichnamige ersetzen; andere bleiben unberuehrt. Beim ersten Fehler aufhoeren.
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { PrintError(T(L"Dienststeuerung öffnen"), GetLastError()); return 1; }
    static TunnelUndo undo[kBackupMaxEntries];
    int nUndo = 0, added = 0, replaced = 0, unchanged = 0;
    bool ok = true;
    for (int i = 0; ok && i < n; ++i) {
        if (e[i].type != kBackupTunnel) continue;
        const BYTE* data = e[i].data;
        DWORD len = e[i].len;
        if (len >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) { data += 3; len -= 3; }   // UTF-8-BOM wie import
        if (TunnelUnchanged(scm, e[i].name, data, len)) {
            ++unchanged;
            Out(T(L"Tunnel «%ls» ist unverändert.\n"), e[i].name);
            continue;
        }
        const bool existed = QueryTunnel(scm, e[i].name) != TState::Missing || TunnelConfigExists(g_paths, e[i].name);
        if (InstallTunnelTx(scm, e[i].name, data, len, svcSid, &undo[nUndo])) {
            ++nUndo;
            ++(existed ? replaced : added);
            Out(T(L"Tunnel «%ls» wiederhergestellt.\n"), e[i].name);
        } else {
            Err(T(L"Fehler: Tunnel «%ls» konnte nicht wiederhergestellt werden (siehe oben).\n"), e[i].name);
            ok = false;
        }
    }

    // 3. Regeln und Einstellungen ersetzen (bisherige Datei bleibt als config.ini.bak)
    const bool hadCfg = FileExists(g_paths.cfg);
    if (ok && !CommitConfigBytes(cfg->data, cfg->len, svcSid, g_cfg)) ok = false;
    if (!ok) {
        // Alles oder nichts: eingespielte Tunnel rueckwaerts zuruecksetzen.
        wchar_t notRolledBack[kBackupMaxEntries * (kNameLen + 4)] = L"";
        for (int i = nUndo - 1; i >= 0; --i)
            if (!RollbackTunnel(scm, undo[i], true, svcSid)) AppendName(notRolledBack, _countof(notRolledBack), undo[i].stem);
        CloseServiceHandle(scm);
        if (notRolledBack[0])
            Err(T(L"Fehler: Die Wiederherstellung wurde abgebrochen. Regeln und Einstellungen sind unverändert, aber diese Tunnel liessen sich nicht auf den bisherigen Stand zurücksetzen (siehe oben): %ls\n"),
                notRolledBack);
        else if (nUndo > 0)
            Err(T(L"Fehler: Die Wiederherstellung wurde abgebrochen. Alle bereits eingespielten Tunnel sind wieder auf dem bisherigen Stand; Regeln und Einstellungen sind unverändert.\n"));
        NotifyService();
        return 1;
    }
    for (int i = 0; i < nUndo; ++i) FinishTunnelTx(undo[i]);   // erst jetzt die Sicherungen (.bak) loeschen

    // Regeln, die auf Tunnel verweisen, die es hier nicht gibt (weder installiert noch in der Sicherung)
    wchar_t missing[kMaxTunnels * (kNameLen + 4)] = L"";
    for (int t = 0; t < g_cfg.tunnelCount; ++t)
        if (QueryTunnel(scm, g_cfg.tunnels[t]) == TState::Missing && !TunnelConfigExists(g_paths, g_cfg.tunnels[t]))
            AppendName(missing, _countof(missing), g_cfg.tunnels[t]);
    CloseServiceHandle(scm);

    const bool failsafeOk = CommitFailsafe(g_cfg);
    const bool notified = NotifyService();
    Out(T(L"Wiederherstellung abgeschlossen: Regeln und Einstellungen ersetzt. Tunnel: %d neu, %d ersetzt, %d unverändert.\n"),
        added, replaced, unchanged);
    if (hadCfg) Out(T(L"Die bisherige config.ini ist als config.ini.bak gesichert.\n"));
    if (missing[0])
        Warn(T(L"WARNUNG: Die Regeln verwenden Tunnel, die es auf diesem PC nicht gibt und die nicht in der Sicherung sind: %ls. Bitte importieren («wgas import» oder Seite «Tunnel» › Importieren) oder in den Regeln einen anderen Tunnel wählen.\n"),
             missing);
    return failsafeOk && notified ? 0 : 1;
}

int CmdRestore(const wchar_t* file, const Password& pw) {
    BYTE* raw = nullptr;
    DWORD rawLen = 0;
    if (!ReadSmallFile(file, kBackupMaxFileBytes, false, raw, rawLen)) {
        const DWORD e = GetLastError();
        if (e == ERROR_INVALID_DATA) Err(T(L"Fehler: %ls ist leer oder zu gross für eine Sicherung.\n"), file);
        else PrintError(file, e);
        return 1;
    }
    BYTE* plain = nullptr;
    DWORD plainLen = 0;
    const bool dec = BackupDecrypt(raw, rawLen, reinterpret_cast<const BYTE*>(pw.utf8), pw.len, plain, plainLen);
    const DWORD de = dec ? NO_ERROR : GetLastError();
    LocalFree(raw);
    if (!dec) {
        if (de == ERROR_BAD_FORMAT) Err(T(L"Fehler: %ls ist keine WG-AutoSwitch-Sicherung (oder stammt aus einer neueren Version).\n"), file);
        else if (de == ERROR_INVALID_PASSWORD) Err(T(L"Fehler: Falsches Passwort, oder die Sicherung ist beschädigt bzw. wurde verändert.\n"));
        else PrintError(T(L"Sicherung entschlüsseln"), de);
        return 1;
    }
    static BackupEntry entries[kBackupMaxEntries];
    int n = 0;
    int rc = 1;
    if (!BackupParse(plain, plainLen, entries, kBackupMaxEntries, n)) Err(T(L"Fehler: Der Inhalt der Sicherung ist ungültig.\n"));
    else rc = RestoreEntries(entries, n);
    SecureZeroMemory(entries, sizeof entries);
    BackupFreeBytes(plain, plainLen);
    return rc;
}

// Protokolliert eine Admin-Aktion im Ereignisprotokoll: Befehl, Argumente (Tunnel bzw. Datei), Ergebnis und
// das ausfuehrende Konto. Laeuft auch ausserhalb des Dienstes: die Ereignisquelle legt "wgas install" an.
void AuditAdmin(const wchar_t* cmd, int argc, const wchar_t* const* args, bool ok) {
    wchar_t detail[768] = L"";
    for (int i = 0; i < argc; ++i) Appendf(detail, _countof(detail), L" \"%ls\"", args[i]);
    wchar_t user[257];   // UNLEN + 1
    DWORD cch = static_cast<DWORD>(_countof(user));
    if (!GetUserNameW(user, &cch)) StrCopy(user, _countof(user), L"?");
    if (ok) Log(EVENTLOG_INFORMATION_TYPE, T(L"Admin-Aktion «%ls%ls» von %ls ausgeführt."), cmd, detail, user);
    else Log(EVENTLOG_WARNING_TYPE, T(L"Admin-Aktion «%ls%ls» von %ls fehlgeschlagen."), cmd, detail, user);
}

// backup|restore: Passwort VOR der Admin-Sperre abfragen (Tippen haelt keine andere Admin-Aktion auf).
int DispatchBackup(bool backup, const wchar_t* file, const wchar_t* pwfile) {
    if (!RequireAdmin()) return 1;
    static Password pw;
    if (!GetBackupPassword(pwfile, backup, pw)) return 1;
    int rc = 1;
    HANDLE lock = AcquireAdminLock();
    if (lock) {
        rc = backup ? CmdBackup(file, pw) : CmdRestore(file, pw);
        ReleaseMutex(lock);
        CloseHandle(lock);
        AuditAdmin(backup ? L"backup" : L"restore", 1, &file, rc == 0);
    }
    SecureZeroMemory(&pw, sizeof pw);
    return rc;
}

// export: wie backup (Passwort zweimal, mindestens 8 Zeichen, VOR der Admin-Sperre), dazu nur ASCII (CmdExport).
int DispatchExport(const wchar_t* file, const wchar_t* pwfile) {
    if (!RequireAdmin()) return 1;
    static Password pw;
    if (!GetBackupPassword(pwfile, true, pw, T(L"Passwort für das ZIP-Archiv (ohne Umlaute): "), true)) return 1;
    int rc = 1;
    HANDLE lock = AcquireAdminLock();
    if (lock) {
        rc = CmdExport(file, pw);
        ReleaseMutex(lock);
        CloseHandle(lock);
        AuditAdmin(L"export", 1, &file, rc == 0);
    }
    SecureZeroMemory(&pw, sizeof pw);
    return rc;
}

// Protokoll eines Updates: jeder Schritt mit Uhrzeit und Fehlernummer in <Datenordner>\update.log (der Ordner
// ist nur fuer Admins/SYSTEM beschreibbar). Damit bleibt ein Abbruch nachvollziehbar, auch wenn msiexec (mit
// eigenem Protokoll update-msi.log) gar nicht mehr gestartet wurde. Fehler beim Schreiben sind unerheblich.
struct UpdateLog {
    HANDLE h = INVALID_HANDLE_VALUE;
    UpdateLog() = default;
    UpdateLog(const UpdateLog&) = delete;
    UpdateLog& operator=(const UpdateLog&) = delete;
    ~UpdateLog() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    void Open(const wchar_t* path) {
        h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    }
    void Line(const wchar_t* fmt, ...) {
        if (h == INVALID_HANDLE_VALUE) return;
        SYSTEMTIME t;
        GetLocalTime(&t);
        wchar_t text[1024];
        FormatBuf(text, _countof(text), L"%04u-%02u-%02u %02u:%02u:%02u.%03u  ", t.wYear, t.wMonth, t.wDay, t.wHour,
                  t.wMinute, t.wSecond, t.wMilliseconds);
        const size_t used = wcslen(text);
        va_list ap;
        va_start(ap, fmt);
        _vsnwprintf_s(text + used, _countof(text) - used, _TRUNCATE, fmt, ap);
        va_end(ap);
        Appendf(text, _countof(text), L"\r\n");
        char utf8[3 * _countof(text)];
        const int n = WideCharToMultiByte(CP_UTF8, 0, text, -1, utf8, sizeof utf8, nullptr, nullptr);
        DWORD written = 0;
        if (n > 1) WriteFile(h, utf8, static_cast<DWORD>(n - 1), &written, nullptr);
    }
};

// Umbenennen mit kurzen Wiederholungen: Virenscanner, Suchindex oder Defender halten eine eben benutzte
// Programmdatei manchmal fuer einen Moment ohne Freigabe zum Umbenennen offen (Fehler 5/32/33).
DWORD MoveFileWithRetry(const wchar_t* from, const wchar_t* to) {
    for (int attempt = 1;; ++attempt) {
        if (MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return NO_ERROR;
        const DWORD e = GetLastError();
        const bool transient = e == ERROR_SHARING_VIOLATION || e == ERROR_ACCESS_DENIED || e == ERROR_LOCK_VIOLATION;
        if (!transient || attempt >= 10) return e;
        Sleep(300);
    }
}

// Nach einem Abbruch: Dienst wieder starten. Hat er einen Stopp angenommen (stopAccepted), zuerst wirklich
// SERVICE_STOPPED abwarten - ein angenommener Stopp kann noch RUNNING melden, und ein Start davor waere ein
// Scheinerfolg (der Dienst hielte danach trotzdem an). Ohne angenommenen Stopp: starten bzw. bestaetigen.
bool RestartServiceAfterUpdate(SC_HANDLE svc, UpdateLog& log, bool stopAccepted) {
    if (!svc) return true;
    if (stopAccepted && !WaitStopped(svc, 30000)) {
        log.Line(L"Dienst wieder starten: FEHLGESCHLAGEN - der Stopp endete nicht innerhalb von 30 s (Fehler %lu)",
                 GetLastError());
        return false;
    }
    DWORD err = NO_ERROR;
    if (!StartServiceW(svc, 0, nullptr)) {
        err = GetLastError();
        if (err == ERROR_SERVICE_ALREADY_RUNNING) err = NO_ERROR;
    }
    SERVICE_STATUS ss;
    ZeroMemory(&ss, sizeof ss);
    bool ok = false;
    if (err == NO_ERROR) {
        // Start abwarten; eine fehlgeschlagene Statusabfrage behaelt ihren eigenen Fehler (kein Schein-Timeout).
        for (DWORD waited = 0;; waited += 100) {
            if (!QueryServiceStatus(svc, &ss)) { err = GetLastError(); break; }
            if (ss.dwCurrentState != SERVICE_START_PENDING) break;
            if (waited >= kSvcWaitMs) { err = ERROR_TIMEOUT; break; }
            Sleep(100);
        }
        if (err == NO_ERROR) {
            if (ss.dwCurrentState == SERVICE_RUNNING) ok = true;
            else err = ss.dwWin32ExitCode == ERROR_SERVICE_SPECIFIC_ERROR ? ss.dwServiceSpecificExitCode
                     : ss.dwWin32ExitCode != NO_ERROR ? ss.dwWin32ExitCode : ERROR_SERVICE_NOT_ACTIVE;
        }
    }
    log.Line(L"Dienst wieder starten: %ls (Fehler %lu, Zustand %lu)", ok ? L"ok" : L"FEHLGESCHLAGEN", err,
             ss.dwCurrentState);
    return ok;
}

// Installiert ein heruntergeladenes Update (von wgas-gui.exe per UAC gestartet).
// Sicherheit: laeuft nur als installierte wgas.exe (Admin-geschuetzter Ordner). SHA256SUMS.txt, die
// Signatur und das MSI-Paket werden zuerst in einen nur fuer Admins/SYSTEM beschreibbaren Ordner kopiert
// und DORT geprueft: Signatur mit dem eingebauten Release-Schluessel (release_key.h), Pruefsumme des
// Pakets, Paketname mit dieser Architektur und neuerer Version. Danach installiert msiexec das Paket.
int CmdUpdate(const wchar_t* srcDir) {
    if (!RequireAdmin()) return 1;
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    if (_wcsicmp(self, g_paths.exe) != 0) {
        Err(T(L"Update nur über die installierte wgas.exe möglich (%ls).\n"), g_paths.exe);
        return 1;
    }
    // Paket im Quellordner: genau eine Datei mit gueltigem Paketnamen fuer diese Architektur.
    wchar_t pkgName[MAX_PATH] = L"", pattern[MAX_PATH];
    unsigned ver[3] = {};
    int found = 0;
    if (FormatExact(pattern, _countof(pattern), L"%ls\\*.msi", srcDir)) {
        WIN32_FIND_DATAW fd;
        HANDLE f = FindFirstFileW(pattern, &fd);
        if (f != INVALID_HANDLE_VALUE) {
            do {
                unsigned v[3];
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && ParseMsiPackageName(fd.cFileName, NativeArch(), v)) {
                    ++found;
                    StrCopy(pkgName, _countof(pkgName), fd.cFileName);
                    for (int i = 0; i < 3; ++i) ver[i] = v[i];
                }
            } while (FindNextFileW(f, &fd));
            FindClose(f);
        }
    }
    if (found != 1) {
        Err(T(L"Fehler: Im Update-Ordner fehlt das Installationspaket für diese Architektur (%ls).\n"), NativeArch());
        return 1;
    }
    unsigned cur[3];
    CurrentVersion(cur);
    if (CompareVersion(ver, cur) <= 0) {
        Err(T(L"Fehler: Update-Version %u.%u.%u ist nicht neuer als %ls.\n"), ver[0], ver[1], ver[2], WGAS_VERSION_WSTR);
        return 1;
    }

    wchar_t staging[MAX_PATH];
    if (!FormatExact(staging, _countof(staging), L"%ls\\update", g_paths.dataDir)) {
        PrintError(T(L"Update-Ordner"), ERROR_FILENAME_EXCED_RANGE);
        return 1;
    }
    wchar_t sid[128] = L"";
    const bool haveSid = GetServiceSidString(sid, _countof(sid));
    wchar_t dataSddl[256];
    const bool sddlOk = AdminSddl(true, haveSid ? sid : nullptr, dataSddl, _countof(dataSddl));
    if (!sddlOk || !CreateSecureDir(g_paths.dataDir, dataSddl) ||
        !CreateSecureDir(staging, kSddlAdminDir)) {
        PrintError(T(L"Dateirechte setzen"), GetLastError());
        return 1;
    }
    UpdateLog ulog;
    {
        wchar_t logPath[MAX_PATH];
        if (FormatExact(logPath, _countof(logPath), L"%ls\\update.log", g_paths.dataDir)) ulog.Open(logPath);
    }
    ulog.Line(L"Update %ls -> %u.%u.%u (%ls), Paket %ls, Quelle %ls", WGAS_VERSION_WSTR, ver[0], ver[1], ver[2],
              NativeArch(), pkgName, srcDir);
    const wchar_t* const files[3] = { kSumsName, kSigName, pkgName };
    wchar_t staged[3][MAX_PATH] = {};
    for (int i = 0; i < 3; ++i) {
        if (!FormatExact(staged[i], _countof(staged[i]), L"%ls\\%ls", staging, files[i])) {
            PrintError(T(L"Update-Ordner"), ERROR_FILENAME_EXCED_RANGE);
            return 1;
        }
    }
    auto cleanStaging = [&]() {
        for (const auto& p : staged) DeleteFileW(p);
        RemoveDirectoryW(staging);
    };
    for (const auto& p : staged) DeleteFileW(p);
    for (int i = 0; i < 3; ++i) {
        wchar_t src[MAX_PATH];
        if (!FormatExact(src, _countof(src), L"%ls\\%ls", srcDir, files[i]) || !CopyFileW(src, staged[i], FALSE)) {
            ulog.Line(L"Kopieren in den Update-Ordner fehlgeschlagen: %ls (Fehler %lu)", files[i], GetLastError());
            cleanStaging();
            Err(T(L"Fehler: %ls fehlt im Update-Paket.\n"), files[i]);
            return 1;
        }
    }

    // Pruefung im geschuetzten Ordner: Signatur der Pruefsummen, dann Pruefsumme des Pakets.
    BYTE* sums = nullptr;
    BYTE* sig = nullptr;
    DWORD sumsLen = 0, sigLen = 0;
    bool verified = ReadSmallFile(staged[0], kMaxSumsBytes, true, sums, sumsLen) &&
                    ReadSmallFile(staged[1], 1024, true, sig, sigLen) &&
                    VerifyReleaseSignature(sums, sumsLen, sig, sigLen);
    wchar_t want[80] = L"", actual[80] = L"";
    if (verified) {
        char* text = static_cast<char*>(HeapAlloc(GetProcessHeap(), 0, static_cast<SIZE_T>(sumsLen) + 1));
        if (text) {
            memcpy(text, sums, sumsLen);
            text[sumsLen] = 0;
            verified = ParseSha256Sums(text, pkgName, want, _countof(want)) &&
                       Sha256File(staged[2], actual, _countof(actual)) && StrIEq(actual, want);
            HeapFree(GetProcessHeap(), 0, text);
        } else {
            verified = false;
        }
    }
    if (sums) LocalFree(sums);
    if (sig) LocalFree(sig);
    if (!verified) {
        ulog.Line(L"Pruefung fehlgeschlagen (Signatur/Pruefsumme): erwartet %ls, ist %ls", want, actual);
        cleanStaging();
        Err(T(L"Fehler: Das Update-Paket ist nicht gültig signiert oder beschädigt.\n"));
        return 1;
    }
    ulog.Line(L"Signatur und Pruefsumme ok");

    // Dienst anhalten; laufende Programme (dieser Prozess, die Oberflaeche) lassen sich nicht
    // ueberschreiben, aber umbenennen: alt -> *.old. msiexec legt die neuen Dateien dann an den
    // freien Originalnamen ab, ohne einen Neustart zu verlangen.
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE svc = scm ? OpenServiceW(scm, kSvcName, SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS) : nullptr;
    auto closeScm = [&]() {
        if (svc) CloseServiceHandle(svc);
        if (scm) CloseServiceHandle(scm);
    };
    // Steht der Dienst nicht sicher, keine Dateien anfassen.
    ulog.Line(L"Dienststeuerung: SCM %ls, Dienst %ls (Fehler %lu)", scm ? L"ok" : L"FEHLT", svc ? L"ok" : L"FEHLT",
              svc ? NO_ERROR : GetLastError());
    bool stopAccepted = false;
    if (svc && !StopAndWait(svc, kSvcWaitMs, &stopAccepted)) {
        const DWORD e = GetLastError();
        ulog.Line(L"Dienst anhalten fehlgeschlagen (Fehler %lu, Stopp angenommen: %ls)", e, stopAccepted ? L"ja" : L"nein");
        // Ein Stopp, der nur laenger dauert, endet trotzdem: Dienst danach wieder starten statt ihn aus zu lassen.
        RestartServiceAfterUpdate(svc, ulog, stopAccepted);
        cleanStaging();
        closeScm();
        PrintError(T(L"Dienst anhalten"), e);
        return 1;
    }
    ulog.Line(L"Dienst angehalten");
    static const wchar_t* const kFiles[] = { L"wgas.exe", L"wgas-gui.exe" };
    bool ok = true;
    bool moved[2] = { false, false };
    DWORD replaceErr = NO_ERROR;
    wchar_t oldPaths[2][MAX_PATH] = {};
    for (int i = 0; i < 2 && ok; ++i) {
        wchar_t target[MAX_PATH];
        if (!FormatExact(target, _countof(target), L"%ls\\%ls", g_paths.progDir, kFiles[i]) ||
            !FormatExact(oldPaths[i], _countof(oldPaths[i]), L"%ls.old", target)) {
            replaceErr = ERROR_FILENAME_EXCED_RANGE;
            ok = false;
            break;
        }
        if (FileExists(oldPaths[i]) && !DeleteFileW(oldPaths[i])) {
            ulog.Line(L"Alte Datei %ls noch in Gebrauch (Fehler %lu): anderer Name", oldPaths[i], GetLastError());
            // Rest eines frueheren Updates, noch in Gebrauch: eindeutigen Namen verwenden
            if (!FormatExact(oldPaths[i], _countof(oldPaths[i]), L"%ls.%lu.old", target, GetTickCount())) {
                replaceErr = ERROR_FILENAME_EXCED_RANGE;
                ok = false;
                break;
            }
        }
        if (FileExists(target)) {
            const DWORD e = MoveFileWithRetry(target, oldPaths[i]);
            ulog.Line(L"Umbenennen %ls -> %ls: %ls (Fehler %lu)", target, oldPaths[i], e == NO_ERROR ? L"ok" : L"FEHLGESCHLAGEN", e);
            if (e != NO_ERROR) {
                replaceErr = e;
                ok = false;
                break;
            }
            moved[i] = true;
        }
    }
    // Jeden Schritt der Rueckabwicklung pruefen; "wiederhergestellt" nur, wenn alles zurueck ist und der Dienst laeuft.
    auto rollback = [&]() -> bool {
        bool rbOk = true;
        ulog.Line(L"Rueckabwicklung");
        for (int i = 0; i < 2; ++i) {
            if (!moved[i]) continue;
            wchar_t target[MAX_PATH];
            const DWORD e = FormatExact(target, _countof(target), L"%ls\\%ls", g_paths.progDir, kFiles[i])
                                ? MoveFileWithRetry(oldPaths[i], target) : ERROR_FILENAME_EXCED_RANGE;
            ulog.Line(L"Zurueck %ls: %ls (Fehler %lu)", kFiles[i], e == NO_ERROR ? L"ok" : L"FEHLGESCHLAGEN", e);
            if (e == NO_ERROR)
                moved[i] = false;
            else
                rbOk = false;
        }
        // Der eigene Stopp ist hier abgeschlossen; msiexec kann den Dienst schon wieder gestartet haben.
        if (!RestartServiceAfterUpdate(svc, ulog, false)) rbOk = false;
        return rbOk;
    };
    if (!ok) {
        ulog.Line(L"Dateien konnten nicht ersetzt werden (Fehler %lu)", replaceErr);
        const bool restored = rollback();
        cleanStaging();
        closeScm();
        if (restored)
            Err(T(L"Fehler: Dateien konnten nicht ersetzt werden (Fehler %lu); alte Version wiederhergestellt.\n"), replaceErr);
        else
            Err(T(L"Fehler: Dateien konnten nicht ersetzt werden (Fehler %lu), und die alte Version liess sich nicht vollständig wiederherstellen. Bitte «wgas install» aus %ls als Administrator ausführen.\n"),
                replaceErr, g_paths.progDir);
        return 1;
    }

    // msiexec installiert das Paket still. WGAS_INAPP_UPDATE=1: Das Paket beendet die laufende
    // Oberflaeche nicht und richtet den Dienst mit "install /nolock" ein (diese Admin-Aktion haelt die
    // systemweite Sperre bereits). Das Protokoll bleibt im Datenordner (nur Admins/SYSTEM).
    wchar_t sysDir[MAX_PATH], msiexec[MAX_PATH], log[MAX_PATH], cmd[MAX_PATH * 3 + 128];
    const UINT sn = GetSystemDirectoryW(sysDir, MAX_PATH);
    DWORD code = ERROR_FILENAME_EXCED_RANGE;
    if (sn && sn < MAX_PATH &&
        FormatExact(msiexec, _countof(msiexec), L"%ls\\msiexec.exe", sysDir) &&
        FormatExact(log, _countof(log), L"%ls\\update-msi.log", g_paths.dataDir) &&
        FormatExact(cmd, _countof(cmd),
                    L"\"%ls\" /i \"%ls\" /qn /norestart MSIRESTARTMANAGERCONTROL=Disable WGAS_INAPP_UPDATE=1 /l*v \"%ls\"",
                    msiexec, staged[2], log))
    {
        ulog.Line(L"msiexec startet (Protokoll %ls)", log);
        code = RunProcessWait(msiexec, cmd, 15 * 60 * 1000, false);
    }
    ulog.Line(L"msiexec beendet: Code %lu", code);
    if (code == ERROR_TIMEOUT) {
        // msiexec laeuft noch: nichts zurueckdrehen, sonst arbeiten beide gegeneinander.
        closeScm();
        Err(T(L"Fehler: Die Installation des Updates dauert ungewöhnlich lange. Bitte später den Zustand prüfen (Protokoll: %ls).\n"), log);
        return 1;
    }
    cleanStaging();
    const bool installed = (code == ERROR_SUCCESS || code == ERROR_SUCCESS_REBOOT_REQUIRED || code == ERROR_SUCCESS_REBOOT_INITIATED) &&
                           FileExists(g_paths.exe) && FileExists(g_paths.guiExe);
    if (!installed) {
        Err(T(L"Fehler: Die Installation des Updates ist fehlgeschlagen (msiexec-Fehler %lu). Protokoll: %ls\n"), code, log);
        const bool restored = rollback();
        closeScm();
        if (restored) Err(T(L"Alte Version wiederhergestellt.\n"));
        else Err(T(L"Fehler: Die alte Version liess sich nicht vollständig wiederherstellen. Bitte «wgas install» aus %ls als Administrator ausführen.\n"),
                 g_paths.progDir);
        return 1;
    }
    closeScm();
    for (int i = 0; i < 2; ++i)
        if (moved[i]) MoveFileExW(oldPaths[i], nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);   // alte Datei beim Neustart loeschen
    ulog.Line(L"Update auf %u.%u.%u installiert", ver[0], ver[1], ver[2]);
    Out(T(L"Update auf %u.%u.%u installiert.\n"), ver[0], ver[1], ver[2]);
    return 0;
}

int CmdStatus() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) { PrintError(T(L"Dienststeuerung öffnen"), GetLastError()); return 1; }
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_QUERY_STATUS);
    if (!svc) Out(T(L"Dienst          : nicht installiert\n"));
    else {
        SERVICE_STATUS ss;
        ZeroMemory(&ss, sizeof ss);
        QueryServiceStatus(svc, &ss);
        Out(T(L"Dienst          : %ls\n"), ss.dwCurrentState == SERVICE_RUNNING ? T(L"läuft")
                                    : ss.dwCurrentState == SERVICE_STOPPED ? T(L"gestoppt") : T(L"wechselt Zustand"));
        CloseServiceHandle(svc);
    }
    // Ist der Dienst erreichbar, vollstaendigen Zustand ueber die Pipe anzeigen (klappt auch ohne Adminrechte).
    static wchar_t rsp[kPipeRspChars];
    static StatusModel sm;
    if (PipeTransact(L"status", rsp, kPipeRspChars) == NO_ERROR) {
        CloseServiceHandle(scm);
        ZeroBytes(&sm, sizeof sm);
        ParseStatus(rsp, sm);
        if (StrEq(sm.mode, kModePaused)) {
            wchar_t t[32];
            FormatLocalTime(sm.pausedUntil, t, _countof(t));
            Out(T(L"Automatik       : pausiert bis %ls\n"), t);
        } else if (StrEq(sm.mode, kModeManual)) {
            if (sm.manualTunnel[0])
                Out(T(L"Automatik       : manuell verbunden mit «%ls» bis zum nächsten Netzwechsel\n"), sm.manualTunnel);
            else
                Out(T(L"Automatik       : manuell getrennt bis zum nächsten Netzwechsel\n"));
        } else {
            Out(T(L"Automatik       : aktiv\n"));
        }
        if (sm.portalLoginLeft > 0)
            Out(T(L"Portal-Anmeldung: aktiv, noch %d:%02d Min. – Tunnel aus, nur der Browser im Netz (beenden: wgas portal stop)\n"),
                sm.portalLoginLeft / 60, sm.portalLoginLeft % 60);
        if (!sm.cfgValid && sm.cfgErr[0]) Out(T(L"Konfiguration   : %ls\n"), sm.cfgErr);
        for (int i = 0; i < sm.nTun; ++i) {
            const TState s = static_cast<TState>(sm.tun[i].state);
            const bool isDef = sm.cfg.defaultTunnel >= 0 && sm.cfg.defaultTunnel < sm.cfg.tunnelCount &&
                               StrIEq(sm.tun[i].name, sm.cfg.tunnels[sm.cfg.defaultTunnel]);
            Out(L"Tunnel %-9ls: %ls%ls\n", sm.tun[i].name,
                s == TState::Running ? T(L"AN") : s == TState::StartPending ? T(L"startet")
                : s == TState::Missing ? T(L"nicht installiert") : s == TState::Error ? L"?" : T(L"aus"),
                isDef ? T(L"  (Standard)") : L"");
        }
        if (!sm.tunListOk) Out(T(L"Hinweis: Die Liste der Tunnel-Dienste ist unvollständig.\n"));
        Out(T(L"\nAktuelle Netze:\n"));
        Snapshot snap;
        snap.ok = sm.snapOk;   // vom Dienst gemeldet statt aus dem Fail-safe-Kennzeichen geraten
        snap.n = sm.nIf;
        for (int i = 0; i < sm.nIf; ++i) snap.ifs[i] = sm.ifs[i];
        PrintSnapshot(sm.cfgValid ? &sm.cfg : nullptr, snap, static_cast<Connectivity>(sm.conn));
        Out(T(L"\nSoll-Zustand    : %ls%ls\n"), sm.target[0] ? sm.target : T(L"kein Tunnel"),
            sm.captive ? T(L" (wartet auf Captive-Portal-Anmeldung)") : sm.failsafe ? T(L" (Fail-safe)")
            : sm.conflict ? T(L" (Regelkonflikt -> Standard)")
            : sm.captiveExpired ? T(L" (Captive-Portal-Wartezeit abgelaufen)") : L"");
        if (sm.fallbackActive)
            Out(T(L"Ersatztunnel    : aktiv, weil «%ls» nicht antwortet (bis zum nächsten Netzwechsel)\n"), sm.fallbackFrom);
        if (!sm.cfg.healthCheck)
            Out(T(L"Überwachung     : aus\n"));
        else if (sm.cfg.fallbackTunnel >= 0 && sm.cfg.fallbackTunnel < sm.cfg.tunnelCount)
            Out(T(L"Überwachung     : an, Ersatztunnel «%ls»\n"), sm.cfg.tunnels[sm.cfg.fallbackTunnel]);
        else
            Out(T(L"Überwachung     : an\n"));
        if (sm.guardKnown) {
            const wchar_t* mode = sm.cfg.leakMode == LeakMode::Off ? T(L"aus")
                                : sm.cfg.leakMode == LeakMode::Strict ? T(L"streng") : T(L"beim Umschalten");
            Out(T(L"Leak-Schutz     : %ls%ls\n"), mode,
                sm.guardActive ? T(L" – Sperre aktiv: nur Tunnel, wireguard.exe, DHCP und DNS dürfen ins Netz") : L"");
            if (sm.guardFailed)
                Out(T(L"WARNUNG: Die Sperre liess sich nicht setzen – Datenverkehr ausserhalb des Tunnels wird nicht blockiert (Details im Ereignisprotokoll).\n"));
        }
        if (sm.portal && !sm.captive && !sm.captiveExpired && sm.portalLoginLeft == 0)
            Out(T(L"Hinweis: Captive Portal erkannt. Zum Anmelden: wgas portal (öffnet den Standardbrowser oder Edge, der Tunnel ist dabei kurz aus).\n"));
        return 0;
    }

    wchar_t err[512];
    const bool cfgOk = LoadConfig(g_paths.cfg, g_cfg, err, _countof(err));
    if (!cfgOk) Out(T(L"Konfiguration   : %ls\n"), err);
    if (!EnumTunnels(scm, cfgOk ? &g_cfg : nullptr, g_known))
        Out(T(L"Hinweis: Die Liste der Tunnel-Dienste ist unvollständig.\n"));
    for (int i = 0; i < g_known.n; ++i) {
        const TState s = QueryTunnel(scm, g_known.names[i]);
        Out(L"Tunnel %-9ls: %ls%ls\n", g_known.names[i],
            s == TState::Running ? T(L"AN") : s == TState::StartPending ? T(L"startet")
            : s == TState::Missing ? T(L"nicht installiert") : s == TState::Error ? L"?" : T(L"aus"),
            cfgOk && StrIEq(g_known.names[i], g_cfg.tunnels[g_cfg.defaultTunnel]) ? T(L"  (Standard)") : L"");
    }
    CloseServiceHandle(scm);

    Out(T(L"\nAktuelle Netze:\n"));
    CollectInterfaces(cfgOk ? &g_cfg : nullptr, g_snap);
    const Connectivity conn = QueryConnectivity();
    PrintSnapshot(cfgOk ? &g_cfg : nullptr, g_snap, conn);
    if (cfgOk) {
        const Decision d = Decide(g_cfg, g_snap.ifs, g_snap.ok ? g_snap.n : 0, conn, g_snap.ok);
        Out(T(L"\nSoll-Zustand    : %ls%ls\n"), TunnelLabel(g_cfg, d.tunnel),
            d.captiveHold ? T(L" (wartet auf Captive-Portal-Anmeldung)") : d.failSafe ? T(L" (Fail-safe)")
            : d.conflict ? T(L" (Regelkonflikt -> Standard)") : L"");
    }
    return 0;
}

int CmdCheck() {
    if (!RequireAdmin()) return 1;
    Out(T(L"Datei: %ls\n"), g_paths.cfg);
    wchar_t err[512];
    const bool secure = ConfigIsSecure(g_paths, err, _countof(err));
    if (!secure) Warn(T(L"WARNUNG: %ls\n"), err);
    CheckEncoding(g_paths.cfg);
    // "check" prueft nur - kein Fail-safe-Schreiben, keine Uebernahme.
    const bool valid = ValidateConfig(g_paths.cfg, g_cfg) > 0;

    Out(T(L"\nAktuelle Netze:\n"));
    CollectInterfaces(valid ? &g_cfg : nullptr, g_snap);
    const Connectivity conn = QueryConnectivity();
    PrintSnapshot(valid ? &g_cfg : nullptr, g_snap, conn);
    if (valid) {
        const Decision d = Decide(g_cfg, g_snap.ifs, g_snap.ok ? g_snap.n : 0, conn, g_snap.ok);
        Out(T(L"\nEntscheid jetzt: %ls%ls\n"), TunnelLabel(g_cfg, d.tunnel),
            d.captiveHold ? T(L" (wartet auf Captive-Portal-Anmeldung)") : L"");
    }
    PrintSuggestions(valid ? &g_cfg : nullptr, g_snap);
    return valid && secure ? 0 : 1;
}

int PipeCommand(const wchar_t* req) {
    wchar_t rsp[1024];
    const DWORD e = PipeTransact(req, rsp, _countof(rsp));
    if (e == ERROR_TIMEOUT) {   // Zeitlimit ist nicht "nicht erreichbar" - der Dienst schaltet evtl. noch
        Err(T(L"Fehler: Der Dienst hat nicht rechtzeitig geantwortet; die Umschaltung läuft eventuell noch. Ergebnis mit «wgas status» prüfen.\n"));
        return 1;
    }
    if (e != NO_ERROR) { PrintError(T(L"Dienst nicht erreichbar"), e); return 1; }
    if (StartsWithI(rsp, L"ERR\t")) { Err(T(L"Fehler: %ls\n"), rsp + 4); return 1; }
    Out(L"OK\n");
    return 0;
}

// "wgas portal": Dienst schaltet die Portal-Anmeldung ein (mit dem Standardbrowser, sonst Edge), danach
// startet der Browser als aufrufender Benutzer.
int CmdPortal(bool stop) {
    if (stop) return PipeCommand(L"portal\tstop");
    wchar_t browser[MAX_PATH] = L"", req[MAX_PATH + 32] = L"portal\tstart";
    if (DefaultBrowserPath(browser, _countof(browser)))
        FormatExact(req, _countof(req), L"portal\tstart\t%ls", browser);   // passt immer (MAX_PATH + 32)
    wchar_t rsp[1024];
    const DWORD e = PipeTransact(req, rsp, _countof(rsp));
    if (e == ERROR_TIMEOUT) {
        Err(T(L"Fehler: Der Dienst hat nicht rechtzeitig geantwortet; die Umschaltung läuft eventuell noch. Ergebnis mit «wgas status» prüfen.\n"));
        return 1;
    }
    if (e != NO_ERROR) { PrintError(T(L"Dienst nicht erreichbar"), e); return 1; }
    if (StartsWithI(rsp, L"ERR\t")) { Err(T(L"Fehler: %ls\n"), rsp + 4); return 1; }
    // Pfad kommt vom Dienst; LaunchPortalBrowser prueft ihn trotzdem, bevor er gestartet wird.
    const wchar_t* path = StartsWithI(rsp, L"OK\t") ? rsp + 3 : L"";
    DWORD le = NO_ERROR;
    if (!LaunchPortalBrowser(path, le)) {
        PrintError(T(L"Browser starten"), le);
        // Ohne Browser hat die Portal-Anmeldung keinen Zweck: sofort beenden, Tunnel zurueck.
        wchar_t r2[64];
        PipeTransact(L"portal\tstop", r2, _countof(r2));
        return 1;
    }
    Out(T(L"Portal-Anmeldung läuft: Der Tunnel ist aus, nur %ls erhält höchstens 5 Minuten Netzzugang.\nNach erfolgreicher Anmeldung schaltet WG-AutoSwitch automatisch zurück. Vorzeitig beenden: wgas portal stop\n"),
        path);
    return 0;
}

int CmdReload() {
    if (!RequireAdmin()) return 1;
    // Eine als unsicher erkannte Datei wird weder "geheilt" noch uebernommen.
    wchar_t err[512];
    if (!ConfigIsSecure(g_paths, err, _countof(err))) {
        Err(T(L"Fehler: %ls\n"), err);
        Out(T(L"Nicht übernommen – der Dienst arbeitet mit der bisherigen Konfiguration weiter.\n"));
        return 1;
    }
    wchar_t sid[128];
    if (!GetServiceSidString(sid, _countof(sid))) { PrintError(T(L"Dienst-SID ermitteln"), GetLastError()); return 1; }
    if (!SecureDataDir(g_paths, sid)) { PrintError(T(L"Dateirechte setzen"), GetLastError()); return 1; }
    PrepareAllTunnels(sid);   // meldet Probleme selbst als Warnung
    CheckEncoding(g_paths.cfg);
    if (ValidateConfig(g_paths.cfg, g_cfg) == 0) {
        Out(T(L"Nicht übernommen – der Dienst arbeitet mit der bisherigen Konfiguration weiter.\n"));
        return 1;
    }
    const bool failsafeOk = CommitFailsafe(g_cfg);
    const bool notified = NotifyService();
    return failsafeOk && notified ? 0 : 1;
}

void Usage() {
    Out(L"WG-AutoSwitch %ls\n\n", WGAS_VERSION_WSTR);
    Out(T(L"Oberfläche: wgas-gui.exe (Tray). Kommandozeile:\n  wgas install                 Dienst installieren und starten (Admin)\n  wgas uninstall [/purge] [/nofiles]  Dienst entfernen; /purge auch Tunnel und Konfiguration,\n                               /nofiles Programmdateien behalten (Admin)\n  wgas import <a.conf> [...]   Tunnel importieren (.conf, oder gesicherte .conf.dpapi) (Admin)\n  wgas remove <tunnel> [/force]  Tunnel entfernen; /force auch bei ungültiger config.ini (Admin)\n  wgas status                  Zustand, Netze und Soll-Zustand anzeigen\n  wgas check                   config.ini prüfen, Merkmale des Netzes zeigen (Admin)\n  wgas reload                  config.ini neu laden (Admin)\n  wgas connect <tunnel>        manuell verbinden (bis zum nächsten Netzwechsel)\n  wgas disconnect              manuell trennen (bis zum nächsten Netzwechsel)\n  wgas auto                    manuelle Wahl aufheben\n  wgas pause <minuten>         Automatik anhalten (0 = fortsetzen)\n  wgas resume                  Automatik fortsetzen\n  wgas portal [stop]           Portal-Anmeldung: Tunnel aus, nur der Browser kurz im Netz (max. 5 Min.)\n  wgas backup <datei>          Regeln, Einstellungen und Tunnel verschlüsselt sichern (Admin)\n  wgas restore <datei>         Sicherung einspielen: Regeln/Einstellungen ersetzen, Tunnel ergänzen (Admin)\n  wgas export <datei.zip>      Tunnel als ZIP mit AES-256 exportieren (für 7-Zip, WinRAR) (Admin)\n                               Passwort: Abfrage, oder /pwfile:<datei> (UTF-8, wird danach gelöscht)\n  wgas version                 Version anzeigen\n\nKonfiguration: %ls\n"), g_paths.cfg);
}

// Per Doppelklick gestartet? Dann gehoert die Konsole nur diesem Prozess.
bool OwnsConsole() {
    DWORD ids[2];
    return GetConsoleProcessList(ids, 2) == 1;
}

// Aendernde Admin-Befehle; laufen unter der systemweiten Sperre. Eine Tabelle fuer Erkennung und
// Ausfuehrung, damit ein Befehl nicht an einer Stelle fehlen und still etwas anderes ausfuehren kann.
enum class AdminCmd { Install, Uninstall, Import, Remove, SetConfig, Update, Reload };
struct AdminCmdInfo {
    const wchar_t* name;
    AdminCmd       id;
    int            minArgs, maxArgs;   // Argumente nach dem Befehl; maxArgs -1 = beliebig viele
    bool           audit;              // Ergebnis ins Ereignisprotokoll (wer hat was geaendert)
};
constexpr AdminCmdInfo kAdminCmds[] = {
    { L"install",   AdminCmd::Install,   0, -1, true  },   // [/nolock]
    { L"uninstall", AdminCmd::Uninstall, 0, -1, false },   // [/purge] [/nofiles]; entfernt die Ereignisquelle
    { L"import",    AdminCmd::Import,    1, -1, true  },
    { L"remove",    AdminCmd::Remove,    1,  2, true  },   // <tunnel> [/force]
    { L"setconfig", AdminCmd::SetConfig, 1,  2, true  },   // <datei> [/force]
    { L"update",    AdminCmd::Update,    1,  1, false },   // eigenes Protokoll update.log
    { L"reload",    AdminCmd::Reload,    0, -1, false },
};

bool IsForceArg(const wchar_t* a) { return StrIEq(a, L"/force") || StrIEq(a, L"--force"); }

// nullptr = kein Admin-Befehl bzw. falsche Argumente.
const AdminCmdInfo* FindAdminCmd(int argc, wchar_t** argv) {
    for (const AdminCmdInfo& c : kAdminCmds) {
        if (!StrIEq(argv[0], c.name)) continue;
        const int n = argc - 1;
        if (n < c.minArgs || (c.maxArgs >= 0 && n > c.maxArgs)) return nullptr;
        if ((c.id == AdminCmd::Remove || c.id == AdminCmd::SetConfig) && n == 2 && !IsForceArg(argv[2])) return nullptr;
        return &c;
    }
    return nullptr;
}

int DispatchAdmin(const AdminCmdInfo& c, int argc, wchar_t** argv) {
    switch (c.id) {
    case AdminCmd::Install:   return CmdInstall();
    case AdminCmd::Uninstall: {
        bool purge = false, keepFiles = false;
        for (int i = 1; i < argc; ++i) {
            if (StrIEq(argv[i], L"/purge") || StrIEq(argv[i], L"--purge")) purge = true;
            else if (StrIEq(argv[i], L"/nofiles") || StrIEq(argv[i], L"--nofiles")) keepFiles = true;
        }
        return CmdUninstall(purge, keepFiles);
    }
    case AdminCmd::Import:    return CmdImport(argc - 1, argv + 1);
    case AdminCmd::Remove:    return CmdRemove(argv[1], argc == 3);
    case AdminCmd::SetConfig: return CmdSetConfig(argv[1], argc == 3);
    case AdminCmd::Update:    return CmdUpdate(argv[1]);
    case AdminCmd::Reload:    return CmdReload();
    }
    Err(T(L"Ungültiges Argument.\n"));
    return 2;
}


int Dispatch(int argc, wchar_t** argv) {
    if (argc < 1) {
        Usage();
        if (!g_guiMode)
            Out(T(L"\nTipp: Die Oberfläche wgas-gui.exe erledigt alles per Mausklick.\nKommandozeile: Start > «cmd» > Rechtsklick «Als Administrator ausführen».\n"));
        return 2;
    }
    const wchar_t* cmd = argv[0];
    if ((StrIEq(cmd, L"backup") || StrIEq(cmd, L"restore") || StrIEq(cmd, L"export")) && (argc == 2 || argc == 3)) {
        const wchar_t* pwfile = nullptr;
        if (argc == 3) {
            if (!StartsWithI(argv[2], L"/pwfile:") || !argv[2][8]) { Usage(); return 2; }
            pwfile = argv[2] + 8;
        }
        if (StrIEq(cmd, L"export")) return DispatchExport(argv[1], pwfile);
        return DispatchBackup(StrIEq(cmd, L"backup"), argv[1], pwfile);
    }
    if (const AdminCmdInfo* admin = FindAdminCmd(argc, argv)) {
        if (!RequireAdmin()) return 1;
        // "install /nolock" nur aus CmdUpdate, das die Sperre bereits haelt.
        const bool noLock = admin->id == AdminCmd::Install && argc >= 2 && StrIEq(argv[1], L"/nolock");
        HANDLE lock = noLock ? nullptr : AcquireAdminLock();
        if (!noLock && !lock) return 1;
        const int rc = DispatchAdmin(*admin, argc, argv);
        if (lock) {
            ReleaseMutex(lock);
            CloseHandle(lock);
        }
        if (admin->audit) AuditAdmin(admin->name, argc - 1, argv + 1, rc == 0);
        return rc;
    }
    if (StrIEq(cmd, L"version") || StrIEq(cmd, L"--version")) { Out(L"WG-AutoSwitch %ls\n", WGAS_VERSION_WSTR); return 0; }
    if (StrIEq(cmd, L"status"))    return CmdStatus();
    if (StrIEq(cmd, L"check"))     return CmdCheck();
    if (StrIEq(cmd, L"disconnect")) return PipeCommand(L"disconnect");
    if (StrIEq(cmd, L"auto"))      return PipeCommand(L"auto");
    if (StrIEq(cmd, L"resume"))    return PipeCommand(L"resume");
    if (StrIEq(cmd, L"portal") && (argc == 1 || (argc == 2 && StrIEq(argv[1], L"stop")))) return CmdPortal(argc == 2);
    if ((StrIEq(cmd, L"connect") || StrIEq(cmd, L"pause")) && argc == 2) {
        wchar_t req[64];
        if (!FormatExact(req, _countof(req), L"%ls\t%ls", StrIEq(cmd, L"connect") ? L"connect" : L"pause", argv[1])) {
            Err(T(L"Ungültiges Argument.\n"));
            return 2;
        }
        return PipeCommand(req);
    }
    Usage();
    return 2;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc >= 2 && StrIEq(argv[1], L"service")) return RunService();

    InitLanguage(false);
    int first = 1;
    if (argc >= 2 && StrIEq(argv[1], L"--gui")) { g_guiMode = true; first = 2; }
    else if (argc >= 2 && StrIEq(argv[1], L"--silent")) { g_silentMode = true; first = 2; }
    if (!g_guiMode && !g_silentMode) {
        _setmode(_fileno(stdout), _O_U16TEXT);
        _setmode(_fileno(stderr), _O_U16TEXT);
    }
    if (!InitPaths()) {
        Err(T(L"Umgebungsvariablen ProgramFiles/ProgramData fehlen.\n"));
        return 1;
    }
    const int rc = Dispatch(argc - first, argv + first);

    if (g_guiMode) {
        // Aufruf aus der Oberflaeche: Meldungsfenster bei Fehlern oder Warnungen (Flags statt Textsuche).
        const bool failed = rc != 0 || g_hadError;
        if (failed || g_hadWarning)
            MessageBoxW(nullptr, g_guiOut[0] ? g_guiOut : T(L"Unbekannter Fehler."), L"WG-AutoSwitch",
                        MB_OK | MB_SETFOREGROUND | (failed ? MB_ICONERROR : MB_ICONWARNING));
    } else if (g_silentMode) {
        // Kein Fenster, keine Konsole noetig: gesammelte Ausgabe unveraendert an den Aufrufer.
        HANDLE so = GetStdHandle(STD_OUTPUT_HANDLE);
        const int wlen = static_cast<int>(wcslen(g_guiOut));
        if (so && so != INVALID_HANDLE_VALUE && wlen > 0) {
            static char utf8[sizeof g_guiOut / sizeof g_guiOut[0] * 3];
            const int n = WideCharToMultiByte(CP_ACP, 0, g_guiOut, wlen, utf8, static_cast<int>(sizeof utf8), nullptr, nullptr);
            DWORD written = 0;
            if (n > 0) WriteFile(so, utf8, static_cast<DWORD>(n), &written, nullptr);
        }
    } else if (OwnsConsole()) {
        Out(T(L"\nTaste drücken zum Schliessen …"));
        _getwch();
    }
    return rc;
}
