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
constexpr DWORD    kMaxConfBytes = 64 * 1024;

Config       g_cfg;
Snapshot     g_snap;
KnownTunnels g_known;

SERVICE_STATUS_HANDLE g_ssh;
SERVICE_STATUS        g_ss;
HANDLE g_evStop, g_evNet, g_evReload, g_tmDebounce, g_tmRetry, g_tmPause, g_tmPipe, g_evPipe;
HANDLE g_stateEv[2];       // Ping-Pong-Signale "Global\WgAutoSwitchState[1]" fuer wgas-gui.exe
ULONGLONG g_stateSeq;      // monotoner Zaehler; ev[seq & 1] ist gesetzt, ev[(seq+1) & 1] frei

// Ausgabe: Konsole, oder im --gui-Modus Sammelpuffer fuer ein Meldungsfenster (--silent: nur Exitcode).
bool    g_guiMode;
bool    g_silentMode;
wchar_t g_guiOut[8192];

// Thread-sicherer Cache der aktiven WireGuard-Adapter-LUIDs fuer die IP-Helper-Callbacks
// (vermeidet GetIfEntry2 im Callback -> kein Deadlock, funktioniert auch bei MibDeleteInstance).
volatile LONG64 g_wgLuids[kMaxKnown];
volatile LONG   g_applyingTunnel;
volatile LONG   g_stopping;

void OutV(FILE* stream, const wchar_t* fmt, va_list ap) {
    if (g_guiMode || g_silentMode) {
        const size_t used = wcslen(g_guiOut);
        if (used + 1 < _countof(g_guiOut))
            _vsnwprintf_s(g_guiOut + used, _countof(g_guiOut) - used, _TRUNCATE, fmt, ap);
    } else {
        vfwprintf(stream, fmt, ap);
    }
}
void Out(const wchar_t* fmt, ...) { va_list ap; va_start(ap, fmt); OutV(stdout, fmt, ap); va_end(ap); }
void Err(const wchar_t* fmt, ...) { va_list ap; va_start(ap, fmt); OutV(stderr, fmt, ap); va_end(ap); }

void Log(WORD type, const wchar_t* fmt, ...) {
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

void PrintError(const wchar_t* what, DWORD err) {
    wchar_t sys[256] = L"";
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, err, 0, sys,
                   static_cast<DWORD>(_countof(sys)), nullptr);
    for (wchar_t* p = sys; *p; ++p) if (*p == L'\r' || *p == L'\n') *p = L' ';
    Err(T(L"Fehler: %ls (%lu: %ls)\n"), what, err, sys);
}

// =====================================================================================
// Dienst: Zustand und Tunnelsteuerung
// =====================================================================================

struct SvcState {
    bool      cfgValid;
    wchar_t   cfgErr[512];
    ULONGLONG pausedUntil;               // 0 = keine Pause
    bool      captiveLogged;
    int       retryStage;
    bool      manual;                    // Benutzer hat manuell geschaltet
    wchar_t   manualTunnel[kNameLen];    // "" = manuell getrennt
    unsigned long long manualFp;         // gilt bis sich dieses Netz aendert
    // zuletzt bewertet (fuer "status")
    unsigned long long lastFp;
    Connectivity lastConn;
    Decision     lastDecision;
    wchar_t      lastTarget[kNameLen];
    wchar_t      lastWhy[768];
};
SvcState g_st;

void SetSvcStatus(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    static DWORD checkpoint = 1;
    g_ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ss.dwCurrentState = state;
    g_ss.dwWin32ExitCode = exitCode;
    g_ss.dwWaitHint = waitHint;
    g_ss.dwControlsAccepted = state == SERVICE_RUNNING
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT) : 0;
    g_ss.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
    SetServiceStatus(g_ssh, &g_ss);
}

// Einmaliger relativer Timer; 500 ms Toleranz erlauben Windows das Buendeln von Weckungen.
void ArmTimer(HANDLE t, LONGLONG ms) {
    LARGE_INTEGER due;
    due.QuadPart = -ms * 10000LL;
    SetWaitableTimerEx(t, &due, 0, nullptr, nullptr, nullptr, 500);
}

void PulseState() {
    const size_t prev = static_cast<size_t>(g_stateSeq & 1ull);
    ++g_stateSeq;
    const size_t next = static_cast<size_t>(g_stateSeq & 1ull);
    if (g_stateEv[prev]) ResetEvent(g_stateEv[prev]);
    if (g_stateEv[next]) SetEvent(g_stateEv[next]);
}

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
    SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN);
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
        if (val != 0) InterlockedExchange64(&g_wgLuids[i], val);
    }
}

// Setzt den Soll-Zustand: hoechstens ein Tunnel aktiv. Protokolliert nur echte Wechsel (F9).
// want == nullptr oder "" -> alle Tunnel aus.
DWORD ApplyTunnel(const wchar_t* want, const wchar_t* why) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return GetLastError();
    EnumTunnels(scm, &g_cfg, g_known);
    RefreshWireGuardLuids();
    InterlockedExchange(&g_applyingTunnel, 1);
    const bool wantAny = want && want[0];
    DWORD stopErr = NO_ERROR;
    for (int i = 0; i < g_known.n; ++i) {
        if (wantAny && StrIEq(g_known.names[i], want)) continue;
        const TState s = QueryTunnel(scm, g_known.names[i]);
        if (s == TState::Running || s == TState::StartPending) {
            const DWORD e = StopTunnel(scm, g_known.names[i]);
            if (e == NO_ERROR) Log(EVENTLOG_INFORMATION_TYPE, T(L"Tunnel \"%ls\" ausgeschaltet. %ls"), g_known.names[i], why);
            else {
                if (stopErr == NO_ERROR) stopErr = e;
                Log(EVENTLOG_WARNING_TYPE, T(L"Tunnel \"%ls\" liess sich nicht stoppen (Fehler %lu)."), g_known.names[i], e);
            }
        }
    }
    DWORD err = stopErr;
    if (wantAny && stopErr == NO_ERROR) {
        const TState s = QueryTunnel(scm, want);
        if (s == TState::Missing) err = ERROR_SERVICE_DOES_NOT_EXIST;
        else if (s == TState::Error) err = ERROR_ACCESS_DENIED;
        else if (s != TState::Running && s != TState::StartPending) {
            err = StartTunnel(scm, want);
            if (err == NO_ERROR) Log(EVENTLOG_INFORMATION_TYPE, T(L"Tunnel \"%ls\" eingeschaltet. %ls"), want, why);
        }
    }
    RefreshWireGuardLuids();
    InterlockedExchange(&g_applyingTunnel, 0);
    CloseServiceHandle(scm);
    return err;
}

void Describe(const Config& c, const Snapshot& s, Connectivity conn, wchar_t* out, size_t cap) {
    out[0] = 0;
    if (!s.ok) Appendf(out, cap, T(L"Netzwerkzustand nicht lesbar. "));
    else if (s.n == 0) Appendf(out, cap, T(L"Kein Netz verbunden. "));
    for (int i = 0; i < s.n; ++i) {
        const int r = MatchRule(c, s.ifs[i]);
        if (r >= 0) Appendf(out, cap, T(L"%ls \"%ls\": Regel %ls. "), KindName(s.ifs[i].kind), s.ifs[i].alias, c.rules[r].name);
        else        Appendf(out, cap, T(L"%ls \"%ls\": unbekanntes Netz. "), KindName(s.ifs[i].kind), s.ifs[i].alias);
    }
    Appendf(out, cap, T(L"Konnektivitaet: %ls."), ConnName(conn));
}

void Evaluate(SvcState& st, bool fromRetry) {
    if (!fromRetry) {
        st.retryStage = 0;
        CancelWaitableTimer(g_tmRetry);
    }
    const bool ok = CollectInterfaces(&g_cfg, g_snap);
    const Connectivity conn = QueryConnectivity();
    const Decision d = Decide(g_cfg, g_snap.ifs, ok ? g_snap.n : 0, conn, ok && st.cfgValid);
    const unsigned long long fp = NetFingerprint(g_snap.ifs, ok ? g_snap.n : 0);
    st.lastFp = fp;
    st.lastConn = conn;
    st.lastDecision = d;
    Describe(g_cfg, g_snap, conn, st.lastWhy, _countof(st.lastWhy));

    // Manuelle Wahl gilt bis zum naechsten echten Netzwechsel; bei unklarem Zustand gewinnt Fail-safe.
    const bool stateKnown = ok && st.cfgValid;
    if (st.manual && stateKnown && fp != st.manualFp) {
        st.manual = false;
        Log(EVENTLOG_INFORMATION_TYPE, T(L"Netzwechsel: manuelle Wahl aufgehoben, Automatik entscheidet wieder."));
    }
    const bool useManual = st.manual && stateKnown;
    const wchar_t* target = useManual ? st.manualTunnel
                          : (d.tunnel >= 0 ? g_cfg.tunnels[d.tunnel] : L"");
    StrCopy(st.lastTarget, kNameLen, target);

    if (!useManual && d.captiveHold) {
        if (!st.captiveLogged) {
            Log(EVENTLOG_WARNING_TYPE, T(L"Captive Portal erkannt: Tunnel wartet, bis Internetzugang besteht. %ls"), st.lastWhy);
            st.captiveLogged = true;
        }
    } else {
        st.captiveLogged = false;
    }

    const DWORD err = ApplyTunnel(target, useManual ? T(L"(manuell)") : st.lastWhy);
    PulseState();
    if (err == NO_ERROR) { st.retryStage = 0; return; }
    if (st.retryStage < 3) {
        if (st.retryStage == 0)
            Log(EVENTLOG_ERROR_TYPE, T(L"Tunnel \"%ls\" konnte nicht gestartet werden (Fehler %lu). Neue Versuche nach 30 s, 2 min, 10 min. %ls"),
                target, err, st.lastWhy);
        ArmTimer(g_tmRetry, kRetryMs[st.retryStage]);
        ++st.retryStage;
    } else {
        Log(EVENTLOG_ERROR_TYPE, T(L"Tunnel \"%ls\" weiterhin nicht startbar (Fehler %lu). Naechster Versuch beim naechsten Netzwechsel."),
            target, err);
    }
}

void LoadState(SvcState& st) {
    st.cfgErr[0] = 0;
    const bool ok = ConfigIsSecure(g_paths, st.cfgErr, _countof(st.cfgErr)) &&
                    LoadConfig(g_paths.cfg, g_cfg, st.cfgErr, _countof(st.cfgErr));
    if (!ok) {
        BuildFailsafeConfig(g_cfg);
        Log(EVENTLOG_ERROR_TYPE, T(L"Konfiguration nicht verwendbar: %ls Fail-safe: Tunnel \"%ls\" bleibt an."),
            st.cfgErr, TunnelLabel(g_cfg, g_cfg.defaultTunnel));
    }
    st.cfgValid = ok;
}

void SetPause(SvcState& st, unsigned minutes) {
    if (minutes == 0) {
        CancelWaitableTimer(g_tmPause);
        if (st.pausedUntil) Log(EVENTLOG_INFORMATION_TYPE, T(L"Pause aufgehoben."));
        st.pausedUntil = 0;
        return;
    }
    st.pausedUntil = NowFileTime() + static_cast<ULONGLONG>(minutes) * 60ull * 10000000ull;
    LARGE_INTEGER due;
    due.QuadPart = static_cast<LONGLONG>(st.pausedUntil);   // positiv = absolute UTC-Zeit
    SetWaitableTimerEx(g_tmPause, &due, 0, nullptr, nullptr, nullptr, 1000);
    CancelWaitableTimer(g_tmDebounce);
    CancelWaitableTimer(g_tmRetry);
    wchar_t t[16];
    FormatLocalTime(st.pausedUntil, t, _countof(t));
    Log(EVENTLOG_INFORMATION_TYPE, T(L"Automatik pausiert bis %ls."), t);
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

// Statusantwort: Tab-getrennte Zeilen (Format siehe gui.cpp, ParseStatus).
void BuildStatus(SvcState& st, wchar_t* out, size_t cap) {
    out[0] = 0;
    const wchar_t* mode = st.pausedUntil ? L"paused" : st.manual ? L"manual" : L"auto";
    wchar_t f1[kDnsLen], f2[kDnsLen], f3[kDnsLen];
    Appendf(out, cap, L"V\t2\nSEQ\t%llu\nVER\t%ls\nSVC\t%ls\t%llu\t%ls\n", g_stateSeq, WGAS_VERSION_WSTR, mode, st.pausedUntil,
            st.manual ? st.manualTunnel : L"");
    SanitizeField(st.cfgErr, f1, _countof(f1));
    Appendf(out, cap, L"CFG\t%d\t%ls\n", st.cfgValid ? 1 : 0, f1);
    Appendf(out, cap, L"OPT\t%u\t%d\t%d\t%ls\n", g_cfg.debounceMs, g_cfg.noNetworkOn ? 1 : 0, g_cfg.captiveWait ? 1 : 0,
            g_cfg.defaultTunnel >= 0 ? g_cfg.tunnels[g_cfg.defaultTunnel] : L"");
    Appendf(out, cap, L"TARGET\t%ls\t%d\t%d\t%d\nCONN\t%d\n", st.lastTarget, st.lastDecision.captiveHold ? 1 : 0,
            st.lastDecision.failSafe ? 1 : 0, st.lastDecision.conflict ? 1 : 0, static_cast<int>(st.lastConn));
    SanitizeField(st.lastWhy, f1, _countof(f1));
    Appendf(out, cap, L"WHY\t%ls\n", f1);

    for (int i = 0; i < g_snap.n; ++i) {
        const IfInfo& f = g_snap.ifs[i];
        wchar_t mac[24] = L"", bssid[24] = L"";
        if (f.hasMac) MacToStr(f.gwMac, mac, _countof(mac));
        if (f.hasBssid) MacToStr(f.bssid, bssid, _countof(bssid));
        SanitizeField(f.alias, f1, _countof(f1));
        SanitizeField(f.hasSsid ? f.ssid : L"", f2, _countof(f2));
        SanitizeField(f.dnsSuffix, f3, _countof(f3));
        const int r = MatchRule(g_cfg, f);
        Appendf(out, cap, L"IF\t%d\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\n", static_cast<int>(f.kind), f1, mac, f3, f2,
                bssid, r >= 0 ? g_cfg.rules[r].name : L"");
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    EnumTunnels(scm, &g_cfg, g_known);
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

// Bearbeitet eine Anfrage. Erlaubt: status, connect <tunnel>, disconnect, auto, pause <min>, resume.
void HandleRequest(SvcState& st, wchar_t* req, wchar_t* rsp, size_t cap) {
    wchar_t* p = req;
    const wchar_t* cmd = NextField(p);
    const wchar_t* arg = NextField(p);
    rsp[0] = 0;
    if (StrEq(cmd, L"status")) { BuildStatus(st, rsp, cap); return; }

    if (StrEq(cmd, L"connect") || StrEq(cmd, L"disconnect")) {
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
        st.manual = true;
        st.manualFp = st.lastFp;
        StrCopy(st.manualTunnel, kNameLen, connect ? arg : L"");
        StrCopy(st.lastTarget, kNameLen, st.manualTunnel);
        Log(EVENTLOG_INFORMATION_TYPE, connect ? T(L"Manuell verbunden: \"%ls\" (gilt bis zum naechsten Netzwechsel).")
                                               : T(L"Manuell getrennt%ls (gilt bis zum naechsten Netzwechsel)."), st.manualTunnel);
        const DWORD e = ApplyTunnel(st.manualTunnel, T(L"(manuell)"));
        if (e == NO_ERROR) FormatBuf(rsp, cap, L"OK");
        else FormatBuf(rsp, cap, T(L"ERR\tTunnel konnte nicht geschaltet werden (Fehler %lu)."), e);
        PulseState();
        return;
    }
    if (StrEq(cmd, L"auto")) {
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
        SetPause(st, minutes);
        if (!st.pausedUntil) {
            st.manual = false;   // Automatik fortsetzen hebt auch eine manuelle Wahl auf
            Evaluate(st, false);
        }
        PulseState();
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
    LocalFree(sa.lpSecurityDescriptor);
    if (g_pipe.h == INVALID_HANDLE_VALUE) return false;
    PipeListen();
    return true;
}

// =====================================================================================
// Dienst: Rahmen
// =====================================================================================

// Kein GetIfEntry2 im IP-Helper-Callback (MSDN-Deadlock-Risiko): nur atomaren LUID-Cache pruefen.
bool IsWireGuardLuid(const NET_LUID& luid) {
    const LONG64 v = static_cast<LONG64>(luid.Value);
    if (v != 0) {
        for (int i = 0; i < kMaxKnown; ++i)
            if (InterlockedCompareExchange64(&g_wgLuids[i], 0, 0) == v) return true;
    }
    return luid.Info.IfType == IF_TYPE_PROP_VIRTUAL && InterlockedCompareExchange(&g_applyingTunnel, 0, 0) != 0;
}

// Benachrichtigungen laufen auf Threads des Systems: nur filtern und Ereignis setzen.
VOID WINAPI OnIpInterface(PVOID, PMIB_IPINTERFACE_ROW row, MIB_NOTIFICATION_TYPE) {
    if (InterlockedCompareExchange(&g_stopping, 0, 0)) return;
    if (row && IsWireGuardLuid(row->InterfaceLuid)) return;    // F7: keine Rueckkopplung
    SetEvent(g_evNet);
}

VOID WINAPI OnUnicastAddress(PVOID, PMIB_UNICASTIPADDRESS_ROW row, MIB_NOTIFICATION_TYPE) {
    if (InterlockedCompareExchange(&g_stopping, 0, 0)) return;
    if (row) {
        if (row->SuffixOrigin == IpSuffixOriginRandom) return;   // temporaere IPv6-Adressen
        if (IsWireGuardLuid(row->InterfaceLuid)) return;
    }
    SetEvent(g_evNet);
}

VOID WINAPI OnConnectivityHint(PVOID, NL_NETWORK_CONNECTIVITY_HINT) {
    if (InterlockedCompareExchange(&g_stopping, 0, 0)) return;
    SetEvent(g_evNet);
}

DWORD WINAPI CtrlHandler(DWORD ctrl, DWORD type, LPVOID, LPVOID) {
    if (InterlockedCompareExchange(&g_stopping, 0, 0)) return NO_ERROR;
    switch (ctrl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        if (g_evStop) SetEvent(g_evStop);
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    case SERVICE_CONTROL_POWEREVENT:
        if (type == PBT_APMRESUMEAUTOMATIC && g_evNet) SetEvent(g_evNet);              // einmal neu bewerten
        else if (type == PBT_APMSUSPEND && g_tmDebounce) CancelWaitableTimer(g_tmDebounce); // im Standby nichts tun
        return NO_ERROR;
    case kCtrlReload:
        if (g_evReload) SetEvent(g_evReload);
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void CloseServiceHandles() {
    HANDLE* all[] = { &g_evStop, &g_evNet, &g_evReload, &g_evPipe, &g_tmDebounce, &g_tmRetry, &g_tmPause,
                      &g_tmPipe, &g_stateEv[0], &g_stateEv[1] };
    for (HANDLE* h : all) {
        if (*h) { CloseHandle(*h); *h = nullptr; }
    }
}

VOID WINAPI ServiceMain(DWORD, LPWSTR*) {
    InterlockedExchange(&g_stopping, 0);
    g_ssh = RegisterServiceCtrlHandlerExW(kSvcName, CtrlHandler, nullptr);
    if (!g_ssh) return;
    SetSvcStatus(SERVICE_START_PENDING, NO_ERROR, 5000);
    InitLanguage(true);   // Ereignisprotokoll in der Systemsprache
    EnterLowPowerMode();

    g_evStop     = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_evNet      = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_evReload   = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_evPipe     = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_tmDebounce = CreateWaitableTimerW(nullptr, FALSE, nullptr);
    g_tmRetry    = CreateWaitableTimerW(nullptr, FALSE, nullptr);
    g_tmPause    = CreateWaitableTimerW(nullptr, FALSE, nullptr);
    g_tmPipe     = CreateWaitableTimerW(nullptr, FALSE, nullptr);
    if (!g_evStop || !g_evNet || !g_evReload || !g_evPipe || !g_tmDebounce || !g_tmRetry || !g_tmPause ||
        !g_tmPipe || !InitPaths(g_paths)) {
        CloseServiceHandles();
        SetSvcStatus(SERVICE_STOPPED, ERROR_NOT_ENOUGH_MEMORY);
        return;
    }
    SECURITY_ATTRIBUTES sa;
    if (CreateSa(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;IU)", sa)) {   // IU: nur SYNCHRONIZE
        g_stateSeq = 0;
        g_stateEv[0] = CreateEventW(&sa, TRUE, TRUE, kStateEvent);    // seq=0 gesetzt
        g_stateEv[1] = CreateEventW(&sa, TRUE, FALSE, kStateEvent1);  // seq=1 frei
        LocalFree(sa.lpSecurityDescriptor);
    }

    SvcState& st = g_st;
    ZeroBytes(&st, sizeof st);
    LoadState(st);

    g_pipe.h = INVALID_HANDLE_VALUE;
    if (!PipeCreate()) Log(EVENTLOG_WARNING_TYPE, T(L"Status-Pipe nicht verfuegbar (Fehler %lu); Oberflaeche ohne Verbindung."), GetLastError());

    HANDLE hIf = nullptr, hAddr = nullptr, hHint = nullptr;
    const DWORD e1 = NotifyIpInterfaceChange(AF_UNSPEC, OnIpInterface, nullptr, FALSE, &hIf);
    const DWORD e2 = NotifyUnicastIpAddressChange(AF_UNSPEC, OnUnicastAddress, nullptr, FALSE, &hAddr);
    const DWORD e3 = NotifyNetworkConnectivityHintChange(OnConnectivityHint, nullptr, FALSE, &hHint);
    if (e1 != NO_ERROR || e2 != NO_ERROR || e3 != NO_ERROR)
        Log(EVENTLOG_ERROR_TYPE, T(L"Netzwerk-Benachrichtigungen unvollstaendig (%lu/%lu/%lu)."), e1, e2, e3);

    SetSvcStatus(SERVICE_RUNNING);
    Log(EVENTLOG_INFORMATION_TYPE, T(L"WG-AutoSwitch gestartet: %d Regeln, Standardtunnel \"%ls\"."),
        g_cfg.ruleCount, TunnelLabel(g_cfg, g_cfg.defaultTunnel));
    Evaluate(st, false);

    HANDLE hs[8] = { g_evStop, g_evNet, g_evReload, g_tmDebounce, g_tmRetry, g_tmPause, g_evPipe, g_tmPipe };
    const DWORD count = g_pipe.h != INVALID_HANDLE_VALUE ? 8 : 6;
    bool run = true;
    while (run) {
        // Einziger Wartepunkt: ohne Timeout -> keine Weckungen im Leerlauf.
        const DWORD w = WaitForMultipleObjects(count, hs, FALSE, INFINITE);
        switch (w) {
        case WAIT_OBJECT_0 + 0: run = false; break;                                   // Stopp
        case WAIT_OBJECT_0 + 1: if (!st.pausedUntil) ArmTimer(g_tmDebounce, g_cfg.debounceMs); break;  // F6
        case WAIT_OBJECT_0 + 2:                                                       // SCM-Reload
            LoadState(st);
            st.manual = false;   // neue Regeln/Konfiguration direkt anwenden
            CancelWaitableTimer(g_tmDebounce);
            if (!st.pausedUntil) Evaluate(st, false);
            else PulseState();
            break;
        case WAIT_OBJECT_0 + 3: if (!st.pausedUntil) Evaluate(st, false); break;     // Ruhe erreicht
        case WAIT_OBJECT_0 + 4: if (!st.pausedUntil) Evaluate(st, true); break;      // Wiederholung
        case WAIT_OBJECT_0 + 5:                                                       // Pause vorbei
            st.pausedUntil = 0;
            st.manual = false;
            Log(EVENTLOG_INFORMATION_TYPE, T(L"Pause beendet."));
            Evaluate(st, false);
            break;
        case WAIT_OBJECT_0 + 6: PipeOnEvent(st); break;                               // Pipe
        case WAIT_OBJECT_0 + 7: PipeReset(); break;                                   // Pipe-Zeitlimit
        default: run = false; break;   // WAIT_FAILED: sauber beenden statt CPU-Schleife
        }
    }

    InterlockedExchange(&g_stopping, 1);
    SetSvcStatus(SERVICE_STOP_PENDING, NO_ERROR, 3000);
    if (hIf)   CancelMibChangeNotify2(hIf);
    if (hAddr) CancelMibChangeNotify2(hAddr);
    if (hHint) CancelMibChangeNotify2(hHint);
    if (g_pipe.h != INVALID_HANDLE_VALUE) { CancelIo(g_pipe.h); CloseHandle(g_pipe.h); g_pipe.h = INVALID_HANDLE_VALUE; }
    PulseState();
    Log(EVENTLOG_INFORMATION_TYPE, T(L"WG-AutoSwitch beendet."));
    SetSvcStatus(SERVICE_STOPPED);
    CloseServiceHandles();
}

int RunService() {
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kSvcName), ServiceMain },
        { nullptr, nullptr },
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        PrintError(T(L"\"wgas service\" wird nur vom Dienststeuerungs-Manager gestartet"), GetLastError());
        return 1;
    }
    return 0;
}

// =====================================================================================
// CLI-Helfer
// =====================================================================================

bool RequireAdmin() {
    if (IsElevatedAdmin()) return true;
    Err(T(L"Dieser Befehl braucht eine Eingabeaufforderung \"Als Administrator ausfuehren\".\n"));
    return false;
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

void NotifyService() {
    const DWORD e = SendControl(kCtrlReload);
    if (e == NO_ERROR) Out(T(L"Dienst hat die Aenderung uebernommen.\n"));
    else if (e == ERROR_SERVICE_NOT_ACTIVE) Out(T(L"Hinweis: Dienst laeuft nicht (\"sc start WgAutoSwitch\").\n"));
    else if (e == ERROR_SERVICE_DOES_NOT_EXIST) Out(T(L"Hinweis: Dienst ist noch nicht installiert (\"wgas install\").\n"));
    else PrintError(T(L"Dienst benachrichtigen"), e);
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

// Alle installierten WireGuard-Tunnel vorbereiten.
void PrepareAllTunnels(const wchar_t* svcSid) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return;
    wchar_t err[512];
    const bool cfgOk = LoadConfig(g_paths.cfg, g_cfg, err, _countof(err));
    EnumTunnels(scm, cfgOk ? &g_cfg : nullptr, g_known);
    for (int i = 0; i < g_known.n; ++i)
        if (QueryTunnel(scm, g_known.names[i]) != TState::Missing) PrepareTunnelService(scm, g_known.names[i], svcSid);
    CloseServiceHandle(scm);
}

constexpr wchar_t kExampleConfig[] =
    L"; WG-AutoSwitch configuration\r\n"
    L"; Easiest to edit in the GUI (wgas-gui.exe, tab Auto-Tunneling).\r\n"
    L"; By hand: save as UTF-16 LE (non-ASCII SSIDs), then run: wgas reload\r\n"
    L"\r\n"
    L"[general]\r\n"
    L"default_tunnel = wg-home    ; tunnel for unknown networks (fail-safe)\r\n"
    L"debounce_ms = 2500          ; quiet time before deciding\r\n"
    L"no_network = off            ; off: no tunnel without network (saves power)\r\n"
    L"captive_portal = wait       ; wait: tunnel only after hotel/train login\r\n"
    L"\r\n"
    L"; Rules: first match wins. All given features must match.\r\n"
    L"; tunnel = none (no tunnel) requires gateway_mac AND dns_suffix, ssid or bssid.\r\n"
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
            Out(L"      SSID        : %ls\n", f.hasSsid ? f.ssid : T(L"(nicht lesbar - Standortdienste?)"));
            MacToStr(f.bssid, mac, _countof(mac));
            Out(L"      BSSID       : %ls\n", f.hasBssid ? mac : T(L"(nicht lesbar)"));
        }
        if (c) {
            const int r = MatchRule(*c, f);
            if (r >= 0) Out(T(L"      Regel       : network.%ls -> %ls\n"), c->rules[r].name, TunnelLabel(*c, c->rules[r].tunnel));
            else        Out(T(L"      Regel       : keine passende -> Standard %ls\n"), TunnelLabel(*c, c->defaultTunnel));
        }
    }
    Out(T(L"  Konnektivitaet: %ls\n"), ConnName(conn));
}

void PrintSuggestions(const Config* c, const Snapshot& s) {
    int k = 0;
    for (int i = 0; i < s.n; ++i) {
        const IfInfo& f = s.ifs[i];
        if (c && MatchRule(*c, f) >= 0) continue;
        if (k++ == 0) Out(T(L"\nVorschlag fuer config.ini (Name anpassen; tunnel = none oder ein Tunnelname):\n"));
        Out(L"\n[network.netz-%d]\ntype = %ls\n", k, KindKey(f.kind));
        if (f.hasSsid) Out(L"ssid = %ls\n", f.ssid);
        wchar_t mac[24];
        if (f.hasMac) { MacToStr(f.gwMac, mac, _countof(mac)); Out(L"gateway_mac = %ls\n", mac); }
        if (f.dnsSuffix[0]) Out(L"dns_suffix = %ls\n", f.dnsSuffix);
        Out(L"tunnel = none\n");
        if (!f.hasMac) Out(T(L"; ACHTUNG: Gateway-MAC nicht ermittelbar - dieses Netz kann nicht als vertraut gelten.\n"));
        else if (!f.dnsSuffix[0] && !f.hasSsid)
            Out(T(L"; ACHTUNG: nur Gateway-MAC vorhanden - fuer tunnel = none fehlt ein zweites Merkmal.\n"));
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
            Out(T(L"WARNUNG: config.ini enthaelt Sonderzeichen, ist aber nicht als UTF-16 LE gespeichert.\n         Umlaute in SSIDs werden falsch gelesen. Editor: Speichern unter > Codierung UTF-16 LE.\n"));
            return;
        }
    }
}

// Prueft config.ini; bei Erfolg wird der Standardtunnel als Fail-safe gemerkt.
// 0 = ungueltig, 1 = gueltig aber Tunnel fehlen, 2 = alles in Ordnung
int ValidateConfig(const wchar_t* path) {
    wchar_t err[512];
    if (!LoadConfig(path, g_cfg, err, _countof(err))) {
        Out(T(L"Konfiguration UNGUELTIG: %ls\n"), err);
        return 0;
    }
    Out(T(L"Konfiguration gueltig: %d Regeln, Standardtunnel \"%ls\".\n"), g_cfg.ruleCount, g_cfg.tunnels[g_cfg.defaultTunnel]);
    int result = 2;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    for (int i = 0; scm && i < g_cfg.tunnelCount; ++i) {
        if (QueryTunnel(scm, g_cfg.tunnels[i]) == TState::Missing) {
            Out(T(L"WARNUNG: Tunnel \"%ls\" ist nicht installiert (wgas import <datei>.conf).\n"), g_cfg.tunnels[i]);
            result = 1;
        }
    }
    if (scm) CloseServiceHandle(scm);
    return result;
}

bool StopAndWait(SC_HANDLE svc, DWORD timeoutMs) {
    SERVICE_STATUS ss;
    if (!ControlService(svc, SERVICE_CONTROL_STOP, &ss)) return GetLastError() == ERROR_SERVICE_NOT_ACTIVE;
    WaitWhile(svc, SERVICE_STOP_PENDING, timeoutMs);
    return true;
}

bool WaitServiceExists(SC_HANDLE scm, const wchar_t* tunnel, bool exists) {
    for (int i = 0; i < 100; ++i) {
        const TState s = QueryTunnel(scm, tunnel);
        if ((s != TState::Missing) == exists) return true;
        Sleep(100);
    }
    return false;
}

// =====================================================================================
// CLI-Befehle
// =====================================================================================

int CmdInstall() {
    if (!RequireAdmin()) return 1;
    if (!FileExists(g_paths.wgExe))
        Out(T(L"WARNUNG: WireGuard fuer Windows nicht gefunden (%ls).\n         Bitte zuerst installieren: https://www.wireguard.com/install/ (ARM64-MSI)\n"), g_paths.wgExe);

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) { PrintError(T(L"Dienststeuerung oeffnen"), GetLastError()); return 1; }
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_ALL_ACCESS);
    auto fail = [&]() {
        if (svc) CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return 1;
    };
    if (svc) StopAndWait(svc, 15000);   // Aktualisierung: alte Version anhalten

    // 1. Programme nach %ProgramFiles%\WgAutoSwitch (nur Admins duerfen dort schreiben)
    wchar_t self[MAX_PATH];
    const DWORD n = GetModuleFileNameW(nullptr, self, MAX_PATH);
    if (!n || n >= MAX_PATH) { PrintError(T(L"Eigener Pfad"), GetLastError()); return fail(); }
    CreateDirectoryW(g_paths.progDir, nullptr);
    if (_wcsicmp(self, g_paths.exe) != 0) {
        if (!CopyFileW(self, g_paths.exe, FALSE)) { PrintError(T(L"Kopieren nach Programme"), GetLastError()); return fail(); }
        // Oberflaeche aus demselben Ordner mitnehmen, falls vorhanden.
        wchar_t gui[MAX_PATH];
        StrCopy(gui, MAX_PATH, self);
        wchar_t* slash = wcsrchr(gui, L'\\');
        if (slash && FormatExact(slash + 1, static_cast<size_t>(MAX_PATH - (slash + 1 - gui)), L"wgas-gui.exe")) {
            if (FileExists(gui) && !CopyFileW(gui, g_paths.guiExe, FALSE))
                Out(T(L"WARNUNG: wgas-gui.exe liess sich nicht kopieren (laeuft sie noch? Im Tray beenden).\n"));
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
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
    // Mindestrechte; SeCreateGlobalPrivilege fuer das Zustandssignal an die Oberflaeche.
    SERVICE_REQUIRED_PRIVILEGES_INFOW priv;
    priv.pmszRequiredPrivileges = const_cast<LPWSTR>(L"SeChangeNotifyPrivilege\0SeCreateGlobalPrivilege\0");
    if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &priv))
        Out(T(L"WARNUNG: Dienst-Privilegien konnten nicht eingeschraenkt werden (Fehler %lu).\n"), GetLastError());
    SC_ACTION acts[2] = { { SC_ACTION_RESTART, 60000 }, { SC_ACTION_RESTART, 60000 } };
    SERVICE_FAILURE_ACTIONSW fa;
    ZeroMemory(&fa, sizeof fa);
    fa.dwResetPeriod = 86400;
    fa.cActions = 2;
    fa.lpsaActions = acts;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);

    // 3. Ereignisquelle (Meldungstext steckt als Ressource in wgas.exe)
    HKEY k;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kEvtKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) == ERROR_SUCCESS) {
        RegSetValueExW(k, L"EventMessageFile", 0, REG_EXPAND_SZ, reinterpret_cast<const BYTE*>(g_paths.exe),
                       static_cast<DWORD>((wcslen(g_paths.exe) + 1) * sizeof(wchar_t)));
        const DWORD types = EVENTLOG_ERROR_TYPE | EVENTLOG_WARNING_TYPE | EVENTLOG_INFORMATION_TYPE;
        RegSetValueExW(k, L"TypesSupported", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&types), sizeof types);
        RegCloseKey(k);
    }
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kRegKey, 0, nullptr, 0, KEY_READ, nullptr, &k, nullptr) == ERROR_SUCCESS)
        RegCloseKey(k);

    // 4. Datenordner, Beispielkonfiguration, Dateirechte (Reparse-Points/Junctions ablehnen)
    wchar_t sid[128];
    if (!GetServiceSidString(sid, _countof(sid))) { PrintError(T(L"Dienst-SID ermitteln"), GetLastError()); return fail(); }
    wchar_t dataSddl[256];
    if (!FormatExact(dataSddl, _countof(dataSddl), L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;%ls)", sid) ||
        !CreateSecureDir(g_paths.dataDir, dataSddl) ||
        !CreateSecureDir(g_paths.tunDir, L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")) {
        PrintError(T(L"Dateirechte setzen"), GetLastError());
        return fail();
    }
    if (!FileExists(g_paths.cfg)) {
        if (IsReparsePoint(g_paths.cfg) || !WriteUtf16File(g_paths.cfg, kExampleConfig, true)) {
            PrintError(T(L"config.ini schreiben"), GetLastError());
            return fail();
        }
        Out(T(L"Beispielkonfiguration angelegt: %ls\n"), g_paths.cfg);
    }
    if (!SecureDataDir(g_paths, sid)) PrintError(T(L"Dateirechte setzen"), GetLastError());

    // 5. Vorhandene Tunnel: Starttyp Manuell + Start/Stop-Recht fuer den Dienst
    PrepareAllTunnels(sid);
    const int valid = ValidateConfig(g_paths.cfg);
    if (valid > 0) RegWriteFailsafe(g_cfg.tunnels[g_cfg.defaultTunnel]);

    // 6. Starten
    if (!StartServiceW(svc, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
        PrintError(T(L"Dienst starten"), GetLastError());
    else
        Out(T(L"Dienst \"%ls\" installiert und gestartet (startet automatisch mit Windows).\n"), kSvcName);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    if (valid < 2 && !g_guiMode)
        Out(T(L"\nNaechste Schritte:\n  1. %ls starten (Tray-Symbol)\n  2. Tunnel importieren (Datei aus dem OPNsense-Peer-Generator)\n  3. Reiter Auto-Tunneling: aktuelles Netz als vertraut speichern\n"), g_paths.guiExe);
    return 0;
}

int CmdUninstall(bool purge) {
    if (!RequireAdmin()) return 1;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) { PrintError(T(L"Dienststeuerung oeffnen"), GetLastError()); return 1; }
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (svc) {
        StopAndWait(svc, 15000);
        if (!DeleteService(svc)) PrintError(T(L"Dienst loeschen"), GetLastError());
        CloseServiceHandle(svc);
        Out(T(L"Dienst entfernt.\n"));
    }
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, kEvtKey);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, kRegKey);
    HKEY run;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_SET_VALUE, &run) == ERROR_SUCCESS) {
        RegDeleteValueW(run, L"WgAutoSwitchGui");
        RegCloseKey(run);
    }

    if (purge) {
        wchar_t pattern[MAX_PATH];
        if (FormatExact(pattern, _countof(pattern), L"%ls\\*.conf", g_paths.tunDir)) {
        WIN32_FIND_DATAW fd;
        HANDLE f = FindFirstFileW(pattern, &fd);
        if (f != INVALID_HANDLE_VALUE) {
            do {
                wchar_t stem[MAX_PATH], file[MAX_PATH];
                StrCopy(stem, MAX_PATH, fd.cFileName);
                wchar_t* dot = wcsrchr(stem, L'.');
                if (dot) *dot = 0;
                if (IsValidTunnelName(stem) && QueryTunnel(scm, stem) != TState::Missing) {
                    StopTunnel(scm, stem);
                    RunWireGuard(L"/uninstalltunnelservice", stem);
                    Out(T(L"Tunnel \"%ls\" entfernt.\n"), stem);
                }
                if (FormatExact(file, _countof(file), L"%ls\\%ls", g_paths.tunDir, fd.cFileName)) DeleteFileW(file);
            } while (FindNextFileW(f, &fd));
            FindClose(f);
        }
        }
        auto cleanDir = [](const wchar_t* dir) {
            wchar_t pat[MAX_PATH];
            if (!FormatExact(pat, _countof(pat), L"%ls\\*", dir)) return;
            WIN32_FIND_DATAW d;
            HANDLE h = FindFirstFileW(pat, &d);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    if (StrEq(d.cFileName, L".") || StrEq(d.cFileName, L"..")) continue;
                    wchar_t child[MAX_PATH];
                    if (FormatExact(child, _countof(child), L"%ls\\%ls", dir, d.cFileName)) DeleteFileW(child);
                } while (FindNextFileW(h, &d));
                FindClose(h);
            }
            RemoveDirectoryW(dir);
        };
        wchar_t editDir[MAX_PATH], updDir[MAX_PATH], tmpCfg[MAX_PATH];
        if (FormatExact(editDir, _countof(editDir), L"%ls\\edit", g_paths.tunDir)) cleanDir(editDir);
        if (FormatExact(updDir, _countof(updDir), L"%ls\\update", g_paths.dataDir)) cleanDir(updDir);
        if (FormatExact(tmpCfg, _countof(tmpCfg), L"%ls.tmp", g_paths.cfg)) DeleteFileW(tmpCfg);
        DeleteFileW(g_paths.cfg);
        RemoveDirectoryW(g_paths.tunDir);
        RemoveDirectoryW(g_paths.dataDir);
        Out(T(L"Konfiguration und Tunnel-Dateien entfernt.\n"));
    } else {
        Out(T(L"Konfiguration und Tunnel bleiben erhalten (%ls). Alles entfernen: wgas uninstall /purge\n"), g_paths.dataDir);
    }
    CloseServiceHandle(scm);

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
        Out(T(L"%ls wird beim naechsten Neustart geloescht.\n"), g_paths.progDir);
    } else {
        deleteOrDefer(g_paths.exe);
        deleteOrDefer(g_paths.guiExe);
        RemoveDirectoryW(g_paths.progDir);
    }
    return 0;
}

// Prueft eine wg-quick-/OPNsense-Konfiguration auf die Pflichtteile.
bool CheckTunnelConf(const wchar_t* path, const unsigned char* buf, DWORD len) {
    if (len >= 2 && buf[0] == 0xFF && buf[1] == 0xFE) {
        Err(T(L"Fehler: %ls ist UTF-16. Bitte als UTF-8 oder ANSI speichern.\n"), path);
        return false;
    }
    static const char* const kNeedles[] = { "[interface]", "privatekey", "[peer]", "publickey", "endpoint" };
    for (const char* needle : kNeedles) {
        const size_t nl = strlen(needle);
        bool found = false;
        for (DWORD i = 0; !found && i + nl <= len; ++i) {
            size_t j = 0;
            while (j < nl) {
                char c = static_cast<char>(buf[i + j]);
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                if (c != needle[j]) break;
                ++j;
            }
            found = j == nl;
        }
        if (!found) {
            Err(T(L"Fehler: %ls ist keine vollstaendige WireGuard-Konfiguration (\"%hs\" fehlt).\n"), path, needle);
            return false;
        }
    }
    return true;
}

bool ReadTunnelConf(const wchar_t* path, unsigned char* buf, DWORD& len) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) { PrintError(path, GetLastError()); return false; }
    LARGE_INTEGER size;
    const bool ok = GetFileSizeEx(f, &size) && size.QuadPart > 0 && size.QuadPart <= kMaxConfBytes &&
                    ReadFile(f, buf, static_cast<DWORD>(size.QuadPart), &len, nullptr) && len == size.QuadPart;
    CloseHandle(f);
    if (!ok) {
        SecureZeroMemory(buf, kMaxConfBytes);
        Err(T(L"Fehler: %ls ist leer, zu gross oder nicht lesbar.\n"), path);
        return false;
    }
    if (!CheckTunnelConf(path, buf, len)) {
        SecureZeroMemory(buf, kMaxConfBytes);
        return false;
    }
    return true;
}

int CmdImport(int count, wchar_t** files) {
    if (!RequireAdmin()) return 1;
    if (!FileExists(g_paths.wgExe)) { PrintError(T(L"WireGuard fuer Windows nicht installiert"), ERROR_FILE_NOT_FOUND); return 1; }
    wchar_t sid[128] = L"";
    const bool haveSid = GetServiceSidString(sid, _countof(sid));
    wchar_t dataSddl[256];
    const bool sddlOk = haveSid
        ? FormatExact(dataSddl, _countof(dataSddl), L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;%ls)", sid)
        : FormatExact(dataSddl, _countof(dataSddl), L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    if (!sddlOk || !CreateSecureDir(g_paths.dataDir, dataSddl) ||
        !CreateSecureDir(g_paths.tunDir, L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")) {
        PrintError(T(L"Dateirechte setzen"), GetLastError());
        return 1;
    }
    if (haveSid) SecureDataDir(g_paths, sid);

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { PrintError(T(L"Dienststeuerung oeffnen"), GetLastError()); return 1; }
    static unsigned char buf[kMaxConfBytes];
    wchar_t firstImported[kNameLen] = L"";
    int failures = 0;

    for (int i = 0; i < count; ++i) {
        const wchar_t* src = files[i];
        const wchar_t* base = src;
        for (const wchar_t* p = src; *p; ++p) if (*p == L'\\' || *p == L'/') base = p + 1;
        wchar_t stem[MAX_PATH];
        StrCopy(stem, MAX_PATH, base);
        wchar_t* dot = wcsrchr(stem, L'.');
        if (!dot || !StrIEq(dot, L".conf")) { Err(T(L"Fehler: %ls - erwartet wird eine .conf-Datei.\n"), src); ++failures; continue; }
        *dot = 0;
        if (!IsValidTunnelName(stem)) {
            Err(T(L"Fehler: Dateiname \"%ls\" ist kein gueltiger Tunnelname (A-Z a-z 0-9 _ = + . -, max. 32).\n"), base);
            ++failures;
            continue;
        }
        DWORD len = 0;
        if (!ReadTunnelConf(src, buf, len)) { ++failures; continue; }
        const DWORD skip = (len >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF) ? 3 : 0;   // UTF-8-BOM

        // Kopie im geschuetzten Tunnelordner (private Schluessel: nur SYSTEM/Admins)
        wchar_t dst[MAX_PATH];
        if (!FormatExact(dst, _countof(dst), L"%ls\\%ls.conf", g_paths.tunDir, stem)) {
            SecureZeroMemory(buf, sizeof buf);
            PrintError(stem, ERROR_FILENAME_EXCED_RANGE);
            ++failures;
            continue;
        }
        HANDLE f = CreateFileW(dst, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD written = 0;
        const bool wrote = f != INVALID_HANDLE_VALUE && WriteFile(f, buf + skip, len - skip, &written, nullptr) &&
                           written == len - skip;
        const DWORD writeErr = wrote ? NO_ERROR : (GetLastError() ? GetLastError() : ERROR_WRITE_FAULT);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        SecureZeroMemory(buf, sizeof buf);
        if (!wrote) { WipeFile(dst); PrintError(dst, writeErr); ++failures; continue; }
        if (!ApplySddl(dst, L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")) {
            WipeFile(dst);
            PrintError(T(L"Dateirechte setzen"), GetLastError());
            ++failures;
            continue;
        }

        if (QueryTunnel(scm, stem) != TState::Missing) {   // Tunnel gleichen Namens ersetzen
            StopTunnel(scm, stem);
            RunWireGuard(L"/uninstalltunnelservice", stem);
            WaitServiceExists(scm, stem, false);
            Out(T(L"Bestehender Tunnel \"%ls\" wird ersetzt.\n"), stem);
        }
        const DWORD rc = RunWireGuard(L"/installtunnelservice", dst);
        if (rc != 0 || !WaitServiceExists(scm, stem, true)) {
            WipeFile(dst);
            PrintError(L"wireguard.exe /installtunnelservice", rc ? rc : ERROR_SERVICE_DOES_NOT_EXIST);
            ++failures;
            continue;
        }
        // WireGuard startet den Tunnel sofort - ab jetzt entscheidet WG-AutoSwitch.
        if (!PrepareTunnelService(scm, stem, haveSid ? sid : nullptr))
            Out(T(L"WARNUNG: Rechte fuer \"%ls\" nicht vollstaendig gesetzt (erst \"wgas install\"?).\n"), stem);
        StopTunnel(scm, stem);
        if (!firstImported[0]) StrCopy(firstImported, kNameLen, stem);
        Out(T(L"Tunnel \"%ls\" importiert.\n"), stem);
    }

    if (firstImported[0]) {
        // Ist der Standardtunnel noch nicht installiert (Beispielkonfiguration), den ersten Import eintragen.
        // Eine fehlerhafte Benutzer-Konfiguration dabei nicht still ueberschreiben.
        wchar_t err[512];
        const bool cfgOk = LoadConfig(g_paths.cfg, g_cfg, err, _countof(err));
        if (FileExists(g_paths.cfg) && cfgOk &&
            QueryTunnel(scm, g_cfg.tunnels[g_cfg.defaultTunnel]) == TState::Missing) {
            WritePrivateProfileStringW(L"general", L"default_tunnel", firstImported, g_paths.cfg);
            Out(T(L"default_tunnel = %ls in config.ini eingetragen.\n"), firstImported);
        }
        if (LoadConfig(g_paths.cfg, g_cfg, err, _countof(err))) RegWriteFailsafe(g_cfg.tunnels[g_cfg.defaultTunnel]);
        if (!g_guiMode)
            Out(T(L"\nSICHERHEIT: Die Quelldatei enthaelt den privaten Schluessel. Bitte loeschen,\n            die Kopie liegt geschuetzt in %ls.\n"), g_paths.tunDir);
        NotifyService();
    }
    CloseServiceHandle(scm);
    return failures ? 1 : 0;
}

int CmdRemove(const wchar_t* name) {
    if (!RequireAdmin()) return 1;
    if (!IsValidTunnelName(name)) { Err(T(L"Ungueltiger Tunnelname.\n")); return 2; }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { PrintError(T(L"Dienststeuerung oeffnen"), GetLastError()); return 1; }
    if (QueryTunnel(scm, name) != TState::Missing) {
        StopTunnel(scm, name);
        const DWORD rc = RunWireGuard(L"/uninstalltunnelservice", name);
        if (rc) PrintError(L"wireguard.exe /uninstalltunnelservice", rc);
        else WaitServiceExists(scm, name, false);
    }
    CloseServiceHandle(scm);
    wchar_t file[MAX_PATH];
    if (FormatExact(file, _countof(file), L"%ls\\%ls.conf", g_paths.tunDir, name)) WipeFile(file);
    Out(T(L"Tunnel \"%ls\" entfernt.\n"), name);
    wchar_t err[512];
    if (LoadConfig(g_paths.cfg, g_cfg, err, _countof(err)))
        for (int i = 0; i < g_cfg.tunnelCount; ++i)
            if (StrIEq(g_cfg.tunnels[i], name))
                Out(T(L"WARNUNG: config.ini verwendet \"%ls\" noch (Standardtunnel oder Regel) - bitte anpassen.\n"), name);
    NotifyService();
    return 0;
}

// Uebernimmt eine von der Oberflaeche erzeugte Konfiguration (keine Geheimnisse darin).
// Kopiert zuerst in den geschuetzten Datenordner, prueft DORT (kein TOCTOU) und tauscht atomar.
int CmdSetConfig(const wchar_t* src) {
    if (!RequireAdmin()) return 1;
    wchar_t sid[128] = L"";
    const bool haveSid = GetServiceSidString(sid, _countof(sid));
    wchar_t dataSddl[256];
    const bool sddlOk = haveSid
        ? FormatExact(dataSddl, _countof(dataSddl), L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;%ls)", sid)
        : FormatExact(dataSddl, _countof(dataSddl), L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    if (!sddlOk || !CreateSecureDir(g_paths.dataDir, dataSddl) ||
        (haveSid && !SecureDataDir(g_paths, sid))) {
        PrintError(T(L"Dateirechte setzen"), GetLastError());
        return 1;
    }

    wchar_t staged[MAX_PATH];
    if (!FormatExact(staged, _countof(staged), L"%ls.tmp", g_paths.cfg)) {
        PrintError(T(L"config.ini schreiben"), ERROR_FILENAME_EXCED_RANGE);
        return 1;
    }
    if (IsReparsePoint(staged) || IsReparsePoint(g_paths.cfg)) {
        PrintError(T(L"Dateirechte setzen"), ERROR_ACCESS_DENIED);
        return 1;
    }
    DeleteFileW(staged);
    if (!CopyFileW(src, staged, FALSE)) { PrintError(T(L"config.ini schreiben"), GetLastError()); return 1; }
    if (haveSid) {
        wchar_t sddl[256];
        if (!FormatExact(sddl, _countof(sddl), L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;%ls)", sid) || !ApplySddl(staged, sddl)) {
            DeleteFileW(staged);
            PrintError(T(L"Dateirechte setzen"), GetLastError());
            return 1;
        }
    } else if (!ApplySddl(staged, L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")) {
        DeleteFileW(staged);
        PrintError(T(L"Dateirechte setzen"), GetLastError());
        return 1;
    }
    if (!ValidateConfig(staged)) { DeleteFileW(staged); return 1; }
    if (!MoveFileExW(staged, g_paths.cfg, MOVEFILE_REPLACE_EXISTING)) {
        const DWORD e = GetLastError();
        DeleteFileW(staged);
        PrintError(T(L"config.ini schreiben"), e);
        return 1;
    }
    wchar_t err[512];
    if (LoadConfig(g_paths.cfg, g_cfg, err, _countof(err))) RegWriteFailsafe(g_cfg.tunnels[g_cfg.defaultTunnel]);
    DeleteFileW(src);
    NotifyService();
    return 0;
}

// Installiert ein heruntergeladenes Update (von wgas-gui.exe per UAC gestartet).
// Sicherheit: laeuft nur als installierte wgas.exe (Admin-geschuetzter Ordner). Die Dateien werden
// zuerst in einen nur fuer Admins/SYSTEM beschreibbaren Ordner kopiert und DORT geprueft:
// gueltige Signatur des erwarteten Herausgebers, passende PE-Identitaet, gleiche Version, neuer als jetzt.
int CmdUpdate(const wchar_t* srcDir) {
    if (!RequireAdmin()) return 1;
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    if (_wcsicmp(self, g_paths.exe) != 0) {
        Err(T(L"Update nur über die installierte wgas.exe möglich (%ls).\n"), g_paths.exe);
        return 1;
    }
    static const wchar_t* const kFiles[] = { L"wgas.exe", L"wgas-gui.exe" };
    wchar_t staging[MAX_PATH];
    if (!FormatExact(staging, _countof(staging), L"%ls\\update", g_paths.dataDir)) {
        PrintError(T(L"Update-Ordner"), ERROR_FILENAME_EXCED_RANGE);
        return 1;
    }
    wchar_t sid[128] = L"";
    const bool haveSid = GetServiceSidString(sid, _countof(sid));
    wchar_t dataSddl[256];
    const bool sddlOk = haveSid
        ? FormatExact(dataSddl, _countof(dataSddl), L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;%ls)", sid)
        : FormatExact(dataSddl, _countof(dataSddl), L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    if (!sddlOk || !CreateSecureDir(g_paths.dataDir, dataSddl) ||
        !CreateSecureDir(staging, L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")) {
        PrintError(T(L"Dateirechte setzen"), GetLastError());
        return 1;
    }
    auto cleanStaging = [&]() {
        for (const wchar_t* f : kFiles) {
            wchar_t p[MAX_PATH];
            if (FormatExact(p, _countof(p), L"%ls\\%ls", staging, f)) DeleteFileW(p);
        }
        RemoveDirectoryW(staging);
    };
    for (const wchar_t* f : kFiles) {
        wchar_t p[MAX_PATH];
        if (FormatExact(p, _countof(p), L"%ls\\%ls", staging, f)) DeleteFileW(p);
    }

    unsigned versions[2][3] = {};
    for (int i = 0; i < 2; ++i) {
        wchar_t src[MAX_PATH], dst[MAX_PATH], signer[256];
        if (!FormatExact(src, _countof(src), L"%ls\\%ls", srcDir, kFiles[i]) ||
            !FormatExact(dst, _countof(dst), L"%ls\\%ls", staging, kFiles[i]) ||
            !CopyFileW(src, dst, FALSE)) {
            cleanStaging();
            Err(T(L"Fehler: %ls fehlt im Update-Paket.\n"), kFiles[i]);
            return 1;
        }
        const DWORD v = VerifyPublisher(dst, WGAS_PUBLISHER_WSTR, signer, _countof(signer));
        if (v != NO_ERROR || !VerifyPeIdentity(dst, kFiles[i]) || !VerifyPeArch(dst, NativeArch())) {
            cleanStaging();
            Err(T(L"Fehler: %ls ist nicht gültig signiert (Herausgeber: %ls, Fehler 0x%08lx).\n"), kFiles[i],
                signer[0] ? signer : L"-", static_cast<unsigned long>(v != NO_ERROR ? v : TRUST_E_SUBJECT_NOT_TRUSTED));
            return 1;
        }
        if (!ReadFileVersion(dst, versions[i])) {
            cleanStaging();
            Err(T(L"Fehler: Programmversionen im Paket passen nicht zusammen.\n"));
            return 1;
        }
    }
    unsigned cur[3];
    CurrentVersion(cur);
    if (CompareVersion(versions[0], versions[1]) != 0) {
        cleanStaging();
        Err(T(L"Fehler: Programmversionen im Paket passen nicht zusammen.\n"));
        return 1;
    }
    if (CompareVersion(versions[0], cur) <= 0) {
        cleanStaging();
        Err(T(L"Fehler: Update-Version %u.%u.%u ist nicht neuer als %ls.\n"), versions[0][0], versions[0][1], versions[0][2],
            WGAS_VERSION_WSTR);
        return 1;
    }

    // Dienst anhalten, Dateien tauschen. Laufende Programme (dieser Prozess, die Oberflaeche)
    // lassen sich nicht ueberschreiben, aber umbenennen: alt -> *.old, neu an den Originalnamen.
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE svc = scm ? OpenServiceW(scm, kSvcName, SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS) : nullptr;
    if (svc) StopAndWait(svc, 15000);
    bool ok = true;
    int done = 0;
    DWORD replaceErr = NO_ERROR;
    wchar_t oldPaths[2][MAX_PATH] = {};
    for (int i = 0; i < 2 && ok; ++i) {
        wchar_t target[MAX_PATH], staged[MAX_PATH];
        if (!FormatExact(target, _countof(target), L"%ls\\%ls", g_paths.progDir, kFiles[i]) ||
            !FormatExact(oldPaths[i], _countof(oldPaths[i]), L"%ls.old", target) ||
            !FormatExact(staged, _countof(staged), L"%ls\\%ls", staging, kFiles[i])) {
            replaceErr = ERROR_FILENAME_EXCED_RANGE;
            ok = false;
            break;
        }
        if (FileExists(oldPaths[i]) && !DeleteFileW(oldPaths[i])) {
            // Rest eines frueheren Updates, noch in Gebrauch: eindeutigen Namen verwenden
            if (!FormatExact(oldPaths[i], _countof(oldPaths[i]), L"%ls.%lu.old", target, GetTickCount())) {
                replaceErr = ERROR_FILENAME_EXCED_RANGE;
                ok = false;
                break;
            }
        }
        if (FileExists(target) && !MoveFileExW(target, oldPaths[i], MOVEFILE_REPLACE_EXISTING)) {
            replaceErr = GetLastError();
            ok = false;
        }
        if (ok && !CopyFileW(staged, target, FALSE)) {
            replaceErr = GetLastError();
            MoveFileExW(oldPaths[i], target, MOVEFILE_REPLACE_EXISTING);   // zurueck
            ok = false;
        }
        if (ok) {
            MoveFileExW(oldPaths[i], nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);   // alte Datei beim Neustart loeschen
            ++done;
        }
    }
    auto rollback = [&]() {
        for (int i = 0; i < done; ++i) {
            wchar_t target[MAX_PATH];
            if (FormatExact(target, _countof(target), L"%ls\\%ls", g_paths.progDir, kFiles[i]))
                MoveFileExW(oldPaths[i], target, MOVEFILE_REPLACE_EXISTING);
        }
        if (svc) StartServiceW(svc, 0, nullptr);
    };
    if (!ok) {
        rollback();
        cleanStaging();
        Err(T(L"Fehler: Dateien konnten nicht ersetzt werden (Fehler %lu); alte Version wiederhergestellt.\n"), replaceErr);
        if (svc) CloseServiceHandle(svc);
        if (scm) CloseServiceHandle(scm);
        return 1;
    }

    // Die NEUE wgas.exe richtet den Dienst ein (ohne modale Dialoge -> --silent) und startet ihn.
    wchar_t cmd[MAX_PATH + 32];
    DWORD code = ERROR_FILENAME_EXCED_RANGE;
    if (FormatExact(cmd, _countof(cmd), L"\"%ls\" --silent install", g_paths.exe))
        code = RunProcessWait(g_paths.exe, cmd, 120000, true);
    cleanStaging();
    if (code != 0) {
        rollback();
        if (svc) CloseServiceHandle(svc);
        if (scm) CloseServiceHandle(scm);
        PrintError(L"wgas install", code);
        return 1;
    }
    if (svc) CloseServiceHandle(svc);
    if (scm) CloseServiceHandle(scm);
    Out(T(L"Update auf %u.%u.%u installiert.\n"), versions[0][0], versions[0][1], versions[0][2]);
    return 0;
}

int CmdStatus() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) { PrintError(T(L"Dienststeuerung oeffnen"), GetLastError()); return 1; }
    SC_HANDLE svc = OpenServiceW(scm, kSvcName, SERVICE_QUERY_STATUS);
    if (!svc) Out(T(L"Dienst          : nicht installiert\n"));
    else {
        SERVICE_STATUS ss;
        ZeroMemory(&ss, sizeof ss);
        QueryServiceStatus(svc, &ss);
        Out(T(L"Dienst          : %ls\n"), ss.dwCurrentState == SERVICE_RUNNING ? T(L"laeuft")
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
        if (StrEq(sm.mode, L"paused")) {
            wchar_t t[16];
            FormatLocalTime(sm.pausedUntil, t, _countof(t));
            Out(T(L"Automatik       : pausiert bis %ls\n"), t);
        } else if (StrEq(sm.mode, L"manual")) {
            Out(T(L"Automatik       : manuell %ls bis zum naechsten Netzwechsel\n"), sm.manualTunnel[0] ? sm.manualTunnel : T(L"getrennt"));
        } else {
            Out(T(L"Automatik       : aktiv\n"));
        }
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
        Out(T(L"\nAktuelle Netze:\n"));
        Snapshot snap;
        snap.ok = !sm.failsafe || sm.nIf > 0;
        snap.n = sm.nIf;
        for (int i = 0; i < sm.nIf; ++i) snap.ifs[i] = sm.ifs[i];
        PrintSnapshot(sm.cfgValid ? &sm.cfg : nullptr, snap, static_cast<Connectivity>(sm.conn));
        Out(T(L"\nSoll-Zustand    : %ls%ls\n"), sm.target[0] ? sm.target : T(L"kein Tunnel"),
            sm.captive ? T(L" (wartet auf Captive-Portal-Anmeldung)") : sm.failsafe ? T(L" (Fail-safe)")
            : sm.conflict ? T(L" (Regelkonflikt -> Standard)") : L"");
        return 0;
    }

    wchar_t err[512];
    const bool cfgOk = LoadConfig(g_paths.cfg, g_cfg, err, _countof(err));
    if (!cfgOk) Out(T(L"Konfiguration   : %ls\n"), err);
    EnumTunnels(scm, cfgOk ? &g_cfg : nullptr, g_known);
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
    if (!secure) Out(T(L"WARNUNG: %ls\n"), err);
    CheckEncoding(g_paths.cfg);
    const bool valid = ValidateConfig(g_paths.cfg) > 0;
    if (valid) RegWriteFailsafe(g_cfg.tunnels[g_cfg.defaultTunnel]);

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
    wchar_t rsp[512];
    const DWORD e = PipeTransact(req, rsp, _countof(rsp));
    if (e != NO_ERROR) { PrintError(T(L"Dienst nicht erreichbar"), e); return 1; }
    if (StartsWithI(rsp, L"ERR\t")) { Err(T(L"Fehler: %ls\n"), rsp + 4); return 1; }
    Out(L"OK\n");
    return 0;
}

int CmdReload() {
    if (!RequireAdmin()) return 1;
    wchar_t sid[128];
    if (GetServiceSidString(sid, _countof(sid))) {
        if (!SecureDataDir(g_paths, sid)) PrintError(T(L"Dateirechte setzen"), GetLastError());
        PrepareAllTunnels(sid);
    }
    CheckEncoding(g_paths.cfg);
    if (ValidateConfig(g_paths.cfg) == 0) {
        Out(T(L"Nicht uebernommen - der Dienst arbeitet mit der bisherigen Konfiguration weiter.\n"));
        return 1;
    }
    RegWriteFailsafe(g_cfg.tunnels[g_cfg.defaultTunnel]);
    NotifyService();
    return 0;
}

void Usage() {
    Out(L"WG-AutoSwitch %ls\n\n", WGAS_VERSION_WSTR);
    Out(T(L"Oberflaeche: wgas-gui.exe (Tray). Kommandozeile:\n  wgas install                 Dienst installieren und starten (Admin)\n  wgas uninstall [/purge]      Dienst entfernen; /purge auch Tunnel und Konfiguration (Admin)\n  wgas import <a.conf> [...]   Tunnel aus OPNsense-Peer-Generator importieren (Admin)\n  wgas remove <tunnel>         Tunnel entfernen (Admin)\n  wgas status                  Zustand, Netze und Soll-Zustand anzeigen\n  wgas check                   config.ini pruefen, Merkmale des Netzes zeigen (Admin)\n  wgas reload                  config.ini neu laden (Admin)\n  wgas connect <tunnel>        manuell verbinden (bis zum naechsten Netzwechsel)\n  wgas disconnect              manuell trennen (bis zum naechsten Netzwechsel)\n  wgas auto                    manuelle Wahl aufheben\n  wgas pause <minuten>         Automatik anhalten (0 = fortsetzen)\n  wgas version                 Version anzeigen\n\nKonfiguration: %ls\n"), g_paths.cfg);
}

// Per Doppelklick gestartet? Dann gehoert die Konsole nur diesem Prozess.
bool OwnsConsole() {
    DWORD ids[2];
    return GetConsoleProcessList(ids, 2) == 1;
}

int Dispatch(int argc, wchar_t** argv) {
    if (argc < 1) {
        Usage();
        if (!g_guiMode)
            Out(T(L"\nTipp: Die Oberflaeche wgas-gui.exe erledigt alles per Mausklick.\nKommandozeile: Start > \"cmd\" > Rechtsklick \"Als Administrator ausfuehren\".\n"));
        return 2;
    }
    const wchar_t* cmd = argv[0];
    if (StrIEq(cmd, L"install"))   return CmdInstall();
    if (StrIEq(cmd, L"uninstall")) return CmdUninstall(argc >= 2 && (StrIEq(argv[1], L"/purge") || StrIEq(argv[1], L"--purge")));
    if (StrIEq(cmd, L"import") && argc >= 2) return CmdImport(argc - 1, argv + 1);
    if (StrIEq(cmd, L"remove") && argc == 2) return CmdRemove(argv[1]);
    if (StrIEq(cmd, L"setconfig") && argc == 2) return CmdSetConfig(argv[1]);
    if (StrIEq(cmd, L"update") && argc == 2) return CmdUpdate(argv[1]);
    if (StrIEq(cmd, L"version") || StrIEq(cmd, L"--version")) { Out(L"WG-AutoSwitch %ls\n", WGAS_VERSION_WSTR); return 0; }
    if (StrIEq(cmd, L"status"))    return CmdStatus();
    if (StrIEq(cmd, L"check"))     return CmdCheck();
    if (StrIEq(cmd, L"reload"))    return CmdReload();
    if (StrIEq(cmd, L"disconnect")) return PipeCommand(L"disconnect");
    if (StrIEq(cmd, L"auto"))      return PipeCommand(L"auto");
    if (StrIEq(cmd, L"resume"))    return PipeCommand(L"resume");
    if ((StrIEq(cmd, L"connect") || StrIEq(cmd, L"pause")) && argc == 2) {
        wchar_t req[64];
        if (!FormatExact(req, _countof(req), L"%ls\t%ls", StrIEq(cmd, L"connect") ? L"connect" : L"pause", argv[1])) {
            Err(T(L"Ungueltiges Argument.\n"));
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
    if (!InitPaths(g_paths)) {
        Err(T(L"Umgebungsvariablen ProgramFiles/ProgramData fehlen.\n"));
        return 1;
    }
    const int rc = Dispatch(argc - first, argv + first);

    if (g_guiMode) {
        // Aufruf aus der Oberflaeche: nur bei Fehlern oder Warnungen ein Meldungsfenster.
        if (rc != 0 || wcsstr(g_guiOut, L"WARNUNG") || wcsstr(g_guiOut, L"WARNING"))
            MessageBoxW(nullptr, g_guiOut[0] ? g_guiOut : T(L"Unbekannter Fehler."), L"WG-AutoSwitch",
                        MB_OK | MB_SETFOREGROUND | (rc != 0 ? MB_ICONERROR : MB_ICONWARNING));
    } else if (!g_silentMode && OwnsConsole()) {
        Out(T(L"\nTaste druecken zum Schliessen ..."));
        _getwch();
    }
    return rc;
}
