#pragma once
// common.h - gemeinsamer Code von wgas.exe (Dienst + CLI) und wgas-gui.exe.
//
// Abhaengigkeiten (nur Windows-DLLs): kernel32, advapi32 (Dienste, ACL, Registry),
// iphlpapi (Netzmerkmale), wlanapi (SSID/BSSID).

#ifndef UNICODE
#  define UNICODE
#endif
#ifndef _UNICODE
#  define _UNICODE
#endif
#ifndef NOMINMAX
#  define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <wlanapi.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "decide.h"
#include "version.h"
#include "i18n.h"

namespace wgas {

// ------------------------------------------------------------------ Namen
inline constexpr wchar_t kSvcName[]      = L"WgAutoSwitch";
inline constexpr wchar_t kSvcDisplay[]   = L"WG-AutoSwitch";
inline constexpr wchar_t kSvcAccount[]   = L"NT SERVICE\\WgAutoSwitch";
inline constexpr wchar_t kRegKey[]       = L"SOFTWARE\\WgAutoSwitch";
inline constexpr wchar_t kTunnelPrefix[] = L"WireGuardTunnel$";
inline constexpr wchar_t kPipeName[]     = L"\\\\.\\pipe\\WgAutoSwitch";
inline constexpr wchar_t kStateEvent[]   = L"Global\\WgAutoSwitchState";   // Ping-Pong-Signal 0
inline constexpr wchar_t kStateEvent1[]  = L"Global\\WgAutoSwitchState1";  // Ping-Pong-Signal 1

constexpr int   kMaxKnown     = 32;      // Tunnel-Dienste insgesamt (Konfiguration + installiert)
constexpr DWORD kPipeReqChars = 512;     // Anfrage an den Dienst (Zeichen)
constexpr DWORD kPipeRspChars = 32768;   // Antwort des Dienstes (Zeichen)

// ------------------------------------------------------------------ Pfade
struct Paths {
    wchar_t progDir[MAX_PATH];
    wchar_t exe[MAX_PATH];        // %ProgramFiles%\WgAutoSwitch\wgas.exe
    wchar_t guiExe[MAX_PATH];     // %ProgramFiles%\WgAutoSwitch\wgas-gui.exe
    wchar_t dataDir[MAX_PATH];
    wchar_t cfg[MAX_PATH];
    wchar_t tunDir[MAX_PATH];
    wchar_t wgExe[MAX_PATH];      // offizielle WireGuard-Installation
};
extern Paths g_paths;
bool InitPaths(Paths& p);

// ------------------------------------------------------------------ Text
void FormatBuf(wchar_t* buf, size_t cap, const wchar_t* fmt, ...);    // kuerzt bei Ueberlauf, nie Absturz
bool FormatExact(wchar_t* buf, size_t cap, const wchar_t* fmt, ...);  // false bei Ueberlauf (fuer Pfade/Befehle)
void Appendf(wchar_t* buf, size_t cap, const wchar_t* fmt, ...);
void MacToStr(const unsigned char* m, wchar_t* out, size_t cap);
void SanitizeField(const wchar_t* in, wchar_t* out, size_t cap);   // Tab/Zeilenumbruch -> '?'
wchar_t* NextField(wchar_t*& p);                                    // Tab-getrennt, zerlegt in place
const wchar_t* KindName(IfKind k);    // Anzeige: LAN, WLAN, ...
const wchar_t* KindKey(IfKind k);     // config.ini: ethernet, wifi, ...
const wchar_t* ConnName(Connectivity c);
bool ParseKind(const wchar_t* s, IfKind& k);
const wchar_t* TunnelLabel(const Config& c, int idx);
bool FileExists(const wchar_t* path);
ULONGLONG NowFileTime();
void FormatLocalTime(ULONGLONG t, wchar_t* out, size_t cap);
void FormatBytes(ULONG64 v, wchar_t* out, size_t cap);

// ------------------------------------------------------------------ Registry
bool RegWrite(const wchar_t* name, DWORD type, const void* data, DWORD bytes);
bool RegReadFailsafe(wchar_t* out, DWORD cap);
void RegWriteFailsafe(const wchar_t* name);

// ------------------------------------------------------------------ Konfiguration
bool LoadConfig(const wchar_t* path, Config& c, wchar_t* err, size_t errCap);
void BuildFailsafeConfig(Config& c);
int  AddTunnel(Config& c, const wchar_t* name);
// Serialisiert c als config.ini-Text. false, wenn ein Wert nicht darstellbar ist.
bool WriteConfigText(const Config& c, wchar_t* out, size_t cap);
bool WriteUtf16File(const wchar_t* path, const wchar_t* text, bool createNew);

// ------------------------------------------------------------------ Dateirechte & Prozesse
bool IsReparsePoint(const wchar_t* path);
bool IsSecureObject(const wchar_t* path);
bool ConfigIsSecure(const Paths& p, wchar_t* err, size_t errCap);
bool ApplySddl(const wchar_t* path, const wchar_t* sddl);
bool CreateSecureDir(const wchar_t* path, const wchar_t* sddl);
bool GetServiceSidString(wchar_t* out, size_t cap);
bool SecureDataDir(const Paths& p, const wchar_t* svcSid);
bool IsElevatedAdmin();
void WipeFile(const wchar_t* path);
DWORD RunProcessWait(const wchar_t* exe, wchar_t* cmd, DWORD timeoutMs, bool terminateOnTimeout);

// ------------------------------------------------------------------ Netz
struct Snapshot {
    bool   ok;
    int    n;
    IfInfo ifs[kMaxIfs];
};
bool CollectInterfaces(const Config* cfg, Snapshot& s);
Connectivity QueryConnectivity();

// ------------------------------------------------------------------ Tunnel-Dienste
enum class TState { Missing, Stopped, StartPending, Running, StopPending, Error };

struct KnownTunnels {
    int     n;
    wchar_t names[kMaxKnown][kNameLen];
};

void   TunnelSvcName(const wchar_t* tunnel, wchar_t* out, size_t cap);
TState QueryTunnel(SC_HANDLE scm, const wchar_t* tunnel);
DWORD  StopTunnel(SC_HANDLE scm, const wchar_t* tunnel);
DWORD  StartTunnel(SC_HANDLE scm, const wchar_t* tunnel);
void   WaitWhile(SC_HANDLE h, DWORD pendingState, DWORD timeoutMs);
// Tunnel aus der Konfiguration plus alle installierten WireGuardTunnel$*-Dienste.
void   EnumTunnels(SC_HANDLE scm, const Config* cfg, KnownTunnels& k);
int    FindKnown(const KnownTunnels& k, const wchar_t* name);
// Empfangene/gesendete Bytes des WireGuard-Adapters (Alias = Tunnelname).
bool   TunnelTraffic(const wchar_t* tunnel, ULONG64& rx, ULONG64& tx);
DWORD  ServiceProcessId();   // 0 = Dienst laeuft nicht

// ------------------------------------------------------------------ Version, Signatur, Pruefsummen
void CurrentVersion(unsigned out[3]);
// Dateiversion aus der Versionsressource einer .exe.
bool ReadFileVersion(const wchar_t* path, unsigned out[3]);
// Authenticode-Signatur gueltig (inkl. Sperrpruefung) UND Herausgeber (CN) == expected.
// 0 = in Ordnung, sonst Fehlercode (z. B. TRUST_E_NOSIGNATURE). signer: gefundener Herausgeber.
DWORD VerifyPublisher(const wchar_t* path, const wchar_t* expected, wchar_t* signer, size_t cap);
// Prueft die (mit-signierten) Versionsressourcen ProductName ("WG-AutoSwitch") und OriginalFilename.
bool VerifyPeIdentity(const wchar_t* path, const wchar_t* expectedOriginalName);
// Prueft, dass der PE-Header die erwartete Architektur ("arm64" oder "x64") hat.
bool VerifyPeArch(const wchar_t* path, const wchar_t* expectedArch);
// SHA-256 einer Datei als 64 Kleinbuchstaben-Hexziffern.
bool Sha256File(const wchar_t* path, wchar_t* hex, size_t cap);
// Native Architektur des Geraets ("arm64" oder "x64"), auch wenn ein x64-Build emuliert laeuft.
const wchar_t* NativeArch();

// ------------------------------------------------------------------ Named Pipe (Client + Statusmodell)
struct TunInfo {
    wchar_t name[kNameLen];
    int     state;          // TState
    ULONG64 rx, tx;
};

struct StatusModel {
    bool      connected;    // Pipe erreichbar
    DWORD     err;
    bool      installed;    // Dienst vorhanden
    wchar_t   mode[16];     // auto | paused | manual
    ULONGLONG pausedUntil;
    wchar_t   manualTunnel[kNameLen];
    bool      cfgValid;
    wchar_t   cfgErr[512];
    wchar_t   target[kNameLen];
    bool      captive, failsafe, conflict;
    int       conn;
    wchar_t   why[768];
    int       nIf;
    IfInfo    ifs[kMaxIfs];
    wchar_t   ifRule[kMaxIfs][kRuleLen];
    int       nTun;
    TunInfo   tun[kMaxKnown];
    Config    cfg;          // Regeln und Optionen, wie der Dienst sie verwendet
    wchar_t   svcVersion[16];
    ULONGLONG stateSeq;     // Ping-Pong-Zaehler fuer Global\WgAutoSwitchState[1]
};

// Zerlegt die Tab-getrennte "status"-Antwort des Dienstes in m (veraendert rsp in place).
void ParseStatus(wchar_t* rsp, StatusModel& m);

// Sendet eine Anfrage an den Dienst. Prueft, dass der Pipe-Server wirklich der
// Dienst WgAutoSwitch ist (Schutz vor vorgetaeuschten Pipes). Zeitlimit 5 s.
DWORD PipeTransact(const wchar_t* req, wchar_t* resp, DWORD respChars);

} // namespace wgas
