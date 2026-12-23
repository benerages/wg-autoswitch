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
#include <sal.h>      // _Printf_format_string_: /analyze prueft Formatzeichen gegen die Argumente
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
inline constexpr wchar_t kOwnTunnelPrefix[] = L"WgAutoSwitchTunnel$";
inline constexpr wchar_t kAppTunnelPrefix[] = L"WireGuardTunnel$";
inline constexpr wchar_t kPipeName[]     = L"\\\\.\\pipe\\WgAutoSwitch";
inline constexpr wchar_t kStateEvent[]   = L"Global\\WgAutoSwitchState";   // Ping-Pong-Signal 0
inline constexpr wchar_t kStateEvent1[]  = L"Global\\WgAutoSwitchState1";  // Ping-Pong-Signal 1
inline constexpr wchar_t kAdminMutex[]   = L"Global\\WgAutoSwitchAdmin";   // serialisiert Admin-Aenderungen
inline constexpr wchar_t kDpapiSuffix[]  = L".conf.dpapi";   // verschluesselte Tunneldatei (WireGuard-kompatibel)
inline constexpr wchar_t kPlainSuffix[]  = L".conf";         // Klartext (nur Altbestand <= 1.5.2)
inline constexpr wchar_t kUserKey[]      = L"Software\\WgAutoSwitch";                        // HKCU: Benutzereinstellungen (Sprache, Oberflaeche)
inline constexpr wchar_t kRunKey[]       = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
inline constexpr wchar_t kRunValue[]     = L"WgAutoSwitchGui";                               // Autostart der Oberflaeche

constexpr int      kMaxKnown         = 32;            // Tunnel-Dienste insgesamt (Konfiguration + installiert)
constexpr DWORD    kPipeReqChars     = 512;           // Anfrage an den Dienst (Zeichen)
constexpr DWORD    kPipeRspChars     = 32768;         // Antwort des Dienstes (Zeichen)
constexpr LONGLONG kCaptiveTimeoutMs = 5LL * 60 * 1000; // max. Wartezeit auf Captive-Portal-Anmeldung (5 Min.)
// Zeitbudgets aufeinander abgestimmt. Ein Schaltvorgang des Dienstes: alle Stopps parallel mit
// gemeinsamer Frist (kTunnelWaitMs) + Start (Rest-Stopp kTunnelWaitMs + Start kTunnelWaitMs) + Netzabfrage.
// Eine Pipe-Anfrage kann hinter einem laufenden Schaltvorgang warten -> Client-Zeitlimit > 2 Budgets.
constexpr DWORD    kTunnelWaitMs     = 10000;         // Warten auf STOPPED bzw. RUNNING je Phase
constexpr DWORD    kSwitchBudgetMs   = 3 * kTunnelWaitMs + 10000;      // ein Schaltvorgang, schlimmster Fall
constexpr DWORD    kPipeClientTimeoutMs = 2 * kSwitchBudgetMs + 10000; // 90 s: Warten auf Antwort bzw. freie Pipe
// Warten auf STOPPED bzw. RUNNING des eigenen Dienstes (install, uninstall, update): Ein Stopp kann hinter einem
// laufenden Schaltvorgang warten (bis kSwitchBudgetMs) plus Firewall- und Netzabfragen.
constexpr DWORD    kSvcWaitMs        = kSwitchBudgetMs + 20000;        // 60 s

// Groessengrenzen: je eine Stelle fuer Dienst, Kommandozeile und Oberflaeche.
constexpr DWORD    kMaxConfigBytes     = 512 * 1024;  // config.ini (UTF-16): setconfig, Sicherung
constexpr DWORD    kMaxTunnelBytes     = 64 * 1024;   // Tunnelkonfiguration (UTF-8): import, Editor, Sicherung
constexpr DWORD    kMaxTunnelFileBytes = 256 * 1024;  // verschluesselte .conf.dpapi: Inhalt + DPAPI-Kopf und -Polsterung
constexpr unsigned kDebounceMinMs      = 500;         // debounce_ms: erlaubter Bereich
constexpr unsigned kDebounceMaxMs      = 10000;

// ------------------------------------------------------------------ Dateirechte (SDDL)
// Ordner (vererbend) bzw. einzelne Datei: nur SYSTEM und Administratoren; die Varianten mit %ls geben
// zusaetzlich der Dienst-SID Lesezugriff (Datenordner, config.ini). Tunnel (private Schluessel) nie.
inline constexpr wchar_t kSddlAdminDir[]         = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
inline constexpr wchar_t kSddlAdminDirSvcRead[]  = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;%ls)";
inline constexpr wchar_t kSddlAdminFile[]        = L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
inline constexpr wchar_t kSddlAdminFileSvcRead[] = L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;%ls)";
// Admins, plus Lesen fuer den Dienst, wenn svcSid bekannt ist (nicht leer). dir: vererbend (Ordner).
bool AdminSddl(bool dir, const wchar_t* svcSid, wchar_t* out, size_t cap);

// ------------------------------------------------------------------ Pfade
struct Paths {
    wchar_t progDir[MAX_PATH];
    wchar_t exe[MAX_PATH];        // %ProgramFiles%\WgAutoSwitch\wgas.exe
    wchar_t guiExe[MAX_PATH];     // %ProgramFiles%\WgAutoSwitch\wgas-gui.exe
    wchar_t dataDir[MAX_PATH];
    wchar_t cfg[MAX_PATH];
    wchar_t tunDir[MAX_PATH];
};
// Nur lesbar; InitPaths fuellt die Pfade einmal beim Start.
extern const Paths& g_paths;
bool InitPaths();

// ------------------------------------------------------------------ Text
void FormatBuf(wchar_t* buf, size_t cap, _In_z_ _Printf_format_string_ const wchar_t* fmt, ...);    // kuerzt bei Ueberlauf, nie Absturz
bool FormatExact(wchar_t* buf, size_t cap, _In_z_ _Printf_format_string_ const wchar_t* fmt, ...);  // false bei Ueberlauf (fuer Pfade/Befehle)
void Appendf(wchar_t* buf, size_t cap, _In_z_ _Printf_format_string_ const wchar_t* fmt, ...);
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

// ------------------------------------------------------------------ Registry
bool RegWrite(const wchar_t* name, DWORD type, const void* data, DWORD bytes);
bool RegReadFailsafe(wchar_t* out, DWORD cap);
bool RegWriteFailsafe(const wchar_t* name);

// ------------------------------------------------------------------ Konfiguration
bool LoadConfig(const wchar_t* path, Config& c, wchar_t* err, size_t errCap);
// Fail-safe-Konfiguration: Vorgaben + Tunnel aus der Registry. false = kein Fail-safe-Tunnel gespeichert.
bool BuildFailsafeConfig(Config& c);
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
bool WipeFile(const wchar_t* path);
// DPAPI-Schutz kompatibel zu WireGuard fuer Windows (.conf.dpapi, Maschinen-Schluessel).
// Ausgabe gehoert dem Aufrufer (nach SecureZeroMemory mit LocalFree freigeben).
bool ProtectTunnelData(const BYTE* plain, DWORD plainLen, const wchar_t* tunnelName, BYTE*& out, DWORD& outLen);
bool UnprotectTunnelData(const BYTE* enc, DWORD encLen, const wchar_t* tunnelName, BYTE*& out, DWORD& outLen);
DWORD RunProcessWait(const wchar_t* exe, wchar_t* cmd, DWORD timeoutMs, bool terminateOnTimeout, bool* started = nullptr);
// Liest eine kleine Datei (1..maxBytes) vollstaendig. strict: Reparse-Points und Dateien mit
// mehreren harten Links ablehnen (fuer Dateien aus fremd beschreibbaren Ordnern).
// out ist LocalAlloc'd: nach SecureZeroMemory mit LocalFree freigeben.
bool ReadSmallFile(const wchar_t* path, DWORD maxBytes, bool strict, BYTE*& out, DWORD& outLen);

// ------------------------------------------------------------------ Sicherung (.wgasbackup)
// Datei: "WGASBK01" (8 Byte) | u32 PBKDF2-Iterationen | Salz (16) | Nonce (12) | Chiffrat | GCM-Tag (16).
// Schluessel = PBKDF2-HMAC-SHA256(Passwort UTF-8, Salz) 32 Byte, AES-256-GCM, AAD = Magic + Iterationen.
// Klartext-Container: u32 Anzahl, je Eintrag u8 Typ | u16 Namenslaenge (UTF-16-Zeichen) | Name |
// u32 Datenlaenge | Daten. Alle Zahlen little endian.
inline constexpr char  kBackupMagic[8]        = { 'W', 'G', 'A', 'S', 'B', 'K', '0', '1' };
inline constexpr DWORD kBackupIterations      = 600000;
inline constexpr DWORD kBackupMinIterations   = 100000;     // Lesen: weniger gilt als defekt
inline constexpr DWORD kBackupMaxIterations   = 10000000;   // Lesen: mehr gilt als defekt (keine Endlos-Ableitung)
inline constexpr DWORD kBackupSaltBytes       = 16;
inline constexpr DWORD kBackupNonceBytes      = 12;
inline constexpr DWORD kBackupTagBytes        = 16;
inline constexpr DWORD kBackupHeaderBytes     = 8 + 4 + kBackupSaltBytes + kBackupNonceBytes;   // 40
inline constexpr DWORD kBackupMaxFileBytes    = 8u * 1024 * 1024;
inline constexpr int   kBackupMaxEntries      = 1 + 2 * kMaxKnown;   // config.ini + Tunnel
inline constexpr int   kBackupNameMax         = 64;                  // UTF-16-Zeichen
inline constexpr int   kMinBackupPasswordChars = 8;
enum BackupEntryType : BYTE { kBackupConfig = 1, kBackupTunnel = 2 };

// Wachsender Puffer fuer den Klartext-Container (HeapAlloc). BackupBufFree ueberschreibt ihn mit Nullen.
struct BackupBuf {
    BYTE* p;
    DWORD len;
    DWORD cap;
};
// Haengt einen Eintrag an (der erste Aufruf legt den Zaehler an). false bei ungueltigen Werten oder Speichermangel.
bool BackupAddEntry(BackupBuf& b, BYTE type, const wchar_t* name, const BYTE* data, DWORD dataLen);
void BackupBufFree(BackupBuf& b);

// Ein Eintrag des entschluesselten Containers; data zeigt in den Klartextpuffer.
struct BackupEntry {
    BYTE        type;
    wchar_t     name[kBackupNameMax + 1];
    const BYTE* data;
    DWORD       len;
};
// Prueft und zerlegt den Container: jede Laenge und Anzahl gegen die Puffergrenze, bekannte Typen, genau eine
// config.ini, gueltige und eindeutige Tunnelnamen, Groessengrenzen, keine Bytes am Ende. false = ERROR_INVALID_DATA.
bool BackupParse(const BYTE* plain, DWORD len, BackupEntry* out, int cap, int& count);

// Verschluesselt den Container zur Sicherungsdatei. out: HeapAlloc, mit BackupFreeBytes freigeben.
bool BackupEncrypt(const BYTE* plain, DWORD plainLen, const BYTE* pw, DWORD pwLen, DWORD iterations,
                   BYTE*& out, DWORD& outLen);
// Entschluesselt eine Sicherungsdatei. false + GetLastError(): ERROR_BAD_FORMAT (keine Sicherung, falsche
// Version, Laenge oder Iterationen), ERROR_INVALID_PASSWORD (falsches Passwort oder Datei veraendert).
// plain: HeapAlloc, mit BackupFreeBytes freigeben.
bool BackupDecrypt(const BYTE* file, DWORD fileLen, const BYTE* pw, DWORD pwLen, BYTE*& plain, DWORD& plainLen);
void BackupFreeBytes(BYTE*& p, DWORD len);   // Nullen + HeapFree

// ------------------------------------------------------------------ Tunnel-Export als ZIP (AES-256, WinZip AE-2)
// Standard-ZIP, das 7-Zip, WinRAR, Keka u. a. oeffnen (der Windows-Explorer kann AES-ZIPs nicht entpacken).
// Je Datei: Salz, AES-256-CTR, HMAC-SHA1 (10 Byte), Schluessel per PBKDF2-HMAC-SHA1 mit 1000 Runden - so schreibt
// es das Format vor; das Passwort muss deshalb stark sein. Dateinamen bleiben lesbar (das Format verschluesselt
// nur die Inhalte). Gespeichert ohne Kompression (AE-2: ohne CRC).
inline constexpr DWORD kZipAesSaltBytes = 16;
inline constexpr DWORD kZipAesMaxFiles  = 64;
struct ZipFileIn {
    const wchar_t* name;   // ASCII, ohne Pfad, z. B. "wg-home.conf"
    const BYTE*    data;
    DWORD          len;    // 1 .. kMaxTunnelBytes
};
// Passwort fuer das Archiv: nur druckbares ASCII (Leerzeichen bis ~). 7-Zip kodiert das Passwort in der Windows-
// Codepage des Rechners, andere Programme in UTF-8 - mit Umlauten liesse sich das Archiv nur auf manchen Rechnern oeffnen.
bool ZipAesPasswordOk(const BYTE* pw, DWORD pwLen);
// Baut das Archiv. out: HeapAlloc, mit BackupFreeBytes freigeben. fixedSalt (nur Tests): n * kZipAesSaltBytes Bytes
// statt Zufall. false + GetLastError(): ERROR_INVALID_PARAMETER (Name, Groesse, Anzahl, Passwort) oder Krypto-Fehler.
bool ZipAesBuild(const ZipFileIn* files, int n, const BYTE* pw, DWORD pwLen, BYTE*& out, DWORD& outLen,
                 const BYTE* fixedSalt = nullptr);
// Prueft ein Archiv von ZipAesBuild: genau diese Dateien in dieser Reihenfolge mit diesem Inhalt. false + GetLastError():
// ERROR_INVALID_PASSWORD (Pruefwert des Passworts passt nicht) oder ERROR_INVALID_DATA (Aufbau, HMAC oder Inhalt).
bool ZipAesVerify(const BYTE* zip, DWORD zipLen, const ZipFileIn* files, int n, const BYTE* pw, DWORD pwLen);

// ------------------------------------------------------------------ Tunneldateien (tunDir)
// <tunDir>\<name>.conf.dpapi (dpapi = true) bzw. <tunDir>\<name>.conf (Altbestand).
bool TunnelFilePath(const Paths& p, const wchar_t* name, bool dpapi, wchar_t* out, size_t cap);
// Entschluesselter Inhalt der Tunneldatei: bevorzugt .conf.dpapi, sonst Altbestand .conf.
// out ist LocalAlloc'd: SecureZeroMemory(out, outLen) + LocalFree(out). Bei false liefert
// GetLastError() ERROR_FILE_NOT_FOUND, wenn keine der beiden Dateien existiert.
bool ReadTunnelConfig(const Paths& p, const wchar_t* name, BYTE*& out, DWORD& outLen);
bool TunnelConfigExists(const Paths& p, const wchar_t* name);

// ------------------------------------------------------------------ Netz
struct Snapshot {
    bool   ok;
    int    n;
    IfInfo ifs[kMaxIfs];
};
// resolveMac = false: Gateway-MAC nur aus dem Nachbar-Cache, keine (blockierende) ARP/ND-Aufloesung.
bool CollectInterfaces(const Config* cfg, Snapshot& s, bool resolveMac = true);
Connectivity QueryConnectivity();

// ------------------------------------------------------------------ Tunnel-Dienste
enum class TState { Missing, Stopped, StartPending, Running, StopPending, Error };

struct KnownTunnels {
    int     n;
    wchar_t names[kMaxKnown][kNameLen];
};

// Zustand des Tunneldienstes: der eigene gilt vor dem gleichnamigen der WireGuard-App.
TState QueryTunnel(SC_HANDLE scm, const wchar_t* tunnel);
int    FindKnown(const KnownTunnels& k, const wchar_t* name);
// Empfangene/gesendete Bytes des WireGuard-Adapters (Alias = Tunnelname); optional die verworfenen
// ausgehenden Pakete (WireGuardNT ohne Handshake: Warteschlange uebergelaufen oder Handshake aufgegeben).
bool   TunnelTraffic(const wchar_t* tunnel, ULONG64& rx, ULONG64& tx, ULONG64* outDiscards = nullptr);
DWORD  ServiceProcessId();   // 0 = Dienst laeuft nicht

// ------------------------------------------------------------------ Version, Signatur, Pruefsummen
void CurrentVersion(unsigned out[3]);
// ECDSA P-256 mit SHA-256: pub = X||Y, sig = r||s (je 32 Byte, big endian).
bool VerifyEcdsaP256(const unsigned char pub[64], const BYTE* data, DWORD size, const BYTE* sig, DWORD sigSize);
// Signatur von SHA256SUMS.txt (SHA256SUMS.txt.sig) mit einem der eingebauten Release-Schluessel (release_key.h).
bool VerifyReleaseSignature(const BYTE* data, DWORD size, const BYTE* sig, DWORD sigSize);
// Installationspaket "wg-autoswitch-X.Y.Z-windows-<arch>.msi" -> Version. false bei jedem anderen Namen.
bool ParseMsiPackageName(const wchar_t* name, const wchar_t* arch, unsigned ver[3]);
// Sucht in SHA256SUMS.txt (Format von sha256sum) die Zeile fuer fileName; hexOut: 64 Hexziffern.
bool ParseSha256Sums(const char* text, const wchar_t* fileName, wchar_t* hexOut, size_t hexCap);
// Dateinamen im Release (Pruefsummen und deren Signatur).
inline constexpr wchar_t kSumsName[] = L"SHA256SUMS.txt";
inline constexpr wchar_t kSigName[]  = L"SHA256SUMS.txt.sig";
inline constexpr DWORD   kMaxSumsBytes = 64 * 1024;   // Groessengrenze fuer SHA256SUMS.txt
// SHA-256 einer Datei als 64 Kleinbuchstaben-Hexziffern.
bool Sha256File(const wchar_t* path, wchar_t* hex, size_t cap);
// Native Architektur des Geraets ("arm64" oder "x64"), auch wenn ein x64-Build emuliert laeuft.
const wchar_t* NativeArch();

// ------------------------------------------------------------------ Tunnel-Editor: Schluessel verbergen
// Schluessel, die der Editor nicht anzeigt (wie WireGuard fuer Android): Im Textfeld steht "(hidden)",
// die echten Werte bleiben nur in HiddenKeys und werden beim Speichern wieder eingesetzt.
inline constexpr wchar_t kHiddenKey[] = L"(hidden)";
inline constexpr int kHiddenKeyChars = 64;   // Base64 eines 32-Byte-Schluessels: 44 Zeichen
inline constexpr int kHiddenMaxPeers = 32;

struct HiddenKeys {
    wchar_t priv[kHiddenKeyChars];                       // [Interface] PrivateKey
    int     nPeers;
    wchar_t peerPub[kHiddenMaxPeers][kHiddenKeyChars];   // [Peer] PublicKey ...
    wchar_t peerPsk[kHiddenMaxPeers][kHiddenKeyChars];   // ... und sein PresharedKey
};

// Ersetzt PrivateKey und die PresharedKeys (nur bei Peers mit PublicKey) durch "(hidden)" und merkt sich die
// Werte in k. Rueckgabe: neuer Text (HeapAlloc) oder nullptr.
wchar_t* HideTunnelKeys(const wchar_t* text, HiddenKeys& k);
// Setzt fuer jedes "(hidden)" den gemerkten Schluessel wieder ein; PresharedKeys werden ueber den PublicKey
// ihres Peers zugeordnet. Rueckgabe: neuer Text (HeapAlloc) oder nullptr bei Speichermangel;
// unknown = true, wenn ein "(hidden)" keinem gemerkten Schluessel zuzuordnen ist.
wchar_t* RestoreTunnelKeys(const wchar_t* text, const HiddenKeys& k, bool& unknown);

// ------------------------------------------------------------------ Named Pipe (Client + Statusmodell)
// Statusprotokoll (Zeile "V <major>"): Neue Zeilen und neue Felder am Zeilenende sind abwaertskompatibel (fehlende
// Werte haben Voreinstellungen); erst eine inkompatible Aenderung erhoeht die Hauptversion. Meldet der Dienst eine
// hoehere als diese, sperrt die Oberflaeche das Bearbeiten (sie koennte Werte falsch zurueckschreiben).
constexpr unsigned kStatusProtoMajor = 2;
// Modus des Dienstes (Statuszeile SVC)
inline constexpr wchar_t kModeAuto[]   = L"auto";
inline constexpr wchar_t kModePaused[] = L"paused";
inline constexpr wchar_t kModeManual[] = L"manual";
// Grund fuer das Ende der Portal-Anmeldung (Statuszeile PLEND)
enum PortalEndReason : int {
    kPortalEndInternet = 1,   // Internet erreicht
    kPortalEndTimeout  = 2,   // Zeitlimit (5 Minuten)
    kPortalEndCancel   = 3,   // abgebrochen
    kPortalEndNetwork  = 4,   // Netzwechsel oder kein Netz
};
// Ereignisse der Tunnel-Ueberwachung (Statuszeile HEALTH <seq> <ereignis> <tunnel>).
enum HealthEvent : int {
    kHealthRestarted = 1,   // Tunnel antwortete nicht und wurde neu gestartet
    kHealthFallback  = 2,   // auf den Ersatztunnel umgeschaltet (Tunnel = Ersatztunnel)
    kHealthStillDead = 3,   // weiterhin tot, kein Ersatztunnel: Neustarts mit Wartezeit
    kHealthRecovered = 4,   // nach einem Neustart kommen wieder Daten an
    kHealthUnreachable = 5, // kein Handshake mit dem Server (Port gesperrt/Portal?), Tunnel neu gestartet
};
// Ereignisse des Schutzes vor Datenlecks (Statuszeile GUARD <aktiv> <modus> <seq> <ereignis>).
enum GuardEvent : int {
    kGuardUnprotected = 1,  // Tunnel lief nach 30 s Umschaltung noch nicht: Sperre aufgehoben
    kGuardFailed      = 2,  // Sperre liess sich nicht setzen (WFP-Fehler, Tunnel-Adapter nicht gefunden): ohne Sperre
};

struct TunInfo {
    wchar_t name[kNameLen];
    int     state;          // TState
    ULONG64 rx, tx;
};

struct StatusModel {
    bool      connected;    // Pipe erreichbar
    DWORD     err;
    unsigned  protoMajor;   // Hauptversion des Statusprotokolls (V); 0 = nicht gesendet
    bool      protoNewer;   // Dienst spricht ein neueres Protokoll als diese Oberflaeche: Bearbeiten gesperrt
    bool      installed;    // Dienst vorhanden
    wchar_t   mode[16];     // auto | paused | manual
    ULONGLONG pausedUntil;
    wchar_t   manualTunnel[kNameLen];
    bool      cfgValid;
    wchar_t   cfgErr[512];
    wchar_t   target[kNameLen];
    bool      captive, failsafe, conflict;
    bool      snapOk;       // Netzabfrage des Dienstes gelungen (SNAP)
    bool      portal;       // Windows meldet ein Captive Portal im aktuellen Netz (PORTAL)
    bool      captiveExpired; // Wartezeit auf die Portal-Anmeldung in dieser Episode abgelaufen (CAPTIVETO)
    bool      tunListOk;    // Liste der Tunnel-Dienste vollstaendig (TUNOK)
    int       portalLoginLeft;  // Portal-Anmeldung: Restsekunden, 0 = nicht aktiv (PLOGIN)
    unsigned  portalEndSeq;     // zaehlt jedes Ende der Portal-Anmeldung (PLEND)
    int       portalEndReason;  // PortalEndReason; 0 solange seq == 0
    unsigned  healthSeq;        // zaehlt Ereignisse der Tunnel-Ueberwachung (HEALTH)
    int       healthEvent;      // HealthEvent; 0 solange healthSeq == 0
    wchar_t   healthTunnel[kNameLen];   // betroffener Tunnel (bei 2: der Ersatztunnel)
    bool      fallbackActive;   // Ersatztunnel statt des Regel-Tunnels (FALLBACK)
    wchar_t   fallbackFrom[kNameLen];   // ausgefallener Tunnel
    bool      guardKnown;       // Dienst sendet GUARD (sonst: aelterer Dienst ohne Schutz vor Datenlecks)
    bool      guardActive;      // Sperre (WFP-Filter) gerade aktiv
    bool      guardFailed;      // Sperre waere noetig, liess sich aber nicht setzen (GUARD, 5. Feld)
    unsigned  guardSeq;         // zaehlt Ereignisse des Schutzes (GUARD)
    int       guardEvent;       // GuardEvent; 0 solange guardSeq == 0
    unsigned  startErr;         // Soll-Tunnel liess sich nicht starten: Fehlercode, 0 = keiner (START)
    int       startRetry;       // Sekunden bis zum naechsten Versuch, 0 = erst beim naechsten Netzwechsel (START)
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

// ------------------------------------------------------------------ Protokollseite
// Laenge des ersten Satzes eines Protokolltexts (bis und mit Punkt). Punkte in Anfuehrungszeichen (Netz- und
// Tunnelnamen), nach Ziffern und in Abkuerzungen vor Kleinbuchstaben oder Ziffern beenden keinen Satz.
int  LogHeadLen(const wchar_t* text);
// Eintrag meldet, dass ein Tunnel ein- oder ausgeschaltet wurde (deutsch oder englisch: Sprache des Dienstes).
bool LogIsSwitch(const wchar_t* text);

// ------------------------------------------------------------------ Portal-Anmeldung: Browser
// Nur diese Browser (Dateiname) werden fuer die Portal-Anmeldung freigegeben.
enum class PortalBrowser { Unknown, Edge, Chromium, Firefox };
inline constexpr wchar_t kPortalUrl[] = L"http://www.msftconnecttest.com/redirect";
PortalBrowser PortalBrowserKind(const wchar_t* path);
// Standardbrowser des aufrufenden Benutzers (Programm fuer https); false wenn unbekannt.
bool DefaultBrowserPath(wchar_t* out, size_t cap);
// Befehlszeile mit privatem Fenster und Anmeldeseite; false bei unbekanntem Browser oder zu langem Pfad.
bool PortalBrowserCmdLine(const wchar_t* path, wchar_t* out, size_t cap);
// Startet den Browser als aufrufender Benutzer. Prueft vorher: absoluter Pfad, bekannter Browser,
// Datei vorhanden, kein Reparse-Point. err = Windows-Fehlercode bei false.
bool LaunchPortalBrowser(const wchar_t* path, DWORD& err);

// Zerlegt die Tab-getrennte "status"-Antwort des Dienstes in m (wgas-core; rsp bleibt unveraendert).
// Felder von TunInfo/StatusModel nur zusammen mit rust/wgas-core/src/status.rs aendern (Layout-Abgleich im Test).
void ParseStatus(wchar_t* rsp, StatusModel& m);

// Sendet eine Anfrage an den Dienst. Prueft, dass der Pipe-Server wirklich der
// Dienst WgAutoSwitch ist (Schutz vor vorgetaeuschten Pipes). Zeitlimit kPipeClientTimeoutMs.
DWORD PipeTransact(const wchar_t* req, wchar_t* resp, DWORD respChars);

} // namespace wgas
