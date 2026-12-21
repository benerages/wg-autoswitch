#pragma once
// wgas_core.h - C-Schnittstelle des Rust-Crates wgas-core (rust/wgas-core).
//
// wgas-core enthaelt die Windows-unabhaengige Entscheidungslogik und die Parser. Beide Programme und die
// Tests linken die statische Bibliothek; decide.h, common.cpp und update.cpp leiten an diese Funktionen weiter.
// Zeichen sind wchar_t (Windows: 16 Bit, Linux-Tests: 32 Bit) - wgas-core verwendet dieselbe Breite.
//
// Vertrag (siehe rust/wgas-core/src/ffi.rs): Textzeiger sind nullterminiert oder nullptr (= leer); Felder kommen
// als Zeiger + Anzahl (Anzahl <= 0 = leer); Ausgaben bleiben bei false unveraendert. Die Typen stehen in decide.h.

namespace wgas {
enum class IfKind : unsigned char;
enum class Connectivity : unsigned char;
enum class LeakMode : unsigned char;
enum class HealthVerdict : unsigned char;
enum class HealthAction : unsigned char;
enum class SwitchReason : unsigned char;
struct IfInfo;
struct Rule;
struct Config;
struct CaptiveEpisode;
struct TunnelHealth;
struct GuardInput;
struct SwitchView;
struct SwitchNotifier;
struct LocationHint;
}  // namespace wgas

using SizeT_wgas = decltype(sizeof 0);   // size_t ohne Header (= usize in Rust)
namespace wgas { struct StatusModel; struct UpdateInfo; struct HiddenKeys; }   // src/common.h, src/update.h

extern "C" {
// Sicherung: Eintrag des Klartext-Containers mit Lage der Daten (rust/wgas-core/src/backup.rs).
struct WgasBackupEntry {
    unsigned char kind;
    wchar_t       name[65];
    unsigned      offset;   // Daten: plain + offset
    unsigned      len;
};
// Prueft und zerlegt den Container (Regeln siehe BackupParse in common.h). false: alle cap Eintraege genullt.
bool wgas_backup_parse(const unsigned char* plain, SizeT_wgas len, WgasBackupEntry* out, int cap, int* count);
// Tunnel-Editor (rust/wgas-core/src/tunnelkeys.rs): Rueckgabe = benoetigte Laenge samt Nullzeichen; der Text
// steht nur in out, wenn cap so gross ist (cap = 0, out = nullptr: Laenge abfragen).
SizeT_wgas wgas_hide_tunnel_keys(const wchar_t* text, SizeT_wgas len, wgas::HiddenKeys* k, wchar_t* out, SizeT_wgas cap);
SizeT_wgas wgas_restore_tunnel_keys(const wchar_t* text, SizeT_wgas len, const wgas::HiddenKeys* k, wchar_t* out,
                                    SizeT_wgas cap, bool* unknown);
}  // extern "C"
static_assert(sizeof(WgasBackupEntry) == ((sizeof(wchar_t) * 66 + 3) / 4) * 4 + 8, "WgasBackupEntry wie in Rust");

extern "C" {
// Update-Pruefung (rust/wgas-core/src/update.rs). Release-JSON: nur Adressen
// https://github.com/<repo>/releases/download/<tag>/<datei>; u muss initialisiert sein (genullt).
void wgas_parse_release_json(const unsigned char* js, SizeT_wgas len, const wchar_t* arch, const wchar_t* repo,
                             wgas::UpdateInfo* u);
// Pruefsumme zu file aus SHA256SUMS.txt (len Bytes, Ende auch am ersten Nullzeichen); hexOut: cap >= 65.
bool wgas_parse_sha256sums(const unsigned char* text, SizeT_wgas len, const wchar_t* file, wchar_t* hexOut,
                           SizeT_wgas cap);
// wg-autoswitch-<x.y.z>-windows-<arch>.msi; ver (3 Zahlen) nur bei Erfolg geschrieben.
bool wgas_parse_msi_package_name(const wchar_t* name, const wchar_t* arch, unsigned* ver);
// Groesse von UpdateInfo, dann die Offsets seiner 9 Felder (Abgleich in tests/test_parsers.cpp).
void wgas_update_layout(unsigned out[10]);
}  // extern "C"

extern "C" {
// Status-Antwort des Dienstes (rust/wgas-core/src/status.rs). rsp: len Zeichen (Ende auch am ersten Nullzeichen);
// m muss initialisiert sein (genullt oder von einem frueheren Aufruf gefuellt).
void wgas_parse_status(const wchar_t* rsp, SizeT_wgas len, wgas::StatusModel* m);
// Layout von TunInfo und StatusModel, wie wgas-core sie sieht (Abgleich in tests/test_parsers.cpp):
// size[] = TunInfo, StatusModel; offset[] = alle Felder von TunInfo, dann von StatusModel (Reihenfolge in common.h).
struct WgasStatusLayout {
    unsigned size[2];
    unsigned offset[45];
};
void wgas_status_layout(WgasStatusLayout* out);
}  // extern "C"

extern "C" {

// Version dieser Schnittstelle; erhoeht sich bei jeder inkompatiblen Aenderung.
unsigned wgas_core_abi_version(void);

// Speicherlayout der gespiegelten Typen, wie wgas-core sie sieht (Abgleich in tests/test_decide.cpp).
// size[]:   IfInfo, Rule, Config, Decision, CaptiveEpisode, TunnelHealth, GuardInput, GuardWant, SwitchView,
//           SwitchNotifier, LocationHint
// offset[]: alle Felder dieser Typen in derselben Typ-Reihenfolge und in Deklarationsreihenfolge (decide.h)
struct WgasLayout {
    unsigned size[11];
    unsigned offset[80];
};
void wgas_core_layout(WgasLayout* out);

// Parser und Pruefungen
bool wgas_parse_mac(const wchar_t* s, unsigned char* out6);
bool wgas_parse_uint(const wchar_t* s, unsigned* out);
bool wgas_parse_seconds(const wchar_t* s, unsigned* outMs);
bool wgas_parse_version(const wchar_t* s, unsigned* out3);
bool wgas_is_reserved_dos_name(const wchar_t* s);
bool wgas_is_valid_tunnel_name(const wchar_t* s);
bool wgas_is_valid_rule_name(const wchar_t* s);
bool wgas_is_valid_dns_suffix(const wchar_t* s);

// Regeln und Entscheidung
bool wgas_rule_matches(const wgas::Rule* r, const wgas::IfInfo* f);
bool wgas_rule_strong_enough(const wgas::Rule* r);
int wgas_match_rule(const wgas::Config* c, const wgas::IfInfo* f);
unsigned long long wgas_net_fingerprint(const wgas::IfInfo* ifs, int n);
// wgas_decide: n < 0 oder nullptr mit n > 0 heisst "Zustand unbekannt" (Fail-safe), nicht "kein Netz".
// wgas_decide und wgas_guard_decide liefern Structs zurueck; MSVC verlangt dafuer den vollstaendigen Typ,
// deshalb stehen sie in decide.h direkt nach Decision bzw. GuardWant.
bool wgas_captive_update(wgas::CaptiveEpisode* e, unsigned long long fp, wgas::Connectivity conn,
                         unsigned long long nowMs, unsigned long long timeoutMs);
unsigned long long wgas_captive_remaining(wgas::CaptiveEpisode* e, bool hold, unsigned long long nowMs,
                                          unsigned long long timeoutMs);

// Toter Tunnel
void wgas_health_reset(wgas::TunnelHealth* h, unsigned long long nowMs);
wgas::HealthVerdict wgas_health_update(wgas::TunnelHealth* h, unsigned long long nowMs, unsigned long long rx,
                                       unsigned long long tx, unsigned long long disc);
wgas::HealthAction wgas_health_on_dead(int fails, bool canFallback);
unsigned long long wgas_health_backoff_ms(int fails);

// Schutz vor Datenlecks
bool wgas_guard_begin_switch(wgas::LeakMode mode, bool wantTunnel, bool untrusted, bool tunnelUp, bool paused,
                             bool portal, bool cappedHere);

// Hinweise der Oberflaeche. ifRule: nIf Regelnamen zu je kRuleLen Zeichen hintereinander.
bool wgas_switch_note_on_status(wgas::SwitchNotifier* n, const wgas::SwitchView* v, unsigned long long nowMs);
bool wgas_switch_note_on_timer(wgas::SwitchNotifier* n, const wgas::SwitchView* v, unsigned long long nowMs);
wgas::SwitchReason wgas_switch_note_reason(const wgas::Config* c, const wchar_t* ifRule, int nIf, const wchar_t* target,
                                           int* ifIdx);
bool wgas_wifi_name_missing(const wgas::IfInfo* ifs, int n);
bool wgas_location_hint_update(wgas::LocationHint* h, bool valid, bool missing, unsigned long long nowMs);

// config.ini (rust/wgas-core/src/config.rs). Datei und Profile-API bleiben in C++ (LoadConfig in common.cpp).
// Eine Sektion: Name und Text wie von GetPrivateProfileSectionW (Zeilen nullgetrennt); body = nullptr: leer.
struct WgasSection {
    const wchar_t* name;
    SizeT_wgas     nameLen;
    const wchar_t* body;
    SizeT_wgas     bodyLen;
    bool           tooLarge;   // Text passte nicht in den Puffer (gemeldet an der Stelle, an der er gelesen wuerde)
};
// Erster Fehler. section: Index in sections oder -1 fuer [general]; key: Schluessel; number: Grenze (Anzahl).
struct WgasConfigError {
    unsigned code;
    int      section;
    wchar_t  key[64];
    int      number;
};
enum : unsigned {
    WGAS_CFG_OK = 0,
    WGAS_CFG_INVALID_LINE = 1,
    WGAS_CFG_UNKNOWN_KEY = 2,
    WGAS_CFG_DUPLICATE_KEY = 3,
    WGAS_CFG_DEFAULT_TUNNEL = 4,
    WGAS_CFG_DEBOUNCE = 5,
    WGAS_CFG_NO_NETWORK = 6,
    WGAS_CFG_CAPTIVE_PORTAL = 7,
    WGAS_CFG_HEALTH_CHECK = 8,
    WGAS_CFG_FALLBACK_TUNNEL = 9,
    WGAS_CFG_LEAK_PROTECTION = 10,
    WGAS_CFG_TOO_MANY_TUNNELS = 11,
    WGAS_CFG_DUPLICATE_SECTION = 12,
    WGAS_CFG_UNKNOWN_SECTION = 13,
    WGAS_CFG_INVALID_RULE_NAME = 14,
    WGAS_CFG_TOO_MANY_RULES = 15,
    WGAS_CFG_RULE_TYPE = 16,
    WGAS_CFG_RULE_GATEWAY_MAC = 17,
    WGAS_CFG_RULE_BSSID = 18,
    WGAS_CFG_RULE_DNS_SUFFIX = 19,
    WGAS_CFG_RULE_SSID = 20,
    WGAS_CFG_RULE_TUNNEL_MISSING = 21,
    WGAS_CFG_RULE_TUNNEL_NAME = 22,
    WGAS_CFG_RULE_NONE_TOO_WEAK = 23,
    WGAS_CFG_RULE_NO_FEATURE = 24,
    WGAS_CFG_SECTION_TOO_LARGE = 25,
    WGAS_CFG_TOO_MANY_SECTIONS = 26,
};
// sections: alle Sektionsnamen in Dateireihenfolge (auch [general]); tooManySections: Namensliste zu gross.
// out wird immer neu geschrieben (bei Fehler teilweise gefuellt), err auch bei Erfolg (code 0).
bool wgas_config_parse(const WgasSection* general, const WgasSection* sections, SizeT_wgas n, bool tooManySections,
                       wgas::Config* out, WgasConfigError* err);
// Text fuer config.ini; true nur, wenn alles gueltig ist und Text + 2 Zeichen in cap passen (sonst out leer).
bool wgas_config_write(const wgas::Config* c, wchar_t* out, SizeT_wgas cap);

}  // extern "C"

// Layout wie in rust/wgas-core/src/ffi.rs (dort dieselben Pruefungen)
static_assert(sizeof(WgasSection) == 5 * sizeof(void*), "WgasSection");
static_assert(sizeof(WgasConfigError) == 12 + 64 * sizeof(wchar_t), "WgasConfigError");

extern "C" {

}  // extern "C"
