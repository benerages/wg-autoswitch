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

}  // extern "C"
