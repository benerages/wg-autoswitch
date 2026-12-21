#pragma once
// wgas_core.h - C-Schnittstelle des Rust-Crates wgas-core (rust/wgas-core).
//
// wgas-core enthaelt die Windows-unabhaengige Entscheidungslogik und die Parser. Beide Programme und die
// Tests linken die statische Bibliothek; decide.h, common.cpp und update.cpp leiten an diese Funktionen weiter.
// Zeichen sind wchar_t (Windows: 16 Bit, Linux-Tests: 32 Bit) - wgas-core verwendet dieselbe Breite.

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

}  // extern "C"
