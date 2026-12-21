#pragma once
// wgas_core.h - C-Schnittstelle des Rust-Crates wgas-core (rust/wgas-core).
//
// wgas-core enthaelt die Windows-unabhaengige Entscheidungslogik und die Parser. Beide Programme und die
// Tests linken die statische Bibliothek; decide.h, common.cpp und update.cpp leiten an diese Funktionen weiter.
// Zeichen sind wchar_t (Windows: 16 Bit, Linux-Tests: 32 Bit) - wgas-core verwendet dieselbe Breite.

extern "C" {

// Version dieser Schnittstelle; erhoeht sich bei jeder inkompatiblen Aenderung.
unsigned wgas_core_abi_version(void);

}  // extern "C"
