#pragma once
// update.h - Update-Pruefung und -Download fuer wgas-gui.exe.
//
// Ablauf (nur Oberflaeche, Benutzerkontext, eigener Thread):
//   1. CheckLatest: GET https://api.github.com/repos/<repo>/releases/latest (WinHTTP, nur HTTPS).
//   2. DownloadUpdate: SHA256SUMS.txt und SHA256SUMS.txt.sig laden, die Signatur mit dem eingebauten
//      Release-Schluessel pruefen (release_key.h), dann das MSI-Paket fuer die native Architektur
//      laden und seine SHA-256 gegen die signierte Liste pruefen.
//   3. Installation: "wgas.exe --gui update <ordner>" aus %ProgramFiles% per UAC. Der
//      Admin-Prozess kopiert die Dateien in einen geschuetzten Ordner, prueft Signatur, Pruefsumme
//      und Version dort ERNEUT und installiert das Paket mit msiexec (siehe rust/wgas/src/update/mod.rs).

#include "common.h"

namespace wgas {

struct UpdateInfo {
    bool     available;          // neuere Version gefunden
    unsigned version[3];
    wchar_t  tag[32];
    wchar_t  pageUrl[256];       // Release-Seite auf GitHub
    wchar_t  pkgUrl[512];        // wg-autoswitch-X.Y.Z-windows-<arch>.msi
    wchar_t  pkgName[128];
    wchar_t  sumsUrl[512];       // SHA256SUMS.txt
    wchar_t  sigUrl[512];        // SHA256SUMS.txt.sig
    wchar_t  notes[1200];        // Anfang der Release-Beschreibung
};

constexpr DWORD kUpdateUnsigned = 0xE0010001;   // eigener Fehlercode: Release ohne gueltige Signatur

// Blockierend (eigener Thread). 0 = Abfrage erfolgreich (u.available sagt, ob neuer).
DWORD CheckLatest(UpdateInfo& u);

// Blockierend. Bei Erfolg steht in dir der Ordner mit SHA256SUMS.txt, SHA256SUMS.txt.sig und dem
// MSI-Paket. msg erhaelt eine lesbare Begruendung bei Fehlern.
DWORD DownloadUpdate(const UpdateInfo& u, wchar_t* dir, size_t dirCap, wchar_t* msg, size_t msgCap);

// Ereignis (manuell zurueckgesetzt), das laufende Abfragen und Downloads abbricht (z. B. beim Beenden der
// Oberflaeche). CheckLatest/DownloadUpdate liefern dann ERROR_CANCELLED. nullptr = nicht abbrechbar.
// Das Ereignis muss gueltig bleiben, solange ein Abruf laufen kann.
void SetUpdateCancelEvent(HANDLE ev);

// true, wenn url zur Release-Seite dieses Projekts gehoert (vor dem Oeffnen im Browser pruefen).
bool IsProjectUrl(const wchar_t* url);

// Loescht den von DownloadUpdate angelegten temporaeren Ordner.
void CleanupUpdateDir(const wchar_t* dir);

// Interner Parser (auch fuer Unit-Tests zugaenglich).
void ParseReleaseJson(const char* js, size_t len, const wchar_t* arch, UpdateInfo& u);

} // namespace wgas
