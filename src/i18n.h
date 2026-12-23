#pragma once
// i18n.h - Zweisprachigkeit (Deutsch/Englisch) ohne Bibliothek.
//
// Texte stehen im Code als deutscher Schluessel: T(L"Verbinden"). Der Schluessel ist zugleich
// der angezeigte deutsche Text (mit Umlauten); die Tabelle in i18n_table.h liefert dazu die
// englische Fassung. Fehlt ein Schluessel, wird er unveraendert angezeigt.
//
// Sprache: Benutzerwahl in HKCU\Software\WgAutoSwitch\Language ("de", "en"), sonst die
// Windows-Anzeigesprache (Deutsch -> de, alles andere -> en). Der Dienst verwendet die
// Systemsprache, weil er ohne angemeldeten Benutzer laeuft.

namespace wgas {

enum class Lang { De, En };

// system = true: Systemsprache (Dienst); false: Benutzerwahl bzw. Benutzersprache.
void InitLanguage(bool system);
Lang CurrentLanguage();

// Gespeicherte Benutzerwahl: nullptr = automatisch, sonst L"de" oder L"en".
const wchar_t* LanguageOverride();
bool SetLanguageOverride(const wchar_t* code);

const wchar_t* T(const wchar_t* key);
const wchar_t* TextIn(Lang lang, const wchar_t* key);   // Text in einer bestimmten Sprache (Protokoll: Sprache des Dienstes)

} // namespace wgas

// Nur fuer die statische Analyse (build.cmd analyze): T(L"...") wird zum Literal selbst, damit /analyze die
// Formatzeichen mit den Argumenten von FormatBuf/Out/Log usw. vergleichen kann (durch den Funktionsaufruf
// saehe es nur einen beliebigen Zeiger). i18n.cpp wird ohne WGAS_FMTCHECK uebersetzt (Definition von T).
#ifdef WGAS_FMTCHECK
#  define T(x) (x)
#endif
