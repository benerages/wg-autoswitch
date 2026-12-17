#pragma once
// portal_fw.h - Portal-Anmeldemodus (nur wgas.exe): WFP-Filter, Browser-Pfad, Internet-Probe.
//
// Waehrend der Portal-Anmeldung ist der Tunnel aus, und ein WFP-Filtersatz laesst nur den Browser
// (plus Loopback, DHCP, DNS zu den DNS-Servern des Netzes, IPv6-Nachbarerkennung, wireguard.exe als SYSTEM und
// die Konnektivitaetsprobe von wgas.exe unter dem Dienstkonto ueber TCP 80) ins Netz. Die Filter liegen in einer DYNAMISCHEN
// WFP-Sitzung: Sie verschwinden, sobald das Handle geschlossen wird oder der Dienstprozess endet.
#include "common.h"

namespace wgas {

constexpr DWORD kPortalProbeMs = 5000;   // Abstand der Internet-Proben waehrend der Portal-Anmeldung

// Browser fuer die Portal-Anmeldung: der vom Client gewuenschte (Standardbrowser des Benutzers), wenn er
// ein bekannter Browser ist (PortalBrowserKind), unter %ProgramFiles% oder %ProgramFiles(x86)% liegt, existiert
// und kein Reparse-Point ist; sonst Microsoft Edge aus HKLM\...\App Paths\msedge.exe mit denselben Pruefungen.
bool  ResolvePortalBrowser(const wchar_t* requested, wchar_t* out, size_t cap);

// Filter setzen (eine Transaktion; bei jedem Fehler bleibt nichts zurueck). NO_ERROR oder Fehlercode.
// wgExe darf fehlen (dann keine Ausnahme fuer wireguard.exe).
DWORD PortalFwStart(const wchar_t* browserPath, const wchar_t* wgExe);
void  PortalFwStop();     // Handle schliessen -> alle Filter weg
bool  PortalFwActive();

// Schutz vor Datenlecks (B2): eigener WFP-Filtersatz in einer eigenen dynamischen Sitzung. Erlaubt nur
// Loopback, DHCP, DNS zu den DNS-Servern des Netzes, IPv6-Nachbarerkennung, wireguard.exe als SYSTEM
// (Tunneldienst: Handshake) und - wenn tunnelLuid != 0 - allen Verkehr ueber diesen Tunnel-Adapter; alles andere
// ist an ALE connect/accept (IPv4/IPv6) gesperrt. Baut nur neu auf, wenn sich DNS-Server oder LUID
// geaendert haben, und dann ohne Luecke (neuer Satz zuerst). Bei einem Fehler ist danach KEIN Satz aktiv
// (fail-open). Waehrend der Portal-Anmeldung (PortalFwActive) wird nichts gesetzt (ERROR_BUSY).
DWORD GuardFwApply(const wchar_t* wgExe, UINT64 tunnelLuid);
void  GuardFwStop();      // Handle schliessen -> alle Filter weg
bool  GuardFwActive();

// GET http://www.msftconnecttest.com/connecttest.txt ohne Proxy und ohne Weiterleitungen;
// true nur bei HTTP 200 und genau "Microsoft Connect Test".
bool  PortalProbeInternet();

// wgas install/uninstall (Admin): Dem Dienstkonto NT SERVICE\WgAutoSwitch die WFP-Rechte geben bzw.
// wieder nehmen, die es fuer die eigene dynamische Sitzung braucht (Standard: nur OPEN/CLASSIFY).
DWORD PortalFwGrantService(const wchar_t* svcSid, bool grant);

} // namespace wgas
