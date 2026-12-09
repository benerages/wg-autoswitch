#pragma once
// portal_fw.h - Portal-Anmeldemodus (nur wgas.exe): WFP-Filter, Edge-Pfad, Internet-Probe.
//
// Waehrend der Portal-Anmeldung ist der Tunnel aus, und ein WFP-Filtersatz laesst nur Microsoft Edge
// (plus Loopback, DHCP, DNS zu den DNS-Servern des Netzes, IPv6-Nachbarerkennung, wireguard.exe und die
// Konnektivitaetsprobe von wgas.exe ueber TCP 80) ins Netz. Die Filter liegen in einer DYNAMISCHEN
// WFP-Sitzung: Sie verschwinden, sobald das Handle geschlossen wird oder der Dienstprozess endet.
#include "common.h"

namespace wgas {

constexpr DWORD kPortalProbeMs = 5000;   // Abstand der Internet-Proben waehrend der Portal-Anmeldung

// Pfad von msedge.exe aus HKLM\...\App Paths\msedge.exe; die Datei muss existieren, darf kein
// Reparse-Point sein und muss unter %ProgramFiles% oder %ProgramFiles(x86)% liegen.
bool  ResolveEdgePath(wchar_t* out, size_t cap);

// Filter setzen (eine Transaktion; bei jedem Fehler bleibt nichts zurueck). NO_ERROR oder Fehlercode.
// wgExe darf fehlen (dann keine Ausnahme fuer wireguard.exe).
DWORD PortalFwStart(const wchar_t* edgePath, const wchar_t* wgExe);
void  PortalFwStop();     // Handle schliessen -> alle Filter weg
bool  PortalFwActive();

// GET http://www.msftconnecttest.com/connecttest.txt ohne Proxy und ohne Weiterleitungen;
// true nur bei HTTP 200 und genau "Microsoft Connect Test".
bool  PortalProbeInternet();

// wgas install/uninstall (Admin): Dem Dienstkonto NT SERVICE\WgAutoSwitch die WFP-Rechte geben bzw.
// wieder nehmen, die es fuer die eigene dynamische Sitzung braucht (Standard: nur OPEN/CLASSIFY).
DWORD PortalFwGrantService(const wchar_t* svcSid, bool grant);

} // namespace wgas
