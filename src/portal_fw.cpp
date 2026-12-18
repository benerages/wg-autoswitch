// portal_fw.cpp - Portal-Anmeldemodus und Schutz vor Datenlecks (nur wgas.exe): WFP-Filter,
// Browser-Pfad, Internet-Probe. Filterregeln nach dem Vorbild von wireguard-windows
// (tunnel/firewall/rules.go, blocker.go).
#include "portal_fw.h"
#include <fwpmu.h>
#include <winhttp.h>

#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "winhttp.lib")

namespace wgas {

namespace {

// GUIDs und Konstanten aus dem Windows SDK (fwpmu.h, fwpmtypes.h) unter eigenen Namen: so braucht es
// weder INITGUID noch die vollstaendigen SDK-Definitionen (die MinGW-Header der Syntaxpruefung haben sie nicht).
constexpr GUID kLayerConnectV4 = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
constexpr GUID kLayerAcceptV4  = { 0xe1cd9fe7, 0xf4b5, 0x4273, { 0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50 } };
constexpr GUID kLayerConnectV6 = { 0x4a72393b, 0x319f, 0x44bc, { 0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4 } };
constexpr GUID kLayerAcceptV6  = { 0xa3b42c97, 0x9f04, 0x4672, { 0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f } };
constexpr GUID kCondRemoteAddr = { 0xb235ae9a, 0x1d64, 0x49b8, { 0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45 } };
constexpr GUID kCondProtocol   = { 0x3971ef2b, 0x623e, 0x4f9a, { 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7 } };
constexpr GUID kCondLocalPort  = { 0x0c1ba1af, 0x5765, 0x453f, { 0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b } };
constexpr GUID kCondRemotePort = { 0xc35a604d, 0xd22b, 0x4e1a, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b } };
constexpr GUID kCondAppId      = { 0xd78e1e87, 0x8644, 0x4ea5, { 0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71 } };
constexpr GUID kCondFlags      = { 0x632ce23b, 0x5167, 0x435c, { 0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c } };
constexpr GUID kCondLocalIf    = { 0x4cd62a49, 0x59c3, 0x4969, { 0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4 } };   // IP_LOCAL_INTERFACE
constexpr GUID kCondUserId     = { 0xaf043a0a, 0xb34d, 0x4f86, { 0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66 } };   // ALE_USER_ID
// An den ALE-Schichten stehen ICMP-Typ/-Code in den Port-Feldern (FWPM_CONDITION_ICMP_TYPE/_CODE sind dieselben GUIDs).
constexpr GUID kCondIcmpType   = kCondLocalPort;
constexpr GUID kCondIcmpCode   = kCondRemotePort;
// Eigene Unterschicht (ohne Provider); lebt nur so lange wie die dynamische Sitzung.
constexpr GUID kSubLayer = { 0x6f1c2b7e, 0x3d4a, 0x4b8e, { 0x9a, 0x51, 0x2c, 0x77, 0xe0, 0x13, 0x5d, 0xa4 } };
// Schutz vor Datenlecks: zwei Unterschichten im Wechsel. Ein Neuaufbau legt zuerst den neuen Satz in einer
// neuen dynamischen Sitzung an und schliesst erst dann die alte - ohne Luecke und ohne Loeschrechte.
constexpr GUID kGuardSubLayer[2] = {
    { 0x2b7d4e91, 0x8c3f, 0x4a62, { 0xb1, 0x5e, 0x7d, 0x90, 0x34, 0xc8, 0xa2, 0x01 } },
    { 0x2b7d4e91, 0x8c3f, 0x4a62, { 0xb1, 0x5e, 0x7d, 0x90, 0x34, 0xc8, 0xa2, 0x02 } },
};

constexpr UINT32 kSessionDynamic = 0x00000001;   // FWPM_SESSION_FLAG_DYNAMIC
constexpr UINT32 kAuthnWinNt     = 10;           // RPC_C_AUTHN_WINNT
constexpr UINT8  kProtoTcp = 6, kProtoUdp = 17, kProtoIcmpV6 = 58;
// Benutzer fuer die Freigabe von wireguard.exe: nur der Tunneldienst (LocalSystem), wie der Kill-Switch von
// wireguard-windows (permitWireGuardService). wireguard.exe ist auch die Oberflaeche, die jeder Benutzer starten
// kann - eine Freigabe nur nach Programmdatei liesse jedes Programm des Benutzers ueber sie ins Netz.
// WFP prueft die Bedingung mit dem Recht FWP_ACTRL_MATCH_FILTER (0x1, in SDDL "CC"); wireguard-windows gewaehrt
// genau dieses Recht. GENERIC_ALL im ACE wuerde nicht abgebildet und passte dann nie.
constexpr wchar_t kSystemOnlySddl[] = L"O:SYD:(A;;CC;;;SY)";
// FWPM_ACTRL_*: ADD 0x1, ADD_LINK 0x2, BEGIN_READ_TXN 0x4, BEGIN_WRITE_TXN 0x8, OPEN 0x40
constexpr DWORD kServiceWfpRights = 0x00000001 | 0x00000002 | 0x00000004 | 0x00000008 | 0x00000040;
constexpr DWORD kLayerRights      = 0x00000002 | 0x00000040;   // ADD_LINK | OPEN

// Gewichte innerhalb der Unterschicht: Ausnahmen vor der Sperre.
constexpr UINT8 kWeightLoopback = 15, kWeightApp = 14, kWeightProbe = 13, kWeightInfra = 12, kWeightBlock = 0;
constexpr int   kMaxDns = 8;

HANDLE g_engine;        // != nullptr: Filter der Portal-Anmeldung aktiv
HANDLE g_guardEngine;   // != nullptr: Schutz vor Datenlecks aktiv (eigene dynamische Sitzung)
int    g_guardSlot;     // Unterschicht des aktiven Schutz-Satzes (kGuardSubLayer[0/1])

FWPM_FILTER_CONDITION0 Cond(const GUID& key) {
    FWPM_FILTER_CONDITION0 c;
    ZeroMemory(&c, sizeof c);
    c.fieldKey = key;
    c.matchType = FWP_MATCH_EQUAL;
    return c;
}
FWPM_FILTER_CONDITION0 CondU8(const GUID& key, UINT8 v) {
    FWPM_FILTER_CONDITION0 c = Cond(key);
    c.conditionValue.type = FWP_UINT8;
    c.conditionValue.uint8 = v;
    return c;
}
FWPM_FILTER_CONDITION0 CondU16(const GUID& key, UINT16 v) {
    FWPM_FILTER_CONDITION0 c = Cond(key);
    c.conditionValue.type = FWP_UINT16;
    c.conditionValue.uint16 = v;
    return c;
}
FWPM_FILTER_CONDITION0 CondU32(const GUID& key, UINT32 v) {
    FWPM_FILTER_CONDITION0 c = Cond(key);
    c.conditionValue.type = FWP_UINT32;
    c.conditionValue.uint32 = v;
    return c;
}
FWPM_FILTER_CONDITION0 CondU64(const GUID& key, UINT64* v) {
    FWPM_FILTER_CONDITION0 c = Cond(key);
    c.conditionValue.type = FWP_UINT64;
    c.conditionValue.uint64 = v;
    return c;
}
FWPM_FILTER_CONDITION0 CondBlob(const GUID& key, FWP_BYTE_BLOB* v) {
    FWPM_FILTER_CONDITION0 c = Cond(key);
    c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c.conditionValue.byteBlob = v;
    return c;
}
FWPM_FILTER_CONDITION0 CondSd(const GUID& key, FWP_BYTE_BLOB* v) {
    FWPM_FILTER_CONDITION0 c = Cond(key);
    c.conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
    c.conditionValue.sd = v;
    return c;
}
FWPM_FILTER_CONDITION0 CondV6(const GUID& key, FWP_BYTE_ARRAY16* v) {
    FWPM_FILTER_CONDITION0 c = Cond(key);
    c.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
    c.conditionValue.byteArray16 = v;
    return c;
}
FWPM_FILTER_CONDITION0 CondV6Mask(const GUID& key, FWP_V6_ADDR_AND_MASK* v) {
    FWPM_FILTER_CONDITION0 c = Cond(key);
    c.conditionValue.type = FWP_V6_ADDR_MASK;
    c.conditionValue.v6AddrMask = v;
    return c;
}

// Sicherheitsbeschreibung (selbstrelativ) fuer FWPM_CONDITION_ALE_USER_ID: Der Filter passt nur, wenn der
// Benutzer der Verbindung darauf Zugriff haette.
struct UserSd {
    PSECURITY_DESCRIPTOR sd;
    FWP_BYTE_BLOB        blob;
};
DWORD MakeUserSd(const wchar_t* sddl, UserSd& u) {
    ZeroMemory(&u, sizeof u);
    ULONG size = 0;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &u.sd, &size)) {
        u.sd = nullptr;
        const DWORD e = GetLastError();
        return e != NO_ERROR ? e : ERROR_INVALID_SECURITY_DESCR;
    }
    u.blob.size = size;
    u.blob.data = static_cast<UINT8*>(u.sd);
    return NO_ERROR;
}
void FreeUserSd(UserSd& u) {
    if (u.sd) LocalFree(u.sd);
    ZeroMemory(&u, sizeof u);
}
// Nur das Konto dieses Prozesses (im Dienst: NT SERVICE\WgAutoSwitch), nicht jeder Prozess mit derselben
// Programmdatei: Jeder Benutzer kann wgas.exe starten.
DWORD MakeSelfUserSd(UserSd& u) {
    ZeroMemory(&u, sizeof u);
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return GetLastError();
    alignas(8) BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD len = 0;
    DWORD e = GetTokenInformation(tok, TokenUser, buf, sizeof buf, &len) ? NO_ERROR : GetLastError();
    CloseHandle(tok);
    if (e != NO_ERROR) return e;
    LPWSTR sid = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, &sid)) return GetLastError();
    wchar_t sddl[256];
    e = FormatExact(sddl, _countof(sddl), L"O:SYD:(A;;CC;;;%ls)", sid) ? MakeUserSd(sddl, u) : ERROR_INSUFFICIENT_BUFFER;
    LocalFree(sid);
    return e;
}

// Fuegt Filter hinzu, bis der erste Fehler auftritt (dann bricht die Transaktion ab).
struct FilterAdder {
    HANDLE         engine;
    DWORD          err;
    const GUID*    subLayer;
    const wchar_t* name;
    void Add(const GUID& layer, FWPM_FILTER_CONDITION0* conds, UINT32 n, UINT8 weight, FWP_ACTION_TYPE action) {
        if (err != NO_ERROR) return;
        FWPM_FILTER0 f;
        ZeroMemory(&f, sizeof f);
        f.displayData.name = const_cast<wchar_t*>(name);
        f.layerKey = layer;
        f.subLayerKey = *subLayer;
        f.weight.type = FWP_UINT8;
        f.weight.uint8 = weight;
        f.numFilterConditions = n;
        f.filterCondition = n ? conds : nullptr;
        f.action.type = action;
        UINT64 id = 0;
        err = FwpmFilterAdd0(engine, &f, nullptr, &id);
    }
    void AddAll4(FWPM_FILTER_CONDITION0* conds, UINT32 n, UINT8 weight, FWP_ACTION_TYPE action) {
        Add(kLayerConnectV4, conds, n, weight, action);
        Add(kLayerAcceptV4, conds, n, weight, action);
        Add(kLayerConnectV6, conds, n, weight, action);
        Add(kLayerAcceptV6, conds, n, weight, action);
    }
};

struct DnsServers {
    UINT32           v4[kMaxDns];
    FWP_BYTE_ARRAY16 v6[kMaxDns];
    int              n4;
    int              n6;
};

// DNS-Server der aktiven physischen Adapter (gleiche Auswahl wie CollectInterfaces: verbunden, mit Gateway,
// kein Loopback/Tunnel/WireGuard).
void CollectDnsServers(DnsServers& d) {
    ZeroMemory(&d, sizeof d);
    ULONG size = 16 * 1024;
    HANDLE heap = GetProcessHeap();
    IP_ADAPTER_ADDRESSES* buf = nullptr;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 3 && rc == ERROR_BUFFER_OVERFLOW; ++attempt) {
        if (buf) HeapFree(heap, 0, buf);
        buf = static_cast<IP_ADAPTER_ADDRESSES*>(HeapAlloc(heap, 0, size));
        if (!buf) return;
        rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                  nullptr, buf, &size);
    }
    if (rc == NO_ERROR) {
        for (const IP_ADAPTER_ADDRESSES* a = buf; a; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp || !a->FirstGatewayAddress) continue;
            if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfType == IF_TYPE_TUNNEL) continue;
            if (a->Description && ContainsI(a->Description, L"WireGuard")) continue;
            for (const IP_ADAPTER_DNS_SERVER_ADDRESS* s = a->FirstDnsServerAddress; s; s = s->Next) {
                const SOCKADDR* sa = s->Address.lpSockaddr;
                if (!sa) continue;
                if (sa->sa_family == AF_INET && d.n4 < kMaxDns) {
                    const BYTE* b = reinterpret_cast<const BYTE*>(&reinterpret_cast<const SOCKADDR_IN*>(sa)->sin_addr);
                    // FWP_UINT32-Adressen in Host-Reihenfolge
                    const UINT32 v = (static_cast<UINT32>(b[0]) << 24) | (static_cast<UINT32>(b[1]) << 16) |
                                     (static_cast<UINT32>(b[2]) << 8) | static_cast<UINT32>(b[3]);
                    if (v != 0) d.v4[d.n4++] = v;
                } else if (sa->sa_family == AF_INET6 && d.n6 < kMaxDns) {
                    memcpy(d.v6[d.n6].byteArray16, &reinterpret_cast<const SOCKADDR_IN6*>(sa)->sin6_addr, 16);
                    ++d.n6;
                }
            }
        }
    }
    HeapFree(heap, 0, buf);
}

void AddLoopback(FilterAdder& fa) {
    FWPM_FILTER_CONDITION0 c = CondU32(kCondFlags, FWP_CONDITION_FLAG_IS_LOOPBACK);
    c.matchType = FWP_MATCH_FLAGS_ALL_SET;
    fa.AddAll4(&c, 1, kWeightLoopback, FWP_ACTION_PERMIT);
}

void AddInfra(FilterAdder& fa, DnsServers& dns);

void AddRules(FilterAdder& fa, FWP_BYTE_BLOB* edgeId, FWP_BYTE_BLOB* wgId, FWP_BYTE_BLOB* systemSd, FWP_BYTE_BLOB* selfId,
              FWP_BYTE_BLOB* selfSd, DnsServers& dns) {
    // 1. Loopback
    AddLoopback(fa);
    // 2. Browser der Portal-Anmeldung: alle Protokolle und Ports
    {
        FWPM_FILTER_CONDITION0 c = CondBlob(kCondAppId, edgeId);
        fa.AddAll4(&c, 1, kWeightApp, FWP_ACTION_PERMIT);
    }
    // 3. wireguard.exe als Tunneldienst (SYSTEM): alle Protokolle und Ports
    if (wgId) {
        FWPM_FILTER_CONDITION0 c[2] = { CondBlob(kCondAppId, wgId), CondSd(kCondUserId, systemSd) };
        fa.AddAll4(c, 2, kWeightApp, FWP_ACTION_PERMIT);
    }
    // 4. wgas.exe als Dienst (eigenes Konto): nur TCP zu Port 80 (Konnektivitaetsprobe)
    {
        FWPM_FILTER_CONDITION0 c[4] = { CondBlob(kCondAppId, selfId), CondSd(kCondUserId, selfSd),
                                        CondU8(kCondProtocol, kProtoTcp), CondU16(kCondRemotePort, 80) };
        fa.Add(kLayerConnectV4, c, 4, kWeightProbe, FWP_ACTION_PERMIT);
        fa.Add(kLayerConnectV6, c, 4, kWeightProbe, FWP_ACTION_PERMIT);
    }
    // 5.-7. DHCP, DNS, IPv6-Nachbarerkennung
    AddInfra(fa, dns);
    // 8. Alles andere sperren
    fa.AddAll4(nullptr, 0, kWeightBlock, FWP_ACTION_BLOCK);
}

// Infrastruktur fuer Portal und Schutz vor Datenlecks: DHCP, DNS zu den DNS-Servern des Netzes, IPv6-ND.
void AddInfra(FilterAdder& fa, DnsServers& dns) {
    // 5. DHCP: v4 UDP 68 -> 67, v6 UDP 546 -> 547 (Anfrage ausgehend, Antwort eingehend)
    {
        FWPM_FILTER_CONDITION0 c4[3] = { CondU8(kCondProtocol, kProtoUdp), CondU16(kCondLocalPort, 68),
                                         CondU16(kCondRemotePort, 67) };
        fa.Add(kLayerConnectV4, c4, 3, kWeightInfra, FWP_ACTION_PERMIT);
        fa.Add(kLayerAcceptV4, c4, 3, kWeightInfra, FWP_ACTION_PERMIT);
        FWPM_FILTER_CONDITION0 c6[3] = { CondU8(kCondProtocol, kProtoUdp), CondU16(kCondLocalPort, 546),
                                         CondU16(kCondRemotePort, 547) };
        fa.Add(kLayerConnectV6, c6, 3, kWeightInfra, FWP_ACTION_PERMIT);
        fa.Add(kLayerAcceptV6, c6, 3, kWeightInfra, FWP_ACTION_PERMIT);
    }
    // 6. DNS (UDP oder TCP, Port 53) zu den DNS-Servern des Netzes; unbekannt -> Port 53 zu jeder Adresse.
    //    Gleiche Bedingungsart mehrfach = ODER (Protokoll, Adressen).
    {
        const bool any = dns.n4 == 0 && dns.n6 == 0;
        FWPM_FILTER_CONDITION0 c[3 + kMaxDns] = {};
        c[0] = CondU16(kCondRemotePort, 53);
        c[1] = CondU8(kCondProtocol, kProtoUdp);
        c[2] = CondU8(kCondProtocol, kProtoTcp);
        if (any || dns.n4 > 0) {
            UINT32 n = 3;
            for (int i = 0; i < dns.n4; ++i) c[n++] = CondU32(kCondRemoteAddr, dns.v4[i]);
            fa.Add(kLayerConnectV4, c, n, kWeightInfra, FWP_ACTION_PERMIT);
        }
        if (any || dns.n6 > 0) {
            UINT32 n = 3;
            for (int i = 0; i < dns.n6; ++i) c[n++] = CondV6(kCondRemoteAddr, &dns.v6[i]);
            fa.Add(kLayerConnectV6, c, n, kWeightInfra, FWP_ACTION_PERMIT);
        }
    }
    // 7. IPv6-Nachbar-/Routererkennung (ICMPv6 133-137), wie wireguard-windows permitNdp
    {
        static FWP_BYTE_ARRAY16 routers = { { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02 } };
        static FWP_V6_ADDR_AND_MASK linkLocal = { { 0xfe, 0x80 }, 10 };
        FWPM_FILTER_CONDITION0 c[4] = {};
        c[0] = CondU8(kCondProtocol, kProtoIcmpV6);
        c[1] = CondU16(kCondIcmpType, 133);
        c[2] = CondU16(kCondIcmpCode, 0);   // Router Solicitation, ausgehend an ff02::2
        c[3] = CondV6(kCondRemoteAddr, &routers);
        fa.Add(kLayerConnectV6, c, 4, kWeightInfra, FWP_ACTION_PERMIT);
        c[1] = CondU16(kCondIcmpType, 134);   // Router Advertisement, eingehend von fe80::/10
        c[3] = CondV6Mask(kCondRemoteAddr, &linkLocal);
        fa.Add(kLayerAcceptV6, c, 4, kWeightInfra, FWP_ACTION_PERMIT);
        c[1] = CondU16(kCondIcmpType, 137);   // Redirect, eingehend von fe80::/10
        fa.Add(kLayerAcceptV6, c, 4, kWeightInfra, FWP_ACTION_PERMIT);
        for (UINT16 type = 135; type <= 136; ++type) {   // Neighbor Solicitation/Advertisement, beide Richtungen
            c[1] = CondU16(kCondIcmpType, type);
            fa.Add(kLayerConnectV6, c, 3, kWeightInfra, FWP_ACTION_PERMIT);
            fa.Add(kLayerAcceptV6, c, 3, kWeightInfra, FWP_ACTION_PERMIT);
        }
    }
}

// Fuegt dem DACL einen Eintrag fuer sid hinzu (grant) oder entfernt alle Eintraege fuer sid.
DWORD MergeAce(PACL dacl, PSID sid, DWORD mask, DWORD inherit, bool grant, PACL* out) {
    EXPLICIT_ACCESSW ea;
    ZeroMemory(&ea, sizeof ea);
    ea.grfAccessPermissions = mask;
    ea.grfAccessMode = grant ? GRANT_ACCESS : REVOKE_ACCESS;
    ea.grfInheritance = inherit;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    ea.Trustee.ptstrName = static_cast<LPWSTR>(sid);
    return SetEntriesInAclW(1, &ea, dacl, out);
}

bool UnderDir(const wchar_t* path, const wchar_t* envName) {
    wchar_t dir[MAX_PATH];
    const DWORD n = GetEnvironmentVariableW(envName, dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    DWORD len = n;
    while (len > 0 && dir[len - 1] == L'\\') dir[--len] = 0;
    if (len == 0) return false;
    return StartsWithI(path, dir) && path[len] == L'\\';
}

} // namespace

namespace {
// Freigabe nur fuer einen bekannten Browser, der fuer alle Benutzer unter Program Files liegt (dort schreiben
// nur Administratoren): sonst koennte jedes Programm eine Datei mit Browsernamen ablegen und bekaeme Netz.
bool ValidSystemBrowser(const wchar_t* path, wchar_t* out, size_t cap) {
    if (!path || !path[0] || PortalBrowserKind(path) == PortalBrowser::Unknown) return false;
    wchar_t full[MAX_PATH];
    const DWORD n = GetFullPathNameW(path, MAX_PATH, full, nullptr);
    if (n == 0 || n >= MAX_PATH || static_cast<size_t>(n) >= cap) return false;
    if (PortalBrowserKind(full) == PortalBrowser::Unknown) return false;
    if (!UnderDir(full, L"ProgramFiles") && !UnderDir(full, L"ProgramFiles(x86)")) return false;
    const DWORD attr = GetFileAttributesW(full);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;
    StrCopy(out, cap, full);
    return true;
}

bool ResolveEdgePath(wchar_t* out, size_t cap) {
    out[0] = 0;
    static const wchar_t kKey[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\msedge.exe";
    wchar_t raw[MAX_PATH];
    DWORD cb = sizeof raw;
    // RRF_RT_REG_SZ liefert auch REG_EXPAND_SZ (dann bereits expandiert). Erst die native, dann die 32-Bit-Sicht.
    LSTATUS rc = RegGetValueW(HKEY_LOCAL_MACHINE, kKey, nullptr, RRF_RT_REG_SZ, nullptr, raw, &cb);
    if (rc != ERROR_SUCCESS) {
        cb = sizeof raw;
        rc = RegGetValueW(HKEY_LOCAL_MACHINE, kKey, nullptr, RRF_RT_REG_SZ | 0x00020000 /* RRF_SUBKEY_WOW6432KEY */,
                          nullptr, raw, &cb);
    }
    if (rc != ERROR_SUCCESS) return false;
    raw[MAX_PATH - 1] = 0;
    // Anfuehrungszeichen entfernen
    wchar_t* p = raw;
    if (*p == L'"') {
        ++p;
        wchar_t* q = wcschr(p, L'"');
        if (q) *q = 0;
    }
    return PortalBrowserKind(p) == PortalBrowser::Edge && ValidSystemBrowser(p, out, cap);
}
} // namespace

bool ResolvePortalBrowser(const wchar_t* requested, wchar_t* out, size_t cap) {
    out[0] = 0;
    if (ValidSystemBrowser(requested, out, cap)) return true;
    out[0] = 0;
    return ResolveEdgePath(out, cap);
}

DWORD PortalFwStart(const wchar_t* browserPath, const wchar_t* wgExe) {
    if (g_engine) return NO_ERROR;
    // Nie beide Filtersaetze zugleich (die Sperre wuerde den Browser blockieren). Der Dienst hebt den Schutz
    // vorher selbst auf; dies ist nur die letzte Sicherung.
    if (g_guardEngine) {
        FwpmEngineClose0(g_guardEngine);
        g_guardEngine = nullptr;
    }
    wchar_t self[MAX_PATH];
    const DWORD sn = GetModuleFileNameW(nullptr, self, MAX_PATH);
    if (sn == 0 || sn >= MAX_PATH) return ERROR_FILENAME_EXCED_RANGE;

    FWP_BYTE_BLOB* edgeId = nullptr;
    FWP_BYTE_BLOB* wgId = nullptr;
    FWP_BYTE_BLOB* selfId = nullptr;
    UserSd systemSd, selfSd;
    ZeroMemory(&systemSd, sizeof systemSd);
    ZeroMemory(&selfSd, sizeof selfSd);
    DWORD e = FwpmGetAppIdFromFileName0(browserPath, &edgeId);
    if (e == NO_ERROR) e = FwpmGetAppIdFromFileName0(self, &selfId);
    if (e == NO_ERROR) e = MakeUserSd(kSystemOnlySddl, systemSd);
    if (e == NO_ERROR) e = MakeSelfUserSd(selfSd);
    if (e == NO_ERROR && wgExe && FileExists(wgExe) && FwpmGetAppIdFromFileName0(wgExe, &wgId) != NO_ERROR) wgId = nullptr;

    DnsServers dns = {};
    CollectDnsServers(dns);

    HANDLE engine = nullptr;
    if (e == NO_ERROR) {
        FWPM_SESSION0 session;
        ZeroMemory(&session, sizeof session);
        session.displayData.name = const_cast<wchar_t*>(L"WG-AutoSwitch portal sign-in");
        session.flags = kSessionDynamic;          // Prozessende/Handle zu -> alle Objekte weg
        session.txnWaitTimeoutInMSec = 10000;
        e = FwpmEngineOpen0(nullptr, kAuthnWinNt, nullptr, &session, &engine);
        if (e != NO_ERROR) engine = nullptr;
    }
    if (e == NO_ERROR) e = FwpmTransactionBegin0(engine, 0);
    if (e == NO_ERROR) {
        FWPM_SUBLAYER0 sl;
        ZeroMemory(&sl, sizeof sl);
        sl.subLayerKey = kSubLayer;
        sl.displayData.name = const_cast<wchar_t*>(L"WG-AutoSwitch portal sign-in");
        sl.weight = 0xFFFF;
        e = FwpmSubLayerAdd0(engine, &sl, nullptr);
        FilterAdder fa = { engine, e, &kSubLayer, L"WG-AutoSwitch portal sign-in" };
        if (e == NO_ERROR) AddRules(fa, edgeId, wgId, &systemSd.blob, selfId, &selfSd.blob, dns);
        e = fa.err;
        if (e == NO_ERROR) e = FwpmTransactionCommit0(engine);
        if (e != NO_ERROR) FwpmTransactionAbort0(engine);
    }
    if (edgeId) FwpmFreeMemory0(reinterpret_cast<void**>(&edgeId));
    if (wgId) FwpmFreeMemory0(reinterpret_cast<void**>(&wgId));
    if (selfId) FwpmFreeMemory0(reinterpret_cast<void**>(&selfId));
    FreeUserSd(systemSd);
    FreeUserSd(selfSd);
    if (e != NO_ERROR) {
        if (engine) FwpmEngineClose0(engine);
        return e;
    }
    g_engine = engine;
    return NO_ERROR;
}

void PortalFwStop() {
    if (g_engine) {
        FwpmEngineClose0(g_engine);
        g_engine = nullptr;
    }
}

bool PortalFwActive() { return g_engine != nullptr; }

// ------------------------------------------------------------ Schutz vor Datenlecks
namespace {

// Eingaben des aktiven Satzes: gleiche Eingaben -> kein Neuaufbau.
struct GuardSig {
    DnsServers dns;
    UINT64     luid;   // 0 = kein Tunnel-Adapter freigegeben
};
GuardSig g_guardSig;

// Keine Freigabe fuer wgas.exe: Der Dienst baut selbst keine Verbindungen auf, solange die Sperre aktiv ist
// (die Internet-Probe laeuft nur waehrend der Portal-Anmeldung, und dann ist die Sperre nie aktiv).
void AddGuardRules(FilterAdder& fa, FWP_BYTE_BLOB* wgId, FWP_BYTE_BLOB* systemSd, UINT64* luid, DnsServers& dns) {
    // 1. Loopback (15)
    AddLoopback(fa);
    // 2. wireguard.exe als Tunneldienst (SYSTEM), alle Protokolle und Richtungen (14): Handshake und Daten zum Endpunkt
    {
        FWPM_FILTER_CONDITION0 c[2] = { CondBlob(kCondAppId, wgId), CondSd(kCondUserId, systemSd) };
        fa.AddAll4(c, 2, kWeightApp, FWP_ACTION_PERMIT);
    }
    // 3. Alles ueber den laufenden Tunnel-Adapter (14)
    if (luid) {
        FWPM_FILTER_CONDITION0 c = CondU64(kCondLocalIf, luid);
        fa.AddAll4(&c, 1, kWeightApp, FWP_ACTION_PERMIT);
    }
    // 4.-6. DHCP, DNS zu den DNS-Servern des Netzes, IPv6-Nachbarerkennung (12)
    AddInfra(fa, dns);
    // 7. Alles andere sperren (0)
    fa.AddAll4(nullptr, 0, kWeightBlock, FWP_ACTION_BLOCK);
}

void GuardClose(HANDLE& engine) {
    if (engine) {
        FwpmEngineClose0(engine);   // dynamische Sitzung: alle ihre Filter sind weg
        engine = nullptr;
    }
}

} // namespace

DWORD GuardFwApply(const wchar_t* wgExe, UINT64 tunnelLuid) {
    if (g_engine) {   // Portal-Anmeldung hat Vorrang: nie beide Filtersaetze zugleich
        GuardClose(g_guardEngine);
        return ERROR_BUSY;
    }
    GuardSig sig;
    ZeroMemory(&sig, sizeof sig);
    CollectDnsServers(sig.dns);
    sig.luid = tunnelLuid;
    if (g_guardEngine && memcmp(&sig, &g_guardSig, sizeof sig) == 0) return NO_ERROR;   // unveraendert

    // Ohne Freigabe fuer wireguard.exe kaeme kein Tunnel zustande: dann lieber keine Sperre.
    if (!wgExe || !wgExe[0] || !FileExists(wgExe)) {
        GuardClose(g_guardEngine);
        return ERROR_FILE_NOT_FOUND;
    }
    FWP_BYTE_BLOB* wgId = nullptr;
    UserSd systemSd;
    ZeroMemory(&systemSd, sizeof systemSd);
    DWORD e = FwpmGetAppIdFromFileName0(wgExe, &wgId);
    if (e == NO_ERROR) e = MakeUserSd(kSystemOnlySddl, systemSd);

    const int slot = g_guardEngine ? 1 - g_guardSlot : 0;
    HANDLE engine = nullptr;
    if (e == NO_ERROR) {
        FWPM_SESSION0 session;
        ZeroMemory(&session, sizeof session);
        session.displayData.name = const_cast<wchar_t*>(L"WG-AutoSwitch leak protection");
        session.flags = kSessionDynamic;          // Prozessende/Handle zu -> alle Objekte weg
        session.txnWaitTimeoutInMSec = 10000;
        e = FwpmEngineOpen0(nullptr, kAuthnWinNt, nullptr, &session, &engine);
        if (e != NO_ERROR) engine = nullptr;
    }
    if (e == NO_ERROR) e = FwpmTransactionBegin0(engine, 0);
    if (e == NO_ERROR) {
        FWPM_SUBLAYER0 sl;
        ZeroMemory(&sl, sizeof sl);
        sl.subLayerKey = kGuardSubLayer[slot];
        sl.displayData.name = const_cast<wchar_t*>(L"WG-AutoSwitch leak protection");
        sl.weight = 0xFFFF;
        e = FwpmSubLayerAdd0(engine, &sl, nullptr);
        FilterAdder fa = { engine, e, &kGuardSubLayer[slot], L"WG-AutoSwitch leak protection" };
        UINT64 luid = tunnelLuid;
        if (e == NO_ERROR) AddGuardRules(fa, wgId, &systemSd.blob, luid ? &luid : nullptr, sig.dns);
        e = fa.err;
        if (e == NO_ERROR) e = FwpmTransactionCommit0(engine);
        if (e != NO_ERROR) FwpmTransactionAbort0(engine);
    }
    if (wgId) FwpmFreeMemory0(reinterpret_cast<void**>(&wgId));
    FreeUserSd(systemSd);
    if (e != NO_ERROR) {
        // Fehler: kein Satz bleibt aktiv, auch der alte nicht (er passt nicht mehr zum Zustand und koennte
        // den Tunnel selbst sperren). Der Aufrufer protokolliert und schaltet ohne Schutz weiter.
        GuardClose(engine);
        GuardClose(g_guardEngine);
        return e;
    }
    // Erst der neue Satz, dann den alten schliessen: keine Luecke.
    GuardClose(g_guardEngine);
    g_guardEngine = engine;
    g_guardSlot = slot;
    g_guardSig = sig;
    return NO_ERROR;
}

void GuardFwStop() { GuardClose(g_guardEngine); }

bool GuardFwActive() { return g_guardEngine != nullptr; }

bool PortalProbeInternet() {
    HINTERNET s = WinHttpOpen(L"WG-AutoSwitch", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) return false;
    // Kurz: laeuft alle 5 s im Dienst-Thread und haelt ihn so lange auf (hoechstens ~4 s statt ~8 s). Antwortet das
    // Netz langsamer, folgt die naechste Probe; das Zeitlimit der Anmeldung beendet sie ohnehin.
    WinHttpSetTimeouts(s, 1000, 1000, 1000, 1000);
    HINTERNET c = WinHttpConnect(s, L"www.msftconnecttest.com", INTERNET_DEFAULT_HTTP_PORT, 0);
    HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", L"/connecttest.txt", nullptr, WINHTTP_NO_REFERER,
                                         WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_REFRESH)
                    : nullptr;
    bool ok = false;
    if (r) {
        DWORD feat = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_KEEP_ALIVE;
        WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &feat, sizeof feat);
        DWORD status = 0, sz = sizeof status;
        if (WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            WinHttpReceiveResponse(r, nullptr) &&
            WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                                &status, &sz, WINHTTP_NO_HEADER_INDEX) &&
            status == 200) {
            static const char kExpect[] = "Microsoft Connect Test";
            char body[64];
            DWORD total = 0;
            bool readOk = true;
            for (;;) {
                DWORD got = 0;
                if (total == sizeof body) { readOk = false; break; }   // laenger als erwartet
                if (!WinHttpReadData(r, body + total, static_cast<DWORD>(sizeof body) - total, &got)) { readOk = false; break; }
                if (got == 0) break;
                total += got;
            }
            ok = readOk && total == sizeof kExpect - 1 && memcmp(body, kExpect, total) == 0;
        }
        WinHttpCloseHandle(r);
    }
    if (c) WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    return ok;
}

DWORD PortalFwGrantService(const wchar_t* svcSid, bool grant) {
    PSID sid = nullptr;
    if (!svcSid || !ConvertStringSidToSidW(svcSid, &sid)) return ERROR_INVALID_SID;
    FWPM_SESSION0 session;
    ZeroMemory(&session, sizeof session);
    session.displayData.name = const_cast<wchar_t*>(L"WG-AutoSwitch setup");
    HANDLE engine = nullptr;
    DWORD e = FwpmEngineOpen0(nullptr, kAuthnWinNt, nullptr, &session, &engine);
    if (e == NO_ERROR) {
        // Engine: oeffnen, Transaktion, eigene Objekte anlegen und verknuepfen; vererbt auf die Container
        // (Unterschichten, Filter). Nichts lesen, nichts loeschen.
        PSID owner = nullptr, group = nullptr;
        PACL dacl = nullptr, sacl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        e = FwpmEngineGetSecurityInfo0(engine, DACL_SECURITY_INFORMATION, &owner, &group, &dacl, &sacl, &sd);
        if (e == NO_ERROR) {
            PACL newDacl = nullptr;
            e = MergeAce(dacl, sid, kServiceWfpRights, SUB_CONTAINERS_AND_OBJECTS_INHERIT, grant, &newDacl);
            if (e == NO_ERROR) {
                e = FwpmEngineSetSecurityInfo0(engine, DACL_SECURITY_INFORMATION, nullptr, nullptr, newDacl, nullptr);
                LocalFree(newDacl);
            }
            FwpmFreeMemory0(&sd);
        }
        // Die vier Schichten zusaetzlich direkt: Filter verlangen ADD_LINK auf ihrer Schicht. Ob die
        // Schichten das Engine-Recht erben, ist nicht dokumentiert - doppelt schadet nicht.
        const GUID* layers[4] = { &kLayerConnectV4, &kLayerAcceptV4, &kLayerConnectV6, &kLayerAcceptV6 };
        for (const GUID* layer : layers) {
            if (e != NO_ERROR) break;
            owner = group = nullptr;
            dacl = sacl = nullptr;
            sd = nullptr;
            e = FwpmLayerGetSecurityInfoByKey0(engine, layer, DACL_SECURITY_INFORMATION, &owner, &group, &dacl, &sacl, &sd);
            if (e != NO_ERROR) break;
            PACL newDacl = nullptr;
            e = MergeAce(dacl, sid, kLayerRights, NO_INHERITANCE, grant, &newDacl);
            if (e == NO_ERROR) {
                e = FwpmLayerSetSecurityInfoByKey0(engine, layer, DACL_SECURITY_INFORMATION, nullptr, nullptr, newDacl, nullptr);
                LocalFree(newDacl);
            }
            FwpmFreeMemory0(&sd);
        }
        FwpmEngineClose0(engine);
    }
    LocalFree(sid);
    return e;
}

} // namespace wgas
