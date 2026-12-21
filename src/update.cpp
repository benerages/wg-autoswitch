// update.cpp - Update-Pruefung und -Download (siehe update.h).
// Abhaengigkeiten: winhttp (HTTPS), bcrypt ueber common.cpp (Signatur und Pruefsumme).
#include "update.h"
#include <winhttp.h>

#pragma comment(lib, "winhttp.lib")

namespace wgas {

namespace {

constexpr DWORD kMaxApiBytes = 512 * 1024;
constexpr DWORD kMaxPkgBytes = 32 * 1024 * 1024;   // MSI-Paket

HANDLE g_cancelEv = nullptr;   // siehe SetUpdateCancelEvent

bool Cancelled() { return g_cancelEv && WaitForSingleObject(g_cancelEv, 0) == WAIT_OBJECT_0; }

// ---------------------------------------------------------------- HTTPS-Abruf

// Nur HTTPS und nur GitHub-Hosts. Weiterleitungen (zu den GitHub-Downloadservern) folgt
// WinHTTP selbst; von HTTPS zu HTTP leitet es standardmaessig nicht weiter.
bool AllowedHost(const wchar_t* host) {
    return StrIEq(host, L"api.github.com") || StrIEq(host, L"github.com");
}

DWORD HttpGet(const wchar_t* url, DWORD maxBytes, BYTE** data, DWORD* size) {
    *data = nullptr;
    *size = 0;
    if (Cancelled()) return ERROR_CANCELLED;
    wchar_t host[256], path[2048];
    URL_COMPONENTS uc;
    ZeroMemory(&uc, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = host;
    uc.dwHostNameLength = static_cast<DWORD>(_countof(host));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = static_cast<DWORD>(_countof(path));
    if (!WinHttpCrackUrl(url, 0, 0, &uc)) return GetLastError();
    if (uc.nScheme != INTERNET_SCHEME_HTTPS || !AllowedHost(host)) return ERROR_ACCESS_DENIED;

    wchar_t agent[64];
    FormatBuf(agent, _countof(agent), L"WG-AutoSwitch/%ls", WGAS_VERSION_WSTR);
    HINTERNET session = WinHttpOpen(agent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return GetLastError();
    WinHttpSetTimeouts(session, 10000, 10000, 15000, 30000);
    DWORD err = NO_ERROR;
    HINTERNET conn = WinHttpConnect(session, host, uc.nPort, 0);
    HINTERNET req = conn ? WinHttpOpenRequest(conn, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                              WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE)
                         : nullptr;
    if (!req) err = GetLastError();
    const wchar_t* hdr = StrIEq(host, L"api.github.com") ? L"Accept: application/vnd.github+json\r\n" : WINHTTP_NO_ADDITIONAL_HEADERS;
    const DWORD hdrLen = hdr ? static_cast<DWORD>(-1L) : 0;
    if (!err && !WinHttpSendRequest(req, hdr, hdrLen, WINHTTP_NO_REQUEST_DATA, 0, 0, 0))
        err = GetLastError();
    if (!err && !WinHttpReceiveResponse(req, nullptr)) err = GetLastError();
    DWORD status = 0, len = sizeof status;
    if (!err && !WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                                     &status, &len, WINHTTP_NO_HEADER_INDEX))
        err = GetLastError();
    if (!err && status != 200) err = 0xE0020000u | (status & 0xFFFFu);   // HTTP-Status im Fehlercode

    HANDLE heap = GetProcessHeap();
    BYTE* buf = nullptr;
    DWORD used = 0, cap = 0;
    while (!err) {
        if (Cancelled()) { err = ERROR_CANCELLED; break; }
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(req, &avail)) { err = GetLastError(); break; }
        if (!avail) break;
        if (avail > maxBytes - used) { err = ERROR_FILE_TOO_LARGE; break; }
        if (used + avail + 1 > cap) {
            const DWORD need = used + avail + 1;
            cap = (need > (maxBytes + 1) / 2) ? (maxBytes + 1) : need * 2;
            BYTE* nb = static_cast<BYTE*>(buf ? HeapReAlloc(heap, 0, buf, cap) : HeapAlloc(heap, 0, cap));
            if (!nb) { err = ERROR_NOT_ENOUGH_MEMORY; break; }
            buf = nb;
        }
        DWORD got = 0;
        if (!WinHttpReadData(req, buf + used, avail, &got)) { err = GetLastError(); break; }
        if (!got) break;
        used += got;
    }
    if (req) WinHttpCloseHandle(req);
    if (conn) WinHttpCloseHandle(conn);
    WinHttpCloseHandle(session);
    if (err) {
        if (buf) HeapFree(heap, 0, buf);
        return err;
    }
    if (!buf) { buf = static_cast<BYTE*>(HeapAlloc(heap, 0, 1)); if (!buf) return ERROR_NOT_ENOUGH_MEMORY; }
    buf[used] = 0;   // fuer Textauswertung
    *data = buf;
    *size = used;
    return NO_ERROR;
}

DWORD WriteFileAll(const wchar_t* path, const BYTE* data, DWORD size) {
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD w = 0;
    const BOOL ok = WriteFile(f, data, size, &w, nullptr) && w == size;
    const DWORD e = ok ? NO_ERROR : (GetLastError() ? GetLastError() : ERROR_WRITE_FAULT);
    CloseHandle(f);
    return e;
}

void DeleteDirRecursive(const wchar_t* dir) {
    wchar_t pattern[MAX_PATH];
    if (!FormatExact(pattern, _countof(pattern), L"%ls\\*", dir)) return;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(pattern, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (StrEq(fd.cFileName, L".") || StrEq(fd.cFileName, L"..")) continue;
            wchar_t child[MAX_PATH];
            if (!FormatExact(child, _countof(child), L"%ls\\%ls", dir, fd.cFileName)) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                RemoveDirectoryW(child);
                DeleteFileW(child);
            } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                DeleteDirRecursive(child);
            } else {
                DeleteFileW(child);
            }
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    RemoveDirectoryW(dir);
}

} // namespace

// Liest ein Release-Objekt (Top-Level-Felder tag_name, html_url, body sowie assets[].browser_download_url):
// wgas-core (rust/wgas-core/src/update.rs). Nur Projektadressen .../<repo>/releases/download/<tag>/<datei>.
void ParseReleaseJson(const char* js, size_t len, const wchar_t* arch, UpdateInfo& u) {
    wgas_parse_release_json(reinterpret_cast<const unsigned char*>(js), js ? len : 0, arch, WGAS_REPO_WSTR, &u);
}

void SetUpdateCancelEvent(HANDLE ev) { g_cancelEv = ev; }

bool IsProjectUrl(const wchar_t* url) {
    wchar_t prefix[160];
    FormatBuf(prefix, _countof(prefix), L"https://github.com/%ls/", WGAS_REPO_WSTR);
    return StartsWithI(url, prefix);
}

void CleanupUpdateDir(const wchar_t* dir) {
    if (!dir || !dir[0]) return;
    DeleteDirRecursive(dir);
}

DWORD CheckLatest(UpdateInfo& u) {
    ZeroBytes(&u, sizeof u);
    wchar_t url[256];
    FormatBuf(url, _countof(url), L"https://api.github.com/repos/%ls/releases/latest", WGAS_REPO_WSTR);
    BYTE* data = nullptr;
    DWORD size = 0;
    const DWORD e = HttpGet(url, kMaxApiBytes, &data, &size);
    if (e) return e;
    const char* js = reinterpret_cast<const char*>(data);

    ParseReleaseJson(js, size, NativeArch(), u);
    if (!IsProjectUrl(u.pageUrl)) u.pageUrl[0] = 0;
    HeapFree(GetProcessHeap(), 0, data);

    if (!ParseVersion(u.tag, u.version)) return ERROR_INVALID_DATA;
    unsigned cur[3];
    CurrentVersion(cur);
    u.available = CompareVersion(u.version, cur) > 0;
    return NO_ERROR;
}

DWORD DownloadUpdate(const UpdateInfo& u, wchar_t* dir, size_t dirCap, wchar_t* msg, size_t msgCap) {
    if (msgCap) msg[0] = 0;
    if (dirCap) dir[0] = 0;
    unsigned pkgVer[3];
    if (!u.pkgUrl[0] || !u.sumsUrl[0] || !ParseMsiPackageName(u.pkgName, NativeArch(), pkgVer)) {
        FormatBuf(msg, msgCap, T(L"Das Release enthält kein Paket für diese Architektur (%ls)."), NativeArch());
        return ERROR_FILE_NOT_FOUND;
    }
    if (!u.sigUrl[0]) return kUpdateUnsigned;   // Release ohne Signatur (z. B. aelter als 1.7.0)
    if (CompareVersion(pkgVer, u.version) != 0) {
        FormatBuf(msg, msgCap, L"%ls", T(L"Das Update-Paket passt nicht zu dieser Anwendung oder Architektur."));
        return ERROR_INVALID_DATA;
    }
    // Eindeutiger Arbeitsordner im Benutzer-Temp (nur fuer Benutzer, SYSTEM und Admins zugaenglich).
    wchar_t temp[MAX_PATH], base[MAX_PATH], pkg[MAX_PATH], sumsPath[MAX_PATH], sigPath[MAX_PATH];
    const DWORD tn = GetTempPathW(MAX_PATH, temp);
    if (!tn || tn >= MAX_PATH) return tn ? ERROR_FILENAME_EXCED_RANGE : GetLastError();
    if (!FormatExact(base, _countof(base), L"%lswgas-update-%u.%u.%u-%lu-%llu", temp, u.version[0], u.version[1],
                     u.version[2], GetCurrentProcessId(), GetTickCount64()) ||
        !FormatExact(pkg, _countof(pkg), L"%ls\\%ls", base, u.pkgName) ||
        !FormatExact(sumsPath, _countof(sumsPath), L"%ls\\%ls", base, kSumsName) ||
        !FormatExact(sigPath, _countof(sigPath), L"%ls\\%ls", base, kSigName)) {
        FormatBuf(msg, msgCap, T(L"Download fehlgeschlagen (Fehler %lu)."), static_cast<unsigned long>(ERROR_FILENAME_EXCED_RANGE));
        return ERROR_FILENAME_EXCED_RANGE;
    }
    if (!CreateDirectoryW(base, nullptr)) {
        const DWORD ce = GetLastError();
        FormatBuf(msg, msgCap, T(L"Download fehlgeschlagen (Fehler %lu)."), ce);
        return ce;
    }

    // 1. Pruefsummen, Signatur und Paket laden
    HANDLE heap = GetProcessHeap();
    BYTE* sums = nullptr;
    BYTE* sig = nullptr;
    BYTE* data = nullptr;
    DWORD sumsSize = 0, sigSize = 0, size = 0;
    DWORD e = HttpGet(u.sumsUrl, kMaxSumsBytes, &sums, &sumsSize);
    if (!e) e = HttpGet(u.sigUrl, 1024, &sig, &sigSize);
    // 2. Signatur von SHA256SUMS.txt mit dem eingebauten Release-Schluessel - vor dem grossen Download.
    const bool sigOk = !e && VerifyReleaseSignature(sums, sumsSize, sig, sigSize);
    if (!e && sigOk) e = HttpGet(u.pkgUrl, kMaxPkgBytes, &data, &size);
    if (!e && sigOk) e = WriteFileAll(pkg, data, size);
    if (!e && sigOk) e = WriteFileAll(sumsPath, sums, sumsSize);
    if (!e && sigOk) e = WriteFileAll(sigPath, sig, sigSize);
    if (!e && Cancelled()) e = ERROR_CANCELLED;
    wchar_t wantW[80] = L"";
    const bool foundHash = !e && sigOk && ParseSha256Sums(reinterpret_cast<const char*>(sums), u.pkgName, wantW, _countof(wantW));
    if (data) HeapFree(heap, 0, data);
    if (sums) HeapFree(heap, 0, sums);
    if (sig) HeapFree(heap, 0, sig);
    if (e) {
        DeleteDirRecursive(base);
        return e;   // msg bleibt leer: die Oberflaeche erklaert den Fehlercode (Rate-Limit, offline ...)
    }
    if (!sigOk) {
        DeleteDirRecursive(base);
        return kUpdateUnsigned;
    }

    // 3. SHA-256 des Pakets gegen die Zeile "<hash>  <pkgName>" in der signierten SHA256SUMS.txt.
    //    Der Admin-Prozess (wgas update) prueft beides spaeter in einem geschuetzten Ordner erneut.
    wchar_t actual[80];
    if (!foundHash || !Sha256File(pkg, actual, _countof(actual)) || !StrIEq(actual, wantW)) {
        DeleteDirRecursive(base);
        FormatBuf(msg, msgCap, L"%ls", T(L"SHA-256-Prüfsumme stimmt nicht überein."));
        return ERROR_INVALID_DATA;
    }
    if (!FormatExact(dir, dirCap, L"%ls", base)) {
        DeleteDirRecursive(base);
        return ERROR_FILENAME_EXCED_RANGE;
    }
    return NO_ERROR;
}

} // namespace wgas
