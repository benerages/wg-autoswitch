// update.cpp - Update-Pruefung und -Download (siehe update.h).
// Abhaengigkeiten: winhttp (HTTPS), bcrypt/wintrust ueber common.cpp; tar.exe ist Teil von Windows 10/11.
#include "update.h"
#include <winhttp.h>

#pragma comment(lib, "winhttp.lib")

namespace wgas {

namespace {

constexpr DWORD kMaxApiBytes = 512 * 1024;
constexpr DWORD kMaxZipBytes = 8 * 1024 * 1024;

HANDLE g_cancelEv = nullptr;   // siehe SetUpdateCancelEvent

bool Cancelled() { return g_cancelEv && WaitForSingleObject(g_cancelEv, 0) == WAIT_OBJECT_0; }

// Startet exe verborgen und wartet hoechstens timeoutMs; bricht ab (Prozess beenden), wenn das
// Abbruch-Ereignis gesetzt wird. Rueckgabe: Exitcode, ERROR_TIMEOUT, ERROR_CANCELLED oder Startfehler.
DWORD RunCancellable(const wchar_t* exe, wchar_t* cmd, DWORD timeoutMs) {
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(exe, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return GetLastError();
    CloseHandle(pi.hThread);
    const HANDLE waits[2] = { pi.hProcess, g_cancelEv };
    const DWORD r = WaitForMultipleObjects(g_cancelEv ? 2u : 1u, waits, FALSE, timeoutMs);
    DWORD code = ERROR_TIMEOUT;
    if (r == WAIT_OBJECT_0) {
        if (!GetExitCodeProcess(pi.hProcess, &code)) code = GetLastError();
    } else {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        code = r == WAIT_OBJECT_0 + 1 ? ERROR_CANCELLED : ERROR_TIMEOUT;
    }
    CloseHandle(pi.hProcess);
    return code;
}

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

// ---------------------------------------------------------------- strukturierte JSON-Auswertung
// Parst Zeichenketten und Klammerungstiefe korrekt, sodass Texte in "body" oder verschachtelte
// Objekte (z. B. author.html_url) keine Schluessel vortaeuschen koennen.

void AppendUtf8(char* out, size_t cap, size_t& o, unsigned cp) {
    if (cp == 0) cp = '?';
    if (cp < 0x80) {
        if (o + 1 < cap) out[o++] = static_cast<char>(cp);
    } else if (cp < 0x800) {
        if (o + 2 < cap) {
            out[o++] = static_cast<char>(0xC0 | (cp >> 6));
            out[o++] = static_cast<char>(0x80 | (cp & 0x3F));
        }
    } else if (cp < 0x10000) {
        if (o + 3 < cap) {
            out[o++] = static_cast<char>(0xE0 | (cp >> 12));
            out[o++] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out[o++] = static_cast<char>(0x80 | (cp & 0x3F));
        }
    } else if (cp <= 0x10FFFF) {
        if (o + 4 < cap) {
            out[o++] = static_cast<char>(0xF0 | (cp >> 18));
            out[o++] = static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out[o++] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out[o++] = static_cast<char>(0x80 | (cp & 0x3F));
        }
    }
}

int JsonHex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool ReadHex4(const char* js, size_t len, size_t& p, unsigned& out) {
    if (p + 4 > len) return false;
    unsigned cp = 0;
    for (int k = 0; k < 4; ++k) {
        const int v = JsonHex(js[p + static_cast<size_t>(k)]);
        if (v < 0) return false;
        cp = cp * 16 + static_cast<unsigned>(v);
    }
    p += 4;
    out = cp;
    return true;
}

void SkipWs(const char* js, size_t len, size_t& p) {
    while (p < len && (js[p] == ' ' || js[p] == '\t' || js[p] == '\r' || js[p] == '\n')) ++p;
}

// Liest einen JSON-String ab js[p] == '"' in out (UTF-8). Setzt p hinter das schliessende '"'.
bool ReadJsonRawString(const char* js, size_t len, size_t& p, char* out, size_t outCap) {
    if (p >= len || js[p] != '"') return false;
    ++p;
    size_t o = 0;
    while (p < len && js[p] != '"') {
        char c = js[p++];
        if (c == '\\' && p < len) {
            const char e = js[p++];
            switch (e) {
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'b': case 'f': c = ' '; break;
            case 'u': {
                unsigned cp = 0;
                if (!ReadHex4(js, len, p, cp)) {
                    cp = '?';
                } else if (cp >= 0xD800 && cp <= 0xDBFF && p + 6 <= len && js[p] == '\\' && js[p + 1] == 'u') {
                    size_t p2 = p + 2;
                    unsigned lo = 0;
                    if (ReadHex4(js, len, p2, lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                        p = p2;
                        cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                    } else {
                        cp = '?';
                    }
                } else if (cp >= 0xD800 && cp <= 0xDFFF) {
                    cp = '?';
                }
                if (out) AppendUtf8(out, outCap, o, cp);
                continue;
            }
            default: c = e; break;
            }
        }
        if (c == 0) c = '?';
        if (out && o + 1 < outCap) out[o++] = c;
    }
    if (out && outCap) out[o] = 0;
    if (p >= len) return false;
    ++p;   // schliessendes '"'
    return true;
}

// Dekodiert einen UTF-8-String nach UTF-16 und kuerzt sauber auf cap - 1 statt bei Ueberlauf zu leeren.
void Utf8ToWideTrunc(const char* src, wchar_t* out, size_t cap) {
    if (!cap) return;
    out[0] = 0;
    const int need = MultiByteToWideChar(CP_UTF8, 0, src, -1, nullptr, 0);
    if (need <= 0) return;
    if (static_cast<size_t>(need) <= cap) {
        if (MultiByteToWideChar(CP_UTF8, 0, src, -1, out, static_cast<int>(cap)) <= 0) out[0] = 0;
        out[cap - 1] = 0;
        return;
    }
    HANDLE heap = GetProcessHeap();
    wchar_t* full = static_cast<wchar_t*>(HeapAlloc(heap, 0, static_cast<size_t>(need) * sizeof(wchar_t)));
    if (!full) return;
    if (MultiByteToWideChar(CP_UTF8, 0, src, -1, full, need) > 0)
        StrCopy(out, cap, full);
    HeapFree(heap, 0, full);
}

// Ueberspringt einen beliebigen JSON-Wert (String, Objekt, Array, Zahl, Literal).
void SkipJsonValue(const char* js, size_t len, size_t& p) {
    SkipWs(js, len, p);
    if (p >= len) return;
    if (js[p] == '"') { ReadJsonRawString(js, len, p, nullptr, 0); return; }
    if (js[p] == '{' || js[p] == '[') {
        int depth = 0;
        while (p < len) {
            const char c = js[p];
            if (c == '"') { ReadJsonRawString(js, len, p, nullptr, 0); continue; }
            if (c == '{' || c == '[') ++depth;
            else if (c == '}' || c == ']') { if (--depth <= 0) { ++p; return; } }
            ++p;
        }
        return;
    }
    while (p < len && js[p] != ',' && js[p] != '}' && js[p] != ']' &&
           js[p] != ' ' && js[p] != '\t' && js[p] != '\r' && js[p] != '\n')
        ++p;
}

bool EndsWithI(const wchar_t* s, const wchar_t* suffix) {
    const int a = StrLen(s), b = StrLen(suffix);
    return a >= b && StrIEq(s + a - b, suffix);
}

// Dateiname eines Release-Assets: nur [A-Za-z0-9._-], kein "..", kein fuehrender/abschliessender Punkt.
bool IsSafeAssetName(const wchar_t* s) {
    int n = 0;
    for (; s[n]; ++n) {
        const wchar_t c = s[n];
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                        (c >= L'0' && c <= L'9') || c == L'.' || c == L'_' || c == L'-';
        if (!ok || n >= 127) return false;
        if (c == L'.' && n > 0 && s[n - 1] == L'.') return false;
    }
    return n > 0 && s[0] != L'.' && s[n - 1] != L'.';
}

// Release-Tag als einzelnes Pfadsegment: [A-Za-z0-9._+-], nicht leer, kein ".." und nicht nur "." -
// damit sind "/", "\\", "%" (kodierte Punkte/Schraegstriche), "?" und "#" ausgeschlossen.
bool IsSafeTagSegment(const wchar_t* s, size_t n) {
    if (n == 0 || n > 64 || s[0] == L'.') return false;
    for (size_t i = 0; i < n; ++i) {
        const wchar_t c = s[i];
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') ||
                        c == L'.' || c == L'_' || c == L'-' || c == L'+';
        if (!ok) return false;
        if (c == L'.' && i > 0 && s[i - 1] == L'.') return false;
    }
    return true;
}

// Prueft, dass url genau "https://github.com/<repo>/releases/download/<tag>/<datei>" ist
// (prefix = alles bis einschliesslich "download/"), mit genau einem Tag-Segment und einem sicheren
// Dateinamen. Rueckgabe: Zeiger auf den Dateinamen in url oder nullptr.
const wchar_t* AssetFileName(const wchar_t* url, const wchar_t* prefix) {
    if (!StartsWithI(url, prefix)) return nullptr;
    const wchar_t* rest = url + StrLen(prefix);
    const wchar_t* slash = wcschr(rest, L'/');
    if (!slash || !IsSafeTagSegment(rest, static_cast<size_t>(slash - rest))) return nullptr;
    const wchar_t* fname = slash + 1;
    return IsSafeAssetName(fname) ? fname : nullptr;   // kein weiteres "/", "\\", "%", "?" oder ".."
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

// Liest ein Release-Objekt (Top-Level-Felder tag_name, html_url, body sowie assets[].browser_download_url).
void ParseReleaseJson(const char* js, size_t len, const wchar_t* arch, UpdateInfo& u) {
    HANDLE heap = GetProcessHeap();
    constexpr size_t kTmpCap = 16384;
    char* tmp = static_cast<char*>(HeapAlloc(heap, 0, kTmpCap));
    if (!tmp) return;

    wchar_t archSuffix[32], prefix[200];
    FormatBuf(archSuffix, _countof(archSuffix), L"-windows-%ls.zip", arch);
    FormatBuf(prefix, _countof(prefix), L"https://github.com/%ls/releases/download/", WGAS_REPO_WSTR);

    size_t p = 0;
    SkipWs(js, len, p);
    if (p < len && js[p] == '{') {
        ++p;
        while (p < len) {
            SkipWs(js, len, p);
            if (p >= len || js[p] == '}') break;
            if (js[p] == ',') { ++p; continue; }
            char key[64];
            if (!ReadJsonRawString(js, len, p, key, sizeof key)) break;
            SkipWs(js, len, p);
            if (p >= len || js[p] != ':') break;
            ++p;
            SkipWs(js, len, p);

            if (p < len && js[p] == '"' &&
                (strcmp(key, "tag_name") == 0 || strcmp(key, "html_url") == 0 || strcmp(key, "body") == 0)) {
                if (ReadJsonRawString(js, len, p, tmp, kTmpCap)) {
                    if (strcmp(key, "tag_name") == 0) Utf8ToWideTrunc(tmp, u.tag, _countof(u.tag));
                    else if (strcmp(key, "html_url") == 0) Utf8ToWideTrunc(tmp, u.pageUrl, _countof(u.pageUrl));
                    else Utf8ToWideTrunc(tmp, u.notes, _countof(u.notes));
                }
            } else if (p < len && js[p] == '[' && strcmp(key, "assets") == 0) {
                ++p;
                while (p < len) {
                    SkipWs(js, len, p);
                    if (p >= len || js[p] == ']') { if (p < len) ++p; break; }
                    if (js[p] == ',') { ++p; continue; }
                    if (js[p] != '{') { SkipJsonValue(js, len, p); continue; }
                    ++p;
                    while (p < len) {
                        SkipWs(js, len, p);
                        if (p >= len || js[p] == '}') { if (p < len) ++p; break; }
                        if (js[p] == ',') { ++p; continue; }
                        char akey[64];
                        if (!ReadJsonRawString(js, len, p, akey, sizeof akey)) break;
                        SkipWs(js, len, p);
                        if (p >= len || js[p] != ':') break;
                        ++p;
                        SkipWs(js, len, p);
                        if (p < len && js[p] == '"' && strcmp(akey, "browser_download_url") == 0) {
                            if (ReadJsonRawString(js, len, p, tmp, kTmpCap)) {
                                wchar_t asset[512];
                                Utf8ToWideTrunc(tmp, asset, _countof(asset));
                                // Nur exakt .../releases/download/<tag>/<datei>; Pfadtricks wie "/../",
                                // kodierte Zeichen (%2e, %2f, %5c) oder weitere Segmente werden verworfen.
                                const wchar_t* fname = AssetFileName(asset, prefix);
                                if (fname && EndsWithI(fname, archSuffix)) {
                                    StrCopy(u.zipUrl, _countof(u.zipUrl), asset);
                                    StrCopy(u.zipName, _countof(u.zipName), fname);
                                } else if (fname && StrIEq(fname, L"SHA256SUMS.txt")) {
                                    StrCopy(u.sumsUrl, _countof(u.sumsUrl), asset);
                                }
                            }
                        } else {
                            SkipJsonValue(js, len, p);
                        }
                    }
                }
            } else {
                SkipJsonValue(js, len, p);
            }
        }
    }
    HeapFree(heap, 0, tmp);
}

bool ParseSha256Sums(const char* text, const wchar_t* fileName, wchar_t* hexOut, size_t hexCap) {
    if (!text || !fileName || !hexOut || hexCap < 65) return false;
    hexOut[0] = 0;
    // Optionales UTF-8-BOM am Dateianfang ueberspringen
    const unsigned char* u = reinterpret_cast<const unsigned char*>(text);
    if (u[0] == 0xEF && u[1] == 0xBB && u[2] == 0xBF) text += 3;

    char nameA[128] = "";
    WideCharToMultiByte(CP_UTF8, 0, fileName, -1, nameA, sizeof nameA, nullptr, nullptr);
    const size_t nameLen = strlen(nameA);
    if (!nameLen) return false;

    for (const char* line = text; *line;) {
        const char* end = line;
        while (*end && *end != '\n') ++end;
        const char* sp = line;
        while (sp < end && *sp != ' ' && *sp != '\t') ++sp;
        const char* name = sp;
        while (name < end && (*name == ' ' || *name == '\t')) ++name;
        if (name < end && *name == '*') ++name;   // sha256sum-Binaermodus
        size_t nl = static_cast<size_t>(end - name);
        while (nl && (name[nl - 1] == '\r' || name[nl - 1] == ' ')) --nl;
        if (sp - line == 64 && nl == nameLen && memcmp(name, nameA, nl) == 0) {
            bool allHex = true;
            for (int i = 0; i < 64; ++i) {
                if (JsonHex(line[i]) < 0) { allHex = false; break; }
                hexOut[i] = static_cast<wchar_t>(line[i]);
            }
            if (allHex) {
                hexOut[64] = 0;
                return true;
            }
            hexOut[0] = 0;
        }
        line = *end ? end + 1 : end;
    }
    return false;
}

void SetUpdateCancelEvent(HANDLE ev) { g_cancelEv = ev; }

bool IsProjectUrl(const wchar_t* url) {
    wchar_t prefix[160];
    FormatBuf(prefix, _countof(prefix), L"https://github.com/%ls/", WGAS_REPO_WSTR);
    return StartsWithI(url, prefix);
}

void CleanupUpdateDir(const wchar_t* pkgDir) {
    if (!pkgDir || !pkgDir[0]) return;
    wchar_t base[MAX_PATH];
    StrCopy(base, _countof(base), pkgDir);
    wchar_t* slash = wcsrchr(base, L'\\');
    if (slash && StrIEq(slash + 1, L"pkg")) *slash = 0;
    DeleteDirRecursive(base);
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

DWORD DownloadUpdate(const UpdateInfo& u, wchar_t* dir, size_t dirCap, wchar_t* msg, size_t msgCap,
                     wchar_t* signer, size_t signerCap) {
    if (msgCap) msg[0] = 0;
    if (dirCap) dir[0] = 0;
    if (signerCap) signer[0] = 0;
    if (!u.zipUrl[0] || !u.sumsUrl[0] || !IsSafeAssetName(u.zipName)) {
        FormatBuf(msg, msgCap, T(L"Das Release enthält kein Paket für diese Architektur (%ls)."), NativeArch());
        return ERROR_FILE_NOT_FOUND;
    }
    // Eindeutiger Arbeitsordner im Benutzer-Temp (nur fuer Benutzer, SYSTEM und Admins zugaenglich).
    wchar_t temp[MAX_PATH], base[MAX_PATH], zip[MAX_PATH], pkg[MAX_PATH];
    const DWORD tn = GetTempPathW(MAX_PATH, temp);
    if (!tn || tn >= MAX_PATH) return tn ? ERROR_FILENAME_EXCED_RANGE : GetLastError();
    if (!FormatExact(base, _countof(base), L"%lswgas-update-%u.%u.%u-%lu-%llu", temp, u.version[0], u.version[1],
                     u.version[2], GetCurrentProcessId(), GetTickCount64()) ||
        !FormatExact(zip, _countof(zip), L"%ls\\%ls", base, u.zipName) ||
        !FormatExact(pkg, _countof(pkg), L"%ls\\pkg", base)) {
        FormatBuf(msg, msgCap, T(L"Download fehlgeschlagen (Fehler %lu)."), static_cast<unsigned long>(ERROR_FILENAME_EXCED_RANGE));
        return ERROR_FILENAME_EXCED_RANGE;
    }
    if (!CreateDirectoryW(base, nullptr) || !CreateDirectoryW(pkg, nullptr)) {
        const DWORD ce = GetLastError();
        DeleteDirRecursive(base);
        FormatBuf(msg, msgCap, T(L"Download fehlgeschlagen (Fehler %lu)."), ce);
        return ce;
    }

    // 1. Pruefsummen und Paket laden
    BYTE* sums = nullptr;
    DWORD sumsSize = 0;
    DWORD e = HttpGet(u.sumsUrl, 64 * 1024, &sums, &sumsSize);
    BYTE* data = nullptr;
    DWORD size = 0;
    if (!e) e = HttpGet(u.zipUrl, kMaxZipBytes, &data, &size);
    if (!e) e = WriteFileAll(zip, data, size);
    if (data) HeapFree(GetProcessHeap(), 0, data);
    if (!e && Cancelled()) e = ERROR_CANCELLED;
    if (e) {
        if (sums) HeapFree(GetProcessHeap(), 0, sums);
        DeleteDirRecursive(base);
        return e;   // msg bleibt leer: die Oberflaeche erklaert den Fehlercode (Rate-Limit, offline ...)
    }

    // 2. SHA-256 gegen die Zeile "<hash>  <zipName>" in SHA256SUMS.txt
    wchar_t actual[80], wantW[80] = L"";
    const bool foundHash = ParseSha256Sums(reinterpret_cast<const char*>(sums), u.zipName, wantW, _countof(wantW));
    HeapFree(GetProcessHeap(), 0, sums);
    if (!foundHash || !Sha256File(zip, actual, _countof(actual)) || !StrIEq(actual, wantW)) {
        DeleteDirRecursive(base);
        FormatBuf(msg, msgCap, L"%ls", T(L"SHA-256-Prüfsumme stimmt nicht überein."));
        return ERROR_INVALID_DATA;
    }

    // 3. Entpacken mit tar.exe aus System32 (Windows 10 1803+); keine weitere Bibliothek noetig.
    wchar_t sysDir[MAX_PATH], tar[MAX_PATH], cmd[MAX_PATH * 3], exe[MAX_PATH] = L"", gui[MAX_PATH] = L"";
    const UINT sn = GetSystemDirectoryW(sysDir, MAX_PATH);
    DWORD tarRc = ERROR_FILENAME_EXCED_RANGE;
    if (sn && sn < MAX_PATH &&
        FormatExact(tar, _countof(tar), L"%ls\\tar.exe", sysDir) &&
        FormatExact(cmd, _countof(cmd), L"\"%ls\" -xf \"%ls\" -C \"%ls\"", tar, zip, pkg) &&
        FormatExact(exe, _countof(exe), L"%ls\\wgas.exe", pkg) &&
        FormatExact(gui, _countof(gui), L"%ls\\wgas-gui.exe", pkg))
        tarRc = RunCancellable(tar, cmd, 60000);
    if (tarRc == ERROR_CANCELLED || (tarRc == NO_ERROR && Cancelled())) {
        DeleteDirRecursive(base);
        return ERROR_CANCELLED;
    }
    if (tarRc != NO_ERROR || !FileExists(exe) || !FileExists(gui)) {
        DeleteDirRecursive(base);
        FormatBuf(msg, msgCap, L"%ls", T(L"Entpacken fehlgeschlagen."));
        return ERROR_INVALID_DATA;
    }

    // 4. Signatur, Programmidentitaet und Architektur vorpruefen (der Admin-Prozess prueft spaeter verbindlich).
    if (VerifyPublisher(exe, WGAS_PUBLISHER_WSTR, signer, signerCap) != NO_ERROR ||
        VerifyPublisher(gui, WGAS_PUBLISHER_WSTR, signer, signerCap) != NO_ERROR) {
        DeleteDirRecursive(base);
        return kUpdateUnsigned;
    }
    if (!VerifyPeIdentity(exe, L"wgas.exe") || !VerifyPeIdentity(gui, L"wgas-gui.exe") ||
        !VerifyPeArch(exe, NativeArch()) || !VerifyPeArch(gui, NativeArch())) {
        DeleteDirRecursive(base);
        FormatBuf(msg, msgCap, L"%ls", T(L"Das Update-Paket passt nicht zu dieser Anwendung oder Architektur."));
        return ERROR_INVALID_DATA;
    }

    if (!FormatExact(dir, dirCap, L"%ls", pkg)) {
        DeleteDirRecursive(base);
        return ERROR_FILENAME_EXCED_RANGE;
    }
    return NO_ERROR;
}

} // namespace wgas
