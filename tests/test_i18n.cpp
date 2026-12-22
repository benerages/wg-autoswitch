// test_i18n.cpp - prueft die Uebersetzungstabelle (ohne Windows-APIs).
//   * Platzhalter (%ls, %lu, %d, ...) muessen in Schluessel, Deutsch und Englisch
//     in derselben Reihenfolge vorkommen - sonst liest swprintf falsche Argumente.
//   * Schluessel eindeutig, keine leeren Texte, de immer nullptr (Schluessel = deutscher Text).
//   * Deutsche Texte in Schweizer Schreibweise: ss statt Eszett, Guillemets statt unterer/oberer oder
//     gerader Anfuehrungszeichen (Ausnahme: config.ini-Vorlage).
//   * Abdeckung: Werden Quelldateien uebergeben, muss jeder Schluessel aus T(L"...") in kTrTable
//     stehen (T() liefert sonst still den deutschen Text). Tabelleneintraege, die nirgends als
//     T(L"...") vorkommen, werden nur als Warnung gemeldet (manche Schluessel laufen ueber Variablen).
// Windows:  build.cmd test      Linux:  g++ -std=c++20 tests/test_i18n.cpp -o t && ./t src/*.cpp src/*.h
#define _CRT_SECURE_NO_WARNINGS   // fopen: nur Testcode, liest Quelldateien
#include "../src/i18n_table.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>

using namespace wgas;

// Gibt einen Wide-String als UTF-8 aus (printf("%ls") bricht im "C"-Locale bei Umlauten ab).
// Ausgabe wie im C++-Literal (\n, \t, \", \\), damit man den Schluessel direkt uebernehmen kann.
static void PutW(const wchar_t* s) {
    for (const wchar_t* p = s; *p; ++p) {
        unsigned long cp = static_cast<unsigned long>(*p);
        if constexpr (sizeof(wchar_t) == 2) {
            if (cp >= 0xD800 && cp <= 0xDBFF && p[1] >= 0xDC00 && p[1] <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (static_cast<unsigned long>(p[1]) - 0xDC00);
                ++p;
            }
        }
        if (cp == 0x0AUL) { std::fputs("\\n", stdout); continue; }
        if (cp == 0x09UL) { std::fputs("\\t", stdout); continue; }
        if (cp == 0x0DUL) { std::fputs("\\r", stdout); continue; }
        if (cp == 0x22UL) { std::fputs("\\\"", stdout); continue; }
        if (cp == 0x5CUL) { std::fputs("\\\\", stdout); continue; }
        char b[5] = {};
        if (cp < 0x80) b[0] = static_cast<char>(cp);
        else if (cp < 0x800) { b[0] = static_cast<char>(0xC0 | (cp >> 6)); b[1] = static_cast<char>(0x80 | (cp & 0x3F)); }
        else if (cp < 0x10000) {
            b[0] = static_cast<char>(0xE0 | (cp >> 12));
            b[1] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            b[2] = static_cast<char>(0x80 | (cp & 0x3F));
        } else {
            b[0] = static_cast<char>(0xF0 | (cp >> 18));
            b[1] = static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            b[2] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            b[3] = static_cast<char>(0x80 | (cp & 0x3F));
        }
        std::fputs(b, stdout);
    }
}

// Extrahiert die Folge der Platzhalter als Text, z. B. "ls|lu|ls|".
static void Specs(const wchar_t* s, wchar_t* out, int cap) {
    int o = 0;
    out[0] = 0;
    for (const wchar_t* p = s; *p; ++p) {
        if (*p != L'%') continue;
        ++p;
        if (*p == L'%') continue;   // "%%"
        while (*p == L'-' || *p == L'+' || *p == L' ' || *p == L'#' || *p == L'0') ++p;
        while ((*p >= L'0' && *p <= L'9') || *p == L'.') ++p;
        while ((*p == L'l' || *p == L'h' || *p == L'L') && o < cap - 2) out[o++] = *p++;
        if (!*p) break;
        if (o < cap - 2) { out[o++] = *p; out[o++] = L'|'; }
        out[o] = 0;
    }
}

// Anfang der config.ini-Vorlage (EXAMPLE_CONFIG in rust/wgas/src/cli/install.rs), von der Schreibweise-Pruefung ausgenommen.
static const wchar_t kConfigTemplatePrefix[] = L"; WG-AutoSwitch - Konfiguration\r\n";

static int CheckTable() {
    int fails = 0, n = 0;
    for (const TrEntry& e : kTrTable) {
        ++n;
        wchar_t k[64], d[64], en[64];
        Specs(e.key, k, 64);
        Specs(e.de ? e.de : e.key, d, 64);
        Specs(e.en, en, 64);
        if (std::wcscmp(k, d) != 0 || std::wcscmp(k, en) != 0) {
            std::printf("FEHLER Platzhalter: "); PutW(e.key);
            std::printf("\n  de: "); PutW(e.de ? e.de : e.key);
            std::printf("\n  en: "); PutW(e.en); std::printf("\n");
            ++fails;
        }
        if (!e.key[0] || !e.en[0] || (e.de && !e.de[0])) { std::printf("FEHLER leer: "); PutW(e.key); std::printf("\n"); ++fails; }
        // Schluessel = angezeigter deutscher Text; eine abweichende de-Fassung waere eine zweite Konvention.
        if (e.de) { std::printf("FEHLER de gesetzt (Schluessel muss der deutsche Text sein): "); PutW(e.key); std::printf("\n"); ++fails; }
        // Schweizer Schreibweise: ss statt Eszett, Guillemets statt unterer/oberer oder gerader Anfuehrungszeichen.
        // Ausnahme: die config.ini-Vorlage ist Dateiinhalt (bewusst ASCII, "..." wie in INI-Kommentaren).
        const wchar_t* de = e.de ? e.de : e.key;
        if (std::wcsncmp(e.key, kConfigTemplatePrefix, std::wcslen(kConfigTemplatePrefix)) != 0 &&
            std::wcspbrk(de, L"\u00DF\u201E\u201C\"")) {   // Eszett, unteres/oberes, gerades Anfuehrungszeichen
            std::printf("FEHLER Schreibweise (ss statt Eszett, Guillemets als Anfuehrungszeichen): ");
            PutW(de); std::printf("\n"); ++fails;
        }
        for (const TrEntry& o : kTrTable)
            if (&o != &e && std::wcscmp(o.key, e.key) == 0) { std::printf("FEHLER doppelt: "); PutW(e.key); std::printf("\n"); ++fails; break; }
    }
    std::printf("%d Uebersetzungen, %d Fehler\n", n, fails);
    return fails;
}

// =====================================================================================
// Abdeckung: T(L"...")-Schluessel im Quelltext gegen kTrTable
// =====================================================================================

constexpr size_t kTableSize = sizeof(kTrTable) / sizeof(kTrTable[0]);
constexpr int kKeyCap = 2048;          // max. Laenge eines Schluessels (wchar_t)
constexpr int kMaxMissing = 512;

static bool g_used[kTableSize];
static int g_literals = 0, g_errors = 0, g_missing = 0;
// Rust-Quelle (.rs): Schluessel stehen in t("..."), Escapes nach Rust-Regeln (\u{...}, Zeilenfortsetzung).
static bool g_rust = false;
static wchar_t* g_missingKeys[kMaxMissing];

// Haengt einen Codepunkt an (auf Windows ist wchar_t UTF-16: Surrogatpaar fuer > U+FFFF).
static bool PutCp(wchar_t* out, int& o, unsigned long cp) {
    if constexpr (sizeof(wchar_t) == 2) {
        if (cp > 0xFFFF) {
            if (o + 2 >= kKeyCap) return false;
            cp -= 0x10000;
            out[o++] = static_cast<wchar_t>(0xD800 + (cp >> 10));
            out[o++] = static_cast<wchar_t>(0xDC00 + (cp & 0x3FF));
            return true;
        }
    }
    if (o + 1 >= kKeyCap) return false;
    out[o++] = static_cast<wchar_t>(cp);
    return true;
}

// Liest einen UTF-8-Codepunkt ab s[i] (ungueltige Bytes werden als U+FFFD gelesen).
static unsigned long ReadUtf8(const char* s, size_t len, size_t& i) {
    const unsigned char c = static_cast<unsigned char>(s[i++]);
    if (c < 0x80) return c;
    int more = 0;
    unsigned long cp = 0;
    if ((c & 0xE0) == 0xC0) { more = 1; cp = c & 0x1F; }
    else if ((c & 0xF0) == 0xE0) { more = 2; cp = c & 0x0F; }
    else if ((c & 0xF8) == 0xF0) { more = 3; cp = c & 0x07; }
    else return 0xFFFD;
    while (more-- > 0) {
        if (i >= len || (static_cast<unsigned char>(s[i]) & 0xC0) != 0x80) return 0xFFFD;
        cp = (cp << 6) | (static_cast<unsigned char>(s[i++]) & 0x3F);
    }
    return cp;
}

static int HexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool IsIdent(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

struct Src {
    const char* name;
    const char* s;
    size_t len;
    size_t i;
    int line;
};

static void Advance(Src& f) {
    if (f.s[f.i] == '\n') ++f.line;
    ++f.i;
}

// Ueberspringt Leerraum, Kommentare und Praeprozessor-Fortsetzungen.
static void SkipWsComments(Src& f) {
    while (f.i < f.len) {
        const char c = f.s[f.i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v') { Advance(f); continue; }
        if (c == '\\' && f.i + 1 < f.len && (f.s[f.i + 1] == '\n' || f.s[f.i + 1] == '\r')) { Advance(f); continue; }
        if (c == '/' && f.i + 1 < f.len && f.s[f.i + 1] == '/') {
            while (f.i < f.len && f.s[f.i] != '\n') Advance(f);
            continue;
        }
        if (c == '/' && f.i + 1 < f.len && f.s[f.i + 1] == '*') {
            f.i += 2;
            int depth = 1;   // Rust: Blockkommentare sind schachtelbar, C++: nicht
            while (f.i < f.len && depth > 0) {
                if (f.i + 1 < f.len && f.s[f.i] == '*' && f.s[f.i + 1] == '/') { --depth; f.i += 2; continue; }
                if (g_rust && f.i + 1 < f.len && f.s[f.i] == '/' && f.s[f.i + 1] == '*') { ++depth; f.i += 2; continue; }
                Advance(f);
            }
            continue;
        }
        break;
    }
}

// Liest ein Literal ab dem oeffnenden Anfuehrungszeichen (f.i zeigt darauf). Mit out != nullptr wird
// der Inhalt dekodiert (Escape-Sequenzen wie im Wide-Literal) angehaengt. Raw-Strings: raw = true.
static bool ReadLiteral(Src& f, bool raw, wchar_t* out, int& o) {
    const char quote = f.s[f.i];
    ++f.i;
    if (raw) {
        // R"delim( ... )delim"
        char delim[20];
        int dl = 0;
        while (f.i < f.len && f.s[f.i] != '(' && dl < 16) delim[dl++] = f.s[f.i++];
        if (f.i >= f.len || f.s[f.i] != '(') return false;
        ++f.i;
        for (;;) {
            if (f.i >= f.len) return false;
            const size_t udl = static_cast<size_t>(dl);
            if (f.s[f.i] == ')' && f.i + 1 + udl < f.len && std::strncmp(f.s + f.i + 1, delim, udl) == 0 &&
                f.s[f.i + 1 + udl] == '"') {
                f.i += 2 + udl;
                return true;
            }
            const unsigned long cp = ReadUtf8(f.s, f.len, f.i);
            if (cp == 0x0AUL) ++f.line;
            if (out && !PutCp(out, o, cp)) return false;
        }
    }
    for (;;) {
        if (f.i >= f.len) return false;
        if (f.s[f.i] == '\n') {
            // C++: nicht abgeschlossen. Rust: Zeichenketten duerfen ueber Zeilen gehen (CRLF zaehlt als LF).
            if (!g_rust || quote != '"') return false;
            ++f.line;
            ++f.i;
            if (out && !PutCp(out, o, 0x0AUL)) return false;
            continue;
        }
        const char c = f.s[f.i];
        if (c == quote) { ++f.i; return true; }
        if (g_rust && c == '\r' && f.i + 1 < f.len && f.s[f.i + 1] == '\n') { ++f.i; continue; }
        if (c != '\\') {
            const unsigned long cp = ReadUtf8(f.s, f.len, f.i);
            if (out && !PutCp(out, o, cp)) return false;
            continue;
        }
        ++f.i;
        if (f.i >= f.len) return false;
        const char e = f.s[f.i++];
        unsigned long cp = 0;
        switch (e) {
        case 'n': cp = '\n'; break;
        case 't': cp = '\t'; break;
        case 'r': cp = '\r'; break;
        case 'a': cp = '\a'; break;
        case 'b': cp = '\b'; break;
        case 'f': cp = '\f'; break;
        case 'v': cp = '\v'; break;
        case '\\': case '\'': case '"': case '?': cp = static_cast<unsigned char>(e); break;
        case '\r': case '\n':                                 // Zeilenfortsetzung
            if (e == '\n') ++f.line;
            if (g_rust)                                       // Rust: auch den Leerraum der naechsten Zeile weglassen
                while (f.i < f.len && (f.s[f.i] == ' ' || f.s[f.i] == '\t' || f.s[f.i] == '\r' || f.s[f.i] == '\n')) {
                    if (f.s[f.i] == '\n') ++f.line;
                    ++f.i;
                }
            continue;
        case 'x': {
            if (g_rust) {   // Rust: genau zwei Hexziffern, hoechstens 0x7F
                const int h1 = f.i < f.len ? HexVal(f.s[f.i]) : -1;
                const int h2 = f.i + 1 < f.len ? HexVal(f.s[f.i + 1]) : -1;
                if (h1 < 0 || h2 < 0 || h1 > 7) return false;
                f.i += 2;
                cp = static_cast<unsigned long>(h1 * 16 + h2);
                break;
            }
            int h = 0, digits = 0;
            while (f.i < f.len && (h = HexVal(f.s[f.i])) >= 0) { cp = cp * 16 + static_cast<unsigned long>(h); ++f.i; ++digits; }
            if (!digits) return false;
            if (out && !PutCp(out, o, cp)) return false;      // \x = genau eine Codeeinheit
            continue;
        }
        case 'u': case 'U': {
            if (g_rust && e == 'u' && f.i < f.len && f.s[f.i] == '{') {   // Rust: \u{1F680}
                ++f.i;
                int digits = 0;
                for (int h; f.i < f.len && (h = HexVal(f.s[f.i])) >= 0; ++f.i, ++digits) cp = cp * 16 + static_cast<unsigned long>(h);
                if (!digits || f.i >= f.len || f.s[f.i] != '}') return false;
                ++f.i;
                break;
            }
            const int n = e == 'u' ? 4 : 8;
            for (int k = 0; k < n; ++k) {
                const int h = f.i < f.len ? HexVal(f.s[f.i]) : -1;
                if (h < 0) return false;
                cp = cp * 16 + static_cast<unsigned long>(h);
                ++f.i;
            }
            break;
        }
        default:
            if (g_rust && e == '0') {          // Rust kennt nur \0, keine Oktal-Escapes
                cp = 0;
            } else if (!g_rust && e >= '0' && e <= '7') {
                cp = static_cast<unsigned long>(e - '0');
                for (int k = 0; k < 2 && f.i < f.len && f.s[f.i] >= '0' && f.s[f.i] <= '7'; ++k)
                    cp = cp * 8 + static_cast<unsigned long>(f.s[f.i++] - '0');
            } else {
                return false;
            }
        }
        if (out && !PutCp(out, o, cp)) return false;
    }
}

// Ist ab f.i ein String-/Zeichenliteral mit Praefix? Liefert die Praefixlaenge (0 = kein Praefix-Literal).
static size_t LiteralPrefix(const Src& f, bool& raw, bool& wide) {
    static const char* const kPrefixes[] = { "u8R", "LR", "uR", "UR", "u8", "R", "L", "u", "U" };
    for (const char* p : kPrefixes) {
        const size_t n = std::strlen(p);
        if (f.i + n < f.len && std::strncmp(f.s + f.i, p, n) == 0 && (f.s[f.i + n] == '"' || f.s[f.i + n] == '\'')) {
            raw = std::strchr(p, 'R') != nullptr && f.s[f.i + n] == '"';
            wide = p[0] == 'L';
            return n;
        }
    }
    return 0;
}

// Rust: beginnt ab f.i ein Literal mit Praefix (r"..", r#".."#, b"..", br"..", b'.', c"..", cr"..")?
// q = Index des oeffnenden Anfuehrungszeichens, hashes = Anzahl # bei Raw-Strings. r#name (Raw-Bezeichner) ist keins.
static bool RustPrefix(const Src& f, size_t& q, bool& raw, int& hashes) {
    size_t j = f.i;
    const char c0 = f.s[j];
    const bool byte = c0 == 'b';
    if (c0 == 'b' || c0 == 'c') ++j;
    raw = j < f.len && f.s[j] == 'r';
    if (!raw && j == f.i) return false;
    if (raw) ++j;
    hashes = 0;
    if (raw)
        while (j < f.len && f.s[j] == '#') { ++j; ++hashes; }
    if (j >= f.len) return false;
    if (f.s[j] == '"' || (!raw && byte && f.s[j] == '\'')) { q = j; return true; }
    return false;
}

// Rust-Raw-String ab dem oeffnenden Anfuehrungszeichen: keine Escapes, Ende bei " gefolgt von hashes mal #.
static bool ReadRustRaw(Src& f, int hashes, wchar_t* out, int& o) {
    ++f.i;
    const size_t h = static_cast<size_t>(hashes);
    for (;;) {
        if (f.i >= f.len) return false;
        if (f.s[f.i] == '"') {
            size_t k = 0;
            while (k < h && f.i + 1 + k < f.len && f.s[f.i + 1 + k] == '#') ++k;
            if (k == h) { f.i += 1 + h; return true; }
        }
        if (f.s[f.i] == '\r' && f.i + 1 < f.len && f.s[f.i + 1] == '\n') { ++f.i; continue; }
        const unsigned long cp = ReadUtf8(f.s, f.len, f.i);
        if (cp == 0x0AUL) ++f.line;
        if (out && !PutCp(out, o, cp)) return false;
    }
}

// Rust: Literal ab f.i lesen, falls eines mit Praefix beginnt (sonst false, f.i unveraendert).
static bool SkipRustPrefixed(Src& f) {
    size_t q = 0;
    bool raw = false;
    int hashes = 0;
    if (!RustPrefix(f, q, raw, hashes)) return false;
    f.i = q;
    int dummy = 0;
    const bool ok = raw ? ReadRustRaw(f, hashes, nullptr, dummy) : ReadLiteral(f, false, nullptr, dummy);
    if (!ok)
        while (f.i < f.len && f.s[f.i] != '\n') ++f.i;
    return true;
}

static void RecordKey(const Src& f, int line, const wchar_t* key) {
    ++g_literals;
    for (size_t t = 0; t < kTableSize; ++t)
        if (std::wcscmp(kTrTable[t].key, key) == 0) { g_used[t] = true; return; }
    for (int m = 0; m < g_missing; ++m)
        if (std::wcscmp(g_missingKeys[m], key) == 0) return;   // schon gemeldet
    std::printf("FEHLT in src/i18n_table.h: %s:%d\n    T(L\"", f.name, line);
    PutW(key);
    std::printf("\")\n");
    if (g_missing < kMaxMissing) {
        const size_t n = std::wcslen(key) + 1;
        g_missingKeys[g_missing] = static_cast<wchar_t*>(std::malloc(n * sizeof(wchar_t)));
        if (g_missingKeys[g_missing]) { std::wmemcpy(g_missingKeys[g_missing], key, n); ++g_missing; }
    }
    ++g_errors;
}

// Nach dem Bezeichner "T": "(" + ein oder mehrere aneinandergehaengte L"..."-Literale + ")".
static void TryCall(Src& f) {
    SkipWsComments(f);
    if (f.i >= f.len || f.s[f.i] != '(') return;
    const int line = f.line;
    ++f.i;
    SkipWsComments(f);
    static wchar_t key[kKeyCap];
    int o = 0, parts = 0;
    if (g_rust) {   // Rust: genau ein "..."- oder r"..."-Literal
        if (f.i >= f.len) return;
        size_t q = 0;
        bool raw = false;
        int hashes = 0;
        const bool prefixed = f.s[f.i] == 'r' && RustPrefix(f, q, raw, hashes);
        if (f.s[f.i] != '"' && !prefixed) return;   // t(variable): nicht statisch pruefbar
        if (prefixed) f.i = q;
        if (!(prefixed ? ReadRustRaw(f, hashes, key, o) : ReadLiteral(f, false, key, o))) {
            std::printf("FEHLER %s:%d: Literal in t() nicht lesbar (zu lang oder ungueltig)\n", f.name, line);
            ++g_errors;
            return;
        }
        key[o] = 0;
        RecordKey(f, line, key);
        return;
    }
    for (;;) {
        bool raw = false, wide = false;
        const size_t pre = LiteralPrefix(f, raw, wide);
        if (!pre || f.s[f.i + pre] != '"') break;
        if (!wide) {
            std::printf("FEHLER %s:%d: T() erwartet ein L\"...\"-Literal\n", f.name, line);
            ++g_errors;
            return;
        }
        f.i += pre;
        if (!ReadLiteral(f, raw, key, o)) {
            std::printf("FEHLER %s:%d: Literal in T() nicht lesbar (zu lang oder ungueltig)\n", f.name, line);
            ++g_errors;
            return;
        }
        ++parts;
        SkipWsComments(f);
        // Ohne Praefix angehaengte "..."-Teile gehoeren ebenfalls zum Wide-Literal.
        while (f.i < f.len && f.s[f.i] == '"') {
            if (!ReadLiteral(f, false, key, o)) { ++g_errors; return; }
            SkipWsComments(f);
        }
    }
    if (!parts) return;                 // T(variable): Schluessel nicht statisch pruefbar
    key[o] = 0;
    if (f.i >= f.len || f.s[f.i] != ')') {
        std::printf("WARNUNG %s:%d: T() mit zusammengesetztem Ausdruck, nur das Literal wird geprueft\n", f.name, line);
    }
    RecordKey(f, line, key);
}

static bool ScanFile(const char* path) {
    std::FILE* fp = std::fopen(path, "rb");
    if (!fp) { std::printf("FEHLER: %s nicht lesbar\n", path); ++g_errors; return false; }
    std::fseek(fp, 0, SEEK_END);
    const long size = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    if (size < 0) { std::fclose(fp); ++g_errors; return false; }
    char* buf = static_cast<char*>(std::malloc(static_cast<size_t>(size) + 1));
    if (!buf) { std::fclose(fp); ++g_errors; return false; }
    const size_t got = std::fread(buf, 1, static_cast<size_t>(size), fp);
    std::fclose(fp);
    buf[got] = 0;

    Src f{ path, buf, got, 0, 1 };
    const size_t plen = std::strlen(path);
    g_rust = plen > 3 && std::strcmp(path + plen - 3, ".rs") == 0;
    if (got >= 3 && static_cast<unsigned char>(buf[0]) == 0xEF && static_cast<unsigned char>(buf[1]) == 0xBB &&
        static_cast<unsigned char>(buf[2]) == 0xBF)
        f.i = 3;
    while (f.i < f.len) {
        SkipWsComments(f);
        if (f.i >= f.len) break;
        const char c = f.s[f.i];
        if (g_rust && c == '\'' && f.i + 2 < f.len && IsIdent(f.s[f.i + 1]) &&
            !(f.s[f.i + 1] >= '0' && f.s[f.i + 1] <= '9') && f.s[f.i + 2] != '\'') {
            // Rust-Lebensdauer ('a, 'static, '_) statt Zeichenliteral
            ++f.i;
            while (f.i < f.len && IsIdent(f.s[f.i])) ++f.i;
            continue;
        }
        if (c == '"' || c == '\'') {
            int dummy = 0;
            if (!ReadLiteral(f, false, nullptr, dummy)) {
                // Unvollstaendiges Literal (z. B. ' in einem #error-Text): Rest der Zeile ueberspringen.
                while (f.i < f.len && f.s[f.i] != '\n') ++f.i;
            }
            continue;
        }
        if (c >= '0' && c <= '9') {
            // pp-number inkl. Zifferntrennzeichen 1'000 und Exponenten 1e+5
            ++f.i;
            while (f.i < f.len) {
                const char d = f.s[f.i];
                if (IsIdent(d) || d == '.' || (d == '\'' && f.i + 1 < f.len && IsIdent(f.s[f.i + 1]))) { ++f.i; continue; }
                if ((d == '+' || d == '-') && (f.s[f.i - 1] == 'e' || f.s[f.i - 1] == 'E' ||
                                               f.s[f.i - 1] == 'p' || f.s[f.i - 1] == 'P')) { ++f.i; continue; }
                break;
            }
            continue;
        }
        if (IsIdent(c)) {
            if (g_rust && SkipRustPrefixed(f)) continue;
            bool raw = false, wide = false;
            const size_t pre = g_rust ? 0 : LiteralPrefix(f, raw, wide);
            if (pre) {
                f.i += pre;
                int dummy = 0;
                if (!ReadLiteral(f, raw, nullptr, dummy))
                    while (f.i < f.len && f.s[f.i] != '\n') ++f.i;
                continue;
            }
            const size_t start = f.i;
            while (f.i < f.len && IsIdent(f.s[f.i])) ++f.i;
            if (f.i - start == 1 && f.s[start] == (g_rust ? 't' : 'T')) TryCall(f);
            continue;
        }
        Advance(f);
    }
    std::free(buf);
    return true;
}

static int CheckCoverage(int nFiles, char** files) {
    for (int k = 0; k < nFiles; ++k) ScanFile(files[k]);
    // Plausibilitaet: ohne gefundene T()-Aufrufe ist der Test wertlos (z. B. falscher Pfad/Platzhalter).
    if (g_literals < 50) {
        std::printf("FEHLER: nur %d T(L\"...\")-Aufrufe in %d Datei(en) gefunden - Dateiliste pruefen.\n", g_literals, nFiles);
        ++g_errors;
    }
    int unused = 0;
    for (size_t t = 0; t < kTableSize; ++t) {
        if (g_used[t]) continue;
        if (!unused) std::printf("WARNUNG: Eintraege in kTrTable ohne T(L\"...\") im Quelltext (evtl. ueber Variablen genutzt):\n");
        std::printf("    "); PutW(kTrTable[t].key); std::printf("\n");
        ++unused;
    }
    std::printf("%d T()-Aufrufe in %d Dateien, %d fehlende Schluessel, %d ungenutzte Eintraege (Warnung), %d Fehler\n",
                g_literals, nFiles, g_missing, unused, g_errors);
    for (int m = 0; m < g_missing; ++m) std::free(g_missingKeys[m]);
    return g_errors;
}

int main(int argc, char** argv) {
    // Selbsttest des Scanners: --expect-missing N <fixture...> verlangt genau N fehlende Schluessel und
    // keine sonstigen Fehler (tests/fixtures/i18n_rust_lexer.rs).
    if (argc > 3 && std::strcmp(argv[1], "--expect-missing") == 0) {
        const int want = std::atoi(argv[2]);
        for (int k = 3; k < argc; ++k) ScanFile(argv[k]);
        const int other = g_errors - g_missing;
        int wrong = 0;   // nur fx.found.* darf fehlen (fx.hidden.* steht in Kommentaren/Literalen)
        for (int m = 0; m < g_missing; ++m) {
            if (std::wcsncmp(g_missingKeys[m], L"fx.found.", 9) != 0) ++wrong;
            std::free(g_missingKeys[m]);
        }
        std::printf("Scanner-Selbsttest: %d fehlende Schluessel (erwartet %d), %d falsch erkannt, %d sonstige Fehler\n",
                    g_missing, want, wrong, other);
        return g_missing == want && wrong == 0 && other == 0 ? 0 : 1;
    }
    int fails = CheckTable();
    if (argc > 1) fails += CheckCoverage(argc - 1, argv + 1);
    else std::printf("Hinweis: keine Quelldateien angegeben - Abdeckung von T(L\"...\") nicht geprueft.\n");
    return fails ? 1 : 0;
}
