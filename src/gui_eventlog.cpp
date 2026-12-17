// gui_eventlog.cpp - Protokollseite: inkrementelles Lesen aus dem Windows-Ereignisprotokoll.
#include "gui_internal.h"

namespace wgas::gui {

namespace {

constexpr int kLogMax = 100;
struct LogEntry {
    FILETIME time;
    WORD     type;          // EVENTLOG_INFORMATION_TYPE, _WARNING_TYPE, _ERROR_TYPE
    wchar_t  text[800];
};
LogEntry* g_log;            // erst beim ersten Oeffnen der Seite angelegt
int       g_logN;
DWORD     g_logStamp = 0xFFFFFFFF;   // neueste Satznummer beim letzten Lesen
DWORD     g_logLastRec;              // hoechste gelesene RecordNumber fuer inkrementelle Updates
DWORD     g_logErr;                  // Fehler beim letzten Lesen (0 = keiner)
ULONGLONG g_logOkTime;               // letztes erfolgreiches Lesen (FILETIME, UTC), 0 = noch nie
ULONGLONG g_logFailTick;             // letzter Fehlversuch (GetTickCount64): Wiederholung hoechstens alle 10 s

// Rueckgabe: Kennzahl fuer "neue Eintraege vorhanden"; bei Fehler 0 und err gesetzt.
DWORD LogNewestRecord(DWORD& err) {
    err = NO_ERROR;
    HANDLE h = OpenEventLogW(nullptr, L"Application");
    if (!h) { err = GetLastError(); return 0; }
    DWORD oldest = 0, count = 0;
    if (!GetOldestEventLogRecord(h, &oldest) || !GetNumberOfEventLogRecords(h, &count)) err = GetLastError();
    CloseEventLog(h);
    return err == NO_ERROR ? oldest + count : 0;
}

// Liest neue Eintraege der Quelle WgAutoSwitch rueckwaerts bis g_logLastRec (oder komplett bei fullScan).
// Rueckgabe: NO_ERROR oder Fehlercode (das Ende des Protokolls, ERROR_HANDLE_EOF, ist kein Fehler).
DWORD ReadServiceLog(bool fullScan) {
    HANDLE heap = GetProcessHeap();
    if (!g_log) g_log = static_cast<LogEntry*>(HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(LogEntry) * kLogMax));
    if (!g_log) return ERROR_NOT_ENOUGH_MEMORY;

    HANDLE h = OpenEventLogW(nullptr, L"Application");
    if (!h) return GetLastError();

    DWORD oldest = 0, count = 0;
    if (!GetOldestEventLogRecord(h, &oldest) || !GetNumberOfEventLogRecords(h, &count)) {
        const DWORD e = GetLastError();
        CloseEventLog(h);
        return e != NO_ERROR ? e : ERROR_READ_FAULT;
    }
    const DWORD newest = count ? (oldest + count - 1) : 0;
    if (newest < g_logLastRec || g_logLastRec == 0) fullScan = true;
    const DWORD stopAt = fullScan ? 0 : g_logLastRec;

    LogEntry* fresh = fullScan ? g_log : static_cast<LogEntry*>(HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(LogEntry) * kLogMax));
    if (!fresh) { CloseEventLog(h); return ERROR_NOT_ENOUGH_MEMORY; }
    int freshN = 0;

    DWORD cap = 64 * 1024;
    BYTE* buf = static_cast<BYTE*>(HeapAlloc(heap, 0, cap));
    DWORD err = buf ? NO_ERROR : ERROR_NOT_ENOUGH_MEMORY;
    int scanned = 0;
    DWORD highestSeen = 0;
    bool hitStop = false;

    while (buf && freshN < kLogMax && scanned < 20000 && !hitStop) {
        DWORD read = 0, needed = 0;
        if (!ReadEventLogW(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_BACKWARDS_READ, 0, buf, cap, &read, &needed)) {
            const DWORD e = GetLastError();
            if (e == ERROR_HANDLE_EOF) break;   // Ende des Protokolls erreicht
            if (e != ERROR_INSUFFICIENT_BUFFER) { err = e; break; }
            if (needed > 1024 * 1024) { err = ERROR_INVALID_DATA; break; }
            BYTE* bigger = static_cast<BYTE*>(HeapReAlloc(heap, 0, buf, needed));
            if (!bigger) { err = ERROR_NOT_ENOUGH_MEMORY; break; }
            buf = bigger;
            cap = needed;
            continue;
        }
        for (DWORD off = 0; off + sizeof(EVENTLOGRECORD) <= read && freshN < kLogMax; ++scanned) {
            const EVENTLOGRECORD* r = reinterpret_cast<const EVENTLOGRECORD*>(buf + off);
            if (r->Length < sizeof(EVENTLOGRECORD) || off + r->Length > read) { off = read; break; }
            if (highestSeen == 0) highestSeen = r->RecordNumber;
            if (stopAt && r->RecordNumber <= stopAt) { hitStop = true; break; }

            const wchar_t* source = reinterpret_cast<const wchar_t*>(buf + off + sizeof(EVENTLOGRECORD));
            const size_t srcMax = (r->Length - sizeof(EVENTLOGRECORD)) / sizeof(wchar_t);
            size_t srcLen = 0;
            while (srcLen < srcMax && source[srcLen]) ++srcLen;
            if (srcLen < srcMax && StrIEq(source, L"WgAutoSwitch") && r->NumStrings >= 1 && r->StringOffset < r->Length) {
                LogEntry& e = fresh[freshN++];
                const ULONGLONG ft = (static_cast<ULONGLONG>(r->TimeGenerated) + 11644473600ull) * 10000000ull;
                e.time.dwLowDateTime = static_cast<DWORD>(ft);
                e.time.dwHighDateTime = static_cast<DWORD>(ft >> 32);
                e.type = r->EventType;
                const wchar_t* text = reinterpret_cast<const wchar_t*>(buf + off + r->StringOffset);
                const size_t maxChars = (r->Length - r->StringOffset) / sizeof(wchar_t);
                size_t n = 0;
                while (n < maxChars && n < _countof(e.text) - 1 && text[n]) { e.text[n] = text[n]; ++n; }
                e.text[n] = 0;
            }
            off += r->Length;
        }
    }
    if (buf) HeapFree(heap, 0, buf);
    CloseEventLog(h);

    if (fullScan) {
        if (highestSeen) g_logLastRec = highestSeen;
        g_logN = freshN;
    } else if (err != NO_ERROR) {
        // Unvollstaendig gelesen: nichts uebernehmen, beim naechsten Mal ab demselben Stand erneut versuchen.
        HeapFree(heap, 0, fresh);
    } else {
        if (highestSeen) g_logLastRec = highestSeen;
        if (freshN > 0) {
            const int keep = (g_logN + freshN > kLogMax) ? (kLogMax - freshN) : g_logN;
            if (keep > 0) memmove(g_log + freshN, g_log, static_cast<size_t>(keep) * sizeof(LogEntry));
            memcpy(g_log, fresh, static_cast<size_t>(freshN) * sizeof(LogEntry));
            g_logN = freshN + keep;
        }
        HeapFree(heap, 0, fresh);
    }
    return err;
}

void FormatLogTime(const FILETIME& ft, wchar_t* out, int cap) {
    SYSTEMTIME utc, st;
    if (!FileTimeToSystemTime(&ft, &utc) || !SystemTimeToTzSpecificLocalTime(nullptr, &utc, &st)) {
        FormatBuf(out, static_cast<size_t>(cap), L"?");
        return;
    }
    wchar_t d[32] = L"", t[32] = L"";
    GetDateFormatEx(LOCALE_NAME_USER_DEFAULT, DATE_SHORTDATE, &st, nullptr, d, _countof(d), nullptr);
    GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, 0, &st, nullptr, t, _countof(t));
    FormatBuf(out, static_cast<size_t>(cap), L"%ls %ls", d, t);
}

const wchar_t* LogTypeName(WORD type) {
    return type == EVENTLOG_ERROR_TYPE ? T(L"Fehler") : type == EVENTLOG_WARNING_TYPE ? T(L"Warnung") : T(L"Info");
}

} // namespace

void ShowLogDetail() {
    const int i = SelectedIndex(IDC_LOG);
    wchar_t text[1300] = L"";
    // Lesefehler immer zuerst (unabhaengig von der Auswahl): die Liste zeigt dann den Stand des letzten
    // erfolgreichen Lesens, nicht den aktuellen.
    if (g_logErr != NO_ERROR) {
        wchar_t why[300];
        ErrorText(g_logErr, why, _countof(why));
        if (g_logOkTime) {
            wchar_t when[64];
            FILETIME ft;
            ft.dwLowDateTime = static_cast<DWORD>(g_logOkTime);
            ft.dwHighDateTime = static_cast<DWORD>(g_logOkTime >> 32);
            FormatLogTime(ft, when, _countof(when));
            FormatBuf(text, _countof(text), T(L"Protokoll konnte nicht gelesen werden: %ls. Angezeigt wird der Stand von %ls."), why, when);
        } else {
            FormatBuf(text, _countof(text), T(L"Protokoll konnte nicht gelesen werden: %ls"), why);
        }
        if (i >= 0 && i < g_logN) Appendf(text, _countof(text), L"\r\n");
    }
    if (i >= 0 && i < g_logN) {
        wchar_t when[64];
        FormatLogTime(g_log[i].time, when, _countof(when));
        Appendf(text, _countof(text), L"%ls  ·  %ls\r\n%ls", when, LogTypeName(g_log[i].type), g_log[i].text);
    } else if (g_logErr == NO_ERROR) {
        StrCopy(text, _countof(text), g_logN ? T(L"Eintrag auswählen, um den ganzen Text zu sehen.")
                                             : T(L"Noch keine Einträge. Der Dienst schreibt nur Zustandswechsel ins Protokoll."));
    }
    SetTextIfChanged(Item(IDC_LOGTEXT), text);
}

void FillLog(bool force) {
    DWORD stampErr = NO_ERROR;
    const DWORD stamp = LogNewestRecord(stampErr);
    // Unveraenderter Stand (oder derselbe Fehler wie zuletzt): nichts neu lesen; neue Eintraege aendern stamp.
    if (!force && (stampErr == NO_ERROR ? stamp == g_logStamp : stampErr == g_logErr)) return;
    // Nach einem Lesefehler erneut versuchen (g_logStamp blieb stehen), aber nicht bei jeder Statusabfrage.
    const ULONGLONG now = GetTickCount64();
    if (!force && g_logErr != NO_ERROR && stampErr == NO_ERROR && now - g_logFailTick < 10000) return;
    // Ganz lesen nur beim ersten Mal (oder nach Leeren des Protokolls, siehe ReadServiceLog); sonst nur das
    // Neue - auch beim Oeffnen der Seite, das sonst jedes Mal bis zu 20000 Saetze im Fenster-Thread liest.
    g_logErr = stampErr != NO_ERROR ? stampErr : ReadServiceLog(g_logLastRec == 0);
    if (g_logErr == NO_ERROR) {
        g_logStamp = stamp;   // erst nach Erfolg: sonst gaelte der Stand als gelesen und es gaebe keinen neuen Versuch
        g_logOkTime = NowFileTime();
    } else {
        g_logFailTick = now;
    }
    HWND lv = Item(IDC_LOG);
    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    EnsureRows(lv, g_logN);
    for (int i = 0; i < g_logN; ++i) {
        wchar_t when[64];
        FormatLogTime(g_log[i].time, when, _countof(when));
        SetCell(lv, i, 0, when);
        SetCell(lv, i, 1, LogTypeName(g_log[i].type));
        SetCell(lv, i, 2, g_log[i].text);
    }
    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(lv, nullptr, TRUE);
    ShowLogDetail();
}

void FreeEventLog() {
    if (g_log) {
        HeapFree(GetProcessHeap(), 0, g_log);
        g_log = nullptr;
        g_logN = 0;
        g_logLastRec = 0;
        g_logErr = NO_ERROR;
    }
}

} // namespace wgas::gui
