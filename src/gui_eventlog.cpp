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

DWORD LogNewestRecord() {
    HANDLE h = OpenEventLogW(nullptr, L"Application");
    if (!h) return 0;
    DWORD oldest = 0, count = 0;
    GetOldestEventLogRecord(h, &oldest);
    GetNumberOfEventLogRecords(h, &count);
    CloseEventLog(h);
    return oldest + count;
}

// Liest neue Eintraege der Quelle WgAutoSwitch rueckwaerts bis g_logLastRec (oder komplett bei fullScan).
void ReadServiceLog(bool fullScan) {
    HANDLE heap = GetProcessHeap();
    if (!g_log) g_log = static_cast<LogEntry*>(HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(LogEntry) * kLogMax));
    if (!g_log) return;

    HANDLE h = OpenEventLogW(nullptr, L"Application");
    if (!h) return;

    DWORD oldest = 0, count = 0;
    GetOldestEventLogRecord(h, &oldest);
    GetNumberOfEventLogRecords(h, &count);
    const DWORD newest = count ? (oldest + count - 1) : 0;
    if (newest < g_logLastRec || g_logLastRec == 0) fullScan = true;
    const DWORD stopAt = fullScan ? 0 : g_logLastRec;

    LogEntry* fresh = fullScan ? g_log : static_cast<LogEntry*>(HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(LogEntry) * kLogMax));
    if (!fresh) { CloseEventLog(h); return; }
    int freshN = 0;

    DWORD cap = 64 * 1024;
    BYTE* buf = static_cast<BYTE*>(HeapAlloc(heap, 0, cap));
    int scanned = 0;
    DWORD highestSeen = 0;
    bool hitStop = false;

    while (buf && freshN < kLogMax && scanned < 20000 && !hitStop) {
        DWORD read = 0, needed = 0;
        if (!ReadEventLogW(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_BACKWARDS_READ, 0, buf, cap, &read, &needed)) {
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed > 1024 * 1024) break;
            BYTE* bigger = static_cast<BYTE*>(HeapReAlloc(heap, 0, buf, needed));
            if (!bigger) break;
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

    if (highestSeen) g_logLastRec = highestSeen;
    if (fullScan) {
        g_logN = freshN;
    } else {
        if (freshN > 0) {
            const int keep = (g_logN + freshN > kLogMax) ? (kLogMax - freshN) : g_logN;
            if (keep > 0) memmove(g_log + freshN, g_log, static_cast<size_t>(keep) * sizeof(LogEntry));
            memcpy(g_log, fresh, static_cast<size_t>(freshN) * sizeof(LogEntry));
            g_logN = freshN + keep;
        }
        HeapFree(heap, 0, fresh);
    }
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
    wchar_t text[900] = L"";
    if (i >= 0 && i < g_logN) {
        wchar_t when[64];
        FormatLogTime(g_log[i].time, when, _countof(when));
        FormatBuf(text, _countof(text), L"%ls  ·  %ls\r\n%ls", when, LogTypeName(g_log[i].type), g_log[i].text);
    } else {
        StrCopy(text, _countof(text), g_logN ? T(L"Eintrag auswählen, um den ganzen Text zu sehen.")
                                             : T(L"Noch keine Einträge. Der Dienst schreibt nur Zustandswechsel ins Protokoll."));
    }
    SetTextIfChanged(Item(IDC_LOGTEXT), text);
}

void FillLog(bool force) {
    const DWORD stamp = LogNewestRecord();
    if (!force && stamp == g_logStamp) return;
    g_logStamp = stamp;
    ReadServiceLog(force || g_logLastRec == 0);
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
    }
}

} // namespace wgas::gui
