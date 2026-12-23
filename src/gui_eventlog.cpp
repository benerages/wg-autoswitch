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
unsigned  g_logGen;             // zaehlt jede Aenderung der Eintraege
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
            if (srcLen < srcMax && StrIEq(source, kSvcName) && r->NumStrings >= 1 && r->StringOffset < r->Length) {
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
        ++g_logGen;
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
            ++g_logGen;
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

// Anzeige: je Tag eine Karte, davor eine Zeile mit dem Tag. Listeneintraege = Tage und Meldungen.
struct LogRow {
    int  entry;          // Index in g_log, -1 = Tag
    bool first, last;    // erste bzw. letzte Meldung ihres Tages (runde Ecken)
};
LogRow g_rows[2 * kLogMax];
int    g_rowN;
int    g_rowsDay;        // Tag, zu dem "Heute" und "Gestern" gehoeren
int    g_rowW;           // Breite, fuer die die Zeilenhoehen gelten
int    g_filter = IDC_LOGF_ALL;

bool LocalTime(const FILETIME& ft, SYSTEMTIME& st) {
    SYSTEMTIME utc;
    return FileTimeToSystemTime(&ft, &utc) && SystemTimeToTzSpecificLocalTime(nullptr, &utc, &st);
}

// Tage seit 1601 (Ortszeit): zum Vergleichen und fuer "Gestern"
int DayNumber(SYSTEMTIME st) {
    st.wHour = st.wMinute = st.wSecond = st.wMilliseconds = 0;
    FILETIME ft;
    if (!SystemTimeToFileTime(&st, &ft)) return 0;
    return static_cast<int>(((static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime) / (24ull * 3600ull * 10000000ull));
}

int EntryDay(int i) {
    SYSTEMTIME st;
    return LocalTime(g_log[i].time, st) ? DayNumber(st) : 0;
}

int Today() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    return DayNumber(st);
}

// Gebietsschema fuer ausgeschriebene Tage: das des Benutzers, wenn seine Sprache die der Oberflaeche ist, sonst
// eines der Oberflaechensprache (kein "Montag" in einer englischen Oberflaeche).
const wchar_t* DayLocale() {
    static wchar_t name[LOCALE_NAME_MAX_LENGTH];
    const bool de = CurrentLanguage() == Lang::De;
    if (GetUserDefaultLocaleName(name, LOCALE_NAME_MAX_LENGTH) > 0 && StartsWithI(name, de ? L"de" : L"en")) return name;
    return de ? L"de-CH" : L"en-GB";
}

void DayTitle(int entry, wchar_t* out, size_t cap) {
    const int day = EntryDay(entry);
    SYSTEMTIME st;
    if (day == g_rowsDay) StrCopy(out, cap, T(L"Heute"));
    else if (day == g_rowsDay - 1) StrCopy(out, cap, T(L"Gestern"));
    else if (!LocalTime(g_log[entry].time, st) ||
             GetDateFormatEx(DayLocale(), DATE_LONGDATE, &st, nullptr, out, static_cast<int>(cap), nullptr) <= 0)
        StrCopy(out, cap, L"?");
}

void EntryTime(int entry, wchar_t* out, size_t cap) {
    SYSTEMTIME st;
    if (!LocalTime(g_log[entry].time, st) ||
        GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, TIME_NOSECONDS, &st, nullptr, out, static_cast<int>(cap)) <= 0)
        StrCopy(out, cap, L"?");
}

bool Matches(const LogEntry& e) {
    return g_filter == IDC_LOGF_SWITCH ? LogIsSwitch(e.text)
         : g_filter == IDC_LOGF_ERROR  ? e.type == EVENTLOG_ERROR_TYPE || e.type == EVENTLOG_WARNING_TYPE
                                       : true;
}

// Erster Satz (fett) und Rest einer Meldung
void SplitEntry(const LogEntry& e, wchar_t* head, size_t hcap, const wchar_t** rest) {
    const int n = LogHeadLen(e.text);
    StrCopy(head, hcap, e.text);
    if (static_cast<size_t>(n) < hcap) head[n] = 0;
    const wchar_t* p = e.text + n;
    while (*p == L' ' || *p == L'\r' || *p == L'\n') ++p;
    *rest = p;
}

constexpr int kTextX = 88;   // Uhrzeit und Punkt links vom Text (DIP)
int TimeW() { return FitWidth(S(44), g_fontSmall, L"00:00 AM", 0); }
int TextX() { const int need = S(16) + TimeW() + S(28); return need > S(kTextX) ? need : S(kTextX); }

int RowHeight(int row) {
    const LogRow& lr = g_rows[row];
    int h;
    if (lr.entry < 0) {
        h = FitHeight(S(24), g_fontBold, S(4)) + (row ? S(18) : S(4));
    } else {
        wchar_t head[_countof(g_log->text)];
        const wchar_t* rest = L"";
        SplitEntry(g_log[lr.entry], head, _countof(head), &rest);
        const int w = g_rowW - TextX() - S(16);
        h = S(9) + (w > 0 ? TextHeight(g_fontBold, w, head) + (*rest ? S(1) + TextHeight(g_fontSmall, w, rest) : 0) : 0) + S(10);
    }
    return h > 255 ? 255 : h;   // Grenze des Listenfelds; laengere Texte enden mit "...", Eingabe zeigt alles
}

void SetRowHeights() {
    HWND lb = Item(IDC_LOG);
    for (int i = 0; i < g_rowN; ++i) SendMessageW(lb, LB_SETITEMHEIGHT, static_cast<WPARAM>(i), RowHeight(i));
}

void RebuildRows() {
    HWND lb = Item(IDC_LOG);
    const int top = static_cast<int>(SendMessageW(lb, LB_GETTOPINDEX, 0, 0));
    const int sel = static_cast<int>(SendMessageW(lb, LB_GETCURSEL, 0, 0)), before = g_rowN;
    g_rowsDay = Today();
    g_rowN = 0;
    int day = -1;
    for (int i = 0; i < g_logN; ++i) {
        if (!Matches(g_log[i])) continue;
        const int d = EntryDay(i);
        const bool first = d != day;
        if (first) {
            if (g_rowN) g_rows[g_rowN - 1].last = true;
            g_rows[g_rowN++] = { i, false, false };
            g_rows[g_rowN - 1].entry = -1 - i;   // Tag: Meldung, aus der er stammt
            day = d;
        }
        g_rows[g_rowN++] = { i, first, false };
    }
    if (g_rowN) g_rows[g_rowN - 1].last = true;
    SendMessageW(lb, WM_SETREDRAW, FALSE, 0);
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    for (int i = 0; i < g_rowN; ++i) {
        wchar_t text[900];
        if (g_rows[i].entry < 0) {
            DayTitle(-1 - g_rows[i].entry, text, _countof(text));
        } else {   // fuer Bildschirmleser: Uhrzeit, Art, ganzer Text
            const LogEntry& e = g_log[g_rows[i].entry];
            wchar_t when[32];
            EntryTime(g_rows[i].entry, when, _countof(when));
            if (e.type == EVENTLOG_INFORMATION_TYPE) FormatBuf(text, _countof(text), L"%ls  %ls", when, e.text);
            else FormatBuf(text, _countof(text), L"%ls  %ls: %ls", when, LogTypeName(e.type), e.text);
        }
        SendMessageW(lb, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text));
    }
    RECT rc;
    GetClientRect(lb, &rc);
    g_rowW = rc.right;
    SetRowHeights();
    // Ansicht halten, wenn oben Neues dazukommt; steht sie ganz oben, bleibt sie dort
    const int shift = g_rowN - before;
    if (top > 0 && before > 0) SendMessageW(lb, LB_SETTOPINDEX, static_cast<WPARAM>(top + shift > 0 ? top + shift : 0), 0);
    if (sel >= 0 && before > 0 && sel + shift >= 0 && sel + shift < g_rowN) SendMessageW(lb, LB_SETCURSEL, static_cast<WPARAM>(sel + shift), 0);
    SendMessageW(lb, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(lb, nullptr, TRUE);
}

const LogEntry* SelectedEntry() {
    const int i = static_cast<int>(SendMessageW(Item(IDC_LOG), LB_GETCURSEL, 0, 0));
    return i >= 0 && i < g_rowN && g_rows[i].entry >= 0 ? &g_log[g_rows[i].entry] : nullptr;
}

void EntryText(const LogEntry& e, wchar_t* out, size_t cap) {
    wchar_t when[64];
    FormatLogTime(e.time, when, _countof(when));
    FormatBuf(out, cap, L"%ls  ·  %ls\r\n%ls", when, LogTypeName(e.type), e.text);
}

void CopyText(const wchar_t* text) {
    const size_t bytes = (static_cast<size_t>(StrLen(text)) + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!mem) return;
    if (void* p = GlobalLock(mem)) {
        memcpy(p, text, bytes);
        GlobalUnlock(mem);
        if (OpenClipboard(g_main)) {
            EmptyClipboard();
            const bool taken = SetClipboardData(CF_UNICODETEXT, mem) != nullptr;
            CloseClipboard();
            if (taken) return;
        }
    }
    GlobalFree(mem);
}

} // namespace

const wchar_t* LogNote() {
    static wchar_t text[500];
    text[0] = 0;
    if (g_logErr != NO_ERROR) {   // die Liste zeigt dann den Stand des letzten erfolgreichen Lesens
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
    } else if (!g_logN) {
        StrCopy(text, _countof(text), T(L"Noch keine Einträge. Der Dienst schreibt nur Zustandswechsel ins Protokoll."));
    } else if (!g_rowN) {
        StrCopy(text, _countof(text), g_filter == IDC_LOGF_ERROR ? T(L"Keine Fehler und Warnungen in den letzten Einträgen.") : T(L"Kein Tunnelwechsel in den letzten Einträgen."));
    }
    return text;
}

void LayoutLog() {
    HWND lb = Item(IDC_LOG);
    RECT rc;
    GetClientRect(lb, &rc);
    // Bildlaufleiste kommt oder geht mit den Hoehen: hoechstens einmal nachziehen
    for (int pass = 0; pass < 2; ++pass) {
        g_rowW = rc.right;
        SetRowHeights();
        GetClientRect(lb, &rc);
        if (rc.right == g_rowW) break;
    }
    InvalidateRect(lb, nullptr, TRUE);
}

void SetLogFilter(int id) {
    if (id == g_filter) return;
    g_filter = id;
    g_rowN = 0;   // andere Auswahl: oben beginnen
    RebuildRows();
    LogPageChanged();
}

void DrawLogItem(const DRAWITEMSTRUCT* d) {
    const int i = static_cast<int>(d->itemID);
    HDC dc = d->hDC;
    const RECT r = d->rcItem;
    const int saved = SaveDC(dc);
    IntersectClipRect(dc, r.left, r.top, r.right, r.bottom);   // Listenfelder begrenzen das Zeichnen nicht auf die Zeile
    FillRectColor(dc, r, fc::Bg);
    if (i < 0 || i >= g_rowN) { RestoreDC(dc, saved); return; }
    const LogRow& lr = g_rows[i];
    if (lr.entry < 0) {
        wchar_t title[96];
        DayTitle(-1 - lr.entry, title, _countof(title));
        const RECT tr = { r.left, r.top, r.right, r.bottom - S(6) };
        DrawTextIn(dc, g_fontBold, fc::Text, tr, title, DT_LEFT | DT_BOTTOM | DT_SINGLELINE);
    } else {
        const LogEntry& e = g_log[lr.entry];
        const RECT card = { r.left, lr.first ? r.top : r.top - S(20), r.right, lr.last ? r.bottom : r.bottom + S(20) };
        FillRound(dc, card, S(8), fc::Surface, fc::Border);
        if (!lr.first) {
            const RECT line = { r.left + 1, r.top, r.right - 1, r.top + 1 };
            FillRectColor(dc, line, fc::Divider);
        }
        wchar_t when[32], head[_countof(e.text)];
        const wchar_t* rest = L"";
        EntryTime(lr.entry, when, _countof(when));
        SplitEntry(e, head, _countof(head), &rest);
        const bool error = e.type == EVENTLOG_ERROR_TYPE, warn = e.type == EVENTLOG_WARNING_TYPE;
        const int x = r.left + TextX(), w = g_rowW - TextX() - S(16), top = r.top + S(9);
        const int lh = FontLineHeight(g_fontBold), hh = TextHeight(g_fontBold, w, head);
        RECT tr = { r.left + S(16), top, x - S(28), top + lh };
        DrawTextIn(dc, g_fontSmall, fc::Text2, tr, when, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        FillDot(dc, x - S(16), top + lh / 2, S(4), error ? fc::Danger : warn ? fc::Orange : LogIsSwitch(e.text) ? fc::Blue : fc::GrayDot);
        tr = { x, top, x + w, top + hh };
        DrawTextIn(dc, g_fontBold, error ? fc::Danger : fc::Text, tr, head, DT_LEFT | DT_WORDBREAK);
        if (*rest) {
            tr = { x, top + hh + S(1), x + w, r.bottom - S(4) };
            DrawTextIn(dc, g_fontSmall, fc::Text2, tr, rest, DT_LEFT | DT_WORDBREAK | DT_END_ELLIPSIS);
        }
    }
    if ((d->itemState & ODS_FOCUS) && !(d->itemState & ODS_NOFOCUSRECT)) FocusRing(dc, r, S(2), S(2), S(6));
    RestoreDC(dc, saved);
}

// Protokollliste: Eingabe oder Doppelklick zeigt den ganzen Eintrag, Strg+C kopiert ihn.
LRESULT CALLBACK LogListProc(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR) {
    const bool open = (msg == WM_KEYDOWN && wp == VK_RETURN) || msg == WM_LBUTTONDBLCLK;
    if (msg == WM_GETDLGCODE && wp == VK_RETURN) return DLGC_WANTMESSAGE | DefSubclassProc(h, msg, wp, lp);
    if (open || (msg == WM_KEYDOWN && wp == 'C' && GetKeyState(VK_CONTROL) < 0)) {
        if (const LogEntry* e = SelectedEntry()) {
            wchar_t text[1000];
            EntryText(*e, text, _countof(text));
            if (open) Msg(g_main, text, e->type == EVENTLOG_ERROR_TYPE ? MB_ICONERROR : e->type == EVENTLOG_WARNING_TYPE ? MB_ICONWARNING : MB_ICONINFORMATION);
            else CopyText(text);
        }
        return 0;
    }
    if (msg == WM_NCDESTROY) RemoveWindowSubclass(h, LogListProc, id);
    return DefSubclassProc(h, msg, wp, lp);
}

void FillLog(bool force) {
    DWORD stampErr = NO_ERROR;
    const DWORD stamp = LogNewestRecord(stampErr);
    // Unveraenderter Stand (oder derselbe Fehler wie zuletzt): nichts neu lesen; neue Eintraege aendern stamp.
    if (!force && (stampErr == NO_ERROR ? stamp == g_logStamp : stampErr == g_logErr)) {
        if (Today() != g_rowsDay) RebuildRows();   // Mitternacht: "Heute" wird "Gestern"
        return;
    }
    // Nach einem Lesefehler erneut versuchen (g_logStamp blieb stehen), aber nicht bei jeder Statusabfrage.
    const ULONGLONG now = GetTickCount64();
    if (!force && g_logErr != NO_ERROR && stampErr == NO_ERROR && now - g_logFailTick < 10000) return;
    // Ganz lesen nur beim ersten Mal (oder nach Leeren des Protokolls, siehe ReadServiceLog); sonst nur das
    // Neue - auch beim Oeffnen der Seite, das sonst jedes Mal bis zu 20000 Saetze im Fenster-Thread liest.
    const DWORD errBefore = g_logErr;
    const unsigned genBefore = g_logGen;
    g_logErr = stampErr != NO_ERROR ? stampErr : ReadServiceLog(g_logLastRec == 0);
    if (g_logErr == NO_ERROR) {
        g_logStamp = stamp;   // erst nach Erfolg: sonst gaelte der Stand als gelesen und es gaebe keinen neuen Versuch
        g_logOkTime = NowFileTime();
    } else {
        g_logFailTick = now;
    }
    // Eintraege anderer Programme aendern den Stand auch: nur neu aufbauen, wenn sich hier etwas geaendert hat
    if (!force && g_logErr == errBefore && g_logGen == genBefore) return;
    RebuildRows();
    LogPageChanged();
}

void FreeEventLog() {
    if (g_log) {
        HeapFree(GetProcessHeap(), 0, g_log);
        g_log = nullptr;
        g_logN = 0;
        g_rowN = 0;
        g_logLastRec = 0;
        g_logErr = NO_ERROR;
    }
}

} // namespace wgas::gui
