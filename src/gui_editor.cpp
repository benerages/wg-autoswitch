// gui_editor.cpp - Modale Formulare und Admin-Tunnel-Editor (private Schluessel bleiben im Admin-Prozess).
#include "gui_internal.h"

namespace wgas::gui {

namespace {

struct Form {
    HWND hwnd;
    bool done;
    bool ok;
    bool (*onOk)(Form&);
    void* data;
};

struct TunnelForm {
    bool       isNew;
    bool       fromClipboard;
    DWORD      clipSeq;
    wchar_t    sourceFile[MAX_PATH];
    HiddenKeys keys;
};

void FreeSecret(wchar_t*& p) {
    if (!p) return;
    SecureZeroMemory(p, wcslen(p) * sizeof(wchar_t));
    HeapFree(GetProcessHeap(), 0, p);
    p = nullptr;
}

// w, h: Groesse des Client-Bereichs in Pixeln (die Formulare wachsen mit der Systemschrift).
HWND CreateForm(Form& f, HWND owner, const wchar_t* title, int w, int h) {
    RECT rc = { 0, 0, w, h };
    AdjustWindowRectExForDpi(&rc, WS_CAPTION | WS_SYSMENU, FALSE, WS_EX_DLGMODALFRAME, static_cast<UINT>(g_dpi));
    int x = CW_USEDEFAULT, y = CW_USEDEFAULT;
    if (owner && IsWindowVisible(owner)) {
        RECT o;
        GetWindowRect(owner, &o);
        x = o.left + ((o.right - o.left) - (rc.right - rc.left)) / 2;
        y = o.top + ((o.bottom - o.top) - (rc.bottom - rc.top)) / 2;
    }
    f.hwnd = CreateWindowExW(WS_EX_DLGMODALFRAME, kFormClass, title, WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN, x, y,
                             rc.right - rc.left, rc.bottom - rc.top, owner, nullptr, g_inst, &f);
    if (f.hwnd) {
        const BOOL dark = g_darkUi ? TRUE : FALSE;
        DwmSetWindowAttribute(f.hwnd, 20, &dark, sizeof dark);   // DWMWA_USE_IMMERSIVE_DARK_MODE
        const COLORREF caption = fc::Bg, captionText = fc::Text;
        DwmSetWindowAttribute(f.hwnd, 35, &caption, sizeof caption);
        DwmSetWindowAttribute(f.hwnd, 36, &captionText, sizeof captionText);
    }
    return f.hwnd;
}

bool RunForm(Form& f, HWND owner, int firstFocus) {
    EnumChildWindows(f.hwnd, ThemeChildProc, 0);
    if (owner) EnableWindow(owner, FALSE);
    ShowWindow(f.hwnd, SW_SHOW);
    SetFocus(GetDlgItem(f.hwnd, firstFocus));
    MSG msg;
    while (!f.done && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(f.hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (owner) { EnableWindow(owner, TRUE); SetForegroundWindow(owner); }
    // Privaten Schluessel bzw. Passwort vor dem Zerstoeren aus den Textfeldern leeren
    const int secretIds[] = { IDC_F_TEXT, IDC_PW1, IDC_PW2 };
    for (int id : secretIds)
        if (HWND ed = GetDlgItem(f.hwnd, id)) SetWindowTextW(ed, L"");
    DestroyWindow(f.hwnd);
    return f.ok;
}

// Einzeiliges Feld: Text senkrecht mittig wie im Hauptfenster.
void CenterEdit(HWND e) {
    if (!e) return;
    SetWindowSubclass(e, CenterEditSubclass, 3, 0);
    SetWindowPos(e, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
}

// Meldung mit lesbarer Fehlerursache: fmt enthaelt genau ein %ls.
void MsgError(HWND owner, const wchar_t* fmt, DWORD e) {
    wchar_t why[300], text[600];
    ErrorText(e, why, _countof(why));
    FormatBuf(text, _countof(text), fmt, why);
    Msg(owner, text, MB_ICONERROR);
}

// Startet exe und wartet ohne Zeitlimit auf das Ende, ohne das Fenster einzufrieren: Nachrichten werden
// weiter verarbeitet, owner ist so lange gesperrt. Der Kindprozess (wgas --gui) zeigt eigene Meldungen an;
// die Lesezeit des Benutzers darf dabei nicht als Zeitueberschreitung gelten.
// Rueckgabe: Exitcode; started = false, wenn der Prozess nicht gestartet werden konnte (Rueckgabe = Fehlercode).
DWORD RunAndWait(HWND owner, const wchar_t* exe, wchar_t* cmd, bool& started) {
    started = false;
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(exe, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return GetLastError();
    started = true;
    CloseHandle(pi.hThread);
    EnableWindow(owner, FALSE);
    bool quit = false;
    int quitCode = 0;
    for (;;) {
        const DWORD r = MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, INFINITE, QS_ALLINPUT);
        if (r == WAIT_OBJECT_0) break;
        if (r != WAIT_OBJECT_0 + 1) {   // WAIT_FAILED: ohne Nachrichtenschleife zu Ende warten
            WaitForSingleObject(pi.hProcess, INFINITE);
            break;
        }
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) { quit = true; quitCode = static_cast<int>(msg.wParam); continue; }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(owner, TRUE);
    SetForegroundWindow(owner);
    DWORD code = 1;
    if (!GetExitCodeProcess(pi.hProcess, &code)) code = 1;
    CloseHandle(pi.hProcess);
    if (quit) PostQuitMessage(quitCode);
    return code;
}

bool TunnelFormOk(Form& f) {
    TunnelForm& tf = *static_cast<TunnelForm*>(f.data);
    HWND h = f.hwnd;
    wchar_t name[64];
    if (GetText(GetDlgItem(h, IDC_F_NAME), name, _countof(name)) != TextRes::Ok || !IsValidTunnelName(name)) {
        Msg(h, T(L"Tunnelname: 1–32 Zeichen aus A–Z, a–z, 0–9, _ = + . -"), MB_ICONWARNING);
        return false;
    }
    HWND edit = GetDlgItem(h, IDC_F_TEXT);
    const int len = GetWindowTextLengthW(edit);
    // Jedes Zeichen braucht in UTF-8 mindestens ein Byte: mehr Zeichen als kMaxTunnelBytes sind sicher zu gross.
    if (len <= 0 || static_cast<DWORD>(len) > kMaxTunnelBytes) { Msg(h, T(L"Die Konfiguration ist leer oder zu gross."), MB_ICONWARNING); return false; }

    if (tf.isNew) {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        const bool exists = (scm && QueryTunnel(scm, name) != TState::Missing) || TunnelConfigExists(g_paths, name);
        if (scm) CloseServiceHandle(scm);
        if (exists && MessageBoxW(h, T(L"Ein Tunnel mit diesem Namen existiert bereits. Ersetzen?"), kTitle,
                                  MB_YESNO | MB_ICONQUESTION) != IDYES)
            return false;
    }

    HANDLE heap = GetProcessHeap();
    wchar_t* shown = static_cast<wchar_t*>(HeapAlloc(heap, 0, (static_cast<size_t>(len) + 1) * sizeof(wchar_t)));
    if (!shown) { Msg(h, T(L"Nicht genug Speicher."), MB_ICONERROR); return false; }
    GetWindowTextW(edit, shown, len + 1);
    bool unknownKey = false;
    wchar_t* text = RestoreTunnelKeys(shown, tf.keys, unknownKey);   // "(hidden)" -> gemerkte Schluessel
    FreeSecret(shown);
    if (text && unknownKey) {
        FreeSecret(text);
        Msg(h, T(L"Ein Schlüssel steht auf (hidden), lässt sich aber keinem gespeicherten Schlüssel zuordnen (zum Beispiel, weil der PublicKey des Peers geändert wurde). Bitte diesen Schlüssel neu eintragen."),
            MB_ICONWARNING);
        return false;
    }
    const int fullLen = text ? StrLen(text) : 0;
    char* utf8 = text ? static_cast<char*>(HeapAlloc(heap, 0, static_cast<size_t>(fullLen) * 3 + 1)) : nullptr;
    bool ok = false, tooBig = false;
    if (text && utf8) {
        const int bytes = WideCharToMultiByte(CP_UTF8, 0, text, fullLen, utf8, fullLen * 3, nullptr, nullptr);
        // Grenze des Dienstes gilt fuer die UTF-8-Bytes (mit den wieder eingesetzten Schluesseln).
        tooBig = bytes > 0 && static_cast<DWORD>(bytes) > kMaxTunnelBytes;
        // Arbeitskopie im geschuetzten Tunnelordner (nur SYSTEM/Admins, keine Reparse-Points), dann importieren.
        wchar_t dir[MAX_PATH], path[MAX_PATH];
        const bool pathsOk = FormatExact(dir, _countof(dir), L"%ls\\edit", g_paths.tunDir) &&
                             FormatExact(path, _countof(path), L"%ls\\%ls.conf", dir, name);
        bool wrote = false;
        if (pathsOk && !tooBig) {
            wchar_t sid[128] = L"", dataSddl[256];
            const bool haveSid = GetServiceSidString(sid, _countof(sid));
            if (AdminSddl(true, haveSid ? sid : nullptr, dataSddl, _countof(dataSddl)) &&
                CreateSecureDir(g_paths.dataDir, dataSddl) &&
                CreateSecureDir(g_paths.tunDir, kSddlAdminDir) &&
                CreateSecureDir(dir, kSddlAdminDir) && !IsReparsePoint(path)) {
                HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                DWORD w = 0;
                wrote = file != INVALID_HANDLE_VALUE && bytes > 0 &&
                        WriteFile(file, utf8, static_cast<DWORD>(bytes), &w, nullptr) && w == static_cast<DWORD>(bytes);
                if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
            }
        }
        SecureZeroMemory(text, (static_cast<size_t>(fullLen) + 1) * sizeof(wchar_t));
        SecureZeroMemory(utf8, static_cast<size_t>(fullLen) * 3 + 1);
        if (wrote) {
            // wgas import verschluesselt die Konfiguration (DPAPI, .conf.dpapi) und installiert den Tunneldienst.
            wchar_t exe[MAX_PATH], cmd[MAX_PATH * 2 + 64];
            WgasExe(exe, MAX_PATH);
            if (FormatExact(cmd, _countof(cmd), L"\"%ls\" --gui import \"%ls\"", exe, path)) {
                bool started = false;
                const DWORD code = RunAndWait(h, exe, cmd, started);
                if (!started) MsgError(h, T(L"wgas.exe konnte nicht gestartet werden: %ls"), code);
                ok = started && code == 0;   // sonst hat wgas.exe die Ursache bereits selbst gemeldet
            } else {
                Msg(h, T(L"wgas.exe konnte nicht gestartet werden."), MB_ICONERROR);
            }
        } else if (tooBig) {
            Msg(h, T(L"Die Konfiguration ist leer oder zu gross."), MB_ICONWARNING);
        } else {
            Msg(h, T(L"Die Arbeitskopie konnte nicht geschrieben werden."), MB_ICONERROR);
        }
        // Erst nach dem Ende von wgas.exe loeschen (der Import liest die Datei bis zuletzt).
        if (pathsOk && !WipeFile(path)) {
            wchar_t warn[MAX_PATH + 200];
            FormatBuf(warn, _countof(warn), T(L"Die Arbeitskopie mit dem privaten Schlüssel konnte nicht gelöscht werden. Bitte von Hand löschen:\n%ls"), path);
            Msg(h, warn, MB_ICONWARNING);
        }
    } else {
        Msg(h, T(L"Nicht genug Speicher."), MB_ICONERROR);
    }
    if (text) HeapFree(heap, 0, text);
    if (utf8) HeapFree(heap, 0, utf8);
    if (!ok) return false;
    SecureZeroMemory(&tf.keys, sizeof tf.keys);

    // Privaten Schluessel nur dann aus der Zwischenablage loeschen, wenn er dort noch unveraendert steht.
    if (tf.fromClipboard && GetClipboardSequenceNumber() == tf.clipSeq && OpenClipboard(h)) {
        EmptyClipboard();
        CloseClipboard();
    }
    if (tf.sourceFile[0] &&
        MessageBoxW(h, T(L"Tunnel importiert.\n\nDie Quelldatei enthält den privaten Schlüssel. Jetzt löschen?"), kTitle,
                    MB_YESNO | MB_ICONQUESTION) == IDYES &&
        !WipeFile(tf.sourceFile)) {
        MsgError(h, T(L"Die Quelldatei konnte nicht gelöscht werden: %ls"), GetLastError());
    }
    return true;
}

// Dekodiert UTF-8 (mit oder ohne BOM) oder ANSI. Rueckgabe: NO_ERROR und out (HeapAlloc) oder Fehlercode.
DWORD DecodeText(const BYTE* raw, DWORD n, wchar_t*& out) {
    out = nullptr;
    const DWORD skip = (n >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) ? 3 : 0;
    if (n <= skip) return ERROR_HANDLE_EOF;
    const char* src = reinterpret_cast<const char*>(raw + skip);
    const int len = static_cast<int>(n - skip);
    UINT cp = CP_UTF8;
    int wlen = MultiByteToWideChar(cp, MB_ERR_INVALID_CHARS, src, len, nullptr, 0);
    if (wlen <= 0) { cp = CP_ACP; wlen = MultiByteToWideChar(cp, 0, src, len, nullptr, 0); }
    if (wlen <= 0) return ERROR_INVALID_DATA;
    out = static_cast<wchar_t*>(HeapAlloc(GetProcessHeap(), 0, (static_cast<size_t>(wlen) + 1) * sizeof(wchar_t)));
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    MultiByteToWideChar(cp, 0, src, len, out, wlen);
    out[wlen] = 0;
    return NO_ERROR;
}

// Liest eine Datei (UTF-8 oder ANSI) als Text. Rueckgabe: NO_ERROR und out (HeapAlloc) oder Fehlercode
// (ERROR_HANDLE_EOF = leer, ERROR_FILE_TOO_LARGE = groesser als 64 KB).
DWORD ReadTextFile(const wchar_t* path, wchar_t*& out) {
    out = nullptr;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return GetLastError();
    LARGE_INTEGER size;
    size.QuadPart = 0;
    DWORD err = NO_ERROR;
    if (!GetFileSizeEx(f, &size)) err = GetLastError();
    else if (size.QuadPart == 0) err = ERROR_HANDLE_EOF;
    else if (size.QuadPart > kMaxTunnelBytes) err = ERROR_FILE_TOO_LARGE;
    if (err == NO_ERROR) {
        HANDLE heap = GetProcessHeap();
        const DWORD n = static_cast<DWORD>(size.QuadPart);
        BYTE* raw = static_cast<BYTE*>(HeapAlloc(heap, 0, n));
        DWORD got = 0;
        if (!raw) {
            err = ERROR_NOT_ENOUGH_MEMORY;
        } else {
            if (!ReadFile(f, raw, n, &got, nullptr)) err = GetLastError();
            else if (got != n) err = ERROR_READ_FAULT;
            else err = DecodeText(raw, n, out);
            SecureZeroMemory(raw, n);
            HeapFree(heap, 0, raw);
        }
    }
    CloseHandle(f);
    return err;
}

// Meldung zu einem Lesefehler einer Konfigurationsdatei.
void MsgReadError(DWORD e) {
    if (e == ERROR_HANDLE_EOF) Msg(nullptr, T(L"Die Datei ist leer."), MB_ICONERROR);
    else if (e == ERROR_FILE_TOO_LARGE) Msg(nullptr, T(L"Die Datei ist zu gross für eine WireGuard-Konfiguration (höchstens 64 KB)."), MB_ICONERROR);
    else if (e == ERROR_NOT_ENOUGH_MEMORY) Msg(nullptr, T(L"Nicht genug Speicher."), MB_ICONERROR);
    else MsgError(nullptr, T(L"Die Datei konnte nicht gelesen werden: %ls"), e);
}

// Einzelne \n in \r\n wandeln (Edit-Steuerelement braucht CRLF).
wchar_t* ToCrLf(const wchar_t* in) {
    size_t n = 0, lf = 0;
    for (; in[n]; ++n) if (in[n] == L'\n' && (n == 0 || in[n - 1] != L'\r')) ++lf;
    HANDLE heap = GetProcessHeap();
    wchar_t* out = static_cast<wchar_t*>(HeapAlloc(heap, 0, (n + lf + 1) * sizeof(wchar_t)));
    if (!out) return nullptr;
    size_t o = 0;
    for (size_t i = 0; i < n; ++i) {
        if (in[i] == L'\n' && (i == 0 || in[i - 1] != L'\r')) out[o++] = L'\r';
        out[o++] = in[i];
    }
    out[o] = 0;
    return out;
}

void SuggestName(const wchar_t* path, wchar_t* out) {
    const wchar_t* base = path;
    for (const wchar_t* p = path; *p; ++p) if (*p == L'\\' || *p == L'/') base = p + 1;
    int o = 0;
    for (const wchar_t* p = base; *p && o < kNameLen - 1; ++p) {
        if (*p == L'.' && StrIEq(p, L".conf")) break;
        const wchar_t c = *p;
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') ||
                        c == L'_' || c == L'=' || c == L'+' || c == L'.' || c == L'-';
        out[o++] = ok ? c : L'-';
    }
    out[o] = 0;
}

// Passwortdialog der Sicherung (siehe AskBackupPassword).
constexpr int kBackupPwMax = 256;   // wie wgas.exe (kMaxPwChars)

struct PwForm {
    PwMode   mode;
    wchar_t* out;
    int      cap;
};

bool PwFormOk(Form& f) {
    PwForm& pf = *static_cast<PwForm*>(f.data);
    static wchar_t a[kBackupPwMax + 2], b[kBackupPwMax + 2];
    GetWindowTextW(GetDlgItem(f.hwnd, IDC_PW1), a, _countof(a));
    const int an = StrLen(a);
    int chars = 0;   // Codepunkte: niedrige Surrogate zaehlen nicht
    for (int i = 0; i < an; ++i) if (a[i] < 0xDC00 || a[i] > 0xDFFF) ++chars;
    const wchar_t* problem = nullptr;
    int focus = IDC_PW1;
    if (an == 0) {
        problem = T(L"Bitte ein Passwort eingeben.");
    } else if (an >= pf.cap) {
        problem = T(L"Das Passwort ist zu lang.");
    } else if (pf.mode != PwMode::Restore) {
        GetWindowTextW(GetDlgItem(f.hwnd, IDC_PW2), b, _countof(b));
        bool ascii = true;
        for (int i = 0; i < an; ++i) ascii = ascii && a[i] >= 0x20 && a[i] <= 0x7E;
        if (chars < kMinBackupPasswordChars) {
            problem = T(L"Das Passwort muss mindestens 8 Zeichen lang sein.");
        } else if (pf.mode == PwMode::ZipExport && !ascii) {
            problem = T(L"Für das ZIP-Archiv bitte nur Buchstaben ohne Umlaute, Ziffern, Leer- und Satzzeichen verwenden. Andere Zeichen kodieren ZIP-Programme unterschiedlich.");
        } else if (!StrEq(a, b)) {
            problem = T(L"Die beiden Passwörter stimmen nicht überein.");
            focus = IDC_PW2;
        }
    }
    if (!problem) StrCopy(pf.out, static_cast<SizeT>(pf.cap), a);
    SecureZeroMemory(a, sizeof a);
    SecureZeroMemory(b, sizeof b);
    if (problem) {
        Msg(f.hwnd, problem, MB_ICONWARNING);
        SetFocus(GetDlgItem(f.hwnd, focus));
        return false;
    }
    return true;
}

} // namespace

bool AskBackupPassword(HWND owner, PwMode mode, wchar_t* out, int cap) {
    out[0] = 0;
    const bool backup = mode != PwMode::Restore;   // neues Passwort: zweimal eingeben
    const bool zip = mode == PwMode::ZipExport;
    PwForm pf = { mode, out, cap };
    Form f;
    ZeroBytes(&f, sizeof f);
    f.onOk = PwFormOk;
    f.data = &pf;
    // Masse in Pixeln; Hinweis, Felder und Knoepfe wachsen mit der Systemschrift (bei Standardgroesse wie
    // entworfen: Hinweis 50, Felder 26 im Abstand 34, Knoepfe 28).
    const int w = S(440);
    const wchar_t* hintText = zip
        ? T(L"Das ZIP-Archiv enthält die privaten Schlüssel deiner Tunnel und ist nur durch dieses Passwort geschützt. Wähle ein starkes Passwort ohne Umlaute. Öffnen lässt es sich mit 7-Zip, WinRAR oder Keka, nicht mit dem Windows-Explorer.")
        : backup
        ? T(L"Die Sicherung enthält die privaten Schlüssel deiner Tunnel und ist nur durch dieses Passwort geschützt. Ohne das Passwort lässt sie sich nicht wiederherstellen.")
        : T(L"Gib das Passwort ein, mit dem die Sicherung erstellt wurde.");
    const wchar_t* okText = zip ? T(L"Exportieren") : backup ? T(L"Sichern") : T(L"Wiederherstellen");
    const wchar_t* cancelText = T(L"Abbrechen");
    const int th = TextHeight(g_font, w - S(24), hintText);
    const int hintH = th > S(50) ? th : S(50);
    const int fieldH = FitHeight(S(26), g_font, S(8));
    const int rowY = S(12) + hintH + S(10), pitch = fieldH + S(8);
    const int rows = backup ? 2 : 1;
    const int btnH = FitHeight(S(28), g_font, S(10));
    const int btnY = rowY + rows * pitch + S(10);
    const int okW = FitWidth(S(120), g_font, okText, S(24)), cancelW = FitWidth(S(100), g_font, cancelText, S(24));
    const wchar_t* title = zip ? T(L"Als ZIP exportieren – Passwort") : backup ? T(L"Sichern – Passwort") : T(L"Wiederherstellen – Passwort");
    if (!CreateForm(f, owner, title, w, btnY + btnH + S(14)))
        return false;
    HWND h = f.hwnd;
    HWND hint = Ctl(h, L"STATIC", hintText, SS_LEFT | SS_NOPREFIX, IDC_F_HINT);
    MoveWindow(hint, S(12), S(12), w - S(24), hintH, FALSE);
    const int ids[2] = { IDC_PW1, IDC_PW2 };
    const wchar_t* labels[2] = { T(L"Passwort:"), T(L"Wiederholen:") };
    for (int i = 0; i < rows; ++i) {
        HWND lbl = Ctl(h, L"STATIC", labels[i], SS_LEFT | SS_CENTERIMAGE | SS_ENDELLIPSIS, -1);
        MoveWindow(lbl, S(12), rowY + i * pitch, S(130), fieldH, FALSE);   // so hoch wie das Feld: gemeinsame Mitte
        HWND ed = Ctl(h, WC_EDITW, L"", ES_AUTOHSCROLL | ES_PASSWORD | WS_TABSTOP, ids[i], WS_EX_CLIENTEDGE);
        SendMessageW(ed, EM_SETLIMITTEXT, static_cast<WPARAM>(kBackupPwMax), 0);
        MoveWindow(ed, S(146), rowY + i * pitch, w - S(158), fieldH, FALSE);
        CenterEdit(ed);
    }
    HWND ok = Ctl(h, WC_BUTTONW, okText, BS_DEFPUSHBUTTON | WS_TABSTOP, IDOK);
    HWND cancel = Ctl(h, WC_BUTTONW, cancelText, BS_PUSHBUTTON | WS_TABSTOP, IDCANCEL);
    MoveWindow(ok, w - S(12) - cancelW - S(8) - okW, btnY, okW, btnH, FALSE);
    MoveWindow(cancel, w - S(12) - cancelW, btnY, cancelW, btnH, FALSE);
    const bool done = RunForm(f, owner, IDC_PW1);
    if (!done) SecureZeroMemory(out, static_cast<SizeT>(cap) * sizeof(wchar_t));
    return done;
}

LRESULT CALLBACK FormProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    Form* f = reinterpret_cast<Form*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
    case WM_NCCREATE:
        SetWindowLongPtrW(hwnd, GWLP_USERDATA,
                          reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams));
        break;
    case WM_ERASEBKGND:
        if (g_brBg) {
            RECT rc;
            GetClientRect(hwnd, &rc);
            FillRect(reinterpret_cast<HDC>(wp), &rc, g_brBg);
            return 1;
        }
        break;
    case WM_CTLCOLORSTATIC:
        if (g_brBg) {
            HDC dc = reinterpret_cast<HDC>(wp);
            const int id = GetDlgCtrlID(reinterpret_cast<HWND>(lp));
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, id == IDC_F_HINT ? fc::Text2 : fc::Text);
            SetBkColor(dc, fc::Bg);
            return reinterpret_cast<LRESULT>(g_brBg);
        }
        break;
    case WM_CTLCOLOREDIT:
        if (g_brSurface) {
            HDC dc = reinterpret_cast<HDC>(wp);
            SetTextColor(dc, fc::Text);
            SetBkColor(dc, fc::Surface);
            return reinterpret_cast<LRESULT>(g_brSurface);
        }
        break;
    case WM_COMMAND:
        if (!f) break;
        if (LOWORD(wp) == IDOK) {
            if (f->onOk(*f)) { f->ok = true; f->done = true; }
            return 0;
        }
        if (LOWORD(wp) == IDCANCEL) { f->done = true; return 0; }
        break;
    case WM_CLOSE:
        if (f) f->done = true;
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int RunTunnelEditor(const wchar_t* mode, const wchar_t* arg) {
    if (!IsElevatedAdmin()) { Msg(nullptr, T(L"Der Tunnel-Editor braucht Administratorrechte."), MB_ICONERROR); return 1; }
    ApplyPalette(WantDark());
    if (!g_brBg) g_brBg = CreateSolidBrush(fc::Bg);
    if (!g_brSurface) g_brSurface = CreateSolidBrush(fc::Surface);

    TunnelForm tf;
    ZeroBytes(&tf, sizeof tf);
    wchar_t name[kNameLen] = L"";
    wchar_t* text = nullptr;
    HANDLE heap = GetProcessHeap();

    if (StrEq(mode, L"--edit")) {
        if (!arg || !IsValidTunnelName(arg)) return 2;
        StrCopy(name, kNameLen, arg);
        // Gespeicherte Konfiguration (DPAPI-verschluesselt oder Altbestand im Klartext) nur im Speicher entschluesseln.
        BYTE* raw = nullptr;
        DWORD rawLen = 0;
        if (!ReadTunnelConfig(g_paths, arg, raw, rawLen)) {
            const DWORD e = GetLastError();
            if (e == ERROR_FILE_NOT_FOUND)
                Msg(nullptr, T(L"Die Konfiguration dieses Tunnels liegt nicht im WG-AutoSwitch-Ordner (nicht über WG-AutoSwitch importiert)."), MB_ICONERROR);
            else
                MsgError(nullptr, T(L"Die Konfiguration dieses Tunnels konnte nicht gelesen werden: %ls"), e);
            return 1;
        }
        const DWORD e = DecodeText(raw, rawLen, text);
        if (raw) { SecureZeroMemory(raw, rawLen); LocalFree(raw); }
        if (e != NO_ERROR) { MsgReadError(e); return 1; }
    } else if (StrEq(mode, L"--clip")) {
        tf.isNew = tf.fromClipboard = true;
        tf.clipSeq = GetClipboardSequenceNumber();
        if (!OpenClipboard(nullptr)) {
            MsgError(nullptr, T(L"Die Zwischenablage konnte nicht geöffnet werden: %ls"), GetLastError());
            return 1;
        }
        {
            HANDLE data = GetClipboardData(CF_UNICODETEXT);
            const wchar_t* src = data ? static_cast<const wchar_t*>(GlobalLock(data)) : nullptr;
            if (src) {
                const size_t n = wcslen(src);
                if (n <= kMaxTunnelBytes) {
                    text = static_cast<wchar_t*>(HeapAlloc(heap, 0, (n + 1) * sizeof(wchar_t)));
                    if (text) StrCopy(text, n + 1, src);
                }
                GlobalUnlock(data);
            }
            CloseClipboard();
        }
        if (!text || !ContainsI(text, L"[Interface]")) {
            Msg(nullptr, T(L"Die Zwischenablage enthält keine WireGuard-Konfiguration ([Interface] fehlt).\n\nIn OPNsense: VPN › WireGuard › Peer generator, Konfiguration kopieren."), MB_ICONWARNING);
            if (text) { SecureZeroMemory(text, wcslen(text) * sizeof(wchar_t)); HeapFree(heap, 0, text); }
            return 1;
        }
        StrCopy(name, kNameLen, L"wg-");
    } else {   // --new [datei]
        tf.isNew = true;
        if (arg && arg[0]) {
            const DWORD e = ReadTextFile(arg, text);
            if (e != NO_ERROR) { MsgReadError(e); return 1; }
            StrCopy(tf.sourceFile, MAX_PATH, arg);
            SuggestName(arg, name);
        }
    }
    wchar_t* full = text ? ToCrLf(text) : nullptr;
    wchar_t* crlf = full ? HideTunnelKeys(full, tf.keys) : nullptr;   // Schluessel nicht anzeigen
    const bool noMem = text && !crlf;
    FreeSecret(full);
    FreeSecret(text);
    if (noMem) { SecureZeroMemory(&tf.keys, sizeof tf.keys); Msg(nullptr, T(L"Nicht genug Speicher."), MB_ICONERROR); return 1; }

    Form f;
    ZeroBytes(&f, sizeof f);
    f.onOk = TunnelFormOk;
    f.data = &tf;
    CreateFonts();
    wchar_t title[96];
    FormatBuf(title, _countof(title), tf.isNew ? T(L"Tunnel importieren – %ls") : T(L"Tunnel bearbeiten – %ls"), kTitle);
    // Masse in Pixeln; Namenszeile, Hinweis und Knoepfe wachsen mit der Systemschrift (bei Standardgroesse
    // wie entworfen: 620 x 560, Hinweis 60, Knoepfe 92 x 28).
    const int w = S(620);
    const wchar_t* hintText = T(L"Private Schlüssel werden als (hidden) angezeigt und beim Speichern beibehalten; zum Ändern den neuen Schlüssel eintragen. Die Konfiguration wird verschlüsselt (DPAPI) im geschützten Ordner gespeichert (nur SYSTEM/Administratoren). Für einen Kill-Switch AllowedIPs = 0.0.0.0/0, ::/0 verwenden.");
    const wchar_t* okText = T(L"Speichern");
    const wchar_t* cancelText = T(L"Abbrechen");
    const int nameH = FitHeight(S(24), g_font, S(8));
    const int textY = S(12) + nameH + S(10), textH = S(396);
    const int th = TextHeight(g_font, w - S(24), hintText);
    const int hintY = textY + textH + S(8), hintH = th > S(60) ? th : S(60);
    const int btnH = FitHeight(S(28), g_font, S(10));
    const int btnY = hintY + hintH + S(10);
    const int okW = FitWidth(S(92), g_font, okText, S(24)), cancelW = FitWidth(S(92), g_font, cancelText, S(24));
    if (!CreateForm(f, nullptr, title, w, btnY + btnH + S(12))) {
        FreeSecret(crlf);
        SecureZeroMemory(&tf.keys, sizeof tf.keys);
        return 1;
    }
    HWND h = f.hwnd;
    HWND lbl = Ctl(h, L"STATIC", T(L"Tunnelname:"), SS_LEFT | SS_CENTERIMAGE | SS_ENDELLIPSIS, -1);
    MoveWindow(lbl, S(12), S(12), S(100), nameH, FALSE);   // so hoch wie das Feld: gemeinsame Mitte
    HWND nameEdit = Ctl(h, WC_EDITW, name, ES_AUTOHSCROLL | WS_TABSTOP | (tf.isNew ? 0 : ES_READONLY), IDC_F_NAME, WS_EX_CLIENTEDGE);
    SendMessageW(nameEdit, EM_SETLIMITTEXT, kNameLen - 1, 0);
    MoveWindow(nameEdit, S(116), S(12), S(250), nameH, FALSE);
    CenterEdit(nameEdit);
    HWND edit = Ctl(h, WC_EDITW, crlf ? crlf : L"[Interface]\r\nPrivateKey = \r\nAddress = \r\nDNS = \r\n\r\n[Peer]\r\nPublicKey = \r\nAllowedIPs = 0.0.0.0/0, ::/0\r\nEndpoint = \r\n",
                    ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_WANTRETURN | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP,
                    IDC_F_TEXT, WS_EX_CLIENTEDGE);
    SendMessageW(edit, WM_SETFONT, reinterpret_cast<WPARAM>(g_mono), TRUE);
    MoveWindow(edit, S(12), textY, w - S(24), textH, FALSE);
    FreeSecret(crlf);
    HWND hint = Ctl(h, L"STATIC", hintText, SS_LEFT, IDC_F_HINT);
    MoveWindow(hint, S(12), hintY, w - S(24), hintH, FALSE);
    HWND ok = Ctl(h, WC_BUTTONW, okText, BS_DEFPUSHBUTTON | WS_TABSTOP, IDOK);
    HWND cancel = Ctl(h, WC_BUTTONW, cancelText, BS_PUSHBUTTON | WS_TABSTOP, IDCANCEL);
    MoveWindow(ok, w - S(12) - cancelW - S(6) - okW, btnY, okW, btnH, FALSE);
    MoveWindow(cancel, w - S(12) - cancelW, btnY, cancelW, btnH, FALSE);
    const bool saved = RunForm(f, nullptr, tf.isNew ? IDC_F_NAME : IDC_F_TEXT);
    SecureZeroMemory(&tf.keys, sizeof tf.keys);
    return saved ? 0 : 1;
}

} // namespace wgas::gui
