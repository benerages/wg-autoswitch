// gui_flyout.cpp - Tray-Flyout (Layout A): kleines Fenster ueber der Taskleiste fuer den Alltag.
#include "gui_internal.h"

namespace wgas::gui {

HWND g_flyout;

namespace {

constexpr UINT_PTR kFlyTimer = 1;
constexpr int      kFlyW     = 360;   // Breite in DIP

FlyState  g_fs;
int       g_fdpi = 96;
HFONT     g_ffNormal, g_ffSmall, g_ffBold, g_ffHead, g_ffIcon, g_ffShield;
ULONGLONG g_flyHiddenAt;     // Zeitpunkt des letzten Schliessens (Klick aufs Symbol bei offenem Flyout)
POINT     g_flyClick;        // Klickpunkt als Ersatz, falls die Lage des Symbols nicht ermittelbar ist
RECT      g_rcCard, g_rcNet, g_rcTun, g_rcPause, g_rcFoot;
int       g_portalLineY = -1;   // Trennlinie ueber dem Portal-Link in der Netzkarte (-1 = keine)

const wchar_t* PortalLinkText() { return T(L"Anmeldeseite? Im Portal anmelden"); }

// Hoehen und Breiten, die mit der Systemschrift wachsen (bei Standardgroesse wie entworfen). FlyoutLayout
// berechnet sie, Zeichnen und Knoepfe verwenden dieselben Werte.
struct FlyMetrics {
    int headH, statsH, mainH;            // Karte: Ueberschrift, Datenzeile, Hauptknopf
    int netTopH, netTitleH, netSubH;     // Netzkarte: oberer Teil, Netzname, Unterzeile
    int trustH, trustW, linkH;           // "Als vertraut speichern", "Standorteinstellungen oeffnen"
    int tunHeadH, tunRowH, statusW;      // Tunnelliste: Kopf, Zeile, Zustandsspalte (ohne rechten Rand)
    int pauseH, footH;
};
FlyMetrics g_fm;

int FS(int v) { return MulDiv(v, g_fdpi, 96); }

const wchar_t* NoTunnelText() { return T(L"Noch kein Tunnel – über «Regeln und Tunnel verwalten» importieren."); }

constexpr int kNetTopH = 60;   // Netzkarte: Netzname und Unterzeile (DIP); darunter ggf. der Standorthinweis
int LocTextWidth(int inner) { return inner - 2 * FS(14); }

// Kurzbeschriftung der Pausenknoepfe; der Fenstertext (fuer Bildschirmleser) ist ausgeschrieben wie im Tray-Menue.
const wchar_t* PauseLabel(int id) {
    return id == IDF_P15 ? T(L"15 min") : id == IDF_P60 ? T(L"1 h") : T(L"8 h");
}

void MeasureFlyout() {
    g_fm.headH = FitHeight(FS(30), g_ffHead, FS(2));
    g_fm.statsH = FitHeight(FS(18), g_ffSmall, FS(2));
    g_fm.mainH = FitHeight(FS(36), g_ffBold, FS(12));
    g_fm.netTitleH = FitHeight(FS(20), g_ffBold, FS(2));
    g_fm.netSubH = FitHeight(FS(18), g_ffSmall, FS(2));
    const int top = g_fm.netTitleH + g_fm.netSubH + FS(22);
    g_fm.netTopH = top > FS(kNetTopH) ? top : FS(kNetTopH);
    g_fm.trustH = FitHeight(FS(30), g_ffBold, FS(8));
    if (g_fm.trustH > g_fm.netTopH - FS(4)) g_fm.trustH = g_fm.netTopH - FS(4);
    g_fm.linkH = FitHeight(FS(28), g_ffBold, FS(8));
    g_fm.tunHeadH = FitHeight(FS(30), g_ffSmall, FS(8));
    g_fm.tunRowH = FitHeight(FS(40), g_ffBold, FS(12));
    int sw = FS(96);
    const wchar_t* states[] = { T(L"verbunden"), T(L"Verbinden"), T(L"Trennen"), StateText(static_cast<int>(TState::StartPending)),
                                StateText(static_cast<int>(TState::StopPending)) };
    for (const wchar_t* t : states) sw = FitWidth(sw, g_ffBold, t, 0);
    g_fm.statusW = sw;
    g_fm.pauseH = FitHeight(FS(30), g_ffNormal, FS(8));
    g_fm.footH = FitHeight(FS(42), g_ffBold, FS(16));
}

void CreateFlyoutFonts() {
    HFONT* all[] = { &g_ffNormal, &g_ffSmall, &g_ffBold, &g_ffHead, &g_ffIcon, &g_ffShield };
    for (HFONT* f : all) if (*f) { DeleteObject(*f); *f = nullptr; }
    NONCLIENTMETRICSW ncm;
    ZeroMemory(&ncm, sizeof ncm);
    ncm.cbSize = sizeof ncm;
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0, static_cast<UINT>(g_fdpi));
    LOGFONTW lf = ncm.lfMessageFont;
    const LONG base = lf.lfHeight;
    FormatBuf(lf.lfFaceName, LF_FACESIZE, L"Segoe UI Variable Text");
    g_ffNormal = CreateFontIndirectW(&lf);
    lf.lfHeight = MulDiv(base, 12, 14);
    g_ffSmall = CreateFontIndirectW(&lf);
    lf.lfHeight = base;
    lf.lfWeight = FW_SEMIBOLD;
    g_ffBold = CreateFontIndirectW(&lf);
    lf.lfHeight = MulDiv(base, 20, 14);
    FormatBuf(lf.lfFaceName, LF_FACESIZE, L"Segoe UI Variable Display");
    g_ffHead = CreateFontIndirectW(&lf);
    lf.lfHeight = MulDiv(base, 16, 12);
    lf.lfWeight = FW_NORMAL;
    FormatBuf(lf.lfFaceName, LF_FACESIZE, L"Segoe Fluent Icons");
    g_ffIcon = CreateFontIndirectW(&lf);
    lf.lfHeight = base;
    g_ffShield = CreateFontIndirectW(&lf);
}

void PlaceFlyout(int w, int h) {
    RECT icon = { g_flyClick.x, g_flyClick.y, g_flyClick.x + 1, g_flyClick.y + 1 };
    NOTIFYICONIDENTIFIER nii;
    ZeroMemory(&nii, sizeof nii);
    nii.cbSize = sizeof nii;
    nii.hWnd = g_main;
    nii.uID = g_nid.uID;
    RECT r;
    if (SUCCEEDED(Shell_NotifyIconGetRect(&nii, &r)) && r.right > r.left) icon = r;
    MONITORINFO mi;
    ZeroMemory(&mi, sizeof mi);
    mi.cbSize = sizeof mi;
    GetMonitorInfoW(MonitorFromRect(&icon, MONITOR_DEFAULTTONEAREST), &mi);
    const RECT wa = mi.rcWork, mon = mi.rcMonitor;
    const int gap = FS(12);
    const int cx = (icon.left + icon.right) / 2, cy = (icon.top + icon.bottom) / 2;
    auto clamp = [](int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; };
    int x = clamp(cx - w / 2, wa.left + gap, wa.right - gap - w);
    int y = wa.bottom - gap - h;
    if (wa.top > mon.top) y = wa.top + gap;
    else if (wa.left > mon.left || wa.right < mon.right) {
        x = wa.left > mon.left ? wa.left + gap : wa.right - gap - w;
        y = clamp(cy - h / 2, wa.top + gap, wa.bottom - gap - h);
    }
    SetWindowPos(g_flyout, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE | (FlyoutVisible() ? SWP_NOZORDER : 0));
}

void FlyoutLayout() {
    const int W = FS(kFlyW), pad = FS(16), gap = FS(12);
    const int inner = W - 2 * pad;
    auto place = [](int id, int x, int y, int w, int h, bool show) {
        HWND c = GetDlgItem(g_flyout, id);
        SetWindowPos(c, nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE | (show ? SWP_SHOWWINDOW : SWP_HIDEWINDOW));
    };
    int y = FS(10);
    place(IDF_GEAR, W - pad + FS(6) - FS(32), y, FS(32), FS(32), true);
    y += FS(32) + FS(8);

    MeasureFlyout();
    const int cp = FS(16), cw = inner - 2 * cp;
    const bool hasAction = g_fs.actionCmd != FlyAction::None;
    const int reasonH = g_fs.reason[0] ? TextHeight(g_ffNormal, cw, g_fs.reason) : 0;
    int ch = cp + g_fm.headH + FS(6) + reasonH;
    if (g_fs.stats[0]) ch += FS(6) + g_fm.statsH;
    const int btnY = y + ch + FS(12);
    if (hasAction) ch += FS(12) + g_fm.mainH;
    ch += cp;
    g_rcCard = { pad, y, pad + inner, y + ch };
    place(IDF_MAIN, pad + cp, btnY, cw, g_fm.mainH, hasAction);
    SetDlgItemTextW(g_flyout, IDF_MAIN, g_fs.action);
    // Schaltbefehle sind gesperrt, solange ein Befehl laeuft; "Oeffnen" bleibt bedienbar.
    EnableWindow(GetDlgItem(g_flyout, IDF_MAIN), !g_fs.actionOff);
    y += ch + gap;

    if (g_m.connected && g_m.nIf > 0) {   // ohne Netz sagt es schon die Karte oben
        // Standorthinweis: Infozeile unter dem Netznamen, darunter "Standorteinstellungen oeffnen"
        const int lth = g_fs.locHint ? TextHeight(g_ffSmall, LocTextWidth(inner), LocationHintText()) : 0;
        const int top = g_fm.netTopH, linkH = g_fm.linkH;
        const int locH = top + (g_fs.locHint ? FS(8) + lth + FS(2) + linkH + FS(6) : 0);
        // Portal-Link unter einer Trennlinie am Ende der Netzkarte
        const int nh = locH + (g_fs.portalLink ? FS(4) + linkH + FS(4) : 0);
        g_rcNet = { pad, y, pad + inner, y + nh };
        const wchar_t* trust = g_fs.netRule[0] ? T(L"Regel ansehen") : T(L"Als vertraut speichern");
        SetDlgItemTextW(g_flyout, IDF_TRUST, trust);
        g_fm.trustW = TextWidth(g_ffBold, trust) + FS(16);   // Text endet am rechten Rand wie der Rest der Karte
        place(IDF_TRUST, pad + inner - FS(6) - g_fm.trustW, y + (top - g_fm.trustH) / 2, g_fm.trustW, g_fm.trustH,
              g_fs.netRule[0] || g_fs.trustOk);
        place(IDF_LOCATION, pad + FS(6), y + locH - FS(6) - linkH, inner - FS(12), linkH, g_fs.locHint);
        g_portalLineY = g_fs.portalLink ? y + locH : -1;
        place(IDF_PORTAL, pad + FS(6), y + locH + FS(4), inner - FS(12), linkH, g_fs.portalLink);
        EnableWindow(GetDlgItem(g_flyout, IDF_PORTAL), !g_fs.busy);
        y += nh + gap;
    } else {
        SetRectEmpty(&g_rcNet);
        g_portalLineY = -1;
        place(IDF_TRUST, 0, 0, 0, 0, false);
        place(IDF_LOCATION, 0, 0, 0, 0, false);
        place(IDF_PORTAL, 0, 0, 0, 0, false);
    }

    if (g_m.connected && !(g_fs.nTun == 0 && g_fs.actionCmd == FlyAction::Import)) {   // sonst steht es schon oben
        const int head = g_fm.tunHeadH, row = g_fm.tunRowH;
        const int rows = g_fs.nTun + (g_fs.moreTun > 0 ? 1 : 0);   // ggf. Zeile "+N weitere"
        int body = rows * row;
        if (!g_fs.nTun) {   // Hinweistext umbrechen statt abschneiden
            const int th = TextHeight(g_ffNormal, inner - FS(28), NoTunnelText()) + FS(12);
            body = th > row ? th : row;
        }
        g_rcTun = { pad, y, pad + inner, y + head + body };
        const bool more = g_fs.nTun > 0 && g_fs.moreTun > 0;
        if (more) {
            wchar_t label[64];
            FormatBuf(label, _countof(label), T(L"+%d weitere – im Hauptfenster anzeigen"), g_fs.moreTun);
            SetDlgItemTextW(g_flyout, IDF_MORE, label);
        }
        place(IDF_MORE, pad + FS(4), y + head + g_fs.nTun * row, inner - FS(8), row - FS(4), more);
        for (int i = 0; i < kFlyMaxTun; ++i) {
            const bool show = i < g_fs.nTun;
            place(IDF_TUN0 + i, pad + FS(4), y + head + i * row, inner - FS(8), row - (i + 1 == rows ? FS(4) : 0), show);
            if (show) {
                const bool on = g_fs.tunState[i] == static_cast<int>(TState::Running);
                wchar_t label[kNameLen + 48];
                FormatBuf(label, _countof(label), L"%ls – %ls", g_fs.tunName[i], on ? T(L"verbunden") : T(L"Verbinden"));
                SetDlgItemTextW(g_flyout, IDF_TUN0 + i, label);
                EnableWindow(GetDlgItem(g_flyout, IDF_TUN0 + i), !g_fs.busy);
            }
        }
        y = g_rcTun.bottom + gap;
    } else {
        SetRectEmpty(&g_rcTun);
        for (int i = 0; i < kFlyMaxTun; ++i) place(IDF_TUN0 + i, 0, 0, 0, 0, false);
        place(IDF_MORE, 0, 0, 0, 0, false);
    }

    const bool pause = g_m.connected && g_fs.showPause;
    if (pause) {
        const int ph = g_fm.pauseH, pw[] = { 64, 52, 52 };
        g_rcPause = { pad, y, pad + inner, y + ph };
        int px = pad + inner;
        const int ids[] = { IDF_P480, IDF_P60, IDF_P15 };
        for (int i = 0; i < 3; ++i) {
            const int bw = FitWidth(FS(pw[2 - i]), g_ffNormal, PauseLabel(ids[i]), FS(20));
            px -= bw;
            place(ids[i], px, y, bw, ph, true);
            EnableWindow(GetDlgItem(g_flyout, ids[i]), !g_fs.busy);
            px -= FS(6);
        }
        g_rcPause.right = px - FS(2);   // Beschriftung endet 8 vor dem ersten Knopf (nicht darunter)
        y += ph + gap;
    } else {
        SetRectEmpty(&g_rcPause);
        place(IDF_P15, 0, 0, 0, 0, false);
        place(IDF_P60, 0, 0, 0, 0, false);
        place(IDF_P480, 0, 0, 0, 0, false);
    }

    const int fh = g_fm.footH;
    g_rcFoot = { 0, y, W, y + fh };
    place(IDF_MANAGE, 0, y + 1, W, fh - 1, true);
    y += fh;

    wchar_t title[500];
    FormatBuf(title, _countof(title), L"%ls – %ls. %ls", kTitle, g_fs.head, g_fs.reason);
    SetWindowTextW(g_flyout, title);
    PlaceFlyout(W, y);
}

void OnFlyoutCommand(int id) {
    wchar_t req[64];
    switch (id) {
    case IDF_GEAR: {
        RECT r;
        GetWindowRect(GetDlgItem(g_flyout, IDF_GEAR), &r);
        const POINT pt = { r.right, r.bottom };
        TrayMenu(g_flyout, &pt);
        return;
    }
    case IDF_MAIN:
        switch (g_fs.actionCmd) {
        case FlyAction::None:        break;
        case FlyAction::Disconnect:  SendCommand(L"disconnect"); break;
        case FlyAction::Connect:     FormatBuf(req, _countof(req), L"connect\t%ls", g_fs.connectName); SendCommand(req); break;
        case FlyAction::Resume:      SendCommand(L"resume"); break;
        case FlyAction::Auto:        SendCommand(L"auto"); break;
        case FlyAction::OpenMain:    HideFlyout(); ShowMain(); break;
        case FlyAction::PortalStart: StartPortalLogin(); break;
        case FlyAction::PortalStop:  StopPortalLogin(); break;
        case FlyAction::Retry:       SendCommand(L"auto"); break;   // neu bewerten: startet den Tunnel sofort noch einmal
        case FlyAction::StartService:   StartService(); break;
        case FlyAction::InstallService: InstallService(); break;
        case FlyAction::Import:      HideFlyout(); ShowMain(); ImportTunnel(); break;
        case FlyAction::Wifi:        HideFlyout(); OpenWifiList(); break;
        }
        return;
    case IDF_TRUST:
        HideFlyout();
        ShowMain();
        if (g_fs.netRule[0]) ShowRuleByName(g_fs.netRule);
        else PostMessageW(g_main, WM_COMMAND, MAKEWPARAM(IDC_TRUST, BN_CLICKED), 0);
        return;
    case IDF_LOCATION:
        HideFlyout();
        OpenLocationSettings();
        return;
    case IDF_PORTAL:
        StartPortalLogin();
        return;
    case IDF_P15:  SendCommand(L"pause\t15"); return;
    case IDF_P60:  SendCommand(L"pause\t60"); return;
    case IDF_P480: SendCommand(L"pause\t480"); return;
    case IDF_MANAGE:
    case IDF_MORE:
        HideFlyout();
        ShowMain();
        return;
    default:
        break;
    }
    if (id >= IDF_TUN0 && id < IDF_TUN0 + g_fs.nTun) {
        // Ueber den Namen schalten: g_m kann sich seit dem Aufbau des Flyouts geaendert haben.
        const wchar_t* name = g_fs.tunName[id - IDF_TUN0];
        const TunInfo* t = FindTun(name);
        if (t && t->state == static_cast<int>(TState::Running)) SendCommand(L"disconnect");
        else if (t) { FormatBuf(req, _countof(req), L"connect\t%ls", name); SendCommand(req); }
    }
}

void DrawFlyButton(const DRAWITEMSTRUCT* d) {
    HDC dc = d->hDC;
    const RECT r = d->rcItem;
    const int id = static_cast<int>(d->CtlID);
    const bool pressed = (d->itemState & ODS_SELECTED) != 0;
    const bool hot = IsHot(d->hwndItem);
    const bool focus = (d->itemState & ODS_FOCUS) && !(d->itemState & ODS_NOFOCUSRECT);
    const bool disabled = (d->itemState & ODS_DISABLED) != 0;
    const bool onSurface = id == IDF_TRUST || id == IDF_LOCATION || id == IDF_PORTAL || id == IDF_MORE ||
                           (id >= IDF_TUN0 && id < IDF_TUN0 + kFlyMaxTun);
    const COLORREF behind = id == IDF_MAIN ? g_fs.card : onSurface ? fc::Surface : fc::Bg;
    FillRectColor(dc, r, behind);
    wchar_t text[160];
    GetWindowTextW(d->hwndItem, text, _countof(text));
    if (id == IDF_P15 || id == IDF_P60 || id == IDF_P480) StrCopy(text, _countof(text), PauseLabel(id));
    RECT tr = r;

    const int radius = id == IDF_MAIN || id == IDF_P15 || id == IDF_P60 || id == IDF_P480 ? (r.bottom - r.top) / 2 : FS(6);
    if (id == IDF_MAIN) {
        const COLORREF fg = CardFg(g_fs.card);
        if (g_fs.actionOutline) {
            const COLORREF fill = pressed || hot ? (fg == RGB(0xFF, 0xFF, 0xFF) ? RGB(0xFF, 0xFF, 0xFF) : RGB(0, 0, 0)) : g_fs.card;
            FillRound(dc, r, radius, fill, fg);
            RECT in = r;
            InflateRect(&in, -1, -1);
            HPEN pp = CreatePen(PS_INSIDEFRAME, FS(2) > 1 ? FS(2) - 1 : 1, fg);
            HGDIOBJ op = SelectObject(dc, pp), ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
            RoundRect(dc, in.left, in.top, in.right, in.bottom, 2 * radius, 2 * radius);
            SelectObject(dc, op);
            SelectObject(dc, ob);
            DeleteObject(pp);
            DrawTextIn(dc, g_ffBold, pressed || hot ? g_fs.card : fg, tr, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        } else {
            const COLORREF pill = pressed ? fc::Pressed : disabled ? Blend(fg, g_fs.card, 40) : fg;
            FillRound(dc, r, radius, pill, pill);
            if (g_fs.actionShield && !disabled) {   // Administratorrechte noetig
                const int iw = TextWidth(g_ffShield, L"\xEA18") + FS(8);
                const int all = iw + TextWidth(g_ffBold, text);
                const RECT ir = { (r.left + r.right - all) / 2, r.top, r.right, r.bottom };
                DrawTextIn(dc, g_ffShield, g_fs.card, ir, L"\xEA18", DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                tr.left = ir.left + iw;
                DrawTextIn(dc, g_ffBold, g_fs.card, tr, text, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            } else {
                DrawTextIn(dc, g_ffBold, g_fs.card, tr, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }
        }
    } else if (id == IDF_P15 || id == IDF_P60 || id == IDF_P480) {
        const bool active = !disabled && (pressed || hot);
        FillRound(dc, r, radius, active && pressed ? fc::Pressed : active ? fc::Bg : fc::Surface, active ? fc::Text2 : fc::Border);
        DrawTextIn(dc, g_ffNormal, disabled ? fc::Text2 : fc::Text, tr, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    } else if (id == IDF_GEAR) {
        if (pressed || hot) FillRound(dc, r, FS(6), fc::Pressed, fc::Pressed);
        DrawTextIn(dc, g_ffIcon, fc::Text, tr, L"\xE713", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else if (id == IDF_TRUST) {
        if (pressed || hot) FillRound(dc, r, FS(6), fc::BlueSoft, fc::BlueSoft);
        DrawTextIn(dc, g_ffBold, fc::Blue, tr, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    } else if (id == IDF_LOCATION || id == IDF_PORTAL) {
        if ((pressed || hot) && !disabled) FillRound(dc, r, FS(6), fc::BlueSoft, fc::BlueSoft);
        tr.left += FS(8);
        tr.right -= FS(8);
        DrawTextIn(dc, g_ffBold, disabled ? fc::Text2 : fc::Blue, tr, text, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    } else if (id == IDF_MANAGE) {
        if (pressed || hot) FillRectColor(dc, r, fc::Pressed);
        tr.left += FS(8);
        tr.right -= FS(8);
        DrawTextIn(dc, g_ffBold, fc::Blue, tr, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    } else if (id == IDF_MORE) {
        if (pressed || hot) FillRectColor(dc, r, pressed ? fc::Pressed : fc::Bg);
        HPEN lp = CreatePen(PS_SOLID, 1, fc::Divider);
        HGDIOBJ op = SelectObject(dc, lp);
        MoveToEx(dc, r.left, r.top, nullptr);
        LineTo(dc, r.right, r.top);
        SelectObject(dc, op);
        DeleteObject(lp);
        RECT mr = { r.left + FS(32), r.top, r.right - FS(14), r.bottom };
        DrawTextIn(dc, g_ffNormal, fc::Blue, mr, text, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    } else if (id >= IDF_TUN0 && id < IDF_TUN0 + g_fs.nTun) {
        const int k = id - IDF_TUN0;
        const int state = g_fs.tunState[k];
        const bool on = state == static_cast<int>(TState::Running);
        if (on || ((pressed || hot) && !disabled))
            FillRectColor(dc, r, pressed && !disabled ? fc::Pressed : on ? fc::BlueSoft : fc::Bg);
        HPEN lp = CreatePen(PS_SOLID, 1, fc::Divider);
        HGDIOBJ op = SelectObject(dc, lp);
        MoveToEx(dc, r.left, r.top, nullptr);
        LineTo(dc, r.right, r.top);
        SelectObject(dc, op);
        DeleteObject(lp);
        const int midY = (r.top + r.bottom) / 2;
        if (on) FillDot(dc, r.left + FS(17), midY, FS(4), fc::Blue);
        const int statusL = r.right - FS(14) - g_fm.statusW;   // Zustandsspalte rechts, Breite nach Text
        RECT nr = { r.left + FS(32), r.top, statusL - FS(4), r.bottom };
        HFONT nf = on ? g_ffBold : g_ffNormal;
        const wchar_t* tag = T(L"Standard");
        const int tagW = g_fs.tunDefault[k] ? TagWidth(g_ffSmall, tag, FS(7)) + FS(8) : 0;
        nr.right -= tagW;
        DrawTextIn(dc, nf, disabled && !on ? fc::Text2 : fc::Text, nr, g_fs.tunName[k], DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        if (tagW) {
            const int nw = TextWidth(nf, g_fs.tunName[k]), room = nr.right - nr.left;
            DrawTag(dc, g_ffSmall, nr.left + (nw < room ? nw : room) + FS(8), midY, tag, FS(7), on ? fc::Surface : fc::BlueSoft);
        }
        // Rechts der Zustand; unter dem Zeiger bzw. mit Fokus steht dort, was ein Klick tut.
        const bool pending = state == static_cast<int>(TState::StartPending) || state == static_cast<int>(TState::StopPending);
        const RECT sr = { statusL, r.top, r.right - FS(14), r.bottom };
        if ((hot || focus) && !disabled && !pending)
            DrawTextIn(dc, g_ffBold, fc::Blue, sr, on ? T(L"Trennen") : T(L"Verbinden"), DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        else if (on || pending)
            DrawTextIn(dc, g_ffSmall, on ? fc::Blue : fc::Text2, sr, on ? T(L"verbunden") : StateText(state), DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    }
    if (focus) FocusRing(dc, r, FS(1), FS(2), radius);
}

void PaintFlyout(HDC dc, const RECT& client) {
    FillRectColor(dc, client, fc::Bg);
    const int pad = FS(16);

    RECT hr = { pad, FS(10), client.right - pad - FS(40), FS(42) };
    DrawTextIn(dc, g_ffSmall, fc::Text2, hr, kTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    FillRound(dc, g_rcCard, FS(12), g_fs.card, g_fs.card);
    const int cp = FS(16);
    int y = g_rcCard.top + cp;
    const COLORREF fg = CardFg(g_fs.card);
    DrawShield(dc, g_rcCard.left + cp, y + FS(3), FS(24), fg);
    RECT r = { g_rcCard.left + cp + FS(34), y, g_rcCard.right - cp, y + g_fm.headH };
    DrawTextIn(dc, g_ffHead, fg, r, g_fs.head, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    y += g_fm.headH + FS(6);
    if (g_fs.reason[0]) {
        const int h = TextHeight(g_ffNormal, g_rcCard.right - g_rcCard.left - 2 * cp, g_fs.reason);
        r = { g_rcCard.left + cp, y, g_rcCard.right - cp, y + h };
        DrawTextIn(dc, g_ffNormal, fg, r, g_fs.reason, DT_LEFT | DT_WORDBREAK);
        y += h;
    }
    if (g_fs.stats[0]) {
        y += FS(6);
        r = { g_rcCard.left + cp, y, g_rcCard.right - cp, y + g_fm.statsH };
        DrawTextIn(dc, g_ffSmall, fg, r, g_fs.stats, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    if (!IsRectEmpty(&g_rcNet)) {
        FillRound(dc, g_rcNet, FS(8), fc::Surface, fc::Border);
        const bool button = g_fs.netRule[0] || g_fs.trustOk;
        const int np = FS(14), right = button ? g_rcNet.right - FS(6) - g_fm.trustW - FS(4) : g_rcNet.right - np;
        const bool sub = g_fs.netSub[0] != 0;
        const int block = g_fm.netTitleH + (sub ? g_fm.netSubH : 0);   // Netzname (und Unterzeile) senkrecht mittig
        y = g_rcNet.top + (g_fm.netTopH - block) / 2;
        r = { g_rcNet.left + np, y, right, y + g_fm.netTitleH };
        DrawTextIn(dc, g_ffBold, fc::Text, r, g_fs.netTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        if (sub) {
            r = { g_rcNet.left + np, y + g_fm.netTitleH, right, y + g_fm.netTitleH + g_fm.netSubH };
            DrawTextIn(dc, g_ffSmall, fc::Text2, r, g_fs.netSub, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
        if (g_fs.locHint) {
            const int ly = g_rcNet.top + g_fm.netTopH;
            const RECT line = { g_rcNet.left + 1, ly, g_rcNet.right - 1, ly + 1 };
            FillRectColor(dc, line, fc::Divider);
            const int w = LocTextWidth(g_rcNet.right - g_rcNet.left);
            const int h = TextHeight(g_ffSmall, w, LocationHintText());
            r = { g_rcNet.left + np, ly + FS(8), g_rcNet.left + np + w, ly + FS(8) + h };
            DrawTextIn(dc, g_ffSmall, fc::WarnText, r, LocationHintText(), DT_LEFT | DT_WORDBREAK);
        }
        if (g_portalLineY >= 0) {
            const RECT line = { g_rcNet.left + 1, g_portalLineY, g_rcNet.right - 1, g_portalLineY + 1 };
            FillRectColor(dc, line, fc::Divider);
        }
    }

    if (!IsRectEmpty(&g_rcTun)) {
        FillRound(dc, g_rcTun, FS(8), fc::Surface, fc::Border);
        r = { g_rcTun.left + FS(14), g_rcTun.top, g_rcTun.right - FS(14), g_rcTun.top + g_fm.tunHeadH };
        DrawTextIn(dc, g_ffSmall, fc::Text2, r, T(L"Tunnel"), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        if (g_fs.nTun == 0) {
            r = { g_rcTun.left + FS(14), g_rcTun.top + g_fm.tunHeadH, g_rcTun.right - FS(14), g_rcTun.bottom };
            r.top += FS(4);
            DrawTextIn(dc, g_ffNormal, fc::Text2, r, NoTunnelText(), DT_LEFT | DT_WORDBREAK);
        }
    }

    if (!IsRectEmpty(&g_rcPause)) {
        r = g_rcPause;
        DrawTextIn(dc, g_ffNormal, fc::Text2, r, T(L"Automatik pausieren"), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    RECT line = { 0, g_rcFoot.top, client.right, g_rcFoot.top + 1 };
    FillRectColor(dc, line, fc::Border);
}

} // namespace

const TunInfo* RunningTunnel() {
    for (int i = 0; i < g_m.nTun; ++i)
        if (g_m.tun[i].state == static_cast<int>(TState::Running)) return &g_m.tun[i];
    return nullptr;
}

namespace {

const wchar_t* IfTitle(const IfInfo& f) { return f.hasSsid || f.ssidLossy ? f.ssid : f.alias; }

// Erstes verbundenes Netz ohne passende Regel (nullptr = keines).
const IfInfo* UnknownNet() {
    for (int i = 0; i < g_m.nIf; ++i)
        if (!g_m.ifRule[i][0]) return &g_m.ifs[i];
    return nullptr;
}

// Regel, die ein verbundenes Netz ueber den laufenden Tunnel leitet ("" = keine).
const wchar_t* RunRule(const TunInfo* run) {
    if (!run || g_m.conflict) return L"";
    for (int k = 0; k < g_m.nIf; ++k) {
        if (!g_m.ifRule[k][0]) continue;
        for (int ri = 0; ri < g_m.cfg.ruleCount; ++ri) {
            const Rule& rr = g_m.cfg.rules[ri];
            if (StrIEq(rr.name, g_m.ifRule[k]) && rr.tunnel >= 0 && rr.tunnel < g_m.cfg.tunnelCount &&
                StrIEq(g_m.cfg.tunnels[rr.tunnel], run->name))
                return g_m.ifRule[k];
        }
    }
    return L"";
}

// Ursache eines Startfehlers (START im Status) in Worten.
void StartErrorText(unsigned e, wchar_t* out, size_t cap) {
    switch (e) {
    case 11001: case 11002: case 11003: case 11004:   // WSAHOST_NOT_FOUND, WSATRY_AGAIN, WSANO_RECOVERY, WSANO_DATA
        StrCopy(out, cap, T(L"Server nicht gefunden"));
        break;
    case ERROR_SERVICE_DOES_NOT_EXIST:
        StrCopy(out, cap, T(L"nicht installiert"));
        break;
    case ERROR_TIMEOUT:
    case ERROR_SERVICE_REQUEST_TIMEOUT:
        StrCopy(out, cap, T(L"Zeitüberschreitung"));
        break;
    default:
        ErrorText(e, out, cap);
        break;
    }
}

// "wg-home startet nicht: Server nicht gefunden. Naechster Versuch in 25 s."
void StartErrorReason(const wchar_t* tunnel, wchar_t* out, size_t cap, bool retry = true) {
    wchar_t why[200];
    StartErrorText(g_m.startErr, why, _countof(why));
    FormatBuf(out, cap, T(L"%ls startet nicht: %ls."), tunnel, why);
    if (!retry || StrEq(g_m.mode, kModeManual)) return;   // von Hand gewaehlt: der Dienst wiederholt nicht
    const int left = RetryLeft();
    if (left >= 60) Appendf(out, cap, T(L" Nächster Versuch in %d min."), (left + 59) / 60);
    else if (left > 0) Appendf(out, cap, T(L" Nächster Versuch in %d s."), left);
    else if (g_m.startRetry > 0) Appendf(out, cap, L"%ls", T(L" Nächster Versuch läuft …"));
    else Appendf(out, cap, L"%ls", T(L" Nächster Versuch beim nächsten Netzwechsel."));
}

void SetAction(FlyState& s, FlyAction cmd, const wchar_t* text) {
    s.actionCmd = cmd;
    StrCopy(s.action, _countof(s.action), text);
    s.actionOutline = false;
}

// Dienst nicht verbunden: warum, und was hilft.
void BuildOffline(FlyState& s) {
    s.card = fc::Gray;
    if (!StatusKnown()) {
        StrCopy(s.head, _countof(s.head), T(L"Status wird abgefragt …"));
        SetAction(s, FlyAction::OpenMain, T(L"Öffnen"));
    } else if (ServiceStarting() || ServiceState() == SvcState::Starting) {
        StrCopy(s.head, _countof(s.head), T(L"Dienst startet …"));
        StrCopy(s.reason, _countof(s.reason), T(L"Gleich entscheidet wieder die Automatik."));
    } else if (!g_m.installed) {
        s.card = fc::Orange;
        StrCopy(s.head, _countof(s.head), T(L"Dienst fehlt"));
        StrCopy(s.reason, _countof(s.reason), T(L"Der Dienst ist nicht installiert. Ohne ihn gibt es keine Automatik."));
        SetAction(s, FlyAction::InstallService, T(L"Dienst installieren …"));
        s.actionShield = true;
    } else if (ServiceState() == SvcState::Stopped) {
        s.card = fc::Orange;
        StrCopy(s.head, _countof(s.head), T(L"Dienst läuft nicht"));
        StrCopy(s.reason, _countof(s.reason), T(L"Die Automatik steht still. Tunnel werden nicht geschaltet."));
        SetAction(s, FlyAction::StartService, T(L"Dienst starten"));
        s.actionShield = true;
    } else {
        s.card = fc::Orange;
        StrCopy(s.head, _countof(s.head), T(L"Dienst nicht erreichbar"));
        StrCopy(s.reason, _countof(s.reason), T(L"Der Dienst läuft, antwortet aber nicht. Details im Protokoll."));
        SetAction(s, FlyAction::OpenMain, T(L"Öffnen"));
    }
    StrCopy(s.tileHead, _countof(s.tileHead), s.head);
    StrCopy(s.tileWhy, _countof(s.tileWhy), s.reason);
}

// Statusfeld im Hauptfenster: Titel, "Tunnel · Netz" und ein kurzer Grund.
void FillTile(FlyState& s, const TunInfo* run, bool paused, bool manual) {
    const bool noNet = g_m.snapOk && g_m.nIf == 0;
    const bool prot = run && !noNet && !PortalLoginActive() && !s.portalPrompt;
    StrCopy(s.tileHead, _countof(s.tileHead), prot ? T(L"Geschützt") : s.head);
    if (run && (noNet || g_m.nIf > 0)) FormatBuf(s.tileNet, _countof(s.tileNet), L"%ls · %ls", run->name, s.netTitle);
    else if (run) StrCopy(s.tileNet, _countof(s.tileNet), run->name);
    else if (g_m.nIf > 0) StrCopy(s.tileNet, _countof(s.tileNet), s.netTitle);
    const wchar_t* rule = g_m.nIf > 0 ? g_m.ifRule[0] : L"";
    const wchar_t* runRule = RunRule(run);
    if (g_m.guardFailed && run && !paused) {
        StrCopy(s.tileWhy, _countof(s.tileWhy), T(L"Leckschutz ausgefallen"));
    } else if (paused) {
        wchar_t t[32];
        FormatTimeUi(g_m.pausedUntil, t, _countof(t));
        FormatBuf(s.tileWhy, _countof(s.tileWhy), T(L"Automatik pausiert bis %ls"), t);
    } else if (manual) {
        StrCopy(s.tileWhy, _countof(s.tileWhy), T(L"Von Hand geschaltet"));
    } else if (PortalLoginActive() || noNet) {
        s.tileWhy[0] = 0;
    } else if (!run && g_m.startErr) {
        StrCopy(s.tileWhy, _countof(s.tileWhy), T(L"Tunnel startet nicht"));
    } else if (run && g_m.fallbackActive) {
        FormatBuf(s.tileWhy, _countof(s.tileWhy), T(L"Ersatztunnel für %ls"), g_m.fallbackFrom);
    } else if (run && g_m.failsafe) {
        StrCopy(s.tileWhy, _countof(s.tileWhy), T(L"Zustand unklar"));
    } else if (run && g_m.conflict) {
        StrCopy(s.tileWhy, _countof(s.tileWhy), T(L"Regelkonflikt: Standardtunnel"));
    } else if (run && runRule[0]) {
        FormatBuf(s.tileWhy, _countof(s.tileWhy), T(L"Regel %ls"), runRule);
    } else if (run) {
        StrCopy(s.tileWhy, _countof(s.tileWhy), T(L"Unbekanntes Netz: Standardtunnel"));
    } else if (rule[0] && !g_m.target[0]) {
        FormatBuf(s.tileWhy, _countof(s.tileWhy), T(L"Vertrautes Netz: %ls"), rule);
    }
    // Karte des laufenden Tunnels: derselbe Grund wie im Flyout, beim Standardtunnel mit dem Namen des Netzes
    StrCopy(s.runWhy, _countof(s.runWhy), s.reason);
    if (run && !paused && !manual && !s.portalPrompt && !g_m.fallbackActive && !g_m.failsafe && !g_m.conflict && !g_m.guardFailed) {
        const IfInfo* un = UnknownNet();
        if (runRule[0]) FormatBuf(s.runWhy, _countof(s.runWhy), T(L"Eingeschaltet durch die Regel %ls."), runRule);
        else if (un) FormatBuf(s.runWhy, _countof(s.runWhy), T(L"Eingeschaltet, weil «%ls» unbekannt ist (Standardtunnel)."), IfTitle(*un));
    }
}

} // namespace

// Flyout und Statusfeld: jede Lage bekommt einen Titel, der stimmt, einen Satz und hoechstens einen Knopf, der hilft.
void BuildFlyState(FlyState& s) {
    ZeroBytes(&s, sizeof s);
    s.busy = CommandBusy();
    if (!g_m.connected) {
        BuildOffline(s);
    } else {
        const TunInfo* run = RunningTunnel();
        const bool paused = StrEq(g_m.mode, kModePaused);
        const bool manual = StrEq(g_m.mode, kModeManual);
        // Ein Tunnel ist vorgesehen, laeuft aber nicht (Start fehlgeschlagen, Wiederholung steht aus, ...).
        const bool unprotected = !run && !paused && !manual && !g_m.captive && g_m.target[0];
        const TunInfo* target = g_m.target[0] ? FindTun(g_m.target) : nullptr;
        const bool starting = !run && !paused && target && target->state == static_cast<int>(TState::StartPending);
        const bool noNet = g_m.snapOk && g_m.nIf == 0;
        const bool blocked = g_m.guardActive && !run && !paused && !noNet;   // Sperre aktiv, Tunnel steht noch nicht
        int installed = 0;
        for (int i = 0; i < g_m.nTun; ++i) installed += g_m.tun[i].state != static_cast<int>(TState::Missing);
        const bool noTunnel = g_m.tunListOk && installed == 0;
        const bool targetMissing = g_m.startErr == ERROR_SERVICE_DOES_NOT_EXIST ||
                                   (g_m.tunListOk && g_m.target[0] && (!target || target->state == static_cast<int>(TState::Missing)));
        const wchar_t* rule = g_m.nIf > 0 ? g_m.ifRule[0] : L"";

        // 1. Titel und Farbe
        if (run && !noNet) {
            s.card = fc::Blue;
            FormatBuf(s.head, _countof(s.head), T(L"Geschützt – %ls"), run->name);
        } else if (noTunnel && !blocked) {
            s.card = fc::Gray;
            StrCopy(s.head, _countof(s.head), T(L"Noch kein Tunnel"));
        } else if (noNet) {
            s.card = fc::Gray;
            StrCopy(s.head, _countof(s.head), T(L"Kein Netz"));
        } else if (g_m.captive) {
            s.card = fc::Orange;
            StrCopy(s.head, _countof(s.head), T(L"Wartet auf Captive Portal"));
        } else if (starting) {
            s.card = fc::Orange;
            StrCopy(s.head, _countof(s.head), T(L"Tunnel startet …"));
        } else if (blocked) {
            s.card = fc::Orange;
            StrCopy(s.head, _countof(s.head), T(L"Internet gesperrt"));
        } else if (g_m.target[0] || manual || paused || !rule[0]) {
            s.card = fc::Orange;   // ungeschuetzt: Warnfarbe, nicht das Grau von "Kein Tunnel noetig"
            StrCopy(s.head, _countof(s.head), T(L"Ungeschützt"));
        } else {
            s.card = fc::Gray;
            StrCopy(s.head, _countof(s.head), T(L"Kein Tunnel nötig"));
        }
        if (run) {
            wchar_t rx[32], tx[32];
            FormatBytesUi(run->rx, rx, _countof(rx));
            FormatBytesUi(run->tx, tx, _countof(tx));
            FormatBuf(s.stats, _countof(s.stats), T(L"Empfangen %ls, gesendet %ls"), rx, tx);
        }

        // 2. Grund
        const wchar_t* runRule = RunRule(run);
        if (noTunnel && !run) {
            StrCopy(s.reason, _countof(s.reason), T(L"Importiere eine WireGuard-Konfiguration, dann schützt dich WG-AutoSwitch in fremden Netzen."));
        } else if (paused) {
            wchar_t t[32];
            FormatTimeUi(g_m.pausedUntil, t, _countof(t));
            FormatBuf(s.reason, _countof(s.reason), T(L"Automatik pausiert bis %ls. Danach entscheidet sie wieder selbst."), t);
        } else if (starting) {
            FormatBuf(s.reason, _countof(s.reason), T(L"Tunnel %ls wird verbunden …"), g_m.target);
            if (blocked) Appendf(s.reason, _countof(s.reason), L" %ls", T(L"Datenverkehr blockiert, bis der Tunnel steht."));
        } else if (blocked && g_m.startErr) {
            StartErrorReason(g_m.target, s.reason, _countof(s.reason));
            if (manual) Appendf(s.reason, _countof(s.reason), L" %ls", T(L"Beim nächsten Netzwechsel entscheidet wieder die Automatik."));
            Appendf(s.reason, _countof(s.reason), L" %ls", g_m.cfg.leakMode == LeakMode::Strict
                        ? T(L"Bis dahin sperrt der strenge Leckschutz alles.")
                        : T(L"Bis dahin ist der Datenverkehr gesperrt, höchstens 30 Sekunden."));
        } else if (blocked) {
            StrCopy(s.reason, _countof(s.reason), T(L"Datenverkehr blockiert, bis der Tunnel steht."));
        } else if (manual) {
            // Von Hand geschaltet - von wem, ist unbekannt (anderer Benutzer, Kommandozeile). Ein/aus nach dem
            // gewaehlten Tunnel, nicht nach dem laufenden: ein gescheiterter Tunnel ist nicht "aus".
            if (!g_m.manualTunnel[0]) {
                StrCopy(s.reason, _countof(s.reason), T(L"Von Hand ausgeschaltet. Beim nächsten Netzwechsel entscheidet wieder die Automatik."));
            } else if (run) {
                StrCopy(s.reason, _countof(s.reason), T(L"Von Hand eingeschaltet. Beim nächsten Netzwechsel entscheidet wieder die Automatik."));
            } else if (g_m.startErr) {
                StartErrorReason(g_m.manualTunnel, s.reason, _countof(s.reason));
                Appendf(s.reason, _countof(s.reason), L" %ls", T(L"Beim nächsten Netzwechsel entscheidet wieder die Automatik."));
            } else {
                FormatBuf(s.reason, _countof(s.reason), T(L"Tunnel %ls von Hand gewählt, aber nicht verbunden. Beim nächsten Netzwechsel entscheidet wieder die Automatik."),
                          g_m.manualTunnel);
            }
        } else if (noNet) {
            StrCopy(s.reason, _countof(s.reason),
                    !run ? T(L"Sobald du verbunden bist, entscheidet die Automatik.")
                    : g_m.cfg.noNetworkOn ? T(L"Kein Netz verbunden – der Tunnel bleibt an (Einstellung «Ohne Netz Tunnel an»).")
                                          : T(L"Kein Netz verbunden – der Tunnel bleibt an."));
        } else if (g_m.captive && !run) {
            StrCopy(s.reason, _countof(s.reason), T(L"Melde dich im Browser an, danach startet der Tunnel."));
        } else if (unprotected && g_m.startErr) {
            StartErrorReason(g_m.target, s.reason, _countof(s.reason));
        } else if (unprotected) {
            FormatBuf(s.reason, _countof(s.reason), T(L"Tunnel %ls sollte laufen, ist aber nicht verbunden. Details im Protokoll."), g_m.target);
        } else if (g_m.fallbackActive && run) {
            FormatBuf(s.reason, _countof(s.reason), T(L"Ersatztunnel aktiv, weil %ls nicht antwortet. Beim nächsten Netzwechsel entscheidet wieder die Automatik."),
                      g_m.fallbackFrom);
        } else if (g_m.failsafe && !run) {
            StrCopy(s.reason, _countof(s.reason), T(L"Zustand unklar, und es läuft kein Tunnel. Details im Protokoll."));
        } else if (g_m.failsafe) {
            StrCopy(s.reason, _countof(s.reason), T(L"Zustand unklar – Tunnel zur Sicherheit an."));
        } else if (g_m.conflict && run) {
            StrCopy(s.reason, _countof(s.reason), T(L"Regelkonflikt zwischen Netzen – der Standardtunnel schützt dich."));
        } else if (runRule[0] && run) {
            FormatBuf(s.reason, _countof(s.reason), T(L"Die Regel %ls leitet dieses Netz über %ls."), runRule, run->name);
        } else if (rule[0] && !run) {
            FormatBuf(s.reason, _countof(s.reason), T(L"Vertrautes Netz (Regel %ls) – kein Tunnel nötig."), rule);
        } else if (run) {
            StrCopy(s.reason, _countof(s.reason), T(L"Unbekanntes Netz – der Standardtunnel schützt dich."));
        } else {
            StrCopy(s.reason, _countof(s.reason), T(L"Unbekanntes Netz, aber kein Tunnel aktiv."));
        }

        // 3. Der eine Knopf
        if (noTunnel && !run) {
            SetAction(s, FlyAction::Import, T(L"Tunnel importieren"));
        } else if (paused) {
            SetAction(s, FlyAction::Resume, T(L"Automatik fortsetzen"));
        } else if (manual) {
            SetAction(s, FlyAction::Auto, T(L"Zurück zur Automatik"));
        } else if (noNet) {
            SetAction(s, FlyAction::Wifi, T(L"WLAN auswählen"));
        } else if (run) {
            SetAction(s, FlyAction::Disconnect, T(L"Trennen"));
            s.actionOutline = true;
        } else if (starting) {
            // laeuft schon: nichts anzubieten
        } else if (blocked || unprotected) {
            if (targetMissing) SetAction(s, FlyAction::Import, T(L"Tunnel importieren"));
            else SetAction(s, FlyAction::Retry, T(L"Jetzt erneut versuchen"));
        } else {
            const wchar_t* name = g_m.target[0] ? g_m.target : nullptr;
            if (!name && g_m.cfg.defaultTunnel >= 0) name = g_m.cfg.tunnels[g_m.cfg.defaultTunnel];
            if (name) {   // Standardtunnel nicht installiert: den ersten vorhandenen anbieten
                const TunInfo* t = FindTun(name);
                if (!t || t->state == static_cast<int>(TState::Missing)) name = nullptr;
            }
            for (int i = 0; i < g_m.nTun && !name; ++i)
                if (g_m.tun[i].state != static_cast<int>(TState::Missing)) name = g_m.tun[i].name;
            if (name && name[0]) {
                StrCopy(s.connectName, kNameLen, name);
                SetAction(s, FlyAction::Connect, T(L"Trotzdem verbinden"));
            }
        }
        // Schutz vor Datenlecks noetig, aber nicht setzbar: "Geschuetzt" nicht ohne Warnung stehen lassen.
        if (g_m.guardFailed && run && !paused) {
            s.card = fc::Orange;
            StrCopy(s.reason, _countof(s.reason), T(L"Schutz vor Datenlecks ausgefallen – Datenverkehr ausserhalb des Tunnels wird nicht blockiert."));
        }
        // Captive Portal: Anmeldung, bei der nur der Browser kurz Netzzugang erhaelt (ersetzt "Trennen" usw.).
        if (PortalLoginActive()) {
            const int left = PortalLoginLeft();
            s.card = fc::Orange;
            StrCopy(s.head, _countof(s.head), T(L"Portal-Anmeldung"));
            s.stats[0] = 0;
            wchar_t line[96];
            FormatBuf(line, _countof(line), T(L"Portal-Anmeldung – noch %d:%02d"), left / 60, left % 60);
            FormatBuf(s.reason, _countof(s.reason), L"%ls. %ls", line,
                      T(L"Nur der Browser hat Netzzugang, der Tunnel ist so lange aus."));
            SetAction(s, FlyAction::PortalStop, T(L"Portal-Anmeldung beenden"));
        } else if (g_m.portal && !noTunnel && !noNet && !paused && (run || g_m.target[0] || blocked || g_m.captive)) {
            // Nicht in der Pause, von Hand getrennt oder im vertrauten Netz: dort ist das Netz frei, und die Karte
            // sagt, warum kein Tunnel laeuft.
            s.portalPrompt = true;
            const IfInfo* un = UnknownNet();
            s.card = fc::Orange;
            s.stats[0] = 0;
            StrCopy(s.head, _countof(s.head), T(L"Anmeldung nötig"));
            if (g_m.captive && !run) StrCopy(s.reason, _countof(s.reason), T(L"Melde dich im Browser an, danach startet der Tunnel."));
            else FormatBuf(s.reason, _countof(s.reason), T(L"«%ls» verlangt eine Anmeldung. Dafür kommt höchstens 5 Minuten nur dein Browser ins Netz."),
                      un ? IfTitle(*un) : g_m.nIf > 0 ? IfTitle(g_m.ifs[0]) : T(L"Das Netz"));
            SetAction(s, FlyAction::PortalStart, T(L"Im Portal anmelden"));
        }
        if (g_m.startErr && (blocked || unprotected) && !starting && !noNet) StartErrorReason(g_m.target, s.startErr, _countof(s.startErr), false);
        const bool command = s.actionCmd != FlyAction::None && s.actionCmd != FlyAction::OpenMain &&
                             s.actionCmd != FlyAction::Import && s.actionCmd != FlyAction::Wifi;
        if (s.busy && command) {
            s.actionOff = true;   // Schaltbefehle sind gesperrt, solange ein Befehl laeuft
            StrCopy(s.action, _countof(s.action), T(L"Schaltet …"));
        }
        const wchar_t* why = L"";
        s.trustOk = TrustCandidate(&why) >= 0;
        if (g_m.nIf == 0) {
            StrCopy(s.netTitle, _countof(s.netTitle), noNet ? T(L"Kein Netz verbunden") : T(L"Netz nicht lesbar"));
        } else {
            const IfInfo& f = g_m.ifs[0];
            StrCopy(s.netTitle, _countof(s.netTitle), f.hasSsid || f.ssidLossy ? f.ssid : f.alias);
            if (!rule[0] && !s.trustOk && why[0]) {
                FormatBuf(s.netSub, _countof(s.netSub), T(L"Nicht als vertraut speicherbar: %ls"), why);
            } else {
                FormatBuf(s.netSub, _countof(s.netSub), L"%ls, %ls", KindName(f.kind), ConnName(static_cast<Connectivity>(g_m.conn)));
                if (g_m.nIf > 1) {
                    wchar_t more[32];
                    FormatBuf(more, _countof(more), T(L"+%d weitere"), g_m.nIf - 1);
                    Appendf(s.netSub, _countof(s.netSub), L", %ls", more);
                }
            }
            StrCopy(s.netRule, kRuleLen, rule);
            s.locHint = LocationHintActive();
            // Fremdes Netz, in dem der Tunnel (bzw. die Sperre) den Browser vom Anmeldeportal fernhaelt: Anmeldung
            // immer anbieten - Windows erkennt ein Portal nicht zuverlaessig (z. B. nie bei strengem Leak-Schutz).
            // Nicht, wenn der Hauptknopf sie schon anbietet oder sie laeuft, und nicht in der Pause (Netz frei).
            // Alle verbundenen Netze pruefen: Der Tunnel kann wegen eines zweiten, fremden Netzes laufen (z. B.
            // Dockingstation im vertrauten LAN plus Hotel-WLAN). Nur ein vertrautes Netz (Regel ohne Tunnel) braucht
            // keine Anmeldung ueber diesen Weg; eine Regel, die ein Netz ueber einen Tunnel leitet, schon.
            bool untrusted = false;
            for (int k = 0; k < g_m.nIf && !untrusted; ++k) {
                if (!g_m.ifRule[k][0]) { untrusted = true; break; }
                for (int ri = 0; ri < g_m.cfg.ruleCount; ++ri) {
                    const Rule& rr = g_m.cfg.rules[ri];
                    if (StrIEq(rr.name, g_m.ifRule[k])) { untrusted = rr.tunnel != kNoTunnel; break; }
                }
            }
            s.portalLink = untrusted && !noTunnel && !paused && !PortalLoginActive() && !g_m.portal &&
                           (run || g_m.target[0] || blocked);
        }
        // Hoechstens kFlyMaxTun Zeilen: verbundene und schaltende Tunnel zuerst, der Rest als "+N weitere".
        int total = 0;
        for (int pass = 0; pass < 2; ++pass)
            for (int i = 0; i < g_m.nTun; ++i) {
                const int st = g_m.tun[i].state;
                if (st == static_cast<int>(TState::Missing)) continue;
                const bool active = st == static_cast<int>(TState::Running) || st == static_cast<int>(TState::StartPending) ||
                                    st == static_cast<int>(TState::StopPending);
                if (active != (pass == 0)) continue;
                ++total;
                if (s.nTun >= kFlyMaxTun) continue;
                StrCopy(s.tunName[s.nTun], kNameLen, g_m.tun[i].name);
                s.tunDefault[s.nTun] = g_m.cfg.defaultTunnel >= 0 && StrIEq(g_m.cfg.tunnels[g_m.cfg.defaultTunnel], g_m.tun[i].name);
                s.tunState[s.nTun++] = st;
            }
        s.moreTun = total - s.nTun;
        s.showPause = !paused && total > 0;
        FillTile(s, run, paused, manual);
    }
}

bool FlyoutVisible() { return g_flyout && IsWindowVisible(g_flyout); }

void FlyoutUpdate() {
    if (!FlyoutVisible() || g_inMenu) return;
    FlyState n;
    BuildFlyState(n);
    if (memcmp(&n, &g_fs, sizeof n) == 0) return;   // nichts geaendert: nicht neu zeichnen (kein Flackern)
    memcpy(&g_fs, &n, sizeof n);   // inkl. Padding-Bytes fuer konsistentes memcmp
    FlyoutLayout();
    RedrawWindow(g_flyout, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

void HideFlyout() {
    if (!FlyoutVisible()) return;
    KillTimer(g_flyout, kFlyTimer);
    ShowWindow(g_flyout, SW_HIDE);
    g_flyHiddenAt = GetTickCount64();
}

void ShowFlyout() {
    if (!g_flyout) return;
    GetCursorPos(&g_flyClick);
    UINT dx = 96, dy = 96;
    if (FAILED(GetDpiForMonitor(MonitorFromPoint(g_flyClick, MONITOR_DEFAULTTONEAREST), MDT_EFFECTIVE_DPI, &dx, &dy))) dx = 96;
    if (static_cast<int>(dx) != g_fdpi || !g_ffNormal) {
        g_fdpi = static_cast<int>(dx);
        CreateFlyoutFonts();
    }
    Refresh();
    BuildFlyState(g_fs);
    FlyoutLayout();
    SendMessageW(g_flyout, WM_CHANGEUISTATE, MAKEWPARAM(UIS_SET, UISF_HIDEFOCUS | UISF_HIDEACCEL), 0);
    ShowWindow(g_flyout, SW_SHOW);
    SetForegroundWindow(g_flyout);
    HWND mainBtn = GetDlgItem(g_flyout, IDF_MAIN);
    SetFocus(g_fs.actionCmd != FlyAction::None && IsWindowEnabled(mainBtn) ? mainBtn : GetDlgItem(g_flyout, IDF_MANAGE));
    SetTimer(g_flyout, kFlyTimer, 2000, nullptr);
}

void FlyoutFontsChanged() {
    HideFlyout();
    HFONT* all[] = { &g_ffNormal, &g_ffSmall, &g_ffBold, &g_ffHead, &g_ffIcon, &g_ffShield };
    for (HFONT* f : all) if (*f) { DeleteObject(*f); *f = nullptr; }   // ShowFlyout legt sie neu an
}

void ToggleFlyout() {
    if (FlyoutVisible()) { HideFlyout(); return; }
    if (GetTickCount64() - g_flyHiddenAt < 500) return;
    ShowFlyout();
}

LRESULT CALLBACK FlyoutProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_ACTIVATE:
        if (LOWORD(wp) == WA_INACTIVE) { HideFlyout(); return 0; }
        break;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
        HGDIOBJ ob = SelectObject(mem, bmp);
        PaintFlyout(mem, rc);
        BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, ob);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_DRAWITEM:
        DrawFlyButton(reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_COMMAND:
        if (lp == 0 && HIWORD(wp) == 0 && LOWORD(wp) >= ID_TRAY_OPEN) {
            HideFlyout();
            OnTrayCommand(LOWORD(wp));
            return 0;
        }
        if (LOWORD(wp) == IDCANCEL) { HideFlyout(); return 0; }
        if (LOWORD(wp) == IDOK) {
            HWND f = GetFocus();
            if (f && IsChild(hwnd, f)) SendMessageW(f, BM_CLICK, 0, 0);
            return 0;
        }
        if (HIWORD(wp) == BN_CLICKED) OnFlyoutCommand(LOWORD(wp));
        return 0;
    case WM_TIMER:
        if (wp == kFlyTimer) Refresh();
        return 0;
    case WM_DPICHANGED:
        HideFlyout();
        return 0;
    case WM_CLOSE:
        HideFlyout();
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

bool CreateFlyout() {
    g_flyout = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, kFlyoutClass, kTitle, WS_POPUP | WS_CLIPCHILDREN,
                               0, 0, 100, 100, g_main, nullptr, g_inst, nullptr);
    if (!g_flyout) return false;
    const DWORD corner = 2;                                        // DWMWCP_ROUND
    DwmSetWindowAttribute(g_flyout, 33, &corner, sizeof corner);   // DWMWA_WINDOW_CORNER_PREFERENCE
    const COLORREF border = fc::Border;
    DwmSetWindowAttribute(g_flyout, 34, &border, sizeof border);   // DWMWA_BORDER_COLOR
    auto make = [](int id, const wchar_t* text) {
        CreateWindowExW(0, WC_BUTTONW, text, WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 0, 0, g_flyout,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), g_inst, nullptr);
    };
    make(IDF_GEAR, T(L"Einstellungen und mehr"));
    make(IDF_MAIN, L"");
    make(IDF_TRUST, T(L"Als vertraut speichern"));
    make(IDF_LOCATION, T(L"Standorteinstellungen öffnen"));   // Standorthinweis in der Netzkarte
    make(IDF_PORTAL, PortalLinkText());
    for (int i = 0; i < kFlyMaxTun; ++i) make(IDF_TUN0 + i, L"");
    make(IDF_MORE, L"");
    make(IDF_P15, T(L"15 Minuten"));    // Name fuer Bildschirmleser; gezeichnet wird die Kurzform
    make(IDF_P60, T(L"1 Stunde"));
    make(IDF_P480, T(L"8 Stunden"));
    make(IDF_MANAGE, T(L"Regeln und Tunnel verwalten"));
    for (HWND c = GetWindow(g_flyout, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) SetWindowSubclass(c, HoverSubclass, 1, 0);
    return true;
}

} // namespace wgas::gui
