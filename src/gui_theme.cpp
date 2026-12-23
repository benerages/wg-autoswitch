// gui_theme.cpp - Design, Schriften, Zeichenhilfen, Tray-Symbole und Hover-Unterstuetzung.
#include "gui_internal.h"

namespace wgas::gui {

namespace fc {
COLORREF Bg, Surface, Border, Divider, Text, Text2, Blue, BlueSoft, Gray, GrayDot, Orange, Pressed;
COLORREF WarnBg, WarnBorder, WarnText, Danger;
}

bool   g_darkUi;
HFONT  g_font, g_mono;
HFONT  g_fontBold, g_fontHead, g_fontSmall, g_fontTitle, g_fontIcon;
HBRUSH g_brBg, g_brSurface, g_brWarn, g_brInfo;
HICON  g_icons[4];

namespace {
int  g_iconDpi;     // Groesse der erzeugten Symbole in Pixel
int  g_iconTheme;   // 1 helle, 2 dunkle Taskleiste
HWND g_hot;         // Schaltflaeche unter der Maus
HWND g_hotList;     // Liste unter der Maus
int  g_hotItem = -1;

enum class Mark { None, Check, Cross };
struct Pt { float x, y; };

constexpr int kShieldMaxPts = 48;

// Eigenes Wappenschild im 24er-Raster: gerade Oberkante mit abgerundeten Ecken, senkrechte
// Seiten, unten zu einer Spitze zusammenlaufend (Bezierkurven). Hoechstens kShieldMaxPts Punkte.
int ShieldOutline(Pt* out) {
    int n = 0;
    auto quad = [&](Pt a, Pt b, Pt c, int steps, bool withEnd) {   // quadratische Bezierkurve
        const int last = withEnd ? steps : steps - 1;
        for (int i = 1; i <= last; ++i) {
            const float t = static_cast<float>(i) / static_cast<float>(steps), u = 1.0f - t;
            out[n++] = { u * u * a.x + 2 * u * t * b.x + t * t * c.x, u * u * a.y + 2 * u * t * b.y + t * t * c.y };
        }
    };
    auto cubic = [&](Pt a, Pt b, Pt c, Pt d) {   // kubische Bezierkurve als 12 Strecken
        for (int i = 1; i <= 12; ++i) {
            const float t = static_cast<float>(i) / 12.0f, u = 1.0f - t;
            out[n++] = { u * u * u * a.x + 3 * u * u * t * b.x + 3 * u * t * t * c.x + t * t * t * d.x,
                         u * u * u * a.y + 3 * u * u * t * b.y + 3 * u * t * t * c.y + t * t * t * d.y };
        }
    };
    out[n++] = { 6.5f, 3.5f };
    out[n++] = { 17.5f, 3.5f };
    quad({ 17.5f, 3.5f }, { 19.0f, 3.5f }, { 19.0f, 5.0f }, 4, true);
    out[n++] = { 19.0f, 11.5f };
    cubic({ 19.0f, 11.5f }, { 19.0f, 16.5f }, { 15.5f, 19.8f }, { 12.0f, 21.5f });
    cubic({ 12.0f, 21.5f }, { 8.5f, 19.8f }, { 5.0f, 16.5f }, { 5.0f, 11.5f });
    out[n++] = { 5.0f, 5.0f };
    quad({ 5.0f, 5.0f }, { 5.0f, 3.5f }, { 6.5f, 3.5f }, 4, false);   // Endpunkt = Startpunkt
    return n;   // 2 + 4 + 1 + 12 + 12 + 1 + 3 = 35
}

bool InPolygon(const Pt* p, int n, float x, float y) {
    bool in = false;
    for (int i = 0, j = n - 1; i < n; j = i++)
        if ((p[i].y > y) != (p[j].y > y) && x < (p[j].x - p[i].x) * (y - p[i].y) / (p[j].y - p[i].y) + p[i].x) in = !in;
    return in;
}

float SegDist(float x, float y, Pt a, Pt b) {
    const float dx = b.x - a.x, dy = b.y - a.y;
    float t = ((x - a.x) * dx + (y - a.y) * dy) / (dx * dx + dy * dy);
    t = t < 0.0f ? 0.0f : t > 1.0f ? 1.0f : t;
    const float ex = a.x + t * dx - x, ey = a.y + t * dy - y;
    return sqrtf(ex * ex + ey * ey);
}

HICON MakeShieldIcon(COLORREF c, int size, Mark mark) {
    BITMAPV5HEADER bi;
    ZeroMemory(&bi, sizeof bi);
    bi.bV5Size = sizeof bi;
    bi.bV5Width = size;
    bi.bV5Height = -size;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;
    void* bits = nullptr;
    HDC dc = GetDC(nullptr);
    HBITMAP color = CreateDIBSection(dc, reinterpret_cast<BITMAPINFO*>(&bi), DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, dc);
    if (!color || !bits) {
        if (color) DeleteObject(color);
        return nullptr;
    }
    Pt shield[kShieldMaxPts];
    const int ns = ShieldOutline(shield);
    const Pt check[] = { { 8.9f, 12.1f }, { 11.0f, 14.3f }, { 15.1f, 10.1f } };
    const Pt cross[] = { { 9.6f, 9.3f }, { 14.4f, 14.1f }, { 14.4f, 9.3f }, { 9.6f, 14.1f } };
    const float half = 0.8f;
    const float scale = 19.0f / static_cast<float>(size), ox = 2.5f, oy = 2.5f;
    DWORD* px = static_cast<DWORD*>(bits);
    for (int y = 0; y < size; ++y) {
        for (int x = 0; x < size; ++x) {
            float cov = 0.0f, white = 0.0f;
            for (int sy = 0; sy < 4; ++sy) {
                for (int sx = 0; sx < 4; ++sx) {
                    const float gx = ox + (static_cast<float>(x) + (static_cast<float>(sx) + 0.5f) / 4.0f) * scale;
                    const float gy = oy + (static_cast<float>(y) + (static_cast<float>(sy) + 0.5f) / 4.0f) * scale;
                    if (!InPolygon(shield, ns, gx, gy)) continue;
                    cov += 1.0f / 16.0f;
                    bool m = false;
                    if (mark == Mark::Check)
                        m = SegDist(gx, gy, check[0], check[1]) < half || SegDist(gx, gy, check[1], check[2]) < half;
                    else if (mark == Mark::Cross)
                        m = SegDist(gx, gy, cross[0], cross[1]) < half || SegDist(gx, gy, cross[2], cross[3]) < half;
                    if (m) white += 1.0f / 16.0f;
                }
            }
            const float base = cov - white;
            const float cr = static_cast<float>(GetRValue(c)) * base + 255.0f * white;
            const float cg = static_cast<float>(GetGValue(c)) * base + 255.0f * white;
            const float cb = static_cast<float>(GetBValue(c)) * base + 255.0f * white;
            px[y * size + x] = (static_cast<DWORD>(cov * 255.0f + 0.5f) << 24) | (static_cast<DWORD>(cr + 0.5f) << 16) |
                               (static_cast<DWORD>(cg + 0.5f) << 8) | static_cast<DWORD>(cb + 0.5f);
        }
    }
    // Null-initialisierte 1-bpp-Maske (WORD-ausgerichtete Zeilen): verhindert uninitialisierte Maskenbits.
    const size_t maskBytes = static_cast<size_t>(((size + 15) / 16) * 2) * static_cast<size_t>(size);
    void* maskBits = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, maskBytes ? maskBytes : 2);
    if (!maskBits) {   // ohne definierte Maske kein Symbol (Aufrufer verwendet dann ein Ersatzsymbol)
        DeleteObject(color);
        return nullptr;
    }
    HBITMAP mask = CreateBitmap(size, size, 1, 1, maskBits);
    HeapFree(GetProcessHeap(), 0, maskBits);
    if (!mask) {
        DeleteObject(color);
        return nullptr;
    }
    ICONINFO ii;
    ii.fIcon = TRUE;
    ii.xHotspot = ii.yHotspot = 0;
    ii.hbmMask = mask;
    ii.hbmColor = color;
    HICON icon = CreateIconIndirect(&ii);   // nullptr bei Fehler
    DeleteObject(mask);
    DeleteObject(color);
    return icon;
}

} // namespace

int S(int v) { return MulDiv(v, g_dpi, 96); }

COLORREF Blend(COLORREF a, COLORREF b, int pct) {
    auto mix = [pct](int x, int y) { return static_cast<BYTE>(x + (y - x) * pct / 100); };
    return RGB(mix(GetRValue(a), GetRValue(b)), mix(GetGValue(a), GetGValue(b)), mix(GetBValue(a), GetBValue(b)));
}

bool TaskbarLight() {
    DWORD v = 0, cb = sizeof v;
    return RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                        L"SystemUsesLightTheme", RRF_RT_REG_DWORD, nullptr, &v, &cb) == ERROR_SUCCESS && v != 0;
}

bool AppsDark() {
    DWORD v = 1, cb = sizeof v;
    RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                 L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &v, &cb);
    return v == 0;
}

bool WantDark() {
    const DWORD choice = GetUserDword(L"Theme", 0);
    return choice == 2 || (choice != 1 && AppsDark());
}

void ApplyPalette(bool dark) {
    g_darkUi = dark;
    if (!dark) {
        fc::Bg = RGB(0xF3, 0xF4, 0xF6);       fc::Surface = RGB(0xFF, 0xFF, 0xFF);
        fc::Border = RGB(0xD9, 0xDD, 0xE3);   fc::Divider = RGB(0xE5, 0xE7, 0xEB);
        fc::Text = RGB(0x11, 0x18, 0x27);     fc::Text2 = RGB(0x4B, 0x55, 0x63);    // >= 4.5:1 auf Weiss
        fc::Blue = RGB(0x1D, 0x4E, 0xD8);     fc::BlueSoft = RGB(0xDB, 0xEA, 0xFE); // an / geschuetzt
        fc::Gray = RGB(0x4B, 0x55, 0x63);     fc::GrayDot = RGB(0x9C, 0xA3, 0xAF);  // aus
        fc::Orange = RGB(0xC2, 0x41, 0x0C);   fc::Pressed = RGB(0xE5, 0xE7, 0xEB);  // Hinweis / Fehler
        fc::WarnBg = RGB(0xFF, 0xF7, 0xED);   fc::WarnBorder = RGB(0xFE, 0xD7, 0xAA);
        fc::WarnText = RGB(0x7C, 0x2D, 0x12); fc::Danger = RGB(0x9A, 0x34, 0x12);
    } else {
        fc::Bg = RGB(0x11, 0x13, 0x17);       fc::Surface = RGB(0x1C, 0x1F, 0x24);
        fc::Border = RGB(0x36, 0x3A, 0x42);   fc::Divider = RGB(0x2A, 0x2E, 0x35);
        fc::Text = RGB(0xF2, 0xF4, 0xF7);     fc::Text2 = RGB(0xA3, 0xAA, 0xB5);    // ~7.5:1 auf Surface
        fc::Blue = RGB(0x4C, 0x8D, 0xFF);     fc::BlueSoft = RGB(0x10, 0x20, 0x3F);
        fc::Gray = RGB(0x2A, 0x2E, 0x35);     fc::GrayDot = RGB(0x8A, 0x91, 0x9C);
        fc::Orange = RGB(0xFF, 0xB0, 0x20);   fc::Pressed = RGB(0x2A, 0x2E, 0x35);
        fc::WarnBg = RGB(0x2B, 0x21, 0x10);   fc::WarnBorder = RGB(0x5C, 0x40, 0x14);
        fc::WarnText = RGB(0xFF, 0xC8, 0x6B); fc::Danger = RGB(0xFF, 0xB0, 0x20);
    }
}

COLORREF CardFg(COLORREF card) {
    const int l = (GetRValue(card) * 299 + GetGValue(card) * 587 + GetBValue(card) * 114) / 1000;
    return l > 120 ? RGB(0x00, 0x00, 0x00) : RGB(0xFF, 0xFF, 0xFF);
}

void CreateFonts() {
    if (g_font) DeleteObject(g_font);
    if (g_mono) DeleteObject(g_mono);
    NONCLIENTMETRICSW ncm;
    ZeroMemory(&ncm, sizeof ncm);
    ncm.cbSize = sizeof ncm;
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0, static_cast<UINT>(g_dpi));
    LOGFONTW body = ncm.lfMessageFont;
    FormatBuf(body.lfFaceName, LF_FACESIZE, L"Segoe UI Variable Text");
    g_font = CreateFontIndirectW(&body);
    LOGFONTW lf = ncm.lfMessageFont;
    lf.lfPitchAndFamily = FIXED_PITCH | FF_MODERN;
    FormatBuf(lf.lfFaceName, LF_FACESIZE, L"Consolas");
    g_mono = CreateFontIndirectW(&lf);
}

void CreateMainFonts() {
    HFONT* all[] = { &g_fontBold, &g_fontHead, &g_fontSmall, &g_fontTitle, &g_fontIcon };
    for (HFONT* f : all) if (*f) { DeleteObject(*f); *f = nullptr; }
    NONCLIENTMETRICSW ncm;
    ZeroMemory(&ncm, sizeof ncm);
    ncm.cbSize = sizeof ncm;
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0, static_cast<UINT>(g_dpi));
    LOGFONTW lf = ncm.lfMessageFont;
    const LONG base = lf.lfHeight;
    FormatBuf(lf.lfFaceName, LF_FACESIZE, L"Segoe UI Variable Text");
    lf.lfWeight = FW_SEMIBOLD;
    g_fontBold = CreateFontIndirectW(&lf);
    lf.lfHeight = MulDiv(base, 12, 14);
    lf.lfWeight = FW_NORMAL;
    g_fontSmall = CreateFontIndirectW(&lf);
    FormatBuf(lf.lfFaceName, LF_FACESIZE, L"Segoe UI Variable Display");
    lf.lfWeight = FW_SEMIBOLD;
    lf.lfHeight = MulDiv(base, 20, 14);
    g_fontHead = CreateFontIndirectW(&lf);
    lf.lfHeight = MulDiv(base, 28, 14);
    g_fontTitle = CreateFontIndirectW(&lf);
    lf.lfHeight = MulDiv(base, 10, 12);
    lf.lfWeight = FW_NORMAL;
    FormatBuf(lf.lfFaceName, LF_FACESIZE, L"Segoe Fluent Icons");
    g_fontIcon = CreateFontIndirectW(&lf);
    if (!g_brBg) g_brBg = CreateSolidBrush(fc::Bg);
    if (!g_brSurface) g_brSurface = CreateSolidBrush(fc::Surface);
    if (!g_brWarn) g_brWarn = CreateSolidBrush(fc::WarnBg);
    if (!g_brInfo) g_brInfo = CreateSolidBrush(fc::BlueSoft);
}

void CreateIcons() {
    const int size = GetSystemMetricsForDpi(SM_CXSMICON, static_cast<UINT>(g_dpi));
    const int theme = TaskbarLight() ? 1 : 2;
    if (size == g_iconDpi && theme == g_iconTheme) return;
    for (HICON& i : g_icons) if (i) { DestroyIcon(i); i = nullptr; }
    const bool light = theme == 1;
    g_icons[0] = MakeShieldIcon(light ? RGB(0x6B, 0x72, 0x80) : RGB(0x8A, 0x91, 0x9C), size, Mark::None);
    g_icons[1] = MakeShieldIcon(light ? RGB(0x1D, 0x4E, 0xD8) : RGB(0x4C, 0x8D, 0xFF), size, Mark::Check);
    g_icons[2] = MakeShieldIcon(light ? RGB(0xC2, 0x41, 0x0C) : RGB(0xF5, 0x9E, 0x0B), size, Mark::None);
    g_icons[3] = MakeShieldIcon(light ? RGB(0xB9, 0x1C, 0x1C) : RGB(0xF8, 0x71, 0x71), size, Mark::Cross);
    bool all = true;
    for (HICON i : g_icons) all = all && i != nullptr;
    g_iconDpi = all ? size : 0;   // bei einem Fehler beim naechsten Aufruf erneut versuchen
    g_iconTheme = theme;
}

HICON TrayIcon(int i) {
    if (i >= 0 && i < static_cast<int>(_countof(g_icons)) && g_icons[i]) return g_icons[i];
    return LoadIconW(nullptr, IDI_APPLICATION);   // gemeinsames Systemsymbol, wird nie freigegeben
}

BOOL CALLBACK SetFontProc(HWND h, LPARAM font) {
    const int id = GetDlgCtrlID(h);
    SendMessageW(h, WM_SETFONT, static_cast<WPARAM>(id == IDC_F_TEXT ? reinterpret_cast<LPARAM>(g_mono) : font), TRUE);
    return TRUE;
}

BOOL CALLBACK ThemeChildProc(HWND h, LPARAM) {
    wchar_t cls[32];
    GetClassNameW(h, cls, _countof(cls));
    const bool dark = g_darkUi;
    if (StrIEq(cls, L"Button") || StrIEq(cls, L"ListBox") || StrIEq(cls, L"ScrollBar")) {
        SetWindowTheme(h, dark ? L"DarkMode_Explorer" : nullptr, nullptr);
    } else if (StrIEq(cls, L"Edit") || StrIEq(cls, L"ComboBox")) {
        SetWindowTheme(h, dark ? L"DarkMode_CFD" : nullptr, nullptr);
    }
    return TRUE;
}

void ApplyTheme() {
    if (g_brBg) DeleteObject(g_brBg);
    if (g_brSurface) DeleteObject(g_brSurface);
    if (g_brWarn) DeleteObject(g_brWarn);
    if (g_brInfo) DeleteObject(g_brInfo);
    g_brBg = CreateSolidBrush(fc::Bg);
    g_brSurface = CreateSolidBrush(fc::Surface);
    g_brWarn = CreateSolidBrush(fc::WarnBg);
    g_brInfo = CreateSolidBrush(fc::BlueSoft);
    const BOOL dark = g_darkUi ? TRUE : FALSE;
    DwmSetWindowAttribute(g_main, 20, &dark, sizeof dark);   // DWMWA_USE_IMMERSIVE_DARK_MODE
    const COLORREF caption = fc::Bg, captionText = fc::Text;
    DwmSetWindowAttribute(g_main, 35, &caption, sizeof caption);           // DWMWA_CAPTION_COLOR
    DwmSetWindowAttribute(g_main, 36, &captionText, sizeof captionText);   // DWMWA_TEXT_COLOR
    EnumChildWindows(g_main, ThemeChildProc, 0);
    RedrawWindow(g_main, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN);
    if (g_flyout) {
        const COLORREF border = fc::Border;
        DwmSetWindowAttribute(g_flyout, 34, &border, sizeof border);   // DWMWA_BORDER_COLOR
        RedrawWindow(g_flyout, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
    }
}

// Kontrollkaestchen (BS_AUTOCHECKBOX, damit Tastatur und Bildschirmleser wie gewohnt gehen), gezeichnet als
// Schalter wie in Windows 11. Vierfach vergroessert gezeichnet und verkleinert: glatte Rundungen.
LRESULT DrawToggle(const NMCUSTOMDRAW* cd) {
    if (cd->dwDrawStage != CDDS_PREPAINT) return CDRF_DODEFAULT;
    HWND h = cd->hdr.hwndFrom;
    HDC dc = cd->hdc;
    const RECT rc = cd->rc;
    FillRect(dc, &rc, g_brSurface);
    const bool on = SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED;
    const bool disabled = (cd->uItemState & CDIS_DISABLED) != 0;
    const bool hot = (cd->uItemState & (CDIS_HOT | CDIS_SELECTED)) != 0;
    const int w = S(40), ht = S(20);
    const RECT t = { rc.right - S(4) - w, (rc.top + rc.bottom - ht) / 2, rc.right - S(4), (rc.top + rc.bottom - ht) / 2 + ht };
    constexpr int k = 4;
    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = mem ? CreateCompatibleBitmap(dc, w * k, ht * k) : nullptr;
    if (bmp) {
        HGDIOBJ old = SelectObject(mem, bmp);
        const RECT big = { 0, 0, w * k, ht * k };
        FillRect(mem, &big, g_brSurface);
        const COLORREF edge = disabled ? fc::Border : on ? fc::Blue : fc::Text2;
        const COLORREF fill = on ? (disabled ? fc::Border : hot ? Blend(fc::Blue, fc::Text, 14) : fc::Blue)
                                 : hot && !disabled ? fc::Pressed : fc::Surface;
        const int line = S(1) > 1 ? S(1) * k : k;
        FillRound(mem, big, ht * k / 2, edge, edge);
        const RECT in = { line, line, w * k - line, ht * k - line };
        FillRound(mem, in, ht * k / 2 - line, fill, fill);
        const int d = (hot && !disabled ? S(14) : S(12)) * k, m = (ht * k - d) / 2;
        const int x = on ? w * k - m - d : m;
        const RECT knob = { x, m, x + d, m + d };
        const COLORREF kc = on ? (disabled ? fc::Surface : CardFg(fc::Blue)) : disabled ? fc::Border : fc::Text2;
        FillRound(mem, knob, d / 2, kc, kc);
        SetStretchBltMode(dc, HALFTONE);
        SetBrushOrgEx(dc, 0, 0, nullptr);
        StretchBlt(dc, t.left, t.top, w, ht, mem, 0, 0, w * k, ht * k, SRCCOPY);
        SelectObject(mem, old);
        DeleteObject(bmp);
    }
    if (mem) DeleteDC(mem);
    if ((cd->uItemState & CDIS_FOCUS) && !(SendMessageW(h, WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS)) {
        RECT fr = t;
        InflateRect(&fr, S(4), S(4));
        FocusRing(dc, fr, 0, S(2), S(12));
    }
    return CDRF_SKIPDEFAULT;
}

// Filterknopf der Seite Protokoll (BS_AUTORADIOBUTTON | BS_PUSHLIKE).
LRESULT DrawChip(const NMCUSTOMDRAW* cd) {
    if (cd->dwDrawStage != CDDS_PREPAINT) return CDRF_DODEFAULT;
    HWND h = cd->hdr.hwndFrom;
    HDC dc = cd->hdc;
    const RECT rc = cd->rc;
    FillRect(dc, &rc, g_brBg);
    const bool on = SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED;
    const bool hot = (cd->uItemState & (CDIS_HOT | CDIS_SELECTED)) != 0;
    const COLORREF fill = on ? fc::Blue : hot ? fc::Pressed : fc::Surface;
    const int radius = (rc.bottom - rc.top) / 2;
    FillRound(dc, rc, radius, fill, on ? fc::Blue : fc::Border);
    wchar_t text[64];
    GetWindowTextW(h, text, _countof(text));
    DrawTextIn(dc, on ? g_fontBold : g_font, on ? CardFg(fc::Blue) : fc::Text, rc, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    if ((cd->uItemState & CDIS_FOCUS) && !(SendMessageW(h, WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS))
        FocusRing(dc, rc, S(2), S(2), radius);
    return CDRF_SKIPDEFAULT;
}

int TagWidth(HFONT f, const wchar_t* s, int pad) { return TextWidth(f, s) + 2 * pad; }

int DrawTag(HDC dc, HFONT f, int x, int cy, const wchar_t* s, int pad, COLORREF fill) {
    const int w = TagWidth(f, s, pad), h = FontLineHeight(f) + pad / 2;
    const RECT r = { x, cy - h / 2, x + w, cy - h / 2 + h };
    FillRound(dc, r, h / 2, fill, fill);
    DrawTextIn(dc, f, fc::Blue, r, s, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    return w;
}

void DrawDots(HDC dc, const RECT& r, int radius, COLORREF c) {
    const int cx = (r.left + r.right) / 2, cy = (r.top + r.bottom) / 2;
    for (int i = -1; i <= 1; ++i) FillDot(dc, cx + i * 5 * radius, cy, radius, c);
}

void FillRound(HDC dc, const RECT& r, int radius, COLORREF fill, COLORREF border) {
    HBRUSH b = CreateSolidBrush(fill);
    HPEN p = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ ob = SelectObject(dc, b), op = SelectObject(dc, p);
    RoundRect(dc, r.left, r.top, r.right, r.bottom, 2 * radius, 2 * radius);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(b);
    DeleteObject(p);
}

void FillDot(HDC dc, int cx, int cy, int radius, COLORREF c) {
    const RECT r = { cx - radius, cy - radius, cx + radius + 1, cy + radius + 1 };
    FillRound(dc, r, radius, c, c);
}

void FillRectColor(HDC dc, const RECT& r, COLORREF c) {
    HBRUSH b = CreateSolidBrush(c);
    FillRect(dc, &r, b);
    DeleteObject(b);
}

void DrawTextIn(HDC dc, HFONT f, COLORREF c, RECT r, const wchar_t* s, UINT flags) {
    HGDIOBJ of = SelectObject(dc, f);
    SetTextColor(dc, c);
    SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, s, -1, &r, flags | DT_NOPREFIX);
    SelectObject(dc, of);
}

int TextHeight(HFONT f, int width, const wchar_t* s) {
    HDC dc = GetDC(nullptr);
    HGDIOBJ of = SelectObject(dc, f);
    RECT r = { 0, 0, width, 0 };
    DrawTextW(dc, s, -1, &r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(dc, of);
    ReleaseDC(nullptr, dc);
    return r.bottom;
}

int FontLineHeight(HFONT f) {
    HDC dc = GetDC(nullptr);
    if (!dc) return 0;
    HGDIOBJ of = f ? SelectObject(dc, f) : nullptr;
    TEXTMETRICW tm;
    const int h = GetTextMetricsW(dc, &tm) ? static_cast<int>(tm.tmHeight) : 0;
    if (of) SelectObject(dc, of);
    ReleaseDC(nullptr, dc);
    return h;
}

int FitHeight(int px, HFONT f, int padPx) {
    const int need = FontLineHeight(f) + padPx;
    return need > px ? need : px;
}

int TextWidth(HFONT f, const wchar_t* s) {
    HDC dc = GetDC(nullptr);
    if (!dc) return 0;
    HGDIOBJ of = f ? SelectObject(dc, f) : nullptr;
    SIZE sz = { 0, 0 };
    GetTextExtentPoint32W(dc, s, StrLen(s), &sz);
    if (of) SelectObject(dc, of);
    ReleaseDC(nullptr, dc);
    return static_cast<int>(sz.cx);
}

int FitWidth(int px, HFONT f, const wchar_t* s, int padPx) {
    const int need = TextWidth(f, s) + padPx;
    return need > px ? need : px;
}

void FocusRing(HDC dc, RECT r, int inset, int thick, int radius) {
    InflateRect(&r, -inset, -inset);
    HPEN p = CreatePen(PS_INSIDEFRAME, thick, fc::Text);
    HGDIOBJ op = SelectObject(dc, p), ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
    RoundRect(dc, r.left, r.top, r.right, r.bottom, 2 * radius, 2 * radius);
    SelectObject(dc, op);
    SelectObject(dc, ob);
    DeleteObject(p);
}

void DrawShield(HDC dc, int x, int y, int size, COLORREF c) {
    Pt outline[kShieldMaxPts];
    const int n = ShieldOutline(outline);
    POINT pts[kShieldMaxPts + 1];
    for (int i = 0; i < n; ++i)
        pts[i] = { x + static_cast<LONG>(outline[i].x * static_cast<float>(size) / 24.0f + 0.5f),
                   y + static_cast<LONG>(outline[i].y * static_cast<float>(size) / 24.0f + 0.5f) };
    pts[n] = pts[0];   // geschlossener Umriss
    const int pw = MulDiv(2, size, 24);
    HPEN p = CreatePen(PS_SOLID, pw < 2 ? 2 : pw, c);
    HGDIOBJ op = SelectObject(dc, p);
    Polyline(dc, pts, n + 1);
    SelectObject(dc, op);
    DeleteObject(p);
}

void DrawNavIcon(HDC dc, int page, int cx, int cy, COLORREF c, COLORREF bg) {
    const int pw = (g_dpi * 16 + 480) / 960;
    HPEN p = CreatePen(PS_SOLID, pw < 1 ? 1 : pw, c);
    HGDIOBJ op = SelectObject(dc, p), ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
    auto L = [&](int x1, int y1, int x2, int y2) { MoveToEx(dc, cx + S(x1), cy + S(y1), nullptr); LineTo(dc, cx + S(x2), cy + S(y2)); };
    switch (page) {
    case 0:
        Arc(dc, cx - S(8), cy - S(5), cx + S(8), cy + S(11), cx + S(8), cy + S(3), cx - S(8), cy + S(3));
        Arc(dc, cx - S(4), cy - S(1), cx + S(4), cy + S(7), cx + S(4), cy + S(3), cx - S(4), cy + S(3));
        L(-9, 7, 9, 7);
        break;
    case 1:
        L(-7, -5, 7, -5);
        L(-7, 0, 7, 0);
        L(-7, 5, 2, 5);
        break;
    case 2: {
        L(-8, -4, 8, -4);
        L(-8, 4, 8, 4);
        HBRUSH b = CreateSolidBrush(bg);
        SelectObject(dc, b);
        Ellipse(dc, cx + S(1), cy - S(6) - 1, cx + S(5) + 1, cy - S(2));
        Ellipse(dc, cx - S(5), cy + S(2) - 1, cx - S(1) + 1, cy + S(6));
        SelectObject(dc, GetStockObject(NULL_BRUSH));
        DeleteObject(b);
        break;
    }
    default:
        Ellipse(dc, cx - S(8), cy - S(8), cx + S(8), cy + S(8));
        L(0, -4, 0, 0);
        L(0, 0, 3, 2);
        break;
    }
    SelectObject(dc, op);
    SelectObject(dc, ob);
    DeleteObject(p);
}

namespace {
void InvalidateListItem(HWND list, int i) {
    RECT r;
    if (i >= 0 && SendMessageW(list, LB_GETITEMRECT, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&r)) != LB_ERR)
        InvalidateRect(list, &r, FALSE);
}
} // namespace

// Einzeiliges Eingabefeld, das hoeher als eine Textzeile ist: Edit-Steuerelemente zeichnen den Text immer
// oben. Der Client-Bereich wird deshalb auf eine Zeilenhoehe verkleinert und senkrecht mittig gesetzt;
// die Streifen darueber und darunter fuellt WM_NCPAINT in der Hintergrundfarbe des Feldes, und Klicks
// dorthin gelten als Klicks ins Feld.
namespace {
constexpr wchar_t kPadProp[] = L"WgasEditPad";   // LOWORD = Rand oben, HIWORD = Rand unten (Pixel)

int EditLineHeight(HWND h) {
    HDC dc = GetDC(h);
    if (!dc) return 0;
    HFONT font = reinterpret_cast<HFONT>(SendMessageW(h, WM_GETFONT, 0, 0));
    HGDIOBJ old = font ? SelectObject(dc, font) : nullptr;
    TEXTMETRICW tm;
    const int lh = GetTextMetricsW(dc, &tm) ? tm.tmHeight : 0;
    if (old) SelectObject(dc, old);
    ReleaseDC(h, dc);
    return lh;
}
} // namespace

LRESULT CALLBACK CenterEditSubclass(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR) {
    switch (msg) {
    case WM_NCCALCSIZE: {
        const LRESULT r = DefSubclassProc(h, msg, wp, lp);
        RECT* rc = wp ? &reinterpret_cast<NCCALCSIZE_PARAMS*>(lp)->rgrc[0] : reinterpret_cast<RECT*>(lp);
        const int lh = EditLineHeight(h);
        const int avail = rc->bottom - rc->top;
        int top = 0, bottom = 0;
        if (lh > 0 && avail > lh) {
            top = (avail - lh) / 2;
            bottom = avail - lh - top;
            rc->top += top;
            rc->bottom -= bottom;
        }
        SetPropW(h, kPadProp, reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(MAKELONG(top, bottom))));
        return r;
    }
    case WM_NCPAINT: {
        const LRESULT r = DefSubclassProc(h, msg, wp, lp);   // Rahmen (auch im dunklen Design)
        const ULONG_PTR pad = reinterpret_cast<ULONG_PTR>(GetPropW(h, kPadProp));
        const int top = LOWORD(pad), bottom = HIWORD(pad);
        if (!top && !bottom) return r;
        RECT wr, cr;
        GetWindowRect(h, &wr);
        GetClientRect(h, &cr);
        MapWindowPoints(h, nullptr, reinterpret_cast<POINT*>(&cr), 2);
        OffsetRect(&cr, -wr.left, -wr.top);   // Client-Bereich in Fensterkoordinaten
        HDC dc = GetWindowDC(h);
        if (!dc) return r;
        const bool editable = IsWindowEnabled(h) && !(GetWindowLongPtrW(h, GWL_STYLE) & ES_READONLY);
        HBRUSH br = reinterpret_cast<HBRUSH>(SendMessageW(GetParent(h), editable ? WM_CTLCOLOREDIT : WM_CTLCOLORSTATIC,
                                                          reinterpret_cast<WPARAM>(dc), reinterpret_cast<LPARAM>(h)));
        if (!br) br = GetSysColorBrush(editable ? COLOR_WINDOW : COLOR_BTNFACE);
        const RECT above = { cr.left, cr.top - top, cr.right, cr.top };
        const RECT below = { cr.left, cr.bottom, cr.right, cr.bottom + bottom };
        FillRect(dc, &above, br);
        FillRect(dc, &below, br);
        ReleaseDC(h, dc);
        return r;
    }
    case WM_NCHITTEST: {
        const LRESULT r = DefSubclassProc(h, msg, wp, lp);
        return r == HTBORDER || r == HTNOWHERE ? HTCLIENT : r;
    }
    case WM_SETFONT:
    case WM_ENABLE: {
        const LRESULT r = DefSubclassProc(h, msg, wp, lp);
        SetWindowPos(h, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        return r;
    }
    case WM_NCDESTROY:
        RemovePropW(h, kPadProp);
        RemoveWindowSubclass(h, CenterEditSubclass, 3);
        break;
    default:
        break;
    }
    return DefSubclassProc(h, msg, wp, lp);
}

LRESULT CALLBACK HoverSubclass(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR subId, DWORD_PTR) {
    if (msg == WM_MOUSEMOVE && g_hot != h) {
        HWND old = g_hot;
        g_hot = h;
        if (old) InvalidateRect(old, nullptr, FALSE);
        InvalidateRect(h, nullptr, FALSE);
        TRACKMOUSEEVENT t = { sizeof t, TME_LEAVE, h, 0 };
        TrackMouseEvent(&t);
    } else if (msg == WM_MOUSELEAVE && g_hot == h) {
        g_hot = nullptr;
        InvalidateRect(h, nullptr, FALSE);
    } else if (msg == WM_NCDESTROY) {
        if (g_hot == h) g_hot = nullptr;
        RemoveWindowSubclass(h, HoverSubclass, subId);
    }
    return DefSubclassProc(h, msg, wp, lp);
}

LRESULT CALLBACK ListSubclass(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR subId, DWORD_PTR) {
    if (msg == WM_ERASEBKGND) return 1;
    if (msg == WM_PAINT) {   // gepuffert: die Liste wird alle zwei Sekunden aktualisiert und soll nicht flackern
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        RECT rc;
        GetClientRect(h, &rc);
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = mem ? CreateCompatibleBitmap(dc, rc.right > 0 ? rc.right : 1, rc.bottom > 0 ? rc.bottom : 1) : nullptr;
        if (bmp) {
            HGDIOBJ old = SelectObject(mem, bmp);
            FillRect(mem, &rc, GetDlgCtrlID(h) == IDC_LOG ? g_brBg : g_brSurface);
            DefSubclassProc(h, WM_PRINTCLIENT, reinterpret_cast<WPARAM>(mem), PRF_CLIENT);
            BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp);
        }
        if (mem) DeleteDC(mem);
        EndPaint(h, &ps);
        return 0;
    }
    if (msg == WM_MOUSEMOVE) {
        const LRESULT hit = SendMessageW(h, LB_ITEMFROMPOINT, 0, lp);
        const int i = HIWORD(hit) ? -1 : static_cast<int>(LOWORD(hit));
        if (g_hotList != h || g_hotItem != i) {
            if (g_hotList == h) InvalidateListItem(h, g_hotItem);
            g_hotList = h;
            g_hotItem = i;
            InvalidateListItem(h, i);
            TRACKMOUSEEVENT t = { sizeof t, TME_LEAVE, h, 0 };
            TrackMouseEvent(&t);
        }
    } else if (msg == WM_MOUSELEAVE && g_hotList == h) {
        InvalidateListItem(h, g_hotItem);
        g_hotList = nullptr;
        g_hotItem = -1;
    } else if (msg == WM_NCDESTROY) {
        if (g_hotList == h) { g_hotList = nullptr; g_hotItem = -1; }
        RemoveWindowSubclass(h, ListSubclass, subId);
    }
    return DefSubclassProc(h, msg, wp, lp);
}

bool IsHot(HWND h) { return g_hot == h; }
bool IsHotItem(HWND list, int i) { return g_hotList == list && g_hotItem == i; }

} // namespace wgas::gui
