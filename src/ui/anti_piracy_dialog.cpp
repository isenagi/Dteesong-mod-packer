#define NOMINMAX
#include <windows.h>
#include <objidl.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <wincrypt.h>
#include <gdiplus.h>
#include <vector>
#include <memory>
#include <string>

#include "anti_piracy_dialog.h"

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "crypt32.lib")

namespace ModPacker {

    static const wchar_t* AP_CLASS_NAME = L"SteamModPacker_AntiPiracyClass";
    static const int IDC_AP_CLOSE = 2001;
    static const int IDC_AP_STORE = 2002;

    struct DialogState {
        HWND hWnd = NULL;
        HWND hParent = NULL;
        HINSTANCE hInstance = NULL;
        AntiPiracyConfig config;
        std::wstring cachedBannerPath;
        std::unique_ptr<Gdiplus::Image> pBannerImage;
        HWND hCloseBtn = NULL;
        HWND hStoreBtn = NULL;
        bool isDone = false;
    };

    static std::wstring Utf8ToWide(const std::string& str) {
        if (str.empty()) return L"";
        int wlen = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, NULL, 0);
        if (wlen <= 0) return L"";
        std::wstring wstr(wlen, 0);
        MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, &wstr[0], wlen);
        if (!wstr.empty() && wstr.back() == L'\0') wstr.pop_back();
        return wstr;
    }

    static bool Base64DecodeToFile(const std::string& b64, const std::wstring& outPath) {
        // Enforce strict size bounds: max 5 MB Base64 (~3.75 MB decoded image)
        const size_t MAX_B64_LEN = 5ULL * 1024 * 1024;
        const DWORD MAX_DECODED_BYTES = 4UL * 1024 * 1024;
        if (b64.empty() || b64.length() > MAX_B64_LEN) return false;

        DWORD binarySize = 0;
        if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.length()),
                                  CRYPT_STRING_BASE64, NULL, &binarySize, NULL, NULL)) {
            return false;
        }
        if (binarySize == 0 || binarySize > MAX_DECODED_BYTES) {
            return false;
        }
        std::vector<BYTE> buf(binarySize);
        if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.length()),
                                  CRYPT_STRING_BASE64, buf.data(), &binarySize, NULL, NULL)) {
            return false;
        }
        // Use CREATE_NEW to prevent overwriting pre-existing/symlinked files in Temp
        HANDLE hFile = CreateFileW(outPath.c_str(), GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return false;
        DWORD written = 0;
        BOOL ok = WriteFile(hFile, buf.data(), binarySize, &written, NULL);
        CloseHandle(hFile);
        if (!ok || written != binarySize) {
            DeleteFileW(outPath.c_str());
            return false;
        }
        return true;
    }

    static LRESULT CALLBACK DialogButtonSubclass(HWND hBtn, UINT uMsg, WPARAM wParam, LPARAM lParam, UINT_PTR uIdSubclass, DWORD_PTR dwRefData) {
        switch (uMsg) {
        case WM_NCPAINT:
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_DESTROY:
            RemoveWindowSubclass(hBtn, DialogButtonSubclass, uIdSubclass);
            break;
        }
        return DefSubclassProc(hBtn, uMsg, wParam, lParam);
    }

    static void DrawRoundedRect(Gdiplus::Graphics& g, const Gdiplus::RectF& rect, float radius,
                                const Gdiplus::Brush& brush, const Gdiplus::Pen* pen = nullptr) {
        float diameter = radius * 2.0f;
        Gdiplus::GraphicsPath path;
        path.AddArc(rect.X, rect.Y, diameter, diameter, 180.0f, 90.0f);
        path.AddArc(rect.X + rect.Width - diameter, rect.Y, diameter, diameter, 270.0f, 90.0f);
        path.AddArc(rect.X + rect.Width - diameter, rect.Y + rect.Height - diameter, diameter, diameter, 0.0f, 90.0f);
        path.AddArc(rect.X, rect.Y + rect.Height - diameter, diameter, diameter, 90.0f, 90.0f);
        path.CloseFigure();
        g.FillPath(&brush, &path);
        if (pen) {
            g.DrawPath(pen, &path);
        }
    }

    static void DrawButtonMem(LPDRAWITEMSTRUCT pDIS, const wchar_t* text,
                              Gdiplus::Color bgStart, Gdiplus::Color bgEnd,
                              Gdiplus::Color borderColor, Gdiplus::Color textColor,
                              Gdiplus::Color parentBg, bool isBold = true) {
        RECT rc = pDIS->rcItem;
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;
        if (w <= 0 || h <= 0) return;

        bool isPressed = (pDIS->itemState & ODS_SELECTED) != 0;

        HDC hMemDC = CreateCompatibleDC(pDIS->hDC);
        HBITMAP hMemBmp = CreateCompatibleBitmap(pDIS->hDC, w, h);
        HGDIOBJ hOldBmp = SelectObject(hMemDC, hMemBmp);

        HBRUSH hParentBr = CreateSolidBrush(RGB(parentBg.GetR(), parentBg.GetG(), parentBg.GetB()));
        RECT rcMem = { 0, 0, w, h };
        FillRect(hMemDC, &rcMem, hParentBr);
        DeleteObject(hParentBr);

        {
            Gdiplus::Graphics g(hMemDC);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

            Gdiplus::RectF btnRect(0.5f, 0.5f, static_cast<float>(w) - 1.0f, static_cast<float>(h) - 1.0f);

            if (isPressed) {
                Gdiplus::Color pStart(255, (BYTE)(bgStart.GetR() * 0.8f), (BYTE)(bgStart.GetG() * 0.8f), (BYTE)(bgStart.GetB() * 0.8f));
                Gdiplus::Color pEnd(255, (BYTE)(bgEnd.GetR() * 0.8f), (BYTE)(bgEnd.GetG() * 0.8f), (BYTE)(bgEnd.GetB() * 0.8f));
                Gdiplus::LinearGradientBrush br(btnRect, pStart, pEnd, Gdiplus::LinearGradientModeVertical);
                Gdiplus::Pen pen(borderColor, 1.0f);
                DrawRoundedRect(g, btnRect, 6.0f, br, &pen);
            } else {
                Gdiplus::LinearGradientBrush br(btnRect, bgStart, bgEnd, Gdiplus::LinearGradientModeVertical);
                Gdiplus::Pen pen(borderColor, 1.0f);
                DrawRoundedRect(g, btnRect, 6.0f, br, &pen);
            }

            Gdiplus::FontFamily ff(L"Segoe UI");
            Gdiplus::Font font(&ff, 12.0f, isBold ? Gdiplus::FontStyleBold : Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
            Gdiplus::StringFormat sf;
            sf.SetAlignment(Gdiplus::StringAlignmentCenter);
            sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
            Gdiplus::SolidBrush textBrush(textColor);
            g.DrawString(text, -1, &font, btnRect, &sf, &textBrush);
        }

        BitBlt(pDIS->hDC, rc.left, rc.top, w, h, hMemDC, 0, 0, SRCCOPY);
        SelectObject(hMemDC, hOldBmp);
        DeleteObject(hMemBmp);
        DeleteDC(hMemDC);
    }

    static LRESULT CALLBACK AntiPiracyWndProc(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
        DialogState* state = reinterpret_cast<DialogState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));

        switch (uMsg) {
        case WM_NCCREATE: {
            CREATESTRUCTW* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return TRUE;
        }

        case WM_CREATE: {
            state = reinterpret_cast<DialogState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            if (!state) return 0;
            state->hWnd = hWnd;

            // Enable DWM Immersive Dark Mode for title bar
            BOOL darkMode = TRUE;
            DwmSetWindowAttribute(hWnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &darkMode, sizeof(darkMode));

            // Create buttons at bottom
            state->hCloseBtn = CreateWindowExW(
                0, L"BUTTON", L"ปิด",
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                20, 377, 100, 36,
                hWnd, (HMENU)(INT_PTR)IDC_AP_CLOSE, state->hInstance, NULL
            );
            SetWindowTheme(state->hCloseBtn, L"", L"");
            SetWindowSubclass(state->hCloseBtn, DialogButtonSubclass, 301, 0);

            state->hStoreBtn = CreateWindowExW(
                0, L"BUTTON", L"เปิดหน้าร้านค้า Steam เพื่อซื้อเกมแท้",
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                128, 377, 352, 36,
                hWnd, (HMENU)(INT_PTR)IDC_AP_STORE, state->hInstance, NULL
            );
            SetWindowTheme(state->hStoreBtn, L"", L"");
            SetWindowSubclass(state->hStoreBtn, DialogButtonSubclass, 302, 0);

            return 0;
        }

        case WM_DRAWITEM: {
            if (!state) return FALSE;
            LPDRAWITEMSTRUCT pDIS = reinterpret_cast<LPDRAWITEMSTRUCT>(lParam);
            if (!pDIS) return FALSE;

            Gdiplus::Color parentBg(255, 15, 10, 10);
            if (state->config.theme == "cyberpunk") parentBg = Gdiplus::Color(255, 5, 0, 1);
            else if (state->config.theme == "midnight") parentBg = Gdiplus::Color(255, 3, 5, 8);

            if (pDIS->CtlID == IDC_AP_CLOSE) {
                DrawButtonMem(pDIS, L"ปิด",
                              Gdiplus::Color(255, 30, 41, 59), Gdiplus::Color(255, 15, 23, 42),
                              Gdiplus::Color(255, 51, 65, 85), Gdiplus::Color(255, 248, 250, 252),
                              parentBg, true);
                return TRUE;
            } else if (pDIS->CtlID == IDC_AP_STORE) {
                if (state->config.theme == "cyberpunk") {
                    DrawButtonMem(pDIS, L"เปิดหน้าร้านค้า Steam เพื่อซื้อเกมแท้",
                                  Gdiplus::Color(255, 225, 29, 72), Gdiplus::Color(255, 159, 18, 57),
                                  Gdiplus::Color(255, 244, 63, 94), Gdiplus::Color(255, 255, 255, 255),
                                  parentBg, true);
                } else if (state->config.theme == "midnight") {
                    DrawButtonMem(pDIS, L"เปิดหน้าร้านค้า Steam เพื่อซื้อเกมแท้",
                                  Gdiplus::Color(255, 2, 132, 199), Gdiplus::Color(255, 3, 105, 161),
                                  Gdiplus::Color(255, 56, 189, 248), Gdiplus::Color(255, 255, 255, 255),
                                  parentBg, true);
                } else {
                    // Steam Green
                    DrawButtonMem(pDIS, L"เปิดหน้าร้านค้า Steam เพื่อซื้อเกมแท้",
                                  Gdiplus::Color(255, 163, 210, 0), Gdiplus::Color(255, 122, 156, 0),
                                  Gdiplus::Color(255, 181, 232, 0), Gdiplus::Color(255, 15, 23, 42),
                                  parentBg, true);
                }
                return TRUE;
            }
            return FALSE;
        }

        case WM_COMMAND: {
            int wmId = LOWORD(wParam);
            if (wmId == IDC_AP_CLOSE) {
                DestroyWindow(hWnd);
                return 0;
            } else if (wmId == IDC_AP_STORE) {
                if (state) {
                    std::wstring openUrl;
                    // Prioritize Store URL (supports delisted / bundle-only games like GOD EATER RESURRECTION -> 438490)
                    if (!state->config.storeUrl.empty()) {
                        size_t pos = state->config.storeUrl.find("/app/");
                        if (pos != std::string::npos) {
                            size_t start = pos + 5;
                            size_t end = state->config.storeUrl.find_first_not_of("0123456789", start);
                            if (end == std::string::npos) end = state->config.storeUrl.length();
                            if (end > start) {
                                openUrl = L"steam://store/" + Utf8ToWide(state->config.storeUrl.substr(start, end - start));
                            }
                        }
                        if (openUrl.empty()) {
                            openUrl = Utf8ToWide(state->config.storeUrl);
                        }
                    } else if (!state->config.appId.empty()) {
                        openUrl = L"steam://store/" + Utf8ToWide(state->config.appId);
                    }

                    if (!openUrl.empty()) {
                        ShellExecuteW(NULL, L"open", openUrl.c_str(), NULL, NULL, SW_SHOWNORMAL);
                    }
                }
                DestroyWindow(hWnd);
                return 0;
            }
            break;
        }

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hWnd, &ps);
            if (!state) {
                EndPaint(hWnd, &ps);
                return 0;
            }

            RECT clientRc;
            GetClientRect(hWnd, &clientRc);
            int w = clientRc.right;
            int h = clientRc.bottom;

            HDC hMemDC = CreateCompatibleDC(hdc);
            HBITMAP hMemBmp = CreateCompatibleBitmap(hdc, w, h);
            HGDIOBJ hOldBmp = SelectObject(hMemDC, hMemBmp);

            {
                Gdiplus::Graphics g(hMemDC);
                g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
                g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

                // Palette selection
                Gdiplus::Color bgTop(255, 26, 21, 21);
                Gdiplus::Color bgBot(255, 15, 10, 10);
                Gdiplus::Color accentBorder(255, 239, 68, 68); // #ef4444
                Gdiplus::Color cardBg(255, 23, 29, 37);        // #171d25 Steam Card
                Gdiplus::Color cardBorder(255, 42, 71, 94);     // #2a475e
                Gdiplus::Color titleColor(255, 239, 68, 68);

                if (state->config.theme == "cyberpunk") {
                    bgTop = Gdiplus::Color(255, 18, 2, 5);
                    bgBot = Gdiplus::Color(255, 5, 0, 1);
                    accentBorder = Gdiplus::Color(255, 244, 63, 94); // #f43f5e
                    cardBg = Gdiplus::Color(255, 31, 5, 11);
                    cardBorder = Gdiplus::Color(255, 225, 29, 72);
                    titleColor = Gdiplus::Color(255, 244, 63, 94);
                } else if (state->config.theme == "midnight") {
                    bgTop = Gdiplus::Color(255, 9, 13, 22);
                    bgBot = Gdiplus::Color(255, 3, 5, 8);
                    accentBorder = Gdiplus::Color(255, 51, 65, 85);  // #334155
                    cardBg = Gdiplus::Color(255, 30, 41, 59);
                    cardBorder = Gdiplus::Color(255, 71, 85, 105);
                    titleColor = Gdiplus::Color(255, 239, 68, 68);
                }

                // 1. Fill Background Vertical Linear Gradient
                Gdiplus::LinearGradientBrush bgGrad(
                    Gdiplus::PointF(0.0f, 0.0f),
                    Gdiplus::PointF(0.0f, static_cast<float>(h)),
                    bgTop, bgBot
                );
                g.FillRectangle(&bgGrad, 0, 0, w, h);

                // Thin outer accent border inside dialog
                Gdiplus::Pen outerPen(accentBorder, 1.0f);
                g.DrawRectangle(&outerPen, 0.5f, 0.5f, static_cast<float>(w) - 1.0f, static_cast<float>(h) - 1.0f);

                // 2. Vector Warning Badge (Crisp GDI+ Triangle with !, ZERO TOFU EMOJI)
                Gdiplus::GraphicsPath warnTriangle;
                warnTriangle.AddLine(32.0f, 13.0f, 44.0f, 33.0f);
                warnTriangle.AddLine(44.0f, 33.0f, 20.0f, 33.0f);
                warnTriangle.CloseFigure();

                Gdiplus::SolidBrush warnBadgeBr(titleColor);
                g.FillPath(&warnBadgeBr, &warnTriangle);

                // Exclamation point inside triangle
                Gdiplus::Pen exclamPen(Gdiplus::Color(255, 255, 255, 255), 2.0f);
                exclamPen.SetStartCap(Gdiplus::LineCapRound);
                exclamPen.SetEndCap(Gdiplus::LineCapRound);
                g.DrawLine(&exclamPen, 32.0f, 18.0f, 32.0f, 25.5f);
                Gdiplus::SolidBrush dotBrush(Gdiplus::Color(255, 255, 255, 255));
                g.FillEllipse(&dotBrush, 31.0f, 28.5f, 2.0f, 2.0f);

                // Top Warning Title (Pure Typography, No Emoji)
                Gdiplus::FontFamily ff(L"Segoe UI");
                Gdiplus::Font titleFont(&ff, 15.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                Gdiplus::SolidBrush titleBrush(titleColor);
                g.DrawString(L"ตรวจพบระบบเกมที่ไม่ถูกต้อง (Piracy Detected)", -1, &titleFont,
                             Gdiplus::PointF(50.0f, 14.0f), &titleBrush);

                // Top Warning Subtitle
                Gdiplus::Font descFont(&ff, 11.0f, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
                Gdiplus::SolidBrush descBrush(Gdiplus::Color(255, 148, 163, 184)); // #94a3b8
                Gdiplus::RectF descRect(20.0f, 37.0f, 460.0f, 32.0f);
                g.DrawString(L"ตัวติดตั้งม็อดสแกนพบไฟล์ดัดแปลง/Crack ในโฟลเดอร์เกมของท่าน\nโปรดสนับสนุนและช่วยเหลือผู้พัฒนาโดยการซื้อเกมลิขสิทธิ์แท้",
                             -1, &descFont, descRect, NULL, &descBrush);

                // 3. Steam Store Card (x=20, y=74, w=460, h=291)
                Gdiplus::RectF cardRect(20.0f, 74.0f, 460.0f, 291.0f);
                Gdiplus::SolidBrush cardBr(cardBg);
                Gdiplus::Pen cardPen(cardBorder, 1.0f);
                DrawRoundedRect(g, cardRect, 6.0f, cardBr, &cardPen);

                // 4. Game Banner Image (x=20, y=74, w=460, h=215 -> Native Steam 92:43 / 2.14:1)
                Gdiplus::RectF bannerRect(20.0f, 74.0f, 460.0f, 215.0f);

                // Clip top corners of banner to match card rounded border (radius 6px)
                Gdiplus::GraphicsPath topClip;
                float r = 6.0f;
                float diam = r * 2.0f;
                topClip.AddArc(bannerRect.X, bannerRect.Y, diam, diam, 180.0f, 90.0f);
                topClip.AddArc(bannerRect.X + bannerRect.Width - diam, bannerRect.Y, diam, diam, 270.0f, 90.0f);
                topClip.AddLine(bannerRect.X + bannerRect.Width, bannerRect.Y + bannerRect.Height,
                                bannerRect.X, bannerRect.Y + bannerRect.Height);
                topClip.CloseFigure();
                g.SetClip(&topClip);

                if (state->pBannerImage && state->pBannerImage->GetLastStatus() == Gdiplus::Ok) {
                    float imgW = static_cast<float>(state->pBannerImage->GetWidth());
                    float imgH = static_cast<float>(state->pBannerImage->GetHeight());

                    if (imgW > 0.0f && imgH > 0.0f) {
                        // Strict aspect-ratio preserving cover/fit maintaining exact 92:43
                        float scale = (std::max)(bannerRect.Width / imgW, bannerRect.Height / imgH);
                        float cropW = bannerRect.Width / scale;
                        float cropH = bannerRect.Height / scale;
                        float cropX = (imgW - cropW) / 2.0f;
                        float cropY = (imgH - cropH) / 2.0f;

                        g.DrawImage(state->pBannerImage.get(),
                                    bannerRect,
                                    cropX, cropY, cropW, cropH,
                                    Gdiplus::UnitPixel);
                    } else {
                        g.DrawImage(state->pBannerImage.get(), bannerRect.X, bannerRect.Y, bannerRect.Width, bannerRect.Height);
                    }
                } else {
                    // Modern Steam Gradient Banner Placeholder
                    Gdiplus::LinearGradientBrush placeGrad(
                        bannerRect,
                        Gdiplus::Color(255, 27, 40, 56), Gdiplus::Color(255, 16, 24, 34),
                        Gdiplus::LinearGradientModeForwardDiagonal
                    );
                    g.FillRectangle(&placeGrad, bannerRect);

                    Gdiplus::Font placeFont(&ff, 17.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                    Gdiplus::SolidBrush placeBrush(Gdiplus::Color(255, 100, 116, 139));
                    Gdiplus::StringFormat placeSf;
                    placeSf.SetAlignment(Gdiplus::StringAlignmentCenter);
                    placeSf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                    g.DrawString(L"STEAM STORE", -1, &placeFont, bannerRect, &placeSf, &placeBrush);
                }
                g.ResetClip();

                // 5. Game Info Section (Lower portion of card, y=289 to 365)
                std::wstring displayTitle = state->config.gameTitle.empty() ? L"หน้าร้านค้าของเกมนี้บน Steam" : state->config.gameTitle;
                Gdiplus::Font gameTitleFont(&ff, 13.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                Gdiplus::SolidBrush gameTitleBrush(Gdiplus::Color(255, 255, 255, 255));
                g.DrawString(displayTitle.c_str(), -1, &gameTitleFont, Gdiplus::PointF(32.0f, 297.0f), &gameTitleBrush);

                float rightEdge = cardRect.X + cardRect.Width - 14.0f; // 466.0f
                float priceY = cardRect.Y + cardRect.Height - 44.0f;    // ~321.0f
                float startPriceX = rightEdge;

                if (state->config.showPrice && (state->config.isFree || !state->config.finalPrice.empty())) {
                    bool isFree = state->config.isFree;
                    bool hasDiscount = (state->config.discountPercent > 0 && !state->config.initialPrice.empty());
                    std::wstring displayFinal = state->config.finalPrice;
                    std::wstring displayInitial = state->config.initialPrice;

                    Gdiplus::Color priceBgCol(255, 26, 39, 52); // #1a2734
                    Gdiplus::Color priceTextCol(255, 163, 210, 0); // #a3d200
                    if (state->config.theme == "cyberpunk") {
                        priceBgCol = Gdiplus::Color(255, 45, 10, 18);
                        priceTextCol = Gdiplus::Color(255, 244, 63, 94);
                    } else if (state->config.theme == "midnight") {
                        priceBgCol = Gdiplus::Color(255, 15, 23, 42);
                        priceTextCol = Gdiplus::Color(255, 56, 189, 248);
                    }

                    if (isFree) {
                        std::wstring freeText = L"เล่นฟรี (Free)";
                        Gdiplus::Font priceFont(&ff, 11.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                        Gdiplus::RectF bound;
                        g.MeasureString(freeText.c_str(), -1, &priceFont, Gdiplus::PointF(0, 0), &bound);
                        float badgeW = bound.Width + 14.0f;
                        float badgeH = 24.0f;
                        startPriceX = rightEdge - badgeW;
                        Gdiplus::RectF badgeRect(startPriceX, priceY + 2.0f, badgeW, badgeH);

                        Gdiplus::SolidBrush priceBg(priceBgCol);
                        DrawRoundedRect(g, badgeRect, 3.0f, priceBg);

                        Gdiplus::SolidBrush priceText(priceTextCol);
                        Gdiplus::StringFormat sf;
                        sf.SetAlignment(Gdiplus::StringAlignmentCenter);
                        sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                        g.DrawString(freeText.c_str(), -1, &priceFont, badgeRect, &sf, &priceText);
                    } else if (hasDiscount) {
                        std::wstring discStr = L"-" + std::to_wstring(state->config.discountPercent) + L"%";
                        Gdiplus::Font discFont(&ff, 11.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                        Gdiplus::RectF discBound;
                        g.MeasureString(discStr.c_str(), -1, &discFont, Gdiplus::PointF(0, 0), &discBound);
                        float discW = discBound.Width + 10.0f;

                        Gdiplus::Font oldFont(&ff, 8.0f, Gdiplus::FontStyleStrikeout, Gdiplus::UnitPixel);
                        Gdiplus::RectF oldBound;
                        g.MeasureString(displayInitial.c_str(), -1, &oldFont, Gdiplus::PointF(0, 0), &oldBound);

                        Gdiplus::Font newFont(&ff, 10.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                        Gdiplus::RectF newBound;
                        g.MeasureString(displayFinal.c_str(), -1, &newFont, Gdiplus::PointF(0, 0), &newBound);

                        float textW = (std::max)(oldBound.Width, newBound.Width);
                        float priceBoxW = textW + 12.0f; // EXACT TIGHT FIT: 6px left/right padding. Zero excess gray space!
                        float totalW = discW + priceBoxW;
                        startPriceX = rightEdge - totalW;
                        float boxH = 26.0f;

                        // 1. Discount percentage box (Left)
                        Gdiplus::RectF discRect(startPriceX, priceY, discW, boxH);
                        Gdiplus::SolidBrush discBg(Gdiplus::Color(255, 76, 107, 34)); // #4c6b22
                        g.FillRectangle(&discBg, discRect);

                        Gdiplus::SolidBrush discText(Gdiplus::Color(255, 163, 210, 0)); // #a3d200
                        Gdiplus::StringFormat discSf;
                        discSf.SetAlignment(Gdiplus::StringAlignmentCenter);
                        discSf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                        g.DrawString(discStr.c_str(), -1, &discFont, discRect, &discSf, &discText);

                        // 2. Price box (Right)
                        Gdiplus::RectF priceBoxRect(startPriceX + discW, priceY, priceBoxW, boxH);
                        Gdiplus::SolidBrush priceBg(priceBgCol);
                        g.FillRectangle(&priceBg, priceBoxRect);

                        Gdiplus::SolidBrush oldPriceText(Gdiplus::Color(255, 112, 112, 112));
                        g.DrawString(displayInitial.c_str(), -1, &oldFont, Gdiplus::PointF(startPriceX + discW + 6.0f, priceY + 1.0f), &oldPriceText);

                        Gdiplus::SolidBrush newPriceText(priceTextCol);
                        g.DrawString(displayFinal.c_str(), -1, &newFont, Gdiplus::PointF(startPriceX + discW + 6.0f, priceY + 11.5f), &newPriceText);
                    } else {
                        // Regular price (NO DISCOUNT): Single clean tight badge!
                        Gdiplus::Font priceFont(&ff, 11.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                        Gdiplus::RectF priceBound;
                        g.MeasureString(displayFinal.c_str(), -1, &priceFont, Gdiplus::PointF(0, 0), &priceBound);
                        float badgeW = priceBound.Width + 16.0f; // EXACT TIGHT FIT: 8px padding each side. Zero excess gray space!
                        float badgeH = 24.0f;
                        startPriceX = rightEdge - badgeW;
                        Gdiplus::RectF badgeRect(startPriceX, priceY + 2.0f, badgeW, badgeH);

                        Gdiplus::SolidBrush priceBg(priceBgCol);
                        DrawRoundedRect(g, badgeRect, 3.0f, priceBg);

                        Gdiplus::SolidBrush priceText(priceTextCol);
                        Gdiplus::StringFormat sf;
                        sf.SetAlignment(Gdiplus::StringAlignmentCenter);
                        sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                        g.DrawString(displayFinal.c_str(), -1, &priceFont, badgeRect, &sf, &priceText);
                    }
                }

                if (state->config.showDesc) {
                    float descW = (startPriceX - 10.0f) - 32.0f;
                    if (descW < 120.0f) descW = 120.0f;
                    std::wstring displayDesc = state->config.gameDesc.empty() ?
                        L"ซื้อเกมแท้เพื่อความปลอดภัย อัปเดตแพตช์สะดวก และสนับสนุนนักพัฒนาเกม" :
                        state->config.gameDesc;

                    Gdiplus::Font gameDescFont(&ff, 10.0f, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
                    Gdiplus::SolidBrush gameDescBrush(Gdiplus::Color(255, 172, 178, 184)); // #acb2b8
                    Gdiplus::RectF gameDescRect(32.0f, 318.0f, descW, 42.0f);
                    g.DrawString(displayDesc.c_str(), -1, &gameDescFont, gameDescRect, NULL, &gameDescBrush);
                }
            }

            BitBlt(hdc, 0, 0, w, h, hMemDC, 0, 0, SRCCOPY);
            SelectObject(hMemDC, hOldBmp);
            DeleteObject(hMemBmp);
            DeleteDC(hMemDC);
            EndPaint(hWnd, &ps);
            return 0;
        }

        case WM_CLOSE:
            DestroyWindow(hWnd);
            return 0;

        case WM_DESTROY:
            if (state) {
                state->pBannerImage.reset(); // Release GDI+ file handle before deleting temp banner
                if (!state->cachedBannerPath.empty()) {
                    DeleteFileW(state->cachedBannerPath.c_str());
                    state->cachedBannerPath.clear();
                }
                state->isDone = true;
                if (state->hParent) {
                    EnableWindow(state->hParent, TRUE);
                    SetFocus(state->hParent);
                }
            }
            return 0;
        }

        return DefWindowProcW(hWnd, uMsg, wParam, lParam);
    }

    void ShowAntiPiracyDialog(HWND hParent, HINSTANCE hInstance, const AntiPiracyConfig& config) {
        WNDCLASSEXW wc = { 0 };
        wc.cbSize = sizeof(WNDCLASSEXW);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = AntiPiracyWndProc;
        wc.hInstance = hInstance;
        wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(101));
        wc.hCursor = LoadCursor(NULL, IDC_ARROW);
        wc.hbrBackground = CreateSolidBrush(RGB(15, 10, 10));
        wc.lpszClassName = AP_CLASS_NAME;
        RegisterClassExW(&wc);

        DialogState state;
        state.hInstance = hInstance;
        state.hParent = hParent;
        state.config = config;

        wchar_t tempDir[MAX_PATH] = { 0 };
        DWORD tempLen = GetTempPathW(MAX_PATH, tempDir);

        // Strict digits-only allowlist for AppID used in temp filename
        auto IsValidDigitsOnly = [](const std::string& s) {
            if (s.empty() || s.length() > 16) return false;
            for (char c : s) {
                if (c < '0' || c > '9') return false;
            }
            return true;
        };

        std::string safeAppId = IsValidDigitsOnly(config.appId) ? config.appId : "";
        if (safeAppId.empty() && !config.storeUrl.empty()) {
            size_t pos = config.storeUrl.find("/app/");
            if (pos != std::string::npos) {
                size_t start = pos + 5;
                size_t end = config.storeUrl.find_first_not_of("0123456789", start);
                if (end == std::string::npos) end = config.storeUrl.length();
                if (end > start) {
                    std::string extracted = config.storeUrl.substr(start, end - start);
                    if (IsValidDigitsOnly(extracted)) {
                        safeAppId = extracted;
                        state.config.appId = safeAppId;
                    }
                }
            }
        }
        std::wstring wAppId = Utf8ToWide(safeAppId);

        // Decode embedded base64 banner offline into a unique CREATE_NEW temp file
        if (tempLen > 0 && tempLen < MAX_PATH && !config.headerImageB64.empty()) {
            std::wstring uniqueSuffix = std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(GetTickCount64());
            state.cachedBannerPath = std::wstring(tempDir) + L"steam_header_" + (wAppId.empty() ? L"custom" : wAppId) + L"_" + uniqueSuffix + L".jpg";
            if (!Base64DecodeToFile(config.headerImageB64, state.cachedBannerPath)) {
                state.cachedBannerPath.clear();
            }
        }

        // Load banner image into GDI+
        if (!state.cachedBannerPath.empty()) {
            DWORD bannerAttrs = GetFileAttributesW(state.cachedBannerPath.c_str());
            if (bannerAttrs != INVALID_FILE_ATTRIBUTES && !(bannerAttrs & FILE_ATTRIBUTE_DIRECTORY) && !(bannerAttrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
                state.pBannerImage = std::make_unique<Gdiplus::Image>(state.cachedBannerPath.c_str());
                if (state.pBannerImage && state.pBannerImage->GetLastStatus() == Gdiplus::Ok && config.flipImage) {
                    state.pBannerImage->RotateFlip(Gdiplus::RotateNoneFlipX);
                }
            }
        }

        RECT rcParent;
        if (hParent && GetWindowRect(hParent, &rcParent)) {
        } else {
            rcParent.left = 0;
            rcParent.top = 0;
            rcParent.right = GetSystemMetrics(SM_CXSCREEN);
            rcParent.bottom = GetSystemMetrics(SM_CYSCREEN);
        }

        RECT rc = { 0, 0, 500, 432 };
        DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
        AdjustWindowRectEx(&rc, style, FALSE, 0);
        int winW = rc.right - rc.left;
        int winH = rc.bottom - rc.top;
        int x = rcParent.left + ((rcParent.right - rcParent.left) - winW) / 2;
        int y = rcParent.top + ((rcParent.bottom - rcParent.top) - winH) / 2;

        if (hParent) {
            EnableWindow(hParent, FALSE);
        }

        HWND hWnd = CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            AP_CLASS_NAME,
            L"ตรวจพบการเข้าถึงที่ไม่ถูกต้อง",
            style,
            x, y, winW, winH,
            hParent, NULL, hInstance, &state
        );

        if (!hWnd) {
            if (hParent) EnableWindow(hParent, TRUE);
            UnregisterClassW(AP_CLASS_NAME, hInstance);
            return;
        }

        ShowWindow(hWnd, SW_SHOW);
        UpdateWindow(hWnd);

        MSG msg = { 0 };
        while (!state.isDone && GetMessageW(&msg, NULL, 0, 0)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        UnregisterClassW(AP_CLASS_NAME, hInstance);
    }

} // namespace ModPacker
