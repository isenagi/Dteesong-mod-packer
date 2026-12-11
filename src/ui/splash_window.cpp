#define NOMINMAX
#include <windows.h>
#include <objidl.h>
#include <gdiplus.h>
#include <cmath>
#include <string>

#include "splash_window.h"
#include "../core/trailer.h"

using namespace Gdiplus;

namespace ModPacker {

    static const wchar_t* SPLASH_CLASS_NAME = L"SteamModPacker_SplashClass";
    static const DWORD SPLASH_DURATION_MS = 3000;
    static const UINT_PTR SPLASH_TIMER_ID = 1001;

    struct SplashState {
        ULONGLONG startTick = 0;
        std::wstring title;
        bool isClosing = false;
    };

    static void AddRoundedRectToPath(GraphicsPath& path, const RectF& rect, float radius) {
        float diameter = radius * 2.0f;
        path.AddArc(rect.X, rect.Y, diameter, diameter, 180.0f, 90.0f);
        path.AddArc(rect.X + rect.Width - diameter, rect.Y, diameter, diameter, 270.0f, 90.0f);
        path.AddArc(rect.X + rect.Width - diameter, rect.Y + rect.Height - diameter, diameter, diameter, 0.0f, 90.0f);
        path.AddArc(rect.X, rect.Y + rect.Height - diameter, diameter, diameter, 90.0f, 90.0f);
        path.CloseFigure();
    }

    static LRESULT CALLBACK SplashWndProc(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
        switch (uMsg) {
        case WM_CREATE: {
            CREATESTRUCTW* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            SplashState* state = reinterpret_cast<SplashState*>(cs->lpCreateParams);
            SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
            state->startTick = GetTickCount64();
            SetTimer(hWnd, SPLASH_TIMER_ID, 16, NULL); // ~60 FPS
            return 0;
        }

        case WM_TIMER: {
            if (wParam == SPLASH_TIMER_ID) {
                SplashState* state = reinterpret_cast<SplashState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
                if (!state || state->isClosing) return 0;

                ULONGLONG now = GetTickCount64();
                DWORD elapsed = static_cast<DWORD>(now - state->startTick);
                if (elapsed >= SPLASH_DURATION_MS) {
                    state->isClosing = true;
                    KillTimer(hWnd, SPLASH_TIMER_ID);
                    DestroyWindow(hWnd);
                } else {
                    InvalidateRect(hWnd, NULL, FALSE);
                }
            }
            return 0;
        }

        case WM_LBUTTONDOWN:
        case WM_RBUTTONDOWN:
        case WM_KEYDOWN: {
            // Dismiss immediately on user interaction (Click, Space, Enter, Escape)
            SplashState* state = reinterpret_cast<SplashState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            if (state && !state->isClosing) {
                state->isClosing = true;
                KillTimer(hWnd, SPLASH_TIMER_ID);
                DestroyWindow(hWnd);
            }
            return 0;
        }

        case WM_ERASEBKGND:
            return 1; // Prevent GDI background flicker

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hWnd, &ps);
            if (!hdc) return 0;

            SplashState* state = reinterpret_cast<SplashState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            DWORD elapsed = 0;
            if (state) {
                ULONGLONG now = GetTickCount64();
                elapsed = static_cast<DWORD>(now - state->startTick);
                if (elapsed > SPLASH_DURATION_MS) elapsed = SPLASH_DURATION_MS;
            }

            // Create double-buffer bitmap (420 x 260)
            Bitmap memBmp(420, 260, PixelFormat32bppARGB);
            Graphics g(&memBmp);
            g.SetSmoothingMode(SmoothingModeAntiAlias);
            g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);

            // 1. Draw dark background and cyan border
            GraphicsPath bgPath;
            RectF winRect(0.5f, 0.5f, 419.0f, 259.0f);
            AddRoundedRectToPath(bgPath, winRect, 14.0f);

            SolidBrush bgBrush(Color(255, 17, 18, 22)); // #111216
            g.FillPath(&bgBrush, &bgPath);

            Pen borderPen(Color(255, 0, 195, 255), 1.5f); // #00c3ff
            g.DrawPath(&borderPen, &bgPath);

            // 2. Mod title (Segoe UI 15pt bold white)
            FontFamily fontFamily(L"Segoe UI");
            Font titleFont(&fontFamily, 15.0f, FontStyleBold, UnitPoint);
            SolidBrush whiteBrush(Color(255, 255, 255, 255));
            StringFormat centerFmt;
            centerFmt.SetAlignment(StringAlignmentCenter);
            centerFmt.SetLineAlignment(StringAlignmentCenter);
            centerFmt.SetTrimming(StringTrimmingEllipsisCharacter);

            std::wstring displayTitle = (state && !state->title.empty()) ? state->title : L"Steam Mod Installer";
            RectF titleRect(16.0f, 20.0f, 388.0f, 32.0f);
            g.DrawString(displayTitle.c_str(), -1, &titleFont, titleRect, &centerFmt, &whiteBrush);

            // 3. Subtitle (Segoe UI 9pt #00c3ff)
            Font subFont(&fontFamily, 9.5f, FontStyleRegular, UnitPoint);
            SolidBrush cyanBrush(Color(255, 0, 195, 255));
            RectF subRect(16.0f, 54.0f, 388.0f, 22.0f);
            const wchar_t* subText = L"กำลังเปิดตัวติดตั้งม็อด... (Launching mod installer...)";
            g.DrawString(subText, -1, &subFont, subRect, &centerFmt, &cyanBrush);

            // 4. Circular track (diameter 110x110 px, 6px pen, color #202a3c / RGB 32, 42, 60)
            // Center is at (210, 150) -> Rect is (155, 95, 110, 110)
            Pen trackPen(Color(255, 32, 42, 60), 6.0f);
            g.DrawEllipse(&trackPen, 155.0f, 95.0f, 110.0f, 110.0f);

            // 5. Progress arc (pen 6px, color #00c3ff / RGB 0, 195, 255, LineCapRound, sweeps clockwise from 12 o'clock)
            float progressRatio = 1.0f - (static_cast<float>(elapsed) / static_cast<float>(SPLASH_DURATION_MS));
            if (progressRatio < 0.0f) progressRatio = 0.0f;
            if (progressRatio > 1.0f) progressRatio = 1.0f;
            float spanAngle = progressRatio * 360.0f;

            if (spanAngle > 0.5f) {
                Pen arcPen(Color(255, 0, 195, 255), 6.0f);
                arcPen.SetStartCap(LineCapRound);
                arcPen.SetEndCap(LineCapRound);
                // 12 o'clock = -90 degrees, positive sweep is clockwise
                g.DrawArc(&arcPen, 155.0f, 95.0f, 110.0f, 110.0f, -90.0f, spanAngle);
            }

            // 6. Center countdown seconds text ("3s", "2s", "1s", Segoe UI 20pt bold white)
            int remainingSec = static_cast<int>(ceil(static_cast<float>(SPLASH_DURATION_MS - elapsed) / 1000.0f));
            if (remainingSec < 1) remainingSec = 1;
            std::wstring secStr = std::to_wstring(remainingSec) + L"s";

            Font secFont(&fontFamily, 20.0f, FontStyleBold, UnitPoint);
            RectF centerRect(155.0f, 95.0f, 110.0f, 110.0f);
            g.DrawString(secStr.c_str(), -1, &secFont, centerRect, &centerFmt, &whiteBrush);

            // 7. Bottom skip prompt (Segoe UI 8.5pt #64748b)
            Font hintFont(&fontFamily, 8.5f, FontStyleRegular, UnitPoint);
            SolidBrush hintBrush(Color(255, 100, 116, 139));
            RectF hintRect(16.0f, 224.0f, 388.0f, 20.0f);
            g.DrawString(L"คลิกหรือกด Space เพื่อข้าม (Click to skip)", -1, &hintFont, hintRect, &centerFmt, &hintBrush);

            // Blit memory bitmap to screen
            Graphics screenG(hdc);
            screenG.DrawImage(&memBmp, 0, 0);

            EndPaint(hWnd, &ps);
            return 0;
        }

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;

        default:
            return DefWindowProcW(hWnd, uMsg, wParam, lParam);
        }
    }

    bool SplashWindow::Show(HINSTANCE hInstance, const std::wstring& exePath, const std::wstring& instantTitle) {
        // 1. Extract instant title if not explicitly provided
        std::wstring finalTitle = instantTitle;
        if (finalTitle.empty()) {
            std::string trailerTitle;
            if (ReadInstantTitle(exePath, trailerTitle) && !trailerTitle.empty()) {
                int wlen = MultiByteToWideChar(CP_UTF8, 0, trailerTitle.c_str(), -1, NULL, 0);
                if (wlen > 0) {
                    finalTitle.resize(wlen - 1);
                    MultiByteToWideChar(CP_UTF8, 0, trailerTitle.c_str(), -1, &finalTitle[0], wlen);
                }
            }
        }
        if (finalTitle.empty()) {
            finalTitle = L"Steam Mod Installer";
        }

        // 2. Register window class
        WNDCLASSEXW wc = { 0 };
        wc.cbSize = sizeof(WNDCLASSEXW);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = SplashWndProc;
        wc.hInstance = hInstance;
        wc.hCursor = LoadCursor(NULL, IDC_ARROW);
        wc.hbrBackground = NULL; // Double buffered, no default background
        wc.lpszClassName = SPLASH_CLASS_NAME;

        RegisterClassExW(&wc);

        // 3. Calculate centered coordinates (420 x 260)
        int screenW = GetSystemMetrics(SM_CXSCREEN);
        int screenH = GetSystemMetrics(SM_CYSCREEN);
        int winW = 420;
        int winH = 260;
        int x = (screenW - winW) / 2;
        int y = (screenH - winH) / 2;

        SplashState state;
        state.title = finalTitle;

        // 4. Create splash window
        HWND hWnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TOOLWINDOW,
            SPLASH_CLASS_NAME,
            L"Steam Mod Extractor Splash",
            WS_POPUP | WS_VISIBLE,
            x, y, winW, winH,
            NULL, NULL, hInstance, &state
        );

        if (!hWnd) {
            return false;
        }

        // Apply alpha attribute for layered window
        SetLayeredWindowAttributes(hWnd, 0, 255, LWA_ALPHA);

        // Clip to rounded window region
        HRGN hRgn = CreateRoundRectRgn(0, 0, winW + 1, winH + 1, 18, 18);
        if (hRgn) {
            SetWindowRgn(hWnd, hRgn, TRUE);
        }

        ShowWindow(hWnd, SW_SHOW);
        UpdateWindow(hWnd);

        // 5. Message loop
        MSG msg = { 0 };
        while (GetMessageW(&msg, NULL, 0, 0)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        UnregisterClassW(SPLASH_CLASS_NAME, hInstance);
        return true;
    }

} // namespace ModPacker
