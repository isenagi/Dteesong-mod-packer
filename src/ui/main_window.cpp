#define NOMINMAX
#include <windows.h>
#include <objidl.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <shobjidl.h>
#include <shlwapi.h>
#include <gdiplus.h>
#include <string>
#include <vector>

#include "main_window.h"
#include "anti_piracy_dialog.h"
#include "../core/trailer.h"
#include "../core/crypto_cng.h"
#include "../core/steam_detector.h"
#include "../core/extractor_engine.h"
#include "../core/safe_path.h"
#include "../third_party/yyjson.h"
#include "../third_party/zstd.h"

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "uxtheme.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "gdiplus.lib")

namespace ModPacker {

    static const wchar_t* MAIN_CLASS_NAME = L"SteamModPacker_MainClass";

    // Control Identifiers
    static const int IDC_TITLE_LABEL   = 1001;
    static const int IDC_STATUS_LABEL  = 1002;
    static const int IDC_PATH_LABEL    = 1003;
    static const int IDC_PATH_EDIT     = 1004;
    static const int IDC_BROWSE_BTN    = 1005;
    static const int IDC_BACKUP_CHECK  = 1006;
    static const int IDC_LOG_EDIT      = 1008;
    static const int IDC_UNINSTALL_BTN = 1009;
    static const int IDC_CLOSE_BTN     = 1010;
    static const int IDC_INSTALL_BTN   = 1011;

    // Custom App Messages
    static const UINT WM_APP_PROGRESS  = WM_USER + 101;
    static const UINT WM_APP_COMPLETE  = WM_USER + 102;
    static const UINT WM_APP_INIT      = WM_USER + 103;

    struct MainWindowState {
        HINSTANCE hInstance = NULL;
        std::wstring exePath;
        std::wstring modTitle;
        std::string appId;
        std::string pathPattern;
        bool doBackup = true;
        bool isWorking = false;
        bool canUninstall = false;
        std::vector<std::string> modFiles;

        // Anti-Piracy Steam Widget Configurations
        std::string storeUrl;
        std::string widgetTheme = "steam";
        bool widgetShowPrice = true;
        bool widgetShowDesc = true;
        bool widgetFlipImage = false;
        std::string headerImageUrl;
        std::string headerImageB64;
        bool isFree = false;
        int discountPercent = 0;
        std::wstring initialPrice;
        std::wstring finalPrice;
        std::wstring gameDesc;

        // Progress bar state (Custom Drawn GDI+)
        bool showProgressBar = false;
        int progressPercent = 0;

        // UI Controls
        HWND hWnd = NULL;
        HWND hTitleLabel = NULL;
        HWND hStatusLabel = NULL;
        HWND hPathEdit = NULL;
        HWND hBrowseBtn = NULL;
        HWND hBackupCheck = NULL;
        HWND hLogEdit = NULL;
        HWND hUninstallBtn = NULL;
        HWND hCloseBtn = NULL;
        HWND hInstallBtn = NULL;

        // GDI Dark Brushes & Fonts
        HBRUSH hEditBrush = NULL;
        HBRUSH hLogBrush = NULL;
        HBRUSH hBottomBrush = NULL;
        HBRUSH hCheckBrush = NULL;
        HBRUSH hTitleBrush = NULL;
        HBRUSH hStatusBrush = NULL;
        HFONT hFontTitle = NULL;
        HFONT hFontUI = NULL;
        HFONT hFontUIBold = NULL;
        HFONT hFontLog = NULL;
    };

    struct WorkerTaskParam {
        HWND hWnd = NULL;
        std::wstring exePath;
        std::wstring targetDir;
        bool isUninstall = false;
        bool doBackup = true;
    };

    static LRESULT CALLBACK CleanButtonSubclass(HWND hBtn, UINT uMsg, WPARAM wParam, LPARAM lParam, UINT_PTR uIdSubclass, DWORD_PTR dwRefData) {
        switch (uMsg) {
        case WM_NCPAINT:
            return 0; // Completely prevent Windows 3D non-client borders
        case WM_ERASEBKGND:
            return 1; // Prevent default background erase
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

    static void DrawGdiButton(LPDRAWITEMSTRUCT pDIS, const wchar_t* text,
                              Gdiplus::Color bgStart, Gdiplus::Color bgEnd,
                              Gdiplus::Color borderColor, Gdiplus::Color textColor,
                              int fontSize, bool isBold, Gdiplus::Color parentBg) {
        RECT rc = pDIS->rcItem;
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;
        if (w <= 0 || h <= 0) return;

        // Double-buffering memory DC to eliminate any flicker on clicks
        HDC hMemDC = CreateCompatibleDC(pDIS->hDC);
        HBITMAP hMemBmp = CreateCompatibleBitmap(pDIS->hDC, w, h);
        HGDIOBJ hOldBmp = SelectObject(hMemDC, hMemBmp);

        // 1. PURE GDI FillRect on memory DC wipes all pixels with parent background
        COLORREF clrParent = RGB(parentBg.GetR(), parentBg.GetG(), parentBg.GetB());
        HBRUSH hParentBr = CreateSolidBrush(clrParent);
        RECT rcMem = { 0, 0, w, h };
        FillRect(hMemDC, &rcMem, hParentBr);
        DeleteObject(hParentBr);

        {
            Gdiplus::Graphics g(hMemDC);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

            Gdiplus::RectF rect(0.0f, 0.0f, static_cast<Gdiplus::REAL>(w - 1), static_cast<Gdiplus::REAL>(h - 1));

            float radius = 6.0f;
            float diameter = radius * 2.0f;

            Gdiplus::GraphicsPath path;
            path.AddArc(rect.X, rect.Y, diameter, diameter, 180.0f, 90.0f);
            path.AddArc(rect.X + rect.Width - diameter, rect.Y, diameter, diameter, 270.0f, 90.0f);
            path.AddArc(rect.X + rect.Width - diameter, rect.Y + rect.Height - diameter, diameter, diameter, 0.0f, 90.0f);
            path.AddArc(rect.X, rect.Y + rect.Height - diameter, diameter, diameter, 90.0f, 90.0f);
            path.CloseFigure();

            bool isDisabled = (pDIS->itemState & ODS_DISABLED) != 0;
            bool isSelected = (pDIS->itemState & ODS_SELECTED) != 0;

            if (isDisabled) {
                Gdiplus::SolidBrush disBrush(Gdiplus::Color(255, 30, 32, 37));
                g.FillPath(&disBrush, &path);
                Gdiplus::Pen disPen(Gdiplus::Color(255, 51, 53, 59), 1.0f);
                g.DrawPath(&disPen, &path);

                Gdiplus::StringFormat sf;
                sf.SetAlignment(Gdiplus::StringAlignmentCenter);
                sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                Gdiplus::Font font(L"Segoe UI", static_cast<Gdiplus::REAL>(fontSize),
                                   isBold ? Gdiplus::FontStyleBold : Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
                Gdiplus::SolidBrush disTextBrush(Gdiplus::Color(255, 100, 116, 139));
                g.DrawString(text, -1, &font, rect, &sf, &disTextBrush);
            } else {
                if (isSelected) {
                    bgStart = Gdiplus::Color(bgStart.GetA(), (bgStart.GetR() * 4) / 5, (bgStart.GetG() * 4) / 5, (bgStart.GetB() * 4) / 5);
                    bgEnd = Gdiplus::Color(bgEnd.GetA(), (bgEnd.GetR() * 4) / 5, (bgEnd.GetG() * 4) / 5, (bgEnd.GetB() * 4) / 5);
                }

                Gdiplus::LinearGradientBrush gradBrush(
                    Gdiplus::PointF(rect.X, rect.Y),
                    Gdiplus::PointF(rect.X, rect.Y + rect.Height),
                    bgStart, bgEnd
                );
                g.FillPath(&gradBrush, &path);

                if (borderColor.GetA() > 0) {
                    Gdiplus::Pen pen(borderColor, 1.0f);
                    g.DrawPath(&pen, &path);
                }

                Gdiplus::StringFormat sf;
                sf.SetAlignment(Gdiplus::StringAlignmentCenter);
                sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                Gdiplus::Font font(L"Segoe UI", static_cast<Gdiplus::REAL>(fontSize),
                                   isBold ? Gdiplus::FontStyleBold : Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
                Gdiplus::SolidBrush textBrush(textColor);
                g.DrawString(text, -1, &font, rect, &sf, &textBrush);
            }
        }

        // Single atomic blit to the screen DC
        BitBlt(pDIS->hDC, rc.left, rc.top, w, h, hMemDC, 0, 0, SRCCOPY);

        SelectObject(hMemDC, hOldBmp);
        DeleteObject(hMemBmp);
        DeleteDC(hMemDC);
    }

    static void DrawGdiCheckbox(LPDRAWITEMSTRUCT pDIS, const wchar_t* text, bool isChecked) {
        RECT rc = pDIS->rcItem;
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;
        if (w <= 0 || h <= 0) return;

        // Double-buffering memory DC: eliminate any flicker when clicking checkbox
        HDC hMemDC = CreateCompatibleDC(pDIS->hDC);
        HBITMAP hMemBmp = CreateCompatibleBitmap(pDIS->hDC, w, h);
        HGDIOBJ hOldBmp = SelectObject(hMemDC, hMemBmp);

        // 1. PURE GDI FillRect wipes 100% of the DC pixels with parent gradient background RGB(23, 25, 32).
        HBRUSH hParentBr = CreateSolidBrush(RGB(23, 25, 32));
        RECT rcMem = { 0, 0, w, h };
        FillRect(hMemDC, &rcMem, hParentBr);
        DeleteObject(hParentBr);

        {
            Gdiplus::Graphics g(hMemDC);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

            float boxSize = 16.0f;
            float boxY = (static_cast<float>(h) - boxSize) / 2.0f;
            Gdiplus::RectF boxRect(0.0f, boxY, boxSize, boxSize);

            // Box background #0f172a
            Gdiplus::SolidBrush bgBrush(Gdiplus::Color(255, 15, 23, 42));
            g.FillRectangle(&bgBrush, boxRect);

            // Box border #334155 (or #00f0ff when checked)
            Gdiplus::Pen borderPen(isChecked ? Gdiplus::Color(255, 0, 240, 255) : Gdiplus::Color(255, 51, 65, 85), 1.0f);
            g.DrawRectangle(&borderPen, boxRect);

            if (isChecked) {
                // Cyan checkmark
                Gdiplus::Pen checkPen(Gdiplus::Color(255, 0, 240, 255), 2.0f);
                checkPen.SetStartCap(Gdiplus::LineCapRound);
                checkPen.SetEndCap(Gdiplus::LineCapRound);
                g.DrawLine(&checkPen, 3.0f, boxY + 8.0f, 6.5f, boxY + 12.0f);
                g.DrawLine(&checkPen, 6.5f, boxY + 12.0f, 13.0f, boxY + 4.0f);
            }

            // Text #cbd5e1 (bright, readable, beautiful)
            Gdiplus::RectF textRect(24.0f, 0.0f, static_cast<Gdiplus::REAL>(w - 24), static_cast<Gdiplus::REAL>(h));
            Gdiplus::StringFormat sf;
            sf.SetAlignment(Gdiplus::StringAlignmentNear);
            sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
            Gdiplus::Font font(L"Segoe UI", 12.0f, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
            Gdiplus::SolidBrush textBrush(Gdiplus::Color(255, 203, 213, 225));
            g.DrawString(text, -1, &font, textRect, &sf, &textBrush);
        }

        // Single atomic blit to the screen DC
        BitBlt(pDIS->hDC, rc.left, rc.top, w, h, hMemDC, 0, 0, SRCCOPY);

        SelectObject(hMemDC, hOldBmp);
        DeleteObject(hMemBmp);
        DeleteDC(hMemDC);
    }

    static std::wstring Utf8ToWide(const std::string& utf8) {
        if (utf8.empty()) return L"";
        int wlen = MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, NULL, 0);
        if (wlen <= 0) return L"";
        std::wstring wide(wlen, 0);
        MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, &wide[0], wlen);
        while (!wide.empty() && wide.back() == L'\0') {
            wide.pop_back();
        }
        return wide;
    }

    static void AppendLog(HWND hLog, const std::wstring& line) {
        if (!hLog) return;
        int len = GetWindowTextLengthW(hLog);
        SendMessageW(hLog, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
        SendMessageW(hLog, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(line.c_str()));
        SendMessageW(hLog, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(L"\r\n"));
        SendMessageW(hLog, WM_VSCROLL, SB_BOTTOM, 0);
    }

    static void ApplyDwmDarkMode(HWND hWnd) {
        BOOL darkMode = TRUE;
        if (FAILED(DwmSetWindowAttribute(hWnd, 20, &darkMode, sizeof(darkMode)))) {
            DwmSetWindowAttribute(hWnd, 19, &darkMode, sizeof(darkMode));
        }

        COLORREF captionColor = RGB(15, 23, 42); // #0f172a
        DwmSetWindowAttribute(hWnd, 35, &captionColor, sizeof(captionColor));

        COLORREF textColor = RGB(248, 250, 252);
        DwmSetWindowAttribute(hWnd, 36, &textColor, sizeof(textColor));

        // Enable Dark Mode application-wide in UxTheme
        HMODULE hUxtheme = LoadLibraryExW(L"uxtheme.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (hUxtheme) {
            typedef enum { Default, AllowDark, ForceDark, ForceLight, Max } PreferredAppMode;
            typedef PreferredAppMode (WINAPI *fnSetPreferredAppMode)(PreferredAppMode);
            fnSetPreferredAppMode pfnSetPreferredAppMode = reinterpret_cast<fnSetPreferredAppMode>(GetProcAddress(hUxtheme, MAKEINTRESOURCEA(135)));
            if (pfnSetPreferredAppMode) {
                pfnSetPreferredAppMode(ForceDark);
            }
            typedef BOOL (WINAPI *fnAllowDarkModeForWindow)(HWND, BOOL);
            fnAllowDarkModeForWindow pfnAllowDarkModeForWindow = reinterpret_cast<fnAllowDarkModeForWindow>(GetProcAddress(hUxtheme, MAKEINTRESOURCEA(133)));
            if (pfnAllowDarkModeForWindow) {
                pfnAllowDarkModeForWindow(hWnd, TRUE);
            }
            FreeLibrary(hUxtheme);
        }
    }

    static bool ShowFolderPickerDialog(HWND hParent, std::wstring& outPath) {
        IFileOpenDialog* pDlg = NULL;
        HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, NULL, CLSCTX_ALL, IID_IFileOpenDialog, reinterpret_cast<void**>(&pDlg));
        if (SUCCEEDED(hr)) {
            FILEOPENDIALOGOPTIONS opt;
            pDlg->GetOptions(&opt);
            pDlg->SetOptions(opt | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
            pDlg->SetTitle(L"เลือกโฟลเดอร์ของเกม (Select Game Directory)");

            if (SUCCEEDED(pDlg->Show(hParent))) {
                IShellItem* pItem = NULL;
                if (SUCCEEDED(pDlg->GetResult(&pItem))) {
                    PWSTR pszPath = NULL;
                    if (SUCCEEDED(pItem->GetDisplayName(SIGDN_FILESYSPATH, &pszPath))) {
                        outPath = pszPath;
                        CoTaskMemFree(pszPath);
                        pItem->Release();
                        pDlg->Release();
                        return true;
                    }
                    pItem->Release();
                }
            }
            pDlg->Release();
        }
        return false;
    }

    static bool CanUninstallMod(const std::wstring& targetDir, const std::vector<std::string>& modFiles) {
        if (targetDir.empty() || GetFileAttributesW(targetDir.c_str()) == INVALID_FILE_ATTRIBUTES) {
            return false;
        }

        // 1. Check if any file from the mod manifest exists in target directory
        // Either as the active mod file OR as an existing .bak original backup
        for (const auto& relPath : modFiles) {
            std::wstring resolved;
            if (SafeResolvePath(targetDir, relPath, resolved)) {
                // If installed mod file exists, mod is installed
                if (GetFileAttributesW(resolved.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    return true;
                }
                // If .bak backup exists, mod can be reverted
                std::wstring bakPath = resolved + L".bak";
                if (GetFileAttributesW(bakPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    return true;
                }
            }
        }

        // 2. Fallback: Recursive check if any .bak file exists in the directory tree
        std::vector<std::wstring> dirsToCheck;
        dirsToCheck.push_back(targetDir);
        while (!dirsToCheck.empty()) {
            std::wstring curDir = dirsToCheck.back();
            dirsToCheck.pop_back();

            if (curDir.back() != L'\\' && curDir.back() != L'/') curDir += L'\\';

            WIN32_FIND_DATAW fd;
            HANDLE hFind = FindFirstFileW((curDir + L"*").c_str(), &fd);
            if (hFind != INVALID_HANDLE_VALUE) {
                do {
                    if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) {
                        continue;
                    }
                    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                        dirsToCheck.push_back(curDir + fd.cFileName);
                    } else {
                        size_t len = wcslen(fd.cFileName);
                        if (len > 4 && _wcsicmp(fd.cFileName + len - 4, L".bak") == 0) {
                            FindClose(hFind);
                            return true;
                        }
                    }
                } while (FindNextFileW(hFind, &fd));
                FindClose(hFind);
            }
        }

        return false;
    }

    static bool ReadHeaderManifest(const std::wstring& exePath,
                                   std::wstring& outModName,
                                   std::string& outAppId,
                                   std::string& outPattern,
                                   bool& outDoBackup,
                                   std::vector<std::string>& outFiles,
                                   std::string& outStoreUrl,
                                   std::string& outWidgetTheme,
                                   bool& outWidgetShowPrice,
                                   bool& outWidgetShowDesc,
                                   bool& outWidgetFlipImage,
                                   std::string& outHeaderImageUrl,
                                   std::string& outHeaderImageB64,
                                   bool& outIsFree,
                                   int& outDiscountPercent,
                                   std::wstring& outInitialPrice,
                                   std::wstring& outFinalPrice,
                                   std::wstring& outGameDesc) {
        DualTrailer trailer;
        if (!ParseTrailer(exePath, trailer)) return false;
        if (trailer.headerSize == 0) return false;

        HANDLE hFile = CreateFileW(exePath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return false;

        LARGE_INTEGER li;
        li.QuadPart = static_cast<LONGLONG>(trailer.headerOffset);
        if (!SetFilePointerEx(hFile, li, NULL, FILE_BEGIN)) {
            CloseHandle(hFile);
            return false;
        }

        std::vector<uint8_t> encHeader(static_cast<size_t>(trailer.headerSize));
        DWORD bytesRead = 0;
        if (!ReadFile(hFile, encHeader.data(), static_cast<DWORD>(trailer.headerSize), &bytesRead, NULL) ||
            bytesRead != trailer.headerSize) {
            CloseHandle(hFile);
            return false;
        }
        CloseHandle(hFile);

        CryptoKey headerKey;
        if (!DeriveHeaderKey(headerKey)) return false;

        std::vector<uint8_t> compHeader;
        if (!DecryptGCM(headerKey, encHeader.data(), encHeader.size(), compHeader)) return false;

        unsigned long long const decompSize = ZSTD_getFrameContentSize(compHeader.data(), compHeader.size());
        if (decompSize == ZSTD_CONTENTSIZE_ERROR || decompSize == ZSTD_CONTENTSIZE_UNKNOWN || decompSize > 20 * 1024 * 1024) {
            return false;
        }

        std::vector<uint8_t> decompHeader(static_cast<size_t>(decompSize));
        size_t const ret = ZSTD_decompress(decompHeader.data(), decompHeader.size(), compHeader.data(), compHeader.size());
        if (ZSTD_isError(ret)) return false;

        yyjson_doc* doc = yyjson_read(reinterpret_cast<const char*>(decompHeader.data()), decompHeader.size(), 0);
        if (!doc) return false;

        yyjson_val* root = yyjson_doc_get_root(doc);
        yyjson_val* vName = yyjson_obj_get(root, "mod_name");
        if (vName && yyjson_is_str(vName)) {
            const char* nameUtf8 = yyjson_get_str(vName);
            int wlen = MultiByteToWideChar(CP_UTF8, 0, nameUtf8, -1, NULL, 0);
            if (wlen > 0) {
                outModName.resize(wlen - 1);
                MultiByteToWideChar(CP_UTF8, 0, nameUtf8, -1, &outModName[0], wlen);
            }
        }

        yyjson_val* vApp = yyjson_obj_get(root, "steam_app_id");
        if (vApp) {
            if (yyjson_is_str(vApp)) {
                outAppId = yyjson_get_str(vApp);
            } else if (yyjson_is_uint(vApp)) {
                outAppId = std::to_string(yyjson_get_uint(vApp));
            } else if (yyjson_is_int(vApp)) {
                outAppId = std::to_string(yyjson_get_int(vApp));
            }
        }

        yyjson_val* vPat = yyjson_obj_get(root, "steam_path_pattern");
        if (vPat && yyjson_is_str(vPat)) {
            outPattern = yyjson_get_str(vPat);
        }

        yyjson_val* vBak = yyjson_obj_get(root, "do_backup");
        if (vBak && yyjson_is_bool(vBak)) {
            outDoBackup = yyjson_get_bool(vBak);
        } else {
            outDoBackup = true;
        }

        yyjson_val* vFiles = yyjson_obj_get(root, "files");
        if (vFiles && yyjson_is_arr(vFiles)) {
            size_t idx, max = yyjson_arr_size(vFiles);
            yyjson_val* item;
            yyjson_arr_foreach(vFiles, idx, max, item) {
                yyjson_val* vFName = yyjson_obj_get(item, "name");
                if (vFName && yyjson_is_str(vFName)) {
                    outFiles.push_back(yyjson_get_str(vFName));
                }
            }
        }

        yyjson_val* vStore = yyjson_obj_get(root, "store_url");
        if (vStore && yyjson_is_str(vStore)) outStoreUrl = yyjson_get_str(vStore);

        // If outAppId is still empty, attempt to extract numeric Steam App ID from store_url
        if (outAppId.empty() && !outStoreUrl.empty()) {
            size_t pos = outStoreUrl.find("/app/");
            if (pos != std::string::npos) {
                size_t start = pos + 5;
                size_t end = outStoreUrl.find_first_not_of("0123456789", start);
                if (end == std::string::npos) end = outStoreUrl.length();
                if (end > start) {
                    outAppId = outStoreUrl.substr(start, end - start);
                }
            }
        }

        yyjson_val* vTheme = yyjson_obj_get(root, "widget_theme");
        if (vTheme && yyjson_is_str(vTheme)) outWidgetTheme = yyjson_get_str(vTheme);

        yyjson_val* vPrice = yyjson_obj_get(root, "widget_show_price");
        if (vPrice && yyjson_is_bool(vPrice)) outWidgetShowPrice = yyjson_get_bool(vPrice);

        yyjson_val* vDesc = yyjson_obj_get(root, "widget_show_desc");
        if (vDesc && yyjson_is_bool(vDesc)) outWidgetShowDesc = yyjson_get_bool(vDesc);

        yyjson_val* vFlip = yyjson_obj_get(root, "widget_flip_image");
        if (vFlip && yyjson_is_bool(vFlip)) outWidgetFlipImage = yyjson_get_bool(vFlip);

        yyjson_val* vHUrl = yyjson_obj_get(root, "header_image_url");
        if (vHUrl && yyjson_is_str(vHUrl)) outHeaderImageUrl = yyjson_get_str(vHUrl);

        yyjson_val* vHB64 = yyjson_obj_get(root, "header_image_b64");
        if (vHB64 && yyjson_is_str(vHB64)) outHeaderImageB64 = yyjson_get_str(vHB64);

        yyjson_val* vFree = yyjson_obj_get(root, "is_free");
        if (vFree && yyjson_is_bool(vFree)) outIsFree = yyjson_get_bool(vFree);

        yyjson_val* vDisc = yyjson_obj_get(root, "discount_percent");
        if (vDisc && yyjson_is_int(vDisc)) outDiscountPercent = yyjson_get_int(vDisc);

        yyjson_val* vInitP = yyjson_obj_get(root, "initial_price");
        if (vInitP && yyjson_is_str(vInitP)) outInitialPrice = Utf8ToWide(yyjson_get_str(vInitP));

        yyjson_val* vFinP = yyjson_obj_get(root, "final_price");
        if (vFinP && yyjson_is_str(vFinP)) outFinalPrice = Utf8ToWide(yyjson_get_str(vFinP));

        yyjson_val* vGDesc = yyjson_obj_get(root, "game_desc");
        if (vGDesc && yyjson_is_str(vGDesc)) outGameDesc = Utf8ToWide(yyjson_get_str(vGDesc));

        yyjson_doc_free(doc);
        return true;
    }

    static void WorkerProgressCallback(int percent, const wchar_t* message, void* userData) {
        HWND hWnd = reinterpret_cast<HWND>(userData);
        if (!hWnd) return;
        wchar_t* msgCopy = message ? _wcsdup(message) : nullptr;
        PostMessageW(hWnd, WM_APP_PROGRESS, static_cast<WPARAM>(percent), reinterpret_cast<LPARAM>(msgCopy));
    }

    static DWORD WINAPI WorkerThread(LPVOID lpParam) {
        WorkerTaskParam* task = reinterpret_cast<WorkerTaskParam*>(lpParam);
        ExtractResult* result = new ExtractResult();

        if (!task->isUninstall) {
            *result = ExecuteInstall(task->exePath, task->targetDir, WorkerProgressCallback, task->hWnd, task->doBackup ? 1 : 0);
        } else {
            *result = ExecuteUninstall(task->exePath, task->targetDir, WorkerProgressCallback, task->hWnd);
        }

        PostMessageW(task->hWnd, WM_APP_COMPLETE, static_cast<WPARAM>(task->isUninstall ? 1 : 0), reinterpret_cast<LPARAM>(result));
        delete task;
        return 0;
    }

    static LRESULT CALLBACK MainWndProc(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
        switch (uMsg) {
        case WM_CREATE: {
            CREATESTRUCTW* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            MainWindowState* state = reinterpret_cast<MainWindowState*>(cs->lpCreateParams);
            state->hWnd = hWnd;
            SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));

            // Apply DWM Dark Mode
            ApplyDwmDarkMode(hWnd);

            // GDI Dark Brushes
            state->hEditBrush   = CreateSolidBrush(RGB(15, 23, 42)); // Textbox #0f172a
            state->hLogBrush    = CreateSolidBrush(RGB(9, 13, 22));  // Console Log #090d16
            state->hBottomBrush = CreateSolidBrush(RGB(18, 19, 24)); // Bottom parent bg
            state->hCheckBrush  = CreateSolidBrush(RGB(23, 25, 32)); // Checkbox parent bg
            state->hTitleBrush  = CreateSolidBrush(RGB(26, 28, 36)); // Title label parent bg at y=16
            state->hStatusBrush = CreateSolidBrush(RGB(25, 27, 34)); // Status label parent bg at y=56

            // Typography Fonts matching PyQt6
            state->hFontTitle = CreateFontW(-20, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

            state->hFontUI = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                         DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                         CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

            state->hFontUIBold = CreateFontW(-14, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

            state->hFontLog = CreateFontW(-11, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                          DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                          CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

            // 1. Mod Title Header Label (x=25, y=16, w=500, h=26)
            state->hTitleLabel = CreateWindowExW(
                0, L"STATIC", state->modTitle.c_str(),
                WS_CHILD | WS_VISIBLE | SS_LEFT | SS_WORDELLIPSIS,
                25, 16, 500, 26,
                hWnd, (HMENU)(INT_PTR)IDC_TITLE_LABEL, state->hInstance, NULL
            );
            SendMessageW(state->hTitleLabel, WM_SETFONT, reinterpret_cast<WPARAM>(state->hFontTitle), TRUE);

            // 2. Status Label (x=25, y=56, w=500, h=18)
            state->hStatusLabel = CreateWindowExW(
                0, L"STATIC", L"กำลังเตรียมระบบ...",
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                25, 56, 500, 18,
                hWnd, (HMENU)(INT_PTR)IDC_STATUS_LABEL, state->hInstance, NULL
            );
            SendMessageW(state->hStatusLabel, WM_SETFONT, reinterpret_cast<WPARAM>(state->hFontUI), TRUE);

            // 3. Path Edit Box (Frameless, x=33, y=91, w=345, h=20)
            state->hPathEdit = CreateWindowExW(
                0, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                33, 91, 345, 20,
                hWnd, (HMENU)(INT_PTR)IDC_PATH_EDIT, state->hInstance, NULL
            );
            SendMessageW(state->hPathEdit, WM_SETFONT, reinterpret_cast<WPARAM>(state->hFontUI), TRUE);

            // 4. Browse Button (Owner-draw, x=395, y=84, w=130, h=34)
            state->hBrowseBtn = CreateWindowExW(
                0, L"BUTTON", L"เลือกโฟลเดอร์...",
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                395, 84, 130, 34,
                hWnd, (HMENU)(INT_PTR)IDC_BROWSE_BTN, state->hInstance, NULL
            );

            // 5. Backup Checkbox (Owner-draw, x=25, y=126, w=400, h=22)
            state->hBackupCheck = CreateWindowExW(
                0, L"BUTTON", L"สำรองไฟล์เกมต้นฉบับก่อนเขียนทับ (.bak)",
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                25, 126, 400, 22,
                hWnd, (HMENU)(INT_PTR)IDC_BACKUP_CHECK, state->hInstance, NULL
            );

            // 6. Log Console Multiline Edit (Frameless, x=31, y=162, w=488, h=218)
            state->hLogEdit = CreateWindowExW(
                0, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                31, 162, 488, 218,
                hWnd, (HMENU)(INT_PTR)IDC_LOG_EDIT, state->hInstance, NULL
            );
            SendMessageW(state->hLogEdit, WM_SETFONT, reinterpret_cast<WPARAM>(state->hFontLog), TRUE);

            // Activate Dark Mode for Log Edit Scrollbar via UxTheme
            HMODULE hUxtheme = LoadLibraryExW(L"uxtheme.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (hUxtheme) {
                typedef BOOL (WINAPI *fnAllowDarkModeForWindow)(HWND, BOOL);
                fnAllowDarkModeForWindow pfnAllow = reinterpret_cast<fnAllowDarkModeForWindow>(GetProcAddress(hUxtheme, MAKEINTRESOURCEA(133)));
                if (pfnAllow) {
                    pfnAllow(state->hLogEdit, TRUE);
                }
                FreeLibrary(hUxtheme);
            }
            SetWindowTheme(state->hLogEdit, L"DarkMode_Explorer", NULL);

            // 7. Uninstall Button (Owner-draw, x=25, y=398, w=150, h=36)
            state->hUninstallBtn = CreateWindowExW(
                0, L"BUTTON", L"ถอนการติดตั้งม็อด",
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                25, 398, 150, 36,
                hWnd, (HMENU)(INT_PTR)IDC_UNINSTALL_BTN, state->hInstance, NULL
            );
            EnableWindow(state->hUninstallBtn, FALSE);

            // 8. Close Button (Owner-draw, x=315, y=398, w=90, h=36)
            state->hCloseBtn = CreateWindowExW(
                0, L"BUTTON", L"ปิด",
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                315, 398, 90, 36,
                hWnd, (HMENU)(INT_PTR)IDC_CLOSE_BTN, state->hInstance, NULL
            );

            // 9. Install Button (Owner-draw, x=415, y=398, w=110, h=36)
            state->hInstallBtn = CreateWindowExW(
                0, L"BUTTON", L"ติดตั้งม็อด",
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                415, 398, 110, 36,
                hWnd, (HMENU)(INT_PTR)IDC_INSTALL_BTN, state->hInstance, NULL
            );
            EnableWindow(state->hInstallBtn, FALSE);

            // Strip default theme borders and suppress WM_NCPAINT / WM_ERASEBKGND
            SetWindowTheme(state->hBrowseBtn, L"", L"");
            SetWindowSubclass(state->hBrowseBtn, CleanButtonSubclass, 101, 0);

            SetWindowTheme(state->hBackupCheck, L"", L"");
            SetWindowSubclass(state->hBackupCheck, CleanButtonSubclass, 102, 0);

            SetWindowTheme(state->hUninstallBtn, L"", L"");
            SetWindowSubclass(state->hUninstallBtn, CleanButtonSubclass, 103, 0);

            SetWindowTheme(state->hCloseBtn, L"", L"");
            SetWindowSubclass(state->hCloseBtn, CleanButtonSubclass, 104, 0);

            SetWindowTheme(state->hInstallBtn, L"", L"");
            SetWindowSubclass(state->hInstallBtn, CleanButtonSubclass, 105, 0);

            // Post async init message to detect Steam directory
            PostMessageW(hWnd, WM_APP_INIT, 0, 0);
            return 0;
        }

        case WM_APP_INIT: {
            MainWindowState* state = reinterpret_cast<MainWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            if (!state) return 0;

            // Read metadata and file manifest list from executable trailer if present
            std::wstring modTitle;
            std::string appId;
            std::string pattern;
            bool doBackup = true;
            std::string storeUrl;
            std::string widgetTheme = "steam";
            bool widgetShowPrice = true;
            bool widgetShowDesc = true;
            bool widgetFlipImage = false;
            std::string headerImageUrl;
            std::string headerImageB64;
            bool isFree = false;
            int discountPercent = 0;
            std::wstring initialPrice;
            std::wstring finalPrice;
            std::wstring gameDesc;

            if (ReadHeaderManifest(state->exePath, modTitle, appId, pattern, doBackup, state->modFiles,
                                   storeUrl, widgetTheme, widgetShowPrice, widgetShowDesc, widgetFlipImage,
                                   headerImageUrl, headerImageB64,
                                   isFree, discountPercent, initialPrice, finalPrice, gameDesc)) {
                if (!modTitle.empty()) {
                    state->modTitle = modTitle;
                    SetWindowTextW(state->hTitleLabel, modTitle.c_str());
                    std::wstring winTitle = modTitle + L" - โปรแกรมติดตั้งม็อด";
                    SetWindowTextW(hWnd, winTitle.c_str());
                }
                state->appId = appId;
                state->pathPattern = pattern;
                state->doBackup = doBackup;
                state->storeUrl = storeUrl;
                state->widgetTheme = widgetTheme;
                state->widgetShowPrice = widgetShowPrice;
                state->widgetShowDesc = widgetShowDesc;
                state->widgetFlipImage = widgetFlipImage;
                state->headerImageUrl = headerImageUrl;
                state->headerImageB64 = headerImageB64;
                state->isFree = isFree;
                state->discountPercent = discountPercent;
                state->initialPrice = initialPrice;
                state->finalPrice = finalPrice;
                state->gameDesc = gameDesc;
            }

            AppendLog(state->hLogEdit, L"กำลังเริ่มค้นหาตำแหน่งปลายทางอัตโนมัติจากโครงสร้าง: " + Utf8ToWide(state->pathPattern));

            // Attempt Steam Game Auto-Detection
            std::wstring detectedDir;
            bool found = DetectGameInstallDir(state->appId, state->pathPattern, detectedDir);

            if (found && !detectedDir.empty()) {
                SetWindowTextW(state->hPathEdit, detectedDir.c_str());
                SetWindowTextW(state->hStatusLabel, L"พบโฟลเดอร์ติดตั้งเกมแล้ว! พร้อมทำการจัดการม็อด");
                AppendLog(state->hLogEdit, L"สำเร็จ: พบตำแหน่งโฟลเดอร์เกมที่: " + detectedDir);
                EnableWindow(state->hInstallBtn, TRUE);

                // Check if mod files or .bak backup exists anywhere in game folder tree
                state->canUninstall = CanUninstallMod(detectedDir, state->modFiles);
                EnableWindow(state->hUninstallBtn, state->canUninstall ? TRUE : FALSE);
                if (state->canUninstall) {
                    AppendLog(state->hLogEdit, L"ตรวจพบม็อดที่ติดตั้งไว้ในระบบ: เปิดใช้งานปุ่มถอนการติดตั้ง");
                } else {
                    AppendLog(state->hLogEdit, L"ไม่พบไฟล์ม็อดหรือไฟล์สำรองในระบบ: ปิดใช้งานปุ่มถอนการติดตั้ง");
                }
            } else {
                wchar_t curDir[MAX_PATH] = { 0 };
                GetCurrentDirectoryW(MAX_PATH, curDir);
                SetWindowTextW(state->hPathEdit, curDir);
                SetWindowTextW(state->hStatusLabel, L"ไม่พบโฟลเดอร์เกมโดยอัตโนมัติ กรุณาเลือกโฟลเดอร์ด้วยตัวเอง");
                AppendLog(state->hLogEdit, L"คำเตือน: ค้นหาโฟลเดอร์อัตโนมัติไม่พบ กรุณาเลือกโฟลเดอร์ปลายทางเองโดยกดปุ่ม 'เลือกโฟลเดอร์...'");
                EnableWindow(state->hInstallBtn, TRUE);

                state->canUninstall = CanUninstallMod(curDir, state->modFiles);
                EnableWindow(state->hUninstallBtn, state->canUninstall ? TRUE : FALSE);
            }

            InvalidateRect(hWnd, NULL, FALSE);
            return 0;
        }

        case WM_DRAWITEM: {
            MainWindowState* state = reinterpret_cast<MainWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            LPDRAWITEMSTRUCT pDIS = reinterpret_cast<LPDRAWITEMSTRUCT>(lParam);
            if (!pDIS) return FALSE;

            switch (pDIS->CtlID) {
            case IDC_INSTALL_BTN:
                // Glowing Cyan gradient: #00b8d4 to #00f0ff, dark text #0f172a, bold 14px
                // Parent background at y=398 is RGB(18, 19, 23)
                DrawGdiButton(pDIS, L"ติดตั้งม็อด",
                              Gdiplus::Color(255, 0, 184, 212), Gdiplus::Color(255, 0, 240, 255),
                              Gdiplus::Color(0, 0, 0, 0), Gdiplus::Color(255, 15, 23, 42),
                              14, true, Gdiplus::Color(255, 18, 19, 23));
                return TRUE;

            case IDC_UNINSTALL_BTN:
                // Red border #ff5252, dark bg, red text
                // Parent background at y=398 is RGB(18, 19, 23)
                DrawGdiButton(pDIS, L"ถอนการติดตั้งม็อด",
                              Gdiplus::Color(255, 30, 41, 59), Gdiplus::Color(255, 15, 23, 42),
                              Gdiplus::Color(255, 255, 82, 82), Gdiplus::Color(255, 255, 82, 82),
                              14, true, Gdiplus::Color(255, 18, 19, 23));
                return TRUE;

            case IDC_CLOSE_BTN:
                // Dark slate button, border #334155, white text
                // Parent background at y=398 is RGB(18, 19, 23)
                DrawGdiButton(pDIS, L"ปิด",
                              Gdiplus::Color(255, 15, 23, 42), Gdiplus::Color(255, 30, 41, 59),
                              Gdiplus::Color(255, 51, 65, 85), Gdiplus::Color(255, 248, 250, 252),
                              13, true, Gdiplus::Color(255, 18, 19, 23));
                return TRUE;

            case IDC_BROWSE_BTN:
                // Browse button: #0f172a to #1e293b, border #334155, text #f8fafc
                // Parent background at y=84 is RGB(24, 26, 34)
                DrawGdiButton(pDIS, L"เลือกโฟลเดอร์...",
                              Gdiplus::Color(255, 15, 23, 42), Gdiplus::Color(255, 30, 41, 59),
                              Gdiplus::Color(255, 51, 65, 85), Gdiplus::Color(255, 248, 250, 252),
                              13, true, Gdiplus::Color(255, 24, 26, 34));
                return TRUE;

            case IDC_BACKUP_CHECK:
                if (state) {
                    DrawGdiCheckbox(pDIS, L"สำรองไฟล์เกมต้นฉบับก่อนเขียนทับ (.bak)", state->doBackup);
                }
                return TRUE;
            }
            return FALSE;
        }

        case WM_ERASEBKGND:
            return 1; // Prevent background flash; WM_PAINT double-buffers the entire client area

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hWnd, &ps);
            MainWindowState* state = reinterpret_cast<MainWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));

            RECT clientRc;
            GetClientRect(hWnd, &clientRc);
            int cw = clientRc.right;
            int ch = clientRc.bottom;
            if (cw <= 0 || ch <= 0) {
                EndPaint(hWnd, &ps);
                return 0;
            }

            // Off-screen double buffer prevents flicker during rapid progress updates
            HDC hMemDC = CreateCompatibleDC(hdc);
            HBITMAP hMemBmp = CreateCompatibleBitmap(hdc, cw, ch);
            HGDIOBJ hOldBmp = SelectObject(hMemDC, hMemBmp);

            {
                Gdiplus::Graphics g(hMemDC);
                g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
                g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

                float w = static_cast<float>(cw);
                float h = static_cast<float>(ch);

                // 1. Background vertical linear gradient: #1a1c24 (top) -> #111216 (bottom)
                Gdiplus::LinearGradientBrush bgGrad(
                    Gdiplus::PointF(0.0f, 0.0f),
                    Gdiplus::PointF(0.0f, h),
                    Gdiplus::Color(255, 26, 28, 36),
                    Gdiplus::Color(255, 17, 18, 22)
                );
                g.FillRectangle(&bgGrad, 0.0f, 0.0f, w, h);

                // 2. Horizontal divider line under title: #334155 (x=25 to 525, y=47, 1px)
                Gdiplus::Pen linePen(Gdiplus::Color(255, 51, 65, 85), 1.0f);
                g.DrawLine(&linePen, 25.0f, 47.0f, 525.0f, 47.0f);

                // 3. Rounded border frame for Path Input box (x=25, y=84, w=360, h=34)
                Gdiplus::RectF pathBoxRect(25.0f, 84.0f, 360.0f, 34.0f);
                DrawRoundedRect(g, pathBoxRect, 6.0f,
                               Gdiplus::SolidBrush(Gdiplus::Color(255, 15, 23, 42)), // #0f172a
                               &Gdiplus::Pen(Gdiplus::Color(255, 51, 65, 85), 1.0f)); // #334155

                // 4. Rounded border frame for Log Console box
                float logY = (state && state->showProgressBar) ? 182.0f : 156.0f;
                float logH = (state && state->showProgressBar) ? 202.0f : 228.0f;
                Gdiplus::RectF logBoxRect(25.0f, logY, 500.0f, logH);
                DrawRoundedRect(g, logBoxRect, 6.0f,
                               Gdiplus::SolidBrush(Gdiplus::Color(255, 9, 13, 22)),   // #090d16
                               &Gdiplus::Pen(Gdiplus::Color(255, 30, 41, 59), 1.0f)); // #1e293b

                // 5. Draw Glowing Cyan Progress Bar if active
                if (state && state->showProgressBar) {
                    Gdiplus::RectF pbRect(25.0f, 156.0f, 500.0f, 18.0f);
                    DrawRoundedRect(g, pbRect, 6.0f,
                                   Gdiplus::SolidBrush(Gdiplus::Color(255, 15, 23, 42)),
                                   &Gdiplus::Pen(Gdiplus::Color(255, 30, 41, 59), 1.0f));

                    if (state->progressPercent > 0) {
                        float fillW = (pbRect.Width - 2.0f) * (static_cast<float>(state->progressPercent) / 100.0f);
                        if (fillW > 4.0f) {
                            Gdiplus::RectF fillRect(pbRect.X + 1.0f, pbRect.Y + 1.0f, fillW, pbRect.Height - 2.0f);
                            Gdiplus::LinearGradientBrush chunkBrush(
                                Gdiplus::PointF(fillRect.X, fillRect.Y),
                                Gdiplus::PointF(fillRect.X + fillRect.Width, fillRect.Y),
                                Gdiplus::Color(255, 0, 184, 212), // #00b8d4
                                Gdiplus::Color(255, 0, 240, 255)  // #00f0ff
                            );
                            DrawRoundedRect(g, fillRect, 5.0f, chunkBrush, nullptr);
                        }
                    }

                    std::wstring pctStr = std::to_wstring(state->progressPercent) + L"%";
                    Gdiplus::StringFormat sf;
                    sf.SetAlignment(Gdiplus::StringAlignmentCenter);
                    sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                    Gdiplus::Font font(L"Segoe UI", 11.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                    Gdiplus::SolidBrush textBrush(Gdiplus::Color(255, 255, 255, 255));
                    g.DrawString(pctStr.c_str(), -1, &font, pbRect, &sf, &textBrush);
                }
            }

            // Blit only the dirty region for maximum speed and zero flicker
            int paintX = ps.rcPaint.left;
            int paintY = ps.rcPaint.top;
            int paintW = ps.rcPaint.right - ps.rcPaint.left;
            int paintH = ps.rcPaint.bottom - ps.rcPaint.top;
            BitBlt(hdc, paintX, paintY, paintW, paintH, hMemDC, paintX, paintY, SRCCOPY);

            SelectObject(hMemDC, hOldBmp);
            DeleteObject(hMemBmp);
            DeleteDC(hMemDC);

            EndPaint(hWnd, &ps);
            return 0;
        }

        case WM_COMMAND: {
            MainWindowState* state = reinterpret_cast<MainWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            if (!state) return 0;

            if (HIWORD(wParam) == EN_CHANGE && LOWORD(wParam) == IDC_PATH_EDIT) {
                wchar_t pathBuf[MAX_PATH * 2] = { 0 };
                GetWindowTextW(state->hPathEdit, pathBuf, MAX_PATH * 2);
                bool canUn = CanUninstallMod(pathBuf, state->modFiles);
                state->canUninstall = canUn;
                EnableWindow(state->hUninstallBtn, canUn ? TRUE : FALSE);
                return 0;
            }

            int wmId = LOWORD(wParam);
            switch (wmId) {
            case IDC_BACKUP_CHECK: {
                state->doBackup = !state->doBackup;
                InvalidateRect(state->hBackupCheck, NULL, FALSE);
                return 0;
            }

            case IDC_BROWSE_BTN: {
                if (state->isWorking) return 0;
                std::wstring selectedPath;
                if (ShowFolderPickerDialog(hWnd, selectedPath)) {
                    SetWindowTextW(state->hPathEdit, selectedPath.c_str());
                    AppendLog(state->hLogEdit, L"เลือกโฟลเดอร์: " + selectedPath);
                    state->canUninstall = CanUninstallMod(selectedPath, state->modFiles);
                    EnableWindow(state->hUninstallBtn, state->canUninstall ? TRUE : FALSE);
                    if (state->canUninstall) {
                        AppendLog(state->hLogEdit, L"ตรวจพบม็อดที่ติดตั้งไว้ในโฟลเดอร์ที่เลือก: เปิดใช้งานปุ่มถอนการติดตั้ง");
                    } else {
                        AppendLog(state->hLogEdit, L"ไม่พบไฟล์ม็อดหรือไฟล์สำรองในโฟลเดอร์นี้: ปิดใช้งานปุ่มถอนการติดตั้ง");
                    }
                }
                return 0;
            }

            case IDC_INSTALL_BTN: {
                if (state->isWorking) return 0;

                wchar_t pathBuf[MAX_PATH * 2] = { 0 };
                GetWindowTextW(state->hPathEdit, pathBuf, MAX_PATH * 2);
                std::wstring targetDir = pathBuf;

                if (targetDir.empty() || GetFileAttributesW(targetDir.c_str()) == INVALID_FILE_ATTRIBUTES) {
                    MessageBoxW(hWnd, L"กรุณาเลือกโฟลเดอร์เกมที่ถูกต้องก่อนติดตั้ง", L"ข้อผิดพลาด", MB_OK | MB_ICONWARNING);
                    return 0;
                }

                state->isWorking = true;
                state->showProgressBar = true;
                state->progressPercent = 0;

                // Adjust log box position when progress bar shows
                SetWindowPos(state->hLogEdit, NULL, 31, 188, 488, 192, SWP_NOZORDER | SWP_NOACTIVATE);

                EnableWindow(state->hInstallBtn, FALSE);
                EnableWindow(state->hUninstallBtn, FALSE);
                EnableWindow(state->hBrowseBtn, FALSE);

                SetWindowTextW(state->hStatusLabel, L"กำลังติดตั้งม็อด...");
                AppendLog(state->hLogEdit, L"กำลังเริ่มกระบวนการติดตั้งม็อด...");
                InvalidateRect(hWnd, NULL, FALSE);

                WorkerTaskParam* task = new WorkerTaskParam();
                task->hWnd = hWnd;
                task->exePath = state->exePath;
                task->targetDir = targetDir;
                task->isUninstall = false;
                task->doBackup = state->doBackup;

                HANDLE hThread = CreateThread(NULL, 0, WorkerThread, task, 0, NULL);
                if (hThread) CloseHandle(hThread);
                return 0;
            }

            case IDC_UNINSTALL_BTN: {
                if (state->isWorking) return 0;

                wchar_t pathBuf[MAX_PATH * 2] = { 0 };
                GetWindowTextW(state->hPathEdit, pathBuf, MAX_PATH * 2);
                std::wstring targetDir = pathBuf;

                if (targetDir.empty() || GetFileAttributesW(targetDir.c_str()) == INVALID_FILE_ATTRIBUTES) {
                    MessageBoxW(hWnd, L"กรุณาเลือกโฟลเดอร์เกมที่ถูกต้องก่อนถอนการติดตั้ง", L"ข้อผิดพลาด", MB_OK | MB_ICONWARNING);
                    return 0;
                }

                if (MessageBoxW(hWnd,
                                L"คุณต้องการที่จะถอนการติดตั้งม็อดนี้ และกู้คืนไฟล์เกมต้นฉบับทั้งหมดใช่หรือไม่?",
                                L"ยืนยันการถอนติดตั้ง",
                                MB_YESNO | MB_ICONQUESTION) != IDYES) {
                    return 0;
                }

                state->isWorking = true;
                state->showProgressBar = true;
                state->progressPercent = 0;

                SetWindowPos(state->hLogEdit, NULL, 31, 188, 488, 192, SWP_NOZORDER | SWP_NOACTIVATE);

                EnableWindow(state->hInstallBtn, FALSE);
                EnableWindow(state->hUninstallBtn, FALSE);
                EnableWindow(state->hBrowseBtn, FALSE);

                SetWindowTextW(state->hStatusLabel, L"กำลังถอนการติดตั้งม็อด...");
                AppendLog(state->hLogEdit, L"กำลังเริ่มกระบวนการถอนการติดตั้งและกู้คืนไฟล์...");
                InvalidateRect(hWnd, NULL, FALSE);

                WorkerTaskParam* task = new WorkerTaskParam();
                task->hWnd = hWnd;
                task->exePath = state->exePath;
                task->targetDir = targetDir;
                task->isUninstall = true;

                HANDLE hThread = CreateThread(NULL, 0, WorkerThread, task, 0, NULL);
                if (hThread) CloseHandle(hThread);
                return 0;
            }

            case IDC_CLOSE_BTN:
                SendMessageW(hWnd, WM_CLOSE, 0, 0);
                return 0;
            }
            break;
        }

        case WM_APP_PROGRESS: {
            MainWindowState* state = reinterpret_cast<MainWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            if (!state) return 0;

            bool wasShown = state->showProgressBar;
            int prevPercent = state->progressPercent;
            state->showProgressBar = true;
            state->progressPercent = static_cast<int>(wParam);

            wchar_t* msg = reinterpret_cast<wchar_t*>(lParam);
            if (msg) {
                AppendLog(state->hLogEdit, msg);
                free(msg);
            }

            // Only repaint the progress bar strip (never invalidate child controls)
            if (!wasShown || state->progressPercent != prevPercent) {
                RECT pbDirty = { 24, 154, 526, 176 };
                InvalidateRect(hWnd, &pbDirty, FALSE);
            }
            return 0;
        }

        case WM_APP_COMPLETE: {
            MainWindowState* state = reinterpret_cast<MainWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            if (!state) return 0;

            state->isWorking = false;
            bool isUninstall = (wParam == 1);
            ExtractResult* res = reinterpret_cast<ExtractResult*>(lParam);

            EnableWindow(state->hInstallBtn, TRUE);
            EnableWindow(state->hBrowseBtn, TRUE);

            if (res) {
                if (res->success) {
                    state->progressPercent = 100;
                    if (!isUninstall) {
                        SetWindowTextW(state->hStatusLabel, L"ติดตั้งม็อดเสร็จสมบูรณ์เรียบร้อยแล้ว");
                        AppendLog(state->hLogEdit, L"การติดตั้งเสร็จสมบูรณ์ (ติดตั้ง " + std::to_wstring(res->filesInstalled) + L" ไฟล์)");
                        state->canUninstall = true;
                        EnableWindow(state->hUninstallBtn, TRUE);
                        MessageBoxW(hWnd, L"การติดตั้งม็อดเสร็จสมบูรณ์เรียบร้อยแล้ว!", L"สำเร็จ", MB_OK | MB_ICONINFORMATION);
                    } else {
                        SetWindowTextW(state->hStatusLabel, L"ถอนการติดตั้งม็อดเสร็จสิ้นเรียบร้อยแล้ว");
                        AppendLog(state->hLogEdit, L"การถอนติดตั้งเสร็จสมบูรณ์ (กู้คืน " + std::to_wstring(res->filesRestored) + L" ไฟล์)");
                        state->canUninstall = false;
                        EnableWindow(state->hUninstallBtn, FALSE);
                        MessageBoxW(hWnd, L"ถอนการติดตั้งม็อดและกู้คืนไฟล์เดิมเรียบร้อยแล้ว!", L"สำเร็จ", MB_OK | MB_ICONINFORMATION);
                    }
                } else {
                    SetWindowTextW(state->hStatusLabel, L"เกิดข้อผิดพลาดในการดำเนินงาน");
                    AppendLog(state->hLogEdit, L"ข้อผิดพลาด: " + res->errorMessage);

                    if (res->isAntiPiracyFailure) {
                        AppendLog(state->hLogEdit, L"[!] ตรวจพบระบบเกมที่ไม่ถูกต้อง: เปิดหน้าต่างแจ้งเตือนลิขสิทธิ์");
                        AntiPiracyConfig apConfig;
                        apConfig.appId = state->appId;
                        apConfig.storeUrl = state->storeUrl;
                        apConfig.theme = state->widgetTheme;
                        apConfig.showPrice = state->widgetShowPrice;
                        apConfig.showDesc = state->widgetShowDesc;
                        apConfig.flipImage = state->widgetFlipImage;
                        apConfig.headerImageUrl = state->headerImageUrl;
                        apConfig.headerImageB64 = state->headerImageB64;
                        apConfig.isFree = state->isFree;
                        apConfig.discountPercent = state->discountPercent;
                        apConfig.initialPrice = state->initialPrice;
                        apConfig.finalPrice = state->finalPrice;
                        apConfig.gameDesc = state->gameDesc;
                        apConfig.gameTitle = state->modTitle;
                        ShowAntiPiracyDialog(hWnd, state->hInstance, apConfig);
                    } else {
                        MessageBoxW(hWnd, res->errorMessage.c_str(), L"ข้อผิดพลาด", MB_OK | MB_ICONERROR);
                    }
                }
                delete res;
            }
            InvalidateRect(hWnd, NULL, FALSE);
            return 0;
        }

        case WM_CTLCOLORSTATIC: {
            MainWindowState* state = reinterpret_cast<MainWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND hCtl = reinterpret_cast<HWND>(lParam);

            if (state) {
                // CRITICAL FIX: Read-only Edit control sends WM_CTLCOLORSTATIC!
                // Set glowing bright cyan text color #38bdf8 so console logs are crystal clear!
                if (hCtl == state->hLogEdit) {
                    SetBkColor(hdc, RGB(9, 13, 22));        // #090d16
                    SetTextColor(hdc, RGB(56, 189, 248));   // #38bdf8 Consolas bright cyan/light blue
                    return reinterpret_cast<LRESULT>(state->hLogBrush);
                } else if (hCtl == state->hTitleLabel) {
                    SetBkColor(hdc, RGB(26, 28, 36));       // Match gradient at y=16 exactly
                    SetTextColor(hdc, RGB(0, 240, 255));    // #00f0ff Cyan
                    return reinterpret_cast<LRESULT>(state->hTitleBrush);
                } else if (hCtl == state->hStatusLabel) {
                    SetBkColor(hdc, RGB(25, 27, 34));       // Match gradient at y=56 exactly
                    SetTextColor(hdc, RGB(148, 163, 184));  // #94a3b8 Slate
                    return reinterpret_cast<LRESULT>(state->hStatusBrush);
                }
                return reinterpret_cast<LRESULT>(GetStockObject(NULL_BRUSH));
            }
            break;
        }

        case WM_CTLCOLOREDIT: {
            MainWindowState* state = reinterpret_cast<MainWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND hCtl = reinterpret_cast<HWND>(lParam);

            if (state) {
                if (hCtl == state->hLogEdit) {
                    SetBkColor(hdc, RGB(9, 13, 22));       // #090d16
                    SetTextColor(hdc, RGB(56, 189, 248));  // #38bdf8 Consolas
                    return reinterpret_cast<LRESULT>(state->hLogBrush);
                } else {
                    SetBkColor(hdc, RGB(15, 23, 42));      // #0f172a
                    SetTextColor(hdc, RGB(248, 250, 252));  // #f8fafc
                    return reinterpret_cast<LRESULT>(state->hEditBrush);
                }
            }
            break;
        }

        case WM_CTLCOLORBTN: {
            MainWindowState* state = reinterpret_cast<MainWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            HWND hCtl = reinterpret_cast<HWND>(lParam);
            if (state) {
                if (hCtl == state->hBackupCheck) {
                    return reinterpret_cast<LRESULT>(state->hCheckBrush);
                }
                return reinterpret_cast<LRESULT>(state->hBottomBrush);
            }
            return reinterpret_cast<LRESULT>(GetStockObject(NULL_BRUSH));
        }

        case WM_CLOSE: {
            MainWindowState* state = reinterpret_cast<MainWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            if (state && state->isWorking) {
                if (MessageBoxW(hWnd, L"การติดตั้งกำลังทำงานอยู่ คุณต้องการยกเลิกและปิดหรือไม่?",
                                L"ยืนยันการปิด", MB_YESNO | MB_ICONWARNING) != IDYES) {
                    return 0;
                }
            }
            DestroyWindow(hWnd);
            return 0;
        }

        case WM_DESTROY: {
            MainWindowState* state = reinterpret_cast<MainWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
            if (state) {
                if (state->hEditBrush) DeleteObject(state->hEditBrush);
                if (state->hLogBrush) DeleteObject(state->hLogBrush);
                if (state->hBottomBrush) DeleteObject(state->hBottomBrush);
                if (state->hCheckBrush) DeleteObject(state->hCheckBrush);
                if (state->hTitleBrush) DeleteObject(state->hTitleBrush);
                if (state->hStatusBrush) DeleteObject(state->hStatusBrush);
                if (state->hFontTitle) DeleteObject(state->hFontTitle);
                if (state->hFontUI) DeleteObject(state->hFontUI);
                if (state->hFontUIBold) DeleteObject(state->hFontUIBold);
                if (state->hFontLog) DeleteObject(state->hFontLog);
            }
            PostQuitMessage(0);
            return 0;
        }

        default:
            return DefWindowProcW(hWnd, uMsg, wParam, lParam);
        }
        return DefWindowProcW(hWnd, uMsg, wParam, lParam);
    }

    int MainWindow::Show(HINSTANCE hInstance, const std::wstring& exePath, const std::wstring& initialTitle, int nCmdShow) {
        WNDCLASSEXW wc = { 0 };
        wc.cbSize = sizeof(WNDCLASSEXW);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = MainWndProc;
        wc.hInstance = hInstance;
        wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(101));
        wc.hIconSm = (HICON)LoadImageW(hInstance, MAKEINTRESOURCEW(101), IMAGE_ICON,
                                       GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON),
                                       LR_DEFAULTCOLOR);
        wc.hCursor = LoadCursor(NULL, IDC_ARROW);
        wc.hbrBackground = CreateSolidBrush(RGB(17, 18, 22));
        wc.lpszClassName = MAIN_CLASS_NAME;

        RegisterClassExW(&wc);

        // Adjust window size for 550 x 450 client area matching PyQt6
        RECT rc = { 0, 0, 550, 450 };
        DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        AdjustWindowRectEx(&rc, style, FALSE, 0);

        int winW = rc.right - rc.left;
        int winH = rc.bottom - rc.top;
        int screenW = GetSystemMetrics(SM_CXSCREEN);
        int screenH = GetSystemMetrics(SM_CYSCREEN);
        int x = (screenW - winW) / 2;
        int y = (screenH - winH) / 2;

        std::wstring displayTitle = initialTitle.empty() ? L"Steam Mod Extractor" : initialTitle;
        std::wstring windowCaption = displayTitle + L" - โปรแกรมติดตั้งม็อด";

        MainWindowState state;
        state.hInstance = hInstance;
        state.exePath = exePath;
        state.modTitle = displayTitle;

        HWND hWnd = CreateWindowExW(
            0,
            MAIN_CLASS_NAME,
            windowCaption.c_str(),
            style,
            x, y, winW, winH,
            NULL, NULL, hInstance, &state
        );

        if (!hWnd) {
            return 1;
        }

        if (wc.hIcon) {
            SendMessageW(hWnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(wc.hIcon));
        }
        if (wc.hIconSm) {
            SendMessageW(hWnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(wc.hIconSm));
        }

        ShowWindow(hWnd, nCmdShow);
        UpdateWindow(hWnd);

        MSG msg = { 0 };
        while (GetMessageW(&msg, NULL, 0, 0)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        UnregisterClassW(MAIN_CLASS_NAME, hInstance);
        return static_cast<int>(msg.wParam);
    }

} // namespace ModPacker
