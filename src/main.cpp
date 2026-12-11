#define NOMINMAX
#include <windows.h>
#include <objidl.h>
#include <commctrl.h>
#include <gdiplus.h>
#include <shellapi.h>
#include <string>
#include <vector>

#include "ui/splash_window.h"
#include "ui/main_window.h"
#include "core/trailer.h"
#include "core/extractor_engine.h"

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

using namespace ModPacker;

static void InitConsoleOutput() {
    // If output is not already redirected to a pipe/file, attach to parent console
    HANDLE hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hStdOut == NULL || hStdOut == INVALID_HANDLE_VALUE) {
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

static void PrintConsole(const std::wstring& msg) {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == NULL || hOut == INVALID_HANDLE_VALUE) {
        hOut = CreateFileW(L"CONOUT$", GENERIC_WRITE, FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    }
    if (hOut != NULL && hOut != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        DWORD written = 0;
        if (GetConsoleMode(hOut, &mode)) {
            WriteConsoleW(hOut, msg.c_str(), static_cast<DWORD>(msg.length()), &written, NULL);
        } else {
            int utf8Len = WideCharToMultiByte(CP_UTF8, 0, msg.c_str(), -1, NULL, 0, NULL, NULL);
            if (utf8Len > 0) {
                std::string utf8(utf8Len, '\0');
                WideCharToMultiByte(CP_UTF8, 0, msg.c_str(), -1, &utf8[0], utf8Len, NULL, NULL);
                if (!utf8.empty() && utf8.back() == '\0') utf8.pop_back();
                WriteFile(hOut, utf8.data(), static_cast<DWORD>(utf8.size()), &written, NULL);
            }
        }
    }
}

static void ConsoleProgress(int percent, const wchar_t* message, void* userData) {
    (void)userData;
    if (message) {
        std::wstring line = L"[" + std::to_wstring(percent) + L"%] " + message + L"\r\n";
        PrintConsole(line);
    }
}

static void PrintHelp() {
    PrintConsole(L"============================================================\r\n");
    PrintConsole(L" Steam Mod Extractor v4.1 (Native C++ Win32)\r\n");
    PrintConsole(L"============================================================\r\n\r\n");
    PrintConsole(L"Usage:\r\n");
    PrintConsole(L"  extractor.exe [options]\r\n\r\n");
    PrintConsole(L"Options:\r\n");
    PrintConsole(L"  --install <dir>, -i <dir>      Install mod into specified game folder headlessly\r\n");
    PrintConsole(L"  --uninstall <dir>, -u <dir>    Uninstall mod and restore original files\r\n");
    PrintConsole(L"  --verify-trailer               Check if executable contains a valid Dual-Chunk trailer\r\n");
    PrintConsole(L"  --help, -h                     Display this help information\r\n\r\n");
    PrintConsole(L"Without options, the interactive Win32 Dark Mode GUI will launch.\r\n");
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;
    (void)lpCmdLine;

    // Retrieve current module path
    wchar_t exePathBuf[MAX_PATH * 2] = { 0 };
    GetModuleFileNameW(NULL, exePathBuf, MAX_PATH * 2);
    std::wstring exePath = exePathBuf;

    // Parse command line arguments
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    bool isHeadless = false;
    std::wstring installDir;
    std::wstring uninstallDir;
    bool verifyTrailer = false;
    bool showHelp = false;

    if (argv && argc > 1) {
        for (int i = 1; i < argc; ++i) {
            std::wstring arg = argv[i];
            if (arg == L"--install" || arg == L"-i") {
                if (i + 1 < argc) {
                    installDir = argv[++i];
                    isHeadless = true;
                }
            } else if (arg == L"--uninstall" || arg == L"-u") {
                if (i + 1 < argc) {
                    uninstallDir = argv[++i];
                    isHeadless = true;
                }
            } else if (arg == L"--verify-trailer") {
                verifyTrailer = true;
                isHeadless = true;
            } else if (arg == L"--help" || arg == L"-h" || arg == L"/?") {
                showHelp = true;
                isHeadless = true;
            }
        }
        LocalFree(argv);
    }

    // Handle Headless CLI Commands
    if (isHeadless) {
        InitConsoleOutput();

        if (showHelp) {
            PrintHelp();
            return 0;
        }

        if (verifyTrailer) {
            DualTrailer trailer;
            if (ParseTrailer(exePath, trailer)) {
                PrintConsole(L"[+] SUCCESS: Valid Dual-Chunk trailer found.\r\n");
                PrintConsole(L"    Header Size: " + std::to_wstring(trailer.headerSize) + L" bytes\r\n");
                PrintConsole(L"    Body Size:   " + std::to_wstring(trailer.bodySize) + L" bytes\r\n");
                int wlen = MultiByteToWideChar(CP_UTF8, 0, trailer.title.c_str(), -1, NULL, 0);
                std::wstring wTitle;
                if (wlen > 0) {
                    wTitle.resize(wlen - 1);
                    MultiByteToWideChar(CP_UTF8, 0, trailer.title.c_str(), -1, &wTitle[0], wlen);
                }
                PrintConsole(L"    Title:       " + wTitle + L"\r\n");
                return 0;
            } else {
                PrintConsole(L"[ERROR] No valid Dual-Chunk trailer detected in file.\r\n");
                return 1;
            }
        }

        if (!installDir.empty()) {
            PrintConsole(L"[*] Starting headless mod installation into:\r\n    " + installDir + L"\r\n");
            ExtractResult res = ExecuteInstall(exePath, installDir, ConsoleProgress, NULL);
            if (res.success) {
                PrintConsole(L"[+] SUCCESS: Installation complete (" + std::to_wstring(res.filesInstalled) + L" files installed).\r\n");
                return 0;
            } else {
                PrintConsole(L"[ERROR] Installation failed: " + res.errorMessage + L"\r\n");
                return 1;
            }
        }

        if (!uninstallDir.empty()) {
            PrintConsole(L"[*] Starting headless mod uninstallation from:\r\n    " + uninstallDir + L"\r\n");
            ExtractResult res = ExecuteUninstall(exePath, uninstallDir, ConsoleProgress, NULL);
            if (res.success) {
                PrintConsole(L"[+] SUCCESS: Uninstallation complete (" + std::to_wstring(res.filesRestored) + L" files restored).\r\n");
                return 0;
            } else {
                PrintConsole(L"[ERROR] Uninstallation failed: " + res.errorMessage + L"\r\n");
                return 1;
            }
        }

        return 0;
    }

    // GUI Mode: Initialize Subsystems
    Gdiplus::GdiplusStartupInput gdiplusStartupInput;
    ULONG_PTR gdiplusToken = 0;
    Gdiplus::GdiplusStartup(&gdiplusToken, &gdiplusStartupInput, NULL);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

    INITCOMMONCONTROLSEX icex = { 0 };
    icex.dwSize = sizeof(INITCOMMONCONTROLSEX);
    icex.dwICC = ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icex);

    // Fast instant title extraction for splash screen (<0.01ms)
    std::string instantTitleUtf8;
    ReadInstantTitle(exePath, instantTitleUtf8);

    std::wstring instantTitleWide;
    if (!instantTitleUtf8.empty()) {
        int wlen = MultiByteToWideChar(CP_UTF8, 0, instantTitleUtf8.c_str(), -1, NULL, 0);
        if (wlen > 0) {
            instantTitleWide.resize(wlen - 1);
            MultiByteToWideChar(CP_UTF8, 0, instantTitleUtf8.c_str(), -1, &instantTitleWide[0], wlen);
        }
    }
    if (instantTitleWide.empty()) {
        instantTitleWide = L"Steam Mod Extractor";
    }

    // 1. Show 3-Second Circular Countdown Splash Window
    SplashWindow::Show(hInstance, exePath, instantTitleWide);

    // 2. Show DWM Dark Mode Main Installation Window
    int exitCode = MainWindow::Show(hInstance, exePath, instantTitleWide, nCmdShow);

    // Cleanup Subsystems
    CoUninitialize();
    Gdiplus::GdiplusShutdown(gdiplusToken);

    return exitCode;
}
