#pragma once

#include <windows.h>
#include <string>

namespace ModPacker {

    class MainWindow {
    public:
        // Registers window class, creates 550x480 Win32 dark mode main window,
        // performs Steam auto-detection, executes install/uninstall on background thread,
        // runs message loop and returns on exit.
        static int Show(HINSTANCE hInstance, const std::wstring& exePath, const std::wstring& initialTitle, int nCmdShow = SW_SHOW);
    };

} // namespace ModPacker
