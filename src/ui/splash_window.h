#pragma once

#include <windows.h>
#include <string>

namespace ModPacker {

    class SplashWindow {
    public:
        // Displays 420x260 GDI+ circular countdown splash window.
        // Runs message loop for up to 3 seconds or until dismissed via click or key press.
        static bool Show(HINSTANCE hInstance, const std::wstring& exePath, const std::wstring& instantTitle);
    };

} // namespace ModPacker
