#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string>

namespace ModPacker {

    struct AntiPiracyConfig {
        std::string appId;
        std::string storeUrl;
        std::string theme = "steam"; // "steam", "cyberpunk", "midnight"
        bool showPrice = true;
        bool showDesc = true;
        bool flipImage = false;
        std::string headerImageUrl;
        std::string headerImageB64;
        std::wstring gameTitle;
        std::wstring gameDesc;
        bool isFree = false;
        int discountPercent = 0;
        std::wstring initialPrice;
        std::wstring finalPrice;
    };

    // Displays the modal Steam Anti-Piracy Card Dialog matching the packer preview.
    void ShowAntiPiracyDialog(HWND hParent, HINSTANCE hInstance, const AntiPiracyConfig& config);

} // namespace ModPacker
