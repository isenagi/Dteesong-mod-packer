#pragma once

#include <string>

namespace ModPacker {

    // Verifies the Authenticode digital signature of a PE file using WinVerifyTrust.
    // If allowSelfSigned is true, treats self-signed / untrusted root certificates as valid.
    bool VerifyAuthenticodeSignature(const std::wstring& filePath, bool allowSelfSigned = false, long* outStatus = nullptr);

    // Verifies the integrity of Steamworks DLLs (steam_api.dll or steam_api64.dll) in gameDir.
    // If Steam DLLs are present, validates their Authenticode digital signature.
    // If no Steam DLLs are found, returns true (graceful fallback for DRM-free/indie games).
    bool VerifyGameAuthenticode(const std::wstring& gameDir, std::wstring* outReason = nullptr);

    // Scans only for known crack / emulator indicator files (for Universal multi-store mode).
    bool VerifyCrackIndicatorsOnly(const std::wstring& gameDir, std::wstring* outReason = nullptr);

} // namespace ModPacker
