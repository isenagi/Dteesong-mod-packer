#pragma once

#include <string>
#include <vector>
#include <cstdint>

namespace ModPacker {

    // Progress callback function signature
    typedef void (*ProgressCallback)(int percent, const wchar_t* message, void* userData);

    struct ExtractResult {
        bool success = false;
        std::wstring errorMessage;
        int filesInstalled = 0;
        int filesRestored = 0;
        bool isAntiPiracyFailure = false;
    };

    // Executes mod installation:
    // 1. Reads Dual-Chunk trailer & decrypts Header manifest.
    // 2. Derives Asset-Bound key from target directory executable.
    // 3. Decrypts Body chunk & extracts compressed Zstd frames.
    // 4. Validates each destination path using SafeResolvePath (Zip Slip defense).
    // 5. Non-destructive backup (SEC-06): creates .bak if original exists and .bak does NOT exist.
    // 6. Atomic file installation via .tmp file and MoveFileExW.
    // 7. Wipes sensitive key/payload buffers with SecureZeroMemory.
    ExtractResult ExecuteInstall(const std::wstring& modExePath,
                                 const std::wstring& targetDir,
                                 ProgressCallback cb = nullptr,
                                 void* userData = nullptr,
                                 int doBackupOverride = -1);

    // Executes mod uninstallation:
    // 1. Reads Dual-Chunk trailer & decrypts Header manifest to get file list.
    // 2. For each file:
    //    - If <file>.bak exists: deletes mod file and renames <file>.bak to <file>.
    //    - If no .bak exists: deletes mod-created file.
    // 3. Upward recursive directory pruning: removes empty parent directories up to targetDir.
    ExtractResult ExecuteUninstall(const std::wstring& modExePath,
                                   const std::wstring& targetDir,
                                   ProgressCallback cb = nullptr,
                                   void* userData = nullptr);

} // namespace ModPacker
