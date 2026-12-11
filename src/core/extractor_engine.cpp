#include "extractor_engine.h"
#include "crypto_cng.h"
#include "trailer.h"
#include "safe_path.h"
#include "authenticode.h"
#include "../third_party/yyjson.h"
#include "../third_party/zstd.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <vector>
#include <string>
#include <iostream>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")

namespace ModPacker {

    struct ModFileInfo {
        std::string name;
        uint64_t size = 0;
        uint64_t compressedSize = 0;
        uint64_t offset = 0;
    };

    struct ModManifest {
        bool antiPiracyEnabled = true;
        std::string antiPiracyLevel = "strict";
        std::string steamPattern;
        std::string steamAppId;
        bool doBackup = true;
        std::vector<ModFileInfo> files;
    };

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

    static std::wstring GetParentDir(const std::wstring& path) {
        size_t lastSlash = path.find_last_of(L"\\/");
        if (lastSlash != std::wstring::npos) {
            return path.substr(0, lastSlash);
        }
        return L"";
    }

    static bool EnsureDirectoryExists(const std::wstring& dirPath) {
        if (dirPath.empty()) return true;
        int res = SHCreateDirectoryExW(NULL, dirPath.c_str(), NULL);
        return (res == ERROR_SUCCESS || res == ERROR_ALREADY_EXISTS || res == ERROR_FILE_EXISTS);
    }

    static bool WriteFileAtomic(const std::wstring& targetPath, const uint8_t* data, size_t size) {
        std::wstring tmpPath = targetPath + L".tmp";
        HANDLE hFile = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, NULL,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) {
            return false;
        }

        if (size > 0 && data) {
            DWORD bytesWritten = 0;
            if (!WriteFile(hFile, data, static_cast<DWORD>(size), &bytesWritten, NULL) || bytesWritten != size) {
                CloseHandle(hFile);
                DeleteFileW(tmpPath.c_str());
                return false;
            }
        }

        FlushFileBuffers(hFile);
        CloseHandle(hFile);

        if (!MoveFileExW(tmpPath.c_str(), targetPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DeleteFileW(tmpPath.c_str());
            return false;
        }
        return true;
    }

    static bool ReadAndParseManifest(const std::wstring& modExePath,
                                     const DualTrailer& trailer,
                                     ModManifest& outManifest,
                                     std::wstring& outError) {
        HANDLE hFile = CreateFileW(modExePath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) {
            outError = L"Cannot open mod package file for reading";
            return false;
        }

        LARGE_INTEGER liOffset;
        liOffset.QuadPart = static_cast<LONGLONG>(trailer.headerOffset);
        if (!SetFilePointerEx(hFile, liOffset, NULL, FILE_BEGIN)) {
            CloseHandle(hFile);
            outError = L"Failed to seek to header chunk in mod package";
            return false;
        }

        if (trailer.headerSize > (20ULL * 1024 * 1024)) {
            CloseHandle(hFile);
            outError = L"Encrypted header size exceeds maximum allowed bound (20MB)";
            return false;
        }

        std::vector<uint8_t> encHeader(static_cast<size_t>(trailer.headerSize));
        DWORD bytesRead = 0;
        if (!ReadFile(hFile, encHeader.data(), static_cast<DWORD>(encHeader.size()), &bytesRead, NULL) ||
            bytesRead != encHeader.size()) {
            CloseHandle(hFile);
            outError = L"Failed to read encrypted header chunk from file";
            return false;
        }
        CloseHandle(hFile);

        // 1. Decrypt header chunk using empty context ""
        CryptoKey headerKey;
        if (!DeriveHeaderKey(headerKey)) {
            outError = L"Failed to derive header key";
            return false;
        }

        std::vector<uint8_t> compHeader;
        if (!DecryptGCM(headerKey, encHeader.data(), encHeader.size(), compHeader)) {
            outError = L"Failed to decrypt header chunk (tampered mod package or corrupt header)";
            return false;
        }

        // 2. Decompress header chunk using Zstd
        unsigned long long uncompressedSize = ZSTD_getFrameContentSize(compHeader.data(), compHeader.size());
        size_t decompressedCap = (uncompressedSize != ZSTD_CONTENTSIZE_UNKNOWN && uncompressedSize != ZSTD_CONTENTSIZE_ERROR)
            ? static_cast<size_t>(uncompressedSize)
            : (20 * 1024 * 1024);

        if (decompressedCap > (20ULL * 1024 * 1024)) {
            outError = L"Manifest uncompressed size exceeds maximum bound (20MB)";
            return false;
        }

        std::vector<uint8_t> manifestBuf(decompressedCap);
        size_t actualSize = ZSTD_decompress(manifestBuf.data(), manifestBuf.size(), compHeader.data(), compHeader.size());
        if (ZSTD_isError(actualSize)) {
            outError = L"Failed to decompress manifest JSON payload";
            return false;
        }
        manifestBuf.resize(actualSize);

        // 3. Parse manifest JSON using yyjson
        yyjson_doc* doc = yyjson_read(reinterpret_cast<const char*>(manifestBuf.data()), manifestBuf.size(), 0);
        if (!doc) {
            outError = L"Failed to parse manifest JSON format";
            return false;
        }

        yyjson_val* root = yyjson_doc_get_root(doc);
        if (!root) {
            yyjson_doc_free(doc);
            outError = L"Invalid manifest JSON root object";
            return false;
        }

        yyjson_val* apVal = yyjson_obj_get(root, "anti_piracy_enabled");
        if (apVal && yyjson_is_bool(apVal)) {
            outManifest.antiPiracyEnabled = yyjson_get_bool(apVal);
        }

        yyjson_val* aplVal = yyjson_obj_get(root, "anti_piracy_level");
        if (aplVal && yyjson_is_str(aplVal)) {
            outManifest.antiPiracyLevel = yyjson_get_str(aplVal);
        }

        yyjson_val* patVal = yyjson_obj_get(root, "steam_path_pattern");
        if (patVal && yyjson_is_str(patVal)) {
            outManifest.steamPattern = yyjson_get_str(patVal);
        }

        yyjson_val* idVal = yyjson_obj_get(root, "steam_app_id");
        if (idVal) {
            if (yyjson_is_str(idVal)) {
                outManifest.steamAppId = yyjson_get_str(idVal);
            } else if (yyjson_is_int(idVal)) {
                outManifest.steamAppId = std::to_string(yyjson_get_sint(idVal));
            } else if (yyjson_is_uint(idVal)) {
                outManifest.steamAppId = std::to_string(yyjson_get_uint(idVal));
            }
        }

        yyjson_val* bakVal = yyjson_obj_get(root, "do_backup");
        if (bakVal && yyjson_is_bool(bakVal)) {
            outManifest.doBackup = yyjson_get_bool(bakVal);
        }

        yyjson_val* filesArr = yyjson_obj_get(root, "files");
        if (filesArr && yyjson_is_arr(filesArr)) {
            size_t count = yyjson_arr_size(filesArr);
            outManifest.files.reserve(count);
            for (size_t i = 0; i < count; ++i) {
                yyjson_val* fVal = yyjson_arr_get(filesArr, i);
                if (!fVal || !yyjson_is_obj(fVal)) continue;

                ModFileInfo fi;
                yyjson_val* nVal = yyjson_obj_get(fVal, "name");
                if (nVal && yyjson_is_str(nVal)) fi.name = yyjson_get_str(nVal);

                yyjson_val* sVal = yyjson_obj_get(fVal, "size");
                if (sVal) fi.size = yyjson_get_uint(sVal);

                yyjson_val* csVal = yyjson_obj_get(fVal, "compressed_size");
                if (csVal) fi.compressedSize = yyjson_get_uint(csVal);

                yyjson_val* oVal = yyjson_obj_get(fVal, "offset");
                if (oVal) fi.offset = yyjson_get_uint(oVal);

                outManifest.files.push_back(fi);
            }
        }

        yyjson_doc_free(doc);
        return true;
    }

    static void PruneEmptyDirectories(const std::wstring& targetDir, const std::vector<std::wstring>& filePaths) {
        wchar_t canonicalBase[MAX_PATH * 4] = { 0 };
        if (!GetFullPathNameW(targetDir.c_str(), MAX_PATH * 4, canonicalBase, NULL)) return;
        size_t baseLen = wcslen(canonicalBase);
        if (baseLen > 3 && canonicalBase[baseLen - 1] == L'\\') {
            canonicalBase[baseLen - 1] = L'\0';
            baseLen--;
        }

        for (const auto& filePath : filePaths) {
            std::wstring currDir = GetParentDir(filePath);
            while (!currDir.empty()) {
                wchar_t canonicalCurr[MAX_PATH * 4] = { 0 };
                if (!GetFullPathNameW(currDir.c_str(), MAX_PATH * 4, canonicalCurr, NULL)) break;
                size_t currLen = wcslen(canonicalCurr);
                if (currLen <= baseLen) break;
                if (_wcsnicmp(canonicalCurr, canonicalBase, baseLen) != 0) break;
                if (canonicalCurr[baseLen] != L'\\') break;

                // Attempt to remove directory (only succeeds if empty)
                if (!RemoveDirectoryW(canonicalCurr)) {
                    break;
                }

                currDir = GetParentDir(canonicalCurr);
            }
        }
    }

    ExtractResult ExecuteInstall(const std::wstring& modExePath,
                                 const std::wstring& targetDir,
                                 ProgressCallback cb,
                                 void* userData,
                                 int doBackupOverride) {
        ExtractResult result;
        if (cb) cb(0, L"Reading mod package trailer...", userData);

        // 1. Parse Dual-Chunk trailer
        DualTrailer trailer;
        if (!ParseTrailer(modExePath, trailer)) {
            result.errorMessage = L"Corrupted or invalid mod executable trailer";
            return result;
        }

        // 2. Read and parse Header manifest
        if (cb) cb(5, L"Decrypting metadata manifest...", userData);
        ModManifest manifest;
        std::wstring manifestErr;
        if (!ReadAndParseManifest(modExePath, trailer, manifest, manifestErr)) {
            result.errorMessage = manifestErr;
            return result;
        }

        if (manifest.files.empty()) {
            result.errorMessage = L"Mod package manifest contains no files to install";
            return result;
        }

        // 3. Authenticate game installation & derive encryption key based on DRM level
        if (cb) cb(10, L"Authenticating game installation...", userData);
        CryptoKey bodyKey;
        std::string drmLevel = manifest.antiPiracyEnabled ? manifest.antiPiracyLevel : "disabled";
        if (drmLevel.empty()) drmLevel = "strict";

        if (drmLevel == "disabled") {
            if (!DeriveKey("", bodyKey)) {
                result.errorMessage = L"Failed to derive default key for payload";
                return result;
            }
        } else if (drmLevel == "universal") {
            // Universal (Steam/Epic/GOG): Crack indicators only + version-independent AppID/Pattern key
            std::wstring authReason;
            if (!VerifyCrackIndicatorsOnly(targetDir, &authReason)) {
                result.isAntiPiracyFailure = true;
                result.errorMessage = L"Pirated crack/emulator files detected";
                if (!authReason.empty()) result.errorMessage += L" [" + authReason + L"]";
                return result;
            }
            if (!DeriveAssetBoundKey(L"", manifest.steamAppId, manifest.steamPattern, bodyKey)) {
                result.isAntiPiracyFailure = true;
                result.errorMessage = L"Failed to derive Universal key for payload";
                return result;
            }
        } else if (drmLevel == "relaxed") {
            // Relaxed (Recommended): Crack indicators + Valve Authenticode + version-independent AppID/Pattern key
            // Survives Steam game updates/patches while still blocking pirated steam_api DLLs
            std::wstring authReason;
            if (!VerifyGameAuthenticode(targetDir, &authReason)) {
                result.isAntiPiracyFailure = true;
                result.errorMessage = L"Steam Authenticode signature verification failed: tampered, unsigned, or pirated Steamworks DLL detected";
                if (!authReason.empty()) result.errorMessage += L" [" + authReason + L"]";
                return result;
            }
            if (!DeriveAssetBoundKey(L"", manifest.steamAppId, manifest.steamPattern, bodyKey)) {
                result.isAntiPiracyFailure = true;
                result.errorMessage = L"Failed to derive Relaxed key for payload";
                return result;
            }
        } else {
            // Strict: Crack indicators + Valve Authenticode + exact 256-byte EXE Asset-Bound key
            std::wstring authReason;
            if (!VerifyGameAuthenticode(targetDir, &authReason)) {
                result.isAntiPiracyFailure = true;
                result.errorMessage = L"Steam Authenticode signature verification failed: tampered, unsigned, or pirated Steamworks DLL detected";
                if (!authReason.empty()) result.errorMessage += L" [" + authReason + L"]";
                return result;
            }

            if (!DeriveAssetBoundKey(targetDir, manifest.steamAppId, manifest.steamPattern, bodyKey)) {
                result.isAntiPiracyFailure = true;
                result.errorMessage = L"Failed to derive Asset-Bound key from target directory";
                return result;
            }
        }

        // 4. Read encrypted body chunk from disk
        if (cb) cb(15, L"Reading encrypted file payload...", userData);
        HANDLE hFile = CreateFileW(modExePath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) {
            result.errorMessage = L"Cannot open mod package file to read body payload";
            return result;
        }

        LARGE_INTEGER liOffset;
        liOffset.QuadPart = static_cast<LONGLONG>(trailer.bodyOffset);
        if (!SetFilePointerEx(hFile, liOffset, NULL, FILE_BEGIN)) {
            CloseHandle(hFile);
            result.errorMessage = L"Failed to seek to body payload in mod package";
            return result;
        }

        std::vector<uint8_t> encBody(static_cast<size_t>(trailer.bodySize));
        DWORD bytesRead = 0;
        if (!ReadFile(hFile, encBody.data(), static_cast<DWORD>(encBody.size()), &bytesRead, NULL) ||
            bytesRead != encBody.size()) {
            CloseHandle(hFile);
            result.errorMessage = L"Failed to read encrypted body chunk from disk";
            return result;
        }
        CloseHandle(hFile);

        // 5. Decrypt body chunk with Asset-Bound key
        if (cb) cb(25, L"Decrypting files...", userData);
        std::vector<uint8_t> bodyPayload;
        bool decryptOk = DecryptGCM(bodyKey, encBody.data(), encBody.size(), bodyPayload);
        SecureZeroMemory(encBody.data(), encBody.size());

        if (!decryptOk) {
            result.isAntiPiracyFailure = true;
            result.errorMessage = L"Asset-Bound authentication failed: target game executable mismatch or tampered package";
            return result;
        }

        // 6. Extract each file, handle non-destructive backup, and atomic write
        size_t totalFiles = manifest.files.size();
        for (size_t i = 0; i < totalFiles; ++i) {
            const auto& fi = manifest.files[i];

            // Validate destination path against Zip Slip / Path Traversal (SEC-01)
            std::wstring resolvedPath;
            if (!SafeResolvePath(targetDir, fi.name, resolvedPath)) {
                SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                result.errorMessage = L"SafeResolvePath security rejection: path traversal detected in '" + Utf8ToWide(fi.name) + L"'";
                return result;
            }

            // Ensure parent directory exists
            std::wstring parentDir = GetParentDir(resolvedPath);
            if (!EnsureDirectoryExists(parentDir)) {
                SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                result.errorMessage = L"Failed to create parent directory for '" + resolvedPath + L"'";
                return result;
            }

            // SEC-06: Safe Non-Destructive Backup (respects user's UI checkbox override if provided)
            const bool shouldBackup = (doBackupOverride >= 0) ? (doBackupOverride != 0) : manifest.doBackup;
            if (shouldBackup) {
                DWORD fileAttrs = GetFileAttributesW(resolvedPath.c_str());
                if (fileAttrs != INVALID_FILE_ATTRIBUTES && !(fileAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
                    std::wstring bakPath = resolvedPath + L".bak";
                    DWORD bakAttrs = GetFileAttributesW(bakPath.c_str());
                    if (bakAttrs == INVALID_FILE_ATTRIBUTES) {
                        // Original file exists and no .bak exists yet: create backup
                        CopyFileW(resolvedPath.c_str(), bakPath.c_str(), TRUE);
                    } else {
                        // CRITICAL SEC-06 INVARIANT: If .bak ALREADY exists, DO NOT OVERWRITE IT!
                    }
                }
            }

            // Verify payload bounds
            if (fi.offset + fi.compressedSize > bodyPayload.size()) {
                SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                result.errorMessage = L"Payload boundary overflow for file '" + Utf8ToWide(fi.name) + L"'";
                return result;
            }

            // Decompress frame via Zstd
            std::vector<uint8_t> decompressed(static_cast<size_t>(fi.size));
            if (fi.size > 0) {
                const uint8_t* framePtr = bodyPayload.data() + fi.offset;
                size_t actualDec = ZSTD_decompress(decompressed.data(), decompressed.size(),
                                                   framePtr, static_cast<size_t>(fi.compressedSize));
                if (ZSTD_isError(actualDec) || actualDec != fi.size) {
                    SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                    result.errorMessage = L"Zstd decompression failure on file '" + Utf8ToWide(fi.name) + L"'";
                    return result;
                }
            }

            // Atomic file write via .tmp and MoveFileExW
            if (!WriteFileAtomic(resolvedPath, decompressed.data(), decompressed.size())) {
                SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                result.errorMessage = L"Failed to atomically write target file '" + resolvedPath + L"'";
                return result;
            }

            result.filesInstalled++;

            int progressPercent = 30 + static_cast<int>(((i + 1) * 70) / totalFiles);
            std::wstring progressMsg = L"Installing: " + Utf8ToWide(fi.name);
            if (cb) cb(progressPercent, progressMsg.c_str(), userData);
        }

        // Fast RAM zeroization
        SecureZeroMemory(bodyPayload.data(), bodyPayload.size());

        if (cb) cb(100, L"Mod installation completed successfully", userData);
        result.success = true;
        return result;
    }

    ExtractResult ExecuteUninstall(const std::wstring& modExePath,
                                   const std::wstring& targetDir,
                                   ProgressCallback cb,
                                   void* userData) {
        ExtractResult result;
        if (cb) cb(0, L"Reading mod package trailer...", userData);

        DualTrailer trailer;
        if (!ParseTrailer(modExePath, trailer)) {
            result.errorMessage = L"Corrupted or invalid mod executable trailer";
            return result;
        }

        if (cb) cb(10, L"Reading manifest file list...", userData);
        ModManifest manifest;
        std::wstring manifestErr;
        if (!ReadAndParseManifest(modExePath, trailer, manifest, manifestErr)) {
            result.errorMessage = manifestErr;
            return result;
        }

        if (manifest.files.empty()) {
            result.errorMessage = L"Mod package manifest contains no files to uninstall";
            return result;
        }

        size_t totalFiles = manifest.files.size();
        std::vector<std::wstring> resolvedFilePaths;
        resolvedFilePaths.reserve(totalFiles);

        for (size_t i = 0; i < totalFiles; ++i) {
            const auto& fi = manifest.files[i];

            std::wstring resolvedPath;
            if (!SafeResolvePath(targetDir, fi.name, resolvedPath)) {
                continue;
            }
            resolvedFilePaths.push_back(resolvedPath);

            std::wstring bakPath = resolvedPath + L".bak";
            DWORD bakAttrs = GetFileAttributesW(bakPath.c_str());

            if (bakAttrs != INVALID_FILE_ATTRIBUTES && !(bakAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
                // Case 1: .bak backup exists -> restore vanilla file
                DeleteFileW(resolvedPath.c_str());
                if (MoveFileExW(bakPath.c_str(), resolvedPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
                    result.filesRestored++;
                }
            } else {
                // Case 2: No .bak backup -> this file was created solely by the mod, delete it
                DWORD fileAttrs = GetFileAttributesW(resolvedPath.c_str());
                if (fileAttrs != INVALID_FILE_ATTRIBUTES && !(fileAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
                    DeleteFileW(resolvedPath.c_str());
                }
            }

            int progressPercent = static_cast<int>(((i + 1) * 85) / totalFiles);
            std::wstring progressMsg = L"Reverting: " + Utf8ToWide(fi.name);
            if (cb) cb(progressPercent, progressMsg.c_str(), userData);
        }

        // Upward recursive directory pruning: clean up empty directories created by mod
        if (cb) cb(90, L"Pruning empty folders...", userData);
        PruneEmptyDirectories(targetDir, resolvedFilePaths);

        if (cb) cb(100, L"Mod uninstallation completed successfully", userData);
        result.success = true;
        return result;
    }

} // namespace ModPacker
