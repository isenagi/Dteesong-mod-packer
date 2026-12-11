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
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <limits>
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

    static const uint64_t MAX_MANIFEST_BYTES = 20ULL * 1024 * 1024;
    static const size_t MAX_MANIFEST_FILES = 50000;
    static const uint64_t MAX_SINGLE_FILE_SIZE = 2ULL * 1024 * 1024 * 1024;
    static const uint64_t MAX_TOTAL_EXTRACT_SIZE = 8ULL * 1024 * 1024 * 1024;
    static const uint64_t MAX_BODY_SIZE = 2ULL * 1024 * 1024 * 1024;
    static const wchar_t* INSTALL_RECORD_FILENAME = L".dteesong_install_record.json";

    static std::string NormalizeRelKey(const std::string& p) {
        std::string out = p;
        for (char& c : out) {
            if (c == '\\') c = '/';
            else c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
        }
        return out;
    }

    static bool VerifyFileReadableAndSize(const std::wstring& path, LONGLONG expectedSize) {
        DWORD attrs = GetFileAttributesW(path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) || (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            return false;
        }
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            return false;
        }
        LARGE_INTEGER sz;
        BOOL ok = GetFileSizeEx(h, &sz);
        CloseHandle(h);
        return ok && (expectedSize < 0 || sz.QuadPart == expectedSize);
    }

    static bool WriteInstallRecord(const std::wstring& targetDir,
                                   const std::vector<std::pair<std::string, std::string>>& entries) {
        yyjson_mut_doc* doc = yyjson_mut_doc_new(NULL);
        if (!doc) return false;
        yyjson_mut_val* root = yyjson_mut_obj(doc);
        yyjson_mut_doc_set_root(doc, root);
        yyjson_mut_val* filesObj = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_val(doc, root, "files", filesObj);

        for (const auto& kv : entries) {
            yyjson_mut_obj_add_strcpy(doc, filesObj, kv.first.c_str(), kv.second.c_str());
        }

        size_t jsonLen = 0;
        char* jsonStr = yyjson_mut_write(doc, 0, &jsonLen);
        bool ok = false;
        if (jsonStr && jsonLen > 0) {
            std::wstring recPath = targetDir;
            if (!recPath.empty() && recPath.back() != L'\\' && recPath.back() != L'/') recPath += L'\\';
            recPath += INSTALL_RECORD_FILENAME;
            // Write atomically via .tmp + MoveFileExW
            std::wstring tmpPath = recPath + L".tmp";
            HANDLE hFile = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, NULL);
            if (hFile != INVALID_HANDLE_VALUE) {
                DWORD written = 0;
                if (WriteFile(hFile, jsonStr, static_cast<DWORD>(jsonLen), &written, NULL) && written == jsonLen) {
                    FlushFileBuffers(hFile);
                    CloseHandle(hFile);
                    ok = (MoveFileExW(tmpPath.c_str(), recPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0);
                } else {
                    CloseHandle(hFile);
                    DeleteFileW(tmpPath.c_str());
                }
            }
            free(jsonStr);
        }
        yyjson_mut_doc_free(doc);
        return ok;
    }

    static bool ReadInstallRecord(const std::wstring& targetDir,
                                  std::unordered_map<std::string, std::string>& outMap) {
        outMap.clear();
        std::wstring recPath = targetDir;
        if (!recPath.empty() && recPath.back() != L'\\' && recPath.back() != L'/') recPath += L'\\';
        recPath += INSTALL_RECORD_FILENAME;

        DWORD attrs = GetFileAttributesW(recPath.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) || (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            return false;
        }
        HANDLE hFile = CreateFileW(recPath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER sz;
        if (!GetFileSizeEx(hFile, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 10LL * 1024 * 1024) {
            CloseHandle(hFile);
            return false;
        }
        std::string content(static_cast<size_t>(sz.QuadPart), 0);
        DWORD readBytes = 0;
        BOOL ok = ReadFile(hFile, &content[0], static_cast<DWORD>(sz.QuadPart), &readBytes, NULL);
        CloseHandle(hFile);
        if (!ok || readBytes != sz.QuadPart) return false;

        yyjson_doc* doc = yyjson_read(content.data(), content.size(), 0);
        if (!doc) return false;
        yyjson_val* root = yyjson_doc_get_root(doc);
        yyjson_val* filesObj = root ? yyjson_obj_get(root, "files") : NULL;
        if (filesObj && yyjson_is_obj(filesObj)) {
            yyjson_obj_iter iter = yyjson_obj_iter_with(filesObj);
            yyjson_val* k;
            while ((k = yyjson_obj_iter_next(&iter)) != NULL) {
                yyjson_val* v = yyjson_obj_iter_get_val(k);
                if (yyjson_is_str(k) && yyjson_is_str(v)) {
                    outMap[yyjson_get_str(k)] = yyjson_get_str(v);
                }
            }
        }
        yyjson_doc_free(doc);
        return !outMap.empty();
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
        if (uncompressedSize == ZSTD_CONTENTSIZE_ERROR) {
            outError = L"Corrupted Zstd manifest frame header";
            return false;
        }
        size_t decompressedCap = (uncompressedSize != ZSTD_CONTENTSIZE_UNKNOWN)
            ? static_cast<size_t>(uncompressedSize)
            : static_cast<size_t>(MAX_MANIFEST_BYTES);

        if (uncompressedSize != ZSTD_CONTENTSIZE_UNKNOWN && uncompressedSize > MAX_MANIFEST_BYTES) {
            outError = L"Manifest uncompressed size exceeds maximum bound (20MB)";
            return false;
        }

        std::vector<uint8_t> manifestBuf;
        try {
            manifestBuf.resize(decompressedCap);
        } catch (const std::bad_alloc&) {
            outError = L"Out of memory while allocating manifest buffer";
            return false;
        }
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
            if (count > MAX_MANIFEST_FILES) {
                yyjson_doc_free(doc);
                outError = L"Manifest file count exceeds maximum allowed limit";
                return false;
            }
            outManifest.files.reserve(count);
            std::unordered_set<std::string> seenPaths;
            uint64_t totalExtractSize = 0;

            for (size_t i = 0; i < count; ++i) {
                yyjson_val* fVal = yyjson_arr_get(filesArr, i);
                if (!fVal || !yyjson_is_obj(fVal)) continue;

                ModFileInfo fi;
                yyjson_val* nVal = yyjson_obj_get(fVal, "name");
                if (nVal && yyjson_is_str(nVal)) fi.name = yyjson_get_str(nVal);
                if (fi.name.empty()) {
                    yyjson_doc_free(doc);
                    outError = L"Manifest contains an entry with an empty file name";
                    return false;
                }

                std::string normKey = NormalizeRelKey(fi.name);
                if (!seenPaths.insert(normKey).second) {
                    yyjson_doc_free(doc);
                    outError = L"Manifest contains duplicate file path: '" + Utf8ToWide(fi.name) + L"'";
                    return false;
                }

                yyjson_val* sVal = yyjson_obj_get(fVal, "size");
                if (sVal && yyjson_is_uint(sVal)) fi.size = yyjson_get_uint(sVal);
                else if (sVal && yyjson_is_int(sVal) && yyjson_get_sint(sVal) >= 0) fi.size = static_cast<uint64_t>(yyjson_get_sint(sVal));
                else {
                    yyjson_doc_free(doc);
                    outError = L"Invalid file size in manifest for '" + Utf8ToWide(fi.name) + L"'";
                    return false;
                }

                if (fi.size > MAX_SINGLE_FILE_SIZE || fi.size > MAX_TOTAL_EXTRACT_SIZE - totalExtractSize) {
                    yyjson_doc_free(doc);
                    outError = L"Manifest file size exceeds maximum extraction limits";
                    return false;
                }
                totalExtractSize += fi.size;

                yyjson_val* csVal = yyjson_obj_get(fVal, "compressed_size");
                if (csVal && yyjson_is_uint(csVal)) fi.compressedSize = yyjson_get_uint(csVal);
                else if (csVal && yyjson_is_int(csVal) && yyjson_get_sint(csVal) >= 0) fi.compressedSize = static_cast<uint64_t>(yyjson_get_sint(csVal));
                else {
                    yyjson_doc_free(doc);
                    outError = L"Invalid compressed_size in manifest for '" + Utf8ToWide(fi.name) + L"'";
                    return false;
                }

                yyjson_val* oVal = yyjson_obj_get(fVal, "offset");
                if (oVal && yyjson_is_uint(oVal)) fi.offset = yyjson_get_uint(oVal);
                else if (oVal && yyjson_is_int(oVal) && yyjson_get_sint(oVal) >= 0) fi.offset = static_cast<uint64_t>(yyjson_get_sint(oVal));
                else {
                    yyjson_doc_free(doc);
                    outError = L"Invalid offset in manifest for '" + Utf8ToWide(fi.name) + L"'";
                    return false;
                }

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

                // Never follow or remove a Junction / Symbolic Link during directory pruning
                DWORD dirAttrs = GetFileAttributesW(canonicalCurr);
                if (dirAttrs == INVALID_FILE_ATTRIBUTES || (dirAttrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    break;
                }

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
        if (trailer.bodySize > MAX_BODY_SIZE || trailer.bodySize > static_cast<uint64_t>((std::numeric_limits<size_t>::max)())) {
            result.errorMessage = L"Encrypted payload size exceeds maximum allowed limit (2GB)";
            return result;
        }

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

        std::vector<uint8_t> encBody;
        try {
            encBody.resize(static_cast<size_t>(trailer.bodySize));
        } catch (const std::bad_alloc&) {
            CloseHandle(hFile);
            result.errorMessage = L"Out of memory while allocating encrypted payload buffer";
            return result;
        }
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

        // 6. Extract each file, verify non-destructive backup before overwrite, and atomic write
        const size_t totalFiles = manifest.files.size();
        const uint64_t payloadSize = static_cast<uint64_t>(bodyPayload.size());
        const bool shouldBackup = (doBackupOverride >= 0) ? (doBackupOverride != 0) : manifest.doBackup;
        std::vector<std::pair<std::string, std::string>> installRecordEntries;
        installRecordEntries.reserve(totalFiles);

        for (size_t i = 0; i < totalFiles; ++i) {
            const auto& fi = manifest.files[i];

            // Validate destination path against Zip Slip / Path Traversal / Junction Escape (SEC-01)
            std::wstring resolvedPath;
            if (!SafeResolvePath(targetDir, fi.name, resolvedPath)) {
                SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                result.errorMessage = L"SafeResolvePath security rejection: unsafe path or symlink detected in '" + Utf8ToWide(fi.name) + L"'";
                return result;
            }

            // Integer-overflow-safe payload bounds check (SEC-P0)
            if (fi.offset > payloadSize || fi.compressedSize > payloadSize - fi.offset ||
                fi.compressedSize > static_cast<uint64_t>((std::numeric_limits<size_t>::max)()) ||
                fi.size > MAX_SINGLE_FILE_SIZE ||
                fi.size > static_cast<uint64_t>((std::numeric_limits<size_t>::max)())) {
                SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                result.errorMessage = L"Payload boundary overflow or invalid size for file '" + Utf8ToWide(fi.name) + L"'";
                return result;
            }

            // Validate Zstd frame content size BEFORE allocating decompression buffer
            std::vector<uint8_t> decompressed;
            if (fi.size > 0) {
                const uint8_t* framePtr = bodyPayload.data() + static_cast<size_t>(fi.offset);
                unsigned long long frameContentSz = ZSTD_getFrameContentSize(framePtr, static_cast<size_t>(fi.compressedSize));
                if (frameContentSz == ZSTD_CONTENTSIZE_ERROR ||
                    (frameContentSz != ZSTD_CONTENTSIZE_UNKNOWN && frameContentSz != fi.size)) {
                    SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                    result.errorMessage = L"Zstd frame size mismatch on file '" + Utf8ToWide(fi.name) + L"'";
                    return result;
                }
                try {
                    decompressed.resize(static_cast<size_t>(fi.size));
                } catch (const std::bad_alloc&) {
                    SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                    result.errorMessage = L"Out of memory while decompressing '" + Utf8ToWide(fi.name) + L"'";
                    return result;
                }
                size_t actualDec = ZSTD_decompress(decompressed.data(), decompressed.size(),
                                                   framePtr, static_cast<size_t>(fi.compressedSize));
                if (ZSTD_isError(actualDec) || actualDec != fi.size) {
                    SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                    result.errorMessage = L"Zstd decompression failure on file '" + Utf8ToWide(fi.name) + L"'";
                    return result;
                }
            }

            // Ensure parent directory exists
            std::wstring parentDir = GetParentDir(resolvedPath);
            if (!EnsureDirectoryExists(parentDir)) {
                SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                result.errorMessage = L"Failed to create parent directory for '" + resolvedPath + L"'";
                return result;
            }

            // Re-verify SafeResolvePath after creating parent dirs to guard against TOCTOU/junctions
            std::wstring reVerifiedPath;
            if (!SafeResolvePath(targetDir, fi.name, reVerifiedPath)) {
                SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                result.errorMessage = L"SafeResolvePath security rejection after directory creation for '" + Utf8ToWide(fi.name) + L"'";
                return result;
            }
            resolvedPath = reVerifiedPath;

            // SEC-06 + P0 Fix: Verify backup creation & integrity BEFORE overwriting original file
            DWORD fileAttrs = GetFileAttributesW(resolvedPath.c_str());
            bool targetExists = (fileAttrs != INVALID_FILE_ATTRIBUTES && !(fileAttrs & FILE_ATTRIBUTE_DIRECTORY));
            std::string recordStatus = "created_by_mod";

            if (targetExists) {
                if (fileAttrs & FILE_ATTRIBUTE_REPARSE_POINT) {
                    SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                    result.errorMessage = L"Refusing to overwrite reparse point / symlink at '" + resolvedPath + L"'";
                    return result;
                }

                if (shouldBackup) {
                    std::wstring bakPath = resolvedPath + L".bak";
                    DWORD bakAttrs = GetFileAttributesW(bakPath.c_str());
                    if (bakAttrs == INVALID_FILE_ATTRIBUTES) {
                        // Get original file size for post-copy verification
                        LARGE_INTEGER origSize = { 0 };
                        HANDLE hOrig = CreateFileW(resolvedPath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                        if (hOrig == INVALID_HANDLE_VALUE || !GetFileSizeEx(hOrig, &origSize)) {
                            if (hOrig != INVALID_HANDLE_VALUE) CloseHandle(hOrig);
                            SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                            result.errorMessage = L"Cannot read original file for backup: '" + resolvedPath + L"'";
                            return result;
                        }
                        CloseHandle(hOrig);

                        if (!CopyFileW(resolvedPath.c_str(), bakPath.c_str(), TRUE)) {
                            SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                            result.errorMessage = L"Backup failed before overwriting original file: '" + bakPath + L"'";
                            return result;
                        }
                        if (!VerifyFileReadableAndSize(bakPath, origSize.QuadPart)) {
                            DeleteFileW(bakPath.c_str());
                            SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                            result.errorMessage = L"Backup verification failed (size or readability mismatch): '" + bakPath + L"'";
                            return result;
                        }
                    } else {
                        // CRITICAL SEC-06 INVARIANT: If .bak ALREADY exists, verify it's a valid regular file and DO NOT OVERWRITE IT!
                        if ((bakAttrs & FILE_ATTRIBUTE_DIRECTORY) || (bakAttrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
                            SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                            result.errorMessage = L"Existing .bak path is invalid (directory or reparse point): '" + bakPath + L"'";
                            return result;
                        }
                    }
                    recordStatus = "replaced_with_backup";
                } else {
                    recordStatus = "backup_skipped_by_user";
                }
            }

            // Atomic file write via .tmp and MoveFileExW
            if (!WriteFileAtomic(resolvedPath, decompressed.data(), decompressed.size())) {
                SecureZeroMemory(bodyPayload.data(), bodyPayload.size());
                result.errorMessage = L"Failed to atomically write target file '" + resolvedPath + L"'";
                return result;
            }

            installRecordEntries.push_back({ NormalizeRelKey(fi.name), recordStatus });
            result.filesInstalled++;

            int progressPercent = 30 + static_cast<int>(((i + 1) * 70) / totalFiles);
            std::wstring progressMsg = L"Installing: " + Utf8ToWide(fi.name);
            if (cb) cb(progressPercent, progressMsg.c_str(), userData);
        }

        // Persist installation record so uninstall knows whether each file was created or replaced
        WriteInstallRecord(targetDir, installRecordEntries);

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

        std::unordered_map<std::string, std::string> installRecord;
        bool hasInstallRecord = ReadInstallRecord(targetDir, installRecord);
        int failedOps = 0;

        for (size_t i = 0; i < totalFiles; ++i) {
            const auto& fi = manifest.files[i];

            std::wstring resolvedPath;
            if (!SafeResolvePath(targetDir, fi.name, resolvedPath)) {
                continue;
            }
            resolvedFilePaths.push_back(resolvedPath);

            std::wstring bakPath = resolvedPath + L".bak";
            DWORD bakAttrs = GetFileAttributesW(bakPath.c_str());

            if (bakAttrs != INVALID_FILE_ATTRIBUTES) {
                // Case 1: .bak backup exists -> verify it's a regular file, then atomically replace WITHOUT deleting target first!
                if ((bakAttrs & FILE_ATTRIBUTE_DIRECTORY) || (bakAttrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    failedOps++;
                } else if (!VerifyFileReadableAndSize(bakPath, -1)) {
                    failedOps++;
                } else if (MoveFileExW(bakPath.c_str(), resolvedPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                    result.filesRestored++;
                } else {
                    failedOps++;
                }
            } else {
                // Case 2: No .bak backup -> consult installation record before deleting
                bool safeToDelete = true;
                if (hasInstallRecord) {
                    auto it = installRecord.find(NormalizeRelKey(fi.name));
                    if (it != installRecord.end() && it->second != "created_by_mod") {
                        // File replaced an existing file without backup (backup_skipped_by_user) or missing backup:
                        // Do NOT delete user's game file!
                        safeToDelete = false;
                    }
                }
                if (safeToDelete) {
                    DWORD fileAttrs = GetFileAttributesW(resolvedPath.c_str());
                    if (fileAttrs != INVALID_FILE_ATTRIBUTES &&
                        !(fileAttrs & FILE_ATTRIBUTE_DIRECTORY) &&
                        !(fileAttrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
                        if (!DeleteFileW(resolvedPath.c_str())) {
                            failedOps++;
                        }
                    }
                }
            }

            int progressPercent = static_cast<int>(((i + 1) * 85) / totalFiles);
            std::wstring progressMsg = L"Reverting: " + Utf8ToWide(fi.name);
            if (cb) cb(progressPercent, progressMsg.c_str(), userData);
        }

        // Upward recursive directory pruning: clean up empty directories created by mod
        if (cb) cb(90, L"Pruning empty folders...", userData);
        PruneEmptyDirectories(targetDir, resolvedFilePaths);

        if (failedOps > 0) {
            result.errorMessage = L"Uninstallation completed with " + std::to_wstring(failedOps) + L" failed restore/delete operations; backup files were preserved.";
            result.success = false;
            return result;
        }

        if (hasInstallRecord) {
            std::wstring recPath = targetDir;
            if (!recPath.empty() && recPath.back() != L'\\' && recPath.back() != L'/') recPath += L'\\';
            recPath += INSTALL_RECORD_FILENAME;
            DeleteFileW(recPath.c_str());
        }

        if (cb) cb(100, L"Mod uninstallation completed successfully", userData);
        result.success = true;
        return result;
    }

} // namespace ModPacker
