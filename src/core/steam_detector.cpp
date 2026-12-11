#include "steam_detector.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace ModPacker {

    static std::wstring NormalizePath(const std::wstring& path) {
        if (path.empty()) return L"";
        std::wstring norm = path;
        for (wchar_t& ch : norm) {
            if (ch == L'/') ch = L'\\';
        }
        while (norm.length() > 3 && norm.back() == L'\\') {
            norm.pop_back();
        }
        return norm;
    }

    static std::string UnescapeVdfString(const std::string& input) {
        std::string out;
        out.reserve(input.size());
        for (size_t i = 0; i < input.size(); ++i) {
            if (input[i] == '\\' && i + 1 < input.size()) {
                if (input[i + 1] == '\\' || input[i + 1] == '"') {
                    out += input[i + 1];
                    ++i;
                    continue;
                }
            }
            out += input[i];
        }
        return out;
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

    static bool DirectoryExists(const std::wstring& path) {
        DWORD attrs = GetFileAttributesW(path.c_str());
        return (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY));
    }

    static bool FileExists(const std::wstring& path) {
        DWORD attrs = GetFileAttributesW(path.c_str());
        return (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY));
    }

    static std::wstring ReadRegistryString(HKEY hRoot, const wchar_t* subKey, const wchar_t* valueName) {
        HKEY hKey = NULL;
        if (RegOpenKeyExW(hRoot, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
            if (RegOpenKeyExW(hRoot, subKey, 0, KEY_READ | KEY_WOW64_32KEY, &hKey) != ERROR_SUCCESS) {
                return L"";
            }
        }

        wchar_t buffer[1024] = { 0 };
        DWORD bufferSize = sizeof(buffer);
        DWORD type = 0;
        LONG res = RegQueryValueExW(hKey, valueName, NULL, &type, reinterpret_cast<LPBYTE>(buffer), &bufferSize);
        RegCloseKey(hKey);

        if (res == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
            return buffer;
        }
        return L"";
    }

    std::wstring GetSteamInstallPathFromRegistry() {
        struct RegLookup {
            HKEY root;
            const wchar_t* subKey;
            const wchar_t* valName;
        };

        const RegLookup lookups[] = {
            { HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath" },
            { HKEY_LOCAL_MACHINE, L"Software\\Valve\\Steam", L"InstallPath" },
            { HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Valve\\Steam", L"InstallPath" },
            { HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamExe" },
            { HKEY_LOCAL_MACHINE, L"Software\\Valve\\Steam", L"SteamExe" }
        };

        for (const auto& item : lookups) {
            std::wstring raw = ReadRegistryString(item.root, item.subKey, item.valName);
            if (!raw.empty()) {
                std::wstring norm = NormalizePath(raw);
                if (FileExists(norm)) {
                    // If SteamExe was read, strip the exe filename
                    size_t slash = norm.find_last_of(L'\\');
                    if (slash != std::wstring::npos) {
                        norm = norm.substr(0, slash);
                    }
                }
                if (DirectoryExists(norm)) {
                    return norm;
                }
            }
        }
        return L"";
    }

    std::vector<std::wstring> GetStandardSteamPaths() {
        std::vector<std::wstring> paths;
        DWORD drivesMask = GetLogicalDrives();

        const wchar_t* subDirs[] = {
            L"SteamLibrary",
            L"Steam",
            L"Program Files (x86)\\Steam",
            L"Program Files\\Steam",
            L"Games\\SteamLibrary",
            L"Games\\Steam"
        };

        for (int i = 0; i < 26; ++i) {
            if (drivesMask & (1 << i)) {
                wchar_t drivePrefix[4] = { static_cast<wchar_t>(L'A' + i), L':', L'\\', L'\0' };
                for (const wchar_t* sub : subDirs) {
                    std::wstring candidate = std::wstring(drivePrefix) + sub;
                    if (DirectoryExists(candidate)) {
                        paths.push_back(NormalizePath(candidate));
                    }
                }
            }
        }
        return paths;
    }

    std::vector<SteamLibraryFolder> ParseLibraryFoldersVDF(const std::wstring& vdfPath) {
        std::vector<SteamLibraryFolder> result;
        std::ifstream file(vdfPath, std::ios::binary);
        if (!file.is_open()) return result;

        std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        file.close();

        // 1. Search for modern format: "path" "..."
        size_t pos = 0;
        while ((pos = content.find("\"path\"", pos)) != std::string::npos) {
            pos += 6;
            // Find opening quote of value
            size_t valOpen = content.find('"', pos);
            if (valOpen == std::string::npos) break;
            size_t valClose = content.find('"', valOpen + 1);
            if (valClose == std::string::npos) break;

            std::string rawVal = content.substr(valOpen + 1, valClose - valOpen - 1);
            std::string cleanVal = UnescapeVdfString(rawVal);
            std::wstring widePath = NormalizePath(Utf8ToWide(cleanVal));

            if (!widePath.empty()) {
                SteamLibraryFolder folder;
                folder.path = widePath;

                // Check for "apps" section inside the current library block
                size_t nextLibPos = content.find("\"path\"", valClose);
                size_t appsPos = content.find("\"apps\"", valClose);
                if (appsPos != std::string::npos && (nextLibPos == std::string::npos || appsPos < nextLibPos)) {
                    size_t openBrace = content.find('{', appsPos);
                    size_t closeBrace = content.find('}', openBrace);
                    if (openBrace != std::string::npos && closeBrace != std::string::npos) {
                        std::string appsBlock = content.substr(openBrace, closeBrace - openBrace);
                        size_t aPos = 0;
                        while ((aPos = appsBlock.find('"', aPos)) != std::string::npos) {
                            size_t aEnd = appsBlock.find('"', aPos + 1);
                            if (aEnd == std::string::npos) break;
                            std::string token = appsBlock.substr(aPos + 1, aEnd - aPos - 1);
                            if (!token.empty() && isdigit(static_cast<unsigned char>(token[0]))) {
                                folder.appIds.push_back(token);
                            }
                            // Skip the corresponding value token
                            size_t valStart = appsBlock.find('"', aEnd + 1);
                            if (valStart == std::string::npos) break;
                            size_t valEnd = appsBlock.find('"', valStart + 1);
                            if (valEnd == std::string::npos) break;
                            aPos = valEnd + 1;
                        }
                    }
                }
                result.push_back(folder);
            }
            pos = valClose + 1;
        }

        // 2. Search for legacy format: "1" "D:\\SteamLibrary", "2" "E:\\SteamLibrary"
        pos = 0;
        while ((pos = content.find('"', pos)) != std::string::npos) {
            size_t keyEnd = content.find('"', pos + 1);
            if (keyEnd == std::string::npos) break;
            std::string key = content.substr(pos + 1, keyEnd - pos - 1);

            // If key is purely numeric
            bool isNumeric = !key.empty() && std::all_of(key.begin(), key.end(), ::isdigit);
            if (isNumeric) {
                // Find value
                size_t valStart = content.find('"', keyEnd + 1);
                if (valStart != std::string::npos && valStart < keyEnd + 20) {
                    size_t valEnd = content.find('"', valStart + 1);
                    if (valEnd != std::string::npos) {
                        std::string val = content.substr(valStart + 1, valEnd - valStart - 1);
                        if (val.find(":\\") != std::string::npos || val.find(":/") != std::string::npos ||
                            val.find(":\\\\") != std::string::npos) {
                            std::string cleanVal = UnescapeVdfString(val);
                            std::wstring widePath = NormalizePath(Utf8ToWide(cleanVal));
                            if (!widePath.empty()) {
                                bool alreadyPresent = false;
                                for (const auto& item : result) {
                                    if (_wcsicmp(item.path.c_str(), widePath.c_str()) == 0) {
                                        alreadyPresent = true;
                                        break;
                                    }
                                }
                                if (!alreadyPresent) {
                                    SteamLibraryFolder folder;
                                    folder.path = widePath;
                                    result.push_back(folder);
                                }
                            }
                        }
                    }
                }
            }
            pos = keyEnd + 1;
        }

        return result;
    }

    bool ParseAppManifest(const std::wstring& acfPath, std::string& outAppId, std::wstring& outInstallDir) {
        outAppId.clear();
        outInstallDir.clear();

        HANDLE hFile = CreateFileW(acfPath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return false;

        LARGE_INTEGER liSize;
        if (!GetFileSizeEx(hFile, &liSize) || liSize.QuadPart < 40 || liSize.QuadPart > (10LL * 1024 * 1024)) {
            CloseHandle(hFile);
            return false;
        }

        std::string content(static_cast<size_t>(liSize.QuadPart), 0);
        DWORD bytesRead = 0;
        if (!ReadFile(hFile, &content[0], static_cast<DWORD>(liSize.QuadPart), &bytesRead, NULL) || bytesRead != liSize.QuadPart) {
            CloseHandle(hFile);
            return false;
        }
        CloseHandle(hFile);

        // Extract "appid"
        size_t appidPos = content.find("\"appid\"");
        if (appidPos != std::string::npos) {
            size_t valStart = content.find('"', appidPos + 7);
            if (valStart != std::string::npos) {
                size_t valEnd = content.find('"', valStart + 1);
                if (valEnd != std::string::npos) {
                    outAppId = content.substr(valStart + 1, valEnd - valStart - 1);
                }
            }
        }

        // Extract "installdir"
        size_t installPos = content.find("\"installdir\"");
        if (installPos != std::string::npos) {
            size_t valStart = content.find('"', installPos + 12);
            if (valStart != std::string::npos) {
                size_t valEnd = content.find('"', valStart + 1);
                if (valEnd != std::string::npos) {
                    std::string rawDir = content.substr(valStart + 1, valEnd - valStart - 1);
                    std::string cleanDir = UnescapeVdfString(rawDir);
                    outInstallDir = Utf8ToWide(cleanDir);
                }
            }
        }

        return (!outAppId.empty() || !outInstallDir.empty());
    }

    std::vector<std::wstring> GetAllSteamLibraryFolders() {
        std::vector<std::wstring> candidates;

        // 1. Primary registry path
        std::wstring regPath = GetSteamInstallPathFromRegistry();
        if (!regPath.empty()) {
            candidates.push_back(regPath);
        }

        // 2. Standard drive paths
        std::vector<std::wstring> standardPaths = GetStandardSteamPaths();
        for (const auto& sp : standardPaths) {
            candidates.push_back(sp);
        }

        // 3. Inspect libraryfolders.vdf in each candidate
        std::vector<std::wstring> discovered;
        for (const auto& cand : candidates) {
            discovered.push_back(cand);
            std::wstring vdfPath = cand + L"\\steamapps\\libraryfolders.vdf";
            if (FileExists(vdfPath)) {
                auto vdfLibs = ParseLibraryFoldersVDF(vdfPath);
                for (const auto& lib : vdfLibs) {
                    discovered.push_back(lib.path);
                }
            }
        }

        // 4. Deduplicate and verify directory existence
        std::vector<std::wstring> uniqueLibs;
        for (const auto& lib : discovered) {
            std::wstring norm = NormalizePath(lib);
            if (DirectoryExists(norm)) {
                bool exists = false;
                for (const auto& u : uniqueLibs) {
                    if (_wcsicmp(u.c_str(), norm.c_str()) == 0) {
                        exists = true;
                        break;
                    }
                }
                if (!exists) {
                    uniqueLibs.push_back(norm);
                }
            }
        }

        return uniqueLibs;
    }

    bool DetectGameInstallDir(const std::string& appId, const std::string& installDirName, std::wstring& outPath) {
        outPath.clear();
        std::vector<std::wstring> libraries = GetAllSteamLibraryFolders();
        std::wstring wideInstallDirName = Utf8ToWide(installDirName);

        // 1. Direct ACF Manifest resolution
        if (!appId.empty()) {
            std::wstring wideAppId = Utf8ToWide(appId);
            for (const auto& lib : libraries) {
                std::wstring acfPath = lib + L"\\steamapps\\appmanifest_" + wideAppId + L".acf";
                if (FileExists(acfPath)) {
                    std::string parsedAppId;
                    std::wstring parsedInstallDir;
                    if (ParseAppManifest(acfPath, parsedAppId, parsedInstallDir)) {
                        if (parsedAppId == appId && !parsedInstallDir.empty()) {
                            std::wstring gamePath = lib + L"\\steamapps\\common\\" + parsedInstallDir;
                            if (DirectoryExists(gamePath)) {
                                outPath = NormalizePath(gamePath);
                                return true;
                            }
                        }
                    }
                }
            }
        }

        // 2. Direct folder name search across libraries
        if (!wideInstallDirName.empty()) {
            for (const auto& lib : libraries) {
                // Try <lib>\steamapps\common\<name>
                std::wstring p1 = lib + L"\\steamapps\\common\\" + wideInstallDirName;
                if (DirectoryExists(p1)) {
                    outPath = NormalizePath(p1);
                    return true;
                }

                // Try <lib>\common\<name> (in case lib is already steamapps)
                std::wstring p2 = lib + L"\\common\\" + wideInstallDirName;
                if (DirectoryExists(p2)) {
                    outPath = NormalizePath(p2);
                    return true;
                }

                // Try <lib>\<name>
                std::wstring p3 = lib + L"\\" + wideInstallDirName;
                if (DirectoryExists(p3)) {
                    outPath = NormalizePath(p3);
                    return true;
                }
            }
        }

        return false;
    }

} // namespace ModPacker
