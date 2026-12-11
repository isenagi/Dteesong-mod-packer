#pragma once

#include <string>
#include <vector>

namespace ModPacker {

    struct SteamLibraryFolder {
        std::wstring path;
        std::vector<std::string> appIds;
    };

    // Scans Windows Registry (HKCU and HKLM) for the primary Steam installation root
    std::wstring GetSteamInstallPathFromRegistry();

    // Enumerates standard fallback Steam library paths across all system drives
    std::vector<std::wstring> GetStandardSteamPaths();

    // Parses a libraryfolders.vdf file to extract all library paths and mapped AppIDs
    std::vector<SteamLibraryFolder> ParseLibraryFoldersVDF(const std::wstring& vdfPath);

    // Parses an appmanifest_<appid>.acf file, extracting appid and installdir
    bool ParseAppManifest(const std::wstring& acfPath, std::string& outAppId, std::wstring& outInstallDir);

    // Resolves all unique Steam library folder paths across Registry, VDF files, and standard drive locations
    std::vector<std::wstring> GetAllSteamLibraryFolders();

    // Detects game installation directory for a given AppID and/or install directory name.
    // Checks ACF manifests and common directory patterns across all detected Steam libraries.
    // Returns true and populates outPath if a matching directory is found on disk.
    bool DetectGameInstallDir(const std::string& appId, const std::string& installDirName, std::wstring& outPath);

} // namespace ModPacker
