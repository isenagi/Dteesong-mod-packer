#define WIN32_LEAN_AND_MEAN
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <algorithm>

#include "../src/core/steam_detector.h"
#include "../src/core/authenticode.h"
#include "../src/core/extractor_engine.h"
#include "../src/core/safe_path.h"
#include "../src/core/trailer.h"
#include "../src/core/crypto_cng.h"

using namespace ModPacker;

static int g_passCount = 0;
static int g_failCount = 0;

#define TEST_ASSERT(cond, msg) \
    do { \
        if (!(cond)) { \
            std::cerr << "  [FAIL] Line " << __LINE__ << ": " << msg << std::endl; \
            g_failCount++; \
            return; \
        } \
    } while (0)

static std::string ReadTextFile(const std::wstring& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return "";
    std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    return content;
}

static bool WriteTextFile(const std::wstring& path, const std::string& content) {
    std::ofstream ofs(path, std::ios::binary);
    if (!ofs) return false;
    ofs.write(content.data(), content.size());
    return ofs.good();
}

static bool DeleteDirectoryRecursive(const std::wstring& dir) {
    std::wstring search = dir + L"\\*";
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(search.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return false;

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            DeleteDirectoryRecursive(full);
        } else {
            DeleteFileW(full.c_str());
        }
    } while (FindNextFileW(h, &fd));

    FindClose(h);
    return RemoveDirectoryW(dir.c_str()) != 0;
}

static std::wstring GetTestTempDir() {
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring dir = std::wstring(tempPath) + L"m2_test_sandbox_" + std::to_wstring(GetTickCount64());
    CreateDirectoryW(dir.c_str(), NULL);
    return dir;
}

// -----------------------------------------------------------------------------
// 1. Steam Detector Tests
// -----------------------------------------------------------------------------
void Test_SteamDetector_RegistryAndStandardPaths() {
    std::cout << "[*] Running Test_SteamDetector_RegistryAndStandardPaths..." << std::endl;

    std::wstring regPath = GetSteamInstallPathFromRegistry();
    std::cout << "    [i] Detected Registry Steam Path: ";
    std::wcout << (regPath.empty() ? L"(Not found / None)" : regPath) << std::endl;

    auto allLibs = GetAllSteamLibraryFolders();
    std::cout << "    [i] Total Steam Libraries Found: " << allLibs.size() << std::endl;
    for (const auto& lib : allLibs) {
        std::wcout << L"        -> " << lib << std::endl;
    }

    // On Windows development host, registry or library should be detected
    TEST_ASSERT(!allLibs.empty(), "Expected at least one Steam library detected on system");
    std::cout << "    [+] Steam Detector Registry and Library scanning passed." << std::endl;
    g_passCount++;
}

void Test_SteamDetector_VDF_And_ACF_Parsing() {
    std::cout << "[*] Running Test_SteamDetector_VDF_And_ACF_Parsing..." << std::endl;

    std::wstring tempDir = GetTestTempDir();

    // 1. Test VDF Parser
    std::wstring vdfPath = tempDir + L"\\libraryfolders.vdf";
    std::string vdfContent =
        "\"libraryfolders\"\n"
        "{\n"
        "    \"0\"\n"
        "    {\n"
        "        \"path\" \"C:\\\\MockSteamRoot\"\n"
        "        \"apps\"\n"
        "        {\n"
        "            \"228980\" \"1024\"\n"
        "            \"480\" \"2048\"\n"
        "        }\n"
        "    }\n"
        "    \"1\"\n"
        "    {\n"
        "        \"path\" \"D:\\\\Secondary\\\\SteamLibrary\"\n"
        "    }\n"
        "    \"2\" \"E:\\\\LegacySteam\"\n"
        "}\n";

    TEST_ASSERT(WriteTextFile(vdfPath, vdfContent), "Failed to write mock VDF");

    auto folders = ParseLibraryFoldersVDF(vdfPath);
    TEST_ASSERT(folders.size() == 3, "Expected 3 libraries from mock VDF");
    TEST_ASSERT(folders[0].path == L"C:\\MockSteamRoot", "Mismatch in folder[0] path");
    TEST_ASSERT(folders[0].appIds.size() == 2, "Mismatch in folder[0] appIds count");
    TEST_ASSERT(folders[0].appIds[0] == "228980", "Mismatch in appIds[0]");
    TEST_ASSERT(folders[0].appIds[1] == "480", "Mismatch in appIds[1]");
    TEST_ASSERT(folders[1].path == L"D:\\Secondary\\SteamLibrary", "Mismatch in folder[1] path");
    TEST_ASSERT(folders[2].path == L"E:\\LegacySteam", "Mismatch in folder[2] path");

    // 2. Test ACF Manifest Parser
    std::wstring acfPath = tempDir + L"\\appmanifest_480.acf";
    std::string acfContent =
        "\"AppState\"\n"
        "{\n"
        "    \"appid\" \"480\"\n"
        "    \"name\" \"Spacewar\"\n"
        "    \"installdir\" \"Spacewar Game Dir\"\n"
        "    \"buildid\" \"1234567\"\n"
        "}\n";

    TEST_ASSERT(WriteTextFile(acfPath, acfContent), "Failed to write mock ACF");

    std::string parsedAppId;
    std::wstring parsedInstallDir;
    bool acfOk = ParseAppManifest(acfPath, parsedAppId, parsedInstallDir);
    TEST_ASSERT(acfOk, "ParseAppManifest failed on valid mock ACF");
    TEST_ASSERT(parsedAppId == "480", "AppID mismatch in ACF parser");
    TEST_ASSERT(parsedInstallDir == L"Spacewar Game Dir", "installdir mismatch in ACF parser");

    // 3. Test ACF with size < 40 bytes rejection
    std::wstring smallAcfPath = tempDir + L"\\appmanifest_small.acf";
    WriteTextFile(smallAcfPath, "\"AppState\" {}");
    std::string dummyId;
    std::wstring dummyDir;
    TEST_ASSERT(!ParseAppManifest(smallAcfPath, dummyId, dummyDir), "Expected rejection for ACF < 40 bytes");

    DeleteDirectoryRecursive(tempDir);
    std::cout << "    [+] VDF and ACF parsing verified 100%." << std::endl;
    g_passCount++;
}

void Test_SteamDetector_MockInstallDirDetection() {
    std::cout << "[*] Running Test_SteamDetector_MockInstallDirDetection..." << std::endl;

    // Use current Steam library from host to test DetectGameInstallDir
    // AppID 228980 is "Steamworks Common Redistributables" installed on almost every Steam PC
    std::wstring detected;
    bool found = DetectGameInstallDir("228980", "Steamworks Shared", detected);
    std::cout << "    [i] Detection test for AppID 228980: " << (found ? "Found" : "Not Found");
    if (found) {
        std::wcout << L" at: " << detected;
    }
    std::cout << std::endl;

    // Also test negative case
    std::wstring nonExistent;
    bool foundFake = DetectGameInstallDir("999999999", "Definitely_Not_A_Real_Game_Dir_XYZ", nonExistent);
    TEST_ASSERT(!foundFake, "Fake AppID should not be detected");

    std::cout << "    [+] Steam Game Install Directory detection verified." << std::endl;
    g_passCount++;
}

// -----------------------------------------------------------------------------
// 2. Authenticode Signature Verification Tests
// -----------------------------------------------------------------------------
void Test_Authenticode_Verification() {
    std::cout << "[*] Running Test_Authenticode_Verification..." << std::endl;

    // 1. Valid signature check on genuine Windows system binaries
    const wchar_t* systemDlls[] = {
        L"C:\\Windows\\System32\\kernel32.dll",
        L"C:\\Windows\\System32\\ntdll.dll",
        L"C:\\Windows\\System32\\user32.dll"
    };

    bool verifiedAtLeastOneSystemDll = false;
    for (const wchar_t* sysDll : systemDlls) {
        if (GetFileAttributesW(sysDll) != INVALID_FILE_ATTRIBUTES) {
            bool valid = VerifyAuthenticodeSignature(sysDll, false);
            TEST_ASSERT(valid, "Expected valid signature on system DLL");
            verifiedAtLeastOneSystemDll = true;
            break;
        }
    }
    TEST_ASSERT(verifiedAtLeastOneSystemDll, "Failed to locate any standard Windows system DLL for Authenticode check");

    // 2. Unsigned / Non-existent file check
    std::wstring tempDir = GetTestTempDir();
    std::wstring unsignedPath = tempDir + L"\\unsigned_dummy.dll";
    WriteTextFile(unsignedPath, "This is plain unsigned text data masquerading as a DLL.");
    TEST_ASSERT(!VerifyAuthenticodeSignature(unsignedPath, false), "Unsigned file must return false");
    TEST_ASSERT(!VerifyAuthenticodeSignature(tempDir + L"\\non_existent_file.dll", false), "Non-existent file must return false");

    // 3. VerifyGameAuthenticode tests:
    // Case A: No Steamworks DLL in game dir -> returns true gracefully (DRM-free fallback)
    std::wstring drmFreeGameDir = tempDir + L"\\indie_game";
    CreateDirectoryW(drmFreeGameDir.c_str(), NULL);
    TEST_ASSERT(VerifyGameAuthenticode(drmFreeGameDir), "DRM-free directory without Steam DLLs must return true");

    // Case B: Tampered / Unsigned steam_api.dll in game dir -> returns false
    std::wstring tamperedGameDir = tempDir + L"\\cracked_game";
    CreateDirectoryW(tamperedGameDir.c_str(), NULL);
    WriteTextFile(tamperedGameDir + L"\\steam_api.dll", "MZ dummy cracked unsigned dll content");
    TEST_ASSERT(!VerifyGameAuthenticode(tamperedGameDir), "Directory with unsigned steam_api.dll must fail signature check");

    // Case C: Genuine signed DLL placed as steam_api.dll -> returns true
    std::wstring genuineGameDir = tempDir + L"\\genuine_game";
    CreateDirectoryW(genuineGameDir.c_str(), NULL);
    CopyFileW(L"C:\\Windows\\System32\\kernel32.dll", (genuineGameDir + L"\\steam_api.dll").c_str(), FALSE);
    TEST_ASSERT(VerifyGameAuthenticode(genuineGameDir), "Directory with signed steam_api.dll must pass");

    DeleteDirectoryRecursive(tempDir);
    std::cout << "    [+] Authenticode signature validation verified 100%." << std::endl;
    g_passCount++;
}

// -----------------------------------------------------------------------------
// 3. Extractor Engine Installation, SEC-06 Backup, & Uninstallation Tests
// -----------------------------------------------------------------------------
static int g_cbLastPercent = 0;
static std::wstring g_cbLastMessage;

static void TestProgressCallback(int percent, const wchar_t* message, void* userData) {
    g_cbLastPercent = percent;
    if (message) g_cbLastMessage = message;
}

void Test_ExtractorEngine_FullInstallAndUninstallWorkflow() {
    std::cout << "[*] Running Test_ExtractorEngine_FullInstallAndUninstallWorkflow..." << std::endl;

    std::wstring tempSandbox = GetTestTempDir();
    std::wstring mockGameDir = tempSandbox + L"\\game";
    CreateDirectoryW(mockGameDir.c_str(), NULL);

    // Copy MockGame.exe into mockGameDir
    std::wstring sourceExe = L"tests\\fixtures\\cross_lang\\mock_game\\MockGame.exe";
    std::wstring targetExe = mockGameDir + L"\\MockGame.exe";
    TEST_ASSERT(CopyFileW(sourceExe.c_str(), targetExe.c_str(), FALSE), "Failed to copy MockGame.exe");

    // Create an original vanilla file in mockGameDir
    std::wstring vanillaDir = mockGameDir + L"\\data";
    CreateDirectoryW(vanillaDir.c_str(), NULL);
    std::wstring vanillaConfigFile = vanillaDir + L"\\config.ini";
    TEST_ASSERT(WriteTextFile(vanillaConfigFile, "Original Vanilla Config 1.0\n"), "Failed to write vanilla config.ini");

    std::wstring modExePath = L"tests\\fixtures\\m2\\m2_valid_mod.exe";
    TEST_ASSERT(GetFileAttributesW(modExePath.c_str()) != INVALID_FILE_ATTRIBUTES, "m2_valid_mod.exe missing");

    // --- STEP 1: Execute Initial Installation ---
    g_cbLastPercent = 0;
    ExtractResult installRes = ExecuteInstall(modExePath, mockGameDir, TestProgressCallback, nullptr);

    if (!installRes.success) {
        std::wcerr << L"Install error message: " << installRes.errorMessage << std::endl;
    }
    TEST_ASSERT(installRes.success, "ExecuteInstall failed on valid mod package");
    TEST_ASSERT(installRes.filesInstalled == 2, "Expected 2 files installed");
    TEST_ASSERT(g_cbLastPercent == 100, "Progress callback did not reach 100%");

    // Verify overwritten file has new content
    std::string overwrittenContent = ReadTextFile(vanillaConfigFile);
    TEST_ASSERT(overwrittenContent == "Modded Config Overwrite v2.0\n", "File content was not updated to modded content");

    // Verify non-destructive .bak backup exists with original content
    std::wstring bakFile = vanillaConfigFile + L".bak";
    TEST_ASSERT(GetFileAttributesW(bakFile.c_str()) != INVALID_FILE_ATTRIBUTES, ".bak backup file was not created");
    std::string bakContent = ReadTextFile(bakFile);
    TEST_ASSERT(bakContent == "Original Vanilla Config 1.0\n", ".bak content mismatch with original vanilla");

    // Verify new nested mod file exists
    std::wstring modOnlyFile = mockGameDir + L"\\data\\nested\\mod_only.txt";
    TEST_ASSERT(GetFileAttributesW(modOnlyFile.c_str()) != INVALID_FILE_ATTRIBUTES, "Nested mod file was not created");
    std::string modOnlyContent = ReadTextFile(modOnlyFile);
    TEST_ASSERT(modOnlyContent == "New Mod Only Content v2.0\n", "Nested mod file content mismatch");

    std::cout << "    [+] Initial installation and backup verified." << std::endl;

    // --- STEP 2: Execute Uninstallation ---
    g_cbLastPercent = 0;
    ExtractResult uninstallRes = ExecuteUninstall(modExePath, mockGameDir, TestProgressCallback, nullptr);
    TEST_ASSERT(uninstallRes.success, "ExecuteUninstall failed");
    TEST_ASSERT(uninstallRes.filesRestored == 1, "Expected 1 file restored from .bak");
    TEST_ASSERT(g_cbLastPercent == 100, "Uninstall progress callback did not reach 100%");

    // Verify config.ini was restored to Original Vanilla
    std::string restoredContent = ReadTextFile(vanillaConfigFile);
    TEST_ASSERT(restoredContent == "Original Vanilla Config 1.0\n", "Config file was not restored to original vanilla content");

    // Verify .bak file is cleaned up / moved back
    TEST_ASSERT(GetFileAttributesW(bakFile.c_str()) == INVALID_FILE_ATTRIBUTES, ".bak file still exists after restore");

    // Verify mod-only file is deleted
    TEST_ASSERT(GetFileAttributesW(modOnlyFile.c_str()) == INVALID_FILE_ATTRIBUTES, "Mod-only file was not deleted during uninstall");

    // Verify empty parent directory pruning: 'data\\nested' should have been removed!
    std::wstring nestedDir = mockGameDir + L"\\data\\nested";
    TEST_ASSERT(GetFileAttributesW(nestedDir.c_str()) == INVALID_FILE_ATTRIBUTES,
                "Empty folder 'data\\nested' was not pruned during uninstall");

    // Verify non-empty directory 'data' is PRESERVED (because config.ini remains)
    TEST_ASSERT(GetFileAttributesW(vanillaDir.c_str()) != INVALID_FILE_ATTRIBUTES,
                "Non-empty directory 'data' was improperly deleted!");

    // Verify root game directory is PRESERVED
    TEST_ASSERT(GetFileAttributesW(mockGameDir.c_str()) != INVALID_FILE_ATTRIBUTES,
                "Game root directory was improperly deleted!");

    DeleteDirectoryRecursive(tempSandbox);
    std::cout << "    [+] Extractor Engine Install & Uninstall workflow verified 100%." << std::endl;
    g_passCount++;
}

void Test_ExtractorEngine_SEC06_BackupInvariant() {
    std::cout << "[*] Running Test_ExtractorEngine_SEC06_BackupInvariant..." << std::endl;

    std::wstring tempSandbox = GetTestTempDir();
    std::wstring mockGameDir = tempSandbox + L"\\game";
    CreateDirectoryW(mockGameDir.c_str(), NULL);

    std::wstring sourceExe = L"tests\\fixtures\\cross_lang\\mock_game\\MockGame.exe";
    std::wstring targetExe = mockGameDir + L"\\MockGame.exe";
    TEST_ASSERT(CopyFileW(sourceExe.c_str(), targetExe.c_str(), FALSE), "Failed to copy MockGame.exe");

    std::wstring vanillaDir = mockGameDir + L"\\data";
    CreateDirectoryW(vanillaDir.c_str(), NULL);
    std::wstring vanillaConfigFile = vanillaDir + L"\\config.ini";
    TEST_ASSERT(WriteTextFile(vanillaConfigFile, "Original Vanilla Config 1.0\n"), "Failed to write vanilla config.ini");

    std::wstring modExePath = L"tests\\fixtures\\m2\\m2_valid_mod.exe";

    // 1. First installation
    ExtractResult res1 = ExecuteInstall(modExePath, mockGameDir, nullptr, nullptr);
    TEST_ASSERT(res1.success, "First installation failed");
    std::wstring bakFile = vanillaConfigFile + L".bak";
    TEST_ASSERT(ReadTextFile(bakFile) == "Original Vanilla Config 1.0\n", ".bak content mismatch on first install");

    // 2. Modify config.ini to simulate intermediate user edits
    TEST_ASSERT(WriteTextFile(vanillaConfigFile, "User Custom Intermediate Edits\n"), "Failed to write intermediate edits");

    // 3. Second installation (re-install)
    ExtractResult res2 = ExecuteInstall(modExePath, mockGameDir, nullptr, nullptr);
    TEST_ASSERT(res2.success, "Re-installation failed");

    // CRITICAL: .bak MUST NOT have been overwritten with intermediate edits!
    TEST_ASSERT(ReadTextFile(bakFile) == "Original Vanilla Config 1.0\n",
                "SEC-06 VIOLATION: Existing .bak file was overwritten during re-installation!");

    // 4. Uninstall restores the original vanilla content
    ExtractResult unres = ExecuteUninstall(modExePath, mockGameDir, nullptr, nullptr);
    TEST_ASSERT(unres.success, "Uninstall after reinstall failed");
    TEST_ASSERT(ReadTextFile(vanillaConfigFile) == "Original Vanilla Config 1.0\n",
                "Uninstall did not restore true original vanilla content");

    DeleteDirectoryRecursive(tempSandbox);
    std::cout << "    [+] SEC-06 Non-Destructive Backup Invariant verified 100%." << std::endl;
    g_passCount++;
}

void Test_ExtractorEngine_SecurityAdversarialCases() {
    std::cout << "[*] Running Test_ExtractorEngine_SecurityAdversarialCases..." << std::endl;

    std::wstring tempSandbox = GetTestTempDir();
    std::wstring mockGameDir = tempSandbox + L"\\game";
    CreateDirectoryW(mockGameDir.c_str(), NULL);

    // Copy MockGame.exe
    std::wstring sourceExe = L"tests\\fixtures\\cross_lang\\mock_game\\MockGame.exe";
    std::wstring targetExe = mockGameDir + L"\\MockGame.exe";
    TEST_ASSERT(CopyFileW(sourceExe.c_str(), targetExe.c_str(), FALSE), "Failed to copy MockGame.exe");

    // 1. Zip Slip / Path Traversal Rejection
    std::wstring traversalMod = L"tests\\fixtures\\m2\\m2_traversal_mod.exe";
    ExtractResult traversalRes = ExecuteInstall(traversalMod, mockGameDir, nullptr, nullptr);
    TEST_ASSERT(!traversalRes.success, "ExecuteInstall should reject path traversal package");

    // Verify evil.txt was never written anywhere outside
    std::wstring escapedFile = tempSandbox + L"\\evil.txt";
    TEST_ASSERT(GetFileAttributesW(escapedFile.c_str()) == INVALID_FILE_ATTRIBUTES,
                "Security violation: path traversal file was created on disk!");

    // 2. Asset-Bound Tamper Detection: Modify MockGame.exe
    std::string exeBytes = ReadTextFile(targetExe);
    TEST_ASSERT(exeBytes.size() >= 256, "MockGame.exe too small");
    exeBytes[10] ^= 0xFF; // Tamper byte in first 256 bytes
    WriteTextFile(targetExe, exeBytes);

    std::wstring validMod = L"tests\\fixtures\\m2\\m2_valid_mod.exe";
    ExtractResult tamperedRes = ExecuteInstall(validMod, mockGameDir, nullptr, nullptr);
    TEST_ASSERT(!tamperedRes.success, "ExecuteInstall should fail when target game .exe is tampered or mismatched");

    DeleteDirectoryRecursive(tempSandbox);
    std::cout << "    [+] Security & Adversarial cases verified 100%." << std::endl;
    g_passCount++;
}

// -----------------------------------------------------------------------------
// Main Test Runner
// -----------------------------------------------------------------------------
int main() {
    std::cout << "============================================================" << std::endl;
    std::cout << "   Steam Mod Packer v2 - Milestone 2 Engine Test Suite      " << std::endl;
    std::cout << "============================================================" << std::endl;

    Test_SteamDetector_RegistryAndStandardPaths();
    Test_SteamDetector_VDF_And_ACF_Parsing();
    Test_SteamDetector_MockInstallDirDetection();
    Test_Authenticode_Verification();
    Test_ExtractorEngine_FullInstallAndUninstallWorkflow();
    Test_ExtractorEngine_SEC06_BackupInvariant();
    Test_ExtractorEngine_SecurityAdversarialCases();

    std::cout << "============================================================" << std::endl;
    std::cout << "Results: " << g_passCount << " passed, " << g_failCount << " failed." << std::endl;
    std::cout << "============================================================" << std::endl;

    if (g_failCount > 0) {
        std::cerr << "[-] Milestone 2 Engine Test Suite FAILED." << std::endl;
        return 1;
    }

    std::cout << "[+] Milestone 2 Engine Test Suite PASSED 100%." << std::endl;
    return 0;
}
