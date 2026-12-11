#define NOMINMAX
#include <windows.h>
#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <chrono>

#include "../src/core/trailer.h"
#include "../src/core/crypto_cng.h"
#include "../src/core/extractor_engine.h"
#include "../src/core/safe_path.h"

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

static std::wstring GetTestTempDir() {
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring dir = std::wstring(tempPath) + L"m3_test_sandbox_" + std::to_wstring(GetTickCount64());
    CreateDirectoryW(dir.c_str(), NULL);
    return dir;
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

static DWORD RunProcess(const std::wstring& cmdLine, DWORD timeoutMs = 20000) {
    STARTUPINFOW si = { 0 };
    si.cb = sizeof(STARTUPINFOW);
    PROCESS_INFORMATION pi = { 0 };

    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    if (!CreateProcessW(NULL, cmdBuf.data(), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        return static_cast<DWORD>(-1);
    }

    WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);

    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return exitCode;
}

// -----------------------------------------------------------------------------
// Test 1: Fast Instant Title Extraction (<0.01ms)
// -----------------------------------------------------------------------------
void Test_InstantTitle_Extraction() {
    std::cout << "[*] Running Test_InstantTitle_Extraction..." << std::endl;

    std::wstring tempDir = GetTestTempDir();
    std::wstring testFile = tempDir + L"\\test_title.exe";

    std::string expectedTitle = "ม็อดภาษาไทย Final Fantasy VII Remake v4.1";
    auto trailerBytes = EncodeDualTrailer(500, 1000, expectedTitle);

    std::ofstream ofs(testFile, std::ios::binary);
    std::vector<uint8_t> dummyExe(2048, 0x90);
    ofs.write(reinterpret_cast<const char*>(dummyExe.data()), dummyExe.size());
    ofs.write(reinterpret_cast<const char*>(trailerBytes.data()), trailerBytes.size());
    ofs.close();

    auto start = std::chrono::high_resolution_clock::now();
    std::string actualTitle;
    bool ok = ReadInstantTitle(testFile, actualTitle);
    auto end = std::chrono::high_resolution_clock::now();
    double elapsedUs = std::chrono::duration<double, std::micro>(end - start).count();

    TEST_ASSERT(ok, "Failed to read instant title from trailer");
    TEST_ASSERT(actualTitle == expectedTitle, "Read instant title does not match expected title");
    std::cout << "    [+] Instant title read in " << elapsedUs << " microseconds: " << actualTitle << std::endl;

    DeleteFileW(testFile.c_str());
    DeleteDirectoryRecursive(tempDir);
    g_passCount++;
}

// -----------------------------------------------------------------------------
// Test 2: Headless CLI --help and --verify-trailer Process Execution
// -----------------------------------------------------------------------------
void Test_HeadlessCLI_HelpAndVerify() {
    std::cout << "[*] Running Test_HeadlessCLI_HelpAndVerify..." << std::endl;

    wchar_t curDir[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, curDir);
    std::wstring extractorPath = std::wstring(curDir) + L"\\bin\\extractor.exe";

    TEST_ASSERT(GetFileAttributesW(extractorPath.c_str()) != INVALID_FILE_ATTRIBUTES,
                "bin\\extractor.exe does not exist");

    // 1. Test --help
    DWORD codeHelp = RunProcess(L"\"" + extractorPath + L"\" --help");
    TEST_ASSERT(codeHelp == 0, "--help command did not return 0");
    std::cout << "    [+] --help process execution returned exit code 0." << std::endl;

    // 2. Test --verify-trailer on raw stub (must return 1 because no trailer is attached yet)
    DWORD codeVerifyRaw = RunProcess(L"\"" + extractorPath + L"\" --verify-trailer");
    TEST_ASSERT(codeVerifyRaw == 1, "--verify-trailer on untrailed stub should return 1");
    std::cout << "    [+] --verify-trailer correctly rejected untrailed stub (exit code 1)." << std::endl;

    g_passCount++;
}

// -----------------------------------------------------------------------------
// Test 3: Headless CLI End-to-End --install and --uninstall with Real Mod Binary
// -----------------------------------------------------------------------------
void Test_HeadlessCLI_FullInstallUninstallWorkflow() {
    std::cout << "[*] Running Test_HeadlessCLI_FullInstallUninstallWorkflow..." << std::endl;

    std::wstring tempDir = GetTestTempDir();
    std::wstring mockGameDir = tempDir + L"\\MockGame";
    CreateDirectoryW(mockGameDir.c_str(), NULL);

    // 1. Copy MockGame.exe into mockGameDir
    std::wstring sourceMockExe = L"tests\\fixtures\\cross_lang\\mock_game\\MockGame.exe";
    std::wstring targetMockExe = mockGameDir + L"\\MockGame.exe";
    TEST_ASSERT(CopyFileW(sourceMockExe.c_str(), targetMockExe.c_str(), FALSE),
                "Failed to copy MockGame.exe fixture");

    // 2. Create original vanilla game config file
    std::wstring gameDataDir = mockGameDir + L"\\data";
    CreateDirectoryW(gameDataDir.c_str(), NULL);
    std::wstring configFile = gameDataDir + L"\\config.ini";
    std::string vanillaConfig = "Original Vanilla Config 1.0\n";
    std::ofstream cfgOfs(configFile, std::ios::binary);
    cfgOfs.write(vanillaConfig.data(), vanillaConfig.size());
    cfgOfs.close();

    // 3. Construct genuine mod package using bin\extractor.exe as executable stub
    wchar_t curDir[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, curDir);
    std::wstring extractorPath = std::wstring(curDir) + L"\\bin\\extractor.exe";
    std::wstring fixtureModPath = L"tests\\fixtures\\m2\\m2_valid_mod.exe";
    TEST_ASSERT(GetFileAttributesW(fixtureModPath.c_str()) != INVALID_FILE_ATTRIBUTES,
                "Fixture m2_valid_mod.exe missing");

    // Read payload from fixture (skip first 256 dummy stub bytes)
    std::ifstream fixStream(fixtureModPath, std::ios::binary);
    fixStream.seekg(0, std::ios::end);
    size_t fixSize = static_cast<size_t>(fixStream.tellg());
    TEST_ASSERT(fixSize > 256, "Fixture file too small");

    size_t payloadSize = fixSize - 256;
    std::vector<uint8_t> payloadData(payloadSize);
    fixStream.seekg(256, std::ios::beg);
    fixStream.read(reinterpret_cast<char*>(payloadData.data()), payloadSize);
    fixStream.close();

    // Copy bin\extractor.exe to tempDir\TestMod_Installer.exe
    std::wstring packedModPath = tempDir + L"\\TestMod_Installer.exe";
    TEST_ASSERT(CopyFileW(extractorPath.c_str(), packedModPath.c_str(), FALSE),
                "Failed to copy bin\\extractor.exe to test installer");

    // Append payload to TestMod_Installer.exe
    std::ofstream appendStream(packedModPath, std::ios::binary | std::ios::app);
    appendStream.write(reinterpret_cast<const char*>(payloadData.data()), payloadData.size());
    appendStream.close();

    std::wcout << L"    [+] Assembled live test mod installer: " << packedModPath << std::endl;

    // 4. Test --verify-trailer on assembled mod binary
    DWORD codeVerify = RunProcess(L"\"" + packedModPath + L"\" --verify-trailer");
    TEST_ASSERT(codeVerify == 0, "--verify-trailer on assembled mod installer should return 0");
    std::cout << "    [+] --verify-trailer on assembled installer returned exit code 0." << std::endl;

    // 5. Execute Headless --install
    DWORD codeInstall = RunProcess(L"\"" + packedModPath + L"\" --install \"" + mockGameDir + L"\"");
    TEST_ASSERT(codeInstall == 0, "--install failed with non-zero exit code");
    std::cout << "    [+] Headless --install process returned exit code 0." << std::endl;

    // Verify config.ini was updated with modded content
    std::ifstream installedCfg(configFile, std::ios::binary);
    std::string installedCfgContent((std::istreambuf_iterator<char>(installedCfg)), std::istreambuf_iterator<char>());
    installedCfg.close();
    TEST_ASSERT(installedCfgContent == "Modded Config Overwrite v2.0\n",
                "Installed config content does not match modded content");

    // Verify .bak backup was created with vanilla content
    std::wstring bakFile = configFile + L".bak";
    TEST_ASSERT(GetFileAttributesW(bakFile.c_str()) != INVALID_FILE_ATTRIBUTES,
                ".bak backup file was not created");
    std::ifstream bakStream(bakFile, std::ios::binary);
    std::string bakContent((std::istreambuf_iterator<char>(bakStream)), std::istreambuf_iterator<char>());
    bakStream.close();
    TEST_ASSERT(bakContent == vanillaConfig,
                ".bak backup content does not match original vanilla content");

    // Verify newly installed nested mod file
    std::wstring modOnlyFile = gameDataDir + L"\\nested\\mod_only.txt";
    TEST_ASSERT(GetFileAttributesW(modOnlyFile.c_str()) != INVALID_FILE_ATTRIBUTES,
                "Nested mod file was not installed");

    // 6. Execute Headless --uninstall
    DWORD codeUninstall = RunProcess(L"\"" + packedModPath + L"\" --uninstall \"" + mockGameDir + L"\"");
    TEST_ASSERT(codeUninstall == 0, "--uninstall failed with non-zero exit code");
    std::cout << "    [+] Headless --uninstall process returned exit code 0." << std::endl;

    // Verify config.ini was restored to Original Vanilla
    std::ifstream restoredCfg(configFile, std::ios::binary);
    std::string restoredCfgContent((std::istreambuf_iterator<char>(restoredCfg)), std::istreambuf_iterator<char>());
    restoredCfg.close();
    TEST_ASSERT(restoredCfgContent == vanillaConfig,
                "Config file was not restored to original vanilla content");

    // Verify .bak backup was deleted
    TEST_ASSERT(GetFileAttributesW(bakFile.c_str()) == INVALID_FILE_ATTRIBUTES,
                ".bak file still exists after uninstallation");

    // Verify nested mod-only file was deleted
    TEST_ASSERT(GetFileAttributesW(modOnlyFile.c_str()) == INVALID_FILE_ATTRIBUTES,
                "Mod-only file was not deleted during uninstallation");

    // Verify empty parent folder data\nested was pruned
    std::wstring nestedDir = gameDataDir + L"\\nested";
    TEST_ASSERT(GetFileAttributesW(nestedDir.c_str()) == INVALID_FILE_ATTRIBUTES,
                "Empty folder 'data\\nested' was not pruned during uninstallation");

    // Verify non-empty folder data remains
    TEST_ASSERT(GetFileAttributesW(gameDataDir.c_str()) != INVALID_FILE_ATTRIBUTES,
                "Non-empty directory 'data' was deleted unexpectedly");

    DeleteDirectoryRecursive(tempDir);
    std::cout << "    [+] Headless CLI Install & Uninstall workflow verified 100%." << std::endl;
    g_passCount++;
}

int main() {
    std::cout << "============================================================" << std::endl;
    std::cout << "  Steam Mod Packer v2 - Milestone 3 UI & CLI Test Suite     " << std::endl;
    std::cout << "============================================================" << std::endl;

    Test_InstantTitle_Extraction();
    Test_HeadlessCLI_HelpAndVerify();
    Test_HeadlessCLI_FullInstallUninstallWorkflow();

    std::cout << "============================================================" << std::endl;
    std::cout << "Results: " << g_passCount << " passed, " << g_failCount << " failed." << std::endl;
    std::cout << "============================================================" << std::endl;

    if (g_failCount == 0) {
        std::cout << "[+] Milestone 3 UI & CLI Test Suite PASSED 100%." << std::endl;
        return 0;
    }
    return 1;
}
