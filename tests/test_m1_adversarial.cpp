// ============================================================================
// Steam Mod Packer v2 - Milestone 1 Adversarial & Stress Test Suite
// EMPIRICAL CHALLENGER: challenger_m1_1
// ============================================================================

#include "../src/core/crypto_cng.h"
#include "../src/core/trailer.h"
#include "../src/core/safe_path.h"

#include <iostream>
#include <vector>
#include <string>
#include <cstring>
#include <cassert>
#include <chrono>
#include <iomanip>
#include <sstream>

using namespace ModPacker;

static int g_passCount = 0;
static int g_failCount = 0;

static void ReportResult(const std::string& testName, bool passed, const std::string& detail = "") {
    if (passed) {
        std::cout << "  [PASS] " << testName << std::endl;
        g_passCount++;
    } else {
        std::cout << "  [FAIL] " << testName << (detail.empty() ? "" : " -> " + detail) << std::endl;
        g_failCount++;
    }
}

// ============================================================================
// 1. CRYPTOGRAPHIC TAMPERING & CORRUPTION CHALLENGES
// ============================================================================

void Challenge_Crypto_BitTampering() {
    std::cout << "\n[*] CHALLENGE 1.1: Cryptographic Bit Tampering (Ciphertext, Nonce, Auth Tag)..." << std::endl;

    CryptoKey key;
    if (!DeriveHeaderKey(key)) {
        ReportResult("DeriveHeaderKey", false, "Failed to derive key");
        return;
    }

    std::string secret = "THE_QUICK_BROWN_FOX_JUMPS_OVER_THE_LAZY_DOG_AUTHENTICATED_GCM_PAYLOAD";
    std::vector<uint8_t> validBlob;
    if (!EncryptGCM(key, reinterpret_cast<const uint8_t*>(secret.data()), secret.size(), validBlob)) {
        ReportResult("EncryptGCM", false, "Encryption failed");
        return;
    }

    // 1.1.1 Tamper 1 bit in Nonce (Bytes 0 to 11) - Test all 12 bytes, all 8 bits = 96 tests
    bool nonceAllRejected = true;
    for (size_t byteIdx = 0; byteIdx < 12 && nonceAllRejected; ++byteIdx) {
        for (int bit = 0; bit < 8; ++bit) {
            std::vector<uint8_t> tampered = validBlob;
            tampered[byteIdx] ^= (1 << bit);

            std::vector<uint8_t> outPlain;
            bool decOk = DecryptGCM(key, tampered.data(), tampered.size(), outPlain);
            if (decOk || !outPlain.empty()) {
                nonceAllRejected = false;
                break;
            }
        }
    }
    ReportResult("Nonce 1-bit tampering (96 variations)", nonceAllRejected,
                 nonceAllRejected ? "All rejected without plaintext leak" : "Tampered nonce accepted or leaked plaintext");

    // 1.1.2 Tamper 1 bit in Auth Tag (Last 16 bytes) - Test all 16 bytes, all 8 bits = 128 tests
    bool tagAllRejected = true;
    size_t tagStart = validBlob.size() - 16;
    for (size_t byteIdx = 0; byteIdx < 16 && tagAllRejected; ++byteIdx) {
        for (int bit = 0; bit < 8; ++bit) {
            std::vector<uint8_t> tampered = validBlob;
            tampered[tagStart + byteIdx] ^= (1 << bit);

            std::vector<uint8_t> outPlain;
            bool decOk = DecryptGCM(key, tampered.data(), tampered.size(), outPlain);
            if (decOk || !outPlain.empty()) {
                tagAllRejected = false;
                break;
            }
        }
    }
    ReportResult("Auth Tag 1-bit tampering (128 variations)", tagAllRejected,
                 tagAllRejected ? "All rejected without plaintext leak" : "Tampered tag accepted or leaked plaintext");

    // 1.1.3 Tamper 1 bit in Ciphertext (Bytes 12 to 12 + cipherLen - 1)
    bool cipherAllRejected = true;
    size_t cipherLen = secret.size();
    std::vector<size_t> testOffsets = { 12, 13, 12 + cipherLen / 2, 12 + cipherLen - 2, 12 + cipherLen - 1 };
    for (size_t offset : testOffsets) {
        for (int bit = 0; bit < 8; ++bit) {
            std::vector<uint8_t> tampered = validBlob;
            tampered[offset] ^= (1 << bit);

            std::vector<uint8_t> outPlain;
            bool decOk = DecryptGCM(key, tampered.data(), tampered.size(), outPlain);
            if (decOk || !outPlain.empty()) {
                cipherAllRejected = false;
                break;
            }
        }
    }
    ReportResult("Ciphertext 1-bit tampering (40 variations)", cipherAllRejected,
                 cipherAllRejected ? "All rejected without plaintext leak" : "Tampered ciphertext accepted or leaked plaintext");
}

void Challenge_Crypto_TruncatedAndBoundaryBlobs() {
    std::cout << "\n[*] CHALLENGE 1.2: Truncated Blobs & Boundary Decryption..." << std::endl;

    CryptoKey key;
    DeriveHeaderKey(key);

    // Test truncated blobs from size 0 to 27 bytes (all strictly < 28 bytes)
    bool allTruncatedRejected = true;
    for (size_t s = 0; s < 28; ++s) {
        std::vector<uint8_t> truncated(s, 0xAA);
        std::vector<uint8_t> outPlain;
        outPlain.assign(16, 0xFF);
        bool ok = DecryptGCM(key, truncated.data(), truncated.size(), outPlain);
        if (ok) {
            allTruncatedRejected = false;
            break;
        }
    }
    ReportResult("Truncated blobs (< 28 bytes safe rejection)", allTruncatedRejected,
                 allTruncatedRejected ? "All 0..27 byte blobs rejected" : "Accepted truncated blob");

    // Test null blob pointer with various sizes
    std::vector<uint8_t> outPlain;
    bool nullRejected = !DecryptGCM(key, nullptr, 0, outPlain) && !DecryptGCM(key, nullptr, 100, outPlain);
    ReportResult("Null blob pointer rejection", nullRejected);

    // Test 28-byte blob authentication enforcement (Finding 1)
    // A 28-byte blob consists of 12B Nonce + 0B Ciphertext + 16B Auth Tag.
    // If the 28-byte blob is random garbage or tampered, DecryptGCM MUST return false!
    uint8_t garbageBlob[28] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04,
                                0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
                                0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
                                0x15, 0x16, 0x17, 0x18 };
    std::vector<uint8_t> decGarbage;
    bool garbageRejected = !DecryptGCM(key, garbageBlob, 28, decGarbage);
    ReportResult("28-byte garbage blob authentication rejection", garbageRejected,
                 garbageRejected ? "Garbage 28B blob rejected" : "VULNERABILITY: BCrypt cbOutput=0 size-query bypass accepted garbage!");
}

void Challenge_Crypto_AssetBoundKeyMismatch() {
    std::cout << "\n[*] CHALLENGE 1.3: Asset-Bound Key Mismatch & Tamper Protection..." << std::endl;

    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring genuineGameDir = std::wstring(tempPath) + L"AdvGenuineGame_" + std::to_wstring(GetTickCount64());
    CreateDirectoryW(genuineGameDir.c_str(), NULL);

    // Create Genuine Game.exe with 256-byte header
    std::wstring genuineExe = genuineGameDir + L"\\TargetGame.exe";
    HANDLE hFile1 = CreateFileW(genuineExe.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    uint8_t genuineHeader[256];
    genuineHeader[0] = 'M'; genuineHeader[1] = 'Z';
    memset(genuineHeader + 2, 0x42, 254);
    DWORD written = 0;
    WriteFile(hFile1, genuineHeader, 256, &written, NULL);
    CloseHandle(hFile1);

    CryptoKey genuineKey;
    DeriveAssetBoundKey(genuineGameDir, "100001", "TargetGame", genuineKey);

    std::string secret = "SUPER_SECRET_ASSET_LOCKED_GAME_MOD_PAYLOAD";
    std::vector<uint8_t> lockedBlob;
    EncryptGCM(genuineKey, reinterpret_cast<const uint8_t*>(secret.data()), secret.size(), lockedBlob);

    // Sub-challenge A: Target game exe has 1 bit modified in PE header
    std::wstring crackedGameDir = std::wstring(tempPath) + L"AdvCrackedGame_" + std::to_wstring(GetTickCount64());
    CreateDirectoryW(crackedGameDir.c_str(), NULL);
    std::wstring crackedExe = crackedGameDir + L"\\TargetGame.exe";
    HANDLE hFile2 = CreateFileW(crackedExe.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    uint8_t crackedHeader[256];
    memcpy(crackedHeader, genuineHeader, 256);
    crackedHeader[128] ^= 0x01; // 1-bit PE header tampering
    WriteFile(hFile2, crackedHeader, 256, &written, NULL);
    CloseHandle(hFile2);

    CryptoKey crackedKey;
    DeriveAssetBoundKey(crackedGameDir, "100001", "TargetGame", crackedKey);
    std::vector<uint8_t> crackedDec;
    bool crackedRejected = !DecryptGCM(crackedKey, lockedBlob.data(), lockedBlob.size(), crackedDec);
    ReportResult("1-bit modified PE header key rejection", crackedRejected,
                 crackedRejected ? "Rejected cracked executable" : "Decryption succeeded on tampered exe!");

    // Sub-challenge B: Wrong AppID ("100002" instead of "100001")
    CryptoKey wrongAppIdKey;
    DeriveAssetBoundKey(genuineGameDir, "100002", "TargetGame", wrongAppIdKey);
    std::vector<uint8_t> wrongAppDec;
    bool wrongAppRejected = !DecryptGCM(wrongAppIdKey, lockedBlob.data(), lockedBlob.size(), wrongAppDec);
    ReportResult("Wrong AppID key rejection", wrongAppRejected,
                 wrongAppRejected ? "Rejected mismatched AppID" : "Decryption succeeded on wrong AppID!");

    // Sub-challenge C: Non-existent executable / empty directory
    std::wstring emptyDir = std::wstring(tempPath) + L"AdvEmptyDir_" + std::to_wstring(GetTickCount64());
    CreateDirectoryW(emptyDir.c_str(), NULL);
    CryptoKey emptyDirKey;
    DeriveAssetBoundKey(emptyDir, "100001", "TargetGame", emptyDirKey);
    std::vector<uint8_t> emptyDec;
    bool emptyDirRejected = !DecryptGCM(emptyDirKey, lockedBlob.data(), lockedBlob.size(), emptyDec);
    ReportResult("Missing executable directory key rejection", emptyDirRejected,
                 emptyDirRejected ? "Rejected missing game exe" : "Decryption succeeded on missing exe!");

    // Clean up
    DeleteFileW(genuineExe.c_str());
    RemoveDirectoryW(genuineGameDir.c_str());
    DeleteFileW(crackedExe.c_str());
    RemoveDirectoryW(crackedGameDir.c_str());
    RemoveDirectoryW(emptyDir.c_str());
}

// ============================================================================
// 2. SAFERESOLVEPATH STRESS TESTS (ZIP SLIP / ATTACK VARIANTS)
// ============================================================================

void Challenge_SafeResolvePath_Stress() {
    std::cout << "\n[*] CHALLENGE 2: SafeResolvePath Adversarial Variants & DOS Devices..." << std::endl;

    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring baseDir = std::wstring(tempPath) + L"AdvBaseDir_" + std::to_wstring(GetTickCount64());
    CreateDirectoryW(baseDir.c_str(), NULL);

    // 2.1 Standard Path Traversal Attacks (Prompt specified)
    std::vector<std::string> traversalAttacks = {
        "..\\..\\secret.txt",
        "C:\\absolute",
        "\\\\?\\C:\\",
        "test/../test/../../etc",
        "C:/absolute",
        "D:\\otherdrive.txt",
        "/root_slash.txt",
        "\\root_backslash.txt",
        "//server/share/file.txt",
        "\\\\server\\share\\file.txt",
        "..",
        "../",
        "..\\",
        "sub/..",
        "sub\\..",
        "sub/../../evil.dll",
        "a/b/c/../../../../escape.txt",
        ""
    };

    bool allTraversalBlocked = true;
    for (const auto& path : traversalAttacks) {
        std::wstring res;
        if (SafeResolvePath(baseDir, path, res)) {
            allTraversalBlocked = false;
            std::cout << "    [VULN] Traversal accepted: " << path << std::endl;
        }
    }
    ReportResult("Classic path traversal & absolute paths rejection", allTraversalBlocked);

    // 2.2 Alternate Data Streams (ADS)
    std::vector<std::string> adsAttacks = {
        "test.txt::$DATA",
        "test.txt:stream",
        "file.txt:hidden:$DATA",
        "C:relative_to_drive.txt"
    };
    bool allAdsBlocked = true;
    for (const auto& path : adsAttacks) {
        std::wstring res;
        if (SafeResolvePath(baseDir, path, res)) {
            allAdsBlocked = false;
            std::cout << "    [VULN] ADS path accepted: " << path << std::endl;
        }
    }
    ReportResult("Alternate Data Streams (ADS) colon rejection", allAdsBlocked);

    // 2.3 Embedded Null Bytes
    std::string nullPath = "foo";
    nullPath.push_back('\0');
    nullPath += "bar.txt";
    std::wstring resNull;
    bool nullBlocked = !SafeResolvePath(baseDir, nullPath, resNull);
    ReportResult("Embedded null byte injection rejection", nullBlocked);

    // 2.4 Windows DOS Device Names (Prompt specified: aux.txt, com1)
    std::vector<std::string> dosDevices = {
        "aux.txt", "aux", "com1", "com1.txt", "prn", "con", "lpt1", "sub/aux.txt", "sub/com1"
    };
    bool allDosDevicesBlocked = true;
    for (const auto& path : dosDevices) {
        std::wstring res;
        if (SafeResolvePath(baseDir, path, res)) {
            allDosDevicesBlocked = false;
            std::cout << "    [VULN] DOS device accepted: " << path << std::endl;
        }
    }
    ReportResult("Windows DOS Device Names rejection (aux.txt, com1, prn, con, lpt1)", allDosDevicesBlocked,
                 allDosDevicesBlocked ? "All DOS device names rejected" : "VULNERABILITY: aux.txt and com1 were ACCEPTED!");

    // 2.5 Legitimate Paths (Must Succeed)
    std::vector<std::string> legitPaths = {
        "normal.txt",
        "nested/subfolder/file.json",
        "nested\\subfolder\\file.json",
        "thai_mod/ตัวทดสอบ.bin",
        "japanese_mod/日本語/データ.pak"
    };
    bool allLegitAccepted = true;
    for (const auto& path : legitPaths) {
        std::wstring res;
        if (!SafeResolvePath(baseDir, path, res)) {
            allLegitAccepted = false;
            std::cout << "    [ERROR] Legitimate path rejected: " << path << std::endl;
        }
    }
    ReportResult("Legitimate nested and Unicode paths acceptance", allLegitAccepted);

    RemoveDirectoryW(baseDir.c_str());
}

// ============================================================================
// 3. TRAILER BOUNDARY & CORRUPTION STRESS TESTS
// ============================================================================

void Challenge_Trailer_BoundaryStress() {
    std::cout << "\n[*] CHALLENGE 3: Dual-Chunk Trailer Boundary & Corruption Stress..." << std::endl;

    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring tempExe = std::wstring(tempPath) + L"AdvTrailerTest_" + std::to_wstring(GetTickCount64()) + L".exe";

    // 3.1 Undersized Files (< 32 bytes)
    std::vector<size_t> undersizedLengths = { 0, 1, 15, 16, 24, 31 };
    bool undersizedAllRejected = true;
    for (size_t len : undersizedLengths) {
        std::vector<uint8_t> smallBuf(len, 0x5C);
        DualTrailer dt;
        if (ParseTrailerFromData(smallBuf.data(), smallBuf.size(), dt)) {
            undersizedAllRejected = false;
        }

        HANDLE hFile = CreateFileW(tempExe.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD written = 0;
        if (len > 0) WriteFile(hFile, smallBuf.data(), static_cast<DWORD>(len), &written, NULL);
        CloseHandle(hFile);

        DualTrailer dtDisk;
        if (ParseTrailer(tempExe, dtDisk)) undersizedAllRejected = false;
        std::string title;
        if (ReadInstantTitle(tempExe, title)) undersizedAllRejected = false;

        DeleteFileW(tempExe.c_str());
    }
    ReportResult("Undersized files (< 32 bytes) rejection", undersizedAllRejected);

    // 3.2 Corrupted Magic Signature (16 bytes tested)
    std::vector<uint8_t> validTrailer = EncodeDualTrailer(1000, 5000, "ValidTitle");
    std::vector<uint8_t> fullArchive(2000, 0x90);
    fullArchive.resize(2000 + 1000, 0xAA);
    fullArchive.resize(3000 + 5000, 0xBB);
    fullArchive.insert(fullArchive.end(), validTrailer.begin(), validTrailer.end());

    bool sigCorruptAllRejected = true;
    for (size_t i = 0; i < 16; ++i) {
        std::vector<uint8_t> corruptedArchive = fullArchive;
        corruptedArchive[corruptedArchive.size() - 16 + i] ^= 0x80;
        DualTrailer dt;
        if (ParseTrailerFromData(corruptedArchive.data(), corruptedArchive.size(), dt)) {
            sigCorruptAllRejected = false;
        }
    }
    ReportResult("Corrupted magic signature rejection (16 byte positions)", sigCorruptAllRejected);

    // 3.3 Oversized Title Length (> 128)
    std::vector<uint16_t> oversizedTitleLens = { 129, 200, 500, 65535 };
    bool oversizedTitleRejected = true;
    for (uint16_t badLen : oversizedTitleLens) {
        std::vector<uint8_t> badTitleArchive = fullArchive;
        size_t lenPos = badTitleArchive.size() - 34;
        badTitleArchive[lenPos] = static_cast<uint8_t>((badLen >> 8) & 0xFF);
        badTitleArchive[lenPos + 1] = static_cast<uint8_t>(badLen & 0xFF);

        HANDLE hFile = CreateFileW(tempExe.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD written = 0;
        WriteFile(hFile, badTitleArchive.data(), static_cast<DWORD>(badTitleArchive.size()), &written, NULL);
        CloseHandle(hFile);

        std::string outTitle;
        if (ReadInstantTitle(tempExe, outTitle)) {
            oversizedTitleRejected = false;
        }
        DeleteFileW(tempExe.c_str());
    }
    ReportResult("Oversized title lengths (> 128) rejection", oversizedTitleRejected);

    // 3.4 Decompression Bomb / Extreme / Negative Header and Body Sizes
    bool boundarySizesRejected = true;

    // Header == 0
    std::vector<uint8_t> zeroHdrArchive = fullArchive;
    uint64_t zeroHdrMasked = 0 ^ LENGTH_XOR_MASK;
    for (int i = 0; i < 8; ++i) zeroHdrArchive[zeroHdrArchive.size() - 32 + i] = static_cast<uint8_t>((zeroHdrMasked >> (56 - i * 8)) & 0xFF);
    DualTrailer dtZeroHdr;
    if (ParseTrailerFromData(zeroHdrArchive.data(), zeroHdrArchive.size(), dtZeroHdr)) boundarySizesRejected = false;

    // Header > 20MB
    std::vector<uint8_t> hugeHdrArchive = fullArchive;
    uint64_t hugeHdrMasked = ((20ULL * 1024 * 1024) + 1) ^ LENGTH_XOR_MASK;
    for (int i = 0; i < 8; ++i) hugeHdrArchive[hugeHdrArchive.size() - 32 + i] = static_cast<uint8_t>((hugeHdrMasked >> (56 - i * 8)) & 0xFF);
    DualTrailer dtHugeHdr;
    if (ParseTrailerFromData(hugeHdrArchive.data(), hugeHdrArchive.size(), dtHugeHdr)) boundarySizesRejected = false;

    // Body > 100GB
    std::vector<uint8_t> hugeBodyArchive = fullArchive;
    uint64_t hugeBodyMasked = ((100ULL * 1024 * 1024 * 1024) + 1) ^ LENGTH_XOR_MASK;
    for (int i = 0; i < 8; ++i) hugeBodyArchive[hugeBodyArchive.size() - 24 + i] = static_cast<uint8_t>((hugeBodyMasked >> (56 - i * 8)) & 0xFF);
    DualTrailer dtHugeBody;
    if (ParseTrailerFromData(hugeBodyArchive.data(), hugeBodyArchive.size(), dtHugeBody)) boundarySizesRejected = false;

    // UINT64_MAX
    std::vector<uint8_t> maxLenArchive = fullArchive;
    uint64_t maxLenMasked = 0xFFFFFFFFFFFFFFFFULL ^ LENGTH_XOR_MASK;
    for (int i = 0; i < 8; ++i) maxLenArchive[maxLenArchive.size() - 32 + i] = static_cast<uint8_t>((maxLenMasked >> (56 - i * 8)) & 0xFF);
    DualTrailer dtMaxLen;
    if (ParseTrailerFromData(maxLenArchive.data(), maxLenArchive.size(), dtMaxLen)) boundarySizesRejected = false;

    ReportResult("Extreme / DoS length boundaries (0, >20MB, >100GB, UINT64_MAX)", boundarySizesRejected);

    // 3.5 Empty Title Trailer Alignment Discrepancy (Finding 3)
    // When packed by python encode_dual_trailer with title="", trailer has 2 bytes of 0x0000 + 32 bytes trailer
    std::vector<uint8_t> pythonArchive;
    pythonArchive.resize(500, 0x90);
    size_t expectedHdrOff = pythonArchive.size();
    pythonArchive.resize(expectedHdrOff + 100, 0xAA);
    size_t expectedBodyOff = pythonArchive.size();
    pythonArchive.resize(expectedBodyOff + 200, 0xBB);
    // Python empty title trailer bytes:
    pythonArchive.push_back(0x00); pythonArchive.push_back(0x00); // title_len = 0
    uint64_t mHdr = 100 ^ LENGTH_XOR_MASK;
    uint64_t mBody = 200 ^ LENGTH_XOR_MASK;
    for (int i = 7; i >= 0; --i) pythonArchive.push_back((mHdr >> (i * 8)) & 0xFF);
    for (int i = 7; i >= 0; --i) pythonArchive.push_back((mBody >> (i * 8)) & 0xFF);
    for (int i = 0; i < 16; ++i) pythonArchive.push_back(DUAL_SIGNATURE_BYTES[i]);

    DualTrailer dtPy;
    bool pyOk = ParseTrailerFromData(pythonArchive.data(), pythonArchive.size(), dtPy);
    bool alignmentMatches = pyOk && (dtPy.bodyOffset == expectedBodyOff);
    ReportResult("Python empty-title archive offset alignment", alignmentMatches,
                 alignmentMatches ? "Offset aligned exactly" : "DISCREPANCY: C++ bodyOffset is shifted by 2 bytes on empty-title archives!");
}

// ============================================================================
// MAIN RUNNER
// ============================================================================

int main() {
    std::cout << "============================================================" << std::endl;
    std::cout << "  Steam Mod Packer v2 - M1 Adversarial & Stress Harness     " << std::endl;
    std::cout << "  Empirical Challenger Subagent QC                          " << std::endl;
    std::cout << "============================================================" << std::endl;

    Challenge_Crypto_BitTampering();
    Challenge_Crypto_TruncatedAndBoundaryBlobs();
    Challenge_Crypto_AssetBoundKeyMismatch();
    Challenge_SafeResolvePath_Stress();
    Challenge_Trailer_BoundaryStress();

    std::cout << "\n============================================================" << std::endl;
    std::cout << "Adversarial Results Summary: " << g_passCount << " passed, " << g_failCount << " failed." << std::endl;
    std::cout << "============================================================" << std::endl;

    if (g_failCount > 0) {
        std::cout << "[-] Verdict: REQUEST_CHANGES (Defects confirmed empirically)" << std::endl;
        return 1;
    }

    std::cout << "[+] Verdict: APPROVE (All adversarial challenges passed 100%)" << std::endl;
    return 0;
}
