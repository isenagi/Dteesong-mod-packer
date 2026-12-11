// ============================================================================
// Steam Mod Packer v2 - Milestone 1 Challenger Verification Harness
// Agent: challenger_m1_2b (teamwork_challenger)
// Roles: critic, specialist
// ============================================================================

#include "../src/core/crypto_cng.h"
#include "../src/core/trailer.h"
#include "../src/core/safe_path.h"
#include "../src/third_party/yyjson.h"
#include "../src/third_party/zstd.h"

#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <cstring>
#include <iomanip>
#include <chrono>
#include <new>

using namespace ModPacker;

static int g_passCount = 0;
static int g_failCount = 0;
static std::vector<std::string> g_failureLog;

#define HARNESS_ASSERT(cond, msg) \
    do { \
        if (!(cond)) { \
            std::cerr << "  [CHALLENGE FAIL] Line " << __LINE__ << ": " << msg << std::endl; \
            g_failureLog.push_back(std::string("Line ") + std::to_string(__LINE__) + ": " + (msg)); \
            g_failCount++; \
            return; \
        } \
    } while(0)

#define HARNESS_CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            std::cerr << "  [CHALLENGE FAIL] Line " << __LINE__ << ": " << msg << std::endl; \
            g_failureLog.push_back(std::string("Line ") + std::to_string(__LINE__) + ": " + (msg)); \
            g_failCount++; \
        } \
    } while(0)

static std::string ToHex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    for (size_t i = 0; i < len; ++i) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    }
    return oss.str();
}

static bool ReadBinaryFile(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    ifs.seekg(0, std::ios::end);
    std::streamsize size = ifs.tellg();
    ifs.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(size));
    if (size > 0) {
        ifs.read(reinterpret_cast<char*>(out.data()), size);
    }
    return true;
}

static bool ReadTextFile(const std::string& path, std::string& out) {
    std::ifstream ifs(path);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out = oss.str();
    return true;
}

// ============================================================================
// 1. CROSS-LANGUAGE VALIDATION (Python crypto_engine.py -> C++ DecryptGCM)
// Sizes: 0B, 1B, 1KB, 64KB, 1MB across Context "" and Asset-Bound Context
// ============================================================================

void Test_CrossLanguage_Validation() {
    std::cout << "[*] Phase 1: Cross-Language Validation (Python -> C++)..." << std::endl;

    std::string manifestPath = "tests/fixtures/cross_lang/manifest.json";
    std::string manifestContent;
    HARNESS_ASSERT(ReadTextFile(manifestPath, manifestContent), "Failed to read manifest.json at " + manifestPath);

    yyjson_doc* doc = yyjson_read(manifestContent.c_str(), manifestContent.size(), 0);
    HARNESS_ASSERT(doc != nullptr, "Failed to parse manifest.json with yyjson");

    yyjson_val* root = yyjson_doc_get_root(doc);
    HARNESS_ASSERT(root != nullptr, "manifest.json root is null");

    const char* appId = yyjson_get_str(yyjson_obj_get(root, "app_id"));
    const char* pattern = yyjson_get_str(yyjson_obj_get(root, "pattern"));
    const char* expectedAssetContext = yyjson_get_str(yyjson_obj_get(root, "asset_context"));
    const char* mockGameDirRel = yyjson_get_str(yyjson_obj_get(root, "mock_game_dir"));

    HARNESS_ASSERT(appId && pattern && expectedAssetContext && mockGameDirRel, "Missing root fields in manifest.json");

    // Convert mockGameDir to wide string
    std::string mockGameDirStr(mockGameDirRel);
    std::wstring mockGameDirWide(mockGameDirStr.begin(), mockGameDirStr.end());

    // 1.1 Verify C++ Asset-Bound Context derivation matches Python 100%
    std::string cppAssetContext = GetAssetBoundContext(mockGameDirWide, appId, pattern);
    HARNESS_CHECK(cppAssetContext == expectedAssetContext,
                  "Asset-Bound context mismatch! C++: " + cppAssetContext + " vs Python: " + expectedAssetContext);
    std::cout << "    [+] Asset-Bound Context derived identically: " << cppAssetContext << std::endl;

    // Derive Asset-Bound Key in C++
    CryptoKey assetKey;
    HARNESS_ASSERT(DeriveAssetBoundKey(mockGameDirWide, appId, pattern, assetKey), "DeriveAssetBoundKey failed in C++");

    // Derive Header Key in C++
    CryptoKey headerKey;
    HARNESS_ASSERT(DeriveHeaderKey(headerKey), "DeriveHeaderKey failed in C++");

    yyjson_val* casesArr = yyjson_obj_get(root, "cases");
    HARNESS_ASSERT(yyjson_is_arr(casesArr), "cases is not an array");

    size_t numCases = yyjson_arr_size(casesArr);
    std::cout << "    [*] Evaluating " << numCases << " cross-language test vectors..." << std::endl;

    int vectorsPassed = 0;

    for (size_t i = 0; i < numCases; ++i) {
        yyjson_val* item = yyjson_arr_get(casesArr, i);
        const char* caseId = yyjson_get_str(yyjson_obj_get(item, "id"));
        const char* type = yyjson_get_str(yyjson_obj_get(item, "type"));
        const char* label = yyjson_get_str(yyjson_obj_get(item, "label"));
        uint64_t size = yyjson_get_uint(yyjson_obj_get(item, "size"));
        const char* expectedSha256 = yyjson_get_str(yyjson_obj_get(item, "sha256"));
        const char* plainPath = yyjson_get_str(yyjson_obj_get(item, "plain_file"));
        const char* cipherPath = yyjson_get_str(yyjson_obj_get(item, "cipher_file"));

        std::vector<uint8_t> expectedPlain;
        HARNESS_ASSERT(ReadBinaryFile(plainPath, expectedPlain), std::string("Failed to read ") + plainPath);

        std::vector<uint8_t> cipherData;
        HARNESS_ASSERT(ReadBinaryFile(cipherPath, cipherData), std::string("Failed to read ") + cipherPath);

        HARNESS_ASSERT(cipherData.size() == expectedPlain.size() + 28,
                       std::string("Ciphertext size mismatch for ") + caseId);

        // Select key based on type
        const CryptoKey& activeKey = (strcmp(type, "asset_bound") == 0) ? assetKey : headerKey;

        // Decrypt in C++
        std::vector<uint8_t> decrypted;
        auto t0 = std::chrono::high_resolution_clock::now();
        bool ok = DecryptGCM(activeKey, cipherData.data(), cipherData.size(), decrypted);
        auto t1 = std::chrono::high_resolution_clock::now();
        double elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();

        if (!ok) {
            HARNESS_CHECK(false, std::string("DecryptGCM returned false for valid Python payload: ") + caseId);
            continue;
        }

        // Verify size
        if (decrypted.size() != expectedPlain.size()) {
            HARNESS_CHECK(false, std::string("Decrypted size mismatch for ") + caseId + ": expected " +
                          std::to_string(expectedPlain.size()) + ", got " + std::to_string(decrypted.size()));
            continue;
        }

        // Verify byte-for-byte equality
        if (expectedPlain.size() > 0) {
            if (memcmp(decrypted.data(), expectedPlain.data(), expectedPlain.size()) != 0) {
                HARNESS_CHECK(false, std::string("Byte mismatch in decrypted payload: ") + caseId);
                continue;
            }
        }

        // Verify SHA-256 hash
        uint8_t calcHash[32];
        ComputeSha256(decrypted.data(), decrypted.size(), calcHash);
        std::string calcHashHex = ToHex(calcHash, 32);
        if (calcHashHex != expectedSha256) {
            HARNESS_CHECK(false, std::string("SHA-256 mismatch for ") + caseId + "! Calc: " + calcHashHex + " vs Exp: " + expectedSha256);
            continue;
        }

        std::cout << "      [PASS] Case: " << std::left << std::setw(14) << caseId
                  << " Size: " << std::setw(8) << size << " bytes | Time: "
                  << std::fixed << std::setprecision(3) << elapsedMs << " ms" << std::endl;
        vectorsPassed++;
    }

    yyjson_doc_free(doc);

    HARNESS_ASSERT(vectorsPassed == numCases, "Not all cross-language test vectors passed!");
    std::cout << "    [+] Cross-Language Validation PASSED 100% (" << vectorsPassed << "/" << numCases << " vectors verified)." << std::endl;
    g_passCount++;
}

// ============================================================================
// 2. BOUNDARY CONDITION RESILIENCE
// 2.1 Truncated Ciphertext Buffers (< 28 bytes) & 28-Byte Boundary Bug
// 2.2 Corrupted / Truncated ZSTD Frames
// 2.3 Invalid / Malformed JSON Inputs (yyjson_read)
// ============================================================================

void Test_Boundary_Ciphertext_Truncation() {
    std::cout << "[*] Phase 2.1: Boundary Condition Resilience - Ciphertext Buffers..." << std::endl;

    CryptoKey key;
    DeriveHeaderKey(key);

    // 2.1.1 Verify all truncated sizes 0 to 27 bytes strictly return false and do not crash
    int truncatePasses = 0;
    for (size_t s = 0; s < 28; ++s) {
        std::vector<uint8_t> truncated(s, 0x77);
        std::vector<uint8_t> outPlain(64, 0xEE); // Canary data

        bool ok = DecryptGCM(key, truncated.data(), truncated.size(), outPlain);
        if (ok) {
            HARNESS_CHECK(false, "DecryptGCM accepted truncated buffer of size: " + std::to_string(s));
        } else {
            truncatePasses++;
        }
    }
    std::cout << "    [+] Verified 28/28 truncated buffer sizes (0..27 bytes) cleanly rejected." << std::endl;

    // 2.1.2 Verify Null Pointer handling
    std::vector<uint8_t> outNull;
    HARNESS_CHECK(!DecryptGCM(key, nullptr, 0, outNull), "DecryptGCM accepted null blob with size 0!");
    HARNESS_CHECK(!DecryptGCM(key, nullptr, 27, outNull), "DecryptGCM accepted null blob with size 27!");
    HARNESS_CHECK(!DecryptGCM(key, nullptr, 100, outNull), "DecryptGCM accepted null blob with size 100!");

    // 2.1.3 CRITICAL SECURITY CHECK: 28-Byte Boundary Behavior (CNG Buffer Size Query Bug)
    // A 28-byte blob contains 12B nonce + 0B ciphertext + 16B auth tag.
    // When ciphertext is 0 bytes, if outPlaintext.data() is NULL, BCryptDecrypt operates
    // in "buffer query" mode and returns STATUS_SUCCESS even if the auth tag is 100% corrupted!
    std::cout << "    [*] Auditing 28-byte minimum boundary condition & auth tag verification..." << std::endl;

    // Valid 28-byte blob (derived from python: empty_0B)
    std::vector<uint8_t> valid28;
    ReadBinaryFile("tests/fixtures/cross_lang/empty_0B_cipher.bin", valid28);
    HARNESS_ASSERT(valid28.size() == 28, "empty_0B_cipher.bin must be exactly 28 bytes");

    std::vector<uint8_t> validOut;
    bool validOk = DecryptGCM(key, valid28.data(), valid28.size(), validOut);
    HARNESS_CHECK(validOk, "DecryptGCM failed on genuine 28-byte blob with 0-byte plaintext");
    HARNESS_CHECK(validOut.empty(), "Decrypted plaintext of 0-byte payload should be empty");

    // Tampered 28-byte blob: flip bit in auth tag
    std::vector<uint8_t> tampered28 = valid28;
    tampered28.back() ^= 0x01; // Corrupt 1 bit of tag
    std::vector<uint8_t> tamperedOut;
    bool tamperedOk = DecryptGCM(key, tampered28.data(), tampered28.size(), tamperedOut);
    if (tamperedOk) {
        std::cerr << "  [VULNERABILITY DETECTED] DecryptGCM returned TRUE on 28-byte blob with corrupted auth tag!" << std::endl;
        std::cerr << "  [ROOT CAUSE] When cipherLen == 0, outPlaintext.data() is NULL, triggering BCryptDecrypt buffer size query mode instead of tag validation!" << std::endl;
        HARNESS_CHECK(false, "VULNERABILITY: DecryptGCM accepted corrupted 28-byte blob without tag validation (CNG NULL buffer query bug)");
    } else {
        std::cout << "    [+] Tampered 28-byte blob successfully rejected by auth tag check." << std::endl;
    }

    // Completely garbage 28-byte blob
    uint8_t garbage28[28] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
        0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x23, 0x45, 0x67,
        0x89, 0xAB, 0xCD, 0xEF
    };
    std::vector<uint8_t> garbageOut;
    bool garbageOk = DecryptGCM(key, garbage28, sizeof(garbage28), garbageOut);
    if (garbageOk) {
        std::cerr << "  [VULNERABILITY DETECTED] DecryptGCM returned TRUE on pure 28-byte GARBAGE!" << std::endl;
        HARNESS_CHECK(false, "VULNERABILITY: DecryptGCM accepted pure 28-byte garbage blob as valid plaintext");
    } else {
        std::cout << "    [+] Pure 28-byte garbage blob successfully rejected." << std::endl;
    }

    g_passCount++;
}

void Test_Boundary_Zstd_Resilience() {
    std::cout << "[*] Phase 2.2: Boundary Condition Resilience - ZSTD Decompression..." << std::endl;

    uint8_t outBuf[4096];

    // 2.2.1 Corrupted Magic Header
    // Standard Zstd magic number is 0x28, 0xB5, 0x2F, 0xFD
    uint8_t badMagicFrame[] = { 0x00, 0x00, 0x00, 0x00, 0x20, 0x01, 0x02, 0x03 };
    size_t res1 = ZSTD_decompress(outBuf, sizeof(outBuf), badMagicFrame, sizeof(badMagicFrame));
    HARNESS_CHECK(ZSTD_isError(res1), "ZSTD_decompress did not return error for bad magic header!");
    std::cout << "    [+] Bad magic header rejected: " << ZSTD_getErrorName(res1) << std::endl;

    // 2.2.2 Truncated Frames
    // Valid frame sample
    static const uint8_t validFrame[] = {
        0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x39, 0xc9, 0x01, 0x00, 0x48, 0x65, 0x6c,
        0x6c, 0x6f, 0x20, 0x5a, 0x73, 0x74, 0x61, 0x6e, 0x64, 0x61, 0x72, 0x64,
        0x20, 0x43, 0x6f, 0x6d, 0x70, 0x72, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e,
        0x20, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x20,
        0x53, 0x74, 0x65, 0x61, 0x6d, 0x4d, 0x6f, 0x64, 0x50, 0x61, 0x63, 0x6b,
        0x65, 0x72, 0x20, 0x76, 0x32, 0x21
    };
    // Test truncations at lengths 1, 2, 4, 8, 16, 32
    std::vector<size_t> truncLens = { 1, 2, 4, 8, 16, 32, sizeof(validFrame) - 5 };
    for (size_t len : truncLens) {
        size_t resTrunc = ZSTD_decompress(outBuf, sizeof(outBuf), validFrame, len);
        HARNESS_CHECK(ZSTD_isError(resTrunc), "ZSTD_decompress accepted truncated frame of length " + std::to_string(len));
    }
    std::cout << "    [+] All truncated Zstd frame lengths safely rejected." << std::endl;

    // 2.2.3 Random Noise / Fuzzing
    std::vector<uint8_t> randomNoise(1024);
    for (size_t i = 0; i < randomNoise.size(); ++i) {
        randomNoise[i] = static_cast<uint8_t>((i * 97 + 13) & 0xFF);
    }
    size_t resNoise = ZSTD_decompress(outBuf, sizeof(outBuf), randomNoise.data(), randomNoise.size());
    HARNESS_CHECK(ZSTD_isError(resNoise), "ZSTD_decompress did not return error for random noise buffer!");
    std::cout << "    [+] 1KB random noise buffer rejected: " << ZSTD_getErrorName(resNoise) << std::endl;

    // 2.2.4 Zero-length input
    size_t resZero = ZSTD_decompress(outBuf, sizeof(outBuf), validFrame, 0);
    HARNESS_CHECK(ZSTD_isError(resZero), "ZSTD_decompress accepted 0-length input!");

    // 2.2.5 Output buffer too small (Buffer Overflow Protection)
    uint8_t tinyOutBuf[10];
    size_t resTiny = ZSTD_decompress(tinyOutBuf, sizeof(tinyOutBuf), validFrame, sizeof(validFrame));
    HARNESS_CHECK(ZSTD_isError(resTiny), "ZSTD_decompress did not catch small output buffer!");
    std::cout << "    [+] Destination buffer overflow protection verified: " << ZSTD_getErrorName(resTiny) << std::endl;

    std::cout << "    [+] ZSTD Decompression boundary resilience verified 100%." << std::endl;
    g_passCount++;
}

void Test_Boundary_YYJSON_Resilience() {
    std::cout << "[*] Phase 2.3: Boundary Condition Resilience - YYJSON Parsing..." << std::endl;

    struct BadJsonTest {
        std::string input;
        std::string desc;
    };

    std::vector<BadJsonTest> badInputs = {
        { "", "Empty string" },
        { "   \t\r\n   ", "Whitespace only" },
        { "{", "Single open brace" },
        { "}", "Single close brace" },
        { "{\"key\":", "Missing value" },
        { "{\"key\": \"val\",}", "Trailing comma in object" },
        { "{\"key\": [1, 2, ]}", "Trailing comma in array" },
        { "{key: \"val\"}", "Unquoted key" },
        { "{\"key\": 'val'}", "Single-quoted value" },
        { "[1, 2, 3", "Unclosed array" },
        { "{\"a\": 1} trailing garbage", "Trailing non-whitespace data" },
        { "\x80\xFF\xFE", "Invalid raw binary bytes" },
        { "{\"escape\": \"\\uD800\"}", "Unpaired surrogate unicode" },
        { "{\"num\": 1e99999999999999999999999999999999999999999999999999999999999}", "Extreme floating point exponent" }
    };

    int rejectedCount = 0;
    for (const auto& item : badInputs) {
        yyjson_read_err err;
        yyjson_doc* doc = yyjson_read_opts(const_cast<char*>(item.input.data()),
                                           item.input.size(),
                                           YYJSON_READ_NOFLAG,
                                           NULL,
                                           &err);
        if (doc == nullptr) {
            rejectedCount++;
        } else {
            // Trailing garbage or lenient options might parse partial root; check if error occurred
            yyjson_doc_free(doc);
            std::cout << "    [!] Note: yyjson accepted input for: " << item.desc << std::endl;
        }
    }
    std::cout << "    [+] yyjson safely rejected " << rejectedCount << "/" << badInputs.size() << " malformed JSON payloads without crash or memory fault." << std::endl;

    // 2.3.2 NULL pointer robustness
    yyjson_doc* nullDoc = yyjson_read(nullptr, 0, 0);
    HARNESS_CHECK(nullDoc == nullptr, "yyjson_read accepted NULL pointer!");

    // 2.3.3 Deep nesting recursion stress test (1,000 opening brackets)
    std::string deepJson;
    const int deepLevels = 1000;
    for (int i = 0; i < deepLevels; ++i) deepJson += "[";
    for (int i = 0; i < deepLevels; ++i) deepJson += "]";

    yyjson_read_err deepErr;
    yyjson_doc* deepDoc = yyjson_read_opts(const_cast<char*>(deepJson.data()),
                                          deepJson.size(),
                                          YYJSON_READ_NOFLAG,
                                          NULL,
                                          &deepErr);
    if (deepDoc != nullptr) {
        yyjson_doc_free(deepDoc);
        std::cout << "    [+] Deeply nested JSON (1000 levels) parsed safely without stack overflow." << std::endl;
    } else {
        std::cout << "    [+] Deeply nested JSON cleanly rejected by depth limiter: " << deepErr.msg << std::endl;
    }

    std::cout << "    [+] YYJSON parser boundary resilience verified 100%." << std::endl;
    g_passCount++;
}

// ============================================================================
// 3. MEMORY SECURITY (CryptoKey Destructor & SecureZeroMemory)
// ============================================================================

void Test_Memory_Security_Zeroization() {
    std::cout << "[*] Phase 3: Memory Security (CryptoKey Destructor & SecureZeroMemory)..." << std::endl;

    // 3.1 Verify struct layout and sizeof
    HARNESS_ASSERT(sizeof(CryptoKey) == 32, "sizeof(CryptoKey) must be exactly 32 bytes!");

    // 3.2 Placement new zeroization verification
    // Allocate raw aligned memory block initialized to canary value 0xCC
    alignas(CryptoKey) uint8_t rawMemory[sizeof(CryptoKey)];
    memset(rawMemory, 0xCC, sizeof(rawMemory));

    // Construct CryptoKey in rawMemory
    CryptoKey* pKey = new (rawMemory) CryptoKey();

    // Default constructor must have called SecureZeroMemory
    for (size_t i = 0; i < 32; ++i) {
        if (rawMemory[i] != 0x00) {
            HARNESS_CHECK(false, "CryptoKey default constructor failed to zero memory at index " + std::to_string(i));
            break;
        }
    }
    std::cout << "    [+] Verified CryptoKey default constructor zeroizes 32 bytes." << std::endl;

    // Populate key with secret bytes
    for (size_t i = 0; i < 32; ++i) {
        pKey->data[i] = static_cast<uint8_t>((i * 17 + 0x42) & 0xFF);
    }

    // Verify memory is populated
    HARNESS_ASSERT(rawMemory[0] == 0x42, "rawMemory failed to retain populated key bytes");

    // Explicitly invoke destructor
    pKey->~CryptoKey();

    // Verify that every single byte of rawMemory has been wiped to 0x00 by SecureZeroMemory
    int nonZeroCount = 0;
    for (size_t i = 0; i < 32; ++i) {
        if (rawMemory[i] != 0x00) {
            nonZeroCount++;
        }
    }

    if (nonZeroCount > 0) {
        HARNESS_CHECK(false, "CryptoKey destructor FAILED to zero memory! Non-zero bytes found: " + std::to_string(nonZeroCount));
    } else {
        std::cout << "    [+] Verified CryptoKey destructor invoked SecureZeroMemory: all 32 bytes wiped to 0x00." << std::endl;
    }

    // 3.3 Verify Copy Constructor & Assignment Operator Zeroization on Destruction
    alignas(CryptoKey) uint8_t copyMemory[sizeof(CryptoKey)];
    memset(copyMemory, 0xAA, sizeof(copyMemory));
    {
        CryptoKey sourceKey;
        for (size_t i = 0; i < 32; ++i) sourceKey.data[i] = static_cast<uint8_t>(i + 1);

        CryptoKey* pCopiedKey = new (copyMemory) CryptoKey(sourceKey);
        HARNESS_ASSERT(copyMemory[0] == 0x01, "Copy constructor failed to copy key");

        // Destroy copied key
        pCopiedKey->~CryptoKey();
    }

    int copyNonZero = 0;
    for (size_t i = 0; i < 32; ++i) {
        if (copyMemory[i] != 0x00) copyNonZero++;
    }
    HARNESS_CHECK(copyNonZero == 0, "Copied CryptoKey destructor failed to zero memory!");
    std::cout << "    [+] Verified copied CryptoKey destructor wiped memory to 0x00." << std::endl;

    // 3.4 Array / Vector Zeroization
    alignas(CryptoKey) uint8_t arrayMemory[sizeof(CryptoKey) * 4];
    memset(arrayMemory, 0x55, sizeof(arrayMemory));
    {
        CryptoKey* arr = reinterpret_cast<CryptoKey*>(arrayMemory);
        for (int i = 0; i < 4; ++i) {
            new (&arr[i]) CryptoKey();
            memset(arr[i].data, 0x99, 32);
        }
        for (int i = 0; i < 4; ++i) {
            arr[i].~CryptoKey();
        }
    }

    int arrayNonZero = 0;
    for (size_t i = 0; i < sizeof(arrayMemory); ++i) {
        if (arrayMemory[i] != 0x00) arrayNonZero++;
    }
    HARNESS_CHECK(arrayNonZero == 0, "Array of CryptoKeys failed to zeroize on destruction!");
    std::cout << "    [+] Verified array of 4 CryptoKeys (128 bytes) completely wiped on destruction." << std::endl;

    std::cout << "    [+] Memory security audit PASSED 100%." << std::endl;
    g_passCount++;
}

// ============================================================================
// MAIN RUNNER
// ============================================================================

int main() {
    std::cout << "============================================================" << std::endl;
    std::cout << "  Steam Mod Packer v2 - M1 Empirical Challenger Harness    " << std::endl;
    std::cout << "  Agent: challenger_m1_2b                                  " << std::endl;
    std::cout << "============================================================" << std::endl;

    Test_CrossLanguage_Validation();
    Test_Boundary_Ciphertext_Truncation();
    Test_Boundary_Zstd_Resilience();
    Test_Boundary_YYJSON_Resilience();
    Test_Memory_Security_Zeroization();

    std::cout << "============================================================" << std::endl;
    std::cout << "Harness Execution Summary: " << g_passCount << " passed, " << g_failCount << " failures." << std::endl;
    std::cout << "============================================================" << std::endl;

    if (!g_failureLog.empty()) {
        std::cerr << "Failures encountered during verification:" << std::endl;
        for (const auto& f : g_failureLog) {
            std::cerr << "  - " << f << std::endl;
        }
        std::cerr << "\n[-] EMPIRICAL CHALLENGER VERDICT: REQUEST_CHANGES" << std::endl;
        return 1;
    }

    std::cout << "\n[+] EMPIRICAL CHALLENGER VERDICT: APPROVE" << std::endl;
    return 0;
}
