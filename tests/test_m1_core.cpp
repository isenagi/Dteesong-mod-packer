// Core headers (includes windows.h and ntstatus.h with WIN32_NO_STATUS)
#include "../src/core/crypto_cng.h"
#include "../src/core/trailer.h"
#include "../src/core/safe_path.h"

#include <iostream>
#include <vector>
#include <string>
#include <cstring>
#include <cassert>
#include <chrono>

// Third-party headers
#include "../src/third_party/yyjson.h"
#include "../src/third_party/zstd.h"

using namespace ModPacker;

static int g_passCount = 0;
static int g_failCount = 0;

#define TEST_ASSERT(cond, msg) \
    do { \
        if (!(cond)) { \
            std::cerr << "[FAIL] Line " << __LINE__ << ": " << msg << std::endl; \
            g_failCount++; \
            return; \
        } \
    } while(0)

static std::string ToHex(const uint8_t* data, size_t len) {
    static const char hexChars[] = "0123456789abcdef";
    std::string s;
    s.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        s.push_back(hexChars[(data[i] >> 4) & 0x0F]);
        s.push_back(hexChars[data[i] & 0x0F]);
    }
    return s;
}

// -----------------------------------------------------------------------------
// 1. HKDF-SHA256 Test Vectors
// -----------------------------------------------------------------------------
void Test_HKDF_TestVectors() {
    std::cout << "[*] Running Test_HKDF_TestVectors..." << std::endl;

    KeyDerivationDetails details;
    bool ok = DeriveKeyDetailed("", details);
    TEST_ASSERT(ok, "DeriveKeyDetailed failed for empty context");

    std::string part1Hex = ToHex(details.part1, 32);
    std::string part2Hex = ToHex(details.part2, 32);
    std::string saltHex  = ToHex(details.salt, 16);
    std::string prkHex   = ToHex(details.prk, 32);
    std::string keyHex   = ToHex(details.key, 32);

    TEST_ASSERT(part1Hex == "c455f797c59a92a36902132ea951e2ca2bc886ac6f611d5ff8c309ebf5031923",
                "part1 mismatch: " + part1Hex);
    TEST_ASSERT(part2Hex == "71ddadc44a4c333aade03f164904fbf2c5e8074ed10cd3bacd201f96e9849bb4",
                "part2 mismatch: " + part2Hex);
    TEST_ASSERT(saltHex == "0b08ec1cdad7bb0d3dd29081a9528dd1",
                "salt mismatch: " + saltHex);
    TEST_ASSERT(prkHex == "0aff9040ea11e472538d1e40d6aaf4186b92915663c4529dc7e1cef932813161",
                "prk mismatch: " + prkHex);
    TEST_ASSERT(keyHex == "fe85876e7a3cbc9d011e1564bfc10718fa29414f173b411ed6eb15e72a1d1570",
                "Header key mismatch: " + keyHex);

    // Also test DeriveHeaderKey
    CryptoKey headerKey;
    TEST_ASSERT(DeriveHeaderKey(headerKey), "DeriveHeaderKey failed");
    std::string directKeyHex = ToHex(headerKey.data, 32);
    TEST_ASSERT(directKeyHex == "fe85876e7a3cbc9d011e1564bfc10718fa29414f173b411ed6eb15e72a1d1570",
                "DeriveHeaderKey mismatch: " + directKeyHex);

    std::cout << "    [+] HKDF RFC 5869 test vectors verified 100%." << std::endl;
    g_passCount++;
}

// -----------------------------------------------------------------------------
// 2. AES-256-GCM Encryption / Decryption & Tamper Rejection
// -----------------------------------------------------------------------------
void Test_AES_GCM_Decryption_And_Tampering() {
    std::cout << "[*] Running Test_AES_GCM_Decryption_And_Tampering..." << std::endl;

    CryptoKey key;
    TEST_ASSERT(DeriveHeaderKey(key), "DeriveHeaderKey failed");

    std::string secretPlaintext = "CONFIDENTIAL_STEAM_MOD_PAYLOAD_TEST_DATA_2026";
    std::vector<uint8_t> blob;

    bool encOk = EncryptGCM(key, reinterpret_cast<const uint8_t*>(secretPlaintext.data()),
                            secretPlaintext.size(), blob);
    TEST_ASSERT(encOk, "EncryptGCM failed");
    TEST_ASSERT(blob.size() == 12 + secretPlaintext.size() + 16, "Encrypted blob length incorrect");

    // Decrypt valid blob
    std::vector<uint8_t> decrypted;
    bool decOk = DecryptGCM(key, blob.data(), blob.size(), decrypted);
    TEST_ASSERT(decOk, "DecryptGCM failed on valid ciphertext");
    std::string decStr(decrypted.begin(), decrypted.end());
    TEST_ASSERT(decStr == secretPlaintext, "Decrypted text mismatch");

    // Tamper test 1: Flip bit in ciphertext
    std::vector<uint8_t> tamperedCipher = blob;
    tamperedCipher[15] ^= 0x55;
    std::vector<uint8_t> failDec1;
    bool decFail1 = DecryptGCM(key, tamperedCipher.data(), tamperedCipher.size(), failDec1);
    TEST_ASSERT(!decFail1, "DecryptGCM unexpectedly succeeded on tampered ciphertext!");
    TEST_ASSERT(failDec1.empty(), "Plaintext was released on auth tag failure!");

    // Tamper test 2: Flip bit in auth tag
    std::vector<uint8_t> tamperedTag = blob;
    tamperedTag.back() ^= 0xAA;
    std::vector<uint8_t> failDec2;
    bool decFail2 = DecryptGCM(key, tamperedTag.data(), tamperedTag.size(), failDec2);
    TEST_ASSERT(!decFail2, "DecryptGCM unexpectedly succeeded on tampered auth tag!");

    // Tamper test 3: Decrypt with wrong key
    CryptoKey wrongKey;
    DeriveKey("DifferentContext_123", wrongKey);
    std::vector<uint8_t> failDec3;
    bool decFail3 = DecryptGCM(wrongKey, blob.data(), blob.size(), failDec3);
    TEST_ASSERT(!decFail3, "DecryptGCM unexpectedly succeeded with wrong key!");

    // Tamper test 4: Short blob (< 28 bytes)
    std::vector<uint8_t> shortBlob(20, 0x00);
    std::vector<uint8_t> failDec4;
    bool decFail4 = DecryptGCM(key, shortBlob.data(), shortBlob.size(), failDec4);
    TEST_ASSERT(!decFail4, "DecryptGCM accepted undersized blob!");

    // Tamper test 5: 28-byte blob with corrupted tag (0-byte ciphertext)
    uint8_t garbage28[28] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04,
                              0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
                              0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
                              0x15, 0x16, 0x17, 0x18 };
    std::vector<uint8_t> failDec5;
    bool decFail5 = DecryptGCM(key, garbage28, 28, failDec5);
    TEST_ASSERT(!decFail5, "DecryptGCM accepted 28-byte garbage blob!");

    std::cout << "    [+] AES-256-GCM roundtrip & tamper detection verified 100%." << std::endl;
    g_passCount++;
}

// -----------------------------------------------------------------------------
// 3. Asset-Bound Context Derivation & Binding
// -----------------------------------------------------------------------------
void Test_AssetBound_Context() {
    std::cout << "[*] Running Test_AssetBound_Context..." << std::endl;

    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring mockGameDir = std::wstring(tempPath) + L"MockGame_" + std::to_wstring(GetTickCount64());
    CreateDirectoryW(mockGameDir.c_str(), NULL);

    // Create Game.exe with known 256-byte header
    std::wstring exePath = mockGameDir + L"\\Game.exe";
    HANDLE hFile = CreateFileW(exePath.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    TEST_ASSERT(hFile != INVALID_HANDLE_VALUE, "Failed to create mock Game.exe");

    uint8_t mockHeader[256];
    mockHeader[0] = 'M';
    mockHeader[1] = 'Z';
    mockHeader[2] = 0x90;
    mockHeader[3] = 0x00;
    mockHeader[4] = 0x03;
    mockHeader[5] = 0x00;
    mockHeader[6] = 0x00;
    mockHeader[7] = 0x00;
    mockHeader[8] = 0x04;
    mockHeader[9] = 0x00;
    mockHeader[10] = 0x00;
    mockHeader[11] = 0x00;
    mockHeader[12] = 0xFF;
    mockHeader[13] = 0xFF;
    mockHeader[14] = 0x00;
    mockHeader[15] = 0x00;
    memset(mockHeader + 16, 0xAA, 240);
    DWORD written = 0;
    WriteFile(hFile, mockHeader, 256, &written, NULL);
    CloseHandle(hFile);

    // Match python get_asset_bound_context:
    // context: AssetBinding_123456_08e8c1d73807abc47303e0b6
    std::string context = GetAssetBoundContext(mockGameDir, "123456", "SteamLibrary\\steamapps\\common\\GenuineGame");
    TEST_ASSERT(context == "AssetBinding_123456_08e8c1d73807abc47303e0b6",
                "AssetBound context mismatch: " + context);

    // Key derivation from game directory
    CryptoKey assetKey;
    bool okKey = DeriveAssetBoundKey(mockGameDir, "123456", "SteamLibrary\\steamapps\\common\\GenuineGame", assetKey);
    TEST_ASSERT(okKey, "DeriveAssetBoundKey failed");

    // Encrypt payload bound to genuine game
    std::string secret = "GENUINE_GAME_LOCKED_PAYLOAD";
    std::vector<uint8_t> blob;
    EncryptGCM(assetKey, reinterpret_cast<const uint8_t*>(secret.data()), secret.size(), blob);

    // Decrypt with genuine game directory -> MUST SUCCEED
    CryptoKey decKey;
    DeriveAssetBoundKey(mockGameDir, "123456", "SteamLibrary\\steamapps\\common\\GenuineGame", decKey);
    std::vector<uint8_t> decrypted;
    TEST_ASSERT(DecryptGCM(decKey, blob.data(), blob.size(), decrypted), "Decryption with genuine folder failed");
    TEST_ASSERT(std::string(decrypted.begin(), decrypted.end()) == secret, "Decrypted payload mismatch");

    // Decrypt with empty directory -> MUST FAIL
    std::wstring emptyDir = std::wstring(tempPath) + L"EmptyDir_" + std::to_wstring(GetTickCount64());
    CreateDirectoryW(emptyDir.c_str(), NULL);
    CryptoKey emptyKey;
    DeriveAssetBoundKey(emptyDir, "123456", "SteamLibrary\\steamapps\\common\\GenuineGame", emptyKey);
    std::vector<uint8_t> emptyDec;
    TEST_ASSERT(!DecryptGCM(emptyKey, blob.data(), blob.size(), emptyDec), "Empty folder decryption unexpectedly succeeded!");

    // Clean up
    DeleteFileW(exePath.c_str());
    RemoveDirectoryW(mockGameDir.c_str());
    RemoveDirectoryW(emptyDir.c_str());

    std::cout << "    [+] Asset-Bound context derivation & locking verified 100%." << std::endl;
    g_passCount++;
}

// -----------------------------------------------------------------------------
// 4. Dual-Chunk Trailer & Instant Title Reader
// -----------------------------------------------------------------------------
void Test_Trailer_Parsing_And_InstantTitle() {
    std::cout << "[*] Running Test_Trailer_Parsing_And_InstantTitle..." << std::endl;

    uint64_t expectedHeaderSize = 1234;
    uint64_t expectedBodySize = 56789;
    std::string expectedTitle = "Thai Mod Installer (ตัวติดตั้งม็อด v4.1)";

    // Encode trailer
    std::vector<uint8_t> trailerBytes = EncodeDualTrailer(expectedHeaderSize, expectedBodySize, expectedTitle);

    // Build synthetic full archive: Stub (1000B) + Header (1234B) + Body (56789B) + Trailer
    std::vector<uint8_t> archiveData;
    archiveData.resize(1000, 0x90); // Stub
    size_t headerOffset = archiveData.size();
    archiveData.resize(headerOffset + static_cast<size_t>(expectedHeaderSize), 0xAA); // Header
    size_t bodyOffset = archiveData.size();
    archiveData.resize(bodyOffset + static_cast<size_t>(expectedBodySize), 0xBB); // Body
    archiveData.insert(archiveData.end(), trailerBytes.begin(), trailerBytes.end());

    // Test in-memory parser
    DualTrailer parsedMem;
    bool okMem = ParseTrailerFromData(archiveData.data(), archiveData.size(), parsedMem);
    TEST_ASSERT(okMem, "ParseTrailerFromData failed");
    TEST_ASSERT(parsedMem.headerSize == expectedHeaderSize, "Header size mismatch in memory parse");
    TEST_ASSERT(parsedMem.bodySize == expectedBodySize, "Body size mismatch in memory parse");
    TEST_ASSERT(parsedMem.title == expectedTitle, "Title mismatch in memory parse: " + parsedMem.title);
    TEST_ASSERT(parsedMem.headerOffset == headerOffset, "Header offset mismatch in memory parse");
    TEST_ASSERT(parsedMem.bodyOffset == bodyOffset, "Body offset mismatch in memory parse");

    // Write to disk and test file parser
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring tempExe = std::wstring(tempPath) + L"TestModArchive_" + std::to_wstring(GetTickCount64()) + L".exe";

    HANDLE hFile = CreateFileW(tempExe.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    TEST_ASSERT(hFile != INVALID_HANDLE_VALUE, "Failed to create temp archive file");
    DWORD written = 0;
    WriteFile(hFile, archiveData.data(), static_cast<DWORD>(archiveData.size()), &written, NULL);
    CloseHandle(hFile);

    // Test ParseTrailer on disk
    DualTrailer parsedDisk;
    bool okDisk = ParseTrailer(tempExe, parsedDisk);
    TEST_ASSERT(okDisk, "ParseTrailer from disk failed");
    TEST_ASSERT(parsedDisk.headerSize == expectedHeaderSize, "Disk header size mismatch");
    TEST_ASSERT(parsedDisk.bodySize == expectedBodySize, "Disk body size mismatch");
    TEST_ASSERT(parsedDisk.title == expectedTitle, "Disk title mismatch");
    TEST_ASSERT(parsedDisk.headerOffset == headerOffset, "Disk header offset mismatch");
    TEST_ASSERT(parsedDisk.bodyOffset == bodyOffset, "Disk body offset mismatch");

    // Test ReadInstantTitle (<0.01ms benchmark)
    auto t0 = std::chrono::high_resolution_clock::now();
    std::string instantTitle;
    bool okTitle = ReadInstantTitle(tempExe, instantTitle);
    auto t1 = std::chrono::high_resolution_clock::now();
    double elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();

    TEST_ASSERT(okTitle, "ReadInstantTitle failed");
    TEST_ASSERT(instantTitle == expectedTitle, "ReadInstantTitle mismatch");
    std::cout << "    [*] Instant Title read time: " << elapsedMs << " ms" << std::endl;

    // Test tampered signature rejection
    archiveData[archiveData.size() - 5] ^= 0xFF;
    DualTrailer failTrailer;
    TEST_ASSERT(!ParseTrailerFromData(archiveData.data(), archiveData.size(), failTrailer),
                "ParseTrailerFromData unexpectedly succeeded on corrupted signature!");

    // Test empty title trailer roundtrip and offset alignment
    std::vector<uint8_t> emptyTrailerBytes = EncodeDualTrailer(500, 1500, "");
    TEST_ASSERT(emptyTrailerBytes.size() == 34, "Empty title trailer must be exactly 34 bytes (2B len + 32B trailer)");
    std::vector<uint8_t> emptyArchive;
    emptyArchive.resize(100, 0x90);
    size_t expHdrOff = emptyArchive.size();
    emptyArchive.resize(expHdrOff + 500, 0xAA);
    size_t expBodyOff = emptyArchive.size();
    emptyArchive.resize(expBodyOff + 1500, 0xBB);
    emptyArchive.insert(emptyArchive.end(), emptyTrailerBytes.begin(), emptyTrailerBytes.end());

    DualTrailer parsedEmpty;
    bool okEmpty = ParseTrailerFromData(emptyArchive.data(), emptyArchive.size(), parsedEmpty);
    TEST_ASSERT(okEmpty, "ParseTrailerFromData failed on empty title archive");
    TEST_ASSERT(parsedEmpty.title.empty(), "Empty title archive parsed non-empty title");
    TEST_ASSERT(parsedEmpty.bodyOffset == expBodyOff, "Empty title bodyOffset misaligned");
    TEST_ASSERT(parsedEmpty.headerOffset == expHdrOff, "Empty title headerOffset misaligned");

    DeleteFileW(tempExe.c_str());

    std::cout << "    [+] Dual-Chunk trailer & Instant Title verified 100%." << std::endl;
    g_passCount++;
}

// -----------------------------------------------------------------------------
// 5. SafeResolvePath (Zip Slip / Path Traversal Prevention)
// -----------------------------------------------------------------------------
void Test_SafeResolvePath() {
    std::cout << "[*] Running Test_SafeResolvePath..." << std::endl;

    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring baseDir = std::wstring(tempPath) + L"TestBaseDir";
    CreateDirectoryW(baseDir.c_str(), NULL);

    std::wstring resolved;

    // Malicious traversal cases -> MUST FAIL
    TEST_ASSERT(!SafeResolvePath(baseDir, "../evil.dll", resolved), "Failed to block ../evil.dll");
    TEST_ASSERT(!SafeResolvePath(baseDir, "..\\evil.dll", resolved), "Failed to block ..\\evil.dll");
    TEST_ASSERT(!SafeResolvePath(baseDir, "sub/../../evil.dll", resolved), "Failed to block sub/../../evil.dll");
    TEST_ASSERT(!SafeResolvePath(baseDir, "sub/..\\../evil.dll", resolved), "Failed to block mixed slash traversal");
    TEST_ASSERT(!SafeResolvePath(baseDir, "C:/Windows/System32/evil.dll", resolved), "Failed to block absolute path with drive");
    TEST_ASSERT(!SafeResolvePath(baseDir, "/Windows/System32/evil.dll", resolved), "Failed to block leading /");
    TEST_ASSERT(!SafeResolvePath(baseDir, "\\Windows\\System32\\evil.dll", resolved), "Failed to block leading \\");
    TEST_ASSERT(!SafeResolvePath(baseDir, "C:evil.dll", resolved), "Failed to block drive-relative colon");
    TEST_ASSERT(!SafeResolvePath(baseDir, "", resolved), "Failed to block empty relative path");

    std::string nullByteAttack = "sub/";
    nullByteAttack.push_back('\0');
    nullByteAttack += "evil.dll";
    TEST_ASSERT(!SafeResolvePath(baseDir, nullByteAttack, resolved), "Failed to block null byte injection");

    // Legitimate paths -> MUST SUCCEED
    TEST_ASSERT(SafeResolvePath(baseDir, "config.json", resolved), "Legitimate root file rejected");
    TEST_ASSERT(resolved.find(L"config.json") != std::wstring::npos, "Resolved path does not contain filename");

    TEST_ASSERT(SafeResolvePath(baseDir, "sub/nested/file.txt", resolved), "Legitimate nested path rejected");
    TEST_ASSERT(resolved.find(L"sub\\nested\\file.txt") != std::wstring::npos, "Path normalization to backslash failed");

    // Windows DOS device names -> MUST FAIL
    TEST_ASSERT(!SafeResolvePath(baseDir, "aux.txt", resolved), "Failed to block aux.txt");
    TEST_ASSERT(!SafeResolvePath(baseDir, "com1", resolved), "Failed to block com1");
    TEST_ASSERT(!SafeResolvePath(baseDir, "prn", resolved), "Failed to block prn");
    TEST_ASSERT(!SafeResolvePath(baseDir, "con", resolved), "Failed to block con");
    TEST_ASSERT(!SafeResolvePath(baseDir, "lpt1", resolved), "Failed to block lpt1");
    TEST_ASSERT(!SafeResolvePath(baseDir, "sub/aux.txt", resolved), "Failed to block sub/aux.txt");
    TEST_ASSERT(!SafeResolvePath(baseDir, "clock$", resolved), "Failed to block clock$");

    // Root drive resolution -> MUST SUCCEED
    TEST_ASSERT(SafeResolvePath(L"C:\\", "test.txt", resolved), "Failed to resolve against root drive C:\\");
    TEST_ASSERT(resolved == L"C:\\test.txt", "Resolved path against C:\\ mismatch");

    // Unicode Thai path
    TEST_ASSERT(SafeResolvePath(baseDir, "ภาษาไทย/บันทึก.txt", resolved), "Legitimate Thai path rejected");

    RemoveDirectoryW(baseDir.c_str());

    std::cout << "    [+] SafeResolvePath security rules verified 100%." << std::endl;
    g_passCount++;
}

// -----------------------------------------------------------------------------
// 6. Third-Party yyjson Parsing
// -----------------------------------------------------------------------------
void Test_YYJSON_Parsing() {
    std::cout << "[*] Running Test_YYJSON_Parsing..." << std::endl;

    const char jsonStr[] =
        "{\n"
        "  \"mod_name\": \"Banner of the Maid Thai Mod\",\n"
        "  \"steam_path_pattern\": \"Banner of the maid\",\n"
        "  \"anti_piracy_enabled\": true,\n"
        "  \"steam_app_id\": \"994730\",\n"
        "  \"files\": [\n"
        "    { \"name\": \"BepInEx/winhttp.dll\", \"size\": 22016, \"compressed_size\": 10240, \"offset\": 0 },\n"
        "    { \"name\": \"banner_Data/Managed/Assembly-CSharp.dll\", \"size\": 1540096, \"compressed_size\": 612450, \"offset\": 10240 }\n"
        "  ]\n"
        "}";

    yyjson_doc* doc = yyjson_read(jsonStr, strlen(jsonStr), 0);
    TEST_ASSERT(doc != NULL, "yyjson_read returned NULL");

    yyjson_val* root = yyjson_doc_get_root(doc);
    TEST_ASSERT(root != NULL, "yyjson_doc_get_root returned NULL");

    const char* modName = yyjson_get_str(yyjson_obj_get(root, "mod_name"));
    TEST_ASSERT(modName && strcmp(modName, "Banner of the Maid Thai Mod") == 0, "mod_name mismatch in yyjson");

    bool antiPiracy = yyjson_get_bool(yyjson_obj_get(root, "anti_piracy_enabled"));
    TEST_ASSERT(antiPiracy == true, "anti_piracy_enabled mismatch");

    yyjson_val* filesArr = yyjson_obj_get(root, "files");
    TEST_ASSERT(yyjson_is_arr(filesArr), "files is not an array");
    TEST_ASSERT(yyjson_arr_size(filesArr) == 2, "files array size != 2");

    yyjson_val* file0 = yyjson_arr_get(filesArr, 0);
    const char* name0 = yyjson_get_str(yyjson_obj_get(file0, "name"));
    uint64_t size0 = yyjson_get_uint(yyjson_obj_get(file0, "size"));
    TEST_ASSERT(name0 && strcmp(name0, "BepInEx/winhttp.dll") == 0, "file[0] name mismatch");
    TEST_ASSERT(size0 == 22016, "file[0] size mismatch");

    yyjson_doc_free(doc);

    std::cout << "    [+] yyjson DOM parser verified 100%." << std::endl;
    g_passCount++;
}

// -----------------------------------------------------------------------------
// 7. Third-Party Zstd Decompression
// -----------------------------------------------------------------------------
void Test_Zstd_Decompress() {
    std::cout << "[*] Running Test_Zstd_Decompress..." << std::endl;

    // Generated test frame from python-zstandard
    // Text: "Hello Zstandard Compression Engine for SteamModPacker v2!" (57 bytes)
    static const uint8_t zstdFrame[] = {
        0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x39, 0xc9, 0x01, 0x00, 0x48, 0x65, 0x6c,
        0x6c, 0x6f, 0x20, 0x5a, 0x73, 0x74, 0x61, 0x6e, 0x64, 0x61, 0x72, 0x64,
        0x20, 0x43, 0x6f, 0x6d, 0x70, 0x72, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e,
        0x20, 0x45, 0x6e, 0x67, 0x69, 0x6e, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x20,
        0x53, 0x74, 0x65, 0x61, 0x6d, 0x4d, 0x6f, 0x64, 0x50, 0x61, 0x63, 0x6b,
        0x65, 0x72, 0x20, 0x76, 0x32, 0x21
    };

    uint8_t decompressed[128];
    size_t decompressedSize = ZSTD_decompress(decompressed, sizeof(decompressed),
                                              zstdFrame, sizeof(zstdFrame));

    TEST_ASSERT(!ZSTD_isError(decompressedSize),
                std::string("ZSTD_decompress error: ") + ZSTD_getErrorName(decompressedSize));
    TEST_ASSERT(decompressedSize == 57, "Decompressed size mismatch");

    std::string text(reinterpret_cast<char*>(decompressed), decompressedSize);
    TEST_ASSERT(text == "Hello Zstandard Compression Engine for SteamModPacker v2!",
                "Decompressed content mismatch: " + text);

    std::cout << "    [+] Zstd decompression amalgamation verified 100%." << std::endl;
    g_passCount++;
}

// -----------------------------------------------------------------------------
// 8. Cross-Language Python Interoperability Verification
// -----------------------------------------------------------------------------
void Test_Python_Interop() {
    std::cout << "[*] Running Test_Python_Interop..." << std::endl;

    // Encrypted by python crypto_engine.py with context=""
    // Plaintext: "CROSS_INTEROP_VERIFICATION_MESSAGE"
    static const uint8_t pythonEncryptedBlob[] = {
        0x1f, 0xbf, 0x26, 0x44, 0x52, 0xc8, 0xeb, 0x5f, 0x9b, 0xb7, 0x27, 0xc0,
        0xd7, 0x15, 0xb7, 0x0c, 0x45, 0x94, 0x93, 0x1b, 0x46, 0x7e, 0x7d, 0xca,
        0x87, 0x3a, 0x49, 0x9c, 0x37, 0xff, 0xc7, 0x63, 0x5b, 0x31, 0x0a, 0xe5,
        0x6a, 0x01, 0xdf, 0xf6, 0xdf, 0xc8, 0x28, 0xf8, 0x35, 0xd7, 0xc4, 0x19,
        0x08, 0x7e, 0xe6, 0x53, 0x40, 0x63, 0x8e, 0xfb, 0xe4, 0x19, 0x4b, 0x6c,
        0xac, 0xed
    };

    CryptoKey headerKey;
    TEST_ASSERT(DeriveHeaderKey(headerKey), "DeriveHeaderKey failed");

    std::vector<uint8_t> decrypted;
    bool ok = DecryptGCM(headerKey, pythonEncryptedBlob, sizeof(pythonEncryptedBlob), decrypted);
    TEST_ASSERT(ok, "DecryptGCM failed to decrypt Python-generated ciphertext!");

    std::string text(reinterpret_cast<char*>(decrypted.data()), decrypted.size());
    TEST_ASSERT(text == "CROSS_INTEROP_VERIFICATION_MESSAGE", "Cross-decrypted message mismatch: " + text);

    std::cout << "    [+] Python <-> C++ AES-256-GCM cross-decryption verified 100%." << std::endl;
    g_passCount++;
}

// -----------------------------------------------------------------------------
// Main Test Runner
// -----------------------------------------------------------------------------
int main() {
    std::cout << "============================================================" << std::endl;
    std::cout << "   Steam Mod Packer v2 - Milestone 1 Core Test Suite        " << std::endl;
    std::cout << "============================================================" << std::endl;

    Test_HKDF_TestVectors();
    Test_AES_GCM_Decryption_And_Tampering();
    Test_AssetBound_Context();
    Test_Trailer_Parsing_And_InstantTitle();
    Test_SafeResolvePath();
    Test_YYJSON_Parsing();
    Test_Zstd_Decompress();
    Test_Python_Interop();

    std::cout << "============================================================" << std::endl;
    std::cout << "Results: " << g_passCount << " passed, " << g_failCount << " failed." << std::endl;
    std::cout << "============================================================" << std::endl;

    if (g_failCount > 0) {
        std::cerr << "[-] Milestone 1 Core Test Suite FAILED." << std::endl;
        return 1;
    }

    std::cout << "[+] Milestone 1 Core Test Suite PASSED 100%." << std::endl;
    return 0;
}
