#include "crypto_cng.h"
#include <algorithm>
#include <cctype>
#include <iomanip>
#include <sstream>

namespace ModPacker {

    // -------------------------------------------------------------------------
    // Obfuscated Entropy Seed Blocks (Identical to crypto_engine.py)
    // -------------------------------------------------------------------------
    static const uint8_t ENTROPY_BLOCK_A[32] = {
        0x9E, 0x37, 0x79, 0xB9, 0x7F, 0x4A, 0x7C, 0x15, 
        0x83, 0x2A, 0x5D, 0x6E, 0x1B, 0x93, 0x4C, 0x82,
        0xF1, 0x24, 0x68, 0xAC, 0x55, 0x33, 0x77, 0x99,
        0x12, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45
    };

    static const uint8_t ENTROPY_BLOCK_B[32] = {
        0xD4, 0x1A, 0x7C, 0x89, 0x2F, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01
    };

    // -------------------------------------------------------------------------
    // Low-Level Hash & HMAC Primitives
    // -------------------------------------------------------------------------
    bool ComputeSha256(const uint8_t* data, size_t dataLen, uint8_t outHash[32]) {
        BCRYPT_ALG_HANDLE hAlg = NULL;
        BCRYPT_HASH_HANDLE hHash = NULL;
        NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
        if (!BCRYPT_SUCCESS(status)) return false;

        status = BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0);
        if (BCRYPT_SUCCESS(status)) {
            status = BCryptHashData(hHash, (PUCHAR)data, (ULONG)dataLen, 0);
            if (BCRYPT_SUCCESS(status)) {
                status = BCryptFinishHash(hHash, outHash, 32, 0);
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return BCRYPT_SUCCESS(status);
    }

    bool ComputeHmacSha256(const uint8_t* key, size_t keyLen,
                           const uint8_t* data, size_t dataLen,
                           uint8_t outHmac[32]) {
        BCRYPT_ALG_HANDLE hAlg = NULL;
        BCRYPT_HASH_HANDLE hHash = NULL;
        NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
        if (!BCRYPT_SUCCESS(status)) return false;

        status = BCryptCreateHash(hAlg, &hHash, NULL, 0, (PUCHAR)key, (ULONG)keyLen, 0);
        if (BCRYPT_SUCCESS(status)) {
            status = BCryptHashData(hHash, (PUCHAR)data, (ULONG)dataLen, 0);
            if (BCRYPT_SUCCESS(status)) {
                status = BCryptFinishHash(hHash, outHmac, 32, 0);
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return BCRYPT_SUCCESS(status);
    }

    // -------------------------------------------------------------------------
    // HKDF-SHA256 Key Derivation Routine
    // -------------------------------------------------------------------------
    bool DeriveKeyDetailed(const std::string& context, KeyDerivationDetails& details) {
        // 1. Reconstruct part1 and part2 from entropy blocks
        for (size_t i = 0; i < 32; ++i) {
            details.part1[i] = static_cast<uint8_t>(((ENTROPY_BLOCK_A[i] ^ ((i * 37 + 0x5A) & 0xFF)) + (i * 13)) & 0xFF);
            details.part2[i] = static_cast<uint8_t>(((ENTROPY_BLOCK_B[i] ^ ((i * 37 + 0xA5) & 0xFF)) + (i * 13)) & 0xFF);
        }

        // 2. Derive dynamic salt: SHA-256(part2 + "_SaltDomain_" + part1)[:16]
        static const char saltDomain[] = "_SaltDomain_";
        size_t saltDomainLen = strlen(saltDomain);

        std::vector<uint8_t> saltInput;
        saltInput.reserve(32 + saltDomainLen + 32);
        saltInput.insert(saltInput.end(), details.part2, details.part2 + 32);
        saltInput.insert(saltInput.end(), reinterpret_cast<const uint8_t*>(saltDomain), reinterpret_cast<const uint8_t*>(saltDomain) + saltDomainLen);
        saltInput.insert(saltInput.end(), details.part1, details.part1 + 32);

        uint8_t fullSaltHash[32];
        if (!ComputeSha256(saltInput.data(), saltInput.size(), fullSaltHash)) {
            SecureZeroMemory(saltInput.data(), saltInput.size());
            return false;
        }
        memcpy(details.salt, fullSaltHash, 16);
        SecureZeroMemory(saltInput.data(), saltInput.size());
        SecureZeroMemory(fullSaltHash, sizeof(fullSaltHash));

        // 3. Construct IKM (Master Seed):
        // part1 (32B) + "SteamModPacker_SecEngine_v3.3_HKDF" (34B) + part2 (32B) + context
        static const char domainTag[] = "SteamModPacker_SecEngine_v3.3_HKDF";
        size_t domainTagLen = strlen(domainTag);

        std::vector<uint8_t> masterSeed;
        masterSeed.reserve(32 + domainTagLen + 32 + context.length());
        masterSeed.insert(masterSeed.end(), details.part1, details.part1 + 32);
        masterSeed.insert(masterSeed.end(), reinterpret_cast<const uint8_t*>(domainTag), reinterpret_cast<const uint8_t*>(domainTag) + domainTagLen);
        masterSeed.insert(masterSeed.end(), details.part2, details.part2 + 32);
        if (!context.empty()) {
            masterSeed.insert(masterSeed.end(), reinterpret_cast<const uint8_t*>(context.data()), reinterpret_cast<const uint8_t*>(context.data()) + context.length());
        }

        // 4. HKDF-Extract: PRK = HMAC-SHA256(salt, masterSeed)
        if (!ComputeHmacSha256(details.salt, 16, masterSeed.data(), masterSeed.size(), details.prk)) {
            SecureZeroMemory(masterSeed.data(), masterSeed.size());
            return false;
        }
        SecureZeroMemory(masterSeed.data(), masterSeed.size());

        // 5. HKDF-Expand: T(1) = HMAC-SHA256(PRK, info + 0x01)
        static const char infoStr[] = "SteamModPacker_AES256_Payload_Key";
        size_t infoStrLen = strlen(infoStr);

        std::vector<uint8_t> expandInput;
        expandInput.reserve(infoStrLen + 1);
        expandInput.insert(expandInput.end(), reinterpret_cast<const uint8_t*>(infoStr), reinterpret_cast<const uint8_t*>(infoStr) + infoStrLen);
        expandInput.push_back(0x01);

        bool expandSuccess = ComputeHmacSha256(details.prk, 32, expandInput.data(), expandInput.size(), details.key);
        SecureZeroMemory(expandInput.data(), expandInput.size());
        return expandSuccess;
    }

    bool DeriveKey(const std::string& context, CryptoKey& outKey) {
        KeyDerivationDetails details;
        bool ok = DeriveKeyDetailed(context, details);
        if (ok) {
            memcpy(outKey.data, details.key, 32);
        }
        SecureZeroMemory(&details, sizeof(details));
        return ok;
    }

    bool DeriveHeaderKey(CryptoKey& outKey) {
        return DeriveKey("", outKey);
    }

    // -------------------------------------------------------------------------
    // Asset-Bound Context Derivation
    // -------------------------------------------------------------------------
    static std::string CleanString(const std::string& str) {
        size_t start = 0;
        while (start < str.size() && isspace(static_cast<unsigned char>(str[start]))) ++start;
        size_t end = str.size();
        while (end > start && isspace(static_cast<unsigned char>(str[end - 1]))) --end;
        return str.substr(start, end - start);
    }

    static std::string ExtractTargetPattern(const std::string& pattern) {
        if (pattern.empty()) return "";
        std::string norm = pattern;
        for (char& c : norm) {
            if (c == '/') c = '\\';
        }
        while (!norm.empty() && norm.back() == '\\') {
            norm.pop_back();
        }
        size_t lastSlash = norm.find_last_of('\\');
        std::string base = (lastSlash == std::string::npos) ? norm : norm.substr(lastSlash + 1);
        base = CleanString(base);
        std::transform(base.begin(), base.end(), base.begin(), [](unsigned char c) {
            return static_cast<char>(tolower(c));
        });
        return base;
    }

    std::string GetAssetBoundContext(const std::wstring& gameDir,
                                    const std::string& appIdRaw,
                                    const std::string& targetPatternRaw) {
        std::string cleanAppId = CleanString(appIdRaw);
        std::string targetPattern = ExtractTargetPattern(targetPatternRaw);

        std::vector<uint8_t> sampleBytes;

        if (!gameDir.empty()) {
            std::wstring searchPattern = gameDir;
            if (searchPattern.back() != L'\\' && searchPattern.back() != L'/') {
                searchPattern += L'\\';
            }
            searchPattern += L"*.exe";

            WIN32_FIND_DATAW findData;
            HANDLE hFind = FindFirstFileW(searchPattern.c_str(), &findData);
            std::vector<std::wstring> candidateExes;

            // Exclude the running installer executable itself in case the user placed it inside gameDir
            wchar_t selfPath[MAX_PATH] = { 0 };
            std::wstring selfName;
            if (GetModuleFileNameW(NULL, selfPath, MAX_PATH) > 0) {
                std::wstring sp = selfPath;
                size_t sl = sp.find_last_of(L"\\/");
                selfName = (sl == std::wstring::npos) ? sp : sp.substr(sl + 1);
            }

            if (hFind != INVALID_HANDLE_VALUE) {
                do {
                    if (!(findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                        if (!selfName.empty() && _wcsicmp(findData.cFileName, selfName.c_str()) == 0) {
                            continue;
                        }
                        candidateExes.push_back(findData.cFileName);
                    }
                } while (FindNextFileW(hFind, &findData));
                FindClose(hFind);
            }

            if (!candidateExes.empty()) {
                // Sort ascending alphabetically to guarantee identical order across platforms
                std::sort(candidateExes.begin(), candidateExes.end());

                std::wstring selectedExe;
                for (const auto& exe : candidateExes) {
                    std::string exeNameLower;
                    for (wchar_t wc : exe) {
                        exeNameLower += static_cast<char>(tolower(static_cast<unsigned char>(wc)));
                    }
                    if (!targetPattern.empty() && exeNameLower.find(targetPattern) != std::string::npos) {
                        selectedExe = exe;
                        break;
                    }
                }
                if (selectedExe.empty()) {
                    selectedExe = candidateExes[0];
                }

                std::wstring fullExePath = gameDir;
                if (fullExePath.back() != L'\\' && fullExePath.back() != L'/') {
                    fullExePath += L'\\';
                }
                fullExePath += selectedExe;

                HANDLE hFile = CreateFileW(fullExePath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
                                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hFile != INVALID_HANDLE_VALUE) {
                    uint8_t buf[256];
                    DWORD bytesRead = 0;
                    if (ReadFile(hFile, buf, 256, &bytesRead, NULL) && bytesRead > 0) {
                        sampleBytes.assign(buf, buf + bytesRead);
                    }
                    CloseHandle(hFile);
                }
            }
        }

        // SHA-256(sample_bytes + clean_app_id + target_pattern + "_AssetBoundSignature_v4.1")
        static const char sigDomain[] = "_AssetBoundSignature_v4.1";
        size_t sigDomainLen = strlen(sigDomain);

        std::vector<uint8_t> hashInput;
        hashInput.reserve(sampleBytes.size() + cleanAppId.size() + targetPattern.size() + sigDomainLen);
        hashInput.insert(hashInput.end(), sampleBytes.begin(), sampleBytes.end());
        hashInput.insert(hashInput.end(), reinterpret_cast<const uint8_t*>(cleanAppId.data()),
                         reinterpret_cast<const uint8_t*>(cleanAppId.data()) + cleanAppId.size());
        hashInput.insert(hashInput.end(), reinterpret_cast<const uint8_t*>(targetPattern.data()),
                         reinterpret_cast<const uint8_t*>(targetPattern.data()) + targetPattern.size());
        hashInput.insert(hashInput.end(), reinterpret_cast<const uint8_t*>(sigDomain),
                         reinterpret_cast<const uint8_t*>(sigDomain) + sigDomainLen);

        uint8_t digest[32];
        ComputeSha256(hashInput.data(), hashInput.size(), digest);
        SecureZeroMemory(hashInput.data(), hashInput.size());

        // First 12 bytes of digest converted to 24 hex characters
        std::ostringstream oss;
        oss << "AssetBinding_" << cleanAppId << "_";
        for (size_t i = 0; i < 12; ++i) {
            oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(digest[i]);
        }
        SecureZeroMemory(digest, sizeof(digest));
        return oss.str();
    }

    bool DeriveAssetBoundKey(const std::wstring& gameDir,
                             const std::string& appId,
                             const std::string& targetPattern,
                             CryptoKey& outKey) {
        std::string context = GetAssetBoundContext(gameDir, appId, targetPattern);
        return DeriveKey(context, outKey);
    }

    // -------------------------------------------------------------------------
    // AES-256-GCM Authenticated Encryption & Decryption (CNG)
    // -------------------------------------------------------------------------
    bool DecryptGCM(const CryptoKey& key,
                    const uint8_t* blob,
                    size_t blobSize,
                    std::vector<uint8_t>& outPlaintext) {
        // Minimum valid blob: 12B Nonce + 16B Auth Tag = 28 bytes
        if (!blob || blobSize < 28) return false;

        const uint8_t* nonce = blob;
        const uint8_t* ciphertext = blob + 12;
        size_t cipherLen = blobSize - 28;
        const uint8_t* tag = blob + blobSize - 16;

        BCRYPT_ALG_HANDLE hAlg = NULL;
        BCRYPT_KEY_HANDLE hKey = NULL;
        NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
        if (!BCRYPT_SUCCESS(status)) return false;

        status = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                                   (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                                   sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
        if (!BCRYPT_SUCCESS(status)) {
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        status = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, (PUCHAR)key.data, 32, 0);
        if (!BCRYPT_SUCCESS(status)) {
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
        BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
        authInfo.pbNonce = (PUCHAR)nonce;
        authInfo.cbNonce = 12;
        authInfo.pbAuthData = NULL;
        authInfo.cbAuthData = 0;
        authInfo.pbTag = (PUCHAR)tag;
        authInfo.cbTag = 16;
        authInfo.pbMacContext = NULL;
        authInfo.cbMacContext = 0;

        outPlaintext.resize(cipherLen);
        ULONG cbResult = 0;
        uint8_t dummy = 0;
        PUCHAR pbOut = (cipherLen == 0) ? &dummy : outPlaintext.data();
        status = BCryptDecrypt(hKey, (PUCHAR)ciphertext, (ULONG)cipherLen,
                               &authInfo, NULL, 0,
                               pbOut, (ULONG)cipherLen, &cbResult, 0);

        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);

        if (status != STATUS_SUCCESS) {
            SecureZeroMemory(outPlaintext.data(), outPlaintext.size());
            outPlaintext.clear();
            return false;
        }

        if (cbResult != cipherLen) {
            outPlaintext.resize(cbResult);
        }
        return true;
    }

    bool EncryptGCM(const CryptoKey& key,
                    const uint8_t* plaintext,
                    size_t plaintextSize,
                    std::vector<uint8_t>& outBlob) {
        BCRYPT_ALG_HANDLE hAlg = NULL;
        BCRYPT_KEY_HANDLE hKey = NULL;
        NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
        if (!BCRYPT_SUCCESS(status)) return false;

        status = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                                   (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                                   sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
        if (!BCRYPT_SUCCESS(status)) {
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        status = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, (PUCHAR)key.data, 32, 0);
        if (!BCRYPT_SUCCESS(status)) {
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        uint8_t nonce[12];
        status = BCryptGenRandom(NULL, nonce, 12, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!BCRYPT_SUCCESS(status)) {
            BCryptDestroyKey(hKey);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        outBlob.resize(12 + plaintextSize + 16);
        memcpy(outBlob.data(), nonce, 12);

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
        BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
        authInfo.pbNonce = nonce;
        authInfo.cbNonce = 12;
        authInfo.pbAuthData = NULL;
        authInfo.cbAuthData = 0;
        authInfo.pbTag = outBlob.data() + 12 + plaintextSize;
        authInfo.cbTag = 16;
        authInfo.pbMacContext = NULL;
        authInfo.cbMacContext = 0;

        ULONG cbResult = 0;
        status = BCryptEncrypt(hKey, (PUCHAR)plaintext, (ULONG)plaintextSize,
                               &authInfo, NULL, 0,
                               outBlob.data() + 12, (ULONG)plaintextSize, &cbResult, 0);

        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);

        if (!BCRYPT_SUCCESS(status)) {
            outBlob.clear();
            return false;
        }
        return true;
    }

} // namespace ModPacker
