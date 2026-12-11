#include <iostream>
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <bcrypt.h>
#include "../src/core/crypto_cng.h"

#pragma comment(lib, "bcrypt.lib")
using namespace ModPacker;

bool DecryptGCM_Fixed(const CryptoKey& key,
                      const uint8_t* blob,
                      size_t blobSize,
                      std::vector<uint8_t>& outPlaintext) {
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
    PUCHAR pOutput = (cipherLen > 0) ? outPlaintext.data() : &dummy;

    status = BCryptDecrypt(hKey, (PUCHAR)ciphertext, (ULONG)cipherLen,
                           &authInfo, NULL, 0,
                           pOutput, (ULONG)cipherLen, &cbResult, 0);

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

int main() {
    CryptoKey key;
    DeriveHeaderKey(key);

    uint8_t garbage[28] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04 };
    std::vector<uint8_t> out;

    bool origResult = DecryptGCM(key, garbage, 28, out);
    std::cout << "Original DecryptGCM on 28-byte garbage: " << (origResult ? "TRUE (VULNERABLE)" : "FALSE (SAFE)") << std::endl;

    bool fixedResult = DecryptGCM_Fixed(key, garbage, 28, out);
    std::cout << "Fixed DecryptGCM on 28-byte garbage: " << (fixedResult ? "TRUE (VULNERABLE)" : "FALSE (SAFE)") << std::endl;

    // Test genuine 0-byte encryption/decryption roundtrip with fixed logic
    std::vector<uint8_t> validBlob;
    EncryptGCM(key, nullptr, 0, validBlob);
    std::cout << "Valid 0-byte blob size: " << validBlob.size() << std::endl;

    bool genuineFixed = DecryptGCM_Fixed(key, validBlob.data(), validBlob.size(), out);
    std::cout << "Fixed DecryptGCM on genuine 0-byte blob: " << (genuineFixed ? "TRUE (CORRECT)" : "FALSE (BROKEN)") << std::endl;

    // Tamper genuine blob tag
    validBlob.back() ^= 0x01;
    bool tamperedFixed = DecryptGCM_Fixed(key, validBlob.data(), validBlob.size(), out);
    std::cout << "Fixed DecryptGCM on tampered 0-byte blob: " << (tamperedFixed ? "TRUE (VULNERABLE)" : "FALSE (SAFE)") << std::endl;

    return 0;
}
