#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <bcrypt.h>

#include <cstdint>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace ModPacker {

    // 32-byte Cryptographic Key with RAII SecureZeroMemory wipe
    struct CryptoKey {
        uint8_t data[32];

        CryptoKey() {
            SecureZeroMemory(data, sizeof(data));
        }

        ~CryptoKey() {
            SecureZeroMemory(data, sizeof(data));
        }

        // Prevent unintentional copy-leaving keys in memory
        CryptoKey(const CryptoKey& other) {
            memcpy(data, other.data, sizeof(data));
        }

        CryptoKey& operator=(const CryptoKey& other) {
            if (this != &other) {
                memcpy(data, other.data, sizeof(data));
            }
            return *this;
        }
    };

    // Low-level Hash & HMAC Primitives (CNG)
    bool ComputeSha256(const uint8_t* data, size_t dataLen, uint8_t outHash[32]);
    bool ComputeHmacSha256(const uint8_t* key, size_t keyLen,
                           const uint8_t* data, size_t dataLen,
                           uint8_t outHmac[32]);

    // RFC 5869 HKDF-SHA256 Key Derivation
    // Derives 256-bit AES key using dynamic seed reconstruction and domain context
    bool DeriveKey(const std::string& context, CryptoKey& outKey);
    bool DeriveHeaderKey(CryptoKey& outKey);

    // Asset-Bound Context Derivation
    // Scans game directory for matching .exe, reads first 256 bytes, and computes SHA-256 digest
    std::string GetAssetBoundContext(const std::wstring& gameDir,
                                    const std::string& appId,
                                    const std::string& targetPattern);

    bool DeriveAssetBoundKey(const std::wstring& gameDir,
                             const std::string& appId,
                             const std::string& targetPattern,
                             CryptoKey& outKey);

    // AES-256-GCM Authenticated Encryption & Decryption (CNG)
    // Blob Layout: [12B Nonce] + [Ciphertext: blobSize - 28] + [16B Auth Tag]
    bool DecryptGCM(const CryptoKey& key,
                    const uint8_t* blob,
                    size_t blobSize,
                    std::vector<uint8_t>& outPlaintext);

    bool EncryptGCM(const CryptoKey& key,
                    const uint8_t* plaintext,
                    size_t plaintextSize,
                    std::vector<uint8_t>& outBlob);

    // Diagnostic/Test helper exposing intermediate steps for verification against test vectors
    struct KeyDerivationDetails {
        uint8_t part1[32];
        uint8_t part2[32];
        uint8_t salt[16];
        uint8_t prk[32];
        uint8_t key[32];
    };
    bool DeriveKeyDetailed(const std::string& context, KeyDerivationDetails& details);

} // namespace ModPacker
