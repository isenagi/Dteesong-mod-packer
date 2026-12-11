#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ModPacker {

    // 16-byte Raw High-Entropy Binary Signature for Dual-Chunk Format v3.2 / v4.1
    extern const uint8_t DUAL_SIGNATURE_BYTES[16];

    // 64-bit Cryptographic Length Obfuscation Mask
    extern const uint64_t LENGTH_XOR_MASK;

    // Fixed 32-byte Dual-Chunk Trailer: [masked_header: 8B] + [masked_body: 8B] + [sig: 16B]
    const size_t DUAL_TRAILER_SIZE = 32;

    struct DualTrailer {
        uint64_t headerSize = 0;
        uint64_t bodySize = 0;
        std::string title;
        size_t headerOffset = 0;
        size_t bodyOffset = 0;
    };

    // Parses the Dual-Chunk trailer from a file on disk
    bool ParseTrailer(const std::wstring& exePath, DualTrailer& outTrailer);

    // High-speed Instant Title reader (<0.01ms) for splash screen display
    bool ReadInstantTitle(const std::wstring& exePath, std::string& outTitle);

    // Parses the Dual-Chunk trailer from an in-memory buffer
    bool ParseTrailerFromData(const uint8_t* data, size_t fileSize, DualTrailer& outTrailer);

    // Helper: Encodes a Dual-Chunk trailer (useful for packing and test harnesses)
    std::vector<uint8_t> EncodeDualTrailer(uint64_t headerSize, uint64_t bodySize, const std::string& title);

} // namespace ModPacker
