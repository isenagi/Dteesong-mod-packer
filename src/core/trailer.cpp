#include "trailer.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstring>

namespace ModPacker {

    const uint8_t DUAL_SIGNATURE_BYTES[16] = {
        0x5C, 0xE1, 0x82, 0x9D, 0x34, 0xF7, 0x0A, 0x6B,
        0x93, 0x1E, 0xCA, 0x48, 0x72, 0xDF, 0xB5, 0x06
    };

    const uint64_t LENGTH_XOR_MASK = 0xA5C39E28B714D65FULL;

    static inline uint64_t ReadBE64(const uint8_t* p) {
        return (static_cast<uint64_t>(p[0]) << 56) |
               (static_cast<uint64_t>(p[1]) << 48) |
               (static_cast<uint64_t>(p[2]) << 40) |
               (static_cast<uint64_t>(p[3]) << 32) |
               (static_cast<uint64_t>(p[4]) << 24) |
               (static_cast<uint64_t>(p[5]) << 16) |
               (static_cast<uint64_t>(p[6]) << 8)  |
               (static_cast<uint64_t>(p[7]));
    }

    static inline uint16_t ReadBE16(const uint8_t* p) {
        return (static_cast<uint16_t>(p[0]) << 8) |
               (static_cast<uint16_t>(p[1]));
    }

    static inline void WriteBE64(uint8_t* p, uint64_t v) {
        p[0] = static_cast<uint8_t>((v >> 56) & 0xFF);
        p[1] = static_cast<uint8_t>((v >> 48) & 0xFF);
        p[2] = static_cast<uint8_t>((v >> 40) & 0xFF);
        p[3] = static_cast<uint8_t>((v >> 32) & 0xFF);
        p[4] = static_cast<uint8_t>((v >> 24) & 0xFF);
        p[5] = static_cast<uint8_t>((v >> 16) & 0xFF);
        p[6] = static_cast<uint8_t>((v >> 8) & 0xFF);
        p[7] = static_cast<uint8_t>(v & 0xFF);
    }

    static inline void WriteBE16(uint8_t* p, uint16_t v) {
        p[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
        p[1] = static_cast<uint8_t>(v & 0xFF);
    }

    bool ParseTrailerFromData(const uint8_t* data, size_t fileSize, DualTrailer& outTrailer) {
        if (!data || fileSize < DUAL_TRAILER_SIZE) return false;

        // 1. Verify 16-byte signature at EOF - 16
        const uint8_t* sigPtr = data + (fileSize - 16);
        if (memcmp(sigPtr, DUAL_SIGNATURE_BYTES, 16) != 0) {
            return false;
        }

        // 2. Read masked_header and masked_body
        const uint8_t* trailerPtr = data + (fileSize - 32);
        uint64_t maskedHeader = ReadBE64(trailerPtr);
        uint64_t maskedBody = ReadBE64(trailerPtr + 8);

        uint64_t headerSize = maskedHeader ^ LENGTH_XOR_MASK;
        uint64_t bodySize = maskedBody ^ LENGTH_XOR_MASK;

        // 3. Security Boundary Checks (SEC-05 Decompression Bomb / Memory DoS)
        if (headerSize == 0 || headerSize > (20ULL * 1024 * 1024)) return false;
        if (bodySize == 0 || bodySize > (100ULL * 1024 * 1024 * 1024)) return false;

        // 4. Instant Title Tag extraction
        size_t titleExtra = 0;
        outTrailer.title.clear();

        if (fileSize >= 34) {
            uint16_t titleLen = ReadBE16(data + (fileSize - 34));
            if (titleLen <= 128 && fileSize >= (34ULL + titleLen)) {
                if (titleLen > 0) {
                    const char* titleBytes = reinterpret_cast<const char*>(data + (fileSize - 34 - titleLen));
                    outTrailer.title.assign(titleBytes, titleLen);
                }
                titleExtra = 2 + titleLen;
            }
        }

        size_t trailerTotalSpan = DUAL_TRAILER_SIZE + titleExtra;
        if (fileSize < (trailerTotalSpan + bodySize + headerSize)) return false;

        outTrailer.headerSize = headerSize;
        outTrailer.bodySize = bodySize;
        outTrailer.bodyOffset = fileSize - trailerTotalSpan - static_cast<size_t>(bodySize);
        outTrailer.headerOffset = outTrailer.bodyOffset - static_cast<size_t>(headerSize);

        return true;
    }

    bool ParseTrailer(const std::wstring& exePath, DualTrailer& outTrailer) {
        HANDLE hFile = CreateFileW(exePath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return false;

        LARGE_INTEGER liSize;
        if (!GetFileSizeEx(hFile, &liSize) || liSize.QuadPart < static_cast<LONGLONG>(DUAL_TRAILER_SIZE)) {
            CloseHandle(hFile);
            return false;
        }

        uint64_t fileSize = static_cast<uint64_t>(liSize.QuadPart);

        // Read last 256 bytes (sufficient to cover 32B trailer + 2B len + up to 128B title)
        size_t readTail = (fileSize < 256) ? static_cast<size_t>(fileSize) : 256;
        LARGE_INTEGER liOffset;
        liOffset.QuadPart = static_cast<LONGLONG>(fileSize - readTail);
        if (!SetFilePointerEx(hFile, liOffset, NULL, FILE_BEGIN)) {
            CloseHandle(hFile);
            return false;
        }

        std::vector<uint8_t> tailBuf(readTail);
        DWORD bytesRead = 0;
        if (!ReadFile(hFile, tailBuf.data(), static_cast<DWORD>(readTail), &bytesRead, NULL) || bytesRead != readTail) {
            CloseHandle(hFile);
            return false;
        }

        CloseHandle(hFile);

        // Check signature at tailBuf[readTail - 16]
        if (memcmp(tailBuf.data() + (readTail - 16), DUAL_SIGNATURE_BYTES, 16) != 0) {
            return false;
        }

        uint64_t maskedHeader = ReadBE64(tailBuf.data() + (readTail - 32));
        uint64_t maskedBody = ReadBE64(tailBuf.data() + (readTail - 24));

        uint64_t headerSize = maskedHeader ^ LENGTH_XOR_MASK;
        uint64_t bodySize = maskedBody ^ LENGTH_XOR_MASK;

        if (headerSize == 0 || headerSize > (20ULL * 1024 * 1024)) return false;
        if (bodySize == 0 || bodySize > (100ULL * 1024 * 1024 * 1024)) return false;

        size_t titleExtra = 0;
        outTrailer.title.clear();

        if (readTail >= 34) {
            uint16_t titleLen = ReadBE16(tailBuf.data() + (readTail - 34));
            if (titleLen <= 128 && readTail >= (34 + titleLen)) {
                if (titleLen > 0) {
                    const char* titleBytes = reinterpret_cast<const char*>(tailBuf.data() + (readTail - 34 - titleLen));
                    outTrailer.title.assign(titleBytes, titleLen);
                }
                titleExtra = 2 + titleLen;
            }
        }

        size_t trailerTotalSpan = DUAL_TRAILER_SIZE + titleExtra;
        if (fileSize < (trailerTotalSpan + bodySize + headerSize)) return false;

        outTrailer.headerSize = headerSize;
        outTrailer.bodySize = bodySize;
        outTrailer.bodyOffset = static_cast<size_t>(fileSize - trailerTotalSpan - bodySize);
        outTrailer.headerOffset = static_cast<size_t>(outTrailer.bodyOffset - headerSize);

        return true;
    }

    bool ReadInstantTitle(const std::wstring& exePath, std::string& outTitle) {
        outTitle.clear();
        HANDLE hFile = CreateFileW(exePath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return false;

        LARGE_INTEGER liSize;
        if (!GetFileSizeEx(hFile, &liSize) || liSize.QuadPart < 34) {
            CloseHandle(hFile);
            return false;
        }

        uint64_t fileSize = static_cast<uint64_t>(liSize.QuadPart);
        size_t readTail = (fileSize < 256) ? static_cast<size_t>(fileSize) : 256;
        LARGE_INTEGER liOffset;
        liOffset.QuadPart = static_cast<LONGLONG>(fileSize - readTail);
        if (!SetFilePointerEx(hFile, liOffset, NULL, FILE_BEGIN)) {
            CloseHandle(hFile);
            return false;
        }

        uint8_t tailBuf[256];
        DWORD bytesRead = 0;
        if (!ReadFile(hFile, tailBuf, static_cast<DWORD>(readTail), &bytesRead, NULL) || bytesRead != readTail) {
            CloseHandle(hFile);
            return false;
        }
        CloseHandle(hFile);

        if (memcmp(tailBuf + (readTail - 16), DUAL_SIGNATURE_BYTES, 16) != 0) {
            return false;
        }

        uint16_t titleLen = ReadBE16(tailBuf + (readTail - 34));
        if (titleLen > 0 && titleLen <= 128 && readTail >= (34 + titleLen)) {
            outTitle.assign(reinterpret_cast<const char*>(tailBuf + (readTail - 34 - titleLen)), titleLen);
            return true;
        }

        return false;
    }

    std::vector<uint8_t> EncodeDualTrailer(uint64_t headerSize, uint64_t bodySize, const std::string& title) {
        std::string titleTrunc = title.substr(0, 128);
        uint16_t titleLen = static_cast<uint16_t>(titleTrunc.size());
        uint64_t maskedHeader = headerSize ^ LENGTH_XOR_MASK;
        uint64_t maskedBody = bodySize ^ LENGTH_XOR_MASK;

        std::vector<uint8_t> trailer;
        trailer.reserve(titleLen + 2 + 8 + 8 + 16);

        if (titleLen > 0) {
            trailer.insert(trailer.end(), titleTrunc.begin(), titleTrunc.end());
        }
        uint8_t lenBuf[2];
        WriteBE16(lenBuf, titleLen);
        trailer.insert(trailer.end(), lenBuf, lenBuf + 2);

        uint8_t hdrBuf[8];
        WriteBE64(hdrBuf, maskedHeader);
        trailer.insert(trailer.end(), hdrBuf, hdrBuf + 8);

        uint8_t bodyBuf[8];
        WriteBE64(bodyBuf, maskedBody);
        trailer.insert(trailer.end(), bodyBuf, bodyBuf + 8);

        trailer.insert(trailer.end(), DUAL_SIGNATURE_BYTES, DUAL_SIGNATURE_BYTES + 16);
        return trailer;
    }

} // namespace ModPacker
