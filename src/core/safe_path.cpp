#include "safe_path.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cctype>
#include <string>
#include <vector>

namespace ModPacker {

    static bool IsDosDeviceName(const std::string& component) {
        size_t dotPos = component.find('.');
        std::string stem = (dotPos == std::string::npos) ? component : component.substr(0, dotPos);
        while (!stem.empty() && (stem.back() == ' ' || stem.back() == '.')) {
            stem.pop_back();
        }
        if (stem.empty()) return false;
        std::string upper;
        for (char c : stem) {
            upper += static_cast<char>(toupper(static_cast<unsigned char>(c)));
        }
        if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL" || upper == "CLOCK$") {
            return true;
        }
        if (upper.size() == 4) {
            if ((upper.substr(0, 3) == "COM" || upper.substr(0, 3) == "LPT") &&
                upper[3] >= '1' && upper[3] <= '9') {
                return true;
            }
        }
        return false;
    }

    bool SafeResolvePath(const std::wstring& baseDir, const std::string& relPathUtf8, std::wstring& outResolvedPath) {
        outResolvedPath.clear();

        // 1. Basic validation: non-empty, no embedded null bytes
        if (baseDir.empty() || relPathUtf8.empty()) {
            return false;
        }
        if (relPathUtf8.find('\0') != std::string::npos) {
            return false;
        }

        // 2. Reject absolute paths, drive letters, and leading slashes
        if (relPathUtf8.front() == '/' || relPathUtf8.front() == '\\' || relPathUtf8.find(':') != std::string::npos) {
            return false;
        }

        // 3. Tokenize by slashes and strictly reject any component equal to ".." or DOS device names
        std::string token;
        for (char c : relPathUtf8) {
            if (c == '/' || c == '\\') {
                if (token == ".." || IsDosDeviceName(token)) {
                    return false;
                }
                token.clear();
            } else {
                token += c;
            }
        }
        if (token == ".." || IsDosDeviceName(token)) {
            return false;
        }

        // 4. Convert UTF-8 relPath to UTF-16 wide string
        int wlen = MultiByteToWideChar(CP_UTF8, 0, relPathUtf8.c_str(), -1, NULL, 0);
        if (wlen <= 0) return false;

        std::wstring relPathWide(wlen, 0);
        MultiByteToWideChar(CP_UTF8, 0, relPathUtf8.c_str(), -1, &relPathWide[0], wlen);
        while (!relPathWide.empty() && relPathWide.back() == L'\0') {
            relPathWide.pop_back();
        }
        if (relPathWide.empty()) return false;

        // 5. Canonicalize base directory
        wchar_t canonicalBase[MAX_PATH * 4] = { 0 };
        DWORD lenBase = GetFullPathNameW(baseDir.c_str(), MAX_PATH * 4, canonicalBase, NULL);
        if (lenBase == 0 || lenBase >= MAX_PATH * 4) return false;

        // Strip trailing slash unless root drive (e.g. "C:\")
        size_t baseLen = wcslen(canonicalBase);
        if (baseLen > 3 && canonicalBase[baseLen - 1] == L'\\') {
            canonicalBase[baseLen - 1] = L'\0';
            baseLen--;
        }

        // 6. Combine canonical base and normalized relative path
        std::wstring combined = canonicalBase;
        if (combined.back() != L'\\') {
            combined += L'\\';
        }
        for (wchar_t wc : relPathWide) {
            if (wc == L'/') combined += L'\\';
            else combined += wc;
        }

        // 7. Canonicalize target path
        wchar_t canonicalTarget[MAX_PATH * 4] = { 0 };
        DWORD lenTarget = GetFullPathNameW(combined.c_str(), MAX_PATH * 4, canonicalTarget, NULL);
        if (lenTarget == 0 || lenTarget >= MAX_PATH * 4) return false;

        // 8. Strict Prefix Containment Check: canonicalTarget must start with canonicalBase
        if (_wcsnicmp(canonicalTarget, canonicalBase, baseLen) != 0) {
            return false;
        }
        if (canonicalBase[baseLen - 1] == L'\\') {
            // canonicalBase already contains trailing slash (e.g. "C:\")
            // Nothing extra required after baseLen
        } else {
            if (canonicalTarget[baseLen] != L'\\' && canonicalTarget[baseLen] != L'\0') {
                return false;
            }
        }

        // 9. Reparse-Point / Junction / Symlink Defense (SEC-P1):
        // Check every existing path component from baseDir down to canonicalTarget.
        // If any component inside baseDir (or baseDir itself) is a Junction or Symbolic Link, reject.
        DWORD baseAttrs = GetFileAttributesW(canonicalBase);
        if (baseAttrs != INVALID_FILE_ATTRIBUTES && (baseAttrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            return false;
        }

        std::wstring walkPath = canonicalBase;
        size_t pos = baseLen;
        std::wstring targetStr(canonicalTarget);
        if (pos < targetStr.size() && targetStr[pos] == L'\\') {
            ++pos;
        }
        while (pos < targetStr.size()) {
            size_t nextSlash = targetStr.find(L'\\', pos);
            std::wstring part = (nextSlash == std::wstring::npos)
                ? targetStr.substr(pos)
                : targetStr.substr(pos, nextSlash - pos);
            if (!part.empty()) {
                if (walkPath.back() != L'\\') walkPath += L'\\';
                walkPath += part;
                DWORD attrs = GetFileAttributesW(walkPath.c_str());
                if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    return false;
                }
            }
            if (nextSlash == std::wstring::npos) break;
            pos = nextSlash + 1;
        }

        outResolvedPath = canonicalTarget;
        return true;
    }

} // namespace ModPacker
