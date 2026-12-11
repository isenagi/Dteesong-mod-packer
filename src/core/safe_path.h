#pragma once

#include <string>

namespace ModPacker {

    // Resolves and canonicalizes relPath relative to baseDir.
    // Strictly blocks path traversal ('..'), absolute paths, drive letters, leading slashes, and null bytes.
    // Returns true on success and populates outResolvedPath with the canonical absolute path.
    // Returns false if any security violation occurs or if path escapes baseDir.
    bool SafeResolvePath(const std::wstring& baseDir, const std::string& relPathUtf8, std::wstring& outResolvedPath);

} // namespace ModPacker
