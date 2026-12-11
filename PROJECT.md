# Project: Native C++ Extractor (`bin\extractor.exe`)

## Architecture
The native C++ Extractor replaces the legacy ~42MB PyInstaller Python executable with a compact (<1.5MB, tested ~220KB), secure, and high-performance native Win32/C++ application.
It interfaces directly with Windows CNG (`bcrypt.dll`), `WinVerifyTrust` (`wintrust.dll`/`crypt32.dll`), DWM (`dwmapi.dll`), GDI+ (`gdiplus.dll`), and pure C amalgamations (`yyjson`, `zstddeclib`).

### System Component Breakdown:
- **`src/core/crypto_cng.h / .cpp`**:
  - Windows Cryptography Next Generation (CNG / `bcrypt.lib`).
  - HKDF-SHA256 (RFC 5869) key derivation (Extract + Expand).
  - AES-256-GCM authenticated decryption with 12-byte nonce, 16-byte auth tag, AAD=NULL.
  - Asset-Bound context derivation (SHA-256 hash of 256-byte PE header + AppID + target pattern + `_AssetBoundSignature_v4.1`).
  - Zeroization: `SecureZeroMemory` on all key, hash, and sensitive plaintext buffers immediately after use.
- **`src/core/trailer.h / .cpp`**:
  - Dual-Chunk trailer decoding (32-byte fixed trailer + instant title tag).
  - 64-bit Big-Endian length masking using XOR mask `0xA5C39E28B714D65F`.
  - Signature verification (`0x5C, 0xE1, 0x82, 0x9D, 0x34, 0xF7, 0x0A, 0x6B, 0x93, 0x1E, 0xCA, 0x48, 0x72, 0xDF, 0xB5, 0x06`).
  - Instant title reading (<0.01ms) from `EOF - 34 - title_len` without payload decryption.
- **`src/core/extractor_engine.h / .cpp`**:
  - Zstandard frame decompression per file frame via single-file amalgamation (`zstddeclib.c`).
  - Manifest JSON parsing via single-file amalgamation (`yyjson.h`/`yyjson.c`).
  - Strict `SafeResolvePath` (rejects `:`, `\0`, `..`, absolute paths, leading slashes).
  - Non-destructive backup protocol: NEVER overwrite an existing `.bak` file.
  - Atomic installation: writes `.tmp` file and replaces via `MoveFileExW`.
  - Full uninstallation: restores `.bak` files, deletes mod files, and prunes empty parent folders recursively.
- **`src/core/steam_detector.h / .cpp`**:
  - Registry inspection (`HKCU\Software\Valve\Steam\SteamPath` and HKLM).
  - Pure C/C++ `libraryfolders.vdf` parser and `appmanifest_<appid>.acf` matcher.
  - Resolves target game install directories across all Steam library drives.
- **`src/core/authenticode.h / .cpp`**:
  - `WinVerifyTrust` / `crypt32.lib` digital signature verification for game executable/DLLs (`steam_api.dll`).
- **`src/ui/splash_window.h / .cpp`**:
  - Frameless 420x260 topmost splash window.
  - Smooth 3-second circular countdown arc drawn via GDI+ (anti-aliased 110x110 arc, 6px width).
  - Instant title rendering and click/key dismiss to launch main window immediately.
- **`src/ui/main_window.h / .cpp`**:
  - Win32 native dark mode (`DWMWA_USE_IMMERSIVE_DARK_MODE`, Slate-900 caption `0x002A170F`).
  - Game directory input, Browse button (`IFileOpenDialog`), progress bar, log console, Install and Uninstall buttons.
- **`src/main.cpp`**:
  - `wWinMain` entry point, command-line argument parsing (`--install <dir>`, `--uninstall <dir>` for headless CI/testing), splash/GUI coordination.
- **`build.bat`**:
  - Pure ASCII MSVC 2022 build script compiling all translation units with static CRT `/MT /O1 /DNDEBUG /GL /Gw /Gy` and linking required system libraries to produce `bin\extractor.exe`.

---

## Feature Inventory
Every feature from the user request and survey is cataloged and assigned to a specific milestone.

| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| F1 | Dual-Chunk Trailer & Instant Title Parser | Decode 32-byte trailer, 64-bit XOR mask, signature check, instant title extraction | M1 | Survey 1, ORIGINAL_REQUEST §2.1 |
| F2 | BCrypt CNG HKDF-SHA256 & AES-256-GCM | Windows CNG cryptography, dynamic seeds, constant salt, AES-256-GCM decryption | M1 | Survey 1, ORIGINAL_REQUEST §2.2 |
| F3 | Asset-Bound Context Derivation | SHA-256 hash over first 256 bytes of target game .exe + AppID + pattern + salt | M1 | Survey 1, ORIGINAL_REQUEST §2.2 |
| F4 | Zstd Decompression & yyjson Manifest Parsing | Single-file zstd decompression per file + yyjson manifest schema parsing | M1 | Survey 1, Survey 3, ORIGINAL_REQUEST §2.3 |
| F5 | Safe Path Resolution (Zip Slip Prevention) | Strict SafeResolvePath blocking path traversal, absolute paths, and drive injection | M1 | Survey 2, ORIGINAL_REQUEST §2.2 |
| F6 | Non-Destructive Backup Management | Preserve existing vanilla files; never overwrite existing `.bak` on reinstall | M2 | Survey 2, ORIGINAL_REQUEST §2.2 |
| F7 | Atomic File Installation & Extraction Engine | Atomic file writing (.tmp -> final), progress callback, file size bounds | M2 | Survey 2, ORIGINAL_REQUEST §2.2 |
| F8 | Uninstallation & Directory Cleanup | Restore `.bak` files, delete mod files, recursive empty folder pruning | M2 | Survey 2, ORIGINAL_REQUEST §2.4 |
| F9 | Steam Auto-Detection & VDF/ACF Parsing | Parse `libraryfolders.vdf` and `appmanifest_<appid>.acf` across drives | M2 | Survey 2, ORIGINAL_REQUEST §2.4 |
| F10 | Authenticode Signature Verification | WinVerifyTrust / crypt32.lib validation of target game executable/DLLs | M2 | Survey 2, ORIGINAL_REQUEST §2.2 |
| F11 | GDI+ 3-Second Circular Countdown Splash | Frameless 420x260 splash, 110x110 anti-aliased progress arc, instant title, click-to-skip | M3 | Survey 2, ORIGINAL_REQUEST §2.4 |
| F12 | Win32 DWM Dark Mode GUI & Controls | Modern dark mode main window, folder picker, progress bar, log edit control | M3 | Survey 2, ORIGINAL_REQUEST §2.4 |
| F13 | Headless CLI Flags (--install, --uninstall) | Headless arguments for automated testing, integration, and CI invocation | M3 | Survey 3, ORIGINAL_REQUEST §2.6 |
| F14 | Toolchain Build Script & Binary Optimization | Pure ASCII UTF-8 no-BOM build.bat, MSVC x64 /MT /O1, <1.5MB binary output | M4 | Survey 3, ORIGINAL_REQUEST §2.5 |
| F15 | Dual-Track E2E Test Suite (Tiers 1-4) | Comprehensive integration tests with packer.py, mock games, tampering, and uninstallation | E2E Track | ORIGINAL_REQUEST §2.6 |
| F16 | Forensic Integrity Audit & Windows Defender Verification | Binary inspection, zero-cheating verification, and MpCmdRun.exe scan validation | M5 | ORIGINAL_REQUEST §2.2, §2.6 |

---

## Milestones

| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| E2E | E2E Test Suite & Test Harness | Design requirement-driven test cases (Tiers 1-4), test scripts with packer.py, publish TEST_READY.md | none | DONE |
| M1 | Core Cryptography, Trailer & Decompression | Implement `crypto_cng`, `trailer`, `zstddeclib`, `yyjson`, `SafeResolvePath` | none | DONE |
| M2 | Steam Detection, File Engine & Authenticode | Implement `steam_detector`, `extractor_engine` (install/uninstall/backup), `authenticode` | M1 | DONE |
| M3 | Win32 UI (Splash Window, Dark Mode GUI & CLI) | Implement `splash_window` (GDI+ circular arc), `main_window` (DWM Dark), `main.cpp` CLI flags | M1, M2 | DONE |
| M4 | Build System & Binary Optimization | Create pure ASCII `build.bat`, compile `bin\extractor.exe`, verify size < 1.5MB | M1, M2, M3 | DONE |
| M5 | Final Verification & Quality Control | Pass 100% E2E test suite (Tiers 1-4), Windows Defender scan, Forensic Integrity Audit | E2E, M4 | DONE |

---

## Interface Contracts

### 1. `crypto_cng.h` ↔ `extractor_engine.h`
```cpp
namespace ModPacker {
    struct CryptoKey {
        uint8_t data[32];
        ~CryptoKey() { SecureZeroMemory(data, sizeof(data)); }
    };

    bool DeriveHeaderKey(CryptoKey& outKey);
    bool DeriveAssetBoundKey(const std::wstring& gameDir, const std::string& appId, const std::string& targetPattern, CryptoKey& outKey);
    bool DecryptGCM(const CryptoKey& key, const uint8_t* blob, size_t blobSize, std::vector<uint8_t>& outPlaintext);
}
```

### 2. `trailer.h` ↔ `extractor_engine.h`
```cpp
namespace ModPacker {
    struct DualTrailer {
        uint64_t headerSize;
        uint64_t bodySize;
        std::string title;
        size_t headerOffset;
        size_t bodyOffset;
    };

    bool ParseTrailer(const std::wstring& exePath, DualTrailer& outTrailer);
    bool ReadInstantTitle(const std::wstring& exePath, std::string& outTitle);
}
```

### 3. `steam_detector.h` ↔ `main_window.h`
```cpp
namespace ModPacker {
    bool DetectGameInstallDir(const std::string& appId, const std::string& installDirName, std::wstring& outPath);
}
```

### 4. `extractor_engine.h` ↔ `ui / CLI`
```cpp
namespace ModPacker {
    typedef void (*ProgressCallback)(int percent, const wchar_t* message, void* userData);

    struct ExtractResult {
        bool success;
        std::wstring errorMessage;
        int filesInstalled;
        int filesRestored;
    };

    ExtractResult ExecuteInstall(const std::wstring& modExePath, const std::wstring& targetDir, ProgressCallback cb, void* userData);
    ExtractResult ExecuteUninstall(const std::wstring& modExePath, const std::wstring& targetDir, ProgressCallback cb, void* userData);
}
```

---

## Code Layout
```
C:\Users\gameh\.gemini\antigravity\scratch\steam_mod_packer_v2\
├── bin/
│   └── extractor.exe             # Final compiled native C++ binary (<1.5MB)
├── src/
│   ├── core/
│   │   ├── crypto_cng.h/.cpp     # BCrypt AES-GCM & HKDF
│   │   ├── trailer.h/.cpp        # Dual-Chunk trailer & title parsing
│   │   ├── extractor_engine.h/.cpp # Backup, atomic write, safe paths, uninstall
│   │   ├── steam_detector.h/.cpp # VDF/ACF Steam detector
│   │   └── authenticode.h/.cpp   # WinVerifyTrust signature check
│   ├── third_party/
│   │   ├── yyjson.h/.c           # JSON parser amalgamation
│   │   ├── zstd.h                # Zstd headers
│   │   └── zstddeclib.c          # Zstd decompressor amalgamation
│   ├── ui/
│   │   ├── splash_window.h/.cpp  # GDI+ 3-second circular countdown splash
│   │   └── main_window.h/.cpp    # Win32 DWM dark mode installation window
│   ├── resources/
│   │   └── resource.rc           # Manifest, icon, version metadata
│   └── main.cpp                  # wWinMain and CLI argument handler
├── tests/
│   ├── test_e2e_runner.py        # Comprehensive Dual-Track E2E test runner
│   └── fixtures/                 # Test assets for mock games and mods
├── build.bat                     # Pure ASCII MSVC 2022 build script
└── PROJECT.md                    # Project blueprint & living state
```
