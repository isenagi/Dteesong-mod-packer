# Test Infrastructure & Quality Assurance Specification (TEST_INFRA.md)
**Project**: Steam Mod Packer v2 — Native C++ Extractor (`bin\extractor.exe`)  
**Document**: Test Infrastructure, Methodology, Multi-Tier Architecture & Quality Thresholds  
**Author**: Test Writer & QA Specialist (`test_writer_e2e`)  
**Date**: 2026-11-04  
**Status**: Active  

---

## 1. Executive Summary & Test Philosophy

The native C++ Extractor (`bin\extractor.exe`) replaces the legacy ~42MB Python PyInstaller runtime with an ultra-lightweight (<1.5 MB, ~220 KB prototype) Win32 application. Because this executable unpacks mod files directly into user game installations and enforces anti-piracy asset binding, testing must guarantee:
1. **Zero Data Corruption**: Safe, non-destructive backup (`.bak`) and atomic file replacement prevents any possibility of destroying user game files.
2. **Ironclad Path Security**: Complete immunization against Path Traversal and Zip Slip attacks (`SafeResolvePath`).
3. **Cryptographic Rigor**: Deterministic HKDF-SHA256, dynamic seed reconstruction, 64-bit XOR masked dual trailer decoding, and fail-closed AES-256-GCM authentication.
4. **Clean Uninstall & Restitution**: 100% restoration of vanilla files from `.bak`, removal of mod files, and recursive pruning of empty directories without disturbing user-created custom assets.
5. **Dual-Track Progressive Testability**: The test harness must test both Python/algorithmic reference models (oracle) and the compiled native executable `bin\extractor.exe` across all developmental phases.

---

## 2. Multi-Tier Test Architecture (Tiers 1–4)

The test suite is structured into four distinct, progressive tiers:

```
+-------------------------------------------------------------------------------+
|  Tier 4: Real-World Scenarios (End-to-End System Tests)                       |
|  - Real packer.py output binary + mock game install + full uninstall cycle    |
|  - .bak restoration check + empty directory cleanup + binary size < 1.5MB     |
+-------------------------------------------------------------------------------+
|  Tier 3: Cross-Feature Interactions (Subsystem Integration)                   |
|  - Asset-Bound crypto + multi-file Zstd archive + atomic install + backup     |
|  - Re-installation non-overwrite invariant (.bak preservation)                |
|  - Headless CLI integration (--install, --uninstall)                          |
+-------------------------------------------------------------------------------+
|  Tier 2: Boundary & Corner Cases (Negative & Stress Paths)                    |
|  - Path traversal attacks (.., drive letters, absolute paths, null bytes)     |
|  - Tampered PE header, missing target exe, wrong app ID (AuthTagMismatch)     |
|  - Malformed trailer, corrupted auth tags, decompression bomb caps            |
+-------------------------------------------------------------------------------+
|  Tier 1: Feature Coverage (Subsystem & Component Happy Path)                  |
|  - Dual trailer parsing, instant title tag extraction, 64-bit XOR unmasking   |
|  - HKDF-SHA256 derivation, dynamic seeds, test vectors, AES-256-GCM roundtrip |
|  - Asset-bound context format, SafeResolvePath valid paths, VDF tokenizer     |
+-------------------------------------------------------------------------------+
```

---

### Tier 1: Feature Coverage (Happy Path & Subsystem Contracts)
Focuses on individual algorithmic correctness, data transformations, and specification compliance:
- **T1.1 Trailer & Signature**:
  - Verification of 16-byte magic signature (`0x5C, 0xE1, 0x82, 0x9D, 0x34, 0xF7, 0x0A, 0x6B, 0x93, 0x1E, 0xCA, 0x48, 0x72, 0xDF, 0xB5, 0x06`).
  - 64-bit Big-Endian length unmasking using `LENGTH_XOR_MASK = 0xA5C39E28B714D65F`.
  - Instant title tag extraction from `EOF - 34 - title_len` within <0.01ms.
- **T1.2 Dynamic Entropy & HKDF-SHA256 Key Derivation**:
  - Verification of dynamic seed reconstruction for `part1` and `part2` against authoritative test vectors:
    - `part1`: `c455f797c59a92a36902132ea951e2ca2bc886ac6f611d5ff8c309ebf5031923`
    - `part2`: `71ddadc44a4c333aade03f164904fbf2c5e8074ed10cd3bacd201f96e9849bb4`
  - HKDF salt generation from `part2 + "_SaltDomain_" + part1` (16 bytes):
    - `salt`: `0b08ec1cdad7bb0d3dd29081a9528dd1`
  - Header key derivation (empty context `""`):
    - `derived_key`: `fe85876e7a3cbc9d011e1564bfc10718fa29414f173b411ed6eb15e72a1d1570`
- **T1.3 AES-256-GCM Roundtrip**:
  - 12-byte random nonce, 16-byte authentication tag, null AAD.
  - Encryption and successful authenticated decryption of variable-sized buffers.
- **T1.4 Asset-Bound Context Derivation**:
  - Candidate `.exe` sorting and pattern matching.
  - First 256 bytes PE header sampling + SHA-256 hashing.
  - Output format check: `AssetBinding_<clean_app_id>_<digest_hex[0..23]>`.
- **T1.5 Safe Path Resolution (`SafeResolvePath`)**:
  - Proper resolution of standard nested relative paths (`sub/dir/file.txt`).
  - Handling of Unicode paths (Thai, Japanese, European accents).
- **T1.6 Non-Destructive Backup & Atomic Replacement**:
  - Verification of `.tmp` file creation before atomic swap into destination.
  - Initial creation of `<file>.bak` when target file exists.
- **T1.7 Headless CLI Argument Handling**:
  - Validation of CLI syntax `--install <dir>`, `--uninstall <dir>`, and `--verify-trailer`.

---

### Tier 2: Boundary & Corner Cases (Defensive Security & Edge Conditions)
Focuses on adversarial inputs, corrupted files, and system boundaries:
- **T2.1 Path Traversal / Zip Slip Immunization**:
  - Reject paths containing `..` components (`../file.dll`, `foo/../../bar.exe`).
  - Reject absolute paths (`C:\Windows\System32\evil.dll`, `/etc/passwd`).
  - Reject drive-relative paths (`C:evil.dll`).
  - Reject null bytes (`\x00`) and empty path strings.
- **T2.2 Instant Title Edge Conditions**:
  - Empty title string `""` -> falls back gracefully to default title (`ตัวติดตั้งม็อด` / `Mod Installer`).
  - Extreme title string length (>128 bytes) -> safely truncated to 128 bytes without buffer overrun.
  - Missing title tag (file size < 34 bytes) -> graceful abort.
- **T2.3 Trailer Corruption & Tampering**:
  - Corrupted 16-byte magic signature -> rejected with zero payload released.
  - Truncated trailer (< 32 bytes) -> rejected.
  - Inconsistent chunk boundaries (header size + body size + trailer > file size) -> rejected.
- **T2.4 Cryptographic Authentication Failures**:
  - Tampered ciphertext byte -> AES-GCM fails with `InvalidTag` / `STATUS_AUTH_TAG_MISMATCH`.
  - Corrupted 16-byte auth tag -> Decryption aborted immediately; zero plaintext leaked.
  - Truncated payload blob (< 28 bytes) -> rejected.
- **T2.5 Asset-Bound Boundary Conditions**:
  - Target game directory contains no `.exe` files -> empty sample bytes; fails decryption if mod requires asset binding.
  - Target game `.exe` is < 256 bytes -> safely reads available bytes up to EOF.
  - Tampered / cracked game executable -> modified PE sample produces divergent HKDF key; GCM tag mismatch.
  - Multiple `.exe` files -> verified alphabetical sort order ensures consistent target selection.
- **T2.6 Re-installation Backup Invariant (SEC-06)**:
  - If `<target_file>.bak` already exists on disk, **NEVER** overwrite it upon subsequent installs.
  - Guarantees true vanilla original remains preserved even if user installs multiple mod updates.
- **T2.7 Decompression Bomb & Resource Exhaustion Protection**:
  - Manifest decompressed size bounded to 20 MB.
  - Payload decompressed stream size must strictly match `file_meta.size` from manifest; size mismatch aborts extraction.

---

### Tier 3: Cross-Feature Interactions (Subsystem Integration)
Focuses on multi-module cohesion and stateful transitions:
- **T3.1 End-to-End Asset-Bound Atomic Installation**:
  - Header decrypted with context `""` -> Manifest parsed -> Body decrypted with game-derived context.
  - Multi-file frame extraction with individual decompression offsets.
  - Atomic writing via `.tmp` -> `MoveFileExW` replacement.
- **T3.2 Re-installation Lifecycle & Backup Preservation**:
  - Step 1: Install Mod v1 over Vanilla Game -> Vanilla backed up to `file.bak`.
  - Step 2: Install Mod v2 over Mod v1 -> Mod v2 overwrites `file`, but `file.bak` is NOT overwritten.
  - Step 3: Run Uninstall -> `file.bak` restored -> Game returns to pristine Vanilla state (NOT Mod v1).
- **T3.3 Headless CLI Pipeline**:
  - Command invocation via subprocess: `--install "<dir>"` exits 0 and writes logs.
  - Command invocation via subprocess: `--uninstall "<dir>"` exits 0 and cleans directory.
- **T3.4 Safe Rollback on Decryption / Decompression Failure**:
  - If body decryption fails midway (e.g. invalid context), no partial `.tmp` files are left behind and existing game files remain completely untouched.
- **T3.5 Preservation of Non-Mod User Files during Uninstall**:
  - User-created files in game directories (e.g. custom configs, screenshots, save games) are never touched during mod uninstallation.

---

### Tier 4: Real-World Scenarios (End-to-End System Tests)
Focuses on realistic packaging, installation, integrity, and binary verification:
- **T4.1 Real Mod Packaging via `packer.py` Engine**:
  - Real asset files (mock DLLs, configs, nested data directories).
  - Dual-chunk packaging with valid Zstandard compression and Dual Trailer creation.
- **T4.2 Realistic Mock Game Environment**:
  - Mock Steam game folder with PE header in `Game.exe`.
  - Standard pre-existing game files (`config.ini`, `data.bin`).
- **T4.3 Full Unattended Headless Installation**:
  - Run package with `--install "<target_game_dir>"`.
  - Check return code 0.
  - Verify every mod file exists with matching SHA-256 hash.
  - Verify pre-existing vanilla files have corresponding `.bak` copies.
- **T4.4 Full Unattended Headless Uninstallation**:
  - Run package with `--uninstall "<target_game_dir>"`.
  - Check return code 0.
  - Verify all `.bak` files restored to original locations.
  - Verify all mod-only files deleted.
  - Verify all empty subdirectories created by the mod are recursively pruned.
  - Verify game root directory and vanilla files remain intact.
- **T4.5 Native C++ Binary Size Verification**:
  - When testing `bin\extractor.exe`:
    - Assert physical size < 1,572,864 bytes (1.5 MB).
    - Prototype target benchmark: ~220 KB.
- **T4.6 Antivirus Compliance**:
  - If Windows Defender `MpCmdRun.exe` is present in system paths, execute file scan:
    - `MpCmdRun.exe -Scan -ScanType 3 -File "<test_binary>"`
    - Assert return code 0 (no malware, no dropper heuristics).

---

## 3. Test Runner Architecture & Execution

The test suite is unified in `tests\test_e2e_runner.py`.

### 3.1 Invocation Commands
```powershell
# Run the complete test suite across all 4 tiers:
python tests\test_e2e_runner.py

# Run a specific tier:
python tests\test_e2e_runner.py --tier 1
python tests\test_e2e_runner.py --tier 2
python tests\test_e2e_runner.py --tier 3
python tests\test_e2e_runner.py --tier 4

# Run with explicit target binary:
python tests\test_e2e_runner.py --bin bin\extractor.exe

# Standard unittest execution:
python -m unittest tests.test_e2e_runner
```

### 3.2 Output & Reporting Format
- Real-time colored ASCII console output.
- Clear step-by-step test case names: `[PASS] T1_01_DualTrailer_MagicSignatureVerification`.
- Comprehensive execution summary:
  - Total Tests Executed
  - Total Passed / Failed / Skipped
  - Execution Time
  - Binary Size & Optimization Statistics

---

## 4. Quality Thresholds & Acceptance Criteria

| Metric | Target / Standard | Mandatory Requirement |
| :--- | :--- | :--- |
| **Test Pass Rate** | **100% (0 failures, 0 errors)** | Every test in Tiers 1-4 must pass cleanly |
| **Binary Size** | **< 1.5 MB (1,572,864 bytes)** | Target ~220 KB, strict ceiling 1.5MB |
| **Path Traversal Immunization** | **100% rejection** | Every traversal pattern must throw error |
| **Backup Preservation** | **Zero overwrite on `.bak`** | Existing `.bak` must never be replaced |
| **Uninstallation Cleanliness** | **Zero orphan files** | All mod files removed, empty folders pruned |
| **Antivirus Scan** | **Exit Code 0** | Clean scan on Windows Defender `MpCmdRun.exe` |

---

## 5. Maintenance & Continuous Evolution

Any newly discovered binary format tweaks, cryptographic adjustments, or engine optimizations must be reflected in this infrastructure specification and covered with regression tests in `test_e2e_runner.py`.
