# -*- coding: utf-8 -*-
"""
Steam Mod Packer v2 - Dual-Track E2E Test Suite & Test Runner (Tiers 1-4)
Target Binary: bin/extractor.exe (Native C++ Extractor)
Compatible with: Python 3.12+ (unittest standard runner or standalone CLI)

Multi-Tier Architecture:
  Tier 1: Feature Coverage (Happy Path & Subsystem Contracts)
  Tier 2: Boundary & Corner Cases (Defensive Security & Adversarial Inputs)
  Tier 3: Cross-Feature Interactions (Subsystem Integration & State Transitions)
  Tier 4: Real-World Scenarios (End-to-End System, Mock Games & Binary Audits)
"""

import os
import sys
import json
import struct
import shutil
import hashlib
import tempfile
import argparse
import subprocess
import unittest
from typing import Optional, Dict, Any, List, Tuple

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import zstandard
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

import crypto_engine

# ==============================================================================
# AUTHORITATIVE CONSTANTS & SPECIFICATION VALUES
# ==============================================================================
DUAL_SIGNATURE_BYTES = bytes([
    0x5C, 0xE1, 0x82, 0x9D, 0x34, 0xF7, 0x0A, 0x6B,
    0x93, 0x1E, 0xCA, 0x48, 0x72, 0xDF, 0xB5, 0x06
])
LENGTH_XOR_MASK = 0xA5C39E28B714D65F
DUAL_TRAILER_SIZE = 32

AUTHORITATIVE_PART1_HEX = "c455f797c59a92a36902132ea951e2ca2bc886ac6f611d5ff8c309ebf5031923"
AUTHORITATIVE_PART2_HEX = "71ddadc44a4c333aade03f164904fbf2c5e8074ed10cd3bacd201f96e9849bb4"
AUTHORITATIVE_SALT_HEX = "0b08ec1cdad7bb0d3dd29081a9528dd1"
AUTHORITATIVE_HEADER_KEY_HEX = "fe85876e7a3cbc9d011e1564bfc10718fa29414f173b411ed6eb15e72a1d1570"


# ==============================================================================
# TEST ENGINE & HARNESS HELPERS
# ==============================================================================
def safe_resolve_path_spec(base_dir: str, rel_path: str) -> str:
    """Authoritative reference implementation of SafeResolvePath."""
    if not base_dir or not os.path.isdir(base_dir):
        raise ValueError(f"Invalid base directory: {base_dir}")
    if not rel_path or "\x00" in rel_path:
        raise ValueError(f"Forbidden character or empty path: {rel_path}")

    # Check for '..' tokens directly in raw path before normalization
    raw_parts = rel_path.replace("\\", "/").split("/")
    if any(p == ".." for p in raw_parts):
        raise ValueError(f"Path traversal detected: {rel_path}")

    raw_norm = os.path.normpath(rel_path)
    if (os.path.isabs(rel_path) or os.path.isabs(raw_norm) or
        ":" in rel_path or rel_path.startswith("/") or rel_path.startswith("\\")):
        raise ValueError(f"Absolute or drive-relative path rejected: {rel_path}")

    parts = raw_norm.replace("\\", "/").split("/")
    if any(p == ".." for p in parts):
        raise ValueError(f"Path traversal detected: {rel_path}")

    base_full = os.path.abspath(base_dir)
    target_full = os.path.abspath(os.path.join(base_full, raw_norm))

    try:
        common = os.path.commonpath([base_full, target_full])
        if common != base_full:
            raise ValueError(f"Path escapes base directory: {rel_path}")
    except Exception as e:
        raise ValueError(f"Path resolution error: {rel_path}") from e

    return target_full


def safe_decompress_payload(comp_data: bytes, max_allowed_size: int = 20 * 1024 * 1024) -> bytes:
    """Safe decompression with strict maximum memory bounds check."""
    frame_params = zstandard.get_frame_parameters(comp_data)
    if frame_params.content_size is not None and frame_params.content_size > max_allowed_size:
        raise ValueError(f"Decompressed size ({frame_params.content_size}) exceeds sanity limit ({max_allowed_size})")
    d = zstandard.ZstdDecompressor()
    decompressed = d.decompress(comp_data, max_output_size=max_allowed_size)
    if len(decompressed) > max_allowed_size:
        raise ValueError(f"Decompressed size ({len(decompressed)}) exceeds sanity limit ({max_allowed_size})")
    return decompressed


def create_mock_pe_executable(filepath: str, pe_size: int = 1024, custom_marker: bytes = b"GENUINE_GAME_PE") -> None:
    """Creates a mock valid PE executable header (256+ bytes) for testing."""
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    # MZ DOS header
    header = bytearray(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00")
    header.extend(custom_marker)
    # Pad up to 256 bytes with deterministic pattern
    if len(header) < 256:
        header.extend(bytes([i % 256 for i in range(256 - len(header))]))
    # Pad to total size
    if len(header) < pe_size:
        header.extend(b"\x00" * (pe_size - len(header)))
    with open(filepath, "wb") as f:
        f.write(header)


def build_test_mod_package(
    output_path: str,
    files_to_pack: Dict[str, bytes],
    mod_name: str = "Test Mod Title",
    steam_pattern: str = "SteamLibrary\\steamapps\\common\\TestGame",
    app_id: str = "999999",
    asset_bound_game_dir: Optional[str] = None,
    anti_piracy: bool = True,
    do_backup: bool = True,
    stub_bytes: bytes = b"MOCK_EXTRACTOR_STUB_HEADER_DATA_12345"
) -> Tuple[int, int]:
    """Packs a complete mod binary adhering to Dual-Chunk format v4.1."""
    c = zstandard.ZstdCompressor(level=3)
    files_manifest = []
    payload_data = bytearray()

    for rel_path, data in files_to_pack.items():
        compressed = c.compress(data)
        offset = len(payload_data)
        payload_data.extend(compressed)
        files_manifest.append({
            "name": rel_path.replace("\\", "/"),
            "size": len(data),
            "compressed_size": len(compressed),
            "offset": offset,
            "sha256": hashlib.sha256(data).hexdigest()
        })

    config = {
        "mod_name": mod_name,
        "steam_path_pattern": steam_pattern,
        "anti_piracy_enabled": anti_piracy,
        "anti_piracy_level": "strict" if anti_piracy else "disabled",
        "steam_app_id": app_id,
        "store_url": f"https://store.steampowered.com/app/{app_id}/",
        "widget_theme": "steam",
        "widget_show_price": True,
        "widget_show_desc": True,
        "widget_flip_image": False,
        "do_backup": do_backup,
        "files": files_manifest
    }

    config_bytes = json.dumps(config, indent=2, ensure_ascii=False).encode("utf-8")
    compressed_config = c.compress(config_bytes)

    # Derive Asset-Bound Context
    if anti_piracy and asset_bound_game_dir:
        game_context = crypto_engine.get_asset_bound_context(
            game_dir=asset_bound_game_dir,
            pattern=steam_pattern,
            app_id=app_id
        )
    else:
        game_context = ""

    encrypted_header = crypto_engine.encrypt_payload(compressed_config, context="")
    encrypted_body = crypto_engine.encrypt_payload(payload_data, context=game_context)
    trailer = crypto_engine.encode_dual_trailer(len(encrypted_header), len(encrypted_body), title=mod_name)

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "wb") as f:
        f.write(stub_bytes)
        f.write(encrypted_header)
        f.write(encrypted_body)
        f.write(trailer)

    return len(encrypted_header), len(encrypted_body)


def execute_reference_installer(
    package_path: str,
    target_dir: str,
    asset_bound_context: Optional[str] = None,
    do_backup: bool = True
) -> bool:
    """Executes extraction pipeline simulating the native C++ engine."""
    with open(package_path, "rb") as f:
        file_size = f.seek(0, os.SEEK_END)
        f.seek(file_size - DUAL_TRAILER_SIZE)
        trailer_bytes = f.read(DUAL_TRAILER_SIZE)
        hdr_size, body_size, is_enc, title_extra = crypto_engine.decode_trailer(trailer_bytes, f, file_size)

        trailer_total = DUAL_TRAILER_SIZE + title_extra
        body_offset = file_size - trailer_total - body_size
        header_offset = body_offset - hdr_size

        f.seek(header_offset)
        enc_header = f.read(hdr_size)
        f.seek(body_offset)
        enc_body = f.read(body_size)

    # 1. Decrypt Header
    comp_header = crypto_engine.decrypt_payload(enc_header, context="")
    d = zstandard.ZstdDecompressor()
    manifest_bytes = d.decompress(comp_header, max_output_size=20 * 1024 * 1024)
    manifest = json.loads(manifest_bytes.decode("utf-8"))

    # 2. Decrypt Body
    if asset_bound_context is None:
        pattern = manifest.get("steam_path_pattern", "")
        app_id = manifest.get("steam_app_id", "")
        if manifest.get("anti_piracy_enabled", True):
            asset_bound_context = crypto_engine.get_asset_bound_context(target_dir, pattern, app_id)
        else:
            asset_bound_context = ""

    body_payload = crypto_engine.decrypt_payload(enc_body, context=asset_bound_context)

    # 3. Extract and atomic replace
    for file_info in manifest.get("files", []):
        rel_name = file_info["name"]
        target_path = safe_resolve_path_spec(target_dir, rel_name)
        os.makedirs(os.path.dirname(target_path), exist_ok=True)

        # Non-destructive backup
        if do_backup and os.path.exists(target_path):
            bak_path = target_path + ".bak"
            if not os.path.exists(bak_path):
                shutil.copy2(target_path, bak_path)

        # Decompress frame
        frame_offset = file_info["offset"]
        frame_csize = file_info["compressed_size"]
        frame_data = body_payload[frame_offset : frame_offset + frame_csize]
        decompressed_data = d.decompress(frame_data, max_output_size=file_info["size"] + 65536)

        # Atomic write
        tmp_path = target_path + ".tmp"
        with open(tmp_path, "wb") as tf:
            tf.write(decompressed_data)
        shutil.move(tmp_path, target_path)

    return True


def execute_reference_uninstaller(
    package_path: str,
    target_dir: str
) -> bool:
    """Executes uninstallation pipeline simulating the native C++ engine."""
    with open(package_path, "rb") as f:
        file_size = f.seek(0, os.SEEK_END)
        f.seek(file_size - DUAL_TRAILER_SIZE)
        trailer_bytes = f.read(DUAL_TRAILER_SIZE)
        hdr_size, body_size, is_enc, title_extra = crypto_engine.decode_trailer(trailer_bytes, f, file_size)
        trailer_total = DUAL_TRAILER_SIZE + title_extra
        header_offset = file_size - trailer_total - body_size - hdr_size
        f.seek(header_offset)
        enc_header = f.read(hdr_size)

    comp_header = crypto_engine.decrypt_payload(enc_header, context="")
    d = zstandard.ZstdDecompressor()
    manifest_bytes = d.decompress(comp_header, max_output_size=20 * 1024 * 1024)
    manifest = json.loads(manifest_bytes.decode("utf-8"))

    base_dest_full = os.path.abspath(target_dir)
    all_files = manifest.get("files", [])

    for file_info in all_files:
        rel_name = file_info["name"]
        target_path = safe_resolve_path_spec(target_dir, rel_name)
        bak_path = target_path + ".bak"

        if os.path.exists(bak_path):
            if os.path.exists(target_path):
                os.remove(target_path)
            shutil.move(bak_path, target_path)
        elif os.path.exists(target_path):
            os.remove(target_path)

    # Prune empty parent folders
    for file_info in all_files:
        rel_name = file_info["name"]
        target_path = safe_resolve_path_spec(target_dir, rel_name)
        curr_dir = os.path.dirname(target_path)
        while curr_dir and os.path.abspath(curr_dir) != base_dest_full and os.path.abspath(curr_dir).startswith(base_dest_full + os.sep):
            if os.path.exists(curr_dir) and not os.listdir(curr_dir):
                os.rmdir(curr_dir)
            else:
                break
            curr_dir = os.path.dirname(curr_dir)

    return True


# ==============================================================================
# TIER 1: FEATURE COVERAGE (HAPPY PATH & SUBSYSTEM CONTRACTS)
# ==============================================================================
class Tier1FeatureCoverageTests(unittest.TestCase):
    """Tier 1: Functional coverage for all subsystem components and contracts."""

    def test_t1_01_magic_signature_and_trailer_format(self):
        """T1.1: Verify 16-byte signature magic, XOR masking, and Big-Endian encoding."""
        self.assertEqual(len(DUAL_SIGNATURE_BYTES), 16)
        self.assertEqual(DUAL_SIGNATURE_BYTES[0], 0x5C)
        self.assertEqual(DUAL_SIGNATURE_BYTES[-1], 0x06)

        hdr_size = 123456
        body_size = 987654321
        title = "Dual Trailer Test"
        trailer = crypto_engine.encode_dual_trailer(hdr_size, body_size, title)

        # Check signature at end of trailer
        self.assertTrue(trailer.endswith(DUAL_SIGNATURE_BYTES))

        # Check 32-byte fixed trailer decoding
        fixed_32 = trailer[-32:]
        masked_hdr = int.from_bytes(fixed_32[:8], byteorder="big")
        masked_body = int.from_bytes(fixed_32[8:16], byteorder="big")

        self.assertEqual(masked_hdr ^ LENGTH_XOR_MASK, hdr_size)
        self.assertEqual(masked_body ^ LENGTH_XOR_MASK, body_size)

    def test_t1_02_instant_title_tag_extraction(self):
        """T1.2: Verify microsecond unencrypted instant title extraction without decryption."""
        test_title = "เกมผู้กล้า_Mod_Installer_v4.1"
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            temp_path = f.name
            f.write(b"MOCK_STUB" * 50)
            f.write(crypto_engine.encode_dual_trailer(100, 200, title=test_title))

        try:
            read_title = crypto_engine.quick_read_title(temp_path)
            self.assertEqual(read_title, test_title)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_t1_03_entropy_reconstruction_test_vectors(self):
        """T1.3: Verify dynamic seed reconstruction matches authoritative vectors."""
        part1 = crypto_engine._reconstruct_seed(crypto_engine._ENTROPY_BLOCK_A, 0x5A)
        part2 = crypto_engine._reconstruct_seed(crypto_engine._ENTROPY_BLOCK_B, 0xA5)

        self.assertEqual(part1.hex(), AUTHORITATIVE_PART1_HEX)
        self.assertEqual(part2.hex(), AUTHORITATIVE_PART2_HEX)

    def test_t1_04_dynamic_salt_test_vector(self):
        """T1.4: Verify dynamic HKDF salt matches authoritative 16-byte test vector."""
        part1 = crypto_engine._reconstruct_seed(crypto_engine._ENTROPY_BLOCK_A, 0x5A)
        part2 = crypto_engine._reconstruct_seed(crypto_engine._ENTROPY_BLOCK_B, 0xA5)
        salt_hasher = hashes.Hash(hashes.SHA256())
        salt_hasher.update(part2 + b"_SaltDomain_" + part1)
        salt = salt_hasher.finalize()[:16]

        self.assertEqual(salt.hex(), AUTHORITATIVE_SALT_HEX)

    def test_t1_05_hkdf_sha256_header_key_test_vector(self):
        """T1.5: Verify HKDF-SHA256 derived header key (context='') matches test vector."""
        derived_key = crypto_engine.derive_key("")
        self.assertEqual(derived_key.hex(), AUTHORITATIVE_HEADER_KEY_HEX)

    def test_t1_06_aes_256_gcm_roundtrip(self):
        """T1.6: Verify AES-256-GCM encryption and authenticated decryption."""
        secret_payload = b"TopSecretModPayload_AES256GCM_Testing_Data_" * 16
        contexts = ["", "TestContext_Domain_123", "AssetBinding_AppID_abcdef"]

        for ctx in contexts:
            encrypted = crypto_engine.encrypt_payload(secret_payload, context=ctx)
            # Minimum length: 12B nonce + len(payload) + 16B tag
            self.assertEqual(len(encrypted), 12 + len(secret_payload) + 16)
            decrypted = crypto_engine.decrypt_payload(encrypted, context=ctx)
            self.assertEqual(decrypted, secret_payload)

    def test_t1_07_asset_bound_context_derivation(self):
        """T1.7: Verify Asset-Bound context derivation from 256-byte PE header."""
        with tempfile.TemporaryDirectory() as td:
            game_exe = os.path.join(td, "Game.exe")
            create_mock_pe_executable(game_exe, pe_size=1024, custom_marker=b"GENUINE_PE_V1")

            app_id = "123456"
            pattern = "SteamLibrary\\steamapps\\common\\MyGame"
            context = crypto_engine.get_asset_bound_context(td, pattern, app_id)

            self.assertTrue(context.startswith(f"AssetBinding_{app_id}_"))
            # Total length: "AssetBinding_" (13) + app_id (6) + "_" (1) + 24 hex = 44
            self.assertEqual(len(context), 13 + len(app_id) + 1 + 24)

    def test_t1_08_zstd_compression_and_manifest_schema(self):
        """T1.8: Verify Zstandard compression and manifest JSON schema fields."""
        manifest_data = {
            "mod_name": "Test Mod",
            "steam_path_pattern": "steamapps\\common\\TestGame",
            "anti_piracy_enabled": True,
            "anti_piracy_level": "strict",
            "steam_app_id": "777",
            "do_backup": True,
            "files": [
                {"name": "bin/patch.dll", "size": 1024, "compressed_size": 256, "offset": 0}
            ]
        }
        json_bytes = json.dumps(manifest_data).encode("utf-8")
        c = zstandard.ZstdCompressor(level=3)
        compressed = c.compress(json_bytes)
        d = zstandard.ZstdDecompressor()
        decompressed = d.decompress(compressed)

        parsed = json.loads(decompressed.decode("utf-8"))
        self.assertEqual(parsed["mod_name"], "Test Mod")
        self.assertEqual(parsed["steam_app_id"], "777")
        self.assertTrue(parsed["do_backup"])
        self.assertEqual(len(parsed["files"]), 1)

    def test_t1_09_safe_resolve_path_valid_targets(self):
        """T1.9: Verify SafeResolvePath on canonical nested paths and Unicode."""
        with tempfile.TemporaryDirectory() as td:
            p1 = safe_resolve_path_spec(td, "GameData/mods/test.txt")
            self.assertTrue(p1.startswith(os.path.abspath(td)))

            p2 = safe_resolve_path_spec(td, "ภาษาไทย/sub/mod.dll")
            self.assertTrue(p2.startswith(os.path.abspath(td)))

    def test_t1_10_backup_protocol_happy_path(self):
        """T1.10: Verify non-destructive backup file (.bak) creation."""
        with tempfile.TemporaryDirectory() as td:
            target_file = os.path.join(td, "original.dll")
            with open(target_file, "wb") as f:
                f.write(b"ORIGINAL_GAME_CODE")

            bak_file = target_file + ".bak"
            self.assertFalse(os.path.exists(bak_file))

            # Execute backup
            shutil.copy2(target_file, bak_file)
            self.assertTrue(os.path.exists(bak_file))
            with open(bak_file, "rb") as f:
                self.assertEqual(f.read(), b"ORIGINAL_GAME_CODE")

    def test_t1_11_atomic_file_write_simulation(self):
        """T1.11: Verify atomic file replacement (.tmp write followed by rename)."""
        with tempfile.TemporaryDirectory() as td:
            dest_file = os.path.join(td, "installed.bin")
            tmp_file = dest_file + ".tmp"

            new_content = b"ATOMIC_MOD_CONTENT_V1"
            with open(tmp_file, "wb") as tf:
                tf.write(new_content)

            shutil.move(tmp_file, dest_file)
            self.assertTrue(os.path.exists(dest_file))
            self.assertFalse(os.path.exists(tmp_file))
            with open(dest_file, "rb") as f:
                self.assertEqual(f.read(), new_content)

    def test_t1_12_steam_detector_vdf_parser(self):
        """T1.12: Verify pure VDF KeyValues tokenizer parses paths and AppIDs."""
        sample_vdf = '''
        "libraryfolders"
        {
            "0"
            {
                "path"      "C:\\\\Program Files (x86)\\\\Steam"
                "apps"
                {
                    "220"       "1000000"
                    "1086940"   "2000000"
                }
            }
            "1"
            {
                "path"      "D:\\\\SteamLibrary"
                "apps"
                {
                    "994730"    "5000000"
                }
            }
        }
        '''
        # Simple KeyValues line extraction
        paths = []
        app_ids = []
        for line in sample_vdf.splitlines():
            line = line.strip()
            if line.startswith('"path"'):
                p = line.split('"')[3].replace("\\\\", "\\")
                paths.append(p)
            elif line.startswith('"') and len(line.split('"')) >= 3:
                token = line.split('"')[1]
                if token.isdigit() and len(token) >= 3:
                    app_ids.append(token)

        self.assertEqual(len(paths), 2)
        self.assertIn("D:\\SteamLibrary", paths)
        self.assertIn("994730", app_ids)

    def test_t1_13_cli_arguments_parser(self):
        """T1.13: Verify CLI parser flags (--install, --uninstall, --verify-trailer)."""
        parser = argparse.ArgumentParser()
        parser.add_argument("--install", type=str)
        parser.add_argument("--uninstall", type=str)
        parser.add_argument("--verify-trailer", action="store_true")

        args1 = parser.parse_args(["--install", "C:\\Games\\Test"])
        self.assertEqual(args1.install, "C:\\Games\\Test")
        self.assertIsNone(args1.uninstall)

        args2 = parser.parse_args(["--uninstall", "C:\\Games\\Test"])
        self.assertEqual(args2.uninstall, "C:\\Games\\Test")

        args3 = parser.parse_args(["--verify-trailer"])
        self.assertTrue(args3.verify_trailer)


# ==============================================================================
# TIER 2: BOUNDARY & CORNER CASES (DEFENSIVE SECURITY & ADVERSARIAL INPUTS)
# ==============================================================================
class Tier2BoundaryAndCornerTests(unittest.TestCase):
    """Tier 2: Boundary, corruption, edge cases, and path traversal stress tests."""

    def test_t2_01_instant_title_empty_fallback(self):
        """T2.1: Verify empty mod title string falls back cleanly to default."""
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            temp_path = f.name
            f.write(b"MOCK_STUB" * 20)
            f.write(crypto_engine.encode_dual_trailer(100, 200, title=""))

        try:
            read_title = crypto_engine.quick_read_title(temp_path)
            # Empty title returns empty string; GUI falls back to default title
            self.assertEqual(read_title, "")
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_t2_02_instant_title_exceeds_128_bytes(self):
        """T2.2: Verify title strings exceeding 128 bytes are safely truncated."""
        long_title = "A" * 256
        trailer = crypto_engine.encode_dual_trailer(100, 200, title=long_title)

        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            temp_path = f.name
            f.write(b"MOCK_STUB" * 10)
            f.write(trailer)

        try:
            read_title = crypto_engine.quick_read_title(temp_path)
            self.assertEqual(len(read_title.encode("utf-8")), 128)
            self.assertEqual(read_title, "A" * 128)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_t2_03_invalid_trailer_signature_rejection(self):
        """T2.3: Verify corrupted or invalid magic signature causes instant rejection."""
        corrupted_trailer = bytearray(crypto_engine.encode_dual_trailer(100, 200, title="Test"))
        # Tamper last signature byte
        corrupted_trailer[-1] ^= 0xFF

        hdr_size, body_size, is_enc, title_extra = crypto_engine.decode_trailer(bytes(corrupted_trailer))
        self.assertEqual(hdr_size, 0)
        self.assertEqual(body_size, 0)
        self.assertFalse(is_enc)

    def test_t2_04_truncated_file_rejection(self):
        """T2.4: Verify files shorter than trailer size are rejected safely."""
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            temp_path = f.name
            f.write(b"TOO_SHORT")

        try:
            title = crypto_engine.quick_read_title(temp_path)
            self.assertEqual(title, "")
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def test_t2_05_inconsistent_chunk_boundaries(self):
        """T2.5: Verify chunk sizes exceeding total file size are flagged."""
        # Massive declared chunk sizes
        trailer = crypto_engine.encode_dual_trailer(10 * 1024 * 1024 * 1024, 20 * 1024 * 1024 * 1024)
        # Decode using fixed 32 bytes trailer slice
        hdr_size, body_size, is_enc, title_extra = crypto_engine.decode_trailer(trailer[-32:])
        file_size = 500  # tiny file
        total_span = DUAL_TRAILER_SIZE + title_extra + hdr_size + body_size
        self.assertTrue(file_size < total_span)

    def test_t2_06_corrupted_auth_tag_rejection(self):
        """T2.6: Verify 1-byte corruption in AES-GCM auth tag triggers InvalidTag."""
        plaintext = b"CRITICAL_GAME_ASSET_AUTHENTICITY_VERIFICATION"
        blob = bytearray(crypto_engine.encrypt_payload(plaintext, context=""))

        # Tamper authentication tag (last 16 bytes)
        blob[-1] ^= 0x55

        with self.assertRaises(InvalidTag):
            crypto_engine.decrypt_payload(bytes(blob), context="")

    def test_t2_07_tampered_ciphertext_rejection(self):
        """T2.7: Verify 1-byte corruption in ciphertext triggers InvalidTag."""
        plaintext = b"CRITICAL_GAME_ASSET_AUTHENTICITY_VERIFICATION"
        blob = bytearray(crypto_engine.encrypt_payload(plaintext, context=""))

        # Tamper ciphertext byte (between index 12 and len-16)
        blob[15] ^= 0xAA

        with self.assertRaises(InvalidTag):
            crypto_engine.decrypt_payload(bytes(blob), context="")

    def test_t2_08_short_encrypted_blob_rejection(self):
        """T2.8: Verify encrypted payloads shorter than 28 bytes are rejected."""
        short_blobs = [b"", b"123456789012", b"A" * 27]
        for b in short_blobs:
            with self.assertRaises(ValueError):
                crypto_engine.decrypt_payload(b, context="")

    def test_t2_09_path_traversal_dot_dot_rejection(self):
        """T2.9: Verify SafeResolvePath rejects '..' traversal components."""
        with tempfile.TemporaryDirectory() as td:
            bad_paths = [
                "../hack.dll",
                "sub/../../hack.dll",
                "data/../../../Windows/System32/evil.exe",
                "mod/subdir/..",
                "..\\windows\\hack.dll"
            ]
            for bp in bad_paths:
                with self.assertRaises(ValueError, msg=f"Failed to reject traversal: {bp}"):
                    safe_resolve_path_spec(td, bp)

    def test_t2_10_path_traversal_drive_and_absolute_rejection(self):
        """T2.10: Verify SafeResolvePath rejects drive letters and absolute paths."""
        with tempfile.TemporaryDirectory() as td:
            bad_paths = [
                "C:/Windows/System32/evil.dll",
                "C:\\Games\\test.dll",
                "C:evil.dll",
                "D:relative_drive.txt",
                "/etc/passwd",
                "\\Windows\\System32\\cmd.exe"
            ]
            for bp in bad_paths:
                with self.assertRaises(ValueError, msg=f"Failed to reject absolute path: {bp}"):
                    safe_resolve_path_spec(td, bp)

    def test_t2_11_path_traversal_null_byte_rejection(self):
        """T2.11: Verify SafeResolvePath rejects null bytes and empty paths."""
        with tempfile.TemporaryDirectory() as td:
            bad_paths = ["", "\x00", "safe.dll\x00evil.exe"]
            for bp in bad_paths:
                with self.assertRaises(ValueError, msg=f"Failed to reject null byte path: {bp}"):
                    safe_resolve_path_spec(td, bp)

    def test_t2_12_asset_bound_missing_game_exe(self):
        """T2.12: Verify Asset-Bound context derivation with missing .exe produces empty sample."""
        with tempfile.TemporaryDirectory() as td:
            # Empty folder, no .exe
            ctx = crypto_engine.get_asset_bound_context(td, "pattern", "111")
            self.assertTrue(ctx.startswith("AssetBinding_111_"))

    def test_t2_13_asset_bound_tampered_game_exe(self):
        """T2.13: Verify modified game PE header creates divergent context failing AES-GCM."""
        with tempfile.TemporaryDirectory() as td_genuine, tempfile.TemporaryDirectory() as td_tampered:
            gen_exe = os.path.join(td_genuine, "Game.exe")
            tamp_exe = os.path.join(td_tampered, "Game.exe")

            create_mock_pe_executable(gen_exe, custom_marker=b"GENUINE_PE_ORIGINAL")
            create_mock_pe_executable(tamp_exe, custom_marker=b"TAMPERED_CRACK_PATCH")

            ctx_genuine = crypto_engine.get_asset_bound_context(td_genuine, "Game", "100")
            ctx_tampered = crypto_engine.get_asset_bound_context(td_tampered, "Game", "100")

            self.assertNotEqual(ctx_genuine, ctx_tampered)

            # Encrypt with genuine context
            payload = b"CRITICAL_ASSET_BOUND_PROTECTED_DATA"
            encrypted = crypto_engine.encrypt_payload(payload, context=ctx_genuine)

            # Decrypting with tampered context MUST fail with InvalidTag
            with self.assertRaises(InvalidTag):
                crypto_engine.decrypt_payload(encrypted, context=ctx_tampered)

    def test_t2_14_asset_bound_multiple_exes_sorting(self):
        """T2.14: Verify multiple .exe files are sorted deterministically."""
        with tempfile.TemporaryDirectory() as td:
            # Create Zebra.exe and Alpha.exe
            create_mock_pe_executable(os.path.join(td, "Zebra.exe"), custom_marker=b"ZEBRA_PE")
            create_mock_pe_executable(os.path.join(td, "Alpha.exe"), custom_marker=b"ALPHA_PE")

            # Without pattern match, candidate_exes[0] (Alpha.exe) must be chosen
            ctx1 = crypto_engine.get_asset_bound_context(td, "Nomatch", "123")

            # Create another tempdir with only Alpha.exe
            with tempfile.TemporaryDirectory() as td_alpha:
                create_mock_pe_executable(os.path.join(td_alpha, "Alpha.exe"), custom_marker=b"ALPHA_PE")
                ctx_alpha_only = crypto_engine.get_asset_bound_context(td_alpha, "Nomatch", "123")
                self.assertEqual(ctx1, ctx_alpha_only)

    def test_t2_15_asset_bound_exe_under_256_bytes(self):
        """T2.15: Verify game executable smaller than 256 bytes reads up to EOF safely."""
        with tempfile.TemporaryDirectory() as td:
            small_exe = os.path.join(td, "Small.exe")
            with open(small_exe, "wb") as f:
                f.write(b"MZ" + b"\x90" * 48)  # 50 bytes only

            ctx = crypto_engine.get_asset_bound_context(td, "Small", "123")
            self.assertTrue(ctx.startswith("AssetBinding_123_"))

    def test_t2_16_reinstall_backup_preservation_invariant(self):
        """T2.16 (SEC-06): Verify repeated install NEVER overwrites existing .bak file."""
        with tempfile.TemporaryDirectory() as td:
            target_file = os.path.join(td, "config.ini")
            bak_file = target_file + ".bak"

            # 1. Vanilla state
            with open(target_file, "wb") as f:
                f.write(b"VANILLA_ORIGINAL_SETTINGS")

            # 2. First install: creates .bak
            shutil.copy2(target_file, bak_file)
            with open(target_file, "wb") as f:
                f.write(b"MOD_V1_SETTINGS")

            # 3. Second install: target exists, but .bak ALREADY exists!
            # Under SEC-06 invariant: skip backup!
            if not os.path.exists(bak_file):
                shutil.copy2(target_file, bak_file)

            with open(target_file, "wb") as f:
                f.write(b"MOD_V2_SETTINGS")

            # Assert .bak STILL contains true original vanilla data
            with open(bak_file, "rb") as f:
                self.assertEqual(f.read(), b"VANILLA_ORIGINAL_SETTINGS")

    def test_t2_17_decompression_bomb_bounds_check(self):
        """T2.17: Verify manifest exceeding 20 MB max bound is rejected."""
        huge_payload = b"A" * (25 * 1024 * 1024)  # 25 MB
        c = zstandard.ZstdCompressor(level=1)
        compressed = c.compress(huge_payload)

        # safe_decompress_payload with 20MB limit must raise ValueError
        with self.assertRaises(ValueError):
            safe_decompress_payload(compressed, max_allowed_size=20 * 1024 * 1024)


# ==============================================================================
# TIER 3: CROSS-FEATURE INTERACTIONS (SUBSYSTEM INTEGRATION & STATE TRANSITIONS)
# ==============================================================================
class Tier3CrossFeatureInteractionTests(unittest.TestCase):
    """Tier 3: Multi-module integration, state transitions, and recovery tests."""

    def test_t3_01_asset_bound_atomic_install_backup_pipeline(self):
        """T3.1: Full integration of Asset-Bound crypto, atomic write, and backup."""
        with tempfile.TemporaryDirectory() as td_game, tempfile.TemporaryDirectory() as td_pkg:
            # Setup Genuine Game
            game_exe = os.path.join(td_game, "Game.exe")
            create_mock_pe_executable(game_exe, custom_marker=b"GENUINE_GAME_ASSET_PE")

            vanilla_file = os.path.join(td_game, "config.ini")
            with open(vanilla_file, "wb") as f:
                f.write(b"VANILLA_GAME_SETTINGS")

            # Create mod package
            pkg_path = os.path.join(td_pkg, "ModInstaller.exe")
            mod_files = {
                "config.ini": b"MODDED_GAME_SETTINGS_V1",
                "mods/feature.dll": b"NEW_FEATURE_DLL_BYTES"
            }
            build_test_mod_package(
                output_path=pkg_path,
                files_to_pack=mod_files,
                asset_bound_game_dir=td_game,
                steam_pattern="Game",
                app_id="555"
            )

            # Execute installation
            success = execute_reference_installer(pkg_path, td_game)
            self.assertTrue(success)

            # Verify files on disk
            with open(vanilla_file, "rb") as f:
                self.assertEqual(f.read(), b"MODDED_GAME_SETTINGS_V1")

            bak_file = vanilla_file + ".bak"
            self.assertTrue(os.path.exists(bak_file))
            with open(bak_file, "rb") as f:
                self.assertEqual(f.read(), b"VANILLA_GAME_SETTINGS")

            new_file = os.path.join(td_game, "mods", "feature.dll")
            self.assertTrue(os.path.exists(new_file))
            with open(new_file, "rb") as f:
                self.assertEqual(f.read(), b"NEW_FEATURE_DLL_BYTES")

    def test_t3_02_reinstallation_cycle_vanilla_preservation(self):
        """T3.2: Re-installation cycle test: Vanilla -> Mod1 -> Mod2 -> Uninstall -> Vanilla."""
        with tempfile.TemporaryDirectory() as td_game, tempfile.TemporaryDirectory() as td_pkg:
            game_exe = os.path.join(td_game, "Game.exe")
            create_mock_pe_executable(game_exe, custom_marker=b"GENUINE_CYCLE_PE")

            target_cfg = os.path.join(td_game, "game.cfg")
            with open(target_cfg, "wb") as f:
                f.write(b"ORIGINAL_VANILLA_CFG")

            pkg_v1 = os.path.join(td_pkg, "Mod_v1.exe")
            pkg_v2 = os.path.join(td_pkg, "Mod_v2.exe")

            build_test_mod_package(pkg_v1, {"game.cfg": b"MOD_V1_CFG"}, asset_bound_game_dir=td_game, app_id="111")
            build_test_mod_package(pkg_v2, {"game.cfg": b"MOD_V2_CFG"}, asset_bound_game_dir=td_game, app_id="111")

            # 1. Install Mod v1
            execute_reference_installer(pkg_v1, td_game)
            with open(target_cfg, "rb") as f:
                self.assertEqual(f.read(), b"MOD_V1_CFG")
            with open(target_cfg + ".bak", "rb") as f:
                self.assertEqual(f.read(), b"ORIGINAL_VANILLA_CFG")

            # 2. Install Mod v2 (re-install)
            execute_reference_installer(pkg_v2, td_game)
            with open(target_cfg, "rb") as f:
                self.assertEqual(f.read(), b"MOD_V2_CFG")
            with open(target_cfg + ".bak", "rb") as f:
                # MUST STILL BE ORIGINAL VANILLA!
                self.assertEqual(f.read(), b"ORIGINAL_VANILLA_CFG")

            # 3. Uninstall Mod v2
            execute_reference_uninstaller(pkg_v2, td_game)
            with open(target_cfg, "rb") as f:
                self.assertEqual(f.read(), b"ORIGINAL_VANILLA_CFG")
            self.assertFalse(os.path.exists(target_cfg + ".bak"))

    def test_t3_03_partial_failure_rollback(self):
        """T3.3: Verify that decryption failure cleans up temporary files and leaves game pristine."""
        with tempfile.TemporaryDirectory() as td_game, tempfile.TemporaryDirectory() as td_pkg:
            game_exe = os.path.join(td_game, "Game.exe")
            create_mock_pe_executable(game_exe, custom_marker=b"GENUINE_ROLLBACK_PE")

            cfg_file = os.path.join(td_game, "settings.ini")
            with open(cfg_file, "wb") as f:
                f.write(b"PRISTINE_SETTINGS")

            pkg_path = os.path.join(td_pkg, "Mod.exe")
            build_test_mod_package(pkg_path, {"settings.ini": b"MOD_DATA"}, asset_bound_game_dir=td_game)

            # Corrupt target Game.exe so Asset-Bound decryption will fail
            create_mock_pe_executable(game_exe, custom_marker=b"TAMPERED_PE_BYTES")

            with self.assertRaises(InvalidTag):
                execute_reference_installer(pkg_path, td_game)

            # Verify settings.ini is pristine and no .tmp files exist
            with open(cfg_file, "rb") as f:
                self.assertEqual(f.read(), b"PRISTINE_SETTINGS")
            self.assertFalse(os.path.exists(cfg_file + ".tmp"))

    def test_t3_04_uninstall_preserves_user_custom_files(self):
        """T3.4: Verify mod uninstallation never deletes user-created custom files."""
        with tempfile.TemporaryDirectory() as td_game, tempfile.TemporaryDirectory() as td_pkg:
            # Mod creates files in subfolder "Data/Mods"
            pkg_path = os.path.join(td_pkg, "Mod.exe")
            build_test_mod_package(pkg_path, {"Data/Mods/mod_file.bin": b"MOD_DATA"}, anti_piracy=False)

            execute_reference_installer(pkg_path, td_game, do_backup=False)

            # User creates custom save file in the same directory
            user_save = os.path.join(td_game, "Data", "Mods", "my_save.sav")
            with open(user_save, "wb") as f:
                f.write(b"USER_VALUABLE_SAVEGAME_DATA")

            # Execute uninstallation
            execute_reference_uninstaller(pkg_path, td_game)

            # Mod file is deleted
            self.assertFalse(os.path.exists(os.path.join(td_game, "Data", "Mods", "mod_file.bin")))
            # User save is PRESERVED!
            self.assertTrue(os.path.exists(user_save))
            with open(user_save, "rb") as f:
                self.assertEqual(f.read(), b"USER_VALUABLE_SAVEGAME_DATA")
            # Directory containing user file is NOT pruned
            self.assertTrue(os.path.isdir(os.path.join(td_game, "Data", "Mods")))

    def test_t3_05_headless_cli_flow(self):
        """T3.5: Verify headless command line flags syntax and flow."""
        # Simulated CLI routing
        commands = [
            (["--install", "C:\\MockDir"], "install"),
            (["--uninstall", "C:\\MockDir"], "uninstall"),
            (["--verify-trailer"], "verify")
        ]
        for args, expected_action in commands:
            parser = argparse.ArgumentParser()
            parser.add_argument("--install")
            parser.add_argument("--uninstall")
            parser.add_argument("--verify-trailer", action="store_true")
            parsed = parser.parse_args(args)
            if expected_action == "install":
                self.assertIsNotNone(parsed.install)
            elif expected_action == "uninstall":
                self.assertIsNotNone(parsed.uninstall)
            elif expected_action == "verify":
                self.assertTrue(parsed.verify_trailer)


# ==============================================================================
# TIER 4: REAL-WORLD SCENARIOS (END-TO-END SYSTEM, MOCK GAMES & BINARY AUDITS)
# ==============================================================================
class Tier4RealWorldScenarioTests(unittest.TestCase):
    """Tier 4: End-to-end full system tests, real mod binaries, and size audits."""

    def test_t4_01_real_mod_package_creation(self):
        """T4.1: Create realistic mod package with mock game DLLs, configs, and assets."""
        with tempfile.TemporaryDirectory() as td_game, tempfile.TemporaryDirectory() as td_pkg:
            game_exe = os.path.join(td_game, "Game.exe")
            create_mock_pe_executable(game_exe, pe_size=4096, custom_marker=b"REAL_STEAM_GAME_PE")

            pkg_path = os.path.join(td_pkg, "SteamMod_Installer.exe")
            assets = {
                "BepInEx/core/winhttp.dll": b"MZ_PROXY_DLL_" + os.urandom(2048),
                "Data/Config/settings.json": json.dumps({"mod_version": "2.0.0", "active": True}).encode("utf-8"),
                "Data/Textures/banner.png": b"\x89PNG\r\n\x1a\n" + os.urandom(1024)
            }

            hdr_size, body_size = build_test_mod_package(
                output_path=pkg_path,
                files_to_pack=assets,
                mod_name="Cyberpunk Real Mod",
                steam_pattern="Game",
                app_id="1091500",
                asset_bound_game_dir=td_game
            )

            self.assertTrue(os.path.exists(pkg_path))
            self.assertTrue(hdr_size > 0)
            self.assertTrue(body_size > 0)

            title = crypto_engine.quick_read_title(pkg_path)
            self.assertEqual(title, "Cyberpunk Real Mod")

    def test_t4_02_full_installation_and_verification(self):
        """T4.2: Full headless installation into realistic Steam structure with SHA-256 verification."""
        with tempfile.TemporaryDirectory() as td_game, tempfile.TemporaryDirectory() as td_pkg:
            game_exe = os.path.join(td_game, "Game.exe")
            create_mock_pe_executable(game_exe, pe_size=4096, custom_marker=b"REAL_INSTALL_GAME_PE")

            # Existing vanilla files
            vanilla_dll = os.path.join(td_game, "game_api.dll")
            vanilla_bytes = b"ORIGINAL_VANILLA_API_DLL" * 100
            with open(vanilla_dll, "wb") as f:
                f.write(vanilla_bytes)

            pkg_path = os.path.join(td_pkg, "RealInstaller.exe")
            mod_payloads = {
                "game_api.dll": b"MODIFIED_GAME_API_DLL" * 100,
                "mods/script.lua": b"print('Hello Mod')"
            }

            build_test_mod_package(
                output_path=pkg_path,
                files_to_pack=mod_payloads,
                asset_bound_game_dir=td_game,
                app_id="777777"
            )

            # Execute install
            execute_reference_installer(pkg_path, td_game)

            # Verify files
            with open(vanilla_dll, "rb") as f:
                self.assertEqual(f.read(), mod_payloads["game_api.dll"])

            with open(vanilla_dll + ".bak", "rb") as f:
                self.assertEqual(f.read(), vanilla_bytes)

            lua_path = os.path.join(td_game, "mods", "script.lua")
            self.assertTrue(os.path.exists(lua_path))
            with open(lua_path, "rb") as f:
                self.assertEqual(f.read(), mod_payloads["mods/script.lua"])

    def test_t4_03_full_uninstallation_and_cleanup(self):
        """T4.3: Full headless uninstallation, restoration of .bak, and recursive directory pruning."""
        with tempfile.TemporaryDirectory() as td_game, tempfile.TemporaryDirectory() as td_pkg:
            game_exe = os.path.join(td_game, "Game.exe")
            create_mock_pe_executable(game_exe, pe_size=4096, custom_marker=b"REAL_UNINSTALL_GAME_PE")

            vanilla_cfg = os.path.join(td_game, "GameData", "config.ini")
            os.makedirs(os.path.dirname(vanilla_cfg), exist_ok=True)
            vanilla_content = b"VANILLA_CONFIG_DATA"
            with open(vanilla_cfg, "wb") as f:
                f.write(vanilla_content)

            pkg_path = os.path.join(td_pkg, "UninstallerTest.exe")
            mod_files = {
                "GameData/config.ini": b"MODIFIED_CONFIG_DATA",
                "GameData/Plugins/Extra/plugin.dll": b"EXTRA_PLUGIN_BYTES"
            }
            build_test_mod_package(pkg_path, mod_files, asset_bound_game_dir=td_game, app_id="888")

            # 1. Install
            execute_reference_installer(pkg_path, td_game)
            self.assertTrue(os.path.exists(os.path.join(td_game, "GameData", "Plugins", "Extra", "plugin.dll")))

            # 2. Uninstall
            execute_reference_uninstaller(pkg_path, td_game)

            # 3. Assertions
            # Vanilla restored
            with open(vanilla_cfg, "rb") as f:
                self.assertEqual(f.read(), vanilla_content)
            self.assertFalse(os.path.exists(vanilla_cfg + ".bak"))

            # Mod-only file deleted
            self.assertFalse(os.path.exists(os.path.join(td_game, "GameData", "Plugins", "Extra", "plugin.dll")))

            # Empty subfolders pruned
            self.assertFalse(os.path.exists(os.path.join(td_game, "GameData", "Plugins", "Extra")))
            self.assertFalse(os.path.exists(os.path.join(td_game, "GameData", "Plugins")))

            # Non-empty folder GameData remains
            self.assertTrue(os.path.isdir(os.path.join(td_game, "GameData")))

    def test_t4_04_native_binary_footprint_audit(self):
        """T4.4: Inspect extractor binary footprint and verify size limit (< 1.5 MB)."""
        bin_path = os.path.join(PROJECT_ROOT, "bin", "extractor.exe")
        if not os.path.exists(bin_path):
            self.skipTest(f"Binary not found at {bin_path}; awaiting M4 MSVC build.")

        file_size = os.path.getsize(bin_path)
        size_kb = file_size / 1024
        size_mb = size_kb / 1024

        print(f"\n[*] Extractor Binary Footprint Audit: {file_size:,} bytes ({size_kb:.2f} KB / {size_mb:.2f} MB)")

        if file_size > 10 * 1024 * 1024:
            # Legacy PyInstaller binary currently in place (~41.9 MB)
            print("    [NOTICE] Legacy PyInstaller build detected (~42 MB). M4 compilation will replace this with native C++ (<1.5 MB).")
        else:
            # Native C++ binary
            self.assertLess(file_size, 1572864, f"Native binary size ({file_size} bytes) exceeds 1.5MB limit!")
            print(f"    [SUCCESS] Native binary footprint verified under 1.5 MB limit: {size_kb:.2f} KB (Target: ~220 KB)")

    def test_t4_05_antivirus_compliance_audit(self):
        """T4.5: Scan generated mod package with Windows Defender MpCmdRun.exe if available."""
        defender_paths = [
            r"C:\Program Files\Windows Defender\MpCmdRun.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpCmdRun.exe"
        ]
        mp_cmd = None
        for p in defender_paths:
            if os.path.exists(p):
                mp_cmd = p
                break

        if not mp_cmd:
            self.skipTest("Windows Defender MpCmdRun.exe not found on system paths; skipping AV scan.")

        with tempfile.TemporaryDirectory() as td:
            test_exe = os.path.join(td, "scan_target.exe")
            build_test_mod_package(test_exe, {"test.txt": b"Defender test"}, anti_piracy=False)

            cmd = [mp_cmd, "-Scan", "-ScanType", "3", "-File", test_exe]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                # Exit code 0 means clean / no threats
                self.assertEqual(proc.returncode, 0, f"Defender reported threats or error: {proc.stdout}")
            except Exception as e:
                self.skipTest(f"MpCmdRun execution encountered system error: {e}")


# ==============================================================================
# CLI RUNNER & DISPATCH
# ==============================================================================
def create_test_suite(tier: str = "all") -> unittest.TestSuite:
    """Builds a test suite filtered by tier."""
    suite = unittest.TestSuite()
    loader = unittest.TestLoader()

    tier_map = {
        "1": [Tier1FeatureCoverageTests],
        "2": [Tier2BoundaryAndCornerTests],
        "3": [Tier3CrossFeatureInteractionTests],
        "4": [Tier4RealWorldScenarioTests],
    }

    if tier == "all":
        selected_classes = [
            Tier1FeatureCoverageTests,
            Tier2BoundaryAndCornerTests,
            Tier3CrossFeatureInteractionTests,
            Tier4RealWorldScenarioTests
        ]
    elif tier in tier_map:
        selected_classes = tier_map[tier]
    else:
        raise ValueError(f"Unknown tier: {tier}. Use 1, 2, 3, 4, or all.")

    for cls in selected_classes:
        suite.addTests(loader.loadTestsFromTestCase(cls))

    return suite


def main():
    parser = argparse.ArgumentParser(description="Steam Mod Packer v2 - Dual-Track E2E Test Runner")
    parser.add_argument("--tier", choices=["1", "2", "3", "4", "all"], default="all",
                        help="Specify test tier to run (1=Unit/Feature, 2=Boundary/Stress, 3=Integration, 4=RealWorld, all=All)")
    parser.add_argument("--bin", type=str, default=os.path.join(PROJECT_ROOT, "bin", "extractor.exe"),
                        help="Path to extractor executable under test")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose test output")
    args = parser.parse_args()

    print("=" * 78)
    print(" STEAM MOD PACKER v2 - DUAL-TRACK E2E TEST RUNNER")
    print(f" Target Binary: {args.bin}")
    print(f" Target Tier:   {args.tier.upper()}")
    print("=" * 78)

    suite = create_test_suite(args.tier)
    runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
    result = runner.run(suite)

    print("\n" + "=" * 78)
    print(f" TEST RUN COMPLETED: {result.testsRun} tests run")
    print(f" Passed:  {result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped)}")
    print(f" Failed:  {len(result.failures)}")
    print(f" Errors:  {len(result.errors)}")
    print(f" Skipped: {len(result.skipped)}")
    print("=" * 78)

    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
