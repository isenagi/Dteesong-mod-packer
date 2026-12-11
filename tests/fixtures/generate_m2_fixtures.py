# -*- coding: utf-8 -*-
"""
Milestone 2 Test Fixture Generator
Builds authentic test mod packages for test_m2_engine.cpp using python crypto_engine and zstandard.
"""

import os
import sys
import json
import zstandard

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TESTS_DIR = os.path.dirname(SCRIPT_DIR)
PROJECT_ROOT = os.path.dirname(TESTS_DIR)
sys.path.insert(0, PROJECT_ROOT)

import crypto_engine

MOCK_GAME_DIR = os.path.join(SCRIPT_DIR, "cross_lang", "mock_game")
FIXTURES_DIR = os.path.join(SCRIPT_DIR, "m2")
os.makedirs(FIXTURES_DIR, exist_ok=True)

APP_ID = "480"
TARGET_PATTERN = "MockGame.exe"

# 1. Generate Valid M2 Mod Package
def build_valid_m2_package():
    cctx = zstandard.ZstdCompressor(level=3)

    files_to_pack = [
        ("data/config.ini", b"Modded Config Overwrite v2.0\n"),
        ("data/nested/mod_only.txt", b"New Mod Only Content v2.0\n")
    ]

    body_bytes = bytearray()
    files_manifest = []

    for name, content in files_to_pack:
        comp_data = cctx.compress(content)
        offset = len(body_bytes)
        body_bytes.extend(comp_data)
        files_manifest.append({
            "name": name,
            "size": len(content),
            "compressed_size": len(comp_data),
            "offset": offset
        })

    config = {
        "mod_name": "Milestone 2 Integration Test Mod",
        "steam_path_pattern": TARGET_PATTERN,
        "anti_piracy_enabled": True,
        "anti_piracy_level": "strict",
        "steam_app_id": APP_ID,
        "do_backup": True,
        "files": files_manifest
    }

    config_bytes = json.dumps(config, indent=2, ensure_ascii=False).encode("utf-8")
    comp_config = cctx.compress(config_bytes)

    # Derive Asset-Bound Context from MockGame.exe
    asset_context = crypto_engine.get_asset_bound_context(MOCK_GAME_DIR, TARGET_PATTERN, APP_ID)
    print(f"[*] M2 Fixtures - Asset-Bound Context: {asset_context}")

    enc_header = crypto_engine.encrypt_payload(comp_config, context="")
    enc_body = crypto_engine.encrypt_payload(bytes(body_bytes), context=asset_context)
    trailer = crypto_engine.encode_dual_trailer(len(enc_header), len(enc_body), title="Milestone 2 Integration Test Mod")

    out_path = os.path.join(FIXTURES_DIR, "m2_valid_mod.exe")
    dummy_stub = b"\x90" * 256
    with open(out_path, "wb") as f:
        f.write(dummy_stub)
        f.write(enc_header)
        f.write(enc_body)
        f.write(trailer)

    print(f"[+] Created valid test mod package: {out_path} ({os.path.getsize(out_path)} bytes)")

# 2. Generate Path Traversal Attack Package (SEC-01)
def build_traversal_m2_package():
    cctx = zstandard.ZstdCompressor(level=3)

    content = b"Hacked Traversal File\n"
    comp_data = cctx.compress(content)

    files_manifest = [{
        "name": "../../evil.txt",
        "size": len(content),
        "compressed_size": len(comp_data),
        "offset": 0
    }]

    config = {
        "mod_name": "Zip Slip Attack Mod",
        "steam_path_pattern": TARGET_PATTERN,
        "anti_piracy_enabled": True,
        "anti_piracy_level": "strict",
        "steam_app_id": APP_ID,
        "do_backup": True,
        "files": files_manifest
    }

    config_bytes = json.dumps(config, indent=2, ensure_ascii=False).encode("utf-8")
    comp_config = cctx.compress(config_bytes)

    asset_context = crypto_engine.get_asset_bound_context(MOCK_GAME_DIR, TARGET_PATTERN, APP_ID)
    enc_header = crypto_engine.encrypt_payload(comp_config, context="")
    enc_body = crypto_engine.encrypt_payload(comp_data, context=asset_context)
    trailer = crypto_engine.encode_dual_trailer(len(enc_header), len(enc_body), title="Zip Slip Attack Mod")

    out_path = os.path.join(FIXTURES_DIR, "m2_traversal_mod.exe")
    dummy_stub = b"\x90" * 256
    with open(out_path, "wb") as f:
        f.write(dummy_stub)
        f.write(enc_header)
        f.write(enc_body)
        f.write(trailer)

    print(f"[+] Created path traversal test mod package: {out_path}")

if __name__ == "__main__":
    build_valid_m2_package()
    build_traversal_m2_package()
