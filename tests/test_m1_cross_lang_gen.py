# -*- coding: utf-8 -*-
"""
Milestone 1 Cross-Language Test Vector Generator
Generates test vectors using Python crypto_engine.py across required sizes:
- 0 bytes, 1 byte, 1 KB, 64 KB, 1 MB
- Contexts: empty "" and Asset-Bound context
"""

import os
import sys
import hashlib
import json
import secrets

# Ensure project root is in sys.path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, PROJECT_ROOT)

import crypto_engine

OUT_DIR = os.path.join(SCRIPT_DIR, "fixtures", "cross_lang")
os.makedirs(OUT_DIR, exist_ok=True)

MOCK_GAME_DIR = os.path.join(OUT_DIR, "mock_game")
os.makedirs(MOCK_GAME_DIR, exist_ok=True)

# 1. Create Mock Game.exe with predictable 256-byte PE header
MOCK_EXE_PATH = os.path.join(MOCK_GAME_DIR, "MockGame.exe")
mock_header = bytearray(256)
mock_header[0:2] = b"MZ"
mock_header[2:16] = bytes([i for i in range(14)])
# Fill the rest with pseudo-random deterministic pattern
for i in range(16, 256):
    mock_header[i] = (i * 31 + 17) & 0xFF

with open(MOCK_EXE_PATH, "wb") as f:
    f.write(mock_header)
    f.write(b"\x90" * 1024) # Extra dummy code bytes

APP_ID = "480" # Spacewar standard test AppID
TARGET_PATTERN = "MockGame.exe"

asset_context = crypto_engine.get_asset_bound_context(MOCK_GAME_DIR, TARGET_PATTERN, APP_ID)
print(f"[*] Generated Mock Game at: {MOCK_EXE_PATH}")
print(f"[*] Derived Asset-Bound Context: {asset_context}")

# 2. Define test sizes: 0 bytes, 1 byte, 1 KB, 64 KB, 1 MB
SIZES = [
    ("0B", 0),
    ("1B", 1),
    ("1KB", 1024),
    ("64KB", 64 * 1024),
    ("1MB", 1024 * 1024)
]

test_cases = []

for label, size in SIZES:
    if size == 0:
        plain = b""
    else:
        # Deterministic pseudorandom payload based on size
        plain = bytes([(i * 73 + size) & 0xFF for i in range(size)])

    sha256_hash = hashlib.sha256(plain).hexdigest()

    # Case A: Empty Context ""
    cipher_empty = crypto_engine.encrypt_payload(plain, context="")
    case_empty_id = f"empty_{label}"
    plain_empty_file = os.path.join(OUT_DIR, f"{case_empty_id}_plain.bin")
    cipher_empty_file = os.path.join(OUT_DIR, f"{case_empty_id}_cipher.bin")
    with open(plain_empty_file, "wb") as f:
        f.write(plain)
    with open(cipher_empty_file, "wb") as f:
        f.write(cipher_empty)

    test_cases.append({
        "id": case_empty_id,
        "type": "empty",
        "size": size,
        "label": label,
        "sha256": sha256_hash,
        "plain_file": os.path.relpath(plain_empty_file, PROJECT_ROOT),
        "cipher_file": os.path.relpath(cipher_empty_file, PROJECT_ROOT),
        "context": "",
        "app_id": "",
        "pattern": ""
    })

    # Case B: Asset-Bound Context
    cipher_asset = crypto_engine.encrypt_payload(plain, context=asset_context)
    case_asset_id = f"asset_{label}"
    plain_asset_file = os.path.join(OUT_DIR, f"{case_asset_id}_plain.bin")
    cipher_asset_file = os.path.join(OUT_DIR, f"{case_asset_id}_cipher.bin")
    with open(plain_asset_file, "wb") as f:
        f.write(plain)
    with open(cipher_asset_file, "wb") as f:
        f.write(cipher_asset)

    test_cases.append({
        "id": case_asset_id,
        "type": "asset_bound",
        "size": size,
        "label": label,
        "sha256": sha256_hash,
        "plain_file": os.path.relpath(plain_asset_file, PROJECT_ROOT),
        "cipher_file": os.path.relpath(cipher_asset_file, PROJECT_ROOT),
        "context": asset_context,
        "app_id": APP_ID,
        "pattern": TARGET_PATTERN,
        "game_dir": os.path.relpath(MOCK_GAME_DIR, PROJECT_ROOT)
    })

manifest_path = os.path.join(OUT_DIR, "manifest.json")
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump({
        "app_id": APP_ID,
        "pattern": TARGET_PATTERN,
        "asset_context": asset_context,
        "mock_game_dir": os.path.relpath(MOCK_GAME_DIR, PROJECT_ROOT),
        "cases": test_cases
    }, f, indent=2)

print(f"[+] Successfully generated {len(test_cases)} cross-language test vectors in: {OUT_DIR}")
