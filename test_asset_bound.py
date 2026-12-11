# -*- coding: utf-8 -*-
"""
Automated Test for Asset-Bound Cryptographic Key Binding (v4.1)
"""

import os
import shutil
import tempfile
import json
import zstandard
from cryptography.exceptions import InvalidTag

import crypto_engine

def run_tests():
    print("=== เริ่มการทดสอบระบบ Asset-Bound Cryptography (v4.1) ===")
    
    with tempfile.TemporaryDirectory() as temp_dir:
        game_dir = os.path.join(temp_dir, "GenuineGame")
        empty_dir = os.path.join(temp_dir, "EmptyFolder")
        tampered_dir = os.path.join(temp_dir, "TamperedGame")
        os.makedirs(game_dir, exist_ok=True)
        os.makedirs(empty_dir, exist_ok=True)
        os.makedirs(tampered_dir, exist_ok=True)
        
        # 1. Create a mock genuine game executable (e.g. 1024 bytes with specific PE header bytes)
        genuine_exe_path = os.path.join(game_dir, "Game.exe")
        mock_pe_header = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + os.urandom(240) + b"\x00" * 768
        with open(genuine_exe_path, "wb") as f:
            f.write(mock_pe_header)
            
        # Create tampered executable with different header
        tampered_exe_path = os.path.join(tampered_dir, "Game.exe")
        with open(tampered_exe_path, "wb") as f:
            f.write(b"MZ_TAMPERED_HEADER_" + os.urandom(237) + b"\x00" * 768)
            
        app_id = "123456"
        pattern = "SteamLibrary\\steamapps\\common\\GenuineGame"
        
        # 2. Derive context from genuine game directory
        genuine_context = crypto_engine.get_asset_bound_context(game_dir, pattern, app_id)
        print(f"[*] Genuine Context derived: {genuine_context}")
        
        # Payload data to protect (simulating compressed mod payload)
        secret_mod_payload = b"CRITICAL_MOD_PAYLOAD_DATA_ASSET_BOUND_PROTECTION" * 100
        
        # Encrypt body with genuine asset-bound context
        encrypted_blob = crypto_engine.encrypt_payload(secret_mod_payload, context=genuine_context)
        print(f"[*] Mod payload encrypted successfully. Size: {len(encrypted_blob)} bytes")
        
        # Test Case 1: Decryption with matching genuine game directory -> MUST SUCCEED
        test1_context = crypto_engine.get_asset_bound_context(game_dir, pattern, app_id)
        decrypted_data = crypto_engine.decrypt_payload(encrypted_blob, context=test1_context)
        assert decrypted_data == secret_mod_payload, "Test 1 Failed: Decrypted data mismatch!"
        print("[+] Test 1 PASSED: Decryption with genuine game folder succeeded.")
        
        # Test Case 2: Decryption with empty directory -> MUST FAIL with InvalidTag
        test2_context = crypto_engine.get_asset_bound_context(empty_dir, pattern, app_id)
        try:
            crypto_engine.decrypt_payload(encrypted_blob, context=test2_context)
            assert False, "Test 2 Failed: Empty folder did NOT trigger InvalidTag!"
        except InvalidTag:
            print("[+] Test 2 PASSED: Empty folder successfully triggered InvalidTag.")
            
        # Test Case 3: Decryption with tampered game directory -> MUST FAIL with InvalidTag
        test3_context = crypto_engine.get_asset_bound_context(tampered_dir, pattern, app_id)
        try:
            crypto_engine.decrypt_payload(encrypted_blob, context=test3_context)
            assert False, "Test 3 Failed: Tampered folder did NOT trigger InvalidTag!"
        except InvalidTag:
            print("[+] Test 3 PASSED: Tampered folder successfully triggered InvalidTag.")
            
        # Test Case 4: DRM Disabled mode -> Context is empty string, decrypts without game folder
        disabled_context = ""
        encrypted_disabled = crypto_engine.encrypt_payload(secret_mod_payload, context=disabled_context)
        decrypted_disabled = crypto_engine.decrypt_payload(encrypted_disabled, context="")
        assert decrypted_disabled == secret_mod_payload, "Test 4 Failed: DRM disabled mode mismatch!"
        print("[+] Test 4 PASSED: DRM Disabled mode works seamlessly.")
        
    print("\n=== ผลการทดสอบทั้งหมด: ผ่าน 100% (ALL TESTS PASSED) ===")

if __name__ == "__main__":
    run_tests()
