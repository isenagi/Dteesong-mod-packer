# -*- coding: utf-8 -*-
"""
Live Integration Test: Python packer.py (PackInstallerWorker) -> Native bin/extractor.exe
Forensic Auditor Verification:
Phase A: Clean Mod Install & Uninstall Lifecycle
  1. Packs real mod installer using PackInstallerWorker and bin/extractor.exe as stub.
  2. Runs --verify-trailer on the generated installer executable.
  3. Runs --install <mock_game_dir> headlessly.
  4. Verifies all mod files installed and vanilla files backed up to .bak.
  5. Runs --uninstall <mock_game_dir> headlessly.
  6. Verifies vanilla files restored, mod files deleted, and empty directories pruned.

Phase B: SEC-06 Non-Destructive Backup Invariant on Re-Installation
  1. Packs mod with overwriting config.
  2. Runs --install on mock game.
  3. Modifies the installed config file.
  4. Runs --install a second time.
  5. Verifies .bak was NOT overwritten with modified content (SEC-06 invariant).
  6. Runs --uninstall and verifies original vanilla content is restored.
"""

import os
import sys
import shutil
import tempfile
import subprocess

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from packer import PackInstallerWorker


def create_mock_pe_file(file_path: str, marker: bytes = b"LIVE_INTEGRATION_GAME_PE_EXE_HEADER"):
    os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
    header = bytearray(b"MZ" + b"\x90" * 58 + b"\x80\x00\x00\x00")
    header.extend(b"\x00" * (128 - len(header)))
    header.extend(b"PE\x00\x00")
    header.extend(marker)
    if len(header) < 256:
        header.extend(b"\x00" * (256 - len(header)))
    header.extend(b"\x90" * 4096)
    with open(file_path, "wb") as f:
        f.write(header[:4096])


def test_phase_a_install_uninstall():
    print("\n" + "=" * 70)
    print(" PHASE A: Full Install, Verification, and Uninstall with Pruning")
    print("=" * 70)

    extractor_exe = os.path.join(PROJECT_ROOT, "bin", "extractor.exe")
    assert os.path.exists(extractor_exe), f"Extractor binary missing: {extractor_exe}"

    with tempfile.TemporaryDirectory() as td:
        game_dir = os.path.join(td, "MySteamGame")
        mod_src_dir = os.path.join(td, "ModSource")
        packed_installer_exe = os.path.join(td, "LiveTest_Mod_Installer.exe")

        # 1. Setup Mock Game Environment
        game_exe = os.path.join(game_dir, "Game.exe")
        create_mock_pe_file(game_exe)

        vanilla_cfg = os.path.join(game_dir, "config", "game_settings.ini")
        os.makedirs(os.path.dirname(vanilla_cfg), exist_ok=True)
        vanilla_cfg_content = b"[Graphics]\r\nResolution=1920x1080\r\nLanguage=en\r\n"
        with open(vanilla_cfg, "wb") as f:
            f.write(vanilla_cfg_content)

        # 2. Setup Mod Source Files
        mod_cfg = os.path.join(mod_src_dir, "config", "game_settings.ini")
        os.makedirs(os.path.dirname(mod_cfg), exist_ok=True)
        mod_cfg_content = b"[Graphics]\r\nResolution=3840x2160\r\nLanguage=th\r\nModded=true\r\n"
        with open(mod_cfg, "wb") as f:
            f.write(mod_cfg_content)

        mod_texture = os.path.join(mod_src_dir, "textures", "mod_texture.png")
        os.makedirs(os.path.dirname(mod_texture), exist_ok=True)
        mod_texture_content = b"\x89PNG\r\n\x1a\n" + b"TEST_TEXTURE_BYTES_" * 50
        with open(mod_texture, "wb") as f:
            f.write(mod_texture_content)

        mod_deep_script = os.path.join(mod_src_dir, "scripts", "deep", "mod_script.lua")
        os.makedirs(os.path.dirname(mod_deep_script), exist_ok=True)
        mod_script_content = b"-- Mod Script\nprint('Steam Mod Extractor Active')\n"
        with open(mod_deep_script, "wb") as f:
            f.write(mod_script_content)

        file_items = [
            {"path": os.path.join(mod_src_dir, "config"), "type": "โฟลเดอร์"},
            {"path": os.path.join(mod_src_dir, "textures"), "type": "โฟลเดอร์"},
            {"path": os.path.join(mod_src_dir, "scripts"), "type": "โฟลเดอร์"}
        ]

        # 3. Pack Mod using Python packer.py (PackInstallerWorker)
        print("[*] Packing mod using PackInstallerWorker (v4.1 Dual-Chunk Trailer)...")
        worker = PackInstallerWorker(
            mod_name="Live Integration Test Mod v4.1",
            steam_pattern="Game",
            file_items=file_items,
            output_path=packed_installer_exe,
            extractor_stub_path=extractor_exe,
            comp_level=3,
            anti_piracy_enabled=True,
            steam_app_id="999999",
            store_url="https://store.steampowered.com/app/999999/",
            widget_theme="steam",
            widget_show_price=True,
            widget_show_desc=True,
            widget_flip_image=False,
            anti_piracy_level="strict",
            source_game_dir=game_dir,
            do_backup=True
        )

        complete_result = []
        worker.pack_complete.connect(lambda success, msg: complete_result.append((success, msg)))
        worker.run()

        assert len(complete_result) == 1 and complete_result[0][0], f"Packing failed: {complete_result}"
        print(f"[+] Mod successfully packed: {packed_installer_exe} ({os.path.getsize(packed_installer_exe):,} bytes)")

        # 4. Verify Trailer via Live Binary
        print("[*] Running --verify-trailer on packed installer binary...")
        proc_verify = subprocess.run([packed_installer_exe, "--verify-trailer"], capture_output=True, text=True)
        print("    Output:", proc_verify.stdout.strip())
        assert proc_verify.returncode == 0, f"--verify-trailer returned {proc_verify.returncode}"
        print("[+] Trailer verified successfully by native C++ binary.")

        # 5. Execute Headless --install
        print(f"[*] Executing live --install into {game_dir}...")
        proc_install = subprocess.run([packed_installer_exe, "--install", game_dir], capture_output=True, text=True)
        print("    Output:\n" + proc_install.stdout)
        assert proc_install.returncode == 0, f"--install failed with code {proc_install.returncode}"

        # Verify files installed
        with open(vanilla_cfg, "rb") as f:
            assert f.read() == mod_cfg_content, "game_settings.ini was not updated with mod content"

        installed_tex = os.path.join(game_dir, "textures", "mod_texture.png")
        assert os.path.exists(installed_tex), "mod_texture.png was not installed"
        with open(installed_tex, "rb") as f:
            assert f.read() == mod_texture_content

        installed_script = os.path.join(game_dir, "scripts", "deep", "mod_script.lua")
        assert os.path.exists(installed_script), "mod_script.lua was not installed"
        with open(installed_script, "rb") as f:
            assert f.read() == mod_script_content

        # Verify .bak backup
        bak_file = vanilla_cfg + ".bak"
        assert os.path.exists(bak_file), "game_settings.ini.bak was not created"
        with open(bak_file, "rb") as f:
            assert f.read() == vanilla_cfg_content, ".bak content does not match original vanilla"
        print("[+] Mod installation and .bak backup verified 100%.")

        # 6. Execute Headless --uninstall
        print(f"[*] Executing live --uninstall from {game_dir}...")
        proc_uninstall = subprocess.run([packed_installer_exe, "--uninstall", game_dir], capture_output=True, text=True)
        print("    Output:\n" + proc_uninstall.stdout)
        assert proc_uninstall.returncode == 0, f"--uninstall failed with code {proc_uninstall.returncode}"

        # Assert vanilla restored
        with open(vanilla_cfg, "rb") as f:
            restored_cfg = f.read()
        assert restored_cfg == vanilla_cfg_content, f"Config was not restored to vanilla! Content: {restored_cfg}"
        assert not os.path.exists(bak_file), ".bak file was not removed after restoration"

        # Assert mod-only files deleted
        assert not os.path.exists(installed_tex), "mod_texture.png was not deleted"
        assert not os.path.exists(installed_script), "mod_script.lua was not deleted"

        # Assert empty directories pruned
        assert not os.path.exists(os.path.join(game_dir, "textures")), "textures directory was not pruned"
        assert not os.path.exists(os.path.join(game_dir, "scripts", "deep")), "scripts/deep directory was not pruned"
        assert not os.path.exists(os.path.join(game_dir, "scripts")), "scripts directory was not pruned"

        # Assert game_dir and config dir (which still contains game_settings.ini) remain
        assert os.path.isdir(os.path.join(game_dir, "config")), "config directory should remain"
        assert os.path.exists(game_exe), "Game.exe should remain untouched"

        print("[+] Phase A verified 100%: Vanilla restored, mod files removed, empty folders pruned.")


def test_phase_b_sec06_reinstall_invariant():
    print("\n" + "=" * 70)
    print(" PHASE B: SEC-06 Non-Destructive Backup Invariant on Re-Installation")
    print("=" * 70)

    extractor_exe = os.path.join(PROJECT_ROOT, "bin", "extractor.exe")

    with tempfile.TemporaryDirectory() as td:
        game_dir = os.path.join(td, "MySteamGame")
        mod_src_dir = os.path.join(td, "ModSource")
        packed_installer_exe = os.path.join(td, "SEC06_Mod_Installer.exe")

        # 1. Setup Mock Game
        game_exe = os.path.join(game_dir, "Game.exe")
        create_mock_pe_file(game_exe)

        vanilla_cfg = os.path.join(game_dir, "config", "game_settings.ini")
        os.makedirs(os.path.dirname(vanilla_cfg), exist_ok=True)
        vanilla_cfg_content = b"[Graphics]\r\nResolution=1920x1080\r\nVanilla=Original\r\n"
        with open(vanilla_cfg, "wb") as f:
            f.write(vanilla_cfg_content)

        # 2. Setup Mod Source
        mod_cfg = os.path.join(mod_src_dir, "config", "game_settings.ini")
        os.makedirs(os.path.dirname(mod_cfg), exist_ok=True)
        mod_cfg_content = b"[Graphics]\r\nResolution=3840x2160\r\nModded=v1.0\r\n"
        with open(mod_cfg, "wb") as f:
            f.write(mod_cfg_content)

        file_items = [
            {"path": os.path.join(mod_src_dir, "config"), "type": "โฟลเดอร์"}
        ]

        # 3. Pack Mod
        worker = PackInstallerWorker(
            mod_name="SEC-06 Test Mod",
            steam_pattern="Game",
            file_items=file_items,
            output_path=packed_installer_exe,
            extractor_stub_path=extractor_exe,
            comp_level=3,
            anti_piracy_enabled=True,
            steam_app_id="999999",
            store_url="https://store.steampowered.com/app/999999/",
            widget_theme="steam",
            widget_show_price=True,
            widget_show_desc=True,
            widget_flip_image=False,
            anti_piracy_level="strict",
            source_game_dir=game_dir,
            do_backup=True
        )
        complete_result = []
        worker.pack_complete.connect(lambda success, msg: complete_result.append((success, msg)))
        worker.run()
        assert complete_result[0][0], "Packing failed"

        # 4. First installation
        proc_install1 = subprocess.run([packed_installer_exe, "--install", game_dir], capture_output=True, text=True)
        assert proc_install1.returncode == 0, "First install failed"

        bak_file = vanilla_cfg + ".bak"
        assert os.path.exists(bak_file), "game_settings.ini.bak not created"
        with open(bak_file, "rb") as f:
            assert f.read() == vanilla_cfg_content, ".bak content mismatch"

        # 5. User modifies the file
        user_modified_content = b"[Graphics]\r\nResolution=CustomUserEdits\r\n"
        with open(vanilla_cfg, "wb") as f:
            f.write(user_modified_content)

        # 6. Second installation (re-installation)
        print("[*] Running second installation to test SEC-06 invariant...")
        proc_install2 = subprocess.run([packed_installer_exe, "--install", game_dir], capture_output=True, text=True)
        assert proc_install2.returncode == 0, "Second install failed"

        # CRITICAL ASSERTION: .bak must STILL contain original vanilla, NOT user modifications!
        with open(bak_file, "rb") as f:
            bak_after_reinstall = f.read()
        assert bak_after_reinstall == vanilla_cfg_content, (
            "CRITICAL SEC-06 VIOLATION: Existing .bak file was overwritten during re-installation!"
        )
        print("[+] SEC-06 Invariant verified: Existing .bak was NOT overwritten.")

        # 7. Uninstallation restores original vanilla
        print("[*] Running uninstallation after re-install...")
        proc_uninst = subprocess.run([packed_installer_exe, "--uninstall", game_dir], capture_output=True, text=True)
        assert proc_uninst.returncode == 0, "Uninstall failed"

        with open(vanilla_cfg, "rb") as f:
            assert f.read() == vanilla_cfg_content, "Uninstall did not restore original vanilla"
        assert not os.path.exists(bak_file), ".bak was not cleaned up after restore"
        print("[+] Phase B verified 100%: SEC-06 Non-Destructive Invariant holds.")


if __name__ == "__main__":
    test_phase_a_install_uninstall()
    test_phase_b_sec06_reinstall_invariant()
    print("\n" + "=" * 70)
    print(" ALL LIVE INTEGRATION TESTS (PHASES A & B) PASSED 100%!")
    print("=" * 70)
