import os
import shutil
import subprocess
import sys

def main():
    current_dir = os.path.dirname(os.path.abspath(__file__))
    os.chdir(current_dir)

    print("=== Steam Mod Packer: Building Self-Contained Packer EXE ===")
    
    # 1. Verify files exist
    packer_py = "packer.py"
    extractor_exe = os.path.join("bin", "extractor.exe")
    
    if not os.path.exists(packer_py):
        print(f"Error: {packer_py} not found in the current directory.")
        sys.exit(1)
        
    if not os.path.exists(extractor_exe):
        print(f"Error: Pre-compiled stub {extractor_exe} not found!")
        print("Please compile the extractor stub first using 'python build_extractor.py'")
        sys.exit(1)

    # 2. Check if PyInstaller is available
    try:
        subprocess.run([sys.executable, "-m", "PyInstaller", "--version"], capture_output=True, check=True, shell=False)
        print("PyInstaller found in system environment.")
    except Exception:
        print("Error: PyInstaller not found or not in PATH.")
        sys.exit(1)

    # 3. Prepare PyInstaller command
    add_data_arg = "bin/extractor.exe;bin"
    icon_path = os.path.join("resources", "icon.ico")
    version_file = "version_packer.txt"
    
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconsole",
        "--onefile",
        f"--add-data={add_data_arg}",
        "--distpath=.",
        "--clean",
    ]
    
    if os.path.exists(icon_path):
        cmd.append(f"--icon={icon_path}")
        print(f"Applying custom icon to packer executable: {icon_path}")
    else:
        print("Custom icon not found, compiling with default system executable icon.")
        
    if os.path.exists(version_file):
        cmd.append(f"--version-file={version_file}")
        print(f"Applying version info: {version_file}")
        
    cmd.append(packer_py)
    
    print(f"Running command: {' '.join(cmd)}")
    try:
        subprocess.run(cmd, check=True, shell=False)
        print("\nPyInstaller completed successfully!")
    except subprocess.CalledProcessError as e:
        print(f"\nError: PyInstaller failed with exit code {e.returncode}")
        sys.exit(e.returncode)

    # 4. Clean up temporary files
    print("\nCleaning up build folders...")
    build_dir = "build"
    spec_file = "packer.spec"
    
    if os.path.exists(build_dir):
        try:
            shutil.rmtree(build_dir)
            print(f"Removed directory: {build_dir}")
        except Exception as e:
            print(f"Warning: Could not remove build folder: {e}")
            
    if os.path.exists(spec_file):
        try:
            os.remove(spec_file)
            print(f"Removed file: {spec_file}")
        except Exception as e:
            print(f"Warning: Could not remove spec file: {e}")

    # 5. Verify result
    output_exe = "packer.exe"
    if os.path.exists(output_exe):
        print(f"\nSuccess! Single self-contained Packer app built at: {os.path.abspath(output_exe)}")
    else:
        print(f"\nError: Expected output executable not found at: {output_exe}")
        sys.exit(1)

if __name__ == "__main__":
    main()
