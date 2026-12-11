import os
import shutil
import subprocess
import sys

def main():
    current_dir = os.path.dirname(os.path.abspath(__file__))
    os.chdir(current_dir)

    print("=== Steam Mod Packer: Building Extractor Stub ===")
    
    # 1. Verify extractor.py exists
    extractor_py = "extractor.py"
    if not os.path.exists(extractor_py):
        print(f"Error: {extractor_py} not found in the current directory.")
        sys.exit(1)

    # 2. Check if PyInstaller is available
    try:
        subprocess.run([sys.executable, "-m", "PyInstaller", "--version"], capture_output=True, check=True, shell=False)
        print("PyInstaller found in system environment.")
    except Exception:
        print("Error: PyInstaller not found or not in PATH.")
        print("Please install PyInstaller using: pip install pyinstaller")
        sys.exit(1)

    # 3. Create target directory
    bin_dir = "bin"
    if not os.path.exists(bin_dir):
        os.makedirs(bin_dir)
        print(f"Created target directory: {bin_dir}")

    # 4. Prepare PyInstaller command
    icon_path = os.path.join("resources", "icon.ico")
    version_file = "version_extractor.txt"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconsole",
        "--onefile",
        f"--distpath={bin_dir}",
        "--clean",
    ]
    
    if os.path.exists(icon_path):
        cmd.append(f"--icon={icon_path}")
        print(f"Applying custom icon: {icon_path}")
    else:
        print("Custom icon not found, compiling with default system executable icon.")
        
    if os.path.exists(version_file):
        cmd.append(f"--version-file={version_file}")
        print(f"Applying version info: {version_file}")
        
    cmd.append(extractor_py)
    
    print(f"Running command: {' '.join(cmd)}")
    try:
        subprocess.run(cmd, check=True, shell=False)
        print("\nPyInstaller completed successfully!")
    except subprocess.CalledProcessError as e:
        print(f"\nError: PyInstaller failed with exit code {e.returncode}")
        sys.exit(e.returncode)

    # 5. Clean up temporary files
    print("\nCleaning up build folders...")
    build_dir = "build"
    spec_file = "extractor.spec"
    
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

    # 6. Verify result
    stub_exe = os.path.join(bin_dir, "extractor.exe")
    if os.path.exists(stub_exe):
        print(f"\nSuccess! Extractor stub is built and ready at: {stub_exe}")
    else:
        print(f"\nError: Expected output executable not found at: {stub_exe}")
        sys.exit(1)

if __name__ == "__main__":
    main()
