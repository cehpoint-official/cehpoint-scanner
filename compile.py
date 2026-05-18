#!/usr/bin/env python3
"""
Cehpoint Desktop GUI Compilation Script
Automates the creation of a standalone Windows executable (.exe) using PyInstaller,
cleanly embedding all resources, static configs, modules, and third-party bindings.
"""

import os
import sys
import subprocess
import shutil

def run_compilation():
    print("[*] Starting Cehpoint Enterprise Security Scanner GUI Compilation...")
    
    # 1. Clean previous build artifacts
    for folder in ['build', 'dist']:
        if os.path.exists(folder):
            print(f"[*] Removing existing '{folder}' directory...")
            shutil.rmtree(folder)

    spec_file = "CehpointScanner.spec"
    if os.path.exists(spec_file):
        os.remove(spec_file)

    # 2. Check if PyInstaller is present
    try:
        import PyInstaller
        print(f"[+] Found PyInstaller version: {PyInstaller.__version__}")
    except ImportError:
        print("[-] PyInstaller is not installed. Installing via pip...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller"])

    # 3. Assemble compile options
    # We will build as a windowed application (no background cmd console popup)
    cmd = [
        "pyinstaller",
        "--noconfirm",
        "--onefile",
        "--windowed",
        "--name=CehpointScanner",
        # Include our core, scanner, and reports assets folders
        "--add-data=core;core",
        "--add-data=scanner;scanner",
        "--add-data=templates;templates",
        # Embed key assets and configs if they exist
        "--hidden-import=PySide6",
        "--hidden-import=PySide6.QtCore",
        "--hidden-import=PySide6.QtGui",
        "--hidden-import=PySide6.QtWidgets",
        "gui.py"
    ]

    print(f"[*] Invoking command: {' '.join(cmd)}")
    
    try:
        subprocess.run(cmd, check=True)
        print("\n" + "="*60)
        print("[+] COMPILATION COMPLETED SUCCESSFULLY!")
        print("[+] Executable built at: dist/CehpointScanner.exe")
        print("="*60 + "\n")
    except subprocess.CalledProcessError as e:
        print(f"\n[X] Error during PyInstaller packaging execution: {e}")
        sys.exit(1)

if __name__ == '__main__':
    run_compilation()
