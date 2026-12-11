@echo off
setlocal enabledelayedexpansion

title Building Steam Mod Extractor (MSVC 2022 x64)

echo ==============================================================================
echo  BUILDING STEAM MOD EXTRACTOR (NATIVE C++ X64)
echo ==============================================================================

echo [1/4] Setting up MSVC 2022 x64 build environment...
where cl >nul 2>nul
if %errorlevel% neq 0 (
    if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" (
        call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
    ) else if exist "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat" (
        call "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
    ) else if exist "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat" (
        call "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
    ) else (
        echo [ERROR] MSVC 2022 vcvars64.bat not found and cl.exe is not in PATH.
        exit /b 1
    )
    if !errorlevel! neq 0 (
        echo [ERROR] Failed to set up MSVC 2022 x64 build environment.
        exit /b !errorlevel!
    )
)

echo [2/4] Ensuring target output directory exists...
if not exist "%~dp0bin" (
    mkdir "%~dp0bin"
    if %errorlevel% neq 0 (
        echo [ERROR] Failed to create bin directory: %~dp0bin
        pause
        exit /b %errorlevel%
    )
)

echo [3/4] Compiling Windows resource file...
rc.exe /nologo /fo "%~dp0src\resources\resource.res" "%~dp0src\resources\resource.rc"
if %errorlevel% neq 0 (
    echo [ERROR] Resource compilation failed.
    pause
    exit /b %errorlevel%
)

echo [4/4] Compiling C++ and C source units into bin\extractor.exe...
cl /nologo /EHsc /std:c++17 /MT /O1 /DNDEBUG /GL /Gw /Gy /W3 /I "%~dp0src" /I "%~dp0src\core" /I "%~dp0src\third_party" /I "%~dp0src\ui" /I "%~dp0src\resources" "%~dp0src\main.cpp" "%~dp0src\ui\splash_window.cpp" "%~dp0src\ui\main_window.cpp" "%~dp0src\ui\anti_piracy_dialog.cpp" "%~dp0src\core\steam_detector.cpp" "%~dp0src\core\authenticode.cpp" "%~dp0src\core\extractor_engine.cpp" "%~dp0src\core\crypto_cng.cpp" "%~dp0src\core\trailer.cpp" "%~dp0src\core\safe_path.cpp" "%~dp0src\third_party\yyjson.c" "%~dp0src\third_party\zstddeclib.c" "%~dp0src\resources\resource.res" /Fe:"%~dp0bin\extractor.exe" /link /OPT:REF /OPT:ICF /LTCG /SUBSYSTEM:WINDOWS bcrypt.lib wintrust.lib crypt32.lib shlwapi.lib dwmapi.lib uxtheme.lib gdiplus.lib comctl32.lib ole32.lib shell32.lib advapi32.lib user32.lib gdi32.lib
if %errorlevel% neq 0 (
    echo [ERROR] Compilation and linking failed.
    pause
    exit /b %errorlevel%
)

if not exist "%~dp0bin\extractor.exe" (
    echo [ERROR] Target binary was not generated: %~dp0bin\extractor.exe
    pause
    exit /b 1
)

echo ==============================================================================
echo [SUCCESS] Extractor binary successfully built: %~dp0bin\extractor.exe
echo ==============================================================================
exit /b 0
