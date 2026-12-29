@echo off
setlocal
title Vanguard - Build EXE
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo [-] Python was not found. Install it from python.org and tick "Add python.exe to PATH".
  goto :end
)

if not exist "vanguard_rules.py" (
  echo This checkout contains example rules. See README.md for development and tests.
  goto :end
)
if not exist ".env" if not defined VANGUARD_BUILD_SECRET (
  echo Set a private VANGUARD_BUILD_SECRET for your own release environment first.
  goto :end
)

echo [*] Installing / updating the build tools (Nuitka, etc.)...
python -m pip install --upgrade -r requirements-client.txt
if errorlevel 1 goto :fail
echo.
echo [i] The client is compiled with Nuitka (native code, much harder to decompile).
echo     The FIRST build may download a C compiler and can take several minutes.
echo     If Nuitka cannot build here, run:  python build_client.py --packer pyinstaller

echo.
echo For a PUBLIC release, use a new release secret: anything someone pulled out of an
echo older scanner stops working once the previous one expires. For a test build, keep it.
set /p fresh=Type NEW for a new release secret, or press Enter to keep the current one: 
set "newflag="
if /i "%fresh%"=="NEW" set "newflag=--new-secret"
echo.
echo [*] Building MHUR_Scanner.exe - this takes a minute or two...
python build_client.py %newflag%
if errorlevel 1 goto :fail

echo.
echo [+] Done: "%~dp0dist\MHUR_Scanner.exe"
start "" explorer "%~dp0dist"
goto :end

:fail
echo.
echo [-] The build failed. Scroll up for the error, or send a screenshot of this window.

:end
echo.
pause
