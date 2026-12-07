@echo off
setlocal
title Vanguard - Build EXE
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo [-] Python was not found. Install it from python.org and tick "Add python.exe to PATH".
  goto :end
)

if not exist ".env" (
  if exist "..\..\anticheat 9,5\.env" (
    copy /y "..\..\anticheat 9,5\.env" ".env" >nul
    echo [+] Copied your release secret from the "anticheat 9,5" folder.
  ) else (
    python -c "import secrets; open('.env','w').write('VANGUARD_BUILD_SECRET=' + secrets.token_urlsafe(48) + '\n')"
    echo [!] No .env was found, so a NEW release secret was created in .env.
    echo     Your server must use the same secret: run the server from this folder,
    echo     or copy this .env next to the server.py you use.
  )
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
