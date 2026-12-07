@echo off
setlocal
cd /d "%~dp0"
title Vanguard Server
py -3 server.py
if errorlevel 1 (
    echo.
    echo Vanguard could not start. The error is shown above.
    echo Install dependencies with: py -3 -m pip install -r requirements.txt
    pause
)
