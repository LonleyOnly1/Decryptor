@echo off
chcp 65001 >nul
title pCrypt Decryptor
cd /d "%~dp0"

rem ============================================================
rem  Double-click -> decrypts only the files inside this folder.
rem  key.pcrypt is extracted automatically when present.
rem  If it is missing, all files in this folder are scanned for a key.
rem ============================================================

"%~dp0pcrypt.exe" %*

echo.
pause
