@echo off
title Secure File Vault
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo First run: setting up. This needs internet and takes about a minute.
  python -m venv .venv
  if errorlevel 1 goto failed
)

".venv\Scripts\python.exe" -c "import flask, cryptography, bcrypt, pyotp, qrcode" 2>nul
if errorlevel 1 (
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
  if errorlevel 1 goto failed
)

".venv\Scripts\python.exe" app.py
pause
exit /b

:failed
echo.
echo Setup did not finish. Copy the message above and ask for help.
pause
