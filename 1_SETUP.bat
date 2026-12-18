@echo off
title CRS - one-time setup
cd /d "%~dp0"
echo Setting up... this takes 1-3 minutes. Please wait, do not close this window.
call :main > setup_log.txt 2>&1
type setup_log.txt
echo.
echo SETUP FINISHED. Next: double-click 2_START_DEMO.bat
pause
exit /b

:main
echo === Secure Course Registration - setup ===
where python >nul 2>nul
if errorlevel 1 (
  echo Python was not found. Install Python 3.12+ from python.org and tick "Add python.exe to PATH".
  exit /b 1
)
python --version
if not exist .venv (
  echo Creating virtual environment...
  python -m venv .venv
)
call .venv\Scripts\activate.bat
echo Installing hash-verified dependencies (1-2 minutes)...
python -m pip install --require-hashes -r requirements.txt -r requirements-dev.txt
if errorlevel 1 (
  echo.
  echo INSTALL FAILED - take a screenshot of this window and send it to Claude.
  exit /b 1
)
set APP_ENV=development
set DATABASE_PATH=instance\crs.sqlite3
if not exist instance\crs.sqlite3 (
  echo Creating SYNTHETIC demo users...
  flask --app app seed-demo > DEMO_PASSWORDS.txt
)
echo.
echo ===== Demo accounts (also saved in DEMO_PASSWORDS.txt) =====
type DEMO_PASSWORDS.txt
echo.
echo ===== Running the 65 automated tests =====
python -m pytest -q
echo.
exit /b 0
