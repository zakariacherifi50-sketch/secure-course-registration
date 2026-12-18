@echo off
title CRS - running (close this window to stop the app)
cd /d "%~dp0"
if not exist .venv (
  echo Run 1_SETUP.bat first.
  pause
  exit /b 1
)
call .venv\Scripts\activate.bat
set APP_ENV=development
set DATABASE_PATH=instance\crs.sqlite3
echo Demo accounts are in DEMO_PASSWORDS.txt
echo Opening http://127.0.0.1:5000 ...  (close this window to stop the app)
start "" http://127.0.0.1:5000
flask --app app run
pause
