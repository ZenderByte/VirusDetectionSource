@echo off
setlocal
net session >nul 2>&1
if %errorlevel% neq 0 (
  echo Requesting Administrator privileges for ZENDERBYTE Virus Detection...
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs -WindowStyle Normal"
  exit /b
)
cd /d "%~dp0"
echo Starting ZENDERBYTE Virus Detection with Administrator privileges...
call npm run dev
if errorlevel 1 (
  echo.
  echo ZENDERBYTE Virus Detection exited with an error. Press any key to close.
  pause >nul
)
