@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-BioSecLab.ps1" %*
if errorlevel 1 (
  echo.
  echo BioSecLab installation failed. Read the message above.
  pause
  exit /b 1
)
