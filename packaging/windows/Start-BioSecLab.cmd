@echo off
setlocal
set "APP_ROOT=%~dp0"
set "BIOSECLAB_FRONTEND_DIST_DIR=%APP_ROOT%app\frontend"
if not exist "%APP_ROOT%runtime\python\python.exe" (
  echo BioSecLab is incomplete: runtime\python\python.exe is missing.
  echo Extract the full zip before you start BioSecLab.
  pause
  exit /b 1
)
"%APP_ROOT%runtime\python\python.exe" -m bioseclab launch %*
if errorlevel 1 (
  echo.
  echo BioSecLab stopped with an error. Read the message above.
  pause
)
endlocal
