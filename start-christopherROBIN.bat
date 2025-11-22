@echo off
setlocal
set "LAUNCH=%~dp0Start-ChristopherRobin.ps1"
if not exist "%LAUNCH%" (
  echo Not found: %LAUNCH%
  exit /b 1
)
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%LAUNCH%" %*
endlocal
