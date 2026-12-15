@echo off
setlocal
cd /d "%~dp0"
if exist "build-d-work\aips-gui" (
  set "WSLENV=LOCALAPPDATA/p:SystemRoot/p:%WSLENV%"
  start "" /min "%SystemRoot%\System32\wsl.exe" -d Ubuntu-24.04 --cd "%CD%" --exec env LIBGL_ALWAYS_SOFTWARE=1 FONTCONFIG_FILE=desktop/fonts.conf ./build-d-work/aips-gui
  exit /b
)
if exist "AIPS.exe" (
  start "" "%CD%\AIPS.exe"
  exit /b
)
echo AIPS is not built. See docs\d4-review.md
pause