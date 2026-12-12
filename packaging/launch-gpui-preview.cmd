@echo off
setlocal
set "KATALA_GPUI_LOCAL_PROFILE=%LOCALAPPDATA%\Katala Tune GPUI Local Profile"
start "" "%~dp0katala-tune-gpui.exe" --config "%KATALA_GPUI_LOCAL_PROFILE%\nodes.json" --data "%KATALA_GPUI_LOCAL_PROFILE%\data"
