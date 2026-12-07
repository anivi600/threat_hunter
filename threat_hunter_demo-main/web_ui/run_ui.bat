@echo off
rem Launch the Threat Hunter web console on Windows
rem   run_ui.bat           ask where to open it
rem   run_ui.bat browser   open in the default web browser
rem   run_ui.bat vscode    open inside VS Code (Simple Browser tab)
setlocal
set "SCRIPT_DIR=%~dp0"
set "PROJECT_DIR=%SCRIPT_DIR%.."
set "PYTHON_BIN=python"
if exist "%PROJECT_DIR%\..\.venv\Scripts\python.exe" set "PYTHON_BIN=%PROJECT_DIR%\..\.venv\Scripts\python.exe"
if exist "%PROJECT_DIR%\venv\Scripts\python.exe" set "PYTHON_BIN=%PROJECT_DIR%\venv\Scripts\python.exe"
cd /d "%PROJECT_DIR%"

set "CHOICE=%~1"
if "%CHOICE%"=="" (
    echo.
    echo  Threat Hunter - where should the console open?
    echo    [1] Web browser   http://127.0.0.1:5050
    echo    [2] VS Code       built-in browser tab
    echo.
    set /p "CHOICE=  Choose 1 or 2: "
)

if /i "%CHOICE%"=="2" set "CHOICE=vscode"
if /i "%CHOICE%"=="vscode" (
    echo.
    echo  In VS Code press Ctrl+Shift+B  ^(task "Threat Hunter: open in VS Code"^),
    echo  or with this server running: Ctrl+Shift+P ^> "Simple Browser: Show" ^> http://127.0.0.1:5050
    echo.
    "%PYTHON_BIN%" web_ui\app.py
) else (
    "%PYTHON_BIN%" web_ui\app.py --open browser
)
