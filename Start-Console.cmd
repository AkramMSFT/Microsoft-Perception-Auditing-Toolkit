@echo off
setlocal
rem Windows blocks scripts downloaded from the internet, and a script cannot unblock itself.
rem This unblocks the files in the tool's folder and opens the console. The execution policy stays as it is.
if not exist "%~dp0Perception-Audit-Console.ps1" (
    echo Perception-Audit-Console.ps1 is not next to this file. Extract the whole ZIP, then start this file from the extracted folder.
    pause
    exit /b 1
)
where pwsh >nul 2>nul
if errorlevel 1 (
    echo This tool needs PowerShell 7. To install it, run: winget install Microsoft.PowerShell
    echo Then start this file again.
    pause
    exit /b 1
)
set "PAC_FOLDER=%~dp0"
pwsh -NoProfile -Command "Get-ChildItem -LiteralPath $env:PAC_FOLDER -Recurse -File | Unblock-File"
pwsh -NoProfile -STA -File "%~dp0Perception-Audit-Console.ps1" -Gui %*
if errorlevel 1 pause
