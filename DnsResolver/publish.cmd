@echo off
if "%~1"=="" goto usage
if not "%~2"=="" goto usage
rem Keep a trailing backslash from escaping the closing quote.
powershell.exe -NoProfile -File "%~dp0Publish.ps1" -Destination "%~1\."
exit /b %errorlevel%

:usage
echo Usage: publish.cmd "destination folder" 1>&2
exit /b 2
