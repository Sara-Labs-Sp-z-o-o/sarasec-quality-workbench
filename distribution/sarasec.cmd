@echo off
setlocal DisableDelayedExpansion
if "%~1"=="" (
    "%~dp0runtime\python.exe" -I -B -X utf8 -m sarasec tui
) else (
    "%~dp0runtime\python.exe" -I -B -X utf8 -m sarasec %*
)
exit /b %errorlevel%
