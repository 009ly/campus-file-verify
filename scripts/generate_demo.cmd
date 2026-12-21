@echo off
setlocal
cd /d "%~dp0.."
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" scripts\prepare_abe_demo.py --output demo-data-v040
) else (
    python scripts\prepare_abe_demo.py --output demo-data-v040
)
if errorlevel 1 (
    echo.
    echo Demo generation failed or demo-data already exists.
    echo Choose a new --output path if you need to regenerate.
    pause
)
