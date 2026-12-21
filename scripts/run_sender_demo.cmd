@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_demo.ps1" -Role sender
if errorlevel 1 pause
