@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_demo.ps1" -Role receiver
if errorlevel 1 pause
