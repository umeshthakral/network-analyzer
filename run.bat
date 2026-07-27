@echo off
title Network Security Auditor
echo ================================================
echo    Network Security Auditor & Remediation Tool
echo ================================================
echo.
cd /d "%~dp0"
python src\main.py
if %errorlevel% neq 0 (
    echo.
    echo Error: Python not found or script failed.
    echo Make sure Python 3.x is installed.
    pause
)
