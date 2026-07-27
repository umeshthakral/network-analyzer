@echo off
title Network Security Auditor
echo ================================================
echo    Network Security Auditor & Remediation Tool
echo ================================================
echo.
echo Starting application...
echo.
python "%~dp0src\network_security_auditor.py"
if %errorlevel% neq 0 (
    echo.
    echo Error: Python not found or script failed.
    echo Make sure Python 3.x is installed.
    pause
)