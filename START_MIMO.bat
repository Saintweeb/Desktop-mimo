@echo off
title MIMO v7 — Cyber Intelligence Platform
color 0A
echo.
echo  ================================
echo   MIMO v7 - Cyber Intelligence
echo  ================================
echo.
echo  Starting backends...
echo.

pip install fastapi "uvicorn[standard]" httpx pydantic -q 2>nul

start "MIMO Extensions :8001" cmd /k "python mimo_extensions.py"
timeout /t 2 /nobreak >nul
start "MIMO Backend :8000" cmd /k "python mimo_backend.py"
timeout /t 3 /nobreak >nul
start http://localhost:8000/ui

echo  MIMO is running at http://localhost:8000/ui
pause