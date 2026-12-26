@echo off
rem Starts the simulated plant and opens its screen. Docker Desktop must be running.
cd /d "%~dp0"
docker info >nul 2>&1
if errorlevel 1 (
  echo Docker Desktop is not running. Start it, wait until it is ready, then run this file again.
  pause
  exit /b 1
)
docker compose up -d
if errorlevel 1 (
  pause
  exit /b 1
)
start "" http://127.0.0.1:8095
