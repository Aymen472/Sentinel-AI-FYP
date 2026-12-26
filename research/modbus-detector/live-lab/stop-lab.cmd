@echo off
rem Stops the simulated plant. The learned profile is kept.
cd /d "%~dp0"
docker compose stop
