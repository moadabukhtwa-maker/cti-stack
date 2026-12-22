@echo off
cd /d "%~dp0"
docker compose --env-file .env.lite -f compose.lite.yml --profile * down
pause
