@echo off
cd /d "%~dp0"
if not exist backups mkdir backups
for /f %%i in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmm"') do set stamp=%%i
docker compose --env-file .env.lite -f compose.lite.yml exec -T cti-db pg_dump -U cti -Fc -f /tmp/cti.dump cti || (echo Backup failed. Is the stack running? & pause & exit /b 1)
docker compose --env-file .env.lite -f compose.lite.yml cp cti-db:/tmp/cti.dump backups\cti-%stamp%.dump || (echo Backup failed. & pause & exit /b 1)
docker compose --env-file .env.lite -f compose.lite.yml exec -T cti-db rm /tmp/cti.dump
echo Saved backups\cti-%stamp%.dump
echo Keep a copy on another machine, together with .env.lite.
pause
