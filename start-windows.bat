@echo off
setlocal
title CTI lite
cd /d "%~dp0"
where docker >nul 2>nul || (echo Docker was not found. Install Docker Desktop first. & pause & exit /b 1)
if not exist .env.lite (
  python scripts\make_env.py NUL .env.lite || (echo Could not create .env.lite. Is Python installed? & pause & exit /b 1)
)
python scripts\make_env.py NUL .env.lite --upgrade
docker info >nul 2>nul || (
  echo Starting Docker Desktop...
  start "" "%ProgramFiles%\Docker\Docker\Docker Desktop.exe"
)
set /a tries=0
:wait
docker info >nul 2>nul && goto ready
set /a tries+=1
if %tries% geq 60 (echo Docker did not start after 5 minutes. Open Docker Desktop and check for a message. & pause & exit /b 1)
timeout /t 5 /nobreak >nul
goto wait
:ready
echo Building and starting. The first run downloads images and can take several minutes.
docker compose --env-file .env.lite -f compose.lite.yml up -d --build --force-recreate --remove-orphans > start.log 2>&1
set rc=%errorlevel%
docker compose --env-file .env.lite -f compose.lite.yml ps -a >> start.log 2>&1
if not %rc%==0 (echo FAILED. Details are in start.log & type start.log & pause & exit /b 1)
timeout /t 25 /nobreak >nul
docker compose --env-file .env.lite -f compose.lite.yml logs --no-color --tail 60 > run.log 2>&1
echo.
echo Running. Console: http://localhost:8088
echo First sign-in: username analyst, password from copy-password.bat
start "" http://localhost:8088
if /i not "%~1"=="auto" pause
exit /b 0
