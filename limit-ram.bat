@echo off
setlocal
title Limit Docker memory
cd /d "%~dp0"
set gb=3
if not "%~1"=="" if /i not "%~1"=="auto" set "gb=%~1"
echo This limits Docker and WSL to %gb% GB of memory, then restarts them.
echo Running containers and open WSL windows are stopped. Your data stays.
echo.
if /i not "%~1"=="auto" pause
python scripts\limit_ram.py %gb% || (echo Could not change the setting. Is Python installed? & pause & exit /b 1)
echo Restarting Docker...
docker desktop stop >nul 2>nul
wsl --shutdown
timeout /t 10 /nobreak >nul
echo If Docker shows a message that WSL stopped, choose Restart in it.
call "%~dp0start-windows.bat" auto || exit /b 1
docker info --format "Memory Docker may use, in bytes: {{.MemTotal}}" > ram.log 2>&1
docker stats --no-stream --format "table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}" >> ram.log 2>&1
echo.
type ram.log
if /i not "%~1"=="auto" pause
exit /b 0
