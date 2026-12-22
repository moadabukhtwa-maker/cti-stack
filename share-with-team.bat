@echo off
cd /d "%~dp0"
echo This lets other computers on your network open CTI desk over HTTPS on port 8443.
echo Only do this on a trusted network, and give every person their own account first.
echo.
set /p host=IP address or name your team will type (for example 192.168.1.50):
if "%host%"=="" exit /b 1
powershell -NoProfile -Command "$h=$env:host.Trim(); if ($h -notmatch '^[A-Za-z0-9.-]+$') { exit 1 }; $f='.env.lite'; $t=@(Get-Content $f | Where-Object { $_ -notlike 'CTI_HOST=*' }) + ('CTI_HOST='+$h); [IO.File]::WriteAllText((Join-Path (Get-Location) $f), ($t -join \"`n\")+\"`n\")"
if errorlevel 1 (echo That is not a valid address. & pause & exit /b 1)
docker compose --env-file .env.lite -f compose.lite.yml --profile team up -d gateway || (echo Could not start. & pause & exit /b 1)
echo.
echo Team address: https://%host%:8443
echo Browsers warn once because the certificate is your own. If others cannot connect, allow port 8443 in Windows Firewall.
echo To stop sharing: docker stop cti-lite-gateway-1
pause
