@echo off
cd /d "%~dp0"
powershell -NoProfile -Command "$l = Get-Content .env.lite | Where-Object { $_ -like 'CONSOLE_PASSWORD=*' }; Set-Clipboard -Value ($l.Substring(17).Trim())"
if errorlevel 1 (echo Could not copy the password. & pause & exit /b 1)
echo Username: analyst
echo Password: copied. Paste it with Ctrl+V.
pause
