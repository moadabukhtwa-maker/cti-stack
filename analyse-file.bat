@echo off
setlocal
cd /d "%~dp0"
if "%~1"=="" (echo Drag one or more data files onto this icon to analyse and sort them. & pause & exit /b 1)
if not exist reports mkdir reports
:next
if "%~1"=="" goto end
if exist "%~f1\" (echo "%~nx1" is a folder. Drag the files inside it instead. & shift & goto next)
echo Analysing "%~nx1"
docker compose --env-file .env.lite -f compose.lite.yml run --rm -T files --save --name "%~nx1" - < "%~f1" > "reports\%~nx1.report.txt"
if errorlevel 1 (echo FAILED. Is the stack running? See the message above.) else (type "reports\%~nx1.report.txt")
echo.
shift
goto next
:end
echo Reports are saved in the reports folder. They list your own accounts, so keep them private.
echo The files themselves were not changed. Delete leaked data when you no longer need it.
pause
