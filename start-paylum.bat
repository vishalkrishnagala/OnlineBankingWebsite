@echo off
title Paylum Bank
cd /d "%~dp0"

where node >nul 2>nul || (echo Node.js is not installed. Get it from https://nodejs.org and try again. & pause & exit /b 1)
if not exist node_modules (call npm install || (pause & exit /b 1))

rem Already running? Just open it.
curl -s -o nul http://localhost:3000 && (start http://localhost:3000 & exit /b)

rem Open the browser as soon as the server answers.
start "" /b cmd /c "curl -s -o nul --retry 60 --retry-delay 1 --retry-connrefused http://localhost:3000 && start http://localhost:3000"

echo Keep this window open while you use Paylum. Close it to stop.
call npm start
pause
