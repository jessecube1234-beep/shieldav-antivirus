@echo off
setlocal
cd /d "%~dp0"

:: Runtime tuning (balanced defaults: effective + resource-aware)
set SCAN_CONCURRENCY=2
set SCAN_FILE_TIMEOUT_MS=60000
set YARA_SCAN_TIMEOUT_MS=20000
set SCHEDULER_SCAN_CONCURRENCY=2
set WATCHER_SCAN_CONCURRENCY=1

:: Check if server is already running
netstat -ano | findstr ":3001 " | findstr "LISTENING" > nul 2>&1
if errorlevel 1 (
    echo Building app...
    call npm run build > nul 2>&1
    echo Starting server...
    start /min "ShieldAV Server" cmd /c "node server/index.js"
    timeout /t 3 /nobreak > nul
)

:: Open in Edge app mode (no browser chrome = looks like a native app)
set EDGE="C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
if not exist %EDGE% set EDGE="C:\Program Files\Microsoft\Edge\Application\msedge.exe"
set APP_URL=http://localhost:3001/?v=%RANDOM%%RANDOM%

start "" %EDGE% --app=%APP_URL% --no-first-run --no-default-browser-check
