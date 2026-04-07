@echo off
echo Stopping ShieldAV...
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":3001 " ^| findstr "LISTENING"') do (
    taskkill /PID %%a /F > nul 2>&1
)
echo ShieldAV stopped.
timeout /t 2 /nobreak > nul
