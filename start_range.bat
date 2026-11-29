@echo off
title AI SOC Cyber Range & Shift Simulator
color 0B

echo ======================================================================
echo          AI SOC CYBER RANGE - L1 ANALYST SHIFT SIMULATOR
echo      Windows 11  *  Splunk 10.4.0 (index=windows)  *  Sysmon v15.22
echo ======================================================================
echo.
echo Choose your preferred training interface:
echo   [1] Interactive AI Agent CLI (Terminal Chat)
echo   [2] Full SOC Web Dashboard (Browser GUI at http://127.0.0.1:5050)
echo   [3] Launch BOTH (Web Dashboard in background + CLI in foreground)
echo   [4] Run Automated Verification Test Suite
echo.
set /p opt="Enter choice [1-4] (default: 2): "

if "%opt%"=="" set opt=2

if "%opt%"=="1" (
    echo Starting Terminal AI Agent CLI...
    python "C:\SOC-AI-Lab\controller\main.py" --cli
    pause
    exit /B
)

if "%opt%"=="2" (
    echo Starting Web Dashboard on http://127.0.0.1:5050 ...
    start http://127.0.0.1:5050
    python "C:\SOC-AI-Lab\controller\main.py" --web
    pause
    exit /B
)

if "%opt%"=="3" (
    echo Starting Web Dashboard in background...
    start /min cmd /c "python C:\SOC-AI-Lab\controller\main.py --web"
    timeout /t 2 /nobreak >nul
    start http://127.0.0.1:5050
    echo Starting Terminal AI Agent CLI...
    python "C:\SOC-AI-Lab\controller\main.py" --cli
    pause
    exit /B
)

if "%opt%"=="4" (
    echo Running Verification Suite...
    python "C:\SOC-AI-Lab\tests\run_tests.py"
    pause
    exit /B
)
