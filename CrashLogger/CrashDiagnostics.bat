@echo off
REM ============================================================================
REM Crash Diagnostics Launcher - Runs PowerShell script with Admin privileges
REM ============================================================================
REM 
REM PURPOSE:
REM   This batch file serves as a user-friendly launcher for the PowerShell
REM   crash diagnostics tool. It handles:
REM   - Automatic elevation to Administrator privileges
REM   - Interactive menu system for selecting operation modes
REM   - Passing parameters to the PowerShell script
REM
REM REQUIREMENTS:
REM   - Windows OS with PowerShell installed
REM   - Administrator privileges (auto-requested if not running as admin)
REM   - CrashDiagnostics.ps1 must be in the same directory
REM ============================================================================

REM Enable delayed variable expansion for better string manipulation
setlocal enabledelayedexpansion

REM Check if running as Administrator
REM Uses 'net session' command which only succeeds with admin rights
REM Redirect output to null to suppress error messages
net session >nul 2>&1

REM Check the exit code: 0 = success (admin), non-zero = no admin
if %errorLevel% neq 0 (
    REM Not running as admin - display message and request elevation
    echo.
    echo ========================================
    echo Requesting Administrator Privileges...
    echo ========================================
    echo.
    
    REM Relaunch this script with elevated privileges using PowerShell
    REM %~f0 = full path to this batch file
    REM RunAs = verb to trigger UAC elevation prompt
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    
    REM Exit the non-elevated instance
    exit /b
)

REM Clear screen for cleaner interface
cls

REM ============================================================================
REM INTERACTIVE MENU SYSTEM
REM ============================================================================
REM Display the main menu with all available diagnostic modes
echo.
echo ==========================================
echo    CRASH DIAGNOSTICS MONITOR
echo ==========================================
echo.
echo Choose an option:
echo.
echo   1 = Monitor Mode (Recommended - logs anomalies)
echo       Continuously monitors system and logs anomalies in real-time
echo       Detects memory spikes, CPU overload, and BSOD events
echo.
echo   2 = Report Mode (Shows recent crash events)
echo       Generates a comprehensive report of recent crashes and errors
echo       Includes BSOD analysis, driver issues, and event logs
echo.
echo   3 = Compare Mode (Shows what changed from baseline)
echo       Compares current system state with saved baseline snapshot
echo       Shows new/removed processes and services
echo.
echo   4 = Analyze Mode (Scan all running processes)
echo       Deep analysis of all running processes with risk assessment
echo       Identifies suspicious processes and categorizes software
echo.
echo   5 = Baseline Mode (Create system snapshot)
echo       Creates a baseline snapshot of current system state
echo       Use this first to establish a reference point
echo.
echo   Q = Quit
echo.

REM Prompt user for input and store in 'choice' variable
set /p choice="Enter your choice [1-5, Q]: "

REM ============================================================================
REM PROCESS USER CHOICE
REM ============================================================================
REM /i flag makes comparison case-insensitive
REM %~dp0 = drive and path of this batch file (ensures we find the PS1 file)

if /i "%choice%"=="1" (
    REM MONITOR MODE - Continuous monitoring with 5-second intervals
    echo.
    echo Starting Monitor Mode...
    echo Press CTRL+C to stop monitoring
    echo.
    
    REM Launch PowerShell script with specific parameters:
    REM   -NoProfile: Skip loading PowerShell profile for faster startup
    REM   -ExecutionPolicy Bypass: Allow script execution without policy restrictions
    REM   -File: Specify the PowerShell script to run
    REM   -Mode Monitor: Pass the operation mode
    REM   -IntervalSeconds 5: Monitor every 5 seconds
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0CrashDiagnostics.ps1" -Mode Monitor -IntervalSeconds 5
) else if /i "%choice%"=="2" (
    REM REPORT MODE - Generate comprehensive crash analysis report
    echo.
    echo Generating Crash Report...
    echo.
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0CrashDiagnostics.ps1" -Mode Report
    echo.
    REM Pause so user can review the report before window closes
    pause
    
) else if /i "%choice%"=="3" (
    REM COMPARE MODE - Compare baseline with current/anomaly snapshots
    echo.
    echo Comparing Snapshots...
    echo.
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0CrashDiagnostics.ps1" -Mode Compare
    echo.
    pause
    
) else if /i "%choice%"=="4" (
    REM ANALYZE MODE - Deep analysis of all running processes
    echo.
    echo Analyzing Running Processes...
    echo.
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0CrashDiagnostics.ps1" -Mode Analyze
    echo.
    pause
    
) else if /i "%choice%"=="5" (
    REM BASELINE MODE - Create system snapshot for future comparisons
    echo.
    echo Creating Baseline Snapshot...
    echo.
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0CrashDiagnostics.ps1" -Mode Baseline
    echo.
    pause
    
) else if /i "%choice%"=="Q" (
    REM QUIT - Exit the script cleanly
    exit /b 0
    
) else (
    REM INVALID INPUT - Show error and restart
    echo Invalid choice. Please run again.
    pause
    REM Note: goto :start would create infinite loop, so just exit
    REM User can rerun the batch file
)

REM Final pause before closing (if not already paused above)
pause
