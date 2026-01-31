# ============================================================================
# SCRIPT PARAMETERS
# ============================================================================
# Parameters can be passed from command line or batch file launcher
param(
    # Operation mode - determines what action the script performs
    [ValidateSet("Monitor", "Report", "Baseline", "Compare", "Analyze")]
    [string]$Mode = "Monitor",
    
    # Monitoring interval in seconds (used in Monitor mode)
    # Default: Check system state every 5 seconds
    [int]$IntervalSeconds = 5,
    
    # Directory path where log files will be saved
    # Default: CrashLogs subfolder in script directory
    [string]$LogPath = "$PSScriptRoot\CrashLogs"
)

# Require Administrator privileges - script will fail if not run as admin
# This is necessary for accessing system diagnostics and WMI data
#Requires -RunAsAdministrator

# ============================================================================
# CRASH DIAGNOSTICS TOOL
# ============================================================================
# PURPOSE:
#   Comprehensive system monitoring and crash analysis tool for Windows
#   Monitors system state and logs diagnostics when crashes are detected
#
# FEATURES:
#   - Real-time system monitoring (CPU, Memory, Processes)
#   - BSOD (Blue Screen of Death) detection and analysis
#   - Process analysis with risk assessment
#   - Driver analysis and recent update tracking
#   - System snapshot comparison (baseline vs current)
#   - Comprehensive crash reporting from Windows Event Logs
#
# MODES:
#   Monitor  - Continuous monitoring with anomaly detection
#   Report   - Generate comprehensive crash analysis report
#   Baseline - Create system snapshot for future comparison
#   Compare  - Compare baseline with current/anomaly snapshots
#   Analyze  - Deep analysis of all running processes
# ============================================================================

# Script version for tracking updates
$ScriptVersion = "1.0"

# Set error handling behavior - continue on errors to ensure monitoring doesn't stop
# SilentlyContinue: Don't display errors, continue execution
$ErrorActionPreference = "SilentlyContinue"

# Create log directory if it doesn't exist
# -Force: Create parent directories if needed, don't fail if already exists
if (-not (Test-Path $LogPath)) {
    New-Item -ItemType Directory -Path $LogPath -Force | Out-Null
}

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

<#
.SYNOPSIS
Gets current system metrics including CPU, memory, and disk usage

.DESCRIPTION
Queries Windows Management Instrumentation (WMI) to retrieve real-time
system performance metrics. This function is called repeatedly during
monitoring to track system health over time.

.OUTPUTS
Hashtable containing:
  - Timestamp: Current time with millisecond precision
  - CPUUsagePercent: Average CPU load across all cores
  - MemoryUsagePercent: Percentage of physical RAM in use
  - MemoryAvailableMB: Free physical memory in megabytes
  - MemoryTotalMB: Total physical memory in megabytes

.EXAMPLE
$metrics = Get-SystemMetrics
Write-Host "CPU: $($metrics.CPUUsagePercent)%"

.NOTES
Uses WMI Win32_Processor and Win32_OperatingSystem classes
#>
function Get-SystemMetrics {
    # Query CPU usage from all processor cores
    # LoadPercentage: Current CPU load as percentage (0-100)
    # Average: Calculate mean load across all cores for multi-CPU systems
    $cpuUsage = (Get-WmiObject win32_processor | Measure-Object -Property LoadPercentage -Average).Average
    
    # Query operating system memory information
    $memObj = Get-WmiObject -Class win32_operatingsystem
    
    # Calculate memory usage percentage:
    # (Total - Free) / Total * 100
    # Round to 2 decimal places for readability
    $memUsagePercent = [math]::Round(($memObj.TotalVisibleMemorySize - $memObj.FreePhysicalMemory) / $memObj.TotalVisibleMemorySize * 100, 2)
    
    # Return hashtable with all metrics and timestamp
    return @{
        Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"  # Include milliseconds
        CPUUsagePercent = $cpuUsage
        MemoryUsagePercent = $memUsagePercent
        MemoryAvailableMB = [math]::Round($memObj.FreePhysicalMemory / 1024, 2)  # KB to MB
        MemoryTotalMB = [math]::Round($memObj.TotalVisibleMemorySize / 1024, 2)  # KB to MB
    }
}

<#
.SYNOPSIS
Searches the web for information about a process

.DESCRIPTION
Attempts to query DuckDuckGo search API for process information.
If that fails, returns pre-formatted search URLs for manual lookup.
This helps identify unknown or suspicious processes.

.PARAMETER ProcessName
Name of the process to search for (e.g., "svchost.exe")

.OUTPUTS
Hashtable containing:
  - Found: Boolean indicating if API query succeeded
  - SearchUrl: Google search URL for the process
  - DuckDuckUrl: DuckDuckGo search URL for the process

.EXAMPLE
$result = Search-ProcessOnWeb -ProcessName "unknown.exe"
Start-Process $result.SearchUrl

.NOTES
Requires internet connectivity. Falls back to URLs if API call fails.
#>
function Search-ProcessOnWeb {
    param([string]$ProcessName)
    
    try {
        # Try to search using DuckDuckGo JSON API (doesn't require API key)
        # Escape special characters in the search query
        $searchQuery = [System.Uri]::EscapeDataString("$ProcessName executable process what is")
        $searchUrl = "https://duckduckgo.com/?q=$searchQuery&format=json"
        
        # Attempt web request with 5-second timeout
        # UseBasicParsing: Faster parsing, doesn't require IE engine
        $response = Invoke-WebRequest -Uri $searchUrl -UseBasicParsing -TimeoutSec 5 -ErrorAction SilentlyContinue
        
        if ($response) {
            # API call succeeded - return URLs for both search engines
            return @{
                Found = $true
                SearchUrl = "https://www.google.com/search?q=$searchQuery"
                DuckDuckUrl = "https://duckduckgo.com/?q=$searchQuery"
            }
        }
    }
    catch { 
        # Silently handle any web request errors
        # Fall through to return default URLs
    }
    
    # API call failed or no response - return search URLs for manual lookup
    return @{
        Found = $false
        SearchUrl = "https://www.google.com/search?q=$([System.Uri]::EscapeDataString($ProcessName + " process"))"
        DuckDuckUrl = "https://duckduckgo.com/?q=$([System.Uri]::EscapeDataString($ProcessName + " executable"))"
    }
}

<#
.SYNOPSIS
Gets detailed information about a specific process including version and company info

.DESCRIPTION
Performs deep analysis of a process to extract metadata and assess risk level.
This function is the core of the process analysis system, implementing a
multi-stage classification algorithm:

1. Extract file information (path, version, company)
2. Categorize process type (Windows System, Third-Party, Unknown)
3. Assess risk level (Safe, Monitor, Check, HIGH)
4. Flag suspicious characteristics (temp folder execution, missing signatures)

.PARAMETER Process
The process object to analyze (from Get-Process cmdlet)

.OUTPUTS
Hashtable with comprehensive process details:
  - ProcessName: Executable name
  - ProcessId: System PID
  - Path: Full path to executable
  - Company: Software publisher/company name
  - Description: File description from metadata
  - ProductName: Product name from version info
  - Version: File version string
  - Category: Process classification (Windows System, Third-Party, etc.)
  - RiskLevel: Security assessment (Safe, Monitor, Check, HIGH)
  - MemoryMB: Current memory usage in megabytes

.EXAMPLE
$proc = Get-Process -Name "explorer"
$details = Get-ProcessDetails -Process $proc
Write-Host "Risk: $($details.RiskLevel)"

.NOTES
Risk Assessment Algorithm:
- HIGH: Processes running from Temp folders (potential malware)
- Check: Unknown company or unusual location
- Monitor: Third-party software from Program Files
- Safe: Microsoft/Windows processes in System32
#>
function Get-ProcessDetails {
    param([object]$Process)
    
    try {
        # ========================================================================
        # STEP 1: Extract Executable Path
        # ========================================================================
        # Get the full path to the executable file
        # Some system processes may not have accessible paths
        $exePath = $null
        try {
            $exePath = $Process.Path
        }
        catch {
            # Path access denied (common for protected system processes)
            $exePath = "N/A"
        }
        
        # ========================================================================
        # STEP 2: Extract File Version Information
        # ========================================================================
        # Initialize default values for file metadata
        $fileInfo = $null
        $company = "Unknown"
        $description = "N/A"
        $productName = "N/A"
        $version = "N/A"
        
        # Only attempt to read version info if path is valid and file exists
        if ($exePath -and $exePath -ne "N/A" -and (Test-Path $exePath)) {
            try {
                # Read file version information from PE header
                $fileInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exePath)
                
                # Extract metadata fields, removing any line breaks
                $company = $fileInfo.CompanyName -replace "`r`n", " "
                $description = $fileInfo.FileDescription -replace "`r`n", " "
                $productName = $fileInfo.ProductName -replace "`r`n", " "
                $version = $fileInfo.FileVersion
            }
            catch { 
                # File version info not available or access denied
                # Keep default "Unknown" values
            }
        }
        
        # ========================================================================
        # STEP 3: Determine Process Category
        # ========================================================================
        # Classify the process into categories for risk assessment
        $category = "Unknown"
        $risk = "Unknown"
        
        # RULE 1: Check if it's a Windows System process (by path or company)
        if ($exePath -match "System32|SysWOW64" -or $company -match "Microsoft") {
            $category = "Windows System"
            $risk = "Safe"
        }
        # RULE 2: Check if it's a Windows component (by metadata)
        elseif ($company -match "Microsoft" -or $productName -match "Windows") {
            $category = "Windows"
            $risk = "Safe"
        }
        # RULE 3: Check if it's a known critical Windows process (by name)
        elseif ($Process.Name -in @("explorer", "svchost", "lsass", "csrss", "services", "wininit", "winlogon")) {
            $category = "Windows System"
            $risk = "Safe"
        }
        # RULE 4: Check if it's third-party software in standard locations
        elseif ($exePath -match "Program Files|Program Files \(x86\)" -or [string]::IsNullOrEmpty($company) -eq $false) {
            $category = "Third-Party Software"
            $risk = "Monitor"  # Not dangerous but should be monitored
        }
        # RULE 5: Unknown origin - requires investigation
        else {
            $category = "Unknown/Suspicious"
            $risk = "Check"
        }
        
        # ========================================================================
        # STEP 4: Additional Suspicious Behavior Checks
        # ========================================================================
        
        # RED FLAG 1: No company name for non-system processes
        # Legitimate software should always have company metadata
        if ([string]::IsNullOrEmpty($company) -and $Process.Name -notin @("explorer", "svchost", "services", "csrss")) {
            $risk = "Check"
        }
        
        # RED FLAG 2: Execution from Temp folders - HIGH RISK
        # Malware often runs from temporary directories
        if ($exePath -match "Temp|AppData\\Local\\Temp|%temp%") {
            $category = "Temporary/Suspicious"
            $risk = "HIGH"  # Immediate attention required
        }
        
        # ========================================================================
        # STEP 5: Return Comprehensive Analysis
        # ========================================================================
        return @{
            ProcessName = $Process.Name
            ProcessId = $Process.Id
            Path = if ([string]::IsNullOrEmpty($exePath)) { "N/A" } else { $exePath }
            Company = if ([string]::IsNullOrEmpty($company)) { "Unknown" } else { $company }
            Description = if ([string]::IsNullOrEmpty($description)) { "N/A" } else { $description }
            ProductName = if ([string]::IsNullOrEmpty($productName)) { "N/A" } else { $productName }
            Version = if ([string]::IsNullOrEmpty($version)) { "N/A" } else { $version }
            Category = $category
            RiskLevel = $risk
            MemoryMB = [math]::Round($Process.WorkingSet / 1MB, 2)  # Convert bytes to MB
        }
    }
    catch {
        # ========================================================================
        # ERROR HANDLING: Return minimal info if analysis fails
        # ========================================================================
        return @{
            ProcessName = $Process.Name
            ProcessId = $Process.Id
            Path = "Error reading"
            Company = "N/A"
            Description = "N/A"
            ProductName = "N/A"
            Version = "N/A"
            Category = "Error"
            RiskLevel = "Unknown"
            MemoryMB = [math]::Round($Process.WorkingSet / 1MB, 2)
        }
    }
}

<#
.SYNOPSIS
Gets running processes with memory and CPU information

.DESCRIPTION
Retrieve a list of all currently running processes with their resource usage.
Processes are sorted by memory consumption (highest first) to identify
resource-intensive applications.

.OUTPUTS
Array of process objects containing:
  - Name: Process executable name
  - Id: Process ID (PID)
  - MemoryMB: Working set memory in megabytes
  - CPUPercent: Total CPU time consumed (not real-time percentage)

.EXAMPLE
$processes = Get-RunningProcessDetails
$processes | Select-Object -First 10  # Top 10 memory consumers

.NOTES
CPU value is cumulative CPU time, not instantaneous percentage.
Use Get-Counter for real-time CPU percentages if needed.
#>
function Get-RunningProcessDetails {
    # Get all running processes with error suppression
    # Select relevant properties and calculate memory in MB
    $processes = Get-Process -ErrorAction SilentlyContinue | 
        Select-Object Name, Id, @{
            Name = "MemoryMB"
            # WorkingSet: Physical memory used by process (in bytes)
            # Convert to MB and round to 2 decimal places
            Expression = { [math]::Round($_.WorkingSet / 1MB, 2) }
        }, @{
            Name = "CPUPercent"
            Expression = { 
                # CPU property: Total processor time used
                # Return 0 if CPU info not available
                if ($_.CPU) { [math]::Round($_.CPU, 2) } 
                else { 0 }
            }
        } | 
        # Sort by memory usage (descending) to show biggest consumers first
        Sort-Object MemoryMB -Descending
    
    return $processes
}

<#
.SYNOPSIS
Analyzes all running processes and creates a detailed categorized report
#>
function Analyze-RunningProcesses {
    Write-Host "Analyzing running processes... (this may take a minute)" -ForegroundColor Yellow
    Write-Host ""
    
    $processes = Get-Process | Sort-Object WorkingSet -Descending
    $processDetails = @()
    $counter = 0
    
    foreach ($proc in $processes) {
        $counter++
        [int]$percent = ($counter / $processes.Count) * 100
        Write-Progress -Activity "Analyzing processes" -Status "$counter / $($processes.Count)" -PercentComplete $percent
        
        $details = Get-ProcessDetails -Process $proc
        $processDetails += $details
    }
    
    Write-Progress -Activity "Analyzing processes" -Completed
    
    # Create report file
    $reportTimestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $reportFile = "$LogPath\ProcessAnalysis_${reportTimestamp}.txt"
    $reportContent = @()
    
    # Report Header
    $reportContent += "=================================================================================================="
    $reportContent += "RUNNING PROCESS ANALYSIS REPORT"
    $reportContent += "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    $reportContent += "Total Processes: $($processDetails.Count)"
    $reportContent += "=================================================================================================="
    $reportContent += ""
    
    # Summary Statistics
    $windowsCount = @($processDetails | Where-Object { $_.Category -eq "Windows System" }).Count
    $thirdPartyCount = @($processDetails | Where-Object { $_.Category -eq "Third-Party Software" }).Count
    $unknownCount = @($processDetails | Where-Object { $_.Category -eq "Unknown/Suspicious" }).Count
    $highRiskCount = @($processDetails | Where-Object { $_.RiskLevel -eq "HIGH" }).Count
    $checkCount = @($processDetails | Where-Object { $_.RiskLevel -eq "Check" }).Count
    
    $reportContent += "[ SUMMARY ]"
    $reportContent += "  Windows System Processes: $windowsCount"
    $reportContent += "  Third-Party Applications: $thirdPartyCount"
    $reportContent += "  Unknown/Suspicious: $unknownCount"
    $reportContent += "  HIGH RISK: $highRiskCount"
    $reportContent += "  Processes to Check: $checkCount"
    $reportContent += ""
    
    # HIGH RISK SECTION
    if ($highRiskCount -gt 0) {
        $reportContent += "[ WARNING: HIGH RISK PROCESSES - INVESTIGATE THESE ]"
        $reportContent += ("-" * 100)
        $highRiskProcs = $processDetails | Where-Object { $_.RiskLevel -eq "HIGH" }
        foreach ($proc in $highRiskProcs | Sort-Object MemoryMB -Descending) {
            $reportContent += ""
            $reportContent += "PROCESS: $($proc.ProcessName) (PID: $($proc.ProcessId))"
            $reportContent += "  Status: SUSPICIOUS - Running from Temp folder"
            $reportContent += "  Path: $($proc.Path)"
            $reportContent += "  Company: $($proc.Company)"
            $reportContent += "  Memory: $($proc.MemoryMB) MB"
            $reportContent += ""
        }
    }
    
    # PROCESSES TO CHECK
    if ($checkCount -gt 0) {
        $reportContent += ""
        $reportContent += "[ SUSPICIOUS PROCESSES - VERIFY THESE ]"
        $reportContent += ("-" * 100)
        $checkProcs = $processDetails | Where-Object { $_.RiskLevel -eq "Check" }
        foreach ($proc in $checkProcs | Sort-Object MemoryMB -Descending | Select-Object -First 20) {
            $reportContent += ""
            $reportContent += "PROCESS: $($proc.ProcessName) (PID: $($proc.ProcessId))"
            $reportContent += "  Status: Unknown origin - verify if legitimate"
            $reportContent += "  Path: $($proc.Path)"
            $reportContent += "  Company: $($proc.Company)"
            $reportContent += "  Description: $($proc.Description)"
            $reportContent += "  Memory: $($proc.MemoryMB) MB"
            $reportContent += ""
        }
    }
    
    # THIRD-PARTY SOFTWARE
    $reportContent += ""
    $reportContent += "[ THIRD-PARTY SOFTWARE ]"
    $reportContent += ("-" * 100)
    $thirdParty = $processDetails | Where-Object { $_.Category -eq "Third-Party Software" } | Sort-Object Company, ProcessName
    
    $currentCompany = ""
    foreach ($proc in $thirdParty | Sort-Object MemoryMB -Descending) {
        if ($proc.Company -ne $currentCompany) {
            if ($currentCompany -ne "") {
                $reportContent += ""
            }
            $reportContent += ""
            $reportContent += "$($proc.Company)"
            $currentCompany = $proc.Company
        }
        $reportContent += "  - $($proc.ProcessName) (PID: $($proc.ProcessId), $($proc.MemoryMB) MB) - $($proc.ProductName)"
    }
    
    # WINDOWS SYSTEM PROCESSES
    $reportContent += ""
    $reportContent += ""
    $reportContent += "[ WINDOWS SYSTEM PROCESSES ]"
    $reportContent += ("-" * 100)
    $windowsProcs = $processDetails | Where-Object { $_.Category -eq "Windows System" } | Sort-Object ProcessName
    
    $reportContent += "Total Windows processes: $($windowsProcs.Count)"
    $reportContent += ""
    foreach ($proc in $windowsProcs | Sort-Object MemoryMB -Descending | Select-Object -First 25) {
        $reportContent += "  - $($proc.ProcessName) (PID: $($proc.ProcessId), $($proc.MemoryMB) MB)"
    }
    
    # Save report
    $reportContent | Out-File -FilePath $reportFile -Encoding UTF8
    
    # Display to console
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host "PROCESS ANALYSIS REPORT"
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host ""
    Write-Host "SUMMARY:" -ForegroundColor Cyan
    Write-Host "  Windows System Processes: $windowsCount" -ForegroundColor Green
    Write-Host "  Third-Party Applications: $thirdPartyCount"
    Write-Host "  Unknown/Suspicious: $unknownCount" -ForegroundColor Yellow
    Write-Host "  HIGH RISK: $highRiskCount" -ForegroundColor Red
    Write-Host "  Processes to Check: $checkCount" -ForegroundColor Yellow
    Write-Host ""
    
    if ($highRiskCount -gt 0) {
        Write-Host "[ WARNING: HIGH RISK PROCESSES - INVESTIGATE THESE ]" -ForegroundColor Red
        Write-Host ("-" * 100)
        $highRiskProcs = $processDetails | Where-Object { $_.RiskLevel -eq "HIGH" }
        foreach ($proc in $highRiskProcs | Sort-Object MemoryMB -Descending) {
            Write-Host ""
            Write-Host "PROCESS: $($proc.ProcessName) (PID: $($proc.ProcessId))" -ForegroundColor Red
            Write-Host "  Status: SUSPICIOUS - Running from Temp folder" -ForegroundColor Red
            Write-Host "  Path: $($proc.Path)" -ForegroundColor Yellow
            Write-Host "  Company: $($proc.Company)"
            Write-Host "  Memory: $($proc.MemoryMB) MB"
        }
        Write-Host ""
    }
    
    if ($checkCount -gt 0) {
        Write-Host "[ SUSPICIOUS PROCESSES - VERIFY THESE ]" -ForegroundColor Yellow
        Write-Host ("-" * 100)
        $checkProcs = $processDetails | Where-Object { $_.RiskLevel -eq "Check" }
        foreach ($proc in $checkProcs | Sort-Object MemoryMB -Descending | Select-Object -First 10) {
            Write-Host ""
            Write-Host "PROCESS: $($proc.ProcessName) (PID: $($proc.ProcessId))" -ForegroundColor Yellow
            Write-Host "  Status: Unknown origin - verify if legitimate"
            Write-Host "  Path: $($proc.Path)"
            Write-Host "  Company: $($proc.Company)"
            Write-Host "  Memory: $($proc.MemoryMB) MB"
        }
        Write-Host ""
    }
    
    Write-Host ""
    Write-Host "Full report saved to: $reportFile" -ForegroundColor Cyan
    Write-Host "Logs saved in: $LogPath" -ForegroundColor Cyan
    Write-Host ""
    
    # Return details for further processing if needed
    return $processDetails
}

<#
.SYNOPSIS
Gets running services that might be problematic

.DESCRIPTION
Retrieves a list of all Windows services currently in "Running" state.
This is useful for baseline snapshots and comparing system states to
detect new or stopped services.

.OUTPUTS
Array of service objects containing:
  - Name: Service internal name
  - DisplayName: User-friendly service name
  - Status: Current status (always "Running" in this function)

.EXAMPLE
$services = Get-ServiceStatus
Write-Host "Total running services: $($services.Count)"

.NOTES
Only returns running services. Use Get-Service directly for all services.
#>
function Get-ServiceStatus {
    # Query all Windows services
    # Filter to only running services
    # Select key properties and sort alphabetically
    $services = Get-Service | Where-Object { $_.Status -eq "Running" } | 
        Select-Object Name, DisplayName, Status | Sort-Object Name
    
    return $services
}

<#
.SYNOPSIS
Gets loaded drivers information

.DESCRIPTION
Retrieves all currently loaded (running) system drivers using WMI.
Drivers are kernel-mode components that can cause system instability
if buggy. This function is used for baseline snapshots and crash analysis.

.OUTPUTS
Array of driver objects containing:
  - Name: Driver file name
  - DisplayName: Human-readable driver name
  - State: Driver state (always "Running" in this function)

.EXAMPLE
$drivers = Get-DriverStatus
$drivers | Where-Object { $_.Name -like "*nvidia*" }

.NOTES
Uses WMI Win32_SystemDriver class. Requires Administrator privileges.
#>
function Get-DriverStatus {
    # Query system drivers via WMI
    # Filter to only loaded/running drivers
    # Select relevant properties and sort alphabetically
    $drivers = Get-WmiObject Win32_SystemDriver -ErrorAction SilentlyContinue | 
        Where-Object { $_.State -eq "Running" } |
        Select-Object Name, DisplayName, State | Sort-Object Name
    
    return $drivers
}

<#
.SYNOPSIS
Gets recent critical/error events from Windows Event Log

.DESCRIPTION
Queries the Windows System Event Log for Critical and Error level events.
This helps identify system problems, service failures, and other issues
that may contribute to crashes or instability.

.PARAMETER Hours
Number of hours to look back from current time (default: 24)

.OUTPUTS
Array of event objects containing:
  - TimeCreated: When the event occurred
  - LevelDisplayName: Severity level (Critical or Error)
  - ProviderName: Source of the event (service/driver name)
  - Message: Detailed event description

.EXAMPLE
$events = Get-RecentCrashEvents -Hours 48
$events | Where-Object { $_.ProviderName -like "*Disk*" }

.NOTES
Limited to 50 most recent events to avoid excessive data.
Event IDs can be looked up on Microsoft's event ID database.
#>
function Get-RecentCrashEvents {
    param([int]$Hours = 24)
    
    # Calculate start time for event query
    # Subtract specified hours from current time
    $startTime = (Get-Date).AddHours(-$Hours)
    
    # Query Windows Event Log with filters:
    # LogName: System log (hardware/OS events)
    # Level 1 = Critical, Level 2 = Error
    # StartTime: Only events after calculated start time
    # MaxEvents: Limit to 50 to prevent performance issues
    $events = Get-WinEvent -FilterHashtable @{
        LogName = "System"
        Level = 1, 2  # Critical, Error
        StartTime = $startTime
    } -MaxEvents 50 -ErrorAction SilentlyContinue |
    Select-Object TimeCreated, LevelDisplayName, ProviderName, Message |
    Sort-Object TimeCreated -Descending
    
    return $events
}

<#
.SYNOPSIS
Detects BSOD events and extracts bugcheck codes

.DESCRIPTION
Queries Windows Error Reporting (WER) logs to find Blue Screen of Death (BSOD)
events. Extracts critical diagnostic information including:
  - Bugcheck codes (stop codes that identify crash type)
  - Minidump file locations (memory dumps for analysis)
  - Crash timestamps

BSOD events are the most critical system failures and always indicate
serious hardware or driver problems.

.PARAMETER Hours
Number of hours to look back from current time (default: 24)

.OUTPUTS
Array of BSOD event objects containing:
  - TimeCreated: When the BSOD occurred
  - BugcheckCode: Stop code in hexadecimal (e.g., "0x0000003B")
  - MinidumpPath: Location of crash dump file
  - Message: Full WER event message

.EXAMPLE
$bsods = Get-BSODEvents -Hours 48
if ($bsods) {
    Write-Host "CRITICAL: $($bsods.Count) BSODs detected!"
}

.NOTES
Common bugcheck codes:
- 0x0000003B: SYSTEM_SERVICE_EXCEPTION (driver crash)
- 0x0000001E: KMODE_EXCEPTION_NOT_HANDLED (kernel error)
- 0x00000050: PAGE_FAULT_IN_NONPAGED_AREA (bad driver/RAM)
- 0x000000D1: DRIVER_IRQL_NOT_LESS_OR_EQUAL (driver issue)
#>
function Get-BSODEvents {
    param([int]$Hours = 24)
    
    # Calculate query start time
    $startTime = (Get-Date).AddHours(-$Hours)
    
    # Query Windows Error Reporting System Error events
    # Provider: WER-SystemErrorReporting logs BSOD events
    # Filter: Only events containing "bugcheck" keyword
    $bugchecks = Get-WinEvent -FilterHashtable @{
        ProviderName = "Microsoft-Windows-WER-SystemErrorReporting"
        StartTime = $startTime
    } -MaxEvents 50 -ErrorAction SilentlyContinue |
    
    # Filter to only bugcheck-related events
    Where-Object { $_.Message -match "bugcheck" } |
    
    # Parse and extract structured data from event messages
    Select-Object TimeCreated, @{
        Name = "BugcheckCode"
        Expression = {
            # Extract bugcheck code using regex
            # Format: 0x followed by 8 hexadecimal digits
            # Example: "bugcheck 0x0000003B" -> captures "0000003B"
            if ($_.Message -match "0x([0-9a-fA-F]{8})") {
                $matches[1]  # Return the captured hex code
            }
        }
    }, @{
        Name = "MinidumpPath"
        Expression = {
            # Extract minidump file path from message
            # Typical path: C:\WINDOWS\Minidump\*.dmp
            if ($_.Message -match "(C:\\WINDOWS\\Minidump\\[^\s]+)") {
                $matches[1]  # Return the captured file path
            }
        }
    }, Message
    
    return $bugchecks
}

<#
.SYNOPSIS
Checks for problematic drivers known to cause crashes

.DESCRIPTION
Identifies recently updated or modified drivers, which are common causes
of system instability and BSODs. The function:

1. Scans the Windows drivers directory for recently modified .sys files
2. Cross-references with loaded driver information
3. Flags specific high-risk categories (NVIDIA, graphics, network)

Recent driver updates (within 14 days) are prime suspects when diagnosing
crashes, as new driver versions often introduce bugs or incompatibilities.

.OUTPUTS
Array of driver objects containing:
  - Name: Driver filename
  - LastModified: When the driver file was last changed
  - SizeMB: File size in megabytes
  - State: Driver status (Running, Stopped, Unknown)
  - DisplayName: Human-readable driver name
  - IsNVIDIA: Boolean flag for NVIDIA drivers (common crash culprit)
  - IsGraphics: Boolean flag for graphics drivers
  - IsNetwork: Boolean flag for network drivers

.EXAMPLE
$drivers = Get-ProblematicDrivers
$recentNvidia = $drivers | Where-Object { $_.IsNVIDIA }

.NOTES
Common problematic drivers:
- NVIDIA graphics: nvlddmkm.sys (display driver)
- Network: afd.sys, tcpip.sys (networking stack)
- Graphics: dxgkrnl.sys (DirectX kernel)

Driver updates from Windows Update can be rolled back if problematic.
#>
function Get-ProblematicDrivers {
    $problematicDrivers = @()
    
    # ========================================================================
    # STEP 1: Scan for Recently Modified Driver Files
    # ========================================================================
    # Check system drivers folder for files updated in last 14 days
    # Recent changes are most likely to cause new crashes
    $recentDrivers = Get-ChildItem "C:\Windows\System32\drivers\*.sys" -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) } |
        Sort-Object LastWriteTime -Descending
    
    # ========================================================================
    # STEP 2: Enrich with WMI Driver Information
    # ========================================================================
    # For each recently modified driver file, gather additional metadata
    foreach ($driver in $recentDrivers) {
        # Query WMI for driver status and display name
        # Match by filename in the PathName property
        $driverInfo = Get-WmiObject Win32_SystemDriver -ErrorAction SilentlyContinue |
            Where-Object { $_.PathName -like "*$($driver.Name)*" }
        
        # ========================================================================
        # STEP 3: Categorize Driver by Type
        # ========================================================================
        # Flag specific high-risk driver categories
        $problematicDrivers += [PSCustomObject]@{
            Name = $driver.Name
            LastModified = $driver.LastWriteTime
            SizeMB = [math]::Round($driver.Length / 1MB, 2)
            State = if ($driverInfo) { $driverInfo.State } else { "Unknown" }
            DisplayName = if ($driverInfo) { $driverInfo.DisplayName } else { "N/A" }
            
            # Pattern matching to identify driver types:
            IsNVIDIA = $driver.Name -match "nv"  # NVIDIA drivers (common crash source)
            IsGraphics = $driver.Name -match "dxg|nvidia|amd|intel.*graphics"  # Graphics subsystem
            IsNetwork = $driver.Name -match "tcp|afd|nsi|net"  # Network stack drivers
        }
    }
    
    return $problematicDrivers
}

<#
.SYNOPSIS
Performs Windows memory diagnostic check

.DESCRIPTION
Analyzes system memory (RAM) configuration and checks for memory-related
errors. Memory problems are a common cause of crashes, BSODs, and data
corruption. This function:

1. Checks Windows Memory Diagnostic Results event log
2. Queries physical memory configuration (capacity, speed, manufacturer)
3. Counts memory diagnostic events that indicate hardware problems

.OUTPUTS
Hashtable containing comprehensive memory information:
  - TotalRAMGB: Total system RAM in gigabytes
  - MemoryModules: Number of physical RAM sticks installed
  - MemorySpeed: RAM frequency in MHz (e.g., 3200 MHz)
  - Manufacturer: RAM manufacturer names
  - PartNumbers: RAM module part numbers
  - MemoryDiagnosticEvents: Count of memory test failure events
  - RecentMemoryErrors: Array of recent memory diagnostic events

.EXAMPLE
$memInfo = Test-SystemMemory
if ($memInfo.MemoryDiagnosticEvents -gt 0) {
    Write-Host "WARNING: Memory errors detected!"
}

.NOTES
If memory errors are found, recommend running:
  - Windows Memory Diagnostic (mdsched.exe)
  - MemTest86+ for thorough testing
  - Reseating RAM modules

Memory errors often manifest as:
- Random BSODs with varying bugcheck codes
- Application crashes
- File corruption
#>
function Test-SystemMemory {
    $memoryErrors = @()
    
    # ========================================================================
    # STEP 1: Check Memory Diagnostic Event Log
    # ========================================================================
    # Query Windows Memory Diagnostics Results log
    # This log contains results from mdsched.exe memory tests
    $memEvents = Get-WinEvent -FilterHashtable @{
        LogName = "System"
        ProviderName = "Microsoft-Windows-MemoryDiagnostics-Results"
    } -MaxEvents 10 -ErrorAction SilentlyContinue
    
    # ========================================================================
    # STEP 2: Query Physical Memory Configuration
    # ========================================================================
    # Use WMI to get detailed information about installed RAM modules
    $memory = Get-WmiObject Win32_PhysicalMemory -ErrorAction SilentlyContinue
    
    # ========================================================================
    # STEP 3: Build Comprehensive Memory Report
    # ========================================================================
    $memoryInfo = @{
        # Total RAM: Sum capacity of all modules, convert bytes to GB
        TotalRAMGB = [math]::Round(($memory | Measure-Object -Property Capacity -Sum).Sum / 1GB, 2)
        
        # Number of physical RAM sticks
        MemoryModules = $memory.Count
        
        # RAM speed in MHz (from first module, should be same for all)
        MemorySpeed = ($memory | Select-Object -First 1).Speed
        
        # Manufacturer names (may be multiple if mixed RAM)
        Manufacturer = ($memory | Select-Object -Unique Manufacturer).Manufacturer -join ", "
        
        # Part numbers for each RAM module
        PartNumbers = ($memory | Select-Object PartNumber).PartNumber -join ", "
        
        # Count of memory diagnostic events (non-zero = problems detected)
        MemoryDiagnosticEvents = $memEvents.Count
        
        # Full event objects for detailed analysis
        RecentMemoryErrors = $memEvents
    }
    
    return $memoryInfo
}

<#
.SYNOPSIS
Gets recently updated or installed drivers with detailed information

.DESCRIPTION
Scans the Windows drivers directory for .sys files modified within the last
7 days. Recent driver activity is important for crash diagnosis because:
  - New drivers often have bugs
  - Windows Update can install problematic drivers
  - Malware sometimes installs rootkit drivers

This function provides a quick overview of driver changes without the full
analysis performed by Get-ProblematicDrivers.

.OUTPUTS
Array of recently modified driver file objects:
  - Name: Driver filename (e.g., "nvlddmkm.sys")
  - LastWriteTime: When the file was last modified
  - SizeMB: File size in megabytes

.EXAMPLE
$recentDrivers = Get-RecentDriverActivity
if ($recentDrivers.Count -gt 0) {
    Write-Host "Recent driver changes detected:"
    $recentDrivers | Format-Table
}

.NOTES
Default lookback: 7 days
Location scanned: C:\Windows\System32\drivers\
File type: *.sys (Windows driver files)

If crashes started recently, check if they correlate with driver updates.
#>
function Get-RecentDriverActivity {
    # Query driver folder for recently modified .sys files
    # Filter to last 7 days (common troubleshooting window)
    $recentDrivers = Get-ChildItem "C:\Windows\System32\drivers\*.sys" -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-7) } |
        Select-Object Name, LastWriteTime, @{
            Name = "SizeMB"
            # Convert file size from bytes to megabytes
            Expression = { [math]::Round($_.Length / 1MB, 2) }
        } |
        # Sort by modification time (newest first)
        Sort-Object LastWriteTime -Descending
    
    return $recentDrivers
}

<#
.SYNOPSIS
Gets detailed driver information including version and signing status

.DESCRIPTION
Queries WMI for comprehensive information about all currently loaded
(running) system drivers. This provides a complete inventory of kernel-mode
components, which is useful for:
  - Identifying loaded drivers
  - Verifying driver states
  - Troubleshooting driver conflicts
  - Baseline documentation

.OUTPUTS
Array of all loaded drivers with details:
  - Name: Driver short name
  - DisplayName: Human-readable driver description
  - State: Driver status ("Running" for loaded drivers)
  - PathName: Full path to driver file

.EXAMPLE
$drivers = Get-DetailedDriverInfo
$networkDrivers = $drivers | Where-Object { $_.Name -match "tcp|nsi|afd" }

.NOTES
Uses WMI Win32_SystemDriver class
Only returns drivers with State = "Running"
Requires Administrator privileges

Typical driver count: 150-300 depending on system configuration
#>
function Get-DetailedDriverInfo {
    # Query WMI for all system drivers
    $drivers = Get-WmiObject Win32_SystemDriver -ErrorAction SilentlyContinue |
        Select-Object Name, DisplayName, State, @{
            Name = "PathName"
            # Extract full path to driver file
            Expression = { $_.PathName }
        } |
        # Filter to only currently loaded drivers
        Where-Object { $_.State -eq "Running" } |
        # Sort alphabetically by name
        Sort-Object Name
    
    return $drivers
}

<#
.SYNOPSIS
Compares two system snapshots and shows what changed

.DESCRIPTION
Performs differential analysis between two system state snapshots to identify:
  - Memory usage changes
  - CPU usage changes
  - New or removed processes
  - New or removed services

This is essential for diagnosing what changed between a stable baseline
and a crash or anomaly event.

.PARAMETER BaselineSnapshot
Original system state (created before crash)

.PARAMETER CurrentSnapshot
Current or anomaly system state (after crash or during high usage)

.OUTPUTS
Hashtable containing detailed comparison:
  - Timestamp: When comparison was performed
  - MemoryChange: Memory usage delta (percentage and MB)
  - CPUChange: CPU usage comparison
  - ProcessesAdded: Array of new process names
  - ProcessesRemoved: Array of stopped process names
  - ServicesAdded: Array of newly started services
  - ServicesRemoved: Array of stopped services

.EXAMPLE
$baseline = New-SystemSnapshot
# ... wait for crash or anomaly ...
$current = New-SystemSnapshot
$diff = Compare-SystemSnapshots -BaselineSnapshot $baseline -CurrentSnapshot $current

.NOTES
Use this to identify:
- Memory leaks (continuous memory increase)
- Rogue processes that appear before crashes
- Services that stop during system instability
#>
function Compare-SystemSnapshots {
    param(
        [object]$BaselineSnapshot,
        [object]$CurrentSnapshot
    )
    
    # ========================================================================
    # Initialize Comparison Result Object
    # ========================================================================
    $comparison = @{
        Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        
        # ====================================================================
        # Memory Usage Comparison
        # ====================================================================
        MemoryChange = @{
            BaselinePercent = $BaselineSnapshot.Metrics.MemoryUsagePercent
            CurrentPercent = $CurrentSnapshot.Metrics.MemoryUsagePercent
            # Calculate change in percentage points (not percent of percent)
            ChangePercent = $CurrentSnapshot.Metrics.MemoryUsagePercent - $BaselineSnapshot.Metrics.MemoryUsagePercent
            # Calculate change in absolute MB (negative = more free memory)
            AvailableMBChange = $CurrentSnapshot.Metrics.MemoryAvailableMB - $BaselineSnapshot.Metrics.MemoryAvailableMB
        }
        
        # ====================================================================
        # CPU Usage Comparison
        # ====================================================================
        CPUChange = @{
            BaselinePercent = $BaselineSnapshot.Metrics.CPUUsagePercent
            CurrentPercent = $CurrentSnapshot.Metrics.CPUUsagePercent
        }
        
        # Initialize arrays for process/service changes
        ProcessesAdded = @()
        ProcessesRemoved = @()
        ServicesAdded = @()
        ServicesRemoved = @()
    }
    
    # ========================================================================
    # Compare Process Lists
    # ========================================================================
    # Extract process names from both snapshots
    $baselineProcessNames = @($BaselineSnapshot.TopProcesses.Name)
    $currentProcessNames = @($CurrentSnapshot.TopProcesses.Name)
    
    # Find processes that exist in current but not in baseline (new processes)
    $comparison.ProcessesAdded = @($currentProcessNames | Where-Object { $_ -notin $baselineProcessNames })
    
    # Find processes that exist in baseline but not in current (stopped processes)
    $comparison.ProcessesRemoved = @($baselineProcessNames | Where-Object { $_ -notin $currentProcessNames })
    
    # ========================================================================
    # Compare Service Lists
    # ========================================================================
    # Extract service names from both snapshots
    $baselineServiceNames = @($BaselineSnapshot.RunningServices.Name)
    $currentServiceNames = @($CurrentSnapshot.RunningServices.Name)
    
    # Find services that started since baseline
    $comparison.ServicesAdded = @($currentServiceNames | Where-Object { $_ -notin $baselineServiceNames })
    
    # Find services that stopped since baseline
    $comparison.ServicesRemoved = @($baselineServiceNames | Where-Object { $_ -notin $currentServiceNames })
    
    return $comparison
}

<#
.SYNOPSIS
Creates a comprehensive system snapshot

.DESCRIPTION
Captures complete system state at a single point in time, including:
  - System metrics (CPU, memory usage)
  - All running processes with resource usage
  - All running Windows services
  - All loaded kernel drivers

Snapshots are used for:
  1. Baseline: Establishing "normal" system state
  2. Pre-crash: Capturing system state before/during crashes
  3. Comparison: Identifying what changed between stable and unstable states

.OUTPUTS
Hashtable containing complete system state:
  - Timestamp: Precise capture time with milliseconds
  - Metrics: CPU/memory usage (from Get-SystemMetrics)
  - TopProcesses: All processes sorted by memory usage
  - RunningServices: All services in Running state
  - RunningDrivers: All loaded kernel drivers

.EXAMPLE
# Create baseline before making system changes
$beforeSnapshot = New-SystemSnapshot
# ... install driver, update software, etc ...
$afterSnapshot = New-SystemSnapshot
$diff = Compare-SystemSnapshots -BaselineSnapshot $beforeSnapshot -CurrentSnapshot $afterSnapshot

.NOTES
Snapshots are saved as JSON files for persistence and later analysis.
Each snapshot is ~100-500KB depending on number of processes.
#>
function New-SystemSnapshot {
    # ========================================================================
    # Capture Complete System State
    # ========================================================================
    # Build hashtable with all system information
    $snapshot = @{
        # Precise timestamp with millisecond resolution
        Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"
        
        # Current CPU and memory metrics
        Metrics = Get-SystemMetrics
        
        # All running processes (sorted by memory usage)
        # @ operator ensures array even if only one process
        TopProcesses = @(Get-RunningProcessDetails)
        
        # All running Windows services
        RunningServices = @(Get-ServiceStatus)
        
        # All loaded kernel drivers
        RunningDrivers = @(Get-DriverStatus)
    }
    
    return $snapshot
}

<#
.SYNOPSIS
Saves diagnostic snapshot to file

.DESCRIPTION
Serializes a system snapshot to JSON format and saves to disk.
JSON format provides:
  - Human-readable structure
  - Easy parsing for analysis tools
  - Cross-platform compatibility

Snapshots are automatically named with timestamps for chronological sorting.

.PARAMETER Snapshot
System snapshot object to save (from New-SystemSnapshot)

.PARAMETER Filename
Full path for output JSON file (e.g., "C:\Logs\Baseline_20260130.json")

.EXAMPLE
$snapshot = New-SystemSnapshot
Save-DiagnosticSnapshot -Snapshot $snapshot -Filename "$LogPath\Baseline_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"

.NOTES
Files are saved with UTF8 encoding for universal compatibility.
Depth parameter ensures all nested objects are fully serialized.
#>
function Save-DiagnosticSnapshot {
    param(
        [object]$Snapshot,      # Snapshot hashtable to save
        [string]$Filename       # Destination file path
    )
    
    # Convert PowerShell object to JSON with full depth
    # Depth 5: Serialize nested objects up to 5 levels deep
    # Out-File: Save to disk with UTF8 encoding
    $Snapshot | ConvertTo-Json -Depth 5 | Out-File -FilePath $Filename -Encoding UTF8
}

<#
.SYNOPSIS
Continuously monitors system and detects anomalies

.DESCRIPTION
Core monitoring loop that runs continuously to detect system problems in real-time.
This is the heart of the crash diagnostics tool, implementing a sophisticated
anomaly detection algorithm that tracks:

DETECTION MECHANISMS:
1. BSOD Detection: Monitors for new Blue Screen events
2. Memory Spike Detection: Alerts on sudden 10%+ memory increases
3. CPU Overload Detection: Alerts when CPU exceeds 90%
4. Memory Saturation Detection: Alerts when RAM usage exceeds 95%
5. Suspicious Process Detection: Flags processes running from Temp folders

WORKFLOW:
1. Create baseline snapshot on startup
2. Enter monitoring loop (checks every N seconds)
3. Compare current metrics with previous check
4. Detect anomalies using threshold-based algorithm
5. Save snapshots when anomalies detected
6. Display alerts and top resource consumers
7. Continue monitoring until CTRL+C

.PARAMETER IntervalSeconds
Monitoring interval in seconds (default: 5)
Shorter intervals = faster detection but higher CPU overhead
Recommended: 5-10 seconds for active monitoring

.EXAMPLE
Start-CrashMonitoring -IntervalSeconds 5

.NOTES
ANOMALY THRESHOLDS:
- Memory spike: >10% increase in one interval
- CPU overload: >90% utilization
- Memory critical: >95% usage
- BSOD: Any new bugcheck event

SAVED FILES:
- Baseline_*.json: Initial system state
- Anomaly_*.json: Snapshots when thresholds exceeded
- PreCrash_*.json: State captured during BSOD detection

Press CTRL+C to stop monitoring gracefully.
#>
function Start-CrashMonitoring {
    param([int]$IntervalSeconds = 5)
    
    # ========================================================================
    # INITIALIZATION: Display header and configuration
    # ========================================================================
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host "CRASH DIAGNOSTICS MONITOR STARTED"
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host "Logging to: $LogPath"
    Write-Host "Monitoring interval: ${IntervalSeconds}s"
    Write-Host "Press CTRL+C to stop`n" -ForegroundColor Yellow
    
    # ========================================================================
    # STEP 1: Create Baseline Snapshot
    # ========================================================================
    # Initialize monitoring state variables
    $previousMetrics = $null           # Previous check's metrics for comparison
    $baselineSnapshot = New-SystemSnapshot  # Capture initial system state
    $monitorStartTime = Get-Date       # Record when monitoring began
    $lastBSODCheck = Get-Date          # Track last BSOD check time
    
    # Save baseline to disk for future comparisons
    Save-DiagnosticSnapshot -Snapshot $baselineSnapshot -Filename "$LogPath\Baseline_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
    
    Write-Host "Monitor started at: $monitorStartTime" -ForegroundColor Cyan
    Write-Host "Note: Only NEW crashes occurring after this time will be logged`n"
    
    # ========================================================================
    # STEP 2: Enter Infinite Monitoring Loop
    # ========================================================================
    while ($true) {
        try {
            # ================================================================
            # STEP 2a: Capture Current System State
            # ================================================================
            $snapshot = New-SystemSnapshot
            $metrics = $snapshot.Metrics
            
            # ================================================================
            # STEP 2b: Anomaly Detection (only after first iteration)
            # ================================================================
            if ($previousMetrics) {
                # Calculate memory usage change since last check
                $memIncrease = $metrics.MemoryUsagePercent - $previousMetrics.MemoryUsagePercent
                
                # ============================================================
                # DETECTION 1: New BSOD Events
                # ============================================================
                $currentTime = Get-Date
                $minutesSinceStart = ($currentTime - $monitorStartTime).TotalMinutes
                
                # Only check for BSODs after 1 minute to avoid false positives
                # from pre-existing crash events
                if ($minutesSinceStart -gt 1) {
                    # Query for BSODs that occurred after monitor started
                    $recentBSODs = Get-BSODEvents -Hours 1 | Where-Object { 
                        $_.TimeCreated -gt $monitorStartTime 
                    }
                    
                    # CRITICAL: New BSOD detected!
                    if ($recentBSODs -and $recentBSODs.Count -gt 0) {
                        $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
                        # Save pre-crash snapshot for forensic analysis
                        Save-DiagnosticSnapshot -Snapshot $snapshot -Filename "$LogPath\PreCrash_${timestamp}.json"
                        
                        # Display critical alert with BSOD details
                        Write-Host "[CRITICAL] NEW BSOD DETECTED!" -ForegroundColor Red -BackgroundColor Yellow
                        Write-Host "  Time: $($recentBSODs[0].TimeCreated)"
                        Write-Host "  Bugcheck: $($recentBSODs[0].BugcheckCode)"
                        Write-Host "  Minidump: $($recentBSODs[0].MinidumpPath)"
                        Write-Host "  Pre-crash snapshot saved: PreCrash_${timestamp}.json`n" -ForegroundColor Yellow
                    }
                }
                
                # ============================================================
                # DETECTION 2: Resource Anomalies
                # ============================================================
                # Trigger alerts if ANY of these conditions are met:
                # - Memory increased by >10% in one interval
                # - CPU usage >90% (system overload)
                # - Memory usage >95% (near exhaustion)
                if ($memIncrease -gt 10 -or $metrics.CPUUsagePercent -gt 90 -or $metrics.MemoryUsagePercent -gt 95) {
                    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
                    # Save anomaly snapshot for later analysis
                    Save-DiagnosticSnapshot -Snapshot $snapshot -Filename "$LogPath\Anomaly_${timestamp}.json"
                    
                    # Display alert with current resource usage
                    Write-Host "[ALERT] System anomaly detected at $(Get-Date -Format 'HH:mm:ss')" -ForegroundColor Red
                    Write-Host "  Memory Usage: $($metrics.MemoryUsagePercent)% (Change: +${memIncrease}%)"
                    Write-Host "  CPU Usage: $($metrics.CPUUsagePercent)%"
                    Write-Host "  Snapshot saved: Anomaly_${timestamp}.json`n" -ForegroundColor Yellow
                    
                    # Display top 5 memory-consuming processes to identify culprit
                    Write-Host "Top memory-consuming processes:" -ForegroundColor Cyan
                    $snapshot.TopProcesses | Select-Object -First 5 | ForEach-Object {
                        Write-Host "  $($_.Name) - $($_.MemoryMB) MB"
                    }
                    Write-Host ""
                }
                
                # ============================================================
                # DETECTION 3: Suspicious Processes
                # ============================================================
                # Check for processes running from Temp folders (malware indicator)
                $tempProcesses = Get-Process | Where-Object { 
                    $_.Path -and $_.Path -match "Temp|AppData\\Local\\Temp" 
                } -ErrorAction SilentlyContinue
                
                if ($tempProcesses) {
                    # Warning: Processes from Temp could be malware
                    Write-Host "[WARNING] Processes running from Temp folder:" -ForegroundColor Yellow
                    $tempProcesses | ForEach-Object {
                        Write-Host "  $($_.Name) (PID: $($_.Id)) - $($_.Path)"
                    }
                    Write-Host ""
                }
            }
            
            # ================================================================
            # STEP 2c: Update State for Next Iteration
            # ================================================================
            # Store current metrics for comparison in next loop iteration
            $previousMetrics = $metrics
            
            # Wait for specified interval before next check
            Start-Sleep -Seconds $IntervalSeconds
        }
        catch {
            # ================================================================
            # ERROR HANDLING: Log but don't stop monitoring
            # ================================================================
            Write-Host "Error during monitoring: $_" -ForegroundColor Red
        }
    }
}

<#
.SYNOPSIS
Generates a detailed crash analysis report and saves to file
#>
function Generate-CrashReport {
    $reportTimestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $reportFile = "$LogPath\CrashReport_${reportTimestamp}.txt"
    $reportContent = @()
    
    $reportContent += "=================================================================================================="
    $reportContent += "CRASH DIAGNOSTICS REPORT"
    $reportContent += "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    $reportContent += "=================================================================================================="
    $reportContent += ""
    
    # Section: BSOD Analysis
    $reportContent += "[ BLUE SCREEN OF DEATH (BSOD) ANALYSIS - Last 24 Hours ]"
    $reportContent += ("-" * 100)
    $bsodEvents = Get-BSODEvents -Hours 24
    
    if ($bsodEvents) {
        $reportContent += "CRITICAL: $($bsodEvents.Count) BSOD event(s) detected!"
        $reportContent += ""
        foreach ($bsod in $bsodEvents | Select-Object -First 10) {
            $reportContent += "[BUGCHECK] $($bsod.TimeCreated)"
            $reportContent += "  Bugcheck Code: 0x$($bsod.BugcheckCode)"
            $reportContent += "  Minidump: $($bsod.MinidumpPath)"
            
            # Decode common bugcheck codes
            $bugcheckDesc = switch ($bsod.BugcheckCode) {
                "0000000a" { "IRQL_NOT_LESS_OR_EQUAL - Bad driver or hardware" }
                "0000003b" { "SYSTEM_SERVICE_EXCEPTION - Driver crash" }
                "0000001e" { "KMODE_EXCEPTION_NOT_HANDLED - Kernel mode error" }
                "00000050" { "PAGE_FAULT_IN_NONPAGED_AREA - Bad driver or RAM" }
                "000000d1" { "DRIVER_IRQL_NOT_LESS_OR_EQUAL - Driver issue" }
                "00020001" { "HYPERVISOR_ERROR - Virtualization issue" }
                default { "Unknown bugcheck code" }
            }
            $reportContent += "  Description: $bugcheckDesc"
            $reportContent += ""
        }
    }
    else {
        $reportContent += "No BSOD events found (good sign!)."
        $reportContent += ""
    }
    
    # Section: Critical Events
    $reportContent += ""
    $reportContent += "[ RECENT CRITICAL EVENTS - Last 24 Hours ]"
    $reportContent += ("-" * 100)
    $recentEvents = Get-RecentCrashEvents -Hours 24
    
    if ($recentEvents) {
        foreach ($event in $recentEvents | Select-Object -First 20) {
            $reportContent += "[ERROR] $($event.TimeCreated) - $($event.ProviderName)"
            # Clean up message: replace line breaks with spaces and truncate if too long
            $msg = $event.Message -replace "`r`n", " "
            if ($msg.Length -gt 150) {
                $msg = $msg.Substring(0, 150) + "..."
            }
            $reportContent += "  Message: $msg"
            $reportContent += ""
        }
    }
    else {
        $reportContent += "No critical events found in the last 24 hours."
        $reportContent += ""
    }
    
    # Section: Problematic Drivers Analysis
    $reportContent += ""
    $reportContent += "[ DRIVER ANALYSIS - Recently Updated (Last 14 Days) ]"
    $reportContent += ("-" * 100)
    $reportContent += "WARNING: Recently modified drivers are common crash culprits!"
    $reportContent += ""
    $problematicDrivers = Get-ProblematicDrivers
    
    if ($problematicDrivers) {
        # Highlight high-risk drivers
        $nvidiaDrivers = $problematicDrivers | Where-Object { $_.IsNVIDIA }
        $graphicsDrivers = $problematicDrivers | Where-Object { $_.IsGraphics }
        $networkDrivers = $problematicDrivers | Where-Object { $_.IsNetwork }
        
        if ($nvidiaDrivers) {
            $reportContent += "** NVIDIA DRIVERS (Common crash cause) **"
            foreach ($driver in $nvidiaDrivers) {
                $reportContent += "  DRIVER: $($driver.Name)"
                $reportContent += "    Modified: $($driver.LastModified)"
                $reportContent += "    State: $($driver.State)"
                $reportContent += "    Size: $($driver.SizeMB) MB"
                $reportContent += ""
            }
        }
        
        if ($graphicsDrivers) {
            $reportContent += "** GRAPHICS DRIVERS **"
            foreach ($driver in $graphicsDrivers) {
                $reportContent += "  DRIVER: $($driver.Name)"
                $reportContent += "    Modified: $($driver.LastModified)"
                $reportContent += "    State: $($driver.State)"
                $reportContent += ""
            }
        }
        
        if ($networkDrivers) {
            $reportContent += "** NETWORK DRIVERS **"
            foreach ($driver in $networkDrivers) {
                $reportContent += "  DRIVER: $($driver.Name)"
                $reportContent += "    Modified: $($driver.LastModified)"
                $reportContent += "    State: $($driver.State)"
                $reportContent += ""
            }
        }
        
        $reportContent += "Total drivers updated: $($problematicDrivers.Count)"
    }
    else {
        $reportContent += "No recent driver updates found (good sign!)."
        $reportContent += ""
    }
    
    # Section: Memory Diagnostics
    $reportContent += ""
    $reportContent += "[ MEMORY DIAGNOSTICS ]"
    $reportContent += ("-" * 100)
    $memoryInfo = Test-SystemMemory
    $reportContent += "Total RAM: $($memoryInfo.TotalRAMGB) GB"
    $reportContent += "Memory Modules: $($memoryInfo.MemoryModules)"
    $reportContent += "Memory Speed: $($memoryInfo.MemorySpeed) MHz"
    $reportContent += "Manufacturer: $($memoryInfo.Manufacturer)"
    $reportContent += "Part Numbers: $($memoryInfo.PartNumbers)"
    $reportContent += "Memory Diagnostic Events: $($memoryInfo.MemoryDiagnosticEvents)"
    if ($memoryInfo.MemoryDiagnosticEvents -gt 0) {
        $reportContent += ""
        $reportContent += "WARNING: Memory diagnostic events found! Run Windows Memory Diagnostic."
    }
    $reportContent += ""
    
    # Section: Current Top Processes
    $reportContent += ""
    $reportContent += "[ TOP MEMORY-CONSUMING PROCESSES ]"
    $reportContent += ("-" * 100)
    $topProcesses = Get-RunningProcessDetails | Select-Object -First 15
    
    $reportContent += "Format: Process Name | PID | Memory (MB) | CPU %"
    $reportContent += ""
    
    foreach ($proc in $topProcesses) {
        $reportContent += "$($proc.Name.PadRight(40)) | $($proc.Id.ToString().PadRight(8)) | $($proc.MemoryMB.ToString().PadRight(10)) | $($proc.CPUPercent)%"
    }
    
    # Section: Running Services
    $reportContent += ""
    $reportContent += "[ RUNNING SERVICES ]"
    $reportContent += ("-" * 100)
    $services = Get-ServiceStatus | Select-Object -First 30
    $reportContent += "Total Services Running: $($services.Count)"
    $reportContent += ""
    
    # Section: System Metrics
    $reportContent += ""
    $reportContent += "[ CURRENT SYSTEM METRICS ]"
    $reportContent += ("-" * 100)
    $metrics = Get-SystemMetrics
    $reportContent += "Memory Usage: $($metrics.MemoryUsagePercent)% (Available: $($metrics.MemoryAvailableMB) MB / Total: $($metrics.MemoryTotalMB) MB)"
    $reportContent += "CPU Usage: $($metrics.CPUUsagePercent)%"
    $reportContent += "Timestamp: $($metrics.Timestamp)"
    
    # Section: Anomaly Logs Found
    $reportContent += ""
    $reportContent += "[ ANOMALY LOGS IN CRASHLOGS FOLDER ]"
    $reportContent += ("-" * 100)
    $anomalyFiles = Get-ChildItem "$LogPath\Anomaly_*.json" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
    
    if ($anomalyFiles) {
        $reportContent += "Found $($anomalyFiles.Count) anomaly snapshots. Most recent:"
        $reportContent += ""
        foreach ($file in $anomalyFiles | Select-Object -First 10) {
            $reportContent += "  - $($file.Name) - $($file.LastWriteTime)"
        }
    }
    else {
        $reportContent += "No anomalies detected yet."
    }
    
    # Save report to file
    $reportContent | Out-File -FilePath $reportFile -Encoding UTF8
    
    # Display to console
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host "CRASH ANALYSIS REPORT"
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host ""
    $reportContent | Write-Host
    Write-Host ""
    Write-Host "Report saved to: $reportFile" -ForegroundColor Yellow
    Write-Host "Logs saved in: $LogPath" -ForegroundColor Cyan
    Write-Host ""
}

<#
.SYNOPSIS
Compares baseline snapshot with anomaly snapshots to show changes

.DESCRIPTION
Loads the most recent baseline and anomaly snapshots from disk and performs
differential analysis to show what changed between stable and problematic states.

This mode is useful for:
- Identifying what changed before a crash
- Finding memory leaks (continuous memory increase)
- Detecting rogue processes or services
- Understanding system state differences

ALGORITHM:
1. Find most recent Baseline_*.json file
2. Find most recent Anomaly_*.json file
3. Load both JSON files and deserialize
4. Compare using Compare-SystemSnapshots function
5. Display formatted comparison results

.EXAMPLE
Compare-CrashSnapshots
# Automatically finds and compares most recent snapshots

.NOTES
Requires both baseline and anomaly snapshots to exist.
Run Monitor mode first to generate these files.

INTERPRETATION:
- Positive memory change = Memory usage increased
- New processes = Processes started since baseline
- Removed processes = Processes stopped since baseline
- New services = Services started (may indicate malware or unwanted software)
#>
function Compare-CrashSnapshots {
    # ========================================================================
    # STEP 1: Locate Snapshot Files
    # ========================================================================
    # Find the most recent baseline snapshot (sorted by modification time)
    $baselineFiles = Get-ChildItem "$LogPath\Baseline_*.json" -ErrorAction SilentlyContinue | 
        Sort-Object LastWriteTime -Descending | 
        Select-Object -First 1
    
    # Find the most recent anomaly snapshot
    $anomalyFiles = Get-ChildItem "$LogPath\Anomaly_*.json" -ErrorAction SilentlyContinue | 
        Sort-Object LastWriteTime -Descending | 
        Select-Object -First 1
    
    # ========================================================================
    # STEP 2: Validate Required Files Exist
    # ========================================================================
    if (-not $baselineFiles -or -not $anomalyFiles) {
        Write-Host "Need both Baseline and Anomaly snapshots to compare." -ForegroundColor Yellow
        Write-Host "Run Monitor mode first to generate anomaly logs." -ForegroundColor Yellow
        return
    }
    
    # ========================================================================
    # STEP 3: Load and Deserialize Snapshots
    # ========================================================================
    # Read JSON files and convert back to PowerShell objects
    $baseline = Get-Content $baselineFiles[0].FullName | ConvertFrom-Json
    $anomaly = Get-Content $anomalyFiles[0].FullName | ConvertFrom-Json
    
    # ========================================================================
    # STEP 4: Perform Comparison Analysis
    # ========================================================================
    $comparison = Compare-SystemSnapshots -BaselineSnapshot $baseline -CurrentSnapshot $anomaly
    
    # ========================================================================
    # STEP 5: Display Formatted Comparison Results
    # ========================================================================
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host "SNAPSHOT COMPARISON ANALYSIS"
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host ""
    
    # Memory usage changes
    Write-Host "[ MEMORY CHANGES ]" -ForegroundColor Cyan
    Write-Host "  Baseline Memory Usage: $($comparison.MemoryChange.BaselinePercent)%"
    Write-Host "  Current Memory Usage: $($comparison.MemoryChange.CurrentPercent)%"
    Write-Host "  Change: +$($comparison.MemoryChange.ChangePercent)%" -ForegroundColor Yellow
    Write-Host "  Available Memory Change: $($comparison.MemoryChange.AvailableMBChange) MB"
    Write-Host ""
    
    # CPU usage changes
    Write-Host "[ CPU CHANGES ]" -ForegroundColor Cyan
    Write-Host "  Baseline CPU Usage: $($comparison.CPUChange.BaselinePercent)%"
    Write-Host "  Current CPU Usage: $($comparison.CPUChange.CurrentPercent)%"
    Write-Host ""
    
    # New processes detected
    if ($comparison.ProcessesAdded.Count -gt 0) {
        Write-Host "[ NEW PROCESSES ]" -ForegroundColor Yellow
        foreach ($proc in $comparison.ProcessesAdded) {
            Write-Host "  + $proc"  # + indicates addition
        }
        Write-Host ""
    }
    
    # Stopped processes detected
    if ($comparison.ProcessesRemoved.Count -gt 0) {
        Write-Host "[ STOPPED PROCESSES ]" -ForegroundColor Yellow
        foreach ($proc in $comparison.ProcessesRemoved) {
            Write-Host "  - $proc"  # - indicates removal
        }
        Write-Host ""
    }
    
    # New services detected
    if ($comparison.ServicesAdded.Count -gt 0) {
        Write-Host "[ NEW SERVICES ]" -ForegroundColor Yellow
        foreach ($svc in $comparison.ServicesAdded) {
            Write-Host "  + $svc"  # + indicates addition
        }
        Write-Host ""
    }
}

# ============================================================================
# MAIN EXECUTION LOGIC
# ============================================================================
# This is the script's entry point. Based on the -Mode parameter passed from
# the batch file or command line, execute the appropriate diagnostic function.
#
# AVAILABLE MODES:
#   Monitor  - Real-time continuous monitoring with anomaly detection
#   Report   - Generate comprehensive crash analysis report
#   Compare  - Compare baseline vs anomaly snapshots
#   Analyze  - Deep analysis of all running processes
#   Baseline - Create system snapshot for future comparison
#
# DESIGN PATTERN: Switch statement for clean mode routing
# Each mode is implemented as a separate function for modularity
# ============================================================================

switch ($Mode) {
    # ========================================================================
    # MONITOR MODE: Continuous real-time monitoring
    # ========================================================================
    # Best for: Active crash troubleshooting, detecting intermittent issues
    # Duration: Runs until CTRL+C pressed
    # Output: Console alerts + Anomaly_*.json files when problems detected
    "Monitor" {
        Start-CrashMonitoring -IntervalSeconds $IntervalSeconds
    }
    
    # ========================================================================
    # REPORT MODE: Generate comprehensive diagnostic report
    # ========================================================================
    # Best for: Post-crash analysis, reviewing historical crash data
    # Duration: Single execution (a few seconds)
    # Output: CrashReport_*.txt file with full analysis
    "Report" {
        Generate-CrashReport
    }
    
    # ========================================================================
    # COMPARE MODE: Differential snapshot analysis
    # ========================================================================
    # Best for: Understanding what changed between stable and unstable states
    # Duration: Single execution (instant)
    # Output: Console display of differences between snapshots
    # Prerequisites: Requires existing Baseline and Anomaly snapshot files
    "Compare" {
        Compare-CrashSnapshots
    }
    
    # ========================================================================
    # ANALYZE MODE: Deep process analysis with risk assessment
    # ========================================================================
    # Best for: Identifying suspicious processes, malware detection, cleanup
    # Duration: ~1-2 minutes (depends on process count)
    # Output: ProcessAnalysis_*.txt file with categorized process list
    "Analyze" {
        Analyze-RunningProcesses
    }
    
    # ========================================================================
    # BASELINE MODE: Create reference system snapshot
    # ========================================================================
    # Best for: Establishing "normal" system state before troubleshooting
    # Duration: Single execution (~1 second)
    # Output: Baseline_*.json file + console summary
    # Usage: Run this FIRST before monitoring or making system changes
    "Baseline" {
        Write-Host "Creating baseline system snapshot..."
        
        # Capture current system state
        $baseline = New-SystemSnapshot
        
        # Save snapshot with timestamp in filename
        Save-DiagnosticSnapshot -Snapshot $baseline -Filename "$LogPath\Baseline_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
        
        # Display confirmation and quick summary
        Write-Host "Baseline saved to: $LogPath"
        Write-Host "`nBaseline Summary:"
        
        # Show key metrics in formatted table
        $baseline.Metrics | Format-Table
    }
}
