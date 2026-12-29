<#
.SYNOPSIS
    End-to-end test for Discovery Scheduled Tasks with System DPAPI Vault.

.DESCRIPTION
    This script validates the complete scheduled task flow for discovery helpers:
    
    1. System Vault Setup - Creates/populates the LocalMachine DPAPI vault
    2. Task Registration   - Registers a scheduled task running as SYSTEM
    3. Task Execution      - Runs the task and waits for completion
    4. Output Verification - Checks for expected output files and log content
    5. Cleanup             - Optionally removes the test task and artifacts

    The test uses WindowsAttributes discovery against localhost by default since
    it requires no external infrastructure. Other providers can be tested by
    specifying credentials when prompted.

    DPAPI LocalMachine Vault:
      Credentials are encrypted using the machine key (not user key), allowing
      SYSTEM and any administrator to decrypt them. This enables scheduled tasks
      to run without storing plaintext passwords or requiring user logon.

    Output Artifacts:
      - Dashboard HTML : %ProgramData%\WhatsUpGoldPS\Output\<Provider>-Dashboard.html
      - Log files      : %ProgramData%\WhatsUpGoldPS\Output\logs\<TaskName>_*.log
      - JSON export    : %ProgramData%\WhatsUpGoldPS\Output\<Provider>-DiscoveryPlan.json

.PARAMETER Provider
    Discovery provider to test. Default: WindowsAttributes (targets localhost).
    Options: AWS, Azure, Proxmox, CiscoWLC, CUCM, Docker, WindowsAttributes, WindowsDiskIO.

.PARAMETER Target
    Target host(s) for discovery. Default varies by provider.
    - WindowsAttributes/WindowsDiskIO: localhost
    - Docker: localhost (requires Docker Engine API on port 2375)
    - Others: requires explicit target

.PARAMETER Action
    Discovery action to test. Default: Dashboard.
    Options: Dashboard, ExportJSON, ExportCSV, ShowTable, PushToWUG, DashboardAndPush.

.PARAMETER SkipVaultSetup
    Skip the interactive vault credential setup. Use when vault is already
    populated (e.g., re-running test after initial setup).

.PARAMETER SkipTaskRegistration
    Skip task registration. Use when task already exists and you only want
    to run it again.

.PARAMETER RunAsCurrentUser
    Run the task as the current user instead of SYSTEM. This uses the
    CurrentUser DPAPI vault instead of LocalMachine. Useful for debugging
    but does not test the SYSTEM vault flow.

.PARAMETER WaitTimeoutSeconds
    How long to wait for the scheduled task to complete. Default: 300 (5 min).

.PARAMETER NoCleanup
    Do not remove the scheduled task after the test. Useful for debugging
    or when you want to keep the task for future runs.

.PARAMETER OutputPath
    Base directory for output files. Default: %ProgramData%\WhatsUpGoldPS\Output.
    When running as SYSTEM, this MUST be accessible by SYSTEM (not user profile).

.PARAMETER OpenDashboard
    Open the generated dashboard in the default browser after successful test.

.PARAMETER OpenLog
    Open the task execution log in notepad after the test.

.PARAMETER Verbose
    Enable verbose output showing detailed test progress.

.EXAMPLE
    .\Invoke-WUGScheduledTaskE2ETest.ps1
    # Full E2E test with WindowsAttributes against localhost.
    # Prompts for WMI credentials, registers SYSTEM task, runs it, verifies output.

.EXAMPLE
    .\Invoke-WUGScheduledTaskE2ETest.ps1 -Provider Proxmox -Target '192.168.1.30'
    # Test Proxmox discovery. Prompts for API token/credentials.

.EXAMPLE
    .\Invoke-WUGScheduledTaskE2ETest.ps1 -SkipVaultSetup -SkipTaskRegistration -OpenLog
    # Re-run existing task and view the log (useful for debugging).

.EXAMPLE
    .\Invoke-WUGScheduledTaskE2ETest.ps1 -RunAsCurrentUser -NoCleanup
    # Test as current user (not SYSTEM) and keep the task.

.NOTES
    Author  : jason@wug.ninja
    Created : 2026-07-06
    Requires: PowerShell 5.1+, Administrator rights

    IMPORTANT: Run this script from an elevated PowerShell prompt.
    Scheduled task registration and LocalMachine DPAPI require admin rights.
#>
[CmdletBinding()]
param(
    [ValidateSet('AWS', 'Azure', 'Proxmox', 'CiscoWLC', 'CUCM', 'Docker',
                 'WindowsAttributes', 'WindowsDiskIO', 'HyperV', 'VMware',
                 'F5', 'Fortinet', 'Bigleaf', 'GCP', 'OCI', 'Nutanix')]
    [string]$Provider = 'WindowsAttributes',

    [string[]]$Target,

    [ValidateSet('Dashboard', 'ExportJSON', 'ExportCSV', 'ShowTable', 'PushToWUG', 'DashboardAndPush', 'None')]
    [string]$Action = 'Dashboard',

    [switch]$SkipVaultSetup,
    [switch]$SkipTaskRegistration,
    [switch]$RunAsCurrentUser,
    [int]$WaitTimeoutSeconds = 300,
    [switch]$NoCleanup,
    [string]$OutputPath,
    [switch]$OpenDashboard,
    [switch]$OpenLog
)

# ============================================================================
# region  Setup and Validation
# ============================================================================
$ErrorActionPreference = 'Stop'
$scriptDir    = Split-Path $MyInvocation.MyCommand.Path -Parent
$discoveryDir = Join-Path (Split-Path $scriptDir -Parent) 'discovery'
$timestamp    = (Get-Date).ToString('yyyyMMdd_HHmmss')

# Verify running as admin
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "This script requires administrator privileges. Please run from an elevated PowerShell prompt."
    return
}

# Set default targets by provider
if (-not $Target) {
    switch ($Provider) {
        'WindowsAttributes' { $Target = @('localhost') }
        'WindowsDiskIO'     { $Target = @('localhost') }
        'Docker'            { $Target = @('localhost') }
        default {
            Write-Error "Provider '$Provider' requires -Target parameter. Please specify the target host(s)."
            return
        }
    }
}

# Provider-specific parameter mapping
# Some providers use different parameter names for their target
# IsArray indicates whether the target parameter accepts multiple values
$script:ProviderParamMap = @{
    Azure    = @{ TargetParam = 'TenantId';   TargetDesc = 'Azure Tenant ID';       IsArray = $false }
    AWS      = @{ TargetParam = 'Region';     TargetDesc = 'AWS Region(s)';         IsArray = $true }
    GCP      = @{ TargetParam = 'ProjectId';  TargetDesc = 'GCP Project ID(s)';     IsArray = $true }
    OCI      = @{ TargetParam = 'TenancyId';  TargetDesc = 'OCI Tenancy OCID';      IsArray = $false }
    Proxmox  = @{ TargetParam = 'Target';     TargetDesc = 'Proxmox Host(s)';       IsArray = $true }
    HyperV   = @{ TargetParam = 'Target';     TargetDesc = 'Hyper-V Host(s)';       IsArray = $true }
    VMware   = @{ TargetParam = 'Target';     TargetDesc = 'vCenter/ESXi Host';     IsArray = $false }
    Docker   = @{ TargetParam = 'Target';     TargetDesc = 'Docker Host(s)';        IsArray = $true }
    F5       = @{ TargetParam = 'Target';     TargetDesc = 'F5 BIG-IP Host(s)';     IsArray = $true }
    Fortinet = @{ TargetParam = 'Target';     TargetDesc = 'FortiGate Host(s)';     IsArray = $true }
    Nutanix  = @{ TargetParam = 'Target';     TargetDesc = 'Nutanix Prism Host(s)'; IsArray = $true }
    CiscoWLC = @{ TargetParam = 'Target';     TargetDesc = 'Cisco WLC Host(s)';     IsArray = $true }
    CUCM     = @{ TargetParam = 'Target';     TargetDesc = 'CUCM Publisher Host';   IsArray = $true }
    Bigleaf  = @{ TargetParam = 'Target';     TargetDesc = 'Bigleaf Site Label';    IsArray = $false }
    WindowsAttributes = @{ TargetParam = 'Target'; TargetDesc = 'Windows Host(s)';  IsArray = $true }
    WindowsDiskIO = @{ TargetParam = 'Target'; TargetDesc = 'Windows Host(s)';      IsArray = $true }
}

# Get provider-specific parameter info
$providerConfig = $script:ProviderParamMap[$Provider]
if (-not $providerConfig) {
    $providerConfig = @{ TargetParam = 'Target'; TargetDesc = 'Target Host(s)' }
}

# Set output path - MUST be SYSTEM-accessible when using LocalMachine vault
if (-not $OutputPath) {
    if ($RunAsCurrentUser) {
        $OutputPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output'
    } else {
        $OutputPath = Join-Path $env:ProgramData 'WhatsUpGoldPS\Output'
    }
}
if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}
$logDir = Join-Path $OutputPath 'logs'
if (-not (Test-Path $logDir)) {
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}

# Task naming
$taskName   = "E2ETest-$Provider-$timestamp"
$taskFolder = '\WhatsUpGoldPS'

# Load discovery helpers
$helpersPath = Join-Path $discoveryDir 'DiscoveryHelpers.ps1'
if (-not (Test-Path $helpersPath)) {
    Write-Error "DiscoveryHelpers.ps1 not found at '$helpersPath'. Cannot continue."
    return
}
. $helpersPath

Write-Host ''
Write-Host '  ╔═══════════════════════════════════════════════════════════════════╗' -ForegroundColor Cyan
Write-Host '  ║     Scheduled Task E2E Test - System DPAPI Vault                  ║' -ForegroundColor Cyan
Write-Host '  ╠═══════════════════════════════════════════════════════════════════╣' -ForegroundColor Cyan
Write-Host "  ║  Provider   : $($Provider.PadRight(52))║" -ForegroundColor White
Write-Host "  ║  Target     : $((($Target -join ', ').PadRight(52)))║" -ForegroundColor White
Write-Host "  ║  Action     : $($Action.PadRight(52))║" -ForegroundColor White
Write-Host "  ║  Task Name  : $($taskName.PadRight(52))║" -ForegroundColor White
Write-Host "  ║  Output     : $(($OutputPath.Substring(0, [Math]::Min($OutputPath.Length, 52))).PadRight(52))║" -ForegroundColor White
Write-Host "  ║  Run As     : $(if ($RunAsCurrentUser) { 'Current User (DPAPI CurrentUser)' } else { 'SYSTEM (DPAPI LocalMachine)' })$((' ' * (52 - $(if ($RunAsCurrentUser) { 32 } else { 28 }))))║" -ForegroundColor $(if ($RunAsCurrentUser) { 'Yellow' } else { 'Green' })
Write-Host '  ╚═══════════════════════════════════════════════════════════════════╝' -ForegroundColor Cyan
Write-Host ''

# endregion

# ============================================================================
# region  Test Results Tracking
# ============================================================================
$script:TestResults = [System.Collections.Generic.List[PSCustomObject]]::new()
$script:TestStartTime = Get-Date

function Record-TestStep {
    param(
        [string]$Step,
        [string]$Status,  # Pass, Fail, Skip, Info
        [string]$Detail = '',
        [int]$DurationMs = 0
    )
    $color = switch ($Status) {
        'Pass' { 'Green' }
        'Fail' { 'Red' }
        'Skip' { 'Yellow' }
        'Info' { 'Cyan' }
        default { 'White' }
    }
    $icon = switch ($Status) {
        'Pass' { '[OK]' }
        'Fail' { '[X]' }
        'Skip' { '[~]' }
        'Info' { '[i]' }
        default { '[ ]' }
    }
    
    Write-Host "  $icon " -ForegroundColor $color -NoNewline
    Write-Host "$Step" -ForegroundColor White -NoNewline
    if ($Detail) { Write-Host " - $Detail" -ForegroundColor DarkGray }
    else { Write-Host '' }
    
    $script:TestResults.Add([PSCustomObject]@{
        Step       = $Step
        Status     = $Status
        Detail     = $Detail
        DurationMs = $DurationMs
        Timestamp  = (Get-Date).ToString('HH:mm:ss')
    })
}

function Show-TestSummary {
    $passed = @($script:TestResults | Where-Object Status -eq 'Pass').Count
    $failed = @($script:TestResults | Where-Object Status -eq 'Fail').Count
    $skipped = @($script:TestResults | Where-Object Status -eq 'Skip').Count
    $totalMs = ((Get-Date) - $script:TestStartTime).TotalMilliseconds
    
    Write-Host ''
    Write-Host '  ═══════════════════════════════════════════════════════════════════' -ForegroundColor DarkCyan
    Write-Host '  Test Summary' -ForegroundColor Cyan
    Write-Host '  ═══════════════════════════════════════════════════════════════════' -ForegroundColor DarkCyan
    Write-Host "  Passed  : $passed" -ForegroundColor Green
    Write-Host "  Failed  : $failed" -ForegroundColor $(if ($failed -gt 0) { 'Red' } else { 'DarkGray' })
    Write-Host "  Skipped : $skipped" -ForegroundColor $(if ($skipped -gt 0) { 'Yellow' } else { 'DarkGray' })
    Write-Host "  Duration: $([Math]::Round($totalMs / 1000, 1))s" -ForegroundColor White
    Write-Host '  ═══════════════════════════════════════════════════════════════════' -ForegroundColor DarkCyan
    
    if ($failed -eq 0) {
        Write-Host '  ALL TESTS PASSED' -ForegroundColor Green
    } else {
        Write-Host '  SOME TESTS FAILED' -ForegroundColor Red
        $script:TestResults | Where-Object Status -eq 'Fail' | ForEach-Object {
            Write-Host "    - $($_.Step): $($_.Detail)" -ForegroundColor Red
        }
    }
    Write-Host ''
    
    return ($failed -eq 0)
}

function Get-ScheduledTaskLogErrors {
    param([AllowEmptyString()][string]$Content)

    foreach ($line in ($Content -split '\r?\n')) {
        if ($line -match '^\s*Devices failed:\s*0\s*$') { continue }
        if ($line -match '\b(?:FATAL|ERROR|Exception|failed)\b') { $line }
    }
}
# endregion

# ============================================================================
# region  Step 1: System Vault Setup
# ============================================================================
Write-Host ''
Write-Host '  Step 1: Vault Setup' -ForegroundColor Cyan
Write-Host '  -------------------' -ForegroundColor DarkCyan

if ($SkipVaultSetup) {
    Record-TestStep -Step 'Vault Setup' -Status 'Skip' -Detail 'Skipped via -SkipVaultSetup'
}
else {
    $vaultStepStart = Get-Date
    
    try {
        if ($RunAsCurrentUser) {
            # Use CurrentUser vault (default)
            Write-Host '  Using CurrentUser DPAPI vault (task will run as current user)' -ForegroundColor Yellow
            Record-TestStep -Step 'Vault Scope' -Status 'Info' -Detail 'CurrentUser (user profile)'
        }
        else {
            # Switch to LocalMachine vault for SYSTEM access
            Set-DiscoveryVaultScope -Scope LocalMachine
            Record-TestStep -Step 'Vault Scope' -Status 'Pass' -Detail 'LocalMachine (SYSTEM accessible)'
        }
        
        # Verify vault directory exists and is accessible
        $vaultPath = $script:DiscoveryVaultPath
        if (-not (Test-Path $vaultPath)) {
            Initialize-DiscoveryVault
        }
        Record-TestStep -Step 'Vault Directory' -Status 'Pass' -Detail $vaultPath
        
        # Now run the provider setup to populate credentials
        $setupScript = Join-Path $discoveryDir "Setup-$Provider-Discovery.ps1"
        if (-not (Test-Path $setupScript)) {
            throw "Setup script not found: $setupScript"
        }
        
        Write-Host ''
        Write-Host '  Running provider setup to populate vault credentials...' -ForegroundColor Yellow
        Write-Host '  (Answer the prompts to store credentials in the vault)' -ForegroundColor DarkGray
        Write-Host ''
        
        # Run setup with Action=None to just populate the vault without doing discovery
        # Handle single-value vs array parameters
        $targetValue = if ($providerConfig.IsArray) { $Target } else { $Target[0] }
        $setupArgs = @{
            $providerConfig.TargetParam = $targetValue
            Action = 'None'
            OutputPath = $OutputPath
        }
        & $setupScript @setupArgs
        
        $vaultDurationMs = [int]((Get-Date) - $vaultStepStart).TotalMilliseconds
        Record-TestStep -Step 'Vault Credential Setup' -Status 'Pass' -Detail "Credentials saved to vault" -DurationMs $vaultDurationMs
    }
    catch {
        Record-TestStep -Step 'Vault Setup' -Status 'Fail' -Detail $_.Exception.Message
        Write-Error "Vault setup failed: $_"
        Show-TestSummary
        return
    }
}
# endregion

# ============================================================================
# region  Step 2: Create Wrapper CMD File
# ============================================================================
Write-Host ''
Write-Host '  Step 2: Create Wrapper Script' -ForegroundColor Cyan
Write-Host '  ------------------------------' -ForegroundColor DarkCyan

$wrapperStepStart = Get-Date

# Build provider-specific argument string for wrapper scripts
$targetParamName = $providerConfig.TargetParam
# Build target value string for display and for wrapper script
if ($providerConfig.IsArray) {
    $targetQuoted = ($Target | ForEach-Object { "'$_'" }) -join ','
    $targetDisplayValue = $Target -join ', '
} else {
    $targetQuoted = "'$($Target[0])'"
    $targetDisplayValue = $Target[0]
}
$providerArgString = "-$targetParamName $targetQuoted -Action $Action -NonInteractive -OutputPath '$OutputPath'"

# Create a .cmd wrapper that handles directory switching and environment setup
# This pattern makes debugging easier - you can run the .cmd manually to test
$wrapperDir = Join-Path $OutputPath 'wrappers'
if (-not (Test-Path $wrapperDir)) {
    New-Item -ItemType Directory -Path $wrapperDir -Force | Out-Null
}

$wrapperCmdPath = Join-Path $wrapperDir "$taskName.cmd"
$wrapperPs1Path = Join-Path $wrapperDir "$taskName.ps1"

# The CMD wrapper sets up the environment and calls PowerShell
$cmdContent = @"
@echo off
REM ============================================================================
REM  Discovery Scheduled Task Wrapper - $taskName
REM  Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
REM  Provider : $Provider
REM  $($providerConfig.TargetDesc) : $($Target -join ', ')
REM ============================================================================

REM Set working directory to discovery folder
cd /d "$discoveryDir"

REM Set vault scope environment variable
$(if (-not $RunAsCurrentUser) { 'set WUG_VAULT_SCOPE=LocalMachine' } else { 'REM Using CurrentUser vault' })

REM Execute the PowerShell wrapper script
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$wrapperPs1Path"

REM Capture exit code
set EXITCODE=%ERRORLEVEL%

REM Log completion
echo.
echo Exit code: %EXITCODE%
echo Completed: %DATE% %TIME%

exit /b %EXITCODE%
"@

# The PowerShell wrapper does the actual work with full logging
$ps1Content = @"

#Requires -Version 5.1
<#
.SYNOPSIS
    PowerShell wrapper for scheduled discovery task: $taskName
    Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
#>
`$ErrorActionPreference = 'Continue'
`$VerbosePreference = 'Continue'

# ============================================================================
# Logging Setup
# ============================================================================
`$logDir  = '$logDir'
`$logFile = Join-Path `$logDir ('$taskName' + '_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.log')

if (-not (Test-Path `$logDir)) {
    try { New-Item -ItemType Directory -Path `$logDir -Force | Out-Null } catch {}
}

`$transcriptStarted = `$false
try {
    Start-Transcript -Path `$logFile -Force | Out-Null
    `$transcriptStarted = `$true
} catch {
    # Fallback: write initial info to log file
    "[`$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] Start-Transcript FAILED: `$_" | Out-File -FilePath `$logFile -Encoding UTF8 -Force
}

# ============================================================================
# Task Context Information
# ============================================================================
Write-Host ''
Write-Host '═══════════════════════════════════════════════════════════════════════'
Write-Host ' Discovery Scheduled Task Execution'
Write-Host '═══════════════════════════════════════════════════════════════════════'
Write-Host "Task Name   : $taskName"
Write-Host "Provider    : $Provider"
Write-Host "Target      : $($Target -join ', ')"
Write-Host "Action      : $Action"
Write-Host "DateTime    : `$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Write-Host "User        : `$env:USERDOMAIN\`$env:USERNAME"
Write-Host "Machine     : `$env:COMPUTERNAME"
Write-Host "PID         : `$PID"
Write-Host "WorkDir     : `$(Get-Location)"
Write-Host "Vault Scope : `$env:WUG_VAULT_SCOPE"
Write-Host "Log File    : `$logFile"
Write-Host '═══════════════════════════════════════════════════════════════════════'
Write-Host ''

# ============================================================================
# Set Vault Scope
# ============================================================================
$(if (-not $RunAsCurrentUser) { "`$env:WUG_VAULT_SCOPE = 'LocalMachine'" } else { "# Using CurrentUser vault (default)" })

# ============================================================================
# Load Discovery Helpers
# ============================================================================
`$discoveryDir = '$discoveryDir'
`$helpersPath  = Join-Path `$discoveryDir 'DiscoveryHelpers.ps1'

Write-Host "Loading DiscoveryHelpers from: `$helpersPath"
if (-not (Test-Path `$helpersPath)) {
    Write-Error "DiscoveryHelpers.ps1 not found at '`$helpersPath'"
    exit 1
}
. `$helpersPath

# ============================================================================
# Execute Discovery
# ============================================================================
`$exitCode = 0
`$setupScript = Join-Path `$discoveryDir 'Setup-$Provider-Discovery.ps1'

# Target value(s) for this provider
$(if ($providerConfig.IsArray) { "`$targetValue = @($targetQuoted)" } else { "`$targetValue = $targetQuoted" })

# Build splat for provider-specific parameters
`$runArgs = @{
    '$targetParamName' = `$targetValue
    'Action'           = '$Action'
    'NonInteractive'   = `$true
    'OutputPath'       = '$OutputPath'
}

Write-Host ''
Write-Host "Executing: `$setupScript"
Write-Host "Arguments:"
`$runArgs.GetEnumerator() | ForEach-Object { Write-Host "  -`$(`$_.Key) `$(`$_.Value)" }
Write-Host ''

try {
    `$script:discoveryTaskErrorCount = 0
    `$global:LASTEXITCODE = 0
    & `$setupScript @runArgs 2>&1 | ForEach-Object {
        if (`$_ -is [System.Management.Automation.ErrorRecord]) {
            `$script:discoveryTaskErrorCount++
            Write-Error -ErrorRecord `$_ -ErrorAction Continue
        } else { `$_ }
    }
    if (`$LASTEXITCODE) { `$exitCode = `$LASTEXITCODE }
    if (`$script:discoveryTaskErrorCount -gt 0 -and `$exitCode -eq 0) { `$exitCode = 1 }
    
    Write-Host ''
    Write-Host 'Discovery script completed.'
}
catch {
    Write-Host ''
    Write-Host "FATAL ERROR: `$_" -ForegroundColor Red
    Write-Host `$_.ScriptStackTrace
    `$exitCode = 1
}

# ============================================================================
# Completion
# ============================================================================
Write-Host ''
Write-Host '═══════════════════════════════════════════════════════════════════════'
Write-Host "Exit Code : `$exitCode"
Write-Host "Completed : `$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Write-Host '═══════════════════════════════════════════════════════════════════════'

if (`$transcriptStarted) { try { Stop-Transcript } catch {} }

exit `$exitCode
"@

try {
    # Write wrapper files
    $cmdContent | Out-File -FilePath $wrapperCmdPath -Encoding ASCII -Force
    $ps1Content | Out-File -FilePath $wrapperPs1Path -Encoding UTF8 -Force
    
    $wrapperDurationMs = [int]((Get-Date) - $wrapperStepStart).TotalMilliseconds
    Record-TestStep -Step 'Create CMD Wrapper' -Status 'Pass' -Detail $wrapperCmdPath -DurationMs $wrapperDurationMs
    Record-TestStep -Step 'Create PS1 Wrapper' -Status 'Pass' -Detail $wrapperPs1Path
    
    Write-Host ''
    Write-Host '  Wrapper files created:' -ForegroundColor DarkGray
    Write-Host "    CMD: $wrapperCmdPath" -ForegroundColor Gray
    Write-Host "    PS1: $wrapperPs1Path" -ForegroundColor Gray
    Write-Host ''
    Write-Host '  To debug manually, run:' -ForegroundColor DarkGray
    Write-Host "    $wrapperCmdPath" -ForegroundColor Gray
    Write-Host ''
}
catch {
    Record-TestStep -Step 'Create Wrapper Scripts' -Status 'Fail' -Detail $_.Exception.Message
    Write-Error "Failed to create wrapper scripts: $_"
    Show-TestSummary
    return
}
# endregion

# ============================================================================
# region  Step 3: Register Scheduled Task
# ============================================================================
Write-Host ''
Write-Host '  Step 3: Register Scheduled Task' -ForegroundColor Cyan
Write-Host '  --------------------------------' -ForegroundColor DarkCyan

if ($SkipTaskRegistration) {
    Record-TestStep -Step 'Task Registration' -Status 'Skip' -Detail 'Skipped via -SkipTaskRegistration'
}
else {
    $regStepStart = Get-Date
    
    try {
        # Build the encoded command that runs our wrapper
        $fullCommand = @"
`$ErrorActionPreference = 'Continue'
Set-Location '$discoveryDir'
$(if (-not $RunAsCurrentUser) { "`$env:WUG_VAULT_SCOPE = 'LocalMachine'" })
& '$wrapperPs1Path'
exit `$LASTEXITCODE
"@
        
        $encodedBytes   = [System.Text.Encoding]::Unicode.GetBytes($fullCommand)
        $encodedCommand = [Convert]::ToBase64String($encodedBytes)
        $taskArgs       = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encodedCommand"
        
        # Create task action
        $taskAction = New-ScheduledTaskAction `
            -Execute 'powershell.exe' `
            -Argument $taskArgs `
            -WorkingDirectory $discoveryDir
        
        # Create trigger (Once, now + 1 minute for testing)
        $triggerTime = (Get-Date).AddMinutes(1)
        $taskTrigger = New-ScheduledTaskTrigger -Once -At $triggerTime
        
        # Create principal (SYSTEM or current user)
        if ($RunAsCurrentUser) {
            $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            $taskPrincipal = New-ScheduledTaskPrincipal `
                -UserId $currentUser `
                -LogonType S4U `
                -RunLevel Limited
        }
        else {
            $taskPrincipal = New-ScheduledTaskPrincipal `
                -UserId 'SYSTEM' `
                -LogonType ServiceAccount `
                -RunLevel Highest
        }
        
        # Create settings
        $taskSettings = New-ScheduledTaskSettingsSet `
            -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries `
            -StartWhenAvailable `
            -ExecutionTimeLimit (New-TimeSpan -Minutes 30) `
            -MultipleInstances IgnoreNew
        
        # Create the task folder if it doesn't exist
        $scheduler = New-Object -ComObject Schedule.Service
        $scheduler.Connect()
        try {
            $scheduler.GetFolder($taskFolder) | Out-Null
        }
        catch {
            $rootFolder = $scheduler.GetFolder('\')
            $rootFolder.CreateFolder($taskFolder) | Out-Null
            Write-Verbose "Created task folder: $taskFolder"
        }
        
        # Register the task
        Register-ScheduledTask `
            -TaskName $taskName `
            -TaskPath $taskFolder `
            -Action $taskAction `
            -Trigger $taskTrigger `
            -Principal $taskPrincipal `
            -Settings $taskSettings `
            -Force | Out-Null
        
        $regDurationMs = [int]((Get-Date) - $regStepStart).TotalMilliseconds
        Record-TestStep -Step 'Task Registration' -Status 'Pass' -Detail "Registered as $taskFolder\$taskName" -DurationMs $regDurationMs
        
        Write-Host ''
        Write-Host "  Task registered: $taskFolder\$taskName" -ForegroundColor Green
        Write-Host "  Run as: $(if ($RunAsCurrentUser) { $currentUser } else { 'SYSTEM' })" -ForegroundColor White
        Write-Host "  Trigger: $($triggerTime.ToString('HH:mm:ss'))" -ForegroundColor White
        Write-Host ''
    }
    catch {
        Record-TestStep -Step 'Task Registration' -Status 'Fail' -Detail $_.Exception.Message
        Write-Error "Task registration failed: $_"
        Show-TestSummary
        return
    }
}
# endregion

# ============================================================================
# region  Step 4: Execute Task and Wait
# ============================================================================
Write-Host ''
Write-Host '  Step 4: Execute Task' -ForegroundColor Cyan
Write-Host '  --------------------' -ForegroundColor DarkCyan

$execStepStart = Get-Date

try {
    # Start the task immediately (don't wait for trigger)
    Write-Host '  Starting task...' -ForegroundColor Yellow
    Start-ScheduledTask -TaskName $taskName -TaskPath "$taskFolder\"
    
    Record-TestStep -Step 'Task Start' -Status 'Pass' -Detail 'Task started'
    
    # Wait for completion with timeout
    Write-Host "  Waiting for task completion (timeout: ${WaitTimeoutSeconds}s)..." -ForegroundColor Yellow
    $waitStart = Get-Date
    $completed = $false
    $lastState = ''
    
    while (-not $completed -and ((Get-Date) - $waitStart).TotalSeconds -lt $WaitTimeoutSeconds) {
        Start-Sleep -Seconds 2
        $taskInfo = Get-ScheduledTask -TaskName $taskName -TaskPath "$taskFolder\" -ErrorAction SilentlyContinue
        
        if ($taskInfo.State -ne $lastState) {
            Write-Host "    State: $($taskInfo.State)" -ForegroundColor DarkGray
            $lastState = $taskInfo.State
        }
        
        if ($taskInfo.State -eq 'Ready') {
            $completed = $true
        }
    }
    
    $execDurationMs = [int]((Get-Date) - $execStepStart).TotalMilliseconds
    
    if ($completed) {
        # Get the last run result
        $taskRunInfo = Get-ScheduledTaskInfo -TaskName $taskName -TaskPath "$taskFolder\"
        $lastRunResult = $taskRunInfo.LastRunTime
        $lastTaskResult = $taskRunInfo.LastTaskResult
        
        if ($lastTaskResult -eq 0) {
            Record-TestStep -Step 'Task Execution' -Status 'Pass' -Detail "Completed at $($lastRunResult.ToString('HH:mm:ss'))" -DurationMs $execDurationMs
        }
        else {
            Record-TestStep -Step 'Task Execution' -Status 'Fail' -Detail "Exit code: $lastTaskResult" -DurationMs $execDurationMs
        }
    }
    else {
        Record-TestStep -Step 'Task Execution' -Status 'Fail' -Detail "Timeout after ${WaitTimeoutSeconds}s" -DurationMs $execDurationMs
    }
}
catch {
    Record-TestStep -Step 'Task Execution' -Status 'Fail' -Detail $_.Exception.Message
}
# endregion

# ============================================================================
# region  Step 5: Verify Output
# ============================================================================
Write-Host ''
Write-Host '  Step 5: Verify Output' -ForegroundColor Cyan
Write-Host '  ---------------------' -ForegroundColor DarkCyan

$verifyStepStart = Get-Date

# Check for log file
$logFiles = @(Get-ChildItem -Path $logDir -Filter "$taskName*.log" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
if ($logFiles.Count -gt 0) {
    $latestLog = $logFiles[0]
    Record-TestStep -Step 'Log File Created' -Status 'Pass' -Detail $latestLog.Name
    
    # Check log content for errors
    try {
        $logContent = Get-Content -LiteralPath $latestLog.FullName -Raw -ErrorAction Stop
        $logErrors = @(Get-ScheduledTaskLogErrors -Content $logContent)
        if ($logErrors.Count -gt 0) {
            Record-TestStep -Step 'Log Content Check' -Status 'Fail' -Detail 'Errors found in log'
            Write-Host ''
            Write-Host '  Log errors detected:' -ForegroundColor Red
            $logErrors | ForEach-Object {
                Write-Host "    $_" -ForegroundColor Red
            }
        }
        elseif ($logContent -match 'completed|success|Exit Code\s*:\s*0') {
            Record-TestStep -Step 'Log Content Check' -Status 'Pass' -Detail 'No errors, success indicators found'
        }
        else {
            Record-TestStep -Step 'Log Content Check' -Status 'Info' -Detail 'No clear success/failure indicators'
        }
    }
    catch {
        Record-TestStep -Step 'Log Content Check' -Status 'Fail' -Detail "Unable to read log: $($_.Exception.Message)"
    }
}
else {
    Record-TestStep -Step 'Log File Created' -Status 'Fail' -Detail 'No log file found'
}

# Check for output files based on action
$outputFiles = @()
switch ($Action) {
    'Dashboard' {
        # Search recursively — CiscoWLC puts dashboards in OutputPath\summary\dashboards\
        $dashboardFiles = @(Get-ChildItem -Path $OutputPath -Recurse -Include '*Dashboard*.html','wireless-dashboard-*.html' -ErrorAction SilentlyContinue | 
            Where-Object { $_.LastWriteTime -gt $script:TestStartTime } |
            Sort-Object LastWriteTime -Descending)
        if ($dashboardFiles.Count -gt 0) {
            $outputFiles += $dashboardFiles[0]
            Record-TestStep -Step 'Dashboard Output' -Status 'Pass' -Detail $dashboardFiles[0].Name
        }
        else {
            # Check if dashboard exists but predates test start (timing issue)
            $anyDash = @(Get-ChildItem -Path $OutputPath -Recurse -Include '*Dashboard*.html','wireless-dashboard-*.html' -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending)
            $detail = if ($anyDash.Count -gt 0) {
                "Dashboard exists but predates test start: $($anyDash[0].Name) ($($anyDash[0].LastWriteTime.ToString('HH:mm:ss')))"
            } else {
                'No dashboard HTML found in output path or subdirectories'
            }
            Record-TestStep -Step 'Dashboard Output' -Status 'Fail' -Detail $detail
        }
    }
    'ExportJSON' {
        $jsonFiles = @(Get-ChildItem -Path $OutputPath -Filter '*.json' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -gt $script:TestStartTime } |
            Sort-Object LastWriteTime -Descending)
        if ($jsonFiles.Count -gt 0) {
            $outputFiles += $jsonFiles[0]
            Record-TestStep -Step 'JSON Output' -Status 'Pass' -Detail $jsonFiles[0].Name
        }
        else {
            Record-TestStep -Step 'JSON Output' -Status 'Fail' -Detail 'No JSON file found'
        }
    }
    'ExportCSV' {
        $csvFiles = @(Get-ChildItem -Path $OutputPath -Filter '*.csv' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -gt $script:TestStartTime } |
            Sort-Object LastWriteTime -Descending)
        if ($csvFiles.Count -gt 0) {
            $outputFiles += $csvFiles[0]
            Record-TestStep -Step 'CSV Output' -Status 'Pass' -Detail $csvFiles[0].Name
        }
        else {
            Record-TestStep -Step 'CSV Output' -Status 'Fail' -Detail 'No CSV file found'
        }
    }
    default {
        Record-TestStep -Step 'Output Files' -Status 'Info' -Detail "Action '$Action' may not produce output files"
    }
}

$verifyDurationMs = [int]((Get-Date) - $verifyStepStart).TotalMilliseconds
# endregion

# ============================================================================
# region  Step 6: Cleanup (optional)
# ============================================================================
Write-Host ''
Write-Host '  Step 6: Cleanup' -ForegroundColor Cyan
Write-Host '  ---------------' -ForegroundColor DarkCyan

if ($NoCleanup) {
    Record-TestStep -Step 'Cleanup' -Status 'Skip' -Detail 'Skipped via -NoCleanup'
    Write-Host ''
    Write-Host '  Task retained for future runs:' -ForegroundColor Yellow
    Write-Host "    Start-ScheduledTask -TaskName '$taskName' -TaskPath '$taskFolder\'" -ForegroundColor Gray
    Write-Host "    Get-ScheduledTaskInfo -TaskName '$taskName' -TaskPath '$taskFolder\'" -ForegroundColor Gray
    Write-Host ''
}
else {
    try {
        Unregister-ScheduledTask -TaskName $taskName -TaskPath "$taskFolder\" -Confirm:$false -ErrorAction Stop
        Record-TestStep -Step 'Task Removal' -Status 'Pass' -Detail 'Task unregistered'
    }
    catch {
        Record-TestStep -Step 'Task Removal' -Status 'Fail' -Detail $_.Exception.Message
    }
}
# endregion

# ============================================================================
# region  Results and Open Files
# ============================================================================
$allPassed = Show-TestSummary

# Open dashboard if requested
if ($OpenDashboard -and $outputFiles.Count -gt 0) {
    $dashFile = $outputFiles | Where-Object { $_.Name -match '\.html$' } | Select-Object -First 1
    if ($dashFile) {
        Write-Host "  Opening dashboard: $($dashFile.FullName)" -ForegroundColor Cyan
        Start-Process $dashFile.FullName
    }
}

# Open log if requested
if ($OpenLog -and $logFiles.Count -gt 0) {
    Write-Host "  Opening log: $($logFiles[0].FullName)" -ForegroundColor Cyan
    Start-Process 'notepad.exe' -ArgumentList $logFiles[0].FullName
}

# Output file locations for easy access
Write-Host ''
Write-Host '  Output Locations:' -ForegroundColor Cyan
Write-Host "    Logs      : $logDir" -ForegroundColor White
Write-Host "    Output    : $OutputPath" -ForegroundColor White
Write-Host "    Wrappers  : $wrapperDir" -ForegroundColor White
Write-Host ''

if ($logFiles.Count -gt 0) {
    Write-Host '  View latest log:' -ForegroundColor DarkGray
    Write-Host "    Get-Content '$($logFiles[0].FullName)' | more" -ForegroundColor Gray
    Write-Host ''
}

# Return success/failure
if (-not $allPassed) { throw 'Scheduled task E2E test reported failures.' }
return $allPassed
# endregion

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDa7fu5h6Wl+1ES
# HXCaCcoezDcqX4Fkjc42HxuHHBXLs6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
# 5+/bUOIIQBhaMA0GCSqGSIb3DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQK
# EwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNV
# BAMTG0RpZ2lDZXJ0IEFzc3VyZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBa
# Fw0zMTExMDkyMzU5NTlaMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2Vy
# dCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lD
# ZXJ0IFRydXN0ZWQgUm9vdCBHNDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoC
# ggIBAL/mkHNo3rvkXUo8MCIwaTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3E
# MB/zG6Q4FutWxpdtHauyefLKEdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKy
# unWZanMylNEQRBAu34LzB4TmdDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsF
# xl7sWxq868nPzaw0QF+xembud8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU1
# 5zHL2pNe3I6PgNq2kZhAkHnDeMe2scS1ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJB
# MtfbBHMqbpEBfCFM1LyuGwN1XXhm2ToxRJozQL8I11pJpMLmqaBn3aQnvKFPObUR
# WBf3JFxGj2T3wWmIdph2PVldQnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6
# nj3cAORFJYm2mkQZK37AlLTSYW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxB
# YKqxYxhElRp2Yn72gLD76GSmM9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5S
# UUd0viastkF13nqsX40/ybzTQRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+x
# q4aLT8LWRV+dIPyhHsXAj6KxfgommfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIB
# NjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTs1+OC0nFdZEzfLmc/57qYrhwP
# TzAfBgNVHSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8EBAMC
# AYYweQYIKwYBBQUHAQEEbTBrMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdp
# Y2VydC5jb20wQwYIKwYBBQUHMAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNv
# bS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0
# aHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENB
# LmNybDARBgNVHSAECjAIMAYGBFUdIAAwDQYJKoZIhvcNAQEMBQADggEBAHCgv0Nc
# Vec4X6CjdBs9thbX979XB72arKGHLOyFXqkauyL4hxppVCLtpIh3bb0aFPQTSnov
# Lbc47/T/gLn4offyct4kvFIDyE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65Zy
# oUi0mcudT6cGAxN3J0TU53/oWajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFW
# juyk1T3osdz9HNj0d1pcVIxv76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPF
# mCLBsln1VWvPJ6tsds5vIy30fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9z
# twGpn1eqXijiuZQwggYaMIIEAqADAgECAhBiHW0MUgGeO5B5FSCJIRwKMA0GCSqG
# SIb3DQEBDAUAMFYxCzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0
# ZWQxLTArBgNVBAMTJFNlY3RpZ28gUHVibGljIENvZGUgU2lnbmluZyBSb290IFI0
# NjAeFw0yMTAzMjIwMDAwMDBaFw0zNjAzMjEyMzU5NTlaMFQxCzAJBgNVBAYTAkdC
# MRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxKzApBgNVBAMTIlNlY3RpZ28gUHVi
# bGljIENvZGUgU2lnbmluZyBDQSBSMzYwggGiMA0GCSqGSIb3DQEBAQUAA4IBjwAw
# ggGKAoIBgQCbK51T+jU/jmAGQ2rAz/V/9shTUxjIztNsfvxYB5UXeWUzCxEeAEZG
# bEN4QMgCsJLZUKhWThj/yPqy0iSZhXkZ6Pg2A2NVDgFigOMYzB2OKhdqfWGVoYW3
# haT29PSTahYkwmMv0b/83nbeECbiMXhSOtbam+/36F09fy1tsB8je/RV0mIk8XL/
# tfCK6cPuYHE215wzrK0h1SWHTxPbPuYkRdkP05ZwmRmTnAO5/arnY83jeNzhP06S
# hdnRqtZlV59+8yv+KIhE5ILMqgOZYAENHNX9SJDm+qxp4VqpB3MV/h53yl41aHU5
# pledi9lCBbH9JeIkNFICiVHNkRmq4TpxtwfvjsUedyz8rNyfQJy/aOs5b4s+ac7I
# H60B+Ja7TVM+EKv1WuTGwcLmoU3FpOFMbmPj8pz44MPZ1f9+YEQIQty/NQd/2yGg
# W+ufflcZ/ZE9o1M7a5Jnqf2i2/uMSWymR8r2oQBMdlyh2n5HirY4jKnFH/9gRvd+
# QOfdRrJZb1sCAwEAAaOCAWQwggFgMB8GA1UdIwQYMBaAFDLrkpr/NZZILyhAQnAg
# NpFcF4XmMB0GA1UdDgQWBBQPKssghyi47G9IritUpimqF6TNDDAOBgNVHQ8BAf8E
# BAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADATBgNVHSUEDDAKBggrBgEFBQcDAzAb
# BgNVHSAEFDASMAYGBFUdIAAwCAYGZ4EMAQQBMEsGA1UdHwREMEIwQKA+oDyGOmh0
# dHA6Ly9jcmwuc2VjdGlnby5jb20vU2VjdGlnb1B1YmxpY0NvZGVTaWduaW5nUm9v
# dFI0Ni5jcmwwewYIKwYBBQUHAQEEbzBtMEYGCCsGAQUFBzAChjpodHRwOi8vY3J0
# LnNlY3RpZ28uY29tL1NlY3RpZ29QdWJsaWNDb2RlU2lnbmluZ1Jvb3RSNDYucDdj
# MCMGCCsGAQUFBzABhhdodHRwOi8vb2NzcC5zZWN0aWdvLmNvbTANBgkqhkiG9w0B
# AQwFAAOCAgEABv+C4XdjNm57oRUgmxP/BP6YdURhw1aVcdGRP4Wh60BAscjW4HL9
# hcpkOTz5jUug2oeunbYAowbFC2AKK+cMcXIBD0ZdOaWTsyNyBBsMLHqafvIhrCym
# laS98+QpoBCyKppP0OcxYEdU0hpsaqBBIZOtBajjcw5+w/KeFvPYfLF/ldYpmlG+
# vd0xqlqd099iChnyIMvY5HexjO2AmtsbpVn0OhNcWbWDRF/3sBp6fWXhz7DcML4i
# TAWS+MVXeNLj1lJziVKEoroGs9Mlizg0bUMbOalOhOfCipnx8CaLZeVme5yELg09
# Jlo8BMe80jO37PU8ejfkP9/uPak7VLwELKxAMcJszkyeiaerlphwoKx1uHRzNyE6
# bxuSKcutisqmKL5OTunAvtONEoteSiabkPVSZ2z76mKnzAfZxCl/3dq3dUNw4rg3
# sTCggkHSRqTqlLMS7gjrhTqBmzu1L90Y1KWN/Y5JKdGvspbOrTfOXyXvmPL6E52z
# 1NZJ6ctuMFBQZH3pwWvqURR8AgQdULUvrxjUYbHHj95Ejza63zdrEcxWLDX6xWls
# /GDnVNueKjWUH3fTv1Y8Wdho698YADR7TNx8X8z2Bev6SivBBOHY+uqiirZtg0y9
# ShQoPzmCcn63Syatatvx157YK9hlcPmVoa1oDE5/L9Uo2bC5a4CH2RwwggY+MIIE
# pqADAgECAhAHnODk0RR/hc05c892LTfrMA0GCSqGSIb3DQEBDAUAMFQxCzAJBgNV
# BAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxKzApBgNVBAMTIlNlY3Rp
# Z28gUHVibGljIENvZGUgU2lnbmluZyBDQSBSMzYwHhcNMjYwMjA5MDAwMDAwWhcN
# MjkwNDIxMjM1OTU5WjBVMQswCQYDVQQGEwJVUzEUMBIGA1UECAwLQ29ubmVjdGlj
# dXQxFzAVBgNVBAoMDkphc29uIEFsYmVyaW5vMRcwFQYDVQQDDA5KYXNvbiBBbGJl
# cmlubzCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAPN6aN4B1yYWkI5b
# 5TBj3I0VV/peETrHb6EY4BHGxt8Ap+eT+WpEpJyEtRYPxEmNJL3A38Bkg7mwzPE3
# /1NK570ZBCuBjSAn4mSDIgIuXZnvyBO9W1OQs5d67MlJLUAEufl18tOr3ST1DeO9
# gSjQSAE5Nql0QDxPnm93OZBon+Fz3CmE+z3MwAe2h4KdtRAnCqwM+/V7iBdbw+JO
# xolpx+7RVjGyProTENIG3pe/hKvPb501lf8uBAADLdjZr5ip8vIWbf857Yw1Bu10
# nVI7HW3eE8Cl5//d1ribHlzTzQLfttW+k+DaFsKZBBL56l4YAlIVRsrOiE1kdHYY
# x6IGrEA809R7+TZA9DzGqyFiv9qmJAbL4fDwetDeyIq+Oztz1LvEdy8Rcd0JBY+J
# 4S0eDEFIA3X0N8VcLeAwabKb9AjulKXwUeqCJLvN79CJ90UTZb2+I+tamj0dn+IK
# MEsJ4v4Ggx72sxFr9+6XziodtTg5Luf2xd6+PhhamOxF2px9LObhBLLEMyRsCHZI
# zVZOFKu9BpHQH7ufGB+Sa80Tli0/6LEyn9+bMYWi2ttn6lLOPThXMiQaooRUq6q2
# u3+F4SaPlxVFLI7OJVMhar6nW6joBvELTJPmANSMjDSRFDfHRCdGbZsL/keELJNy
# +jZctF6VvxQEjFM8/bazu6qYhrA7AgMBAAGjggGJMIIBhTAfBgNVHSMEGDAWgBQP
# Kssghyi47G9IritUpimqF6TNDDAdBgNVHQ4EFgQU6YF0o0D5AVhKHbVocr8GaSIB
# ibAwDgYDVR0PAQH/BAQDAgeAMAwGA1UdEwEB/wQCMAAwEwYDVR0lBAwwCgYIKwYB
# BQUHAwMwSgYDVR0gBEMwQTA1BgwrBgEEAbIxAQIBAwIwJTAjBggrBgEFBQcCARYX
# aHR0cHM6Ly9zZWN0aWdvLmNvbS9DUFMwCAYGZ4EMAQQBMEkGA1UdHwRCMEAwPqA8
# oDqGOGh0dHA6Ly9jcmwuc2VjdGlnby5jb20vU2VjdGlnb1B1YmxpY0NvZGVTaWdu
# aW5nQ0FSMzYuY3JsMHkGCCsGAQUFBwEBBG0wazBEBggrBgEFBQcwAoY4aHR0cDov
# L2NydC5zZWN0aWdvLmNvbS9TZWN0aWdvUHVibGljQ29kZVNpZ25pbmdDQVIzNi5j
# cnQwIwYIKwYBBQUHMAGGF2h0dHA6Ly9vY3NwLnNlY3RpZ28uY29tMA0GCSqGSIb3
# DQEBDAUAA4IBgQAEIsm4xnOd/tZMVrKwi3doAXvCwOA/RYQnFJD7R/bSQRu3wXEK
# 4o9SIefye18B/q4fhBkhNAJuEvTQAGfqbbpxow03J5PrDTp1WPCWbXKX8Oz9vGWJ
# FyJxRGftkdzZ57JE00synEMS8XCwLO9P32MyR9Z9URrpiLPJ9rQjfHMb1BUdvaNa
# yomm7aWLAnD+X7jm6o8sNT5An1cwEAob7obWDM6sX93wphwJNBJAstH9Ozs6LwIS
# OX6sKS7CKm9N3Kp8hOUue0ZHAtZdFl6o5u12wy+zzieGEI50fKnN77FfNKFOWKlS
# 6OJwlArcbFegB5K89LcE5iNSmaM3VMB2ADV1FEcjGSHw4lTg1Wx+WMAMdl/7nbvf
# FxJ9uu5tNiT54B0s+lZO/HztwXYQUczdsFon3pjsNrsk9ZlalBi5SHkIu+F6g7tW
# iEv3rtVApmJRnLkUr2Xq2a4nbslUCt4jKs5UX4V1nSX8OM++AXoyVGO+iTj7z+pl
# 6XE9Gw/Td6WKKKswgga0MIIEnKADAgECAhANx6xXBf8hmS5AQyIMOkmGMA0GCSqG
# SIb3DQEBCwUAMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMx
# GTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lDZXJ0IFRy
# dXN0ZWQgUm9vdCBHNDAeFw0yNTA1MDcwMDAwMDBaFw0zODAxMTQyMzU5NTlaMGkx
# CzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4
# RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYg
# MjAyNSBDQTEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC0eDHTCphB
# cr48RsAcrHXbo0ZodLRRF51NrY0NlLWZloMsVO1DahGPNRcybEKq+RuwOnPhof6p
# vF4uGjwjqNjfEvUi6wuim5bap+0lgloM2zX4kftn5B1IpYzTqpyFQ/4Bt0mAxAHe
# HYNnQxqXmRinvuNgxVBdJkf77S2uPoCj7GH8BLuxBG5AvftBdsOECS1UkxBvMgEd
# gkFiDNYiOTx4OtiFcMSkqTtF2hfQz3zQSku2Ws3IfDReb6e3mmdglTcaarps0wjU
# jsZvkgFkriK9tUKJm/s80FiocSk1VYLZlDwFt+cVFBURJg6zMUjZa/zbCclF83bR
# VFLeGkuAhHiGPMvSGmhgaTzVyhYn4p0+8y9oHRaQT/aofEnS5xLrfxnGpTXiUOeS
# LsJygoLPp66bkDX1ZlAeSpQl92QOMeRxykvq6gbylsXQskBBBnGy3tW/AMOMCZIV
# NSaz7BX8VtYGqLt9MmeOreGPRdtBx3yGOP+rx3rKWDEJlIqLXvJWnY0v5ydPpOjL
# 6s36czwzsucuoKs7Yk/ehb//Wx+5kMqIMRvUBDx6z1ev+7psNOdgJMoiwOrUG2Zd
# SoQbU2rMkpLiQ6bGRinZbI4OLu9BMIFm1UUl9VnePs6BaaeEWvjJSjNm2qA+sdFU
# eEY0qVjPKOWug/G6X5uAiynM7Bu2ayBjUwIDAQABo4IBXTCCAVkwEgYDVR0TAQH/
# BAgwBgEB/wIBADAdBgNVHQ4EFgQU729TSunkBnx6yuKQVvYv1Ensy04wHwYDVR0j
# BBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4cD08wDgYDVR0PAQH/BAQDAgGGMBMGA1Ud
# JQQMMAoGCCsGAQUFBwMIMHcGCCsGAQUFBwEBBGswaTAkBggrBgEFBQcwAYYYaHR0
# cDovL29jc3AuZGlnaWNlcnQuY29tMEEGCCsGAQUFBzAChjVodHRwOi8vY2FjZXJ0
# cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNydDBDBgNVHR8E
# PDA6MDigNqA0hjJodHRwOi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVz
# dGVkUm9vdEc0LmNybDAgBgNVHSAEGTAXMAgGBmeBDAEEAjALBglghkgBhv1sBwEw
# DQYJKoZIhvcNAQELBQADggIBABfO+xaAHP4HPRF2cTC9vgvItTSmf83Qh8WIGjB/
# T8ObXAZz8OjuhUxjaaFdleMM0lBryPTQM2qEJPe36zwbSI/mS83afsl3YTj+IQhQ
# E7jU/kXjjytJgnn0hvrV6hqWGd3rLAUt6vJy9lMDPjTLxLgXf9r5nWMQwr8Myb9r
# EVKChHyfpzee5kH0F8HABBgr0UdqirZ7bowe9Vj2AIMD8liyrukZ2iA/wdG2th9y
# 1IsA0QF8dTXqvcnTmpfeQh35k5zOCPmSNq1UH410ANVko43+Cdmu4y81hjajV/gx
# dEkMx1NKU4uHQcKfZxAvBAKqMVuqte69M9J6A47OvgRaPs+2ykgcGV00TYr2Lr3t
# y9qIijanrUR3anzEwlvzZiiyfTPjLbnFRsjsYg39OlV8cipDoq7+qNNjqFzeGxcy
# tL5TTLL4ZaoBdqbhOhZ3ZRDUphPvSRmMThi0vw9vODRzW6AxnJll38F0cuJG7uEB
# YTptMSbhdhGQDpOXgpIUsWTjd6xpR6oaQf/DJbg3s6KCLPAlZ66RzIg9sC+NJpud
# /v4+7RWsWCiKi9EOLLHfMR2ZyJ/+xhCx9yHbxtl5TPau1j/1MIDpMPx0LckTetiS
# uEtQvLsNz3Qbp7wGWqbIiOWCnb5WqxL3/BAPvIXKUjPSxyZsq8WhbaM2tszWkPZP
# ubdcMIIG7TCCBNWgAwIBAgIQCE/cM09+RU7bww+P+ZIYNTANBgkqhkiG9w0BAQsF
# ADBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNV
# BAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hB
# MjU2IDIwMjUgQ0ExMB4XDTI2MDgwNTAwMDAwMFoXDTM3MTEwNDIzNTk1OVowYzEL
# MAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMTswOQYDVQQDEzJE
# aWdpQ2VydCBTSEEyNTYgUlNBNDA5NiBUaW1lc3RhbXAgUmVzcG9uZGVyIDIwMjYg
# MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALZ7pvLJ/s1K+NSbTGWz
# /TjGMPh8CQ6RucZCLv5anHzWJjF/NWJrFIhy24fcpKXlgRiky4WAawDfU3YP0BMx
# t9l3Dm5oCG5Z69AqEN1kgHg2epx+l+lZBcmJCcN0ASURML5uFIS80sZsDwO3BSkU
# xDjLJhBI+qiZP3aixAC/qEGLjsBNlLol9VZ7pfGEXiMlneJIC5/YKuizVzNFKZZE
# eoy/0B8Zm+nzKBgSWG52lCO1w+nCg6XpCtklTJXeIg283hw7TmmsZXR+SMbjbrEO
# vZ3fP2VxIgeR28Y90ZStd3F9VuA5RVynb/whITPAo9b75Zr4Ta6Mj3URm26QZYMn
# /FnbuTegcoRcFEZ9FOqM5T6MTdtr/n74lIT/ug0eeOzmZ6QTFg33otX+bFRsIolv
# ykE1jive4PuESaT8zzVeFWDAMDtozNgLctkGD1ZjkEyZtJrLl5ya0m5doH/ScpaZ
# CZVl6pNUOCybMc/kxC6EAmSJY24L0yYKD1Nkddsnb/ItVKi/2nXpQNMu1PT5prW8
# 3vV8d67WowuUs0HdY4H8AMLGvdL/WHEj3ZnqMqAQQP9u3Ai9t+5eQ02GDwy0ODjd
# zi0xlp70W+ow63/0++YDEX1M0iwgUHwbrJvfpklkZQvw3+kv3vUPItdwroczk9ic
# flf55W1zOEKAcJVAIXpcMCU9AgMBAAGjggGVMIIBkTAMBgNVHRMBAf8EAjAAMB0G
# A1UdDgQWBBQUyWOKMC7USvtulPPm40B+9ezN4jAfBgNVHSMEGDAWgBTvb1NK6eQG
# fHrK4pBW9i/USezLTjAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYB
# BQUHAwgwgZUGCCsGAQUFBwEBBIGIMIGFMCQGCCsGAQUFBzABhhhodHRwOi8vb2Nz
# cC5kaWdpY2VydC5jb20wXQYIKwYBBQUHMAKGUWh0dHA6Ly9jYWNlcnRzLmRpZ2lj
# ZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNFRpbWVTdGFtcGluZ1JTQTQwOTZTSEEy
# NTYyMDI1Q0ExLmNydDBfBgNVHR8EWDBWMFSgUqBQhk5odHRwOi8vY3JsMy5kaWdp
# Y2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRUaW1lU3RhbXBpbmdSU0E0MDk2U0hB
# MjU2MjAyNUNBMS5jcmwwIAYDVR0gBBkwFzAIBgZngQwBBAIwCwYJYIZIAYb9bAcB
# MA0GCSqGSIb3DQEBCwUAA4ICAQCNxTphHp1SCt+ZrAmAfn0oQLFr0mLywSLaDXQI
# ENoyKqxrFbJblzCVP/pkXmwXOdrOpWygLzlT12os5ipDCy35RBCg2UMeApEtrfGh
# z45F4Wt4WGdNdIbRWt3YTYJmpR+b7lr4d7Uwn+H600u4D7RnOGf8Wj4UNgAdZkfH
# hHv1mx9EVh71SJelcEN/oORSjXzdjfw1iZH9d8Nh/thn6hH23d+VsPAr6GAYyzSA
# 02nXD1nYLI7Ijmiv+xLCiYC41DSFYL3GhTiy0PxpawPtGRyaBVGzq+UiTfM8pD7K
# VyF5aQyWP4KhVGUUTnmm/RlYJoW3TiXA/+t0YcT2oRVBm3JETjajHug2AL+v5jht
# KVnd3D0rbHXEu27o+Q8p4sEWPMqKDB+qbceb6T/6WcwTwXmQ9lOCLLYcsQeSWmvK
# qzpAec9etE14jOQAzLKWdE3w/TCaKtLRaRT7LCkRYVnhA2D73FLje1O5b3HR5eHs
# 0NzU/+xX7NbEdcofy0W3Wdwd1XOqtlpg/JgwtKfZM5dqO94lbUveOiJBI+xZEbGR
# sMNbXmMREUTgu+Oca7Y73MPWcslIx2VhkSKSXjDbD6rgg39H5Mh7QfieAIjWagkJ
# Nt68Yfim6cjEzVSiLSeZfdkr5dtFPTW6jATlWJdYeeDRGCyatf8R1hSjzSvdN8yW
# QPT9gzGCBkQwggZAAgEBMGgwVDELMAkGA1UEBhMCR0IxGDAWBgNVBAoTD1NlY3Rp
# Z28gTGltaXRlZDErMCkGA1UEAxMiU2VjdGlnbyBQdWJsaWMgQ29kZSBTaWduaW5n
# IENBIFIzNgIQB5zg5NEUf4XNOXPPdi036zANBglghkgBZQMEAgEFAKCBhDAYBgor
# BgEEAYI3AgEMMQowCKACgAChAoAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEE
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCA+
# kovDAqvsAO8ZPR99hLYLCHpxWTqqbtDkn25fl8EyHTANBgkqhkiG9w0BAQEFAASC
# AgCbsv8DF5sqQ8ZGlXhIiR7aS6Qw34TejiGjtbfkMiHsTDZ15gUgJe5j1aLAEqMH
# vS48b0/K2hGJ6Dz0WCoJAkaU4xNKE1rRNCquNFOFk+Zq/RrsJfo85ml+aoQQTYmQ
# PugOCa9Vc3kaG1bB89qw68Y16qR3UpFW7FWKW4He9OZdfrOGVsUaWL6uIrthPKso
# ZLWEdpvhB+ujXtCftiCceJOpPAnknOs99S9RVJu/5IhY26cQ37djsngxL5oeNH8i
# bNPX3YA0ZgKC/Go35/3/mWLWflCL9Bc9axU2hReYBzM348TRHTkV7ahxgqrW6nq3
# 0LY9PitApiSvpLhh7BZ0B911J5NIOM9Nlx+9o4VJV7oAp9voUIo1YcTVxYhsbAFm
# LuwymIV0TTKaIfJXNutWc+icJTgiV1ajuae0CKF7nzwuRgt1quEajDB+SwGN/wXp
# iap6P7cstSgoNG5fXsJhSPcdg9PnlQbAqRDc1P9GyIF8NqteoMoPwiqEl3+FCQBu
# FPCvQ+QnrlgYtjsdxgnxihM5HDjnhRI2H7DMX/dNRkoV5IJG5IBmHmJfp+j3Emi0
# 1eWukosnEhQVCzgGUxYNQWA7YuVbLHzZ1foucWoFK2DpdgGa2TZT4rppNVaDsoTT
# 5Yd2uU343xnNj7Hwx3mtlu5P+PXDHvoQ9aszOPtMt/rUFKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjkxMzQyNDhaMC8GCSqGSIb3DQEJBDEiBCATzAvnPXK6
# CL0z3UHMFasviXi7qVC6yzZ1oUNoVCgYMzANBgkqhkiG9w0BAQEFAASCAgBI8d5z
# Dwa5mdNFiG/lQ6iHVrIfnhqc8nlUJp3UCc6JfZZIXvwrVDhpm0K2rkxi3he2aCk6
# 2cCySM+gYonhyRguW2P94XHKKc31lRXg7YUGvDvQ+zfeWx9REZOuG9tUMNzVpads
# sFlYGq4EeZHvhIN509osR7Q4bRj9ah93Hz3saG8jKoxBtGuGzYydEE3bRG5S+6YB
# 4oyobRxfkstdLzxVwCZgGNtJfPhSan19pKM61InjpIOcFAoJHaB/lNbpSGgtvJE8
# pjBK9i83Jpdtxl62ZpxfUxKMkaEnIbf9m1zZlhxKRNlDRp1ohP1FTTq3a+m7zGJ7
# PC99ZIN7+Di0gxsJb0yJusY/45pMcSMqmi33aFww/2odepO3t6mhOsWqAToJEM52
# OOvz5Py5ZNUuCBfZVtOYSdz3bN1GE8A/ZeQ1VrVZJTXUmNYwb34DxeaqQZX4DVKl
# kcpkZ2ku30KbvwkX6utiCZ3KA00/3X54BuT6ZLiNxXs6RRjYe5petaIRqmZVZ8/A
# 6mjkwxJLwHO01PMyIFOahfpOS0G3TDX5iwze69qh6V4/JSWnxbpuQpx6MlM+CaDY
# KvzxIj6b3m+MJuylaOs/8opoWBBq/nqCCCTabLIGWJ5fOBuCYCYynOo0gwwmabzV
# BygIaulYm4hPE2F79waiELfWHCRC6AOt6WQHbA==
# SIG # End signature block
