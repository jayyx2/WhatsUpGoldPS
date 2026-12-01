<#
.SYNOPSIS
    Tears down OCI test resources created by Setup-OCITestResources.ps1.

.DESCRIPTION
    Reads oci-test-state.json and deletes every resource in correct
    dependency order: LB -> VM -> ADB -> subnet -> security list ->
    route table -> internet gateway -> VCN.

    Safe to re-run: ignores resources that are already deleted (404).

.PARAMETER StateFile
    Path to the state file created by Setup-OCITestResources.ps1.
    Default: $env:TEMP\WhatsUpGoldPS\oci-test-state.json

.PARAMETER Force
    Skip the confirmation prompt.

.PARAMETER ConfigFile
    OCI CLI config file. Defaults to OCI.Config from the discovery vault, then
    ~/.oci/config if no vault entry is available.

.PARAMETER Profile
    OCI CLI profile. Defaults to OCI.Config from the discovery vault, then DEFAULT.

.EXAMPLE
    .\Teardown-OCITestResources.ps1

.EXAMPLE
    .\Teardown-OCITestResources.ps1 -Force

.EXAMPLE
    .\Teardown-OCITestResources.ps1 -StateFile "C:\path\to\oci-test-state.json" -Force

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Encoding: UTF-8 with BOM
#>
[CmdletBinding()]
param(
    [string]$StateFile = (Join-Path (Join-Path $env:TEMP 'WhatsUpGoldPS') 'oci-test-state.json'),
    [switch]$Force,
    [string]$ConfigFile,
    [string]$Profile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$env:OCI_CLI_SUPPRESS_FILE_PERMISSIONS_WARNING = 'True'

$discoveryHelpersPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'discovery\DiscoveryHelpers.ps1'
. $discoveryHelpersPath
$vaultConfig = Resolve-DiscoveryCredential -Name 'OCI.Config' -CredType OCIConfig -NonInteractive -AutoUse
if ($vaultConfig) {
    if (-not $ConfigFile) { $ConfigFile = $vaultConfig.ConfigFile }
    if (-not $Profile) { $Profile = $vaultConfig.Profile }
}
if (-not $ConfigFile) { $ConfigFile = Join-Path $env:USERPROFILE '.oci\config' }
if (-not $Profile) { $Profile = 'DEFAULT' }
if (-not (Test-Path -LiteralPath $ConfigFile)) { throw "OCI config file not found: $ConfigFile" }

# ---- Locate OCI CLI ----------------------------------------------------------

$script:OciExe = $null
$script:OciConfigFile = $ConfigFile
$script:OciProfile = $Profile
foreach ($candidate in @(
    (Get-Command oci -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
    (Join-Path $env:USERPROFILE 'bin\oci.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Python\*\Scripts\oci.exe'),
    'C:\ProgramData\chocolatey\bin\oci.exe'
)) {
    if ($candidate -and (Test-Path $candidate)) { $script:OciExe = $candidate; break }
}
if (-not $script:OciExe) {
    throw "OCI CLI not found. Install it: https://docs.oracle.com/en-us/iaas/Content/API/SDKDocs/cliinstall.htm"
}

# ---- Helpers -----------------------------------------------------------------

function Invoke-OciSafe {
    <# Runs OCI CLI; returns $null on 404/NotFound instead of throwing. #>
    param([string[]]$OciArgs)
    $cliArgs = @('--config-file', $script:OciConfigFile, '--profile', $script:OciProfile) + $OciArgs
    $rawOutput = & $script:OciExe @cliArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        $outStr = "$rawOutput"
        if ($outStr -match '404|NotAuthorizedOrNotFound|does not exist|not found|TERMINATED|TERMINATING') {
            return $null
        }
        throw "OCI CLI error: $rawOutput"
    }
    # Filter out WARNING/INFO lines from stderr that break JSON parsing
    $jsonLines = $rawOutput | Where-Object {
        $line = "$_"
        $line -notmatch '^WARNING:' -and $line -notmatch '^INFO:' -and $line -ne ''
    }
    if ($jsonLines) {
        try { return ($jsonLines -join "`n" | ConvertFrom-Json) }
        catch { return $null }
    }
}

function Write-Step   { param([string]$Msg) Write-Host "`n>> $Msg" -ForegroundColor Cyan }
function Write-Ok     { param([string]$Msg) Write-Host "  OK: $Msg" -ForegroundColor Green }
function Write-Skip   { param([string]$Msg) Write-Host "  -- $Msg (not found / already deleted)" -ForegroundColor DarkGray }
function Write-Warn   { param([string]$Msg) Write-Host "  !! $Msg" -ForegroundColor Yellow }

function Remove-OciResource {
    param([string]$Label, [string]$Id, [scriptblock]$DeleteBlock)
    if (-not $Id) { Write-Skip $Label; return }
    Write-Host "  Deleting $Label ..." -NoNewline
    try {
        & $DeleteBlock
        Write-Host " OK" -ForegroundColor Green
    }
    catch {
        $msg = "$($_.Exception.Message)"
        if ($msg -match '404|NotAuthorizedOrNotFound|does not exist|not found') {
            Write-Host " (already gone)" -ForegroundColor DarkGray
        }
        else {
            Write-Host " FAILED: $msg" -ForegroundColor Yellow
        }
    }
}

function Wait-ForTermination {
    param([string]$ResourceType, [string]$Id, [int]$TimeoutSec = 600)
    if (-not $Id) { return }
    $elapsed = 0
    while ($elapsed -lt $TimeoutSec) {
        try {
            $current = switch ($ResourceType) {
                'instance' { (Invoke-OciSafe compute, instance, get, --instance-id, $Id).data.'lifecycle-state' }
                'database' { (Invoke-OciSafe db, autonomous-database, get, --autonomous-database-id, $Id).data.'lifecycle-state' }
                'lb'       { (Invoke-OciSafe lb, load-balancer, get, --load-balancer-id, $Id).data.'lifecycle-state' }
            }
            if (-not $current -or $current -in @('TERMINATED', 'DELETED')) { return }
            if ($current -in @('TERMINATING', 'DELETING')) {
                Write-Host "  Waiting for $ResourceType -> terminated ($current)..." -ForegroundColor Gray
            }
            else {
                return  # unexpected state
            }
        }
        catch {
            return  # resource gone (404)
        }
        Start-Sleep -Seconds 15
        $elapsed += 15
    }
    Write-Warn "Timed out waiting for $ResourceType termination -- continuing."
}

# ---- Load state --------------------------------------------------------------

if (-not (Test-Path $StateFile)) {
    Write-Host "State file not found: $StateFile" -ForegroundColor Red
    Write-Host "Run Setup-OCITestResources.ps1 first, or specify -StateFile." -ForegroundColor Red
    exit 1
}

$state = Get-Content $StateFile -Raw | ConvertFrom-Json
$r = $state.Resources
if ($r.PSObject.Properties['AutonomousDbPassword']) {
    $null = $r.PSObject.Properties.Remove('AutonomousDbPassword')
    $state | ConvertTo-Json -Depth 5 | Set-Content -Path $StateFile -Encoding UTF8
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Yellow
Write-Host "  WUG OCI Test Resource Teardown" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow
Write-Host ""
Write-Host "State file  : $StateFile" -ForegroundColor White
Write-Host "Created at  : $($state.CreatedAt)" -ForegroundColor White
$resourceCount = ($r.PSObject.Properties | Measure-Object).Count
Write-Host "Resources   : $resourceCount items" -ForegroundColor White
Write-Host ""

if (-not $Force) {
    $confirm = Read-Host "This will permanently DELETE all OCI test resources. Type 'yes' to continue"
    if ($confirm -ne 'yes') {
        Write-Host "Aborted." -ForegroundColor Red
        exit 0
    }
}

# Helper to safely get a property that may not exist under StrictMode
function Get-ResourceId {
    param([string]$Name)
    try { $r.PSObject.Properties[$Name].Value } catch { $null }
}

# ---- 1. Load Balancer --------------------------------------------------------

$lbId = Get-ResourceId 'LoadBalancerId'
Write-Step "Deleting Load Balancer"
Remove-OciResource "Load Balancer" $lbId {
    Invoke-OciSafe lb, load-balancer, delete, `
        --load-balancer-id, $lbId, `
        --force | Out-Null
}
if ($lbId) {
    Wait-ForTermination -ResourceType lb -Id $lbId -TimeoutSec 300
}

# ---- 2. Compute Instance -----------------------------------------------------

$vmId = Get-ResourceId 'VmMicroId'
Write-Step "Terminating Compute Instance"
Remove-OciResource "VM Micro" $vmId {
    Invoke-OciSafe compute, instance, terminate, `
        --instance-id, $vmId, `
        --preserve-boot-volume, 'false', `
        --force | Out-Null
}
if ($vmId) {
    Wait-ForTermination -ResourceType instance -Id $vmId -TimeoutSec 600
}
Write-Ok "Compute instances terminated"

# ---- 3. Autonomous Database ---------------------------------------------------

$adbId = Get-ResourceId 'AutonomousDbId'
Write-Step "Deleting Autonomous Database"
Remove-OciResource "Autonomous Database" $adbId {
    Invoke-OciSafe db, autonomous-database, delete, `
        --autonomous-database-id, $adbId, `
        --force | Out-Null
}
if ($adbId) {
    Wait-ForTermination -ResourceType database -Id $adbId -TimeoutSec 600
}
Write-Ok "Autonomous Database terminated"

# ---- 4. Networking (reverse dependency order) ---------------------------------

Write-Step "Deleting Networking resources"

$subnetId = Get-ResourceId 'SubnetId'
$slId     = Get-ResourceId 'SecurityListId'
$rtId     = Get-ResourceId 'RouteTableId'
$igwId    = Get-ResourceId 'IgwId'
$vcnId    = Get-ResourceId 'VcnId'

# Subnet first (depends on RT + SL)
Remove-OciResource "Subnet" $subnetId {
    Invoke-OciSafe network, subnet, delete, `
        --subnet-id, $subnetId, --force | Out-Null
    Start-Sleep -Seconds 5
}

# Security List
Remove-OciResource "Security List" $slId {
    Invoke-OciSafe network, security-list, delete, `
        --security-list-id, $slId, --force | Out-Null
}

# Route Table
Remove-OciResource "Route Table" $rtId {
    Invoke-OciSafe network, route-table, delete, `
        --rt-id, $rtId, --force | Out-Null
}

# Internet Gateway
Remove-OciResource "Internet Gateway" $igwId {
    Invoke-OciSafe network, internet-gateway, delete, `
        --ig-id, $igwId, --force | Out-Null
}

# VCN last
Remove-OciResource "VCN" $vcnId {
    Invoke-OciSafe network, vcn, delete, `
        --vcn-id, $vcnId, --force | Out-Null
}

# ---- Archive state file -------------------------------------------------------

$archivePath = $StateFile -replace '\.json$', ("-torn-down-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
Move-Item -Path $StateFile -Destination $archivePath
Write-Ok "State file archived to: $archivePath"

# ---- Done --------------------------------------------------------------------

Write-Host ""
Write-Host "========================================" -ForegroundColor Green
Write-Host "  Teardown complete!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Green
Write-Host ""

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCL+2HRsMuq5/gd
# uhwAsi5+q95Qj6gP58tPO6j64yl/lKCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCC9
# HWRzRmOmjVPh/c00EL+3xpvmWcHTTLoFmOX9TKaF0jANBgkqhkiG9w0BAQEFAASC
# AgAMjPPGWLceb28CoBFgoySyWdWuJauhCNZiLh1ooxdzdrxes73b+LeMOgWYxs3a
# KBIk2HlV7Cz3KhOZFcDA5I4TpxrUkiMI1ScwTshZfLaNqvGZM0D9a8nwePjLpVC1
# nYE+q/aNJxrAqL/LUf0rJkQUDd1Migleu6e+NbaGW1nlgMbJvyIYsfzPJZN5KNPV
# Q9bOew67k7NTyRH5ZdG3mZdCZd67eMXirPk6pswFdwOVxUf5+3AMweMZBCRn0fWp
# vSFAinCVlaw6miMMqgy3DhUGAKvNXcBtK02+A+yJCQA+ZhebqHGLr+rkRMjXupO2
# wFcQ2gwnT9z+RauQEraHAc1tj/6U9rQOvABDgnpgVzSE6m/zCKbcwjnQ2MP2bQhc
# T/mWdsrSaAVB8Z77Owae9Ajr7oJvuUjJDRlRAIIZ1M/GHDJwcRgXJGRT20BxWiWL
# Be8Ki3y2sqqTesfxZ9jUSOjyEVyum6JfIA53kIzbgeVBmE13gsByMEOeiqG+RpQA
# HryIX30WRmhx8kvCG06kMx/WvE7OsskBW1Nf6LZqQyJjnWhlSXdVLIScsPqE5Uuo
# udyzof4V5H8cDcASVvwm5jYfcfXuaIZh32MZGc3RgSkhqX3BOHujsfatUCLMMcEV
# NyDutFc3voBeAQHjRoEIe0DQG6u4JPqvieiQXcDdCs5HiqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjExMjkwMTAzNTRaMC8GCSqGSIb3DQEJBDEiBCAPcOlREJjb
# S3JDsB+pnW9KdNP+ScDJDVM/GW6bezsmMjANBgkqhkiG9w0BAQEFAASCAgCe2vcc
# ksvZ+Wj9Awi1NpBvdpip1AFAolCSACtgRlxgxdTTq9QjWTSpq1/Xel5Fm9KBhVMX
# aXfIg4jVxkmaw/RQtGRwaZBZ0Vb1K83IOSehlhEDRzlYt902hUh+BDFgAsIrj1X5
# vwNkYxB75d3jX47I01/0eRu6NY97WW56oSWyIN63SCPJHzIh4FC4g8Ly/sUwz2nR
# ibqiM/WrOA+A6Q2YXEV1T5dRu8fLn1BZTEwiOT/eMvpdM4UjfpKG09a+o3GFBqum
# ah1o+ZoLtLO4w1wUSywLE9dWE89wVMep+UwO26ESl6pV+FpgwCnXzyKUzV0sN3UZ
# EwPlsIm/oacpfD8aiacN8QfXcqE1cveGP3rsXz5CS2Y+jxJCWlvU81TxPXS9224n
# 1Lfedb2YyGO7gdGFwXsUke4vSkuEcN8n4KBCUhhlapPEMqrgZ7aXjuWTLON+p9RY
# F3ZRaWxCUGS2hLwdfLSYeRO/9EiKeNzvL4eGbGNATlOLxtt76SxTSVh+LPCzwB2s
# cVh6vBOgmspjd87B92b3bZjLGU4/GLCB0buBQvB1FT4YpEyrGMY1Tw7q9qs0wqIa
# tLHYuSRPxS99YgSXC2gq3XAGB7NDIEBGQq8IKTH2fOsRreTclj54kURirmaa/gwo
# RCuNPCieKofWfQo1i6xk7H+has+QqKeEIaK8mA==
# SIG # End signature block
