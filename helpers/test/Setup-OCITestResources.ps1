<#
.SYNOPSIS
    Creates minimal OCI Always Free test resources for WUG OCI discovery E2E testing.

.DESCRIPTION
    Creates resources that the OCI discovery provider (DiscoveryProvider-OCI.ps1) and
    OCIHelpers.ps1 can discover and exercise:

      - VCN + public subnet + internet gateway + route table + security list
      - 1x Ampere A1 Flex VM (VM.Standard.A1.Flex, 1 OCPU / 6 GB, Always Free)
      - 1x Autonomous Database (Always Free tier, OLTP)
      - 1x Flexible Load Balancer (10 Mbps, Always Free)

    All resources are tagged wug-test=true for easy identification and teardown.
    Resource OCIDs are saved to oci-test-state.json for teardown.

    Uses the OCI CLI -- no OCI PowerShell modules required.
    The OCI CLI must be installed and configured (oci setup config).

.PARAMETER CompartmentId
    The OCID of the compartment to create resources in.
    Defaults to the tenancy OCID from the OCI.Config vault entry.

.PARAMETER ConfigFile
    OCI CLI config file. Defaults to OCI.Config from the discovery vault, then
    ~/.oci/config if no vault entry is available.

.PARAMETER Profile
    OCI CLI profile. Defaults to OCI.Config from the discovery vault, then DEFAULT.

.PARAMETER SshPublicKeyFile
    Path to your SSH public key file for VM access.
    Default: ~/.ssh/id_rsa.pub

.PARAMETER AvailabilityDomain
    Override the availability domain. Auto-detected if not specified.

.PARAMETER Prefix
    Name prefix for all resources. Default: wug-test

.PARAMETER StateFile
    Path to save the state file for teardown. Default: $env:TEMP\WhatsUpGoldPS\oci-test-state.json

.EXAMPLE
    .\Setup-OCITestResources.ps1 -CompartmentId "ocid1.compartment.oc1..aaa..."

.EXAMPLE
    .\Setup-OCITestResources.ps1 -CompartmentId $env:OCI_COMPARTMENT_ID -SshPublicKeyFile "C:\Users\me\.ssh\id_rsa.pub"

.NOTES
    Uses Always Free-eligible options where available. Eligibility and quotas
    vary by tenancy; charges may apply. Confirm current pricing and limits.
    Resources created (all tagged wug-test=true):
      VCN:     wug-test-vcn           (10.0.0.0/16)
      Subnet:  wug-test-subnet-pub    (10.0.1.0/24, public)
      IGW:     wug-test-igw
      RT:      wug-test-rt
      SL:      wug-test-sl
      VM:      wug-test-vm-a1         (VM.Standard.A1.Flex 1 OCPU / 6 GB, Oracle Linux aarch64)
      ADB:     wug-test-adb           (Autonomous DB, Always Free, OLTP)
      LB:      wug-test-lb            (Flexible LB, 10 Mbps)

    Run Teardown-OCITestResources.ps1 to delete everything.

    Author: Jason Alberino (jason@wug.ninja)
    Encoding: UTF-8 with BOM
#>
[CmdletBinding()]
param(
    [string]$CompartmentId,

    [string]$SshPublicKeyFile = (Join-Path $env:USERPROFILE '.ssh\id_rsa.pub'),

    [string]$AvailabilityDomain = '',

    [string]$Prefix = 'wug-test',

    [string]$StateFile = (Join-Path (Join-Path $env:TEMP 'WhatsUpGoldPS') 'oci-test-state.json'),

    [string]$ConfigFile,

    [string]$Profile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Resolve OCI CLI settings from the same vault entry used by discovery when available.
$discoveryHelpersPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'discovery\DiscoveryHelpers.ps1'
. $discoveryHelpersPath
$vaultConfig = Resolve-DiscoveryCredential -Name 'OCI.Config' -CredType OCIConfig -NonInteractive -AutoUse
if ($vaultConfig) {
    if (-not $ConfigFile) { $ConfigFile = $vaultConfig.ConfigFile }
    if (-not $Profile) { $Profile = $vaultConfig.Profile }
    if (-not $CompartmentId) { $CompartmentId = $vaultConfig.TenancyId }
}
if (-not $ConfigFile) { $ConfigFile = Join-Path $env:USERPROFILE '.oci\config' }
if (-not $Profile) { $Profile = 'DEFAULT' }
if (-not $CompartmentId) { throw 'Pass -CompartmentId or store the tenancy OCID in the OCI.Config vault entry.' }
if (-not (Test-Path -LiteralPath $ConfigFile)) { throw "OCI config file not found: $ConfigFile" }

# Ensure temp directory exists
$stateDir = Split-Path $StateFile -Parent
if (-not (Test-Path $stateDir)) { New-Item -Path $stateDir -ItemType Directory -Force | Out-Null }
$env:OCI_CLI_SUPPRESS_FILE_PERMISSIONS_WARNING = 'True'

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
Write-Host "OCI CLI: $script:OciExe" -ForegroundColor DarkGray

# ---- Helpers ----------------------------------------------------------------

function Invoke-Oci {
    param([string[]]$OciArgs)
    $cliArgs = @('--config-file', $script:OciConfigFile, '--profile', $script:OciProfile) + $OciArgs
    $rawOutput = & $script:OciExe @cliArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw "OCI CLI error: $rawOutput" }
    # Filter out WARNING/INFO lines from stderr that break JSON parsing
    $jsonLines = $rawOutput | Where-Object {
        $line = "$_"
        $line -notmatch '^WARNING:' -and $line -notmatch '^INFO:' -and $line -ne ''
    }
    if ($jsonLines) { return ($jsonLines -join "`n" | ConvertFrom-Json) }
}

function Write-Step { param([string]$Msg) Write-Host "`n>> $Msg" -ForegroundColor Cyan }
function Write-Ok   { param([string]$Msg) Write-Host "  OK: $Msg" -ForegroundColor Green }
function Write-Info { param([string]$Msg) Write-Host "  $Msg" -ForegroundColor Gray }

function Save-State {
    $state | ConvertTo-Json -Depth 5 | Set-Content -Path $StateFile -Encoding UTF8
}

function Wait-ForState {
    param(
        [string]$ResourceType,
        [string]$Id,
        [string]$TargetState,
        [int]$TimeoutSec = 600
    )
    $elapsed = 0
    while ($elapsed -lt $TimeoutSec) {
        $current = switch ($ResourceType) {
            'instance' { (Invoke-Oci compute, instance, get, --instance-id, $Id).data.'lifecycle-state' }
            'database' { (Invoke-Oci db, autonomous-database, get, --autonomous-database-id, $Id).data.'lifecycle-state' }
            'lb'       { (Invoke-Oci lb, load-balancer, get, --load-balancer-id, $Id).data.'lifecycle-state' }
        }
        if ($current -eq $TargetState) { return }
        Write-Info "  Waiting for $ResourceType -> $TargetState (currently: $current)..."
        Start-Sleep -Seconds 15
        $elapsed += 15
    }
    throw "Timed out waiting for $ResourceType $Id -> $TargetState after ${TimeoutSec}s"
}

# ---- Preflight checks -------------------------------------------------------

# Validate SSH key
if (-not (Test-Path $SshPublicKeyFile)) {
    Write-Warning "SSH public key not found at $SshPublicKeyFile -- VMs will be created without SSH access."
    $sshKey = $null
}
else {
    $sshKey = (Get-Content $SshPublicKeyFile -Raw).Trim()
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  WUG OCI Test Resource Setup" -ForegroundColor Cyan
Write-Host "  (uses Always Free-eligible options where available; charges may apply)" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Compartment : $CompartmentId" -ForegroundColor White
Write-Host "Prefix      : $Prefix" -ForegroundColor White
Write-Host "State file  : $StateFile" -ForegroundColor White
Write-Host ""

$tags = '{"wug-test":"true"}'
$state = [ordered]@{
    CreatedAt     = (Get-Date -Format o)
    CompartmentId = $CompartmentId
    Prefix        = $Prefix
    Resources     = [ordered]@{}
}

# ---- Availability Domain -----------------------------------------------------

Write-Step "Resolving Availability Domains"
$allAds = (Invoke-Oci iam, availability-domain, list, --compartment-id, $CompartmentId).data
if (-not $AvailabilityDomain) {
    $AvailabilityDomain = $allAds[0].name
    Write-Info "Primary AD: $AvailabilityDomain (will try all $($allAds.Count) ADs if out of capacity)"
}
else {
    Write-Info "Using: $AvailabilityDomain"
}
$state.AvailabilityDomain = $AvailabilityDomain

# ---- Platform Image (aarch64, Oracle Linux for A1.Flex) ----------------------

Write-Step "Finding latest Oracle Linux aarch64 image for VM.Standard.A1.Flex"
$imgResp = Invoke-Oci compute, image, list, `
    --compartment-id, $CompartmentId, `
    --operating-system, 'Oracle Linux', `
    --shape, 'VM.Standard.A1.Flex', `
    --sort-by, 'TIMECREATED', `
    --sort-order, 'DESC', `
    --limit, '1'
if (-not $imgResp.data -or $imgResp.data.Count -eq 0) {
    throw "No Oracle Linux aarch64 image found for VM.Standard.A1.Flex in this region."
}
$imageId = $imgResp.data[0].id
$state.Resources['ImageId'] = $imageId
Write-Ok "$($imgResp.data[0].'display-name')"

# ---- VCN ---------------------------------------------------------------------

Write-Step "Creating VCN"
$vcn = (Invoke-Oci network, vcn, create, `
    --compartment-id, $CompartmentId, `
    --cidr-block, '10.0.0.0/16', `
    --display-name, "$Prefix-vcn", `
    --dns-label, 'wugtestvcn', `
    --freeform-tags, $tags `
).data
$state.Resources['VcnId'] = $vcn.id
Write-Ok "VCN: $($vcn.id)"
Save-State

# Internet Gateway
Write-Step "Creating Internet Gateway"
$igw = (Invoke-Oci network, internet-gateway, create, `
    --compartment-id, $CompartmentId, `
    --vcn-id, $vcn.id, `
    --is-enabled, 'true', `
    --display-name, "$Prefix-igw", `
    --freeform-tags, $tags `
).data
$state.Resources['IgwId'] = $igw.id
Write-Ok "IGW: $($igw.id)"
Save-State

# Route Table
Write-Step "Creating Route Table"
$routeRules = '[{"cidrBlock":"0.0.0.0/0","networkEntityId":"' + $igw.id + '"}]'
$rt = (Invoke-Oci network, route-table, create, `
    --compartment-id, $CompartmentId, `
    --vcn-id, $vcn.id, `
    --display-name, "$Prefix-rt", `
    --route-rules, $routeRules, `
    --freeform-tags, $tags `
).data
$state.Resources['RouteTableId'] = $rt.id
Write-Ok "Route Table: $($rt.id)"
Save-State

# Security List (SSH + HTTP + HTTPS + ICMP inbound, all outbound)
Write-Step "Creating Security List"
$ingressRules = @'
[
  {"source":"0.0.0.0/0","protocol":"6","isStateless":false,
   "tcpOptions":{"destinationPortRange":{"min":22,"max":22}}},
  {"source":"0.0.0.0/0","protocol":"6","isStateless":false,
   "tcpOptions":{"destinationPortRange":{"min":80,"max":80}}},
  {"source":"0.0.0.0/0","protocol":"6","isStateless":false,
   "tcpOptions":{"destinationPortRange":{"min":443,"max":443}}},
  {"source":"0.0.0.0/0","protocol":"1","isStateless":false,
   "icmpOptions":{"type":3,"code":4}}
]
'@
$egressRules = '[{"destination":"0.0.0.0/0","protocol":"all","isStateless":false}]'

$sl = (Invoke-Oci network, security-list, create, `
    --compartment-id, $CompartmentId, `
    --vcn-id, $vcn.id, `
    --display-name, "$Prefix-sl", `
    --ingress-security-rules, $ingressRules, `
    --egress-security-rules, $egressRules, `
    --freeform-tags, $tags `
).data
$state.Resources['SecurityListId'] = $sl.id
Write-Ok "Security List: $($sl.id)"
Save-State

# Public Subnet
Write-Step "Creating Public Subnet"
$subnet = (Invoke-Oci network, subnet, create, `
    --compartment-id, $CompartmentId, `
    --vcn-id, $vcn.id, `
    --cidr-block, '10.0.1.0/24', `
    --display-name, "$Prefix-subnet-pub", `
    --dns-label, 'wugtestpub', `
    --route-table-id, $rt.id, `
    --security-list-ids, ('["' + $sl.id + '"]'), `
    --prohibit-public-ip-on-vnic, 'false', `
    --freeform-tags, $tags `
).data
$state.Resources['SubnetId'] = $subnet.id
Write-Ok "Subnet: $($subnet.id)"
Save-State

# ---- Compute: Ampere A1 Flex VM (Always Free) -------------------------------

Write-Step "Creating Ampere A1 Flex VM (VM.Standard.A1.Flex, 1 OCPU / 6 GB)"
$vmMetadata = '{}'
if ($sshKey) {
    $escapedKey = $sshKey -replace '"', '\"'
    $vmMetadata = '{"ssh_authorized_keys":"' + $escapedKey + '"}'
}

$shapeConfig = '{"ocpus":1,"memoryInGBs":6}'

# Try each AD in order -- "Out of host capacity" is common for Always Free
$adOrder = @($AvailabilityDomain) + ($allAds | ForEach-Object { $_.name } | Where-Object { $_ -ne $AvailabilityDomain })
$vm = $null
foreach ($tryAd in $adOrder) {
    Write-Info "Trying AD: $tryAd"
    try {
        $vm = (Invoke-Oci compute, instance, launch, `
            --compartment-id, $CompartmentId, `
            --availability-domain, $tryAd, `
            --shape, 'VM.Standard.A1.Flex', `
            --shape-config, $shapeConfig, `
            --display-name, "$Prefix-vm-a1", `
            --image-id, $imageId, `
            --subnet-id, $subnet.id, `
            --metadata, $vmMetadata, `
            --assign-public-ip, 'true', `
            --freeform-tags, $tags `
        ).data
        $AvailabilityDomain = $tryAd
        $state.AvailabilityDomain = $tryAd
        break
    }
    catch {
        if ("$_" -match 'Out of host capacity') {
            Write-Info "AD $tryAd is out of capacity, trying next..."
            continue
        }
        throw
    }
}
if (-not $vm) {
    throw "All availability domains are out of host capacity for VM.Standard.A1.Flex. Try again later."
}
$state.Resources['VmMicroId'] = $vm.id
Write-Ok "VM: $($vm.id) (AD: $AvailabilityDomain)"
Save-State

# ---- Autonomous Database (Always Free) --------------------------------------

Write-Step "Creating Autonomous Database (Always Free, OLTP)"
$dbPassword = 'WugTest_' + ([System.Guid]::NewGuid().ToString('N').Substring(0, 8)) + '1A!'

$adb = (Invoke-Oci db, autonomous-database, create, `
    --compartment-id, $CompartmentId, `
    --display-name, "$Prefix-adb", `
    --db-name, 'WUGTEST', `
    --admin-password, $dbPassword, `
    --cpu-core-count, '1', `
    --data-storage-size-in-tbs, '1', `
    --is-free-tier, 'true', `
    --db-workload, 'OLTP', `
    --freeform-tags, $tags `
).data
$dbPassword = $null
$state.Resources['AutonomousDbId'] = $adb.id
Write-Ok "Autonomous DB: $($adb.id)"
Save-State

# ---- Wait for VM to be RUNNING before creating LB ---------------------------

Write-Step "Waiting for VM to reach RUNNING state..."
Wait-ForState -ResourceType instance -Id $vm.id -TargetState RUNNING -TimeoutSec 600
Write-Ok "VM is RUNNING"

# Get VM's private IP for LB backend
$vnicAttachments = Invoke-Oci compute, vnic-attachment, list, `
    --compartment-id, $CompartmentId, `
    --instance-id, $vm.id
$vnicId = $vnicAttachments.data[0].'vnic-id'
$vnic = Invoke-Oci network, vnic, get, --vnic-id, $vnicId
$vmPrivateIp = $vnic.data.'private-ip'
$vmPublicIp = $vnic.data.'public-ip'
$state.Resources['VmPrivateIp'] = $vmPrivateIp
$state.Resources['VmPublicIp'] = $vmPublicIp
Write-Info "VM IPs: public=$vmPublicIp, private=$vmPrivateIp"
Save-State

# ---- Load Balancer (Flexible, 10 Mbps -- Always Free) -----------------------

Write-Step "Creating Flexible Load Balancer (10 Mbps)"

# Build LB creation JSON for complex parameters
$lbBackendSets = @"
{"wug-test-bs":{"policy":"ROUND_ROBIN","healthChecker":{"protocol":"TCP","port":80,"retries":3,"intervalInMillis":10000,"timeoutInMillis":3000},"backends":[{"ipAddress":"$vmPrivateIp","port":80,"weight":1}]}}
"@

$lbListeners = @"
{"wug-test-listener":{"protocol":"HTTP","port":80,"defaultBackendSetName":"wug-test-bs"}}
"@

$lbShapeDetails = '{"minimumBandwidthInMbps":10,"maximumBandwidthInMbps":10}'

$lb = (Invoke-Oci lb, load-balancer, create, `
    --compartment-id, $CompartmentId, `
    --display-name, "$Prefix-lb", `
    --shape-name, 'flexible', `
    --shape-details, $lbShapeDetails, `
    --subnet-ids, ('["' + $subnet.id + '"]'), `
    --backend-sets, $lbBackendSets, `
    --listeners, $lbListeners, `
    --is-private, 'false', `
    --freeform-tags, $tags `
).data
$state.Resources['LoadBalancerId'] = $lb.id
Write-Ok "Load Balancer: $($lb.id)"
Save-State

# Wait for LB to be ACTIVE
Write-Step "Waiting for Load Balancer to reach ACTIVE state..."
Wait-ForState -ResourceType lb -Id $lb.id -TargetState ACTIVE -TimeoutSec 600

# Get LB IP
$lbDetail = (Invoke-Oci lb, load-balancer, get, --load-balancer-id, $lb.id).data
$lbIp = 'N/A'
if ($lbDetail.'ip-addresses' -and $lbDetail.'ip-addresses'.Count -gt 0) {
    $lbIp = $lbDetail.'ip-addresses'[0].'ip-address'
    $state.Resources['LoadBalancerIp'] = $lbIp
}
Write-Ok "Load Balancer IP: $lbIp"
Save-State

# ---- Wait for Autonomous DB -------------------------------------------------

Write-Step "Waiting for Autonomous Database to reach AVAILABLE state..."
Wait-ForState -ResourceType database -Id $adb.id -TargetState AVAILABLE -TimeoutSec 900
Write-Ok "Autonomous DB is AVAILABLE"

# ---- Summary -----------------------------------------------------------------

Write-Host ""
Write-Host "========================================" -ForegroundColor Green
Write-Host "  All resources created successfully!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Green
Write-Host ""
Write-Host "Resources created:" -ForegroundColor White
$state.Resources.GetEnumerator() | ForEach-Object {
    if ($_.Key -notmatch 'Password') {
        Write-Host ("  {0,-25} {1}" -f "$($_.Key):", $_.Value) -ForegroundColor White
    }
}
Write-Host ""
Write-Host "State saved to: $StateFile" -ForegroundColor Yellow
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Cyan
Write-Host "  1. Run OCI discovery E2E test:" -ForegroundColor White
Write-Host "     .\helpers\test\Invoke-WUGDiscoveryE2ETest.ps1 -IncludeProvider OCI" -ForegroundColor DarkGray
Write-Host "  2. Or run the OCI dashboard directly:" -ForegroundColor White
Write-Host "     .\helpers\oci\Get-OCIDashboard.ps1" -ForegroundColor DarkGray
Write-Host "  3. When done, tear down:" -ForegroundColor White
Write-Host "     .\helpers\test\Teardown-OCITestResources.ps1" -ForegroundColor DarkGray
Write-Host ""

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAFq2CB/tDQghk/
# ZhKid7KlKsqzETtjsD7TtqYhSQ12EqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCB6
# WHKSWLxOTLoRTp6w1qdTO4+4FQvJiifm8d8xn49kKjANBgkqhkiG9w0BAQEFAASC
# AgBQ6iV955kpelDWUzgElXsrXaAj92ejmxa8RBOkzM0EhhZ/vF//v6ZRqo8AdkY9
# BYnBicfmFtz7ffj5ma5RrWOBPlvacbVG63ptHKgnTjilwaYkrYUT2z+33qkuXbZl
# HJZ1yt3Ddkud9ky80FO1vkxeDunrmsE3xmJm0oOUaFgY9huFkVoUUbuW7/rEwF0b
# 1/UpUcGqACvqRwyAlxvI0pWqHttm23m1DwPBoJvH7Fn9OlXfQJ6r1PF8KSQM0W7g
# Dg61lUwviSZsr0fpmUbZql3JDvob/+5P7U67AtN6K5SlS4X0+p7wCN+hqY6tTDxB
# uGRnyk1zsd3xDWWZfYueowlwmmAF1j/KLL/62+U7uuwJrsph16xbMpN9exSk7CPr
# okxw/VBjvy+UPHgwT5uBtXxtFRbEHy6Bm6fv9tTXJqDx1JMmGMthwdezJYfKBzHV
# p2FL82IgtgwL8fs8lJEWGVy5A16Xpn0hoEE/gfR82cJnFFTMKsBhZjXjzaL/Bwx6
# Ia9WT6R6+CxhAWJllBEypchWPd6ZkZXyR27r1NGuiad7EdQixHnYIqXQNIHfyP9p
# qWKecyKKLVYCU6QaxqcvcsRIO4n0jsTe1LoNPM5dXGL4H2u5Rk1ax0MgNKOIFqrb
# FIM6wvhIyv5Y4WGQbD3SIWVq97g0ygQ9RvohCiZiPIFd5qGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjExMjkwMTAzNTFaMC8GCSqGSIb3DQEJBDEiBCALCOMXOz5M
# q9wd1BJOCNZchwBUp5x9Y2Ij52HvEDripDANBgkqhkiG9w0BAQEFAASCAgCFWML1
# Sc92yopes2CF3zuj0U8+CvZybm885uEt6u2vW1PniW9dE+rtb7Z9deALA3DbJbtG
# HttM/ApofCBjIfCsiGbe2qJzmwo3xHoFJ6WdxMwpbduyWEMmg36lD9aGrWbQtQDK
# mSjvtXNgILxeMDhga82wIyYvvI5qrjlKEYMhE7BEipJL/dE3s47M/lXoM5d6EUIl
# /Xj9sQPNnj9hXwoRsawTa9Qhx02NPRs9NGZHjhXIEb5FQWbcs+h0nnq+bh5SXldA
# 8KV9NUPAAiXYeuc/I2dcVoNGws72vOYsplWOyhP98noYpu5zLiE75NkbPynkeri9
# DMIcLbth079neLUlPeFvm1K3clPXKfUmWJEwSuX33/awRQe2o1u828Le1Ln9cdY4
# evG3Xpxlq7mVLgpbwEA1O0Fs26GSqL8oj1ws4FQ8X1pAv9huYVmgaPC1voxKXeLE
# /+34JPNaH1BdYOLqBaIeRARsFbWXVsfn8WKw13k1h2slPLI1OFp3vvWzQ5vjpKzm
# uVIxywGI8GQA1THf+Jo8JgIrjZWe15zPb58przroq2fmdSj5MpUKs0hA1qPxYG20
# CseoDnVFTAhewrXs2g3A4c5Jm2AR6jC7lbyIy93/B2ISrcVC5H/m2Lqk17hfnq2P
# Dg+CzD4dlI7ZNi3vVwXOKx5H8YVSbRBwvuQGng==
# SIG # End signature block
