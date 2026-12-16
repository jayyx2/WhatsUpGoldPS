#requires -Version 5.1
<#
.SYNOPSIS
    Collects WUG inventory and generates reports for scheduled or unattended runs.

.DESCRIPTION
    Connects using Connect-WUGServer -AutoConnect, which reads the existing
    protected WUG connection credential. SNMP credentials are resolved by
    Get-WUGInventory from the existing DiscoveryHelpers vault. No password is
    accepted or stored by this entry point.

    The script can be called directly by Windows Task Scheduler with -File, or
    dot-sourced and invoked as Invoke-WUGInventoryScheduledRun.

.EXAMPLE
    powershell.exe -NoProfile -File .\Invoke-WUGInventoryScheduledRun.ps1 `
        -SnmpCredentialName 'Scheduled SNMP' -VaultScope LocalMachine `
        -Subnet '192.0.2.0/24' -ClassificationByDeviceId @{ '42' = 'OT' } `
        -OutputPath 'C:\ProgramData\WhatsUpGoldPS\Inventory'
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$SnmpCredentialName,

    [int[]]$DeviceId,
    [string[]]$Subnet,

    [ValidateSet('V1', 'V2', 'V3')]
    [string]$SnmpVersion = 'V2',

    [ValidateRange(1, 65535)]
    [int]$SnmpPort = 161,

    [ValidateRange(500, 60000)]
    [int]$Timeout = 3000,

    [hashtable]$ClassificationByDeviceId = @{},

    [switch]$SkipGroups,
    [switch]$SkipNativeInventory,
    [switch]$SyncToAttributes,
    [switch]$WhatIfAttributeSync,
    [hashtable]$AttributeNameMap = @{},
    [string[]]$ManuallyManagedAttributeNames = @(),

    [ValidateSet('CurrentUser', 'LocalMachine')]
    [string]$VaultScope,

    [string]$OutputPath = (Join-Path $env:ProgramData 'WhatsUpGoldPS\Inventory'),

    [switch]$Offline
)

$script:WUGInventoryScheduledRunRoot = $PSScriptRoot

function Invoke-WUGInventoryScheduledRun {
    [CmdletBinding()]
    param(
        [ValidateNotNullOrEmpty()]
        [string]$SnmpCredentialName,

        [int[]]$DeviceId,
        [string[]]$Subnet,

        [ValidateSet('V1', 'V2', 'V3')]
        [string]$SnmpVersion = 'V2',

        [ValidateRange(1, 65535)]
        [int]$SnmpPort = 161,

        [ValidateRange(500, 60000)]
        [int]$Timeout = 3000,

        [hashtable]$ClassificationByDeviceId = @{},

        [switch]$SkipGroups,
        [switch]$SkipNativeInventory,
        [switch]$SyncToAttributes,
        [switch]$WhatIfAttributeSync,
        [hashtable]$AttributeNameMap = @{},
        [string[]]$ManuallyManagedAttributeNames = @(),

        [ValidateSet('CurrentUser', 'LocalMachine')]
        [string]$VaultScope,

        [ValidateNotNullOrEmpty()]
        [string]$OutputPath = (Join-Path $env:ProgramData 'WhatsUpGoldPS\Inventory'),

        [switch]$Offline
    )

    $previousVaultScope = $env:WUG_VAULT_SCOPE
    $connectionAttempted = $false
    $runError = $null

    try {
        if ([string]::IsNullOrWhiteSpace($SnmpCredentialName)) {
            throw 'SnmpCredentialName is required. Supply the name of an SNMP credential in the existing vault.'
        }
        if ([string]::IsNullOrWhiteSpace($OutputPath)) {
            throw 'OutputPath must not be empty.'
        }
        if ($WhatIfAttributeSync -and -not $SyncToAttributes) {
            throw 'WhatIfAttributeSync requires SyncToAttributes.'
        }

        $existingConnection = Get-Variable -Name WhatsUpServerBaseURI -Scope Global -ErrorAction SilentlyContinue
        if ($existingConnection -and -not [string]::IsNullOrWhiteSpace([string]$existingConnection.Value)) {
            throw 'A WUG server connection already exists. Run this entry point in a separate PowerShell session.'
        }

        if ($VaultScope) {
            $env:WUG_VAULT_SCOPE = $VaultScope
        }

        $requiredCommands = @(
            'Connect-WUGServer',
            'Disconnect-WUGServer',
            'Get-WUGInventory',
            'Export-WUGInventoryReports',
            'Export-WUGInventorySnapshot',
            'Import-WUGInventorySnapshot',
            'Compare-WUGInventorySnapshots',
            'Export-WUGInventoryHistoryReport'
        )
        if ($SyncToAttributes) {
            $requiredCommands += 'Sync-WUGInventoryAttributes'
        }
        $missingCommands = @($requiredCommands | Where-Object {
            -not (Get-Command -Name $_ -ErrorAction SilentlyContinue)
        })
        if ($missingCommands.Count -gt 0) {
            $modulePath = Join-Path (Join-Path $script:WUGInventoryScheduledRunRoot '..\..') 'WhatsUpGoldPS.psd1'
            if (Test-Path -LiteralPath $modulePath -PathType Leaf) {
                Import-Module -Name $modulePath -ErrorAction Stop | Out-Null
            }
            else {
                Import-Module -Name 'WhatsUpGoldPS' -ErrorAction Stop | Out-Null
            }
        }

        $missingCommands = @($requiredCommands | Where-Object {
            -not (Get-Command -Name $_ -ErrorAction SilentlyContinue)
        })
        if ($missingCommands.Count -gt 0) {
            throw "Required WhatsUpGoldPS commands are unavailable: $($missingCommands -join ', ')."
        }

        $connectionAttempted = $true
        $null = Connect-WUGServer -AutoConnect -ErrorAction Stop

        $inventoryParameters = @{
            SnmpCredentialName = $SnmpCredentialName
            SnmpVersion = $SnmpVersion
            SnmpPort = $SnmpPort
            Timeout = $Timeout
            ClassificationByDeviceId = $ClassificationByDeviceId
            ErrorAction = 'Stop'
        }
        if ($DeviceId -and $DeviceId.Count -gt 0) {
            $inventoryParameters.DeviceId = $DeviceId
        }
        if ($Subnet -and $Subnet.Count -gt 0) {
            $inventoryParameters.Subnet = $Subnet
        }
        if ($SkipGroups) {
            $inventoryParameters.SkipGroups = $true
        }
        if ($SkipNativeInventory) {
            $inventoryParameters.SkipNativeInventory = $true
        }

        $inventory = @(Get-WUGInventory @inventoryParameters)
        $historyDirectory = Join-Path $OutputPath 'History'
        if (-not (Test-Path -LiteralPath $historyDirectory -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $historyDirectory -Force -ErrorAction Stop
        }

        $latestSnapshotPath = Join-Path $historyDirectory 'Inventory-Latest.json'
        $snapshotTime = [DateTime]::UtcNow
        $utcTimestamp = $snapshotTime.ToString("yyyyMMdd'T'HHmmssfffffff'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
        $snapshotPath = Join-Path $historyDirectory "Inventory-Snapshot-$utcTimestamp.json"
        while (Test-Path -LiteralPath $snapshotPath -PathType Leaf) {
            $snapshotTime = $snapshotTime.AddTicks(1)
            $utcTimestamp = $snapshotTime.ToString("yyyyMMdd'T'HHmmssfffffff'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
            $snapshotPath = Join-Path $historyDirectory "Inventory-Snapshot-$utcTimestamp.json"
        }
        $currentSnapshot = Export-WUGInventorySnapshot -Inventory $inventory -Path $snapshotPath -ErrorAction Stop
        $comparison = $null
        $isBaseline = -not (Test-Path -LiteralPath $latestSnapshotPath -PathType Leaf)
        if (-not $isBaseline) {
            $previousSnapshot = Import-WUGInventorySnapshot -Path $latestSnapshotPath -ErrorAction Stop
            $comparison = Compare-WUGInventorySnapshots -PreviousSnapshot $previousSnapshot `
                -CurrentSnapshot $currentSnapshot -ErrorAction Stop
        }

        $historyReport = $null
        if ($comparison) {
            $historyReportParameters = @{
                Comparison = $comparison
                OutputPath = $historyDirectory
                ErrorAction = 'Stop'
            }
            if ($Offline) {
                $historyReportParameters.Offline = $true
            }
            $historyReport = Export-WUGInventoryHistoryReport @historyReportParameters
        }

        $attributeSyncResults = @()
        if ($SyncToAttributes) {
            $syncParameters = @{
                Inventory = $inventory
                AttributeNameMap = $AttributeNameMap
                ManuallyManagedAttributeNames = $ManuallyManagedAttributeNames
                Confirm = $false
                ErrorAction = 'Stop'
            }
            if ($WhatIfAttributeSync) {
                $syncParameters.WhatIf = $true
            }
            $attributeSync = Sync-WUGInventoryAttributes @syncParameters
            $inventory = @($attributeSync.Inventory)
            $attributeSyncResults = @($attributeSync.Results)
        }

        $reportParameters = @{
            Inventory = $inventory
            OutputPath = $OutputPath
            ErrorAction = 'Stop'
        }
        if ($Offline) {
            $reportParameters.Offline = $true
        }

        $reportResult = Export-WUGInventoryReports @reportParameters
        # A first run establishes the baseline. Later runs advance latest only
        # after comparison and all reports have been generated successfully.
        $null = Copy-Item -LiteralPath $snapshotPath -Destination $latestSnapshotPath -Force -ErrorAction Stop
        $reportResult | Add-Member -NotePropertyName SnapshotPath -NotePropertyValue $snapshotPath -Force
        $reportResult | Add-Member -NotePropertyName LatestSnapshotPath -NotePropertyValue $latestSnapshotPath -Force
        $reportResult | Add-Member -NotePropertyName HistoryDirectory -NotePropertyValue $historyDirectory -Force
        $reportResult | Add-Member -NotePropertyName IsBaseline -NotePropertyValue $isBaseline -Force
        $reportResult | Add-Member -NotePropertyName Comparison -NotePropertyValue $comparison -Force
        $reportResult | Add-Member -NotePropertyName HistoryReport -NotePropertyValue $historyReport -Force
        $reportResult | Add-Member -NotePropertyName AttributeSynchronization -NotePropertyValue $attributeSyncResults -Force
        return $reportResult
    }
    catch {
        $runError = $_
        throw
    }
    finally {
        if ($connectionAttempted) {
            try {
                $null = Disconnect-WUGServer -ErrorAction Stop
            }
            catch {
                if ($null -eq $runError) {
                    throw
                }
                Write-Warning "Disconnect-WUGServer failed during cleanup: $($_.Exception.Message)"
            }
        }
        if ($null -eq $previousVaultScope) {
            Remove-Item -LiteralPath Env:WUG_VAULT_SCOPE -ErrorAction SilentlyContinue
        }
        else {
            $env:WUG_VAULT_SCOPE = $previousVaultScope
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-WUGInventoryScheduledRun @PSBoundParameters
}
