#requires -Version 5.1
<#
.SYNOPSIS
    Runs offline discovery scheduling, dashboard copy and assignment regressions.
.DESCRIPTION
    Uses mocked scheduled-task commands and isolated setup-script fixtures.
    No scheduled tasks are registered and no WUG or provider API is contacted.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
[void](Get-Command ConvertTo-SecureString -ErrorAction Stop)
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$discovery = Join-Path $root 'helpers\discovery'
$fixture = Join-Path $env:TEMP ('wug-discovery-integration-' + [guid]::NewGuid().ToString('N'))

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Get-TestAst {
    param([string]$Path)
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw "Parse errors in ${Path}: $($errors.Message -join '; ')" }
    return $ast
}

function Get-EncodedTaskArguments {
    param([string]$EncodedCommand)
    $scriptText = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($EncodedCommand))
    $match = [regex]::Match($scriptText, "FromBase64String\('([A-Za-z0-9+/=]+)'\)")
    Assert-True $match.Success 'Encoded task does not contain its argument payload.'
    $text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($match.Groups[1].Value))
    return ConvertFrom-DiscoveryTaskArguments -ScriptArgs $text
}

. (Join-Path $discovery 'DiscoveryTaskArguments.ps1')

function Test-RegisteredTaskArgument {
    param([string]$Expected)
    $match = [regex]::Match($global:WUGDiscoveryTestTaskArguments, '-ScriptArgs "([^"]*)"')
    if (-not $match.Success) { throw 'Scheduled wrapper does not contain its argument payload.' }
    $actual = ConvertFrom-DiscoveryTaskArguments -ScriptArgs $match.Groups[1].Value
    $expectedArguments = ConvertFrom-DiscoveryTaskArguments -ScriptArgs $Expected
    foreach ($key in $expectedArguments.Keys) {
        if (-not $actual.ContainsKey($key) -or
            ((@($actual[$key]) -join ',') -ne (@($expectedArguments[$key]) -join ','))) { return $false }
    }
    return $true
}

function Copy-Item {
    [CmdletBinding()]
    param([string]$Path, [string]$Destination, [switch]$Force)
    Assert-True ($Path -eq 'generated.html' -and $Destination -eq 'published.html' -and $Force) 'Dashboard copy used the wrong arguments.'
}

function Sync-WUGDiscoveryMonitorAssignments {
    param([int]$DeviceId, [string]$Type, [int[]]$MonitorId, [int]$PerfPollingIntervalMinutes)
    $script:assignments.Add([pscustomobject]@{
        DeviceId = $DeviceId; Type = $Type; Ids = $MonitorId; Interval = $PerfPollingIntervalMinutes
    })
    if ($script:redfishFailure -eq "$Type-assignment") { return [pscustomobject]@{ Failed = 1 } }
    return [pscustomobject]@{ Failed = 0 }
}
function Get-WUGDeviceCredential { [CmdletBinding()] param($DeviceId, $Type) return [pscustomobject]@{ id = 9 } }
function Set-WUGDeviceCredential { [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $CredentialId, [switch]$Assign) return [pscustomobject]@{ success = $true } }

function New-ScheduledTaskTrigger { [CmdletBinding()] param([switch]$Daily, [switch]$Once, [datetime]$At) return 'trigger' }
function New-ScheduledTaskAction {
    [CmdletBinding()]
    param($Execute, $Argument, $WorkingDirectory)
    $global:WUGDiscoveryTestTaskExecutable = $Execute
    $global:WUGDiscoveryTestTaskArguments = $Argument
    return 'action'
}
function New-ScheduledTaskPrincipal { [CmdletBinding()] param($UserId, $LogonType, $RunLevel) return 'principal' }
function New-ScheduledTaskSettingsSet {
    [CmdletBinding()]
    param([switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries,
        [switch]$StartWhenAvailable, $ExecutionTimeLimit, $MultipleInstances)
    return 'settings'
}
function Register-ScheduledTask {
    [CmdletBinding()]
    param($TaskName, $TaskPath, $Action, $Trigger, $Principal, $Settings, [switch]$Force)
    $global:WUGDiscoveryTestRegistered = $true
}

try {
    $null = New-Item -ItemType Directory -Path $fixture
    $output = Join-Path $fixture 'output'
    $null = New-Item -ItemType Directory -Path $output, (Join-Path $output 'logs')

    & {
        . (Join-Path $discovery 'DiscoveryHelpers.ps1')
        . (Join-Path $discovery 'DiscoveryProvider-LoadMaster.ps1')
        $script:loadMasterCase = 'valid'
        function Invoke-LoadMasterAPI {
            param($LMHost, $LMPort, $IgnoreCertErrors, $Command, $Params)
            switch ($Command) {
                'stats' {
                    $statParent = if ($script:loadMasterCase -eq 'direct-stats') { 3 } else { 2 }
                    $statAddress = if ($script:loadMasterCase -eq 'wrong-stats-address') { '192.0.2.99' } else { '192.0.2.2' }
                    $statPort = if ($script:loadMasterCase -eq 'wrong-stats-port') { 8081 } else { 8080 }
                    $stats = @(@{ VSIndex = $statParent; RSIndex = 7; Addr = $statAddress; Port = $statPort; Conns = 42 })
                    if ($script:loadMasterCase -eq 'duplicate-stats') { $stats += $stats[0] }
                    $result = @{ Rs = $stats }
                    if ($script:loadMasterCase -in @('parent-vs-stats', 'subvs-stats', 'duplicate-subvs-stats', 'nonfinite-subvs-stats')) {
                        $vsIndex = if ($script:loadMasterCase -eq 'parent-vs-stats') { 2 } else { 3 }
                        $result.Vs = @(@{ Index = $vsIndex; TotalConns = 42 })
                        if ($script:loadMasterCase -eq 'duplicate-subvs-stats') { $result.Vs += $result.Vs[0] }
                        if ($script:loadMasterCase -eq 'nonfinite-subvs-stats') { $result.Vs[0].TotalConns = 'NaN' }
                    }
                    return $result
                }
                'getall' { return @{ hostname = 'fixture' } }
                'listvs' {
                    $rows = @(
                        @{ Index = 1; VSAddress = '192.0.2.1'; VSPort = 80; Status = 'Up'; MasterVSID = 0 },
                        @{ Index = 2; VSAddress = '192.0.2.1'; VSPort = 8080; Status = 'Disabled'; MasterVSID = 0 },
                        @{ Index = 3; VSPort = 0; Status = 'Down'; MasterVSID = 2 }
                    )
                    if ($script:loadMasterCase -eq 'orphan') { $rows[1].Index = 4 }
                    if ($script:loadMasterCase -eq 'child-omitted') { $rows = @($rows[0], $rows[1]) }
                    return @{ VS = $rows }
                }
                'showvs' {
                    switch ([string]$Params.vs) {
                        '1' { return @{ Index = 1; Status = 'Up'; MasterVSID = 0; NumberOfRSs = 0 } }
                        '2' {
                            $count = if ($script:loadMasterCase -in @('bad-count', 'duplicate-rs-index')) { 2 } else { 1 }
                            $result = @{ Index = 2; Status = 'Disabled'; MasterVSID = 0; NumberOfRSs = $count; SubVS = @(@{ VSIndex = 3; RsIndex = 3 }) }
                            if ($script:loadMasterCase -eq 'duplicate-rs-index') {
                                $result.Rs = @(@{ VSIndex = 2; RsIndex = 7; Addr = '192.0.2.2'; Port = 8080; Status = 'Disabled' })
                            }
                            return $result
                        }
                        '3' {
                            $parent = if ($script:loadMasterCase -eq 'wrong-parent') { 1 } else { 2 }
                            $child = @{ Index = 3; Status = 'Down'; MasterVSID = $parent; NumberOfRSs = 1
                                Rs = @(@{ VSIndex = 3; RsIndex = 7; Addr = '192.0.2.2'; Port = 8080; Status = 'Disabled' }) }
                            if ($script:loadMasterCase -eq 'missing-parent') { $child.Remove('MasterVSID') }
                            return $child
                        }
                        '4' { return @{ Index = 4; Status = 'Disabled'; MasterVSID = 0; NumberOfRSs = 0 } }
                        default { throw 'Unexpected virtual-service ID.' }
                    }
                }
                default { throw "Unexpected LoadMaster command: $Command" }
            }
        }
        $provider = Get-DiscoveryProvider -Name LoadMaster
        $ctx = @{ DeviceIP = 'fixture.invalid'; Port = 443; Credential = $null; IgnoreCertErrors = $false }
        $plan = @(& $provider.DiscoverScript $ctx)
        $appliance = @($plan | Where-Object { $_.Attributes['LoadMaster.DeviceType'] -eq 'Appliance' })[0]
        Assert-True ($appliance.HealthInventoryIssueCount -eq 0) 'Live-shaped SubVS inventory must be complete.'
        Assert-True (@($plan | Where-Object { $_.Attributes['LoadMaster.DeviceType'] -eq 'SubVirtualService' -and $_.Attributes['LoadMaster.VSIndex'] -eq '3' }).Count -eq 1) 'SubVS listed in listvs was not discovered as a child.'
        Assert-True (@($plan | Where-Object { $_.Attributes['LoadMaster.DeviceType'] -eq 'VirtualService' -and $_.Attributes['LoadMaster.VSIndex'] -eq '3' }).Count -eq 0) 'SubVS was incorrectly classified as a top-level virtual service.'
        Assert-True (@($plan | Where-Object { $_.ItemType -eq 'ActiveMonitor' -and $_.Attributes['LoadMaster.DeviceType'] -eq 'RealServer' -and $_.Attributes['LoadMaster.ParentVSIndex'] -eq '3' }).Count -eq 1) 'SubVS real server was not attributed to its SubVS.'
        $rsPerf = @($plan | Where-Object { $_.ItemType -eq 'PerformanceMonitor' -and $_.UniqueKey -like '*:perf:rs:3:7:Conns' })
        Assert-True ($rsPerf.Count -eq 1 -and $rsPerf[0].MonitorParams.RestApiJsonPath -eq '$.Rs[?(@.VSIndex == 2 && @.RSIndex == 7)].Conns') 'SubVS real-server statistics were not matched to the top-level VS.'
        foreach ($script:loadMasterCase in 'wrong-stats-address', 'wrong-stats-port', 'duplicate-stats', 'duplicate-rs-index', 'bad-count', 'missing-parent') {
            $unsafeStats = @(& $provider.DiscoverScript $ctx)
            Assert-True (@($unsafeStats | Where-Object { $_.ItemType -eq 'PerformanceMonitor' -and $_.UniqueKey -like '*:perf:rs:3:7:*' }).Count -eq 0) "Ambiguous or mismatched SubVS real-server statistics were accepted: $script:loadMasterCase"
        }
        $script:loadMasterCase = 'direct-stats'
        $directStats = @(& $provider.DiscoverScript $ctx)
        $directPerf = @($directStats | Where-Object { $_.ItemType -eq 'PerformanceMonitor' -and $_.UniqueKey -like '*:perf:rs:3:7:Conns' })
        Assert-True ($directPerf.Count -eq 1 -and $directPerf[0].MonitorParams.RestApiJsonPath -eq '$.Rs[?(@.VSIndex == 3 && @.RSIndex == 7)].Conns') 'Direct SubVS real-server statistics must remain supported.'
        $script:loadMasterCase = 'subvs-stats'
        $subStats = @(& $provider.DiscoverScript $ctx)
        $subPerf = @($subStats | Where-Object { $_.UniqueKey -like '*:perf:subvs:3:TotalConns' })
        Assert-True ($subPerf.Count -eq 1 -and $subPerf[0].MonitorParams.RestApiJsonPath -eq '$.Vs[?(@.Index == 3)].TotalConns') 'A genuine SubVS statistic must use its own index.'
        foreach ($script:loadMasterCase in 'parent-vs-stats', 'duplicate-subvs-stats', 'nonfinite-subvs-stats') {
            $outputWithWarnings = @(& $provider.DiscoverScript $ctx 3>&1)
            $warnings = @($outputWithWarnings | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
            $unavailable = @($outputWithWarnings | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] })
            $subHealth = @($unavailable | Where-Object { $_.UniqueKey -like '*:active:subvs:3' })
            Assert-True (@($unavailable | Where-Object { $_.UniqueKey -like '*:perf:subvs:3:*' }).Count -eq 0 -and
                $subHealth.Count -eq 1 -and $subHealth[0].Attributes['LoadMaster.PerformanceSource'] -eq 'Unavailable' -and
                @($warnings | Where-Object { [string]$_ -like '*no SubVS aggregate performance monitors*' }).Count -eq 1) 'Unavailable SubVS statistics must be reported without adopting parent counters or dropping health monitoring.'
        }
        $script:loadMasterCase = 'child-omitted'
        $withoutChildRow = @(& $provider.DiscoverScript $ctx)
        $withoutChildAppliance = @($withoutChildRow | Where-Object { $_.Attributes['LoadMaster.DeviceType'] -eq 'Appliance' })[0]
        Assert-True ($withoutChildAppliance.HealthInventoryIssueCount -eq 0 -and
            @($withoutChildRow | Where-Object { $_.Attributes['LoadMaster.DeviceType'] -eq 'SubVirtualService' }).Count -eq 1) 'SubVS must also be discovered when listvs omits the child row.'
        foreach ($script:loadMasterCase in 'bad-count', 'wrong-parent', 'orphan') {
            $bad = @(& $provider.DiscoverScript $ctx)
            $badAppliance = @($bad | Where-Object { $_.Attributes['LoadMaster.DeviceType'] -eq 'Appliance' })[0]
            Assert-True ($badAppliance.HealthInventoryIssueCount -gt 0) "Incomplete LoadMaster inventory was accepted: $script:loadMasterCase"
        }
        Write-Output 'PASS: LoadMaster live-shaped SubVS discovery'
    }

    & {
        $helperRoot = Join-Path $root 'helpers'
        $protocolHelpers = @(
            @('bgp\Get-BgpPeerInventory.ps1', 'Get-BgpPeerInventory'),
            @('eigrp\Get-EigrpNeighborInventory.ps1', 'Get-EigrpNeighborInventory'),
            @('cdp\Get-CdpNeighborInventory.ps1', 'Get-CdpNeighborInventory'),
            @('lldp\Get-LldpNeighborInventory.ps1', 'Get-LldpNeighborInventory')
        )
        foreach ($entry in $protocolHelpers) {
            . (Join-Path $helperRoot $entry[0])
            $failure = $null
            try { & $entry[1] -Target 'not-an-ip' -Timeout 100 -ErrorAction Stop | Out-Null }
            catch { $failure = $_.Exception.InnerException }
            Assert-True ($failure -is [FormatException]) "$($entry[1]) did not load its SNMP module dependencies before querying."
        }
        Write-Output 'PASS: standalone neighbor SNMP dependencies'
    }

    & {
        function Invoke-RestMethod {
            param($Uri, $Method, $Headers, $ErrorAction, $SkipCertificateCheck, $SkipHeaderValidation)
            if ($Uri -notlike 'https://offline.invalid:8006/api2/json/*') { throw 'Unexpected network request' }
            if ($Uri -like '*/cluster/status') {
                if ($script:proxmoxCase -eq 'cluster-error') { throw 'fixture failure' }
                if ($script:proxmoxCase -eq 'cluster-malformed') { return [pscustomobject]@{ data = 'invalid' } }
                return [pscustomobject]@{ data = @(
                    [pscustomobject]@{ type = 'cluster'; quorate = 1; nodes = 2 },
                    [pscustomobject]@{ type = 'node'; name = 'node1'; ip = '192.0.2.1' },
                    [pscustomobject]@{ type = 'node'; name = 'node2'; ip = '192.0.2.2' }
                ) }
            }
            if ($Uri -like '*/nodes') {
                if ($script:proxmoxCase -eq 'missing-node') { return [pscustomobject]@{ data = @([pscustomobject]@{ node = 'node1' }) } }
                if ($script:proxmoxCase -eq 'duplicate-node') {
                    return [pscustomobject]@{ data = @([pscustomobject]@{ node = 'node1' }, [pscustomobject]@{ node = 'node1' }) }
                }
                return [pscustomobject]@{ data = @([pscustomobject]@{ node = 'node1' }, [pscustomobject]@{ node = 'node2' }) }
            }
            if ($Uri -like '*/storage') {
                if ($script:proxmoxCase -eq 'storage-error') { throw 'fixture failure' }
                return [pscustomobject]@{ data = @() }
            }
            if ($Uri -like '*/qemu') {
                if ($script:proxmoxCase -eq 'vm-error') { throw 'fixture failure' }
                if ($script:proxmoxCase -eq 'vm-malformed') { return [pscustomobject]@{ data = $null } }
                if ($Uri -like '*/node1/*' -or $script:proxmoxCase -eq 'duplicate-vm') {
                    $id = if ($script:proxmoxCase -eq 'invalid-vm') { '0100' } else { 100 }
                    return [pscustomobject]@{ data = @([pscustomobject]@{ vmid = $id; name = 'guest'; status = 'stopped' }) }
                }
                return [pscustomobject]@{ data = @() }
            }
            if ($Uri -like '*/qemu/*/config') {
                if ($script:proxmoxCase -eq 'identity-config-error') { throw 'fixture configuration failure' }
                $uuid = if ($script:proxmoxCase -eq 'identity-invalid-vm') { 'invalid' } else { 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' }
                return [pscustomobject]@{ data = [pscustomobject]@{ smbios1 = "uuid=$uuid" } }
            }
            if ($Uri -like '*/lxc') {
                if ($script:proxmoxCase -eq 'ct-error') { throw 'fixture failure' }
                if ($script:proxmoxCase -eq 'duplicate-guest') {
                    return [pscustomobject]@{ data = @([pscustomobject]@{ vmid = 100; name = 'container'; status = 'stopped' }) }
                }
                if ($script:proxmoxCase -like 'identity-*' -and $Uri -like '*/node1/*') {
                    return [pscustomobject]@{ data = @([pscustomobject]@{ vmid = 101; name = 'container'; status = 'stopped' }) }
                }
                return [pscustomobject]@{ data = @() }
            }
            if ($Uri -like '*/lxc/*/config') {
                $tag = switch ($script:proxmoxCase) {
                    'identity-missing-tag' { 'production' }
                    'identity-duplicate' { 'wugid-aaaaaaaabbbbccccddddeeeeeeeeeeee' }
                    'identity-ambiguous' { 'wugid-11111111222233334444555555555555;wugid-22222222333344445555666666666666' }
                    default { 'production;wugid-11111111222233334444555555555555' }
                }
                return [pscustomobject]@{ data = [pscustomobject]@{ tags = $tag } }
            }
            return [pscustomobject]@{ data = @() }
        }
        . (Join-Path $discovery 'DiscoveryHelpers.ps1')
        . (Join-Path $discovery 'DiscoveryProvider-Proxmox.ps1')
        $provider = Get-DiscoveryProvider -Name Proxmox
        $ctx = @{
            BaseUri = 'https://offline.invalid:8006'; DeviceIP = 'offline.invalid'; Port = 8006; IgnoreCertErrors = $false
            Credential = @{ ApiToken = 'fixture' }; AttributeValue = ''; Options = @{ RequireCompleteInventory = $true }
        }
        $script:proxmoxCase = 'valid'
        $items = @(& $provider.DiscoverScript $ctx)
        Assert-True ($items.Count -gt 0) 'Complete Proxmox inventory produced no plan.'
        $ctx.Options.RequireCompletePush = $true
        $script:proxmoxCase = 'identity-valid'
        $identified = @(& $provider.DiscoverScript $ctx)
        $guestItems = @($identified | Where-Object { $_.Attributes['Proxmox.DeviceType'] -in @('VM', 'CT') })
        Assert-True ($guestItems.Count -gt 1 -and
            @($guestItems | Where-Object { -not $_.Attributes['Proxmox.GuestIdentity'] }).Count -eq 0) 'Strict Proxmox discovery must preserve persistent guest identities.'
        foreach ($item in $identified) { $item | Add-Member NoteProperty ProviderName Proxmox -Force }
        $strictDevices = @(Get-ProxmoxWUGDevicePlan -Plan $identified -ApiBase 'https://offline.invalid:8006/api2/json' -PinnedCertificateSha256 ('A' * 64))
        Assert-True ($strictDevices.Count -eq 5) 'Strict Proxmox push must keep cluster, nodes and guests separate.'
        $vmDevice = @($strictDevices | Where-Object { $_.DeviceType -eq 'VM' })[0]
        $vmMonitor = @($vmDevice.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' })[0]
        $migrationScript = $vmMonitor.MonitorParams.PowerShellScriptText
        Assert-True (-not $migrationScript.Contains('/nodes/node1/')) 'Strict guest scripts must not embed the discovery node.'
        $moved = @($identified | ForEach-Object {
            $copy = $_.PSObject.Copy()
            $copy.MonitorParams = $_.MonitorParams.Clone()
            if ($copy.Attributes['Proxmox.DeviceType'] -in @('VM', 'CT')) {
                $copy.MonitorParams.RestApiUrl = $copy.MonitorParams.RestApiUrl.Replace('/nodes/node1/', '/nodes/node2/')
            }
            $copy
        })
        $movedDevices = @(Get-ProxmoxWUGDevicePlan -Plan $moved -ApiBase 'https://offline.invalid:8006/api2/json' -PinnedCertificateSha256 ('A' * 64))
        $movedVm = @($movedDevices | Where-Object { $_.DeviceType -eq 'VM' })[0]
        Assert-True ($movedVm.WUGName -ceq $vmDevice.WUGName -and
            $movedVm.Items[0].Name -ceq $vmDevice.Items[0].Name -and
            $movedVm.Items[0].MonitorParams.PowerShellScriptText -ceq $migrationScript) 'Migration must not change owned device or monitor definitions.'
        & {
            $script:guestNode = 'node2'; $script:guestCase = 'valid'; $script:guestReads = 0
            $script:guestKind='qemu'; $script:guestVmId=100
            function New-ProxmoxFixtureRequest {
                param([string]$Url)
                $request = [pscustomobject]@{ Url=$Url; Method=''; Timeout=0; ReadWriteTimeout=0; AllowAutoRedirect=$true; ConnectionGroupName=''; KeepAlive=$true; ServerCertificateValidationCallback=$null; Headers=@{} }
                $request | Add-Member ScriptMethod GetResponse {
                    if ($this.Url -like '*/cluster/resources?type=vm') {
                        $script:guestReads++
                        $data = @([pscustomobject]@{ vmid=$script:guestVmId; type=$script:guestKind; node=$script:guestNode })
                        if ($script:guestCase -eq 'missing') { $data = @() }
                        if ($script:guestCase -eq 'duplicate') { $data += $data[0] }
                        if ($script:guestCase -eq 'migrating' -and $script:guestReads -gt 1) { $data[0].node = 'node3' }
                        $payload = @{ data=$data }
                    }
                    elseif ($this.Url -like '*/config') {
                        $uuid = if ($script:guestCase -eq 'reused') { 'ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee' } else { 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' }
                        if ($script:guestKind -eq 'lxc') {
                            $tag = if ($script:guestCase -eq 'reused') { 'ffffffff222233334444555555555555' } else { '11111111222233334444555555555555' }
                            $payload = @{ data=@{ tags="production;wugid-$tag" } }
                        }
                        else { $payload = @{ data=@{ smbios1="uuid=$uuid" } } }
                    }
                    elseif ($this.Url -like "*/nodes/$script:guestNode/$script:guestKind/$script:guestVmId/status/current") { $payload = @{ data=@{ status='running'; cpu=0.25 } } }
                    else { throw 'Unexpected polling endpoint.' }
                    $response = [pscustomobject]@{ StatusCode=200; Payload=(ConvertTo-Json -InputObject $payload -Depth 6 -Compress) }
                    $response | Add-Member ScriptMethod GetResponseStream { [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($this.Payload)) }
                    $response | Add-Member ScriptMethod Dispose {}
                    return $response
                }
                return $request
            }
            $Context = [pscustomobject]@{ Code=$null; Value=$null }
            $Context | Add-Member ScriptMethod GetProperty { param($name) return 'fixture-token' }
            $Context | Add-Member ScriptMethod SetResult { param($code,$message) $this.Code=$code }
            $Context | Add-Member ScriptMethod SetValue { param($value) $this.Value=$value }
            $metricSource = @($identified | Where-Object { $_.Attributes['Proxmox.DeviceType'] -eq 'VM' -and $_.ItemType -eq 'ActiveMonitor' })[0].PSObject.Copy()
            $metricSource.ItemType='PerformanceMonitor'
            $metricSource.MonitorParams=@{ RestApiUrl='https://offline.invalid:8006/api2/json/nodes/node1/qemu/100/status/current'; RestApiIgnoreCertErrors='0'; RestApiHttpMethod='GET'; RestApiJsonPath='$.data.cpu' }
            $metricScript = @(ConvertTo-ProxmoxCredentialMonitorPlan -Plan @($metricSource) -ApiBase 'https://offline.invalid:8006/api2/json' -RequireGuestIdentity)[0].MonitorParams.ScriptText
            $ctDevice = @($strictDevices | Where-Object { $_.DeviceType -eq 'CT' })[0]
            $ctScript = @($ctDevice.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' })[0].MonitorParams.PowerShellScriptText
            $ctMetricSource = $metricSource.PSObject.Copy()
            $ctMetricSource.Attributes = @($identified | Where-Object {
                $_.Attributes['Proxmox.DeviceType'] -eq 'CT' -and $_.ItemType -eq 'ActiveMonitor'
            })[0].Attributes
            $ctMetricSource.MonitorParams = @{ RestApiUrl='https://offline.invalid:8006/api2/json/nodes/node1/lxc/101/status/current'; RestApiIgnoreCertErrors='0'; RestApiHttpMethod='GET'; RestApiJsonPath='$.data.cpu' }
            $ctMetricScript = @(ConvertTo-ProxmoxCredentialMonitorPlan -Plan @($ctMetricSource) -ApiBase 'https://offline.invalid:8006/api2/json' -RequireGuestIdentity)[0].MonitorParams.ScriptText
            foreach ($pollCase in @(
                @{ Text=$migrationScript; Kind='qemu'; Id=100; Metric=$false }
                @{ Text=$metricScript; Kind='qemu'; Id=100; Metric=$true }
                @{ Text=$ctScript; Kind='lxc'; Id=101; Metric=$false }
                @{ Text=$ctMetricScript; Kind='lxc'; Id=101; Metric=$true }
            )) {
                $script:guestKind=$pollCase.Kind; $script:guestVmId=$pollCase.Id
                $executable = $pollCase.Text.Replace('[System.Net.HttpWebRequest]::Create($Url)', '(New-ProxmoxFixtureRequest $Url)').
                    Replace('[System.Net.HttpWebRequest]::Create($pollUrl)', '(New-ProxmoxFixtureRequest $pollUrl)')
                foreach ($script:guestCase in @('valid', 'reused', 'missing', 'duplicate', 'migrating')) {
                    $Context.Code=$null; $Context.Value=$null; $script:guestReads=0; $threw=$false
                    try { & ([scriptblock]::Create($executable)) }
                    catch { if (-not $pollCase.Metric) { throw }; $threw=$true }
                    if ($pollCase.Metric) {
                        if ($script:guestCase -eq 'valid') { Assert-True (-not $threw -and $Context.Value -eq 0.25) 'Migration-safe performance poll did not report the numeric sample.' }
                        else { Assert-True ($threw -and $null -eq $Context.Value) 'Invalid guest identity must not produce a performance sample.' }
                    }
                    else {
                        $expected = if ($script:guestCase -eq 'valid') { 0 } else { 1 }
                        Assert-True ($Context.Code -eq $expected) "Migration-safe $script:guestKind polling failed case '$script:guestCase'."
                    }
                }
            }
        }
        & {
            $source = @($identified | Where-Object { $_.Attributes['Proxmox.DeviceType'] -eq 'VM' -and $_.ItemType -eq 'ActiveMonitor' })[0]
            $metric = $source.PSObject.Copy()
            $metric.ItemType = 'PerformanceMonitor'; $metric.UniqueKey = 'Proxmox:vm:100:perf:cpu'
            $metric.MonitorParams = @{
                RestApiUrl=$source.MonitorParams.RestApiUrl; RestApiIgnoreCertErrors='0'
                RestApiHttpMethod='GET'; RestApiJsonPath='$.data.cpu'
            }
            $provisionArgs = @{ Plan=@($source,$metric); ApiBase='https://offline.invalid:8006/api2/json'; PinnedCertificateSha256=('A' * 64); WUGRestCredentialId=137 }
            $script:ownedDevice = $null; $script:restAssigned = $false; $script:writes = 0; $script:failure = ''
            $script:monitors = @{ ActiveMonitor=@{}; PerformanceMonitor=@{} }
            $script:assigned = [System.Collections.Generic.List[object]]::new()
            function Get-WUGMonitorLibraryMap { param($Type,[switch]$AsObject,[switch]$RejectDuplicateNames)
                if ($Type -eq 'active') { return $script:monitors.ActiveMonitor }
                return $script:monitors.PerformanceMonitor
            }
            function Get-WUGDiscoveryOwnedDeviceMatches { param($DevicePlan,$AttributeName,$MarkerPrefix)
                foreach ($device in $DevicePlan) {
                    [pscustomobject]@{ Identity=$device.Identity; Match=$(if ($script:ownedDevice) { 'Existing' } else { 'NotFound' }); DeviceId=51 }
                }
            }
            function Add-WUGDeviceTemplate {
                [CmdletBinding(SupportsShouldProcess=$true)]
                param($displayName,$DeviceAddress,$Hostname,$Attributes,[switch]$NoDefaultActiveMonitor)
                Assert-True ($NoDefaultActiveMonitor -and $DeviceAddress -eq '0.0.0.0' -and
                    @($Attributes | Where-Object { $_.name -eq 'DiscoveryHelper.Proxmox.Identity' }).Count -eq 1) 'Proxmox device must be owned and have no default network monitors.'
                $script:ownedDevice = [pscustomobject]@{ id=51; name=$displayName; networkAddress=$DeviceAddress }
                $script:ownedMarker = @($Attributes | Where-Object { $_.name -eq 'DiscoveryHelper.Proxmox.Identity' })[0].value
                $script:writes++
                return [pscustomobject]@{ idMap=@([pscustomobject]@{ resultId=51 }) }
            }
            function Get-WUGAPIResponse {
                [CmdletBinding()]
                param($Uri,$Method,$Body,$MaxRetries)
                if ($Method -ne 'GET') { $script:writes++ }
                if ($Uri -like '*/credentials/137?view=details') {
                    $auth = if ($script:failure -eq 'credential') { '1' } else { '0' }
                    return [pscustomobject]@{ data=[pscustomobject]@{ id=137; type='rest api'; propertyBags=@([pscustomobject]@{ name='CredRestAPI:Authtype'; value=$auth }) } }
                }
                if ($Uri -like '*/api/v1/monitors/-' -and $Method -eq 'POST') {
                    $payload = ConvertFrom-Json -InputObject $Body
                    $id = 70 + $script:monitors.ActiveMonitor.Count + $script:monitors.PerformanceMonitor.Count
                    $payload | Add-Member NoteProperty id $id
                    $key = if ($payload.monitorTypeInfo.baseType -eq 'active') { 'ActiveMonitor' } else { 'PerformanceMonitor' }
                    $script:monitors[$key][$payload.name] = $payload
                    return [pscustomobject]@{ data=[pscustomobject]@{ successful=1; idMap=[pscustomobject]@{ resultId=$id } } }
                }
                if ($Uri -like '*/devices/51?view=basic') { return [pscustomobject]@{ data=$script:ownedDevice } }
                if ($Uri -like '*/devices/51/attributes/-*') {
                    return [pscustomobject]@{ data=@([pscustomobject]@{ name='DiscoveryHelper.Proxmox.Identity'; value=$script:ownedMarker }); paging=[pscustomobject]@{ size=1 } }
                }
                if ($Uri -like '*/devices/51/credentials/-*') {
                    if ($Method -eq 'PUT') { $script:restAssigned=$true; return [pscustomobject]@{ data=[pscustomobject]@{ success=$true } } }
                    return [pscustomobject]@{ data=@([pscustomobject]@{ id=137 }) }
                }
                if ($Uri -like '*/devices/51/monitors/-*') {
                    if ($Method -eq 'POST') {
                        $payload = ConvertFrom-Json -InputObject $Body
                        $key = if ($payload.type -eq 'active') { 'ActiveMonitor' } else { 'PerformanceMonitor' }
                        $known = @($script:monitors[$key].Values | Where-Object { [string]$_.id -eq $payload.monitorTypeId })[0]
                        $payload | Add-Member NoteProperty id (100 + $script:assigned.Count)
                        $payload | Add-Member NoteProperty monitorTypeName $known.name
                        $script:assigned.Add($payload)
                        return [pscustomobject]@{ data=[pscustomobject]@{ successful=1 } }
                    }
                    $size = if ($script:failure -eq 'pagination') { 999 } else { $script:assigned.Count }
                    return [pscustomobject]@{ data=@($script:assigned.ToArray()); paging=[pscustomobject]@{ size=$size } }
                }
                throw "Unexpected fixture API request: $Method $Uri"
            }
            $first = Invoke-ProxmoxWUGProvision @provisionArgs -Confirm:$false
            Assert-True ($first.DevicesCreated -eq 1 -and $first.MonitorsCreated -eq 2 -and $first.AssignmentsCreated -eq 2 -and $script:restAssigned) 'Proxmox provisioning did not verify all resource categories.'
            $writesAfterFirst = $script:writes
            $second = Invoke-ProxmoxWUGProvision @provisionArgs -Confirm:$false
            Assert-True ($second.DevicesCreated -eq 0 -and $second.MonitorsCreated -eq 0 -and $second.AssignmentsCreated -eq 0 -and $script:writes -eq $writesAfterFirst) 'Proxmox rerun must not write or duplicate resources.'
            foreach ($script:failure in @('credential','pagination','disabled','script')) {
                if ($script:failure -eq 'disabled') { $script:assigned[0].enabled = $false }
                if ($script:failure -eq 'script') {
                    $entry = @($script:monitors.ActiveMonitor.Values)[0]
                    @($entry.propertyBags | Where-Object { $_.name -eq 'PowerShell:ScriptText' })[0].value = 'conflicting script'
                }
                $failed = $false
                try { $null = Invoke-ProxmoxWUGProvision @provisionArgs -Confirm:$false } catch { $failed=$true }
                Assert-True ($failed -and $script:writes -eq $writesAfterFirst) "Proxmox '$script:failure' conflict must fail before writes."
                $script:assigned[0].enabled = $true
            }
        }
        foreach ($script:proxmoxCase in @('identity-invalid-vm', 'identity-config-error', 'identity-missing-tag', 'identity-duplicate', 'identity-ambiguous')) {
            $failed = $false; $partial = @()
            try { $partial = @(& $provider.DiscoverScript $ctx) }
            catch { $failed = $true }
            Assert-True ($failed -and $partial.Count -eq 0) "Strict Proxmox discovery must reject $script:proxmoxCase without a partial plan."
        }
        $ctx.Options.Remove('RequireCompletePush')
        $script:proxmoxCase = 'valid'
        Assert-ProxmoxWUGMonitorPlan -Plan $items
        $blocked = $false
        try { Assert-ProxmoxWUGMonitorPlan -Plan @($items[0], $items[0]) } catch { $blocked = $_.Exception.Message -match 'ambiguous' }
        Assert-True $blocked 'Proxmox push must reject duplicate monitor names before WUG changes.'
        $active = @($items | Where-Object { $_.ItemType -eq 'ActiveMonitor' })[0]
        $conflict = [pscustomobject]@{ name = $active.Name; monitorTypeInfo = [pscustomobject]@{ baseType = 'active'; classId = 'wrong' } }
        $blocked = $false
        try { Assert-ProxmoxWUGMonitorPlan -Plan @($active) -ActiveMonitors @{ $active.Name = $conflict } }
        catch { $blocked = $_.Exception.Message -match 'different REST monitor class' -and $_.Exception.Message -notmatch 'fixture' }
        Assert-True $blocked 'Proxmox push must reject a conflicting existing library definition without exposing its token.'
        $ctx.Options.CredentialBackedMonitors = $true
        $safeItems = @(& $provider.DiscoverScript $ctx)
        Assert-True ($safeItems.Count -eq $items.Count -and @($safeItems | Where-Object { $_.MonitorType -ne 'PowerShell' }).Count -eq 0) 'Credential-backed Proxmox conversion lost monitors.'
        if (-not ([System.Management.Automation.PSTypeName]'WugProxmoxCertificatePinV1').Type) {
            Add-Type -TypeDefinition (Get-ProxmoxCertificatePinValidatorSource) -ErrorAction Stop
        }
        $rsa = [Security.Cryptography.RSA]::Create(2048)
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=fixture', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
        $expired = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-3), [DateTimeOffset]::UtcNow.AddDays(-1))
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $pin = [BitConverter]::ToString($sha.ComputeHash($certificate.RawData)).Replace('-', '')
            $expiredPin = [BitConverter]::ToString($sha.ComputeHash($expired.RawData)).Replace('-', '')
            $callback = [WugProxmoxCertificatePinV1]::Create($pin)
            Assert-True ($callback.Invoke($null, $certificate, $null, [Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors)) 'A matching, valid certificate pin must allow an untrusted chain.'
            Assert-True (-not $callback.Invoke($null, $certificate, $null, [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch)) 'Certificate pinning must reject a hostname mismatch.'
            Assert-True (-not ([WugProxmoxCertificatePinV1]::Create(('0' * 64))).Invoke($null, $certificate, $null, [Net.Security.SslPolicyErrors]::None)) 'Certificate pinning must reject a different certificate.'
            Assert-True (-not ([WugProxmoxCertificatePinV1]::Create($expiredPin)).Invoke($null, $expired, $null, [Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors)) 'Certificate pinning must reject expired certificates.'
            $pinned = @(ConvertTo-ProxmoxCredentialMonitorPlan -Plan $items -ApiBase 'https://offline.invalid:8006/api2/json' -PinnedCertificateSha256 $pin)
            foreach ($monitor in $pinned) {
                $pinnedText = if ($monitor.ItemType -eq 'ActiveMonitor') { $monitor.MonitorParams.PowerShellScriptText } else { $monitor.MonitorParams.ScriptText }
                $tokens = $null; $errors = $null
                [void][Management.Automation.Language.Parser]::ParseInput($pinnedText, [ref]$tokens, [ref]$errors)
                Assert-True ($errors.Count -eq 0 -and $pinnedText.Contains($pin) -and $pinnedText.Contains('ServerCertificateValidationCallback') -and $pinnedText.Contains('ConnectionGroupName') -and -not $pinnedText.Contains('ServicePointManager')) 'Pinned Proxmox monitors must use isolated per-request TLS validation.'
            }
            $blocked = $false
            try { $null = @(ConvertTo-ProxmoxCredentialMonitorPlan -Plan @($active) -ApiBase 'https://offline.invalid:8006/api2/json' -PinnedCertificateSha256 'invalid') }
            catch { $blocked = $_.Exception.Message -match 'SHA-256 fingerprint' }
            Assert-True $blocked 'Proxmox monitor conversion must reject invalid certificate pins.'
        }
        finally { $sha.Dispose(); $certificate.Dispose(); $expired.Dispose(); $rsa.Dispose() }
        foreach ($safeItem in @(@($safeItems | Where-Object { $_.ItemType -eq 'ActiveMonitor' })[0],
                @($safeItems | Where-Object { $_.ItemType -eq 'PerformanceMonitor' })[0])) {
            $isActive = $safeItem.ItemType -eq 'ActiveMonitor'
            $fields = if ($isActive) {
                @{ PowerShellScriptText='PowerShell:ScriptText'; PowerShellScriptTimeout='PowerShell:ScriptTimeout'; PowerShellScriptImpersonateFlag='PowerShell:ScriptImpersonateFlag' }
            } else {
                @{ ScriptText='Script:ScriptText'; ScriptTimeout='Script:ScriptTimeout'; ScriptImpersonateFlag='Script:ScriptImpersonateFlag' }
            }
            $bags = @($fields.Keys | ForEach-Object { [pscustomobject]@{ name=$fields[$_]; value=[string]$safeItem.MonitorParams[$_] } })
            $typeBag = if ($isActive) { 'PowerShell:ScriptType' } else { 'Script:ScriptType' }
            $bags += [pscustomobject]@{ name=$typeBag; value='2' }
            $bags += [pscustomobject]@{ name='Cred:Type'; value='1,8192' }
            $monitor = [pscustomobject]@{
                id=42; name=$safeItem.Name; propertyBags=$bags
                monitorTypeInfo=[pscustomobject]@{
                    baseType=if ($isActive) { 'active' } else { 'performance' }
                    classId=if ($isActive) { 'e4378c13-ba30-43bf-a3aa-8e25d5c8dd87' } else { '8ea99cce-805f-4dc6-88a6-e83cd59b2353' }
                }
            }
            $libraryArgs = if ($isActive) { @{ ActiveMonitors=@{ $safeItem.Name=$monitor } } } else { @{ PerformanceMonitors=@{ $safeItem.Name=$monitor } } }
            Assert-ProxmoxWUGMonitorPlan -Plan @($safeItem) @libraryArgs
            $monitor.monitorTypeInfo.classId = 'wrong'
            $blocked = $false
            try { Assert-ProxmoxWUGMonitorPlan -Plan @($safeItem) @libraryArgs }
            catch { $blocked = $_.Exception.Message -match 'different PowerShell monitor class' }
            Assert-True $blocked 'Proxmox must reject a monitor with a conflicting library class.'
            $monitor.monitorTypeInfo.classId = if ($isActive) { 'e4378c13-ba30-43bf-a3aa-8e25d5c8dd87' } else { '8ea99cce-805f-4dc6-88a6-e83cd59b2353' }
            if ($isActive) {
                ($monitor.propertyBags | Where-Object { $_.name -eq 'Cred:Type' }).value = '1,2,4'
                $blocked = $false
                try { Assert-ProxmoxWUGMonitorPlan -Plan @($safeItem) @libraryArgs }
                catch { $blocked = $_.Exception.Message -match 'does not declare REST API credential support' }
                Assert-True $blocked 'Proxmox must reject active monitors that do not declare REST API credential support.'
                ($monitor.propertyBags | Where-Object { $_.name -eq 'Cred:Type' }).value = '1,8192'
            }
            $scriptField = if ($isActive) { 'PowerShell:ScriptText' } else { 'Script:ScriptText' }
            ($monitor.propertyBags | Where-Object { $_.name -eq $scriptField }).value = 'wrong'
            $blocked = $false
            try { Assert-ProxmoxWUGMonitorPlan -Plan @($safeItem) @libraryArgs }
            catch { $blocked = $_.Exception.Message -match 'missing or different' }
            Assert-True $blocked 'Proxmox must reject a conflicting credential-backed monitor definition.'
        }
        $ctx.Port = 8007
        $blocked = $false; $partial = @()
        try { $partial = @(& $provider.DiscoverScript $ctx) }
        catch { $blocked = $_.Exception.Message -match 'invalid URL' }
        Assert-True ($blocked -and $partial.Count -eq 0) 'Proxmox monitor endpoints must match the endpoint used for discovery.'
        $ctx.Port = 8006
        & {
            function Add-WUGActiveMonitor { throw 'Unexpected WUG write.' }
            function Get-WUGAPIResponse { throw 'Unexpected WUG request.' }
            function Get-WUGMonitorLibraryMap { throw 'Unexpected WUG library read.' }
            foreach ($planItem in @($items[0], $safeItems[0])) {
                $blocked = $false
                try { Invoke-WUGDiscoverySync -Plan @($planItem) -LibraryOnly -Confirm:$false }
                catch { $blocked = $_.Exception.Message -match 'Proxmox WUG push is disabled' }
                Assert-True $blocked 'Shared sync must reject both legacy and credential-backed Proxmox monitors before WUG calls.'
            }
            $markerOnly = $items[0].PSObject.Copy()
            $markerOnly | Add-Member -NotePropertyName ProviderName -NotePropertyValue 'Other' -Force
            $blocked = $false
            try { Invoke-WUGDiscoverySync -Plan @($markerOnly) -LibraryOnly -Confirm:$false }
            catch { $blocked = $_.Exception.Message -match 'Proxmox WUG push is disabled' }
            Assert-True $blocked 'Shared sync must reject a Proxmox ownership marker even if the provider name changes.'
            $providerOnly = $items[0].PSObject.Copy()
            $providerOnly | Add-Member -NotePropertyName ProviderName -NotePropertyValue 'Proxmox' -Force
            $providerOnly.Attributes = @{}
            $blocked = $false
            try { Invoke-WUGDiscoverySync -Plan @($providerOnly) -LibraryOnly -Confirm:$false }
            catch { $blocked = $_.Exception.Message -match 'Proxmox WUG push is disabled' }
            Assert-True $blocked 'Shared sync must reject a Proxmox provider even if the marker is missing.'
            $unrelated = $items[0].PSObject.Copy()
            $unrelated | Add-Member -NotePropertyName ProviderName -NotePropertyValue 'Other' -Force
            $unrelated.Attributes = @{}
            $markerOnly.Attributes = [pscustomobject]@{ 'Proxmox.ApiHost' = 'offline.invalid' }
            $blocked = $false
            try { Invoke-WUGDiscoverySync -Plan @($unrelated, $markerOnly) -LibraryOnly -Confirm:$false }
            catch { $blocked = $_.Exception.Message -match 'Proxmox WUG push is disabled' }
            Assert-True $blocked 'Shared sync must reject a mixed plan before reading or writing WUG.'
            $azure = $unrelated.PSObject.Copy()
            $azure.ProviderName = 'Azure'
            $blocked = $false
            try { Invoke-WUGDiscoverySync -Plan @($azure) -LibraryOnly -Confirm:$false }
            catch { $blocked = $_.Exception.Message -match 'Azure WUG push is disabled' }
            Assert-True $blocked 'Shared sync must reject Azure providers before WUG calls.'
            foreach ($attrs in @(@{ 'Azure Subscription ID' = 'subscription' }, [pscustomobject]@{ 'Azure Subscription ID' = 'subscription' })) {
                $azure.ProviderName = 'Other'
                $azure.Attributes = $attrs
                $blocked = $false
                try { Invoke-WUGDiscoverySync -Plan @($unrelated, $azure) -LibraryOnly -Confirm:$false }
                catch { $blocked = $_.Exception.Message -match 'Azure WUG push is disabled' }
                Assert-True $blocked 'Shared sync must reject Azure attribute markers in mixed plans before WUG calls.'
            }
        }
        foreach ($safeItem in $safeItems) {
            $text = if ($safeItem.ItemType -eq 'ActiveMonitor') { $safeItem.MonitorParams.PowerShellScriptText } else { $safeItem.MonitorParams.ScriptText }
            $tokens = $null; $errors = $null
            [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors)
            Assert-True ($errors.Count -eq 0 -and $text.Contains("GetProperty('CredRestAPI:Password')") -and -not $text.Contains('PVEAPIToken=fixture')) 'Proxmox monitor must parse and obtain its token only at poll time.'
        }
        $safeCluster = @($safeItems | Where-Object { $_.UniqueKey -eq 'Proxmox:cluster:active:status' })[0]
        $safeVm = @($safeItems | Where-Object { $_.UniqueKey -eq 'Proxmox:vm:100:active:status' })[0]
        $safeMetric = @($safeItems | Where-Object { $_.UniqueKey -eq 'Proxmox:cluster:perf:quorate' })[0]
        $global:ProxmoxMonitorPayload = ''
        $global:ProxmoxMonitorRequest = [pscustomobject]@{ Method=''; Timeout=0; ReadWriteTimeout=0; AllowAutoRedirect=$true; ServerCertificateValidationCallback=$null; Headers=@{} }
        $global:ProxmoxMonitorRequest | Add-Member ScriptMethod GetResponse {
            $response = [pscustomobject]@{ StatusCode=200 }
            $response | Add-Member ScriptMethod GetResponseStream { return [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($global:ProxmoxMonitorPayload)) }
            $response | Add-Member ScriptMethod Dispose {}
            return $response
        }
        $Context = [pscustomobject]@{ ResultCode=$null; Value=$null; Token='fixture-token' }
        $Context | Add-Member ScriptMethod GetProperty { param($name) if ($name -ne 'CredRestAPI:Password') { throw 'Incorrect credential property.' }; return $this.Token }
        $Context | Add-Member ScriptMethod SetResult { param($code, $message) $this.ResultCode = $code }
        $Context | Add-Member ScriptMethod SetValue { param($value) $this.Value = $value }
        foreach ($case in @(
            @{ Item=$safeCluster; Payload='{"data":[{"type":"cluster"}]}'; Code=0 },
            @{ Item=$safeCluster; Payload='{"data":[]}'; Code=1 },
            @{ Item=$safeVm; Payload='{"data":{"status":"running"}}'; Code=0 },
            @{ Item=$safeVm; Payload='{"data":{"status":"stopped"}}'; Code=1 },
            @{ Item=$safeMetric; Payload='{"data":[{"quorate":1}]}'; Value=1 }
        )) {
            Assert-True ($null -ne $case.Item) 'Expected Proxmox monitor is missing.'
            $global:ProxmoxMonitorPayload = $case.Payload
            $Context.ResultCode = $null; $Context.Value = $null
            $text = if ($case.Item.ItemType -eq 'ActiveMonitor') { $case.Item.MonitorParams.PowerShellScriptText } else { $case.Item.MonitorParams.ScriptText }
            $requestLine = @($text -split "`r?`n" | Where-Object { $_.Contains('[System.Net.HttpWebRequest]::Create(') })[0]
            Assert-True ([bool]$requestLine) 'Generated Proxmox monitor has no request.'
            $testScript = $text.Replace($requestLine, '    $request = $global:ProxmoxMonitorRequest')
            & ([scriptblock]::Create($testScript))
            if ($case.ContainsKey('Code')) { Assert-True ($Context.ResultCode -eq $case.Code) 'Proxmox active monitor returned the wrong state.' }
            else { Assert-True ($Context.Value -eq $case.Value) 'Proxmox performance monitor returned the wrong metric.' }
            Assert-True ($global:ProxmoxMonitorRequest.Headers[[Net.HttpRequestHeader]::Authorization] -eq 'PVEAPIToken=fixture-token') 'Proxmox monitor did not use the device credential.'
            Assert-True ($null -eq $global:ProxmoxMonitorRequest.ServerCertificateValidationCallback) 'Proxmox monitor must not override certificate validation.'
        }
        $global:ProxmoxMonitorPayload = '{"data":[{}]}'
        $metricText = $safeMetric.MonitorParams.ScriptText
        $requestLine = @($metricText -split "`r?`n" | Where-Object { $_.Contains('[System.Net.HttpWebRequest]::Create(') })[0]
        $testScript = $metricText.Replace($requestLine, '    $request = $global:ProxmoxMonitorRequest')
        $blocked = $false
        try { & ([scriptblock]::Create($testScript)) } catch { $blocked = $_.Exception.Message -eq 'Proxmox performance monitor failed.' }
        Assert-True $blocked 'Proxmox performance monitor must fail for a missing metric without revealing the token.'
        $Context.Token = ''
        $clusterText = $safeCluster.MonitorParams.PowerShellScriptText
        $requestLine = @($clusterText -split "`r?`n" | Where-Object { $_.Contains('[System.Net.HttpWebRequest]::Create(') })[0]
        $Context.ResultCode = $null
        & ([scriptblock]::Create($clusterText.Replace($requestLine, '    $request = $global:ProxmoxMonitorRequest')))
        Assert-True ($Context.ResultCode -eq 1) 'Proxmox active monitor must fail when the credential is missing.'
        $badItem = $active.PSObject.Copy()
        $badItem.MonitorParams = $active.MonitorParams.Clone()
        $badItem.MonitorParams.RestApiComparisonList = '[{"JsonPathQuery":"$..*","AttributeType":3,"ComparisonType":14}]'
        $blocked = $false; $partial = @()
        try { $partial = @(ConvertTo-ProxmoxCredentialMonitorPlan -Plan @($active, $badItem) -ApiBase 'https://offline.invalid:8006/api2/json') }
        catch { $blocked = $_.Exception.Message -match 'unsupported JSON path' }
        Assert-True ($blocked -and $partial.Count -eq 0) 'Unsupported Proxmox monitor paths must fail without a partial plan.'
        foreach ($url in @('https://other.invalid:8006/api2/json/cluster/status',
                'https://offline.invalid:8007/api2/json/cluster/status',
                'https://offline.invalid:8006/other/cluster/status')) {
            $badItem = $active.PSObject.Copy()
            $badItem.MonitorParams = $active.MonitorParams.Clone()
            $badItem.MonitorParams.RestApiUrl = $url
            $blocked = $false; $partial = @()
            try { $partial = @(ConvertTo-ProxmoxCredentialMonitorPlan -Plan @($active, $badItem) -ApiBase 'https://offline.invalid:8006/api2/json') }
            catch { $blocked = $_.Exception.Message -match 'invalid URL' }
            Assert-True ($blocked -and $partial.Count -eq 0) 'Proxmox monitors must not send credentials outside the selected API base.'
        }
        foreach ($sourceItem in @($active, @($items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' })[0])) {
            $badItem = $sourceItem.PSObject.Copy()
            $badItem.MonitorParams = $sourceItem.MonitorParams.Clone()
            if ($sourceItem.ItemType -eq 'ActiveMonitor') { $badItem.MonitorParams.RestApiMethod = 'POST' }
            else { $badItem.MonitorParams.RestApiHttpMethod = 'POST' }
            $blocked = $false
            try { $null = ConvertTo-ProxmoxCredentialMonitorPlan -Plan @($badItem) -ApiBase 'https://offline.invalid:8006/api2/json' }
            catch { $blocked = $_.Exception.Message -match 'requires GET' }
            Assert-True $blocked 'Proxmox conversion must reject non-GET monitors.'
        }
        $badItem = $active.PSObject.Copy()
        $badItem.MonitorParams = $active.MonitorParams.Clone()
        $badItem.MonitorParams.RestApiIgnoreCertErrors = '1'
        $blocked = $false
        try { $null = ConvertTo-ProxmoxCredentialMonitorPlan -Plan @($badItem) -ApiBase 'https://offline.invalid:8006/api2/json' }
        catch { $blocked = $_.Exception.Message -match 'requires TLS certificate validation' }
        Assert-True $blocked 'Proxmox credential-backed monitors must reject disabled certificate validation.'
        Remove-Variable -Name ProxmoxMonitorPayload, ProxmoxMonitorRequest -Scope Global
        $ctx.Options.Remove('CredentialBackedMonitors')
        foreach ($script:proxmoxCase in @('cluster-error', 'cluster-malformed', 'missing-node', 'duplicate-node',
                'storage-error', 'vm-error', 'vm-malformed', 'duplicate-vm', 'invalid-vm', 'ct-error', 'duplicate-guest')) {
            $failed = $false
            try { $null = & $provider.DiscoverScript $ctx } catch { $failed = $true }
            Assert-True $failed "Proxmox strict inventory accepted $script:proxmoxCase."
        }
        $ctx.Credential = @{}
        $failed = $false
        try { $null = & $provider.DiscoverScript $ctx } catch { $failed = $true }
        Assert-True $failed 'Proxmox strict inventory accepted missing credentials.'
    }

    $proxmoxSetupDir = Join-Path $fixture 'proxmox-setup'
    $null = New-Item -ItemType Directory -Path $proxmoxSetupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-Proxmox-Discovery.ps1') -Destination $proxmoxSetupDir
    foreach ($pushAction in @('PushToWUG', 'DashboardAndPush')) {
        $blocked = $false
        try { & (Join-Path $proxmoxSetupDir 'Setup-Proxmox-Discovery.ps1') -Action $pushAction -NonInteractive }
        catch { $blocked = $_.Exception.Message -match 'Proxmox WUG push is disabled' }
        Assert-True $blocked "Proxmox $pushAction must be rejected before discovery or WUG changes."
    }
    [IO.File]::WriteAllText((Join-Path $proxmoxSetupDir 'DiscoveryProvider-Proxmox.ps1'), '# fixture provider')
    [IO.File]::WriteAllText((Join-Path $proxmoxSetupDir 'DiscoveryHelpers.ps1'), @'
function Resolve-DiscoveryCredential { param($Name, $CredType, $ProviderLabel, $NonInteractive) return 'fixture' }
function Invoke-Discovery {
    [CmdletBinding()]
    param($ProviderName, $Target, $ApiPort, $Credential, $Options, $IgnoreCertErrors)
    if (-not $Options.RequireCompleteInventory) { throw 'Strict discovery was not requested.' }
    if ($Target -contains 'pinned' -and ($IgnoreCertErrors -ne $false -or $Options.PinnedCertificateSha256 -cne ('A' * 64))) {
        throw 'Proxmox setup did not forward the certificate pin safely.'
    }
    if ($Target -contains 'failed') { Write-Warning "Discovery failed for 'failed' (failed): fixture failure" }
    return [pscustomobject]@{
        Name = 'partial plan'; ItemType = 'ActiveMonitor'; DeviceIP = $Target[0]
        Attributes = @{ 'Proxmox.DeviceType' = 'Cluster'; 'Proxmox.ApiHost' = $Target[0] }
    }
}
function Export-DiscoveryRunnerPlan { throw 'Partial plan must not be exported.' }
'@)
    foreach ($missingTarget in @('failed', 'missing')) {
        $blocked = $false
        try {
            & (Join-Path $proxmoxSetupDir 'Setup-Proxmox-Discovery.ps1') -Target 'valid',$missingTarget -Action Dashboard `
                -NonInteractive -OutputPath $output -PlanOutputPath (Join-Path $output 'partial.clixml')
        }
        catch { $blocked = $_.Exception.Message -match 'incomplete inventory was not exported or pushed' }
        Assert-True $blocked "Proxmox setup accepted a partial multi-target plan with target $missingTarget."
    }
    & (Join-Path $proxmoxSetupDir 'Setup-Proxmox-Discovery.ps1') -Target 'pinned' -Action None `
        -NonInteractive -OutputPath $output -PinnedCertificateSha256 ('A' * 64)
    $blocked = $false
    try { & (Join-Path $proxmoxSetupDir 'Setup-Proxmox-Discovery.ps1') -AuthMethod Password -PinnedCertificateSha256 ('A' * 64) }
    catch { $blocked = $_.Exception.Message -match 'requires token authentication' }
    Assert-True $blocked 'Proxmox pinning must reject password authentication before discovery.'
    Write-Output 'PASS: Proxmox scheduled inventory rejects required enumeration failures and partial plans'

    $gcpSetupDir = Join-Path $fixture 'gcp-setup'
    $null = New-Item -ItemType Directory -Path $gcpSetupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-GCP-Discovery.ps1') -Destination $gcpSetupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'DiscoveryProvider-GCP.ps1') -Destination $gcpSetupDir
    [IO.File]::WriteAllText((Join-Path $gcpSetupDir 'DiscoveryHelpers.ps1'), @'
function Register-DiscoveryProvider {
    param($Name, $MatchAttribute, $AuthType, $DefaultPort, $DefaultProtocol, $IgnoreCertErrors, $DiscoverScript)
}
function Get-DiscoveryProvider {
    param($Name)
    return [pscustomobject]@{
        DiscoverScript = {
            param($ctx)
            if (-not $ctx.Options.RequireCompletePush) { throw 'Strict discovery was not requested.' }
            if ($ctx.DeviceIP -eq 'project-bad') { throw 'fixture pagination failure' }
            return [pscustomobject]@{
                Name = 'duplicate monitor'; ItemType = 'ActiveMonitor'; UniqueKey = $ctx.DeviceIP
                Attributes = @{ 'GCP.Project' = $ctx.DeviceIP; 'GCP.DeviceType' = 'VM'; 'GCP.VMId' = '100'; 'GCP.VMName' = 'guest' }
            }
        }
    }
}
function Export-DiscoveryRunnerPlan { throw 'Partial plan must not be exported.' }
'@)
    $gcpKey = Join-Path $gcpSetupDir 'fixture-key.json'
    [IO.File]::WriteAllText($gcpKey, '{}')
    & {
        function gcloud {
            $global:LASTEXITCODE = 0
            if ($args[1] -eq 'print-access-token') {
                if ($global:WUGTestGCPTokenCase -eq 'failed') { $global:LASTEXITCODE = 7; return 'fixture-token' }
                if ($global:WUGTestGCPTokenCase -eq 'invalid') { return 'invalid token' }
                return 'fixture-token'
            }
        }
        $global:WUGTestGCPTokenCase = 'valid'
        $blocked = $false
        try {
            & (Join-Path $gcpSetupDir 'Setup-GCP-Discovery.ps1') -Target 'project-good','project-bad' `
                -KeyFilePath $gcpKey -Action Dashboard -NonInteractive -OutputPath $output `
                -PlanOutputPath (Join-Path $output 'gcp-partial.clixml')
        }
        catch { $blocked = $_.Exception.Message -match 'fixture pagination failure' }
        Assert-True $blocked 'GCP scheduled setup accepted a partial multi-project plan.'
        $blocked = $false
        try {
            & (Join-Path $gcpSetupDir 'Setup-GCP-Discovery.ps1') -Target 'project-good','project-other' `
                -KeyFilePath $gcpKey -Action DashboardAndPush -NonInteractive -OutputPath $output
        }
        catch { $blocked = $_.Exception.Message -match 'ambiguous across discovery resources' }
        Assert-True $blocked 'GCP setup did not reject duplicate monitor names before dashboard and WUG actions.'
        foreach ($global:WUGTestGCPTokenCase in @('failed', 'invalid')) {
            $blocked = $false
            try {
                & (Join-Path $gcpSetupDir 'Setup-GCP-Discovery.ps1') -Target 'project-good' -KeyFilePath $gcpKey `
                    -Action Dashboard -NonInteractive -OutputPath $output
            }
            catch { $blocked = $_.Exception.Message -match 'Could not obtain GCP access token' }
            Assert-True $blocked "GCP setup accepted a $global:WUGTestGCPTokenCase token response."
        }
        Remove-Variable -Name WUGTestGCPTokenCase -Scope Global
    }
    Write-Output 'PASS: GCP scheduled discovery rejects partial multi-project plans before export'

    [IO.File]::WriteAllText((Join-Path $gcpSetupDir 'DiscoveryHelpers.ps1'), @'
function Get-DiscoveryProvider {
    param($Name)
    [pscustomobject]@{ DiscoverScript = {
        param($ctx)
        if (-not $ctx.Options.RequireCompletePush) { throw 'Strict discovery was not requested.' }
        [pscustomobject]@{
            Name = 'Original'; ItemType = 'ActiveMonitor'; UniqueKey = 'fixture'
            Attributes = @{ 'GCP.Project' = $ctx.DeviceIP; 'GCP.DeviceType' = 'VM'; 'GCP.VMId' = '100'; 'GCP.VMName' = 'guest' }
        }
    } }
}
function Resolve-DiscoveryCredential {
    param($Name, $CredType, [switch]$NonInteractive)
    if ($Name -ne 'WUG.Server' -or -not $NonInteractive) { throw 'Incorrect vault lookup.' }
    $global:GCPSetupVaultScope = $env:WUG_VAULT_SCOPE
    [pscustomobject]@{ Server = 'wug.example'; Port = 9644; Protocol = 'https'; Credential = 'fixture'; IgnoreSSL = $false }
}
function Export-DiscoveryRunnerPlan {
    param($Plan, $Path)
    $Plan | Export-Clixml -LiteralPath $Path
}
'@)
    [IO.File]::WriteAllText((Join-Path $gcpSetupDir 'DiscoveryProvider-GCP.ps1'), @'
function Get-GCPWUGDevicePlan {
    param($Plan)
    [pscustomobject]@{ Items = @([pscustomobject]@{ Name = 'Strict proposal' }) }
}
function Get-GCPDiscoveryDevicePlan {
    param($Plan)
    return ,([ordered]@{ fixture = @{ Name='guest'; Type='VM'; IP=$null; Attrs=$Plan[0].Attributes; Items=@($Plan) } })
}
function Invoke-GCPWUGProvision {
    [CmdletBinding(SupportsShouldProcess)]
    param($Plan, $WUGRestCredentialId)
    if ($WUGRestCredentialId -ne 77 -or $Plan[0].DeviceIP -ne 'project-good') { throw 'Incorrect provisioning parameters.' }
    $global:GCPSetupProvisioned = $true
}
'@)
    & {
        function gcloud { $global:LASTEXITCODE = 0; if ($args[1] -eq 'print-access-token') { 'fixture-token' } }
        function Import-Module { param($Name, [switch]$Force) }
        function Connect-WUGServer {
            param($serverUri, $Port, $Protocol, $Credential, [switch]$IgnoreSSLErrors, [switch]$DoNotSave)
            if ($serverUri -ne 'wug.example' -or $Port -ne 9644 -or -not $DoNotSave) { throw 'Incorrect WUG connection.' }
            $global:GCPSetupConnected = $true
        }
        function Export-DynamicDashboardHtml {
            param($Data, $OutputPath, $ReportTitle, $CardField, $StatusField)
            Set-Content -LiteralPath $OutputPath -Value 'fixture'
        }
        $previousScope = $env:WUG_VAULT_SCOPE
        try {
            $env:WUG_VAULT_SCOPE = 'LocalMachine'
            $global:GCPSetupConnected = $false; $global:GCPSetupProvisioned = $false
            $strictOutput = Join-Path $fixture 'gcp-setup-strict'
            $planPath = Join-Path $strictOutput 'plan.clixml'
            & (Join-Path $gcpSetupDir 'Setup-GCP-Discovery.ps1') -Target 'project-good' -KeyFilePath $gcpKey `
                -Action DashboardAndPush -RequireCompletePush -WUGRestCredentialId 77 -NonInteractive `
                -OutputPath $strictOutput -PlanOutputPath $planPath -SkipDashboardDeployment
            $exported = @(Import-Clixml -LiteralPath $planPath)
            Assert-True ($global:GCPSetupConnected -and $global:GCPSetupProvisioned -and
                $global:GCPSetupVaultScope -eq 'LocalMachine' -and $exported[0].Name -eq 'Strict proposal' -and
                (Test-Path -LiteralPath (Join-Path $strictOutput 'GCP-Dashboard.html'))) 'Strict GCP setup lost the selected vault, proposal, provisioning, or dashboard.'
            $global:GCPSetupConnected = $false
            $blocked = $false
            try {
                & (Join-Path $gcpSetupDir 'Setup-GCP-Discovery.ps1') -Target 'project-good' -KeyFilePath $gcpKey `
                    -Action PushToWUG -RequireCompletePush -WUGRestCredentialId 77 -WUGServer 'other.example' `
                    -NonInteractive -OutputPath $strictOutput
            }
            catch { $blocked = $_.Exception.Message -match 'does not match' }
            Assert-True ($blocked -and -not $global:GCPSetupConnected) 'Strict GCP setup accepted a mismatched WUG server.'
        }
        finally {
            $env:WUG_VAULT_SCOPE = $previousScope
            Remove-Variable -Name GCPSetupConnected, GCPSetupProvisioned, GCPSetupVaultScope -Scope Global -ErrorAction SilentlyContinue
        }
    }
    Write-Output 'PASS: GCP strict setup uses selected vault, exports proposals, pushes and generates dashboard'
    $strictProxmoxRoot = Join-Path $fixture 'strict-proxmox'
    $strictProxmoxDir = Join-Path $strictProxmoxRoot 'helpers\discovery'
    $null = New-Item -ItemType Directory -Path $strictProxmoxDir, (Join-Path $strictProxmoxRoot 'functions') -Force
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-Proxmox-Discovery.ps1') -Destination $strictProxmoxDir
    [IO.File]::WriteAllText((Join-Path $strictProxmoxRoot 'functions\Get-WUGAPIResponse.ps1'), '# fixture API helper')
    $realHelpersLiteral = (Join-Path $discovery 'DiscoveryHelpers.ps1').Replace("'", "''")
    $realProviderLiteral = (Join-Path $discovery 'DiscoveryProvider-Proxmox.ps1').Replace("'", "''")
    [IO.File]::WriteAllText((Join-Path $strictProxmoxDir 'DiscoveryHelpers.ps1'), (". '$realHelpersLiteral'`n" + @'
function Resolve-DiscoveryCredential {
    param($Name,$CredType,$ProviderLabel,[switch]$NonInteractive,[switch]$AutoUse)
    if ($Name -eq 'Proxmox.pve.example.Token') { return 'fixture-token' }
    if ($Name -ne 'WUG.Server') { throw 'Unexpected vault lookup.' }
    return @{ Server='wug.example'; Port=9644; Protocol='https'; IgnoreSSL=$false; Credential=[PSCredential]::new('fixture',(ConvertTo-SecureString 'fixture' -AsPlainText -Force)) }
}
function Invoke-Discovery {
    param($ProviderName,$Target,$ApiPort,$Credential,$Options,$IgnoreCertErrors)
    if (-not $Options.RequireCompletePush -or -not $Options.RequireCompleteInventory -or
        $Options.PinnedCertificateSha256 -cne ('A' * 64) -or $IgnoreCertErrors) { throw 'Strict discovery flags were not forwarded.' }
    if ($global:StrictProxmoxFixtureFailure) { Write-Warning "Discovery failed for 'pve.example'"; return }
    return [pscustomobject]@{
        ProviderName='Proxmox'; DeviceIP='pve.example'; Name='Guest health'; ItemType='ActiveMonitor'; MonitorType='RestApi'; UniqueKey='Proxmox:vm:100:active:status'
        Attributes=@{ 'Proxmox.DeviceType'='VM'; 'Proxmox.VMID'='100'; 'Proxmox.GuestIdentity'='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' }
        MonitorParams=@{ RestApiIgnoreCertErrors='0'; RestApiMethod='GET'; RestApiUrl='https://pve.example:8006/api2/json/nodes/node1/qemu/100/status/current'
            RestApiComparisonList='[{"JsonPathQuery":"[''data''][''status'']","AttributeType":1,"ComparisonType":3,"CompareValue":"running"}]' }
    }
}
'@))
    [IO.File]::WriteAllText((Join-Path $strictProxmoxDir 'DiscoveryProvider-Proxmox.ps1'), (". '$realProviderLiteral'`n" + @'
function Invoke-ProxmoxWUGProvision {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param($Plan,$ApiBase,$PinnedCertificateSha256,$WUGRestCredentialId)
    if ($Plan.Count -ne 1 -or $ApiBase -cne 'https://pve.example:8006/api2/json' -or
        $WUGRestCredentialId -ne 137 -or $PinnedCertificateSha256 -cne ('A' * 64)) { throw 'Incorrect strict provisioning arguments.' }
    $global:StrictProxmoxFixturePushes++
    return [pscustomobject]@{ DevicesCreated=1; MonitorsCreated=1; AssignmentsCreated=1 }
}
'@))
    & {
        function Import-Module { [CmdletBinding()] param($Name,[switch]$Force) }
        function Connect-WUGServer {
            [CmdletBinding()]
            param($serverUri,$Port,$Protocol,$Credential,[switch]$IgnoreSSLErrors,[switch]$DoNotSave)
            Assert-True ($serverUri -eq 'wug.example' -and $DoNotSave -and -not $IgnoreSSLErrors) 'Strict Proxmox setup did not use the selected vault connection.'
        }
        $global:StrictProxmoxFixturePushes=0; $global:StrictProxmoxFixtureFailure=$false
        $args = @{ Target=@('pve.example'); Action='PushToWUG'; RequireCompletePush=$true
            WUGRestCredentialId=137; PinnedCertificateSha256=('A' * 64); NonInteractive=$true; OutputPath=$output }
        & (Join-Path $strictProxmoxDir 'Setup-Proxmox-Discovery.ps1') @args
        Assert-True ($global:StrictProxmoxFixturePushes -eq 1) 'Strict Proxmox setup did not provision.'
        $global:StrictProxmoxFixtureFailure=$true
        $blocked=$false
        try { & (Join-Path $strictProxmoxDir 'Setup-Proxmox-Discovery.ps1') @args }
        catch { $blocked=$_.Exception.Message -like '*incomplete inventory*' }
        Assert-True ($blocked -and $global:StrictProxmoxFixturePushes -eq 1) 'Failed strict Proxmox discovery reached provisioning.'
        Remove-Variable StrictProxmoxFixturePushes,StrictProxmoxFixtureFailure -Scope Global
    }
    Write-Output 'PASS: strict Proxmox setup uses complete discovery and selected vault connection'

    $hypervSetupDir = Join-Path $fixture 'hyperv-setup'
    $null = New-Item -ItemType Directory -Path $hypervSetupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-HyperV-Discovery.ps1') -Destination $hypervSetupDir
    [IO.File]::WriteAllText((Join-Path $hypervSetupDir 'DiscoveryProvider-HyperV.ps1'), '# fixture provider')
    [IO.File]::WriteAllText((Join-Path $hypervSetupDir 'DiscoveryHelpers.ps1'), @'
function Invoke-Discovery {
    param($ProviderName, $Target, $Credential, $Options)
    if (-not $Options.RequireComplete) { throw 'Strict discovery was not requested.' }
    if ($Target -eq 'missing') { return }
    return [pscustomobject]@{
        Name = 'host monitor'; ItemType = 'ActiveMonitor'; UniqueKey = 'fixture'
        Attributes = @{ 'HyperV.DeviceType' = 'Host'; 'HyperV.HostName' = $Target; 'HyperV.HostIP' = $Target }
    }
}
'@)
    $hypervSetup = Join-Path $hypervSetupDir 'Setup-HyperV-Discovery.ps1'
    $hypervCred = [PSCredential]::new('fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
    foreach ($case in @('no-target', 'empty', 'partial')) {
        $arguments = @{ Action = 'PushToWUG'; NonInteractive = $true; OutputPath = $output; HyperVCredential = $hypervCred }
        if ($case -eq 'empty') { $arguments.Target = @('missing') }
        if ($case -eq 'partial') { $arguments.Target = @('host', 'missing') }
        $blocked = $false
        try { & $hypervSetup @arguments } catch { $blocked = $_.Exception.Message -match 'targets must|no complete plan|did not cover' }
        Assert-True $blocked "Hyper-V setup did not block $case before WUG writes."
    }
    Write-Output 'PASS: Hyper-V push rejects missing and incomplete targets before WUG'

    & {
        function Get-WmiObject {
            [CmdletBinding()]
            param($Class, $ComputerName, $Credential)
            if ($ComputerName -eq 'failed') { throw 'Fixture WMI failure' }
            if ($Class -eq 'Win32_OperatingSystem') { return [pscustomobject]@{ Caption = 'Fixture OS' } }
            if ($Class -eq 'Win32_PerfFormattedData_PerfDisk_LogicalDisk') {
                return @([pscustomobject]@{ Name = 'C:'; DiskTransfersPersec = 12 }, [pscustomobject]@{ Name = '_Total'; DiskTransfersPersec = 12 })
            }
            throw "Unexpected WMI class $Class"
        }
        $credential = [PSCredential]::new('fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
        $attrPath = Join-Path $fixture 'windows-attributes-plan.clixml'
        & (Join-Path $discovery 'Setup-WindowsAttributes-Discovery.ps1') -Target 'win1' -Credential $credential `
            -IncludeAttribute OSName -Action ExportJSON -NonInteractive -OutputPath $output -PlanOutputPath $attrPath
        $attrs = @(foreach ($row in (Import-Clixml -LiteralPath $attrPath)) { $row })
        Assert-True ($attrs.Count -eq 1 -and $attrs[0].DeviceIP -eq 'win1' -and $attrs[0].Name -eq 'Windows.OSName' -and
            $attrs[0].ItemType -eq 'DeviceAttribute' -and $attrs[0].MonitorParams.Count -eq 0) 'Windows attributes native plan is incorrect.'
        $diskPath = Join-Path $fixture 'windows-disk-plan.clixml'
        & (Join-Path $discovery 'Setup-WindowsDiskIO-Discovery.ps1') -Target 'win2' -Credential $credential `
            -Action ExportJSON -NonInteractive -OutputPath $output -PlanOutputPath $diskPath
        $disks = @(foreach ($row in (Import-Clixml -LiteralPath $diskPath)) { $row })
        Assert-True ($disks.Count -eq 1 -and $disks[0].DeviceIP -eq 'win2' -and $disks[0].ItemType -eq 'PerformanceMonitor' -and
            $disks[0].MonitorParams.WmiFormattedInstanceName -eq 'C:' -and
            $disks[0].MonitorParams.WmiFormattedPropertyName -eq 'DiskTransfersPersec') 'Windows disk native plan is incorrect.'
        $blocked = $false
        try {
            & (Join-Path $discovery 'Setup-WindowsDiskIO-Discovery.ps1') -Target 'win2' -Credential $credential -DiskType All `
                -Action ExportJSON -NonInteractive -OutputPath $output -PlanOutputPath $diskPath
        }
        catch { $blocked = $_.Exception.Message -match 'single DiskType' }
        Assert-True $blocked 'Windows disk setup accepted an ambiguous All-disk plan export.'
        Write-Output 'PASS: Windows setup scripts export native WMI plans'

        function Get-WUGDevice {
            [CmdletBinding()] param($SearchValue)
            return [pscustomobject]@{ id = 802; displayName = 'win2'; hostName = 'win2'; networkAddress = $SearchValue }
        }
        function Get-WUGDeviceCredential {
            [CmdletBinding()] param($DeviceId, $Type)
            return [pscustomobject]@{ id = 1; type = 'windows' }
        }
        function Get-WUGPerformanceMonitor {
            [CmdletBinding()] param($DeviceId, $MonitorTypeId, $View, $Search)
            if ($DeviceId) {
                if ($global:WUGTestDiskAssigned) {
                    return [pscustomobject]@{
                        MonitorTypeId = 12; Enabled = if ($View -eq 'status') { $global:WUGTestDiskEnabled } else { $null }
                        PollingIntervalMin = 10
                    }
                }
                return
            }
            $values = @{
                'WMI:Counter-RelativePath' = 'Win32_PerfFormattedData_PerfDisk_LogicalDisk'
                'WMI:Counter-PropertyName' = 'DiskTransfersPersec'
                'WMI:Counter-Displayname' = 'Disk Transfers/sec (IOPS) (C:)'
                'WMI:Counter-InstanceName' = 'C:'
                'WMI:Counter-Timeout' = '30'
                'Device:Address' = ''
            }
            $bags = @(foreach ($key in $values.Keys) { [pscustomobject]@{ name = $key; value = $values[$key] } })
            return [pscustomobject]@{ Id = 12; Name = $Search; ClassId = 'fa070b5c-9a2b-4f60-ade7-c2200e102033'; PropertyBags = $bags }
        }
        function Add-WUGPerformanceMonitorToDevice {
            [CmdletBinding()] param($DeviceId, $MonitorId, $PollingIntervalMinutes, $Enabled, [switch]$Confirm)
            $global:WUGTestDiskAssigned = $true
            $global:WUGTestDiskAdds++
        }
        $savedHeaders = $global:WUGBearerHeaders
        $savedBaseUri = $global:WhatsUpServerBaseURI
        try {
            $global:WUGBearerHeaders = @{ Authorization = 'fixture' }
            $global:WhatsUpServerBaseURI = 'https://fixture.invalid'
            $global:WUGTestDiskAssigned = $false
            $global:WUGTestDiskEnabled = $true
            $global:WUGTestDiskAdds = 0
            $diskArgs = @{ Target = 'win2'; Credential = $credential; Action = 'PushToWUG'; RequireCompletePush = $true
                NonInteractive = $true; OutputPath = $output; PollingIntervalMinutes = 10; WmiTimeout = 30 }
            & (Join-Path $discovery 'Setup-WindowsDiskIO-Discovery.ps1') @diskArgs
            & (Join-Path $discovery 'Setup-WindowsDiskIO-Discovery.ps1') @diskArgs
            Assert-True ($global:WUGTestDiskAdds -eq 1) 'Strict disk push did not verify or reuse an enabled assignment.'
            $global:WUGTestDiskEnabled = $false
            $blocked = $false
            try { & (Join-Path $discovery 'Setup-WindowsDiskIO-Discovery.ps1') @diskArgs }
            catch { $blocked = $_.Exception.Message -match 'conflicting assignments' }
            Assert-True ($blocked -and $global:WUGTestDiskAdds -eq 1) 'Strict disk push did not reject a disabled assignment before changes.'
        }
        finally {
            $global:WUGBearerHeaders = $savedHeaders
            $global:WhatsUpServerBaseURI = $savedBaseUri
            Remove-Variable WUGTestDiskAssigned,WUGTestDiskEnabled,WUGTestDiskAdds -Scope Global -ErrorAction SilentlyContinue
        }
        Write-Output 'PASS: strict disk push verifies status and rejects conflicting assignments'
    }

    $linuxSetupDir = Join-Path $fixture 'linux-reporting-setup'
    $null = New-Item -ItemType Directory -Path $linuxSetupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-Linux-Discovery.ps1') -Destination $linuxSetupDir
    [IO.File]::WriteAllText((Join-Path $linuxSetupDir 'DiscoveryProvider-Linux.ps1'), '# fixture provider')
    [IO.File]::WriteAllText((Join-Path $linuxSetupDir 'DiscoveryHelpers.ps1'), @'
function Resolve-DiscoveryCredential {
    param($Name, $CredType, $ProviderLabel, $NonInteractive)
    return [PSCredential]::new('fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
}
function Invoke-Discovery {
    param($ProviderName, $Target, $ApiPort, $Options)
    foreach ($hostName in $Target) {
        if ($hostName -ne 'failed') {
            [pscustomobject]@{ DeviceIP = $hostName; LinuxChecks = @(); ItemType = 'ActiveMonitor'; Name = 'fixture' }
        }
    }
}
function Export-DiscoveryRunnerPlan { param($Plan, $Path) Export-Clixml -InputObject @($Plan) -LiteralPath $Path }
function New-LinuxComplianceCheck { param($Target, $Category, $Check, $Status, $Value, $Detail) }
function Get-LinuxComplianceSummary { param($Checks) }
'@)
    $linuxSetup = Join-Path $linuxSetupDir 'Setup-Linux-Discovery.ps1'
    foreach ($case in @('complete', 'failed', 'partial')) {
        $linuxTargets = switch ($case) {
            'complete' { @('host') }
            'failed' { @('failed') }
            'partial' { @('host', 'failed') }
        }
        $failed = $false
        try {
            & $linuxSetup -Target $linuxTargets -Action None -NonInteractive -OutputPath $output `
                -PlanOutputPath (Join-Path $fixture "linux-$case.clixml")
        }
        catch {
            if ($_.Exception.Message -notmatch 'Linux discovery failed for failed') { throw }
            $failed = $true
        }
        Assert-True ($failed -eq ($case -ne 'complete')) "Linux runner reporting produced the wrong result for $case."
    }
    Write-Output 'PASS: Linux runner reports failed and partially failed collection'

    & {
        $ast = Get-TestAst (Join-Path $discovery 'Setup-HyperV-Discovery.ps1')
        $switch = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.SwitchStatementAst] -and $node.Condition.Extent.Text -eq '$currentChoice'
        }, $true)
        $clause = @($switch.Clauses | Where-Object { $_.Item1.Value -eq '1' })[0].Item2.Extent.Text
        $script:hypervScriptDir = Join-Path $fixture 'missing\discovery'
        $block = [scriptblock]::Create($clause.Substring(1, $clause.Length - 2).Replace('$PSScriptRoot', '$script:hypervScriptDir'))
        function Import-Module { [CmdletBinding()] param($Name, [switch]$Force) }
        function Connect-WUGDiscoveryServer { [CmdletBinding()] param($WUGServer, $WUGCredential, [switch]$NonInteractive) return $true }
        function Get-WUGCredential {
            [CmdletBinding()] param($Type, $SearchValue, $View)
            if ($script:hvCredentialExists) { return [pscustomobject]@{ id = 9; name = $SearchValue } }
        }
        function Add-WUGCredential {
            [CmdletBinding(SupportsShouldProcess)] param($Name, $Type, $WindowsUser, $WindowsPassword)
            $script:hvCredentialExists = $true
            return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 9 }) }
        }
        function Invoke-WUGDiscoverySync {
            [CmdletBinding(SupportsShouldProcess)] param($Plan, [switch]$LibraryOnly, [switch]$AssignmentsOnly, [switch]$StrictLibrary, $PollingIntervalSeconds, $PerfPollingIntervalMinutes)
            if ($LibraryOnly) {
                if ($script:hvCase -eq 'library') { return [pscustomobject]@{ Failed = 1 } }
                foreach ($item in $Plan) {
                    $type = if ($item.ItemType -eq 'ActiveMonitor') { 'active' } else { 'performance' }
                    $bags = @()
                    if ($item.MonitorType -eq 'Service') {
                        $fields = @{ ServiceInternalName = 'NTSERVICE:ServiceInternalName'; ServiceDisplayName = 'NTSERVICE:ServiceDisplayName'; ServiceRestartOnFailure = 'NTSERVICE:RestartOnFailure' }
                    } elseif ($item.MonitorType -eq 'PowerShell' -and $type -eq 'active') {
                        $fields = @{ PowerShellScriptText = 'PowerShell:ScriptText'; PowerShellScriptTimeout = 'PowerShell:ScriptTimeout'; PowerShellScriptImpersonateFlag = 'PowerShell:ScriptImpersonateFlag' }
                        $bags += [pscustomobject]@{ name = 'PowerShell:ScriptType'; value = '2' }
                    } elseif ($item.MonitorType -eq 'PowerShell') {
                        $fields = @{ ScriptText = 'Script:ScriptText'; ScriptTimeout = 'Script:ScriptTimeout'; ScriptImpersonateFlag = 'Script:ScriptImpersonateFlag' }
                        $bags += [pscustomobject]@{ name = 'Script:ScriptType'; value = '2' }
                    } else {
                        $fields = @{ WmiFormattedRelativePath = 'WMI:Counter-RelativePath'; WmiFormattedPropertyName = 'WMI:Counter-PropertyName'; WmiFormattedDisplayname = 'WMI:Counter-Displayname'; WmiFormattedInstanceName = 'WMI:Counter-InstanceName'; WmiFormattedTimeout = 'WMI:Counter-Timeout'; WmiFormattedDeviceAddress = 'Device:Address' }
                    }
                    foreach ($field in $fields.Keys) { $bags += [pscustomobject]@{ name = $fields[$field]; value = [string]$item.MonitorParams[$field] } }
                    if ($script:hvCase -eq 'mismatch') { $bags[0].value = 'wrong' }
                    if (-not $script:hvLibrary[$type].ContainsKey($item.Name)) {
                        $script:hvNextId++
                        $script:hvLibrary[$type][$item.Name] = [pscustomobject]@{ id = $script:hvNextId; propertyBags = $bags }
                        $script:hvEvents.Add('monitor')
                    }
                }
            }
            elseif ($AssignmentsOnly) {
                $script:hvEvents.Add('assignments')
                if ($script:hvCase -eq 'sync') { return [pscustomobject]@{ Failed = 1 } }
            }
            return [pscustomobject]@{ Failed = 0 }
        }
        function Get-WUGMonitorLibraryMap {
            param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames)
            return $script:hvLibrary[$Type]
        }
        function Get-WUGDevice {
            [CmdletBinding()] param($SearchValue, $View)
            if ($script:hvCase -eq 'lookup') { throw 'Fixture lookup failure' }
            if ($script:hvCase -eq 'ambiguous') {
                return @([pscustomobject]@{ id = 10; address = '192.0.2.1'; hostName = 'host' }, [pscustomobject]@{ id = 11; address = '192.0.2.1'; hostName = 'host' })
            }
            if ($script:hvDeviceExists) { return [pscustomobject]@{ id = 10; address = '192.0.2.1'; hostName = 'host' } }
        }
        function Add-WUGDeviceTemplate {
            [CmdletBinding(SupportsShouldProcess)] param($displayName, $DeviceAddress, $Hostname, $Brand, $CredentialWindows, [switch]$NoDefaultActiveMonitor, $ActiveMonitors, $PerformanceMonitors)
            Assert-True ($CredentialWindows -eq 'HyperV Windows - fixture' -and $NoDefaultActiveMonitor -and $ActiveMonitors.Count -eq 1 -and $PerformanceMonitors.Count -eq 1) 'Hyper-V device template omitted required settings.'
            $script:hvEvents.Add('device')
            $script:hvDeviceExists = $true
            return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 10 }) }
        }
        function Get-WUGDeviceCredential {
            [CmdletBinding()] param($DeviceId, $Type, $View)
            if ($script:hvCredentialAssigned) { return [pscustomobject]@{ id = 9 } }
        }
        function Set-WUGDeviceCredential {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $CredentialId, [switch]$Assign)
            $script:hvEvents.Add('credential-assignment')
            if ($script:hvCase -ne 'credential') { $script:hvCredentialAssigned = $true }
        }
        function Sync-WUGDiscoveryMonitorAssignments {
            param($DeviceId, $Type, $MonitorId, [switch]$VerifyOnly)
            $script:hvEvents.Add("verify-$Type")
            return [pscustomobject]@{ Failed = [int]($script:hvCase -eq 'verify'); Skipped = @($MonitorId).Count }
        }
        $HypervCred = [PSCredential]::new('fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
        $WUGServer = ''; $WUGCredential = $null; $NonInteractive = $true
        foreach ($case in @('new', 'existing', 'library', 'mismatch', 'lookup', 'ambiguous', 'credential', 'sync', 'verify', 'anchor')) {
            $script:hvCase = $case; $script:hvDeviceExists = $case -eq 'existing'; $script:hvCredentialExists = $false
            $script:hvCredentialAssigned = $false; $script:hvLibrary = @{ active = @{}; performance = @{} }
            $script:hvNextId = 100; $script:hvEvents = [Collections.Generic.List[string]]::new()
            $hostItems = @(
                [pscustomobject]@{ Name='host service'; ItemType='ActiveMonitor'; MonitorType='Service'; MonitorParams=@{ ServiceInternalName='vmms'; ServiceDisplayName='Hyper-V'; ServiceRestartOnFailure=0 }; Attributes=@{ Host='host' }; DeviceId=0 }
                [pscustomobject]@{ Name='host memory'; ItemType='PerformanceMonitor'; MonitorType='WmiFormatted'; MonitorParams=@{ WmiFormattedRelativePath='class'; WmiFormattedPropertyName='value'; WmiFormattedDisplayname='Memory'; WmiFormattedInstanceName=''; WmiFormattedTimeout=15 }; Attributes=@{ Host='host' }; DeviceId=0 }
            )
            $vmItems = @(
                [pscustomobject]@{ Name='VM status'; ItemType='ActiveMonitor'; MonitorType='PowerShell'; MonitorParams=@{ PowerShellScriptText='fixture'; PowerShellScriptTimeout=90; PowerShellScriptImpersonateFlag='1' }; Attributes=@{ VM='vm' }; DeviceId=0 }
                [pscustomobject]@{ Name='VM CPU'; ItemType='PerformanceMonitor'; MonitorType='PowerShell'; MonitorParams=@{ ScriptText='fixture'; ScriptTimeout=90; ScriptImpersonateFlag='1' }; Attributes=@{ VM='vm' }; DeviceId=0 }
            )
            $plan = @($hostItems) + @($vmItems)
            $devicePlan = [ordered]@{
                'host:host' = @{ Name='host'; IP='192.0.2.1'; Type='Host'; Items=$hostItems }
                'vm:host:vm' = @{ Name='vm'; IP=$null; Type='VM'; ParentHost='host'; MonitorHost=if ($case -eq 'anchor') { 'missing' } else { 'host' }; Items=$vmItems }
            }
            $failed = $false; $message = ''
            try { & $block } catch { $failed = $true; $message = $_.Exception.Message }
            Assert-True ($failed -eq ($case -notin @('new','existing'))) "Hyper-V push gave the wrong result for ${case}: $message"
            if ($case -in @('library','mismatch','lookup','ambiguous','anchor')) {
                Assert-True (-not $script:hvEvents.Contains('device')) "Hyper-V created a device after $case failure."
            }
            if ($case -in @('new','existing')) {
                Assert-True ($vmItems[0].DeviceId -eq 10 -and $vmItems[0].Attributes.Count -eq 0 -and $script:hvEvents.Contains('verify-active') -and $script:hvEvents.Contains('verify-performance')) 'Hyper-V omitted monitor verification or no-IP VM anchor.'
            }
            if ($case -eq 'new') {
                $script:hvEvents.Clear()
                & $block
                Assert-True (-not $script:hvEvents.Contains('monitor') -and -not $script:hvEvents.Contains('device') -and -not $script:hvEvents.Contains('credential-assignment')) 'Hyper-V rerun recreated existing resources.'
            }
        }
        Write-Output 'PASS: Hyper-V push reconciliation and failure handling'
    }

        & {
            $ast = Get-TestAst (Join-Path $discovery 'Setup-Bigleaf-Discovery.ps1')
            $fn = $ast.Find({
                param($node)
                $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Push-BigleafCompletePlan'
            }, $true)
            Assert-True ($null -ne $fn) 'Bigleaf strict push function is missing.'
            . ([scriptblock]::Create($fn.Extent.Text))
            function New-WUGDiscoveryCredential {
                [CmdletBinding(SupportsShouldProcess)] param($ProviderName, $CredentialName, $Username, $Password, $IgnoreCertErrors, [switch]$LibraryOnly, $DeviceId)
                if ($LibraryOnly) { $script:blEvents.Add('credential-library') }
                else {
                    $script:blEvents.Add('credential-assignment')
                    if ($script:blCase -eq 'credential') { throw 'Fixture credential assignment failure' }
                }
                return [pscustomobject]@{ CredentialId = 9 }
            }
            function Invoke-WUGDiscoverySync {
                [CmdletBinding(SupportsShouldProcess)] param($Plan, [switch]$LibraryOnly, [switch]$AssignmentsOnly, [switch]$StrictLibrary)
                if ($LibraryOnly) {
                    $script:blEvents.Add('library')
                    if ($script:blCase -eq 'library') { return [pscustomobject]@{ Failed = 1 } }
                    foreach ($item in $Plan) {
                        if ($script:blLibrary.ContainsKey($item.Name)) { continue }
                        $params = $item.MonitorParams
                        $values = @{
                            'MonRestApi:RestUrl' = $params.RestApiUrl; 'MonRestApi:HttpMethod' = 'GET'
                            'MonRestApi:HttpTimeoutMs' = '15000'; 'MonRestApi:IgnoreCertErrors' = '0'
                            'MonRestApi:UseAnonymousAccess' = '0'; 'MonRestApi:CustomHeader' = ''
                            'MonRestApi:DownIfResponseCodeIsIn' = $params.RestApiDownIfResponseCodeIsIn
                            'MonRestApi:ComparisonList' = $params.RestApiComparisonList; 'Cred:Type' = '8192'
                        }
                        if ($script:blCase -eq 'mismatch') { $values['MonRestApi:RestUrl'] = 'wrong' }
                        $bags = @($values.Keys | ForEach-Object { [pscustomobject]@{ name = $_; value = $values[$_] } })
                        $script:blLibrary[$item.Name] = [pscustomobject]@{ id = 21; propertyBags = $bags }
                    }
                } else {
                    $script:blEvents.Add('assignments')
                    if ($script:blCase -eq 'sync') { return [pscustomobject]@{ Failed = 1 } }
                }
                return [pscustomobject]@{ Failed = 0 }
            }
            function Get-WUGMonitorLibraryMap { param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames) return $script:blLibrary }
            function Get-WUGAPIResponse {
                [CmdletBinding()] param($Uri, $Method)
                if ($script:blCase -eq 'lookup') { throw 'Fixture device lookup failure' }
                if ($script:blCase -eq 'incomplete') { return [pscustomobject]@{ data = [pscustomobject]@{} } }
                if ($script:blCase -eq 'truncated') { return [pscustomobject]@{ data = [pscustomobject]@{ devices=@() }; paging = [pscustomobject]@{ totalPages=2 } } }
                if ($script:blCase -eq 'repeated') { return [pscustomobject]@{ data = [pscustomobject]@{ devices=@() }; paging = [pscustomobject]@{ nextPageId='repeat' } } }
                $devices = @()
                if ($script:blCase -eq 'ambiguous') {
                    $devices = @([pscustomobject]@{ id = 10; displayName = 'site' }, [pscustomobject]@{ id = 11; displayName = 'site (Bigleaf)' })
                } elseif ($script:blExists) {
                    $devices = @([pscustomobject]@{ id = 10; name = 'site (Bigleaf)'; networkAddress = '192.0.2.1' })
                }
                return [pscustomobject]@{ data = [pscustomobject]@{ devices=$devices } }
            }
            function Add-WUGDeviceTemplate {
                [CmdletBinding(SupportsShouldProcess)] param($displayName, $DeviceAddress, $Hostname, $Brand, [switch]$NoDefaultActiveMonitor, $CredentialRestApi, $ActiveMonitors)
                Assert-True ($NoDefaultActiveMonitor -and $CredentialRestApi -eq 'Bigleaf API' -and @($ActiveMonitors).Count -eq 1) 'Bigleaf template omitted credential or monitor.'
                $script:blEvents.Add('device')
                $script:blExists = $true
                return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 10 }) }
            }
            function Sync-WUGDiscoveryMonitorAssignments {
                param($DeviceId, $Type, $MonitorId, [switch]$VerifyOnly)
                $script:blEvents.Add('verify')
                return [pscustomobject]@{ Failed = [int]($script:blCase -eq 'verify'); Skipped = @($MonitorId).Count }
            }
            $credential = [PSCredential]::new('fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
            foreach ($case in @('new', 'existing', 'library', 'mismatch', 'lookup', 'incomplete', 'truncated', 'repeated', 'ambiguous', 'missing-ip', 'credential', 'sync', 'verify')) {
                $script:blCase = $case; $script:blExists = $case -eq 'existing'; $script:blLibrary = @{}
                $script:blEvents = [Collections.Generic.List[string]]::new()
                $item = [pscustomobject]@{ Name='site-health'; ItemType='ActiveMonitor'; MonitorType='RestApi'; DeviceId=0; Attributes=@{}; MonitorParams=@{
                    RestApiUrl='https://api.bigleaf.net/v2/status?site_id=1'
                    RestApiDownIfResponseCodeIsIn='[401,403]'; RestApiComparisonList='fixture'
                } }
                $devices = [ordered]@{ 'site:1' = @{ Name='site'; IP=if ($case -eq 'missing-ip') { '' } else { '192.0.2.1' }; Items=@($item) } }
                $failed = $false; $message = ''
                try { $null = Push-BigleafCompletePlan -DevicePlan $devices -Plan @($item) -Credential $credential }
                catch { $failed = $true; $message = $_.Exception.Message }
                Assert-True ($failed -eq ($case -notin @('new', 'existing'))) "Bigleaf strict push gave the wrong result for ${case}: $message"
                if ($case -in @('library', 'mismatch', 'lookup', 'incomplete', 'truncated', 'repeated', 'ambiguous', 'missing-ip')) {
                    Assert-True (-not $script:blEvents.Contains('device')) "Bigleaf created a device after $case failure."
                }
                if ($case -eq 'new') {
                    Assert-True ($script:blEvents.IndexOf('library') -lt $script:blEvents.IndexOf('device') -and $script:blEvents.Contains('verify')) 'Bigleaf push omitted library-first sequencing or verification.'
                    $script:blEvents.Clear()
                    $null = Push-BigleafCompletePlan -DevicePlan $devices -Plan @($item) -Credential $credential
                    Assert-True (-not $script:blEvents.Contains('device')) 'Bigleaf rerun recreated the device.'
                }
            }
            Write-Output 'PASS: Bigleaf strict push reconciliation and failure handling'
        }

        $bigleafSetupDir = Join-Path $fixture 'bigleaf-setup'
        $null = New-Item -ItemType Directory -Path $bigleafSetupDir
        Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-Bigleaf-Discovery.ps1') -Destination $bigleafSetupDir
        [IO.File]::WriteAllText((Join-Path $bigleafSetupDir 'DiscoveryProvider-Bigleaf.ps1'), '# fixture provider')
        [IO.File]::WriteAllText((Join-Path $bigleafSetupDir 'DiscoveryHelpers.ps1'), @'
function Resolve-DiscoveryCredential {
        param($Name, $CredType, $ProviderLabel, [switch]$NonInteractive)
        return [PSCredential]::new('fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
}
function Invoke-Discovery {
        param($ProviderName, $Target, $Credential)
        if ($global:BigleafSetupCase -eq 'empty') { return }
        return [pscustomobject]@{
            Name='site-health'; ItemType='ActiveMonitor'; MonitorType='RestApi'; DeviceId=0
            DeviceName=$Target; DeviceIP=$Target; ProviderName='Bigleaf'; UniqueKey='fixture'; Tags=@()
            Attributes=@{ 'Bigleaf.SiteId'='1'; 'Bigleaf.SiteName'='site'; 'Bigleaf.SiteIP'='192.0.2.1'; 'Bigleaf.Status'='healthy' }
            MonitorParams=@{ RestApiUrl='https://api.bigleaf.net/v2/status?site_id=1'; RestApiDownIfResponseCodeIsIn='[401,403]'; RestApiComparisonList='fixture' }
        }
}
function Export-DiscoveryRunnerPlan { param($Plan, $Path) Export-Clixml -InputObject @($Plan) -LiteralPath $Path }
function Export-DiscoveryPlan {
    [CmdletBinding()] param([Parameter(ValueFromPipeline)]$Item, $Format, $Path, [switch]$IncludeParams)
    process { Set-Content -LiteralPath $Path -Value 'fixture' }
}
function Test-Path {
    [CmdletBinding()] param($Path, $LiteralPath)
    if ($Path -like '*\Ipswitch\WhatsUp\Html\NmConsole') { return $false }
    if ($LiteralPath) { return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath }
    return Microsoft.PowerShell.Management\Test-Path -Path $Path
}
function Export-DynamicDashboardHtml {
    param($Data, $OutputPath, $ReportTitle, $CardField, $StatusField)
    $global:BigleafDashboardRow = @($Data)[0]
    Set-Content -LiteralPath $OutputPath -Value 'fixture'
}
function Import-Module { [CmdletBinding()] param($Name, [switch]$Force) }
function Connect-WUGDiscoveryServer {
        [CmdletBinding()] param($WUGServer, $WUGCredential, [switch]$NonInteractive)
        $global:BigleafSetupEvents.Add("connect:$WUGServer")
        return $true
}
function New-WUGDiscoveryCredential {
        [CmdletBinding(SupportsShouldProcess)] param($ProviderName, $CredentialName, $Username, $Password, $IgnoreCertErrors, [switch]$LibraryOnly, $DeviceId)
        $global:BigleafSetupEvents.Add('credential')
        return [pscustomobject]@{ CredentialId=9 }
}
function Invoke-WUGDiscoverySync {
        [CmdletBinding(SupportsShouldProcess)] param($Plan, [switch]$LibraryOnly, [switch]$AssignmentsOnly, [switch]$StrictLibrary)
        if ($LibraryOnly) {
            $global:BigleafSetupEvents.Add('library')
            $p = $Plan[0].MonitorParams
            $values = @{ 'MonRestApi:RestUrl'=$p.RestApiUrl; 'MonRestApi:HttpMethod'='GET'; 'MonRestApi:HttpTimeoutMs'='15000'; 'MonRestApi:IgnoreCertErrors'='0'; 'MonRestApi:UseAnonymousAccess'='0'; 'MonRestApi:CustomHeader'=''; 'MonRestApi:DownIfResponseCodeIsIn'=$p.RestApiDownIfResponseCodeIsIn; 'MonRestApi:ComparisonList'=$p.RestApiComparisonList; 'Cred:Type'='8192' }
            $bags = @($values.Keys | ForEach-Object { [pscustomobject]@{ name=$_; value=$values[$_] } })
            $global:BigleafSetupLibrary = @{ 'site-health' = [pscustomobject]@{ id=21; propertyBags=$bags } }
        } else { $global:BigleafSetupEvents.Add('assignments') }
        return [pscustomobject]@{ Failed=0 }
}
function Get-WUGMonitorLibraryMap { param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames) return $global:BigleafSetupLibrary }
function Get-WUGAPIResponse {
    [CmdletBinding()] param($Uri, $Method)
    return [pscustomobject]@{ data=[pscustomobject]@{ devices=@() } }
}
function Add-WUGDeviceTemplate {
        [CmdletBinding(SupportsShouldProcess)] param($displayName, $DeviceAddress, $Hostname, $Brand, [switch]$NoDefaultActiveMonitor, $CredentialRestApi, $ActiveMonitors)
        $global:BigleafSetupEvents.Add('device')
        return [pscustomobject]@{ idMap=@([pscustomobject]@{ resultId=10 }) }
}
function Sync-WUGDiscoveryMonitorAssignments {
        param($DeviceId, $Type, $MonitorId, [switch]$VerifyOnly)
        return [pscustomobject]@{ Failed=0; Skipped=@($MonitorId).Count }
}
'@)
        $bigleafSetup = Join-Path $bigleafSetupDir 'Setup-Bigleaf-Discovery.ps1'
        foreach ($case in @('success', 'empty')) {
            $global:BigleafSetupCase = $case
            $global:BigleafSetupEvents = [Collections.Generic.List[string]]::new()
            $bigleafPlanPath = Join-Path $fixture "bigleaf-$case.clixml"
            $failed = $false
            try {
                & $bigleafSetup -Target bigleaf -Action PushToWUG -RequireCompletePush -NonInteractive `
                    -OutputPath $output -PlanOutputPath $bigleafPlanPath -ErrorAction Stop | Out-Null
            } catch { $failed = $true }
            Assert-True ($failed -eq ($case -eq 'empty')) "Bigleaf setup gave the wrong result for $case."
            if ($case -eq 'empty') { Assert-True ($global:BigleafSetupEvents.Count -eq 0) 'Bigleaf contacted WUG after empty discovery.' }
            else {
                Assert-True ((Test-Path -LiteralPath $bigleafPlanPath) -and $global:BigleafSetupEvents.Contains('connect:') -and
                    $global:BigleafSetupEvents.Contains('device') -and $global:BigleafSetupEvents.Contains('assignments')) 'Bigleaf setup omitted plan export, saved connection, or strict push.'
            }
        }
        Write-Output 'PASS: Bigleaf mocked setup strict push end to end'
        $global:BigleafSetupCase = 'success'
        $bigleafReportPlan = Join-Path $fixture 'bigleaf-report.clixml'
        & $bigleafSetup -Target bigleaf -Action ExportJSON -NonInteractive -OutputPath $output -PlanOutputPath $bigleafReportPlan
        Assert-True ((Test-Path -LiteralPath $bigleafReportPlan) -and (Test-Path -LiteralPath (Join-Path $output 'bigleaf-discovery-plan.json'))) 'Bigleaf reporting did not export its plan.'
        & $bigleafSetup -Target bigleaf -Action Dashboard -NonInteractive -OutputPath $output -PlanOutputPath $bigleafReportPlan
        Assert-True ((Test-Path -LiteralPath (Join-Path $output 'Bigleaf-Dashboard.html')) -and $global:BigleafDashboardRow.Status -eq 'healthy') 'Bigleaf dashboard omitted site health.'
        Remove-Variable -Name BigleafDashboardRow -Scope Global

        & {
            $ast = Get-TestAst (Join-Path $discovery 'Setup-Bigleaf-Discovery.ps1')
            $preflight = $ast.Find({
                param($node)
                $node -is [Management.Automation.Language.ForEachStatementAst] -and
                    $node.Extent.Text -match '^\s*foreach \(\$key in \$newDeviceKeys\)' -and
                    $node.Extent.Text -match 'TryParse'
            }, $true)
            Assert-True ($null -ne $preflight) 'Bigleaf IPv4 preflight is missing.'
            $block = [scriptblock]::Create($preflight.Extent.Text)
            $newDeviceKeys = @('site')
            foreach ($address in @('', '0.0.0.0', 'site.example', '2001:db8::1')) {
                $devicePlan = @{ site = @{ Name = 'fixture'; IP = $address } }
                $blocked = $false
                try { & $block } catch { $blocked = $_.Exception.Message -match 'no usable IPv4' }
                Assert-True $blocked "Bigleaf accepted invalid new device address '$address'."
            }
            $devicePlan = @{ site = @{ Name = 'fixture'; IP = '192.0.2.42' } }
            & $block
            $lookup = $ast.Find({
                param($node)
                $node -is [Management.Automation.Language.ForEachStatementAst] -and
                    $node.Extent.Text -match '^\s*foreach \(\$key in \$deviceKeys\)' -and
                    $node.Extent.Text -match 'Get-WUGDevice -SearchValue'
            }, $true)
            Assert-True ($null -ne $lookup) 'Bigleaf device lookup is missing.'
            $lookupBlock = [scriptblock]::Create($lookup.Extent.Text)
            function Get-WUGDevice {
                [CmdletBinding()] param($SearchValue)
                if ($script:bigleafLookup -eq 'error') { Write-Error 'fixture lookup failure'; return }
                if ($script:bigleafLookup -eq 'ambiguous') {
                    return @([pscustomobject]@{ id = 1; displayName = 'fixture' }, [pscustomobject]@{ id = 2; displayName = 'fixture (Bigleaf)' })
                }
                return [pscustomobject]@{ id = 1; displayName = 'fixture' }
            }
            $deviceKeys = @('site')
            foreach ($case in @('error', 'ambiguous', 'success')) {
                $script:bigleafLookup = $case
                $existingDevices = @{}; $wugDeviceMap = @{}
                $newDeviceKeys = [Collections.Generic.List[string]]::new()
                $stats = @{ DevicesFound = 0 }
                $blocked = $false
                try { & $lookupBlock } catch { $blocked = $true }
                Assert-True ($blocked -eq ($case -ne 'success')) "Bigleaf device lookup gave the wrong result for $case."
                if ($case -eq 'success') { Assert-True ($wugDeviceMap.site -eq 1) 'Bigleaf omitted the existing WUG device.' }
            }
            Write-Output 'PASS: Bigleaf new-device IPv4 preflight'
        }

    foreach ($provider in @('Docker', 'F5', 'Fortinet', 'GCP')) {
        $ast = Get-TestAst (Join-Path $discovery "Setup-$provider-Discovery.ps1")
        $commands = @($ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.CommandAst] -and
                $node.GetCommandName() -eq 'Copy-Item' -and $node.Extent.Text -match '\$wugDashPath'
        }, $true))
        Assert-True ($commands.Count -eq 1) "Expected one dashboard copy for $provider."
        $dashPath = 'generated.html'
        $wugDashPath = 'published.html'
        & ([scriptblock]::Create($commands[0].Extent.Text))
    }
    Write-Output 'PASS: dashboard copy paths'

    $script:assignments = [Collections.Generic.List[object]]::new()
    $deviceKeys = @('old', 'new')
    $existingDevices = @{ old = 10 }
    $wugDeviceMap = @{ old = 10; new = 20 }
    $existingActiveNames = @{ active = 101 }
    $existingPerfNames = @{ perf = 201; other = 202 }
    $items = @(
        [pscustomobject]@{ ItemType = 'ActiveMonitor'; Name = 'active' }
        [pscustomobject]@{ ItemType = 'PerformanceMonitor'; Name = 'perf' }
        [pscustomobject]@{ ItemType = 'PerformanceMonitor'; Name = 'other' }
    )
    $devicePlan = @{ old = @{ Name = 'old'; Items = $items }; new = @{ Name = 'new'; Items = $items } }
    $nutanixCredId = $null; $redfishCredId = 9; $wugAzCredId = $null; $wugRestCredId = $null
    $existIdx = 0; $MaxPerformanceMonitorsPerDevice = 1
    foreach ($provider in @('Nutanix', 'Redfish', 'Azure')) {
        $ast = Get-TestAst (Join-Path $discovery "Setup-$provider-Discovery.ps1")
        $loops = @($ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.ForEachStatementAst] -and
                $node.Extent.Text -match '^foreach \(\$key in \$(deviceKeys|existingDevices.Keys)\)' -and
                $node.Extent.Text -match 'Sync-WUGDiscoveryMonitorAssignments'
        }, $true))
        Assert-True ($loops.Count -eq 1) "Expected one assignment loop for $provider."
        $script:assignments.Clear()
        & ([scriptblock]::Create($loops[0].Extent.Text))
        $active = @($script:assignments | Where-Object { $_.DeviceId -eq 10 -and $_.Type -eq 'active' })
        $perf = @($script:assignments | Where-Object { $_.DeviceId -eq 10 -and $_.Type -eq 'performance' })
        Assert-True ($active.Count -eq 1 -and $active[0].Ids[0] -eq 101) "$provider omitted existing-device active monitors."
        Assert-True ($perf.Count -eq 1 -and $perf[0].Ids[0] -eq 201) "$provider omitted existing-device performance monitors."
        $expected = switch ($provider) { 'Nutanix' { 5 } 'Redfish' { 10 } 'Azure' { 60 } }
        Assert-True ($perf[0].Interval -eq $expected) "$provider changed its polling interval."
        if ($provider -eq 'Azure') { Assert-True ($perf[0].Ids.Count -eq 1) 'Azure monitor cap was not preserved.' }
        if ($provider -eq 'Nutanix') {
            Assert-True (@($script:assignments | Where-Object { $_.DeviceId -eq 20 -and $_.Type -eq 'performance' }).Count -eq 1) 'Nutanix omitted new-device performance monitors.'
        }
    }
    Write-Output 'PASS: existing-device assignment synchronization'

    & {
        $ast = Get-TestAst (Join-Path $discovery 'Setup-MSCluster-Discovery.ps1')
        $credentialFunction = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Get-MSClusterWUGCredential'
        }, $true)
        Assert-True ($null -ne $credentialFunction) 'MSCluster credential reconciliation function was not found.'
        . ([scriptblock]::Create($credentialFunction.Extent.Text))
        $defaultUser = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.IfStatementAst] -and
                $node.Extent.Text -match '^\s*if \(-not \$WUGWindowsUser\)'
        }, $true)
        $wmiCred = [PSCredential]::new('domain\fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
        $WUGWindowsUser = ''
        . ([scriptblock]::Create($defaultUser.Extent.Text))
        Assert-True ($WUGWindowsUser -eq 'domain\fixture') 'MSCluster did not default to the WMI username.'
        function Get-WUGCredential {
            [CmdletBinding()] param($SearchValue, $Type)
            if ($script:clusterCase -eq 'lookup') { throw 'Fixture credential lookup failed.' }
            if ($script:clusterCase -eq 'new') { return }
            $found = [pscustomobject]@{ name = $SearchValue; id = 9 }
            if ($script:clusterCase -eq 'duplicate') { return @($found, $found) }
            return $found
        }
        function Add-WUGCredential {
            [CmdletBinding(SupportsShouldProcess)] param($Name, $Description, $Type, $WindowsUser, $WindowsPassword)
            Assert-True ($WindowsUser -eq 'domain\fixture') 'MSCluster created the credential with the wrong username.'
            $script:clusterCreates++
            return [pscustomobject]@{ id = 9 }
        }
        function Get-WUGAPIResponse { throw 'MSCluster must not overwrite an existing credential.' }
        $clusterName = 'fixture'
        foreach ($case in @('existing', 'new', 'duplicate', 'lookup')) {
            $script:clusterCase = $case; $script:clusterCreates = 0
            $failed = $false
            try { $null = Get-MSClusterWUGCredential -Name 'fixture' -UserName $WUGWindowsUser -Credential $wmiCred } catch { $failed = $true }
            Assert-True ($failed -eq ($case -in @('duplicate', 'lookup'))) "MSCluster credential reconciliation gave the wrong result for $case."
            if ($case -eq 'existing') { Assert-True ($script:clusterCreates -eq 0) 'MSCluster changed an existing credential.' }
            if ($case -eq 'new') { Assert-True ($script:clusterCreates -eq 1) 'MSCluster did not create its Windows credential.' }
        }
        Write-Output 'PASS: MSCluster credential reuse and failure handling'
    }

    & {
        $ast = Get-TestAst (Join-Path $discovery 'Setup-MSCluster-Discovery.ps1')
        foreach ($name in @('Sync-MSClusterPrimaryInterface', 'Sync-MSClusterDeviceInterfaces')) {
            $definition = $ast.Find({
                param($node)
                $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
            }, $true)
            Assert-True ($null -ne $definition) "Missing MSCluster interface helper $name."
            . ([scriptblock]::Create($definition.Extent.Text))
        }
        function Get-WUGDeviceInterface {
            [CmdletBinding()] param($DeviceId, [switch]$Default)
            if ($script:interfaceCase -eq 'lookup-error') { throw 'interface lookup failed' }
            if ($Default) { return @($script:clusterInterfaces | Where-Object { $_.defaultInterface }) }
            return $script:clusterInterfaces
        }
        function Set-WUGDeviceInterface {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $InterfaceId, $NetworkAddress, $NetworkName, $IsDefault, $PollUsingName)
            $script:interfaceSets++
            if ($script:interfaceCase -eq 'no-confirm') { return }
            $entry = @($script:clusterInterfaces | Where-Object { $_.interfaceId -eq $InterfaceId })[0]
            if ($IsDefault) {
                foreach ($iface in $script:clusterInterfaces) { $iface.defaultInterface = $false }
                $entry.defaultInterface = $true
            }
            if ($NetworkAddress) { $entry.address = $NetworkAddress }
            if ($NetworkName) { $entry.hostName = $NetworkName }
            if ($PSBoundParameters.ContainsKey('PollUsingName')) { $entry.pollUsingName = $PollUsingName }
        }
        function Add-WUGDeviceInterface {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $Address, $HostName, $PollUsingName)
            if ($script:interfaceCase -eq 'add-error') { throw 'interface add failed' }
            $script:clusterInterfaces += [pscustomobject]@{
                interfaceId = 'new'; address = $Address; hostName = $HostName
                defaultInterface = $false; pollUsingName = $PollUsingName
            }
        }
        foreach ($case in @('same', 'promote', 'replace', 'no-confirm', 'lookup-error', 'no-default')) {
            $script:interfaceCase = $case; $script:interfaceSets = 0
            $script:clusterInterfaces = @([pscustomobject]@{
                interfaceId = 'old'; address = '192.0.2.1'; hostName = 'old'
                defaultInterface = ($case -ne 'no-default'); pollUsingName = $false
            })
            if ($case -eq 'promote') {
                $script:clusterInterfaces += [pscustomobject]@{
                    interfaceId = 'existing'; address = '192.0.2.2'; hostName = 'role'
                    defaultInterface = $false; pollUsingName = $true
                }
            }
            $desired = if ($case -eq 'same') { '192.0.2.1' } else { '192.0.2.2' }
            $failed = $false
            try { Sync-MSClusterPrimaryInterface -DeviceId 10 -DeviceName 'role' -Address $desired }
            catch { $failed = $true }
            Assert-True ($failed -eq ($case -in @('no-confirm', 'lookup-error', 'no-default'))) "Unexpected primary interface result for $case."
            if ($case -eq 'same') { Assert-True ($script:interfaceSets -eq 0) 'Unchanged default interface was updated.' }
            if ($case -eq 'promote') {
                Assert-True ($script:clusterInterfaces[0].address -eq '192.0.2.1' -and
                    $script:clusterInterfaces[1].defaultInterface) 'Existing failover interface was not promoted.'
            }
            if ($case -eq 'replace') { Assert-True ($script:clusterInterfaces[0].address -eq $desired) 'Changed VIP was not applied.' }
        }
        $script:interfaceCase = 'multi'
        $script:clusterInterfaces = @([pscustomobject]@{
            interfaceId = 'old'; address = '192.0.2.1'; hostName = 'wrong'
            defaultInterface = $true; pollUsingName = $true
        })
        Sync-MSClusterDeviceInterfaces -DeviceId 10 -DeviceName 'role' -Addresses @('192.0.2.1', '192.0.2.2')
        Assert-True ($script:clusterInterfaces.Count -eq 2 -and $script:clusterInterfaces[0].hostName -eq 'role' -and
            $script:clusterInterfaces[1].pollUsingName) 'Multi-subnet interfaces were not reconciled for hostname polling.'
        $script:interfaceCase = 'add-error'
        $failed = $false
        try { Sync-MSClusterDeviceInterfaces -DeviceId 10 -DeviceName 'role' -Addresses @('192.0.2.1', '192.0.2.3') }
        catch { $failed = $_.Exception.Message -match 'interface add failed' }
        Assert-True $failed 'MSCluster hid an interface creation failure.'
        Write-Output 'PASS: MSCluster failover interface reconciliation'
    }

    & {
        $ast = Get-TestAst (Join-Path $discovery 'Setup-MSCluster-Discovery.ps1')
        $definition = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Wait-MSClusterDeviceScans'
        }, $true)
        . ([scriptblock]::Create($definition.Extent.Text))
        function Start-Sleep { param($Seconds) }
        function Get-WUGAPIResponse {
            [CmdletBinding()] param($Uri, $Method)
            $script:scanCalls++
            switch ($script:scanCase) {
                'error' { throw 'scan lookup failed' }
                'invalid' { return [pscustomobject]@{ paging = @{} } }
                'repeat' { return [pscustomobject]@{ data = @(); paging = @{ nextPageId = 'repeat' } } }
                default {
                    if ($script:scanCalls -eq 1) {
                        return [pscustomobject]@{ data = @([pscustomobject]@{ id = 'unrelated' }); paging = @{ nextPageId = 'next' } }
                    }
                    if ($script:scanCalls -eq 2) {
                        return [pscustomobject]@{ data = @([pscustomobject]@{ id = 'our-scan' }); paging = @{} }
                    }
                    return [pscustomobject]@{ data = @([pscustomobject]@{ id = 'unrelated' }); paging = @{} }
                }
            }
        }
        foreach ($case in @('success', 'error', 'invalid', 'repeat')) {
            $script:scanCase = $case; $script:scanCalls = 0; $failed = $false
            try { Wait-MSClusterDeviceScans -ScanId @('our-scan') -TimeoutMinutes 1 }
            catch { $failed = $true }
            Assert-True ($failed -eq ($case -ne 'success')) "Unexpected scan wait result for $case."
            if ($case -eq 'success') { Assert-True ($script:scanCalls -eq 3) 'Scan wait did not follow pages or ignored the requested scan.' }
        }
        Write-Output 'PASS: MSCluster paginated rescan failure handling'
    }

    & {
        function New-CimSessionOption { [CmdletBinding()] param($Protocol) return 'fixture' }
        function New-CimSession { [CmdletBinding()] param($ComputerName, $Credential, $SessionOption) throw 'fixture seed unavailable' }
        function Start-Sleep { param($Seconds, $Milliseconds) }
        function Get-CimInstance {
            [CmdletBinding()] param($Namespace, $ClassName, $Query, $CimSession)
            switch ($ClassName) {
                'MSCluster_Cluster' { return [pscustomobject]@{ Name = 'fixture-cluster' } }
                'MSCluster_Node' {
                    return @([pscustomobject]@{ Name = 'localhost'; State = 0 },
                        [pscustomobject]@{ Name = 'node2'; State = 0 })
                }
                'MSCluster_NetworkInterface' {
                    return @([pscustomobject]@{ Node = 'localhost'; Address = '192.0.2.1' },
                        [pscustomobject]@{ Node = 'node2'; Address = '192.0.2.2' })
                }
                'MSCluster_Resource' {
                    if ($global:clusterSetupCase -eq 'resources') { throw 'resource inventory unavailable' }
                    if ($global:clusterSetupCase -eq 'properties') {
                        return [pscustomobject]@{ Name = 'VIP'; Type = 'IP Address'; OwnerGroup = 'Application'; State = 2; PrivateProperties = @{} }
                    }
                }
                'MSCluster_ResourceGroup' { if ($global:clusterSetupCase -eq 'groups') { throw 'group inventory unavailable' } }
            }
        }
        function Get-WmiObject { [CmdletBinding()] param($Namespace, $Class, $Filter, $ComputerName, $Credential) }
        function Import-Module { [CmdletBinding()] param($Name, [switch]$Force) throw 'fixture WUG boundary reached' }
        $credential = [PSCredential]::new('domain\fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
        try {
        foreach ($case in @('fallback', 'unrelated', 'resources', 'groups', 'properties')) {
            $global:clusterSetupCase = $case
            $targets = switch ($case) {
                'fallback' { @('node2', 'localhost') }
                'unrelated' { @('unrelated', 'localhost') }
                default { @('localhost') }
            }
            $message = ''
            try {
                & (Join-Path $discovery 'Setup-MSCluster-Discovery.ps1') -Target $targets -Credential $credential `
                    -Action PushToWUG -NonInteractive -OutputPath $output -ErrorAction Stop | Out-Null
            }
            catch { $message = $_.Exception.Message }
            if ($case -eq 'fallback') {
                Assert-True ($message -match 'fixture WUG boundary reached') "MSCluster did not accept a covered fallback seed: $message"
            }
            elseif ($case -eq 'unrelated') {
                Assert-True ($message -match 'did not cover target.*unrelated') "MSCluster accepted an uncovered seed: $message"
            }
            else {
                Assert-True ($message -match 'No MSCluster plan was discovered') "MSCluster accepted incomplete $case inventory: $message"
            }
        }
        }
        finally { Remove-Variable -Name clusterSetupCase -Scope Global -ErrorAction SilentlyContinue }
        Write-Output 'PASS: MSCluster mocked setup discovery and push preflight'
    }

    & {
        $clusterDir = Join-Path $fixture 'cluster-e2e\helpers\discovery'
        $null = New-Item -ItemType Directory -Path $clusterDir -Force
        foreach ($file in @('Setup-MSCluster-Discovery.ps1', 'DiscoveryProvider-MSCluster.ps1', 'DiscoveryHelpers.ps1')) {
            Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery $file) -Destination (Join-Path $clusterDir $file)
        }
        Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path (Split-Path $discovery -Parent) 'DiscoveryCertificateValidation.ps1') -Destination (Split-Path $clusterDir -Parent)
        $reportsDir = Join-Path (Split-Path $clusterDir -Parent) 'reports'
        $null = New-Item -ItemType Directory -Path $reportsDir -Force
        Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $root 'helpers\reports\DashboardPublishingHelpers.ps1') -Destination $reportsDir
        function Import-Module { [CmdletBinding()] param($Name, [switch]$Force) }
        function Start-Sleep { param($Seconds, $Milliseconds) }
        function Get-CimInstance {
            [CmdletBinding()] param($Namespace, $ClassName, $Query, $CimSession)
            switch ($ClassName) {
                'MSCluster_Cluster' { return [pscustomobject]@{ Name = 'fixture-cluster' } }
                'MSCluster_Node' { return @([pscustomobject]@{ Name = 'localhost'; State = 0 }, [pscustomobject]@{ Name = 'node2'; State = 0 }) }
                'MSCluster_NetworkInterface' {
                    return @([pscustomobject]@{ Node = 'localhost'; Address = '192.0.2.1' },
                        [pscustomobject]@{ Node = 'node2'; Address = '192.0.2.2' })
                }
                'MSCluster_Resource' {
                    if ($global:clusterE2E.Case -eq 'role-device') {
                        return @(
                            [pscustomobject]@{ Name = 'VIP A'; Type = 'IP Address'; OwnerGroup = 'Application'; OwnerNode = 'localhost'; State = 2; PrivateProperties = @{ Address = '192.0.2.3' } }
                            [pscustomobject]@{ Name = 'VIP B'; Type = 'IP Address'; OwnerGroup = 'Application'; OwnerNode = 'localhost'; State = 3; PrivateProperties = @{ Address = '192.0.3.3' } }
                            [pscustomobject]@{ Name = 'Application Name'; Type = 'Network Name'; OwnerGroup = 'Application'; OwnerNode = 'localhost'; State = 2; PrivateProperties = @{ DnsName = 'application.example' } }
                        )
                    }
                }
            }
        }
        function Get-WmiObject { [CmdletBinding()] param($Namespace, $Class, $Filter, $ComputerName, $Credential) }
        function Get-WUGCredential {
            [CmdletBinding()] param($SearchValue, $Type)
            $global:clusterE2E.Events.Add('credential')
            if ($global:clusterE2E.Case -eq 'credential') { throw 'fixture credential error' }
            return [pscustomobject]@{ id = 9; name = $SearchValue }
        }
        function Add-WUGCredential { [CmdletBinding(SupportsShouldProcess)] param() throw 'Existing credential must not be changed.' }
        function Get-WUGDevice {
            [CmdletBinding()] param($SearchValue)
            $global:clusterE2E.Events.Add("lookup:$SearchValue")
            if ($global:clusterE2E.Case -eq 'lookup' -and $SearchValue -eq '192.0.2.2') { throw 'fixture device lookup error' }
            if ($global:clusterE2E.Case -eq 'same-id' -and $SearchValue -eq 'node2') {
                return [pscustomobject]@{ id = 10; displayName = 'node2'; hostName = 'node2'; address = '192.0.2.2' }
            }
            return @($global:clusterE2E.Devices.Values | Where-Object {
                $_.address -eq $SearchValue -or $_.displayName -eq $SearchValue -or $_.hostName -eq $SearchValue
            })
        }
        function Add-WUGDeviceTemplate {
            [CmdletBinding(SupportsShouldProcess)]
            param($displayName, $DeviceAddress, $Hostname, $Brand, $OS, $Note, $GroupName, [switch]$NoDefaultActiveMonitor, $CredentialWindows)
            Assert-True ($NoDefaultActiveMonitor -and $CredentialWindows -eq 'MSCluster WMI - fixture-cluster') 'MSCluster template omitted credential or monitor policy.'
            Assert-True ($global:clusterE2E.Events.Contains('lookup:node2') -and $global:clusterE2E.Events.Contains('library')) 'MSCluster created a device before prechecking all devices and its library.'
            $global:clusterE2E.Events.Add('create')
            if ($global:clusterE2E.Case -eq 'creation-unconfirmed') { return }
            $id = if ($displayName -eq 'node2') { '20' } else { '30' }
            $global:clusterE2E.Devices[$id] = [pscustomobject]@{ id = [int]$id; displayName = $displayName; hostName = $Hostname; address = $DeviceAddress }
            $global:clusterE2E.Interfaces[$id] = @([pscustomobject]@{ interfaceId = $id; address = $DeviceAddress; hostName = $Hostname; defaultInterface = $true; pollUsingName = $false })
            $global:clusterE2E.Credentials[$id] = 9
            return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = [int]$id }) }
        }
        function Get-WUGDeviceInterface {
            [CmdletBinding()] param($DeviceId, [switch]$Default)
            $interfaces = @($global:clusterE2E.Interfaces[[string]$DeviceId])
            if ($Default) { return @($interfaces | Where-Object { $_.defaultInterface }) }
            return $interfaces
        }
        function Set-WUGDeviceInterface {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $InterfaceId, $NetworkName, $PollUsingName)
            $entry = @($global:clusterE2E.Interfaces[[string]$DeviceId] | Where-Object { $_.interfaceId -eq $InterfaceId })[0]
            $entry.hostName = $NetworkName; $entry.pollUsingName = $PollUsingName
        }
        function Add-WUGDeviceInterface {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $Address, $HostName, $PollUsingName)
            $global:clusterE2E.Interfaces[[string]$DeviceId] += [pscustomobject]@{
                interfaceId = 'secondary'; address = $Address; hostName = $HostName; defaultInterface = $false; pollUsingName = $PollUsingName
            }
        }
        function Get-WUGDeviceCredential {
            [CmdletBinding()] param($DeviceId, $Type)
            $id = $global:clusterE2E.Credentials[[string]$DeviceId]
            if ($id) { return [pscustomobject]@{ id = $id } }
        }
        function Set-WUGDeviceCredential {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $CredentialId, [switch]$Assign)
            $global:clusterE2E.Events.Add("credential-assign:$DeviceId")
            if ($global:clusterE2E.Case -ne 'credential-unconfirmed') { $global:clusterE2E.Credentials[[string]$DeviceId] = [int]$CredentialId }
            return [pscustomobject]@{ success = $true }
        }
        function Get-WUGDeviceGroup {
            [CmdletBinding()] param($SearchValue, $GroupType, $View, $ConfigGroupId, [switch]$GroupDevices, $GroupDevicesView)
            if (-not $GroupDevices) { return [pscustomobject]@{ Id = 7; Name = 'MSCluster-WhatsUpGoldPS'; ParentGroupId = 0; GroupType = 'static' } }
            return @($global:clusterE2E.Group | ForEach-Object { [pscustomobject]@{ id = $_ } })
        }
        function Add-WUGDeviceGroupMember {
            [CmdletBinding(SupportsShouldProcess)] param($GroupId, $DeviceId)
            if ($global:clusterE2E.Case -ne 'group') { $global:clusterE2E.Group += $DeviceId }
        }
        function Set-WUGDeviceRole {
            [CmdletBinding(SupportsShouldProcess)] param([switch]$BatchDeviceRole, $RoleKind, $Body)
            $global:clusterE2E.Events.Add("role:$RoleKind")
            if ($global:clusterE2E.Case -eq 'role') { return [pscustomobject]@{ success = $false } }
            return [pscustomobject]@{ success = $true }
        }
        function Get-WUGDeviceRole {
            [CmdletBinding()] param($DeviceId)
            $roles = @([pscustomobject]@{ kind = 'role'; name = 'Windows Server' },
                [pscustomobject]@{ kind = 'subRole'; name = 'Windows' })
            if ($global:clusterE2E.Case -ne 'role-missing') { $roles += [pscustomobject]@{ kind = 'subRole'; name = 'Windows Server' } }
            return $roles
        }
        function Invoke-WUGDeviceRefresh {
            [CmdletBinding(SupportsShouldProcess)] param($GroupId, $IncludeAssignedRoles, $AddUseInRescanActiveMonitor)
            $global:clusterE2E.Events.Add('rescan')
            if ($global:clusterE2E.Case -eq 'rescan-error') { throw 'fixture rescan error' }
            return 'scan-1'
        }
        function Set-WUGDeviceProperties {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $DisplayName, $keepDetailsCurrent)
            $global:clusterE2E.Events.Add("rename:$DeviceId")
            if ($DeviceId -eq 30 -and $keepDetailsCurrent -ne $false) { throw 'Role name must remain stable after failover.' }
            $global:clusterE2E.Devices[[string]$DeviceId].displayName = $DisplayName
        }
        function Get-WUGDeviceAttribute { [CmdletBinding()] param($DeviceId, $Limit) }
        function Set-WUGDeviceAttribute { [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $Name, $Value) return [pscustomobject]@{ success = $true } }
        function Add-WUGActiveMonitor { [CmdletBinding(SupportsShouldProcess)] param() throw 'Unexpected monitor creation.' }
        function Add-WUGPerformanceMonitorToDevice { [CmdletBinding(SupportsShouldProcess)] param() throw 'Unexpected performance monitor assignment.' }
        function Add-WUGActiveMonitorToDevice {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $MonitorId, $PollingIntervalSeconds)
            $global:clusterE2E.Events.Add("monitor:$DeviceId")
            if ($global:clusterE2E.Case -eq 'assignment') { throw 'fixture assignment error' }
            if ($global:clusterE2E.Case -ne 'assignment-unconfirmed') { $global:clusterE2E.Assignments[[string]$DeviceId] += [int]$MonitorId }
            return [pscustomobject]@{ success = $true }
        }
        function Get-WUGAPIResponse {
            [CmdletBinding()] param($Uri, $Method)
            if ($Uri -match '/api/v1/monitors/-\?type=active') {
                $global:clusterE2E.Events.Add('library')
                if ($global:clusterE2E.Case -eq 'library') { throw 'fixture library error' }
                return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @(
                    [pscustomobject]@{ name = 'MSCluster - Cluster Service'; id = 101 }
                    [pscustomobject]@{ name = 'MSCluster - Role Availability'; id = 102 }
                ) } }
            }
            if ($Uri -match '/api/v1/monitors/-\?type=performance') { return [pscustomobject]@{ data = [pscustomobject]@{ performanceMonitors = @() } } }
            if ($Uri -match '/api/v1/devices/(\d+)/monitors/-\?type=(active|performance)') {
                $id = $Matches[1]; $type = $Matches[2]
                $monitors = if ($type -eq 'active') { @($global:clusterE2E.Assignments[$id] | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ monitorTypeId = $_ } }) } else { @() }
                return [pscustomobject]@{ data = $monitors }
            }
            if ($Uri -match '/api/v1/device-scan/-/status') { return [pscustomobject]@{ data = @() } }
            if ($Uri -match '/api/v1/devices/(\d+)\?view=card') { return [pscustomobject]@{ data = [pscustomobject]@{ name = $global:clusterE2E.Devices[$Matches[1]].displayName } } }
            throw "Unexpected WUG API request: $Uri"
        }
        $oldHeaders = $global:WUGBearerHeaders; $oldUri = $global:WhatsUpServerBaseURI
        try {
            $global:WUGBearerHeaders = @{ Authorization = 'fixture' }
            $global:WhatsUpServerBaseURI = 'https://fixture.invalid'
            $credential = [PSCredential]::new('domain\fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
            foreach ($case in @('success', 'rescan', 'role-device', 'credential', 'library', 'lookup', 'ambiguous', 'same-id', 'creation-unconfirmed', 'credential-unconfirmed', 'group', 'role', 'role-missing', 'rescan-error', 'assignment', 'assignment-unconfirmed')) {
                $global:clusterE2E = @{
                    Case = $case; Events = [Collections.Generic.List[string]]::new()
                    Devices = @{ '10' = [pscustomobject]@{ id = 10; displayName = 'localhost'; hostName = 'localhost'; address = '192.0.2.1' } }
                    Interfaces = @{ '10' = @([pscustomobject]@{ interfaceId = '10'; address = '192.0.2.1'; hostName = 'localhost'; defaultInterface = $true; pollUsingName = $false }) }
                    Credentials = @{}; Group = @(); Assignments = @{}
                }
                if ($case -eq 'ambiguous') {
                    $global:clusterE2E.Devices['11'] = [pscustomobject]@{ id = 11; displayName = 'localhost'; hostName = 'localhost'; address = '192.0.2.9' }
                }
                $failed = $false; $failureMessage = ''
                try {
                    & (Join-Path $clusterDir 'Setup-MSCluster-Discovery.ps1') -Target localhost -Credential $credential -Action PushToWUG `
                        -SkipRescan:($case -notin @('rescan', 'rescan-error')) -NonInteractive -OutputPath $output -ErrorAction Stop | Out-Null
                }
                catch { $failed = $true; $failureMessage = "$($_.Exception.Message) $($_.ScriptStackTrace)" }
                Assert-True ($failed -eq ($case -notin @('success', 'rescan', 'role-device'))) "MSCluster mocked push gave the wrong result for ${case}: $failureMessage"
                if ($case -in @('credential', 'library', 'lookup', 'ambiguous', 'same-id')) { Assert-True (-not $global:clusterE2E.Events.Contains('create')) "MSCluster created a device after $case failure." }
                if ($case -eq 'rescan-error') { Assert-True (-not @($global:clusterE2E.Events | Where-Object { $_ -like 'monitor:*' }).Count) 'MSCluster assigned monitors after rescan failure.' }
                if ($case -in @('success', 'rescan', 'role-device')) {
                    $expectedDevices = if ($case -eq 'role-device') { 3 } else { 2 }
                    Assert-True ($global:clusterE2E.Assignments.Count -eq $expectedDevices) 'MSCluster omitted a device monitor assignment.'
                    if ($case -eq 'role-device') {
                        Assert-True ($global:clusterE2E.Assignments['10'] -contains 101 -and
                            $global:clusterE2E.Assignments['30'] -contains 102 -and
                            $global:clusterE2E.Assignments['30'] -notcontains 101 -and
                            $global:clusterE2E.Interfaces['30'].Count -eq 2 -and
                            @($global:clusterE2E.Interfaces['30'] | Where-Object { -not $_.pollUsingName }).Count -eq 0) 'MSCluster mixed node and role ownership or omitted failover interfaces.'
                    }
                    if ($case -eq 'rescan') {
                        Assert-True ($global:clusterE2E.Events.IndexOf('rescan') -lt $global:clusterE2E.Events.IndexOf('rename:10') -and
                            $global:clusterE2E.Events.IndexOf('rename:10') -lt $global:clusterE2E.Events.IndexOf('monitor:10')) 'MSCluster changed rescan/rename/assignment ordering.'
                    }
                    $before = @($global:clusterE2E.Events | Where-Object { $_ -eq 'create' -or $_ -like 'monitor:*' }).Count
                    & (Join-Path $clusterDir 'Setup-MSCluster-Discovery.ps1') -Target localhost -Credential $credential -Action PushToWUG `
                        -SkipRescan -NonInteractive -OutputPath $output -ErrorAction Stop | Out-Null
                    $after = @($global:clusterE2E.Events | Where-Object { $_ -eq 'create' -or $_ -like 'monitor:*' }).Count
                    Assert-True ($before -eq $after) 'MSCluster repeated device creation or monitor assignment on rerun.'
                }
            }
        }
        finally {
            $global:WUGBearerHeaders = $oldHeaders; $global:WhatsUpServerBaseURI = $oldUri
            Remove-Variable -Name clusterE2E -Scope Global -ErrorAction SilentlyContinue
        }
        Write-Output 'PASS: MSCluster mocked setup WUG push end to end'
    }

    & {
        . (Join-Path $root 'functions\Set-WUGDeviceInterface.ps1')
        function Get-WUGAPIResponse {
            [CmdletBinding()] param($Uri, $Method, $Body)
            $script:interfaceRequest = [pscustomobject]@{ Uri = $Uri; Method = $Method; Body = $Body }
            return [pscustomobject]@{ data = [pscustomobject]@{ success = $true } }
        }
        $null = Set-WUGDeviceInterface -DeviceId 10 -InterfaceId 20 -NetworkAddress '192.0.2.1' `
            -NetworkName 'cluster.example' -IsDefault $true -PollUsingName $false -Confirm:$false
        $body = $script:interfaceRequest.Body | ConvertFrom-Json
        Assert-True ($script:interfaceRequest.Method -eq 'PUT' -and
            $body.address -eq '192.0.2.1' -and $body.hostName -eq 'cluster.example' -and
            $body.defaultInterface -eq $true -and $body.pollUsingName -eq $false -and
            -not $body.PSObject.Properties['networkAddress'] -and
            -not $body.PSObject.Properties['networkName'] -and
            -not $body.PSObject.Properties['isDefault']) 'Interface update did not use the WUG API property names.'
        $rawBody = '{"hostName":"raw.example"}'
        $null = Set-WUGDeviceInterface -DeviceId 10 -InterfaceId 20 -Body $rawBody -Confirm:$false
        Assert-True ($script:interfaceRequest.Body -eq $rawBody) 'Raw interface update body changed.'
        $script:interfaceRequest = $null
        $null = Set-WUGDeviceInterface -DeviceId 10 -InterfaceId 20 -NetworkName 'example' -WhatIf
        Assert-True ($null -eq $script:interfaceRequest) 'WhatIf sent an interface update.'
        Write-Output 'PASS: WUG interface update properties'
    }

    & {
        $ast = Get-TestAst (Join-Path $discovery 'DiscoveryHelpers.ps1')
        $groupFunction = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Sync-WUGDiscoveryDeviceGroup'
        }, $true)
        . ([scriptblock]::Create($groupFunction.Extent.Text))
        function Get-WUGDeviceGroup {
            [CmdletBinding()] param($SearchValue, $GroupType, $View, $ConfigGroupId, [switch]$GroupDevices, $GroupDevicesView)
            if (-not $GroupDevices) {
                return [pscustomobject]@{ Name = 'fixture'; ParentGroupId = 0; GroupType = 'static'; Id = 7 }
            }
            $script:groupReads++
            if ($script:groupCase -eq 'verify-error' -and $script:groupReads -gt 1) { throw 'membership lookup failed' }
            return @($script:groupMembers | ForEach-Object { [pscustomobject]@{ id = $_ } })
        }
        function Add-WUGDeviceGroupMember {
            [CmdletBinding(SupportsShouldProcess)] param($GroupId, [int[]]$DeviceId)
            $script:groupAdds++
            switch ($script:groupCase) {
                'partial' { $script:groupMembers += $DeviceId[0]; throw 'partially applied' }
                'applied-error' { $script:groupMembers += $DeviceId; throw 'response failed after applying' }
                'omitted' { $script:groupMembers += $DeviceId[0] }
                default { $script:groupMembers += $DeviceId }
            }
        }
        foreach ($case in @('success', 'partial', 'applied-error', 'omitted', 'verify-error', 'whatif')) {
            $script:groupCase = $case; $script:groupMembers = @(10); $script:groupReads = 0; $script:groupAdds = 0
            $params = @{ Name = 'fixture'; DeviceId = @(10, 20, 20, 30) }
            if ($case -eq 'whatif') { $params.WhatIf = $true } else { $params.Confirm = $false }
            $result = Sync-WUGDiscoveryDeviceGroup @params
            if ($case -in @('partial', 'omitted', 'verify-error')) {
                Assert-True ([bool]$result.Error) "Group synchronization hid a $case failure."
            }
            else {
                Assert-True (-not $result.Error) "Group synchronization failed for $case."
            }
            if ($case -in @('success', 'applied-error')) {
                Assert-True ($result.Added -eq 2) "Group synchronization miscounted additions for $case."
            }
            if ($case -in @('partial', 'omitted')) {
                Assert-True ($result.Added -eq 1 -and $result.Error -match '30') "Group synchronization did not identify the missing device for $case."
            }
            if ($case -eq 'whatif') { Assert-True ($script:groupAdds -eq 0) 'WhatIf added group members.' }
        }
        Write-Output 'PASS: group membership verification and partial failures'
    }

    & {
        $ast = Get-TestAst (Join-Path $discovery 'Setup-UniFi-Discovery.ps1')
        $assignment = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.AssignmentStatementAst] -and
                $node.Extent.Text -match "Sync-WUGDiscoveryDeviceGroup -Name 'UniFi-WhatsUpGoldPS'"
        }, $true)
        $guard = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.IfStatementAst] -and
                $node.Extent.Text -match 'Could not synchronize the UniFi device group'
        }, $true)
        function Sync-WUGDiscoveryDeviceGroup {
            [CmdletBinding(SupportsShouldProcess)] param($Name, $DeviceId, $Description)
            return [pscustomobject]@{ GroupId = 7; Error = 'missing member' }
        }
        $wugDeviceIds = [Collections.Generic.List[int]]::new()
        $wugDeviceIds.Add(10)
        . ([scriptblock]::Create($assignment.Extent.Text))
        $failed = $false
        try { . ([scriptblock]::Create($guard.Extent.Text)) } catch { $failed = $_.Exception.Message -match 'missing member' }
        Assert-True $failed 'UniFi accepted an incomplete group synchronization.'
        Write-Output 'PASS: UniFi group failure propagation'
    }

    $redfishAst = Get-TestAst (Join-Path $discovery 'Setup-Redfish-Discovery.ps1')
    $redfishServer = @($redfishAst.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'WUGServer' })
    Assert-True ($redfishServer.Count -eq 1 -and -not $redfishServer[0].DefaultValue) 'Redfish still defaults to a hard-coded WUG server.'
    $redfishProviderAst = Get-TestAst (Join-Path $discovery 'DiscoveryProvider-Redfish.ps1')
    $sharedRestAst = (Get-TestAst (Join-Path $discovery 'DiscoveryHelpers.ps1')).Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Invoke-DiscoveryRestApi'
    }, $true)
    $redfishRequestAst = $redfishProviderAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Invoke-RedfishRequest'
    }, $true)
    $redfishWalkAst = $redfishProviderAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Invoke-RedfishWalk'
    }, $true)
    $redfishValueAst = $redfishProviderAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Get-RedfishValue'
    }, $true)
    $redfishHealthAst = $redfishProviderAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Get-RedfishHealth'
    }, $true)
    $redfishInventoryAst = $redfishProviderAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Get-RedfishInventory'
    }, $true)
    Assert-True ($null -ne $sharedRestAst -and $null -ne $redfishRequestAst -and $null -ne $redfishWalkAst -and $null -ne $redfishValueAst -and $null -ne $redfishHealthAst -and $null -ne $redfishInventoryAst) 'Redfish request/walk helpers were not found.'
    $sharedRestFunction = [scriptblock]::Create($sharedRestAst.Extent.Text)
    $redfishRequestFunction = [scriptblock]::Create($redfishRequestAst.Extent.Text)
    $redfishWalkFunction = [scriptblock]::Create($redfishWalkAst.Extent.Text)
    $redfishValueFunction = [scriptblock]::Create($redfishValueAst.Extent.Text)
    $redfishHealthFunction = [scriptblock]::Create($redfishHealthAst.Extent.Text)
    $redfishInventoryFunction = [scriptblock]::Create($redfishInventoryAst.Extent.Text)
    $originalValidationCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
    $global:WUGRedfishRequestFailure = $false
    $global:WUGRedfishRequestResponse = $null
    $redfishRequestModule = New-Module -Name ('RedfishRequestTest' + [guid]::NewGuid().ToString('N')) `
        -ArgumentList $redfishRequestFunction, $redfishWalkFunction, $redfishValueFunction, $redfishHealthFunction, $redfishInventoryFunction, (Join-Path (Split-Path $discovery -Parent) 'DiscoveryCertificateValidation.ps1'), $sharedRestFunction -ScriptBlock {
        param($requestFunction, $walkFunction, $valueFunction, $healthFunction, $inventoryFunction, $tlsHelper, $sharedRestFunction)
        function Invoke-RestMethod {
            [CmdletBinding()]
            param($Uri, $Headers, $Method, $TimeoutSec, [switch]$SkipCertificateCheck)
            $global:WUGRedfishRequestCallbackDuringCall = [Net.ServicePointManager]::ServerCertificateValidationCallback
            $global:WUGRedfishRequestSkipCheckDuringCall = $SkipCertificateCheck.IsPresent
            if ($global:WUGRedfishRequestFailure) { throw 'Mock Redfish request failure.' }
            if ($global:WUGRedfishRequestResponse) { return $global:WUGRedfishRequestResponse }
            return [pscustomobject]@{ Uri = $Uri }
        }
        . $valueFunction
        . $healthFunction
        . $tlsHelper
        . $sharedRestFunction
        . $requestFunction
        . $walkFunction
        . $inventoryFunction
        Export-ModuleMember -Function Invoke-RedfishRequest, Invoke-RedfishWalk, Get-RedfishInventory, Invoke-DiscoveryRestApi
    }
    try {
        $redfishRequestCommand = Get-Command -Name Invoke-RedfishRequest -Module $redfishRequestModule.Name -ErrorAction Stop
        $requestResult = & $redfishRequestCommand -BaseUri 'https://bmc.example' -Path '/redfish/v1/' -AuthHeader 'Basic dGVzdA=='
        Assert-True ($requestResult.Uri -eq 'https://bmc.example/redfish/v1/') 'Redfish request helper changed the request URI.'
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            Assert-True $global:WUGRedfishRequestSkipCheckDuringCall 'Redfish request did not scope certificate skipping to Invoke-RestMethod.'
        }
        else {
            Assert-True ($null -ne $global:WUGRedfishRequestCallbackDuringCall) 'Redfish request did not enable certificate validation bypass during the request.'
            if (-not ([System.Management.Automation.PSTypeName]'WugTestCertificateCallbackWorker').Type) {
                Add-Type -TypeDefinition @'
using System.Net.Security;
using System.Threading.Tasks;
public static class WugTestCertificateCallbackWorker {
    public static bool Invoke(RemoteCertificateValidationCallback callback) {
        return Task.Factory.StartNew<bool>(() => callback(null, null, null, SslPolicyErrors.None)).GetAwaiter().GetResult();
    }
}
'@
            }
            Assert-True ([WugTestCertificateCallbackWorker]::Invoke($global:WUGRedfishRequestCallbackDuringCall)) 'Redfish certificate callback failed on a worker thread.'
        }
        Assert-True ([object]::ReferenceEquals([Net.ServicePointManager]::ServerCertificateValidationCallback, $originalValidationCallback)) 'Redfish request did not restore the certificate callback after success.'
        $fixtureCredential = [pscredential]::new('test', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
        $sharedResult = & (Get-Command -Name Invoke-DiscoveryRestApi -Module $redfishRequestModule.Name -ErrorAction Stop) `
            -Uri 'https://bmc.example/redfish/v1/' -Credential $fixtureCredential -IgnoreCertificateErrors $true
        Assert-True ($sharedResult.Uri -eq 'https://bmc.example/redfish/v1/') 'Shared discovery request changed the request URI.'
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            Assert-True ([WugTestCertificateCallbackWorker]::Invoke($global:WUGRedfishRequestCallbackDuringCall)) 'Shared discovery certificate callback failed on a worker thread.'
        }
        Assert-True ([object]::ReferenceEquals([Net.ServicePointManager]::ServerCertificateValidationCallback, $originalValidationCallback)) 'Shared discovery request did not restore the certificate callback.'
        $global:WUGRedfishRequestFailure = $true
        $failed = $false
        try { & $redfishRequestCommand -BaseUri 'https://bmc.example' -Path '/redfish/v1/' -AuthHeader 'Basic dGVzdA==' } catch { $failed = $true }
        Assert-True $failed 'Redfish request mock did not fail as expected.'
        Assert-True ([object]::ReferenceEquals([Net.ServicePointManager]::ServerCertificateValidationCallback, $originalValidationCallback)) 'Redfish request did not restore the certificate callback after failure.'
        $global:WUGRedfishRequestFailure = $false
        $global:WUGRedfishRequestResponse = '{"@odata.type":"#ServiceRoot.v1_0_0.ServiceRoot","Systems":{"@odata.id":"/redfish/v1/Systems/"}}' | ConvertFrom-Json
        $walkArgs = @{
            BaseUri = 'https://bmc.example'; AuthHeader = 'Basic dGVzdA=='
            VendorProfile = [pscustomobject]@{ SkipPattern = '/JsonSchemas'; ExtraPaths = @() }
            MaxResources = 1
        }
        $shallowWalk = @(& (Get-Command -Name Invoke-RedfishWalk -Module $redfishRequestModule.Name -ErrorAction Stop) @walkArgs)
        Assert-True ($shallowWalk.Count -eq 1) 'Redfish non-strict walk changed behavior at the resource limit.'
        $walkArgs.RequireComplete = $true
        $failed = $false
        try { & (Get-Command -Name Invoke-RedfishWalk -Module $redfishRequestModule.Name -ErrorAction Stop) @walkArgs } catch { $failed = $_.Exception.Message -match 'walk was incomplete' }
        Assert-True $failed 'Redfish strict walk accepted a resource-limit-truncated inventory.'
        $failed = $false
        try {
            & (Get-Command -Name Get-RedfishInventory -Module $redfishRequestModule.Name -ErrorAction Stop) `
                -TargetAddress 'bmc.example' -Credential ([pscredential]::new('test', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))) `
                -NoDeepWalk -RequireComplete
        }
        catch { $failed = $_.Exception.Message -match 'cannot be verified' }
        Assert-True $failed 'Redfish strict inventory accepted a shallow scan.'
    }
    finally {
        $global:WUGRedfishRequestFailure = $false
        Remove-Module -ModuleInfo $redfishRequestModule -ErrorAction SilentlyContinue
        Remove-Variable -Name WUGRedfishRequestFailure, WUGRedfishRequestResponse, WUGRedfishRequestCallbackDuringCall, WUGRedfishRequestSkipCheckDuringCall -Scope Global -ErrorAction SilentlyContinue
    }
    Assert-True (-not $redfishAst.Find({ param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -match 'ServicePointManager.*CertificatePolicy' -and $node.Right.Extent.Text -match 'New-Object RedfishCertPolicy' }, $true)) 'Redfish setup still installs a trust-all certificate policy process-wide.'
    $targetGuard = $redfishAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.IfStatementAst] -and
            $node.Extent.Text -match "Redfish discovery produced no plan"
    }, $true)
    $choice = '1'; $BmcHosts = @('bmc1', 'missing'); $devicePlan = [ordered]@{ 'bmc:bmc1' = @{} }
    $failed = $false
    try { & ([scriptblock]::Create($targetGuard.Extent.Text)) } catch { $failed = $_.Exception.Message -match 'no WUG push was started' }
    Assert-True $failed 'Redfish accepted a partially discovered target list for push.'
    $redfishRequireComplete = @($redfishAst.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'RequireCompletePush' })
    Assert-True ($redfishRequireComplete.Count -eq 1) 'Redfish setup does not accept strict runner push mode.'

    $pushSwitch = $redfishAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.SwitchStatementAst] -and
            $node.Condition.Extent.Text -eq '$currentChoice'
    }, $true)
    $pushClause = @($pushSwitch.Clauses | Where-Object { $_.Item1.Value -eq '1' })[0].Item2.Extent.Text
    $script:redfishScriptDir = $discovery
    $pushBlock = [scriptblock]::Create($pushClause.Substring(1, $pushClause.Length - 2).Replace('$PSScriptRoot', '$script:redfishScriptDir'))
    function Import-Module { [CmdletBinding()] param($Name, [switch]$Force) }
    function Connect-WUGDiscoveryServer { [CmdletBinding()] param($WUGServer, $WUGCredential, [switch]$NonInteractive) $script:connectedServer = $WUGServer; $script:redfishNonInteractive = $NonInteractive; return $true }
    function Get-WUGCredential {
        [CmdletBinding()] param($Type, $SearchValue, $View)
        if ($script:redfishFailure -eq 'credential-search') { throw 'lookup failed' }
        return [pscustomobject]@{ name = 'Redfish REST - test'; id = 9 }
    }
    function Get-WUGMonitorLibraryMap {
        param($Type)
        if ($script:redfishFailure -eq 'library') { throw 'lookup failed' }
        if ($Type -eq 'active') { return @{ active = 101 } }
        return @{ perf = 201; other = 202 }
    }
    function Find-WUGDiscoveryDeviceMatch {
        param($Name, $Address, $AlternateName)
        if ($script:redfishFailure -eq 'lookup') { return [pscustomobject]@{ Found = $false; LookupFailed = $true; Error = 'lookup failed' } }
        if ($Name -eq 'old') { return [pscustomobject]@{ Found = $true; Device = [pscustomobject]@{ id = 10 } } }
        return [pscustomobject]@{ Found = $false; LookupFailed = $false }
    }
    function Add-WUGDeviceTemplate {
        [CmdletBinding()] param($displayName, $DeviceAddress, $Hostname, $Brand, $Note, $NoDefaultActiveMonitor, $CredentialRestApi, $ActiveMonitors, $PerformanceMonitors)
        $script:redfishCreates++
        if ($script:redfishFailure -eq 'create') { return $null }
        return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 20 }) }
    }
    function Set-WUGDeviceCredential {
        [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $CredentialId, [switch]$Assign)
        return [pscustomobject]@{ success = ($script:redfishFailure -ne 'credential-assignment') }
    }
    function Get-WUGDeviceCredential { [CmdletBinding()] param($DeviceId, $Type) return @() }
    function Sync-WUGDiscoveryDeviceGroup {
        [CmdletBinding(SupportsShouldProcess)] param($Name, $DeviceId, $Description)
        if ($script:redfishFailure -eq 'group') { return [pscustomobject]@{ Error = 'group failed' } }
        return [pscustomobject]@{ GroupId = 30; Added = 2; Error = $null }
    }
    function Get-WUGDeviceGroup { [CmdletBinding()] param($ConfigGroupId, [switch]$GroupDevices, $GroupDevicesView) return @([pscustomobject]@{ id = 10 }, [pscustomobject]@{ id = 20 }) }
    $BmcCredential = [pscredential]::new('test', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
    $WUGServer = 'wug.example'; $WUGCredential = $null; $NonInteractive = $true
    $devicePlan = [ordered]@{
        old = @{ Name = 'old'; IP = 'bmc1'; Vendor = 'test'; Model = 'test'; Attrs = @{}; Items = $items }
        new = @{ Name = 'new'; IP = 'bmc2'; Vendor = 'test'; Model = 'test'; Attrs = @{}; Items = $items }
    }
    foreach ($case in @('success', 'credential-search', 'library', 'lookup', 'create', 'credential-assignment', 'active-assignment', 'performance-assignment', 'group')) {
        $script:redfishFailure = $case; $script:redfishCreates = 0; $script:assignments.Clear()
        $failed = $false; $failureMessage = ''
        try { & $pushBlock } catch { $failed = $true; $failureMessage = $_.Exception.Message }
        Assert-True ($failed -eq ($case -ne 'success')) "Redfish push produced the wrong result for ${case}: $failureMessage"
        if ($case -in @('credential-search', 'library', 'lookup')) {
            Assert-True ($script:redfishCreates -eq 0) "Redfish created a device after $case failed."
        }
    }
    Assert-True ($script:connectedServer -eq 'wug.example') 'Redfish did not forward WUGServer without explicit credentials.'
    Assert-True $script:redfishNonInteractive 'Redfish did not require a non-interactive WUG connection.'
    $script:redfishFailure = $null

    function Initialize-CertificateWUG { $script:smallPushConnected++ }
    function Resolve-WUGDiscoveryTargetDevice {
        param($Target, $Note)
        if ($script:smallPushFailure -eq 'device') { return $null }
        return 10
    }
    function Invoke-WUGDiscoverySync {
        param($Plan, $PollingIntervalSeconds)
        return [pscustomobject]@{ Failed = [int]($script:smallPushFailure -eq 'sync'); AttrsUpdated = 0; ActiveCreated = 0; Assigned = 0; Skipped = 0 }
    }
    function Sync-WUGDiscoveryDeviceGroup {
        [CmdletBinding(SupportsShouldProcess)] param($Name, $DeviceId, $Description)
        if ($script:smallPushFailure -eq 'group') { return [pscustomobject]@{ Error = 'group failed' } }
        return [pscustomobject]@{ GroupId = 30; Added = 1; Error = $null }
    }
    function Get-WUGDeviceGroup {
        [CmdletBinding()] param($ConfigGroupId, [switch]$GroupDevices, $GroupDevicesView)
        if ($script:smallPushFailure -ne 'membership') { return [pscustomobject]@{ id = 10 } }
    }
    foreach ($provider in @('Certificates', 'ConfigDrift')) {
        $providerAst = Get-TestAst (Join-Path $discovery "Setup-$provider-Discovery.ps1")
        $providerSwitch = $providerAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.SwitchStatementAst] -and
                $node.Condition.Extent.Text -eq '$currentChoice'
        }, $true)
        $clause = @($providerSwitch.Clauses | Where-Object { $_.Item1.Value -eq '1' })[0].Item2.Extent.Text
        $action = [scriptblock]::Create($clause.Substring(1, $clause.Length - 2))
        foreach ($case in @('success', 'missing', 'device', 'sync', 'group', 'membership')) {
            $script:smallPushFailure = $case; $script:smallPushConnected = 0
            $targets = if ($case -eq 'missing') { @('host', 'missing') } else { @('host') }
            $plan = @([pscustomobject]@{ DeviceIP = 'host'; DeviceId = 0; ItemType = 'ActiveMonitor' })
            $audits = $plan; $audited = @('host'); $wugConnected = $false; $repoRoot = $root
            $failureMessage = ''; $failed = $false
            try { & $action } catch { $failed = $true; $failureMessage = $_.Exception.Message }
            Assert-True ($failed -eq ($case -ne 'success')) "$provider push produced the wrong result for ${case}: $failureMessage"
            if ($case -eq 'missing') { Assert-True ($script:smallPushConnected -eq 0) "$provider connected before validating all targets." }
        }
    }
    $linuxAst = Get-TestAst (Join-Path $discovery 'Setup-Linux-Discovery.ps1')
    $validationBlock = $linuxAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.IfStatementAst] -and
            $node.Extent.Text -match '^if \(@\(\$actionsToRun.*' -and
            $node.Extent.Text -match 'Test-LinuxMonitorCommands'
    }, $true)
    function Test-LinuxMonitorCommands {
        param($Target, $Plan, $Credential, $KeyFile, $Port, $TimeoutSeconds)
        if ($script:pushCase -eq 'validation-throw') { throw 'SSH failure' }
        if ($script:pushCase -eq 'validation-missing') { return }
        $status = if ($script:pushCase -eq 'validation-bad') { 'SshError' } else { 'Down' }
        return [pscustomobject]@{ Status = $status; Item = $Plan[0] }
    }
    $sshCredential = $BmcCredential; $RequireCompletePush = $true; $choice = '1'; $actionsToRun = @('1')
    $KeyFile = $null; $SshPort = 22; $TimeoutSeconds = 10
    foreach ($case in @('success', 'missing', 'validation-throw', 'validation-missing', 'validation-bad')) {
        $script:pushCase = $case
        $targets = if ($case -eq 'missing') { @('host', 'missing') } else { @('host') }
        $collected = @('host')
        $plan = @([pscustomobject]@{ DeviceIP = 'host'; DeviceId = 0; ItemType = 'ActiveMonitor'; Attributes = @{} })
        $validatedPlan = New-Object 'System.Collections.Generic.List[object]'
        $failed = $false; $failureMessage = ''
        try { & ([scriptblock]::Create($validationBlock.Extent.Text)) } catch { $failed = $true; $failureMessage = $_.Exception.Message }
        Assert-True ($failed -eq ($case -ne 'success')) "Linux strict validation produced the wrong result for ${case}: $failureMessage"
        if ($case -eq 'success') { Assert-True ($validatedPlan.Count -eq 1) 'Linux rejected a valid Down health result.' }
    }
    function Get-WUGCredential {
        [CmdletBinding()] param($Type, $SearchValue, $View)
        if ($script:pushCase -eq 'credential-search') { throw 'lookup failed' }
        return [pscustomobject]@{ name = $SearchValue; id = 9 }
    }
    function Connect-WUGDiscoveryServer { [CmdletBinding()] param($WUGServer, $WUGCredential) $script:pushConnections++; return $true }
    function Find-WUGDiscoveryDeviceMatch {
        param($Name, $Address)
        if ($script:pushCase -eq 'lookup') { return [pscustomobject]@{ Found = $false; LookupFailed = $true; Error = 'lookup failed' } }
        return [pscustomobject]@{ Found = $true; LookupFailed = $false; Device = [pscustomobject]@{ id = 10 } }
    }
    function Resolve-WUGDiscoveryTargetDevice {
        param($Target, $Note, $PrimaryRole)
        if ($script:pushCase -eq 'lookup') { return $null }
        return 10
    }
    function Set-WUGDeviceCredential {
        [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $CredentialId, [switch]$Assign)
        return [pscustomobject]@{ success = ($script:pushCase -ne 'credential-assignment') }
    }
    function Sync-LinuxActiveMonitorCommands { param($Plan) }
    function Invoke-WUGDiscoverySync {
        param($Plan, $PerfPollingIntervalMinutes)
        return [pscustomobject]@{ Failed = [int]($script:pushCase -eq 'sync'); AttrsUpdated = 0; ActiveCreated = 0; PerfCreated = 0; Assigned = 0; Skipped = 0 }
    }
    function Sync-WUGDiscoveryDeviceGroup {
        [CmdletBinding(SupportsShouldProcess)] param($Name, $DeviceId, $Description)
        if ($script:pushCase -eq 'group') { return [pscustomobject]@{ Error = 'group failed' } }
        return [pscustomobject]@{ GroupId = 30; Added = 1; Error = $null }
    }
    function Get-WUGDeviceGroup {
        [CmdletBinding()] param($ConfigGroupId, [switch]$GroupDevices, $GroupDevicesView)
        if ($script:pushCase -ne 'membership') { return [pscustomobject]@{ id = 10 } }
    }
    function Invoke-TestPushBlock {
        [CmdletBinding(SupportsShouldProcess)]
        param([scriptblock]$Block)
        & $Block
    }
    foreach ($provider in @('Linux', 'NetworkNeighbors')) {
        $providerAst = Get-TestAst (Join-Path $discovery "Setup-$provider-Discovery.ps1")
        $providerSwitch = $providerAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.SwitchStatementAst] -and $node.Condition.Extent.Text -eq '$currentChoice'
        }, $true)
        $clause = @($providerSwitch.Clauses | Where-Object { $_.Item1.Value -eq '1' })[0].Item2.Extent.Text
        $action = [scriptblock]::Create($clause.Substring(1, $clause.Length - 2))
        $cases = @('success', 'lookup', 'credential-search', 'credential-assignment', 'sync', 'group', 'membership')
        if ($provider -eq 'NetworkNeighbors') { $cases += @('missing', 'protocol-error', 'protocol-missing') }
        foreach ($case in $cases) {
            $script:pushCase = $case; $script:pushConnections = 0
            $targets = if ($case -eq 'missing') { @('host', 'missing') } else { @('host') }
            $collected = @('host'); $scriptDir = $discovery; $repoRoot = $root
            $snmpVersionName = 'V2'; $SnmpCredentialName = 'fixture'; $snmp = @{ Community = 'fixture' }
            $Protocols = @('BGP', 'LLDP')
            $counts = [ordered]@{ BGP = 0; LLDP = 0 }
            if ($case -eq 'protocol-error') { $counts.BGP = 'error' }
            if ($case -eq 'protocol-missing') { $counts.Remove('BGP') }
            $plan = @([pscustomobject]@{ DeviceIP = 'host'; DeviceId = 0; ItemType = 'ActiveMonitor'; Attributes = @{}; NeighborCounts = $counts })
            $validatedPlan = New-Object 'System.Collections.Generic.List[object]'
            [void]$validatedPlan.Add($plan[0])
            $failed = $false; $failureMessage = ''
            try { Invoke-TestPushBlock -Block $action -Confirm:$false } catch { $failed = $true; $failureMessage = $_.Exception.Message }
            Assert-True ($failed -eq ($case -ne 'success')) "$provider push produced the wrong result for ${case}: $failureMessage"
            if ($case -in @('missing', 'protocol-error', 'protocol-missing')) {
                Assert-True ($script:pushConnections -eq 0) 'NetworkNeighbors connected before validating all target protocols.'
            }
        }
    }
    & {
        function Get-WUGCredential { [CmdletBinding()] param($Type, $SearchValue, $View) }
        function Add-WUGCredential {
            [CmdletBinding(SupportsShouldProcess)] param($Name, $Type, $SnmpReadCommunity, $SnmpV3Username, $SnmpV3Context, $SnmpV3AuthProtocol, $SnmpV3AuthPassword, $SnmpV3EncryptProtocol, $SnmpV3EncryptPassword)
            $script:neighborWugCredential = $PSBoundParameters
            return [pscustomobject]@{ id = 9 }
        }
        function Find-WUGDiscoveryDeviceMatch { param($Name, $Address) return [pscustomobject]@{ Found = $script:neighborExisting; LookupFailed = $false; Device = [pscustomobject]@{ id = 10 } } }
        function Add-WUGDeviceTemplate {
            [CmdletBinding()] param($displayName, $DeviceAddress, $Brand, $PrimaryRole, $Note, $CredentialSnmpV1, $CredentialSnmpV2, $CredentialSnmpV3)
            $script:neighborWugTemplate = $PSBoundParameters
            return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 10 }) }
        }
        function Get-WUGDeviceCredential { [CmdletBinding()] param($DeviceId, $Type) }
        function Set-WUGDeviceCredential {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $CredentialId, [switch]$Assign)
            $script:neighborAssignment = $PSBoundParameters
            return [pscustomobject]@{ success = $true }
        }
        $script:pushCase = 'success'
        $script:neighborExisting = $false
        $targets = @('192.0.2.1'); $Protocols = @('BGP'); $RequireCompletePush = $true
        $snmpVersionName = 'V3'; $SnmpCredentialName = 'SNMP.shared'
        $snmp = @{ Username = 'user'; Context = 'ctx'; AuthProtocol = 'SHA'; AuthPassword = 'auth'; PrivacyProtocol = 'AES128'; PrivacyPassword = 'priv' }
        $plan = @([pscustomobject]@{ DeviceIP = '192.0.2.1'; DeviceId = 0; ItemType = 'ActiveMonitor'; Attributes = @{}; NeighborCounts = [ordered]@{ BGP = 1 } })
        Invoke-TestPushBlock -Block $action -Confirm:$false
        Assert-True ($script:neighborWugCredential.Type -eq 'snmpV3' -and $script:neighborWugCredential.SnmpV3Context -eq 'ctx' -and
            $script:neighborWugCredential.SnmpV3Username -eq 'user' -and $script:neighborWugCredential.SnmpV3AuthPassword -eq 'auth' -and
            $script:neighborWugCredential.SnmpV3EncryptPassword -eq 'priv' -and $script:neighborWugCredential.SnmpV3AuthProtocol -eq '3' -and
            $script:neighborWugCredential.SnmpV3EncryptProtocol -eq '3' -and $script:neighborWugTemplate.CredentialSnmpV3 -eq $script:neighborWugCredential.Name -and
            $script:neighborAssignment.CredentialId -eq '9') 'SNMPv3 WUG credential creation or new-device assignment was incorrect.'
        $script:neighborExisting = $true; $script:neighborAssignment = $null; $script:neighborWugTemplate = $null
        Invoke-TestPushBlock -Block $action -Confirm:$false
        Assert-True ($script:neighborAssignment.DeviceId -eq 10 -and $script:neighborAssignment.CredentialId -eq '9' -and -not $script:neighborWugTemplate) 'SNMPv3 credential was not assigned to the existing device.'
        $snmp.PrivacyProtocol = 'AES256'
        $script:neighborWugCredential = $null
        $blocked = $false
        try { Invoke-TestPushBlock -Block $action -Confirm:$false } catch { $blocked = $_.Exception.Message -like '*does not support*' }
        Assert-True ($blocked -and -not $script:neighborWugCredential) 'Unsupported WUG SNMPv3 protocols were not rejected.'
        $script:neighborExisting = $false
        foreach ($version in @('V1', 'V2')) {
            $snmpVersionName = $version; $snmp = @{ Community = 'fixture' }
            Invoke-TestPushBlock -Block $action -Confirm:$false
            Assert-True ($script:neighborWugCredential.Type -eq "snmp$version" -and $script:neighborWugCredential.SnmpReadCommunity -eq 'fixture' -and
                $script:neighborWugTemplate["CredentialSnmp$version"] -eq $script:neighborWugCredential.Name) "SNMP $version WUG credential or template assignment was incorrect."
        }
    }
    $script:pushCase = $null
    Write-Output 'PASS: Linux and NetworkNeighbors push validation and failure handling'
    $script:smallPushFailure = $null
    Remove-Item Function:\Import-Module
    Write-Output 'PASS: Redfish, Certificates and ConfigDrift pushes validate targets and propagate WUG failures'

    & {
        $ast = Get-TestAst (Join-Path $discovery 'Setup-Docker-Discovery.ps1')
        $switch = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.SwitchStatementAst] -and $node.Condition.Extent.Text -eq '$currentChoice'
        }, $true)
        $clause = @($switch.Clauses | Where-Object { $_.Item1.Value -eq '1' })[0].Item2.Extent.Text
        $script:dockerScriptDir = Join-Path $fixture 'missing\discovery'
        $block = [scriptblock]::Create($clause.Substring(1, $clause.Length - 2).Replace('$PSScriptRoot', '$script:dockerScriptDir'))
        function Import-Module { [CmdletBinding()] param($Name, [switch]$Force) }
        function Connect-WUGDiscoveryServer { [CmdletBinding()] param($WUGServer, $WUGCredential, [switch]$NonInteractive) return $true }
        function Get-WUGMonitorLibraryMap {
            param($Type, [switch]$RejectDuplicateNames, [switch]$AsObject)
            if ($script:dockerCase -eq 'library') { throw 'Fixture library failure' }
            $result = @{}
            foreach ($name in $script:dockerLibrary[$Type].Keys) {
                $entry = $script:dockerLibrary[$Type][$name]
                if ($AsObject) {
                    if ($script:dockerCase -eq 'mismatch') {
                        $entry = [pscustomobject]@{ id = $entry.id; propertyBags = @() }
                    }
                    $result[$name] = $entry
                } else { $result[$name] = $entry.id }
            }
            return $result
        }
        function Add-WUGMonitorTemplate {
            [CmdletBinding(SupportsShouldProcess)] param($ActiveMonitors, $PerformanceMonitors)
            if ($script:dockerCase -eq 'create-monitor') { throw 'Fixture monitor creation failure' }
            $type = if ($ActiveMonitors) { 'active' } else { 'performance' }
            $templates = if ($ActiveMonitors) { $ActiveMonitors } else { $PerformanceMonitors }
            $mapping = @()
            foreach ($template in $templates) {
                $script:dockerNextId++
                $script:dockerLibrary[$type][$template.name] = [pscustomobject]@{ id = $script:dockerNextId; propertyBags = $template.propertyBags }
                $mapping += [pscustomobject]@{ templateId = $template.templateId; resultId = $script:dockerNextId }
                $script:dockerEvents.Add('monitor')
            }
            return [pscustomobject]@{ idMap = $mapping }
        }
        function Get-WUGDevice {
            [CmdletBinding()] param($SearchValue)
            if ($script:dockerCase -eq 'lookup') { throw 'Fixture device lookup failure' }
            if ($script:dockerCase -eq 'ambiguous') {
                return @([pscustomobject]@{ id = 10; address = $SearchValue }, [pscustomobject]@{ id = 11; address = $SearchValue })
            }
            if ($script:dockerExisting) { return [pscustomobject]@{ id = 10; address = $SearchValue } }
        }
        function Add-WUGDeviceTemplate {
            [CmdletBinding(SupportsShouldProcess)] param($displayName, $DeviceAddress, $Hostname, $Brand, $Note, $NoDefaultActiveMonitor, $Attributes, $ActiveMonitors, $PerformanceMonitors)
            $script:dockerEvents.Add('device')
            $script:dockerExisting = $true
            return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 10 }) }
        }
        function Sync-WUGDiscoveryMonitorAssignments {
            param($DeviceId, $Type, $MonitorId, $PerfPollingIntervalMinutes, [switch]$VerifyOnly)
            $script:dockerEvents.Add("assignment-$Type-$VerifyOnly")
            return [pscustomobject]@{ Failed = [int]($script:dockerCase -eq 'verify' -and $VerifyOnly); Assigned = 1; Skipped = 0 }
        }
        function Sync-WUGDiscoveryDeviceAttributes {
            param($DeviceId, $Attributes)
            return [pscustomobject]@{ Failed = [int]($script:dockerCase -eq 'attributes'); Updated = 1; Unchanged = 0 }
        }
        $WUGServer = ''; $WUGCredential = $null; $NonInteractive = $true
        $plan = @(
            [pscustomobject]@{ Name = 'active'; ItemType = 'ActiveMonitor'; MonitorParams = @{ RestApiUrl = 'http://fixture/info' } }
            [pscustomobject]@{ Name = 'perf'; ItemType = 'PerformanceMonitor'; MonitorParams = @{ RestApiUrl = 'http://fixture/stats'; RestApiJsonPath = '$.value' } }
        )
        $devicePlan = [ordered]@{ host = @{ Name = 'host'; IP = '192.0.2.1'; Attrs = @{ Vendor = 'Docker' }; Items = $plan } }
        foreach ($case in @('new', 'existing', 'library', 'create-monitor', 'mismatch', 'lookup', 'ambiguous', 'verify', 'attributes')) {
            $script:dockerCase = $case
            $script:dockerLibrary = @{ active = @{}; performance = @{} }
            $script:dockerNextId = 100
            $script:dockerEvents = [Collections.Generic.List[string]]::new()
            $script:dockerExisting = $case -eq 'existing'
            $failed = $false; $message = ''
            try { & $block } catch { $failed = $true; $message = $_.Exception.Message }
            Assert-True ($failed -eq ($case -notin @('new', 'existing'))) "Docker push gave the wrong result for ${case}: $message"
            if ($case -in @('library', 'create-monitor', 'mismatch', 'lookup', 'ambiguous')) {
                Assert-True (-not $script:dockerEvents.Contains('device')) "Docker created a device after $case failure."
            }
            if ($case -eq 'new') {
                Assert-True ($script:dockerEvents.Contains('device') -and $script:dockerEvents.Contains('assignment-active-True') -and $script:dockerEvents.Contains('assignment-performance-True')) 'Docker omitted new-device creation or assignment verification.'
                $script:dockerEvents.Clear()
                & $block
                Assert-True (-not $script:dockerEvents.Contains('monitor') -and -not $script:dockerEvents.Contains('device')) 'Docker rerun recreated existing monitors or device.'
            }
        }
        Write-Output 'PASS: Docker push reconciliation and failure handling'
    }

    $scheduler = Join-Path $discovery 'Register-DiscoveryScheduledTask.ps1'
    & {
        $ast = Get-TestAst (Join-Path $discovery 'Setup-NvidiaSmi-Discovery.ps1')
        $function = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-NvidiaSmiResolvedSshSettings'
        }, $true)
        . ([scriptblock]::Create($function.Extent.Text))
        . (Join-Path $discovery 'DiscoveryHelpers.ps1')
        function Get-DiscoveryCredential { [CmdletBinding()] param($Name) return $script:nvidiaVaultFixture }
        $VaultName = 'NvidiaSmi.Ssh'; $NonInteractive = $true; $Action = 'Dashboard'
        $SshUsername = ''; $SshPassword = ''; $SshSecurePassword = $null; $SshKeyFile = ''; $SshPort = 22; $TimeoutSeconds = 10
        foreach ($script:nvidiaVaultFixture in @('user|password|with-pipe', @{ Username = 'user'; Password = 'password|with-pipe' })) {
            $settings = Get-NvidiaSmiResolvedSshSettings
            Assert-True ($settings.Username -eq 'user' -and $settings.Password -eq 'password|with-pipe') 'NvidiaSmi rejected or changed a supported vault credential.'
        }
        $script:nvidiaVaultFixture = @{ Username = 'user'; KeyFile = 'fixture-key' }
        $settings = Get-NvidiaSmiResolvedSshSettings
        Assert-True ($settings.Username -eq 'user' -and $settings.KeyFile -eq 'fixture-key') 'NvidiaSmi lost an existing SSH key bundle.'
        $script:nvidiaVaultFixture = 'invalid'
        $blocked = $false
        try { Get-NvidiaSmiResolvedSshSettings | Out-Null } catch { $blocked = $_.Exception.Message -match 'Invalid SSH credential format' }
        Assert-True $blocked 'NvidiaSmi accepted a malformed vault secret.'
        Remove-Variable nvidiaVaultFixture -Scope Script
    }
    Write-Output 'PASS: NvidiaSmi accepts resolver credentials and legacy SSH bundles'

    foreach ($provider in @('CiscoWLC', 'CUCM')) {
        & {
            . (Join-Path $discovery 'DiscoveryHelpers.ps1')
            $functionName = if ($provider -eq 'CiscoWLC') { 'Get-WLCResolvedSnmpSettings' } else { 'Get-CUCMResolvedSnmpSettings' }
            $ast = Get-TestAst (Join-Path $discovery "Setup-$provider-Discovery.ps1")
            $function = $ast.Find({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName
            }, $true)
            . ([scriptblock]::Create($function.Extent.Text))
            function Get-DiscoveryCredential { [CmdletBinding()] param($Name) return @{ SnmpVersion = '2'; Community = 'fixture' } }
            function Remove-DiscoveryCredential { throw 'Existing vault entry was removed.' }
            $VaultName = 'fixture'; $NonInteractive = $true; $Action = 'Dashboard'; $SnmpVersion = 3
            $script:InputSnmpVersionSpecified = $true
            $blocked = $false
            try { & $functionName | Out-Null }
            catch { $blocked = $_.Exception.Message -like '*existing credential was not changed*' }
            Assert-True $blocked "$provider did not safely reject an SNMP version mismatch."
        }
    }
    Write-Output 'PASS: SNMP version mismatches preserve existing vault credentials'

    $neighborSetupDir = Join-Path $fixture 'neighbor-failure-setup'
    $null = New-Item -ItemType Directory -Path $neighborSetupDir
    $neighborSetup = Join-Path $neighborSetupDir 'Setup-NetworkNeighbors-Discovery.ps1'
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-NetworkNeighbors-Discovery.ps1') -Destination $neighborSetup
    [IO.File]::WriteAllText((Join-Path $neighborSetupDir 'DiscoveryProvider-NetworkNeighbors.ps1'), '# fixture')
    [IO.File]::WriteAllText((Join-Path $neighborSetupDir 'DiscoveryHelpers.ps1'), @'
function Get-DiscoveryCredential { [CmdletBinding()] param($Name) return @{ Community = 'fixture' } }
function ConvertFrom-DiscoverySnmpCredential { param($Stored) return @{ Community = $Stored.Community; SnmpVersion = 2 } }
function Invoke-Discovery {
    param($ProviderName, $Target, $ApiPort, $Options)
    foreach ($address in $Target) {
        if ($env:WUG_NEIGHBOR_TEST_CASE -eq 'missingTarget' -and $address -eq 'host2') { continue }
        $counts = [ordered]@{ BGP = 0; LLDP = 0 }
        if ($address -eq 'host2' -and $env:WUG_NEIGHBOR_TEST_CASE -eq 'failed') { $counts.LLDP = 'error' }
        if ($address -eq 'host2' -and $env:WUG_NEIGHBOR_TEST_CASE -eq 'missingProtocol') { $counts.Remove('LLDP') }
        [pscustomobject]@{ DeviceIP = $address; ItemType = 'Inventory'; NeighborCounts = $counts; NeighborRows = @() }
    }
}
'@)
    $previousNeighborCase = $env:WUG_NEIGHBOR_TEST_CASE
    try {
        foreach ($case in @('empty', 'failed', 'missingProtocol', 'missingTarget')) {
            $env:WUG_NEIGHBOR_TEST_CASE = $case
            $command = "& '$(Join-Path $discovery 'Invoke-DiscoveryTask.ps1')' -Script '$neighborSetup' -TaskName 'neighbor-test' -ScriptArgs 'Target=host1,host2;Protocols=BGP,LLDP;Action=None;NonInteractive=true;OutputPath=$neighborSetupDir'"
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
            $stdout = Join-Path $fixture "neighbor-$case-out.txt"
            $stderr = Join-Path $fixture "neighbor-$case-err.txt"
            $process = Start-Process -FilePath 'powershell.exe' -ArgumentList "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded" `
                -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
            Assert-True (($process.ExitCode -ne 0) -eq ($case -ne 'empty')) "Network Neighbors scheduled $case returned exit code $($process.ExitCode)."
            if ($case -ne 'empty') {
                $expected = if ($case -eq 'missingTarget') { "Network neighbor discovery returned no protocol results for 'host2'." } else { "LLDP discovery failed for 'host2'." }
                Assert-True ((Get-Content -LiteralPath $stdout -Raw).Contains($expected)) "Network Neighbors scheduled $case failed for an unexpected reason."
            }
        }
        $env:WUG_NEIGHBOR_TEST_CASE = 'failed'
        & $neighborSetup -Target @('host1', 'host2') -Protocols BGP,LLDP -Action None -OutputPath $neighborSetupDir | Out-Null
    }
    finally { $env:WUG_NEIGHBOR_TEST_CASE = $previousNeighborCase }
    Write-Output 'PASS: NetworkNeighbors scheduled failures and empty tables'

    & {
        $previousLocalAppData = $env:LOCALAPPDATA
        $previousVaultScope = $env:WUG_VAULT_SCOPE
        $env:LOCALAPPDATA = Join-Path $fixture 'isolated-snmp-vault'
        $env:WUG_VAULT_SCOPE = 'CurrentUser'
        try {
            $wlc = Join-Path $discovery 'Setup-CiscoWLC-Discovery.ps1'
            $cucm = Join-Path $discovery 'Setup-CUCM-Discovery.ps1'
            $neighbors = Join-Path $discovery 'Setup-NetworkNeighbors-Discovery.ps1'
            foreach ($case in @('v1', 'v2', 'v3', 'authNoPriv')) {
                $version = if ($case -eq 'v1') { 1 } elseif ($case -eq 'v2') { 2 } else { 3 }
                $profileName = "SNMP.$case"
                $args = @{ SnmpProfile = $profileName; SnmpVersion = $version; Action = 'None'; CollectCredentialsOnly = $true }
                if ($version -eq 3) {
                    $args.Community = ''; $args.SnmpUsername = 'fixture'; $args.SnmpContext = 'context'
                    $args.SnmpAuthProtocol = 'SHA'; $args.SnmpAuthPassword = 'authentication'
                    $args.SnmpPrivacyProtocol = if ($case -eq 'authNoPriv') { 'None' } else { 'AES128' }
                    if ($case -ne 'authNoPriv') { $args.SnmpPrivacyPassword = 'privacy' }
                }
                else { $args.Community = 'fixture-community' }
                & $wlc @args
                $vaultFile = Join-Path $env:LOCALAPPDATA "WhatsUpGoldPS\DiscoveryHelpers\Vault\$profileName.cred"
                $before = [IO.File]::ReadAllBytes($vaultFile)
                foreach ($setup in @($wlc, $cucm, $neighbors)) {
                    & $setup -Target 'fixture' -SnmpProfile $profileName -SnmpVersion $version -Action None -CollectCredentialsOnly -NonInteractive
                    Assert-True ([Convert]::ToBase64String($before) -eq [Convert]::ToBase64String([IO.File]::ReadAllBytes($vaultFile))) "$case profile was overwritten by $setup."
                    $wrongVersion = if ($version -eq 3) { 2 } else { 3 }
                    $blocked = $false
                    try { & $setup -Target 'fixture' -SnmpProfile $profileName -SnmpVersion $wrongVersion -Action None -CollectCredentialsOnly -NonInteractive }
                    catch { $blocked = $true }
                    Assert-True ($blocked -and [Convert]::ToBase64String($before) -eq [Convert]::ToBase64String([IO.File]::ReadAllBytes($vaultFile))) "$setup failed to preserve the $case profile on mismatch."
                }
            }
            $badFile = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Vault\SNMP.bad.cred'
            $validFile = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Vault\SNMP.v2.cred'
            foreach ($failure in @('malformed', 'expired', 'integrity')) {
                if ($failure -eq 'malformed') { $badContent = '{invalid json' }
                else {
                    $bad = Get-Content -LiteralPath $validFile -Raw | ConvertFrom-Json
                    if ($failure -eq 'expired') { $bad.ExpiresUtc = '2000-01-01T00:00:00Z' }
                    else { $bad.Integrity = 'invalid' }
                    $badContent = $bad | ConvertTo-Json -Depth 10
                }
                [IO.File]::WriteAllText($badFile, $badContent)
                foreach ($setup in @($wlc, $cucm, $neighbors)) {
                    $blocked = $false
                    try { & $setup -Target 'fixture' -SnmpProfile 'SNMP.bad' -Action None -CollectCredentialsOnly -NonInteractive }
                    catch { $blocked = $true }
                    Assert-True ($blocked -and [IO.File]::ReadAllText($badFile) -eq $badContent) "$setup replaced or accepted a $failure profile."
                }
            }
        }
        finally {
            $env:LOCALAPPDATA = $previousLocalAppData
            $env:WUG_VAULT_SCOPE = $previousVaultScope
        }
    }
    Write-Output 'PASS: isolated shared SNMP vault profiles across setup helpers'

    & {
        . (Join-Path $discovery 'DiscoveryHelpers.ps1')
        & {
            Set-StrictMode -Version Latest
            $legacy = ConvertFrom-DiscoverySnmpCredential @{ Community = 'fixture' }
            Assert-True ($legacy.SnmpVersion -eq 2 -and $legacy.Community -eq 'fixture') 'Legacy SNMP community failed under strict mode.'
            $noAuth = ConvertFrom-DiscoverySnmpCredential @{ Username = 'user' }
            Assert-True ($noAuth.SnmpVersion -eq 3 -and $noAuth.AuthProtocol -eq 'None') 'Minimal SNMPv3 profile failed under strict mode.'
        }
        foreach ($version in 1, 2) {
            $profile = ConvertFrom-DiscoverySnmpCredential @{ SnmpVersion = "$version"; Community = 'fixture' }
            Assert-True ($profile.SnmpVersion -eq $version -and $profile.Community -eq 'fixture') "SNMPv$version profile was changed."
            $converted = ConvertFrom-VaultStored -Stored @{ SnmpVersion = "$version"; Community = 'fixture' } -CredType SNMPv2
            Assert-True ($converted.Version -eq $version) "Legacy resolver lost SNMPv$version."
        }
        $profile = ConvertFrom-DiscoverySnmpCredential @{ Username = 'user'; Context = 'ctx'; AuthProtocol = '2'; AuthPassword = 'auth'; PrivacyProtocol = '2'; PrivacyPassword = 'priv' }
        Assert-True ($profile.SnmpVersion -eq 3 -and $profile.AuthProtocol -eq 'SHA' -and $profile.PrivacyProtocol -eq 'AES128' -and $profile.Context -eq 'ctx') 'Legacy SNMPv3 profile conversion failed.'
        $blocked = $false
        try { ConvertFrom-VaultStored -Stored @{ Username = 'user' } -CredType SNMPv2 | Out-Null } catch { $blocked = $true }
        Assert-True $blocked 'SNMPv3 profile was silently treated as a community.'
        $blocked = $false
        try { ConvertFrom-DiscoverySnmpCredential @{ SnmpVersion = '3'; Username = 'user'; AuthProtocol = 'None'; PrivacyProtocol = 'AES128'; PrivacyPassword = 'priv' } | Out-Null } catch { $blocked = $true }
        Assert-True $blocked 'SNMPv3 privacy without authentication was accepted.'

        function Register-DiscoveryProvider { param($Name, $MatchAttribute, $AuthType, $DefaultPort, $DefaultProtocol, $IgnoreCertErrors, $DiscoverScript) $script:neighborDiscoveryFixture = $DiscoverScript }
        . (Join-Path $discovery 'DiscoveryProvider-NetworkNeighbors.ps1')
        function Import-Module { [CmdletBinding()] param($Name) }
        function Import-SharpSnmpLib { [CmdletBinding()] param() }
        function Invoke-SNMPBulkWalkFriendly {
            [CmdletBinding()] param($Target, $Table, $Version, $Port, $Timeout, $MaxRepetitions, $Username, $ContextName, $AuthProtocol, $AuthPassword, $PrivProtocol, $PrivPassword)
            $script:neighborWalkFixture = $PSBoundParameters
            $data = [pscustomobject]@{ TypeCode = 'Integer32' }
            $data | Add-Member ScriptMethod ToString { '6' } -Force
            return [pscustomobject]@{ Variables = @([pscustomobject]@{ Id = '1.2.3.4'; Data = $data }) }
        }
        $rows = @(Get-NetworkNeighborSnmpV3Table -Target '192.0.2.1' -BaseOid '1.2.3' -Settings $profile -Port 1161 -Timeout 1234)
        Assert-True ($rows.Count -eq 1 -and $rows[0].OID -eq '1.2.3.4' -and $rows[0].Value -eq '6' -and
            $script:neighborWalkFixture.ContextName -eq 'ctx' -and $script:neighborWalkFixture.Port -eq 1161 -and
            $script:neighborWalkFixture.AuthProtocol -eq 'SHA' -and $script:neighborWalkFixture.PrivProtocol -eq 'AES128') 'SNMPv3 neighbor transport lost credentials, context, port or table values.'
        function Get-NetworkNeighborSnmpV3Table {
            param($Target, $BaseOid, $Settings, $Port, $Timeout)
            $script:neighborTables.Add($BaseOid)
            switch ($BaseOid) {
                '1.3.6.1.2.1.15.3.1' { return @([pscustomobject]@{ OID="$BaseOid.2.192.0.2.2"; Value='6' }) }
                '1.3.6.1.4.1.9.9.449.1.4.1.1' { return @([pscustomobject]@{ OID="$BaseOid.3.1"; Value='192.0.2.2' }) }
                '1.3.6.1.4.1.9.9.23.1.2.1.1' { return @([pscustomobject]@{ OID="$BaseOid.6.1.1"; Value='switch' }) }
                '1.0.8802.1.1.2.1.4.1.1' { return @([pscustomobject]@{ OID="$BaseOid.9.1.1.1"; Value='switch' }) }
                default { throw "Unexpected table $BaseOid" }
            }
        }
        $script:neighborTables = [Collections.Generic.List[string]]::new()
        $ctx = @{ Options = @{ SnmpVersion = 'V3'; SnmpSettings = $profile; SnmpPort = 1161; Protocols = @('BGP','EIGRP','CDP','LLDP') }; DeviceIP = '192.0.2.1'; DeviceId = 1 }
        $plan = @(& $script:neighborDiscoveryFixture $ctx)
        $carrier = $plan | Where-Object { $_.PSObject.Properties['NeighborCounts'] } | Select-Object -First 1
        Assert-True ($script:neighborTables.Count -eq 4 -and @($carrier.NeighborRows).Count -eq 4 -and
            @($carrier.NeighborCounts.Values | Where-Object { $_ -ne 1 }).Count -eq 0) 'SNMPv3 did not collect and decode all neighbor protocol tables.'
    }
    Write-Output 'PASS: shared SNMP profiles and SNMPv3 neighbor transport'

    $unifiSetupDir = Join-Path $fixture 'unifi-setup'
    $null = New-Item -ItemType Directory -Path $unifiSetupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-UniFi-Discovery.ps1') -Destination $unifiSetupDir
    [IO.File]::WriteAllText((Join-Path $unifiSetupDir 'DiscoveryProvider-UniFi.ps1'), '# fixture')
    [IO.File]::WriteAllText((Join-Path $unifiSetupDir 'DiscoveryHelpers.ps1'), @'
function Resolve-DiscoveryCredential { param($Name, $CredType, $ProviderLabel, $NonInteractive) 'fixture-key' }
function Invoke-Discovery {
    param($ProviderName, $Target, $ApiPort, $Credential, $Options, $IgnoreCertErrors)
    [pscustomobject]@{
        Name = 'fixture'; ItemType = 'ActiveMonitor'; UniFiInventoryRows = @([pscustomobject]@{ Type = 'Device'; Insight = '' })
        UniFiAdoptedDevices = @(); UniFiMonitorLimitSites = @($global:UniFiLimitFixture)
    }
}
function Connect-WUGDiscoveryServer { param($WUGServer, $WUGCredential) throw 'fixture reached WUG connection' }
'@)
    & {
        function Import-Module { [CmdletBinding()] param($Name, [switch]$Force) }
        foreach ($limited in @($true, $false)) {
            $global:UniFiLimitFixture = if ($limited) { @('site-one') } else { @() }
            $message = ''
            try {
                & (Join-Path $unifiSetupDir 'Setup-UniFi-Discovery.ps1') -Target 'fixture' -Action PushToWUG `
                    -NonInteractive -AllowApiKeyInMonitorLibrary -OutputPath $output
            }
            catch { $message = $_.Exception.Message }
            if ($limited) { Assert-True ($message -match 'monitor limit.*exceeded') 'UniFi did not reject a truncated plan before WUG operations.' }
            else { Assert-True ($message -match 'fixture reached WUG connection') 'UniFi rejected a complete plan before WUG connection.' }
        }
    }
    Remove-Variable UniFiLimitFixture -Scope Global
    Write-Output 'PASS: UniFi rejects truncated plans and accepts complete plans before WUG connection'

    $global:WUGDiscoveryTestRegistered = $false
    $blocked = $false
    try { & $scheduler -Mode Provider -Provider UniFi -Target 'example.local' -Action PushToWUG -OutputPath $output -ErrorAction Stop }
    catch { if ($_.Exception.Message -match 'require -AllowApiKeyInMonitorLibrary') { $blocked = $true } else { throw } }
    Assert-True ($blocked -and -not $global:WUGDiscoveryTestRegistered) 'Unapproved UniFi push was not blocked.'
    & $scheduler -Mode Provider -Provider UniFi -Target 'example.local' -Action PushToWUG -OutputPath $output `
        -IncludeProtect -UseSeparateProtectKey -AllowApiKeyInMonitorLibrary
    foreach ($part in @('IncludeProtect=true', 'UseSeparateProtectKey=true', 'AllowApiKeyInMonitorLibrary=true')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted $part."
    }
    foreach ($pushAction in @('PushToWUG', 'DashboardAndPush')) {
        foreach ($encoded in @($false, $true)) {
            $global:WUGDiscoveryTestRegistered = $false
            $blocked = $false
            try {
                & $scheduler -Mode Provider -Provider Proxmox -Target 'target' -Action $pushAction `
                    -OutputPath $output -UseEncodedCommand:$encoded
            }
            catch { $blocked = $_.Exception.Message -match 'Proxmox provider push requires' }
            Assert-True ($blocked -and -not $global:WUGDiscoveryTestRegistered) 'The scheduler must reject Proxmox pushes without pinned TLS and a selected credential.'
            $global:WUGDiscoveryTestRegistered = $false
            $blocked = $false
            try {
                & $scheduler -Mode Provider -Provider Azure -Target 'target' -Action $pushAction `
                    -OutputPath $output -UseEncodedCommand:$encoded
            }
            catch { $blocked = $_.Exception.Message -match 'Azure provider push requires' }
            Assert-True ($blocked -and -not $global:WUGDiscoveryTestRegistered) 'The scheduler must reject Azure pushes without explicit scope, credential and visibility.'
        }
    }
    $azureTenant = '11111111-2222-3333-4444-555555555555'
    $azureSubscription = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
    $azureProviderArgs = @{
        Mode = 'Provider'; Provider = 'Azure'; Target = $azureTenant; Action = 'PushToWUG'
        AzureSubscriptionFilter = $azureSubscription; WUGRestCredentialId = 77
        AzureConfirmSubscriptionVisibility = $true; OutputPath = $output
    }
    foreach ($encoded in @($false, $true)) {
        $global:WUGDiscoveryTestRegistered = $false
        & $scheduler @azureProviderArgs -UseEncodedCommand:$encoded
        Assert-True $global:WUGDiscoveryTestRegistered 'The scheduler must register fully specified strict Azure pushes.'
        if ($encoded) {
            $command = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
            $encodedArgs = Get-EncodedTaskArguments $command
            Assert-True ($encodedArgs.RequireCompletePush -and $encodedArgs.ConfirmSubscriptionVisibility -and
                $encodedArgs.WUGRestCredentialId -eq 77 -and $encodedArgs.SubscriptionFilter -eq $azureSubscription) 'Azure encoded provider omitted strict push arguments.'
        }
        else {
            foreach ($part in @('RequireCompletePush=true', 'ConfirmSubscriptionVisibility=true', 'WUGRestCredentialId=77')) {
                Assert-True ($(Test-RegisteredTaskArgument $part)) "Azure provider omitted $part."
            }
        }
    }
    foreach ($provider in @('AWS', 'Bigleaf', 'GCP', 'Linux', 'NetworkNeighbors', 'Nutanix', 'NvidiaSmi', 'OCI', 'Redfish', 'VMware', 'WindowsAttributes', 'WindowsDiskIO')) {
        $providerArgs = @{ Mode = 'Provider'; Provider = $provider; Target = 'target'; Action = 'PushToWUG'; OutputPath = $output }
        if ($provider -eq 'GCP') { $providerArgs.Target = 'project-a'; $providerArgs.WUGRestCredentialId = 77 }
        & $scheduler @providerArgs
        Assert-True ($(Test-RegisteredTaskArgument 'RequireCompletePush=true')) "Scheduler omitted strict completeness for $provider."
        & $scheduler @providerArgs -UseEncodedCommand
        $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
        $encodedArgs = Get-EncodedTaskArguments $encoded
        Assert-True $encodedArgs.RequireCompletePush "Encoded scheduler omitted strict completeness for $provider."
    }
    & $scheduler -Mode Runner -RunnerProviders CUCM,NvidiaSmi -CUCMTarget 'pbx.local' -NvidiaSmiTarget 'gpu.local' -OutputPath $output
    foreach ($part in @('RunCUCM=true', 'RunNvidiaSmi=true', 'CUCMTarget=pbx.local', 'NvidiaSmiTarget=gpu.local')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted $part."
    }
    Assert-True (-not (Test-RegisteredTaskArgument 'Action=PushToWUG')) 'Runner received provider-only Action.'
    & $scheduler -Mode Provider -Provider Fortinet -Target 'fw' -Action Dashboard -OutputPath $output `
        -RequiredVpnTunnels 'branch1','branch2' -RequiredHaMembers 'fw-b' -RequiredLicenseStatuses 'forticare.support.enhanced=licensed'
    foreach ($part in @('RequiredVpnTunnels=branch1,branch2', 'RequiredHaMembers=fw-b', 'RequiredLicenseStatuses=forticare.support.enhanced=licensed')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted Fortinet requirement $part."
    }
    & $scheduler -Mode Provider -Provider Fortinet -Target 'fw' -Action Dashboard -OutputPath $output -UseEncodedCommand `
        -RequiredVpnTunnels 'branch1','branch2' -RequiredHaMembers 'fw-b' -RequiredLicenseStatuses 'forticare.support.enhanced=licensed'
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    Assert-True (($encodedArgs.RequiredVpnTunnels -join ',') -eq 'branch1,branch2' -and
        $encodedArgs.RequiredHaMembers -eq 'fw-b' -and
        $encodedArgs.RequiredLicenseStatuses -eq 'forticare.support.enhanced=licensed') 'Encoded scheduler omitted Fortinet requirements.'
    $blocked = $false
    try { & $scheduler -Mode Runner -RunnerProviders Redfish -RedfishTarget 'bmc' -RequiredVpnTunnels 'branch1' -OutputPath $output -ErrorAction Stop }
    catch { $blocked = $_.Exception.Message -match 'Fortinet.*explicitly selected' }
    Assert-True $blocked 'Scheduler silently accepted Fortinet requirements without selecting Fortinet.'
    & $scheduler -Mode Runner -RunnerProviders F5,Fortinet -F5Target 'f5a','f5b' -FortinetTarget 'fw' `
        -RequiredVpnTunnels 'branch1','branch2' -RequiredHaMembers 'fw-b' -RequiredLicenseStatuses 'support=licensed' `
        -PushToWUG -WUGServer 'wug.example' -OutputPath $output
    foreach ($part in @('RunF5=true', 'RunFortinet=true', 'F5Target=f5a,f5b', 'FortinetTarget=fw', 'RequiredVpnTunnels=branch1,branch2', 'RequiredHaMembers=fw-b', 'RequiredLicenseStatuses=support=licensed', 'PushToWUG=true')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted F5/Fortinet runner argument $part."
    }
    & $scheduler -Mode Runner -RunnerProviders AWS,Nutanix,VMware -PushToWUG -WUGServer 'wug.example' -OutputPath $output
    foreach ($part in @('RunAWS=true', 'RunNutanix=true', 'RunVMware=true', 'PushToWUG=true')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted cloud/hypervisor runner argument $part."
    }
    $blocked = $false
    try { & $scheduler -Mode Runner -RunnerProviders Azure -PushToWUG -OutputPath $output -ErrorAction Stop }
    catch { $blocked = $_.Exception.Message -match 'Azure runner push requires' }
    Assert-True $blocked 'Scheduler accepted an Azure runner push without explicit scope, credential and visibility confirmation.'
    $azureRunnerArgs = @{
        Mode = 'Runner'; RunnerProviders = @('Azure'); PushToWUG = $true; OutputPath = $output
        AzureTarget = $azureTenant; AzureSubscriptionFilter = $azureSubscription
        AzureWUGRestCredentialId = 77; AzureConfirmSubscriptionVisibility = $true
    }
    foreach ($encoded in @($false, $true)) {
        $global:WUGDiscoveryTestRegistered = $false
        & $scheduler @azureRunnerArgs -UseEncodedCommand:$encoded
        Assert-True $global:WUGDiscoveryTestRegistered 'The scheduler must register fully specified strict Azure runner pushes.'
    }
    & $scheduler -Mode Runner -RunnerProviders F5,Fortinet -F5Target 'f5a','f5b' -FortinetTarget 'fw' `
        -RequiredVpnTunnels 'branch1','branch2' -RequiredHaMembers 'fw-b' -RequiredLicenseStatuses 'support=licensed' `
        -PushToWUG -OutputPath $output -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    Assert-True (($encodedArgs.F5Target -join ',') -eq 'f5a,f5b' -and $encodedArgs.FortinetTarget -eq 'fw' -and
        ($encodedArgs.RequiredVpnTunnels -join ',') -eq 'branch1,branch2' -and $encodedArgs.RequiredHaMembers -eq 'fw-b' -and
        $encodedArgs.RequiredLicenseStatuses -eq 'support=licensed') 'Encoded scheduler omitted F5/Fortinet arguments.'
    & $scheduler -Mode Runner -RunnerProviders Docker -DockerTarget 'host1','host2' -DockerApiPort 12375 -PushToWUG -OutputPath $output
    foreach ($part in @('RunDocker=true', 'DockerTarget=host1,host2', 'DockerApiPort=12375', 'PushToWUG=true')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted Docker runner argument $part."
    }
    & $scheduler -Mode Runner -RunnerProviders Docker -DockerTarget 'host1','host2' -DockerApiPort 12375 -PushToWUG -OutputPath $output -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    Assert-True (($encodedArgs.DockerTarget -join ',') -eq 'host1,host2' -and $encodedArgs.DockerApiPort -eq 12375 -and $encodedArgs.PushToWUG) 'Encoded scheduler omitted Docker runner arguments.'
    $hostArgs = @{
        Mode = 'Runner'; RunnerProviders = @('HyperV', 'LoadMaster', 'Nutanix', 'Proxmox', 'VMware')
        HyperVTarget = 'hyperv.example'; LoadMasterTarget = 'lb.example'; LoadMasterAuthMethod = 'Password'; NutanixTarget = 'nx.example'
        ProxmoxTarget = 'pve.example'; VMwareTarget = 'vcenter.example'; OutputPath = $output
        ProxmoxPinnedCertificateSha256 = ('A' * 64)
    }
    & $scheduler @hostArgs
    foreach ($part in @('HyperVTarget=hyperv.example', 'LoadMasterTarget=lb.example', 'LoadMasterAuthMethod=Password', 'NutanixTarget=nx.example', 'ProxmoxTarget=pve.example', 'VMwareTarget=vcenter.example')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted direct-provider target $part."
    }
    Assert-True ($(Test-RegisteredTaskArgument "ProxmoxPinnedCertificateSha256=$('A' * 64)")) 'Scheduler omitted the Proxmox runner pin.'
    & $scheduler @hostArgs -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    foreach ($name in @('HyperVTarget', 'LoadMasterTarget', 'LoadMasterAuthMethod', 'NutanixTarget', 'ProxmoxTarget', 'VMwareTarget', 'ProxmoxPinnedCertificateSha256')) {
        Assert-True ((@($encodedArgs[$name]) -join ',') -eq (@($hostArgs[$name]) -join ',')) "Encoded scheduler omitted direct-provider argument $name."
    }
    & $scheduler -Mode Provider -Provider Proxmox -Target 'pve.example' -Action Dashboard -ProxmoxPinnedCertificateSha256 ('A' * 64) -OutputPath $output
    Assert-True ($(Test-RegisteredTaskArgument "PinnedCertificateSha256=$('A' * 64)")) 'Scheduler omitted the Proxmox provider pin.'
    & $scheduler -Mode Provider -Provider Proxmox -Target 'pve.example' -Action Dashboard -ProxmoxPinnedCertificateSha256 ('A' * 64) -OutputPath $output -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    Assert-True ($encodedArgs.PinnedCertificateSha256 -eq ('A' * 64)) 'Encoded scheduler omitted the Proxmox provider pin.'
    & $scheduler -Mode Runner -RunnerProviders GCP -GCPTarget 'project-a','project-b' -OutputPath $output
    Assert-True ($(Test-RegisteredTaskArgument 'GCPTarget=project-a,project-b')) 'Scheduler omitted GCP projects.'
    & $scheduler -Mode Runner -RunnerProviders GCP -GCPTarget 'project-a','project-b' -OutputPath $output -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    Assert-True (($encodedArgs.GCPTarget -join ',') -eq 'project-a,project-b') 'Encoded scheduler omitted GCP projects.'
    & $scheduler -Mode Runner -RunnerProviders Azure -AzureTarget 'tenant-a' -AzureSubscriptionFilter 'subscription-a' -OutputPath $output
    foreach ($part in @('AzureTarget=tenant-a', 'AzureSubscriptionFilter=subscription-a')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted Azure argument $part."
    }
    & $scheduler -Mode Runner -RunnerProviders Azure -AzureTarget 'tenant-a' -AzureSubscriptionFilter 'subscription-a' -OutputPath $output -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    Assert-True ($encodedArgs.AzureTarget -eq 'tenant-a' -and $encodedArgs.AzureSubscriptionFilter -eq 'subscription-a') 'Encoded scheduler omitted Azure arguments.'
    & $scheduler -Mode Runner -RunnerProviders OCI -OCITarget 'tenancy-a' -OCIRegion 'region-a' -OutputPath $output
    foreach ($part in @('OCITarget=tenancy-a', 'OCIRegion=region-a')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted OCI argument $part."
    }
    & $scheduler -Mode Runner -RunnerProviders OCI -OCITarget 'tenancy-a' -OCIRegion 'region-a' -OutputPath $output -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    Assert-True ($encodedArgs.OCITarget -eq 'tenancy-a' -and $encodedArgs.OCIRegion -eq 'region-a') 'Encoded scheduler omitted OCI arguments.'
    $windowsArgs = @{
        Mode = 'Runner'; RunnerProviders = @('WindowsAttributes', 'WindowsDiskIO')
        WindowsAttributesTarget = @('win1', 'win2'); WindowsDiskIOTarget = @('win3'); OutputPath = $output
    }
    & $scheduler @windowsArgs
    foreach ($part in @('WindowsAttributesTarget=win1,win2', 'WindowsDiskIOTarget=win3')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted Windows target $part."
    }
    & $scheduler @windowsArgs -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    Assert-True (($encodedArgs.WindowsAttributesTarget -join ',') -eq 'win1,win2' -and $encodedArgs.WindowsDiskIOTarget -eq 'win3') 'Encoded scheduler omitted Windows targets.'
    & $scheduler @windowsArgs -PushToWUG -WUGServer 'wug.example'
    foreach ($part in @('RunWindowsAttributes=true', 'RunWindowsDiskIO=true', 'PushToWUG=true', 'WindowsAttributesTarget=win1,win2', 'WindowsDiskIOTarget=win3')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted Windows push argument $part."
    }
    & $scheduler -Mode Runner -RunnerProviders HyperV -HyperVTarget 'hyperv.example' -PushToWUG -WUGServer 'wug.example' -OutputPath $output -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    Assert-True ($encodedArgs.RunHyperV -and $encodedArgs.HyperVTarget -eq 'hyperv.example' -and $encodedArgs.PushToWUG -and $encodedArgs.WUGServer -eq 'wug.example') 'Encoded scheduler omitted Hyper-V push arguments.'
    & $scheduler -Mode Runner -RunnerProviders UniFi,Redfish -UniFiTarget 'u1','u2' -RedfishTarget 'bmc' `
        -IncludeProtect -UseSeparateProtectKey -OutputPath $output
    foreach ($part in @('RunUniFi=true', 'RunRedfish=true', 'UniFiTarget=u1,u2', 'RedfishTarget=bmc', 'IncludeProtect=true', 'UseSeparateProtectKey=true')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted expanded runner argument $part."
    }
    Assert-True (-not $(Test-RegisteredTaskArgument 'PushToWUG=true')) 'Runner unexpectedly enabled WUG push.'
    $blocked = $false
    try { & $scheduler -Mode Runner -RunnerProviders UniFi -UniFiTarget 'u1' -PushToWUG -OutputPath $output -ErrorAction Stop }
    catch { $blocked = $_.Exception.Message -match 'AllowApiKeyInMonitorLibrary' }
    Assert-True $blocked 'Scheduler accepted a UniFi runner push without acknowledgement.'
    & $scheduler -Mode Runner -RunnerProviders UniFi -UniFiTarget 'u1' -PushToWUG -AllowApiKeyInMonitorLibrary `
        -WUGServer 'wug.example' -OutputPath $output
    foreach ($part in @('PushToWUG=true', 'AllowApiKeyInMonitorLibrary=true', 'WUGServer=wug.example')) {
        Assert-True ($(Test-RegisteredTaskArgument $part)) "Scheduler omitted runner push argument $part."
    }
    & $scheduler -Mode Runner -RunnerProviders Certificates,ConfigDrift,CUCM,MSSQL,NvidiaSmi,Redfish -CertificatesTarget 'cert' `
        -ConfigDriftTarget 'router' -CUCMTarget 'pbx' -MSSQLTarget 'sql' -NvidiaSmiTarget 'gpu' -RedfishTarget 'bmc' `
        -PushToWUG -WUGServer 'wug.example' -OutputPath $output -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    foreach ($part in @('RunCertificates', 'RunConfigDrift', 'RunCUCM', 'RunMSSQL', 'RunNvidiaSmi', 'RunRedfish', 'CertificatesTarget', 'ConfigDriftTarget', 'CUCMTarget', 'MSSQLTarget', 'NvidiaSmiTarget', 'RedfishTarget', 'PushToWUG', 'WUGServer')) {
        Assert-True ($encodedArgs.ContainsKey($part)) "Encoded scheduler omitted $part."
    }
    & $scheduler -Mode Runner -RunnerProviders UniFi -UniFiTarget 'u1' -IncludeProtect -UseSeparateProtectKey `
        -PushToWUG -AllowApiKeyInMonitorLibrary -OutputPath $output -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedArgs = Get-EncodedTaskArguments $encoded
    foreach ($part in @('IncludeProtect', 'UseSeparateProtectKey', 'PushToWUG', 'AllowApiKeyInMonitorLibrary')) {
        Assert-True ($encodedArgs[$part] -eq $true) "Encoded scheduler omitted $part."
    }
    & $scheduler -Mode Provider -Provider UniFi -Target 'example.local' -Action Dashboard -OutputPath $output -IncludeProtect -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $wrapper = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
    $tokens = $null; $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseInput($wrapper, [ref]$tokens, [ref]$errors)
    $encodedArgs = Get-EncodedTaskArguments $encoded
    Assert-True ($errors.Count -eq 0 -and $encodedArgs.IncludeProtect) 'Encoded wrapper is invalid or missing Protect.'
    Write-Output 'PASS: scheduler argument forwarding and UniFi acknowledgement'

    . (Join-Path $discovery 'DiscoveryHelpers.ps1')
    . (Join-Path $discovery 'DiscoveryProvider-CUCM.ps1')
    $safePlanPath = Join-Path $fixture 'safe-plan.clixml'
    $safeItem = [pscustomobject]@{
        DeviceName = 'unifi'; DeviceIP = 'unifi'; ProviderName = 'UniFi'; Name = 'monitor'
        ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'; UniqueKey = 'test'
        Tags = @('test'); MonitorParams = @{ RestApiCustomHeader = 'X-API-KEY: synthetic-secret'; RestApiUrl = 'https://example.invalid' }
    }
    Export-DiscoveryRunnerPlan -Plan @($safeItem) -Path $safePlanPath
    Assert-True (-not (Get-Content -LiteralPath $safePlanPath -Raw).Contains('synthetic-secret')) 'Runner plan leaked a UniFi API key.'
    $safeRows = @(foreach ($row in (Import-Clixml -LiteralPath $safePlanPath)) { $row })
    Assert-True ($safeRows.Count -eq 1 -and $safeRows[0].ProviderName -eq 'UniFi' -and
        $safeRows[0].MonitorParams.RestApiUrl -eq 'https://example.invalid' -and
        $safeRows[0].MonitorParams.RestApiCustomHeader -eq '*** REDACTED ***') 'Runner plan lost provider identity or redaction.'
    Export-DiscoveryRunnerPlan -Plan @() -Path $safePlanPath
    $emptySafeRows = @(foreach ($row in (Import-Clixml -LiteralPath $safePlanPath)) { $row })
    Assert-True ($emptySafeRows.Count -eq 0) 'Empty runner plan was not preserved.'
    $phones = @([pscustomobject]@{ Status = 'registered' })
    $pbx1 = @(New-CUCMDiscoveryPlanFromPhoneInventory -DeviceId 0 -DeviceName 'pbx' -TargetAddress 'pbx' -PhoneRows $phones)
    $pbx2 = @(New-CUCMDiscoveryPlanFromPhoneInventory -DeviceId 0 -DeviceName 'pbx2' -TargetAddress 'pbx2' -PhoneRows $phones)
    Assert-True ($pbx1.Count -eq 1 -and $pbx1[0].UniqueKey -eq 'CUCM:pbx:monitor:registration' -and
        $pbx2[0].UniqueKey -eq 'CUCM:pbx2:monitor:registration') 'CUCM target monitor keys are not distinct.'
    $devicePlan = [ordered]@{
        pbx = @{ Name = 'pbx'; IP = 'pbx'; PhoneRows = $phones }
        pbx2 = @{ Name = 'pbx2'; IP = 'pbx2'; PhoneRows = $phones }
    }
    $PlanOutputPath = Join-Path $fixture 'cucm-plan.clixml'
    $setupAst = Get-TestAst (Join-Path $discovery 'Setup-CUCM-Discovery.ps1')
    $planBlock = $setupAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.IfStatementAst] -and
            $node.Extent.Text -match '^if \(\$PlanOutputPath\)' -and $node.Extent.Text -match 'Export-Clixml'
    }, $true)
    Assert-True ($null -ne $planBlock) 'CUCM native plan export block was not found.'
    & ([scriptblock]::Create($planBlock.Extent.Text))
    $nativeRows = @(foreach ($row in (Import-Clixml -LiteralPath $PlanOutputPath)) { $row })
    Assert-True ($nativeRows.Count -eq 2 -and $nativeRows[1].DeviceIP -eq 'pbx2' -and
        $nativeRows[1].MonitorParams.SnmpTableMonitoredValue -eq '2') 'CUCM native export lost target identity or monitor parameters.'

    & {
        $definition = $setupAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Push-CUCMPlanToWUG'
        }, $true)
        . ([scriptblock]::Create($definition.Extent.Text))
        function Import-CUCMWUGModule { }
        function Connect-WUGDiscoveryServer { [CmdletBinding()] param($WUGServer, $WUGCredential) $script:cucmEvents.Add('connect'); return $true }
        function Find-WUGDiscoveryDeviceMatch {
            param($Name, $Address)
            if ($script:cucmCase -eq 'lookup') { return [pscustomobject]@{ LookupFailed = $true; Error = 'fixture' } }
            if ($script:cucmCase -in @('new', 'group')) { return [pscustomobject]@{ Found = $false; LookupFailed = $false; Device = $null } }
            return [pscustomobject]@{ Found = $true; LookupFailed = $false; Device = [pscustomobject]@{ id = 10; displayName = $Name } }
        }
        function Ensure-CUCMSnmpCredential { param($TargetAddress, $SnmpSettings) $script:cucmEvents.Add('credential'); return [pscustomobject]@{ id = 9 } }
        function Get-CUCMCredentialIdentifier { param($CredentialObject) return $CredentialObject.id }
        function Get-CUCMSnmpCredentialName { param($TargetAddress, $SnmpSettings) return 'fixture' }
        function Invoke-WUGDiscoverySync {
            [CmdletBinding(SupportsShouldProcess)]
            param($Plan, [switch]$LibraryOnly, [switch]$AssignmentsOnly, $PollingIntervalSeconds, $PerfPollingIntervalMinutes)
            $phase = if ($LibraryOnly) { 'library' } else { 'assignments' }
            $script:cucmEvents.Add($phase)
            $failed = [int]($script:cucmCase -eq $phase)
            return [pscustomobject]@{ Failed = $failed; ActiveCreated = 0; PerfCreated = 0 }
        }
        function Get-WUGMonitorLibraryMap { param($Type) return @{ 'CUCM Phone Registration Status [192.0.2.1]' = 7 } }
        function Add-WUGDeviceTemplate {
            [CmdletBinding(SupportsShouldProcess)]
            param($displayName, $DeviceAddress, $Hostname, $Brand, $NoDefaultActiveMonitor, $ActiveMonitors, $ActiveMonitorPollingIntervalSeconds, $CredentialSnmpV2)
            Assert-True ($NoDefaultActiveMonitor -and $ActiveMonitors.Count -eq 1 -and $CredentialSnmpV2 -eq 'fixture') 'CUCM template omitted its monitor or credential.'
            $script:cucmEvents.Add('create')
            return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 10 }) }
        }
        function Add-WUGDeviceGroupMember { [CmdletBinding(SupportsShouldProcess)] param($GroupId, $DeviceId) }
        function Get-WUGDeviceGroup {
            [CmdletBinding()] param($ConfigGroupId, [switch]$GroupDevices, $GroupDevicesView)
            if ($script:cucmCase -ne 'group') { return [pscustomobject]@{ id = 10 } }
        }
        function Get-WUGDeviceCredential {
            [CmdletBinding()] param($DeviceId, $Type)
            if ($script:cucmCase -ne 'credential-assignment') { return [pscustomobject]@{ id = 9 } }
        }
        function Set-WUGDeviceCredential {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $CredentialId, [switch]$Assign)
            $script:cucmEvents.Add('credential-assignment')
            return [pscustomobject]@{ success = $false }
        }
        $Target = @('192.0.2.1'); $PollingIntervalSeconds = 300; $DeviceGroupId = 4
        $plan = [ordered]@{ '192.0.2.1' = @{ Name = '192.0.2.1'; IP = '192.0.2.1'; PhoneRows = $phones } }
        foreach ($case in @('existing', 'new', 'missing', 'empty', 'lookup', 'library', 'credential-assignment', 'assignments', 'group', 'whatif')) {
            $script:cucmCase = $case
            $script:cucmEvents = [Collections.Generic.List[string]]::new()
            $Target = if ($case -eq 'missing') { @('192.0.2.1', 'missing') } else { @('192.0.2.1') }
            $plan['192.0.2.1'].PhoneRows = if ($case -eq 'empty') { @() } else { $phones }
            $failed = $false
            try { $null = Push-CUCMPlanToWUG -DevicePlan $plan -SnmpSettings @{ SnmpVersion = 2 } -WhatIf:($case -eq 'whatif') -Confirm:$false }
            catch { $failed = $true }
            Assert-True ($failed -eq ($case -notin @('existing', 'new', 'whatif'))) "CUCM push gave the wrong result for $case."
            if ($case -in @('missing', 'empty', 'whatif')) { Assert-True ($script:cucmEvents.Count -eq 0) "CUCM $case changed or contacted WUG." }
            if ($case -eq 'existing') { Assert-True (-not $script:cucmEvents.Contains('credential-assignment')) 'CUCM reassigned an existing credential.' }
            if ($case -eq 'new') { Assert-True ($script:cucmEvents.IndexOf('library') -lt $script:cucmEvents.IndexOf('create')) 'CUCM created a device before its monitor.' }
            if ($case -eq 'library') { Assert-True (-not $script:cucmEvents.Contains('create')) 'CUCM created a device after a library failure.' }
        }
        Write-Output 'PASS: CUCM push validation, idempotency, and failure handling'
    }

    & {
        $providerAst = Get-TestAst (Join-Path $discovery 'DiscoveryProvider-CiscoWLC.ps1')
        foreach ($name in @('Invoke-CiscoWLCCommunityWalk', 'ConvertFrom-SNMPMacAddress', 'Get-CiscoWLCAccessPoints', 'Get-CiscoWLCClients', 'Get-CiscoWLCWLANs')) {
            $definition = $providerAst.Find({
                param($node)
                $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
            }, $true)
            if (-not $definition) { throw "Cisco WLC function $name not found." }
            . ([scriptblock]::Create($definition.Extent.Text))
        }
        function Invoke-SNMPWalk {
            [CmdletBinding()] param($Target, $Table, $Version, $Community, $Timeout)
            $script:wlcWalks.Add("walk|$Target|$Table|$Version|$Community|$Timeout")
            return [pscustomobject]@{ Variables = @([pscustomobject]@{ Id = "$Table.999.1.2.3.4.5.6"; Data = 'fixture' }) }
        }
        function Invoke-SNMPBulkWalk {
            [CmdletBinding()] param($Target, $Table, $Version, $Community, $Timeout, $MaxRepetitions)
            $script:wlcWalks.Add("bulk|$Target|$Table|$Version|$Community|$Timeout|$MaxRepetitions")
            return [pscustomobject]@{ Variables = @([pscustomobject]@{ Id = "$Table.999.1.2.3.4.5.6"; Data = 'fixture' }) }
        }
        function Invoke-SNMPBulkWalkFriendly {
            [CmdletBinding()] param($Target, $Table, $Version, $Timeout, $MaxRepetitions, $Username, $ContextName, $Port, $AuthProtocol, $AuthPassword, $PrivProtocol, $PrivPassword)
            $script:wlcWalks.Add("v3|$Target|$Table|$Version|$Username|$Timeout|$MaxRepetitions")
            return [pscustomobject]@{ Variables = @() }
        }
        $script:wlcWalks = [Collections.Generic.List[string]]::new()
        $translations = @{ APColumns = @{}; ClientColumns = @{}; WLANColumns = @{} }
        foreach ($version in @('V1', 'V2')) {
            $parameters = @{ Version = $version; Community = 'fixture-community'; Timeout = 1234 }
            foreach ($query in @('Get-CiscoWLCAccessPoints', 'Get-CiscoWLCClients', 'Get-CiscoWLCWLANs')) {
                $rows = @(& $query -Target '192.0.2.1' -SNMPParams $parameters -Translations $translations)
                Assert-True ($rows.Count -eq 1 -and $rows[0].Col999 -eq 'fixture') "$query did not return $version inventory."
            }
        }
        Assert-True ($script:wlcWalks.Count -eq 6 -and @($script:wlcWalks | Where-Object { $_ -like 'walk|*|V1|fixture-community|1234' }).Count -eq 3 -and
            @($script:wlcWalks | Where-Object { $_ -like 'bulk|*|V2|fixture-community|1234|25' }).Count -eq 3) 'WLC provider used the wrong SNMP walk.'

        $setupAst = Get-TestAst (Join-Path $discovery 'Setup-CiscoWLC-Discovery.ps1')
        $dispatch = $setupAst.Find({
            param($node)
            $node -is [Management.Automation.Language.IfStatementAst] -and
                $node.Clauses[0].Item1.Extent.Text -eq "`$snmpVersionStr -eq 'V3'"
        }, $true)
        if (-not $dispatch) { throw 'Cisco WLC setup walk dispatch not found.' }
        $walkBlock = [scriptblock]::Create($dispatch.Extent.Text)
        $snmpSettings = @{ Community = 'fixture-community'; Username = 'fixture-user'; Context = ''; Port = 161; AuthProtocol = 'SHA'; AuthPassword = 'auth'; PrivacyProtocol = 'AES'; PrivacyPassword = 'priv' }
        foreach ($snmpVersionStr in @('V1', 'V2', 'V3')) {
            $walkParams = @{ Target = '192.0.2.1'; Table = '1.2.3'; MaxRepetitions = 25; Timeout = 1234; ErrorAction = 'Stop' }
            . $walkBlock
        }
        Assert-True ($script:wlcWalks[6] -eq 'walk|192.0.2.1|1.2.3|V1|fixture-community|1234' -and
            $script:wlcWalks[7] -eq 'bulk|192.0.2.1|1.2.3|V2|fixture-community|1234|25' -and
            $script:wlcWalks[8] -eq 'v3|192.0.2.1|1.2.3|V3|fixture-user|1234|25') 'WLC setup selected the wrong SNMP walk.'

        function Register-DiscoveryProvider { param($Name, $MatchAttribute, $DiscoverScript) $script:wlcDiscover = $DiscoverScript }
        function Import-Module { [CmdletBinding()] param($Name, [switch]$Force) }
        function Import-SharpSnmpLib { [CmdletBinding()] param() }
        function Get-SNMP { [CmdletBinding()] param() }
        . (Join-Path $discovery 'DiscoveryProvider-CiscoWLC.ps1')
        $blocked = $false
        try { & $script:wlcDiscover @{ Credential = @{ SNMPVersion = 'V3' }; DeviceName = 'fixture' } }
        catch { $blocked = $_.Exception.Message -like '*does not support SNMPv3*' }
        Assert-True $blocked 'Direct WLC provider did not reject unsupported SNMPv3 before discovery.'
        Write-Output 'PASS: Cisco WLC SNMPv1 walks and v2/v3 dispatch'
    }

    $wlcDir = Join-Path $fixture 'wlc'
    $wlcFull = Join-Path $wlcDir 'full'
    $wlcSummary = Join-Path $wlcDir 'summary'
    $null = New-Item -ItemType Directory -Path $wlcFull, $wlcSummary -Force
    @(
        [pscustomobject]@{ APName = 'ap/1'; APMac = 'aa'; APIPAddress = '192.0.2.10'; IndexSuffix = '6.1.2' }
        [pscustomobject]@{ APName = 'ap2'; APMac = 'bb'; APIPAddress = ''; IndexSuffix = '6.3.4' }
    ) | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $wlcSummary 'wireless-ap-inventory-summary.json') -Encoding UTF8
    $wlcPlanPath = Join-Path $wlcDir 'plan.clixml'
    & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull `
        -WLCAddress '192.0.2.1' -LimitAPs 0 -PlanOutputPath $wlcPlanPath -ErrorAction Stop
    $wlcRows = @(foreach ($row in (Import-Clixml -LiteralPath $wlcPlanPath)) { $row })
    $ap1 = @($wlcRows | Where-Object { $_.DeviceName -eq 'ap-1' })
    $ap2 = @($wlcRows | Where-Object { $_.DeviceName -eq 'ap2' })
    Assert-True ($wlcRows.Count -eq 2 -and $ap1.Count -eq 1 -and $ap1[0].AssignmentArgument -eq '6.1.2' -and
        $ap1[0].AssignmentComment -eq 'aa' -and $ap1[0].InterfaceAddress -eq '192.0.2.1' -and
        $ap1[0].MonitorParams.SnmpOID -eq '1.3.6.1.4.1.9.9.513.1.1.1.1.38') 'WLC plan lost AP monitor or assignment information.'
    Assert-True ($ap2.Count -eq 1 -and $ap2[0].DeviceIP -eq '192.0.2.1' -and -not $ap2[0].InterfaceAddress) 'WLC fallback address was not preserved.'
    $manyAps = @(1..12 | ForEach-Object {
        [pscustomobject]@{ APName = "ap$_"; APMac = "mac$_"; APIPAddress = ''; IndexSuffix = "6.$_" }
    })
    $manyAps | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $wlcSummary 'wireless-ap-inventory-summary.json') -Encoding UTF8
    & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull `
        -WLCAddress '192.0.2.1' -PollingIntervalSeconds 420 -PlanOutputPath $wlcPlanPath -ErrorAction Stop
    $manyRows = @(foreach ($row in (Import-Clixml -LiteralPath $wlcPlanPath)) { $row })
    Assert-True ($manyRows.Count -eq 12 -and @($manyRows | Where-Object { $_.PollingIntervalSeconds -ne 420 }).Count -eq 0) 'WLC default limit or polling interval is incorrect.'

    @(
        [pscustomobject]@{ APName = 'ap/1'; APMac = 'aa'; IndexSuffix = '6.1' }
        [pscustomobject]@{ APName = 'ap-1'; APMac = 'bb'; IndexSuffix = '6.2' }
    ) | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $wlcSummary 'wireless-ap-inventory-summary.json') -Encoding UTF8
    $failed = $false
    try { & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull -WLCAddress '192.0.2.1' -PlanOutputPath $wlcPlanPath -ErrorAction Stop }
    catch { $failed = $_.Exception.Message -match 'duplicate identity or device name' }
    Assert-True $failed 'WLC accepted AP names that collide after sanitization.'

    $pushInventory = @(
        [pscustomobject]@{ APName = 'ap1'; APMac = '00:00:00:00:00:AA'; APIPAddress = '192.0.2.10'; IndexSuffix = '0.0.0.0.0.170' }
        [pscustomobject]@{ APName = 'ap2'; APMac = '00:00:00:00:00:BB'; APIPAddress = ''; IndexSuffix = '0.0.0.0.0.187' }
    )
    foreach ($ap in $pushInventory) {
        foreach ($property in @('ApUptime', 'AdminStatus', 'PowerStatus', 'CpuCurrentPct', 'CpuAvgPct', 'MemCurrentPct', 'MemAvgPct', 'PrimaryControllerAddress')) {
            $ap | Add-Member -NotePropertyName $property -NotePropertyValue ''
        }
    }
    $pushInventory | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $wlcSummary 'wireless-ap-inventory-summary.json') -Encoding UTF8
    $wlcInventory = Join-Path $wlcSummary 'wireless-ap-inventory-summary.json'
    @{ Version = 1; Controller = '192.0.2.1'; InventorySha256 = (Get-FileHash -LiteralPath $wlcInventory -Algorithm SHA256).Hash } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $wlcSummary 'wireless-ap-inventory-provenance.json') -Encoding UTF8
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes('CiscoWLC:192.0.2.1:00:00:00:00:00:BB')
        $hash = [Convert]::ToBase64String($sha.ComputeHash($bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    }
    finally { $sha.Dispose() }
    $global:wlcOwnedMarker = 'WUGDiscovery.CiscoWLC/v1/' + $hash
    $global:wlcCreatedMarker = $null
    $global:wlcCreates = [Collections.Generic.List[object]]::new()
    $global:wlcAssignments = [Collections.Generic.List[object]]::new()
    $global:wlcUpdates = [Collections.Generic.List[object]]::new()
    $global:wlcInterfaces = @{ '20' = @([pscustomobject]@{ interfaceId = '20-main'; address = '192.0.2.1'; hostName = '192.0.2.1' }) }
    $global:wlcFailDeviceLookup = $false
    $global:wlcAmbiguous = $false
    $global:wlcCreateFailure = $false
    $global:wlcAttributeFailure = $false
    $global:wlcAssignmentReadbackFailure = $false
    $global:wlcAssignmentRows = @{
        '20' = [pscustomobject]@{
            id = 99; monitorTypeId = 123; enabled = $true
            active = [pscustomobject]@{ argument = 'old'; comment = 'old'; interfaceId = '20-main'; pollingIntervalSeconds = 300 }
        }
    }
    $previousBaseUri = $global:WhatsUpServerBaseURI
    $global:WhatsUpServerBaseURI = 'https://wug.invalid'
    function Get-WUGDevice {
        [CmdletBinding()] param($View)
        if ($global:wlcFailDeviceLookup) { throw 'lookup failed' }
        [pscustomobject]@{ id = 20; displayName = 'ap2 (AP)'; hostName = 'ap2' }
        if ($global:wlcAmbiguous) { [pscustomobject]@{ id = 21; displayName = 'ap2'; hostName = 'other' } }
    }
    function Get-WUGActiveMonitor {
        [CmdletBinding()] param($Search, $DeviceId, $MonitorTypeId, $AssignmentView, $EnabledOnly)
        if ($DeviceId) { [pscustomobject]@{ DeviceMonitorAssignmentId = 99; MonitorTypeId = 123 } }
        else { [pscustomobject]@{ name = 'WUGDiscovery Cisco WLC AP Admin Status'; id = 123 } }
    }
    function Add-WUGDeviceTemplate {
        [CmdletBinding()] param($displayName, $DeviceAddress, $Hostname, $Brand, $Note, $NoDefaultActiveMonitor, $CredentialSNMPv2, $ActiveMonitors, $Attributes)
        $global:wlcCreates.Add($PSBoundParameters)
        if ($global:wlcCreateFailure) { throw 'HTTP 500: uncertain creation' }
        $global:wlcCreatedMarker = $Attributes[0].value
        $null = $global:wlcAssignmentRows.Remove('10')
        [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 10 }) }
    }
    function Get-WUGDeviceInterface { [CmdletBinding()] param($DeviceId, $Search) $global:wlcInterfaces["$DeviceId"] }
    function Add-WUGDeviceInterface {
        [CmdletBinding()] param($DeviceId, $Address, $HostName)
        $global:wlcInterfaces["$DeviceId"] = @([pscustomobject]@{ interfaceId = '10-wlc'; address = $Address; hostName = $HostName })
    }
    function Add-WUGActiveMonitorToDevice {
        [CmdletBinding()] param($DeviceId, $MonitorId, $Argument, $Comment, $InterfaceId, $PollingIntervalSeconds)
        $global:wlcAssignments.Add($PSBoundParameters)
        $global:wlcAssignmentRows["$DeviceId"] = [pscustomobject]@{
            id = 98; monitorTypeId = $MonitorId; enabled = $true
            active = [pscustomobject]@{ argument = $(if ($global:wlcAssignmentReadbackFailure) { 'wrong' } else { $Argument }); comment = $Comment; interfaceId = $InterfaceId; pollingIntervalSeconds = $PollingIntervalSeconds }
        }
    }
    function Get-WUGAPIResponse {
        [CmdletBinding()] param($Uri, $Method, $Body, $MaxRetries)
        if ($Method -eq 'GET' -and $Uri -like '*/device-groups/-1/devices/*') {
            if ($global:wlcFailDeviceLookup) { throw 'lookup failed' }
            $devices = @([pscustomobject]@{ id = 20; name = 'ap2 (AP)'; networkAddress = '192.0.2.1' })
            if ($global:wlcCreatedMarker) { $devices += [pscustomobject]@{ id = 10; name = 'ap1 (AP)'; networkAddress = '192.0.2.10' } }
            if ($global:wlcAmbiguous) { $devices += [pscustomobject]@{ id = 21; name = 'ap2 (AP)'; networkAddress = '192.0.2.1' } }
            return [pscustomobject]@{ data = [pscustomobject]@{ devices = $devices }; paging = [pscustomobject]@{ size = $devices.Count; nextPageId = $null } }
        }
        if ($Method -eq 'GET' -and $Uri -match '/devices/(\d+)/attributes/') {
            $marker = if ($Matches[1] -eq '20') { $global:wlcOwnedMarker } elseif ($Matches[1] -eq '10') { $global:wlcCreatedMarker } else { $null }
            $attrs = @()
            if ($marker) { $attrs = @([pscustomobject]@{ name = 'DiscoveryHelper.CiscoWLC.Identity'; value = $marker }) }
            return [pscustomobject]@{ data = $attrs; paging = [pscustomobject]@{ size = $attrs.Count; nextPageId = $null } }
        }
        if ($Method -eq 'GET' -and $Uri -match '/devices/(\d+)/monitors/-') {
            if ($Uri -notlike '*&view=status&*') { throw 'Assignment readback must request the status view, which includes enabled.' }
            $assignments = @()
            if ($global:wlcAssignmentRows.ContainsKey($Matches[1])) { $assignments = @($global:wlcAssignmentRows[$Matches[1]]) }
            return [pscustomobject]@{ data = $assignments; paging = [pscustomobject]@{ size = $assignments.Count } }
        }
        if ($Method -eq 'GET') {
            $oid = if ($global:wlcBadMonitor) { '1.2.3' } else { '1.3.6.1.4.1.9.9.513.1.1.1.1.38' }
            $monitor = [pscustomobject]@{
                name = 'WUGDiscovery Cisco WLC AP Admin Status'; id = 123
                monitorTypeInfo = [pscustomobject]@{ classId = 'd6d02d69-a418-483a-93ea-20dd2af2d135' }
                propertyBags = @(
                    [pscustomobject]@{ name = 'SNMP:OID'; value = $oid }
                    [pscustomobject]@{ name = 'SNMP:CheckType'; value = '0' }
                    [pscustomobject]@{ name = 'SNMP:Constant-Value'; value = '1' }
                    [pscustomobject]@{ name = 'SNMP:Instance'; value = '' }
                )
            }
            return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @($monitor) }; paging = [pscustomobject]@{ size = 1 } }
        }
        $payload = $Body | ConvertFrom-Json
        $global:wlcUpdates.Add([pscustomobject]@{ Uri = $Uri; Method = $Method; Body = $payload })
        $global:wlcAssignmentRows['20'].active = $payload.active
        [pscustomobject]@{ data = [pscustomobject]@{ successful = 1 } }
    }
    function Get-WUGDeviceAttribute { [CmdletBinding()] param($DeviceId, $Limit) }
    function Set-WUGDeviceAttribute {
        [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $Name, $Value)
        if ($global:wlcAttributeFailure) { Write-Error 'attribute failure' }
        return [pscustomobject]@{ name = $Name; value = $Value }
    }
    function Get-WUGCredential { [CmdletBinding()] param($Type, $SearchValue) [pscustomobject]@{ id = 77; name = $SearchValue } }
    function Set-WUGDeviceCredential { [CmdletBinding()] param($DeviceId, $CredentialId, [switch]$Assign) }
    $global:wlcOwnedMarker = $null
    $failed = $false
    try { & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull -WLCAddress '192.0.2.1' -ErrorAction Stop }
    catch { $failed = $_.Exception.Message -match 'ownership' }
    Assert-True ($failed -and $global:wlcCreates.Count -eq 0) 'WLC push accepted an unowned same-named device.'
    $global:wlcOwnedMarker = 'WUGDiscovery.CiscoWLC/v1/' + $hash
    $global:wlcBadMonitor = $true
    $failed = $false
    try { & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull -WLCAddress '192.0.2.1' -ErrorAction Stop }
    catch { $failed = $_.Exception.Message -match "unexpected 'SNMP:OID'" }
    Assert-True ($failed -and $global:wlcCreates.Count -eq 0) 'WLC push accepted an incompatible library monitor.'
    $global:wlcBadMonitor = $false
    $failed = $false
    try { & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull -WLCAddress '192.0.2.2' -ErrorAction Stop }
    catch { $failed = $_.Exception.Message -match 'provenance' }
    Assert-True ($failed -and $global:wlcCreates.Count -eq 0) 'WLC push accepted inventory from another controller.'
    $inventoryBytes = [IO.File]::ReadAllBytes($wlcInventory)
    [IO.File]::AppendAllText($wlcInventory, ' ')
    $failed = $false
    try { & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull -WLCAddress '192.0.2.1' -ErrorAction Stop }
    catch { $failed = $_.Exception.Message -match 'provenance' }
    finally { [IO.File]::WriteAllBytes($wlcInventory, $inventoryBytes) }
    Assert-True ($failed -and $global:wlcCreates.Count -eq 0) 'WLC push accepted altered inventory.'
    & {
        Set-StrictMode -Version Latest
        & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull `
            -WLCAddress '192.0.2.1' -PollingIntervalSeconds 420 -SNMPCredentialName 'fixture' -ErrorAction Stop
    }
    Assert-True ($global:wlcCreates.Count -eq 1 -and -not $global:wlcCreates[0].ContainsKey('ActiveMonitors') -and
        $global:wlcCreates[0].CredentialSNMPv2 -eq 'fixture') 'WLC template prematurely assigned a monitor or omitted credentials.'
    Assert-True ($global:wlcAssignments.Count -eq 1 -and $global:wlcAssignments[0].Argument -eq '0.0.0.0.0.170' -and
        $global:wlcAssignments[0].InterfaceId -eq '10-wlc' -and $global:wlcAssignments[0].PollingIntervalSeconds -eq 420) 'New AP assignment lost its instance, interface or polling interval.'
    Assert-True ($global:wlcUpdates.Count -eq 1 -and $global:wlcUpdates[0].Method -eq 'PUT' -and
        $global:wlcUpdates[0].Body.active.argument -eq '0.0.0.0.0.187' -and $global:wlcUpdates[0].Body.active.interfaceId -eq '20-main' -and
        $global:wlcUpdates[0].Body.active.pollingIntervalSeconds -eq 420) 'Existing AP assignment was not reconciled.'
    $global:wlcCreatedMarker = $null
    $global:wlcAmbiguous = $true
    $failed = $false
    try { & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull -WLCAddress '192.0.2.1' -ErrorAction Stop }
    catch { $failed = $_.Exception.Message -match 'Duplicate WUG device name' }
    Assert-True ($failed -and $global:wlcCreates.Count -eq 1) 'WLC push accepted an ambiguous device name.'
    $global:wlcAmbiguous = $false
    $global:wlcCreateFailure = $true
    $failed = $false
    try { & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull -WLCAddress '192.0.2.1' -ErrorAction Stop }
    catch { $failed = $_.Exception.Message -match 'push incomplete' }
    Assert-True ($failed -and $global:wlcCreates.Count -eq 2) 'WLC push retried an uncertain creation or reported success.'
    $global:wlcCreateFailure = $false
    $global:wlcAssignmentReadbackFailure = $true
    $failed = $false
    try { & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull -WLCAddress '192.0.2.1' -ErrorAction Stop }
    catch { $failed = $_.Exception.Message -match 'assignment\(s\)' }
    Assert-True $failed 'WLC push ignored an unverified monitor assignment.'
    $global:wlcAssignmentReadbackFailure = $false
    $global:wlcCreatedMarker = $null
    $global:wlcAttributeFailure = $true
    $failed = $false
    try { & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull -WLCAddress '192.0.2.1' -ErrorAction Stop }
    catch { $failed = $_.Exception.Message -match 'attribute update' }
    Assert-True $failed 'WLC push ignored a failed attribute update.'
    $global:wlcAttributeFailure = $false
    $global:wlcCreatedMarker = $null
    $global:wlcFailDeviceLookup = $true
    $failed = $false
    try {
        & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull `
            -WLCAddress '192.0.2.1' -ErrorAction Stop
    }
    catch { $failed = $_.Exception.Message -match 'lookup failed' }
    Assert-True ($failed -and $global:wlcCreates.Count -eq 4) 'WLC push created devices after lookup failure.'
    $global:WhatsUpServerBaseURI = $previousBaseUri

    $wlcSetupAst = Get-TestAst (Join-Path $discovery 'Setup-CiscoWLC-Discovery.ps1')
    $multiControllerBlock = $wlcSetupAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.IfStatementAst] -and
            $node.Extent.Text -match '^\s*if \(\$Target -and \$Target.Count -gt 1\)'
    }, $true)
    Assert-True ($null -ne $multiControllerBlock) 'WLC multi-controller dispatch was not found.'
    $multiStub = Join-Path $fixture 'multi-wlc.ps1'
    $stubText = @(
        'param([string[]]$Target, [string]$OutputPath, [string]$PlanOutputPath)'
        $multiControllerBlock.Extent.Text
        '$null = New-Item -ItemType Directory -Path $OutputPath -Force'
        'Set-Content -LiteralPath (Join-Path $OutputPath "controller.txt") -Value $Target[0]'
    ) -join "`n"
    [IO.File]::WriteAllText($multiStub, $stubText, [Text.UTF8Encoding]::new($true))
    $multiOutput = Join-Path $fixture 'multi-controller'
    & $multiStub -Target 'wlc1','wlc2' -OutputPath $multiOutput
    $controllerFiles = @(Get-ChildItem -LiteralPath $multiOutput -Filter 'controller.txt' -Recurse)
    Assert-True ($controllerFiles.Count -eq 2) 'WLC controllers did not get separate output directories.'
    $firstPaths = @{}; foreach ($file in $controllerFiles) { $firstPaths[(Get-Content -LiteralPath $file.FullName)] = $file.FullName }
    & $multiStub -Target 'wlc2','wlc1' -OutputPath $multiOutput
    foreach ($file in @(Get-ChildItem -LiteralPath $multiOutput -Filter 'controller.txt' -Recurse)) {
        Assert-True ($firstPaths[(Get-Content -LiteralPath $file.FullName)] -eq $file.FullName) 'WLC controller output changed when target order changed.'
    }
    $mixedJson = Join-Path $fixture 'mixed.json'
    $mixedCsv = Join-Path $fixture 'mixed.csv'
    @($nativeRows[0], $ap1[0]) | Export-DiscoveryPlan -Format JSON -Path $mixedJson -IncludeParams
    @($nativeRows[0], $ap1[0]) | Export-DiscoveryPlan -Format CSV -Path $mixedCsv -IncludeParams
    $mixedRows = @(foreach ($row in (Get-Content -LiteralPath $mixedJson -Raw | ConvertFrom-Json)) { $row })
    $mixedCsvRows = @(Import-Csv -LiteralPath $mixedCsv)
    Assert-True ($mixedRows[1].AssignmentArgument -eq '6.1.2' -and $mixedRows[1].InterfaceAddress -eq '192.0.2.1' -and
        $mixedCsvRows[1].AssignmentArgument -eq '6.1.2' -and $mixedCsvRows[1].AssignmentComment -eq 'aa') 'Master plan export lost WLC assignment metadata.'
    $emptyParamsItem = $nativeRows[0].PSObject.Copy()
    $emptyParamsItem.MonitorParams = @{}
    @($emptyParamsItem, $ap1[0]) | Export-DiscoveryPlan -Format CSV -Path $mixedCsv -IncludeParams
    $mixedCsvRows = @(Import-Csv -LiteralPath $mixedCsv)
    Assert-True ($mixedCsvRows[1].MonitorParams -match 'SnmpOID') 'CSV lost monitor parameters when its first item had none.'
    '[]' | Set-Content -LiteralPath (Join-Path $wlcSummary 'wireless-ap-inventory-summary.json') -Encoding UTF8
    & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull `
        -WLCAddress '192.0.2.1' -LimitAPs 0 -PlanOutputPath $wlcPlanPath -ErrorAction Stop
    $emptyRows = @(foreach ($row in (Import-Clixml -LiteralPath $wlcPlanPath)) { $row })
    Assert-True ($emptyRows.Count -eq 0) 'Empty WLC inventory generated monitor items.'
    @{ Version = 1; Controller = '192.0.2.1'; InventorySha256 = (Get-FileHash -LiteralPath $wlcInventory -Algorithm SHA256).Hash } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $wlcSummary 'wireless-ap-inventory-provenance.json') -Encoding UTF8
    $failed = $false
    try { & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull -WLCAddress '192.0.2.1' -ErrorAction Stop }
    catch { $failed = $_.Exception.Message -match 'No AP items found' }
    Assert-True $failed 'WLC push accepted an empty inventory.'
    '{invalid' | Set-Content -LiteralPath (Join-Path $wlcSummary 'wireless-ap-inventory-summary.json') -Encoding UTF8
    $failed = $false
    try {
        & (Join-Path $root 'helpers\cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1') -InputDirectory $wlcFull `
            -WLCAddress '192.0.2.1' -LimitAPs 0 -PlanOutputPath $wlcPlanPath -ErrorAction Stop
    }
    catch { $failed = $true }
    Assert-True $failed 'Invalid WLC inventory silently reused an old plan.'

    $sqlAst = Get-TestAst (Join-Path $discovery 'Setup-MSSQL-Discovery.ps1')
    $sqlFunction = $sqlAst.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-MSSQLWmiMonitorParams' }, $true)
    . ([scriptblock]::Create($sqlFunction.Extent.Text))
    $sqlBlock = $sqlAst.Find({ param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text -match '^\s*if \(\$PlanOutputPath -or' -and $n.Extent.Text -match 'Export-Clixml' }, $true)
    $PlanOutputPath = Join-Path $fixture 'sql-plan.clixml'
    $standaloneMode = $true; $NamePrefix = 'MSSQL'; $WmiTimeout = 10; $PollingIntervalMinutes = 5
    $deviceInfo = @{ 'target-1' = @{ Name = 'sql1'; IP = 'sql1' }; 'target-2' = @{ Name = 'sql2'; IP = 'sql2' } }
    $deviceDatabases = @{ 'target-1' = @(@{ DbKey = 'MSSQLSERVER\master'; PerfObject = 'SQLServer:Databases' }); 'target-2' = @(@{ DbKey = 'MSSQLSERVER\master'; PerfObject = 'SQLServer:Databases' }) }
    $deviceInstances = @{ 'target-1' = @(@{ Instance = 'MSSQLSERVER' }); 'target-2' = @(@{ Instance = 'named' }) }
    $sortedDbKeys = @('MSSQLSERVER\master'); $sortedInstanceKeys = @('MSSQLSERVER', 'named')
    $activeCounters = [ordered]@{ tx = @{ Label = 'Transactions/sec'; PerfCounter = 'Transactions/sec' } }
    $activeInstanceCounters = [ordered]@{ locks = @{ Label = 'Locks'; PerfCounter = 'Lock Waits/sec'; Category = 'Locks' } }
    $script:InstanceCounterCategories = @{ Locks = @{ PerfObjectName = 'Locks'; HasInstances = $true; DefaultInstance = '_Total' } }
    & ([scriptblock]::Create($sqlBlock.Extent.Text))
    $sqlRows = @(foreach ($row in (Import-Clixml -LiteralPath $PlanOutputPath)) { $row })
    Assert-True ($sqlRows.Count -eq 4 -and @($sqlRows | Where-Object { $_.DeviceIP -eq 'sql2' -and $_.MonitorParams.WmiFormattedRelativePath -eq 'MSSQL$named:Locks' -and $_.MonitorParams.WmiFormattedInstanceName -eq '_Total' }).Count -eq 1) 'MSSQL plan lost instance counters or assignments.'
    Assert-True (@($sqlRows | Where-Object { $_.MonitorParams.WmiFormattedInstanceName -eq 'master' -and $_.DeviceId -eq 0 }).Count -eq 2) 'MSSQL standalone database plan or IDs are incorrect.'

    & {
        $definition = $sqlAst.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Push-MSSQLTargetPlan' }, $true)
        . ([scriptblock]::Create($definition.Extent.Text))
        function Get-WUGDevice { }
        function Connect-WUGDiscoveryServer { [CmdletBinding()] param($WUGServer, $WUGCredential) $script:sqlEvents.Add('connect'); return $true }
        function Find-WUGDiscoveryDeviceMatch {
            param($Name, $Address)
            if ($script:sqlCase -eq 'lookup') { return [pscustomobject]@{ LookupFailed = $true; Error = 'fixture' } }
            if ($script:sqlCase -in @('new', 'hostname')) { return [pscustomobject]@{ Found = $false; LookupFailed = $false; Device = $null } }
            return [pscustomobject]@{ Found = $true; LookupFailed = $false; Device = [pscustomobject]@{ id = 10 } }
        }
        function Get-WUGCredential {
            [CmdletBinding()] param($SearchValue, $Type, $View)
            if ($script:sqlCase -eq 'duplicate') {
                return @([pscustomobject]@{ id = 9; name = $SearchValue }, [pscustomobject]@{ id = 11; name = $SearchValue })
            }
            return [pscustomobject]@{ id = 9; name = $SearchValue }
        }
        function Invoke-WUGDiscoverySync {
            [CmdletBinding(SupportsShouldProcess)] param($Plan, [switch]$LibraryOnly, [switch]$AssignmentsOnly, $PerfPollingIntervalMinutes)
            $phase = if ($LibraryOnly) { 'library' } else { 'assignments' }
            $script:sqlEvents.Add($phase)
            if ($AssignmentsOnly) { Assert-True (@($Plan | Where-Object { $_.DeviceId -ne 10 }).Count -eq 0) 'MSSQL plan was not bound to the WUG device.' }
            return [pscustomobject]@{ Failed = [int]($script:sqlCase -eq $phase); PerfCreated = 0; Assigned = 1 }
        }
        function Get-WUGMonitorLibraryMap {
            param($Type)
            if ($script:sqlCase -eq 'missing-library') { return @{} }
            return @{ monitor = 7 }
        }
        function Add-WUGDeviceTemplate {
            [CmdletBinding(SupportsShouldProcess)]
            param($displayName, $DeviceAddress, $Hostname, $Brand, $OS, $NoDefaultActiveMonitor, $CredentialWindows, $PerformanceMonitors, $PerformanceMonitorPollingIntervalMinutes)
            Assert-True ($NoDefaultActiveMonitor -and $PerformanceMonitors[0] -eq 'monitor' -and $CredentialWindows) 'MSSQL template omitted its monitor or credential.'
            $script:sqlEvents.Add('create')
            return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 10 }) }
        }
        function Get-WUGDeviceCredential {
            [CmdletBinding()] param($DeviceId, $Type)
            if ($script:sqlCase -ne 'credential-assignment') { return [pscustomobject]@{ id = 9 } }
        }
        function Set-WUGDeviceCredential {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $CredentialId, [switch]$Assign)
            $script:sqlEvents.Add('credential-assignment')
            return [pscustomobject]@{ success = $false }
        }
        $password = ConvertTo-SecureString 'fixture' -AsPlainText -Force
        $sourceCredential = [PSCredential]::new('domain\fixture', $password)
        $PollingIntervalMinutes = 5
        foreach ($case in @('existing', 'new', 'missing', 'counter', 'scan-error', 'lookup', 'hostname', 'duplicate', 'library', 'missing-library', 'credential-assignment', 'assignments', 'whatif')) {
            $script:sqlCase = $case
            $script:sqlEvents = [Collections.Generic.List[string]]::new()
            $address = if ($case -eq 'hostname') { 'sql.example' } else { '192.0.2.1' }
            $devices = @([pscustomobject]@{ id = 'target-1'; networkAddress = $address })
            $plan = @([pscustomobject]@{ Name = 'monitor'; DeviceIP = $address; DeviceId = 0 })
            $credentials = @{ 'target-1' = $sourceCredential }
            if ($case -eq 'missing') { $credentials.Clear() }
            $errors = @{}
            if ($case -eq 'scan-error') { $errors['target-1'] = $true }
            $databases = @{ 'target-1' = @(@{ DbKey = 'default\master' }) }
            $dbStats = @{ 'target-1' = @{ 'default\master' = [ordered]@{ tx = 0 } } }
            if ($case -eq 'counter') { $dbStats['target-1']['default\master'].Remove('tx') }
            $failed = $false; $failureMessage = ''
            try {
                $null = Push-MSSQLTargetPlan -Plan $plan -Devices $devices -ScanCredentials $credentials -ScanErrors $errors `
                    -Databases $databases -DatabaseStats $dbStats -Instances @{} -InstanceStats @{} `
                    -Counters ([ordered]@{ tx = @{} }) -InstanceCounters ([ordered]@{}) -WhatIf:($case -eq 'whatif') -Confirm:$false
            }
            catch { $failed = $true; $failureMessage = "$($_.Exception.Message) $($_.ScriptStackTrace)" }
            Assert-True ($failed -eq ($case -notin @('existing', 'new', 'whatif'))) "MSSQL push gave the wrong result for ${case}: $failureMessage"
            if ($case -in @('missing', 'counter', 'scan-error', 'whatif')) { Assert-True ($script:sqlEvents.Count -eq 0) "MSSQL $case contacted WUG before validation." }
            if ($case -eq 'existing') { Assert-True (-not $script:sqlEvents.Contains('credential-assignment')) 'MSSQL reassigned an existing credential.' }
            if ($case -eq 'new') { Assert-True ($script:sqlEvents.IndexOf('library') -lt $script:sqlEvents.IndexOf('create')) 'MSSQL created a device before its monitor.' }
            if ($case -in @('library', 'missing-library')) { Assert-True (-not $script:sqlEvents.Contains('create')) 'MSSQL created a device after a library failure.' }
        }
        Write-Output 'PASS: MSSQL target push validation, idempotency, and failure handling'
    }

    & {
        function Get-WmiObject {
            [CmdletBinding()] param($Class, $Query, $ComputerName, $Credential)
            if ($Class -eq 'Win32_Service') { return [pscustomobject]@{ Name = 'MSSQLSERVER'; State = 'Running' } }
            if ($Query -match 'SQLServerDatabases') {
                if ($global:sqlE2ECase -eq 'query-failure' -or
                    ($global:sqlE2ECase -eq 'partial' -and $ComputerName -eq '192.0.2.2')) { throw 'Fixture WMI query failed.' }
                return [pscustomobject]@{ Name = 'master'; TransactionsPersec = 1; PercentLogUsed = 2 }
            }
            throw "Unexpected WMI query: $Query"
        }
        function Get-WUGDevice {
            [CmdletBinding()] param($SearchValue)
            return [pscustomobject]@{ id = 10; displayName = $SearchValue; hostName = $SearchValue; address = $SearchValue }
        }
        function Get-WUGCredential {
            [CmdletBinding()] param($SearchValue, $Type, $View)
            return [pscustomobject]@{ id = 9; name = $SearchValue }
        }
        function Get-WUGDeviceCredential { [CmdletBinding()] param($DeviceId, $Type) return [pscustomobject]@{ id = 9 } }
        function Add-WUGActiveMonitor { [CmdletBinding(SupportsShouldProcess)] param() throw 'Unexpected active monitor creation.' }
        function Add-WUGActiveMonitorToDevice { [CmdletBinding(SupportsShouldProcess)] param() throw 'Unexpected active assignment.' }
        function Add-WUGPerformanceMonitor {
            [CmdletBinding(SupportsShouldProcess)]
            param($Type, $Name, $WmiFormattedRelativePath, $WmiFormattedPropertyName, $WmiFormattedDisplayname, $WmiFormattedInstanceName, $WmiFormattedTimeout)
            $id = 100 + $global:sqlE2EMonitors.Count
            $global:sqlE2EMonitors[$Name] = $id
            return [pscustomobject]@{ Success = $true; MonitorId = $id }
        }
        function Add-WUGPerformanceMonitorToDevice {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $MonitorId, $PollingIntervalMinutes)
            $global:sqlE2EAssignments.Add([int]$MonitorId)
            return [pscustomobject]@{ success = $true }
        }
        function Get-WUGAPIResponse {
            [CmdletBinding()] param($Uri, $Method)
            if ($Uri -match '/api/v1/monitors/-\?type=active') { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @() } } }
            if ($Uri -match '/api/v1/monitors/-\?type=performance') {
                $monitors = @($global:sqlE2EMonitors.Keys | ForEach-Object { [pscustomobject]@{ name = $_; id = $global:sqlE2EMonitors[$_] } })
                return [pscustomobject]@{ data = [pscustomobject]@{ performanceMonitors = $monitors } }
            }
            if ($Uri -match '/api/v1/devices/10/monitors/-') { return [pscustomobject]@{ data = @() } }
            throw "Unexpected WUG API request: $Uri"
        }
        $oldHeaders = $global:WUGBearerHeaders
        $oldUri = $global:WhatsUpServerBaseURI
        try {
            $global:WUGBearerHeaders = @{ Authorization = 'fixture' }
            $global:WhatsUpServerBaseURI = 'https://fixture.invalid'
            $credential = [PSCredential]::new('domain\fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
            foreach ($case in @('success', 'query-failure', 'partial')) {
                $global:sqlE2ECase = $case
                $global:sqlE2EMonitors = @{}
                $global:sqlE2EAssignments = [Collections.Generic.List[int]]::new()
                $failed = $false; $failureMessage = ''
                $targets = if ($case -eq 'partial') { @('192.0.2.1', '192.0.2.2') } else { @('192.0.2.1') }
                try {
                    & (Join-Path $discovery 'Setup-MSSQL-Discovery.ps1') -Target $targets -Credential $credential `
                        -Action PushToWUG -NonInteractive -OutputPath $output -PlanOutputPath (Join-Path $fixture "sql-e2e-$case.clixml") -ErrorAction Stop
                }
                catch { $failed = $true; $failureMessage = "$($_.Exception.Message) $($_.ScriptStackTrace)" }
                Assert-True ($failed -eq ($case -ne 'success')) "MSSQL mocked setup gave the wrong result for ${case}: $failureMessage"
                if ($case -eq 'success') { Assert-True ($global:sqlE2EMonitors.Count -eq 2 -and $global:sqlE2EAssignments.Count -eq 2) 'MSSQL mocked setup omitted monitors or assignments.' }
                else { Assert-True ($global:sqlE2EMonitors.Count -eq 0 -and $global:sqlE2EAssignments.Count -eq 0) 'MSSQL changed WUG after a WMI failure.' }
            }
        }
        finally {
            $global:WUGBearerHeaders = $oldHeaders
            $global:WhatsUpServerBaseURI = $oldUri
            Remove-Variable -Name sqlE2ECase, sqlE2EMonitors, sqlE2EAssignments -Scope Global -ErrorAction SilentlyContinue
        }
        Write-Output 'PASS: MSSQL mocked setup end to end'
    }

    $gpuAst = Get-TestAst (Join-Path $discovery 'Setup-NvidiaSmi-Discovery.ps1')
    $gpuFunction = $gpuAst.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-NvidiaSmiMonitorParams' }, $true)
    . ([scriptblock]::Create($gpuFunction.Extent.Text))
    $gpuBlock = $gpuAst.Find({ param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text -match '^\s*if \(\$PlanOutputPath -or' -and $n.Extent.Text -match 'Export-Clixml' }, $true)
    function Test-NvidiaSmiMonitorCommands {
        param($HostName, $SshSettings, $GpuCount)
        [pscustomobject]@{ Host = $HostName; Monitor = 'GPU Health'; Status = 'Down' }
        [pscustomobject]@{ Host = $HostName; Monitor = 'GPU Memory'; Status = $(if ($HostName -eq 'gpu1') { 'Partial' } else { 'NotReported' }) }
    }
    function Write-NvidiaSmiValidationReport { param($Validation) }
    $devicePlan = [ordered]@{ gpu1 = @{ Name = 'gpu1'; IP = 'gpu1'; GpuCount = 1 }; gpu2 = @{ Name = 'gpu2'; IP = 'gpu2'; GpuCount = 1 } }
    $sshSettings = @{ Password = 'synthetic-ssh-secret' }; $PlanOutputPath = Join-Path $fixture 'gpu-plan.clixml'
    $script:GpuHealthDef = @{ Kind = 'Active'; MonitorName = 'GPU Health'; Command = 'health'; ExpectedOutput = 'GPU_HEALTH_OK'; Description = 'health' }
    $script:GpuMonitorDefs = @(@{ Kind = 'Performance'; MonitorName = 'GPU Memory'; Command = 'metric'; Description = 'memory' })
    & ([scriptblock]::Create($gpuBlock.Extent.Text))
    $gpuRows = @(foreach ($row in (Import-Clixml -LiteralPath $PlanOutputPath)) { $row })
    Assert-True ($gpuRows.Count -eq 3 -and @($gpuRows | Where-Object { $_.DeviceIP -eq 'gpu1' -and $_.MonitorParams.SshCommand -eq 'metric' }).Count -eq 1 -and
        @($gpuRows | Where-Object { $_.DeviceIP -eq 'gpu2' -and $_.ItemType -eq 'PerformanceMonitor' }).Count -eq 0) 'NVIDIA plan ignored monitor validation.'
    Assert-True (-not (Get-Content -LiteralPath $PlanOutputPath -Raw).Contains('synthetic-ssh-secret')) 'NVIDIA plan leaked SSH credentials.'
    & {
        $definition = $gpuAst.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Push-NvidiaSmiCompletePlan' }, $true)
        . ([scriptblock]::Create($definition.Extent.Text))
        function Get-WUGDevice { }
        function Connect-WUGDiscoveryServer { [CmdletBinding()] param($WUGServer, $WUGCredential) $script:gpuEvents.Add('connect'); return $true }
        function Find-WUGDiscoveryDeviceMatch {
            param($Name, $Address)
            if ($script:gpuCase -eq 'lookup') { return [pscustomobject]@{ LookupFailed = $true; Error = 'fixture' } }
            if ($script:gpuCase -eq 'new') { return [pscustomobject]@{ Found = $false; LookupFailed = $false; Device = $null } }
            return [pscustomobject]@{ Found = $true; LookupFailed = $false; Device = [pscustomobject]@{ id = 10 } }
        }
        function Get-WUGCredential { [CmdletBinding()] param($SearchValue, $Type, $View) return [pscustomobject]@{ id = 9; name = $SearchValue } }
        function Invoke-WUGDiscoverySync {
            [CmdletBinding(SupportsShouldProcess)] param($Plan, [switch]$LibraryOnly, [switch]$AssignmentsOnly, $PerfPollingIntervalMinutes)
            $phase = if ($LibraryOnly) { 'library' } else { 'assignments' }
            $script:gpuEvents.Add($phase)
            if ($AssignmentsOnly) { Assert-True (@($Plan | Where-Object { $_.DeviceId -ne 10 }).Count -eq 0) 'NVIDIA plan was not bound to the WUG device.' }
            return [pscustomobject]@{ Failed = [int]($script:gpuCase -eq $phase); ActiveCreated = 0; PerfCreated = 0; Assigned = 1; Skipped = 0 }
        }
        function Get-WUGMonitorLibraryMap {
            param($Type, [switch]$AsObject)
            if ($Type -eq 'active') {
                $command = if ($script:gpuCase -eq 'mismatch') { 'old' } else { 'health' }
                return @{ 'GPU Health' = [pscustomobject]@{ id = 7; propertyBags = @([pscustomobject]@{ name = 'MonSSH:Command'; value = $command }) } }
            }
            return @{ 'GPU Memory' = [pscustomobject]@{ id = 8; propertyBags = @([pscustomobject]@{ name = 'RdcSSH:Command'; value = 'metric' }) } }
        }
        function Add-WUGDeviceTemplate {
            [CmdletBinding(SupportsShouldProcess)]
            param($displayName, $DeviceAddress, $Hostname, $PrimaryRole, $NoDefaultActiveMonitor, $CredentialSsh, $ActiveMonitors, $PerformanceMonitors, $PerformanceMonitorPollingIntervalMinutes)
            Assert-True ($NoDefaultActiveMonitor -and $ActiveMonitors[0] -eq 'GPU Health' -and $CredentialSsh) 'NVIDIA template omitted its health monitor or credential.'
            $script:gpuEvents.Add('create')
            return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 10 }) }
        }
        function Get-WUGDeviceCredential {
            [CmdletBinding()] param($DeviceId, $Type)
            if ($script:gpuCase -ne 'credential-assignment') { return [pscustomobject]@{ id = 9 } }
        }
        function Set-WUGDeviceCredential {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $CredentialId, [switch]$Assign)
            $script:gpuEvents.Add('credential-assignment')
            return [pscustomobject]@{ success = $false }
        }
        function Get-NvidiaSmiOSRoleName { param($HostFacts) return 'Linux' }
        function Set-WUGDiscoveryOSRoleIfUnset { [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $OSName) if ($script:gpuCase -eq 'role') { throw 'Fixture role failure.' } }
        function Get-NvidiaSmiDeviceAttributeMap { param($Device, $Prefix) return @{ 'NVIDIA.Count' = '1' } }
        function Sync-WUGDiscoveryDeviceAttributes {
            [CmdletBinding(SupportsShouldProcess)] param($DeviceId, $Attributes)
            return [pscustomobject]@{ Failed = [int]($script:gpuCase -eq 'attributes'); Updated = 1; Unchanged = 0 }
        }
        $Target = @('192.0.2.1'); $PollingIntervalMinutes = 5; $AttributePrefix = 'NVIDIA'
        foreach ($case in @('existing', 'new', 'down', 'not-reported', 'missing', 'bad-health', 'bad-metric', 'missing-plan', 'no-password', 'lookup', 'library', 'mismatch', 'credential-assignment', 'role', 'attributes', 'assignments', 'whatif')) {
            $script:gpuCase = $case; $script:gpuEvents = [Collections.Generic.List[string]]::new()
            $SkipDeviceAttributes = $case -notin @('role', 'attributes')
            $devicePlan = [ordered]@{ '192.0.2.1' = [ordered]@{ GpuCount = 1 } }
            $healthStatus = if ($case -eq 'bad-health') { 'SshError' } elseif ($case -eq 'down') { 'Down' } else { 'Up' }
            $metricStatus = if ($case -eq 'bad-metric') { 'BadOutput' } elseif ($case -eq 'not-reported') { 'NotReported' } else { 'OK' }
            $validation = @([pscustomobject]@{ Host = '192.0.2.1'; Monitor = 'GPU Health'; Status = $healthStatus },
                [pscustomobject]@{ Host = '192.0.2.1'; Monitor = 'GPU Memory'; Status = $metricStatus })
            $plan = @([pscustomobject]@{ Name = 'GPU Health'; DeviceIP = '192.0.2.1'; DeviceId = 0; ItemType = 'ActiveMonitor'; MonitorParams = @{ SshCommand = 'health' } })
            if ($case -notin @('missing-plan', 'not-reported', 'down')) {
                $plan += [pscustomobject]@{ Name = 'GPU Memory'; DeviceIP = '192.0.2.1'; DeviceId = 0; ItemType = 'PerformanceMonitor'; MonitorParams = @{ SshCommand = 'metric' } }
            }
            if ($case -eq 'down') { $devicePlan['192.0.2.1']['ScanError'] = 'nvidia-smi exited 1' }
            if ($case -eq 'missing') { $devicePlan.Remove('192.0.2.1') }
            $ssh = @{ Username = 'fixture'; Password = if ($case -eq 'no-password') { '' } else { 'fixture' }; Port = 22 }
            $failed = $false; $failureMessage = ''
            try { $null = Push-NvidiaSmiCompletePlan -DevicePlan $devicePlan -Validation $validation -Plan $plan -SshSettings $ssh -WhatIf:($case -eq 'whatif') -Confirm:$false }
            catch { $failed = $true; $failureMessage = "$($_.Exception.Message) $($_.ScriptStackTrace)" }
            Assert-True ($failed -eq ($case -notin @('existing', 'new', 'down', 'not-reported', 'whatif'))) "NVIDIA push gave the wrong result for ${case}: $failureMessage"
            if ($case -in @('missing', 'bad-health', 'bad-metric', 'missing-plan', 'no-password', 'whatif')) {
                Assert-True ($script:gpuEvents.Count -eq 0) "NVIDIA $case contacted WUG before validation."
            }
            if ($case -eq 'existing') { Assert-True (-not $script:gpuEvents.Contains('credential-assignment')) 'NVIDIA reassigned an existing credential.' }
            if ($case -eq 'new') { Assert-True ($script:gpuEvents.IndexOf('library') -lt $script:gpuEvents.IndexOf('create')) 'NVIDIA created a device before its monitors.' }
            if ($case -in @('library', 'mismatch')) { Assert-True (-not $script:gpuEvents.Contains('create')) 'NVIDIA created a device after a library failure.' }
        }
        Write-Output 'PASS: NVIDIA complete push validation and failure handling'
    }
    Write-Output 'PASS: native WLC, MSSQL and NVIDIA monitor plans'

    $hypervisorHelpers = @'
function Resolve-DiscoveryCredential {
    param($Name, $CredType, $ProviderLabel, [switch]$NonInteractive, [switch]$AutoUse)
    if ($Name -ne "$global:HypervisorFixtureProvider.target.example.Credential" -or -not $NonInteractive) { throw "Incorrect hypervisor vault lookup: $Name" }
    return [PSCredential]::new('fixture-user', (ConvertTo-SecureString 'fixture-secret' -AsPlainText -Force))
}
function Invoke-Discovery {
    param($ProviderName, $Target, $ApiPort, $Credential, $Options, $IgnoreCertErrors)
    if ($ProviderName -ne $global:HypervisorFixtureProvider -or @($Target)[0] -ne 'target.example') { throw 'Incorrect hypervisor target.' }
    if ($ProviderName -eq 'HyperV') {
        if ($Credential.PSCredential.UserName -ne 'fixture-user') { throw 'Incorrect Hyper-V credential.' }
        $attributes = @{ 'HyperV.DeviceType'='Host'; 'HyperV.HostName'='host-a'; 'HyperV.HostIP'='192.0.2.10'; 'HyperV.RAMTotalGB'='8'; 'HyperV.RAMFreeGB'='4' }
    }
    elseif ($ProviderName -eq 'Nutanix') {
        if ($Credential.Username -ne 'fixture-user' -or $Credential.Password -ne 'fixture-secret') { throw 'Incorrect Nutanix credential.' }
        $attributes = @{ 'Nutanix.DeviceType'='Cluster'; 'Nutanix.ClusterName'='cluster-a'; 'Nutanix.ClusterIP'='192.0.2.11' }
    }
    else {
        if ($Credential.Username -ne 'fixture-user' -or -not $Credential.UseRestApi) { throw 'VMware did not use vaulted REST credentials.' }
        $attributes = @{ 'VMware.DeviceType'='ESXiHost'; 'VMware.HostName'='host-b'; 'VMware.HostIP'='192.0.2.12'; 'VMware.Version'='8.0' }
    }
    return [pscustomobject]@{
        DeviceName='target.example'; DeviceIP='target.example'; ProviderName=$ProviderName
        Name='health'; ItemType='ActiveMonitor'; MonitorType='test'; UniqueKey="${ProviderName}:health"
        Attributes=$attributes; MonitorParams=@{}
    }
}
function Export-DiscoveryRunnerPlan { param($Plan, $Path) Export-Clixml -InputObject @($Plan) -LiteralPath $Path }
function Export-DiscoveryPlan {
    [CmdletBinding()] param([Parameter(ValueFromPipeline)]$Item, $Format, $Path, [switch]$IncludeParams)
    process { Set-Content -LiteralPath $Path -Value 'fixture' }
}
function Test-Path {
    [CmdletBinding()] param($Path, $LiteralPath)
    if ($Path -like '*\Ipswitch\WhatsUp\Html\NmConsole*') { return $global:HypervisorLocalWUG }
    if ($LiteralPath) { return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath }
    return Microsoft.PowerShell.Management\Test-Path -Path $Path
}
function Copy-Item {
    [CmdletBinding()] param($Path, $Destination, [switch]$Force)
    [void]$global:HypervisorDeploymentEvents.Add('copy')
}
function Deploy-DashboardWebConfig {
    param($Path)
    [void]$global:HypervisorDeploymentEvents.Add('config')
}
function Export-HypervDiscoveryDashboardHtml {
    param($DashboardData, $OutputPath, $ReportTitle)
    $global:HypervisorFixtureRows = @($DashboardData)
    Set-Content -LiteralPath $OutputPath -Value 'fixture'
}
function Export-VMwareDiscoveryDashboardHtml {
    param($DashboardData, $OutputPath, $ReportTitle)
    $global:HypervisorFixtureRows = @($DashboardData)
    Set-Content -LiteralPath $OutputPath -Value 'fixture'
}
function Export-DynamicDashboardHtml {
    param($Data, $OutputPath, $ReportTitle, $CardField, $StatusField)
    $global:HypervisorFixtureRows = @($Data)
    Set-Content -LiteralPath $OutputPath -Value 'fixture'
}
'@
    $oldAppData = $env:APPDATA
    try {
        $env:APPDATA = $fixture
        $global:HypervisorLocalWUG = $true
        $global:HypervisorDeploymentEvents = [System.Collections.ArrayList]::new()
        foreach ($provider in @('HyperV', 'Nutanix', 'VMware')) {
            $global:HypervisorFixtureProvider = $provider
            $hypervisorDir = Join-Path $fixture "actual-$provider"
            $null = New-Item -ItemType Directory -Path $hypervisorDir
            Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery "Setup-$provider-Discovery.ps1") -Destination $hypervisorDir
            [IO.File]::WriteAllText((Join-Path $hypervisorDir "DiscoveryProvider-$provider.ps1"), '# fixture provider')
            [IO.File]::WriteAllText((Join-Path $hypervisorDir 'DiscoveryHelpers.ps1'), $hypervisorHelpers)
            $hypervisorSetup = Join-Path $hypervisorDir "Setup-$provider-Discovery.ps1"
            $hypervisorOutput = Join-Path $hypervisorDir 'output'
            $hypervisorPlan = Join-Path $hypervisorOutput 'native.clixml'
            & $hypervisorSetup -Target 'target.example' -Action ExportJSON -NonInteractive -OutputPath $hypervisorOutput -PlanOutputPath $hypervisorPlan
            Assert-True ((Test-Path -LiteralPath $hypervisorPlan) -and @(Get-ChildItem -LiteralPath $hypervisorOutput -Filter '*.json' -File).Count -gt 0) "$provider reporting omitted the plan or JSON."
            $global:HypervisorFixtureRows = $null
            $global:HypervisorDeploymentEvents.Clear()
            & $hypervisorSetup -Target 'target.example' -Action Dashboard -NonInteractive -OutputPath $hypervisorOutput -PlanOutputPath $hypervisorPlan -SkipDashboardDeployment
            Assert-True ((Test-Path -LiteralPath (Join-Path $hypervisorOutput "$provider-Dashboard.html")) -and @($global:HypervisorFixtureRows).Count -gt 0) "$provider reporting omitted its native dashboard."
            Assert-True ($global:HypervisorDeploymentEvents.Count -eq 0) "$provider deployed a dashboard despite the opt-out."
            $expectedName = if ($provider -eq 'HyperV') { 'host-a' } elseif ($provider -eq 'Nutanix') { 'cluster-a' } else { 'host-b' }
            Assert-True (@($global:HypervisorFixtureRows | Where-Object { $_.Name -eq $expectedName -or $_.Device -eq $expectedName }).Count -gt 0) "$provider dashboard omitted the discovered entity."
            & $hypervisorSetup -Target 'target.example' -Action Dashboard -NonInteractive -OutputPath $hypervisorOutput -PlanOutputPath $hypervisorPlan
            Assert-True ($global:HypervisorDeploymentEvents.Contains('copy') -and $global:HypervisorDeploymentEvents.Contains('config')) "$provider standalone deployment behavior changed."
        }
    }
    finally {
        $env:APPDATA = $oldAppData
        Remove-Variable -Name HypervisorFixtureProvider, HypervisorFixtureRows, HypervisorLocalWUG, HypervisorDeploymentEvents -Scope Global -ErrorAction SilentlyContinue
    }
    Write-Output 'PASS: hypervisor setup reporting, vault credentials, and native dashboards'

    $deploymentProviders = @('AWS', 'Azure', 'Bigleaf', 'CiscoWLC', 'CUCM', 'Docker', 'F5', 'Fortinet',
        'GCP', 'HyperV', 'MSCluster', 'MSSQL', 'Nutanix', 'NvidiaSmi', 'OCI', 'Proxmox',
        'VMware', 'WindowsAttributes', 'WindowsDiskIO')
    foreach ($provider in $deploymentProviders) {
        $setupAst = Get-TestAst (Join-Path $discovery "Setup-$provider-Discovery.ps1")
        Assert-True (@($setupAst.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'SkipDashboardDeployment' }).Count -eq 1) "$provider is missing its deployment opt-out."
        $assignments = @($setupAst.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$nmConsolePath' -and $node.Extent.Text -match '\$nmConsolePaths'
        }, $true))
        $expectedCount = if ($provider -eq 'Azure') { 2 } else { 1 }
        Assert-True ($assignments.Count -eq $expectedCount) "$provider deployment lookup count changed."
        foreach ($assignment in $assignments) {
            & {
                param($statement, $providerName)
                $probes = [System.Collections.ArrayList]::new()
                function Test-Path { param($Path) [void]$probes.Add($Path); return $true }
                $nmConsolePaths = @('fixture-wug')
                foreach ($skip in @($true, $false)) {
                    $probes.Clear()
                    $SkipDashboardDeployment = $skip
                    $nmConsolePath = $null
                    . ([scriptblock]::Create($statement.Extent.Text))
                    if ($skip) {
                        Assert-True (-not $nmConsolePath -and $probes.Count -eq 0) "$providerName did not suppress the WUG dashboard lookup."
                    }
                    else {
                        Assert-True ($nmConsolePath -eq 'fixture-wug' -and $probes.Count -eq 1) "$providerName no longer locates the WUG dashboard directory by default."
                    }
                }
            } $assignment $provider
        }
    }
    Write-Output 'PASS: native dashboard deployment opt-out across setup helpers'

    $awsSetupDir = Join-Path $fixture 'aws-setup'
    $null = New-Item -ItemType Directory -Path $awsSetupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-AWS-Discovery.ps1') -Destination $awsSetupDir
    [IO.File]::WriteAllText((Join-Path $awsSetupDir 'DiscoveryProvider-AWS.ps1'), @'
function Export-AWSDiscoveryDashboardHtml {
    param($DashboardData, $OutputPath, $ReportTitle)
    $global:AWSFixtureDashboardRow = @($DashboardData)[0]
    Set-Content -LiteralPath $OutputPath -Value 'fixture'
}
'@)
    [IO.File]::WriteAllText((Join-Path $awsSetupDir 'DiscoveryHelpers.ps1'), @'
function Resolve-DiscoveryCredential {
    param($Name, $CredType, $ProviderLabel, [switch]$NonInteractive, [switch]$AutoUse)
    if ($Name -ne 'AWS.Credential' -or -not $NonInteractive) { throw 'Incorrect AWS vault lookup.' }
    return [PSCredential]::new('fixture-key', (ConvertTo-SecureString 'fixture-secret' -AsPlainText -Force))
}
function Invoke-Discovery {
    param($ProviderName, $Target, $Credential, $Options)
    if ($ProviderName -ne 'AWS' -or $Target[0] -ne 'all' -or -not $Credential.UseRestApi -or $Credential.AccessKey -ne 'fixture-key' -or $Credential.SecretKey -ne 'fixture-secret') { throw 'Incorrect AWS REST discovery settings.' }
    return [pscustomobject]@{
        DeviceName = 'all'; DeviceIP = 'all'; ProviderName = 'AWS'
        Name = 'health'; ItemType = 'ActiveMonitor'; MonitorType = 'REST'; UniqueKey = 'aws:health'
        Attributes = @{ 'AWS.ResourceName' = 'resource-a'; 'AWS.Region' = 'us-east-1'; 'AWS.DeviceType' = 'EC2' }
    }
}
function Export-DiscoveryRunnerPlan { param($Plan, $Path) Export-Clixml -InputObject @($Plan) -LiteralPath $Path }
function Export-DiscoveryPlan {
    [CmdletBinding()] param([Parameter(ValueFromPipeline)]$Item, $Format, $Path, [switch]$IncludeParams)
    process { Set-Content -LiteralPath $Path -Value 'fixture' }
}
function Test-Path {
    [CmdletBinding()] param($Path, $LiteralPath)
    if ($Path -like '*\Ipswitch\WhatsUp\Html\NmConsole') { return $false }
    if ($LiteralPath) { return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath }
    return Microsoft.PowerShell.Management\Test-Path -Path $Path
}
'@)
    $awsActualOutput = Join-Path $fixture 'aws-actual'
    & (Join-Path $awsSetupDir 'Setup-AWS-Discovery.ps1') -Target all -Action ExportJSON -NonInteractive `
        -OutputPath $awsActualOutput -PlanOutputPath (Join-Path $awsActualOutput 'native.clixml')
    Assert-True ((Test-Path -LiteralPath (Join-Path $awsActualOutput 'native.clixml')) -and (Test-Path -LiteralPath (Join-Path $awsActualOutput 'aws-discovery-plan.json'))) 'AWS REST reporting did not export its plan.'
    & (Join-Path $awsSetupDir 'Setup-AWS-Discovery.ps1') -Target all -Action Dashboard -NonInteractive `
        -OutputPath $awsActualOutput -PlanOutputPath (Join-Path $awsActualOutput 'native.clixml')
    Assert-True ((Test-Path -LiteralPath (Join-Path $awsActualOutput 'AWS-Dashboard.html')) -and $global:AWSFixtureDashboardRow.Region -eq 'us-east-1') 'AWS dashboard omitted the discovered region.'
    Remove-Variable -Name AWSFixtureDashboardRow -Scope Global
    Write-Output 'PASS: AWS setup uses vaulted REST credentials for reporting'

    $ociSetupDir = Join-Path $fixture 'oci-setup'
    $null = New-Item -ItemType Directory -Path $ociSetupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-OCI-Discovery.ps1') -Destination $ociSetupDir
    $ociConfigPath = Join-Path $ociSetupDir 'config'
    [IO.File]::WriteAllText($ociConfigPath, "[DEFAULT]`ntenancy=ocid1.tenancy.default`n[profile-a]`ntenancy=ocid1.tenancy.profilea`n[profile-b]`ntenancy=ocid1.tenancy.profileb`n")
    $sharedAst = Get-TestAst (Join-Path $discovery 'DiscoveryHelpers.ps1')
    $ociTenancyFunction = $sharedAst.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-OCITenancyFromConfig'
    }, $true)
    $credentialFunction = $sharedAst.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Resolve-DiscoveryCredential'
    }, $true)
    & {
        . ([scriptblock]::Create($ociTenancyFunction.Extent.Text))
        . ([scriptblock]::Create($credentialFunction.Extent.Text))
        function Initialize-DiscoveryVault {}
        function Get-DiscoveryCredential { [CmdletBinding()] param($Name) }
        function Read-Host {
            param($Prompt)
            if ($Prompt -like '*Config file path*') { return $ociConfigPath }
            if ($Prompt -like '*Tenancy OCID*') { return '' }
            if ($Prompt -like '*Profile*') { return 'profile-b' }
            throw "Unexpected prompt: $Prompt"
        }
        $entry = Resolve-DiscoveryCredential -Name 'OCI.Config' -CredType OCIConfig -DeferSave
        Assert-True ($entry.TenancyId -eq 'ocid1.tenancy.profileb') 'OCI vault creation used another profile tenancy.'
    }
    [IO.File]::WriteAllText((Join-Path $ociSetupDir 'DiscoveryProvider-OCI.ps1'), '# fixture provider')
    $ociFixtureHelpers = $ociTenancyFunction.Extent.Text + "`n" + @'
function Resolve-DiscoveryCredential {
    param($Name, $CredType, [switch]$NonInteractive, [switch]$AutoUse)
    if ($Name -ne 'OCI.Config' -or -not $NonInteractive) { throw 'Incorrect OCI vault lookup.' }
    return @{ ConfigFile = $global:OCIFixtureConfig; Profile = 'profile-a'; TenancyId = $global:OCIFixtureTenancy }
}
function Connect-OCIProfile {
    param($ConfigFile, $Profile)
    $global:OCIFixtureConnection = @{ ConfigFile = $ConfigFile; Profile = $Profile }
}
function Get-OCISubscribedRegions {
    param($TenancyId, $ConfigFile, $Profile)
    if ($TenancyId -ne 'ocid1.tenancy.profilea' -or $Profile -ne 'profile-a') { throw 'Incorrect OCI region lookup.' }
    return @('region-a','region-b')
}
function Invoke-Discovery {
    [CmdletBinding()]
    param($ProviderName, $Target, $Credential, $Options)
    if ($global:OCIFixtureFailure -or ($global:OCIFixtureFailedRegion -and $Credential.Region -eq $global:OCIFixtureFailedRegion)) {
        Write-Warning "Discovery failed for 'OCI' ($Target): fixture failure"; return
    }
    if ($Credential.Region) { $global:OCIFixtureRegions += $Credential.Region }
    $global:OCIFixtureDiscovery = @{ Provider = $ProviderName; Target = $Target; Credential = $Credential; Options = $Options }
    return [pscustomobject]@{
        DeviceName = 'resource-a'; DeviceIP = '192.0.2.10'; ProviderName = 'OCI'
        Name = 'ping'; ItemType = 'ActiveMonitor'; MonitorType = 'Ping'; UniqueKey = "oci:$($Credential.Region):ping"
        MonitorParams = @{}; Attributes = @{ 'OCI.DeviceType' = 'Compute'; 'OCI.InstanceId' = "id-$($Credential.Region)"; 'OCI.Region' = $Credential.Region; ComputedDisplayName = 'resource-a' }
    }
}
function Export-DiscoveryRunnerPlan { param($Plan, $Path) Export-Clixml -InputObject @($Plan) -LiteralPath $Path }
function Export-DiscoveryPlan {
    [CmdletBinding()] param([Parameter(ValueFromPipeline)]$Item, $Format, $Path, [switch]$IncludeParams)
    process { Set-Content -LiteralPath $Path -Value 'fixture' }
}
'@
    [IO.File]::WriteAllText((Join-Path $ociSetupDir 'DiscoveryHelpers.ps1'), $ociFixtureHelpers)
    [IO.File]::WriteAllText((Join-Path $ociSetupDir 'CloudCostHelpers.ps1'), @'
function Get-OCICostQuotaFinding {
    param($CompartmentId, $CompartmentName, $Region, $ConfigFile, $Profile, $UnitPrice)
    $global:OCIFixtureCostRequests += @{ CompartmentId = $CompartmentId; Region = $Region; ConfigFile = $ConfigFile; Profile = $Profile }
}
'@)
    $global:OCIFixtureConfig = $ociConfigPath
    $global:OCIFixtureTenancy = 'ocid1.tenancy.profilea'
    $ociActualOutput = Join-Path $fixture 'oci-actual'
    $ociActual = Join-Path $ociSetupDir 'Setup-OCI-Discovery.ps1'
    & $ociActual -Action ExportJSON -NonInteractive -OutputPath $ociActualOutput -PlanOutputPath (Join-Path $ociActualOutput 'native.clixml')
    Assert-True ($global:OCIFixtureConnection.Profile -eq 'profile-a' -and $global:OCIFixtureDiscovery.Target -eq 'ocid1.tenancy.profilea' -and
        $global:OCIFixtureDiscovery.Options.RequireCompleteInventory) 'OCI setup did not use the vaulted config, profile, tenancy and strict inventory.'
    & $ociActual -Action ExportJSON -NonInteractive -Profile 'profile-b' -Region 'region-a' -OutputPath $ociActualOutput
    Assert-True ($global:OCIFixtureConnection.Profile -eq 'profile-b' -and $global:OCIFixtureDiscovery.Target -eq 'ocid1.tenancy.profileb' -and $global:OCIFixtureDiscovery.Credential.Region -eq 'region-a') 'OCI setup did not honor the selected profile and region.'
    $global:OCIFixtureRegions = @()
    $global:OCIFixtureCostRequests = @()
    $allRegionsPath = Join-Path $ociActualOutput 'all-regions.clixml'
    & $ociActual -Action ExportJSON -NonInteractive -Region all -IncludeCostAndQuota -OutputPath $ociActualOutput -PlanOutputPath $allRegionsPath
    $allRegionItems = @(foreach ($item in (Import-Clixml -LiteralPath $allRegionsPath)) { $item })
    Assert-True (($global:OCIFixtureRegions -join ',') -eq 'region-a,region-b' -and $allRegionItems.Count -eq 2) 'OCI setup did not combine every subscribed region.'
    Assert-True ($global:OCIFixtureCostRequests.Count -eq 2 -and
        ($global:OCIFixtureCostRequests.Region -join ',') -eq 'region-a,region-b' -and
        @($global:OCIFixtureCostRequests | Where-Object { $_.ConfigFile -ne $ociConfigPath -or $_.Profile -ne 'profile-a' }).Count -eq 0) 'OCI cost analysis lost its regional or credential scope.'
    $global:OCIFixtureFailedRegion = 'region-b'
    $partialRegionsPath = Join-Path $ociActualOutput 'partial-regions.clixml'
    $blocked = $false
    try { & $ociActual -Action ExportJSON -NonInteractive -Region all -OutputPath $ociActualOutput -PlanOutputPath $partialRegionsPath }
    catch { $blocked = $_.Exception.Message -match 'incomplete inventory was not exported' }
    Assert-True ($blocked -and -not (Test-Path -LiteralPath $partialRegionsPath)) 'OCI setup exported a partial multi-region plan.'
    Remove-Variable -Name OCIFixtureRegions, OCIFixtureFailedRegion, OCIFixtureCostRequests -Scope Global
    & $ociActual -Action ExportJSON -NonInteractive -ConfigFile $ociConfigPath -Target 'ocid1.tenancy.explicit' -OutputPath $ociActualOutput
    Assert-True (-not $global:OCIFixtureConnection.Profile -and $global:OCIFixtureDiscovery.Target -eq 'ocid1.tenancy.explicit') 'OCI setup did not honor explicit config and tenancy.'
    $global:OCIFixtureTenancy = 'ocid1.tenancy.default'
    $blocked = $false
    try { & $ociActual -Action ExportJSON -NonInteractive -OutputPath $ociActualOutput }
    catch { $blocked = $_.Exception.Message -match 'vault tenancy does not match' }
    Assert-True $blocked 'OCI setup accepted a vault tenancy from a different profile.'
    Assert-True (Test-Path -LiteralPath (Join-Path $ociActualOutput 'native.clixml')) 'OCI setup did not export its runner plan.'
    $global:OCIFixtureFailure = $true
    $partialPath = Join-Path $ociActualOutput 'partial.clixml'
    $blocked = $false
    try { & $ociActual -Action ExportJSON -NonInteractive -ConfigFile $ociConfigPath -Target 'ocid1.tenancy.explicit' -OutputPath $ociActualOutput -PlanOutputPath $partialPath }
    catch { $blocked = $_.Exception.Message -match 'incomplete inventory was not exported' }
    Assert-True ($blocked -and -not (Test-Path -LiteralPath $partialPath)) 'OCI setup must not export failed inventory.'
    Remove-Variable -Name OCIFixtureFailure -Scope Global
    Remove-Variable -Name OCIFixtureConfig, OCIFixtureTenancy, OCIFixtureConnection, OCIFixtureDiscovery -Scope Global
    Write-Output 'PASS: OCI setup vault defaults and explicit profile selection'

    $azureSetupDir = Join-Path $fixture 'azure-setup'
    $null = New-Item -ItemType Directory -Path $azureSetupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-Azure-Discovery.ps1') -Destination $azureSetupDir
    [IO.File]::WriteAllText((Join-Path $azureSetupDir 'DiscoveryProvider-Azure.ps1'), '# fixture provider')
    [IO.File]::WriteAllText((Join-Path $azureSetupDir 'DiscoveryHelpers.ps1'), @'
function Import-Module { [CmdletBinding()] param($Name, [switch]$Force) }
function Resolve-DiscoveryCredential {
    param($Name, $CredType, $ProviderLabel, [switch]$NonInteractive, [switch]$AutoUse)
    if ($Name -ne 'Azure.tenant-a.ServicePrincipal' -or -not $NonInteractive) { throw 'Incorrect vault lookup.' }
    if ($global:AzureFixtureCredentialFormat -eq 'fields') {
        return @{ TenantId = 'tenant-a'; ClientId = 'app-a'; ClientSecret = 'fixture-secret' }
    }
    return [PSCredential]::new('tenant-a|app-a', (ConvertTo-SecureString 'fixture-secret' -AsPlainText -Force))
}
function Invoke-Discovery {
    [CmdletBinding()]
    param($ProviderName, $Target, $Credential, $Options)
    if ($ProviderName -ne 'Azure' -or $Credential.TenantId -ne 'tenant-a' -or $Credential.ApplicationId -ne 'app-a' -or $Credential.ClientSecret -ne 'fixture-secret' -or -not $Credential.UseRestApi) { throw 'Incorrect Azure discovery credentials.' }
    if (-not $Options.RequireCompleteInventory) { throw 'Azure strict inventory was not requested.' }
    if ($global:AzureFixtureFailure) { Write-Warning "Discovery failed for 'Azure' ($Target): fixture failure"; return }
    $global:AzureFixtureTarget = $Target[0]
    return [pscustomobject]@{
        DeviceName = 'resource-a'; DeviceIP = '192.0.2.10'; ProviderName = 'Azure'
        Name = 'health'; ItemType = 'ActiveMonitor'; MonitorType = 'REST'; UniqueKey = 'azure:health'
        Attributes = @{ ComputedDisplayName = 'resource-a'; 'Azure Subscription ID' = 'subscription-a' }
    }
}
function Export-DiscoveryRunnerPlan { param($Plan, $Path) Export-Clixml -InputObject @($Plan) -LiteralPath $Path }
function Export-DiscoveryPlan {
    [CmdletBinding()] param([Parameter(ValueFromPipeline)]$Item, $Format, $Path, [switch]$IncludeParams)
    process { Set-Content -LiteralPath $Path -Value 'fixture' }
}
'@)
    foreach ($format in @('fields', 'pscredential')) {
        $global:AzureFixtureCredentialFormat = $format
        $azureActualOutput = Join-Path $fixture "azure-actual-$format"
        $nativePath = Join-Path $azureActualOutput 'native.clixml'
        $arguments = @{ Target = 'tenant-a'; Action = 'ExportJSON'; NonInteractive = $true; OutputPath = $azureActualOutput; PlanOutputPath = $nativePath }
        if ($format -eq 'fields') { $arguments.SubscriptionFilter = 'subscription-a' }
        & (Join-Path $azureSetupDir 'Setup-Azure-Discovery.ps1') @arguments
        $expectedTarget = if ($format -eq 'fields') { 'subscription-a' } else { 'tenant-a' }
        Assert-True ($global:AzureFixtureTarget -eq $expectedTarget) "Azure setup lost the subscription selection for $format."
        Assert-True ((Test-Path -LiteralPath $nativePath) -and (Test-Path -LiteralPath (Join-Path $azureActualOutput 'azure-discovery-plan.json'))) "Azure setup did not export its plan for $format."
    }
    $global:AzureFixtureFailure = $true
    $partialPath = Join-Path $azureActualOutput 'partial.clixml'
    $blocked = $false
    try { & (Join-Path $azureSetupDir 'Setup-Azure-Discovery.ps1') -Target 'tenant-a' -Action ExportJSON -NonInteractive -OutputPath $azureActualOutput -PlanOutputPath $partialPath }
    catch { $blocked = $_.Exception.Message -match 'incomplete inventory was not exported' }
    Assert-True ($blocked -and -not (Test-Path -LiteralPath $partialPath)) 'Azure setup must not export failed inventory.'
    Remove-Variable -Name AzureFixtureFailure -Scope Global
    Remove-Variable -Name AzureFixtureCredentialFormat, AzureFixtureTarget -Scope Global
    Write-Output 'PASS: Azure setup REST credential formats and subscription selection'

    & {
        $azureAst = Get-TestAst (Join-Path $discovery 'Setup-Azure-Discovery.ps1')
        $testFunction = $azureAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-AzureTemporaryCredentialTest'
        }, $true)
        Invoke-Expression $testFunction.Extent.Text
        function Add-WUGCredential {
            [CmdletBinding()] param($Name, $Description, $Type, $AzureSecureKey, $AzureTenantID, $AzureClientID)
            $script:tempCred = [pscustomobject]@{ name = $Name; id = 'credential-1' }
            if ($script:credentialCase -eq 'create-error') { throw 'uncertain create' }
            if ($script:credentialCase -eq 'missing-id') { return [pscustomobject]@{ name = $Name } }
            return $script:tempCred
        }
        function Get-WUGCredential {
            [CmdletBinding()] param($CredentialId)
            if ($script:credentialCase -eq 'read-error') { Write-Error 'read failed' }
            return $script:tempCred
        }
        function Get-WUGAPIResponse {
            [CmdletBinding()] param($Uri, $Method)
            if ($script:credentialCase -eq 'lookup-error') { throw 'lookup failed' }
            $items = @()
            if ($script:tempCred) { $items = @($script:tempCred) }
            if ($script:tempCred -and $script:credentialCase -eq 'duplicate') { $items = @($script:tempCred, $script:tempCred) }
            if ($script:tempCred -and $script:credentialCase -eq 'id-mismatch') { $items = @([pscustomobject]@{ name = $script:tempCred.name; id = 'other-id' }) }
            if ($script:credentialCase -eq 'malformed') { return [pscustomobject]@{ data = 'invalid'; paging = [pscustomobject]@{ size = 0; nextPageId = $null } } }
            if ($script:credentialCase -eq 'page-cycle') { return [pscustomobject]@{ data = @($items); paging = [pscustomobject]@{ size = $items.Count; nextPageId = 'same-page' } } }
            return [pscustomobject]@{ data = @($items); paging = [pscustomobject]@{ size = $items.Count } }
        }
        function Set-WUGCredential {
            [CmdletBinding(SupportsShouldProcess)] param($CredentialId, [switch]$Remove)
            $script:deleteCount++
            if ($script:credentialCase -eq 'delete-failure') { return [pscustomobject]@{ success = $false } }
            if ($script:credentialCase -ne 'still-present') { $script:tempCred = $null }
            return [pscustomobject]@{ success = $true }
        }
        foreach ($case in @('success', 'create-error', 'missing-id', 'read-error', 'lookup-error', 'duplicate', 'id-mismatch', 'malformed', 'page-cycle', 'delete-failure', 'still-present')) {
            $script:credentialCase = $case
            $script:deleteCount = 0
            $script:tempCred = $null
            $failed = $false
            try { Invoke-AzureTemporaryCredentialTest -TenantId 'tenant' -ClientId 'client' -ClientSecret 'secret' }
            catch { $failed = $true }
            Assert-True ($failed -eq ($case -ne 'success')) "Azure credential test returned an incorrect result for $case."
            $expectedDeletes = if ($case -in @('lookup-error', 'duplicate', 'id-mismatch', 'malformed', 'page-cycle')) { 0 } else { 1 }
            Assert-True ($script:deleteCount -eq $expectedDeletes) "Azure credential test performed unsafe cleanup for $case."
        }
        Remove-Variable -Name credentialCase, deleteCount, tempCred -Scope Script
    }
    Write-Output 'PASS: Azure temporary credential failure and cleanup'

    $testDir = Join-Path $fixture 'helpers\test'
    $setupDir = Join-Path $fixture 'helpers\discovery'
    $null = New-Item -ItemType Directory -Path $testDir, $setupDir -Force
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'DiscoveryCloudOptions.ps1') -Destination $setupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'DiscoveryProviderCatalog.ps1') -Destination $setupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'DiscoveryTaskArguments.ps1') -Destination $setupDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Invoke-WUGDiscoveryRunner.ps1') -Destination (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1')
    $helpersAst = Get-TestAst (Join-Path $discovery 'DiscoveryHelpers.ps1')
    $exportFunction = $helpersAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Export-DiscoveryPlan'
    }, $true)
    [IO.File]::WriteAllText((Join-Path $setupDir 'DiscoveryHelpers.ps1'), $exportFunction.Extent.Text)
    $stub = @(
        '[CmdletBinding()]'
        'param([string[]]$Target,[int]$ApiPort=2375,[int]$MaxDevicesPerSite=100,[string]$Action,[string]$OutputPath,[string]$PlanOutputPath,[string]$SnmpProfile,[int]$SnmpVersion,[switch]$NonInteractive,[switch]$IncludeProtect,[switch]$UseSeparateProtectKey,[switch]$AllowApiKeyInMonitorLibrary,[switch]$SkipDashboardDeployment,[switch]$RequireCompletePush,[string]$WUGServer,[string[]]$RequiredVpnTunnels,[string[]]$RequiredHaMembers,[string[]]$RequiredLicenseStatuses,[string[]]$Protocols,[int]$SnmpPort,[switch]$UseSsh,[string]$SshCredentialName,[switch]$NoDeepWalk,[int]$WalkMaxResources,[int]$SshPort,[int]$TimeoutSeconds,[int]$DiskWarnPercent,[int]$DiskFailPercent,[int]$PatchWarnDays,[int]$PatchFailDays,[int[]]$AllowedPort,[switch]$IncludeCostAndQuota,[string[]]$QuotaLocation,[string]$CostReportPath,[hashtable]$UnitPrice,[string]$MetricsTimespan,[int]$MaxPerformanceMonitorsPerDevice)'
        'if (-not $NonInteractive) { throw "Expected non-interactive" }'
        '$provider = (Split-Path -Leaf $MyInvocation.MyCommand.Path) -replace "^Setup-|-Discovery\.ps1$",""'
        '$deploymentProviders = @("AWS","Azure","Bigleaf","CiscoWLC","CUCM","Docker","F5","Fortinet","GCP","HyperV","MSCluster","MSSQL","Nutanix","NvidiaSmi","OCI","Proxmox","VMware","WindowsAttributes","WindowsDiskIO")'
        'if ($provider -in $deploymentProviders -and @(Get-PSCallStack | Where-Object { $_.ScriptName -like "*\Invoke-WUGDiscoveryRunner.ps1" }).Count) {'
        '  $expected = $provider -eq "Proxmox" -or $Action -notin @("PushToWUG","DashboardAndPush")'
        '  if ($SkipDashboardDeployment.IsPresent -ne $expected) { throw "Incorrect dashboard deployment policy for $provider / $Action" }'
        '}'
        'if ($Target -contains "failed") { throw "Fixture discovery failed" }'
        'if ($Target -contains "error") { Write-Error "Fixture non-terminating discovery error" -ErrorAction Continue; return }'
        '$null = New-Item -ItemType Directory -Path $OutputPath -Force'
        '$extension = if ($Action -in @("Dashboard","DashboardAndPush")) { "html" } else { "json" }'
        'Set-Content -LiteralPath (Join-Path $OutputPath "result.$extension") -Value ($Target -join ",")'
        'Set-Content -LiteralPath (Join-Path $OutputPath "port.txt") -Value $ApiPort'
        'Set-Content -LiteralPath (Join-Path $OutputPath "action.txt") -Value $Action'
        'if ($provider -in @("NetworkNeighbors", "Redfish")) { Export-Clixml -InputObject @{ Protocols=@($Protocols); SnmpPort=$SnmpPort; UseSsh=[bool]$UseSsh; SshCredentialName=$SshCredentialName; NoDeepWalk=[bool]$NoDeepWalk; WalkMaxResources=$WalkMaxResources } -LiteralPath (Join-Path $OutputPath "network-options.clixml") }'
        'if ($provider -eq "Linux") { Export-Clixml -InputObject @{ SshCredentialName=$SshCredentialName; SshPort=$SshPort; TimeoutSeconds=$TimeoutSeconds; DiskWarnPercent=$DiskWarnPercent; DiskFailPercent=$DiskFailPercent; PatchWarnDays=$PatchWarnDays; PatchFailDays=$PatchFailDays; AllowedPort=@($AllowedPort) } -LiteralPath (Join-Path $OutputPath "network-options.clixml") }'
        'if ($provider -in @("AWS", "Azure")) { Export-Clixml -InputObject @{ IncludeCostAndQuota=[bool]$IncludeCostAndQuota; QuotaLocation=@($QuotaLocation); CostReportPath=$CostReportPath; UnitPrice=$UnitPrice; MetricsTimespan=$MetricsTimespan; MaxPerformanceMonitorsPerDevice=$MaxPerformanceMonitorsPerDevice; MaxPerformanceBound=$PSBoundParameters.ContainsKey("MaxPerformanceMonitorsPerDevice") } -LiteralPath (Join-Path $OutputPath "cloud-options.clixml") }'
        'if ($SnmpProfile) { Set-Content -LiteralPath (Join-Path $OutputPath "snmp-profile.txt") -Value "$SnmpProfile|$SnmpVersion" }'
        'if ((Split-Path -Leaf $MyInvocation.MyCommand.Path) -eq "Setup-UniFi-Discovery.ps1") { Set-Content -LiteralPath (Join-Path $OutputPath "unifi-limit.txt") -Value $MaxDevicesPerSite }'
        'Set-Content -LiteralPath (Join-Path $OutputPath "scope.txt") -Value $env:WUG_VAULT_SCOPE'
        'if ($Action -in @("PushToWUG","DashboardAndPush")) { Set-Content -LiteralPath (Join-Path $OutputPath "push.txt") -Value "$Action|$AllowApiKeyInMonitorLibrary|$WUGServer" }'
        'if ($RequireCompletePush) { Set-Content -LiteralPath (Join-Path $OutputPath "strict.txt") -Value "true" }'
        'if ($RequiredVpnTunnels -or $RequiredHaMembers -or $RequiredLicenseStatuses) { Set-Content -LiteralPath (Join-Path $OutputPath "requirements.txt") -Value (($RequiredVpnTunnels -join ",") + "|" + ($RequiredHaMembers -join ",") + "|" + ($RequiredLicenseStatuses -join ",")) }'
        'if ($PlanOutputPath) {'
        '  $provider = (Split-Path -Leaf $MyInvocation.MyCommand.Path) -replace "^Setup-|-Discovery\.ps1$",""'
        '  $items = @(foreach ($t in $Target) { if ($t -ne "empty") { [pscustomobject]@{ DeviceName=$t; DeviceIP=$t; ProviderName=$provider; Name="Monitor"; ItemType="ActiveMonitor"; MonitorType="SNMPTable"; UniqueKey="${provider}:${t}:monitor"; Tags=@("test"); MonitorParams=@{SnmpTableMonitoredValue="2"} } } })'
        '  Export-Clixml -InputObject $items -LiteralPath $PlanOutputPath -Encoding UTF8'
        '}'
    ) -join "`n"
    foreach ($name in @('AWS', 'Bigleaf', 'CUCM', 'CiscoWLC', 'GCP', 'MSSQL', 'NvidiaSmi', 'Certificates', 'ConfigDrift', 'Docker', 'F5', 'Fortinet', 'HyperV', 'Linux', 'MSCluster', 'NetworkNeighbors', 'Nutanix', 'Proxmox', 'Redfish', 'UniFi', 'VMware', 'WindowsAttributes', 'WindowsDiskIO')) {
        [IO.File]::WriteAllText((Join-Path $setupDir "Setup-$name-Discovery.ps1"), $stub)
    }
    $windowsStub = $stub.Replace('[string[]]$Target,', '[string[]]$Target,[string[]]$CounterClass,[int]$MaxPerfMonitorsPerNode,[switch]$IncludeClusterPerformanceCounters,[string[]]$ExcludeDatabase,[string[]]$ExcludeInstance,[string[]]$IncludeCounter,[string[]]$IncludeInstanceCounter,[string[]]$IncludeAttribute,[string]$DiskType,')
    $windowsStub += "`n" + 'Export-Clixml -InputObject @{ CounterClass=@($CounterClass); MaxPerfMonitorsPerNode=$MaxPerfMonitorsPerNode; MaxBound=$PSBoundParameters.ContainsKey("MaxPerfMonitorsPerNode"); IncludeClusterPerformanceCounters=[bool]$IncludeClusterPerformanceCounters; ExcludeDatabase=@($ExcludeDatabase); ExcludeInstance=@($ExcludeInstance); IncludeCounter=@($IncludeCounter); IncludeInstanceCounter=@($IncludeInstanceCounter); IncludeAttribute=@($IncludeAttribute); DiskType=$DiskType } -LiteralPath (Join-Path $OutputPath "windows-options.clixml")'
    foreach ($name in @('MSCluster', 'MSSQL', 'WindowsAttributes', 'WindowsDiskIO')) {
        [IO.File]::WriteAllText((Join-Path $setupDir "Setup-$name-Discovery.ps1"), $windowsStub)
    }
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-VMware-Discovery.ps1'), $stub.Replace('[string[]]$Target,', '[string]$Target,'))
    $awsStub = $stub.Replace('DeviceName=$t; DeviceIP=$t;', 'DeviceName="aws-resource"; DeviceIP="192.0.2.12";')
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-AWS-Discovery.ps1'), $awsStub)
    $certStub = $stub.Replace('[string[]]$Target,', '[string[]]$Target,[switch]$UseWUGDevices,[int[]]$Ports,[int]$ConnectTimeoutMs,[int]$WarningDays,[int]$CriticalDays,[int]$AlertDays,')
    $certStub = $certStub.Replace('if (-not $NonInteractive)', 'if ($UseWUGDevices) { $Target = @("wug-device") }' + "`n" + 'if (-not $NonInteractive)')
    $certStub += "`n" + 'Export-Clixml -InputObject @{ UseWUGDevices=[bool]$UseWUGDevices; Ports=@($Ports); ConnectTimeoutMs=$ConnectTimeoutMs; WarningDays=$WarningDays; CriticalDays=$CriticalDays; AlertDays=$AlertDays } -LiteralPath (Join-Path $OutputPath "certificate-options.clixml")'
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-Certificates-Discovery.ps1'), $certStub)
    $bigleafStub = $stub.Replace('[string[]]$Target,', '[string]$Target,')
    $bigleafStub = $bigleafStub.Replace('DeviceName=$t; DeviceIP=$t;', 'DeviceName="bigleaf-site"; DeviceIP="192.0.2.13";')
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-Bigleaf-Discovery.ps1'), $bigleafStub)
    $azureStub = $stub.Replace('[string[]]$Target,', '[string]$Target,[string]$SubscriptionFilter,')
    $azureStub = $azureStub.Replace('DeviceName=$t; DeviceIP=$t;', 'DeviceName="resource-a"; DeviceIP="192.0.2.10";')
    $azureStub += "`n" + 'Set-Content -LiteralPath (Join-Path $OutputPath "subscription.txt") -Value $SubscriptionFilter'
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-Azure-Discovery.ps1'), $azureStub)
    $ociStub = $stub.Replace('[string[]]$Target,', '[string]$Target,[string]$Region,')
    $ociStub = $ociStub.Replace('DeviceName=$t; DeviceIP=$t;', 'DeviceName="resource-a"; DeviceIP="192.0.2.11";')
    $ociStub += "`n" + 'Set-Content -LiteralPath (Join-Path $OutputPath "region.txt") -Value $Region'
    $ociStub += "`n" + 'Set-Content -LiteralPath (Join-Path $OutputPath "edition.txt") -Value $PSVersionTable.PSEdition'
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-OCI-Discovery.ps1'), $ociStub)
    $driftStub = $stub.Replace('[string[]]$Target,', '[string[]]$Target,[string]$FromWUGGroup,[string]$Profile,[string[]]$Command,[string[]]$PolicyPack,[string]$StorePath,[string[]]$IgnorePattern,[switch]$UseGolden,[switch]$UpdateBaseline,[switch]$ApproveBaseline,')
    $driftStub = $driftStub.Replace('if (-not $NonInteractive)', 'if ($FromWUGGroup) { $Target = @("group-device") }' + "`n" + 'if (-not $NonInteractive)')
    $driftStub += "`n" + 'Export-Clixml -InputObject @{ Profile=$Profile; Command=$Command; PolicyPack=$PolicyPack; StorePath=$StorePath; SshCredentialName=$SshCredentialName; SshPort=$SshPort; TimeoutSeconds=$TimeoutSeconds; IgnorePattern=@($IgnorePattern); UseGolden=[bool]$UseGolden; FromWUGGroup=$FromWUGGroup; WUGServer=$WUGServer; TargetBound=$PSBoundParameters.ContainsKey("Target"); UpdateBaseline=[bool]$UpdateBaseline; ApproveBaseline=[bool]$ApproveBaseline } -LiteralPath (Join-Path $OutputPath "config-options.clixml")'
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-ConfigDrift-Discovery.ps1'), $driftStub)
    $fixtureScheduler = Join-Path $setupDir 'Register-DiscoveryScheduledTask.ps1'
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath $scheduler -Destination $fixtureScheduler
    . (Join-Path $discovery 'DiscoveryProviderCatalog.ps1')
    $catalog = Get-DiscoveryProviderCatalog
    $roundTrip = ConvertFrom-DiscoveryTaskArguments -ScriptArgs (ConvertTo-DiscoveryTaskArguments -Arguments @{
        Values = @('single,;value'); Empty = @(); Nested = @{ Value = 7 }; Enabled = $true
    })
    Assert-True ($roundTrip.Values -is [array] -and $roundTrip.Values.Count -eq 1 -and
        $roundTrip.Values[0] -eq 'single,;value' -and $roundTrip.Empty -is [array] -and
        $roundTrip.Empty.Count -eq 0 -and $roundTrip.Nested.Value -eq 7 -and $roundTrip.Enabled) 'Typed task argument round-trip failed.'
    $failureSetup = Join-Path $fixture 'provider-failure-setup.ps1'
    $realHelpers = (Join-Path $discovery 'DiscoveryHelpers.ps1').Replace("'", "''")
    $failureSetupText = @"
[CmdletBinding()]
param([string]`$Case)
. '$realHelpers'
Register-DiscoveryProvider -Name 'TaskFailureFixture' -DiscoverScript {
    param(`$ctx)
    if (`$ctx.DeviceIP -eq 'failed') { throw 'Fixture provider failure' }
}
Invoke-Discovery -ProviderName 'TaskFailureFixture' -Target `$Case
"@
    [IO.File]::WriteAllText($failureSetup, $failureSetupText)
    foreach ($case in @('empty', 'failed')) {
        $taskFailed = $false
        try {
            & {
                $PSDefaultParameterValues = @{ '*:ErrorAction' = 'Continue' }
                Invoke-DiscoveryTaskScript -Script $failureSetup -Arguments @{ Case = $case }
            }
        }
        catch { $taskFailed = $_.Exception.Message -match 'Fixture provider failure' }
        Assert-True ($taskFailed -eq ($case -eq 'failed')) "Shared task invocation returned the wrong result for $case."
        $taskCommand = "& '$(Join-Path $discovery 'Invoke-DiscoveryTask.ps1')' -Script '$failureSetup' -ScriptArgs 'Case=$case'"
        $encodedTask = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($taskCommand))
        $taskOut = Join-Path $fixture "provider-task-$case-out.txt"
        $taskErr = Join-Path $fixture "provider-task-$case-err.txt"
        $taskProcess = Start-Process -FilePath 'powershell.exe' -ArgumentList "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $encodedTask" `
            -RedirectStandardOutput $taskOut -RedirectStandardError $taskErr -Wait -PassThru -NoNewWindow
        Assert-True (($taskProcess.ExitCode -ne 0) -eq ($case -eq 'failed')) "Scheduled provider wrapper returned the wrong result for $case."
    }
    Write-Output 'PASS: shared and scheduled provider invocations propagate discovery failures'
    foreach ($provider in $catalog.Keys) {
        Assert-True (Test-Path -LiteralPath (Join-Path $discovery $catalog[$provider].Script)) "Missing setup script for $provider."
        Assert-True ((Get-Command (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1')).Parameters.ContainsKey($catalog[$provider].RunnerToggle)) "Missing runner toggle for $provider."
    }
    $runnerCommand = Get-Command (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1')
    $schedulerCommand = Get-Command $scheduler
    foreach ($option in @(Get-DiscoveryTuningOptionCatalog)) {
        $setupCommand = Get-Command (Join-Path $discovery $catalog[$option.Provider].Script)
        Assert-True ($runnerCommand.Parameters.ContainsKey($option.RunnerParameter) -and
            $schedulerCommand.Parameters.ContainsKey($option.RunnerParameter) -and
            $setupCommand.Parameters.ContainsKey($option.SetupParameter)) "Invalid shared mapping for $($option.RunnerParameter)."
    }
    $duplicateRejected = $false
    try { ConvertFrom-DiscoveryTaskArguments -ScriptArgs 'Target=one;Target=two' -Script (Join-Path $setupDir 'Setup-F5-Discovery.ps1') }
    catch { $duplicateRejected = $_.Exception.Message -match 'Duplicate' }
    Assert-True $duplicateRejected 'Duplicate task arguments were silently overwritten.'
    $skipWarnings = @()
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunF5 $true -OutputPath (Join-Path $fixture 'all-skipped') `
        -NonInteractive -WarningVariable skipWarnings
    Assert-True (@($skipWarnings | Where-Object { "$_" -match 'All selected discovery providers were skipped' }).Count -eq 1) 'All-skipped run did not warn.'
    Assert-True (@($skipWarnings | Where-Object { "$_" -match 'Report template not found' }).Count -eq 1) 'Missing runner report did not warn.'
    $showOutput = & {
        function Get-ScheduledTask { [CmdletBinding()] param($TaskPath) [pscustomobject]@{ TaskName = 'fixture'; TaskPath = $TaskPath; State = 'Ready' } }
        function Get-ScheduledTaskInfo { [CmdletBinding()] param($TaskName, $TaskPath) [pscustomobject]@{ LastRunTime = [datetime]'2030-01-02'; NextRunTime = [datetime]'2030-01-03'; LastTaskResult = 1 } }
        & $fixtureScheduler -Show 6>&1 | Out-String
    }
    Assert-True ($showOutput -match 'Result=0x00000001') 'Task listing omitted the last task result.'
    Write-Output 'PASS: provider catalog, skipped runs, report warning and task status'
    $runnerTemplate = Join-Path $testDir 'Test-Dashboard-Template.html'
    $null = New-Item -ItemType Directory -Path $runnerTemplate
    try {
        $reportWarnings = @()
        & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunF5 $true -OutputPath (Join-Path $fixture 'unreadable-report') `
            -NonInteractive -WarningVariable reportWarnings
        Assert-True (@($reportWarnings | Where-Object { "$_" -match 'Unable to generate discovery runner HTML report' }).Count -eq 1) 'Report generation failure did not warn.'
    }
    finally { Remove-Item -LiteralPath $runnerTemplate -Force }
    [IO.File]::WriteAllText($runnerTemplate, 'replaceThisHere ReplaceYourReportNameHere ReplaceUpdateTimeHere')
    try {
        $collisionOutput = Join-Path $fixture 'runner-output-collision'
        & {
            function Get-Date { [datetime]'2030-01-02T03:04:05' }
            foreach ($target in @('f5-first', 'f5-second')) {
                & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunF5 $true -F5Target $target -OutputPath $collisionOutput -NonInteractive
            }
        }
        $collisionMasters = @(Get-ChildItem -LiteralPath $collisionOutput -Filter 'MasterPlan-*.json' -File)
        Assert-True ($collisionMasters.Count -eq 2 -and @(Get-ChildItem -LiteralPath $collisionOutput -Filter 'MasterPlan-*.csv' -File).Count -eq 2 -and @(Get-ChildItem -LiteralPath $collisionOutput -Filter 'DiscoveryRunner-Report-*.html' -File).Count -eq 2) 'Same-second runner executions overwrote reports or plans.'
        $collisionTargets = @()
        foreach ($master in $collisionMasters) {
            $runId = $master.BaseName.Substring('MasterPlan-'.Length)
            $row = Get-Content -LiteralPath $master.FullName -Raw | ConvertFrom-Json
            $collisionTargets += $row.DeviceIP
            Assert-True ((Test-Path -LiteralPath (Join-Path $collisionOutput "MasterPlan-$runId.csv")) -and
                (Test-Path -LiteralPath (Join-Path $collisionOutput "F5-$runId\target-1\result.html")) -and
                ((Get-Content -LiteralPath (Join-Path $collisionOutput "DiscoveryRunner-Report-$runId.html") -Raw) -match [regex]::Escape($row.DeviceIP))) 'Runner outputs from the same execution did not share their run ID.'
        }
        Assert-True ('f5-first' -in $collisionTargets -and 'f5-second' -in $collisionTargets) 'Runner plans were not preserved independently.'
    }
    finally { Remove-Item -LiteralPath $runnerTemplate -Force }
    Write-Output 'PASS: same-second runner executions preserve independently correlated outputs'
    $frozenDate = @'
function Get-Date {
    param([string]$Format, [int]$Hour, [int]$Minute, [int]$Second)
    $date = [datetime]'2030-01-02T03:04:05'
    if ($Format) { return $date.ToString($Format) }
    return $date
}
'@
    $logFixture = Join-Path $fixture 'log-fixture.ps1'
    [IO.File]::WriteAllText($logFixture, "Write-Output 'fixture complete'")
    $wrapperLogDir = Join-Path $fixture 'wrapper-collision'
    $wrapperPath = Join-Path $discovery 'Invoke-DiscoveryTask.ps1'
    $wrapperCommand = $frozenDate + "`r`n& '$wrapperPath' -Script '$logFixture' -LogDir '$wrapperLogDir' -TaskName 'fixture'"
    $wrapperEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wrapperCommand))
    foreach ($run in 1, 2) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand $wrapperEncoded 6>&1 | Out-Null
        Assert-True ($LASTEXITCODE -eq 0) 'Scheduled task wrapper fixture failed.'
    }
    Assert-True (@(Get-ChildItem -LiteralPath $wrapperLogDir -Filter 'fixture_*.log' -File).Count -eq 2) 'Same-second scheduled wrapper logs overwrote each other.'

    $encodedLogOutput = Join-Path $fixture 'encoded-collision'
    & $fixtureScheduler -Mode Provider -Provider F5 -Target 'fixture' -Action Dashboard -OutputPath $encodedLogOutput -UseEncodedCommand
    $encoded = ($global:WUGDiscoveryTestTaskArguments -split '-EncodedCommand ')[1]
    $encodedScript = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
    $encodedScript = $frozenDate + "`r`n" + $encodedScript
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($encodedScript))
    foreach ($run in 1, 2) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded 6>&1 | Out-Null
        Assert-True ($LASTEXITCODE -eq 0) 'Encoded scheduled task fixture failed.'
    }
    Assert-True (@(Get-ChildItem -LiteralPath (Join-Path $encodedLogOutput 'logs') -Filter 'DiscoverySync-F5_*.log' -File).Count -eq 2) 'Same-second encoded task logs overwrote each other.'

    $runNowLogOutput = Join-Path $fixture 'run-now-collision'
    & {
        function Get-Date {
            param([string]$Format, [int]$Hour, [int]$Minute, [int]$Second)
            $date = [datetime]'2030-01-02T03:04:05'
            if ($Format) { return $date.ToString($Format) }
            return $date
        }
        foreach ($run in 1, 2) {
            & $fixtureScheduler -Mode Provider -Provider F5 -Target 'fixture' -Action Dashboard -OutputPath $runNowLogOutput -RunNow
        }
    }
    Assert-True (@(Get-ChildItem -LiteralPath (Join-Path $runNowLogOutput 'logs') -Filter 'DiscoverySync-F5_*.log' -File).Count -eq 2) 'Same-second RunNow logs overwrote each other.'
    Write-Output 'PASS: same-second scheduler logs remain distinct'

    Microsoft.PowerShell.Management\Copy-Item -LiteralPath $wrapperPath -Destination (Join-Path $setupDir 'Invoke-DiscoveryTask.ps1')
    foreach ($method in @('wrapper', 'encoded', 'runnow')) {
        $caseOutput = Join-Path $fixture "path,with;delimiters-$method"
        $arguments = @{ Mode = 'Provider'; Provider = 'F5'; Target = 'fixture'; Action = 'Dashboard'; OutputPath = $caseOutput }
        if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
        if ($method -eq 'runnow') { $arguments.RunNow = $true }
        & $fixtureScheduler @arguments
        if ($method -ne 'runnow') {
            $stdout = Join-Path $fixture "path-$method-out.txt"
            $stderr = Join-Path $fixture "path-$method-err.txt"
            $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
            if ($process.ExitCode -ne 0) { throw "Path fixture $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
        }
        Assert-True (Test-Path -LiteralPath (Join-Path $caseOutput 'result.html')) "Scheduler $method changed a delimiter-containing output path."

        $arguments.Target = 'true'
        & $fixtureScheduler @arguments
        if ($method -ne 'runnow') {
            $stdout = Join-Path $fixture "boolean-target-$method-out.txt"
            $stderr = Join-Path $fixture "boolean-target-$method-err.txt"
            $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
            if ($process.ExitCode -ne 0) { throw "Boolean target fixture $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
        }
        Assert-True ((Get-Content -LiteralPath (Join-Path $caseOutput 'result.html') -Raw).Trim() -ceq 'true') "Scheduler $method changed a string target to a Boolean."

        $arguments.Target = 'error'
        $failed = $false
        try {
            & $fixtureScheduler @arguments
            if ($method -ne 'runnow') {
                $stdout = Join-Path $fixture "error-$method-out.txt"
                $stderr = Join-Path $fixture "error-$method-err.txt"
                $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                $failed = $process.ExitCode -ne 0
            }
        }
        catch { $failed = $method -eq 'runnow' -and $_.Exception.Message -match 'emitted errors' }
        Assert-True $failed "Scheduler $method reported success after a non-terminating error."
    }
    Write-Output 'PASS: scheduler delimiter paths and emitted errors'

    foreach ($method in @('wrapper', 'encoded', 'runnow')) {
        $caseOutput = Join-Path $fixture "runner-ports-$method"
        $arguments = @{
            Mode = 'Runner'; RunnerProviders = @('F5', 'Fortinet', 'Nutanix', 'Proxmox', 'Redfish', 'UniFi', 'VMware')
            F5Target = @('f5'); FortinetTarget = @('fw'); NutanixTarget = 'nx'; ProxmoxTarget = 'pve'
            RedfishTarget = @('bmc'); UniFiTarget = @('unifi'); VMwareTarget = 'vc'
            F5ApiPort = 10001; FortinetApiPort = 10002; NutanixApiPort = 10003; ProxmoxApiPort = 10004
            RedfishApiPort = 10005; UniFiApiPort = 10006; VMwareApiPort = 10007; OutputPath = $caseOutput
        }
        if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
        if ($method -eq 'runnow') { $arguments.RunNow = $true }
        & $fixtureScheduler @arguments
        if ($method -ne 'runnow') {
            $stdout = Join-Path $fixture "ports-$method-out.txt"
            $stderr = Join-Path $fixture "ports-$method-err.txt"
            $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
            if ($process.ExitCode -ne 0) { throw "Port fixture $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
        }
        foreach ($entry in @(@('F5', 10001), @('Fortinet', 10002), @('Nutanix', 10003), @('Proxmox', 10004), @('Redfish', 10005), @('UniFi', 10006), @('VMware', 10007))) {
            $files = @(Get-ChildItem -LiteralPath $caseOutput -Filter 'port.txt' -File -Recurse | Where-Object { $_.FullName -match "\\$($entry[0])-" })
            Assert-True ($files.Count -eq 1 -and (Get-Content -LiteralPath $files[0].FullName -Raw).Trim() -eq "$($entry[1])") "Runner $method lost the $($entry[0]) API port."
        }
    }
    Write-Output 'PASS: runner custom API ports across scheduler paths'

    foreach ($mode in @('Provider', 'Runner')) {
        foreach ($method in @('wrapper', 'encoded', 'runnow')) {
            $caseOutput = Join-Path $fixture "snmp-profile-$mode-$method"
            $arguments = @{ Mode = $mode; SnmpProfile = 'SNMP.shared'; OutputPath = $caseOutput }
            if ($mode -eq 'Provider') {
                $arguments.Provider = 'NetworkNeighbors'; $arguments.Target = 'switch'; $arguments.Action = 'Dashboard'; $arguments.AuthMethod = 'SnmpV3'
            }
            else {
                $arguments.RunnerProviders = @('CiscoWLC', 'CUCM', 'NetworkNeighbors')
                $arguments.CiscoWLCTarget = @('wlc'); $arguments.CUCMTarget = @('pbx'); $arguments.NetworkNeighborsTarget = @('switch')
            }
            if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
            if ($method -eq 'runnow') { $arguments.RunNow = $true }
            & $fixtureScheduler @arguments
            if ($method -ne 'runnow') {
                $stdout = Join-Path $fixture "snmp-profile-$mode-$method-out.txt"
                $stderr = Join-Path $fixture "snmp-profile-$mode-$method-err.txt"
                $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                if ($process.ExitCode -ne 0) { throw "SNMP profile fixture $mode/$method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
            }
            $files = @(Get-ChildItem -LiteralPath $caseOutput -Filter 'snmp-profile.txt' -File -Recurse)
            $expected = if ($mode -eq 'Provider') { 'SNMP.shared|3' } else { 'SNMP.shared|0' }
            $expectedCount = if ($mode -eq 'Provider') { 1 } else { 3 }
            Assert-True ($files.Count -eq $expectedCount -and @($files | Where-Object { (Get-Content -LiteralPath $_.FullName -Raw).Trim() -ne $expected }).Count -eq 0) "SNMP profile lost in $mode/$method."
        }
    }
    Write-Output 'PASS: shared SNMP profile scheduling and runner dispatch'

    $previousFixtureScope = $env:WUG_VAULT_SCOPE
    try {
        foreach ($mode in @('Provider', 'Runner')) {
            foreach ($method in @('wrapper', 'encoded', 'runnow')) {
                $caseOutput = Join-Path $fixture "scope-$mode-$method"
                $env:WUG_VAULT_SCOPE = 'CurrentUser'
                $arguments = @{ Mode = $mode; OutputPath = $caseOutput; UseSystemVault = $true; SkipVaultPopulate = $true }
                if ($mode -eq 'Provider') {
                    $arguments.Provider = 'UniFi'; $arguments.Target = 'fixture'; $arguments.Action = 'Dashboard'
                    $arguments.ApiPort = 8443; $arguments.UniFiMaxDevicesPerSite = 250
                }
                else {
                    $arguments.RunnerProviders = @('UniFi'); $arguments.UniFiTarget = @('fixture'); $arguments.UniFiMaxDevicesPerSite = 250
                }
                if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
                if ($method -eq 'runnow') { $arguments.RunNow = $true }
                & $fixtureScheduler @arguments
                Assert-True ($env:WUG_VAULT_SCOPE -eq 'CurrentUser') "Scheduler changed caller vault scope for $mode/$method."
                if ($method -ne 'runnow') {
                    $stdout = Join-Path $fixture "scope-$mode-$method-out.txt"
                    $stderr = Join-Path $fixture "scope-$mode-$method-err.txt"
                    $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                    if ($process.ExitCode -ne 0) { throw "Scope fixture $mode/$method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
                }
                $scopeFiles = @(Get-ChildItem -LiteralPath $caseOutput -Filter 'scope.txt' -File -Recurse)
                $limitFiles = @(Get-ChildItem -LiteralPath $caseOutput -Filter 'unifi-limit.txt' -File -Recurse)
                Assert-True ($scopeFiles.Count -eq 1 -and (Get-Content -LiteralPath $scopeFiles[0].FullName -Raw).Trim() -eq 'LocalMachine') "Wrong vault scope for $mode/$method."
                Assert-True ($limitFiles.Count -eq 1 -and (Get-Content -LiteralPath $limitFiles[0].FullName -Raw).Trim() -eq '250') "Missing UniFi limit for $mode/$method."
                if ($mode -eq 'Provider') {
                    $portFiles = @(Get-ChildItem -LiteralPath $caseOutput -Filter 'port.txt' -File -Recurse)
                    Assert-True ($portFiles.Count -eq 1 -and (Get-Content -LiteralPath $portFiles[0].FullName -Raw).Trim() -eq '8443') "Missing provider port for $method."
                }
            }
        }
        $env:WUG_VAULT_SCOPE = 'LocalMachine'
        $currentUserOutput = Join-Path $fixture 'scope-current-user'
        & $fixtureScheduler -Mode Provider -Provider F5 -Target 'fixture' -Action Dashboard -OutputPath $currentUserOutput -RunNow
        Assert-True ((Get-Content -LiteralPath (Join-Path $currentUserOutput 'scope.txt') -Raw).Trim() -eq 'CurrentUser' -and
            $env:WUG_VAULT_SCOPE -eq 'LocalMachine') 'CurrentUser RunNow did not select and restore vault scope.'
        $env:WUG_VAULT_SCOPE = 'CurrentUser'
        $failed = $false
        try {
            & $fixtureScheduler -Mode Provider -Provider F5 -Target 'failed' -Action Dashboard -OutputPath (Join-Path $fixture 'scope-failure') `
                -UseSystemVault -SkipVaultPopulate -RunNow
        }
        catch { $failed = $_.Exception.Message -match 'Fixture discovery failed' }
        Assert-True ($failed -and $env:WUG_VAULT_SCOPE -eq 'CurrentUser') 'RunNow did not restore vault scope after failure.'
    }
    finally { $env:WUG_VAULT_SCOPE = $previousFixtureScope }
    Write-Output 'PASS: provider ports, UniFi limits and vault scope across scheduler paths'

    foreach ($method in @('wrapper', 'encoded', 'runnow')) {
        $azureProviderOutput = Join-Path $fixture "azure-provider-$method"
        $arguments = @{ Mode = 'Provider'; Provider = 'Azure'; Target = @('tenant-a'); AzureSubscriptionFilter = "sub 'one'"; Action = 'Dashboard'; OutputPath = $azureProviderOutput }
        if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
        if ($method -eq 'runnow') { $arguments.RunNow = $true }
        & $fixtureScheduler @arguments
        if ($method -ne 'runnow') {
            $stdout = Join-Path $fixture "azure-provider-$method-out.txt"
            $stderr = Join-Path $fixture "azure-provider-$method-err.txt"
            $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
            if ($process.ExitCode -ne 0) { throw "Azure provider $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
        }
        Assert-True ((Get-Content -LiteralPath (Join-Path $azureProviderOutput 'result.html') -Raw).Trim() -eq 'tenant-a' -and
            (Get-Content -LiteralPath (Join-Path $azureProviderOutput 'subscription.txt') -Raw).Trim() -eq "sub 'one'") "Azure provider $method lost tenant or subscription."
    }
    Write-Output 'PASS: Azure provider tenant and subscription across scheduler paths'

    $wizardDir = Join-Path $fixture 'wizard'
    $null = New-Item -ItemType Directory -Path $wizardDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'DiscoveryProviderCatalog.ps1') -Destination $wizardDir
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'DiscoveryTaskArguments.ps1') -Destination $wizardDir
    $wizardText = [IO.File]::ReadAllText((Join-Path $discovery 'Start-WUGDiscoverySetup.ps1'))
    $wizardText = $wizardText.Replace('if ($isAdmin) {', 'if ($global:WizardFixtureAdmin) {')
    [IO.File]::WriteAllText((Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1'), $wizardText)
    [IO.File]::WriteAllText((Join-Path $wizardDir 'DiscoveryHelpers.ps1'), @'
function Set-DiscoveryVaultScope { param($Scope) }
function Resolve-DiscoveryCredential {
    param($Name, $CredType, $ProviderLabel, [switch]$NonInteractive)
    $global:WizardCredentials[$Name] = $CredType
    if ($CredType -eq 'AzureSP') {
        $tenant = if ($global:WizardStrictFixture) { '11111111-2222-3333-4444-555555555555' } else { 'tenant-a' }
        return [PSCredential]::new("$tenant|app-a", (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
    }
    if ($CredType -eq 'WUGServer') { return @{ Server='wug.example'; Credential=[PSCredential]::new('fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force)) } }
    if ($CredType -eq 'BearerToken') { return 'fixture-token' }
    if ($CredType -eq 'OCIConfig') { return @{ ConfigFile='C:\fixture-config'; Profile='DEFAULT'; TenancyId='ocid1.tenancy.fixture' } }
    if ($CredType -eq 'FilePath') { return 'C:\fixture-key.json' }
    return [PSCredential]::new('user', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
}
'@)
    $wizardProviderStub = @'
[CmdletBinding()]
param($Target, $TenantId, $SubscriptionFilter, $ApiPort, $Action, $OutputPath, [switch]$NonInteractive)
$name = (Split-Path -Leaf $MyInvocation.MyCommand.Path) -replace '^Setup-|-Discovery\.ps1$', ''
$global:WizardRuns[$name] = @{ Target = $Target; TenantId = $TenantId; SubscriptionFilter = $SubscriptionFilter; ApiPort = $ApiPort }
if ($name -eq 'GCP') { Write-Error 'fixture non-terminating discovery error' -ErrorAction Continue }
'@
    foreach ($name in @('Azure', 'F5', 'GCP', 'NvidiaSmi')) {
        [IO.File]::WriteAllText((Join-Path $wizardDir "Setup-$name-Discovery.ps1"), $wizardProviderStub)
    }
    $wizardSnmpStub = @'
[CmdletBinding()]
param($Target, $Action, $SnmpVersion, $SnmpProfile, $Community, [switch]$CollectCredentialsOnly)
if (-not $CollectCredentialsOnly) { throw 'Credential collection unexpectedly performed discovery.' }
$name = (Split-Path -Leaf $MyInvocation.MyCommand.Path) -replace '^Setup-|-Discovery\.ps1$', ''
$global:WizardSnmpCollections[$name] = @{ Version = $SnmpVersion; Profile = $SnmpProfile }
'@
    foreach ($name in @('CUCM', 'CiscoWLC', 'NetworkNeighbors')) {
        [IO.File]::WriteAllText((Join-Path $wizardDir "Setup-$name-Discovery.ps1"), $wizardSnmpStub)
    }
    [IO.File]::WriteAllText((Join-Path $wizardDir 'Register-DiscoveryScheduledTask.ps1'), @'
[CmdletBinding()]
param($Mode, $Provider, $Target, $Action, $TriggerType, $OutputPath, $ApiPort, $AuthMethod, $SnmpProfile,
    $AzureSubscriptionFilter, $RepeatIntervalMinutes, $TimeOfDay, [int[]]$WUGRestCredentialId,
    [switch]$AzureConfirmSubscriptionVisibility, $ProxmoxPinnedCertificateSha256, [switch]$UsePowerShellCore, $OCIRegion,
    [switch]$UseSystemVault, [switch]$SkipVaultPopulate, [switch]$IncludeProtect, [switch]$UseSeparateProtectKey,
    [switch]$AllowApiKeyInMonitorLibrary, [int]$UniFiMaxDevicesPerSite, $ConfigDriftProfile,
    [string[]]$ConfigDriftCommand, [string[]]$ConfigDriftPolicyPack, $ConfigDriftStorePath, $WUGServer,
    [string]$ConfigDriftSshCredentialName, [int]$ConfigDriftSshPort, [int]$ConfigDriftTimeoutSeconds,
    [string[]]$ConfigDriftIgnorePattern, [switch]$ConfigDriftUseGolden, [string]$ConfigDriftFromWUGGroup,
    [switch]$ConfigDriftUpdateBaseline, [switch]$ConfigDriftApproveBaseline,
    [switch]$CertificatesUseWUGDevices, [int[]]$CertificatesPorts, [int]$CertificatesConnectTimeoutMs,
    [int]$CertificatesWarningDays, [int]$CertificatesCriticalDays, [int]$CertificatesAlertDays,
    [string[]]$NetworkNeighborsProtocols, [int]$NetworkNeighborsSnmpPort, [switch]$NetworkNeighborsUseSsh,
    [string]$NetworkNeighborsSshCredentialName, [switch]$RedfishNoDeepWalk, [int]$RedfishWalkMaxResources,
    [string]$LinuxSshCredentialName, [int]$LinuxSshPort, [int]$LinuxTimeoutSeconds,
    [int]$LinuxDiskWarnPercent, [int]$LinuxDiskFailPercent, [int]$LinuxPatchWarnDays, [int]$LinuxPatchFailDays,
    [int[]]$LinuxAllowedPort, [switch]$AWSIncludeCostAndQuota, [string]$AWSCostReportPath, [hashtable]$AWSUnitPrice,
    [switch]$AzureIncludeCostAndQuota, [string[]]$AzureQuotaLocation, [string]$AzureCostReportPath, [hashtable]$AzureUnitPrice,
    [string]$AzureMetricsTimespan, [int]$AzureMaxPerformanceMonitorsPerDevice,
    [string[]]$MSClusterCounterClass, [int]$MSClusterMaxPerfMonitorsPerNode, [switch]$MSClusterIncludeClusterPerformanceCounters,
    [string[]]$MSSQLExcludeDatabase, [string[]]$MSSQLExcludeInstance, [string[]]$MSSQLIncludeCounter,
    [string[]]$MSSQLIncludeInstanceCounter, [string[]]$WindowsAttributesIncludeAttribute,
    [string]$WindowsDiskIODiskType, [string[]]$WindowsDiskIOIncludeCounter, [string[]]$WindowsDiskIOExcludeInstance)
if ($global:WizardRegistrationFailure) {
    Write-Error 'Fixture registration failure.' -ErrorAction Continue
    return
}
$row = @{}
foreach ($entry in $PSBoundParameters.GetEnumerator()) { $row[$entry.Key] = $entry.Value }
$row.SubscriptionFilter = $AzureSubscriptionFilter
$global:WizardRegistrations[$Provider] = $row
'@)
    & {
        function Clear-Host {}
        function Start-Process {
            param($FilePath, $Verb, $ArgumentList, [switch]$Wait, [switch]$PassThru)
            $path = [regex]::Match([string]$ArgumentList, '-File "([^"]+)"').Groups[1].Value
            & $path
            return [pscustomobject]@{ ExitCode=0 }
        }
        foreach ($global:WizardFixtureAdmin in @($true, $false)) {
            $global:WizardCredentials = @{}; $global:WizardRuns = @{}; $global:WizardRegistrations = @{}
            $script:WizardPromptPhase = 0
            # Dashboard-copy scheduling is deliberately declined.
            function Read-Host {
                param($Prompt)
                if ($Prompt -match 'Choice \[Y/N, default: Y\]') {
                    $script:WizardPromptPhase++
                    if ($script:WizardPromptPhase -eq 1) { return 'y' }
                    return 'n'
                }
                if ($Prompt -match 'Choice \[Y/N, default: N\]') { return 'y' }
                if ($Prompt -match 'Discovery action \[1-6, default: 2\]') { return '2' }
                if ($Prompt -match 'Choice \[1-5, default: 2\]') { return '1' }
                if ($Prompt -like '*Selection*') { return '2,7,10,16' }
                if ($Prompt -like '*Subscription ID*') { return "sub 'one'" }
                if ($Prompt -like '*F5 BIG-IP host*') { return 'f5.example' }
                if ($Prompt -like '*API port*') { return '8443' }
                if ($Prompt -like '*GCP project ID*') { return 'project-a' }
                if ($Prompt -like '*Linux GPU host*') { return 'gpu.example' }
                return ''
            }
            $wizardOutput = & (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -VaultScope CurrentUser -OutputPath $output 6>&1 | Out-String
            Assert-True ($global:WizardCredentials['GCP.ServiceAccount'] -eq 'FilePath') 'Wizard did not request GCP key path.'
            Assert-True ($global:WizardRuns.Azure.TenantId -eq 'tenant-a' -and $global:WizardRuns.Azure.SubscriptionFilter -eq "sub 'one'") 'Wizard test lost Azure tenant or subscription.'
            Assert-True ($wizardOutput -match 'GCP - test FAILED' -and $wizardOutput -notmatch 'GCP - test passed') 'Wizard reported a non-terminating discovery error as success.'
            Assert-True (@($global:WizardRegistrations.Azure.Target)[0] -eq 'tenant-a' -and $global:WizardRegistrations.Azure.SubscriptionFilter -eq "sub 'one'") "Wizard lost Azure schedule options (admin=$global:WizardFixtureAdmin)."
            Assert-True ($global:WizardRegistrations.F5.ApiPort -eq 8443) "Wizard lost provider port (admin=$global:WizardFixtureAdmin)."
        }
    }
    Write-Output 'PASS: wizard credentials, errors and direct/elevated schedule arguments'

    & {
        function Clear-Host {}
        function Read-Host {
            param($Prompt)
            if ($Prompt -like '*Selection*') { return '4,5,8,20' }
            if ($Prompt -like '*CUCM host*') { return 'pbx.example' }
            if ($Prompt -like '*WLC host*') { return 'wlc.example' }
            if ($Prompt -like '*FortiGate host*') { return 'fw1.example, fw2.example' }
            if ($Prompt -like '*Router/switch*') { return 'switch.example' }
            if ($Prompt -like '*SNMP vault profile name*') { return 'SNMP.shared' }
            if ($Prompt -match 'Choice \[default: 1\]') { return '2' }
            return ''
        }
        $global:WizardFixtureAdmin = $true
        $global:WizardCredentials = @{}; $global:WizardSnmpCollections = @{}
        & (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -SkipTest -SkipSchedule -VaultScope CurrentUser -OutputPath $output | Out-Null
        foreach ($provider in @('CUCM', 'CiscoWLC', 'NetworkNeighbors')) {
            Assert-True ($global:WizardSnmpCollections[$provider].Version -eq 3 -and $global:WizardSnmpCollections[$provider].Profile -eq 'SNMP.shared') "Wizard lost the shared SNMPv3 profile for $provider."
        }
        Assert-True ($global:WizardCredentials['FortiGate.fw1.example'] -eq 'BearerToken') 'Wizard did not use the FortiGate setup vault name.'
    }
    Write-Output 'PASS: skipped wizard tests still collect SNMP and FortiGate credentials'

    $parityText = $wizardText.Replace('if (-not $isAdmin) {', 'if (-not $global:WizardFixtureVaultAdmin) {')
    [IO.File]::WriteAllText((Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1'), $parityText)
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Invoke-DiscoveryTask.ps1') -Destination $wizardDir
    $parityProviderStub = @'
[CmdletBinding()]
param($Target, $TenancyId, $TenantId, $SubscriptionFilter, $ApiPort, $AuthMethod, $Action, $OutputPath,
    [switch]$NonInteractive, [switch]$IncludeProtect, [switch]$UseSeparateProtectKey, $MaxDevicesPerSite,
    $Profile, [string[]]$Command, [string[]]$PolicyPack, $StorePath, $PinnedCertificateSha256, $Region,
    [switch]$UseWUGDevices, [int[]]$Ports, [int]$ConnectTimeoutMs, [int]$WarningDays, [int]$CriticalDays, [int]$AlertDays,
    [switch]$CollectCredentialsOnly, [string]$SnmpProfile, [int]$SnmpVersion, [string[]]$Protocols, [int]$SnmpPort,
    [switch]$UseSsh, [string]$SshCredentialName, [switch]$NoDeepWalk, [int]$WalkMaxResources,
    [int]$SshPort, [int]$TimeoutSeconds, [int]$DiskWarnPercent, [int]$DiskFailPercent,
    [int]$PatchWarnDays, [int]$PatchFailDays, [int[]]$AllowedPort,
    [switch]$IncludeCostAndQuota, [string[]]$QuotaLocation, [string]$CostReportPath, [hashtable]$UnitPrice,
    [string]$MetricsTimespan, [int]$MaxPerformanceMonitorsPerDevice,
    [string[]]$IgnorePattern, [switch]$UseGolden, [string]$FromWUGGroup)
$name = (Split-Path -Leaf $MyInvocation.MyCommand.Path) -replace '^Setup-|-Discovery\.ps1$', ''
$row = @{}
foreach ($entry in $PSBoundParameters.GetEnumerator()) { $row[$entry.Key] = $entry.Value }
if (-not $global:WizardRuns) { $global:WizardRuns=@{} }
$global:WizardRuns[$name] = $row
if ($name -eq 'OCI') {
    if ($env:WUG_WIZARD_OCI_FAIL -eq 'true') { Write-Error 'Fixture OCI discovery failure.' -ErrorAction Continue; return }
    if ($PSVersionTable.PSVersion.Major -lt 7 -or -not $NonInteractive) { throw 'OCI was not invoked in the required host.' }
    @{ Target=$TenancyId; Region=$Region; VaultScope=$env:WUG_VAULT_SCOPE; Version=$PSVersionTable.PSVersion.Major } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputPath 'wizard-oci-test.json')
}
'@
    foreach ($name in @('AWS','Azure','UniFi','GCP','LoadMaster','OCI','Proxmox','ConfigDrift','Certificates','NetworkNeighbors','Redfish','Linux')) {
        [IO.File]::WriteAllText((Join-Path $wizardDir "Setup-$name-Discovery.ps1"), $parityProviderStub)
    }
    foreach ($name in @('MSCluster', 'MSSQL', 'WindowsAttributes', 'WindowsDiskIO')) {
        Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery "Setup-$name-Discovery.ps1") -Destination $wizardDir
    }
    & {
        function Clear-Host {}
        function Start-Process {
            param($FilePath, $Verb, $ArgumentList, [switch]$Wait, [switch]$PassThru)
            if ($global:WizardElevationFailure) { return [pscustomobject]@{ ExitCode=1 } }
            $path = [regex]::Match([string]$ArgumentList, '-File "([^"]+)"').Groups[1].Value
            if ($global:WizardDifferentElevatedUser) {
                $content = [IO.File]::ReadAllText($path)
                $content = [regex]::Replace($content, "(?m)^\`$expectedUserSid = '[^']+'", "`$expectedUserSid = 'S-1-0-0'")
                [IO.File]::WriteAllText($path, $content)
            }
            & $path
            return [pscustomobject]@{ ExitCode=0 }
        }
        function Read-Host {
            param($Prompt)
            if ($Prompt -like '*Selection*') { return $global:WizardParitySelection }
            if ($Prompt -like '*Subscription ID*') { return 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' }
            if ($Prompt -like '*Local UniFi OS console*') { return 'unifi.example' }
            if ($Prompt -like '*GCP project ID*') { return 'project-a,project-b' }
            if ($Prompt -like '*LoadMaster host*') { return 'lb1.example,lb2.example' }
            if ($Prompt -like '*OCI tenancy OCID*') { return 'ocid1.tenancy.fixture' }
            if ($Prompt -like '*Proxmox host*') { return 'pve.example' }
            if ($Prompt -like '*Configuration source host*') {
                if ($global:WizardParityCase -eq 'drift-group') { return '@wug:Core; Edge, routers' }
                return 'router.example'
            }
            if ($Prompt -like '*Host(s) serving TLS*') { return '@wug' }
            if ($Prompt -like '*Certificate ports*') { return '443,9644' }
            if ($Prompt -like '*Certificate ConnectTimeoutMs*') { return '7000' }
            if ($Prompt -like '*Certificate WarningDays*') { return '80' }
            if ($Prompt -like '*Certificate CriticalDays*') { return '20' }
            if ($Prompt -like '*Certificate AlertDays*') { return '10' }
            if ($Prompt -like '*BMC address*') { return 'bmc.example' }
            if ($Prompt -like '*Router/switch address*') { return 'router.example' }
            if ($Prompt -like '*Neighbor protocols*') { return 'BGP,LLDP' }
            if ($Prompt -like '*Neighbor SNMP port*') { return '1161' }
            if ($Prompt -like '*Include SSH-assisted*') { return 'y' }
            if ($Prompt -like '*Neighbor SSH vault entry*') { return 'Cisco.Ssh' }
            if ($Prompt -like '*Skip the full Redfish walk*') { return 'y' }
            if ($Prompt -like '*Maximum Redfish walk resources*') { return '200' }
            if ($Prompt -like '*Linux host(s)*') { return 'linux.example' }
            if ($Prompt -like '*Linux GPU host(s)*') { return 'gpu.example' }
            if ($global:WizardParityCase -eq 'windows-options') {
                if ($Prompt -like '*cluster node*' -or $Prompt -like '*SQL Server Windows host*' -or
                    $Prompt -like '*Windows host*') { return 'windows.example' }
                if ($Prompt -like '*Include cluster performance*') { return 'y' }
                if ($Prompt -like '*Counter class wildcard*') { return '*CSV*' }
                if ($Prompt -like '*Maximum performance monitors per node*') { return '0' }
                if ($Prompt -like '*Disk type*') { return 'Physical' }
                if ($Prompt -like '*MSSQL ExcludeDatabase*') { return 'tempdb' }
                if ($Prompt -like '*MSSQL ExcludeInstance*') { return 'test' }
                if ($Prompt -like '*MSSQL IncludeCounter*') { return 'TransactionsPersec' }
                if ($Prompt -like '*MSSQL IncludeInstanceCounter*') { return 'PageLifeExpectancy' }
                if ($Prompt -like '*WindowsAttributes IncludeAttribute*') { return 'OSName' }
                if ($Prompt -like '*WindowsDiskIO IncludeCounter*') { return 'DiskReadsPersec' }
                if ($Prompt -like '*WindowsDiskIO ExcludeInstance*') { return '_Total' }
            }
            if ($Prompt -like '*Linux SSH vault entry*') { return 'Linux.Custom' }
            if ($Prompt -like '*Linux SshPort*') { return '2222' }
            if ($Prompt -like '*Linux TimeoutSeconds*') { return '120' }
            if ($Prompt -like '*Linux DiskWarnPercent*') { return '80' }
            if ($Prompt -like '*Linux DiskFailPercent*') { return '90' }
            if ($Prompt -like '*Linux PatchWarnDays*') { return '20' }
            if ($Prompt -like '*Linux PatchFailDays*') { return '60' }
            if ($Prompt -like '*Allowed listening ports*') { return '22,443' }
            if ($global:WizardParityCase -eq 'cloud-options') {
                if ($Prompt -like '*cost and quota reporting*') { return 'y' }
                if ($Prompt -like '*Cost report path*') { return $global:WizardParityStore }
                if ($Prompt -like '*DiskGBMonth unit price*') { return '0' }
                if ($Prompt -like '*PublicIPMonth unit price*') { return '3.5' }
                if ($Prompt -like '*Azure quota locations*') { return 'eastus,westus' }
                if ($Prompt -like '*Azure metrics timespan*') { return 'PT6H' }
                if ($Prompt -like '*Azure performance monitors per device*') { return '0' }
            }
            if ($Prompt -eq '  Choice [default: 1]') {
                $script:WizardAuthCount++
                if ($global:WizardParityCase -like 'special-reconcile*') { return '2' }
                if ($global:WizardParitySelection -eq '12') { return '1' }
                if ($global:WizardParitySelection -eq '18') { return '1' }
                return $(if ($script:WizardAuthCount -eq 1) { '2' } else { '1' })
            }
            if ($Prompt -like '*API port*') { return '' }
            if ($Prompt -like '*Proxmox certificate*') {
                if ($global:WizardParityCase -eq 'pin') {
                    if ($Prompt -like '*unpinned reporting*') { return '' }
                    return 'invalid'
                }
                return ('A' * 64)
            }
            if ($Prompt -like '*Include UniFi Protect*' -or $Prompt -like '*Use a separate UniFi*') { return 'y' }
            if ($Prompt -like '*UniFi maximum*') { return '250' }
            if ($Prompt -like '*ConfigDrift profile*') { return 'generic' }
            if ($Prompt -like '*ConfigDrift SSH vault entry*') { return 'ConfigDrift.Custom' }
            if ($Prompt -like '*ConfigDrift SSH port*') { return '2222' }
            if ($Prompt -like '*ConfigDrift SSH timeout*') { return '120' }
            if ($Prompt -like '*ConfigDrift ignore regex*') {
                $script:WizardRegexCount++
                if ($script:WizardRegexCount -eq 1) { return '^ignore[,;]this$' }
                return ''
            }
            if ($Prompt -like '*Use the golden baseline*') { return 'y' }
            if ($Prompt -like '*ConfigDrift collection command*') {
                $script:WizardCommandCount++
                if ($script:WizardCommandCount -eq 1) { return '' }
                if ($script:WizardCommandCount -eq 2) { return "printf 'first,second;third'" }
                if ($script:WizardCommandCount -eq 3) { return 'echo $HOME; echo "done"' }
                return ''
            }
            if ($Prompt -like '*ConfigDrift policy packs*') { return 'cisco-hardening,linux-ssh' }
            if ($Prompt -like '*ConfigDrift baseline store*') { return $global:WizardParityStore }
            if ($Prompt -like '*OCI region*') { return 'all' }
            if ($Prompt -like '*OCI schedule*') { return $(if ($global:WizardParityCase -eq 'oci-skip') { '3' } else { '1' }) }
            if ($Prompt -like '*Existing WUG*for lb1.example*') { return '101' }
            if ($Prompt -like '*Existing WUG*for lb2.example*') { return '102' }
            if ($Prompt -like '*Existing WUG*for Azure*') {
                $script:WizardIdCount++
                return $(if ($script:WizardIdCount -eq 1) { '0' } else { '166' })
            }
            if ($Prompt -like '*Existing WUG*for GCP*') { return '77' }
            if ($Prompt -like '*Existing WUG*for Proxmox*') { return '137' }
            if ($Prompt -like '*Confirm complete Azure*') { return $(if ($global:WizardParityCase -eq 'visibility') { 'n' } else { 'y' }) }
            if ($Prompt -like '*Allow UniFi API-key*') { return $(if ($global:WizardParityCase -eq 'key') { 'n' } else { 'y' }) }
            if ($Prompt -match 'Choice \[Y/N, default: Y\]') {
                $script:WizardPromptPhase++
                return $(if ($script:WizardPromptPhase -eq 1) { 'y' } else { 'n' })
            }
            if ($Prompt -match 'Choice \[Y/N, default: N\]') { return 'y' }
            if ($Prompt -match 'Discovery action \[1-6, default: 2\]') {
                if ($global:WizardParityCase -in @('special-azure', 'special-linux', 'special-nvidia', 'special-reconcile', 'special-reconcile-denied')) { return '6' }
                if ($global:WizardParityCase -in @('action-default', 'cloud-options', 'windows-options', 'drift-group') -or $global:WizardParityCase -like 'baseline-*') { return '' }
                if ($global:WizardParityCase -eq 'action-csv') { return '5' }
                if ($global:WizardParityCase -eq 'action-invalid') {
                    $script:WizardActionCount++
                    return $(if ($script:WizardActionCount -eq 1) { 'invalid' } else { '' })
                }
                return '3'
            }
            if ($Prompt -like '* action number (blank skips)*') {
                if ($global:WizardParityCase -like 'special-reconcile*') { return '3' }
                return '1'
            }
            if ($Prompt -like '*Approve recurring LoadMaster health reconciliation*') {
                return $(if ($global:WizardParityCase -eq 'special-reconcile') { 'y' } else { 'n' })
            }
            if ($Prompt -match 'Choice \[1-5, default: 2\]') {
                if ($global:WizardParityCase -like 'baseline-*') { return '5' }
                return '1'
            }
            if ($Prompt -match 'ConfigDrift baseline \[1\]') {
                return $(if ($global:WizardParityCase -eq 'baseline-update') { '2' } else { '3' })
            }
            if ($Prompt -like '*Approve this ConfigDrift baseline change*') {
                return $(if ($global:WizardParityCase -eq 'baseline-denied') { 'n' } else { 'y' })
            }
            return ''
        }
        $global:WizardStrictFixture=$true; $global:WizardFixtureVaultAdmin=$true
        foreach ($case in @('baseline-update', 'baseline-approve', 'baseline-denied')) {
            $global:WizardParityCase=$case; $global:WizardParitySelection='23'; $global:WizardFixtureAdmin=$true
            $global:WizardCredentials=@{}; $global:WizardRegistrations=@{}
            $script:WizardPromptPhase=1; $script:WizardCommandCount=0; $script:WizardRegexCount=0
            $null=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -SkipTest -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
            if ($case -eq 'baseline-denied') { Assert-True ($global:WizardRegistrations.Count -eq 0) 'Wizard registered an unapproved baseline change.' }
            elseif ($case -eq 'baseline-update') { Assert-True ($global:WizardRegistrations.ConfigDrift.ConfigDriftUpdateBaseline -and $global:WizardRegistrations.ConfigDrift.TriggerType -eq 'Once') 'Wizard lost one-time baseline update.' }
            else { Assert-True ($global:WizardRegistrations.ConfigDrift.ConfigDriftApproveBaseline -and $global:WizardRegistrations.ConfigDrift.TriggerType -eq 'Once') 'Wizard lost one-time baseline approval.' }
        }
        foreach ($case in @('special-azure', 'special-linux', 'special-nvidia', 'special-reconcile', 'special-reconcile-denied')) {
            foreach ($global:WizardFixtureAdmin in @($true, $false)) {
                $global:WizardParityCase=$case
                $global:WizardParitySelection=switch ($case) {
                    'special-azure' { '2' } 'special-linux' { '22' } 'special-nvidia' { '16' } default { '12' }
                }
                $global:WizardCredentials=@{}; $global:WizardRegistrations=@{}
                $script:WizardPromptPhase=1; $script:WizardAuthCount=0; $script:WizardIdCount=0
                $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -SkipTest -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
                if ($case -eq 'special-reconcile-denied') {
                    Assert-True ($global:WizardRegistrations.Count -eq 0) 'Wizard registered unapproved LoadMaster reconciliation.'
                }
                else {
                    $provider=switch ($case) { 'special-azure' { 'Azure' } 'special-linux' { 'Linux' } 'special-nvidia' { 'NvidiaSmi' } default { 'LoadMaster' } }
                    $expected=switch ($case) { 'special-azure' { 'MetricsDashboard' } 'special-reconcile' { 'ReconcileHealth' } default { 'Validate' } }
                    Assert-True ($global:WizardRegistrations[$provider].Action -eq $expected) "Wizard lost $case (admin=$global:WizardFixtureAdmin): $log"
                }
            }
        }
        foreach ($global:WizardFixtureAdmin in @($true, $false)) {
            $global:WizardParityCase='drift-group'; $global:WizardParitySelection='23'
            $global:WizardCredentials=@{}; $global:WizardRegistrations=@{}; $global:WizardRuns=@{}
            $script:WizardPromptPhase=0; $script:WizardCommandCount=0; $script:WizardRegexCount=0
            $null=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
            Assert-True ($global:WizardRegistrations.ConfigDrift.ConfigDriftFromWUGGroup -ceq 'Core; Edge, routers' -and
                $global:WizardRuns.ConfigDrift.FromWUGGroup -ceq 'Core; Edge, routers') "Wizard lost ConfigDrift group targeting (admin=$global:WizardFixtureAdmin)."
        }
        $global:WizardParityCase='windows-options'; $global:WizardParitySelection='13,14,25,26'
        $global:WizardFixtureAdmin=$true; $global:WizardCredentials=@{}; $global:WizardRegistrations=@{}; $script:WizardPromptPhase=1
        $null=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -SkipTest -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
        Assert-True ($global:WizardRegistrations.Count -eq 4 -and $global:WizardRegistrations.MSCluster.MSClusterIncludeClusterPerformanceCounters -and
            $global:WizardRegistrations.MSCluster.MSClusterCounterClass[0] -eq '*CSV*' -and
            $global:WizardRegistrations.MSCluster.MSClusterMaxPerfMonitorsPerNode -eq 0 -and
            $global:WizardRegistrations.MSSQL.MSSQLIncludeCounter[0] -eq 'TransactionsPersec' -and
            $global:WizardRegistrations.WindowsAttributes.WindowsAttributesIncludeAttribute[0] -eq 'OSName' -and
            $global:WizardRegistrations.WindowsDiskIO.WindowsDiskIODiskType -eq 'Physical') 'Wizard lost Windows tuning options.'
        $global:WizardParitySelection='2,9,10,12,17,18,23'
        $global:WizardParityCase=''; $global:WizardParityStore=Join-Path $fixture "wizard-baselines;comma,quote's"
        foreach ($global:WizardFixtureAdmin in @($true,$false)) {
            $global:WizardCredentials=@{}; $global:WizardRuns=@{}; $global:WizardRegistrations=@{}
            $script:WizardAuthCount=0; $script:WizardCommandCount=0; $script:WizardRegexCount=0; $script:WizardIdCount=0; $script:WizardPromptPhase=0
            $parityOutput=Join-Path $fixture "wizard-parity-$global:WizardFixtureAdmin"
            $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -VaultScope LocalMachine -OutputPath $parityOutput 6>&1 3>&1 | Out-String
            Assert-True ($global:WizardRegistrations.Count -eq 7) "Wizard lost provider registrations (admin=$global:WizardFixtureAdmin): $log"
            Assert-True ($global:WizardRegistrations.Azure.WUGRestCredentialId[0] -eq 166 -and
                $global:WizardRegistrations.Azure.AzureConfirmSubscriptionVisibility) 'Wizard lost Azure strict push requirements.'
            Assert-True ($global:WizardRegistrations.Proxmox.WUGRestCredentialId[0] -eq 137 -and
                $global:WizardRegistrations.Proxmox.ProxmoxPinnedCertificateSha256 -ceq ('A' * 64)) 'Wizard lost Proxmox strict push requirements.'
            Assert-True ($global:WizardRuns.Proxmox.PinnedCertificateSha256 -ceq ('A' * 64)) 'Wizard test lost the Proxmox pin.'
            Assert-True ($global:WizardRegistrations.GCP.WUGRestCredentialId[0] -eq 77 -and
                @($global:WizardRegistrations.GCP.Target).Count -eq 2) 'Wizard lost GCP projects or credential ID.'
            Assert-True (@($global:WizardRegistrations.LoadMaster.WUGRestCredentialId).Count -eq 2 -and
                $global:WizardRegistrations.LoadMaster.WUGRestCredentialId[0] -eq 101 -and
                $global:WizardRegistrations.LoadMaster.WUGRestCredentialId[1] -eq 102 -and
                $global:WizardCredentials.ContainsKey('LoadMaster.lb2.example.Credential')) 'Wizard lost per-appliance LoadMaster credentials.'
            Assert-True ($global:WizardRegistrations.UniFi.IncludeProtect -and $global:WizardRegistrations.UniFi.UseSeparateProtectKey -and
                $global:WizardRegistrations.UniFi.AllowApiKeyInMonitorLibrary -and $global:WizardRegistrations.UniFi.UniFiMaxDevicesPerSite -eq 250 -and
                $global:WizardRuns.UniFi.MaxDevicesPerSite -eq 250 -and $global:WizardCredentials.ContainsKey('UniFi.unifi.example.Protect.Token')) 'Wizard lost UniFi options or Protect vault resolution.'
            $drift=$global:WizardRegistrations.ConfigDrift
            Assert-True ($drift.ConfigDriftProfile -eq 'generic' -and @($drift.ConfigDriftCommand).Count -eq 2 -and
                $drift.ConfigDriftCommand[0] -ceq "printf 'first,second;third'" -and $drift.ConfigDriftCommand[1] -ceq 'echo $HOME; echo "done"' -and
                @($drift.ConfigDriftPolicyPack).Count -eq 2 -and $drift.ConfigDriftStorePath -ceq $global:WizardParityStore -and
                $global:WizardRuns.ConfigDrift.Command[0] -ceq $drift.ConfigDriftCommand[0] -and
                $drift.ConfigDriftSshCredentialName -eq 'ConfigDrift.Custom' -and $drift.ConfigDriftSshPort -eq 2222 -and
                $drift.ConfigDriftTimeoutSeconds -eq 120 -and $drift.ConfigDriftUseGolden -and
                $drift.ConfigDriftIgnorePattern[0] -ceq '^ignore[,;]this$' -and
                $global:WizardCredentials.ContainsKey('ConfigDrift.Custom')) 'Wizard lost ConfigDrift arguments through test or registration.'
            Assert-True ($log -match 'requires at least one collection command' -and $log -match 'Enter an integer between') 'Wizard did not reject missing commands or invalid credential IDs.'
            foreach ($row in $global:WizardRegistrations.Values) {
                Assert-True ($row.UseSystemVault -and $row.SkipVaultPopulate) 'Wizard lost LocalMachine vault flags in a registration path.'
            }
            $oci=Get-Content -LiteralPath (Join-Path $parityOutput 'wizard-oci-test.json') -Raw | ConvertFrom-Json
            Assert-True ($oci.Version -ge 7 -and $oci.VaultScope -eq 'LocalMachine' -and $oci.Region -eq 'all' -and
                $global:WizardRegistrations.OCI.UsePowerShellCore -and $global:WizardRegistrations.OCI.Action -eq 'Dashboard') 'Wizard did not use the OCI Core/reporting path.'
        }
        foreach ($case in @('visibility','pin','key','loadmaster-auth','oci-skip')) {
            $global:WizardParityCase=$case
            $global:WizardParitySelection=switch ($case) { 'visibility' { '2' }; 'pin' { '18' }; 'key' { '9' }; 'loadmaster-auth' { '12' }; 'oci-skip' { '17' } }
            $global:WizardFixtureAdmin=$true; $global:WizardCredentials=@{}; $global:WizardRegistrations=@{}
            $script:WizardAuthCount=0; $script:WizardIdCount=0; $script:WizardPromptPhase=1
            $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -SkipTest -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
            Assert-True ($global:WizardRegistrations.Count -eq 0) "Wizard registered an unapproved or invalid $case push."
            if ($case -eq 'loadmaster-auth') {
                Assert-True ($global:WizardCredentials.ContainsKey('LoadMaster.lb1.example.ApiKey') -and
                    -not $global:WizardCredentials.ContainsKey('LoadMaster.lb1.example.Token')) 'LoadMaster API-key setup used the wrong vault name.'
            }
        }
        foreach ($case in @('action-default', 'action-invalid', 'action-csv')) {
            $global:WizardParityCase=$case; $global:WizardParitySelection='10'
            $global:WizardFixtureAdmin=$true; $global:WizardCredentials=@{}; $global:WizardRegistrations=@{}
            $script:WizardActionCount=0; $script:WizardPromptPhase=1
            $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -SkipTest -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
            $expectedAction = if ($case -eq 'action-csv') { 'ExportCSV' } else { 'Dashboard' }
            Assert-True ($global:WizardRegistrations.GCP.Action -eq $expectedAction) "Wizard selected an unexpected action for $case."
            if ($case -eq 'action-invalid') {
                Assert-True ($log -match 'Select an action from 1 to 6') 'Wizard did not reject an invalid schedule action.'
            }
            foreach ($global:WizardFixtureAdmin in @($true, $false)) {
                $global:WizardParityCase='action-default'; $global:WizardParitySelection='21'
                $global:WizardCredentials=@{}; $global:WizardRegistrations=@{}; $global:WizardRuns=@{}
                $script:WizardPromptPhase=0
                $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
                $schedule=$global:WizardRegistrations.Certificates; $test=$global:WizardRuns.Certificates
                Assert-True ($schedule.CertificatesUseWUGDevices -and ($schedule.CertificatesPorts -join ',') -eq '443,9644' -and
                    $schedule.CertificatesWarningDays -eq 80 -and $schedule.CertificatesCriticalDays -eq 20 -and
                    $schedule.CertificatesAlertDays -eq 10 -and $schedule.CertificatesConnectTimeoutMs -eq 7000 -and
                    $test.UseWUGDevices -and ($test.Ports -join ',') -eq '443,9644') "Wizard lost certificate options (admin=$global:WizardFixtureAdmin)."
            }
            foreach ($global:WizardFixtureAdmin in @($true, $false)) {
                $global:WizardParityCase='action-default'; $global:WizardParitySelection='19,20'
                $global:WizardCredentials=@{}; $global:WizardRegistrations=@{}; $global:WizardRuns=@{}
                $script:WizardPromptPhase=0; $script:WizardAuthCount=0
                $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
                $neighbors=$global:WizardRegistrations.NetworkNeighbors; $redfish=$global:WizardRegistrations.Redfish
                Assert-True (($neighbors.NetworkNeighborsProtocols -join ',') -eq 'BGP,LLDP' -and
                    $neighbors.NetworkNeighborsSnmpPort -eq 1161 -and $neighbors.NetworkNeighborsUseSsh -and
                    $neighbors.NetworkNeighborsSshCredentialName -eq 'Cisco.Ssh' -and
                    $global:WizardRuns.NetworkNeighbors.SnmpPort -eq 1161 -and
                    $redfish.RedfishNoDeepWalk -and $redfish.RedfishWalkMaxResources -eq 200 -and
                    $global:WizardRuns.Redfish.NoDeepWalk) "Wizard lost network options (admin=$global:WizardFixtureAdmin)."
            }
            foreach ($global:WizardFixtureAdmin in @($true, $false)) {
                $global:WizardParityCase='action-default'; $global:WizardParitySelection='22'
                $global:WizardCredentials=@{}; $global:WizardRegistrations=@{}; $global:WizardRuns=@{}
                $script:WizardPromptPhase=0
                $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
                $linux=$global:WizardRegistrations.Linux; $test=$global:WizardRuns.Linux
                Assert-True ($linux.LinuxSshCredentialName -eq 'Linux.Custom' -and $linux.LinuxSshPort -eq 2222 -and
                    $linux.LinuxTimeoutSeconds -eq 120 -and $linux.LinuxDiskWarnPercent -eq 80 -and $linux.LinuxDiskFailPercent -eq 90 -and
                    $linux.LinuxPatchWarnDays -eq 20 -and $linux.LinuxPatchFailDays -eq 60 -and
                    ($linux.LinuxAllowedPort -join ',') -eq '22,443' -and $test.SshPort -eq 2222 -and
                    $global:WizardCredentials.ContainsKey('Linux.Custom')) "Wizard lost Linux options (admin=$global:WizardFixtureAdmin): registration=$($linux | Out-String) test=$($test | Out-String) log=$log"
            }
            foreach ($global:WizardFixtureAdmin in @($true, $false)) {
                $global:WizardParityCase='cloud-options'; $global:WizardParitySelection='1,2'
                $global:WizardCredentials=@{}; $global:WizardRegistrations=@{}; $global:WizardRuns=@{}
                $script:WizardPromptPhase=0
                $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
                $aws=$global:WizardRegistrations.AWS; $azure=$global:WizardRegistrations.Azure
                Assert-True ($aws.AWSIncludeCostAndQuota -and $aws.AWSCostReportPath -ceq $global:WizardParityStore -and
                    $azure.AzureIncludeCostAndQuota -and ($azure.AzureQuotaLocation -join ',') -eq 'eastus,westus' -and
                    $azure.AzureMetricsTimespan -eq 'PT6H' -and $azure.ContainsKey('AzureMaxPerformanceMonitorsPerDevice') -and
                    $azure.AzureMaxPerformanceMonitorsPerDevice -eq 0 -and $global:WizardRuns.Azure.MetricsTimespan -eq 'PT6H' -and
                    $aws.AWSUnitPrice.DiskGBMonth -eq 0 -and $aws.AWSUnitPrice.PublicIPMonth -eq 3.5 -and
                    $azure.AzureUnitPrice.PublicIPMonth -eq 3.5 -and $global:WizardRuns.Azure.UnitPrice.DiskGBMonth -eq 0) "Wizard lost cloud options (admin=$global:WizardFixtureAdmin): $log"
            }
        }
        $global:WizardParitySelection='10'; $global:WizardParityCase=''; $global:WizardFixtureAdmin=$false
        $global:WizardElevationFailure=$true; $global:WizardCredentials=@{}; $global:WizardRegistrations=@{}
        $script:WizardPromptPhase=1
        try {
            $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -SkipTest -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
            Assert-True ($log -match 'Elevated task registration failed' -and $log -notmatch 'Elevated registration complete') 'Wizard reported a failed elevated process as success.'
        }
        finally { Remove-Variable WizardElevationFailure -Scope Global }
        $global:WizardFixtureAdmin=$true; $global:WizardRegistrationFailure=$true
        $script:WizardPromptPhase=1
        try {
            $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -SkipTest -VaultScope CurrentUser -OutputPath $output 6>&1 2>&1 | Out-String
            Assert-True ($log -match 'GCP - failed to register task' -and $log -notmatch 'GCP - task registered' -and
                $global:WizardRegistrations.Count -eq 0) 'Wizard swallowed a non-terminating direct registration error.'
        }
        finally { Remove-Variable WizardRegistrationFailure -Scope Global }
        $global:WizardParityCase='action-default'; $global:WizardFixtureAdmin=$false
        $global:WizardRegistrations=@{}; $script:WizardPromptPhase=1
        $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -SkipTest -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
        Assert-True ($global:WizardRegistrations.GCP.Action -eq 'Dashboard' -and $log -match 'Elevated registration complete') 'Wizard failed same-account CurrentUser elevated registration.'
        $global:WizardFixtureAdmin=$false; $global:WizardDifferentElevatedUser=$true
        $global:WizardRegistrations=@{}; $script:WizardPromptPhase=1
        try {
            $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -SkipTest -VaultScope CurrentUser -OutputPath $output 6>&1 3>&1 | Out-String
            Assert-True ($global:WizardRegistrations.Count -eq 0 -and $log -match 'different user' -and
                $log -notmatch 'Elevated registration complete') 'Wizard registered a CurrentUser vault task under another account.'
        }
        finally { Remove-Variable WizardDifferentElevatedUser -Scope Global }
        $oldOciFailure=$env:WUG_WIZARD_OCI_FAIL
        try {
            $env:WUG_WIZARD_OCI_FAIL='true'; $global:WizardParitySelection='17'; $script:WizardPromptPhase=0
            $log=& (Join-Path $wizardDir 'Start-WUGDiscoverySetup.ps1') -SkipWUG -SkipSchedule -VaultScope CurrentUser -OutputPath $output 6>&1 | Out-String
            Assert-True ($log -match 'OCI - test FAILED' -and $log -notmatch 'OCI - test passed') 'Wizard swallowed an OCI Core test failure.'
        }
        finally { $env:WUG_WIZARD_OCI_FAIL=$oldOciFailure }
        Remove-Variable WizardStrictFixture,WizardFixtureVaultAdmin,WizardParitySelection,WizardParityCase,WizardParityStore -Scope Global
    }
    Write-Output 'PASS: wizard strict push options, advanced settings, Core host, vault scope and rejection paths'

    $driftCommands = @("printf 'first,second;third'", 'echo $HOME; echo "done"')
    $driftStore = Join-Path $fixture "baselines;name,with'quote"
    foreach ($mode in @('Provider', 'Runner')) {
        foreach ($method in @('wrapper', 'encoded', 'runnow')) {
            $driftOutput = Join-Path $fixture "drift-$mode-$method"
            $expectedCommands = $driftCommands
            $arguments = @{
                Mode = $mode; OutputPath = $driftOutput; ConfigDriftProfile = 'generic'
                ConfigDriftCommand = $expectedCommands; ConfigDriftPolicyPack = @('linux-ssh')
                ConfigDriftStorePath = $driftStore; ConfigDriftSshCredentialName = 'ConfigDrift.Custom'
                ConfigDriftSshPort = 2222; ConfigDriftTimeoutSeconds = 120
                ConfigDriftIgnorePattern = @('^ignore[,;]this$'); ConfigDriftUseGolden = $true
            }
            if ($mode -eq 'Provider') { $arguments.Provider = 'ConfigDrift'; $arguments.Target = @('router'); $arguments.Action = 'Dashboard' }
            else { $arguments.RunnerProviders = @('ConfigDrift'); $arguments.ConfigDriftTarget = @('router') }
            if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
            if ($method -eq 'runnow') { $arguments.RunNow = $true }
            & $fixtureScheduler @arguments
            if ($method -ne 'runnow') {
                $stdout = Join-Path $fixture "drift-$mode-$method-stdout.txt"
                $stderr = Join-Path $fixture "drift-$mode-$method-stderr.txt"
                $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                if ($process.ExitCode -ne 0) { throw "ConfigDrift $mode $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
            }
            $files = @(Get-ChildItem -LiteralPath $driftOutput -Filter 'config-options.clixml' -File -Recurse)
            Assert-True ($files.Count -eq 1) "ConfigDrift $mode $method did not invoke the setup."
            $options = Import-Clixml -LiteralPath $files[0].FullName
            Assert-True ($options.Profile -eq 'generic' -and $options.StorePath -ceq $driftStore -and
                $options.PolicyPack.Count -eq 1 -and $options.PolicyPack[0] -eq 'linux-ssh' -and
                $options.Command.Count -eq $expectedCommands.Count -and
                ($options.Command -join "`0") -ceq ($expectedCommands -join "`0") -and
                $options.SshCredentialName -eq 'ConfigDrift.Custom' -and $options.SshPort -eq 2222 -and
                $options.TimeoutSeconds -eq 120 -and $options.UseGolden -and
                $options.IgnorePattern.Count -eq 1 -and $options.IgnorePattern[0] -ceq '^ignore[,;]this$') "ConfigDrift $mode $method changed or omitted options: $($options | ConvertTo-Json -Compress)."
        }
    }
    $blocked = $false
    try { & $fixtureScheduler -Mode Runner -RunnerProviders ConfigDrift -ConfigDriftTarget 'router' -ConfigDriftProfile generic -OutputPath $output }
    catch { $blocked = $_.Exception.Message -like '*requires -ConfigDriftCommand*' }
    Assert-True $blocked 'Scheduler accepted a ConfigDrift generic profile without a command.'
    $blocked = $false
    try { & $fixtureScheduler -Mode Provider -Provider ConfigDrift -Target 'router' -ConfigDriftIgnorePattern '[' -OutputPath $output }
    catch { $blocked = $_.Exception.Message -match 'Invalid ConfigDrift ignore regex' }
    Assert-True $blocked 'Scheduler accepted an invalid ConfigDrift ignore regex.'
    Write-Output 'PASS: ConfigDrift scheduler and runner options'

    foreach ($mode in @('Provider', 'Runner')) {
        foreach ($method in @('wrapper', 'encoded', 'runnow')) {
            $groupOutput = Join-Path $fixture "drift-group-$mode-$method"
            $arguments = @{ Mode=$mode; OutputPath=$groupOutput; ConfigDriftFromWUGGroup="Core; Edge, router's"; WUGServer='wug.example' }
            if ($mode -eq 'Provider') { $arguments.Provider='ConfigDrift' }
            else { $arguments.RunnerProviders=@('ConfigDrift') }
            if ($method -eq 'encoded') { $arguments.UseEncodedCommand=$true }
            if ($method -eq 'runnow') { $arguments.RunNow=$true }
            & $fixtureScheduler @arguments
            if ($method -ne 'runnow') {
                $stdout=Join-Path $fixture "drift-group-$mode-$method-out.txt"
                $stderr=Join-Path $fixture "drift-group-$mode-$method-err.txt"
                $process=Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                if ($process.ExitCode -ne 0) { throw "ConfigDrift group $mode $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
            }
            $files=@(Get-ChildItem -LiteralPath $groupOutput -Filter 'config-options.clixml' -File -Recurse)
            Assert-True ($files.Count -eq 1) "ConfigDrift group $mode $method did not invoke setup."
            $options=Import-Clixml -LiteralPath $files[0].FullName
            Assert-True ($options.FromWUGGroup -ceq "Core; Edge, router's" -and $options.WUGServer -eq 'wug.example' -and
                -not $options.TargetBound) "ConfigDrift group $mode $method lost targeting or server."
        }
    }
    $blocked=$false
    try { & $fixtureScheduler -Mode Provider -Provider ConfigDrift -Target router -ConfigDriftFromWUGGroup group -OutputPath $output }
    catch { $blocked=$true }
    Assert-True $blocked 'Scheduler accepted both ConfigDrift targets and a WUG group.'
    Write-Output 'PASS: ConfigDrift WUG-group targeting'

    foreach ($mode in @('Provider', 'Runner')) {
        foreach ($method in @('wrapper', 'encoded')) {
            foreach ($kind in @('Update', 'Approve')) {
                $baselineOutput=Join-Path $fixture "baseline-$mode-$method-$kind"
                $arguments=@{ Mode=$mode; OutputPath=$baselineOutput; TriggerType='Once' }
                $arguments["ConfigDrift${kind}Baseline"]=$true
                if ($mode -eq 'Provider') { $arguments.Provider='ConfigDrift'; $arguments.Target=@('router') }
                else { $arguments.RunnerProviders=@('ConfigDrift'); $arguments.ConfigDriftTarget=@('router') }
                if ($method -eq 'encoded') { $arguments.UseEncodedCommand=$true }
                if ($method -eq 'runnow') { $arguments.RunNow=$true }
                & $fixtureScheduler @arguments
                if ($method -ne 'runnow') {
                    $stdout=Join-Path $fixture "baseline-$mode-$method-$kind-out.txt"
                    $stderr=Join-Path $fixture "baseline-$mode-$method-$kind-err.txt"
                    $process=Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                    if ($process.ExitCode -ne 0) { throw "ConfigDrift baseline $mode $method $kind failed: $(Get-Content -LiteralPath $stderr -Raw)" }
                }
                $files=@(Get-ChildItem -LiteralPath $baselineOutput -Filter 'config-options.clixml' -File -Recurse)
                Assert-True ($files.Count -eq 1) "ConfigDrift baseline $mode $method $kind did not invoke setup."
                $options=Import-Clixml -LiteralPath $files[0].FullName
                Assert-True ($options."${kind}Baseline" -and -not $options."$(if ($kind -eq 'Update') { 'Approve' } else { 'Update' })Baseline") "ConfigDrift baseline $mode $method $kind lost its explicit action."
            }
        }
    }
    $blocked=$false
    try { & $fixtureScheduler -Mode Provider -Provider ConfigDrift -Target router -ConfigDriftUpdateBaseline -TriggerType Hourly -OutputPath $output }
    catch { $blocked=$true }
    Assert-True $blocked 'Scheduler accepted a recurring ConfigDrift baseline update.'
    $blocked=$false
    try { & $fixtureScheduler -Mode Provider -Provider ConfigDrift -Target router -ConfigDriftApproveBaseline -TriggerType Once -RunNow -OutputPath $output }
    catch { $blocked=$true }
    Assert-True $blocked 'Scheduler accepted RunNow for a baseline change that would run again on its trigger.'
    Write-Output 'PASS: explicitly approved one-time ConfigDrift baseline actions'

    $loadMasterActionStub = $stub.Replace('[string[]]$Target,', '[string[]]$Target,[string]$AuthMethod,[int[]]$WUGRestCredentialId,')
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-LoadMaster-Discovery.ps1'), $loadMasterActionStub)
    foreach ($case in @(
        @('Azure', 'MetricsDashboard'), @('Azure', 'TestCredential'), @('CiscoWLC', 'ExportToWUG'), @('Linux', 'Validate'), @('NvidiaSmi', 'Validate'),
        @('LoadMaster', 'PlanWUGDevices'), @('LoadMaster', 'MatchWUGDevices'), @('LoadMaster', 'ReconcileHealth'))) {
        foreach ($method in @('wrapper', 'encoded', 'runnow')) {
            $provider=$case[0]; $action=$case[1]
            $actionOutput=Join-Path $fixture "special-$provider-$action-$method"
            $arguments=@{ Mode='Provider'; Provider=$provider; Target=@('host.example'); Action=$action; OutputPath=$actionOutput }
            if ($action -eq 'ReconcileHealth') { $arguments.AuthMethod='Password'; $arguments.WUGRestCredentialId=@(101) }
            if ($action -eq 'TestCredential') {
                $arguments.Target = @('11111111-1111-1111-1111-111111111111')
                $arguments.ApproveTemporaryCredentialTest = $true
            }
            if ($action -eq 'ExportToWUG') { $arguments.ApproveWLCExport = $true }
            if ($method -eq 'encoded') { $arguments.UseEncodedCommand=$true }
            if ($method -eq 'runnow') { $arguments.RunNow=$true }
            & $fixtureScheduler @arguments
            if ($method -ne 'runnow') {
                $stdout=Join-Path $fixture "special-$provider-$action-$method-out.txt"
                $stderr=Join-Path $fixture "special-$provider-$action-$method-err.txt"
                $process=Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                if ($process.ExitCode -ne 0) { throw "$provider $action $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
            }
            $files=@(Get-ChildItem -LiteralPath $actionOutput -Filter 'action.txt' -File -Recurse)
            Assert-True ($files.Count -eq 1 -and (Get-Content -LiteralPath $files[0].FullName -Raw).Trim() -eq $action) "$provider $action $method lost the action."
        }
    }
    $blocked=$false
    try { & $fixtureScheduler -Mode Provider -Provider AWS -Target all -Action Validate -OutputPath $output }
    catch { $blocked=$true }
    Assert-True $blocked 'Scheduler accepted a provider-specific action for the wrong provider.'
    $blocked=$false
    try { & $fixtureScheduler -Mode Provider -Provider Azure -Target '11111111-1111-1111-1111-111111111111' -Action TestCredential -OutputPath $output }
    catch { $blocked=$true }
    Assert-True $blocked 'Scheduler accepted an unapproved recurring credential test.'
    $blocked=$false
    try { & $fixtureScheduler -Mode Provider -Provider CiscoWLC -Target 'wlc.example' -Action ExportToWUG -OutputPath $output }
    catch { $blocked=$true }
    Assert-True $blocked 'Scheduler accepted an unapproved recurring WLC export.'
    $blocked=$false
    try { & $fixtureScheduler -Mode Provider -Provider CiscoWLC -Target 'wlc-a','wlc-b' -Action ExportToWUG -ApproveWLCExport -OutputPath $output }
    catch { $blocked=$true }
    Assert-True $blocked 'Scheduler accepted a multi-controller export without separate schedules.'
    Write-Output 'PASS: provider-specific actions through scheduler paths'

    foreach ($provider in @('MSCluster', 'MSSQL', 'WindowsAttributes', 'WindowsDiskIO')) {
        foreach ($mode in @('Provider', 'Runner')) {
            foreach ($method in @('wrapper', 'encoded', 'runnow')) {
                $windowsOptionsOutput = Join-Path $fixture "windows-options-$provider-$mode-$method"
                $arguments = @{ Mode = $mode; OutputPath = $windowsOptionsOutput }
                if ($mode -eq 'Provider') { $arguments.Provider = $provider; $arguments.Target = @('win1') }
                else { $arguments.RunnerProviders = @($provider); $arguments["${provider}Target"] = @('win1') }
                switch ($provider) {
                    'MSCluster' { $arguments.MSClusterCounterClass = @('*CSV*'); $arguments.MSClusterMaxPerfMonitorsPerNode = 0; $arguments.MSClusterIncludeClusterPerformanceCounters = $true }
                    'MSSQL' { $arguments.MSSQLExcludeDatabase = @('db,one'); $arguments.MSSQLExcludeInstance = @('inst;one'); $arguments.MSSQLIncludeCounter = @('TransactionsPersec'); $arguments.MSSQLIncludeInstanceCounter = @('PageLifeExpectancy') }
                    'WindowsAttributes' { $arguments.WindowsAttributesIncludeAttribute = @('OSName') }
                    'WindowsDiskIO' { $arguments.WindowsDiskIODiskType = 'Physical'; $arguments.WindowsDiskIOIncludeCounter = @('DiskReadsPersec'); $arguments.WindowsDiskIOExcludeInstance = @('_Total') }
                }
                if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
                if ($method -eq 'runnow') { $arguments.RunNow = $true }
                & $fixtureScheduler @arguments
                if ($method -ne 'runnow') {
                    $stdout = Join-Path $fixture "windows-options-$provider-$mode-$method-stdout.txt"
                    $stderr = Join-Path $fixture "windows-options-$provider-$mode-$method-stderr.txt"
                    $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                    if ($process.ExitCode -ne 0) { throw "$provider $mode $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
                }
                $files = @(Get-ChildItem -LiteralPath $windowsOptionsOutput -Filter 'windows-options.clixml' -File -Recurse)
                Assert-True ($files.Count -eq 1) "$provider $mode $method did not invoke the setup."
                $options = Import-Clixml -LiteralPath $files[0].FullName
                $valid = switch ($provider) {
                    'MSCluster' { $options.CounterClass.Count -eq 1 -and $options.CounterClass[0] -eq '*CSV*' -and $options.MaxBound -and $options.MaxPerfMonitorsPerNode -eq 0 -and $options.IncludeClusterPerformanceCounters }
                    'MSSQL' { $options.ExcludeDatabase.Count -eq 1 -and $options.ExcludeDatabase[0] -ceq 'db,one' -and $options.ExcludeInstance[0] -ceq 'inst;one' -and $options.IncludeCounter[0] -eq 'TransactionsPersec' -and $options.IncludeInstanceCounter[0] -eq 'PageLifeExpectancy' }
                    'WindowsAttributes' { $options.IncludeAttribute.Count -eq 1 -and $options.IncludeAttribute[0] -eq 'OSName' }
                    'WindowsDiskIO' { $options.DiskType -eq 'Physical' -and $options.IncludeCounter[0] -eq 'DiskReadsPersec' -and $options.ExcludeInstance[0] -eq '_Total' }
                }
                Assert-True $valid "$provider $mode $method changed or omitted tuning options: $($options | ConvertTo-Json -Compress)."
            }
        }
    }
    Write-Output 'PASS: Windows provider tuning through all scheduler paths'

    foreach ($method in @('wrapper', 'encoded', 'runnow')) {
        $awsRegionOutput = Join-Path $fixture "aws-regions-$method"
        $arguments = @{
            Mode = 'Runner'; RunnerProviders = @('AWS')
            AWSRegion = @('us-east-1', 'eu-west-1'); OutputPath = $awsRegionOutput
        }
        if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
        if ($method -eq 'runnow') { $arguments.RunNow = $true }
        & $fixtureScheduler @arguments
        if ($method -ne 'runnow') {
            $stdout = Join-Path $fixture "aws-regions-$method-stdout.txt"
            $stderr = Join-Path $fixture "aws-regions-$method-stderr.txt"
            $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
            if ($process.ExitCode -ne 0) { throw "AWS $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
        }
        $results = @(Get-ChildItem -LiteralPath $awsRegionOutput -Filter 'result.html' -File -Recurse)
        Assert-True ($results.Count -eq 1 -and (Get-Content -LiteralPath $results[0].FullName -Raw).Trim() -eq 'us-east-1,eu-west-1') "AWS regions were lost in $method."
    }
    $safeDefaultOutput = Join-Path $fixture 'provider-safe-default'
    & $fixtureScheduler -Mode Provider -Provider F5 -Target 'fixture' -OutputPath $safeDefaultOutput -RunNow
    Assert-True (@(Get-ChildItem -LiteralPath $safeDefaultOutput -Filter 'result.html' -File -Recurse).Count -eq 1 -and
        @(Get-ChildItem -LiteralPath $safeDefaultOutput -Filter 'push.txt' -File -Recurse).Count -eq 0) 'Provider scheduler defaulted to a WUG push.'
    Write-Output 'PASS: AWS runner regions and provider scheduling safety'

    foreach ($provider in @('AWS', 'Azure')) {
        foreach ($mode in @('Provider', 'Runner')) {
            foreach ($method in @('wrapper', 'encoded', 'runnow')) {
                $cloudOutput = Join-Path $fixture "cloud-options-$provider-$mode-$method"
                $reportPath = Join-Path $fixture "cost;report,$provider.html"
                $arguments = @{ Mode = $mode; OutputPath = $cloudOutput }
                if ($mode -eq 'Provider') { $arguments.Provider = $provider; $arguments.Target = @('target'); $arguments.Action = 'Dashboard' }
                else {
                    $arguments.RunnerProviders = @($provider)
                    if ($provider -eq 'Azure') { $arguments.AzureTarget = 'target' }
                    else { $arguments.AWSRegion = @('us-east-1') }
                }
                $arguments["${provider}IncludeCostAndQuota"] = $true
                $arguments["${provider}CostReportPath"] = $reportPath
                $arguments["${provider}UnitPrice"] = @{ DiskGBMonth = 0; PublicIPMonth = 3.5 }
                if ($provider -eq 'Azure') {
                    $arguments.AzureQuotaLocation = @('eastus', 'westus')
                    $arguments.AzureMetricsTimespan = 'PT6H'
                    $arguments.AzureMaxPerformanceMonitorsPerDevice = 0
                }
                if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
                if ($method -eq 'runnow') { $arguments.RunNow = $true }
                & $fixtureScheduler @arguments
                if ($method -ne 'runnow') {
                    $stdout = Join-Path $fixture "cloud-options-$provider-$mode-$method-out.txt"
                    $stderr = Join-Path $fixture "cloud-options-$provider-$mode-$method-err.txt"
                    $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                    if ($process.ExitCode -ne 0) { throw "$provider $mode $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
                }
                $optionsFile = @(Get-ChildItem -LiteralPath $cloudOutput -Filter 'cloud-options.clixml' -File -Recurse)
                Assert-True ($optionsFile.Count -eq 1) "$provider $mode $method did not invoke the setup."
                $options = Import-Clixml -LiteralPath $optionsFile[0].FullName
                Assert-True ($options.IncludeCostAndQuota -and $options.CostReportPath -ceq $reportPath) "$provider $mode $method lost cost options."
                Assert-True ($options.UnitPrice.Count -eq 2 -and $options.UnitPrice.DiskGBMonth -eq 0 -and
                    $options.UnitPrice.PublicIPMonth -eq 3.5) "$provider $mode $method lost unit prices."
                if ($provider -eq 'Azure') {
                    Assert-True (($options.QuotaLocation -join ',') -eq 'eastus,westus' -and $options.MetricsTimespan -eq 'PT6H' -and
                        $options.MaxPerformanceBound -and $options.MaxPerformanceMonitorsPerDevice -eq 0) "Azure $mode $method lost metrics or quota options."
                }
            }
        }
    }
    $blocked = $false
    try { & $fixtureScheduler -Mode Provider -Provider Azure -Target '11111111-2222-3333-4444-555555555555' `
        -AzureSubscriptionFilter 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' -WUGRestCredentialId 101 `
        -AzureConfirmSubscriptionVisibility -AzureIncludeCostAndQuota -Action PushToWUG -OutputPath $output }
    catch { $blocked = $_.Exception.Message -like '*cost reporting requires a dashboard*' }
    Assert-True $blocked 'Azure scheduler accepted cost reporting with a push-only action.'
    $blocked = $false
    try { & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunAWS $true -AWSCostReportPath 'cost.html' -OutputPath $output }
    catch { $blocked = $_.Exception.Message -like '*requires -AWSIncludeCostAndQuota*' }
    Assert-True $blocked 'AWS runner accepted a cost report path without enabling cost reporting.'
    foreach ($invalidPrice in @(@{ DiskGBMonth = -1 }, @{ Unknown = 1 }, @{ PublicIPMonth = 'NaN' })) {
        $blocked = $false
        try { & $fixtureScheduler -Mode Provider -Provider AWS -Target 'all' -AWSIncludeCostAndQuota -AWSUnitPrice $invalidPrice -OutputPath $output }
        catch { $blocked = $true }
        Assert-True $blocked 'Scheduler accepted invalid cloud unit prices.'
    }
    Write-Output 'PASS: AWS and Azure cost, quota and metrics forwarding'

    foreach ($mode in @('Provider', 'Runner')) {
        foreach ($method in @('wrapper', 'encoded', 'runnow')) {
            $certificateOutput = Join-Path $fixture "certificate-$mode-$method"
            $arguments = @{
                Mode = $mode; OutputPath = $certificateOutput; CertificatesUseWUGDevices = $true
                CertificatesPorts = @(443, 9644); CertificatesConnectTimeoutMs = 7000
                CertificatesWarningDays = 80; CertificatesCriticalDays = 20; CertificatesAlertDays = 10
            }
            if ($mode -eq 'Provider') { $arguments.Provider = 'Certificates'; $arguments.Action = 'Dashboard' }
            else { $arguments.RunnerProviders = @('Certificates') }
            if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
            if ($method -eq 'runnow') { $arguments.RunNow = $true }
            & $fixtureScheduler @arguments
            if ($method -ne 'runnow') {
                $stdout = Join-Path $fixture "certificate-$mode-$method-stdout.txt"
                $stderr = Join-Path $fixture "certificate-$mode-$method-stderr.txt"
                $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                if ($process.ExitCode -ne 0) { throw "Certificate $mode $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
            }
            $optionsFile = @(Get-ChildItem -LiteralPath $certificateOutput -Filter 'certificate-options.clixml' -File -Recurse)
            Assert-True ($optionsFile.Count -eq 1) "Certificate $mode $method did not invoke the setup."
            $options = Import-Clixml -LiteralPath $optionsFile[0].FullName
            Assert-True ($options.UseWUGDevices -and ($options.Ports -join ',') -eq '443,9644' -and
                $options.ConnectTimeoutMs -eq 7000 -and $options.WarningDays -eq 80 -and
                $options.CriticalDays -eq 20 -and $options.AlertDays -eq 10) "Certificate $mode $method lost options."
        }
    }
    $blocked = $false
    try { & $fixtureScheduler -Mode Provider -Provider Certificates -Target 'example' -CertificatesUseWUGDevices -OutputPath $output }
    catch { $blocked = $_.Exception.Message -like '*either explicit certificate targets*' }
    Assert-True $blocked 'Scheduler accepted both certificate target sources.'
    Write-Output 'PASS: certificate options across provider and runner scheduling'

    foreach ($provider in @('NetworkNeighbors', 'Redfish', 'Linux')) {
        foreach ($mode in @('Provider', 'Runner')) {
            foreach ($method in @('wrapper', 'encoded', 'runnow')) {
                $networkOutput = Join-Path $fixture "network-$provider-$mode-$method"
                $arguments = @{ Mode = $mode; OutputPath = $networkOutput }
                if ($mode -eq 'Provider') { $arguments.Provider = $provider; $arguments.Target = @('target'); $arguments.Action = 'Dashboard' }
                else { $arguments.RunnerProviders = @($provider); $arguments["${provider}Target"] = @('target') }
                if ($provider -eq 'NetworkNeighbors') {
                    $arguments.NetworkNeighborsProtocols = @('BGP', 'LLDP')
                    $arguments.NetworkNeighborsSnmpPort = 1161
                    $arguments.NetworkNeighborsUseSsh = $true
                    $arguments.NetworkNeighborsSshCredentialName = 'Cisco.Ssh'
                }
                elseif ($provider -eq 'Redfish') { $arguments.RedfishNoDeepWalk = $true; $arguments.RedfishWalkMaxResources = 200 }
                else {
                    $arguments.LinuxSshCredentialName = 'Linux.Custom'
                    $arguments.LinuxSshPort = 2222; $arguments.LinuxTimeoutSeconds = 120
                    $arguments.LinuxDiskWarnPercent = 80; $arguments.LinuxDiskFailPercent = 90
                    $arguments.LinuxPatchWarnDays = 20; $arguments.LinuxPatchFailDays = 60
                    $arguments.LinuxAllowedPort = @(22, 443)
                }
                if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
                if ($method -eq 'runnow') { $arguments.RunNow = $true }
                & $fixtureScheduler @arguments
                if ($method -ne 'runnow') {
                    $stdout = Join-Path $fixture "network-$provider-$mode-$method-out.txt"
                    $stderr = Join-Path $fixture "network-$provider-$mode-$method-err.txt"
                    $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                    if ($process.ExitCode -ne 0) { throw "$provider $mode $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
                }
                $optionsFile = @(Get-ChildItem -LiteralPath $networkOutput -Filter 'network-options.clixml' -File -Recurse)
                Assert-True ($optionsFile.Count -eq 1) "$provider $mode $method did not invoke the setup."
                $options = Import-Clixml -LiteralPath $optionsFile[0].FullName
                if ($provider -eq 'NetworkNeighbors') {
                    Assert-True (($options.Protocols -join ',') -eq 'BGP,LLDP' -and $options.SnmpPort -eq 1161 -and
                        $options.UseSsh -and $options.SshCredentialName -eq 'Cisco.Ssh') "$provider $mode $method lost options."
                }
                elseif ($provider -eq 'Redfish') { Assert-True ($options.NoDeepWalk -and $options.WalkMaxResources -eq 200) "$provider $mode $method lost options." }
                else {
                    Assert-True ($options.SshCredentialName -eq 'Linux.Custom' -and $options.SshPort -eq 2222 -and
                        $options.TimeoutSeconds -eq 120 -and $options.DiskWarnPercent -eq 80 -and $options.DiskFailPercent -eq 90 -and
                        $options.PatchWarnDays -eq 20 -and $options.PatchFailDays -eq 60 -and
                        ($options.AllowedPort -join ',') -eq '22,443') "$provider $mode $method lost options."
                }
            }
        }
    }
    Write-Output 'PASS: neighbor, Redfish and Linux options across provider and runner scheduling'

    foreach ($skip in @($false, $true)) {
        $hypervisorOutput = Join-Path $fixture "hypervisor-report-$skip"
        & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunHyperV $true -RunNutanix $true -RunVMware $true `
            -HyperVTarget 'hyperv.example' -NutanixTarget 'nx.example' -VMwareTarget 'vcenter.example' `
            -OutputPath $hypervisorOutput -NonInteractive -SkipDashboard:$skip
        $hypervisorMaster = @(Get-ChildItem -LiteralPath $hypervisorOutput -Filter 'MasterPlan-*.json' -File)
        Assert-True ($hypervisorMaster.Count -eq 1) 'Hypervisor reporting omitted the master plan.'
        $hypervisorRows = @(foreach ($row in (Get-Content -LiteralPath $hypervisorMaster[0].FullName -Raw | ConvertFrom-Json)) { $row })
        Assert-True ($hypervisorRows.Count -eq 3 -and @($hypervisorRows | Where-Object { $_.Provider -in @('HyperV', 'Nutanix', 'VMware') }).Count -eq 3) 'Hypervisor reporting omitted native plans.'
        $extension = if ($skip) { 'result.json' } else { 'result.html' }
        Assert-True (@(Get-ChildItem -LiteralPath $hypervisorOutput -Filter $extension -File -Recurse).Count -eq 3) "Hypervisor reporting did not request $extension."
    }
    foreach ($skip in @($false, $true)) {
        $cloudOutput = Join-Path $fixture "aws-bigleaf-report-$skip"
        $cloudLog = & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunAWS $true -RunBigleaf $true `
            -OutputPath $cloudOutput -NonInteractive -SkipDashboard:$skip 6>&1 | Out-String
        $cloudMaster = @(Get-ChildItem -LiteralPath $cloudOutput -Filter 'MasterPlan-*.json' -File)
        Assert-True ($cloudMaster.Count -eq 1) 'AWS and Bigleaf reporting omitted the master plan.'
        $cloudRows = @(foreach ($row in (Get-Content -LiteralPath $cloudMaster[0].FullName -Raw | ConvertFrom-Json)) { $row })
        Assert-True ($cloudRows.Count -eq 2 -and @($cloudRows | Where-Object { $_.Provider -in @('AWS', 'Bigleaf') }).Count -eq 2) 'AWS or Bigleaf reporting omitted its native plan.'
        $extension = if ($skip) { 'result.json' } else { 'result.html' }
        Assert-True (@(Get-ChildItem -LiteralPath $cloudOutput -Filter $extension -File -Recurse).Count -eq 2) "AWS and Bigleaf reporting did not request $extension."
        Assert-True ($cloudLog -notmatch '\[Skipped\]\s+(AWS|Bigleaf) Target') 'Cloud resource addresses were incorrectly compared with account labels.'
    }
    $azureOutput = Join-Path $fixture 'azure-run-now'
    $azureLog = & $fixtureScheduler -Mode Runner -RunnerProviders Azure -AzureTarget 'tenant-a' -AzureSubscriptionFilter 'subscription-a' -OutputPath $azureOutput -RunNow 6>&1 | Out-String
    $azureMaster = @(Get-ChildItem -LiteralPath $azureOutput -Filter 'MasterPlan-*.json' -File)
    Assert-True ($azureMaster.Count -eq 1) 'Azure RunNow did not produce a master plan.'
    $azureRows = @(foreach ($row in (Get-Content -LiteralPath $azureMaster[0].FullName -Raw | ConvertFrom-Json)) { $row })
    Assert-True ($azureRows.Count -eq 1 -and $azureRows[0].Provider -eq 'Azure' -and $azureRows[0].DeviceIP -eq '192.0.2.10') 'Azure RunNow omitted resource plans.'
    $azureSubscription = @(Get-ChildItem -LiteralPath $azureOutput -Filter 'subscription.txt' -File -Recurse)
    Assert-True ($azureSubscription.Count -eq 1 -and (Get-Content -LiteralPath $azureSubscription[0].FullName -Raw).Trim() -eq 'subscription-a') 'Azure RunNow omitted the subscription filter.'
    Assert-True ($azureLog -notmatch '\[Skipped\]\s+Azure Target') 'Azure incorrectly matched the tenant ID against resource addresses.'
    $azureMissing = Join-Path $fixture 'azure-missing'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunAzure $true -OutputPath $azureMissing -NonInteractive -SkipDashboard
    Assert-True (@(Get-ChildItem -LiteralPath $azureMissing -Filter 'result.json' -Recurse -File).Count -eq 0) 'Azure runner scanned a placeholder tenant.'
    $blocked = $false
    try { & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunAzure $true -AzureTarget 'tenant-a' -PushToWUG -NonInteractive }
    catch { $blocked = $true }
    Assert-True $blocked 'Azure runner push must require explicit scope, credential and visibility confirmation.'
    $ociOutput = Join-Path $fixture 'oci-run-now'
    $ociLog = & $fixtureScheduler -Mode Runner -RunnerProviders OCI -OCITarget 'tenancy-a' -OCIRegion 'region-a' -OutputPath $ociOutput -RunNow 6>&1 | Out-String
    $ociMaster = @(Get-ChildItem -LiteralPath $ociOutput -Filter 'MasterPlan-*.json' -File)
    Assert-True ($ociMaster.Count -eq 1) 'OCI RunNow did not produce a master plan.'
    $ociRows = @(foreach ($row in (Get-Content -LiteralPath $ociMaster[0].FullName -Raw | ConvertFrom-Json)) { $row })
    Assert-True ($ociRows.Count -eq 1 -and $ociRows[0].Provider -eq 'OCI' -and $ociRows[0].DeviceIP -eq '192.0.2.11') 'OCI RunNow omitted resource plans.'
    $ociRegionFile = @(Get-ChildItem -LiteralPath $ociOutput -Filter 'region.txt' -File -Recurse)
    Assert-True ($ociRegionFile.Count -eq 1 -and (Get-Content -LiteralPath $ociRegionFile[0].FullName -Raw).Trim() -eq 'region-a') 'OCI RunNow omitted the region.'
    Assert-True ($ociLog -notmatch '\[Skipped\]\s+OCI Target') 'OCI incorrectly matched the tenancy ID against resource addresses.'
    foreach ($mode in @('Provider', 'Runner')) {
        foreach ($method in @('wrapper', 'encoded', 'runnow')) {
            $coreOutput = Join-Path $fixture "oci-core-$mode-$method"
            $regionValue = if ($method -eq 'encoded') { 'all' } else { 'region-a' }
            $args = @{ Mode = $mode; OCIRegion = $regionValue; OutputPath = $coreOutput; UsePowerShellCore = $true
                UseSystemVault = $true; SkipVaultPopulate = $true }
            if ($mode -eq 'Provider') { $args.Provider = 'OCI'; $args.Target = 'tenancy-a'; $args.Action = 'Dashboard' }
            else { $args.RunnerProviders = @('OCI'); $args.OCITarget = 'tenancy-a' }
            if ($method -eq 'encoded') { $args.UseEncodedCommand = $true }
            if ($method -eq 'runnow') { $args.RunNow = $true }
            & $fixtureScheduler @args
            Assert-True ($global:WUGDiscoveryTestTaskExecutable -match '(?i)pwsh\.exe$') "OCI $mode $method did not schedule PowerShell Core."
            if ($method -ne 'runnow') {
                $stdout = Join-Path $fixture "oci-core-$mode-$method-out.txt"
                $stderr = Join-Path $fixture "oci-core-$mode-$method-err.txt"
                $process = Start-Process -FilePath $global:WUGDiscoveryTestTaskExecutable -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                if ($process.ExitCode -ne 0) { throw "OCI $mode $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
            }
            $edition = @(Get-ChildItem -LiteralPath $coreOutput -Filter 'edition.txt' -File -Recurse)
            Assert-True ($edition.Count -eq 1 -and (Get-Content -LiteralPath $edition[0].FullName -Raw).Trim() -eq 'Core') "OCI $mode $method ran under the wrong PowerShell edition."
            $providerOutput = Split-Path $edition[0].FullName -Parent
            Assert-True ((Get-Content -LiteralPath (Join-Path $providerOutput 'region.txt') -Raw).Trim() -eq $regionValue -and
                (Get-Content -LiteralPath (Join-Path $providerOutput 'scope.txt') -Raw).Trim() -eq 'LocalMachine') "OCI $mode $method lost region or vault scope."
        }
    }
    $blocked = $false
    try { & $fixtureScheduler -Mode Runner -RunnerProviders OCI,F5 -UsePowerShellCore -OutputPath (Join-Path $fixture 'mixed-core') }
    catch { $blocked = $_.Exception.Message -match 'OCI-only' }
    Assert-True $blocked 'PowerShell Core scheduling must reject unvalidated mixed-provider tasks.'
    $blocked = $false
    try { & $fixtureScheduler -Mode Provider -Provider OCI -Target 'failed' -Action Dashboard -UsePowerShellCore -RunNow -OutputPath (Join-Path $fixture 'oci-core-failed') }
    catch { $blocked = $_.Exception.Message -match 'exit code' }
    Assert-True $blocked 'PowerShell Core RunNow must propagate the child task failure.'
    Write-Output 'PASS: OCI PowerShell Core scheduling and immediate execution'
    $ociMissing = Join-Path $fixture 'oci-missing'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunOCI $true -OutputPath $ociMissing -NonInteractive -SkipDashboard
    Assert-True (@(Get-ChildItem -LiteralPath $ociMissing -Filter 'result.json' -Recurse -File).Count -eq 0) 'OCI runner scanned a placeholder tenancy.'
    $blocked = $false
    try { & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunOCI $true -OCITarget 'tenancy-a' -PushToWUG -NonInteractive }
    catch { $blocked = $true }
    Assert-True $blocked 'OCI runner push must remain blocked.'
    $gcpOutput = Join-Path $fixture 'gcp-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders GCP -GCPTarget 'project-a','project-b' -OutputPath $gcpOutput -RunNow
    $gcpMaster = @(Get-ChildItem -LiteralPath $gcpOutput -Filter 'MasterPlan-*.json' -File)
    $gcpRows = @(foreach ($row in (Get-Content -LiteralPath $gcpMaster[0].FullName -Raw | ConvertFrom-Json)) { $row })
    Assert-True ($gcpRows.Count -eq 2 -and @($gcpRows | Where-Object { $_.Provider -eq 'GCP' -and $_.DeviceIP -eq 'project-b' }).Count -eq 1) 'GCP RunNow omitted project plans.'
    $gcpMissing = Join-Path $fixture 'gcp-missing'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunGCP $true -OutputPath $gcpMissing -NonInteractive -SkipDashboard
    Assert-True (@(Get-ChildItem -LiteralPath $gcpMissing -Filter 'result.json' -Recurse -File).Count -eq 0) 'GCP runner scanned a placeholder project.'
    $blocked = $false
    try { & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunGCP $true -GCPTarget 'project-a' -PushToWUG -NonInteractive }
    catch { $blocked = $true }
    Assert-True $blocked 'GCP runner push must require an explicit WUG OAuth2 credential.'
    $windowsRunNowOutput = Join-Path $fixture 'windows-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders WindowsAttributes,WindowsDiskIO -WindowsAttributesTarget 'win1','win2' `
        -WindowsDiskIOTarget 'win3' -OutputPath $windowsRunNowOutput -RunNow
    $windowsMaster = @(Get-ChildItem -LiteralPath $windowsRunNowOutput -Filter 'MasterPlan-*.json' -File)
    $windowsRows = @(foreach ($row in (Get-Content -LiteralPath $windowsMaster[0].FullName -Raw | ConvertFrom-Json)) { $row })
    Assert-True ($windowsRows.Count -eq 3 -and @($windowsRows | Where-Object { $_.DeviceIP -eq 'win3' -and $_.Provider -eq 'WindowsDiskIO' }).Count -eq 1) 'Windows RunNow omitted target plans.'
    $windowsMissingOutput = Join-Path $fixture 'windows-missing'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunWindowsAttributes $true -RunWindowsDiskIO $true `
        -OutputPath $windowsMissingOutput -NonInteractive -SkipDashboard
    Assert-True (@(Get-ChildItem -LiteralPath $windowsMissingOutput -Filter 'result.json' -Recurse -File).Count -eq 0) 'Windows runner scanned a placeholder target.'
    $windowsPushOutput = Join-Path $fixture 'windows-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunWindowsAttributes $true -RunWindowsDiskIO $true `
        -WindowsAttributesTarget 'win1','win2' -WindowsDiskIOTarget 'win3' -PushToWUG -WUGServer 'wug.example' `
        -OutputPath $windowsPushOutput -NonInteractive -SkipDashboard
    Assert-True (@(Get-ChildItem -LiteralPath $windowsPushOutput -Filter 'push.txt' -File -Recurse).Count -eq 2 -and
        @(Get-ChildItem -LiteralPath $windowsPushOutput -Filter 'strict.txt' -File -Recurse).Count -eq 2) 'Windows runner omitted strict opt-in push dispatch.'
    $redfishPushOutput = Join-Path $fixture 'redfish-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunRedfish $true -RedfishTarget 'bmc' `
        -PushToWUG -WUGServer 'wug.example' -OutputPath $redfishPushOutput -NonInteractive -SkipDashboard
    Assert-True (@(Get-ChildItem -LiteralPath $redfishPushOutput -Filter 'push.txt' -File -Recurse).Count -eq 1 -and
        @(Get-ChildItem -LiteralPath $redfishPushOutput -Filter 'strict.txt' -File -Recurse).Count -eq 1) 'Redfish runner omitted strict opt-in push dispatch.'
    $windowsPushRunNow = Join-Path $fixture 'windows-push-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders WindowsAttributes,WindowsDiskIO `
        -WindowsAttributesTarget 'win1','win2' -WindowsDiskIOTarget 'win3' -PushToWUG `
        -WUGServer 'wug.example' -OutputPath $windowsPushRunNow -RunNow
    Assert-True (@(Get-ChildItem -LiteralPath $windowsPushRunNow -Filter 'push.txt' -File -Recurse).Count -eq 2 -and
        @(Get-ChildItem -LiteralPath $windowsPushRunNow -Filter 'strict.txt' -File -Recurse).Count -eq 2) 'Windows scheduled RunNow omitted strict opt-in push dispatch.'
    $redfishPushRunNow = Join-Path $fixture 'redfish-push-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders Redfish -RedfishTarget 'bmc' -PushToWUG `
        -WUGServer 'wug.example' -OutputPath $redfishPushRunNow -RunNow
    Assert-True (@(Get-ChildItem -LiteralPath $redfishPushRunNow -Filter 'push.txt' -File -Recurse).Count -eq 1 -and
        @(Get-ChildItem -LiteralPath $redfishPushRunNow -Filter 'strict.txt' -File -Recurse).Count -eq 1) 'Redfish scheduled RunNow omitted strict opt-in push dispatch.'
    $awsProviderPushRunNow = Join-Path $fixture 'aws-provider-push-run-now'
    & $fixtureScheduler -Mode Provider -Provider AWS -Target 'all' -Action PushToWUG `
        -WUGServer 'wug.example' -OutputPath $awsProviderPushRunNow -RunNow
    Assert-True (@(Get-ChildItem -LiteralPath $awsProviderPushRunNow -Filter 'push.txt' -File -Recurse).Count -eq 1 -and
        @(Get-ChildItem -LiteralPath $awsProviderPushRunNow -Filter 'strict.txt' -File -Recurse).Count -eq 1) 'Scheduled AWS provider push omitted strict inventory validation.'
    foreach ($provider in @('Nutanix', 'VMware')) {
        $target = if ($provider -eq 'Nutanix') { 'prism' } else { 'vcenter' }
        $providerPushRunNow = Join-Path $fixture "$($provider.ToLowerInvariant())-provider-push-run-now"
        & $fixtureScheduler -Mode Provider -Provider $provider -Target $target -Action PushToWUG `
            -WUGServer 'wug.example' -OutputPath $providerPushRunNow -RunNow
        Assert-True (@(Get-ChildItem -LiteralPath $providerPushRunNow -Filter 'push.txt' -File -Recurse).Count -eq 1 -and
            @(Get-ChildItem -LiteralPath $providerPushRunNow -Filter 'strict.txt' -File -Recurse).Count -eq 1) "Scheduled $provider provider push omitted strict inventory validation."
    }
    $awsRunnerPushRunNow = Join-Path $fixture 'aws-runner-push-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders AWS -PushToWUG -WUGServer 'wug.example' `
        -OutputPath $awsRunnerPushRunNow -RunNow
    Assert-True (@(Get-ChildItem -LiteralPath $awsRunnerPushRunNow -Filter 'push.txt' -File -Recurse).Count -eq 1 -and
        @(Get-ChildItem -LiteralPath $awsRunnerPushRunNow -Filter 'strict.txt' -File -Recurse).Count -eq 1) 'Scheduled AWS runner push omitted strict inventory validation.'
    foreach ($provider in @('Nutanix', 'VMware')) {
        $target = if ($provider -eq 'Nutanix') { 'prism' } else { 'vcenter' }
        $runnerPushRunNow = Join-Path $fixture "$($provider.ToLowerInvariant())-runner-push-run-now"
        $runParameters = @{
            Mode = 'Runner'
            RunnerProviders = @($provider)
            PushToWUG = $true
            WUGServer = 'wug.example'
            OutputPath = $runnerPushRunNow
            RunNow = $true
        }
        $runParameters[$provider + 'Target'] = $target
        & $fixtureScheduler @runParameters
        Assert-True (@(Get-ChildItem -LiteralPath $runnerPushRunNow -Filter 'push.txt' -File -Recurse).Count -eq 1 -and
            @(Get-ChildItem -LiteralPath $runnerPushRunNow -Filter 'strict.txt' -File -Recurse).Count -eq 1) "Scheduled $provider runner push omitted strict inventory validation."
    }
    $bigleafRunNowOutput = Join-Path $fixture 'bigleaf-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders Bigleaf -PushToWUG -WUGServer 'wug.example' -OutputPath $bigleafRunNowOutput -RunNow
    $bigleafPush = @(Get-ChildItem -LiteralPath $bigleafRunNowOutput -Filter 'push.txt' -File -Recurse)
    Assert-True ($bigleafPush.Count -eq 1 -and (Get-Content -LiteralPath $bigleafPush[0].FullName -Raw).Trim() -eq 'DashboardAndPush|False|wug.example') 'Scheduled RunNow omitted Bigleaf push settings.'
    Assert-True (@(Get-ChildItem -LiteralPath $bigleafRunNowOutput -Filter 'strict.txt' -File -Recurse).Count -eq 1) 'Scheduled Bigleaf push omitted strict validation.'
    $fortinetStub = @(
        'param([string[]]$Target,[string]$Action,[string]$OutputPath,[switch]$NonInteractive,[string[]]$RequiredVpnTunnels,[string[]]$RequiredHaMembers,[string[]]$RequiredLicenseStatuses)'
        'Set-Content -LiteralPath (Join-Path $OutputPath "fortinet-runnow.txt") -Value (($RequiredVpnTunnels -join ",") + "|" + ($RequiredHaMembers -join ",") + "|" + ($RequiredLicenseStatuses -join ","))'
    ) -join "`n"
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-Fortinet-Discovery.ps1'), $fortinetStub)
    & $fixtureScheduler -Mode Provider -Provider Fortinet -Target 'fw' -Action Dashboard -OutputPath $output -RunNow `
        -RequiredVpnTunnels 'branch1','branch2' -RequiredHaMembers 'fw-b' -RequiredLicenseStatuses 'forticare.support.enhanced=licensed'
    $runNowRequirements = (Get-Content -LiteralPath (Join-Path $output 'fortinet-runnow.txt') -Raw).Trim()
    Assert-True ($runNowRequirements -eq 'branch1,branch2|fw-b|forticare.support.enhanced=licensed') 'Fortinet RunNow omitted required-resource options.'
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-Fortinet-Discovery.ps1'), $stub)
    $vendorRunNowOutput = Join-Path $fixture 'vendor-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders F5,Fortinet -F5Target 'f5a','f5b' -FortinetTarget 'fw' `
        -RequiredVpnTunnels 'branch1','branch2' -RequiredHaMembers 'fw-b' -RequiredLicenseStatuses 'support=licensed' `
        -PushToWUG -WUGServer 'wug.example' -OutputPath $vendorRunNowOutput -RunNow
    $vendorPush = @(Get-ChildItem -LiteralPath $vendorRunNowOutput -Filter 'push.txt' -File -Recurse)
    $vendorRequirements = @(Get-ChildItem -LiteralPath $vendorRunNowOutput -Filter 'requirements.txt' -File -Recurse)
    Assert-True ($vendorPush.Count -eq 3 -and @($vendorPush | Where-Object { (Get-Content -LiteralPath $_.FullName -Raw).Trim() -ne 'DashboardAndPush|False|wug.example' }).Count -eq 0) 'F5/Fortinet RunNow omitted per-target push settings.'
    Assert-True ($vendorRequirements.Count -eq 1 -and (Get-Content -LiteralPath $vendorRequirements[0].FullName -Raw).Trim() -eq 'branch1,branch2|fw-b|support=licensed') 'Fortinet runner RunNow lost required-resource settings.'
    $runNowOutput = Join-Path $fixture 'run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders Redfish -RedfishTarget 'bmc' -PushToWUG `
        -WUGServer 'wug.example' -OutputPath $runNowOutput -RunNow
    $runNowPush = @(Get-ChildItem -LiteralPath $runNowOutput -Filter 'push.txt' -File -Recurse)
    Assert-True ($runNowPush.Count -eq 1 -and (Get-Content -LiteralPath $runNowPush[0].FullName -Raw).Trim() -eq 'DashboardAndPush|False|wug.example') 'Scheduled RunNow did not forward Redfish push settings.'
    $clusterRunNowOutput = Join-Path $fixture 'cluster-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders MSCluster -MSClusterTarget 'node1','node2' -PushToWUG `
        -WUGServer 'wug.example' -OutputPath $clusterRunNowOutput -RunNow
    $clusterRunNowPush = @(Get-ChildItem -LiteralPath $clusterRunNowOutput -Filter 'push.txt' -File -Recurse)
    Assert-True ($clusterRunNowPush.Count -eq 1 -and (Get-Content -LiteralPath $clusterRunNowPush[0].FullName -Raw).Trim() -eq 'DashboardAndPush|False|wug.example') 'Scheduled RunNow did not forward MSCluster push settings.'
    $hypervRunNowOutput = Join-Path $fixture 'hyperv-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders HyperV -HyperVTarget 'hyperv.example' -PushToWUG `
        -WUGServer 'wug.example' -OutputPath $hypervRunNowOutput -RunNow
    $hypervRunNowPush = @(Get-ChildItem -LiteralPath $hypervRunNowOutput -Filter 'push.txt' -File -Recurse)
    Assert-True ($hypervRunNowPush.Count -eq 1 -and (Get-Content -LiteralPath $hypervRunNowPush[0].FullName -Raw).Trim() -eq 'DashboardAndPush|False|wug.example') 'Scheduled RunNow omitted Hyper-V push settings.'
    $dockerRunNowOutput = Join-Path $fixture 'docker-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders Docker -DockerTarget 'host1','host2' -DockerApiPort 12375 -PushToWUG -OutputPath $dockerRunNowOutput -RunNow
    $dockerPort = @(Get-ChildItem -LiteralPath $dockerRunNowOutput -Filter 'port.txt' -File -Recurse)
    Assert-True ($dockerPort.Count -eq 1 -and (Get-Content -LiteralPath $dockerPort[0].FullName -Raw).Trim() -eq '12375') 'Scheduled RunNow omitted Docker API port.'
    Assert-True (@(Get-ChildItem -LiteralPath $dockerRunNowOutput -Filter 'push.txt' -File -Recurse).Count -eq 1) 'Scheduled RunNow omitted Docker opt-in push.'
    $dockerReportOutput = Join-Path $fixture 'docker-report'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunDocker $true -DockerTarget 'host1','host2' -OutputPath $dockerReportOutput -NonInteractive
    $dockerPort = @(Get-ChildItem -LiteralPath $dockerReportOutput -Filter 'port.txt' -File -Recurse)
    Assert-True ($dockerPort.Count -eq 1 -and (Get-Content -LiteralPath $dockerPort[0].FullName -Raw).Trim() -eq '2375') 'Docker runner omitted the default port.'
    Assert-True (@(Get-ChildItem -LiteralPath $dockerReportOutput -Filter 'push.txt' -File -Recurse).Count -eq 0) 'Docker report unexpectedly pushed to WUG.'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunCUCM $true -RunCiscoWLC $true -RunMSSQL $true `
        -RunNvidiaSmi $true -CUCMTarget 'pbx','pbx2' -CiscoWLCTarget 'wlc','wlc2' -MSSQLTarget 'sql' -NvidiaSmiTarget 'gpu' `
        -OutputPath $output -NonInteractive
    $results = @(Get-ChildItem -LiteralPath $output -Filter 'result.html' -File -Recurse)
    Assert-True ($results.Count -eq 5) 'Runner did not generate all provider outputs.'
    foreach ($target in @('pbx,pbx2', 'wlc', 'wlc2', 'sql', 'gpu')) {
        Assert-True (@($results | Where-Object { (Get-Content -LiteralPath $_.FullName -Raw).Trim() -eq $target }).Count -eq 1) "Runner omitted target $target."
    }
    $master = @(Get-ChildItem -LiteralPath $output -Filter 'MasterPlan-*.json' -File)
    Assert-True ($master.Count -eq 1) 'Runner did not export a master plan.'
    $rows = @(foreach ($row in (Get-Content -LiteralPath $master[0].FullName -Raw | ConvertFrom-Json)) { $row })
    Assert-True ($rows.Count -eq 6 -and @($rows | Where-Object { $_.Provider -eq 'CUCM' -and $_.MonitorType -eq 'SNMPTable' }).Count -eq 2) 'Runner omitted provider monitor plans.'
    foreach ($provider in @('CiscoWLC', 'MSSQL', 'NvidiaSmi')) {
        Assert-True (@($rows | Where-Object { $_.Provider -eq $provider }).Count -gt 0) "Runner omitted $provider from master plan."
    }
    Assert-True (@($rows | Where-Object { $_.DeviceIP -eq 'pbx2' -and $_.UniqueKey -eq 'CUCM:pbx2:monitor' }).Count -eq 1) 'CUCM target identity was not preserved.'
    $expandedOutput = Join-Path $fixture 'expanded'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunCertificates $true -RunConfigDrift $true `
        -RunLinux $true -RunMSCluster $true -RunNetworkNeighbors $true -RunRedfish $true -RunUniFi $true `
        -CertificatesTarget 'cert' -ConfigDriftTarget 'router' -LinuxTarget 'linux' -MSClusterTarget 'cluster' `
        -NetworkNeighborsTarget 'switch' -RedfishTarget 'bmc' -UniFiTarget 'unifi1','unifi2' `
        -IncludeProtect -UseSeparateProtectKey -OutputPath $expandedOutput -NonInteractive
    $expandedMaster = @(Get-ChildItem -LiteralPath $expandedOutput -Filter 'MasterPlan-*.json' -File)
    Assert-True ($expandedMaster.Count -eq 1) 'Expanded runner did not export a master plan.'
    $expandedRows = @(foreach ($row in (Get-Content -LiteralPath $expandedMaster[0].FullName -Raw | ConvertFrom-Json)) { $row })
    Assert-True ($expandedRows.Count -eq 8) 'Expanded runner omitted provider or controller plans.'
    foreach ($provider in @('Certificates', 'ConfigDrift', 'Linux', 'MSCluster', 'NetworkNeighbors', 'Redfish', 'UniFi')) {
        Assert-True (@($expandedRows | Where-Object { $_.Provider -eq $provider }).Count -gt 0) "Expanded runner omitted $provider."
    }
    Assert-True (@(Get-ChildItem -LiteralPath $expandedOutput -Filter 'push.txt' -File -Recurse).Count -eq 0) 'Reporting-only runner invoked a push.'
    $blocked = $false
    try { & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunUniFi $true -UniFiTarget 'u1' -PushToWUG -OutputPath (Join-Path $fixture 'blocked') -NonInteractive }
    catch { $blocked = $_.Exception.Message -match 'AllowApiKeyInMonitorLibrary' }
    Assert-True $blocked 'Runner accepted a UniFi push without acknowledgement.'
    $awsPushOutput = Join-Path $fixture 'aws-runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunAWS $true -PushToWUG -WUGServer 'wug.example' `
        -SkipDashboard -OutputPath $awsPushOutput -NonInteractive
    $awsPush = @(Get-ChildItem -LiteralPath $awsPushOutput -Filter 'push.txt' -File -Recurse)
    Assert-True ($awsPush.Count -eq 1 -and (Get-Content -LiteralPath $awsPush[0].FullName -Raw).Trim() -eq 'PushToWUG|False|wug.example' -and
        @(Get-ChildItem -LiteralPath $awsPushOutput -Filter 'strict.txt' -File -Recurse).Count -eq 1) 'Runner omitted AWS strict opt-in push dispatch.'
    $nutanixPushOutput = Join-Path $fixture 'nutanix-runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunNutanix $true -NutanixTarget 'prism' `
        -PushToWUG -WUGServer 'wug.example' -SkipDashboard -OutputPath $nutanixPushOutput -NonInteractive
    Assert-True (@(Get-ChildItem -LiteralPath $nutanixPushOutput -Filter 'push.txt' -File -Recurse).Count -eq 1 -and
        @(Get-ChildItem -LiteralPath $nutanixPushOutput -Filter 'strict.txt' -File -Recurse).Count -eq 1) 'Runner omitted strict Nutanix push dispatch.'
    $vmwarePushOutput = Join-Path $fixture 'vmware-runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunVMware $true -VMwareTarget 'vcenter' `
        -PushToWUG -WUGServer 'wug.example' -SkipDashboard -OutputPath $vmwarePushOutput -NonInteractive
    Assert-True (@(Get-ChildItem -LiteralPath $vmwarePushOutput -Filter 'push.txt' -File -Recurse).Count -eq 1 -and
        @(Get-ChildItem -LiteralPath $vmwarePushOutput -Filter 'strict.txt' -File -Recurse).Count -eq 1) 'Runner omitted strict VMware push dispatch.'
    $blocked = $false
    try { & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunF5 $true -PushToWUG -OutputPath (Join-Path $fixture 'missing-f5') -NonInteractive }
    catch { $blocked = $_.Exception.Message -match 'runner failed' }
    Assert-True $blocked 'Runner accepted an F5 push without explicit targets.'
    $blocked = $false
    try { & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunHyperV $true -PushToWUG -OutputPath (Join-Path $fixture 'missing-hyperv') -NonInteractive }
    catch { $blocked = $_.Exception.Message -match 'runner failed' }
    Assert-True $blocked 'Runner accepted a Hyper-V push without an explicit target.'
    $hypervPushOutput = Join-Path $fixture 'hyperv-runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunHyperV $true -HyperVTarget 'hyperv.example' `
        -PushToWUG -WUGServer 'wug.example' -SkipDashboard -OutputPath $hypervPushOutput -NonInteractive
    $hypervPush = @(Get-ChildItem -LiteralPath $hypervPushOutput -Filter 'push.txt' -File -Recurse)
    Assert-True ($hypervPush.Count -eq 1 -and (Get-Content -LiteralPath $hypervPush[0].FullName -Raw).Trim() -eq 'PushToWUG|False|wug.example') 'Runner omitted Hyper-V push settings.'
    $clusterPushOutput = Join-Path $fixture 'cluster-runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunMSCluster $true -MSClusterTarget 'node1','node2' `
        -PushToWUG -WUGServer 'wug.example' -SkipDashboard -OutputPath $clusterPushOutput -NonInteractive
    $clusterPush = @(Get-ChildItem -LiteralPath $clusterPushOutput -Filter 'push.txt' -File -Recurse)
    Assert-True ($clusterPush.Count -eq 1 -and (Get-Content -LiteralPath $clusterPush[0].FullName -Raw).Trim() -eq 'PushToWUG|False|wug.example') 'Runner omitted MSCluster push settings.'
    $pushOutput = Join-Path $fixture 'runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunUniFi $true -UniFiTarget 'u1','u2' `
        -PushToWUG -AllowApiKeyInMonitorLibrary -WUGServer 'wug.example' -SkipDashboard -OutputPath $pushOutput -NonInteractive
    $pushFiles = @(Get-ChildItem -LiteralPath $pushOutput -Filter 'push.txt' -File -Recurse)
    Assert-True ($pushFiles.Count -eq 2 -and @($pushFiles | Where-Object {
        (Get-Content -LiteralPath $_.FullName -Raw).Trim() -ne 'PushToWUG|True|wug.example'
    }).Count -eq 0) 'Runner did not forward opt-in push settings to each UniFi controller.'
    $redfishOutput = Join-Path $fixture 'redfish-runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunRedfish $true -RedfishTarget 'bmc','bmc2' `
        -PushToWUG -WUGServer 'wug.example' -SkipDashboard -OutputPath $redfishOutput -NonInteractive
    $redfishPush = @(Get-ChildItem -LiteralPath $redfishOutput -Filter 'push.txt' -File -Recurse)
    Assert-True ($redfishPush.Count -eq 2 -and @($redfishPush | Where-Object {
        (Get-Content -LiteralPath $_.FullName -Raw).Trim() -ne 'PushToWUG|False|wug.example'
    }).Count -eq 0) 'Runner did not forward Redfish push settings to each BMC.'
    $smallPushOutput = Join-Path $fixture 'small-runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunCertificates $true -RunConfigDrift $true `
        -CertificatesTarget 'cert' -ConfigDriftTarget 'router' -PushToWUG -WUGServer 'wug.example' `
        -SkipDashboard -OutputPath $smallPushOutput -NonInteractive
    Assert-True (@(Get-ChildItem -LiteralPath $smallPushOutput -Filter 'push.txt' -File -Recurse).Count -eq 2) 'Runner omitted Certificates or ConfigDrift push.'
    $linuxPushOutput = Join-Path $fixture 'linux-runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunLinux $true -RunNetworkNeighbors $true `
        -LinuxTarget 'linux' -NetworkNeighborsTarget 'switch' -PushToWUG -WUGServer 'wug.example' `
        -SkipDashboard -OutputPath $linuxPushOutput -NonInteractive
    Assert-True (@(Get-ChildItem -LiteralPath $linuxPushOutput -Filter 'push.txt' -File -Recurse).Count -eq 2) 'Runner omitted Linux or NetworkNeighbors push.'
    Assert-True (@(Get-ChildItem -LiteralPath $linuxPushOutput -Filter 'strict.txt' -File -Recurse).Count -eq 2) 'Runner omitted strict Linux or NetworkNeighbors validation.'
    $cucmPushOutput = Join-Path $fixture 'cucm-runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunCUCM $true -CUCMTarget 'pbx','pbx2' `
        -PushToWUG -WUGServer 'wug.example' -SkipDashboard -OutputPath $cucmPushOutput -NonInteractive
    Assert-True (@(Get-ChildItem -LiteralPath $cucmPushOutput -Filter 'push.txt' -File -Recurse).Count -eq 1) 'Runner omitted CUCM push.'
    $sqlPushOutput = Join-Path $fixture 'sql-runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunMSSQL $true -MSSQLTarget 'sql' `
        -PushToWUG -WUGServer 'wug.example' -SkipDashboard -OutputPath $sqlPushOutput -NonInteractive
    Assert-True (@(Get-ChildItem -LiteralPath $sqlPushOutput -Filter 'push.txt' -File -Recurse).Count -eq 1) 'Runner omitted MSSQL push.'
    $gpuPushOutput = Join-Path $fixture 'gpu-runner-push'
    & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunNvidiaSmi $true -NvidiaSmiTarget 'gpu' `
        -PushToWUG -WUGServer 'wug.example' -SkipDashboard -OutputPath $gpuPushOutput -NonInteractive
    Assert-True (@(Get-ChildItem -LiteralPath $gpuPushOutput -Filter 'push.txt' -File -Recurse).Count -eq 1 -and
        @(Get-ChildItem -LiteralPath $gpuPushOutput -Filter 'strict.txt' -File -Recurse).Count -eq 1) 'Runner omitted strict NVIDIA push.'
    $skipOutput = Join-Path $fixture 'skip-dashboard'
    $runnerFailed = $false
    try {
        & (Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1') -RunCUCM $true -RunCiscoWLC $true -RunMSSQL $true -RunNvidiaSmi $true `
            -CUCMTarget 'pbx' -CiscoWLCTarget 'failed','wlc' -MSSQLTarget 'sql' -NvidiaSmiTarget 'empty' `
            -OutputPath $skipOutput -NonInteractive -SkipDashboard
    }
    catch { $runnerFailed = $_.Exception.Message -match 'Discovery runner failed' }
    Assert-True $runnerFailed 'Runner did not propagate a failed provider.'
    $skipMaster = @(Get-ChildItem -LiteralPath $skipOutput -Filter 'MasterPlan-*.json' -File)
    Assert-True ($skipMaster.Count -eq 1) 'SkipDashboard omitted the CUCM master plan.'
    $skipRows = @(foreach ($row in (Get-Content -LiteralPath $skipMaster[0].FullName -Raw | ConvertFrom-Json)) { $row })
    Assert-True ($skipRows.Count -eq 3 -and @($skipRows | Where-Object { $_.DeviceIP -eq 'pbx' }).Count -eq 1 -and
        @($skipRows | Where-Object { $_.DeviceIP -eq 'wlc' }).Count -eq 1 -and
        @($skipRows | Where-Object { $_.DeviceIP -in @('failed', 'empty') }).Count -eq 0) 'SkipDashboard included failed or empty providers or omitted successful targets.'
    $wrapper = Join-Path $discovery 'Invoke-DiscoveryTask.ps1'
    $runnerScript = Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1'
    $wrapperArgs = "RunCiscoWLC=true;CiscoWLCTarget=failed;OutputPath=$skipOutput;NonInteractive=true;SkipDashboard=true"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $wrapper -Script $runnerScript -ScriptArgs $wrapperArgs -LogDir (Join-Path $output 'logs') 6>&1 | Out-Null
    Assert-True ($LASTEXITCODE -ne 0) 'Scheduled runner wrapper reported success after a provider failure.'

    $directFixture = @'
function Get-Module {
    [CmdletBinding()] param([switch]$ListAvailable, [string]$Name)
    if ($ListAvailable -and $Name -eq 'VMware.PowerCLI') { return [pscustomobject]@{ Name = $Name } }
    Microsoft.PowerShell.Core\Get-Module @PSBoundParameters
}
function Resolve-DiscoveryCredential {
    param($ProviderLabel, $CredType, $Name, [switch]$NonInteractive)
    $script:fixtureVault = $Name
    if ($Name -like 'LoadMaster.*') {
        if ($CredType -eq 'BearerToken') { return "fixture-token-$Name" }
        return [PSCredential]::new("fixture-user-$Name", (ConvertTo-SecureString 'fixture-password' -AsPlainText -Force))
    }
    if ($CredType -eq 'BearerToken') { return 'fixture-token' }
    return [PSCredential]::new('fixture-user', (ConvertTo-SecureString 'fixture-password' -AsPlainText -Force))
}
function Invoke-Discovery {
    param($ProviderName, $Target, $ApiPort, $ApiProtocol, $Credential)
    if ($Target -eq 'failed') { throw 'Fixture discovery failure' }
    $expectedSuffix = if ($ProviderName -eq 'LoadMaster' -and $Credential.ApiKey) { 'ApiKey' } elseif ($ProviderName -eq 'Proxmox') { 'Token' } else { 'Credential' }
    $expectedVault = if ($ProviderName -eq 'Bigleaf') { 'Bigleaf.Credential' } else { "$ProviderName.$Target.$expectedSuffix" }
    if ($ProviderName -ne 'LoadMaster' -and $script:fixtureVault -ne $expectedVault) { throw "Wrong vault name: $script:fixtureVault" }
    if ($ProviderName -eq 'Nutanix' -and ($Credential.Username -ne 'fixture-user' -or $Credential.Password -ne 'fixture-password')) { throw 'Nutanix credential not forwarded' }
    if ($ProviderName -eq 'LoadMaster' -and $Credential.ApiKey -and $Credential.ApiKey -ne "fixture-token-$expectedVault") { throw 'LoadMaster token not forwarded' }
    if ($ProviderName -eq 'LoadMaster' -and -not $Credential.ApiKey -and ($Credential.UserName -ne "fixture-user-$expectedVault" -or $Credential.Password -isnot [securestring])) { throw 'LoadMaster password credential not forwarded' }
    if ($ProviderName -eq 'LoadMaster') { Set-Content -LiteralPath (Join-Path $OutputPath 'lm-port.txt') -Value $ApiPort }
    if ($ProviderName -eq 'Proxmox' -and $Credential.ApiToken -ne 'fixture-token') { throw 'Proxmox token not forwarded' }
    if ($ProviderName -in @('Bigleaf','HyperV','VMware') -and $Credential.PSCredential.UserName -ne 'fixture-user') { throw 'Host credential not forwarded' }
    return [pscustomobject]@{ DeviceName=$Target; DeviceIP=$Target; ProviderName=$ProviderName; Name="Monitor-$Target"; ItemType='ActiveMonitor'; MonitorType='test'; UniqueKey="${ProviderName}:${Target}"; Tags=@(); MonitorParams=@{}; Attributes=@{ 'LoadMaster.DeviceType'='Appliance'; 'LoadMaster.ApiHost'="$Target"; 'LoadMaster.Hostname'="$Target" } }
}
function Export-DiscoveryRunnerPlan { param($Plan, $Path) Export-Clixml -InputObject @($Plan) -LiteralPath $Path }
'@
    [IO.File]::AppendAllText((Join-Path $setupDir 'DiscoveryHelpers.ps1'), "`n$directFixture")
    foreach ($provider in @('Bigleaf', 'HyperV', 'LoadMaster', 'Nutanix', 'Proxmox', 'VMware')) {
        [IO.File]::WriteAllText((Join-Path $setupDir "DiscoveryProvider-$provider.ps1"), '# fixture provider')
    }
    [IO.File]::AppendAllText((Join-Path $setupDir 'DiscoveryProvider-HyperV.ps1'), @'

function Export-HypervDiscoveryDashboardHtml {
    param($DashboardData, $OutputPath, $ReportTitle)
    Set-Content -LiteralPath $OutputPath -Value 'fixture'
}
'@)
    [IO.File]::AppendAllText((Join-Path $setupDir 'DiscoveryProvider-LoadMaster.ps1'), @'

function Export-LoadMasterDashboardHtml {
    param($LMHost, $LMPort, $ApiKey, $Credential, $OutputPath, $Title, [switch]$IgnoreCertErrors)
    if (-not (Get-Command -Name 'Export-DynamicDashboardHtml' -ErrorAction SilentlyContinue)) { throw 'Shared dashboard generator was not loaded' }
    if ($LMHost -notin @('lb.example', 'lb2.example') -or $LMPort -notin @(443, 10443) -or
        ($ApiKey -ne "fixture-token-LoadMaster.$LMHost.ApiKey" -and $Credential.UserName -ne "fixture-user-LoadMaster.$LMHost.Credential")) { throw 'Incorrect LoadMaster dashboard settings' }
    Set-Content -LiteralPath $OutputPath -Value $LMPort
    Set-Content -LiteralPath "$OutputPath.host" -Value $LMHost
}
'@)
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-LoadMaster-Discovery.ps1') -Destination (Join-Path $setupDir 'Setup-LoadMaster-Discovery.ps1') -Force
    $reportsDir = Join-Path (Join-Path $fixture 'helpers') 'reports'
    $null = New-Item -ItemType Directory -Path $reportsDir -Force
    [IO.File]::WriteAllText((Join-Path $reportsDir 'Export-DynamicDashboardHtml.ps1'), @'
function Export-DynamicDashboardHtml {
    param($Data, $OutputPath, $ReportTitle)
    if (-not $Data) { throw 'Missing dashboard data' }
    Set-Content -LiteralPath $OutputPath -Value 'fixture'
}
'@)
    foreach ($path in @('bigleaf\BigleafHelpers.ps1', 'hyperv\HypervHelpers.ps1', 'nutanix\NutanixHelpers.ps1', 'proxmox\ProxmoxHelpers.ps1', 'vmware\VMwareHelpers.ps1')) {
        $helper = Join-Path (Join-Path $fixture 'helpers') $path
        $null = New-Item -ItemType Directory -Path (Split-Path $helper -Parent) -Force
        [IO.File]::WriteAllText($helper, '# fixture helper')
    }
    $directOutput = Join-Path $fixture 'direct-provider-runner'
    & $runnerScript -RunHyperV $true -RunLoadMaster $true -RunNutanix $true -RunProxmox $true -RunVMware $true `
        -HyperVTarget 'hyperv.example' -LoadMasterTarget 'lb.example' -NutanixTarget 'nx.example' `
        -ProxmoxTarget 'pve.example' -VMwareTarget 'vcenter.example' -OutputPath $directOutput -NonInteractive -SkipDashboard
    $directMaster = @(Get-ChildItem -LiteralPath $directOutput -Filter 'MasterPlan-*.json' -File)
    $directRows = @(foreach ($row in (Get-Content -LiteralPath $directMaster[0].FullName -Raw | ConvertFrom-Json)) { $row })
    Assert-True ($directRows.Count -eq 5) 'Runner omitted direct-provider plans.'
    foreach ($target in @('hyperv.example', 'lb.example', 'nx.example', 'pve.example', 'vcenter.example')) {
        Assert-True (@($directRows | Where-Object { $_.DeviceIP -eq $target }).Count -eq 1) "Runner omitted direct-provider target $target."
    }
    $directCollisionOutput = Join-Path $fixture 'direct-provider-collision'
    & {
        function Get-Date {
            param($Format)
            $date = [datetime]'2030-01-02T03:04:05'
            if ($Format) { return $date.ToString($Format) }
            return $date
        }
        foreach ($run in 1, 2) {
            & $runnerScript -RunLoadMaster $true -LoadMasterTarget 'lb.example' -OutputPath $directCollisionOutput -NonInteractive -SkipDashboard
        }
    }
    Assert-True (@(Get-ChildItem -LiteralPath $directCollisionOutput -Filter 'monitor-plan.clixml' -File -Recurse).Count -eq 2) 'Same-second LoadMaster runner plans overwrote each other.'
    $directRunNow = Join-Path $fixture 'direct-provider-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders HyperV,LoadMaster,Nutanix -HyperVTarget 'hyperv.example' -LoadMasterTarget 'lb.example' -NutanixTarget 'nx.example' `
        -OutputPath $directRunNow -RunNow
    $directRunNowMaster = @(Get-ChildItem -LiteralPath $directRunNow -Filter 'MasterPlan-*.json' -File)
    $directRunNowRows = @(foreach ($row in (Get-Content -LiteralPath $directRunNowMaster[0].FullName -Raw | ConvertFrom-Json)) { $row })
    Assert-True ($directRunNowRows.Count -eq 3 -and @($directRunNowRows | Where-Object { $_.DeviceIP -eq 'nx.example' }).Count -eq 1) 'RunNow omitted direct-provider targets.'
    $passwordOutput = Join-Path $fixture 'loadmaster-password-runner'
    & $runnerScript -RunLoadMaster $true -LoadMasterTarget 'lb.example' -LoadMasterAuthMethod Password -OutputPath $passwordOutput -NonInteractive
    Assert-True (@(Get-ChildItem -LiteralPath $passwordOutput -Filter 'LoadMaster-Dashboard.html' -File -Recurse).Count -eq 1) 'Password runner omitted the LoadMaster dashboard.'
    $passwordRunNow = Join-Path $fixture 'loadmaster-password-run-now'
    & $fixtureScheduler -Mode Runner -RunnerProviders LoadMaster -LoadMasterTarget 'lb.example' -LoadMasterAuthMethod Password -OutputPath $passwordRunNow -RunNow
    Assert-True (@(Get-ChildItem -LiteralPath $passwordRunNow -Filter 'LoadMaster-Dashboard.html' -File -Recurse).Count -eq 1) 'Scheduled RunNow omitted the password-authenticated LoadMaster dashboard.'
    foreach ($method in @('wrapper', 'encoded', 'runnow')) {
        $lmOutput = Join-Path $fixture "loadmaster-port-$method"
        $arguments = @{ Mode = 'Runner'; RunnerProviders = @('LoadMaster'); LoadMasterTarget = 'lb.example'; LoadMasterApiPort = 10443; OutputPath = $lmOutput }
        if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
        if ($method -eq 'runnow') { $arguments.RunNow = $true }
        & $fixtureScheduler @arguments
        if ($method -ne 'runnow') {
            $stdout = Join-Path $fixture "lm-port-$method-out.txt"
            $stderr = Join-Path $fixture "lm-port-$method-err.txt"
            $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
            if ($process.ExitCode -ne 0) { throw "LoadMaster port fixture $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
        }
        $dash = @(Get-ChildItem -LiteralPath $lmOutput -Filter 'LoadMaster-Dashboard.html' -File -Recurse)
        $portFile = @(Get-ChildItem -LiteralPath $lmOutput -Filter 'lm-port.txt' -File -Recurse)
        Assert-True ($dash.Count -eq 1 -and (Get-Content -LiteralPath $dash[0].FullName -Raw).Trim() -eq '10443' -and
            $portFile.Count -eq 1 -and (Get-Content -LiteralPath $portFile[0].FullName -Raw).Trim() -eq '10443') "LoadMaster $method lost its custom API port."
    }
    foreach ($auth in @('ApiKey', 'Password')) {
        $multiOutput = Join-Path $fixture "loadmaster-multi-$auth"
        & (Join-Path $setupDir 'Setup-LoadMaster-Discovery.ps1') -Target @('lb.example', 'lb2.example') `
            -AuthMethod $auth -Action Dashboard -OutputPath $multiOutput -SkipDashboardDeployment -NonInteractive
        $dashboards = @(Get-ChildItem -LiteralPath $multiOutput -Filter 'LoadMaster-Dashboard-*.html' -File)
        $hosts = @($dashboards | ForEach-Object { (Get-Content -LiteralPath "$($_.FullName).host" -Raw).Trim() })
        Assert-True ($dashboards.Count -eq 2 -and $hosts -contains 'lb.example' -and $hosts -contains 'lb2.example') "LoadMaster standalone $auth lost a dashboard or host."
        $reverseOutput = Join-Path $fixture "loadmaster-multi-reversed-$auth"
        & (Join-Path $setupDir 'Setup-LoadMaster-Discovery.ps1') -Target @('lb2.example', 'lb.example') `
            -AuthMethod $auth -Action Dashboard -OutputPath $reverseOutput -SkipDashboardDeployment -NonInteractive
        $reverseNames = @(Get-ChildItem -LiteralPath $reverseOutput -Filter 'LoadMaster-Dashboard-*.html' -File | Select-Object -ExpandProperty Name | Sort-Object)
        Assert-True ((@($dashboards.Name | Sort-Object) -join ',') -eq ($reverseNames -join ',')) 'LoadMaster dashboard names changed with target order.'
    }
    foreach ($method in @('wrapper', 'encoded', 'runnow')) {
        $multiOutput = Join-Path $fixture "loadmaster-multi-runner-$method"
        $arguments = @{ Mode = 'Runner'; RunnerProviders = @('LoadMaster'); LoadMasterTarget = @('lb.example', 'lb2.example'); OutputPath = $multiOutput }
        if ($method -eq 'encoded') { $arguments.UseEncodedCommand = $true }
        if ($method -eq 'runnow') { $arguments.RunNow = $true }
        & $fixtureScheduler @arguments
        if ($method -ne 'runnow') {
            $stdout = Join-Path $fixture "lm-multi-$method-out.txt"
            $stderr = Join-Path $fixture "lm-multi-$method-err.txt"
            $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
            if ($process.ExitCode -ne 0) { throw "LoadMaster multi-host $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
        }
        $dashboards = @(Get-ChildItem -LiteralPath $multiOutput -Filter 'LoadMaster-Dashboard-*.html' -File -Recurse)
        $hosts = @($dashboards | ForEach-Object { (Get-Content -LiteralPath "$($_.FullName).host" -Raw).Trim() })
        Assert-True ($dashboards.Count -eq 2 -and $hosts -contains 'lb.example' -and $hosts -contains 'lb2.example') "LoadMaster multi-host $method lost a dashboard."
    }
    $blocked = $false
    try { & $fixtureScheduler -Mode Runner -RunnerProviders LoadMaster -LoadMasterTarget @('lb.example', 'lb2.example') -LoadMasterAuthMethod Password -LoadMasterWUGRestCredentialId 101 -PushToWUG -OutputPath $output }
    catch { $blocked = $_.Exception.Message -like '*LoadMaster runner push requires*' }
    Assert-True $blocked 'LoadMaster runner accepted a multi-host push with one credential ID.'
    Write-Output 'PASS: LoadMaster multi-host reporting, credentials and push safeguards'
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-LoadMaster-Discovery.ps1'), @'
[CmdletBinding()]
param([string[]]$Target, $Action, $OutputPath, $PlanOutputPath, $ApiPort, $AuthMethod, [int[]]$WUGRestCredentialId, [switch]$RequireCompletePush, [switch]$NonInteractive, $WUGServer)
if ($env:WUG_LM_FIXTURE_FAIL -eq 'true') { throw 'Fixture LoadMaster provisioning failed.' }
if ($Action -notin @('PushToWUG', 'DashboardAndPush') -or $AuthMethod -ne 'Password' -or
    @($Target).Count -ne 1 -or $Target[0] -ne 'lb.example' -or @($WUGRestCredentialId).Count -ne 1 -or
    $WUGRestCredentialId[0] -ne 101 -or $ApiPort -ne 10443 -or -not $RequireCompletePush) { throw 'Incorrect LoadMaster push parameters.' }
@([pscustomobject]@{ DeviceName=$Target[0]; DeviceIP=$Target[0]; ProviderName='LoadMaster'; Name='Monitor'; ItemType='ActiveMonitor'; MonitorType='test'; UniqueKey='fixture'; Tags=@(); MonitorParams=@{} }) |
    Export-Clixml -LiteralPath $PlanOutputPath
if ($Action -eq 'DashboardAndPush') { Set-Content -LiteralPath (Join-Path $OutputPath 'LoadMaster-Dashboard.html') -Value 'fixture' }
Set-Content -LiteralPath (Join-Path $OutputPath 'loadmaster-push.txt') -Value "$AuthMethod|$($WUGRestCredentialId[0])|$ApiPort|$RequireCompletePush"
Set-Content -LiteralPath (Join-Path $OutputPath 'loadmaster-vault-scope.txt') -Value $env:WUG_VAULT_SCOPE
'@)
    foreach ($method in @('direct', 'wrapper', 'encoded', 'runnow')) {
        $lmOutput = Join-Path $fixture "loadmaster-push-$method"
        $common = @{ LoadMasterTarget = 'lb.example'; LoadMasterAuthMethod = 'Password'; LoadMasterWUGRestCredentialId = 101; LoadMasterApiPort = 10443; OutputPath = $lmOutput; PushToWUG = $true }
        if ($method -eq 'direct') {
            & $runnerScript -RunLoadMaster $true -NonInteractive @common
        }
        else {
            $common.Mode = 'Runner'; $common.RunnerProviders = @('LoadMaster')
            $common.UseSystemVault = $true; $common.SkipVaultPopulate = $true
            if ($method -eq 'encoded') { $common.UseEncodedCommand = $true }
            if ($method -eq 'runnow') { $common.RunNow = $true }
            & $fixtureScheduler @common
            if ($method -ne 'runnow') {
                $stdout = Join-Path $fixture "lm-push-$method-out.txt"
                $stderr = Join-Path $fixture "lm-push-$method-err.txt"
                $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                if ($process.ExitCode -ne 0) { throw "LoadMaster push fixture $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
            }
        }
        $markers = @(Get-ChildItem -LiteralPath $lmOutput -Filter 'loadmaster-push.txt' -File -Recurse)
        Assert-True ($markers.Count -eq 1 -and (Get-Content -LiteralPath $markers[0].FullName -Raw).Trim() -eq 'Password|101|10443|True') "LoadMaster $method lost push safety parameters."
        if ($method -ne 'direct') {
            $scopeFile = Join-Path (Split-Path $markers[0].FullName -Parent) 'loadmaster-vault-scope.txt'
            Assert-True ((Get-Content -LiteralPath $scopeFile -Raw).Trim() -eq 'LocalMachine') "LoadMaster $method used the wrong vault scope."
        }
    }
    foreach ($case in @('target', 'auth', 'credential')) {
        $args = @{ RunLoadMaster = $true; PushToWUG = $true; LoadMasterTarget = 'lb.example'; LoadMasterAuthMethod = 'Password'; LoadMasterWUGRestCredentialId = 101; OutputPath = (Join-Path $fixture "loadmaster-rejected-$case") }
        switch ($case) { 'target' { $args.Remove('LoadMasterTarget') }; 'auth' { $args.LoadMasterAuthMethod = 'ApiKey' }; 'credential' { $args.Remove('LoadMasterWUGRestCredentialId') } }
        $blocked = $false
        try { & $runnerScript @args } catch { $blocked = $_.Exception.Message -like '*LoadMaster runner push requires*' }
        Assert-True ($blocked -and -not (Test-Path -LiteralPath $args.OutputPath)) "LoadMaster runner did not reject missing $case before writes."
    }
    $skipPushOutput = Join-Path $fixture 'loadmaster-push-no-dashboard'
    & $runnerScript -RunLoadMaster $true -LoadMasterTarget 'lb.example' -LoadMasterAuthMethod Password `
        -LoadMasterWUGRestCredentialId 101 -LoadMasterApiPort 10443 -PushToWUG -NonInteractive -SkipDashboard -OutputPath $skipPushOutput
    Assert-True (@(Get-ChildItem -LiteralPath $skipPushOutput -Filter 'loadmaster-push.txt' -File -Recurse).Count -eq 1 -and
        @(Get-ChildItem -LiteralPath $skipPushOutput -Filter 'LoadMaster-Dashboard.html' -File -Recurse).Count -eq 0) 'LoadMaster push ignored SkipDashboard.'
    foreach ($case in @('target', 'auth', 'credential', 'vault')) {
        $args = @{ Mode = 'Runner'; RunnerProviders = @('LoadMaster'); PushToWUG = $true; LoadMasterTarget = 'lb.example'; LoadMasterAuthMethod = 'Password'; LoadMasterWUGRestCredentialId = 101 }
        switch ($case) {
            'target' { $args.Remove('LoadMasterTarget') }
            'auth' { $args.LoadMasterAuthMethod = 'ApiKey' }
            'credential' { $args.Remove('LoadMasterWUGRestCredentialId') }
            'vault' { $args.UseSystemVault = $true }
        }
        $blocked = $false
        try { & $fixtureScheduler @args } catch { $blocked = $_.Exception.Message -like '*LoadMaster runner push requires*' }
        Assert-True $blocked "LoadMaster scheduler did not reject invalid $case."
    }
    $priorFixtureFailure = $env:WUG_LM_FIXTURE_FAIL
    try {
        $env:WUG_LM_FIXTURE_FAIL = 'true'
        $blocked = $false
        try {
            & $runnerScript -RunLoadMaster $true -LoadMasterTarget 'lb.example' -LoadMasterAuthMethod Password `
                -LoadMasterWUGRestCredentialId 101 -LoadMasterApiPort 10443 -PushToWUG -NonInteractive -OutputPath (Join-Path $fixture 'loadmaster-failed')
        }
        catch { $blocked = $_.Exception.Message -match 'Discovery runner failed' }
        Assert-True $blocked 'LoadMaster provisioning failure did not fail the runner.'
    }
    finally { $env:WUG_LM_FIXTURE_FAIL = $priorFixtureFailure }
    Write-Output 'PASS: LoadMaster runner push and scheduled safety parameters'
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-GCP-Discovery.ps1'), @'
[CmdletBinding()]
param([string[]]$Target, $Action, $OutputPath, $PlanOutputPath, [int]$WUGRestCredentialId, [switch]$RequireCompletePush, [switch]$NonInteractive, $WUGServer, [switch]$SkipDashboardDeployment)
if ($Action -notin @('PushToWUG', 'DashboardAndPush') -or @($Target).Count -ne 2 -or
    $WUGRestCredentialId -ne 77 -or -not $RequireCompletePush) { throw 'Incorrect GCP push parameters.' }
if ($PlanOutputPath) {
    @([pscustomobject]@{ DeviceName='project-a'; DeviceIP='project-a'; ProviderName='GCP'; Name='Monitor'; ItemType='ActiveMonitor'; MonitorType='test'; UniqueKey='fixture'; Tags=@(); MonitorParams=@{} }) |
        Export-Clixml -LiteralPath $PlanOutputPath
}
if ($Action -eq 'DashboardAndPush') { Set-Content -LiteralPath (Join-Path $OutputPath 'GCP-Dashboard.html') -Value 'fixture' }
Set-Content -LiteralPath (Join-Path $OutputPath 'gcp-push.txt') -Value "$WUGRestCredentialId|$RequireCompletePush"
Set-Content -LiteralPath (Join-Path $OutputPath 'gcp-vault-scope.txt') -Value $env:WUG_VAULT_SCOPE
'@)
    foreach ($method in @('direct', 'wrapper', 'encoded', 'runnow')) {
        $gcpPushOutput = Join-Path $fixture "gcp-push-$method"
        $common = @{ GCPTarget = @('project-a','project-b'); GCPWUGRestCredentialId = 77; OutputPath = $gcpPushOutput; PushToWUG = $true }
        if ($method -eq 'direct') { & $runnerScript -RunGCP $true -NonInteractive @common }
        else {
            $common.Mode = 'Runner'; $common.RunnerProviders = @('GCP')
            $common.UseSystemVault = $true; $common.SkipVaultPopulate = $true
            if ($method -eq 'encoded') { $common.UseEncodedCommand = $true }
            if ($method -eq 'runnow') { $common.RunNow = $true }
            & $fixtureScheduler @common
            if ($method -ne 'runnow') {
                $stdout = Join-Path $fixture "gcp-push-$method-out.txt"
                $stderr = Join-Path $fixture "gcp-push-$method-err.txt"
                $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                if ($process.ExitCode -ne 0) { throw "GCP push fixture $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
            }
        }
        $markers = @(Get-ChildItem -LiteralPath $gcpPushOutput -Filter 'gcp-push.txt' -File -Recurse)
        Assert-True ($markers.Count -eq 1 -and (Get-Content -LiteralPath $markers[0].FullName -Raw).Trim() -eq '77|True') "GCP $method lost push safety parameters."
        if ($method -ne 'direct') {
            $scopeFile = Join-Path (Split-Path $markers[0].FullName -Parent) 'gcp-vault-scope.txt'
            Assert-True ((Get-Content -LiteralPath $scopeFile -Raw).Trim() -eq 'LocalMachine') "GCP $method used the wrong vault scope."
        }
    }
    foreach ($method in @('wrapper', 'encoded', 'runnow')) {
        $providerOutput = Join-Path $fixture "gcp-provider-push-$method"
        $args = @{ Mode = 'Provider'; Provider = 'GCP'; Target = @('project-a','project-b')
            Action = 'DashboardAndPush'; WUGRestCredentialId = 77; OutputPath = $providerOutput
            UseSystemVault = $true; SkipVaultPopulate = $true }
        if ($method -eq 'encoded') { $args.UseEncodedCommand = $true }
        if ($method -eq 'runnow') { $args.RunNow = $true }
        & $fixtureScheduler @args
        if ($method -ne 'runnow') {
            $stdout = Join-Path $fixture "gcp-provider-$method-out.txt"
            $stderr = Join-Path $fixture "gcp-provider-$method-err.txt"
            $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
            if ($process.ExitCode -ne 0) { throw "GCP provider fixture $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
        }
        Assert-True ((Get-Content -LiteralPath (Join-Path $providerOutput 'gcp-push.txt') -Raw).Trim() -eq '77|True' -and
            (Get-Content -LiteralPath (Join-Path $providerOutput 'gcp-vault-scope.txt') -Raw).Trim() -eq 'LocalMachine' -and
            (Test-Path -LiteralPath (Join-Path $providerOutput 'GCP-Dashboard.html'))) "GCP provider $method lost push, dashboard, or vault settings."
    }
    foreach ($case in @('target', 'credential', 'vault')) {
        $args = @{ Mode = 'Runner'; RunnerProviders = @('GCP'); PushToWUG = $true; GCPTarget = @('project-a'); GCPWUGRestCredentialId = 77 }
        switch ($case) {
            'target' { $args.Remove('GCPTarget') }
            'credential' { $args.Remove('GCPWUGRestCredentialId') }
            'vault' { $args.UseSystemVault = $true }
        }
        $blocked = $false
        try { & $fixtureScheduler @args } catch { $blocked = $_.Exception.Message -like '*GCP runner push requires*' }
        Assert-True $blocked "GCP scheduler did not reject invalid $case."
    }
    Write-Output 'PASS: GCP runner push and scheduled safety parameters'
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-Proxmox-Discovery.ps1'), @'
[CmdletBinding()]
param([string[]]$Target, $Action, $OutputPath, $PlanOutputPath, [int]$WUGRestCredentialId,
    [switch]$RequireCompletePush, [switch]$NonInteractive, $WUGServer, [switch]$SkipDashboardDeployment,
    $PinnedCertificateSha256, $ApiPort)
if ($Action -notin @('PushToWUG','DashboardAndPush') -or @($Target).Count -ne 1 -or $Target[0] -ne 'pve.example' -or
    $WUGRestCredentialId -ne 137 -or -not $RequireCompletePush -or $PinnedCertificateSha256 -cne ('A' * 64)) {
    throw 'Incorrect strict Proxmox push arguments.'
}
if ($PlanOutputPath) {
    @([pscustomobject]@{ DeviceName='pve.example'; DeviceIP='pve.example'; ProviderName='Proxmox'; Name='Monitor'; ItemType='ActiveMonitor'; MonitorType='PowerShell'; UniqueKey='fixture'; Tags=@(); MonitorParams=@{} }) |
        Export-Clixml -LiteralPath $PlanOutputPath
}
Set-Content -LiteralPath (Join-Path $OutputPath 'proxmox-push.txt') -Value "$WUGRestCredentialId|$RequireCompletePush|$env:WUG_VAULT_SCOPE"
if ($Action -eq 'DashboardAndPush') { Set-Content -LiteralPath (Join-Path $OutputPath 'Proxmox-Dashboard.html') -Value 'fixture' }
'@)
    foreach ($mode in @('Runner','Provider')) {
        foreach ($method in @('wrapper','encoded','runnow')) {
            $pushOutput = Join-Path $fixture "proxmox-push-$mode-$method"
            $args = @{ Mode=$mode; OutputPath=$pushOutput; UseSystemVault=$true; SkipVaultPopulate=$true; ProxmoxPinnedCertificateSha256=('A' * 64) }
            if ($mode -eq 'Runner') {
                $args.RunnerProviders = @('Proxmox'); $args.PushToWUG=$true
                $args.ProxmoxTarget='pve.example'; $args.ProxmoxWUGRestCredentialId=137
            }
            else {
                $args.Provider='Proxmox'; $args.Target=@('pve.example')
                $args.Action='DashboardAndPush'; $args.WUGRestCredentialId=137
            }
            if ($method -eq 'encoded') { $args.UseEncodedCommand=$true }
            if ($method -eq 'runnow') { $args.RunNow=$true }
            & $fixtureScheduler @args
            if ($method -ne 'runnow') {
                $stdout = Join-Path $fixture "proxmox-push-$mode-$method-out.txt"
                $stderr = Join-Path $fixture "proxmox-push-$mode-$method-err.txt"
                $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                if ($process.ExitCode -ne 0) { throw "Proxmox push $mode/$method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
            }
            $marker = @(Get-ChildItem -LiteralPath $pushOutput -Filter 'proxmox-push.txt' -File -Recurse)
            Assert-True ($marker.Count -eq 1 -and (Get-Content -LiteralPath $marker[0].FullName -Raw).Trim() -eq '137|True|LocalMachine') "Proxmox $mode/$method lost credential, strict push, or vault scope."
            Assert-True (@(Get-ChildItem -LiteralPath $pushOutput -Filter 'Proxmox-Dashboard.html' -File -Recurse).Count -eq 1) "Proxmox $mode/$method lost its dashboard."
        }
    }
    foreach ($case in @('target','pin','credential','vault')) {
        $args = @{ Mode='Runner'; RunnerProviders=@('Proxmox'); PushToWUG=$true
            ProxmoxTarget='pve.example'; ProxmoxWUGRestCredentialId=137; ProxmoxPinnedCertificateSha256=('A' * 64) }
        switch ($case) {
            'target' { $args.Remove('ProxmoxTarget') }
            'pin' { $args.Remove('ProxmoxPinnedCertificateSha256') }
            'credential' { $args.Remove('ProxmoxWUGRestCredentialId') }
            'vault' { $args.UseSystemVault=$true }
        }
        $blocked=$false
        try { & $fixtureScheduler @args } catch { $blocked=$_.Exception.Message -like '*Proxmox runner push requires*' }
        Assert-True $blocked "Proxmox scheduling must reject missing $case before task registration."
    }
    Write-Output 'PASS: Proxmox strict push, dashboard and vault forwarding across scheduler paths'
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-Azure-Discovery.ps1'), @'
[CmdletBinding()]
param([string]$Target, $SubscriptionFilter, $Action, $OutputPath, $PlanOutputPath,
    [int]$WUGRestCredentialId, [switch]$RequireCompletePush, [switch]$ConfirmSubscriptionVisibility,
    [switch]$NonInteractive, $WUGServer, [switch]$SkipDashboardDeployment)
if ($Target -ne '11111111-2222-3333-4444-555555555555' -or
    $SubscriptionFilter -ne 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' -or
    $Action -notin @('PushToWUG','DashboardAndPush') -or $WUGRestCredentialId -ne 166 -or
    -not $RequireCompletePush -or -not $ConfirmSubscriptionVisibility -or -not $NonInteractive) {
    throw 'Incorrect strict Azure push arguments.'
}
if ($PlanOutputPath) {
    @([pscustomobject]@{ DeviceName='resource-a'; DeviceIP='0.0.0.0'; ProviderName='Azure'; Name='health'; ItemType='ActiveMonitor'; MonitorType='REST'; UniqueKey='fixture'; Tags=@(); MonitorParams=@{} }) |
        Export-Clixml -LiteralPath $PlanOutputPath
}
Set-Content -LiteralPath (Join-Path $OutputPath 'azure-push.txt') -Value "$WUGRestCredentialId|$RequireCompletePush|$ConfirmSubscriptionVisibility|$env:WUG_VAULT_SCOPE"
if ($Action -eq 'DashboardAndPush') { Set-Content -LiteralPath (Join-Path $OutputPath 'Azure-Dashboard.html') -Value 'fixture' }
'@)
    foreach ($mode in @('Runner','Provider')) {
        foreach ($method in @('direct','wrapper','encoded','runnow')) {
            if ($mode -eq 'Provider' -and $method -eq 'direct') { continue }
            $pushOutput = Join-Path $fixture "azure-push-$mode-$method"
            $args = @{ OutputPath=$pushOutput; AzureSubscriptionFilter='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'; AzureConfirmSubscriptionVisibility=$true }
            if ($mode -eq 'Runner') {
                $args.PushToWUG=$true; $args.AzureTarget='11111111-2222-3333-4444-555555555555'; $args.AzureWUGRestCredentialId=166
            }
            else {
                $args.Provider='Azure'; $args.Target=@('11111111-2222-3333-4444-555555555555')
                $args.Action='DashboardAndPush'; $args.WUGRestCredentialId=166
            }
            if ($method -eq 'direct') { & $runnerScript -RunAzure $true -NonInteractive @args }
            else {
                $args.Mode=$mode; $args.UseSystemVault=$true; $args.SkipVaultPopulate=$true
                if ($mode -eq 'Runner') { $args.RunnerProviders=@('Azure') }
                if ($method -eq 'encoded') { $args.UseEncodedCommand=$true }
                if ($method -eq 'runnow') { $args.RunNow=$true }
                & $fixtureScheduler @args
                if ($method -ne 'runnow') {
                    $stdout=Join-Path $fixture "azure-push-$mode-$method-out.txt"
                    $stderr=Join-Path $fixture "azure-push-$mode-$method-err.txt"
                    $process=Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                    if ($process.ExitCode -ne 0) { throw "Azure push $mode/$method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
                }
            }
            $marker=@(Get-ChildItem -LiteralPath $pushOutput -Filter 'azure-push.txt' -File -Recurse)
            $expectedScope=if ($method -eq 'direct') { $env:WUG_VAULT_SCOPE } else { 'LocalMachine' }
            Assert-True ($marker.Count -eq 1 -and (Get-Content -LiteralPath $marker[0].FullName -Raw).Trim() -eq "166|True|True|$expectedScope") "Azure $mode/$method lost credential, strict flags or vault scope."
            Assert-True (@(Get-ChildItem -LiteralPath $pushOutput -Filter 'Azure-Dashboard.html' -File -Recurse).Count -eq 1) "Azure $mode/$method lost its dashboard."
        }
    }
    foreach ($mode in @('Runner','Provider')) {
        foreach ($case in @('tenant','subscription','credential','visibility','vault')) {
            $args=@{ Mode=$mode; AzureSubscriptionFilter='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'; AzureConfirmSubscriptionVisibility=$true }
            if ($mode -eq 'Runner') {
                $args.RunnerProviders=@('Azure'); $args.PushToWUG=$true
                $args.AzureTarget='11111111-2222-3333-4444-555555555555'; $args.AzureWUGRestCredentialId=166
            }
            else {
                $args.Provider='Azure'; $args.Target=@('11111111-2222-3333-4444-555555555555')
                $args.Action='PushToWUG'; $args.WUGRestCredentialId=166
            }
            switch ($case) {
                'tenant' { if ($mode -eq 'Runner') { $args.AzureTarget='invalid' } else { $args.Target=@('invalid') } }
                'subscription' { $args.Remove('AzureSubscriptionFilter') }
                'credential' { if ($mode -eq 'Runner') { $args.Remove('AzureWUGRestCredentialId') } else { $args.Remove('WUGRestCredentialId') } }
                'visibility' { $args.Remove('AzureConfirmSubscriptionVisibility') }
                'vault' { $args.UseSystemVault=$true }
            }
            $global:WUGDiscoveryTestRegistered=$false; $blocked=$false
            try { & $fixtureScheduler @args } catch { $blocked=$_.Exception.Message -match 'Azure (runner|provider) push requires' }
            Assert-True ($blocked -and -not $global:WUGDiscoveryTestRegistered) "Azure $mode scheduling must reject invalid $case before registration."
        }
    }
    Write-Output 'PASS: Azure strict push, dashboard and vault forwarding across scheduler paths'
    $failedOutput = Join-Path $fixture 'failed-direct-provider'
    $failed = $false
    try {
        & $runnerScript -RunHyperV $true -RunNutanix $true -HyperVTarget 'hyperv.example' -NutanixTarget 'failed' `
            -OutputPath $failedOutput -NonInteractive -SkipDashboard
    }
    catch { $failed = $_.Exception.Message -match 'Discovery runner failed' }
    Assert-True $failed 'Runner did not propagate direct-provider discovery failure.'
    $failedMaster = @(Get-ChildItem -LiteralPath $failedOutput -Filter 'MasterPlan-*.json' -File)
    $failedRows = @(foreach ($row in (Get-Content -LiteralPath $failedMaster[0].FullName -Raw | ConvertFrom-Json)) { $row })
    Assert-True ($failedRows.Count -eq 1 -and $failedRows[0].Provider -eq 'HyperV') 'Runner reused a previous provider plan after failure.'
    $missingOutput = Join-Path $fixture 'missing-direct-targets'
    & $runnerScript -RunHyperV $true -RunLoadMaster $true -RunNutanix $true -RunProxmox $true -RunVMware $true `
        -OutputPath $missingOutput -NonInteractive -SkipDashboard
    Assert-True (@(Get-ChildItem -LiteralPath $missingOutput -Filter '*-plan-*.json' -File).Count -eq 0) 'Runner contacted a placeholder direct-provider target.'
    Assert-True (@(Get-ChildItem -LiteralPath $missingOutput -Filter 'result.json' -File -Recurse).Count -eq 0) 'Runner contacted a placeholder hypervisor target.'
    Write-Output 'PASS: explicit direct-provider targets and per-target vault credentials'

    $runnerPlanFunction = $helpersAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Export-DiscoveryRunnerPlan'
    }, $true)
    $proxmoxHelpers = @'
function Resolve-DiscoveryCredential {
    param($Name, $CredType, $ProviderLabel, [switch]$NonInteractive, [switch]$AutoUse)
    if ($Name -ne 'Proxmox.pve.example.Token' -or $CredType -ne 'BearerToken') { throw 'Incorrect Proxmox vault lookup.' }
    return 'fixture-proxmox-secret'
}
function Invoke-Discovery {
    param($ProviderName, $Target, $ApiPort, $Credential, $Options, $IgnoreCertErrors)
    if ($ProviderName -ne 'Proxmox' -or @($Target)[0] -ne 'pve.example' -or $ApiPort -ne 8006 -or $Credential.ApiToken -ne 'fixture-proxmox-secret') { throw 'Incorrect Proxmox discovery arguments.' }
    if ($global:ProxmoxFixturePin -and ($Options.PinnedCertificateSha256 -cne $global:ProxmoxFixturePin -or $IgnoreCertErrors -ne $false)) { throw 'Incorrect Proxmox discovery pin.' }
    [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    [Net.ServicePointManager]::DefaultConnectionLimit = 64
    [Net.ServicePointManager]::Expect100Continue = $false
    if ($global:ProxmoxFixtureFail) { throw 'Fixture discovery failed.' }
    foreach ($attrs in @(
        @{ 'Proxmox.DeviceType'='Cluster'; 'Proxmox.ApiHost'='pve.example' },
        @{ 'Proxmox.DeviceType'='Node'; 'Proxmox.NodeName'='node-a'; 'Proxmox.NodeIP'='192.0.2.10' },
        @{ 'Proxmox.DeviceType'='VM'; 'Proxmox.VMID'='100'; 'Proxmox.VMName'='vm-a'; 'Proxmox.ParentNode'='node-a' },
        @{ 'Proxmox.DeviceType'='CT'; 'Proxmox.VMID'='101'; 'Proxmox.VMName'='ct-a'; 'Proxmox.ParentNode'='node-a' }
    )) {
        [pscustomobject]@{
            DeviceName='pve.example'; DeviceIP='pve.example'; ProviderName='Proxmox'
            Name="health-$($attrs['Proxmox.DeviceType'])"; ItemType='ActiveMonitor'; MonitorType='REST'
            UniqueKey="proxmox:$($attrs['Proxmox.DeviceType'])"; Tags=@(); Attributes=$attrs
            MonitorParams=@{ RestApiCustomHeader="Authorization:PVEAPIToken=$($Credential.ApiToken)" }
        }
    }
}
function Invoke-RestMethod {
    [CmdletBinding()] param($Uri, $Method, $Headers)
    if ($Method -ne 'GET' -or $Headers.Authorization -ne 'PVEAPIToken=fixture-proxmox-secret') { throw 'Incorrect dashboard request authentication.' }
    [void]$global:ProxmoxFixtureRequests.Add($Uri)
    if ($global:ProxmoxFixtureStatusFailure -and $Uri -like '*/qemu/100/status/current') { throw 'Fixture status unavailable.' }
    if ($Uri -like '*/nodes/node-a/status') {
        return @{ data=@{ cpu=0.25; cpuinfo=@{ sockets=1; cores=2; cpus=4 }; memory=@{ used=1MB; total=2MB }; rootfs=@{ used=1GB; total=2GB }; uptime=50 } }
    }
    if ($Uri -like '*/qemu/100/config') { return @{ data=@{ sockets=1; cores=2 } } }
    if ($Uri -like '*/qemu/100/status/current' -or $Uri -like '*/lxc/101/status/current') {
        return @{ data=@{ cpu=0.1; cpus=2; mem=1MB; maxmem=2MB; maxdisk=4MB; netin=1KB; netout=2KB; status='running'; uptime=20 } }
    }
    throw "Unexpected Proxmox dashboard request: $Uri"
}
function Invoke-ProxmoxPinnedApi {
    param($Url, $ApiBase, $Authorization, $PinnedCertificateSha256)
    if ($PinnedCertificateSha256 -cne $global:ProxmoxFixturePin -or $ApiBase -ne 'https://pve.example:8006/api2/json') { throw 'Incorrect dashboard pin or API base.' }
    $global:ProxmoxFixturePinnedRequests++
    Invoke-RestMethod -Uri $Url -Method GET -Headers @{ Authorization = $Authorization }
}
function Test-Path {
    [CmdletBinding()] param($Path, $LiteralPath)
    if ($Path -like '*\Ipswitch\WhatsUp\Html\NmConsole') { throw 'Runner attempted local WUG dashboard deployment.' }
    if ($LiteralPath) { return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath }
    return Microsoft.PowerShell.Management\Test-Path -Path $Path
}
'@
    [IO.File]::WriteAllText((Join-Path $setupDir 'DiscoveryHelpers.ps1'), ($exportFunction.Extent.Text + "`n" + $runnerPlanFunction.Extent.Text + "`n" + $proxmoxHelpers))
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $discovery 'Setup-Proxmox-Discovery.ps1') -Destination (Join-Path $setupDir 'Setup-Proxmox-Discovery.ps1') -Force
    $proxmoxAst = Get-TestAst (Join-Path $discovery 'DiscoveryProvider-Proxmox.ps1')
    $proxmoxDashboard = $proxmoxAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Export-ProxmoxDashboardHtml'
    }, $true)
    $proxmoxRenderer = $proxmoxDashboard.Extent.Text.Replace('function Export-ProxmoxDashboardHtml', 'function Export-FixtureProxmoxDashboardHtml')
    [IO.File]::WriteAllText((Join-Path $setupDir 'DiscoveryProvider-Proxmox.ps1'), ($proxmoxRenderer + "`n" + @'
function Export-ProxmoxDashboardHtml {
    param($DashboardData, $OutputPath, $ReportTitle)
    $global:ProxmoxFixtureRows = @($DashboardData)
    Export-FixtureProxmoxDashboardHtml -DashboardData $DashboardData -OutputPath $OutputPath -ReportTitle $ReportTitle
}
'@))
    Microsoft.PowerShell.Management\Copy-Item -LiteralPath (Join-Path $root 'helpers\proxmox\Proxmox-Dashboard-Template.html') -Destination (Join-Path $fixture 'helpers\proxmox\Proxmox-Dashboard-Template.html')
    $global:ProxmoxFixtureRequests = [System.Collections.ArrayList]::new()
    $global:ProxmoxFixtureFail = $false
    $global:ProxmoxFixtureStatusFailure = $false
    $global:ProxmoxFixturePin = $null
    $global:ProxmoxFixturePinnedRequests = 0
    $originalCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
    $originalProtocol = [Net.ServicePointManager]::SecurityProtocol
    $originalLimit = [Net.ServicePointManager]::DefaultConnectionLimit
    $originalExpect = [Net.ServicePointManager]::Expect100Continue
    try {
        foreach ($menuChoice in @('1', '7')) {
            $blocked = & {
                param($selection)
                function Read-Host { param($Prompt) return $selection }
                try {
                    & (Join-Path $setupDir 'Setup-Proxmox-Discovery.ps1') -Target 'pve.example' -ApiPort 8006 `
                        -AuthMethod Token -OutputPath (Join-Path $fixture 'proxmox-menu') | Out-Null
                }
                catch { return $_.Exception.Message -match 'Proxmox WUG push is disabled' }
                return $false
            } $menuChoice
            Assert-True $blocked "Proxmox interactive menu choice $menuChoice must not push."
        }
        [Net.ServicePointManager]::ServerCertificateValidationCallback = $originalCallback
        [Net.ServicePointManager]::SecurityProtocol = $originalProtocol
        [Net.ServicePointManager]::DefaultConnectionLimit = $originalLimit
        [Net.ServicePointManager]::Expect100Continue = $originalExpect
        foreach ($skip in @($false, $true)) {
            $global:ProxmoxFixtureRequests.Clear()
            $proxmoxOutput = Join-Path $fixture "proxmox-report-$skip"
            & $runnerScript -RunProxmox $true -ProxmoxTarget 'pve.example' -OutputPath $proxmoxOutput -NonInteractive -SkipDashboard:$skip
            $native = @(Get-ChildItem -LiteralPath $proxmoxOutput -Filter 'monitor-plan.clixml' -File -Recurse)
            $master = @(Get-ChildItem -LiteralPath $proxmoxOutput -Filter 'MasterPlan-*.json' -File)
            Assert-True ($native.Count -eq 1 -and $master.Count -eq 1) 'Proxmox runner omitted native or master plans.'
            $rows = @(foreach ($row in (Import-Clixml -LiteralPath $native[0].FullName)) { $row })
            Assert-True ($rows.Count -eq 4 -and $rows[0].MonitorParams.RestApiCustomHeader -eq '*** REDACTED ***') 'Proxmox native plan omitted or failed to redact monitors.'
            if ($skip) {
                Assert-True ($global:ProxmoxFixtureRequests.Count -eq 0 -and @(Get-ChildItem -LiteralPath $proxmoxOutput -Filter 'proxmox-discovery-plan.json' -File -Recurse).Count -eq 1) 'SkipDashboard did not export JSON without dashboard requests.'
            }
            else {
                Assert-True ($global:ProxmoxFixtureRequests.Count -eq 4 -and @($global:ProxmoxFixtureRows).Count -eq 3) 'Proxmox native dashboard omitted live metrics.'
                Assert-True (@($global:ProxmoxFixtureRows | Where-Object { $_.Name -in @('node-a', 'vm-a', 'ct-a') -and $_.Status -eq 'running' }).Count -eq 3) 'Proxmox dashboard did not render node, VM, and container data.'
                $dashboard = @(Get-ChildItem -LiteralPath $proxmoxOutput -Filter 'Proxmox-Dashboard.html' -File -Recurse)
                Assert-True ($dashboard.Count -eq 1 -and (Get-Content -LiteralPath $dashboard[0].FullName -Raw) -match 'vm-a') 'Proxmox dashboard was not rendered.'
            }
            foreach ($file in @(Get-ChildItem -LiteralPath $proxmoxOutput -File -Recurse)) {
                Assert-True ((Get-Content -LiteralPath $file.FullName -Raw) -notmatch 'fixture-proxmox-secret') "Proxmox token leaked into $($file.Name)."
            }
            Assert-True ([Net.ServicePointManager]::ServerCertificateValidationCallback -eq $originalCallback -and [Net.ServicePointManager]::SecurityProtocol -eq $originalProtocol -and [Net.ServicePointManager]::DefaultConnectionLimit -eq $originalLimit -and [Net.ServicePointManager]::Expect100Continue -eq $originalExpect) 'Proxmox runner did not restore TLS settings.'
        }
        $proxmoxRunNow = Join-Path $fixture 'proxmox-run-now'
        $global:ProxmoxFixturePin = 'A' * 64
        & $fixtureScheduler -Mode Runner -RunnerProviders Proxmox -ProxmoxTarget 'pve.example' -ProxmoxPinnedCertificateSha256 $global:ProxmoxFixturePin -OutputPath $proxmoxRunNow -RunNow
        Assert-True (@(Get-ChildItem -LiteralPath $proxmoxRunNow -Filter 'Proxmox-Dashboard.html' -File -Recurse).Count -eq 1) 'Scheduled Proxmox RunNow omitted the dashboard.'
        Assert-True ($global:ProxmoxFixturePinnedRequests -eq 4) 'Scheduled Proxmox dashboard did not pin every request.'
        $global:ProxmoxFixturePin = $null
        foreach ($file in @(Get-ChildItem -LiteralPath $proxmoxRunNow -File -Recurse)) {
            Assert-True ((Get-Content -LiteralPath $file.FullName -Raw) -notmatch 'fixture-proxmox-secret') "Proxmox token leaked into scheduled output $($file.Name)."
        }
        $global:ProxmoxFixtureStatusFailure = $true
        $warningLog = & $runnerScript -RunProxmox $true -ProxmoxTarget 'pve.example' -OutputPath (Join-Path $fixture 'proxmox-partial') -NonInteractive 3>&1 6>&1 | Out-String
        Assert-True ($warningLog -match 'Could not fetch status for VM vm-a' -and @($global:ProxmoxFixtureRows | Where-Object { $_.Name -eq 'vm-a' -and $_.Status -eq 'unknown' }).Count -eq 1) 'Proxmox dashboard did not report a missing VM status.'
        $global:ProxmoxFixtureStatusFailure = $false
        $global:ProxmoxFixtureFail = $true
        $failed = $false
        try { & $runnerScript -RunProxmox $true -ProxmoxTarget 'pve.example' -OutputPath (Join-Path $fixture 'proxmox-failed') -NonInteractive }
        catch { $failed = $_.Exception.Message -match 'Discovery runner failed' }
        Assert-True ($failed -and [Net.ServicePointManager]::ServerCertificateValidationCallback -eq $originalCallback -and [Net.ServicePointManager]::SecurityProtocol -eq $originalProtocol -and [Net.ServicePointManager]::DefaultConnectionLimit -eq $originalLimit -and [Net.ServicePointManager]::Expect100Continue -eq $originalExpect) 'Proxmox failure was not propagated or TLS was not restored.'
        $blocked = $false
        try { & $runnerScript -RunProxmox $true -ProxmoxTarget 'pve.example' -PushToWUG -NonInteractive }
        catch { $blocked = $_.Exception.Message -match 'Proxmox runner push requires' }
        Assert-True $blocked 'Proxmox runner push without pin and credential was not blocked.'
    }
    finally {
        [Net.ServicePointManager]::ServerCertificateValidationCallback = $originalCallback
        [Net.ServicePointManager]::SecurityProtocol = $originalProtocol
        [Net.ServicePointManager]::DefaultConnectionLimit = $originalLimit
        [Net.ServicePointManager]::Expect100Continue = $originalExpect
        Remove-Variable -Name ProxmoxFixtureRequests, ProxmoxFixtureRows, ProxmoxFixtureFail, ProxmoxFixtureStatusFailure, ProxmoxFixturePin, ProxmoxFixturePinnedRequests -Scope Global -ErrorAction SilentlyContinue
    }
    Write-Output 'PASS: Proxmox native reporting, redaction, scheduling, and TLS restoration'
    Write-Output 'PASS: runner setup-provider dispatch'

    $fixtureCatalog = Join-Path $setupDir 'DiscoveryProviderCatalog.ps1'
    $catalogText = [IO.File]::ReadAllText($fixtureCatalog)
    $catalogText = $catalogText.Replace('$wizard = Get-DiscoveryWizardProviderCatalog',
        '$wizard = Get-DiscoveryWizardProviderCatalog; $wizard["Fixture"] = @{ Label = "Fixture" }')
    $catalogText = $catalogText.Replace("@('NetworkNeighborsProtocols', 'Protocols', 'NetworkNeighbors'),",
        "@('FixtureOption', 'FixtureOption', 'Fixture'), @('NetworkNeighborsProtocols', 'Protocols', 'NetworkNeighbors'),")
    [IO.File]::WriteAllText($fixtureCatalog, $catalogText, (New-Object Text.UTF8Encoding($true)))
    $genericStub = $stub.Replace('[string[]]$Target,', '[string[]]$Target,[string]$FixtureOption,')
    $genericStub += "`n" + 'Set-Content -LiteralPath (Join-Path $OutputPath "fixture-option.txt") -Value $FixtureOption'
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-Fixture-Discovery.ps1'), $genericStub, (New-Object Text.UTF8Encoding($true)))
    foreach ($method in @('direct', 'wrapper', 'encoded', 'runnow')) {
        $genericOutput = Join-Path $fixture "catalog-provider-$method"
        $genericArgs = @{
            ProviderTargets = @{ Fixture = @('fixture-host') }
            ProviderOptions = @{ Fixture = @{ FixtureOption = 'value,with;delimiters' } }
            OutputPath = $genericOutput
        }
        if ($method -eq 'direct') {
            & $runnerScript -Providers Fixture -NonInteractive @genericArgs
        }
        else {
            $genericArgs.Mode = 'Runner'
            $genericArgs.RunnerProviders = @('Fixture')
            if ($method -eq 'encoded') { $genericArgs.UseEncodedCommand = $true }
            if ($method -eq 'runnow') { $genericArgs.RunNow = $true }
            & $fixtureScheduler @genericArgs
            if ($method -ne 'runnow') {
                $stdout = Join-Path $fixture "catalog-provider-$method-out.txt"
                $stderr = Join-Path $fixture "catalog-provider-$method-err.txt"
                $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
                if ($process.ExitCode -ne 0) { throw "Catalog provider $method failed: $(Get-Content -LiteralPath $stderr -Raw)" }
            }
        }
        $marker = @(Get-ChildItem -LiteralPath $genericOutput -Filter 'fixture-option.txt' -File -Recurse)
        Assert-True ($marker.Count -eq 1 -and (Get-Content -LiteralPath $marker[0].FullName -Raw).Trim() -ceq 'value,with;delimiters') "Catalog provider $method lost its option."
    }
    foreach ($case in @('push', 'provider-push', 'unsafe-option', 'existing-provider')) {
        $args = @{ Mode = 'Runner'; RunnerProviders = @('Fixture'); ProviderTargets = @{ Fixture = @('host') }; OutputPath = $output }
        switch ($case) {
            'push' { $args.PushToWUG = $true }
            'provider-push' {
                $args = @{ Mode = 'Provider'; Provider = 'Fixture'; Target = @('host'); Action = 'PushToWUG'; OutputPath = $output }
            }
            'unsafe-option' { $args.ProviderOptions = @{ Fixture = @{ Action = 'PushToWUG' } } }
            'existing-provider' { $args.RunnerProviders = @('F5'); $args.ProviderTargets = @{ F5 = @('host') } }
        }
        $global:WUGDiscoveryTestRegistered = $false
        $blocked = $false
        try { & $fixtureScheduler @args -ErrorAction Stop } catch { $blocked = $true }
        Assert-True ($blocked -and -not $global:WUGDiscoveryTestRegistered) "Catalog input safety did not reject $case."
    }
    $strictCatalogText = $catalogText.Replace(
        '$wizard["Fixture"] = @{ Label = "Fixture" }',
        '$wizard["Fixture"] = @{ Label = "Fixture"; SupportsStrictPush = $true }')
    [IO.File]::WriteAllText($fixtureCatalog, $strictCatalogText, (New-Object Text.UTF8Encoding($true)))
    foreach ($method in @('runner', 'provider-runnow', 'runner-wrapper')) {
        $genericOutput = Join-Path $fixture "catalog-strict-$method"
        $options = @{ Fixture = @{ FixtureOption = 'strict;option' } }
        if ($method -eq 'runner') {
            & $runnerScript -Providers Fixture -ProviderTargets @{ Fixture = @('fixture-host') } `
                -ProviderOptions $options -OutputPath $genericOutput -NonInteractive -PushToWUG
        }
        elseif ($method -eq 'provider-runnow') {
            & $fixtureScheduler -Mode Provider -Provider Fixture -Target 'fixture-host' -Action PushToWUG `
                -ProviderOptions $options -OutputPath $genericOutput -RunNow
        }
        else {
            & $fixtureScheduler -Mode Runner -RunnerProviders Fixture -ProviderTargets @{ Fixture = @('fixture-host') } `
                -ProviderOptions $options -OutputPath $genericOutput -PushToWUG
            $stdout = Join-Path $fixture 'catalog-strict-out.txt'
            $stderr = Join-Path $fixture 'catalog-strict-err.txt'
            $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $global:WUGDiscoveryTestTaskArguments `
                -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -NoNewWindow
            if ($process.ExitCode -ne 0) { throw "Catalog strict wrapper failed: $(Get-Content -LiteralPath $stderr -Raw)" }
        }
        $strictMarkers = @(Get-ChildItem -LiteralPath $genericOutput -Filter 'strict.txt' -File -Recurse)
        $optionMarkers = @(Get-ChildItem -LiteralPath $genericOutput -Filter 'fixture-option.txt' -File -Recurse)
        Assert-True ($strictMarkers.Count -eq 1 -and $optionMarkers.Count -eq 1 -and
            (Get-Content -LiteralPath $optionMarkers[0].FullName -Raw).Trim() -ceq 'strict;option') "Catalog strict push $method lost strict mode or options."
    }
    $noStrictStub = $genericStub.Replace('[switch]$RequireCompletePush,', '')
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-Fixture-Discovery.ps1'), $noStrictStub, (New-Object Text.UTF8Encoding($true)))
    $global:WUGDiscoveryTestRegistered = $false
    $blocked = $false
    try { & $fixtureScheduler -Mode Provider -Provider Fixture -Target 'fixture-host' -Action PushToWUG -OutputPath $output }
    catch { $blocked = $_.Exception.Message -match 'must accept RequireCompletePush' }
    Assert-True ($blocked -and -not $global:WUGDiscoveryTestRegistered) 'Catalog push without a strict setup parameter was registered.'

    $scalarStub = $genericStub.Replace('[string[]]$Target,', '[string]$Target,')
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-Fixture-Discovery.ps1'), $scalarStub, (New-Object Text.UTF8Encoding($true)))
    $scalarOutput = Join-Path $fixture 'catalog-scalar-target'
    & $runnerScript -Providers Fixture -ProviderTargets @{ Fixture = @('fixture-host') } `
        -OutputPath $scalarOutput -NonInteractive -SkipDashboard
    Assert-True (@(Get-ChildItem -LiteralPath $scalarOutput -Filter 'monitor-plan.clixml' -File -Recurse).Count -eq 1) 'Catalog scalar target was not dispatched.'
    $blocked = $false
    try { & $runnerScript -Providers Fixture -ProviderTargets @{ Fixture = @('first', 'second') } `
            -OutputPath (Join-Path $fixture 'catalog-scalar-multiple') -NonInteractive -SkipDashboard }
    catch { $blocked = $_.Exception.Message -match 'Discovery runner failed' }
    Assert-True $blocked 'Catalog scalar target silently accepted multiple targets.'
    $snmpCatalogText = $strictCatalogText.Replace('SupportsStrictPush = $true', 'SupportsStrictPush = $true; UsesSnmpProfile = $true')
    [IO.File]::WriteAllText($fixtureCatalog, $snmpCatalogText, (New-Object Text.UTF8Encoding($true)))
    [IO.File]::WriteAllText((Join-Path $setupDir 'Setup-Fixture-Discovery.ps1'), $genericStub, (New-Object Text.UTF8Encoding($true)))
    $snmpRunnerOutput = Join-Path $fixture 'catalog-snmp-runner'
    & $runnerScript -Providers Fixture -ProviderTargets @{ Fixture = @('fixture-host') } -SnmpProfile 'fixture.Snmp' `
        -OutputPath $snmpRunnerOutput -NonInteractive -SkipDashboard
    $snmpRunnerMarker = @(Get-ChildItem -LiteralPath $snmpRunnerOutput -Filter 'snmp-profile.txt' -File -Recurse)
    Assert-True ($snmpRunnerMarker.Count -eq 1 -and (Get-Content -LiteralPath $snmpRunnerMarker[0].FullName -Raw).Trim() -eq 'fixture.Snmp|0') 'Catalog SNMP profile did not reach the runner setup.'
    $snmpProviderOutput = Join-Path $fixture 'catalog-snmp-provider'
    & $fixtureScheduler -Mode Provider -Provider Fixture -Target 'fixture-host' -AuthMethod SnmpV3 `
        -SnmpProfile 'fixture.Snmp' -OutputPath $snmpProviderOutput -RunNow
    $snmpProviderMarker = Join-Path $snmpProviderOutput 'snmp-profile.txt'
    Assert-True ((Test-Path -LiteralPath $snmpProviderMarker) -and
        (Get-Content -LiteralPath $snmpProviderMarker -Raw).Trim() -eq 'fixture.Snmp|3') 'Catalog SNMP profile or version did not reach the scheduled provider.'
    $runnerBackup = "$runnerScript.standalone-test"
    try {
        Move-Item -LiteralPath $runnerScript -Destination $runnerBackup -ErrorAction Stop
        $global:WUGDiscoveryTestRegistered = $false
        & $fixtureScheduler -Mode Provider -Provider F5 -Target 'fixture-host' -OutputPath $output
        Assert-True $global:WUGDiscoveryTestRegistered 'Standalone provider scheduling incorrectly required the runner script.'
    }
    finally {
        if (Test-Path -LiteralPath $runnerBackup) { Move-Item -LiteralPath $runnerBackup -Destination $runnerScript -ErrorAction Stop }
    }
    Write-Output 'PASS: catalog-only provider and fail-closed scheduling'
}
finally {
    if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force }
    Remove-Variable -Name WUGDiscoveryTestTaskArguments, WUGDiscoveryTestRegistered, wlcCreates, wlcAssignments, wlcUpdates, wlcInterfaces, wlcFailDeviceLookup -Scope Global -ErrorAction SilentlyContinue
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBncOll6fOYlgzk
# E3FB1wtuzwWy3/cTF6+RqbLrynLYg6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAT
# alEckdQlSOgM7fDtZT34FiclaDQbnh4i5ZjhSYodGzANBgkqhkiG9w0BAQEFAASC
# AgAVILsN3jOE8D7k+tvQw8yTfyh9X7bfYBXe0AEH/988j/fO+DOWazhhhH+FgwHi
# S3yGix/JABjxS20yck78Rla9Toa/jCVaiAehgyCyDWIIduPt6IM9R/PreqljpwVB
# JfKCS7V0iB/XX7KyuNr2fQScNlwnk5uKK9IDX9TbBXtqN30+UtISiAV4d5tJbl0H
# ipHUKJLBOicxyP7pV4mN1tS6GN08bIRtLd7h9hFS6EtcatSB7LXETmsc9VUCWpxJ
# diPDtjDDOSwO+SHOgaytnk7BU6fc17pHJ93dCVs4cYXn2A6rQchIv5og0jDiX07Y
# 2hKuSIKzuDRGliV/Qa9pw1iuJZq6XDFwvOgnaJf68iuXZ74eorDAan0HiBAXd6fN
# cFfEhu6U6h3ofu3Qsq2aPxWZeS5pEX/cKcTaTwOkLGpbplZOL348sOWxE9EDcBIM
# LlIgGzS1k9HONDVhjOIVqDzCJDMg1rMyhVToFes+1+LCKfIxXWoTIpwp7Qo68U/S
# rYdYmZ1zJifTalxPWpYv7RrWPA69nBJ5xY45ZacdoK7X4yigAIeYCNb/16nG4GV4
# DZUk3A8kvovSr4s4HS6A8kKkhnLhCHRo4yD7n1QcWqbKQ46Qf2janDsuWexLBueS
# ofaEcPa/CwwJiDmaChHcIiAOn5XNGwA0GZ70+iLCbu+fzqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTYwMDA4MTdaMC8GCSqGSIb3DQEJBDEiBCCj/b+X8WF1
# o0oKWbaf32G6m3Oceoy2NQxDpecCzYVYbzANBgkqhkiG9w0BAQEFAASCAgBvus2R
# FTot1Vk+sAekOp2TAlc73QYltBkdOjGJNFIFlkuKb5xp8PHnEP0ztxhkztgZNtV3
# 1PTJQCtOHVu/ZIbeAe0t8XhlgVZjZhkxWlO8yTRPfYye2Y/+g7yhz4JO7Z36KOVP
# dbNtDTUdEIyNliEgSoUBeGWNf6UCcLNv4yz5exBOjXOWd6WoogsfNlUrkN+Q5rTJ
# bXxZ7Cu8mK9crgi0QFHUghMD2Mv2/l5Aqa+fbIr0+/VhnV6NB8n00RfJT5UXsnYo
# +SZvXDZ9pynzujxLSeTIz1h0t6pMXPkF9HuOduQYufURBAylKOqpyjLCw0GgP5iR
# 7QPMAYhEeMH5NWVcIR66TZzUlku7kLIXsiEKYZ3DaH+Mw+5FWGz3RhFRPsNv+6sC
# snt1Hycpx/xNj0iL9l5VnH77Vz+OpLFuAMioQbD0rWOIXwTAQQQmyuTT5QZ6FwaA
# dHQwmWukMieMtz3F93xRni6eZYF6BIDKM4tCJv5OCwLqn9al4xUkxTNi5YpRmV3u
# +HjIwGXjqf1HmvBuM+U3yqxfFJGP+c8Uf2/IPHDwbhLr92BZ+4zXmUAfB+1TICpV
# ziss5Wy1v9mmw2MfJCd/9ZDW4R/8+HZgwOL5GtseOH8jApZl136MjyohUWzWy+4x
# LC0QqQLNZGJRHQErjDKyWhG/zJJUJDiWAUNYIg==
# SIG # End signature block
