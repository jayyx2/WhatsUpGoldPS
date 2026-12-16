#requires -Version 5.1

function ConvertFrom-WUGSnmpInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$SystemRows,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$EntityRows
    )

    $systemOids = @{
        '1.3.6.1.2.1.1.1.0' = 'Description'
        '1.3.6.1.2.1.1.2.0' = 'ObjectId'
        '1.3.6.1.2.1.1.5.0' = 'Name'
    }
    $entityColumns = @{
        '2' = 'Description'; '4' = 'Parent'; '5' = 'Class'; '6' = 'Name'
        '7' = 'HardwareRevision'; '8' = 'FirmwareVersion'; '9' = 'SoftwareVersion'
        '10' = 'SerialNumber'; '11' = 'Manufacturer'; '13' = 'Model'
    }
    $system = @{}
    foreach ($row in $SystemRows) {
        $oid = ([string]$row.OID).TrimStart('.')
        if ($systemOids.ContainsKey($oid) -and $row.Type -notin @('NoSuchObject', 'NoSuchInstance', 'EndOfMibView')) {
            $name = $systemOids[$oid]
            if ($system.ContainsKey($name)) { throw "Duplicate SNMP system value: $oid" }
            $system[$name] = [string]$row.Value
        }
    }

    $entities = @{}
    foreach ($row in $EntityRows) {
        $oid = ([string]$row.OID).TrimStart('.')
        if ($oid -notmatch '^1\.3\.6\.1\.2\.1\.47\.1\.1\.1\.1\.(\d+)\.([1-9]\d*)$') { continue }
        $column = $Matches[1]
        $index = $Matches[2]
        if (-not $entityColumns.ContainsKey($column) -or $row.Type -in @('NoSuchObject', 'NoSuchInstance', 'EndOfMibView')) { continue }
        if (-not $entities.ContainsKey($index)) { $entities[$index] = @{ Index = $index } }
        $name = $entityColumns[$column]
        if ($entities[$index].ContainsKey($name)) { throw "Duplicate ENTITY-MIB value: $oid" }
        $entities[$index][$name] = [string]$row.Value
    }

    $components = @($entities.Keys | Sort-Object { [decimal]$_ } | ForEach-Object { [pscustomobject]$entities[$_] })
    $chassis = @($components | Where-Object { $_.PSObject.Properties['Class'] -and $_.Class -eq '3' })
    $primary = if ($chassis.Count -eq 1) { $chassis[0] } else { $null }
    $identityStatus = if ($chassis.Count -eq 1) { 'Identified' } elseif ($chassis.Count -gt 1) { 'Ambiguous' } else { 'Unavailable' }
    $identity = @{}
    foreach ($name in @('Manufacturer', 'Model', 'SerialNumber', 'FirmwareVersion', 'HardwareRevision', 'SoftwareVersion')) {
        $identity[$name] = if ($primary -and $primary.PSObject.Properties[$name]) { $primary.$name } else { $null }
    }

    [pscustomobject][ordered]@{
        System = [pscustomobject]$system
        ChassisIdentityStatus = $identityStatus
        Manufacturer = $identity.Manufacturer
        Model = $identity.Model
        SerialNumber = $identity.SerialNumber
        FirmwareVersion = $identity.FirmwareVersion
        HardwareRevision = $identity.HardwareRevision
        SoftwareVersion = $identity.SoftwareVersion
        Components = $components
    }
}

function Get-WUGSnmpInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][hashtable]$Credential,
        [ValidateRange(1, 65535)][int]$Port = 161,
        [ValidateRange(500, 60000)][int]$Timeout = 3000
    )

    if (-not (Get-Command Invoke-InterfaceGroupSnmpWalk -ErrorAction SilentlyContinue)) {
        . (Join-Path $PSScriptRoot '..\interfaces\InterfaceGroupSnmpHelpers.ps1')
        Initialize-InterfaceGroupSnmp
    }

    $results = [ordered]@{}
    foreach ($item in @(
        @{ Name = 'System'; Oid = '1.3.6.1.2.1.1' },
        @{ Name = 'Entity'; Oid = '1.3.6.1.2.1.47.1.1.1.1' }
    )) {
        try {
            $rows = @(Invoke-InterfaceGroupSnmpWalk -Target $Target -Oid $item.Oid -Credential $Credential -Port $Port -Timeout $Timeout -ErrorAction Stop)
            $usable = @($rows | Where-Object { $_.Type -notin @('NoSuchObject', 'NoSuchInstance', 'EndOfMibView') })
            $results[$item.Name] = [pscustomobject]@{
                Status = if ($usable.Count -gt 0) { 'Collected' } else { 'Unavailable' }
                Rows = $rows
                Error = $null
            }
        }
        catch {
            $results[$item.Name] = [pscustomobject]@{ Status = 'Failed'; Rows = @(); Error = $_.Exception.Message }
        }
    }

    $normalized = ConvertFrom-WUGSnmpInventory -SystemRows @($results.System.Rows) -EntityRows @($results.Entity.Rows)
    $statuses = @($results.System.Status, $results.Entity.Status)
    $status = if ($statuses -notcontains 'Collected') {
        if ($statuses -contains 'Failed') { 'Failed' } else { 'Unavailable' }
    } elseif ($statuses -contains 'Failed' -or $statuses -contains 'Unavailable') { 'Partial' } else { 'Collected' }
    $timestamp = [datetime]::UtcNow.ToString('o')

    [pscustomobject][ordered]@{
        Target = $Target
        CollectionTimestampUtc = $timestamp
        CollectionStatus = $status
        Raw = [pscustomobject]$results
        Normalized = $normalized
        NativeInventory = $null
        Synchronization = @()
    }
}

function Get-WUGInventoryPropertyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$InputObject,
        [Parameter(Mandatory)][string]$Name
    )
    $property = $InputObject.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Test-WUGInventoryAddressInSubnet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$IPAddress,
        [Parameter(Mandatory)][string]$Subnet
    )

    if ($Subnet -notmatch '^([^/]+)/(\d{1,2})$') { throw "Invalid IPv4 CIDR subnet: $Subnet" }
    $networkText = $Matches[1]
    $prefix = [int]$Matches[2]
    if ($prefix -lt 0 -or $prefix -gt 32) { throw "Invalid IPv4 CIDR prefix: $Subnet" }
    $address = $null
    $network = $null
    if (-not [System.Net.IPAddress]::TryParse($IPAddress, [ref]$address) -or
        -not [System.Net.IPAddress]::TryParse($networkText, [ref]$network) -or
        $address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
        $network.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "Invalid IPv4 address or subnet: $IPAddress / $Subnet"
    }

    $addressBytes = $address.GetAddressBytes()
    $networkBytes = $network.GetAddressBytes()
    [uint64]$addressNumber = 0
    [uint64]$networkNumber = 0
    for ($i = 0; $i -lt 4; $i++) {
        $addressNumber = ($addressNumber * 256) + $addressBytes[$i]
        $networkNumber = ($networkNumber * 256) + $networkBytes[$i]
    }
    [uint64]$blockSize = [Math]::Pow(2, 32 - $prefix)
    [uint64]$networkStart = [Math]::Floor($networkNumber / $blockSize) * $blockSize
    return ([Math]::Floor($addressNumber / $blockSize) * $blockSize) -eq $networkStart
}

function New-WUGInventoryRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Device,
        [Parameter(Mandatory)]$Collection,
        [string[]]$DeviceGroups = @(),
        [ValidateSet('OT', 'IT', 'Unclassified')][string]$Classification = 'Unclassified',
        [string]$ManagementProtocol = 'SNMP'
    )

    $facts = $Collection.Normalized
    $raw = $Collection.Raw
    $deviceName = Get-WUGInventoryPropertyValue -InputObject $Device -Name 'name'
    if (-not $deviceName) { $deviceName = Get-WUGInventoryPropertyValue -InputObject $Device -Name 'displayName' }
    $address = Get-WUGInventoryPropertyValue -InputObject $Device -Name 'networkAddress'
    $systemDescriptionValue = Get-WUGInventoryPropertyValue -InputObject $facts.System -Name 'Description'
    $systemDescription = if ($systemDescriptionValue) { [string]$systemDescriptionValue } else { '' }
    $success = $Collection.CollectionStatus -in @('Collected', 'Partial')
    $firmware = if ($success -and $facts.FirmwareVersion) { [string]$facts.FirmwareVersion } else { $null }

    [pscustomobject][ordered]@{
        DeviceId = Get-WUGInventoryPropertyValue -InputObject $Device -Name 'id'
        DeviceName = if ($deviceName) { [string]$deviceName } else { [string]$Collection.Target }
        IPAddress = if ($address) { [string]$address } else { [string]$Collection.Target }
        Manufacturer = $facts.Manufacturer
        ProductFamily = $null
        Model = $facts.Model
        FirmwareVersion = $firmware
        SerialNumber = $facts.SerialNumber
        HardwareRevision = $facts.HardwareRevision
        OperatingSystem = if (Get-WUGInventoryPropertyValue -InputObject $Device -Name 'os') { [string](Get-WUGInventoryPropertyValue -InputObject $Device -Name 'os') } else { $systemDescription }
        DeviceType = Get-WUGInventoryPropertyValue -InputObject $Device -Name 'deviceType'
        DeviceGroup = (@($DeviceGroups | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique) -join ', ')
        CollectedAt = [string]$Collection.CollectionTimestampUtc
        LastSuccessfulCollectionAt = if ($success) { [string]$Collection.CollectionTimestampUtc } else { $null }
        CollectionStatus = [string]$Collection.CollectionStatus
        SystemCollectionStatus = [string]$raw.System.Status
        EntityCollectionStatus = [string]$raw.Entity.Status
        SystemCollectionError = $raw.System.Error
        EntityCollectionError = $raw.Entity.Error
        ManagementProtocol = $ManagementProtocol
        Classification = $Classification
        Components = @($facts.Components)
        RawCollectedData = $raw
        NativeInventory = $Collection.NativeInventory
        Synchronization = @($Collection.Synchronization)
    }
}

function Get-WUGInventory {
    [CmdletBinding()]
    param(
        [int[]]$DeviceId,
        [string[]]$Subnet,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$SnmpCredentialName,
        [ValidateSet('V1', 'V2', 'V3')][string]$SnmpVersion = 'V2',
        [ValidateRange(1, 65535)][int]$SnmpPort = 161,
        [ValidateRange(500, 60000)][int]$Timeout = 3000,
        [hashtable]$ClassificationByDeviceId = @{},
        [switch]$SkipGroups,
        [switch]$SkipNativeInventory
    )

    foreach ($commandName in @('Get-WUGDevice')) {
        if (-not (Get-Command -Name $commandName -ErrorAction SilentlyContinue)) {
            throw "$commandName is not available. Import WhatsUpGoldPS and connect to WUG first."
        }
    }
    if ((-not $SkipGroups -and -not (Get-Command Get-WUGDeviceGroupMembership -ErrorAction SilentlyContinue)) -or
        (-not $SkipNativeInventory -and -not (Get-Command Get-WUGDeviceTemplate -ErrorAction SilentlyContinue))) {
        throw 'Required WUG inventory commands are unavailable. Import WhatsUpGoldPS or use the matching skip options.'
    }
    $bearer = Get-Variable -Name WUGBearerHeaders -Scope Global -ErrorAction SilentlyContinue
    $serverUri = Get-Variable -Name WhatsUpServerBaseURI -Scope Global -ErrorAction SilentlyContinue
    if (-not $bearer -or -not $bearer.Value -or -not $serverUri -or -not $serverUri.Value) {
        throw 'WhatsUpGoldPS is not connected. Run Connect-WUGServer before inventory collection.'
    }
    foreach ($classificationEntry in $ClassificationByDeviceId.GetEnumerator()) {
        if ([string]$classificationEntry.Value -notin @('OT', 'IT', 'Unclassified')) {
            throw "Invalid inventory classification for WUG device '$($classificationEntry.Key)': $($classificationEntry.Value)"
        }
    }

    $discoveryPath = Join-Path $PSScriptRoot '..\discovery\DiscoveryHelpers.ps1'
    if (-not (Get-Command Get-DiscoveryCredential -ErrorAction SilentlyContinue)) {
        if (-not (Test-Path -LiteralPath $discoveryPath -PathType Leaf)) { throw "Credential helper not found: $discoveryPath" }
        . $discoveryPath
    }
    $snmpHelpersPath = Join-Path $PSScriptRoot '..\interfaces\InterfaceGroupSnmpHelpers.ps1'
    if (-not (Get-Command ConvertTo-InterfaceGroupSnmpCredential -ErrorAction SilentlyContinue)) {
        if (-not (Test-Path -LiteralPath $snmpHelpersPath -PathType Leaf)) { throw "SNMP credential helper not found: $snmpHelpersPath" }
        . $snmpHelpersPath
    }
    Initialize-DiscoveryVault
    $storedCredential = Get-DiscoveryCredential -Name $SnmpCredentialName -ErrorAction Stop
    if (-not $storedCredential) { throw "SNMP vault credential '$SnmpCredentialName' is unavailable." }
    $snmpCredential = (ConvertTo-InterfaceGroupSnmpCredential -Name $SnmpCredentialName -Version $SnmpVersion -Stored $storedCredential).Parameters
    if (-not (Get-Command Invoke-InterfaceGroupSnmpWalk -ErrorAction SilentlyContinue)) {
        Initialize-InterfaceGroupSnmp
    }

    $devices = if ($DeviceId -and $DeviceId.Count -gt 0) {
        @(Get-WUGDevice -DeviceId $DeviceId -View card -ErrorAction Stop)
    } else {
        @(Get-WUGDevice -View card -ErrorAction Stop)
    }
    if ($Subnet -and $Subnet.Count -gt 0) {
        foreach ($cidr in $Subnet) {
            if ($cidr -notmatch '^([^/]+)/(\d{1,2})$' -or [int]$Matches[2] -gt 32) {
                throw "Invalid IPv4 CIDR subnet: $cidr"
            }
            $null = Test-WUGInventoryAddressInSubnet -IPAddress $Matches[1] -Subnet $cidr
        }
        $devices = @($devices | Where-Object {
            $deviceAddress = Get-WUGInventoryPropertyValue -InputObject $_ -Name 'networkAddress'
            if (-not $deviceAddress) { return $false }
            foreach ($cidr in $Subnet) {
                if (Test-WUGInventoryAddressInSubnet -IPAddress ([string]$deviceAddress) -Subnet $cidr) { return $true }
            }
            return $false
        })
    }

    $records = [System.Collections.Generic.List[object]]::new()
    foreach ($device in $devices) {
        $address = [string](Get-WUGInventoryPropertyValue -InputObject $device -Name 'networkAddress')
        $id = Get-WUGInventoryPropertyValue -InputObject $device -Name 'id'
        $groups = @()
        if (-not $SkipGroups -and $id) {
            try {
                $memberships = @(Get-WUGDeviceGroupMembership -DeviceId ([string]$id) -ErrorAction Stop)
                $groups = @($memberships | ForEach-Object {
                    $groupName = Get-WUGInventoryPropertyValue -InputObject $_ -Name 'displayName'
                    if (-not $groupName) { $groupName = Get-WUGInventoryPropertyValue -InputObject $_ -Name 'name' }
                    if ($groupName) { [string]$groupName }
                } | Select-Object -Unique)
            }
            catch {
                Write-Warning "Could not retrieve group membership for WUG device '$id': $($_.Exception.Message)"
            }
        }

        $collection = if ($address) {
            Get-WUGSnmpInventory -Target $address -Credential $snmpCredential -Port $SnmpPort -Timeout $Timeout
        } else {
            [pscustomobject][ordered]@{
                Target = ''
                CollectionTimestampUtc = [datetime]::UtcNow.ToString('o')
                CollectionStatus = 'Unavailable'
                Raw = [pscustomobject]@{
                    System = [pscustomobject]@{ Status = 'Unavailable'; Rows = @(); Error = 'WUG device has no network address.' }
                    Entity = [pscustomobject]@{ Status = 'Unavailable'; Rows = @(); Error = 'WUG device has no network address.' }
                }
                Normalized = ConvertFrom-WUGSnmpInventory -SystemRows @() -EntityRows @()
                NativeInventory = $null
                Synchronization = @()
            }
        }

        if (-not $SkipNativeInventory -and $id) {
            try {
                $template = @(Get-WUGDeviceTemplate -DeviceId ([int]$id) -Options l2 -ErrorAction Stop) | Select-Object -First 1
                if ($template) { $collection.NativeInventory = Get-WUGInventoryPropertyValue -InputObject $template -Name 'layer2Data' }
            }
            catch {
                Write-Warning "Could not retrieve native inventory for WUG device '$id': $($_.Exception.Message)"
            }
        }
        $classification = 'Unclassified'
        if ($id -and $ClassificationByDeviceId.ContainsKey([string]$id)) {
            $classification = [string]$ClassificationByDeviceId[[string]$id]
        }
        $records.Add((New-WUGInventoryRecord -Device $device -Collection $collection -DeviceGroups $groups -Classification $classification))
        Write-Progress -Activity 'Collecting WUG device inventory' -Status "Processed device $($records.Count) of $($devices.Count)" `
            -PercentComplete ([Math]::Round(($records.Count / [Math]::Max($devices.Count, 1)) * 100))
    }
    Write-Progress -Activity 'Collecting WUG device inventory' -Completed
    return @($records)
}

function Get-WUGInventoryReportData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Inventory
    )

    $records = @($Inventory)
    $total = $records.Count
    $attributes = @(
        @{ Name = 'Manufacturer'; Label = 'Devices with manufacturer' },
        @{ Name = 'Model'; Label = 'Devices with model' },
        @{ Name = 'FirmwareVersion'; Label = 'Devices with firmware' },
        @{ Name = 'SerialNumber'; Label = 'Devices with serial number' }
    )
    $completeness = foreach ($attribute in $attributes) {
        $count = @($records | Where-Object {
            $value = $_.PSObject.Properties[$attribute.Name]
            $null -ne $value -and -not [string]::IsNullOrWhiteSpace([string]$value.Value)
        }).Count
        [pscustomobject][ordered]@{
            Metric = $attribute.Label
            Count = $count
            ScopeDeviceCount = $total
            Percentage = if ($total -gt 0) { [Math]::Round(($count / $total) * 100, 2) } else { 0 }
        }
    }

    $incomplete = @($records | Where-Object {
        $record = $_
        @($attributes | Where-Object {
            $value = $record.PSObject.Properties[$_.Name]
            $null -eq $value -or [string]::IsNullOrWhiteSpace([string]$value.Value)
        }).Count -gt 0
    }).Count
    $failed = @($records | Where-Object { $_.CollectionStatus -eq 'Failed' }).Count
    $unavailable = @($records | Where-Object { $_.CollectionStatus -eq 'Unavailable' }).Count
    $partial = @($records | Where-Object { $_.CollectionStatus -eq 'Partial' }).Count
    $unsupported = @($records | Where-Object { $_.CollectionStatus -eq 'Unsupported' }).Count

    $firmwareGroups = @($records | Group-Object -Property {
        $manufacturer = if ($_.Manufacturer) { [string]$_.Manufacturer } else { 'Unknown' }
        $model = if ($_.Model) { [string]$_.Model } else { 'Unknown' }
        $firmware = if ($_.FirmwareVersion) { [string]$_.FirmwareVersion } else { 'Unknown' }
        "$manufacturer$([char]31)$model$([char]31)$firmware"
    })
    $firmwareReport = foreach ($group in $firmwareGroups) {
        $parts = $group.Name -split [char]31, 3
        $successful = @($group.Group | Where-Object {
            $_.CollectionStatus -in @('Collected', 'Partial') -and $_.LastSuccessfulCollectionAt
        } | Sort-Object LastSuccessfulCollectionAt -Descending)
        [pscustomobject][ordered]@{
            Manufacturer = $parts[0]
            Model = $parts[1]
            FirmwareVersion = $parts[2]
            DeviceCount = $group.Count
            Devices = (@($group.Group | ForEach-Object { $_.DeviceName } | Sort-Object -Unique) -join ', ')
            DeviceGroup = (@($group.Group | ForEach-Object { $_.DeviceGroup } | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
            LastSuccessfulCollectionAt = if ($successful.Count -gt 0) { $successful[0].LastSuccessfulCollectionAt } else { $null }
        }
    }

    $hardwareReport = foreach ($record in $records) {
        [pscustomobject][ordered]@{
            DeviceName = $record.DeviceName
            IPAddress = $record.IPAddress
            Manufacturer = $record.Manufacturer
            Model = $record.Model
            DeviceType = $record.DeviceType
            HardwareRevision = $record.HardwareRevision
            SerialNumber = $record.SerialNumber
            Components = (@($record.Components | ForEach-Object {
                $fields = @(
                    (Get-WUGInventoryPropertyValue -InputObject $_ -Name 'Name')
                    (Get-WUGInventoryPropertyValue -InputObject $_ -Name 'Manufacturer')
                    (Get-WUGInventoryPropertyValue -InputObject $_ -Name 'Model')
                    (Get-WUGInventoryPropertyValue -InputObject $_ -Name 'FirmwareVersion')
                    (Get-WUGInventoryPropertyValue -InputObject $_ -Name 'SerialNumber')
                ) |
                    Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
                $fields -join ' '
            } | Where-Object { $_ }) -join ' | ')
            DeviceGroup = $record.DeviceGroup
            CollectionStatus = $record.CollectionStatus
        }
    }

    $otReport = @($records | Where-Object { $_.Classification -eq 'OT' } | ForEach-Object {
        [pscustomobject][ordered]@{
            DeviceName = $_.DeviceName
            IPAddress = $_.IPAddress
            Manufacturer = $_.Manufacturer
            ProductFamily = $_.ProductFamily
            Model = $_.Model
            FirmwareVersion = $_.FirmwareVersion
            SerialNumber = $_.SerialNumber
            HardwareRevision = $_.HardwareRevision
            Classification = $_.Classification
            ManagementProtocol = $_.ManagementProtocol
            CollectionStatus = $_.CollectionStatus
            LastSuccessfulCollectionAt = $_.LastSuccessfulCollectionAt
            DeviceGroup = $_.DeviceGroup
        }
    })

    $syncReport = foreach ($record in $records) {
        foreach ($attribute in @('Manufacturer', 'Model', 'FirmwareVersion', 'SerialNumber', 'HardwareRevision')) {
            $collected = $record.PSObject.Properties[$attribute]
            $value = if ($collected) { $collected.Value } else { $null }
            $existing = $null
            if ($record.NativeInventory) {
                $native = $record.NativeInventory.PSObject.Properties[$attribute]
                if ($native) { $existing = $native.Value }
            }
            $sync = @($record.Synchronization | Where-Object { $_.CollectedAttribute -eq $attribute } | Select-Object -First 1)
            $syncStatus = if ($sync.Count -gt 0) { [string](Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'SynchronizationStatus') } else { $null }
            $targetNativeField = if ($sync.Count -gt 0) { Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'TargetNativeField' } else { $null }
            $verifiedValue = if ($sync.Count -gt 0) { Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'VerifiedNativeValue' } else { $null }
            $verified = if ($sync.Count -gt 0) { Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'Verified' } else { $false }
            $syncError = if ($sync.Count -gt 0) { Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'Error' } else { $null }
            $syncTimestamp = if ($sync.Count -gt 0) { Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'LastSynchronizationTimestamp' } else { $null }
            $state = if ($syncStatus) {
                $requestedState = $syncStatus
                if ($requestedState -eq 'Synchronized') {
                    $isVerified = $verified -eq $true -and $targetNativeField -and
                        $null -ne $value -and [string]$verifiedValue -ceq [string]$value
                    if ($isVerified) { 'Synchronized' } else { 'Update Pending' }
                } else {
                    $requestedState
                }
            } elseif ($record.CollectionStatus -in @('Failed', 'Unavailable', 'Unsupported')) {
                'Collection Unavailable'
            } elseif ($null -eq $value -or [string]::IsNullOrWhiteSpace([string]$value)) {
                'Collection Unavailable'
            } else {
                'Native Field Not Writable'
            }
            [pscustomobject][ordered]@{
                DeviceName = $record.DeviceName
                IPAddress = $record.IPAddress
                CollectedAttribute = $attribute
                CollectedValue = $value
                ExistingNativeValue = $existing
                TargetNativeField = $targetNativeField
                SynchronizationStatus = $state
                LastSynchronizationTimestamp = $syncTimestamp
                Error = if ($syncError) { $syncError } elseif ($state -eq 'Native Field Not Writable') { 'No verified native inventory write mapping is configured.' } elseif ($syncStatus -eq 'Synchronized' -and $state -ne 'Synchronized') { 'The native field update has not been verified against the collected value.' } else { $null }
                DeviceGroup = $record.DeviceGroup
            }
        }
    }

    $attributeSyncReport = foreach ($record in $records) {
        $recordSync = Get-WUGInventoryPropertyValue -InputObject $record -Name 'AttributeSynchronization'
        foreach ($sync in @($recordSync | Where-Object { $null -ne $_ })) {
            [pscustomobject][ordered]@{
                DeviceId = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'DeviceId'
                DeviceName = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'DeviceName'
                IPAddress = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'IPAddress'
                DeviceGroup = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'DeviceGroup'
                CollectedAttribute = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'CollectedAttribute'
                CollectedValue = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'CollectedValue'
                TargetStorage = 'WUG Device Attribute'
                TargetAttributeName = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'TargetAttributeName'
                ExistingAttributeValue = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'ExistingAttributeValue'
                VerifiedAttributeValue = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'VerifiedAttributeValue'
                Verified = (Get-WUGInventoryPropertyValue -InputObject $sync -Name 'Verified') -eq $true
                SynchronizationStatus = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'SynchronizationStatus'
                LastSynchronizationTimestamp = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'LastSynchronizationTimestamp'
                Error = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'Error'
            }
        }
    }

    [pscustomobject][ordered]@{
        Overview = $records
        Completeness = @(
            [pscustomobject][ordered]@{ Metric = 'Total monitored devices'; Count = $total; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { 100 } else { 0 } }
        ) + @($completeness) + @(
            [pscustomobject][ordered]@{ Metric = 'Devices with incomplete inventory'; Count = $incomplete; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round(($incomplete / $total) * 100, 2) } else { 0 } },
            [pscustomobject][ordered]@{ Metric = 'Devices with unsuccessful inventory collection'; Count = $failed + $unavailable; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round((($failed + $unavailable) / $total) * 100, 2) } else { 0 } },
            [pscustomobject][ordered]@{ Metric = 'Devices with failed collection'; Count = $failed; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round(($failed / $total) * 100, 2) } else { 0 } },
            [pscustomobject][ordered]@{ Metric = 'Devices with unavailable inventory data'; Count = $unavailable; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round(($unavailable / $total) * 100, 2) } else { 0 } },
            [pscustomobject][ordered]@{ Metric = 'Devices with partial collection'; Count = $partial; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round(($partial / $total) * 100, 2) } else { 0 } },
            [pscustomobject][ordered]@{ Metric = 'Devices with unsupported collection'; Count = $unsupported; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round(($unsupported / $total) * 100, 2) } else { 0 } }
        )
        Firmware = @($firmwareReport)
        Hardware = @($hardwareReport)
        OT = $otReport
        Synchronization = @($syncReport)
        AttributeSynchronization = @($attributeSyncReport)
    }
}

function Export-WUGInventoryReports {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Inventory,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$OutputPath,
        [switch]$Offline
    )

    if ($Inventory.Count -eq 0) { throw 'Inventory is empty; refusing to generate misleading empty reports.' }
    if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop
    }
    $reports = Join-Path $PSScriptRoot '..\reports'
    $renderer = Join-Path $reports 'Export-DynamicDashboardHtml.ps1'
    if (-not (Get-Command Export-DynamicDashboardHtml -ErrorAction SilentlyContinue)) {
        if (-not (Test-Path -LiteralPath $renderer -PathType Leaf)) { throw "Shared dashboard renderer not found: $renderer" }
        . $renderer
    }

    $data = Get-WUGInventoryReportData -Inventory $Inventory
    $encoding = [System.Text.UTF8Encoding]::new($true)
    $jsonPath = Join-Path $OutputPath 'Inventory-Data.json'
    [System.IO.File]::WriteAllText($jsonPath, ($data | ConvertTo-Json -Depth 12), $encoding)
    $data.Overview | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-Overview.csv') -NoTypeInformation -Encoding UTF8
    $data.Firmware | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-Firmware.csv') -NoTypeInformation -Encoding UTF8
    $data.Hardware | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-Hardware.csv') -NoTypeInformation -Encoding UTF8
    $data.Synchronization | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-Synchronization.csv') -NoTypeInformation -Encoding UTF8
    if ($data.AttributeSynchronization.Count -gt 0) {
        $data.AttributeSynchronization | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-Attribute-Synchronization.csv') -NoTypeInformation -Encoding UTF8
    }

    $dashboards = @(
        @{ Name = 'Inventory-Overview'; Title = 'IT/OT Asset Inventory'; Rows = $data.Overview; Cards = @('CollectionStatus', 'Manufacturer', 'Model', 'DeviceGroup', 'Classification') },
        @{ Name = 'Inventory-Completeness'; Title = 'Inventory Completeness'; Rows = $data.Completeness; Cards = @('Metric') },
        @{ Name = 'Inventory-Firmware'; Title = 'Firmware Inventory'; Rows = $data.Firmware; Cards = @('Manufacturer', 'Model', 'DeviceGroup') },
        @{ Name = 'Inventory-Hardware'; Title = 'Hardware Inventory'; Rows = $data.Hardware; Cards = @('Manufacturer', 'Model', 'DeviceType', 'DeviceGroup') },
        @{ Name = 'Inventory-Synchronization'; Title = 'Native Inventory Synchronization'; Rows = $data.Synchronization; Cards = @('SynchronizationStatus', 'CollectedAttribute', 'DeviceGroup') },
        @{ Name = 'Inventory-Attribute-Synchronization'; Title = 'WUG Device Attribute Synchronization'; Rows = $data.AttributeSynchronization; Cards = @('SynchronizationStatus', 'CollectedAttribute', 'DeviceGroup') }
    )
    if ($data.OT.Count -gt 0) {
        $dashboards += @{ Name = 'Inventory-OT'; Title = 'OT Asset Inventory'; Rows = $data.OT; Cards = @('Manufacturer', 'DeviceGroup', 'CollectionStatus') }
        $data.OT | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-OT.csv') -NoTypeInformation -Encoding UTF8
    }

    $generated = [System.Collections.Generic.List[string]]::new()
    foreach ($dashboard in $dashboards) {
        if ($dashboard.Rows.Count -eq 0) { continue }
        $path = Join-Path $OutputPath "$($dashboard.Name).html"
        $parameters = @{
            Data = $dashboard.Rows
            OutputPath = $path
            ReportTitle = $dashboard.Title
            CardField = $dashboard.Cards
            ExportPrefix = $dashboard.Name
            ErrorAction = 'Stop'
        }
        if ($Offline) { $parameters.Offline = $true }
        $null = Export-DynamicDashboardHtml @parameters
        $generated.Add($path)
    }

    [pscustomobject][ordered]@{
        DataPath = $jsonPath
        OverviewCsvPath = Join-Path $OutputPath 'Inventory-Overview.csv'
        AttributeSynchronizationCsvPath = if ($data.AttributeSynchronization.Count -gt 0) { Join-Path $OutputPath 'Inventory-Attribute-Synchronization.csv' } else { $null }
        DashboardPaths = @($generated)
        ScopeDeviceCount = $Inventory.Count
        CollectionPipeline = 'SNMP system and ENTITY-MIB'
    }
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDCrJ9e9Z+oZJv2
# Hp/UpftCDNN7OoKAq4jBzEXXDvEed6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAo
# teferqS/A1znCfbk/CytqjgaP5smespuEnyhdyrjjDANBgkqhkiG9w0BAQEFAASC
# AgBWjwcs64wAbdF9daY3OL28oqy954bkmBwKfDjpJ7AZ9z8mGEtchjMtEJPeCuAj
# Uew+G7pJ3nfbTYDWsBzPfL6+SCp6cHyO2it7AT/LWis5uNGOuFiIh12qhkRKQXkA
# h4O5Z+ai+XNQGFK7Ten9H0ls/qtOKOQkYeMqK5tClSrtuumq2BmwneyFqsMuhPmu
# zViaHFZkYXID/jhidF68DM39VpkNcLcGv4h6Ij+HO+cpG/ALc6QMyUzmPcOPaRjc
# MygvW2jqryYSEBk+nP81T203iBguOn1crW60fRImDFQ1OhNV31vUHm/WJUgQs3WQ
# w3gWpIVsMkNf5vF2XxyNZfT7t8O6DNeG+JHwz01RbjCv+5gddiVF5ddfO0XncqCX
# z64Ki+02fLjl9a7pdp6HxK/MlspRCxHvDqOzthIR4gtL3NsnNv/UygaX1c7LlSCn
# k7loaYUCkUpR1Kou1NFJ4Cv/GC9L5TC2UAdqTOS6zTFwCzewiBQLOkvau9MmZxYF
# TTOqGGNCTJa2TEmAAG1j1Osf6oiytSpRI4hG//PvG7IZIv/XBEj6oCzplwFbSO2a
# dHuzqALWVj8XytgYZufQvXXO3vvhm8gbhJSKDd98RaxYl4wyKWlEKf/mrZ/eK2Gk
# dv/U9VV7Kb7H7KIosE+OjOoIpqYzxzCnJdPBDcXpprbUmaGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTYxMjAyMjdaMC8GCSqGSIb3DQEJBDEiBCBoK7OCU48I
# Bc5A7k9ns5RHHF9chQvn4Hy/xeOBOPX1QjANBgkqhkiG9w0BAQEFAASCAgBvthLC
# vh8THKQVTuhPH4ECe/rcboyvp6qHkzX9O12xdiAmgP/u/YVut/RwNR/WEFFndwb2
# DCQXcsfQjhlb0nMJ96m8Lhou9kdVtML4wCB+XrjWg5EVfwpzCEiLT8ehN60kmtsD
# rTXIH3dFb8lwa5dOzcf62lgeTjFymKyaTn61+naOSbRaNMapuwF2QuIBFj+g7wrt
# Mihyjgo5nm7Yi2XckfN7XNnmVGwJMcHzjl/HLw36dDwUp5ke9M5944XFXAEq1rzW
# NuAh33MUB4IV0XMbAUAMz8cM16+uJgXiuO8CXsMVubqUS0FsxbXauEhsZ+gu9bDZ
# nP3xiEriajHCm5yuroga4D6L9a0T7QYbMzb5deXMU4kNIwdWlI0B8Ugd2PdFbh6J
# Xmw6rrFq9xkQbmD2KM1gbUsHamsQ1RNqBKGfzooHXADMnRMwOdLWJkRg9MLz5Zfy
# NWaMGcd/LSenAgFGwjWlMxtmyARk3D7XD0Kk6YiGOvJo3OKxpltzFfrrmwqEAHCN
# 02Ks1bm7HyHeoGBGuW6CpZ1F6eSQP+OM9OFwzSIgADVv0MY7TLWyY5ZHvcOUhkBz
# 1LgT2/OmLjNRmh+JXe8zx6mnH3tf10GtkxUOVI3tnki92IzHz7rr+GgbkBuQFUM1
# qxe4FW/wG+xA0TIHlJg03ITZ8TXNJsffZOA4Wg==
# SIG # End signature block
