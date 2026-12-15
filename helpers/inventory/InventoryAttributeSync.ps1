#requires -Version 5.1

function Sync-WUGInventoryAttributes {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Inventory,
        [hashtable]$AttributeNameMap = @{},
        [string[]]$ManuallyManagedAttributeNames = @()
    )

    $defaultMap = [ordered]@{
        Manufacturer = 'WhatsUpGoldPS.Inventory.Manufacturer'
        Model = 'WhatsUpGoldPS.Inventory.Model'
        FirmwareVersion = 'WhatsUpGoldPS.Inventory.FirmwareVersion'
        SerialNumber = 'WhatsUpGoldPS.Inventory.SerialNumber'
        HardwareRevision = 'WhatsUpGoldPS.Inventory.HardwareRevision'
    }
    $supportedAttributes = @($defaultMap.Keys)
    foreach ($entry in $AttributeNameMap.GetEnumerator()) {
        if ($entry.Key -notin $supportedAttributes) {
            throw "Unsupported inventory attribute mapping key: $($entry.Key)"
        }
        if ([string]::IsNullOrWhiteSpace([string]$entry.Value)) {
            throw "WUG device attribute name for '$($entry.Key)' must not be empty."
        }
        $defaultMap[$entry.Key] = [string]$entry.Value
    }
    $duplicateTargets = @($defaultMap.Values | Group-Object | Where-Object { $_.Count -gt 1 })
    if ($duplicateTargets.Count -gt 0) {
        throw "Each collected inventory attribute must map to a distinct WUG device attribute. Duplicate target: '$($duplicateTargets[0].Name)'."
    }

    foreach ($commandName in @('Get-WUGDeviceAttribute', 'Set-WUGDeviceAttribute')) {
        if (-not (Get-Command -Name $commandName -ErrorAction SilentlyContinue)) {
            throw "$commandName is unavailable. Import WhatsUpGoldPS and connect to WUG first."
        }
    }
    $bearer = Get-Variable -Name WUGBearerHeaders -Scope Global -ErrorAction SilentlyContinue
    $serverUri = Get-Variable -Name WhatsUpServerBaseURI -Scope Global -ErrorAction SilentlyContinue
    if (-not $bearer -or -not $bearer.Value -or -not $serverUri -or -not $serverUri.Value) {
        throw 'WhatsUpGoldPS is not connected. Run Connect-WUGServer before attribute synchronization.'
    }

    $results = New-Object System.Collections.Generic.List[object]
    $updatedInventory = New-Object System.Collections.Generic.List[object]
    $attributes = @('Manufacturer', 'Model', 'FirmwareVersion', 'SerialNumber', 'HardwareRevision')
    foreach ($record in $Inventory) {
        if ($null -eq $record -or $record -is [string] -or $record -is [ValueType]) {
            throw 'Inventory must contain device record objects.'
        }

        $deviceResults = New-Object System.Collections.Generic.List[object]
        $deviceId = Get-WUGInventoryPropertyValue -InputObject $record -Name 'DeviceId'
        $collectionStatus = Get-WUGInventoryPropertyValue -InputObject $record -Name 'CollectionStatus'
        foreach ($attribute in $attributes) {
            $collected = Get-WUGInventoryPropertyValue -InputObject $record -Name $attribute
            $targetName = [string]$defaultMap[$attribute]
            $state = $null
            $existingValue = $null
            $verifiedValue = $null
            $verified = $false
            $errorMessage = $null
            $timestamp = $null

            if ($collectionStatus -in @('Failed', 'Unavailable', 'Unsupported')) {
                $state = 'Collection Unavailable'
                $errorMessage = "Inventory collection status is '$collectionStatus'."
            }
            elseif ($null -eq $collected -or [string]::IsNullOrWhiteSpace([string]$collected)) {
                $state = 'Collection Unavailable'
                $errorMessage = 'No collected value is available for this attribute.'
            }
            elseif ($null -eq $deviceId -or [string]::IsNullOrWhiteSpace([string]$deviceId)) {
                $state = 'Update Failed'
                $errorMessage = 'WUG DeviceId is required to update a device attribute.'
            }
            else {
                try {
                    $existingRows = @(Get-WUGDeviceAttribute -DeviceId ([int]$deviceId) -Names $targetName -ErrorAction Stop)
                    $matchingRows = @($existingRows | Where-Object { $_.name -ieq $targetName })
                    if ($matchingRows.Count -gt 1) {
                        throw "Multiple WUG device attributes are named '$targetName'."
                    }
                    if ($matchingRows.Count -eq 1) {
                        $existingValue = [string]$matchingRows[0].value
                    }

                    if ($targetName -in $ManuallyManagedAttributeNames) {
                        $state = 'Manually Managed'
                        $errorMessage = 'Automatic updates are disabled for this WUG device attribute.'
                    }
                    elseif ($matchingRows.Count -eq 1 -and $existingValue -ceq [string]$collected) {
                        $state = 'Synchronized'
                        $verified = $true
                        $verifiedValue = $existingValue
                        $timestamp = [DateTime]::UtcNow.ToString('o')
                    }
                    elseif ($PSCmdlet.ShouldProcess(
                        "WUG device $deviceId attribute '$targetName'",
                        'Write and verify collected inventory value'
                    )) {
                        $null = Set-WUGDeviceAttribute -DeviceId ([int]$deviceId) -Name $targetName `
                            -Value ([string]$collected) -Confirm:$false -ErrorAction Stop
                        $verifiedRows = @(Get-WUGDeviceAttribute -DeviceId ([int]$deviceId) -Names $targetName -ErrorAction Stop |
                            Where-Object { $_.name -ieq $targetName })
                        if ($verifiedRows.Count -ne 1) {
                            throw "Expected one WUG device attribute named '$targetName' after writing; found $($verifiedRows.Count)."
                        }

                        $verifiedValue = [string]$verifiedRows[0].value
                        if ($verifiedValue -cne [string]$collected) {
                            throw "WUG device attribute '$targetName' read-back did not match the collected value."
                        }
                        $state = 'Synchronized'
                        $verified = $true
                        $timestamp = [DateTime]::UtcNow.ToString('o')
                    }
                    else {
                        $state = 'Update Pending'
                        if ($WhatIfPreference) {
                            $errorMessage = 'WhatIf prevented the write; rerun without WhatIf to apply this value.'
                        }
                        else {
                            $errorMessage = 'No write was approved; rerun with confirmation to apply this value.'
                        }
                    }
                }
                catch {
                    $state = 'Update Failed'
                    $errorMessage = $_.Exception.Message
                }
            }

            if ($state -eq 'Update Failed') {
                Write-Warning "WUG attribute synchronization failed for device '$deviceId', attribute '$targetName': $errorMessage"
            }
            $result = [pscustomobject][ordered]@{
                DeviceId = $deviceId
                DeviceName = Get-WUGInventoryPropertyValue -InputObject $record -Name 'DeviceName'
                IPAddress = Get-WUGInventoryPropertyValue -InputObject $record -Name 'IPAddress'
                DeviceGroup = Get-WUGInventoryPropertyValue -InputObject $record -Name 'DeviceGroup'
                CollectedAttribute = $attribute
                CollectedValue = $collected
                TargetStorage = 'WUG Device Attribute'
                TargetAttributeName = $targetName
                ExistingAttributeValue = $existingValue
                VerifiedAttributeValue = $verifiedValue
                Verified = $verified
                SynchronizationStatus = $state
                LastSynchronizationTimestamp = $timestamp
                Error = $errorMessage
            }
            $deviceResults.Add($result)
            $results.Add($result)
        }

        $recordCopy = [ordered]@{}
        foreach ($property in $record.PSObject.Properties) {
            if ($property.Name -ne 'AttributeSynchronization') {
                $recordCopy[$property.Name] = $property.Value
            }
        }
        $recordCopy.AttributeSynchronization = @($deviceResults.ToArray())
        $updatedInventory.Add([pscustomobject]$recordCopy)
    }

    [pscustomobject][ordered]@{
        Inventory = @($updatedInventory.ToArray())
        Results = @($results.ToArray())
        WhatIf = [bool]$WhatIfPreference
    }
}
