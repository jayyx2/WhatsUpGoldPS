<#
.SYNOPSIS
    Standalone discovery framework for infrastructure device APIs.
    Optionally provisions WUG REST API monitors when WhatsUpGoldPS is available.

.DESCRIPTION
    DiscoveryHelpers is a portable, WUG-independent framework that discovers
    monitorable items from infrastructure device APIs (F5, Fortinet, etc.).
    It can run anywhere PowerShell 5.1+ runs   no WhatsUp Gold required.

    Two operating modes:

    === Standalone Mode (no WUG) ===

      1. Register-DiscoveryProvider    Register a technology provider
      2. Invoke-Discovery              Discover items from target hosts
      3. Export-DiscoveryPlan          Output plan as JSON, CSV, or objects
         (or just pipe to Format-Table, Out-GridView, etc.)

      Use this mode for:
        - Inventory / audit scripts that run anywhere
        - Feeding results into other monitoring systems (Zabbix, PRTG, etc.)
        - CI/CD pipelines that validate infrastructure
        - Standalone reporting without any NMS dependency

    === WUG Integration Mode ===

      4. Invoke-WUGDiscovery           Discover from WUG-registered devices
      5. Invoke-WUGDiscoverySync       Create WUG REST API monitors from plan
      6. New-WUGDiscoveryCredential    Store API creds in WUG credential store

      Use this mode when WhatsUpGoldPS is loaded and connected.

    Provider Pattern:
      Each technology registers a provider with:
        - Name             Unique identifier (e.g., 'F5', 'Fortinet')
        - MatchAttribute   WUG device attribute for auto-matching (WUG mode only)
        - DiscoverScript   ScriptBlock that receives a context hashtable and
                           returns discovered item objects
        - DefaultPort      Default API port (443)
        - DefaultProtocol  Default protocol ('https')

    The DiscoverScript receives a context with:
        DeviceId, DeviceName, DeviceIP, BaseUri, Port, Protocol,
        ProviderName, AttributeValue, ExistingMonitors, IgnoreCertErrors

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Requires: PowerShell 5.1+
    Optional: WhatsUpGoldPS module (for WUG integration mode only)
    Encoding: UTF-8 with BOM
    Standalone: Yes   core discovery functions have zero external dependencies.

    SECURITY (WUG mode):
    - Device API credentials are stored in WUG via Add-WUGCredential (REST API type).
    - They are NEVER written to disk as plaintext/DPAPI files.
    - WUG's credential store handles encryption and access control.
    - The REST API monitor uses the credential assigned to the device.
    - Set RestApiUseAnonymous='0' so the monitor uses the device credential.

    SECURITY (Standalone mode):
    - Credentials/tokens passed as parameters live only in memory.
    - Export-DiscoveryPlan does NOT include credentials in its output.
    - If you persist the plan to disk, no secrets are included.
#>

. (Join-Path $PSScriptRoot '..\DiscoveryCertificateValidation.ps1')

# ============================================================================
# region  Provider Registry (Standalone   no WUG dependency)
# ============================================================================

$script:DiscoveryProviders = @{}

function Invoke-DiscoveryRestApi {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [PSCredential]$Credential,
        [string]$BearerToken,
        [bool]$IgnoreCertificateErrors = $false,
        [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$PinnedCertificateSha256
    )

    $headers = @{}
    if ($Credential) {
        $pair = '{0}:{1}' -f $Credential.UserName, $Credential.GetNetworkCredential().Password
        $headers.Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pair))
        $pair = $null
    }
    elseif ($BearerToken) {
        $headers.Authorization = "Bearer $BearerToken"
    }
    else {
        throw 'A credential or bearer token is required for discovery.'
    }

    $parameters = @{ Uri = $Uri; Method = 'GET'; Headers = $headers; ErrorAction = 'Stop' }
    if ($PinnedCertificateSha256) {
        return Invoke-WUGPinnedHttpRequest -Uri $Uri -Method GET -Headers $headers -CertificatePin $PinnedCertificateSha256
    }
    $oldCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
    try {
        if ($IgnoreCertificateErrors) {
            if ($PSVersionTable.PSVersion.Major -ge 6) { $parameters.SkipCertificateCheck = $true }
            else { [Net.ServicePointManager]::ServerCertificateValidationCallback = Get-DiscoveryIgnoreCertificateCallback }
        }
        Invoke-RestMethod @parameters
    }
    finally {
        if ($IgnoreCertificateErrors -and $PSVersionTable.PSVersion.Major -lt 6) {
            [Net.ServicePointManager]::ServerCertificateValidationCallback = $oldCallback
        }
    }
}

function Register-DiscoveryProvider {
    <#
    .SYNOPSIS
        Registers a technology-specific discovery provider.
    .DESCRIPTION
        Adds a provider definition that Invoke-Discovery or Invoke-WUGDiscovery
        uses to query device APIs and build monitor plans. Each provider knows
        how to talk to a specific device type (F5 iControl, FortiGate REST,
        etc.) and returns a structured list of items to monitor.

        This function has zero WUG dependencies   it just stores the provider
        definition in memory for later use.
    .PARAMETER Name
        Unique provider name (e.g., 'F5', 'Fortinet').
    .PARAMETER MatchAttribute
        WUG device attribute name for auto-matching in WUG mode.
        Ignored in standalone mode. Default: 'DiscoveryHelper.<Name>'.
    .PARAMETER DiscoverScript
        A ScriptBlock that receives a hashtable context and returns an
        array of discovered item objects. The context contains:
          DeviceId       : Device identifier (WUG ID or user-supplied label)
          DeviceName     : Device display name
          DeviceIP       : Device IP address or hostname
          BaseUri        : Base API URL (e.g., https://10.0.0.1:443)
          Port           : API port
          Protocol       : 'https' or 'http'
          ProviderName   : This provider's name
          AttributeValue : Attribute value (WUG mode) or empty string
          ExistingMonitors: Array of existing monitors (WUG mode) or empty
          IgnoreCertErrors: Boolean
    .PARAMETER CredentialType
        WUG credential type (WUG mode only). Default: 'restapi'.
    .PARAMETER AuthType
        Authentication method the target device API expects.
        'BasicAuth'   requires username + password (e.g., F5 iControl).
        'BearerToken'   requires a single API token (e.g., FortiGate).
        Used by Start-WUGDiscovery to know what to prompt for.
        Default: 'BasicAuth'.
    .PARAMETER DefaultPort
        Default API port. Default: 443.
    .PARAMETER DefaultProtocol
        Default protocol. Default: 'https'.
    .PARAMETER IgnoreCertErrors
        Whether monitors should ignore cert errors. Default: $true.
    .EXAMPLE
        Register-DiscoveryProvider -Name 'F5' `
            -MatchAttribute 'DiscoveryHelper.F5' `
            -DiscoverScript { param($ctx) ... return $items }
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter()]
        [string]$MatchAttribute,

        [Parameter(Mandatory = $true)]
        [ScriptBlock]$DiscoverScript,

        [Parameter()]
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '')]
        [string]$CredentialType = 'restapi',

        [Parameter()]
        [ValidateSet('BasicAuth', 'BearerToken')]
        [string]$AuthType = 'BasicAuth',

        [Parameter()]
        [int]$DefaultPort = 443,

        [Parameter()]
        [string]$DefaultProtocol = 'https',

        [Parameter()]
        [bool]$IgnoreCertErrors = $true
    )

    if (-not $MatchAttribute) {
        $MatchAttribute = "DiscoveryHelper.$Name"
    }

    $script:DiscoveryProviders[$Name] = [PSCustomObject]@{
        Name             = $Name
        MatchAttribute   = $MatchAttribute
        DiscoverScript   = $DiscoverScript
        CredentialType   = $CredentialType
        AuthType         = $AuthType
        DefaultPort      = $DefaultPort
        DefaultProtocol  = $DefaultProtocol
        IgnoreCertErrors = $IgnoreCertErrors
    }

    Write-Verbose "Registered discovery provider '$Name' (match: $MatchAttribute)"
}

# Backward-compatible alias for existing code
Set-Alias -Name 'Register-WUGDiscoveryProvider' -Value 'Register-DiscoveryProvider' -Scope Script

function Get-DiscoveryProvider {
    <#
    .SYNOPSIS
        Returns registered discovery providers.
    .PARAMETER Name
        Provider name filter. Returns all if omitted.
    #>
    [CmdletBinding()]
    param(
        [string]$Name
    )

    if ($Name) {
        if ($script:DiscoveryProviders.ContainsKey($Name)) {
            return $script:DiscoveryProviders[$Name]
        }
        Write-Warning "Discovery provider '$Name' is not registered."
        return $null
    }

    return $script:DiscoveryProviders.Values
}

Set-Alias -Name 'Get-WUGDiscoveryProvider' -Value 'Get-DiscoveryProvider' -Scope Script

# endregion

# ============================================================================
# region  Device Discovery
# ============================================================================

function Find-WUGDiscoveryDevices {
    <#
    .SYNOPSIS
        Finds WUG devices that match a discovery provider's attribute.
    .DESCRIPTION
        Searches for devices with the provider's MatchAttribute set.
        Returns device ID, name, IP, and the attribute value.
    .PARAMETER ProviderName
        Name of the registered provider to search for.
    .PARAMETER DeviceId
        Optionally limit search to specific device IDs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProviderName,

        [Parameter()]
        [int[]]$DeviceId
    )

    $provider = Get-DiscoveryProvider -Name $ProviderName
    if (-not $provider) {
        Write-Error "Provider '$ProviderName' is not registered."
        return
    }

    $matchAttr = $provider.MatchAttribute
    $devices = @()

    if ($DeviceId) {
        foreach ($id in $DeviceId) {
            $dev = Get-WUGDevice -DeviceId $id
            if ($dev) { $devices += $dev }
        }
    }
    else {
        # Search all devices   get ALL devices and filter by attribute
        # This is the discovery mode: find every device tagged for this provider
        Write-Verbose "Searching all devices for attribute '$matchAttr'..."
        $allDevices = Get-WUGDevice -Search '*' -Column 'name'
        $devices = @($allDevices)
    }

    $matched = @()
    foreach ($dev in $devices) {
        $devId = $dev.id
        try {
            $attrs = Get-WUGDeviceAttribute -DeviceId $devId
            $helperAttr = $attrs | Where-Object { $_.name -eq $matchAttr }
            if ($helperAttr -and $helperAttr.value -and $helperAttr.value -notin @('', 'false', '0', $null)) {
                $matched += [PSCustomObject]@{
                    DeviceId       = $devId
                    DeviceName     = $dev.displayName
                    DeviceIP       = if ($dev.address) { $dev.address } elseif ($dev.networkAddress) { $dev.networkAddress } else { $dev.hostName }
                    AttributeValue = $helperAttr.value
                    ProviderName   = $ProviderName
                }
            }
        }
        catch {
            Write-Warning "Failed to check attributes for device $devId ($($dev.displayName)): $_"
        }
    }

    Write-Verbose "Found $($matched.Count) device(s) for provider '$ProviderName'"
    return $matched
}

# endregion

# ============================================================================
# region  Discovered Item Schema (Standalone   no WUG dependency)
# ============================================================================

function New-DiscoveredItem {
    <#
    .SYNOPSIS
        Creates a standardized discovered-item object for the monitor plan.
    .DESCRIPTION
        Each provider's DiscoverScript should return one or more of these
        objects. They describe what should be monitored and how.

        In standalone mode, these are pure data objects   inspect, filter,
        export them however you like. In WUG mode, Invoke-WUGDiscoverySync
        creates the actual monitors from these objects.
    .PARAMETER Name
        Human-readable name for this item (used in the monitor name).
    .PARAMETER ItemType
        Classification: 'ActiveMonitor' or 'PerformanceMonitor'.
    .PARAMETER MonitorType
        Monitor type: 'RestApi', 'TcpIp', 'Certificate', 'Ping', etc.
    .PARAMETER MonitorParams
        Hashtable of type-specific parameters.
    .PARAMETER UniqueKey
        A string that uniquely identifies this item across discovery runs.
        Used for idempotent create/skip logic.
    .PARAMETER DeviceId
        Device identifier (WUG device ID or a user-supplied label).
    .PARAMETER Attributes
        Optional hashtable of device attributes to set/update.
    .PARAMETER Tags
        Optional array of tags for filtering/grouping.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [ValidateSet('ActiveMonitor', 'PerformanceMonitor')]
        [string]$ItemType,

        [Parameter(Mandatory = $true)]
        [string]$MonitorType,

        [Parameter(Mandatory = $true)]
        [hashtable]$MonitorParams,

        [Parameter(Mandatory = $true)]
        [string]$UniqueKey,

        [Parameter()]
        [int]$DeviceId,

        [Parameter()]
        [hashtable]$Attributes,

        [Parameter()]
        [string[]]$Tags
    )

    [PSCustomObject]@{
        Name          = $Name
        ItemType      = $ItemType
        MonitorType   = $MonitorType
        MonitorParams = $MonitorParams
        UniqueKey     = $UniqueKey
        DeviceId      = $DeviceId
        Attributes    = if ($Attributes) { $Attributes } else { @{} }
        Tags          = if ($Tags) { $Tags } else { @() }
    }
}

Set-Alias -Name 'New-WUGDiscoveredItem' -Value 'New-DiscoveredItem' -Scope Script

# endregion

# ============================================================================
# region  Standalone Discovery (no WUG dependency)
# ============================================================================

function Invoke-Discovery {
    <#
    .SYNOPSIS
        Runs discovery providers against specified hosts. No WUG required.
    .DESCRIPTION
        Standalone discovery that works anywhere PowerShell 5.1 runs.
        Provide target hosts directly   no WUG device database needed.

        Returns a plan of discovered items that you can:
          - Pipe to Format-Table for quick review
          - Pipe to Export-DiscoveryPlan for JSON/CSV output
          - Pipe to Invoke-WUGDiscoverySync if WUG is available
          - Process in any custom script or feed to another NMS

    .PARAMETER ProviderName
        Which provider to run (e.g., 'F5', 'Fortinet').
    .PARAMETER Target
        Hostname(s) or IP address(es) to discover. Required.
    .PARAMETER DeviceName
        Friendly name(s) for each target. If omitted, uses the target value.
        Must be same count as -Target if specified.
    .PARAMETER ApiPort
        API port. Default: from provider registration.
    .PARAMETER ApiProtocol
        API protocol. Default: from provider registration.
    .PARAMETER AttributeValue
        Value passed to the provider's context as AttributeValue.
        For Fortinet, this is the API token. For others, 'true'.
    .PARAMETER IgnoreCertErrors
        Override provider's IgnoreCertErrors setting.
    .EXAMPLE
        # Discover F5 load balancers   no WUG needed
        . .\DiscoveryHelpers.ps1
        . .\DiscoveryProvider-F5.ps1
        $plan = Invoke-Discovery -ProviderName 'F5' -Target 'lb1.corp.local','lb2.corp.local'
        $plan | Format-Table Name, ItemType, MonitorType

    .EXAMPLE
        # Discover FortiGate with API token (via credential hashtable)
        $plan = Invoke-Discovery -ProviderName 'Fortinet' `
            -Target '192.168.1.1' `
            -Credential @{ ApiToken = 'your-api-token-here' }
        $plan | Export-DiscoveryPlan -Format JSON -Path '.\fortinet-plan.json'

    .EXAMPLE
        # Discover and review interactively
        Invoke-Discovery -ProviderName 'F5' -Target '10.0.0.5' |
            Out-GridView -Title 'F5 Discovery Results'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProviderName,

        [Parameter(Mandatory = $true)]
        [string[]]$Target,

        [Parameter()]
        [string[]]$DeviceName,

        [Parameter()]
        [int]$ApiPort,

        [Parameter()]
        [string]$ApiProtocol,

        [Parameter()]
        [string]$AttributeValue = '',

        [Parameter()]
        [hashtable]$Credential,

        [Parameter()]
        [hashtable]$Options,

        [Parameter()]
        [bool]$IgnoreCertErrors
    )

    $provider = Get-DiscoveryProvider -Name $ProviderName
    if (-not $provider) {
        Write-Error "Provider '$ProviderName' is not registered. Load the provider script first."
        return @()
    }

    $proto = if ($ApiProtocol) { $ApiProtocol } else { $provider.DefaultProtocol }
    $port = if ($ApiPort) { $ApiPort } else { $provider.DefaultPort }
    $certErrors = if ($PSBoundParameters.ContainsKey('IgnoreCertErrors')) { $IgnoreCertErrors } else { $provider.IgnoreCertErrors }

    $allItems = @()

    for ($i = 0; $i -lt $Target.Count; $i++) {
        $host_target = $Target[$i]
        $name = if ($DeviceName -and $i -lt $DeviceName.Count) { $DeviceName[$i] } else { $host_target }

        Write-Verbose "Discovering '$name' ($host_target)..."

        $baseUri = "${proto}://${host_target}:${port}"
        $certificatePin = $null
        if ($proto -ieq 'https') {
            if ($Options -and $Options.PinnedCertificateSha256) {
                $certificatePin = [string]$Options.PinnedCertificateSha256
                Save-WUGCertificatePin -HostName $host_target -Port $port -Sha256 $certificatePin -Provider $ProviderName -Force | Out-Null
            }
            elseif (-not $certErrors) {
                $pinTrustOnFirstUse = [bool]($Options -and $Options.TrustCertificateOnFirstUse)
                $certificatePin = Resolve-WUGCertificatePin -HostName $host_target -Port $port -Provider $ProviderName `
                    -TrustOnFirstUse:$pinTrustOnFirstUse -NonInteractive:$(-not [Environment]::UserInteractive)
            }
        }

        $ctx = @{
            DeviceId         = $i + 1     # Sequential ID for standalone
            DeviceName       = $name
            DeviceIP         = $host_target
            BaseUri          = $baseUri
            Port             = $port
            Protocol         = $proto
            ProviderName     = $provider.Name
            AttributeValue   = $AttributeValue
            Credential       = $Credential
            ExistingMonitors = @()
            IgnoreCertErrors = $certErrors
            PinnedCertificateSha256 = $certificatePin
            Options          = $Options
        }

        try {
            $items = & $provider.DiscoverScript $ctx
            if ($items) {
                foreach ($item in @($items)) {
                    $item | Add-Member -NotePropertyName 'DeviceName' -NotePropertyValue $name -Force
                    $item | Add-Member -NotePropertyName 'DeviceIP' -NotePropertyValue $host_target -Force
                    $item | Add-Member -NotePropertyName 'ProviderName' -NotePropertyValue $provider.Name -Force
                    $allItems += $item
                }
            }
            Write-Verbose "Found $(@($items).Count) items on '$name'"
        }
        catch {
            if ($ErrorActionPreference -eq [System.Management.Automation.ActionPreference]::Stop -or
                (Get-Variable -Name WUGDiscoveryFailOnProviderError -ValueOnly -ErrorAction SilentlyContinue) -eq $true) {
                throw
            }
            Write-Warning "Discovery failed for '$name' ($host_target): $_"
        }
    }

    Write-Verbose "Total discovered items: $($allItems.Count)"
    return $allItems
}

function Export-DiscoveryPlan {
    <#
    .SYNOPSIS
        Exports a discovery plan to JSON, CSV, or formatted console output.
    .DESCRIPTION
        Takes the output of Invoke-Discovery and writes it in the
        requested format. Useful for feeding into other tools, archiving
        results, or generating reports.

        No WUG dependency   works anywhere.
    .PARAMETER Plan
        Discovery plan objects from Invoke-Discovery.
    .PARAMETER Format
        Output format: 'JSON', 'CSV', 'Table', 'Object'. Default: 'Table'.
    .PARAMETER Path
        File path for JSON/CSV output. If omitted, writes to the pipeline.
    .PARAMETER IncludeParams
        Include the full MonitorParams hashtable in output. Default: $false.
        Useful for debugging but makes the output verbose.
        Sensitive parameter values and LoadMaster API keys in monitor URLs are
        redacted; exported plans are not suitable for restoring those secrets.
        Assignment arguments, desired enabled state, observed health state,
        inventory diagnostics, interface addresses, and polling intervals are
        included as separate columns when present in any plan item.
    .EXAMPLE
        $plan | Export-DiscoveryPlan -Format JSON -Path '.\plan.json'
    .EXAMPLE
        $plan | Export-DiscoveryPlan -Format CSV -Path '.\plan.csv'
    .EXAMPLE
        $plan | Export-DiscoveryPlan -Format Table
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [PSCustomObject[]]$Plan,

        [Parameter()]
        [ValidateSet('JSON', 'CSV', 'Table', 'Object')]
        [string]$Format = 'Table',

        [Parameter()]
        [string]$Path,

        [Parameter()]
        [switch]$IncludeParams
    )

    begin {
        $items = [System.Collections.ArrayList]@()
        $diskUtilizationWmiConfigured = $false
    }

    process {
        foreach ($item in $Plan) {
            [void]$items.Add($item)
        }
    }

    end {
        # Patterns that indicate secrets in MonitorParams values
        $secretKeys = @('RestApiCustomHeader', 'RestApiPassword', 'Password',
                        'ApiToken', 'Secret', 'Bearer', 'Authorization')

        $extraFields = @('AssignmentArgument', 'AssignmentComment', 'AssignmentEnabled', 'ObservedHealthStatus', 'HealthInventoryIssueCount', 'HealthInventoryIssues', 'HealthInventoryObservedAtUtc', 'HealthInventoryServiceKeys', 'InterfaceAddress', 'PollingIntervalSeconds', 'PollingIntervalMinutes')
        $presentFields = @($extraFields | Where-Object {
            $field = $_
            @($items | Where-Object { $_.PSObject.Properties[$field] }).Count -gt 0
        })

        # Build flat output objects
        $output = foreach ($item in $items) {
            $obj = [ordered]@{
                DeviceName  = $item.DeviceName
                DeviceIP    = $item.DeviceIP
                Provider    = $item.ProviderName
                Name        = $item.Name
                ItemType    = $item.ItemType
                MonitorType = $item.MonitorType
                UniqueKey   = $item.UniqueKey
                Tags        = ($item.Tags -join ', ')
            }
            if ($IncludeParams) {
                # Scrub secrets before exporting
                $safeParams = @{}
                if ($item.MonitorParams) {
                    foreach ($key in $item.MonitorParams.Keys) {
                        $val = $item.MonitorParams[$key]
                        $isSensitive = $false
                        foreach ($sk in $secretKeys) {
                            if ($key -like "*$sk*") { $isSensitive = $true; break }
                        }
                        if ($isSensitive -and $val) {
                            $safeParams[$key] = '*** REDACTED ***'
                        }
                        elseif ($key -eq 'RestApiUrl' -and $val -is [string]) {
                            $safeParams[$key] = $val -replace '(?i)([?&]apikey=)[^&#]*', '$1*** REDACTED ***'
                        }
                        else {
                            $safeParams[$key] = $val
                        }
                    }
                }
                $obj['MonitorParams'] = if ($safeParams.Count) { $safeParams | ConvertTo-Json -Compress } else { $null }
            }
            foreach ($field in $presentFields) {
                $obj[$field] = if ($item.PSObject.Properties[$field]) { $item.$field } else { $null }
            }
            [PSCustomObject]$obj
        }

        switch ($Format) {
            'JSON' {
                $json = $output | ConvertTo-Json -Depth 5
                if ($Path) {
                    $Utf8Bom = New-Object System.Text.UTF8Encoding($true)
                    [System.IO.File]::WriteAllText($Path, $json, $Utf8Bom)
                    Write-Verbose "Exported $($output.Count) items to '$Path' (JSON)"
                }
                else {
                    $json
                }
            }
            'CSV' {
                if ($Path) {
                    $output | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
                    Write-Verbose "Exported $($output.Count) items to '$Path' (CSV)"
                }
                else {
                    $output | ConvertTo-Csv -NoTypeInformation
                }
            }
            'Table' {
                $output | Format-Table -AutoSize
            }
            'Object' {
                $output
            }
        }
    }
}

function Export-DiscoveryRunnerPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Plan,
        [Parameter(Mandatory = $true)][string]$Path
    )

    $safeRows = if ($Plan.Count) { @($Plan | Export-DiscoveryPlan -Format Object -IncludeParams) } else { @() }
    $rows = @(foreach ($row in $safeRows) {
        $parameters = @{}
        if ($row.MonitorParams) {
            $decoded = $row.MonitorParams | ConvertFrom-Json -ErrorAction Stop
            foreach ($property in $decoded.PSObject.Properties) { $parameters[$property.Name] = $property.Value }
        }
        $item = [ordered]@{
            DeviceName = $row.DeviceName; DeviceIP = $row.DeviceIP; ProviderName = $row.Provider
            Name = $row.Name; ItemType = $row.ItemType; MonitorType = $row.MonitorType
            UniqueKey = $row.UniqueKey; Tags = @($row.Tags -split ', ' | Where-Object { $_ })
            DeviceId = 0; Attributes = @{}; MonitorParams = $parameters
        }
        foreach ($field in @('AssignmentArgument', 'AssignmentComment', 'AssignmentEnabled', 'ObservedHealthStatus', 'HealthInventoryIssueCount', 'HealthInventoryIssues', 'HealthInventoryObservedAtUtc', 'HealthInventoryServiceKeys', 'InterfaceAddress', 'PollingIntervalSeconds', 'PollingIntervalMinutes')) {
            if ($row.PSObject.Properties[$field]) { $item[$field] = $row.$field }
        }
        [pscustomobject]$item
    })
    Export-Clixml -InputObject $rows -LiteralPath $Path -Depth 10 -Encoding UTF8
}

# endregion

# ============================================================================
# region  DPAPI Credential Vault (Standalone   Windows only, no WUG dependency)
# ============================================================================

# Vault scope: 'CurrentUser' (default) or 'LocalMachine' (any admin/SYSTEM can decrypt).
# Reads $env:WUG_VAULT_SCOPE so re-dot-sourcing this file does not reset a scope
# that was already established by the caller or the task wrapper.
if ($env:WUG_VAULT_SCOPE -eq 'LocalMachine') {
    $script:VaultDpapiScope    = 'LocalMachine'
    $script:DiscoveryVaultPath = Join-Path $env:ProgramData 'WhatsUpGoldPS\Vault'
}
else {
    $script:VaultDpapiScope    = 'CurrentUser'
    $script:DiscoveryVaultPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Vault'
}

# Optional AES vault password (set via Set-DiscoveryVaultPassword)
$script:VaultAESKey = $null

# DPAPI scope is already set above based on WUG_VAULT_SCOPE env var.
# The Set-DiscoveryVaultScope function can be used to change it at runtime.

# Required for ProtectedData (LocalMachine DPAPI scope) -- no-op if already loaded.
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue

# ============================================================================
# Internal vault encrypt/decrypt -- respects $script:VaultDpapiScope.
# All Save-DiscoveryCredential and Get-DiscoveryCredential calls route through
# these so scope changes affect the entire vault uniformly.
# ============================================================================
function Invoke-VaultEncrypt {
    <#
        Internal. Encrypts a SecureString for vault storage.
        CurrentUser  -- ConvertFrom-SecureString (DPAPI CurrentUser, existing behaviour).
        LocalMachine -- ProtectedData::Protect with LocalMachine scope; stored as 'LM:<base64>'.
    #>
    param([Parameter(Mandatory)][System.Security.SecureString]$SecureString)

    if ($script:VaultDpapiScope -eq 'LocalMachine') {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString)
        try { $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
        finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        $bytes = [System.Text.Encoding]::Unicode.GetBytes($plain)
        $plain = $null
        try {
            $protected = [System.Security.Cryptography.ProtectedData]::Protect(
                $bytes, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
        }
        finally {
            for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = 0 }
        }
        return 'LM:' + [Convert]::ToBase64String($protected)
    }
    else {
        return ConvertFrom-SecureString -SecureString $SecureString
    }
}

function Invoke-VaultDecrypt {
    <#
        Internal. Decrypts a vault-stored encrypted string back to a SecureString.
        Detects scope automatically from the 'LM:' prefix -- no caller change needed
        when reading vaults created under either scope.
    #>
    param([Parameter(Mandatory)][string]$EncryptedString)

    if ($EncryptedString.StartsWith('LM:')) {
        $protected = [Convert]::FromBase64String($EncryptedString.Substring(3))
        $bytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
            $protected, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
        $plain = [System.Text.Encoding]::Unicode.GetString($bytes)
        for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = 0 }
        return ConvertTo-SecureString -String $plain -AsPlainText -Force
    }
    else {
        return ConvertTo-SecureString -String $EncryptedString
    }
}

function Set-DiscoveryVaultPath {
    <#
    .SYNOPSIS
        Changes the DPAPI credential vault directory.
    .DESCRIPTION
        By default the vault lives at %LOCALAPPDATA%\WhatsUpGoldPS\DiscoveryHelpers\Vault.
        Call this before Save/Get/Remove-DiscoveryCredential to use a
        different directory (e.g., a shared secure location).
    .PARAMETER Path
        Absolute path to the vault directory.
    .EXAMPLE
        Set-DiscoveryVaultPath -Path 'D:\SecureVault\Discovery'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )
    $script:DiscoveryVaultPath = $Path
    Write-Verbose "Discovery vault path set to '$Path'"
}

function Set-DiscoveryVaultScope {
    <#
    .SYNOPSIS
        Switches the vault between CurrentUser and LocalMachine DPAPI scope.
    .DESCRIPTION
        CurrentUser  (default): credentials encrypted to the specific Windows user
          account + machine. Only that user on that machine can decrypt them.
          Vault path: %LOCALAPPDATA%\WhatsUpGoldPS\DiscoveryHelpers\Vault

        LocalMachine: credentials encrypted to the machine key. Any admin-level
          process or SYSTEM on this machine can decrypt them -- including scheduled
          tasks running as SYSTEM or a different service account.
          Vault path: %ProgramData%\WhatsUpGoldPS\Vault

        IMPORTANT: existing credentials saved under CurrentUser cannot be read
        after switching to LocalMachine (different key). Re-run the interactive
        setup (Setup-*-Discovery.ps1) after switching to repopulate the vault.

        Call this BEFORE Save-DiscoveryCredential or Resolve-DiscoveryCredential.
    .PARAMETER Scope
        'CurrentUser' or 'LocalMachine'.
    .EXAMPLE
        # Allow scheduled tasks running as SYSTEM to read vault credentials
        Set-DiscoveryVaultScope -Scope LocalMachine
        .\Setup-CUCM-Discovery.ps1 -Target 192.168.75.33 -Action None
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('CurrentUser', 'LocalMachine')]
        [string]$Scope
    )

    $script:VaultDpapiScope = $Scope

    if ($Scope -eq 'LocalMachine') {
        $script:DiscoveryVaultPath = Join-Path $env:ProgramData 'WhatsUpGoldPS\Vault'
        $env:WUG_VAULT_SCOPE       = 'LocalMachine'
        Write-Host "Vault scope: LocalMachine  Path: $($script:DiscoveryVaultPath)" -ForegroundColor Cyan
        Write-Warning "LocalMachine scope -- any administrator or SYSTEM process on this machine can decrypt these credentials."
    }
    else {
        $script:DiscoveryVaultPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Vault'
        $env:WUG_VAULT_SCOPE       = 'CurrentUser'
        Write-Verbose "Vault scope: CurrentUser  Path: $($script:DiscoveryVaultPath)"
    }
}

function Set-DiscoveryVaultPassword {
    <#
    .SYNOPSIS
        Sets a vault password for AES-256 encryption on top of DPAPI.
    .DESCRIPTION
        When set, ALL vault operations apply an additional AES-256 layer
        on top of DPAPI. This provides defense-in-depth:

          Layer 1: AES-256 with password-derived key (PBKDF2, 600k iterations)
          Layer 2: DPAPI (tied to Windows user + machine)

        Even if an attacker compromises the user session (DPAPI alone
        would be vulnerable), they still cannot decrypt without the vault
        password.

        Call this once per session before any Save/Get operations.
        The password is held in memory as a SecureString.

    .PARAMETER Password
        The vault password as a SecureString.
    .EXAMPLE
        $vp = Read-Host -AsSecureString -Prompt 'Vault password'
        Set-DiscoveryVaultPassword -Password $vp
    .EXAMPLE
        # Or let it prompt you:
        Set-DiscoveryVaultPassword
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [System.Security.SecureString]$Password
    )

    if (-not $Password) {
        $Password = Read-Host -AsSecureString -Prompt 'Enter vault password'
    }

    # Derive AES key from password using PBKDF2 (600,000 iterations per OWASP 2023+ guidance)
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
    try {
        $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        # Salt: deterministic component (machine+user) + random component (persisted)
        # The random component prevents precomputation attacks against known machine/user combos
        $saltFile = Join-Path $script:DiscoveryVaultPath '.vault-salt.bin'
        if (Test-Path $saltFile) {
            $randomSalt = [System.IO.File]::ReadAllBytes($saltFile)
        }
        else {
            Initialize-DiscoveryVault
            $randomSalt = New-Object byte[] 16
            $rng = [System.Security.Cryptography.RNGCryptoServiceProvider]::Create()
            $rng.GetBytes($randomSalt)
            $rng.Dispose()
            [System.IO.File]::WriteAllBytes($saltFile, $randomSalt)
            Write-Verbose "Generated random salt component for vault."
        }
        $deterministicPart = "$($env:COMPUTERNAME)|$([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)|DiscoveryVault"
        $detBytes = [System.Text.Encoding]::UTF8.GetBytes($deterministicPart)
        $saltBytes = New-Object byte[] ($detBytes.Length + $randomSalt.Length)
        [System.Array]::Copy($detBytes, 0, $saltBytes, 0, $detBytes.Length)
        [System.Array]::Copy($randomSalt, 0, $saltBytes, $detBytes.Length, $randomSalt.Length)
        $deriveBytes = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($plain, $saltBytes, 600000)
        $script:VaultAESKey = $deriveBytes.GetBytes(32)  # 256 bits
        $deriveBytes.Dispose()
    }
    finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        $plain = $null
    }

    Write-Verbose "Vault password set   AES-256 layer enabled for this session."
}

function Clear-DiscoveryVaultPassword {
    <#
    .SYNOPSIS
        Clears the in-memory vault password, disabling the AES layer.
    #>
    [CmdletBinding()]
    param()

    if ($script:VaultAESKey) {
        # Zero out the key bytes in memory
        for ($i = 0; $i -lt $script:VaultAESKey.Length; $i++) {
            $script:VaultAESKey[$i] = 0
        }
    }
    $script:VaultAESKey = $null
    Write-Verbose "Vault password cleared."
}

function Initialize-DiscoveryVault {
    <#
    .SYNOPSIS
        Creates the vault directory with restricted ACLs if it does not exist.
    #>
    [CmdletBinding()]
    param()

    if (Test-Path -Path $script:DiscoveryVaultPath) { return }

    $newDir = New-Item -Path $script:DiscoveryVaultPath -ItemType Directory -Force

    # Lock down: current user + SYSTEM + Administrators only
    try {
        $acl = $newDir.GetAccessControl()
        $acl.SetAccessRuleProtection($true, $false)  # disable inheritance, remove inherited

        $systemRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            'NT AUTHORITY\SYSTEM', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $adminRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            'BUILTIN\Administrators', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $userRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
            'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')

        $acl.AddAccessRule($systemRule)
        $acl.AddAccessRule($adminRule)
        $acl.AddAccessRule($userRule)
        $newDir.SetAccessControl($acl)
        Write-Verbose "Vault directory created and secured: $($script:DiscoveryVaultPath)"
    }
    catch {
        Write-Warning "Could not restrict ACLs on vault directory: $_. Verify permissions manually."
    }
}

function Get-VaultHmacKey {
    <#
    .SYNOPSIS
        Returns a 32-byte HMAC key for vault integrity, creating it on first use.
    .DESCRIPTION
        Internal function. The HMAC key is a random 32-byte secret protected with
        DPAPI and stored in .vault-hmac.key in the vault directory. Only the same
        Windows user on the same machine can decrypt it, making integrity hashes
        unforgeable by anyone else.
    #>
    [CmdletBinding()]
    param()

    Initialize-DiscoveryVault
    $keyFile = Join-Path $script:DiscoveryVaultPath '.vault-hmac.key'

    if (Test-Path $keyFile) {
        try {
            $encrypted = [System.IO.File]::ReadAllText($keyFile).Trim()
            $ss = Invoke-VaultDecrypt -EncryptedString $encrypted
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss)
            try {
                $b64 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                return [Convert]::FromBase64String($b64)
            }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        }
        catch {
            Write-Verbose "Could not read HMAC key, regenerating: $_"
        }
    }

    # Generate new random 32-byte key
    $keyBytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RNGCryptoServiceProvider]::Create()
    $rng.GetBytes($keyBytes)
    $rng.Dispose()

    # DPAPI-protect and save
    $b64 = [Convert]::ToBase64String($keyBytes)
    $ss = ConvertTo-SecureString $b64 -AsPlainText -Force
    $encrypted = Invoke-VaultEncrypt -SecureString $ss
    $Utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($keyFile, $encrypted, $Utf8Bom)
    $b64 = $null
    Write-Verbose "HMAC key generated and saved to vault."
    return $keyBytes
}

function Get-VaultHmac {
    <#
    .SYNOPSIS
        Computes HMAC-SHA256 over the given data using the vault HMAC key.
    .DESCRIPTION
        Internal function. Returns a hex-encoded HMAC-SHA256 string.
        Used for tamper-proof integrity verification on credential files.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Data
    )
    $keyBytes = Get-VaultHmacKey
    if (-not $keyBytes) {
        Write-Warning "Could not obtain HMAC key; falling back to unsigned hash."
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Data))
        $sha.Dispose()
        return [BitConverter]::ToString($hashBytes) -replace '-', ''
    }
    $hmac = New-Object System.Security.Cryptography.HMACSHA256
    $hmac.Key = $keyBytes
    $hashBytes = $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Data))
    $hmac.Dispose()
    # Zero the local copy of the key
    for ($i = 0; $i -lt $keyBytes.Length; $i++) { $keyBytes[$i] = 0 }
    return [BitConverter]::ToString($hashBytes) -replace '-', ''
}

function Write-VaultAuditLog {
    <#
    .SYNOPSIS
        Appends an entry to the vault audit log.
    .DESCRIPTION
        Internal function. Logs credential operations (save, read, delete)
        to a local audit file in the vault directory. Useful for compliance
        and investigating unauthorized access attempts.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Action,

        [Parameter(Mandatory = $true)]
        [string]$CredentialName,

        [Parameter()]
        [string]$Detail = ''
    )

    Initialize-DiscoveryVault

    $logPath = Join-Path $script:DiscoveryVaultPath '.vault-audit.log'

    # Read last line's hash for chain integrity
    $prevHash = '0'
    try {
        if (Test-Path $logPath) {
            $lastLine = Get-Content $logPath -Tail 1 -ErrorAction SilentlyContinue
            if ($lastLine) {
                $lastObj = $lastLine | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($lastObj.Hash) { $prevHash = $lastObj.Hash }
            }
        }
    }
    catch { }

    $entry = [ordered]@{
        Timestamp = (Get-Date).ToUniversalTime().ToString('o')
        Action    = $Action
        Name      = $CredentialName
        User      = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        Machine   = $env:COMPUTERNAME
        PID       = $PID
        Detail    = $Detail
    }

    # Compute chain hash: SHA-256(prevHash | timestamp | action | name)
    $chainInput = "$prevHash|$($entry.Timestamp)|$($entry.Action)|$($entry.Name)"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $chainBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($chainInput))
    $sha.Dispose()
    $entry['Hash'] = [BitConverter]::ToString($chainBytes) -replace '-', ''

    $line = ($entry | ConvertTo-Json -Compress)
    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    try {
        [System.IO.File]::AppendAllText($logPath, "$line`n", $Utf8NoBom)
    }
    catch {
        Write-Verbose "Could not write audit log: $_"
    }
}

function Protect-VaultData {
    <#
    .SYNOPSIS
        Applies optional AES-256 encryption on top of DPAPI-encrypted data.
    .DESCRIPTION
        Internal function. If a vault password is set, encrypts the input
        string with AES-256-CBC using the PBKDF2-derived key. Otherwise
        returns the input unchanged.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Data
    )

    if (-not $script:VaultAESKey) { return $Data }

    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.KeySize = 256
    $aes.Key = $script:VaultAESKey
    $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.GenerateIV()  # random IV per encryption

    $encryptor = $aes.CreateEncryptor()
    $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($Data)
    $cipherBytes = $encryptor.TransformFinalBlock($plainBytes, 0, $plainBytes.Length)

    # Zero plaintext byte array before releasing
    for ($i = 0; $i -lt $plainBytes.Length; $i++) { $plainBytes[$i] = 0 }

    $encryptor.Dispose()

    # Prepend IV (16 bytes) to ciphertext so we can decrypt later
    $combined = New-Object byte[] ($aes.IV.Length + $cipherBytes.Length)
    [System.Array]::Copy($aes.IV, 0, $combined, 0, $aes.IV.Length)
    [System.Array]::Copy($cipherBytes, 0, $combined, $aes.IV.Length, $cipherBytes.Length)

    $aes.Dispose()

    # Return as Base64 with a prefix so we know it's AES-wrapped
    return "AES256:" + [Convert]::ToBase64String($combined)
}

function Unprotect-VaultData {
    <#
    .SYNOPSIS
        Removes the AES-256 layer if present, returning the DPAPI-encrypted data.
    .DESCRIPTION
        Internal function. If the data has the AES256: prefix, decrypts with
        the vault password. If no prefix, returns unchanged (DPAPI-only).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Data
    )

    if (-not $Data.StartsWith('AES256:')) { return $Data }

    if (-not $script:VaultAESKey) {
        throw "This credential is protected with a vault password. Run Set-DiscoveryVaultPassword first."
    }

    $combined = [Convert]::FromBase64String($Data.Substring(7))

    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.KeySize = 256
    $aes.Key = $script:VaultAESKey
    $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7

    # Extract IV (first 16 bytes) and ciphertext
    $iv = New-Object byte[] 16
    $cipherBytes = New-Object byte[] ($combined.Length - 16)
    [System.Array]::Copy($combined, 0, $iv, 0, 16)
    [System.Array]::Copy($combined, 16, $cipherBytes, 0, $cipherBytes.Length)
    $aes.IV = $iv

    $decryptor = $aes.CreateDecryptor()
    $plainBytes = $decryptor.TransformFinalBlock($cipherBytes, 0, $cipherBytes.Length)
    $decryptor.Dispose()
    $aes.Dispose()

    $result = [System.Text.Encoding]::UTF8.GetString($plainBytes)
    # Zero decrypted byte array before releasing
    for ($i = 0; $i -lt $plainBytes.Length; $i++) { $plainBytes[$i] = 0 }

    return $result
}

function Save-DiscoveryCredential {
    <#
    .SYNOPSIS
        Encrypts a credential (single secret or multi-field bundle) and saves
        it to the DPAPI vault with optional AES-256 double encryption.
    .DESCRIPTION
        Supports two credential types:

        SINGLE SECRET (default   backward compatible):
          A single API token, password, or other secret string.
          Use -Secret or -SecureSecret.

        MULTI-FIELD BUNDLE (-Fields):
          Multiple named fields, each individually encrypted.
          Ideal for Azure (TenantId, ClientId, ClientSecret), OAuth2
          flows, database connections, etc.
          Use -Fields with a hashtable of name=SecureString pairs,
          or use Request-DiscoveryCredential which prompts for each field.

        Encryption layers applied:
          1. DPAPI (CurrentUser scope)   tied to Windows user + machine
          2. AES-256 (optional)   if Set-DiscoveryVaultPassword was called

        Optional:
          -ExpiresInDays : Set an expiration date. Get-DiscoveryCredential
                           will warn when credentials are expiring soon
                           and refuse to return expired ones.

    .PARAMETER Name
        Friendly name for this credential (e.g., 'Azure-Prod', 'FortiGate-FW1').
    .PARAMETER Secret
        A single plaintext secret to encrypt. WARNING: appears in command history.
    .PARAMETER SecureSecret
        A single SecureString secret to encrypt (recommended over -Secret).
    .PARAMETER Fields
        A hashtable of field-name = SecureString pairs for multi-field credentials.
        Each value is individually DPAPI-encrypted.
        Example: @{ TenantId = $ssTenant; ClientId = $ssClient; ClientSecret = $ssSecret }
    .PARAMETER Description
        Optional description stored alongside (not encrypted).
    .PARAMETER ExpiresInDays
        Optional. Number of days until this credential expires.
        Get-DiscoveryCredential warns at 14 days, refuses at 0.
    .PARAMETER Force
        Overwrite an existing credential with the same name.
    .EXAMPLE
        # Single secret (API token)
        $tok = Read-Host -AsSecureString -Prompt 'API token'
        Save-DiscoveryCredential -Name 'FortiGate-FW1' -SecureSecret $tok
    .EXAMPLE
        # Multi-field (Azure service principal)
        $tenant = Read-Host -AsSecureString -Prompt 'Tenant ID'
        $clientId = Read-Host -AsSecureString -Prompt 'Client ID'
        $clientSecret = Read-Host -AsSecureString -Prompt 'Client Secret'
        Save-DiscoveryCredential -Name 'Azure-Prod' -Fields @{
            TenantId     = $tenant
            ClientId     = $clientId
            ClientSecret = $clientSecret
        } -ExpiresInDays 365
    .EXAMPLE
        # Easiest: use Request-DiscoveryCredential for interactive setup
        Request-DiscoveryCredential -Name 'Azure-Prod' -Fields 'TenantId','ClientId','ClientSecret'
    .NOTES
        SECURITY: DPAPI CurrentUser scope   decryptable only by the same
        Windows user on the same machine. If the user profile is destroyed
        or the machine is rebuilt, the secrets are unrecoverable.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[\w\-\.]+$')]
        [string]$Name,

        [Parameter(Mandatory = $true, ParameterSetName = 'PlainText')]
        [string]$Secret,

        [Parameter(Mandatory = $true, ParameterSetName = 'SecureString')]
        [System.Security.SecureString]$SecureSecret,

        [Parameter(Mandatory = $true, ParameterSetName = 'Bundle')]
        [hashtable]$Fields,

        [Parameter()]
        [string]$Description = '',

        [Parameter()]
        [int]$ExpiresInDays,

        [Parameter()]
        [switch]$Force
    )

    # SECURITY WARNING: plaintext parameter leaks to PSReadLine history and transcripts
    if ($PSCmdlet.ParameterSetName -eq 'PlainText') {
        Write-Warning @"
SECURITY: You passed the secret as plaintext via -Secret.
  - It may appear in your PowerShell command history (~\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt)
  - It may appear in any active transcript (Start-Transcript)
  - It may appear in script block logging (Event Viewer)
Consider using the safer approach:
  `$ss = Read-Host -AsSecureString -Prompt 'Secret'
  Save-DiscoveryCredential -Name '$Name' -SecureSecret `$ss
Or use: Request-DiscoveryCredential -Name '$Name'
"@
    }

    Initialize-DiscoveryVault

    $filePath = Join-Path $script:DiscoveryVaultPath "$Name.cred"

    if ((Test-Path $filePath) -and -not $Force) {
        Write-Error "Credential '$Name' already exists. Use -Force to overwrite."
        return
    }

    # Build encrypted payload(s)
    $credType = 'Single'
    $encryptedData = $null
    $encryptedFields = $null

    if ($PSCmdlet.ParameterSetName -eq 'Bundle') {
        # Multi-field: encrypt each field individually
        $credType = 'Bundle'
        $encryptedFields = [ordered]@{}
        foreach ($fieldName in $Fields.Keys) {
            $fieldSS = $Fields[$fieldName]
            if ($fieldSS -isnot [System.Security.SecureString]) {
                Write-Error "Field '$fieldName' must be a SecureString. Use Read-Host -AsSecureString or Request-DiscoveryCredential."
                return
            }
            $fieldEncrypted = Invoke-VaultEncrypt -SecureString $fieldSS
            $encryptedFields[$fieldName] = Protect-VaultData -Data $fieldEncrypted
        }
    }
    else {
        # Single secret
        if ($PSCmdlet.ParameterSetName -eq 'PlainText') {
            $ss = New-Object System.Security.SecureString
            foreach ($char in $Secret.ToCharArray()) {
                $ss.AppendChar($char)
            }
            $ss.MakeReadOnly()
        }
        else {
            $ss = $SecureSecret
        }
        $dpapi = Invoke-VaultEncrypt -SecureString $ss
        $encryptedData = Protect-VaultData -Data $dpapi
    }

    # Calculate expiry
    $expiresUtc = $null
    if ($PSBoundParameters.ContainsKey('ExpiresInDays') -and $ExpiresInDays -gt 0) {
        $expiresUtc = (Get-Date).ToUniversalTime().AddDays($ExpiresInDays).ToString('o')
    }

    # Compute HMAC-SHA256 integrity over all encrypted material (keyed, unforgeable)
    $integritySource = if ($credType -eq 'Bundle') {
        ($encryptedFields.Values | Sort-Object) -join '|'
    }
    else {
        $encryptedData
    }
    # For LocalMachine scope, don't include user identity in hash (credential is machine-scoped)
    if ($script:VaultDpapiScope -eq 'LocalMachine') {
        $integrityInput = "$integritySource|$($env:COMPUTERNAME)|LOCALMACHINE"
    }
    else {
        $integrityInput = "$integritySource|$($env:COMPUTERNAME)|$([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
    }
    $integrityHash = Get-VaultHmac -Data $integrityInput

    $credObject = [ordered]@{
        Name        = $Name
        Type        = $credType
        Description = $Description
        CreatedUtc  = (Get-Date).ToUniversalTime().ToString('o')
        ExpiresUtc  = $expiresUtc
        Machine     = $env:COMPUTERNAME
        User        = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        Integrity   = $integrityHash
    }

    if ($credType -eq 'Bundle') {
        $credObject['FieldNames'] = @($encryptedFields.Keys)
        $credObject['Fields'] = $encryptedFields
    }
    else {
        $credObject['Encrypted'] = $encryptedData
    }

    if ($PSCmdlet.ShouldProcess($Name, "Save $credType credential")) {
        $json = $credObject | ConvertTo-Json -Depth 5
        $Utf8Bom = New-Object System.Text.UTF8Encoding($true)
        [System.IO.File]::WriteAllText($filePath, $json, $Utf8Bom)
        Write-VaultAuditLog -Action 'Save' -CredentialName $Name -Detail "Type=$credType$(if($expiresUtc){"; Expires=$expiresUtc"})"
        Write-Verbose "Credential '$Name' ($credType) saved to vault"

        # Also save to the OTHER vault scope so scheduled tasks work regardless
        # of whether they run as SYSTEM (LocalMachine) or the current user (CurrentUser).
        $otherScope = if ($script:VaultDpapiScope -eq 'LocalMachine') { 'CurrentUser' } else { 'LocalMachine' }
        $otherVaultPath = if ($otherScope -eq 'LocalMachine') {
            Join-Path $env:ProgramData 'WhatsUpGoldPS\Vault'
        } else {
            Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Vault'
        }
        try {
            if (-not (Test-Path $otherVaultPath)) {
                New-Item -ItemType Directory -Path $otherVaultPath -Force | Out-Null
            }
            $otherFilePath = Join-Path $otherVaultPath "$Name.cred"
            # Re-encrypt for the other DPAPI scope
            $savedScope = $script:VaultDpapiScope
            $script:VaultDpapiScope = $otherScope
            $otherCredObject = [ordered]@{}
            foreach ($k in $credObject.Keys) { $otherCredObject[$k] = $credObject[$k] }
            if ($credType -eq 'Bundle') {
                $otherFields = [ordered]@{}
                foreach ($fieldName in $Fields.Keys) {
                    $fieldSS = $Fields[$fieldName]
                    $fieldEncrypted = Invoke-VaultEncrypt -SecureString $fieldSS
                    $otherFields[$fieldName] = Protect-VaultData -Data $fieldEncrypted
                }
                $otherCredObject['Fields'] = $otherFields
                $otherIntegritySource = ($otherFields.Values | Sort-Object) -join '|'
            }
            else {
                $otherDpapi = Invoke-VaultEncrypt -SecureString $ss
                $otherCredObject['Encrypted'] = Protect-VaultData -Data $otherDpapi
                $otherIntegritySource = $otherCredObject['Encrypted']
            }
            if ($otherScope -eq 'LocalMachine') {
                $otherIntegrityInput = "$otherIntegritySource|$($env:COMPUTERNAME)|LOCALMACHINE"
            } else {
                $otherIntegrityInput = "$otherIntegritySource|$($env:COMPUTERNAME)|$([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
            }
            $otherCredObject['Integrity'] = Get-VaultHmac -Data $otherIntegrityInput
            $otherCredObject['User'] = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            $otherJson = $otherCredObject | ConvertTo-Json -Depth 5
            [System.IO.File]::WriteAllText($otherFilePath, $otherJson, $Utf8Bom)
            $script:VaultDpapiScope = $savedScope
            Write-Verbose "Credential '$Name' also saved to $otherScope vault"
        }
        catch {
            $script:VaultDpapiScope = $savedScope
            Write-Verbose "Could not save to $otherScope vault: $_"
        }
    }

    [PSCustomObject]@{
        Name       = $Name
        Type       = $credType
        VaultPath  = $filePath
        ExpiresUtc = $expiresUtc
        CreatedUtc = $credObject.CreatedUtc
    }
}

function Get-DiscoveryCredential {
    <#
    .SYNOPSIS
        Retrieves and decrypts a credential from the DPAPI vault.
    .DESCRIPTION
        Reads a DPAPI-encrypted credential file and decrypts it back to
        plaintext. Only works for the same Windows user on the same machine
        that originally saved it.

        Supports both single secrets and multi-field bundles.

        For single secrets:
          Returns the decrypted string (or SecureString with -AsSecureString).

        For bundles (multi-field):
          Returns a hashtable of field-name = decrypted-value.
          Use -Field to retrieve a single field from a bundle.
          Use -AsSecureString to get SecureStrings instead of plaintext.

        Enforces expiry: warns at 14 days, errors at 0 days.
        Logs every access to the vault audit log.

    .PARAMETER Name
        The credential name (as used in Save-DiscoveryCredential).
        Omit to list all credentials (metadata only, no decryption).
    .PARAMETER Field
        For bundles: return only this specific field's value.
    .PARAMETER AsSecureString
        Return value(s) as SecureString instead of plaintext.
    .PARAMETER IgnoreExpiry
        Return the credential even if it has expired.
    .EXAMPLE
        # Single secret
        $token = Get-DiscoveryCredential -Name 'FortiGate-FW1'
    .EXAMPLE
        # Bundle   get all fields as a hashtable
        $azure = Get-DiscoveryCredential -Name 'Azure-Prod'
        $azure.TenantId
        $azure.ClientSecret
    .EXAMPLE
        # Bundle   get one field
        $secret = Get-DiscoveryCredential -Name 'Azure-Prod' -Field 'ClientSecret'
    .EXAMPLE
        # List all saved credentials
        Get-DiscoveryCredential
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [string]$Name,

        [Parameter()]
        [string]$Field,

        [Parameter()]
        [switch]$AsSecureString,

        [Parameter()]
        [switch]$IgnoreExpiry
    )

    if (-not (Test-Path $script:DiscoveryVaultPath)) {
        Write-Warning "No vault found at '$($script:DiscoveryVaultPath)'. Use Save-DiscoveryCredential first."
        return
    }

    # No name = list all credentials (metadata only, no decryption)
    if (-not $Name) {
        $files = Get-ChildItem -Path $script:DiscoveryVaultPath -Filter '*.cred' -File
        foreach ($file in $files) {
            $content = [System.IO.File]::ReadAllText($file.FullName)
            $obj = $content | ConvertFrom-Json
            $credType = if ($obj.Type) { $obj.Type } else { 'Single' }
            $fieldNames = if ($obj.FieldNames) { $obj.FieldNames -join ', ' } else { '' }
            $expiresIn = ''
            if ($obj.ExpiresUtc) {
                $days = ([DateTime]::Parse($obj.ExpiresUtc) - (Get-Date).ToUniversalTime()).Days
                if ($days -lt 0) { $expiresIn = 'EXPIRED' }
                elseif ($days -le 14) { $expiresIn = "$days days (WARNING)" }
                else { $expiresIn = "$days days" }
            }
            [PSCustomObject]@{
                Name        = $obj.Name
                Type        = $credType
                Fields      = $fieldNames
                Description = $obj.Description
                ExpiresIn   = $expiresIn
                CreatedUtc  = $obj.CreatedUtc
                Machine     = $obj.Machine
                User        = $obj.User
                VaultPath   = $file.FullName
            }
        }
        return
    }

    $filePath = Join-Path $script:DiscoveryVaultPath "$Name.cred"
    if (-not (Test-Path $filePath)) {
        Write-Error "Credential '$Name' not found in vault."
        return
    }

    $content = [System.IO.File]::ReadAllText($filePath)
    $obj = $content | ConvertFrom-Json
    $credType = if ($obj.Type) { $obj.Type } else { 'Single' }

    # Check expiry
    if ($obj.ExpiresUtc -and -not $IgnoreExpiry) {
        $expiresDate = [DateTime]::Parse($obj.ExpiresUtc)
        $daysLeft = ($expiresDate - (Get-Date).ToUniversalTime()).Days
        if ($daysLeft -lt 0) {
            Write-VaultAuditLog -Action 'ReadDenied' -CredentialName $Name -Detail "Expired $([Math]::Abs($daysLeft)) days ago"
            Write-Error "Credential '$Name' EXPIRED $([Math]::Abs($daysLeft)) days ago ($(($obj.ExpiresUtc))). Re-save with updated secret, or use -IgnoreExpiry to override."
            return
        }
        elseif ($daysLeft -le 14) {
            Write-Warning "Credential '$Name' expires in $daysLeft days ($($obj.ExpiresUtc)). Consider rotating."
        }
    }

    # Verify HMAC-SHA256 integrity
    if ($obj.Integrity) {
        $integritySource = if ($credType -eq 'Bundle') {
            $fieldValues = @()
            foreach ($fn in $obj.FieldNames) {
                $fieldValues += $obj.Fields.$fn
            }
            ($fieldValues | Sort-Object) -join '|'
        }
        else {
            if ($obj.Encrypted) { $obj.Encrypted } else { '' }
        }
        # Detect if credential uses LocalMachine DPAPI (encrypted values have LM: prefix)
        $isLocalMachineScope = $false
        if ($credType -eq 'Bundle' -and $obj.Fields) {
            $firstField = $obj.FieldNames | Select-Object -First 1
            if ($firstField -and $obj.Fields.$firstField -and $obj.Fields.$firstField.ToString().StartsWith('LM:')) {
                $isLocalMachineScope = $true
            }
        }
        elseif ($obj.Encrypted -and $obj.Encrypted.ToString().StartsWith('LM:')) {
            $isLocalMachineScope = $true
        }
        # Use consistent identity for integrity check (match what was used during save)
        if ($isLocalMachineScope) {
            $integrityInput = "$integritySource|$($env:COMPUTERNAME)|LOCALMACHINE"
        }
        else {
            $integrityInput = "$integritySource|$($env:COMPUTERNAME)|$([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
        }
        $expectedHash = Get-VaultHmac -Data $integrityInput
        if ($obj.Integrity -ne $expectedHash) {
            Write-VaultAuditLog -Action 'IntegrityFailed' -CredentialName $Name
            Write-Error "INTEGRITY CHECK FAILED for credential '$Name'. The vault file may have been tampered with or was saved before HMAC migration. Delete it with Remove-DiscoveryCredential and re-save."
            return
        }
        Write-Verbose "Integrity check passed for '$Name'"
    }

    Write-VaultAuditLog -Action 'Read' -CredentialName $Name -Detail "Type=$credType"

    # --- Decrypt based on type ---
    if ($credType -eq 'Bundle') {
        # Multi-field credential
        if ($Field) {
            # Return a single field
            if ($obj.FieldNames -notcontains $Field) {
                Write-Error "Field '$Field' not found in credential '$Name'. Available fields: $($obj.FieldNames -join ', ')"
                return
            }
            $rawEncrypted = $obj.Fields.$Field
            try {
                $dpapiData = Unprotect-VaultData -Data $rawEncrypted
                $fieldSS = Invoke-VaultDecrypt -EncryptedString $dpapiData
            }
            catch {
                Write-Error "Failed to decrypt field '$Field' from credential '$Name': $_"
                return
            }
            if ($AsSecureString) { return $fieldSS }
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($fieldSS)
            try { return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        }
        else {
            # Return all fields as a hashtable
            $result = @{}
            foreach ($fn in $obj.FieldNames) {
                $rawEncrypted = $obj.Fields.$fn
                try {
                    $dpapiData = Unprotect-VaultData -Data $rawEncrypted
                    $fieldSS = Invoke-VaultDecrypt -EncryptedString $dpapiData
                }
                catch {
                    Write-Error "Failed to decrypt field '$fn' from credential '$Name': $_"
                    return
                }
                if ($AsSecureString) {
                    $result[$fn] = $fieldSS
                }
                else {
                    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($fieldSS)
                    try { $result[$fn] = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
                    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
                }
            }
            return $result
        }
    }
    else {
        # Single secret (backward compatible)
        try {
            $dpapiData = Unprotect-VaultData -Data $obj.Encrypted
            $ss = Invoke-VaultDecrypt -EncryptedString $dpapiData
        }
        catch {
            Write-Error "Failed to decrypt credential '$Name'. This credential can only be decrypted by $($obj.User) on $($obj.Machine). Error: $_"
            return
        }

        if ($AsSecureString) { return $ss }
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss)
        try { return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
        finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
}

function Request-DiscoveryCredential {
    <#
    .SYNOPSIS
        Interactively prompts for secret(s) and saves them to the DPAPI vault.
    .DESCRIPTION
        This is the RECOMMENDED way to store credentials. It:
          1. Prompts with Read-Host -AsSecureString (input is masked with ****)
          2. Asks for confirmation (enter each value again)
          3. Saves with DPAPI encryption + integrity hash + optional AES layer
          4. Verifies the save by reading it back

        Supports two modes:

        SINGLE SECRET (default):
          Prompts once for a single secret (API token, password, etc.)

        MULTI-FIELD BUNDLE (-Fields):
          Prompts for each field name in the list. Each field is individually
          encrypted. Perfect for Azure, OAuth2, database connections, etc.
          Example: -Fields 'TenantId','ClientId','ClientSecret'

        The secret(s) NEVER appear in plaintext in:
          - The console (masked input)
          - PowerShell command history (PSReadLine)
          - Transcript logs
          - Script block logging / Event Viewer
          - The script file itself

    .PARAMETER Name
        Friendly name for this credential (e.g., 'Azure-Prod').
    .PARAMETER Fields
        Array of field names for a multi-field bundle.
        Each field is prompted individually with masked input.
    .PARAMETER Prompt
        Custom prompt text (single-secret mode only).
    .PARAMETER Description
        Optional description stored with the credential.
    .PARAMETER ExpiresInDays
        Optional. Number of days until this credential expires.
    .PARAMETER Force
        Overwrite an existing credential with the same name.
    .EXAMPLE
        # Single secret   API token
        Request-DiscoveryCredential -Name 'FortiGate-FW1' -Description 'FW1 API token'
    .EXAMPLE
        # Multi-field   Azure service principal
        Request-DiscoveryCredential -Name 'Azure-Prod' `
            -Fields 'TenantId','ClientId','ClientSecret' `
            -ExpiresInDays 365 -Description 'Azure SP for monitoring'
    .EXAMPLE
        # Multi-field   Database connection
        Request-DiscoveryCredential -Name 'SQL-Prod' `
            -Fields 'Server','Database','Username','Password'
    .NOTES
        Requires an interactive console. Cannot run in unattended mode.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[\w\-\.]+$')]
        [string]$Name,

        [Parameter()]
        [string[]]$Fields,

        [Parameter()]
        [string]$Prompt,

        [Parameter()]
        [string]$Description = '',

        [Parameter()]
        [int]$ExpiresInDays,

        [Parameter()]
        [switch]$Force
    )

    # Check if already exists
    $filePath = Join-Path $script:DiscoveryVaultPath "$Name.cred"
    if ((Test-Path $filePath) -and -not $Force) {
        Write-Warning "Credential '$Name' already exists in the vault."
        $overwrite = Read-Host "Overwrite? (Y/N)"
        if ($overwrite -ne 'Y' -and $overwrite -ne 'y') {
            Write-Host "Cancelled." -ForegroundColor Yellow
            return
        }
        $Force = [switch]$true
    }

    Write-Host ""
    Write-Host "All input is masked   secrets will NOT appear on screen." -ForegroundColor Cyan

    if ($Fields -and $Fields.Count -gt 0) {
        # === MULTI-FIELD BUNDLE MODE ===
        Write-Host "Setting up credential '$Name' with $($Fields.Count) fields: $($Fields -join ', ')" -ForegroundColor Cyan
        Write-Host ""

        $fieldSecureStrings = @{}

        foreach ($fieldName in $Fields) {
            # Prompt
            $ss1 = Read-Host -AsSecureString -Prompt "  $fieldName"

            # Validate non-empty
            $bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss1)
            try { $len1 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr1).Length }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr1) }
            if ($len1 -eq 0) {
                Write-Error "'$fieldName' cannot be empty. Aborting."
                return
            }

            # Confirm
            $ss2 = Read-Host -AsSecureString -Prompt "  Confirm $fieldName"

            # Compare
            $bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss1)
            $bstr2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss2)
            try {
                $p1 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr1)
                $p2 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr2)
                $match = ($p1 -ceq $p2)
            }
            finally {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr1)
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr2)
                $p1 = $null
                $p2 = $null
            }

            if (-not $match) {
                Write-Error "'$fieldName' entries do not match. Nothing was saved."
                return
            }

            $fieldSecureStrings[$fieldName] = $ss1
        }

        # Save as bundle
        $saveParams = @{
            Name        = $Name
            Fields      = $fieldSecureStrings
            Description = $Description
            Force       = $Force
        }
        if ($PSBoundParameters.ContainsKey('ExpiresInDays')) {
            $saveParams['ExpiresInDays'] = $ExpiresInDays
        }
        $result = Save-DiscoveryCredential @saveParams

        # Verify by reading back
        $verify = Get-DiscoveryCredential -Name $Name -AsSecureString -ErrorAction SilentlyContinue
        if (-not $verify) {
            Write-Error "Verification failed   credential was saved but could not be read back."
            return
        }

        Write-Host ""
        Write-Host "Credential '$Name' saved and verified ($($Fields.Count) fields)." -ForegroundColor Green
        Write-Host "  Fields:  $($Fields -join ', ')" -ForegroundColor Gray
        Write-Host "  Vault:   $($result.VaultPath)" -ForegroundColor Gray
        Write-Host "  User:    $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)" -ForegroundColor Gray
        Write-Host "  Machine: $env:COMPUTERNAME" -ForegroundColor Gray
        if ($result.ExpiresUtc) {
            Write-Host "  Expires: $($result.ExpiresUtc)" -ForegroundColor Gray
        }
        Write-Host ""
        Write-Host "Retrieve with:  Get-DiscoveryCredential -Name '$Name'" -ForegroundColor Cyan
        Write-Host "Single field:   Get-DiscoveryCredential -Name '$Name' -Field 'ClientSecret'" -ForegroundColor Cyan

        return $result
    }

    # === SINGLE SECRET MODE ===
    if (-not $Prompt) { $Prompt = "Enter secret for '$Name'" }

    $ss1 = Read-Host -AsSecureString -Prompt $Prompt

    # Validate non-empty
    $bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss1)
    try { $len1 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr1).Length }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr1) }
    if ($len1 -eq 0) {
        Write-Error "Secret cannot be empty."
        return
    }

    # Confirm (second entry)
    $ss2 = Read-Host -AsSecureString -Prompt "Confirm secret for '$Name'"

    # Compare
    $bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss1)
    $bstr2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss2)
    try {
        $plain1 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr1)
        $plain2 = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr2)
        $match = ($plain1 -ceq $plain2)
    }
    finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr1)
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr2)
        $plain1 = $null
        $plain2 = $null
    }

    if (-not $match) {
        Write-Error "Secrets do not match. Nothing was saved."
        return
    }

    # Save
    $saveParams = @{
        Name         = $Name
        SecureSecret = $ss1
        Description  = $Description
        Force        = $Force
    }
    if ($PSBoundParameters.ContainsKey('ExpiresInDays')) {
        $saveParams['ExpiresInDays'] = $ExpiresInDays
    }
    $result = Save-DiscoveryCredential @saveParams

    # Verify by reading back
    $verify = Get-DiscoveryCredential -Name $Name -AsSecureString -ErrorAction SilentlyContinue
    if (-not $verify) {
        Write-Error "Verification failed   credential was saved but could not be read back."
        return
    }

    Write-Host ""
    Write-Host "Credential '$Name' saved and verified." -ForegroundColor Green
    Write-Host "  Vault:   $($result.VaultPath)" -ForegroundColor Gray
    Write-Host "  User:    $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)" -ForegroundColor Gray
    Write-Host "  Machine: $env:COMPUTERNAME" -ForegroundColor Gray
    if ($result.ExpiresUtc) {
        Write-Host "  Expires: $($result.ExpiresUtc)" -ForegroundColor Gray
    }
    Write-Host ""
    Write-Host "Retrieve with:  Get-DiscoveryCredential -Name '$Name'" -ForegroundColor Cyan

    $result
}

function Get-OCITenancyFromConfig {
    param([string]$Path, [string]$ProfileName)
    $currentProfile = 'DEFAULT'
    $tenancy = $null
    foreach ($line in (Get-Content -LiteralPath $Path -ErrorAction Stop)) {
        if ($line -match '^\s*\[([^\]]+)\]\s*(?:[#;].*)?$') {
            $currentProfile = $Matches[1].Trim()
        }
        elseif ($currentProfile -eq $ProfileName -and $line -match '^\s*tenancy\s*=\s*(ocid1\.tenancy\.[^\s#;]+)') {
            if ($tenancy -and $tenancy -ne $Matches[1]) { throw "Multiple tenancy IDs found in OCI profile '$ProfileName'." }
            $tenancy = $Matches[1]
        }
    }
    return $tenancy
}

function ConvertFrom-DiscoverySnmpCredential {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Stored)

    if ($Stored -is [string]) { $Stored = @{ Community = $Stored } }
    if ($Stored -isnot [hashtable]) { throw 'SNMP vault entry must contain a community or an SNMP settings bundle.' }
    $version = if ($Stored.ContainsKey('SnmpVersion')) { [string]$Stored.SnmpVersion }
        elseif ($Stored.ContainsKey('Version')) { [string]$Stored.Version }
        elseif ($Stored['Username'] -or $Stored['User']) { '3' } else { '2' }
    if ($version -notin @('1', '2', '3')) { throw "Unsupported SNMP vault version '$version'." }
    $result = @{
        SnmpVersion = [int]$version
        Community = [string]$Stored['Community']
        Username = if ($Stored['Username']) { [string]$Stored['Username'] } else { [string]$Stored['User'] }
        Context = [string]$Stored['Context']
        AuthProtocol = 'None'; AuthPassword = [string]$Stored['AuthPassword']
        PrivacyProtocol = 'None'; PrivacyPassword = [string]$Stored['PrivacyPassword']
    }
    if ($version -ne '3') {
        if ([string]::IsNullOrWhiteSpace($result.Community)) { throw 'SNMP community is missing from the vault entry.' }
        return $result
    }
    $authMap = @{ '0'='None'; '1'='MD5'; '2'='SHA'; '3'='SHA256'; '4'='SHA384'; '5'='SHA512' }
    $privMap = @{ '0'='None'; '1'='DES'; '2'='AES128'; '3'='AES192'; '4'='AES256' }
    $auth = [string]$Stored['AuthProtocol']
    $priv = [string]$Stored['PrivacyProtocol']
    if (-not $auth) { $auth = 'None' }
    if (-not $priv) { $priv = 'None' }
    if ($authMap.ContainsKey($auth)) { $auth = $authMap[$auth] }
    if ($privMap.ContainsKey($priv)) { $priv = $privMap[$priv] }
    if ($auth -notin @('None','MD5','SHA','SHA1','SHA256','SHA384','SHA512')) { throw "Unsupported SNMP authentication protocol '$auth'." }
    if ($priv -notin @('None','DES','3DES','TripleDES','AES','AES128','AES192','AES256')) { throw "Unsupported SNMP privacy protocol '$priv'." }
    if ([string]::IsNullOrWhiteSpace($result.Username)) { throw 'SNMPv3 username is missing from the vault entry.' }
    if ($auth -ne 'None' -and [string]::IsNullOrWhiteSpace($result.AuthPassword)) { throw 'SNMPv3 authentication password is missing from the vault entry.' }
    if ($priv -ne 'None' -and ($auth -eq 'None' -or [string]::IsNullOrWhiteSpace($result.PrivacyPassword))) {
        throw 'SNMPv3 privacy requires authentication and a privacy password.'
    }
    $result.AuthProtocol = $auth
    $result.PrivacyProtocol = $priv
    return $result
}

function Resolve-DiscoveryCredential {
    <#
    .SYNOPSIS
        Smart credential resolver   loads from vault, shows preview, prompts
        if missing, saves new creds back to vault. One function for everything.
    .DESCRIPTION
        Replaces the 40+ line copy-paste pattern in every Setup script with a
        single call. Handles all credential types:

          AWSKeys      -- Access Key ID + Secret Access Key
          AzureSP      -- Tenant ID + Application ID + Client Secret
          BearerToken  -- Single API token (Proxmox, Fortinet, etc.)
          OCIConfig    -- OCI config file path + profile + tenancy OCID
          PSCredential -- Username + Password (F5, HyperV, VMware, etc.)
          WUGServer    -- WhatsUp Gold server connection info (host, port, protocol, creds)

        Flow:
          1. Check vault for existing credential   show safe preview
          2. Prompt: [Y]es use it / [R]eset / [N]o skip
          3. If missing or reset: prompt for new values per CredType
          4. Save to vault and return the credential
             (unless -DeferSave is set   caller validates first, then saves)

        Returns:
          PSCredential    for AWSKeys / AzureSP / PSCredential types
          String          for BearerToken type
          Hashtable       for WUGServer type (Server, Port, Protocol, Credential, IgnoreSSL)
          $null           if skipped, cancelled, or non-interactive with no vault entry

    .PARAMETER Name
        Vault credential name (e.g., 'AWS.Credential', 'Proxmox.192.168.1.30.Token').
    .PARAMETER CredType
        Credential type: 'AWSKeys', 'AzureSP', 'BearerToken', 'PSCredential'.
        If omitted, auto-detected from the Name pattern.
    .PARAMETER ProviderLabel
        Friendly label for prompts (e.g., 'AWS', 'Proxmox'). Defaults to Name.
    .PARAMETER DeferSave
        Don't save new credentials to vault. The caller should validate the
        credential works first, then call Save-ResolvedCredential to persist.
    .PARAMETER NonInteractive
        Skip prompts entirely   return vault data or $null.
    .PARAMETER AutoUse
        When $true, skip the Y/R/N prompt and auto-use existing vault creds.
        Still prompts if vault is empty. Default: $false.
    .EXAMPLE
        # AWS   prompts for Access Key + Secret if not in vault
        $cred = Resolve-DiscoveryCredential -Name 'AWS.Credential' -CredType AWSKeys
        # Returns PSCredential: UserName=AccessKey, Password=SecretKey

    .EXAMPLE
        # Azure   auto-discover vault name from existing entries
        $cred = Resolve-DiscoveryCredential -Name 'Azure' -CredType AzureSP
        # Returns PSCredential: UserName="TenantId|AppId", Password=ClientSecret

    .EXAMPLE
        # Proxmox   existing token from vault, auto-use
        $token = Resolve-DiscoveryCredential -Name 'Proxmox.192.168.1.30.Token' -AutoUse

    .EXAMPLE
        # WUG Server   all connection info from vault
        $wug = Resolve-DiscoveryCredential -Name 'WUG.Server' -CredType WUGServer
        # Returns hashtable: Server, Port, Protocol, Credential, IgnoreSSL

    .EXAMPLE
        # DeferSave   validate before persisting
        $cred = Resolve-DiscoveryCredential -Name 'WUG.Server' -CredType WUGServer -DeferSave
        if (Test-Connection $cred.Server) { Save-ResolvedCredential -Name 'WUG.Server' -Value $cred }

    .EXAMPLE
        # Non-interactive   return vault data or nothing
        $cred = Resolve-DiscoveryCredential -Name 'HyperV.host1.Credential' -NonInteractive
    .NOTES
        This is the single canonical way to get credentials across the
        entire discovery ecosystem (Setup scripts, Runner, Tests, Vault manager).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter()]
        [ValidateSet('AWSKeys', 'AzureSP', 'BearerToken', 'FilePath', 'OCIConfig', 'PSCredential', 'SNMPv2', 'SNMPv3', 'WUGServer')]
        [string]$CredType,

        [Parameter()]
        [string]$ProviderLabel,

        [Parameter()]
        [switch]$DeferSave,

        [Parameter()]
        [switch]$NonInteractive,

        [Parameter()]
        [switch]$AutoUse
    )

    Initialize-DiscoveryVault

    if (-not $ProviderLabel) { $ProviderLabel = $Name }

    # --- Auto-detect CredType from name pattern if not specified -----------
    if (-not $CredType) {
        if ($Name -match '^AWS\.')                         { $CredType = 'AWSKeys' }
        elseif ($Name -match '^Azure\..*\.ServicePrincipal$' -or $Name -eq 'Azure') { $CredType = 'AzureSP' }
        elseif ($Name -match '^OCI\.')                     { $CredType = 'OCIConfig' }
        elseif ($Name -match '\.ServiceAccount$|\.KeyFile$') { $CredType = 'FilePath' }
        elseif ($Name -match '\.Token$|^FortiGate')        { $CredType = 'BearerToken' }
        elseif ($Name -match '^WUG\.Server')                { $CredType = 'WUGServer' }
        elseif ($Name -match '\.Snmp$|\.SNMP$' -and $Name -match 'v3|V3') { $CredType = 'SNMPv3' }
        elseif ($Name -match '\.Snmp$|\.SNMP$')            { $CredType = 'SNMPv2' }
        elseif ($Name -match '\.Credential$')              { $CredType = 'PSCredential' }
        else                                               { $CredType = 'PSCredential' }
        Write-Verbose "Auto-detected CredType '$CredType' from name '$Name'"
    }

    # --- Azure: auto-discover vault name if generic -----------------------
    $VaultName = $Name
    if ($CredType -eq 'AzureSP' -and $Name -eq 'Azure') {
        $vaultDir = $script:DiscoveryVaultPath
        if (Test-Path $vaultDir) {
            $azFiles = @(Get-ChildItem -Path $vaultDir -Filter 'Azure.*.ServicePrincipal.cred' -ErrorAction SilentlyContinue)
            if ($azFiles.Count -gt 0) {
                $VaultName = $azFiles[0].BaseName
                Write-Host "  Found Azure vault entry: $VaultName" -ForegroundColor DarkGray
            }
        }
    }

    # --- Check vault for existing credential ------------------------------
    $stored = Get-DiscoveryCredential -Name $VaultName -ErrorAction SilentlyContinue

    if ($stored) {
        # Build safe preview
        $preview = switch ($CredType) {
            'AWSKeys' {
                if ($stored -is [PSCredential]) { "AccessKey=$($stored.UserName)" }
                elseif ($stored -is [string] -and $stored -match '\|') {
                    "AccessKey=$(($stored -split '\|', 2)[0])"
                } else { '(stored)' }
            }
            'AzureSP' {
                if ($stored -is [PSCredential]) {
                    $p = $stored.UserName -split '\|', 2
                    "TenantId=$($p[0]), AppId=$($p[1])"
                } elseif ($stored -is [string] -and $stored -match '\|') {
                    $p = $stored -split '\|', 3
                    "TenantId=$($p[0]), AppId=$($p[1])"
                } else { '(stored)' }
            }
            'PSCredential' {
                if ($stored -is [PSCredential]) { "User=$($stored.UserName)" }
                elseif ($stored -is [string] -and $stored -match '\|') {
                    "User=$(($stored -split '\|', 2)[0])"
                } else { '(stored)' }
            }
            'BearerToken' {
                $t = "$stored"
                if ($t.Length -gt 12) { "Token=$($t.Substring(0,4))...$($t.Substring($t.Length - 4))" }
                elseif ($t.Length -gt 0) { 'Token=****' }
                else { '(stored)' }
            }
            'OCIConfig' {
                if ($stored -is [string] -and $stored -match '\|') {
                    $p = $stored -split '\|', 3
                    "ConfigFile=$($p[0]), Profile=$($p[1])"
                } else { '(stored)' }
            }
            'WUGServer' {
                if ($stored -is [string] -and $stored -match '\|') {
                    $wp = $stored -split '\|', 5
                    "Server=$($wp[0]):$($wp[1]) ($($wp[2])), User=$($wp[3])"
                } else { '(stored)' }
            }
            'FilePath' {
                "Path=$stored"
            }
            'SNMPv2' {
                if ($stored -is [hashtable] -and $stored.Community) { 'Community=****' }
                else { '(stored)' }
            }
            'SNMPv3' {
                if ($stored -is [hashtable] -and $stored.Username) {
                    "User=$($stored.Username), Auth=$($stored.AuthProtocol), Priv=$($stored.PrivacyProtocol)"
                } else { '(stored)' }
            }
            default { '(stored)' }
        }

        Write-Host "  Vault: $VaultName" -ForegroundColor DarkGray
        Write-Host "  Found: $preview" -ForegroundColor Green

        if ($NonInteractive -or $AutoUse) {
            Write-Host "  Using existing credential." -ForegroundColor Green
        }
        else {
            $choice = Read-Host -Prompt "  Use existing? [Y]es / [R]eset / [N]o skip"
            switch -Regex ($choice) {
                '^[Rr]' {
                    Write-Host "  Removing old credential..." -ForegroundColor Yellow
                    Remove-DiscoveryCredential -Name $VaultName -Confirm:$false -ErrorAction SilentlyContinue
                    $stored = $null
                }
                '^[Nn]' {
                    Write-Host "  Skipped." -ForegroundColor DarkGray
                    return $null
                }
                default {
                    Write-Host "  Using existing credential." -ForegroundColor Green
                }
            }
        }

        # Convert stored value to proper return type
        if ($stored) {
            return (ConvertFrom-VaultStored -Stored $stored -CredType $CredType)
        }
    }
    else {
        if ($NonInteractive) {
            Write-Host "  No credential in vault for '$VaultName'." -ForegroundColor DarkGray
            return $null
        }
        Write-Host "  No credential found in vault: $VaultName" -ForegroundColor Yellow
    }

    # --- Prompt for new credential ----------------------------------------
    switch ($CredType) {
        'AWSKeys' {
            Write-Host ''
            Write-Host "  Enter AWS IAM credentials:" -ForegroundColor Yellow
            $akInput = Read-Host -Prompt "    Access Key ID"
            if ([string]::IsNullOrWhiteSpace($akInput)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }
            $AccessKey = $akInput.Trim()

            $skSS = Read-Host -AsSecureString -Prompt "    Secret Access Key"
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($skSS)
            try { $plainSK = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            if ([string]::IsNullOrWhiteSpace($plainSK)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }

            if (-not $DeferSave) {
                $combined = "$AccessKey|$plainSK"
                $ss = ConvertTo-SecureString $combined -AsPlainText -Force
                Save-DiscoveryCredential -Name $VaultName -SecureSecret $ss `
                    -Description "AWS IAM ($AccessKey)" -Force | Out-Null
                Write-Host "  Saved to vault as '$VaultName'." -ForegroundColor Green
            } else {
                Write-Host "  Credential NOT saved (DeferSave). Validate, then call Save-ResolvedCredential." -ForegroundColor DarkYellow
            }

            $secKey = ConvertTo-SecureString $plainSK -AsPlainText -Force
            return [PSCredential]::new($AccessKey, $secKey)
        }
        'AzureSP' {
            Write-Host ''
            Write-Host "  Enter Azure Service Principal details:" -ForegroundColor Yellow
            # Auto-extract TenantId from vault name if pattern matches Azure.xxx.ServicePrincipal
            $tenantId = $null
            if ($VaultName -match '^Azure\.(.+)\.ServicePrincipal$') {
                $tenantId = $Matches[1]
                Write-Host "    Tenant ID: $tenantId (from vault name)" -ForegroundColor DarkGray
            }
            if (-not $tenantId) {
                $tenantId = Read-Host -Prompt "    Tenant ID"
            }
            $appId    = Read-Host -Prompt "    Application (Client) ID"
            $secretSS = Read-Host -AsSecureString -Prompt "    Client Secret"
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secretSS)
            try { $plainSecret = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            if ([string]::IsNullOrWhiteSpace($tenantId) -or [string]::IsNullOrWhiteSpace($appId) -or [string]::IsNullOrWhiteSpace($plainSecret)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }

            $vn = "Azure.$tenantId.ServicePrincipal"
            if (-not $DeferSave) {
                $combined = "$tenantId|$appId|$plainSecret"
                $ss = ConvertTo-SecureString $combined -AsPlainText -Force
                Save-DiscoveryCredential -Name $vn -SecureSecret $ss `
                    -Description "Azure SP (Tenant=$tenantId, App=$appId)" -Force | Out-Null
                Write-Host "  Saved to vault as '$vn'." -ForegroundColor Green
            } else {
                Write-Host "  Credential NOT saved (DeferSave). Validate, then call Save-ResolvedCredential." -ForegroundColor DarkYellow
            }

            $combinedUser = "$tenantId|$appId"
            $secSecret = ConvertTo-SecureString $plainSecret -AsPlainText -Force
            return [PSCredential]::new($combinedUser, $secSecret)
        }
        'BearerToken' {
            Write-Host ''
            $provHint = ''
            if ($VaultName -match 'Proxmox')  { $provHint = ' (format: user@realm!tokenid=secret-uuid)' }
            if ($VaultName -match 'Forti')    { $provHint = ' (FortiGate REST API admin token)' }
            $ss = Read-Host -AsSecureString -Prompt "  API token for ${ProviderLabel}${provHint}"
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss)
            try { $token = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            if ([string]::IsNullOrWhiteSpace($token)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }
            if (-not $DeferSave) {
                Save-DiscoveryCredential -Name $VaultName -SecureSecret $ss `
                    -Description "$ProviderLabel API token" -Force | Out-Null
                Write-Host "  Saved to vault as '$VaultName'." -ForegroundColor Green
            } else {
                Write-Host "  Credential NOT saved (DeferSave). Validate, then call Save-ResolvedCredential." -ForegroundColor DarkYellow
            }
            return $token
        }
        'OCIConfig' {
            Write-Host ''
            Write-Host "  Enter OCI configuration details:" -ForegroundColor Yellow
            $defaultCfg = Join-Path $env:USERPROFILE '.oci\config'
            $cfgInput = Read-Host -Prompt "    Config file path [default: $defaultCfg]"
            $cfgPath = if ([string]::IsNullOrWhiteSpace($cfgInput)) { $defaultCfg } else { $cfgInput.Trim() }
            if (-not (Test-Path $cfgPath)) {
                Write-Warning "  Config file not found: $cfgPath"
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }
            $profInput = Read-Host -Prompt "    Profile [default: DEFAULT]"
            $ociProfile = if ([string]::IsNullOrWhiteSpace($profInput)) { 'DEFAULT' } else { $profInput.Trim() }

            try { $defaultTenancy = Get-OCITenancyFromConfig -Path $cfgPath -ProfileName $ociProfile }
            catch { throw "Cannot resolve tenancy from OCI profile '${ociProfile}': $($_.Exception.Message)" }
            $tenancyPrompt = if ($defaultTenancy) { "    Tenancy OCID [default: $defaultTenancy]" } else { '    Tenancy OCID' }
            $tenancyInput = Read-Host -Prompt $tenancyPrompt
            $ociTenancy = if ([string]::IsNullOrWhiteSpace($tenancyInput) -and $defaultTenancy) { $defaultTenancy } else { $tenancyInput.Trim() }
            if ([string]::IsNullOrWhiteSpace($ociTenancy)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }

            $result = @{
                ConfigFile = $cfgPath
                Profile    = $ociProfile
                TenancyId  = $ociTenancy
            }

            if (-not $DeferSave) {
                $combined = "$cfgPath|$ociProfile|$ociTenancy"
                $ss = ConvertTo-SecureString $combined -AsPlainText -Force
                Save-DiscoveryCredential -Name $VaultName -SecureSecret $ss `
                    -Description "OCI ($ociProfile @ $cfgPath)" -Force | Out-Null
                Write-Host "  Saved to vault as '$VaultName'." -ForegroundColor Green
            } else {
                Write-Host "  Credential NOT saved (DeferSave). Validate, then call Save-ResolvedCredential." -ForegroundColor DarkYellow
            }
            return $result
        }
        'PSCredential' {
            Write-Host ''
            $skipCheck = Read-Host -Prompt "  Enter credentials for ${ProviderLabel}? [Y/n]"
            if ($skipCheck -match '^[Nn]') {
                Write-Host '  Skipped.' -ForegroundColor DarkGray; return $null
            }
            Write-Host "  Enter ${ProviderLabel} credentials:" -ForegroundColor Yellow
            $userName = Read-Host -Prompt "    Username"
            if ([string]::IsNullOrWhiteSpace($userName)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }
            $passwordSS = Read-Host -AsSecureString -Prompt "    Password"
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($passwordSS)
            try { $plainPwd = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            if ([string]::IsNullOrWhiteSpace($plainPwd)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }
            $cred = [PSCredential]::new($userName, $passwordSS)
            if (-not $DeferSave) {
                $combined = "$userName|$plainPwd"
                $ss = ConvertTo-SecureString $combined -AsPlainText -Force
                Save-DiscoveryCredential -Name $VaultName -SecureSecret $ss `
                    -Description "$ProviderLabel ($userName)" -Force | Out-Null
                Write-Host "  Saved to vault as '$VaultName'." -ForegroundColor Green
            } else {
                Write-Host "  Credential NOT saved (DeferSave). Validate, then call Save-ResolvedCredential." -ForegroundColor DarkYellow
            }
            return $cred
        }
        'WUGServer' {
            Write-Host ''
            Write-Host "  WhatsUp Gold server connection:" -ForegroundColor Yellow
            $srv = Read-Host -Prompt "    Server hostname or IP"
            if ([string]::IsNullOrWhiteSpace($srv)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }
            $srv = $srv.Trim()
            $pInput = Read-Host -Prompt "    Port [9644]"
            $port = if ([string]::IsNullOrWhiteSpace($pInput)) { 9644 } else { [int]$pInput }
            $prInput = Read-Host -Prompt "    Protocol [https]"
            $proto = if ([string]::IsNullOrWhiteSpace($prInput)) { 'https' } else { $prInput.Trim() }
            Write-Host "  Enter WhatsUp Gold credentials for $srv`:" -ForegroundColor Yellow
            $wugUser = Read-Host -Prompt "    Username"
            if ([string]::IsNullOrWhiteSpace($wugUser)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }
            $wugPassSS = Read-Host -AsSecureString -Prompt "    Password"
            $bstrWug = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($wugPassSS)
            try { $plainWugPwd = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstrWug) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstrWug) }
            if ([string]::IsNullOrWhiteSpace($plainWugPwd)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }
            $cred = [PSCredential]::new($wugUser, $wugPassSS)
            $sslInput = Read-Host -Prompt "    Ignore SSL errors? [Y/n]"
            $ignoreSSL = -not ($sslInput -match '^[Nn]')

            $result = @{
                Server     = $srv
                Port       = $port
                Protocol   = $proto
                Credential = $cred
                IgnoreSSL  = $ignoreSSL
            }

            if (-not $DeferSave) {
                $combined = "$srv|$port|$proto|$wugUser|$plainWugPwd|$($ignoreSSL.ToString())|"
                $ss = ConvertTo-SecureString $combined -AsPlainText -Force
                Save-DiscoveryCredential -Name $VaultName -SecureSecret $ss `
                    -Description "WUG $proto`://$srv`:$port ($wugUser)" -Force | Out-Null
                Write-Host "  Saved to vault as '$VaultName'." -ForegroundColor Green
            } else {
                Write-Host "  Credential NOT saved (DeferSave). Validate, then call Save-ResolvedCredential." -ForegroundColor DarkYellow
            }
            return $result
        }
        'FilePath' {
            Write-Host ''
            $pathInput = Read-Host -Prompt "  Path to ${ProviderLabel} file"
            if ([string]::IsNullOrWhiteSpace($pathInput)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }
            $pathInput = $pathInput.Trim()
            if (-not (Test-Path $pathInput)) {
                Write-Warning "  File not found: $pathInput"
            }
            if (-not $DeferSave) {
                $ss = ConvertTo-SecureString $pathInput -AsPlainText -Force
                Save-DiscoveryCredential -Name $VaultName -SecureSecret $ss `
                    -Description "$ProviderLabel ($pathInput)" -Force | Out-Null
                Write-Host "  Saved to vault as '$VaultName'." -ForegroundColor Green
            } else {
                Write-Host "  Credential NOT saved (DeferSave). Validate, then call Save-ResolvedCredential." -ForegroundColor DarkYellow
            }
            return $pathInput
        }
        'SNMPv2' {
            Write-Host ''
            Write-Host "  SNMPv2 community string for ${ProviderLabel}:" -ForegroundColor Yellow
            $communitySS = Read-Host -AsSecureString -Prompt "    Community string"
            $bstrComm = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($communitySS)
            try { $plainCommunity = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstrComm) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstrComm) }
            if ([string]::IsNullOrWhiteSpace($plainCommunity)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }
            $result = @{ Version = 2; Community = $plainCommunity }
            if (-not $DeferSave) {
                $fields = [ordered]@{ Community = (ConvertTo-SecureString $plainCommunity -AsPlainText -Force) }
                Save-DiscoveryCredential -Name $VaultName -Fields $fields `
                    -Description "$ProviderLabel SNMPv2" -Force | Out-Null
                Write-Host "  Saved to vault as '$VaultName'." -ForegroundColor Green
            } else {
                Write-Host "  Credential NOT saved (DeferSave). Validate, then call Save-ResolvedCredential." -ForegroundColor DarkYellow
            }
            return $result
        }
        'SNMPv3' {
            Write-Host ''
            Write-Host "  SNMPv3 credentials for ${ProviderLabel}:" -ForegroundColor Yellow
            $snmpUser = Read-Host -Prompt "    Username"
            if ([string]::IsNullOrWhiteSpace($snmpUser)) {
                Write-Host '  Cancelled.' -ForegroundColor DarkGray; return $null
            }
            $snmpContext = Read-Host -Prompt "    Context (optional, press Enter to skip)"
            Write-Host "    Auth protocols: 0=None, 1=MD5, 2=SHA, 3=SHA256, 4=SHA384, 5=SHA512"
            $authProtoInput = Read-Host -Prompt "    Auth protocol [0]"
            $authProto = if ([string]::IsNullOrWhiteSpace($authProtoInput)) { 0 } else { [int]$authProtoInput }
            $plainAuthPwd = ''
            if ($authProto -gt 0) {
                $authPwdSS = Read-Host -AsSecureString -Prompt "    Auth password"
                $bstrAuth = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($authPwdSS)
                try { $plainAuthPwd = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstrAuth) }
                finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstrAuth) }
            }
            Write-Host "    Privacy protocols: 0=None, 1=DES, 2=AES128, 3=AES192, 4=AES256"
            $privProtoInput = Read-Host -Prompt "    Privacy protocol [0]"
            $privProto = if ([string]::IsNullOrWhiteSpace($privProtoInput)) { 0 } else { [int]$privProtoInput }
            $plainPrivPwd = ''
            if ($privProto -gt 0) {
                $privPwdSS = Read-Host -AsSecureString -Prompt "    Privacy password"
                $bstrPriv = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($privPwdSS)
                try { $plainPrivPwd = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstrPriv) }
                finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstrPriv) }
            }
            $result = @{
                Version         = 3
                Username        = $snmpUser
                Context         = $snmpContext
                AuthProtocol    = $authProto
                AuthPassword    = $plainAuthPwd
                PrivacyProtocol = $privProto
                PrivacyPassword = $plainPrivPwd
            }
            if (-not $DeferSave) {
                $fields = [ordered]@{
                    Username        = (ConvertTo-SecureString $snmpUser -AsPlainText -Force)
                    Context         = (ConvertTo-SecureString $snmpContext -AsPlainText -Force)
                    AuthProtocol    = (ConvertTo-SecureString ([string]$authProto) -AsPlainText -Force)
                    AuthPassword    = (ConvertTo-SecureString $plainAuthPwd -AsPlainText -Force)
                    PrivacyProtocol = (ConvertTo-SecureString ([string]$privProto) -AsPlainText -Force)
                    PrivacyPassword = (ConvertTo-SecureString $plainPrivPwd -AsPlainText -Force)
                }
                Save-DiscoveryCredential -Name $VaultName -Fields $fields `
                    -Description "$ProviderLabel SNMPv3 ($snmpUser)" -Force | Out-Null
                Write-Host "  Saved to vault as '$VaultName'." -ForegroundColor Green
            } else {
                Write-Host "  Credential NOT saved (DeferSave). Validate, then call Save-ResolvedCredential." -ForegroundColor DarkYellow
            }
            return $result
        }
    }
    return $null
}

function ConvertFrom-VaultStored {
    <#
    .SYNOPSIS
        Internal helper — converts raw vault data to the expected return type.
    .DESCRIPTION
        Handles multiple input formats:
        - PSCredential objects (returned as-is for compatible types)
        - Pipe-delimited strings (legacy format)
        - Hashtables from Fields-based vault storage (new format)
        
        Always returns the canonical format for each CredType so callers can
        use consistent property access (e.g., .UserName, .Password for PSCredential).
    #>
    [CmdletBinding()]
    param($Stored, [string]$CredType)

    switch ($CredType) {
        'AWSKeys' {
            if ($Stored -is [PSCredential]) { return $Stored }
            # Fields-based hashtable: AccessKey, SecretKey (plaintext strings)
            if ($Stored -is [hashtable]) {
                $ak = if ($Stored.AccessKey) { $Stored.AccessKey } elseif ($Stored.AccessKeyId) { $Stored.AccessKeyId } else { $null }
                $sk = if ($Stored.SecretKey) { $Stored.SecretKey } elseif ($Stored.SecretAccessKey) { $Stored.SecretAccessKey } else { $null }
                if ($ak -and $sk) {
                    $secKey = ConvertTo-SecureString $sk -AsPlainText -Force
                    return [PSCredential]::new($ak, $secKey)
                }
            }
            # Pipe-delimited string: AccessKey|SecretKey
            if ($Stored -is [string] -and $Stored -match '\|') {
                $parts = $Stored -split '\|', 2
                $secKey = ConvertTo-SecureString $parts[1] -AsPlainText -Force
                return [PSCredential]::new($parts[0], $secKey)
            }
            return $Stored
        }
        'PSCredential' {
            if ($Stored -is [PSCredential]) { return $Stored }
            # Fields-based hashtable: Username, Password (plaintext strings)
            if ($Stored -is [hashtable]) {
                $user = if ($Stored.Username) { $Stored.Username } elseif ($Stored.User) { $Stored.User } else { $null }
                $pass = if ($Stored.Password) { $Stored.Password } elseif ($Stored.Secret) { $Stored.Secret } else { $null }
                if ($user -and $pass) {
                    $secPwd = ConvertTo-SecureString $pass -AsPlainText -Force
                    return [PSCredential]::new($user, $secPwd)
                }
            }
            # Pipe-delimited string: Username|Password
            if ($Stored -is [string] -and $Stored -match '\|') {
                $parts = $Stored -split '\|', 2
                $secPwd = ConvertTo-SecureString $parts[1] -AsPlainText -Force
                return [PSCredential]::new($parts[0], $secPwd)
            }
            return $Stored
        }
        'AzureSP' {
            if ($Stored -is [PSCredential]) { return $Stored }
            # Fields-based hashtable: TenantId, ClientId/ApplicationId, ClientSecret
            if ($Stored -is [hashtable]) {
                $tid = $Stored.TenantId
                $aid = if ($Stored.ClientId) { $Stored.ClientId } elseif ($Stored.ApplicationId) { $Stored.ApplicationId } else { $null }
                $sec = if ($Stored.ClientSecret) { $Stored.ClientSecret } elseif ($Stored.Secret) { $Stored.Secret } else { $null }
                if ($tid -and $aid -and $sec) {
                    $combinedUser = "$tid|$aid"
                    $secSecret = ConvertTo-SecureString $sec -AsPlainText -Force
                    return [PSCredential]::new($combinedUser, $secSecret)
                }
            }
            # Pipe-delimited string: TenantId|AppId|ClientSecret
            if ($Stored -is [string] -and $Stored -match '\|') {
                $parts = $Stored -split '\|', 3
                if ($parts.Count -ge 3) {
                    $combinedUser = "$($parts[0])|$($parts[1])"
                    $secSecret = ConvertTo-SecureString $parts[2] -AsPlainText -Force
                    return [PSCredential]::new($combinedUser, $secSecret)
                }
            }
            return $Stored
        }
        'BearerToken' {
            # BearerToken returns plain string; hashtable with single field also supported
            if ($Stored -is [hashtable]) {
                if ($Stored.Token) { return $Stored.Token }
                if ($Stored.ApiKey) { return $Stored.ApiKey }
                if ($Stored.Secret) { return $Stored.Secret }
                # Return first value if single-field hashtable
                if ($Stored.Count -eq 1) { return $Stored.Values | Select-Object -First 1 }
            }
            return $Stored
        }
        'OCIConfig' {
            # Already hashtable-friendly
            if ($Stored -is [hashtable] -and $Stored.ConfigFile) { return $Stored }
            if ($Stored -is [string] -and $Stored -match '\|') {
                $parts = $Stored -split '\|', 3
                if ($parts.Count -ge 3) {
                    return @{
                        ConfigFile = $parts[0]
                        Profile    = $parts[1]
                        TenancyId  = $parts[2]
                    }
                }
            }
            return $Stored
        }
        'SNMPv2' {
            $snmp = ConvertFrom-DiscoverySnmpCredential -Stored $Stored
            if ($snmp.SnmpVersion -eq 3) { throw 'An SNMPv3 profile cannot be used as an SNMP community credential.' }
            return @{ Version = $snmp.SnmpVersion; Community = $snmp.Community }
        }
        'SNMPv3' {
            # Returns hashtable with all SNMPv3 fields
            if ($Stored -is [hashtable]) {
                return @{
                    Version         = 3
                    Username        = if ($Stored.Username) { $Stored.Username } elseif ($Stored.User) { $Stored.User } else { '' }
                    Context         = if ($Stored.Context) { $Stored.Context } else { '' }
                    AuthProtocol    = if ($Stored.AuthProtocol) { $Stored.AuthProtocol } else { 0 }
                    AuthPassword    = if ($Stored.AuthPassword) { $Stored.AuthPassword } else { '' }
                    PrivacyProtocol = if ($Stored.PrivacyProtocol) { $Stored.PrivacyProtocol } else { 0 }
                    PrivacyPassword = if ($Stored.PrivacyPassword) { $Stored.PrivacyPassword } else { '' }
                }
            }
            return $Stored
        }
        'WUGServer' {
            # Already hashtable-friendly
            if ($Stored -is [hashtable] -and $Stored.Server) { return $Stored }
            if ($Stored -is [string] -and $Stored -match '\|') {
                $parts = $Stored -split '\|', 7
                if ($parts.Count -ge 5) {
                    $secPwd = ConvertTo-SecureString $parts[4] -AsPlainText -Force
                    $ignoreSSL = $false
                    if ($parts.Count -ge 6) {
                        $ignoreSSL = $parts[5] -match '^(True|1|Yes|Y)$'
                    }
                    $certificatePin = if ($parts.Count -ge 7) { $parts[6] } else { $null }
                    return @{
                        Server     = $parts[0]
                        Port       = [int]$parts[1]
                        Protocol   = $parts[2]
                        Credential = [PSCredential]::new($parts[3], $secPwd)
                        IgnoreSSL  = $ignoreSSL
                        CertificatePin = $certificatePin
                    }
                }
            }
            return $Stored
        }
        default { return $Stored }
    }
}

function Save-ResolvedCredential {
    <#
    .SYNOPSIS
        Persists a credential returned by Resolve-DiscoveryCredential -DeferSave.
    .DESCRIPTION
        Call this after you have validated the credential works. It encodes the
        value in the correct vault format based on CredType and saves it.
    .PARAMETER Name
        Vault credential name (same name used in Resolve-DiscoveryCredential).
    .PARAMETER CredType
        The credential type: AWSKeys, AzureSP, BearerToken, PSCredential, WUGServer.
    .PARAMETER Value
        The credential value returned by Resolve-DiscoveryCredential:
          PSCredential   for AWSKeys, AzureSP, PSCredential
          String         for BearerToken
          Hashtable      for WUGServer (with Server, Port, Protocol, Credential keys)
    .EXAMPLE
        $wug = Resolve-DiscoveryCredential -Name 'WUG.Server' -CredType WUGServer -DeferSave
        # ... test connection succeeds ...
        Save-ResolvedCredential -Name 'WUG.Server' -CredType WUGServer -Value $wug
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$Name,
        [Parameter(Mandatory)] [ValidateSet('AWSKeys','AzureSP','BearerToken','FilePath','OCIConfig','PSCredential','WUGServer')] [string]$CredType,
        [Parameter(Mandatory)] $Value
    )

    Initialize-DiscoveryVault

    switch ($CredType) {
        'AWSKeys' {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value.Password)
            try { $sk = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            $ss = ConvertTo-SecureString "$($Value.UserName)|$sk" -AsPlainText -Force
            Save-DiscoveryCredential -Name $Name -SecureSecret $ss `
                -Description "AWS IAM ($($Value.UserName))" -Force | Out-Null
        }
        'AzureSP' {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value.Password)
            try { $secret = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            $ss = ConvertTo-SecureString "$($Value.UserName)|$secret" -AsPlainText -Force
            $parts = $Value.UserName -split '\|', 2
            Save-DiscoveryCredential -Name $Name -SecureSecret $ss `
                -Description "Azure SP (Tenant=$($parts[0]), App=$($parts[1]))" -Force | Out-Null
        }
        'BearerToken' {
            $ss = ConvertTo-SecureString "$Value" -AsPlainText -Force
            Save-DiscoveryCredential -Name $Name -SecureSecret $ss `
                -Description 'API token' -Force | Out-Null
        }
        'OCIConfig' {
            $combined = "$($Value.ConfigFile)|$($Value.Profile)|$($Value.TenancyId)"
            $ss = ConvertTo-SecureString $combined -AsPlainText -Force
            Save-DiscoveryCredential -Name $Name -SecureSecret $ss `
                -Description "OCI ($($Value.Profile) @ $($Value.ConfigFile))" -Force | Out-Null
        }
        'PSCredential' {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value.Password)
            try { $pwd = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            $ss = ConvertTo-SecureString "$($Value.UserName)|$pwd" -AsPlainText -Force
            Save-DiscoveryCredential -Name $Name -SecureSecret $ss `
                -Description "$($Value.UserName)" -Force | Out-Null
        }
        'WUGServer' {
            $c = $Value.Credential
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($c.Password)
            try { $pwd = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            $ignoreSSL = [bool]$Value.IgnoreSSL
            $certificatePin = [string]$Value.CertificatePin
            $combined = "$($Value.Server)|$($Value.Port)|$($Value.Protocol)|$($c.UserName)|$pwd|$($ignoreSSL.ToString())|$certificatePin"
            $ss = ConvertTo-SecureString $combined -AsPlainText -Force
            Save-DiscoveryCredential -Name $Name -SecureSecret $ss `
                -Description "WUG $($Value.Protocol)://$($Value.Server):$($Value.Port) ($($c.UserName))" -Force | Out-Null
        }
        'FilePath' {
            $ss = ConvertTo-SecureString "$Value" -AsPlainText -Force
            Save-DiscoveryCredential -Name $Name -SecureSecret $ss `
                -Description "File path: $Value" -Force | Out-Null
        }
    }
    Write-Host "  Saved to vault as '$Name'." -ForegroundColor Green
}

Set-Alias -Name 'Resolve-WUGDiscoveryCredential' -Value 'Resolve-DiscoveryCredential' -Scope Script

function Remove-DiscoveryCredential {
    <#
    .SYNOPSIS
        Deletes a credential from the DPAPI vault.
    .PARAMETER Name
        The credential name to delete.
    .EXAMPLE
        Remove-DiscoveryCredential -Name 'FortiGate-FW1'
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $filePath = Join-Path $script:DiscoveryVaultPath "$Name.cred"
    if (-not (Test-Path $filePath)) {
        Write-Warning "Credential '$Name' not found in vault."
        return
    }

    if ($PSCmdlet.ShouldProcess($Name, 'Delete credential from vault')) {
        Remove-Item -Path $filePath -Force
        Write-VaultAuditLog -Action 'Delete' -CredentialName $Name
        Write-Verbose "Credential '$Name' removed from vault."
    }
}

# endregion

# ============================================================================
# region  WUG Device Discovery (requires WhatsUpGoldPS)
# ============================================================================

function Invoke-WUGDiscovery {
    <#
    .SYNOPSIS
        Runs discovery providers against matching WUG devices.
    .DESCRIPTION
        For each targeted device:
        1. Resolves the WUG REST API credential assigned to the device
        2. Calls the provider's DiscoverScript
        3. Returns a discovery plan (list of items to create/sync)

        The plan can be reviewed before committing with Invoke-WUGDiscoverySync.
    .PARAMETER ProviderName
        Run a specific provider only. If omitted, runs all registered providers.
    .PARAMETER DeviceId
        Limit discovery to specific device IDs.
    .PARAMETER ApiPort
        Override the default API port for the target devices.
    .PARAMETER ApiProtocol
        Override the default protocol. Default: from provider.
    .PARAMETER Options
        Provider-specific settings, passed to the DiscoverScript as $ctx.Options.
    .EXAMPLE
        # Discover all F5 devices
        $plan = Invoke-WUGDiscovery -ProviderName 'F5'
        $plan | Format-Table DeviceName, Name, ItemType, MonitorType

    .EXAMPLE
        # Discover everything
        $plan = Invoke-WUGDiscovery
        $plan | Group-Object ProviderName | Select-Object Name, Count

    .EXAMPLE
        # Skip the Redfish deep walk for a faster, shallower scan
        $plan = Invoke-WUGDiscovery -ProviderName 'Redfish' -Options @{ NoDeepWalk = $true }
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$ProviderName,

        [Parameter()]
        [int[]]$DeviceId,

        [Parameter()]
        [int]$ApiPort,

        [Parameter()]
        [string]$ApiProtocol,

        [Parameter()]
        [hashtable]$Credential,

        [Parameter()]
        [hashtable]$Options
    )

    if (-not (Get-Command -Name 'Get-WUGDevice' -ErrorAction SilentlyContinue)) {
        throw "WhatsUpGoldPS module is not loaded. Run 'Import-Module WhatsUpGoldPS' and 'Connect-WUGServer' first."
    }

    $providers = @()
    if ($ProviderName) {
        $p = Get-DiscoveryProvider -Name $ProviderName
        if ($p) { $providers += $p }
    }
    else {
        $providers = @(Get-DiscoveryProvider)
    }

    if ($providers.Count -eq 0) {
        Write-Warning "No discovery providers registered. Use Register-DiscoveryProvider first."
        return @()
    }

    $allItems = @()

    foreach ($provider in $providers) {
        Write-Verbose "Running discovery for provider '$($provider.Name)'..."

        $matchedDevices = Find-WUGDiscoveryDevices -ProviderName $provider.Name -DeviceId $DeviceId
        if ($matchedDevices.Count -eq 0) {
            Write-Verbose "No devices found for provider '$($provider.Name)'"
            continue
        }

        foreach ($device in $matchedDevices) {
            Write-Verbose "Discovering device $($device.DeviceId) ($($device.DeviceName))..."

            # Build the base URI for the device API
            $proto = if ($ApiProtocol) { $ApiProtocol } else { $provider.DefaultProtocol }
            $port = if ($ApiPort) { $ApiPort } else { $provider.DefaultPort }
            $baseUri = "${proto}://$($device.DeviceIP):${port}"
            $certificatePin = $null
            if ($proto -ieq 'https') {
                if ($Options -and $Options.PinnedCertificateSha256) {
                    $certificatePin = [string]$Options.PinnedCertificateSha256
                    Save-WUGCertificatePin -HostName ([string]$device.DeviceIP) -Port $port -Sha256 $certificatePin -Provider $provider.Name -Force | Out-Null
                }
                elseif (-not $provider.IgnoreCertErrors) {
                        $pinTrustOnFirstUse = [bool]($Options -and $Options.TrustCertificateOnFirstUse)
                    $certificatePin = Resolve-WUGCertificatePin -HostName ([string]$device.DeviceIP) -Port $port -Provider $provider.Name `
                            -TrustOnFirstUse:$pinTrustOnFirstUse -NonInteractive:$(-not [Environment]::UserInteractive)
                }
            }

            # Get existing monitors assigned to this device for skip logic
            $existingMonitors = @()
            try {
                $existingMonitors = @(Get-WUGActiveMonitor -DeviceId $device.DeviceId)
            }
            catch {
                Write-Verbose "Could not fetch existing monitors for device $($device.DeviceId): $_"
            }

            # Build context for the provider script
            $ctx = @{
                DeviceId         = $device.DeviceId
                DeviceName       = $device.DeviceName
                DeviceIP         = $device.DeviceIP
                BaseUri          = $baseUri
                Port             = $port
                Protocol         = $proto
                ProviderName     = $provider.Name
                AttributeValue   = $device.AttributeValue
                Credential       = $Credential
                ExistingMonitors = $existingMonitors
                IgnoreCertErrors = $provider.IgnoreCertErrors
                PinnedCertificateSha256 = $certificatePin
                Options          = $Options
            }

            try {
                $items = & $provider.DiscoverScript $ctx
                if ($items) {
                    foreach ($item in @($items)) {
                        # Stamp device/provider info
                        $item | Add-Member -NotePropertyName 'DeviceId' -NotePropertyValue $device.DeviceId -Force
                        $item | Add-Member -NotePropertyName 'DeviceName' -NotePropertyValue $device.DeviceName -Force
                        $item | Add-Member -NotePropertyName 'DeviceIP' -NotePropertyValue $device.DeviceIP -Force
                        $item | Add-Member -NotePropertyName 'ProviderName' -NotePropertyValue $provider.Name -Force
                        $allItems += $item
                    }
                }
                Write-Verbose "Provider '$($provider.Name)' found $(@($items).Count) items on device $($device.DeviceName)"
            }
            catch {
                Write-Warning "Discovery failed for '$($provider.Name)' on device $($device.DeviceName) ($($device.DeviceIP)): $_"
            }
        }
    }

    Write-Verbose "Total discovered items: $($allItems.Count)"
    return $allItems
}

# endregion

# ============================================================================
# region  WUG Discovery Sync (requires WhatsUpGoldPS)
# ============================================================================

function Set-WUGDiscoveryOSRoleIfUnset {
    <#
    .SYNOPSIS
        Sets a discovered OS role only when WUG has no OS classification.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][int]$DeviceId,
        [Parameter(Mandatory = $true)][string]$OSName
    )
    foreach ($dependency in 'Get-WUGAPIResponse', 'Set-WUGDeviceRole') {
        if (-not (Get-Command $dependency -ErrorAction SilentlyContinue)) {
            . (Join-Path $PSScriptRoot "..\..\functions\$dependency.ps1")
        }
    }
    $r = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$DeviceId/roles/-?kind=os" -Method GET -ErrorAction Stop
    if (-not $r -or -not $r.PSObject.Properties['data']) { throw "OS role lookup returned no data for device $DeviceId." }
    $role = @($r.data | Where-Object kind -eq 'os') | Select-Object -First 1
    if ($role -and $role.name -and $role.name -ne 'Not set') { return }
    if ($PSCmdlet.ShouldProcess("Device $DeviceId", "Set OS role '$OSName'")) {
        $result = Set-WUGDeviceRole -SetDeviceRoleKind -DeviceId ([string]$DeviceId) -RoleKind os -RoleValue $OSName -Confirm:$false -ErrorAction Stop
        if (-not $result -or -not $result.success) { throw "WUG did not confirm OS role '$OSName' for device $DeviceId." }
    }
}

function Sync-WUGDiscoveryDeviceAttributes {
    <#
    .SYNOPSIS
        Writes changed inventory attributes only, preserving last-known values when data is missing.
    .DESCRIPTION
        Reads existing attributes once per device. Null and blank values are omitted;
        zero and false are valid inventory values. No attributes are deleted.
        A failed read prevents writes rather than being treated as an empty inventory.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][int]$DeviceId,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Attributes
    )

    foreach ($dependency in 'Get-WUGDeviceAttribute', 'Set-WUGDeviceAttribute', 'Get-WUGAPIResponse') {
        if (-not (Get-Command -Name $dependency -ErrorAction SilentlyContinue)) {
            . (Join-Path $PSScriptRoot "..\..\functions\$dependency.ps1")
        }
    }

    $result = [ordered]@{ Updated = 0; Unchanged = 0; Failed = 0 }
    $values = [ordered]@{}
    foreach ($entry in $Attributes.GetEnumerator()) {
        if ($null -ne $entry.Value -and -not [string]::IsNullOrWhiteSpace([string]$entry.Value)) {
            $values[$entry.Key] = [string]$entry.Value
        }
    }
    if (@($values.GetEnumerator()).Count -eq 0) { return [PSCustomObject]$result }

    $existing = @{}
    try {
        foreach ($attribute in @(Get-WUGDeviceAttribute -DeviceId $DeviceId -Limit 250 -ErrorAction Stop)) {
            if ($attribute) { $existing[[string]$attribute.name] = [string]$attribute.value }
        }
    }
    catch {
        Write-Warning "Could not read attributes on device ${DeviceId}; no inventory values were written: $_"
        $result.Failed = @($values.GetEnumerator()).Count
        return [PSCustomObject]$result
    }

    foreach ($entry in $values.GetEnumerator()) {
        $name = $entry.Key
        if ($existing.ContainsKey($name) -and $existing[$name] -ceq $values[$name]) {
            $result.Unchanged++
            continue
        }
        if (-not $PSCmdlet.ShouldProcess("Device ${DeviceId}: $name=$($values[$name])", 'Set device attribute')) { continue }
        try {
            $written = Set-WUGDeviceAttribute -DeviceId $DeviceId -Name $name -Value $values[$name] -Confirm:$false -ErrorAction Stop -WarningAction Stop
            if (-not $written) { throw 'The attribute setter returned no confirmation.' }
            $result.Updated++
        }
        catch {
            Write-Warning "Failed to set attribute '$name' on device ${DeviceId}: $_"
            $result.Failed++
        }
    }
    return [PSCustomObject]$result
}

function Sync-WUGDiscoveryMonitorAssignments {
    <#
    .SYNOPSIS
        Assigns only missing library monitors after reading all assignment pages.
    .DESCRIPTION
        A failed or incomplete lookup prevents assignment. Existing assignments,
        including their polling settings, are left untouched.
    .PARAMETER VerifyOnly
        Read existing assignments and report missing IDs without assigning them.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][int]$DeviceId,
        [Parameter(Mandatory = $true)][ValidateSet('active', 'performance')][string]$Type,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][int[]]$MonitorId,
        [ValidateRange(60, 86400)][int]$PollingIntervalSeconds,
        [ValidateRange(1, 1440)][int]$PerfPollingIntervalMinutes,
        [switch]$VerifyOnly
    )

    foreach ($dependency in 'Get-WUGAPIResponse', 'Add-WUGActiveMonitorToDevice', 'Add-WUGPerformanceMonitorToDevice') {
        if (-not (Get-Command -Name $dependency -ErrorAction SilentlyContinue)) {
            . (Join-Path $PSScriptRoot "..\..\functions\$dependency.ps1")
        }
    }
    $result = [ordered]@{ Assigned = 0; Skipped = 0; Failed = 0 }
    $ids = @($MonitorId | Select-Object -Unique)
    if ($ids.Count -eq 0) { return [PSCustomObject]$result }

    $assigned = @{}
    $seenPages = @{}
    $pageId = $null
    try {
        do {
            $uri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$DeviceId/monitors/-?type=$Type&view=basic&limit=250"
            if ($pageId) { $uri += "&pageId=$([uri]::EscapeDataString($pageId))" }
            $response = Get-WUGAPIResponse -Uri $uri -Method GET -ErrorAction Stop
            if (-not $response -or -not $response.PSObject.Properties['data']) { throw 'Assignment lookup returned no data property.' }
            foreach ($monitor in @($response.data)) {
                if ($monitor -and $monitor.monitorTypeId) { $assigned[[string]$monitor.monitorTypeId] = $true }
            }
            $pageId = if ($response.paging) { $response.paging.nextPageId } else { $null }
            if ($pageId) {
                if ($seenPages.ContainsKey($pageId)) { throw "Repeated assignment page '$pageId'." }
                $seenPages[$pageId] = $true
            }
        } while ($pageId)
    }
    catch {
        Write-Warning "Could not read $Type assignments on device ${DeviceId}; no monitors were assigned: $_"
        $result.Failed = $ids.Count
        return [PSCustomObject]$result
    }

    foreach ($id in $ids) {
        if ($assigned.ContainsKey([string]$id)) { $result.Skipped++; continue }
        if ($VerifyOnly) { $result.Failed++; continue }
        if (-not $PSCmdlet.ShouldProcess("Device $DeviceId", "Assign $Type monitor $id")) { continue }
        try {
            $splat = @{ DeviceId = $DeviceId; MonitorId = $id; Confirm = $false; ErrorAction = 'Stop'; WarningAction = 'Stop' }
            if ($Type -eq 'active') {
                if ($PSBoundParameters.ContainsKey('PollingIntervalSeconds')) { $splat.PollingIntervalSeconds = $PollingIntervalSeconds }
                $confirmation = Add-WUGActiveMonitorToDevice @splat
            }
            else {
                if ($PSBoundParameters.ContainsKey('PerfPollingIntervalMinutes')) { $splat.PollingIntervalMinutes = $PerfPollingIntervalMinutes }
                $confirmation = Add-WUGPerformanceMonitorToDevice @splat
            }
            if (-not $confirmation) { throw 'The assignment setter returned no confirmation.' }
            $result.Assigned++
        }
        catch {
            Write-Warning "Failed to assign $Type monitor $id to device ${DeviceId}: $_"
            $result.Failed++
        }
    }
    return [PSCustomObject]$result
}

function Assert-WUGDiscoveryPushAllowed {
    param([Parameter(Mandatory = $true)][PSCustomObject]$Item)

    $attributes = $Item.Attributes
    if ($Item.ProviderName -eq 'LoadMaster' -or
        ($attributes -is [System.Collections.IDictionary] -and $attributes.Contains('LoadMaster.ApiHost')) -or
        ($attributes -and $attributes.PSObject.Properties['LoadMaster.ApiHost'])) {
        throw 'LoadMaster WUG push is unavailable until monitor credentials, device identity, and health-state handling are verified. WUG was not changed.'
    }
    if ($Item.ProviderName -eq 'Proxmox' -or
        ($attributes -is [System.Collections.IDictionary] -and $attributes.Contains('Proxmox.ApiHost')) -or
        ($attributes -and $attributes.PSObject.Properties['Proxmox.ApiHost'])) {
        throw 'Proxmox WUG push is disabled until safe credentials and device matching are verified. WUG was not changed.'
    }
    if ($Item.ProviderName -eq 'Azure' -or
        ($attributes -is [System.Collections.IDictionary] -and $attributes.Contains('Azure Subscription ID')) -or
        ($attributes -and $attributes.PSObject.Properties['Azure Subscription ID'])) {
        throw 'Azure WUG push is disabled until safe provisioning and poller behavior are verified. WUG was not changed.'
    }
}

function Invoke-WUGDiscoverySync {
    <#
    .SYNOPSIS
        Syncs discovered items into WUG monitors (creates new, skips existing).
    .DESCRIPTION
        Takes the output of Invoke-WUGDiscovery and for each item:

        1. Checks if a monitor with the same name already exists
        2. Creates it if missing (Active or Performance monitor)
        3. Assigns it to the target device
        4. Writes only changed, nonempty device attributes if the item includes any

        This is idempotent   running it multiple times only creates what's
        missing. Monitors whose discovered items have disappeared are NOT
        automatically deleted (safety). Use -RemoveOrphans to enable that.

    .PARAMETER Plan
        Discovered items from Invoke-WUGDiscovery.
    .PARAMETER PollingIntervalSeconds
        Polling interval for Active Monitor assignments. Default: 300 (5 min).
    .PARAMETER PerfPollingIntervalMinutes
        Polling interval for Performance Monitors. Default: 5.
    .PARAMETER RemoveOrphans
        If set, removes monitors that were previously created by discovery
        but whose items no longer appear. CAUTION: destructive.
    .PARAMETER MonitorNamePrefix
        Prefix added by the provider. Used in orphan detection lookups.
    .PARAMETER UpdateAttributes
        Whether to update device attributes from discovered items. Default: $true.
    .PARAMETER LibraryOnly
        Create missing monitor library entries without assigning them to devices.
    .PARAMETER AssignmentsOnly
        Assign existing library entries without creating missing monitors.
    .PARAMETER StrictLibrary
        Reject incomplete library responses and duplicate monitor names.
    .EXAMPLE
        $plan = Invoke-WUGDiscovery -ProviderName 'F5'
        $plan | Format-Table DeviceName, Name, ItemType, MonitorType
        Invoke-WUGDiscoverySync -Plan $plan

    .EXAMPLE
        # Full auto: discover and sync in one pipeline
        Invoke-WUGDiscovery -ProviderName 'Fortinet' | Invoke-WUGDiscoverySync
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [PSCustomObject[]]$Plan,

        [Parameter()]
        [ValidateRange(60, 86400)]
        [int]$PollingIntervalSeconds,

        [Parameter()]
        [ValidateRange(1, 1440)]
        [int]$PerfPollingIntervalMinutes,

        [Parameter()]
        [switch]$RemoveOrphans,

        [Parameter()]
        [string]$MonitorNamePrefix,

        [Parameter()]
        [bool]$UpdateAttributes = $true,

        [switch]$LibraryOnly,

        [switch]$AssignmentsOnly,

        [switch]$StrictLibrary
    )

    begin {
        if ($LibraryOnly -and $AssignmentsOnly) { throw 'LibraryOnly and AssignmentsOnly cannot be combined.' }
        if (-not (Get-Command -Name 'Add-WUGActiveMonitor' -ErrorAction SilentlyContinue)) {
            throw "WhatsUpGoldPS module is not loaded."
        }
        if (-not (Get-Command -Name 'Get-WUGAPIResponse' -ErrorAction SilentlyContinue)) {
            $apiResponsePath = Join-Path $PSScriptRoot '..\..\functions\Get-WUGAPIResponse.ps1'
            if (Test-Path $apiResponsePath) { . $apiResponsePath }
        }
        if (-not (Get-Command -Name 'Get-WUGAPIResponse' -ErrorAction SilentlyContinue)) {
            throw "Get-WUGAPIResponse is not available."
        }

        $stats = @{
            ActiveCreated  = 0
            PerfCreated    = 0
            Skipped        = 0
            Assigned       = 0
            AttrsUpdated   = 0
            AttrsUnchanged = 0
            AttrsFailed    = 0
            Failed         = 0
        }
        $assignments = @{ active = @{}; performance = @{} }
        $attributesByDevice = @{}
        $items = [System.Collections.ArrayList]@()
    }

    process {
        foreach ($item in $Plan) {
            Assert-WUGDiscoveryPushAllowed -Item $item
            if ($item.MonitorParams -and $item.MonitorParams.RestApiCustomHeader -like '*%Credential.Password%*') {
                throw "Monitor '$($item.Name)' relies on unverified credential substitution in a REST custom header; it cannot be synchronized safely."
            }
            [void]$items.Add($item)
        }
    }

    end {
        Write-Verbose "Fetching existing WUG active monitors for duplicate check..."
        $existingActiveNames = Get-WUGMonitorLibraryMap -Type active -RejectDuplicateNames:$StrictLibrary
        $existingPerfNames = Get-WUGMonitorLibraryMap -Type performance -RejectDuplicateNames:$StrictLibrary

        $total = $items.Count
        $current = 0

        $orderedItems = if ($LibraryOnly) {
            @($items | Where-Object { $_.ItemType -eq 'ActiveMonitor' }) +
                @($items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' })
        } else { @($items) }
        foreach ($item in $orderedItems) {
            $current++
            $pct = [Math]::Round(($current / $total) * 100)
            Write-Progress -Activity 'WUG Discovery Sync' `
                -Status "Processing $current of $total - $($item.Name)" `
                -PercentComplete $pct

            $monName = $item.Name

            # --- Create Active Monitor ---
            if ($item.ItemType -eq 'ActiveMonitor') {
                $monId = $null
                if ($existingActiveNames.ContainsKey($monName)) {
                    $monId = $existingActiveNames[$monName]
                    Write-Verbose "Active monitor '$monName' already exists (ID: $monId)"
                    $stats.Skipped++
                }
                else {
                    if ($item.MonitorParams.Count -eq 0) {
                        Write-Verbose "Skipping creation for '$monName'   no params (built-in monitor expected in library)"
                        $stats.Skipped++
                    }
                    elseif ($AssignmentsOnly) {
                        Write-Warning "Active monitor '$monName' is missing from the library; skipping assignment."
                        $stats.Failed++
                    }
                    elseif ($PSCmdlet.ShouldProcess($monName, "Create $($item.MonitorType) Active Monitor")) {
                        try {
                            $addParams = @{
                                Type = $item.MonitorType
                                Name = $monName
                            }
                            # Copy monitor params, filtering out non-cmdlet keys
                            foreach ($key in $item.MonitorParams.Keys) {
                                if ($key -ne 'Description') {
                                    $addParams[$key] = $item.MonitorParams[$key]
                                }
                            }

                            $result = Add-WUGActiveMonitor @addParams -Confirm:$false -ErrorAction Stop -WarningAction Stop

                            if ($result) {
                                # Add-WUGActiveMonitor returns the bare new monitor ID.
                                $monId = if ($result -is [ValueType] -or $result -is [string]) { $result }
                                    elseif ($result.PSObject.Properties['resourceId']) { $result.resourceId }
                                    else { $result.id }
                                $existingActiveNames[$monName] = $monId
                            }
                            if (-not $monId) {
                                $monId = (Get-WUGMonitorLibraryMap -Type active)[$monName]
                                if ($monId) { $existingActiveNames[$monName] = $monId }
                            }
                            if (-not $monId) { throw 'Monitor creation returned no library ID.' }
                            $stats.ActiveCreated++
                            Write-Verbose "Created active monitor '$monName' ($($item.MonitorType))"
                        }
                        catch {
                            Write-Warning "Failed to create active monitor '$monName': $_"
                            $stats.Failed++
                        }
                    }
                }

                if (-not $LibraryOnly -and $monId -and $item.DeviceId) {
                    $devKey = [string]$item.DeviceId
                    if (-not $assignments.active.ContainsKey($devKey)) { $assignments.active[$devKey] = @() }
                    $assignments.active[$devKey] += [int]$monId
                }
            }

            # --- Create Performance Monitor ---
            if ($item.ItemType -eq 'PerformanceMonitor') {
                if (-not $LibraryOnly -and (-not $item.DeviceId -or $item.DeviceId -eq 0)) {
                    Write-Verbose "Skipping perf monitor '$monName'   no valid DeviceId"
                    $stats.Skipped++
                    continue
                }
                $perfName = if ($item.MonitorParams.ContainsKey('Name')) { $item.MonitorParams['Name'] } else { $monName }
                $monId = $null
                if ($existingPerfNames.ContainsKey($perfName)) {
                    $monId = $existingPerfNames[$perfName]
                    $stats.Skipped++
                }
                elseif ($AssignmentsOnly) {
                    Write-Warning "Performance monitor '$perfName' is missing from the library; skipping assignment."
                    $stats.Failed++
                }
                elseif ($PSCmdlet.ShouldProcess($perfName, "Create $($item.MonitorType) Performance Monitor in library")) {
                    try {
                        $perfParams = @{
                            Type     = $item.MonitorType
                            Name     = $perfName
                        }
                        foreach ($key in $item.MonitorParams.Keys) {
                            if ($key -notin @('Name', 'Description', 'DeviceId', 'PollingIntervalMinutes')) {
                                $perfParams[$key] = $item.MonitorParams[$key]
                            }
                        }
                        $result = Add-WUGPerformanceMonitor @perfParams -Confirm:$false -ErrorAction Stop -WarningAction Stop
                        if (-not $result -or -not $result.Success -or -not $result.MonitorId) {
                            throw 'Performance monitor creation returned no successful library ID.'
                        }
                        $monId = $result.MonitorId
                        $existingPerfNames[$perfName] = $monId
                        $stats.PerfCreated++
                        Write-Verbose "Created performance monitor '$perfName' in library (ID: $monId)"
                    }
                    catch {
                        Write-Warning "Failed to create performance monitor '$perfName': $_"
                        $stats.Failed++
                    }
                }
                if (-not $LibraryOnly -and $monId) {
                    $devKey = [string]$item.DeviceId
                    if (-not $assignments.performance.ContainsKey($devKey)) { $assignments.performance[$devKey] = @() }
                    $assignments.performance[$devKey] += [int]$monId
                }
            }

            # --- Update Device Attributes ---
            if (-not $LibraryOnly -and $UpdateAttributes -and $item.DeviceId -and $item.DeviceId -ne 0 -and $item.Attributes -and @($item.Attributes.GetEnumerator()).Count -gt 0) {
                $devKey = [string]$item.DeviceId
                if (-not $attributesByDevice.ContainsKey($devKey)) { $attributesByDevice[$devKey] = [ordered]@{} }
                foreach ($attribute in $item.Attributes.GetEnumerator()) {
                    $attributesByDevice[$devKey][$attribute.Key] = $attribute.Value
                }
            }
        }

        foreach ($type in 'active', 'performance') {
            foreach ($devKey in $assignments[$type].Keys) {
                $splat = @{ DeviceId = [int]$devKey; Type = $type; MonitorId = $assignments[$type][$devKey] }
                foreach ($interval in 'PollingIntervalSeconds', 'PerfPollingIntervalMinutes') {
                    if ($PSBoundParameters.ContainsKey($interval)) { $splat[$interval] = $PSBoundParameters[$interval] }
                }
                $sync = Sync-WUGDiscoveryMonitorAssignments @splat
                $stats.Assigned += $sync.Assigned
                $stats.Skipped += $sync.Skipped
                $stats.Failed += $sync.Failed
            }
        }
        foreach ($devKey in $attributesByDevice.Keys) {
            $sync = Sync-WUGDiscoveryDeviceAttributes -DeviceId ([int]$devKey) -Attributes $attributesByDevice[$devKey]
            $stats.AttrsUpdated += $sync.Updated
            $stats.AttrsUnchanged += $sync.Unchanged
            $stats.AttrsFailed += $sync.Failed
            $stats.Failed += $sync.Failed
        }

        Write-Progress -Activity 'WUG Discovery Sync' -Completed

        [PSCustomObject]@{
            ActiveCreated = $stats.ActiveCreated
            PerfCreated   = $stats.PerfCreated
            Skipped       = $stats.Skipped
            Assigned      = $stats.Assigned
            AttrsUpdated  = $stats.AttrsUpdated
            AttrsUnchanged = $stats.AttrsUnchanged
            AttrsFailed   = $stats.AttrsFailed
            Failed        = $stats.Failed
            Total         = $total
        }
    }
}

# endregion

# ============================================================================
# region  WUG Credential Setup (requires WhatsUpGoldPS)
# ============================================================================

function New-WUGDiscoveryCredential {
    <#
    .SYNOPSIS
        Creates a WUG REST API credential and assigns it to a device
        for use by discovery-provisioned monitors.
    .DESCRIPTION
        Wraps Add-WUGCredential + Set-WUGDeviceCredential to ensure the
        device has a REST API credential that WUG monitors can use to
        poll the device's API. Also sets the DiscoveryHelper attribute
        on the device so Invoke-WUGDiscovery can find it.

        For F5 BIG-IP:   Basic auth (username/password via iControl REST)
        For FortiGate:    Bearer token (API token via FortiOS REST API)
    .PARAMETER DeviceId
        WUG device ID to configure.
    .PARAMETER ProviderName
        Discovery provider name (e.g., 'F5', 'Fortinet').
    .PARAMETER CredentialName
        Name for the WUG credential. Auto-generated if omitted.
    .PARAMETER Username
        REST API username (for basic auth providers like F5).
    .PARAMETER Password
        REST API password (for basic auth providers).
    .PARAMETER ApiToken
        API bearer token (for token-based providers like Fortinet).
    .PARAMETER TokenUrl
        OAuth2 token URL (for F5 BIG-IP token auth).
    .PARAMETER IgnoreCertErrors
        Whether the credential should ignore SSL cert errors. Default: $true.
    .PARAMETER LibraryOnly
        Create or reuse the named credential without assigning it to a device.
    .EXAMPLE
        # F5 BIG-IP   basic auth
        New-WUGDiscoveryCredential -DeviceId 42 -ProviderName 'F5' `
            -Username 'admin' -Password 'pass' -IgnoreCertErrors

    .EXAMPLE
        # FortiGate   API token
        New-WUGDiscoveryCredential -DeviceId 55 -ProviderName 'Fortinet' `
            -ApiToken 'your-api-token-here'
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [int]$DeviceId,

        [Parameter(Mandatory = $true)]
        [string]$ProviderName,

        [Parameter()]
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '')]
        [string]$CredentialName,

        [Parameter()]
        [string]$Username,

        [Parameter()]
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '')]
        [string]$Password,

        [Parameter()]
        [string]$ApiToken,

        [Parameter()]
        [string]$TokenUrl,

        [Parameter()]
        [bool]$IgnoreCertErrors = $true,

        [switch]$LibraryOnly
    )

    if ($LibraryOnly -and -not $CredentialName) { throw 'CredentialName is required with LibraryOnly.' }
    if (-not $LibraryOnly -and $DeviceId -le 0) { throw 'A valid DeviceId is required.' }
    $provider = Get-DiscoveryProvider -Name $ProviderName
    if (-not $provider) {
        Write-Error "Provider '$ProviderName' is not registered. Register it first."
        return
    }

    # Generate credential name
    if (-not $CredentialName) {
        $dev = Get-WUGDevice -DeviceId $DeviceId
        $devName = if ($dev.displayName) { $dev.displayName } else { "Device-$DeviceId" }
        $CredentialName = "$ProviderName API - $devName"
    }

    # Build credential params
    $credParams = @{
        Name = $CredentialName
        Type = 'restapi'
    }

    if ($ApiToken) {
        # Store the token as the REST credential password; PowerShell monitors
        # can retrieve it from the device context at poll time.
        $credParams['RestApiUsername']  = 'api-token'
        $credParams['RestApiPassword']  = $ApiToken
        $credParams['RestApiAuthType']  = '0'  # Basic auth
    }
    elseif ($Username -and $Password) {
        # Basic auth (F5 iControl style)
        $credParams['RestApiUsername']  = $Username
        $credParams['RestApiPassword']  = $Password
        $credParams['RestApiAuthType']  = '0'
        if ($TokenUrl) {
            # If token URL provided, use OAuth2 password grant
            $credParams['RestApiAuthType']     = '1'
            $credParams['RestApiGrantType']    = '1'  # Password grant
            $credParams['RestApiTokenUrl']     = $TokenUrl
            $credParams['RestApiPwdGrantUserName'] = $Username
            $credParams['RestApiPwdGrantPassword'] = $Password
        }
    }
    else {
        Write-Error "Provide either -ApiToken (token auth) or -Username and -Password (basic auth)."
        return
    }

    $matches = @(Get-WUGCredential -Type restapi -SearchValue $CredentialName -View basic -ErrorAction Stop |
        Where-Object { $_.name -eq $CredentialName })
    if ($matches.Count -gt 1) { throw "More than one WUG credential is named '$CredentialName'." }
    $credId = if ($matches.Count -eq 1) { $matches[0].id } else { $null }
    if (-not $credId -and $PSCmdlet.ShouldProcess($CredentialName, 'Create REST API credential')) {
        $credResult = Add-WUGCredential @credParams -Confirm:$false -ErrorAction Stop
        if ($credResult.PSObject.Properties['resourceId']) { $credId = $credResult.resourceId }
        elseif ($credResult.PSObject.Properties['id']) { $credId = $credResult.id }
        elseif ($credResult.idMap) { $credId = ($credResult.idMap | Select-Object -First 1).resultId }
        elseif ($credResult.data -and $credResult.data.idMap) { $credId = ($credResult.data.idMap | Select-Object -First 1).resultId }
        if (-not $credId) {
            $matches = @(Get-WUGCredential -Type restapi -SearchValue $CredentialName -View basic -ErrorAction Stop |
                Where-Object { $_.name -eq $CredentialName })
            if ($matches.Count -eq 1) { $credId = $matches[0].id }
        }
        if (-not $credId) { throw "WUG did not return an ID for credential '$CredentialName'." }
    }

    if (-not $credId) { return }
    if ($LibraryOnly) {
        return [PSCustomObject]@{ CredentialId = $credId; CredentialName = $CredentialName }
    }
    $assignedCredentials = @(Get-WUGDeviceCredential -DeviceId $DeviceId -Type restapi -ErrorAction Stop)
    if (-not @($assignedCredentials | Where-Object { $_.id -eq $credId }).Count -and
        $PSCmdlet.ShouldProcess("Device $DeviceId", "Assign credential $credId")) {
        Set-WUGDeviceCredential -DeviceId $DeviceId -CredentialId $credId -Assign -Confirm:$false -ErrorAction Stop -WarningAction Stop | Out-Null
        $assignedCredentials = @(Get-WUGDeviceCredential -DeviceId $DeviceId -Type restapi -ErrorAction Stop)
        if (-not @($assignedCredentials | Where-Object { $_.id -eq $credId }).Count) {
            throw "Credential $credId was not assigned to device $DeviceId."
        }
    }

    # Set discovery attribute on device
    $matchAttr = $provider.MatchAttribute
    if ($PSCmdlet.ShouldProcess("Device $DeviceId", "Set attribute $matchAttr=true")) {
        $attributeResult = Set-WUGDeviceAttribute -DeviceId $DeviceId -Name $matchAttr -Value 'true' -Confirm:$false -ErrorAction Stop -WarningAction Stop
        if (-not $attributeResult) { throw "Attribute '$matchAttr' was not confirmed on device $DeviceId." }
    }

    [PSCustomObject]@{
        CredentialId   = $credId
        CredentialName = $CredentialName
        DeviceId       = $DeviceId
        ProviderName   = $ProviderName
        MatchAttribute = $matchAttr
    }
}

# endregion

# ============================================================================
# region  Start-WUGDiscovery   Full End-to-End Orchestrator
# ============================================================================

function Assert-WUGDiscoveryRestMonitor {
    param(
        [Parameter(Mandatory = $true)][PSCustomObject]$Item,
        [Parameter(Mandatory = $true)][PSCustomObject]$Monitor
    )

    if ($Item.MonitorType -ne 'RestApi' -or $Item.MonitorParams -isnot [hashtable]) {
        throw "Monitor '$($Item.Name)' does not have a supported REST monitor plan."
    }
    if ($Item.ItemType -eq 'ActiveMonitor') {
        $baseType = 'active'
        $classId = 'f0610672-d515-4268-bd21-ac5ebb1476ff'
        $fields = @{
            RestApiUrl = 'MonRestApi:RestUrl'; RestApiMethod = 'MonRestApi:HttpMethod'
            RestApiTimeoutMs = 'MonRestApi:HttpTimeoutMs'; RestApiIgnoreCertErrors = 'MonRestApi:IgnoreCertErrors'
            RestApiUseAnonymous = 'MonRestApi:UseAnonymousAccess'; RestApiCustomHeader = 'MonRestApi:CustomHeader'
            RestApiDownIfResponseCodeIsIn = 'MonRestApi:DownIfResponseCodeIsIn'; RestApiComparisonList = 'MonRestApi:ComparisonList'
        }
        $defaults = @{
            RestApiMethod = 'GET'; RestApiTimeoutMs = '10000'; RestApiIgnoreCertErrors = '0'
            RestApiUseAnonymous = '0'; RestApiCustomHeader = ''; RestApiDownIfResponseCodeIsIn = '[]'; RestApiComparisonList = '[]'
        }
        $aliases = @{ RestApiMethod = 'RestApiHttpMethod'; RestApiTimeoutMs = 'RestApiHttpTimeoutMs'; RestApiUseAnonymous = 'RestApiUseAnonymousAccess' }
        $required = @('RestApiUrl')
    }
    elseif ($Item.ItemType -eq 'PerformanceMonitor') {
        $baseType = 'performance'
        $classId = '987bb6a4-70f4-4f46-97c6-1c9dd1766437'
        $fields = @{
            RestApiUrl = 'RdcRestApi:RestUrl'; RestApiJsonPath = 'RdcRestApi:JsonPath'
            RestApiHttpMethod = 'RdcRestApi:HttpMethod'; RestApiHttpTimeoutMs = 'RdcRestApi:HttpTimeoutMs'
            RestApiIgnoreCertErrors = 'RdcRestApi:IgnoreCertErrors'; RestApiUseAnonymousAccess = 'RdcRestApi:UseAnonymousAccess'
            RestApiCustomHeader = 'RdcRestApi:CustomHeader'
        }
        $defaults = @{
            RestApiHttpMethod = 'GET'; RestApiHttpTimeoutMs = '10000'; RestApiIgnoreCertErrors = '0'
            RestApiUseAnonymousAccess = '1'; RestApiCustomHeader = ''
        }
        $aliases = @{}
        $required = @('RestApiUrl', 'RestApiJsonPath')
    }
    else { throw "Monitor '$($Item.Name)' has an unsupported monitor category." }

    if ($Monitor.monitorTypeInfo.baseType -ne $baseType -or $Monitor.monitorTypeInfo.classId -ne $classId) {
        throw "Monitor '$($Item.Name)' has a different REST monitor class or category."
    }
    foreach ($key in $required) {
        if (-not $Item.MonitorParams.ContainsKey($key) -or [string]::IsNullOrWhiteSpace([string]$Item.MonitorParams[$key])) {
            throw "Monitor '$($Item.Name)' is missing required parameter '$key'."
        }
    }
    $expected = @{}
    foreach ($key in $fields.Keys) {
        $alias = $aliases[$key]
        if ($alias -and $Item.MonitorParams.ContainsKey($key) -and $Item.MonitorParams.ContainsKey($alias)) {
            throw "Monitor '$($Item.Name)' specifies both '$key' and its alias."
        }
        $value = if ($Item.MonitorParams.ContainsKey($key)) { $Item.MonitorParams[$key] }
            elseif ($alias -and $Item.MonitorParams.ContainsKey($alias)) { $Item.MonitorParams[$alias] }
            else { $defaults[$key] }
        $expected[$fields[$key]] = [string]$value
    }
    if ($baseType -eq 'active') { $expected['Cred:Type'] = '8192' }
    foreach ($name in $expected.Keys) {
        $bags = @($Monitor.propertyBags | Where-Object { $_.name -ceq $name })
        if ($bags.Count -ne 1 -or $null -eq $bags[0].value -or [string]$bags[0].value -cne $expected[$name]) {
            throw "Monitor '$($Item.Name)' has a missing or different $name property."
        }
    }
}

function Assert-WUGDiscoveryPowerShellMonitor {
    param(
        [Parameter(Mandatory = $true)][PSCustomObject]$Item,
        [Parameter(Mandatory = $true)][PSCustomObject]$Monitor,
        [switch]$VerifyClass
    )

    if ($Item.MonitorType -ne 'PowerShell' -or $Item.MonitorParams -isnot [hashtable]) {
        throw "Monitor '$($Item.Name)' does not have a supported PowerShell monitor plan."
    }
    if ($Item.ItemType -eq 'ActiveMonitor') {
        $baseType = 'active'
        $classId = 'e4378c13-ba30-43bf-a3aa-8e25d5c8dd87'
        $fields = @{ PowerShellScriptText = 'PowerShell:ScriptText'; PowerShellScriptTimeout = 'PowerShell:ScriptTimeout'; PowerShellScriptImpersonateFlag = 'PowerShell:ScriptImpersonateFlag' }
        $scriptTypeBag = 'PowerShell:ScriptType'
        $scriptKey = 'PowerShellScriptText'
    }
    elseif ($Item.ItemType -eq 'PerformanceMonitor') {
        $baseType = 'performance'
        $classId = '8ea99cce-805f-4dc6-88a6-e83cd59b2353'
        $fields = @{ ScriptText = 'Script:ScriptText'; ScriptTimeout = 'Script:ScriptTimeout'; ScriptImpersonateFlag = 'Script:ScriptImpersonateFlag' }
        $scriptTypeBag = 'Script:ScriptType'
        $scriptKey = 'ScriptText'
    }
    else { throw "Monitor '$($Item.Name)' has an unsupported monitor category." }
    if ($VerifyClass -and ($Monitor.monitorTypeInfo.baseType -ne $baseType -or $Monitor.monitorTypeInfo.classId -ne $classId)) {
        throw "Monitor '$($Item.Name)' has a different PowerShell monitor class or category."
    }
    if (-not $Item.MonitorParams.ContainsKey($scriptKey) -or [string]::IsNullOrWhiteSpace([string]$Item.MonitorParams[$scriptKey])) {
        throw "Monitor '$($Item.Name)' is missing required parameter '$scriptKey'."
    }
    foreach ($key in $fields.Keys) {
        if (-not $Item.MonitorParams.ContainsKey($key)) { continue }
        $bags = @($Monitor.propertyBags | Where-Object { $_.name -ceq $fields[$key] })
        if ($bags.Count -ne 1 -or $null -eq $bags[0].value -or [string]$bags[0].value -cne [string]$Item.MonitorParams[$key]) {
            throw "Monitor '$($Item.Name)' has a missing or different $($fields[$key]) property."
        }
    }
    $bags = @($Monitor.propertyBags | Where-Object { $_.name -ceq $scriptTypeBag })
    if ($bags.Count -ne 1 -or [string]$bags[0].value -ne '2') {
        throw "Monitor '$($Item.Name)' has a missing or different $scriptTypeBag property."
    }
}

function Start-WUGDiscovery {
    <#
    .SYNOPSIS
        One-command discovery: prompts for creds, adds devices, creates monitors.
    .DESCRIPTION
        End-to-end orchestrator for WUG discovery. Run it from the WUG server
        periodically (Task Scheduler, etc.). On first run it prompts for
        credentials with masked input and stores them in the DPAPI vault.
        Subsequent runs are fully automatic.

        Builds a standalone plan, creates or reuses credentials and monitor
        library entries, then finds or creates devices and synchronizes their
        credentials, monitor assignments, and attributes.

        Credentials are stored in two places:
          - DPAPI vault (local, encrypted to Windows user + machine)   used by
            this script for first-run setup and any live API calls
          - WUG credential store (encrypted by WUG)   used by WUG's polling
            engine for ongoing REST API monitor authentication

    .PARAMETER ProviderName
        Discovery provider to run (e.g., 'F5', 'Fortinet').
    .PARAMETER Target
        IP addresses or hostnames of the target devices.
    .PARAMETER ApiPort
        Override the default API port for the targets.
    .PARAMETER ApiProtocol
        Override the default protocol.
    .PARAMETER DeviceGroupId
        WUG device group ID to add new devices to. Default: 0.
    .PARAMETER PollingIntervalSeconds
        Polling interval for active monitors. Default: 300 (5 min).
    .PARAMETER PerfPollingIntervalMinutes
        Polling interval for performance monitors. Default: 5.
    .PARAMETER VaultPassword
        Optional vault password for AES-256 double encryption on the DPAPI vault.
        If the vault was set up with a password, provide it here.
    .PARAMETER SkipDeviceAdd
        Do not add devices to WUG. Only sync monitors for existing devices.
    .PARAMETER Credential
        Already-resolved provider credential applied to the supplied targets.
    .PARAMETER NonInteractive
        Do not prompt if provider credentials are unavailable.
    .PARAMETER Plan
        Existing standalone discovery plan. If omitted, targets are discovered.
    .EXAMPLE
        # First run   prompts for F5 credentials with masked input:
        Start-WUGDiscovery -ProviderName 'F5' -Target 'lb1.corp.local','lb2.corp.local'

        # Subsequent runs   fully automatic, no prompts:
        Start-WUGDiscovery -ProviderName 'F5' -Target 'lb1.corp.local','lb2.corp.local'
    .EXAMPLE
        # FortiGate with custom port:
        Start-WUGDiscovery -ProviderName 'Fortinet' -Target '10.0.0.1' -ApiPort 8443
    .EXAMPLE
        # Non-interactive (Task Scheduler)   skips confirmation prompt:
        Start-WUGDiscovery -ProviderName 'F5' -Target 'lb1.corp.local' -Confirm:$false
    .NOTES
        Requires: WhatsUpGoldPS module loaded and connected (Connect-WUGServer).
        DPAPI vault creds are per-user, per-machine. Run as the same user that
        will run the scheduled task.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProviderName,

        [Parameter(Mandatory = $true)]
        [string[]]$Target,

        [Parameter()]
        [int]$ApiPort,

        [Parameter()]
        [string]$ApiProtocol,

        [Parameter()]
        [int]$DeviceGroupId = 0,

        [Parameter()]
        [ValidateRange(60, 86400)]
        [int]$PollingIntervalSeconds = 300,

        [Parameter()]
        [ValidateRange(1, 1440)]
        [int]$PerfPollingIntervalMinutes = 5,

        [Parameter()]
        [SecureString]$VaultPassword,

        [Parameter()]
        [switch]$SkipDeviceAdd,

        [hashtable]$Credential,

        [switch]$NonInteractive,

        [PSCustomObject[]]$Plan
    )

    if ($ProviderName -eq 'LoadMaster') {
        throw 'LoadMaster WUG push is unavailable until monitor credentials, device identity, and health-state handling are verified. WUG was not changed.'
    }
    if ($PSBoundParameters.ContainsKey('Plan')) {
        foreach ($item in $Plan) { Assert-WUGDiscoveryPushAllowed -Item $item }
    }

    # --- Validate prerequisites -----------------------------------------------
    $provider = Get-DiscoveryProvider -Name $ProviderName
    if (-not $provider) {
        Write-Error "Provider '$ProviderName' is not registered. Load the provider script first."
        return
    }

    if (-not (Get-Command -Name 'Get-WUGDevice' -ErrorAction SilentlyContinue)) {
        throw "WhatsUpGoldPS module is not loaded. Run 'Import-Module WhatsUpGoldPS' and 'Connect-WUGServer' first."
    }

    # --- Credential setup (DPAPI vault) ---------------------------------------
    # Vault keys are per-provider per-target so each device can have unique creds.
    # First run: masked interactive prompt. Subsequent runs: automatic from vault.
    if ($VaultPassword) {
        Set-DiscoveryVaultPassword -Password $VaultPassword
    }

    $credentialCache = @{}  # target -> credential hashtable

    foreach ($t in $Target) {
        $cred = $null

        if ($Credential) {
            $cred = $Credential
        }
        elseif ($NonInteractive) {
            throw "A resolved provider credential is required for non-interactive discovery of '$t'."
        }
        elseif ($provider.AuthType -eq 'BearerToken') {
            # Single API token
            $vaultKey = "$ProviderName.$t.Token"
            $token = Get-DiscoveryCredential -Name $vaultKey -ErrorAction SilentlyContinue
            if ($token) {
                $cred = @{ ApiToken = $token }
                Write-Verbose "Loaded token for '$t' from vault"
            }
            else {
                Write-Host "No API token found for '$t'. Starting secure setup..." -ForegroundColor Yellow
                Write-Host "  The token will be encrypted with DPAPI (tied to this user + machine)." -ForegroundColor DarkGray
                Write-Host "  It will never appear in plaintext in logs, history, or on screen." -ForegroundColor DarkGray
                Request-DiscoveryCredential -Name $vaultKey `
                    -Prompt "$ProviderName API token for $t" `
                    -Description "$ProviderName bearer token for $t"
                $token = Get-DiscoveryCredential -Name $vaultKey -ErrorAction SilentlyContinue
                if (-not $token) {
                    Write-Error "Credential setup cancelled or failed for '$t'. Skipping."
                    continue
                }
                $cred = @{ ApiToken = $token }
            }
        }
        else {
            # BasicAuth   username + password stored as a bundle
            $vaultKey = "$ProviderName.$t"
            $bundle = Get-DiscoveryCredential -Name $vaultKey -ErrorAction SilentlyContinue
            if ($bundle -is [hashtable] -and $bundle.ContainsKey('Username') -and $bundle.ContainsKey('Password')) {
                $cred = $bundle
                Write-Verbose "Loaded credentials for '$t' from vault"
            }
            else {
                Write-Host "No credentials found for '$t'. Starting secure setup..." -ForegroundColor Yellow
                Write-Host "  Credentials will be encrypted with DPAPI (tied to this user + machine)." -ForegroundColor DarkGray
                Write-Host "  They will never appear in plaintext in logs, history, or on screen." -ForegroundColor DarkGray
                $usernameInput = Read-Host -Prompt "$ProviderName username for $t"
                $passwordInput = Read-Host -Prompt "$ProviderName password for $t" -AsSecureString
                if (-not $usernameInput) {
                    Write-Error "Username cannot be empty for '$t'. Skipping."
                    continue
                }
                $fields = @{
                    Username = ConvertTo-SecureString $usernameInput -AsPlainText -Force
                    Password = $passwordInput
                }
                Save-DiscoveryCredential -Name $vaultKey -Fields $fields `
                    -Description "$ProviderName credentials for $t" | Out-Null
                $bundle = Get-DiscoveryCredential -Name $vaultKey -ErrorAction SilentlyContinue
                if (-not ($bundle -is [hashtable])) {
                    Write-Error "Credential setup failed for '$t'. Skipping."
                    continue
                }
                $cred = $bundle
            }
        }

        $credentialCache[$t] = $cred
    }

    if ($credentialCache.Count -eq 0) {
        Write-Error "No valid credentials for any target. Aborting."
        return
    }
    foreach ($t in @($credentialCache.Keys)) {
        $cred = $credentialCache[$t]
        if (-not $cred.PSCredential -and $cred.Username -and $cred.Password) {
            $securePassword = if ($cred.Password -is [securestring]) { $cred.Password } else {
                ConvertTo-SecureString $cred.Password -AsPlainText -Force
            }
            $cred['PSCredential'] = [PSCredential]::new([string]$cred.Username, $securePassword)
        }
    }

    if (-not $PSBoundParameters.ContainsKey('Plan')) {
        $Plan = @()
        foreach ($t in $Target) {
            if (-not $credentialCache.ContainsKey($t)) { continue }
            $discoveryParams = @{ ProviderName = $ProviderName; Target = @($t); Credential = $credentialCache[$t] }
            if ($ApiPort) { $discoveryParams.ApiPort = $ApiPort }
            if ($ApiProtocol) { $discoveryParams.ApiProtocol = $ApiProtocol }
            $Plan += @(Invoke-Discovery @discoveryParams)
        }
    }
    if (-not $Plan -or $Plan.Count -eq 0) { throw "No $ProviderName items discovered; WUG was not changed." }
    foreach ($item in $Plan) {
        Assert-WUGDiscoveryPushAllowed -Item $item
        if (-not $item.DeviceIP -or -not $credentialCache.ContainsKey([string]$item.DeviceIP)) {
            throw 'The discovery plan contains an item without a matching target.'
        }
        if ($item.MonitorParams -and $item.MonitorParams.RestApiCustomHeader -like '*%Credential.Password%*') {
            throw "Monitor '$($item.Name)' relies on unverified credential substitution in a REST custom header; WUG was not changed."
        }
    }
    foreach ($t in $Target) {
        if (-not $credentialCache.ContainsKey($t) -or -not @($Plan | Where-Object { $_.DeviceIP -eq $t }).Count) {
            throw "Discovery did not cover target '$t'; WUG was not changed."
        }
    }
    if (-not $PSCmdlet.ShouldProcess(($Target -join ', '), "Create credentials, monitors, and devices for $ProviderName")) { return }

    $deviceMap = @{}
    $newTargets = [System.Collections.Generic.List[string]]::new()
    $matchedIds = @{}
    foreach ($t in $Target) {
        $match = Find-WUGDiscoveryDeviceMatch -Name $t -Address $t -Strict
        if ($match.LookupFailed) { throw "Device lookup failed for '$t'; no WUG resources were changed: $($match.Error)" }
        if ($match.Found) {
            $id = [int]$match.Device.id
            if ($id -le 0 -or $matchedIds.ContainsKey([string]$id)) {
                throw "Device lookup for '$t' returned an invalid or duplicate device ID; no WUG resources were changed."
            }
            $matchedIds[[string]$id] = $true
            $deviceMap[$t] = $id
            continue
        }
        if ($SkipDeviceAdd) { throw "Device '$t' was not found and -SkipDeviceAdd is set." }
        $ipAddress = $null
        if ($t -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or
            -not [Net.IPAddress]::TryParse($t, [ref]$ipAddress) -or
            $ipAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
            $ipAddress.Equals([Net.IPAddress]::Any)) {
            throw "Device '$t' is not in WUG; add non-IPv4 targets to WUG before discovery."
        }
        $newTargets.Add($t)
    }

    if ($ProviderName -in @('F5', 'Fortinet')) {
        $preflightMaps = @{
            active = Get-WUGMonitorLibraryMap -Type active -AsObject -RejectDuplicateNames
            performance = Get-WUGMonitorLibraryMap -Type performance -AsObject -RejectDuplicateNames
        }
        $plannedNames = @{}
        foreach ($item in $Plan) {
            $type = if ($item.ItemType -eq 'ActiveMonitor') { 'active' }
                elseif ($item.ItemType -eq 'PerformanceMonitor') { 'performance' }
                else { throw "Unsupported monitor category '$($item.ItemType)'." }
            $name = if ($type -eq 'performance' -and $item.MonitorParams.ContainsKey('Name')) { $item.MonitorParams.Name } else { $item.Name }
            $key = "${type}:${name}"
            if (-not $name -or $plannedNames.ContainsKey($key)) { throw "Monitor name '$name' is missing or duplicated in the plan." }
            $plannedNames[$key] = $true
            if ($item.MonitorType -eq 'RestApi' -and $preflightMaps[$type].ContainsKey($name)) {
                Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $preflightMaps[$type][$name]
            }
        }
    }

    $credentialParams = @{}
    foreach ($t in $Target) {
        if (-not @($Plan | Where-Object { $_.DeviceIP -eq $t }).Count) { continue }
        $cred = $credentialCache[$t]
        $params = @{ ProviderName = $ProviderName; CredentialName = "$ProviderName API - $t" }
        if ($cred.ApiToken) { $params.ApiToken = $cred.ApiToken }
        elseif ($cred.PSCredential -is [PSCredential]) {
            $params.Username = $cred.PSCredential.UserName
            $params.Password = $cred.PSCredential.GetNetworkCredential().Password
        }
        else { throw "No usable provider credential for '$t'." }
        $createdCredential = New-WUGDiscoveryCredential @params -LibraryOnly -Confirm:$false -ErrorAction Stop
        if (-not $createdCredential -or -not $createdCredential.CredentialId) { throw "No WUG credential ID was returned for '$t'." }
        $credentialParams[$t] = $params
    }

    $libraryResult = Invoke-WUGDiscoverySync -Plan $Plan -LibraryOnly -StrictLibrary -Confirm:$false
    if ($libraryResult.Failed -gt 0) { throw 'Monitor library synchronization failed; no devices were created or updated.' }
    $activeMap = Get-WUGMonitorLibraryMap -Type active -AsObject -RejectDuplicateNames
    $perfMap = Get-WUGMonitorLibraryMap -Type performance -AsObject -RejectDuplicateNames
    foreach ($item in $Plan) {
        $name = $item.Name
        if ($item.ItemType -eq 'PerformanceMonitor' -and $item.MonitorParams.ContainsKey('Name')) {
            $name = $item.MonitorParams.Name
        }
        if (($item.ItemType -eq 'ActiveMonitor' -and -not $activeMap.ContainsKey($name)) -or
            ($item.ItemType -eq 'PerformanceMonitor' -and -not $perfMap.ContainsKey($name))) {
            throw "Monitor '$name' is missing from the WUG library; no devices were created or updated."
        }
        if ($ProviderName -in @('F5', 'Fortinet')) {
            $map = if ($item.ItemType -eq 'ActiveMonitor') { $activeMap } else { $perfMap }
            if ($item.MonitorType -eq 'RestApi') {
                Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $map[$name]
                continue
            }
            if ($item.MonitorType -eq 'PowerShell') {
                Assert-WUGDiscoveryPowerShellMonitor -Item $item -Monitor $map[$name]
                continue
            }
            else { throw "Unsupported monitor type '$($item.MonitorType)' for '$name'." }
        }
    }
    foreach ($t in $newTargets) {
        $recheck = Find-WUGDiscoveryDeviceMatch -Name $t -Address $t -Strict
        if ($recheck.LookupFailed) {
            throw "Device lookup failed again for '$t'; no device was created. WUG credentials or monitors may already have changed: $($recheck.Error)"
        }
        if ($recheck.Found) {
            throw "Device '$t' appeared after preflight; rerun discovery. WUG credentials or monitors may already have changed."
        }
        $targetItems = @($Plan | Where-Object { $_.DeviceIP -eq $t })
        $activeNames = @($targetItems | Where-Object { $_.ItemType -eq 'ActiveMonitor' -and $activeMap.ContainsKey($_.Name) } | ForEach-Object { $_.Name } | Select-Object -Unique)
        $perfNames = @($targetItems | Where-Object { $_.ItemType -eq 'PerformanceMonitor' } | ForEach-Object {
            if ($_.MonitorParams.ContainsKey('Name')) { $_.MonitorParams.Name } else { $_.Name }
        } | Select-Object -Unique)
        try {
            $splat = @{ displayName = $t; DeviceAddress = $t; Hostname = $t; NoDefaultActiveMonitor = $true
                CredentialRestApi = $credentialParams[$t].CredentialName }
            if ($activeNames.Count) {
                $splat.ActiveMonitors = $activeNames
                $splat.ActiveMonitorPollingIntervalSeconds = $PollingIntervalSeconds
            }
            if ($perfNames.Count) {
                $splat.PerformanceMonitors = $perfNames
                $splat.PerformanceMonitorPollingIntervalMinutes = $PerfPollingIntervalMinutes
            }
            $created = Add-WUGDeviceTemplate @splat -Confirm:$false -ErrorAction Stop
            $id = if ($created.idMap) { ($created.idMap | Select-Object -First 1).resultId } else { $created.resultId }
            if (-not $id) { throw 'Device template did not return a device ID.' }
            if ($matchedIds.ContainsKey([string]$id)) { throw "Device template returned duplicate device ID '$id'." }
            $matchedIds[[string]$id] = $true
            $deviceMap[$t] = [int]$id
            if ($DeviceGroupId -gt 0) {
                Add-WUGDeviceGroupMember -GroupId $DeviceGroupId -DeviceId @([int]$id) -Confirm:$false -ErrorAction Stop | Out-Null
            }
        }
        catch { throw "Failed to add device '$t': $_" }
    }
    foreach ($t in @($deviceMap.Keys)) {
        try {
            $params = $credentialParams[$t]
            $createdCredential = New-WUGDiscoveryCredential @params -DeviceId $deviceMap[$t] -Confirm:$false -ErrorAction Stop
            if (-not $createdCredential -or -not $createdCredential.CredentialId) { throw 'No WUG credential ID was returned.' }
        }
        catch { throw "Failed to assign WUG credential for '$t': $_" }
    }
    if ($deviceMap.Count -eq 0) { throw 'No devices have usable WUG credentials; discovery sync was not started.' }
    $boundPlan = @(
        foreach ($item in $Plan) {
            if (-not $deviceMap.ContainsKey([string]$item.DeviceIP)) { continue }
            $copy = $item.PSObject.Copy()
            $copy.DeviceId = $deviceMap[[string]$item.DeviceIP]
            $copy
        }
    )
    $result = Invoke-WUGDiscoverySync -Plan $boundPlan -AssignmentsOnly `
        -PollingIntervalSeconds $PollingIntervalSeconds `
        -PerfPollingIntervalMinutes $PerfPollingIntervalMinutes -Confirm:$false
    $result.ActiveCreated += $libraryResult.ActiveCreated
    $result.PerfCreated += $libraryResult.PerfCreated
    if ($result.Failed -gt 0) {
        throw "Discovery synchronization failed for $($result.Failed) item(s); WUG may have been partially updated."
    }
    foreach ($t in $Target) {
        $targetItems = @($Plan | Where-Object { $_.DeviceIP -eq $t })
        foreach ($type in @('active', 'performance')) {
            $itemType = if ($type -eq 'active') { 'ActiveMonitor' } else { 'PerformanceMonitor' }
            $map = if ($type -eq 'active') { $activeMap } else { $perfMap }
            $ids = @(@(foreach ($item in $targetItems | Where-Object { $_.ItemType -eq $itemType }) {
                $name = if ($itemType -eq 'PerformanceMonitor' -and $item.MonitorParams.ContainsKey('Name')) { $item.MonitorParams.Name } else { $item.Name }
                $monitor = $map[$name]
                $id = if ($monitor.monitorId) { $monitor.monitorId } else { $monitor.id }
                if (-not $id) { throw "Monitor '$name' has no WUG library ID." }
                [int]$id
            }) | Select-Object -Unique)
            if ($ids.Count) {
                $verification = Sync-WUGDiscoveryMonitorAssignments -DeviceId $deviceMap[$t] -Type $type -MonitorId $ids -VerifyOnly
                if (-not $verification -or $verification.Failed -or $verification.Skipped -ne $ids.Count) {
                    throw "Could not verify $type monitor assignments for '$t'; WUG may have been partially updated."
                }
            }
        }
    }

    Write-Host ""
    Write-Host "Sync complete!" -ForegroundColor Green
    Write-Host "  Active monitors created:      $($result.ActiveCreated)" -ForegroundColor White
    Write-Host "  Performance monitors created:  $($result.PerfCreated)" -ForegroundColor White
    Write-Host "  Assigned to devices:           $($result.Assigned)" -ForegroundColor White
    Write-Host "  Skipped (already exist):       $($result.Skipped)" -ForegroundColor White
    Write-Host "  Device attributes updated:     $($result.AttrsUpdated)" -ForegroundColor White
    $result | Add-Member -NotePropertyName 'Provider' -NotePropertyValue $ProviderName -Force
    $result | Add-Member -NotePropertyName 'TargetsProcessed' -NotePropertyValue $deviceMap.Count -Force
    $result | Add-Member -NotePropertyName 'ItemsDiscovered' -NotePropertyValue $plan.Count -Force
    return $result
}

# endregion

# ============================================================================
# region  Deploy-DashboardWebConfig
# ============================================================================
. (Join-Path $PSScriptRoot '..\reports\DashboardPublishingHelpers.ps1')

# ============================================================================
# region  Shared WUG push helpers
#
# The Setup-*-Discovery.ps1 scripts each grew their own copy of the connect,
# monitor-library, device-match and group-membership logic. These functions
# are the single implementation of those steps.
# ============================================================================

function Connect-WUGDiscoveryServer {
    <#
    .SYNOPSIS
        Connects to WhatsUp Gold for a discovery push, reusing an existing session.

    .DESCRIPTION
        Every discovery setup script repeated the same connect block. This is that
        block in one place: it keeps an existing session unless a different server
        is requested, and otherwise falls back to the vault.

    .PARAMETER WUGServer
        WhatsUp Gold server to connect to. Omit to reuse the current session or the vault entry.

    .PARAMETER WUGCredential
        Credential for the server. Omit to use the vault.

    .EXAMPLE
        Connect-WUGDiscoveryServer -WUGServer 'wug.contoso.com'
    #>
    [CmdletBinding()]
    param(
        [string]$WUGServer,
        [System.Management.Automation.PSCredential]$WUGCredential,
        [switch]$NonInteractive
    )

    $alreadyConnected = $global:WUGBearerHeaders -and $global:WhatsUpServerBaseURI
    if ($alreadyConnected -and -not $WUGServer) {
        Write-Verbose "Reusing existing WUG session: $($global:WhatsUpServerBaseURI)"
        return $true
    }

    try {
        $wugResolved = $null
        try {
            $wugResolved = Resolve-DiscoveryCredential -Name 'WUG.Server' -CredType 'WUGServer' -ErrorAction SilentlyContinue
        }
        catch { $wugResolved = $null }

        if ($WUGServer -and $WUGCredential) {
            $connectSplat = @{ serverUri = $WUGServer; Credential = $WUGCredential; ErrorAction = 'Stop' }
            if ($wugResolved -and $wugResolved.IgnoreSSL) { $connectSplat.IgnoreSSLErrors = $true }
            if ($wugResolved -and $wugResolved.CertificatePin) { $connectSplat.CertificatePin = $wugResolved.CertificatePin }
            Connect-WUGServer @connectSplat | Out-Null
        }
        elseif ($WUGServer -and $NonInteractive) {
            $connectSplat = @{ AutoConnect = $true; ErrorAction = 'Stop' }
            if ($wugResolved -and $wugResolved.IgnoreSSL) { $connectSplat.IgnoreSSLErrors = $true }
            if ($wugResolved -and $wugResolved.CertificatePin) { $connectSplat.CertificatePin = $wugResolved.CertificatePin }
            Connect-WUGServer @connectSplat | Out-Null
            if (-not $global:WhatsUpServerBaseURI -or ([uri]$global:WhatsUpServerBaseURI).Host -ine $WUGServer) {
                throw "The saved WhatsUp Gold connection does not match '$WUGServer'."
            }
        }
        elseif ($WUGServer) {
            $connectSplat = @{ serverUri = $WUGServer; ErrorAction = 'Stop' }
            if ($wugResolved -and $wugResolved.IgnoreSSL) { $connectSplat.IgnoreSSLErrors = $true }
            if ($wugResolved -and $wugResolved.CertificatePin) { $connectSplat.CertificatePin = $wugResolved.CertificatePin }
            Connect-WUGServer @connectSplat | Out-Null
        }
        else {
            $connectSplat = @{ AutoConnect = $true; ErrorAction = 'Stop' }
            if ($wugResolved -and $wugResolved.IgnoreSSL) { $connectSplat.IgnoreSSLErrors = $true }
            if ($wugResolved -and $wugResolved.CertificatePin) { $connectSplat.CertificatePin = $wugResolved.CertificatePin }
            Connect-WUGServer @connectSplat | Out-Null
        }
        return $true
    }
    catch {
        Write-Error "Failed to connect to WhatsUp Gold: $_"
        return $false
    }
}

function Get-WUGMonitorLibraryMap {
    <#
    .SYNOPSIS
        Returns the WhatsUp Gold monitor library as a name-to-id hashtable.

    .DESCRIPTION
        The setup scripts searched the library once per monitor name, which costs one
        round trip per name and silently loses a name whenever a single search fails.
        This reads the whole library in one paged pass instead.

    .PARAMETER Type
        Which library to read: active or performance.

    .PARAMETER AsObject
        Return the full monitor object for each name instead of just its id. Use this
        when the caller needs property bags or other monitor details.
    .PARAMETER RejectDuplicateNames
        Reject duplicate names, incomplete responses, and truncated pagination.

    .EXAMPLE
        $map = Get-WUGMonitorLibraryMap -Type active
        if ($map.ContainsKey('Ping')) { $id = $map['Ping'] }

    .EXAMPLE
        $lib = Get-WUGMonitorLibraryMap -Type performance -AsObject
        $bags = $lib['My Monitor'].propertyBags

    .OUTPUTS
        Hashtable of monitor name to monitor id, or to the monitor object when -AsObject
        is used. Throws if the library cannot be read, so callers never mistake a failed
        read for an empty library.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('active', 'performance')]
        [string]$Type,

        [switch]$AsObject,

        [switch]$RejectDuplicateNames
    )

    if (-not (Get-Command -Name 'Get-WUGAPIResponse' -ErrorAction SilentlyContinue)) {
        $apiResponsePath = Join-Path $PSScriptRoot '..\..\functions\Get-WUGAPIResponse.ps1'
        if (Test-Path $apiResponsePath) { . $apiResponsePath }
    }

    $map = @{}
    $pageId = $null
    $page = 0
    $seenPages = @{}

    do {
        $uri = "$($global:WhatsUpServerBaseURI)/api/v1/monitors/-?type=$Type&view=details&includeDeviceMonitors=false&includeSystemMonitors=true&includeCoreMonitors=true&limit=250"
        if ($pageId) { $uri += "&pageId=$([uri]::EscapeDataString([string]$pageId))" }

        $response = Get-WUGAPIResponse -Uri $uri -Method GET -ErrorAction Stop
        if ($RejectDuplicateNames -and (-not $response -or -not $response.PSObject.Properties['data'])) {
            throw "Could not read the $Type monitor library."
        }
        if ($RejectDuplicateNames) {
            $property = if ($Type -eq 'active') { 'activeMonitors' } else { 'performanceMonitors' }
            if (-not $response.data -or -not $response.data.PSObject.Properties[$property] -or
                $null -eq $response.data.$property -or
                @($response.data.errors | Where-Object { $_ }).Count -or
                @($response.errors | Where-Object { $_ }).Count -or $response.success -eq $false) {
                throw "The $Type monitor library response was incomplete or contained errors."
            }
        }

        $monitors = @()
        if ($Type -eq 'active' -and $response.data.activeMonitors) { $monitors = @($response.data.activeMonitors) }
        elseif ($response.data.performanceMonitors) { $monitors = @($response.data.performanceMonitors) }
        elseif ($response.data.monitors) { $monitors = @($response.data.monitors) }

        foreach ($mon in $monitors) {
            $name = if ($mon.name) { $mon.name } elseif ($mon.Description) { $mon.Description } else { $null }
            $id = if ($mon.monitorId) { $mon.monitorId } elseif ($mon.id) { $mon.id } else { $null }
            if ($RejectDuplicateNames) {
                $numericId = 0
                if (-not $mon.name -or -not [int]::TryParse([string]$id, [ref]$numericId) -or $numericId -le 0) {
                    throw "The $Type monitor library contains an entry without a valid name and ID."
                }
            }
            if (-not $name) { continue }
            if ($map.ContainsKey($name)) {
                if ($RejectDuplicateNames) { throw "More than one $Type monitor is named '$name'." }
                continue
            }
            if ($AsObject) { $map[$name] = $mon }
            elseif ($id) { $map[$name] = $id }
        }

        $pageId = if ($response.paging) { $response.paging.nextPageId } else { $null }
        $page++
        if ($RejectDuplicateNames -and $pageId) {
            if ($seenPages.ContainsKey([string]$pageId)) { throw "Repeated $Type monitor library page '$pageId'." }
            $seenPages[[string]$pageId] = $true
        }
        if ($RejectDuplicateNames -and $pageId -and $page -ge 100) {
            throw "The $Type monitor library exceeded the pagination limit."
        }
        if ($RejectDuplicateNames -and -not $pageId -and $response.paging -and $response.paging.totalPages -gt $page) {
            throw "The $Type monitor library response was truncated."
        }
    } while ($pageId -and $page -lt 100)

    Write-Verbose "Read $($map.Count) $Type monitor(s) from the library in $page page(s)."
    return $map
}

function Get-WUGDiscoveryOwnedDeviceMatches {
    <#
    .SYNOPSIS
        Matches proposed owned devices against the accessible WUG inventory.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][PSCustomObject[]]$DevicePlan,
        [Parameter(Mandatory = $true)][string]$AttributeName,
        [Parameter(Mandatory = $true)][string]$MarkerPrefix
    )

    if (-not $global:WhatsUpServerBaseURI -or -not (Get-Command -Name Get-WUGAPIResponse -ErrorAction SilentlyContinue)) {
        throw 'A WUG connection and Get-WUGAPIResponse are required.'
    }
    $names = @{}; $markers = @{}
    foreach ($planned in $DevicePlan) {
        $name = [string]$planned.WUGName
        $marker = [string]$planned.OwnershipMarker
        if ([string]::IsNullOrWhiteSpace([string]$planned.Identity) -or [string]::IsNullOrWhiteSpace($name) -or
            [string]::IsNullOrWhiteSpace([string]$planned.Address) -or
            $marker -cnotmatch ('^' + [regex]::Escape($MarkerPrefix) + '[A-Za-z0-9_-]{43}$') -or
            $names.ContainsKey($name) -or $markers.ContainsKey($marker)) {
            throw 'The proposed device plan has invalid or duplicate names or ownership markers.'
        }
        $names[$name] = $planned
        $markers[$marker] = $planned
    }

    function Get-WUGOwnedInventoryPages {
        param([string]$Uri, [switch]$DeviceList)
        $items = [System.Collections.Generic.List[object]]::new()
        $seen = @{}; $pageId = $null
        do {
            $pageUri = $Uri
            if ($pageId) { $pageUri += '&pageId=' + [uri]::EscapeDataString($pageId) }
            $response = Get-WUGAPIResponse -Uri $pageUri -Method GET -MaxRetries 0 -ErrorAction Stop
            if (-not $response -or
                ($response.PSObject.Properties['success'] -and $response.success -eq $false) -or
                ($response.PSObject.Properties['errors'] -and @($response.errors | Where-Object { $_ }).Count) -or
                -not $response.PSObject.Properties['data'] -or $null -eq $response.data -or
                ($response.data.PSObject.Properties['errors'] -and @($response.data.errors | Where-Object { $_ }).Count) -or
                -not $response.PSObject.Properties['paging'] -or -not $response.paging -or
                -not $response.paging.PSObject.Properties['size']) {
                throw 'WUG returned an invalid or failed device inventory response.'
            }
            if ($DeviceList) {
                if (-not $response.data.PSObject.Properties['devices'] -or $response.data.devices -isnot [array]) {
                    throw 'WUG returned an incomplete device inventory page.'
                }
                $page = @($response.data.devices)
            }
            else {
                if ($response.data -isnot [array]) { throw 'WUG returned an invalid device attribute page.' }
                $page = @($response.data)
            }
            $size = 0
            if (-not [int]::TryParse([string]$response.paging.size, [ref]$size) -or $size -ne $page.Count -or
                @($page | Where-Object { $null -eq $_ }).Count) {
                throw 'WUG returned an inconsistent device inventory page.'
            }
            foreach ($item in $page) { $items.Add($item) }
            $pageId = if ($response.paging.PSObject.Properties['nextPageId']) { [string]$response.paging.nextPageId } else { $null }
            if (-not $pageId -and $size -eq 250) { throw 'WUG device inventory ended on a full page without a continuation.' }
            if ($pageId) {
                if ($seen.ContainsKey($pageId) -or $seen.Count -ge 10000) { throw 'WUG device inventory pagination is incomplete or repeated.' }
                $seen[$pageId] = $true
            }
        } while ($pageId)
        return $items.ToArray()
    }

    $devices = @(Get-WUGOwnedInventoryPages -Uri "$($global:WhatsUpServerBaseURI)/api/v1/device-groups/-1/devices/-?view=basic&returnHierarchy=true&limit=250" -DeviceList)
    $ids = @{}; $nameMatches = @{}; $markerMatches = @{}
    foreach ($device in $devices) {
        $id = 0
        if (-not [int]::TryParse([string]$device.id, [ref]$id) -or $id -le 0 -or
            $ids.ContainsKey([string]$id) -or [string]::IsNullOrWhiteSpace([string]$device.name) -or
            [string]::IsNullOrWhiteSpace([string]$device.networkAddress)) {
            throw 'WUG returned an invalid or duplicate device in its accessible inventory.'
        }
        $ids[[string]$id] = $true
        if ($names.ContainsKey([string]$device.name)) {
            if ($nameMatches.ContainsKey([string]$device.name)) { throw "Duplicate WUG device name '$($device.name)'." }
            $nameMatches[[string]$device.name] = $device
        }
        $attributePath = [uri]::EscapeDataString($AttributeName)
        $attrs = @(Get-WUGOwnedInventoryPages -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$id/attributes/-?names=$attributePath&limit=250")
        if ($attrs.Count -gt 1) { throw "WUG device $id has multiple ownership attributes." }
        if ($attrs.Count -eq 1) {
            if ($attrs[0].name -cne $AttributeName -or [string]::IsNullOrWhiteSpace([string]$attrs[0].value)) {
                throw "WUG device $id has an invalid ownership attribute."
            }
            $marker = [string]$attrs[0].value
            if ($markers.ContainsKey($marker)) {
                if ($markerMatches.ContainsKey($marker)) { throw 'An ownership marker is present on multiple WUG devices.' }
                if ($marker -cne $markers[$marker].OwnershipMarker) { throw "WUG device $id has a modified ownership marker." }
                $markerMatches[$marker] = $device
            }
        }
    }
    $result = [System.Collections.Generic.List[object]]::new()
    foreach ($planned in $DevicePlan) {
        $byName = $nameMatches[[string]$planned.WUGName]
        $byMarker = $markerMatches[[string]$planned.OwnershipMarker]
        if (($byName -and -not $byMarker) -or ($byMarker -and -not $byName) -or
            ($byName -and ([string]$byName.id -ne [string]$byMarker.id -or
                $byName.name -cne $planned.WUGName -or $byName.networkAddress -ine $planned.Address))) {
            throw "WUG device ownership, name, or address conflicts with '$($planned.Identity)'."
        }
        $result.Add([pscustomobject]@{
            Identity = $planned.Identity; DeviceType = $planned.DeviceType; Address = $planned.Address
            WUGName = $planned.WUGName; OwnershipMarker = $planned.OwnershipMarker
            MonitorCount = $planned.Items.Count; Match = if ($byName) { 'Existing' } else { 'NotFound' }
            DeviceId = if ($byName) { [int]$byName.id } else { $null }
        })
    }
    return $result.ToArray()
}

function Find-WUGDiscoveryDeviceMatch {
    <#
    .SYNOPSIS
        Finds an existing WUG device by name or address.

    .DESCRIPTION
        Reports whether the lookup itself succeeded, which a bare device search cannot.
        Treating a failed search as "no match" is what makes a rerun create duplicates,
        so callers should check LookupFailed before creating anything.

    .PARAMETER Name
        Display name or host name to match.

    .PARAMETER Address
        IPv4 address to match.

    .PARAMETER AlternateName
        Additional display name to accept, such as a provider-suffixed name.

    .PARAMETER Strict
        Search every page for all supplied identities and reject incomplete,
        failed, or ambiguous results rather than choosing the first match.

    .EXAMPLE
        $match = Find-WUGDiscoveryDeviceMatch -Name 'sql01' -Address '10.0.0.5'
        if ($match.LookupFailed) { return }
        if ($match.Device) { $id = $match.Device.id }

    .OUTPUTS
        PSCustomObject with Device (or $null), Found, and LookupFailed.
    #>
    [CmdletBinding()]
    param(
        [string]$Name,
        [string]$Address,
        [string]$AlternateName,
        [switch]$Strict
    )

    $result = [PSCustomObject]@{
        Device       = $null
        Found        = $false
        LookupFailed = $false
        Error        = $null
    }

    if ($Strict) {
        try {
            if (-not $global:WhatsUpServerBaseURI) { throw 'WUG server base URI is not set.' }
            if (-not (Get-Command -Name 'Get-WUGAPIResponse' -ErrorAction SilentlyContinue)) {
                . (Join-Path $PSScriptRoot '..\..\functions\Get-WUGAPIResponse.ps1')
            }
            $terms = @(@($Address, $Name, $AlternateName) | Where-Object { $_ } | Select-Object -Unique)
            if (-not $terms.Count) { throw 'No device identity was supplied.' }
            $matches = @{}
            foreach ($term in $terms) {
                $pageId = $null
                $seenPages = @{}
                $page = 0
                do {
                    $uri = "$($global:WhatsUpServerBaseURI)/api/v1/device-groups/-1/devices/-?view=basic&limit=250&search=$([uri]::EscapeDataString($term))"
                    if ($pageId) { $uri += "&pageId=$([uri]::EscapeDataString([string]$pageId))" }
                    $response = Get-WUGAPIResponse -Uri $uri -Method GET -ErrorAction Stop
                    if (-not $response -or -not $response.data -or
                        -not $response.data.PSObject.Properties['devices'] -or $null -eq $response.data.devices -or
                        @($response.data.errors | Where-Object { $_ }).Count -or
                        @($response.errors | Where-Object { $_ }).Count -or $response.success -eq $false) {
                        throw "WUG returned an incomplete device search for '$term'."
                    }
                    foreach ($device in @($response.data.devices)) {
                        if (-not $device) { throw "WUG returned an invalid device in the search for '$term'." }
                        if (($Name -and ($device.displayName -eq $Name -or $device.name -eq $Name -or $device.hostName -eq $Name)) -or
                            ($AlternateName -and ($device.displayName -eq $AlternateName -or $device.name -eq $AlternateName -or $device.hostName -eq $AlternateName)) -or
                            ($Address -and ($device.address -eq $Address -or $device.networkAddress -eq $Address))) {
                            $id = 0
                            if (-not [int]::TryParse([string]$device.id, [ref]$id) -or $id -le 0) {
                                throw "WUG returned an invalid device ID for '$term'."
                            }
                            $matches[[string]$id] = $device
                        }
                    }
                    $page++
                    $pageId = if ($response.paging) { $response.paging.nextPageId } else { $null }
                    if ($pageId) {
                        if ($seenPages.ContainsKey([string]$pageId)) { throw "WUG repeated a device search page for '$term'." }
                        $seenPages[[string]$pageId] = $true
                    }
                    elseif ($response.paging -and $response.paging.totalPages -gt $page) {
                        throw "WUG returned a truncated device search for '$term'."
                    }
                } while ($pageId)
            }
            if ($matches.Count -gt 1) { throw 'Multiple WUG devices match the supplied identities.' }
            if ($matches.Count -eq 1) {
                $result.Device = @($matches.Values)[0]
                $result.Found = $true
            }
        }
        catch {
            $result.LookupFailed = $true
            $result.Error = $_.Exception.Message
            Write-Warning "Device lookup failed: $($result.Error). Skipping rather than risking a duplicate."
        }
        return $result
    }

    $candidates = @()
    foreach ($term in @($Address, $Name)) {
        if ($term) { $candidates += $term }
    }
    if ($candidates.Count -eq 0) { return $result }

    foreach ($term in $candidates) {
        try {
            $searchResults = @(Get-WUGDevice -SearchValue $term -ErrorAction Stop)
        }
        catch {
            $result.LookupFailed = $true
            $result.Error = $_.Exception.Message
            Write-Warning "Device lookup failed for '$term': $($_.Exception.Message). Skipping rather than risking a duplicate."
            return $result
        }

        $match = $searchResults | Where-Object {
            ($Name -and ($_.displayName -eq $Name -or $_.hostName -eq $Name)) -or
            ($AlternateName -and $_.displayName -eq $AlternateName) -or
            ($Address -and ($_.address -eq $Address -or $_.networkAddress -eq $Address))
        } | Select-Object -First 1

        if ($match) {
            $result.Device = $match
            $result.Found = $true
            return $result
        }
    }

    return $result
}

function Resolve-WUGDiscoveryTargetDevice {
    <#
    .SYNOPSIS
        Returns the WUG device ID for a discovery target, creating the device when it is missing.

    .DESCRIPTION
        Pre-checks by name and address (so reruns never duplicate), creates only IPv4
        targets that are absent, and optionally assigns a WUG credential. Returns $null
        when the lookup fails or the device cannot be created.

    .PARAMETER Target
        Host name or IPv4 address used for discovery.

    .PARAMETER Brand
        Brand to set when the device is created.

    .PARAMETER PrimaryRole
        Primary role to set when the device is created.

    .PARAMETER CredentialId
        Optional WUG credential ID to assign to the device.

    .PARAMETER Note
        Note applied when the device is created.

    .EXAMPLE
        $id = Resolve-WUGDiscoveryTargetDevice -Target '10.0.0.1' -Brand 'Cisco' -PrimaryRole 'Router'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Target,

        [string]$Brand = 'Not Set',

        [string]$PrimaryRole = 'Device',

        [string]$CredentialId,

        [string]$Note = 'Added by WhatsUpGoldPS discovery.'
    )

    $match = Find-WUGDiscoveryDeviceMatch -Name $Target -Address $Target
    if ($match.LookupFailed) { return $null }

    $deviceId = $null
    if ($match.Found) {
        $deviceId = [int]$match.Device.id
        Write-Host "  [EXISTS] $Target (WUG ID $deviceId)" -ForegroundColor Gray
    }
    elseif ($Target -match '^\d{1,3}(\.\d{1,3}){3}$') {
        Write-Host "  [CREATE] $Target" -ForegroundColor Yellow
        $created = Add-WUGDeviceTemplate -displayName $Target -DeviceAddress $Target -Brand $Brand `
            -PrimaryRole $PrimaryRole -Note $Note -ErrorAction Stop
        if ($created -and $created.PSObject.Properties['idMap'] -and $created.idMap) {
            $deviceId = [int]($created.idMap | Select-Object -First 1).resultId
        }
        if (-not $deviceId) {
            # Add-WUGDeviceTemplate returns only the errors/warnings list when WUG reports any,
            # even though the device was usually created; surface them and look the device up.
            foreach ($msg in @($created)) {
                if ($null -eq $msg) { continue }
                $text = if ($msg.PSObject.Properties['messages']) { @($msg.messages) -join '; ' } else { "$msg" }
                if ($text) { Write-Warning "  WUG reported for ${Target}: $text" }
            }
            $recheck = Find-WUGDiscoveryDeviceMatch -Name $Target -Address $Target
            if ($recheck.Found) { $deviceId = [int]$recheck.Device.id }
        }
        if (-not $deviceId) {
            Write-Warning "  WUG did not return a device ID for $Target."
            return $null
        }
    }
    else {
        Write-Warning "  $Target is not in WUG and is not an IPv4 address; add it to WUG first."
        return $null
    }

    if ($CredentialId) {
        try {
            Set-WUGDeviceCredential -DeviceId ([string]$deviceId) -CredentialId $CredentialId -Assign -Confirm:$false -ErrorAction Stop | Out-Null
        }
        catch {
            if ($_.Exception.Message -notmatch 'already|assigned|exists|duplicate') {
                Write-Warning "  Could not assign credential $CredentialId to ${Target}: $_"
            }
        }
    }

    return $deviceId
}

function Sync-WUGDiscoveryDeviceGroup {
    <#
    .SYNOPSIS
        Ensures a root-level static group exists and contains the given devices.

    .DESCRIPTION
        Gives each provider one group to own, so a rescan can be issued once for the
        group instead of once per device. Existing membership is preserved; only
        missing devices are added.

    .PARAMETER Name
        Group name, by convention '<Provider>-WhatsUpGoldPS'.

    .PARAMETER DeviceId
        Device IDs that should belong to the group.

    .PARAMETER Description
        Description applied when the group is created.

    .EXAMPLE
        $group = Sync-WUGDiscoveryDeviceGroup -Name 'Proxmox-WhatsUpGoldPS' -DeviceId $ids
        if ($group.GroupId) { Invoke-WUGDeviceRefresh -GroupId $group.GroupId }

    .OUTPUTS
        PSCustomObject with GroupId, Created, Added, and Error.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [int[]]$DeviceId,

        [string]$Description
    )

    $result = [PSCustomObject]@{
        GroupId = $null
        Created = $false
        Added   = 0
        Error   = $null
    }

    if (-not $Description) { $Description = "Devices managed by WhatsUpGoldPS discovery ($Name)." }

    try {
        $matches = @(Get-WUGDeviceGroup -SearchValue $Name -GroupType all -View detail -ErrorAction Stop)
        $group = $matches | Where-Object { $_.Name -eq $Name -and $_.ParentGroupId -eq 0 } | Select-Object -First 1

        if ($group) {
            # The API filters on 'static_group' but reports the type back as 'static'.
            if ($group.GroupType -notmatch '^static') {
                throw "Group '$Name' exists but is a '$($group.GroupType)' group, not a static one."
            }
            $result.GroupId = [int]$group.Id
        }
        elseif ($PSCmdlet.ShouldProcess($Name, 'Create device group')) {
            $new = Add-WUGDeviceGroup -ParentGroupId 0 -Name $Name -Description $Description -Confirm:$false -ErrorAction Stop
            if ($new.id) {
                $result.GroupId = [int]$new.id
                $result.Created = $true
            }
        }

        if (-not $result.GroupId) { throw "Could not resolve the '$Name' group id." }

        if ($DeviceId -and $DeviceId.Count -gt 0) {
            $current = @(Get-WUGDeviceGroup -ConfigGroupId $result.GroupId -GroupDevices -GroupDevicesView id -ErrorAction Stop)
            $currentIds = @($current | ForEach-Object { [int]$_.id })
            $missing = @($DeviceId | Sort-Object -Unique | Where-Object { $currentIds -notcontains $_ })

            if ($missing.Count -gt 0 -and $PSCmdlet.ShouldProcess($Name, "Add $($missing.Count) device(s)")) {
                # The endpoint returns HTTP 500 somewhere between 25 and 50 ids, and applies part
                # of the batch before failing, so requests are kept small and counted per batch.
                $batchSize = 25
                for ($i = 0; $i -lt $missing.Count; $i += $batchSize) {
                    $end = [Math]::Min($i + $batchSize - 1, $missing.Count - 1)
                    $batch = @($missing[$i..$end])
                    try {
                        Add-WUGDeviceGroupMember -GroupId $result.GroupId -DeviceId $batch -Confirm:$false -ErrorAction Stop | Out-Null
                    }
                    catch {
                        Write-Warning "Could not add $($batch.Count) device(s) to '$Name': $($_.Exception.Message)"
                    }
                }

                $verified = @(Get-WUGDeviceGroup -ConfigGroupId $result.GroupId -GroupDevices -GroupDevicesView id -ErrorAction Stop |
                    ForEach-Object { [int]$_.id })
                $result.Added = @($missing | Where-Object { $verified -contains $_ }).Count
                $notAdded = @($missing | Where-Object { $verified -notcontains $_ })
                if ($notAdded.Count -gt 0) {
                    throw "Device group '$Name' is missing device ID(s): $($notAdded -join ', ')."
                }
            }
        }
    }
    catch {
        $result.Error = $_.Exception.Message
        Write-Warning "Could not prepare device group '$Name': $($_.Exception.Message)"
    }

    return $result
}

function Write-DiscoveryStats {
    <#
    .SYNOPSIS
        Prints a discovery push summary.

    .PARAMETER Stats
        Hashtable of counters collected during the push.

    .PARAMETER Title
        Heading shown above the counters.

    .EXAMPLE
        Write-DiscoveryStats -Stats $stats -Title 'Proxmox push complete'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Stats,

        [string]$Title = 'Summary'
    )

    Write-Host ""
    Write-Host "=== $Title ===" -ForegroundColor Cyan
    foreach ($key in ($Stats.Keys | Sort-Object)) {
        $value = $Stats[$key]
        $colour = if ($key -match 'Failed|Error' -and $value -gt 0) { 'Red' } else { 'White' }
        Write-Host ("  {0,-22}: {1}" -f $key, $value) -ForegroundColor $colour
    }
}

# endregion

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBR9yM1k2jVNHu9
# iKSrTmIyDEYmzFjhqWRLIQ8ef4nbM6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAD
# Vpi0suqOJRi94+UQocxedILdYdcXUQQnNQb95Xr45DANBgkqhkiG9w0BAQEFAASC
# AgCVRJBI8KHVu3LEQ/sY1cXB5GVrT4XEC2f4X8S6/rSNxdF5Nh9OSS0Se2arszH1
# 9joWiplxM9TCbRcLIEtKthg12ozIiARpAqPKiy9h9iDbErp2Oe9Y15mSiuoT3AH/
# oBCmvEA87UHd2AMEQ62co3Y0MOgR3XRj+5023orUdmPORgYCpbmbdrLlt/wSK67v
# 3veIzdFqziJuG5LeGCCZYY7bzOVKpW8XXwDf1H4sLtZYkv/jgSdhtm8qQMZhyA6u
# d7bZho0wdu8jRbtq98PyzhSqVsfM9cyqEg6fsF+++tuVrtOrJ1AKGhZFjaAfXJBz
# PvEevO6Dz9VoORpTsiR3YXgwEzRsjtZ9Lom4SWDuNn5l+v7mEdDYWvBJ2s8vGPcH
# Xg0Faog1yHH3qlklhFLuB7/i0GLd8QqAg/bggNtUgTV/t0TZeAmFlLqlUa+wCAdV
# J3WTwoPIFcFgBaGsIgDjcUJPKhwX2rfByHdtpBn97U27aboyMRbKf6GHIIYlN06/
# dIlhibjhzW1CIChUB6LHNMum1SK1E8oNtUf7llxmHyKiQDsTdsbbVLfYNCUBeIJE
# 5AqSeZ+hVnASc4PNSVnrrCBY0KgxnA1RwTjgfSixEFtgWs26EahHVopWs3WS4a7f
# MkBSWm2aXM0SRKAQkWYxwvW1n7Nbs0cNd4Hj8NOYUS5PoKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjIxNDQyMDJaMC8GCSqGSIb3DQEJBDEiBCCbffW8uLEE
# I8+rzOusdOsHUwn6VRdq+IxaG/rxLOr3rzANBgkqhkiG9w0BAQEFAASCAgAmyLrI
# 0+qHPJb8I6Be8hb4SOYmgVoDUJ15ueWyFGYaN0wAyXNxKXaPEED0OQmW9qP/z+xm
# fWrPzQBDHhssC6943FJUUE5H4U1Qz5SxyCWZmnLD82v2GFIQk3dH3wl8Nd24/XEv
# RbNP6Z+zlELwDdyNdPX9rU84yXh6uVk3cRN+H4nheCsxCZdUXqXXHR+eMvy2JV0r
# Hffh1KfJH1RjbmW50W40WjKvXfocIrQS+yTvv/stywNfx5GqHvXF7NfUamY8BmsJ
# 52onYF/y8doFXn0seY7bNbLPUzd0Tf/tKbUhogKeNZ+74neFBn8enjG3a1dkwl0d
# Wv/dZROH51ihBI/5Oax/uXNd8K/7aFAX5hftCee7vvSulz94rCRsA2ectgQadD2L
# 3QKc3bAhpR4z1rvcSk0JJT2Qw/u7euaXLuylYFefpmshpdjhyx8B4mH/QpiLCb/I
# lFrQhxhnEL/RInRe7M3vISEY3h1EhptOrEJafIPpFCGivWAQAMksOOLbOqG7vycS
# Dfm/KNevjHXhX0wqPVomAbWTNFJyZwmnA28RJt7jBZxUe4hS04RjwZOOZ037rNH0
# TZ07dNzCDqCcOAa3cFa4iv4tXTz7tVXhgEU+NO4JWyhm25XhPBMfX9KrLyHyVYpf
# sGeihnUkg4LMQQ4e50lLL22OTvQsiNSg5heMSw==
# SIG # End signature block
