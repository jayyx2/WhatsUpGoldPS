# =============================================================================
# Azure Helpers for WhatsUpGoldPS
#
# Uses the Azure Resource Manager REST API via Invoke-RestMethod (built into PS 5.1).
# Zero external module dependencies.
# =============================================================================

# Enforce TLS 1.2 for Azure management API calls (PS 5.1 defaults to TLS 1.0/1.1)
if ([System.Net.ServicePointManager]::SecurityProtocol -notmatch 'Tls12') {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
}

# --- REMOVED: Az PowerShell module functions ---
# Previously this file contained wrapper functions that required Az.Accounts,
# Az.Resources, Az.Compute, Az.Network, and Az.Monitor. Those have been
# removed in favour of the REST API functions below which have zero external
# dependencies and work identically on any machine with PowerShell 5.1+.

function Get-AzureResourceDetail {
    <#
    .SYNOPSIS
        Builds a detailed summary object for an Azure resource including metrics.
    .DESCRIPTION
        Combines resource metadata with metric data from the REST API into a single
        object suitable for display and attribute creation.
    .PARAMETER Resource
        A resource object from Get-AzureSubscriptionResourcesREST or Get-AzureResourcesREST.
    .PARAMETER SubscriptionName
        The name of the subscription the resource belongs to.
    .PARAMETER SubscriptionId
        The subscription ID the resource belongs to.
    .PARAMETER ResourceGroupName
        The resource group name.
    .PARAMETER IncludeMetrics
        Whether to fetch metric data. Defaults to $true.
    .PARAMETER MaxMetrics
        Maximum number of metrics to retrieve. Defaults to 20.
    .EXAMPLE
        Get-AzureResourceDetail -Resource $resource -SubscriptionName "MySub" -SubscriptionId "xxxx" -ResourceGroupName "myRG"
    #>
    param(
        [Parameter(Mandatory)]$Resource,
        [Parameter(Mandatory)][string]$SubscriptionName,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroupName,
        [bool]$IncludeMetrics = $true,
        [int]$MaxMetrics = 20
    )

    $metricsData = @()
    if ($IncludeMetrics) {
        $metricsData = @(Get-AzureResourceMetricsREST -ResourceId $Resource.ResourceId -MaxMetrics $MaxMetrics)
    }

    $metricsSummary = if ($metricsData.Count -gt 0) {
        ($metricsData | ForEach-Object { "$($_.DisplayName): $($_.LastValue) $($_.Unit)" }) -join "; "
    } else { "No metrics available" }

    [PSCustomObject]@{
        ResourceName      = $Resource.ResourceName
        ResourceId        = $Resource.ResourceId
        ResourceType      = $Resource.ResourceType
        Location          = $Resource.Location
        Kind              = $Resource.Kind
        Sku               = $Resource.Sku
        ProvisioningState = $Resource.ProvisioningState
        Tags              = $Resource.Tags
        SubscriptionName  = $SubscriptionName
        SubscriptionId    = $SubscriptionId
        ResourceGroupName = $ResourceGroupName
        MetricCount       = $metricsData.Count
        MetricsSummary    = $metricsSummary
        Metrics           = $metricsData
    }
}

function Get-AzureDashboard {
    <#
    .SYNOPSIS
        Builds a unified dashboard view of Azure resources across subscriptions.
    .DESCRIPTION
        Enumerates accessible subscriptions via REST API, pre-fetches resources
        and network data at the subscription level for speed, and returns a flat
        collection of resources with metadata suitable for Bootstrap Table display.
    .PARAMETER SubscriptionIds
        Optional array of subscription IDs to limit scope. If omitted, scans all
        enabled subscriptions accessible to the current authenticated session.
    .PARAMETER IncludeMetrics
        Whether to fetch Azure Monitor metrics for each resource. Defaults to $false
        to avoid excessive API calls on large environments.
    .EXAMPLE
        Connect-AzureServicePrincipalREST -TenantId $tid -ApplicationId $aid -ClientSecret $secret
        $data = Get-AzureDashboard -SubscriptionIds $subId
        Export-AzureDashboardHtml -DashboardData $data -OutputPath "C:\Reports\azure.html"
    .OUTPUTS
        PSCustomObject[]
    .NOTES
        Author  : jason@wug.ninja
        Version : 2.0.0
        Date    : 2026-04-07
        Requires: PowerShell 5.1+. Zero external module dependencies.
    .LINK
        https://github.com/jayyx2/WhatsUpGoldPS
    #>
    param(
        [string[]]$SubscriptionIds,
        [bool]$IncludeMetrics = $false
    )

    $subscriptions = Get-AzureSubscriptionsREST | Where-Object { $_.State -eq 'Enabled' }
    if ($SubscriptionIds) {
        $subscriptions = $subscriptions | Where-Object { $_.SubscriptionId -in $SubscriptionIds }
    }

    $results = @()
    foreach ($sub in $subscriptions) {
        Write-Verbose "Processing subscription: $($sub.SubscriptionName)"

        # Bulk pre-fetch resources and network data per subscription
        try {
            $subResources = @(Get-AzureSubscriptionResourcesREST -SubscriptionId $sub.SubscriptionId)
        }
        catch {
            Write-Warning "Failed to list resources for $($sub.SubscriptionName): $($_.Exception.Message)"
            continue
        }

        $netData = $null
        try {
            $netData = Get-AzureNetworkDataREST -SubscriptionId $sub.SubscriptionId
        }
        catch {
            Write-Verbose "Network pre-fetch failed for $($sub.SubscriptionName): $($_.Exception.Message)"
        }

        foreach ($r in $subResources) {
            $rgName = ''
            if ($r.ResourceId -match '/resourceGroups/([^/]+)/') { $rgName = $Matches[1] }

            $ip = "N/A"
            if ($netData) {
                switch -Wildcard ($r.ResourceType) {
                    'Microsoft.Compute/virtualMachines' {
                        if ($netData.VMIPs.ContainsKey($r.ResourceId)) { $ip = $netData.VMIPs[$r.ResourceId] }
                    }
                    'Microsoft.Network/publicIPAddresses' {
                        if ($netData.PIPs.ContainsKey($r.ResourceId)) { $ip = $netData.PIPs[$r.ResourceId] }
                    }
                    'Microsoft.Network/loadBalancers' {
                        if ($netData.LBIPs.ContainsKey($r.ResourceId)) { $ip = $netData.LBIPs[$r.ResourceId] }
                    }
                    'Microsoft.Sql/servers' {
                        try {
                            $fqdn = "$($r.ResourceName).database.windows.net"
                            $resolved = [System.Net.Dns]::GetHostAddresses($fqdn) | Select-Object -First 1
                            if ($resolved) { $ip = $resolved.IPAddressToString }
                        } catch { }
                    }
                    'Microsoft.Web/sites' {
                        try {
                            $fqdn = "$($r.ResourceName).azurewebsites.net"
                            $resolved = [System.Net.Dns]::GetHostAddresses($fqdn) | Select-Object -First 1
                            if ($resolved) { $ip = $resolved.IPAddressToString }
                        } catch { }
                    }
                    default {
                        try {
                            $resolved = [System.Net.Dns]::GetHostAddresses($r.ResourceName) | Select-Object -First 1
                            if ($resolved) { $ip = $resolved.IPAddressToString }
                        } catch { }
                    }
                }
            } else {
                try { $ip = Resolve-AzureResourceIPREST -Resource $r -SubscriptionId $sub.SubscriptionId; if (-not $ip) { $ip = "N/A" } } catch {}
            }

            $metricsSummary = "N/A"
            if ($IncludeMetrics) {
                try {
                    $metrics = @(Get-AzureResourceMetricsREST -ResourceId $r.ResourceId -MaxMetrics 5)
                    if ($metrics.Count -gt 0) {
                        $metricsSummary = ($metrics | ForEach-Object { "$($_.DisplayName): $($_.LastValue)" }) -join "; "
                    }
                }
                catch {}
            }

            $results += [PSCustomObject]@{
                ResourceName      = $r.ResourceName
                ResourceType      = ($r.ResourceType -split '/')[-1]
                ProvisioningState = $r.ProvisioningState
                IPAddress         = $ip
                Location          = $r.Location
                Subscription      = $sub.SubscriptionName
                ResourceGroup     = $rgName
                Kind              = $r.Kind
                Sku               = $r.Sku
                Tags              = $r.Tags
                Metrics           = $metricsSummary
            }
        }
    }

    return $results
}

function Export-AzureDashboardHtml {
    <#
    .SYNOPSIS
        Renders Azure dashboard data into a self-contained HTML file.
    .DESCRIPTION
        Takes the output of Get-AzureDashboard and generates a Bootstrap-based
        HTML report with sortable, searchable, and exportable tables. The report
        uses Bootstrap 5 and Bootstrap-Table for interactive filtering, sorting,
        column toggling, and CSV/JSON export.
    .PARAMETER DashboardData
        Array of PSCustomObject from Get-AzureDashboard containing Azure resource details.
    .PARAMETER OutputPath
        File path for the output HTML file. Parent directory must exist.
    .PARAMETER ReportTitle
        Title shown in the report header. Defaults to "Azure Dashboard".
    .PARAMETER TemplatePath
        Optional path to a custom HTML template. If omitted, uses the
        Azure-Dashboard-Template.html in the same directory as this script.
    .EXAMPLE
        $data = Get-AzureDashboard
        Export-AzureDashboardHtml -DashboardData $data -OutputPath "C:\Reports\azure.html"

        Exports the dashboard data to an HTML file using the default template.
    .EXAMPLE
        Export-AzureDashboardHtml -DashboardData $data -OutputPath "$env:TEMP\azure.html" -ReportTitle "Prod Azure"

        Exports with a custom report title.
    .EXAMPLE
        Connect-AzureServicePrincipalREST -TenantId $tid -ApplicationId $aid -ClientSecret $secret
        $data = Get-AzureDashboard -SubscriptionIds $subId -IncludeMetrics $true
        Export-AzureDashboardHtml -DashboardData $data -OutputPath "C:\Reports\azure.html"
        Start-Process "C:\Reports\azure.html"

        Full pipeline: authenticate, gather with metrics, export, and open the report in a browser.
    .OUTPUTS
        System.Void
        Writes an HTML file to the path specified by OutputPath.
    .NOTES
        Author  : jason@wug.ninja
        Version : 1.0.0
        Date    : 2025-07-15
        Requires: PowerShell 5.1+, Azure-Dashboard-Template.html in the script directory.
    .LINK
        https://github.com/jayyx2/WhatsUpGoldPS
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$DashboardData,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$ReportTitle = "Azure Dashboard",
        [string]$TemplatePath
    )

    if (-not $TemplatePath) {
        $TemplatePath = Join-Path $PSScriptRoot "Azure-Dashboard-Template.html"
    }

    if (-not (Test-Path $TemplatePath)) {
        throw "HTML template not found at $TemplatePath"
    }

    $firstObj = $DashboardData | Select-Object -First 1
    $columns = @()
    foreach ($prop in $firstObj.PSObject.Properties) {
        $col = @{
            field      = $prop.Name
            title      = ($prop.Name -creplace '([A-Z])', ' $1').Trim()
            sortable   = $true
            searchable = $true
        }
        if ($prop.Name -eq 'ProvisioningState') {
            $col.formatter = 'formatState'
        }
        $columns += $col
    }

    $columnsJson = $columns | ConvertTo-Json -Depth 5 -Compress
    $dataJson    = $DashboardData | ConvertTo-Json -Depth 5 -Compress

    $tableConfig = @"
        columns: $columnsJson,
        data: $dataJson
"@

    $html = Get-Content -Path $TemplatePath -Raw
    $html = $html -replace 'replaceThisHere', $tableConfig
    $html = $html -replace 'ReplaceYourReportNameHere', $ReportTitle
    $html = $html -replace 'ReplaceUpdateTimeHere', (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

    Set-Content -Path $OutputPath -Value $html -Encoding UTF8
    Write-Verbose "Azure Dashboard HTML written to $OutputPath"
}

# =============================================================================
# REST API Functions
# Uses Azure Resource Manager REST API via Invoke-RestMethod (built into PS 5.1)
# =============================================================================

# Script-scoped token cache for REST API calls
if (-not (Get-Variable -Name '_AzureRESTToken' -Scope Script -ErrorAction SilentlyContinue)) {
    $script:_AzureRESTToken = $null
    $script:_AzureRESTTokenExpiry = [datetime]::MinValue
}

function Connect-AzureServicePrincipalREST {
    <#
    .SYNOPSIS
        Authenticates to Azure via OAuth2 client_credentials and caches the token.
    .DESCRIPTION
        Posts to the Azure AD token endpoint using a service principal's
        Application ID and Client Secret. Caches the bearer token in script
        scope so subsequent REST helper calls can reuse it.
    .PARAMETER TenantId
        The Azure AD tenant (directory) ID.
    .PARAMETER ApplicationId
        The Application (client) ID of the service principal.
    .PARAMETER ClientSecret
        The client secret string for the service principal.
    .EXAMPLE
        Connect-AzureServicePrincipalREST -TenantId $tid -ApplicationId $aid -ClientSecret $secret
    #>
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$ApplicationId,
        [Parameter(Mandatory)][string]$ClientSecret
    )

    $tokenUri = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"
    $body = @{
        grant_type    = 'client_credentials'
        client_id     = $ApplicationId
        client_secret = $ClientSecret
        scope         = 'https://management.azure.com/.default'
    }

    try {
        $resp = Invoke-RestMethod -Uri $tokenUri -Method POST -Body $body -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop
        $script:_AzureRESTToken = $resp.access_token
        $script:_AzureRESTTokenExpiry = (Get-Date).AddSeconds($resp.expires_in - 60)
        Write-Verbose "Authenticated to Azure tenant $TenantId via REST (token valid for $($resp.expires_in)s)"
        return @{ TenantId = $TenantId; ApplicationId = $ApplicationId }
    }
    catch {
        throw "Failed to authenticate to Azure via REST: $($_.Exception.Message)"
    }
}

function Invoke-AzureREST {
    <#
    .SYNOPSIS
        Internal helper -- calls an Azure ARM REST endpoint with the cached token.
    .PARAMETER Uri
        Full URI to call.
    .PARAMETER Method
        HTTP method. Defaults to GET.
    .PARAMETER Body
        Request body (string or hashtable). Hashtables are auto-converted to JSON.
        Content-Type is set to application/json when Body is provided.
    .PARAMETER ApiVersion
        Appended as ?api-version= query parameter if the Uri does not already contain one.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [string]$Method = 'GET',
        $Body,
        [string]$ApiVersion
    )

    if (-not $script:_AzureRESTToken -or (Get-Date) -ge $script:_AzureRESTTokenExpiry) {
        throw "Azure REST token is not set or expired. Call Connect-AzureServicePrincipalREST first."
    }

    if ($ApiVersion -and $Uri -notmatch 'api-version=') {
        $sep = if ($Uri.Contains('?')) { '&' } else { '?' }
        $Uri = "${Uri}${sep}api-version=${ApiVersion}"
    }
    $initialUri = $null
    if (-not [uri]::TryCreate($Uri, [UriKind]::Absolute, [ref]$initialUri) -or
        $initialUri.Scheme -ne 'https' -or $initialUri.UserInfo -or $initialUri.Fragment) {
        throw 'Azure REST requests require an absolute HTTPS URL without user info or fragments.'
    }

    # Re-enforce TLS 1.2 before every request (PS 5.1 can lose the setting
    # when other code or .NET ServicePoints negotiate a different protocol).
    if ([System.Net.ServicePointManager]::SecurityProtocol -notmatch 'Tls12') {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    }

    $headers = @{ Authorization = "Bearer $($script:_AzureRESTToken)" }

    # Build Invoke-RestMethod splat
    $irmSplat = @{
        Uri     = $null
        Method  = $Method
        Headers = $headers
        ErrorAction = 'Stop'
    }
    if ($Body) {
        $jsonBody = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 20 }
        $irmSplat['Body'] = $jsonBody
        $irmSplat['ContentType'] = 'application/json'
    }

    # Handle pagination (nextLink)
    $allValues = @()
    $currentUri = $Uri
    $maxRetries = 2
    $seenUris = @{}
    $pageCount = 0
    do {
        $pageUri = $null
        if (-not [uri]::TryCreate($currentUri, [UriKind]::Absolute, [ref]$pageUri) -or
            $pageUri.Scheme -ne 'https' -or $pageUri.Host -ine $initialUri.Host -or
            $pageUri.Port -ne $initialUri.Port -or $pageUri.UserInfo -or $pageUri.Fragment) {
            throw 'Azure REST returned an invalid or cross-origin continuation URL.'
        }
        if ($seenUris.ContainsKey($pageUri.AbsoluteUri) -or $pageCount -ge 10000) {
            throw 'Azure REST pagination repeated or exceeded its page limit.'
        }
        $seenUris[$pageUri.AbsoluteUri] = $true
        $pageCount++
        $irmSplat['Uri'] = $currentUri
        $lastErr = $null
        for ($attempt = 1; $attempt -le $maxRetries; $attempt++) {
            try {
                $resp = Invoke-RestMethod @irmSplat
                $lastErr = $null
                break
            }
            catch {
                $lastErr = $_
                $errMsg = "$($_.Exception.Message)"
                # Retry on transient connection errors (TLS reset, connection closed)
                if ($errMsg -match 'underlying connection was closed|unexpected error occurred on a send|unable to connect' -and $attempt -lt $maxRetries) {
                    Write-Verbose "Connection error on attempt $attempt, retrying: $errMsg"
                    # Force TLS 1.2 exclusively for the retry (remove TLS 1.0/1.1)
                    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
                }
                else {
                    throw
                }
            }
        }
        if ($lastErr) { throw $lastErr }

        if (-not $resp -and $Method -eq 'GET') { throw 'Azure REST returned an empty response.' }
        if (-not $resp -or -not $resp.PSObject.Properties['value'] -or $resp.value -isnot [array]) {
            if ($pageCount -gt 1 -or ($resp -and $resp.nextLink)) {
                throw 'Azure REST returned an invalid pagination response.'
            }
            if ($resp -and $resp.value) { return $resp.value }
            return $resp
        }
        $allValues += $resp.value
        $currentUri = $resp.nextLink
    } while ($currentUri)

    return $allValues
}

function Get-AzureSubscriptionsREST {
    <#
    .SYNOPSIS
        Returns all accessible Azure subscriptions via REST API.
    .EXAMPLE
        Get-AzureSubscriptionsREST
    .EXAMPLE
        Get-AzureSubscriptionsREST | Where-Object { $_.State -eq "Enabled" }
    #>

    $subs = Invoke-AzureREST -Uri 'https://management.azure.com/subscriptions' -ApiVersion '2022-12-01'
    foreach ($sub in $subs) {
        [PSCustomObject]@{
            SubscriptionId   = "$($sub.subscriptionId)"
            SubscriptionName = "$($sub.displayName)"
            State            = "$($sub.state)"
            TenantId         = "$($sub.tenantId)"
        }
    }
}

function Get-AzureResourceGroupsREST {
    <#
    .SYNOPSIS
        Returns all resource groups in a subscription via REST API.
    .PARAMETER SubscriptionId
        The subscription ID to query.
    .EXAMPLE
        Get-AzureResourceGroupsREST -SubscriptionId "xxxx-yyyy"
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId
    )

    $rgs = Invoke-AzureREST -Uri "https://management.azure.com/subscriptions/$SubscriptionId/resourcegroups" -ApiVersion '2024-03-01'
    foreach ($rg in $rgs) {
        $tags = ''
        if ($rg.tags -and $rg.tags -is [PSCustomObject]) {
            $tags = ($rg.tags.PSObject.Properties | Where-Object { $_.Name -ne '' } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; '
        }
        [PSCustomObject]@{
            ResourceGroupName = "$($rg.name)"
            Location          = "$($rg.location)"
            ProvisioningState = "$($rg.properties.provisioningState)"
            Tags              = $tags
        }
    }
}

function Get-AzureResourcesREST {
    <#
    .SYNOPSIS
        Returns all resources within a resource group via REST API.
    .PARAMETER SubscriptionId
        The subscription ID.
    .PARAMETER ResourceGroupName
        The name of the resource group to enumerate.
    .EXAMPLE
        Get-AzureResourcesREST -SubscriptionId "xxxx" -ResourceGroupName "Production-RG"
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroupName
    )

    $uri = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/resources"
    $resources = Invoke-AzureREST -Uri $uri -ApiVersion '2024-03-01'
    foreach ($r in $resources) {
        $provState = 'N/A'
        if ($r.properties -and $r.properties.provisioningState) {
            $provState = "$($r.properties.provisioningState)"
        }
        $tags = ''
        if ($r.tags -and $r.tags -is [PSCustomObject]) {
            $tags = ($r.tags.PSObject.Properties | Where-Object { $_.Name -ne '' } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; '
        }
        [PSCustomObject]@{
            ResourceName      = "$($r.name)"
            ResourceId        = "$($r.id)"
            ResourceType      = "$($r.type)"
            Location          = "$($r.location)"
            Kind              = if ($r.kind) { "$($r.kind)" } else { 'N/A' }
            Sku               = if ($r.sku -and $r.sku.name) { "$($r.sku.name)" } else { 'N/A' }
            ProvisioningState = $provState
            Tags              = $tags
        }
    }
}

function Get-AzureSubscriptionResourcesREST {
    <#
    .SYNOPSIS
        Returns all resources across all resource groups in a subscription via
        a single REST call (faster than per-RG enumeration).
    .PARAMETER SubscriptionId
        The subscription ID.
    .EXAMPLE
        Get-AzureSubscriptionResourcesREST -SubscriptionId "xxxx"
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId
    )

    $uri = "https://management.azure.com/subscriptions/$SubscriptionId/resources"
    $resources = Invoke-AzureREST -Uri $uri -ApiVersion '2024-03-01'
    foreach ($r in $resources) {
        $provState = 'N/A'
        if ($r.properties -and $r.properties.provisioningState) {
            $provState = "$($r.properties.provisioningState)"
        }
        $tags = ''
        if ($r.tags -and $r.tags -is [PSCustomObject]) {
            $tags = ($r.tags.PSObject.Properties | Where-Object { $_.Name -ne '' } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; '
        }
        [PSCustomObject]@{
            ResourceName      = "$($r.name)"
            ResourceId        = "$($r.id)"
            ResourceType      = "$($r.type)"
            Location          = "$($r.location)"
            Kind              = if ($r.kind) { "$($r.kind)" } else { 'N/A' }
            Sku               = if ($r.sku -and $r.sku.name) { "$($r.sku.name)" } else { 'N/A' }
            ProvisioningState = $provState
            Tags              = $tags
        }
    }
}

function Get-AzureNetworkDataREST {
    <#
    .SYNOPSIS
        Pre-fetches all NICs, public IPs, and load balancers in a subscription
        and returns IP lookup hashtables for fast resolution without per-resource
        API calls.
    .PARAMETER SubscriptionId
        The subscription ID.
    .OUTPUTS
        Hashtable with keys: VMIPs, PIPs, LBIPs
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId
    )

    $baseUri = "https://management.azure.com/subscriptions/$SubscriptionId/providers/Microsoft.Network"
    $apiVer  = '2024-01-01'

    # 1) Public IP addresses
    $pipLookup = @{}
    try {
        $pips = @(Invoke-AzureREST -Uri "$baseUri/publicIPAddresses" -ApiVersion $apiVer)
        foreach ($pip in $pips) {
            if ($pip.properties.ipAddress -and $pip.properties.ipAddress -ne 'Not Assigned') {
                $pipLookup[$pip.id] = "$($pip.properties.ipAddress)"
            }
        }
    }
    catch { Write-Verbose "Could not pre-fetch public IPs: $_" }

    # 2) Network interfaces -> VM IP mapping
    $vmIpLookup = @{}
    try {
        $nics = @(Invoke-AzureREST -Uri "$baseUri/networkInterfaces" -ApiVersion $apiVer)
        foreach ($nic in $nics) {
            $vmId = $null
            if ($nic.properties.virtualMachine -and $nic.properties.virtualMachine.id) {
                $vmId = $nic.properties.virtualMachine.id
            }
            if (-not $vmId) { continue }

            $privateIp = $null
            $publicIp  = $null
            if ($nic.properties.ipConfigurations) {
                foreach ($ipConfig in $nic.properties.ipConfigurations) {
                    if (-not $privateIp -and $ipConfig.properties.privateIPAddress) {
                        $privateIp = "$($ipConfig.properties.privateIPAddress)"
                    }
                    if (-not $publicIp -and $ipConfig.properties.publicIPAddress -and $ipConfig.properties.publicIPAddress.id) {
                        $pipId = $ipConfig.properties.publicIPAddress.id
                        if ($pipLookup.ContainsKey($pipId)) {
                            $publicIp = $pipLookup[$pipId]
                        }
                    }
                }
            }
            if (-not $vmIpLookup.ContainsKey($vmId)) {
                $vmIpLookup[$vmId] = if ($publicIp) { $publicIp } else { $privateIp }
            }
        }
    }
    catch { Write-Verbose "Could not pre-fetch NICs: $_" }

    # 3) Load balancers
    $lbIpLookup = @{}
    try {
        $lbs = @(Invoke-AzureREST -Uri "$baseUri/loadBalancers" -ApiVersion $apiVer)
        foreach ($lb in $lbs) {
            if ($lb.properties.frontendIPConfigurations) {
                foreach ($feConfig in $lb.properties.frontendIPConfigurations) {
                    if ($feConfig.properties.publicIPAddress -and $feConfig.properties.publicIPAddress.id) {
                        $pipId = $feConfig.properties.publicIPAddress.id
                        if ($pipLookup.ContainsKey($pipId)) {
                            $lbIpLookup[$lb.id] = $pipLookup[$pipId]
                            break
                        }
                    }
                    if (-not $lbIpLookup.ContainsKey($lb.id) -and $feConfig.properties.privateIPAddress) {
                        $lbIpLookup[$lb.id] = "$($feConfig.properties.privateIPAddress)"
                    }
                }
            }
        }
    }
    catch { Write-Verbose "Could not pre-fetch load balancers: $_" }

    return @{
        VMIPs = $vmIpLookup
        PIPs  = $pipLookup
        LBIPs = $lbIpLookup
    }
}

function Resolve-AzureResourceIPREST {
    <#
    .SYNOPSIS
        Attempts to resolve an IP address for an Azure resource via REST API.
    .DESCRIPTION
        For VMs, queries the network interface REST endpoints. For App Services,
        SQL, and other resources, attempts DNS resolution.
    .PARAMETER Resource
        A resource object from Get-AzureResourcesREST.
    .PARAMETER SubscriptionId
        The subscription ID (needed for VM NIC lookups).
    .EXAMPLE
        Resolve-AzureResourceIPREST -Resource $resource -SubscriptionId "xxxx"
    #>
    param(
        [Parameter(Mandatory)]$Resource,
        [string]$SubscriptionId
    )

    $ip = $null

    switch -Wildcard ($Resource.ResourceType) {
        "Microsoft.Compute/virtualMachines" {
            try {
                # Get VM details to find NIC references
                $vmUri = "https://management.azure.com$($Resource.ResourceId)"
                $vm = Invoke-AzureREST -Uri $vmUri -ApiVersion '2024-03-01'
                if ($vm.properties.networkProfile.networkInterfaces) {
                    foreach ($nicRef in $vm.properties.networkProfile.networkInterfaces) {
                        $nicUri = "https://management.azure.com$($nicRef.id)"
                        $nic = Invoke-AzureREST -Uri $nicUri -ApiVersion '2024-01-01'
                        if ($nic.properties.ipConfigurations) {
                            foreach ($ipConfig in $nic.properties.ipConfigurations) {
                                # Prefer public IP
                                if ($ipConfig.properties.publicIPAddress) {
                                    $pubUri = "https://management.azure.com$($ipConfig.properties.publicIPAddress.id)"
                                    try {
                                        $pubIp = Invoke-AzureREST -Uri $pubUri -ApiVersion '2024-01-01'
                                        if ($pubIp.properties.ipAddress -and $pubIp.properties.ipAddress -ne 'Not Assigned') {
                                            $ip = $pubIp.properties.ipAddress
                                            break
                                        }
                                    }
                                    catch { }
                                }
                                # Fall back to private IP
                                if (-not $ip -and $ipConfig.properties.privateIPAddress) {
                                    $ip = $ipConfig.properties.privateIPAddress
                                }
                            }
                        }
                        if ($ip) { break }
                    }
                }
            }
            catch {
                Write-Verbose "Could not resolve VM IP via REST for $($Resource.ResourceName): $($_.Exception.Message)"
            }
        }
        "Microsoft.Network/publicIPAddresses" {
            try {
                $pubUri = "https://management.azure.com$($Resource.ResourceId)"
                $pubIp = Invoke-AzureREST -Uri $pubUri -ApiVersion '2024-01-01'
                if ($pubIp.properties.ipAddress -and $pubIp.properties.ipAddress -ne 'Not Assigned') {
                    $ip = $pubIp.properties.ipAddress
                }
            }
            catch {
                Write-Verbose "Could not resolve public IP via REST for $($Resource.ResourceName): $($_.Exception.Message)"
            }
        }
        "Microsoft.Sql/servers" {
            try {
                $fqdn = "$($Resource.ResourceName).database.windows.net"
                $resolved = [System.Net.Dns]::GetHostAddresses($fqdn) | Select-Object -First 1
                if ($resolved) { $ip = $resolved.IPAddressToString }
            }
            catch {
                Write-Verbose "Could not resolve SQL server FQDN for $($Resource.ResourceName): $($_.Exception.Message)"
            }
        }
        "Microsoft.Web/sites" {
            try {
                $fqdn = "$($Resource.ResourceName).azurewebsites.net"
                $resolved = [System.Net.Dns]::GetHostAddresses($fqdn) | Select-Object -First 1
                if ($resolved) { $ip = $resolved.IPAddressToString }
            }
            catch {
                Write-Verbose "Could not resolve App Service FQDN for $($Resource.ResourceName): $($_.Exception.Message)"
            }
        }
        "Microsoft.Network/loadBalancers" {
            try {
                $lbUri = "https://management.azure.com$($Resource.ResourceId)"
                $lb = Invoke-AzureREST -Uri $lbUri -ApiVersion '2024-01-01'
                if ($lb.properties.frontendIPConfigurations) {
                    foreach ($feConfig in $lb.properties.frontendIPConfigurations) {
                        # Prefer public IP
                        if ($feConfig.properties.publicIPAddress) {
                            try {
                                $pubUri = "https://management.azure.com$($feConfig.properties.publicIPAddress.id)"
                                $pubIp = Invoke-AzureREST -Uri $pubUri -ApiVersion '2024-01-01'
                                if ($pubIp.properties.ipAddress -and $pubIp.properties.ipAddress -ne 'Not Assigned') {
                                    $ip = $pubIp.properties.ipAddress
                                    break
                                }
                            }
                            catch { }
                        }
                        # Fall back to private IP
                        if (-not $ip -and $feConfig.properties.privateIPAddress) {
                            $ip = $feConfig.properties.privateIPAddress
                        }
                        if ($ip) { break }
                    }
                }
            }
            catch {
                Write-Verbose "Could not resolve Load Balancer IP via REST for $($Resource.ResourceName): $($_.Exception.Message)"
            }
        }
        default {
            try {
                $resolved = [System.Net.Dns]::GetHostAddresses($Resource.ResourceName) | Select-Object -First 1
                if ($resolved) { $ip = $resolved.IPAddressToString }
            }
            catch {
                Write-Verbose "No IP resolution available for $($Resource.ResourceType) : $($Resource.ResourceName)"
            }
        }
    }

    return $ip
}

function Get-AzureResourceMetricsREST {
    <#
    .SYNOPSIS
        Returns metric definitions and recent values for an Azure resource via REST API.
    .PARAMETER ResourceId
        The full Azure resource ID.
    .PARAMETER MaxMetrics
        Maximum number of metrics to retrieve. Defaults to 20.
    .EXAMPLE
        Get-AzureResourceMetricsREST -ResourceId "/subscriptions/xxxx/resourceGroups/myRG/providers/Microsoft.Compute/virtualMachines/myVM"
    #>
    param(
        [Parameter(Mandatory)][string]$ResourceId,
        [int]$MaxMetrics = 20
    )

    $metrics = @()
    try {
        # Get metric definitions
        $defUri = "https://management.azure.com${ResourceId}/providers/Microsoft.Insights/metricDefinitions"
        $definitions = Invoke-AzureREST -Uri $defUri -ApiVersion '2024-02-01'
        if (-not $definitions) { return $metrics }

        $definitions = @($definitions) | Select-Object -First $MaxMetrics

        foreach ($def in $definitions) {
            $metricName = $def.name.value
            $displayName = $def.name.localizedValue
            $metricUnit = "$($def.unit)"
            $primaryAgg = if ($def.primaryAggregationType) { "$($def.primaryAggregationType)" } else { "Average" }

            try {
                $endTime = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                $startTime = (Get-Date).AddHours(-1).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                $metricUri = "https://management.azure.com${ResourceId}/providers/Microsoft.Insights/metrics"
                $metricUri += "?api-version=2024-02-01&metricnames=$([uri]::EscapeDataString($metricName))"
                $metricUri += "&timespan=${startTime}/${endTime}&interval=PT5M&aggregation=$primaryAgg"

                $metricResp = Invoke-AzureREST -Uri $metricUri
                $lastValue = 'N/A'
                if ($metricResp.value -and $metricResp.value[0].timeseries) {
                    $dataPoints = $metricResp.value[0].timeseries[0].data
                    if ($dataPoints) {
                        $aggLower = $primaryAgg.Substring(0,1).ToLower() + $primaryAgg.Substring(1)
                        $latest = $dataPoints | Where-Object { $null -ne $_.$aggLower } | Select-Object -Last 1
                        if ($latest) {
                            $lastValue = "$([math]::Round($latest.$aggLower, 4))"
                        }
                    }
                }

                $metrics += [PSCustomObject]@{
                    MetricName  = $metricName
                    DisplayName = $displayName
                    Unit        = $metricUnit
                    Aggregation = $primaryAgg
                    LastValue   = $lastValue
                }
            }
            catch {
                Write-Verbose "Could not retrieve metric $metricName via REST: $($_.Exception.Message)"
            }
        }
    }
    catch {
        Write-Verbose "Could not retrieve metric definitions via REST for $ResourceId : $($_.Exception.Message)"
    }

    return $metrics
}

function Get-AzureResourceHealthREST {
    <#
    .SYNOPSIS
        Returns the health/availability status for one or more Azure resources.
    .DESCRIPTION
        Queries the Azure Resource Health API to get the current availability
        status of each resource. Works for any resource type that supports
        Microsoft.ResourceHealth.

        Returns: Available, Unavailable, Degraded, or Unknown.

        For VMs, also queries the instance view to get the power state
        (Running, Stopped, Deallocated, etc.).
    .PARAMETER ResourceId
        One or more full Azure resource IDs.
    .EXAMPLE
        Get-AzureResourceHealthREST -ResourceId '/subscriptions/.../providers/Microsoft.Compute/virtualMachines/myvm'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [string[]]$ResourceId
    )

    process {
        foreach ($resId in $ResourceId) {
            $healthStatus = 'Unknown'
            $healthReason = ''
            $powerState   = ''

            # Resource Health API
            try {
                $healthUri = "https://management.azure.com${resId}/providers/Microsoft.ResourceHealth/availabilityStatuses/current"
                $healthResp = Invoke-AzureREST -Uri $healthUri -ApiVersion '2023-07-01-preview'
                if ($healthResp.properties) {
                    $healthStatus = "$($healthResp.properties.availabilityState)"
                    $healthReason = "$($healthResp.properties.summary)"
                }
            }
            catch {
                Write-Verbose "Resource Health not available for ${resId}: $_"
            }

            # VM instance view for power state
            if ($resId -match 'Microsoft\.Compute/virtualMachines') {
                try {
                    $ivUri = "https://management.azure.com${resId}/instanceView"
                    $ivResp = Invoke-AzureREST -Uri $ivUri -ApiVersion '2024-03-01'
                    if ($ivResp.statuses) {
                        $pwStatus = $ivResp.statuses | Where-Object { $_.code -match '^PowerState/' } | Select-Object -First 1
                        if ($pwStatus) {
                            $powerState = ($pwStatus.code -replace 'PowerState/', '')
                        }
                    }
                }
                catch {
                    Write-Verbose "VM instanceView not available for ${resId}: $_"
                }
            }

            [PSCustomObject]@{
                ResourceId   = $resId
                ResourceName = ($resId -split '/')[-1]
                Health       = $healthStatus
                Reason       = $healthReason
                PowerState   = $powerState
            }
        }
    }
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCALY7LPn014IIpO
# FoCEiPfiWjG6OH3YEJ/AVfV508p326CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBf
# JVS+N3wW7qjxEkp3Qnj9IfEv9x6N6rgPGFQygPuVtzANBgkqhkiG9w0BAQEFAASC
# AgCFcGuOBlVCDo5m5AaJlp6wVG+ZKpvrGc1B3HUAagE/kGwUdE+astyAgxcqeAAV
# Wlh7H3Ns9Um3koNoRViQIOBeSLbJss3qx2OwwU4Y0EoK075Or01+CcVhasnDvLYb
# Qmn68ikUg5sCyhQBgFLHad/wu8mt2zHI9mTFL1T7xb9Bbm8DUu7cpA0LzS7XJWga
# KAh8OvywtIcgDNjX30teyL//RRFh0AJQGbsckJ1Ku1FD2JcwqNbPCoP2dZ1tFfkc
# 4ZLafg2DduMxj5Z9/G390bz8CzpNWqt2b161IVoTSgadDLVt0opn4BL3uw65/ejR
# SXWzGofN9eZCN84vLP/nIsT3eWFme4VJ6CyMTbqW15KFQ7qmpV6FsoQRABdIZmV9
# glPbXbzb1QX2T3rsyJIHPF8hiKJWoCnakHZggPlmRSUBakUiMtlfwN4OW6gMK1x8
# moxSP2irxu6ZZRnFrG2+lQ7L1A2zrVIx6iaapatrjaZl+4Pd6TOqALKccZ7qnlTt
# ergYOHZxqyjCtlP64j5pYqXDirHJZnDsT+dk8LjUbZmFbGQmUpT4t5J6RXCmwHM5
# G5b5p3mjJ/MP8NQjJQNYiGM9i+QglVwIPmXJ3Zl7bTqq4LwuPjm9g2VQMvq4Sh+Q
# Hwe1QEVCXxWFBq2ubAqBAYjSF2b3fqLXTnZCnwSLNF+0jaGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDEyMzI0MjdaMC8GCSqGSIb3DQEJBDEiBCAwpiv+fLDa
# YMRULZu7npeR9m8vfwFd6L34/m3t0jU9tzANBgkqhkiG9w0BAQEFAASCAgCkhTWt
# yAx+2fYdWIrw+Hu8vYJsK8r2xE+Z+ji9r+Y1GzCQfQrjWZKexrRUHVikNZzyY+Tb
# /mO+Xj42gVQvGu3mE4Tjm7MpvDaIXnNxkeNLFW9nwX8PHY+iv96U6bS+EcC7rMd7
# HOHMAaeCVix6Vz+7BPXl4L9qWmeapHURc7zkArS3b20MQrUyDDCz3MayFCZ5ol8Q
# Vnt33eOUDij6Tr+SY3dm68en0Mo4zT/JOj2WAftIfTU7He7AdIk3gQslf1J81pRX
# RZWHZkeIyqi6drRPL+ZoEmkIqT8N+2PUnt16tZp3FkfGBfiXpqdQUSaNZDNnN4dJ
# cHReH8kW5YWrrFp8ZDH4+AkZAGsJ2WFn/4T9yMWut5cxnYQVeovLuc1TDirGpsg+
# In/7xEbOQC/tn3dtt8GvLdETxl/A2JkpCnpaC3RWQRsXzvpFn7eQn77ncLO3WHIX
# 0CYkUAATuYTibE2RfBe4qizBP4IXHCyJmyg6R+Ze3TVLJ1o4BbX8kPOWesgoLvc3
# jGdgNoyLQb/8GAw1C1EWBHlPPNZiLD1hE8IE+IuLl2cT7XONG0dHRICpA5uVkKFK
# lj5HZUP81xmaCksshCRYhyLgJVBVCVwbdUpOa+GLQaXIs0RohK6vtHghpScjgN6l
# c1j+JnzDosqVKqm1WJFs5jkbfGqZvAm/0fJh3Q==
# SIG # End signature block
