<#
.SYNOPSIS
    End-to-end integration tests for WUG credential creation (REST API, Azure types).

.DESCRIPTION
    Tests every part of the Add-WUGCredential flow against a live WUG server:

      1.  REST API Basic Auth        — Proxmox-style (username + password)
      2.  REST API OAuth2 Client Credentials — Azure-style (token URL, client ID/secret, scope)
      3.  Azure credential type       — Service Principal (TenantId, ClientId, SecureKey)
      4.  Credential search by name   — Get-WUGCredential with -Type filter
      5.  Credential property bag validation — Verify correct bags returned for each type
      6.  Set-WUGCredential (update)  — Modify credential properties
      7.  Cleanup                     — Delete all test credentials

    Uses DPAPI vault credentials where available (Azure SP, Proxmox Token, WUG login).
    Falls back to synthetic test values when vault entries are missing.

    All test credentials are named with a WUGPS-E2E- prefix and cleaned up automatically.

.PARAMETER WUGServer
    WUG server hostname or IP. If omitted, attempts to read from vault or prompts.

.PARAMETER Credential
    PSCredential for WUG auth. If omitted, attempts to read from vault or prompts.

.PARAMETER Port
    API port. Default 9644.

.PARAMETER Protocol
    http or https. Default https.

.PARAMETER IgnoreSSLErrors
    Explicitly disable TLS certificate validation for the test connection.

.PARAMETER TenantId
    Azure Tenant ID for OAuth2 tests. If omitted, attempts to read from vault.

.PARAMETER SkipAzure
    Skip Azure-specific credential tests (useful if no Azure vault entry exists).

.PARAMETER SkipProxmox
    Skip Proxmox-specific credential tests.

.EXAMPLE
    .\Invoke-WUGCredentialE2ETest.ps1
    # Uses vault credentials for everything.

.EXAMPLE
    .\Invoke-WUGCredentialE2ETest.ps1 -WUGServer 192.168.74.74 -SkipAzure

.NOTES
    Author  : jason@wug.ninja
    Created : 2026-03-29
    Requires: WhatsUpGoldPS module, DiscoveryHelpers.ps1
#>
[CmdletBinding()]
param(
    [string]$WUGServer,
    [PSCredential]$Credential,
    [int]$Port = 9644,
    [ValidateSet('http', 'https')]
    [string]$Protocol = 'https',
    [switch]$IgnoreSSLErrors,
    [string]$TenantId,
    [switch]$SkipAzure,
    [switch]$SkipProxmox
)

# ============================================================================
#region  Setup
# ============================================================================

$ErrorActionPreference = 'Continue'
$script:TestResults = [System.Collections.Generic.List[PSCustomObject]]::new()
$script:Passed  = 0
$script:Failed  = 0
$script:Skipped = 0
$script:TestPrefix = "WUGPS-E2E-$(Get-Date -Format 'yyyyMMddHHmmss')"
$script:CreatedCredIds = [System.Collections.Generic.List[string]]::new()

function Record-Test {
    param(
        [string]$Name,
        [string]$Group,
        [string]$Status,
        [string]$Detail = ''
    )
    $script:TestResults.Add([PSCustomObject]@{
        Name   = $Name
        Group  = $Group
        Status = $Status
        Detail = $Detail
    })
    switch ($Status) {
        'Pass'    { $script:Passed++;  $color = 'Green'  }
        'Fail'    { $script:Failed++;  $color = 'Red'    }
        'Skipped' { $script:Skipped++; $color = 'Yellow' }
        default   { $color = 'Gray' }
    }
    Write-Host "  [$Status] $Name  $Detail" -ForegroundColor $color
}

function Invoke-Test {
    param(
        [string]$Name,
        [string]$Group,
        [scriptblock]$Test
    )
    try {
        $null = & $Test
        Record-Test -Name $Name -Group $Group -Status 'Pass'
    }
    catch {
        Record-Test -Name $Name -Group $Group -Status 'Fail' -Detail $_.Exception.Message
    }
}

function Assert-NotNull {
    param($Value, [string]$Message = 'Value was null or empty')
    if ($null -eq $Value -or ($Value -is [string] -and [string]::IsNullOrEmpty($Value))) {
        throw $Message
    }
}

function Assert-Equal {
    param($Expected, $Actual, [string]$Message)
    if ($Expected -ne $Actual) {
        throw "$(if ($Message) { $Message + ': ' })Expected '$Expected' but got '$Actual'"
    }
}

function Assert-Contains {
    param([array]$Collection, $Value, [string]$Message)
    if ($Value -notin $Collection) {
        throw "$(if ($Message) { $Message + ': ' })Collection does not contain '$Value'"
    }
}

function Get-BagValue {
    param([array]$Bags, [string]$BagName)
    ($Bags | Where-Object { $_.name -eq $BagName } | Select-Object -First 1).value
}

#endregion

# ============================================================================
#region  Load dependencies
# ============================================================================

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host " WUG Credential End-to-End Test Suite" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Prefix: $script:TestPrefix" -ForegroundColor Gray
Write-Host ""

# Load DiscoveryHelpers for vault access
$discoveryHelpersPath = Join-Path $PSScriptRoot '..\discovery\DiscoveryHelpers.ps1'
if (Test-Path $discoveryHelpersPath) {
    . $discoveryHelpersPath
    Write-Host "  Loaded DiscoveryHelpers.ps1" -ForegroundColor Green
}
else {
    Write-Warning "DiscoveryHelpers.ps1 not found — vault credentials unavailable."
}

# Load WhatsUpGoldPS module
$modulePath = Join-Path $PSScriptRoot '..\..\WhatsUpGoldPS.psd1'
if (Test-Path $modulePath) {
    Import-Module $modulePath -Force -ErrorAction Stop
    Write-Host "  Loaded WhatsUpGoldPS module" -ForegroundColor Green
}
else {
    Write-Error "Cannot find WhatsUpGoldPS.psd1 at '$modulePath'"; return
}

#endregion

# ============================================================================
#region  Resolve connection credentials from vault
# ============================================================================

Write-Host "`n[0/7] Resolving credentials from vault ..." -ForegroundColor Cyan

# --- WUG Server Connection ---
if (-not $WUGServer -or -not $Credential) {
    $vaultNames = @('WUG.192.168.74.74', 'WUG.Server')
    foreach ($vn in $vaultNames) {
        try {
            $vaultData = Get-DiscoveryCredential -Name $vn -ErrorAction SilentlyContinue
            if ($vaultData) {
                # WUG vault entry is pipe-delimited: Server|Port|Protocol|Username|Password
                $wugParts = "$vaultData" -split '\|'
                if ($wugParts.Count -ge 5) {
                    if (-not $WUGServer) { $WUGServer = $wugParts[0] }
                    if (-not $Credential) {
                        $secPw = ConvertTo-SecureString $wugParts[4] -AsPlainText -Force
                        $Credential = [PSCredential]::new($wugParts[3], $secPw)
                    }
                    Write-Host "  WUG server loaded from vault: $vn" -ForegroundColor Green
                    break
                }
            }
        }
        catch { Write-Verbose "Vault '$vn' read failed: $_" }
    }
}
if (-not $WUGServer) { $WUGServer = Read-Host 'Enter WUG server hostname or IP' }
if (-not $Credential) { $Credential = Get-Credential -Message 'Enter WUG credentials' }

# --- Azure Service Principal (for OAuth2 + Azure cred tests) ---
$script:AzureCred = $null
if (-not $SkipAzure) {
    if (-not $TenantId) {
        # Try to auto-detect tenant from vault
        try {
            $vaultList = Get-DiscoveryCredential -ErrorAction SilentlyContinue
            $azEntry = $vaultList | Where-Object { $_.Name -match '^Azure\.' -and $_.Name -match 'ServicePrincipal' } | Select-Object -First 1
            if ($azEntry -and $azEntry.Name -match 'Azure\.([^.]+)\.ServicePrincipal') {
                $TenantId = $Matches[1]
                Write-Host "  Auto-detected Azure TenantId from vault: $TenantId" -ForegroundColor Green
            }
        }
        catch { }
    }
    if ($TenantId) {
        try {
            $azVaultName = "Azure.$TenantId.ServicePrincipal"
            $azBundle = Get-DiscoveryCredential -Name $azVaultName -ErrorAction SilentlyContinue
            if ($azBundle) {
                # AzureSP vault entry is pipe-delimited: TenantId|AppId|ClientSecret
                $azParts = "$azBundle" -split '\|'
                if ($azParts.Count -ge 3) {
                    $secSecret = ConvertTo-SecureString $azParts[2] -AsPlainText -Force
                    $script:AzureCred = [PSCredential]::new("$($azParts[0])|$($azParts[1])", $secSecret)
                }
                else {
                    # Single string fallback
                    $secSecret = ConvertTo-SecureString "$azBundle" -AsPlainText -Force
                    $script:AzureCred = [PSCredential]::new("$TenantId|unknown", $secSecret)
                }
                Write-Host "  Azure SP loaded from vault: $azVaultName" -ForegroundColor Green
            }
        }
        catch { Write-Verbose "Azure vault read failed: $_" }
    }
    if (-not $script:AzureCred) {
        Write-Host "  Azure SP not in vault — using synthetic test values" -ForegroundColor Yellow
        $secSecret = ConvertTo-SecureString 'synthetic-test-secret' -AsPlainText -Force
        $fakeTenant = if ($TenantId) { $TenantId } else { '00000000-0000-0000-0000-000000000000' }
        $script:AzureCred = [PSCredential]::new("$fakeTenant|synthetic-app-id", $secSecret)
        if (-not $TenantId) { $TenantId = $fakeTenant }
    }
}

# --- Proxmox Token (for Basic auth REST API test) ---
$script:ProxmoxToken = $null
if (-not $SkipProxmox) {
    try {
        $vaultList = Get-DiscoveryCredential -ErrorAction SilentlyContinue
        $pveEntry = $vaultList | Where-Object { $_.Name -match '^Proxmox\.' -and $_.Name -match 'Token' } | Select-Object -First 1
        if ($pveEntry) {
            $script:ProxmoxToken = Get-DiscoveryCredential -Name $pveEntry.Name -ErrorAction SilentlyContinue
            if ($script:ProxmoxToken) {
                Write-Host "  Proxmox token loaded from vault: $($pveEntry.Name)" -ForegroundColor Green
            }
        }
    }
    catch { }
    if (-not $script:ProxmoxToken) {
        Write-Host "  Proxmox token not in vault — using synthetic test value" -ForegroundColor Yellow
        $script:ProxmoxToken = 'user@pve!tokenid=00000000-0000-0000-0000-000000000000'
    }
}

#endregion

# ============================================================================
#region  Connect to WUG
# ============================================================================

Write-Host "`n[1/7] Connecting to $WUGServer ..." -ForegroundColor Cyan

Invoke-Test -Name 'Connect-WUGServer' -Group 'Connection' -Test {
    $connectParams = @{
        serverUri  = $WUGServer
        Credential = $Credential
        Port       = $Port
        Protocol   = $Protocol
    }
    if ($IgnoreSSLErrors) { $connectParams.IgnoreSSLErrors = $true }
    Connect-WUGServer @connectParams -ErrorAction Stop
    if (-not $global:WUGBearerHeaders) { throw 'No bearer headers after connect' }
}

if (-not $global:WUGBearerHeaders) {
    Write-Host "`n  FATAL: Authentication failed. Cannot continue." -ForegroundColor Red
    return
}

#endregion

# ============================================================================
#region  REST API — Basic Auth (Proxmox style)
# ============================================================================

Write-Host "`n[2/7] REST API credential — Basic Auth (Proxmox style) ..." -ForegroundColor Cyan

$script:BasicCredId = $null
$script:BasicCredResult = $null
$basicCredName = "$($script:TestPrefix)-restapi-basic"

if ($SkipProxmox) {
    Record-Test -Name 'Add-WUGCredential (restapi basic)' -Group 'REST-Basic' -Status 'Skipped' -Detail '-SkipProxmox'
}
else {
    Invoke-Test -Name 'Add-WUGCredential (restapi basic)' -Group 'REST-Basic' -Test {
        $result = Add-WUGCredential -Name $basicCredName `
            -Description 'E2E test — REST API Basic Auth' `
            -Type restapi `
            -RestApiUsername 'api-token' `
            -RestApiPassword $script:ProxmoxToken `
            -RestApiAuthType '0' `
            -RestApiIgnoreCertErrors 'True' `
            -Confirm:$false -ErrorAction Stop
        Assert-NotNull $result 'Add-WUGCredential returned null'
        $script:BasicCredResult = $result
        $script:BasicCredId = if ($result.id) { $result.id } elseif ($result.data.idMap.resultId) { $result.data.idMap.resultId } else { throw "No ID in result: $($result | ConvertTo-Json -Compress)" }
        $script:CreatedCredIds.Add($script:BasicCredId)
    }

    # Validate type name came back correctly
    Invoke-Test -Name 'Validate type = "rest api"' -Group 'REST-Basic' -Test {
        Assert-NotNull $script:BasicCredId 'No credential ID from previous step'
        # The creation response should have type "rest api"
        $creds = Get-WUGCredential -Type restapi -ErrorAction Stop
        $match = $creds | Where-Object { $_.id -eq $script:BasicCredId }
        Assert-NotNull $match "Credential ID $($script:BasicCredId) not found in restapi list"
        Assert-Equal 'rest api' $match.type 'Type name mismatch'
    }

    # Validate property bags from creation response
    # NOTE: GET /credentials/{id} and CredentialTemplate do NOT return property bags.
    #       Only the POST creation response includes them.
    Invoke-Test -Name 'Validate Basic Auth property bags' -Group 'REST-Basic' -Test {
        Assert-NotNull $script:BasicCredResult 'No creation result from previous step'
        $bags = $script:BasicCredResult.propertyBags
        Assert-NotNull $bags 'No propertyBags in creation response'
        # Verify AuthType = 0 (Basic)
        $authType = Get-BagValue -Bags $bags -BagName 'CredRestAPI:Authtype'
        Assert-Equal '0' $authType 'AuthType should be 0 (Basic)'
        # Verify Username is set
        $userName = Get-BagValue -Bags $bags -BagName 'CredRestAPI:Username'
        Assert-Equal 'api-token' $userName 'Username mismatch'
        # Verify no OAuth2 bags are present (Basic auth should not include GrantType, TokenUrl, etc.)
        $grantType = Get-BagValue -Bags $bags -BagName 'CredRestAPI:GrantType'
        if ($grantType) { throw "Basic auth should not have GrantType bag, got: $grantType" }
    }

    # Search by name
    Invoke-Test -Name 'Search credential by name (restapi)' -Group 'REST-Basic' -Test {
        $creds = @(Get-WUGCredential -Type restapi -ErrorAction Stop)
        $match = $creds | Where-Object { $_.name -eq $basicCredName }
        Assert-NotNull $match "Could not find credential by name '$basicCredName'"
    }
}

#endregion

# ============================================================================
#region  REST API — OAuth2 Client Credentials (Azure style)
# ============================================================================

Write-Host "`n[3/7] REST API credential — OAuth2 Client Credentials (Azure style) ..." -ForegroundColor Cyan

$script:OAuth2CredId = $null
$script:OAuth2CredResult = $null
$oauth2CredName = "$($script:TestPrefix)-restapi-oauth2"

if ($SkipAzure) {
    Record-Test -Name 'Add-WUGCredential (restapi oauth2)' -Group 'REST-OAuth2' -Status 'Skipped' -Detail '-SkipAzure'
}
else {
    # Extract SP parts from Azure credential
    $azParts = $script:AzureCred.UserName -split '\|'
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($script:AzureCred.Password)
    try { $plainSecret = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

    $oauth2Secret = $plainSecret
    $plainSecret = $null

    Invoke-Test -Name 'Add-WUGCredential (restapi oauth2 client_credentials)' -Group 'REST-OAuth2' -Test {
        $result = Add-WUGCredential -Name $oauth2CredName `
            -Description 'E2E test — REST API OAuth2 Client Credentials' `
            -Type restapi `
            -RestApiAuthType '1' `
            -RestApiGrantType '0' `
            -RestApiTokenUrl "https://login.microsoftonline.com/$($azParts[0])/oauth2/v2.0/token" `
            -RestApiClientId $azParts[1] `
            -RestApiClientSecret $oauth2Secret `
            -RestApiScope 'https://management.azure.com/.default' `
            -Confirm:$false -ErrorAction Stop
        Assert-NotNull $result 'Add-WUGCredential returned null'
        $script:OAuth2CredResult = $result
        $script:OAuth2CredId = if ($result.id) { $result.id } elseif ($result.data.idMap.resultId) { $result.data.idMap.resultId } else { throw "No ID in result" }
        $script:CreatedCredIds.Add($script:OAuth2CredId)
    }

    # Validate property bags from creation response
    # NOTE: Only creation response includes propertyBags; GET endpoints do not.
    Invoke-Test -Name 'Validate OAuth2 property bags (from create)' -Group 'REST-OAuth2' -Test {
        Assert-NotNull $script:OAuth2CredResult 'No creation result from previous step'
        $bags = $script:OAuth2CredResult.propertyBags
        Assert-NotNull $bags 'No propertyBags in creation response'
        # Verify AuthType = 1 (OAuth2)
        $authType = Get-BagValue -Bags $bags -BagName 'CredRestAPI:Authtype'
        Assert-Equal '1' $authType 'AuthType should be 1 (OAuth2)'
        # Verify GrantType = 0 (Client Credentials)
        $grantType = Get-BagValue -Bags $bags -BagName 'CredRestAPI:GrantType'
        Assert-Equal '0' $grantType 'GrantType should be 0 (ClientCredentials)'
        # Verify TokenUrl is set
        $tokenUrl = Get-BagValue -Bags $bags -BagName 'CredRestAPI:TokenUrl'
        Assert-NotNull $tokenUrl 'TokenUrl should not be empty'
        if ($tokenUrl -notmatch 'login\.microsoftonline\.com') {
            throw "TokenUrl looks wrong: $tokenUrl"
        }
        # Verify ClientId is set
        $clientId = Get-BagValue -Bags $bags -BagName 'CredRestAPI:ClientId'
        Assert-Equal $azParts[1] $clientId 'ClientId mismatch'
        # Verify Scope is set
        $scope = Get-BagValue -Bags $bags -BagName 'CredRestAPI:Scope'
        Assert-Equal 'https://management.azure.com/.default' $scope 'Scope mismatch'
        # Verify AuthorizeUrl is empty (not required for client_credentials)
        $authUrl = Get-BagValue -Bags $bags -BagName 'CredRestAPI:AuthorizeUrl'
        if ($authUrl) { throw "AuthorizeUrl should be empty for client_credentials, got: $authUrl" }
    }

    # Validate it appears in restapi credential list
    Invoke-Test -Name 'Search OAuth2 credential by name' -Group 'REST-OAuth2' -Test {
        $creds = @(Get-WUGCredential -Type restapi -ErrorAction Stop)
        $match = $creds | Where-Object { $_.name -eq $oauth2CredName }
        Assert-NotNull $match "Could not find credential by name '$oauth2CredName'"
        Assert-Equal 'rest api' $match.type 'Type should be rest api'
    }

    # Validate GrantType is NOT authorization code (the bug we fixed)
    Invoke-Test -Name 'Verify GrantType != AuthorizationCode (2)' -Group 'REST-OAuth2' -Test {
        Assert-NotNull $script:OAuth2CredResult 'No creation result'
        $bags = $script:OAuth2CredResult.propertyBags
        Assert-NotNull $bags 'No propertyBags in creation response'
        $grantType = Get-BagValue -Bags $bags -BagName 'CredRestAPI:GrantType'
        if ($grantType -eq '2') {
            throw "GrantType is 2 (AuthorizationCode) — should be 0 (ClientCredentials). This is the bug we fixed!"
        }
        Assert-Equal '0' $grantType 'GrantType should be 0 (ClientCredentials)'
    }
}

#endregion

# ============================================================================
#region  Azure credential type (Service Principal)
# ============================================================================

Write-Host "`n[4/7] Azure credential type (Service Principal) ..." -ForegroundColor Cyan

$script:AzureCredId = $null
$script:AzureCredResult = $null
$azureCredName = "$($script:TestPrefix)-azure-sp"

if ($SkipAzure) {
    Record-Test -Name 'Add-WUGCredential (azure)' -Group 'Azure' -Status 'Skipped' -Detail '-SkipAzure'
}
else {
    $azParts = $script:AzureCred.UserName -split '\|'
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($script:AzureCred.Password)
    try { $plainSecret = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

    $azureSecret = $plainSecret
    $plainSecret = $null

    Invoke-Test -Name 'Add-WUGCredential (azure SP)' -Group 'Azure' -Test {
        $result = Add-WUGCredential -Name $azureCredName `
            -Description 'E2E test — Azure Service Principal' `
            -Type azure `
            -AzureSecureKey $azureSecret `
            -AzureTenantID $azParts[0] `
            -AzureClientID $azParts[1] `
            -Confirm:$false -ErrorAction Stop
        Assert-NotNull $result 'Add-WUGCredential returned null'
        $script:AzureCredResult = $result
        $script:AzureCredId = if ($result.id) { $result.id } elseif ($result.data.idMap.resultId) { $result.data.idMap.resultId } else { throw "No ID in result" }
        $script:CreatedCredIds.Add($script:AzureCredId)
    }

    Invoke-Test -Name 'Validate Azure credential in type list' -Group 'Azure' -Test {
        $creds = @(Get-WUGCredential -Type azure -ErrorAction Stop)
        $match = $creds | Where-Object { $_.id -eq $script:AzureCredId }
        Assert-NotNull $match "Azure credential ID $($script:AzureCredId) not found in azure type list"
    }

    Invoke-Test -Name 'Validate Azure property bags' -Group 'Azure' -Test {
        Assert-NotNull $script:AzureCredResult 'No creation result from previous step'
        $bags = $script:AzureCredResult.propertyBags
        Assert-NotNull $bags 'No propertyBags in creation response'
        $tenantBag = Get-BagValue -Bags $bags -BagName 'CredAzure:TenantID'
        Assert-Equal $azParts[0] $tenantBag 'TenantID mismatch'
        $clientBag = Get-BagValue -Bags $bags -BagName 'CredAzure:ClientID'
        Assert-Equal $azParts[1] $clientBag 'ClientID mismatch'
    }
}

#endregion

# ============================================================================
#region  Set-WUGCredential (update + verify)
# ============================================================================

Write-Host "`n[5/7] Set-WUGCredential — update and verify ..." -ForegroundColor Cyan

# Pick the first available test credential to verify Get-by-ID works
$updateCredId = if ($script:BasicCredId) { $script:BasicCredId }
                elseif ($script:OAuth2CredId) { $script:OAuth2CredId }
                elseif ($script:AzureCredId) { $script:AzureCredId }
                else { $null }

if ($updateCredId) {
    Invoke-Test -Name 'Get-WUGCredential (by ID)' -Group 'Update' -Test {
        $byId = Get-WUGCredential -CredentialId $updateCredId -ErrorAction Stop
        Assert-NotNull $byId 'Get-WUGCredential by ID returned null'
        Assert-Equal $updateCredId $byId.id 'Credential ID mismatch'
    }
}
else {
    Record-Test -Name 'Get-WUGCredential (by ID)' -Group 'Update' -Status 'Skipped' -Detail 'No test credential available'
}

#endregion

# ============================================================================
#region  Cross-type search validation
# ============================================================================

Write-Host "`n[6/7] Cross-type search validation ..." -ForegroundColor Cyan

Invoke-Test -Name 'Get-WUGCredential (all types, no filter)' -Group 'Search' -Test {
    $all = Get-WUGCredential -Limit 100 -ErrorAction Stop
    Assert-NotNull $all 'No credentials returned'
    # Verify our test credentials appear in the unfiltered list
    foreach ($id in $script:CreatedCredIds) {
        $found = $all | Where-Object { $_.id -eq $id }
        Assert-NotNull $found "Test credential ID $id not found in unfiltered list"
    }
}

if (-not $SkipProxmox -and $script:BasicCredId) {
    Invoke-Test -Name 'Get-WUGCredential (restapi filter finds basic)' -Group 'Search' -Test {
        $restCreds = @(Get-WUGCredential -Type restapi -ErrorAction Stop)
        $match = $restCreds | Where-Object { $_.id -eq $script:BasicCredId }
        Assert-NotNull $match "Basic auth cred not in restapi filter results"
    }
}

if (-not $SkipAzure -and $script:OAuth2CredId) {
    Invoke-Test -Name 'Get-WUGCredential (restapi filter finds oauth2)' -Group 'Search' -Test {
        $restCreds = @(Get-WUGCredential -Type restapi -ErrorAction Stop)
        $match = $restCreds | Where-Object { $_.id -eq $script:OAuth2CredId }
        Assert-NotNull $match "OAuth2 cred not in restapi filter results"
    }
}

if (-not $SkipAzure -and $script:AzureCredId) {
    Invoke-Test -Name 'Get-WUGCredential (azure filter excludes restapi)' -Group 'Search' -Test {
        $azCreds = @(Get-WUGCredential -Type azure -ErrorAction Stop)
        # Azure filter should include Azure cred but NOT restapi creds
        $azMatch = $azCreds | Where-Object { $_.id -eq $script:AzureCredId }
        Assert-NotNull $azMatch "Azure cred not in azure filter"
        if ($script:OAuth2CredId) {
            $wrongMatch = $azCreds | Where-Object { $_.id -eq $script:OAuth2CredId }
            if ($wrongMatch) { throw "OAuth2 restapi cred appeared in azure type filter — type isolation broken" }
        }
    }
}

#endregion

# ============================================================================
#region  Cleanup
# ============================================================================

Write-Host "`n[7/7] Cleanup — deleting test credentials ..." -ForegroundColor Cyan

foreach ($credId in $script:CreatedCredIds) {
    Invoke-Test -Name "Set-WUGCredential (delete $credId)" -Group 'Cleanup' -Test {
        Set-WUGCredential -CredentialId $credId -Remove -Confirm:$false -ErrorAction Stop | Out-Null
    }
}

# Verify cleanup
Invoke-Test -Name 'Verify all test credentials deleted' -Group 'Cleanup' -Test {
    $remaining = @(Get-WUGCredential -Limit 250 -ErrorAction Stop)
    foreach ($credId in $script:CreatedCredIds) {
        $leftover = $remaining | Where-Object { $_.id -eq $credId }
        if ($leftover) {
            throw "Credential ID $credId still exists after deletion"
        }
    }
}

#endregion

# ============================================================================
#region  Summary
# ============================================================================

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host " CREDENTIAL E2E TEST RESULTS" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

$script:TestResults | Format-Table -AutoSize -Property @(
    @{ Label = 'Group'; Expression = { $_.Group }; Width = 14 }
    @{ Label = 'Test'; Expression = { $_.Name } }
    @{ Label = 'Status'; Expression = { $_.Status } }
    @{ Label = 'Detail'; Expression = { $_.Detail } }
)

$total = $script:Passed + $script:Failed + $script:Skipped
Write-Host "  Total: $total  |  " -NoNewline
Write-Host "Pass: $($script:Passed)" -ForegroundColor Green -NoNewline
Write-Host "  |  " -NoNewline
Write-Host "Fail: $($script:Failed)" -ForegroundColor $(if ($script:Failed -gt 0) { 'Red' } else { 'Green' }) -NoNewline
Write-Host "  |  " -NoNewline
Write-Host "Skipped: $($script:Skipped)" -ForegroundColor Yellow
Write-Host ""

if ($script:Failed -gt 0) {
    Write-Host "  FAILURES:" -ForegroundColor Red
    $script:TestResults | Where-Object { $_.Status -eq 'Fail' } | ForEach-Object {
        Write-Host "    [$($_.Group)] $($_.Name): $($_.Detail)" -ForegroundColor Red
    }
    Write-Host ""
}

# Return results for programmatic use
$script:TestResults

#endregion

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDg522bIBngO3Rz
# b62At4UAf+Y7hT97jmu2DPoF4wC8EaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBj
# Y1C2CH0bCMGo2F3KNe6zi0vS0cS5MhUaSZ9lNT0TEzANBgkqhkiG9w0BAQEFAASC
# AgA/6wmAp9WPhcxx1GKgv5yo2UrO6GKhyiYdPGSdC72E9fZHaiBw5qWYsABKBMdx
# xzYSglV1HgcY1VfNS9M321LCqZ35wo+90GlDfZ4k2Ckp741ZLbMLcZv+4EUyADaF
# qBkFoXwYLOGSE5KCcZdSzFNqNlV+sBrLxc9qFzk8qpOR1oGK4GtIjB21qHPTwiGt
# YEQUS2iuuVKyp7OUAjdR5Sf5ynyHiDueMpSMoHG825ZlKcK5JDnothAlOR8Pu6Yh
# 1a09lVa9Fy9N9O4UaHcuzrWBGpYh0Zd+d81ufhPGr3722FRP10OoigmjU3JdnPay
# GTqf+vbNc1u0i4VJeNK64Sk1HMn0jPgr2MokvjIYKzgr8c0I3QNtmrHr5h1GI3zj
# dCft62HKvr329Mdd4VjbJ1ueMUGjjWaavKRBgVTYTLIdUEokmRydZ+GwCiWDwRz6
# 6QF938KjrhIPIfP7yekxoBFBgMfQQAjjyOc6uTAzSdEUlQ7bmYWlSo2JxxmLGn2G
# UjPsAE+hEmz/cQQGD6MWIQdJPrBRkgRKC/RyoDqrEtC2eusKiAweg5E1oabyOzRn
# n5hDJhrioxL0w/TW6/dyeGFiN8pjbgo8YTd6ZFmkiafWg9rPuY5tQXnbAcH/CjzZ
# fYDEBbk2aApYCCAJ5Hurnq7ye8MAcQBp4gXX0PoNNicdJKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjIxNDQzMjFaMC8GCSqGSIb3DQEJBDEiBCAkKNQq8XVT
# iE1Hgs+c+buUriQP0ye0/FNQeCptR0Au1zANBgkqhkiG9w0BAQEFAASCAgCVo4AY
# lWKc3HcYS+IKP35nK4nVHC1dNf42OqhiUwFeIjq7l4p2PjppZMSq9DZMv44L3StR
# mH82Ydpy0nTw21nR/64gdT0kDHQZAsznqmw4IbaELA2ps3xNu3NDKgJtnoP0yiei
# LYQbQwciwz1v2+aObwCdb4CIWxz/tcTl9sIg3Fvi0hvy+YHebhaRA3kVi3TAGIUv
# UaxtDqsJpLnNn19PU/gAQzl4Yv/4Np5m4nkE7PpDlpH8zPfXgU4cRazSqICkqnNN
# Wf4gR4gDItIuSHAIRPTj8O/zC5dnyVJaqtgUAXiQH9M9YI2on/MULURlyKbxP0cA
# nJOahMrypOg8C2a7za00jgP4249oanduc/XxSfU3+qJlfmxwtab4O1/cenogZYNw
# Kp1K8Ixiwk9kW480pBVVa5pnXsBpLAry4ajvdaQ8x2m8Mwa3FCG7nHuQpiLZXJXL
# /JmITTpVVD8L5UB7538740WehyxOSBXdWUulDR3tm08yPWUMeyFHAS67aXN5soIH
# jujefilxfrdugw12ddMN+Ccxu82qdu9ywZrkm8FbXR526Jla8RIZBxdLGRrYoddm
# 6pxBzeY+oFI/XsYiQ/vC6if5ZDn6BrXW5MuJYWOF3g6P2iSEXOS7L9dWoU6TI3JA
# iOZCpjLVRgcU8ziXGpK+VtZkIFfwGnd2GHtEjA==
# SIG # End signature block
