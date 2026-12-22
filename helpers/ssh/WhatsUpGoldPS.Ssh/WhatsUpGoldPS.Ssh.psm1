<#
.SYNOPSIS
    WhatsUpGoldPS.Ssh module - SSH command execution via SSH.NET (Renci.SshNet).

.DESCRIPTION
    Provides PowerShell 5.1-compatible SSH session management and command execution
    using the SSH.NET library. Follows the same pattern as WhatsUpGoldPS.Snmp.

    Functions:
      Import-SshNet          Load the Renci.SshNet.dll assembly
      New-SshSession         Create an authenticated SSH session
      Invoke-SshCommand      Execute a command on an open session
      Close-SshSession       Disconnect and dispose a session
      Test-SshConnection     Quick connectivity + auth check

.NOTES
    Encoding: UTF-8 with BOM
    Requires: PowerShell 5.1+, bundled SSH.NET archive; .NET Framework 4.6.2+ on Windows PowerShell.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ============================================================================
# Assembly loading
# ============================================================================
$script:SshNetLoaded = $false

function Import-SshNet {
    <#
    .SYNOPSIS
        Loads the SSH.NET (Renci.SshNet) assembly, selecting the best
        target framework for the current PowerShell runtime.
    .DESCRIPTION
        Loads SSH.NET and its dependencies from the bundled, hash-verified
        archive. Windows PowerShell requires .NET Framework 4.6.2 or newer.
        Safe to call multiple times.
    .OUTPUTS
        [bool] $true if the assembly is loaded.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if ($script:SshNetLoaded) { return $true }

    $expectedVersion = [version]'2026.0.1.1'
    $existing = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'Renci.SshNet' })
    if (@($existing | Where-Object { $_.GetName().Version -ne $expectedVersion }).Count -gt 0) {
        throw 'A different SSH.NET version is already loaded. Start a new PowerShell session before importing WhatsUpGoldPS.Ssh.'
    }

    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $frameworkRelease = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release
        if ($frameworkRelease -lt 394802) {
            throw 'SSH.NET requires .NET Framework 4.6.2 or newer on Windows PowerShell.'
        }
        $framework = 'net462'
    }
    elseif ([Environment]::Version.Major -ge 8) { $framework = 'net8.0' }
    else { $framework = 'netstandard2.0' }

    $archive = Join-Path $PSScriptRoot 'lib\SSH.NET-prebuilt.zip'
    $expectedHash = '92FC808A2665814A64E31EFDB392B95D60B24E21542DECDE83FA15463482A7D1'
    if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) {
        throw "Bundled SSH.NET archive not found: $archive"
    }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expectedHash) {
        throw "Bundled SSH.NET archive hash mismatch: $archive"
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $cacheParent = Join-Path ([IO.Path]::GetTempPath()) 'WUG-Ssh'
    $extractDir = Join-Path $cacheParent $expectedHash.Substring(0, 16)
    if (-not (Test-Path -LiteralPath $extractDir -PathType Container)) {
        New-Item -ItemType Directory -Path $cacheParent -Force | Out-Null
        $stagingDir = Join-Path $cacheParent ([guid]::NewGuid().ToString('N'))
        try {
            Expand-Archive -LiteralPath $archive -DestinationPath $stagingDir
            try { [IO.Directory]::Move($stagingDir, $extractDir) }
            catch [IO.IOException] {
                if (-not (Test-Path -LiteralPath $extractDir -PathType Container)) { throw }
            }
        }
        finally {
            if (Test-Path -LiteralPath $stagingDir -PathType Container) {
                Remove-Item -LiteralPath $stagingDir -Recurse -Force
            }
        }
    }

    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $prefix = "Release/$framework/"
        $entries = @($zip.Entries | Where-Object { $_.FullName.StartsWith($prefix, [StringComparison]::Ordinal) -and $_.FullName.EndsWith('.dll', [StringComparison]::OrdinalIgnoreCase) })
        if (-not @($entries | Where-Object { $_.FullName -eq "${prefix}Renci.SshNet.dll" })) {
            throw "Bundled SSH.NET archive has no $framework assembly."
        }
        foreach ($entry in $entries) {
            if ($entry.FullName -notmatch '^Release/[A-Za-z0-9.]+/(?:legacy/)?[A-Za-z0-9.]+\.dll$') {
                throw "Invalid SSH.NET archive entry: $($entry.FullName)"
            }
            $cachedFile = Join-Path $extractDir ($entry.FullName.Replace('/', '\'))
            if (-not (Test-Path -LiteralPath $cachedFile -PathType Leaf)) {
                throw "Missing cached SSH.NET assembly: $cachedFile"
            }
            $stream = $entry.Open()
            try { $entryHash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
            finally { $stream.Dispose() }
            if ((Get-FileHash -LiteralPath $cachedFile -Algorithm SHA256).Hash -ne $entryHash) {
                throw "Cached SSH.NET assembly hash mismatch: $cachedFile"
            }
        }
    }
    finally {
        $sha.Dispose()
        $zip.Dispose()
    }

    $frameworkDir = Join-Path $extractDir "Release\$framework"
    $legacyDir = Join-Path $frameworkDir 'legacy'
    if (Test-Path -LiteralPath $legacyDir -PathType Container) {
        foreach ($dll in Get-ChildItem -LiteralPath $legacyDir -Filter '*.dll' -File) {
            [void][Reflection.Assembly]::LoadFrom($dll.FullName)
        }
    }
    foreach ($dll in Get-ChildItem -LiteralPath $frameworkDir -Filter '*.dll' -File) {
        if ($dll.Name -ne 'Renci.SshNet.dll') {
            [void][Reflection.Assembly]::LoadFrom($dll.FullName)
        }
    }
    $sshAssembly = [Reflection.Assembly]::LoadFrom((Join-Path $frameworkDir 'Renci.SshNet.dll'))
    if ($sshAssembly.GetName().Version -ne $expectedVersion) {
        throw "Unexpected SSH.NET assembly version: $($sshAssembly.GetName().Version)"
    }
    $script:SshNetLoaded = $true
    Write-Verbose "[SSH] Loaded SSH.NET $expectedVersion ($framework)."
    return $true
}

# ============================================================================
# Session management
# ============================================================================
function New-SshSession {
    <#
    .SYNOPSIS
        Creates and opens an SSH connection to a remote host.
    .PARAMETER HostName
        Target hostname or IP address.
    .PARAMETER Port
        SSH port. Default: 22.
    .PARAMETER Username
        SSH username.
    .PARAMETER Password
        SSH password (plaintext string).
    .PARAMETER SecurePassword
        SSH password as SecureString.
    .PARAMETER KeyFile
        Path to a private key file for key-based auth.
    .PARAMETER KeyPassphrase
        Passphrase for the private key (if encrypted).
    .PARAMETER TimeoutSeconds
        Connection timeout in seconds. Default: 30.
    .OUTPUTS
        Renci.SshNet.SshClient - the connected session object.
    .EXAMPLE
        $session = New-SshSession -HostName '192.168.1.100' -Username 'admin' -Password 'secret'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$HostName,

        [int]$Port = 22,

        [Parameter(Mandatory = $true)]
        [string]$Username,

        [string]$Password,

        [System.Security.SecureString]$SecurePassword,

        [string]$KeyFile,

        [string]$KeyPassphrase,

        [int]$TimeoutSeconds = 30
    )

    Import-SshNet | Out-Null

    # Resolve password
    $plainPassword = $Password
    if (-not $plainPassword -and $SecurePassword) {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecurePassword)
        try {
            $plainPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        }
        finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }

    # Build authentication methods
    $authMethods = [System.Collections.Generic.List[Renci.SshNet.AuthenticationMethod]]::new()

    if ($KeyFile -and (Test-Path -LiteralPath $KeyFile)) {
        if ($KeyPassphrase) {
            $pkFile = New-Object Renci.SshNet.PrivateKeyFile($KeyFile, $KeyPassphrase)
        }
        else {
            $pkFile = New-Object Renci.SshNet.PrivateKeyFile($KeyFile)
        }
        $authMethods.Add((New-Object Renci.SshNet.PrivateKeyAuthenticationMethod($Username, $pkFile)))
        Write-Verbose "[SSH] Using key-based auth: $KeyFile"
    }

    if ($plainPassword) {
        $authMethods.Add((New-Object Renci.SshNet.PasswordAuthenticationMethod($Username, $plainPassword)))
        Write-Verbose "[SSH] Using password auth for user: $Username"
    }

    if ($authMethods.Count -eq 0) {
        throw "No authentication method provided. Supply -Password, -SecurePassword, or -KeyFile."
    }

    # Create connection info and client
    $connInfo = New-Object Renci.SshNet.ConnectionInfo($HostName, $Port, $Username, $authMethods.ToArray())
    $connInfo.Timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)

    $client = New-Object Renci.SshNet.SshClient($connInfo)

    try {
        $client.Connect()
        Write-Verbose "[SSH] Connected to ${HostName}:${Port} as $Username"
        return $client
    }
    catch {
        $client.Dispose()
        throw "SSH connection to ${HostName}:${Port} failed: $_"
    }
}

function Invoke-SshCommand {
    <#
    .SYNOPSIS
        Executes a command on an open SSH session and returns the output.
    .PARAMETER Session
        An open SshClient object from New-SshSession.
    .PARAMETER Command
        The command string to execute.
    .PARAMETER TimeoutSeconds
        Command execution timeout. Default: 60.
    .OUTPUTS
        PSCustomObject with properties: ExitCode, Output, Error
    .EXAMPLE
        $result = Invoke-SshCommand -Session $session -Command 'nvidia-smi --query-gpu=name --format=csv,noheader'
        $result.Output
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $true)]
        [string]$Command,

        [int]$TimeoutSeconds = 60
    )

    if (-not $Session.IsConnected) {
        throw "SSH session is not connected."
    }

    $cmd = $Session.CreateCommand($Command)
    $cmd.CommandTimeout = [TimeSpan]::FromSeconds($TimeoutSeconds)

    try {
        $cmd.Execute() | Out-Null
        $output = $cmd.Result
        $error_ = $cmd.Error

        return [PSCustomObject]@{
            ExitCode = $cmd.ExitStatus
            Output   = if ($output) { $output.TrimEnd("`r", "`n") } else { '' }
            Error    = if ($error_) { $error_.TrimEnd("`r", "`n") } else { '' }
        }
    }
    finally {
        $cmd.Dispose()
    }
}

function Close-SshSession {
    <#
    .SYNOPSIS
        Disconnects and disposes an SSH session.
    .PARAMETER Session
        The SshClient object to close.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session
    )

    try {
        if ($Session.IsConnected) {
            $Session.Disconnect()
        }
    }
    catch { }
    finally {
        $Session.Dispose()
        Write-Verbose "[SSH] Session closed."
    }
}

function Test-SshConnection {
    <#
    .SYNOPSIS
        Tests SSH connectivity and authentication to a host.
    .PARAMETER HostName
        Target hostname or IP address.
    .PARAMETER Port
        SSH port. Default: 22.
    .PARAMETER Username
        SSH username.
    .PARAMETER Password
        SSH password.
    .PARAMETER SecurePassword
        SSH password as SecureString.
    .PARAMETER KeyFile
        Path to a private key file.
    .PARAMETER TimeoutSeconds
        Connection timeout. Default: 10.
    .OUTPUTS
        [bool] $true if connection succeeds.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$HostName,

        [int]$Port = 22,

        [Parameter(Mandatory = $true)]
        [string]$Username,

        [string]$Password,

        [System.Security.SecureString]$SecurePassword,

        [string]$KeyFile,

        [int]$TimeoutSeconds = 10
    )

    try {
        $splat = @{
            HostName       = $HostName
            Port           = $Port
            Username       = $Username
            TimeoutSeconds = $TimeoutSeconds
        }
        if ($Password)       { $splat['Password'] = $Password }
        if ($SecurePassword) { $splat['SecurePassword'] = $SecurePassword }
        if ($KeyFile)        { $splat['KeyFile'] = $KeyFile }

        $session = New-SshSession @splat
        Close-SshSession -Session $session
        return $true
    }
    catch {
        Write-Verbose "[SSH] Connection test failed for ${HostName}:${Port} - $_"
        return $false
    }
}

function Invoke-SshShellCommand {
    <#
    .SYNOPSIS
        Runs commands through an interactive SSH shell instead of the exec channel.
    .DESCRIPTION
        Many network operating systems refuse exec-channel commands and require a
        real terminal: enable mode, menu systems, control characters such as
        Ctrl+Z, and pager prompts like --More--. This function allocates a shell,
        waits for prompts, answers the pager automatically, and returns the
        collected output.

        Each entry in -Step is either a plain string (sent followed by Enter) or a
        hashtable supporting:
          Send       Text or control character to transmit.
          NoNewline  Send without a trailing Enter (use for Ctrl+Z and menu keys).
          WaitFor    Regex to wait for instead of the normal prompt.
          DelayMs    Extra pause after sending.
          Collect    Set to $false to discard this step's output (setup commands).
    .PARAMETER PromptPattern
        Regex identifying the device prompt. Default matches a trailing > or #.
    .PARAMETER MorePattern
        Regex for pager prompts. A space is sent whenever it matches.
    .EXAMPLE
        Invoke-SshShellCommand -Session $s -Step 'terminal length 0','show running-config'
    .EXAMPLE
        # Escape a menu with Ctrl+Z, then collect the config
        Invoke-SshShellCommand -Session $s -Step @(
            @{ Send = [char]26; NoNewline = $true; Collect = $false },
            'show running-config'
        )
    .EXAMPLE
        # Enter enable mode first
        Invoke-SshShellCommand -Session $s -EnablePassword $secure -Step 'show running-config'
    .OUTPUTS
        PSCustomObject with Output and Steps.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $true)]
        [object[]]$Step,

        [string]$PromptPattern = '(?m)^[^\r\n]*[>#]\s*$',

        [string]$MorePattern = '--\s?More\s?--|---- More ----|<--- More --->',

        [System.Security.SecureString]$EnablePassword,

        [string]$EnableCommand = 'enable',

        [int]$TimeoutSeconds = 60,

        [int]$SettleMilliseconds = 400
    )

    if (-not $Session.IsConnected) { throw 'SSH session is not connected.' }

    $stream = $Session.CreateShellStream('vt100', 240, 200, 1024, 768, 131072)
    try {
        $readUntil = {
            param([string]$Pattern, [int]$Seconds)

            $builder = New-Object System.Text.StringBuilder
            $deadline = (Get-Date).AddSeconds($Seconds)
            $lastData = Get-Date

            while ((Get-Date) -lt $deadline) {
                $chunk = $stream.Read()
                if ($chunk) {
                    [void]$builder.Append($chunk)
                    $lastData = Get-Date
                    $text = $builder.ToString()

                    if ($MorePattern -and [regex]::IsMatch($text, $MorePattern)) {
                        $stream.Write(' ')
                        $stream.Flush()
                        $cleaned = [regex]::Replace($text, $MorePattern, '')
                        [void]$builder.Clear()
                        [void]$builder.Append($cleaned)
                        continue
                    }
                    if ($Pattern -and [regex]::IsMatch($text, $Pattern)) { break }
                }
                else {
                    # No prompt match but the device stopped talking: treat as done.
                    if ($Pattern -and ((Get-Date) - $lastData).TotalMilliseconds -gt ($SettleMilliseconds * 6)) { break }
                    Start-Sleep -Milliseconds 100
                }
            }
            return $builder.ToString()
        }

        $null = & $readUntil $PromptPattern 10

        if ($EnablePassword) {
            $stream.WriteLine($EnableCommand)
            $stream.Flush()
            $null = & $readUntil '(?i)password' 15
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($EnablePassword)
            try { $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            $stream.WriteLine($plain)
            $stream.Flush()
            $plain = $null
            $null = & $readUntil $PromptPattern 15
        }

        $collected = New-Object System.Text.StringBuilder
        $stepResults = [System.Collections.Generic.List[object]]::new()

        foreach ($item in $Step) {
            $send = $null
            $noNewline = $false
            $waitFor = $PromptPattern
            $delayMs = 0
            $collect = $true

            if ($item -is [System.Collections.IDictionary]) {
                $send = [string]$item['Send']
                if ($item.Contains('NoNewline')) { $noNewline = [bool]$item['NoNewline'] }
                if ($item['WaitFor']) { $waitFor = [string]$item['WaitFor'] }
                if ($item['DelayMs']) { $delayMs = [int]$item['DelayMs'] }
                if ($item.Contains('Collect')) { $collect = [bool]$item['Collect'] }
            }
            else {
                $send = [string]$item
            }

            if ($noNewline) { $stream.Write($send) } else { $stream.WriteLine($send) }
            $stream.Flush()
            if ($delayMs -gt 0) { Start-Sleep -Milliseconds $delayMs }

            $output = & $readUntil $waitFor $TimeoutSeconds

            $lines = @($output -split "`r?`n")
            if ($lines.Count -gt 0 -and $send -and $lines[0].Trim() -eq $send.Trim()) {
                $lines = @($lines[1..($lines.Count - 1)])
            }
            if ($lines.Count -gt 0 -and $lines[-1] -match '[>#]\s*$') {
                $lines = @($lines[0..($lines.Count - 2)])
            }
            $clean = ($lines -join "`n")

            $stepResults.Add([pscustomobject]@{ Command = $send; Output = $clean })
            if ($collect) {
                if ($collected.Length -gt 0) { [void]$collected.Append("`n") }
                [void]$collected.Append($clean)
            }
        }

        return [pscustomobject]@{
            Output = $collected.ToString()
            Steps  = @($stepResults)
        }
    }
    finally {
        $stream.Dispose()
    }
}

# ============================================================================
# Export
# ============================================================================
Export-ModuleMember -Function @(
    'Import-SshNet',
    'New-SshSession',
    'Invoke-SshCommand',
    'Invoke-SshShellCommand',
    'Close-SshSession',
    'Test-SshConnection'
)

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCbKRyp19Xq4bSb
# YBr0N7//Z0Ww+yj7bDUYb+GGuZhrXqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDM
# HNdtBmT4pUorOBmf+psDyV2xgMW8pZNoujr1dzxkHTANBgkqhkiG9w0BAQEFAASC
# AgB3ksJZM38ljyX3E4aLhJdxBFCIH/C5SqGuh7vGU3BAxtIR6LMjzjmhpXi50zU3
# TOYRZXYc55rzFjTBt0TUqYQC4XBYPDYE1sjk58wrLVCu4JSsglnnRzUQsutYd/mh
# XbbL/edsJ6eCouPvbWCxkZV5Iu769aPPm/LylaanBM2n5xSFE71za8KCITRteYGo
# 4EmSdWhbKsAjk2z/3LulJcDcFJ2NqnSv0FRVfJtIoL9mBuvXV4cizse+s6qX+ou0
# gKeGefJPLTHDhTj7n03CmkYpzUPQ7ycTN0B2VhdzZhWzU7FM7NvoYd5yxrNMnrbx
# fEPo5ZF+dVWPJf6OXZgHDY+kzfYa3ILzD0gvZxFZ18uMDWJy/lFznAemqIbojThG
# 8Hn7XSNYO5Em+6riTAYnp+FkSDXt9nOHfvxSVG/ZxGLABeQDXIWQeBXwXt4VGsZ9
# iZdb3jiD0jP3I3HV9aBx7eUfSk/jjOiluMo5F+n75RAOzcZ0PxDvuvIXza3DAZMc
# fnEErZolqAXRV8UamKbv5f+v1qSlp7/Y9oXalEW9Ikwn0IWKFyYya26N2T/jtZUb
# eVUbFUhTzHDiyzn+BNQja2I6PZQEeGrtRyu6zVeziwts59jHYMnAJi3Gkmf/XgIv
# MpeyDJhO8JWcaNE/DfhFBtmAhLtD+EG5rdHa9rgvIAo7nKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjIxNjIwNDZaMC8GCSqGSIb3DQEJBDEiBCAIqvWvcDFD
# IW5uV7DeYufA9BzjKrpdXr0mPNxJZloZGDANBgkqhkiG9w0BAQEFAASCAgBjRjRx
# lm0AQvEQNvcqtJeUXBvDo+Ny73YeJ8zM667IX9lm6UU+DgAETfAOi2H/zTYsEGAN
# K6s1kU3vMliKWgzne+/QI3BZohZxqYn7c8bDvJir3GF9eKw8pGe36IMYel9Ecsh0
# D3wxzKWjJ30s1VHbEIBVHG2tmx7xF0WKnppQqQZUdrRb4GL0EehQ3H/K2BYwmRa6
# WSTojeT6mFzhAu6182LRdnpGV5x43PA8faI7z3lNW2xuK+lorH4f8AaBpQtZWbA6
# kpfhTgd2z1rH0DB9dMEU87r4fP2BiSZj3pk0khnoM80l6Knx0oK8jT5UhS9Xo4zE
# 36L3nC2IA9C47GgmEWlknxWROMWZ+JuiZCLXAthnA48vWHDpT0IXXcVWknvv3HDK
# JX+WvRh4MrDFfh7l5Ac8yVLRtolIWYEF5gw3p/HuFwDHZ+rZBawo4m4vJaV8wiBe
# vsX70JbeFRzm6UA0/E/Rmy8MuNSQmgnWuTfCJzNEuebu2YhIvLnXH3nHzsdQi1+L
# xR9wbECrRiXu3hjYhCt7SXxCXBTCx/RVstnWI04WMF9enSk/4NDWCXrtPfC1Lspp
# HE3s9VOBZlprQzEfe+4chWdxmerxxynsGxfiqU8Y6Z5tr8YdfV4dKdxZs3dnF4Yd
# oBtzrs3LD4b3sPCLc35lLHoov9sPkLJo/NFmBw==
# SIG # End signature block
