#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$RepositoryRoot,
    [switch]$ForceRebuild
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Get-BundledPackageVersion {
    param([string]$Archive, [string]$Package)
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        $entries = @($zip.Entries | Where-Object {
            $_.FullName -match ('^metadata/' + [regex]::Escape($Package) + '/([^/]+)/[^/]+\.nuspec$')
        })
        if ($entries.Count -ne 1) { throw "Expected one $Package nuspec in $Archive; found $($entries.Count)." }
        return $entries[0].FullName.Split('/')[2]
    }
    finally { $zip.Dispose() }
}

function Get-LatestListedVersion {
    param([string]$Package)
    $uri = 'https://api.nuget.org/v3/registration5-semver1/' + $Package.ToLowerInvariant() + '/index.json'
    $registration = Invoke-RestMethod -Uri $uri
    $versions = foreach ($page in $registration.items) {
        if ($null -eq $page.items) { $page = Invoke-RestMethod -Uri $page.'@id' }
        foreach ($item in $page.items) {
            $entry = $item.catalogEntry
            if ($entry.listed -and $entry.version -match '^\d+\.\d+\.\d+(?:\.\d+)?$') {
                [version]$entry.version
            }
        }
    }
    $latest = $versions | Sort-Object -Descending | Select-Object -First 1
    if (-not $latest) { throw "No listed stable version found for $Package." }
    return $latest.ToString()
}

function Get-Package {
    param([string]$Package, [string]$Version, [string]$Packages)
    $directory = Join-Path (Join-Path $Packages $Package.ToLowerInvariant()) $Version.ToLowerInvariant()
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        $id = $Package.ToLowerInvariant()
        $v = $Version.ToLowerInvariant()
        $download = Join-Path $work "$id.$v.nupkg"
        Invoke-WebRequest -UseBasicParsing -Uri "https://api.nuget.org/v3-flatcontainer/$id/$v/$id.$v.nupkg" -OutFile $download
        [IO.Compression.ZipFile]::ExtractToDirectory($download, $directory)
    }
    return $directory
}

function Add-ZipFile {
    param($Zip, [string]$File, [string]$Entry)
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { throw "Required package file not found: $File" }
    if ($Zip.GetEntry($Entry)) { throw "Duplicate archive entry: $Entry" }
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
        $Zip, $File, $Entry, [IO.Compression.CompressionLevel]::Optimal)
}

function Add-PackageMetadata {
    param($Zip, [string]$Package, [string]$Version, [string]$Packages)
    $source = Get-Package $Package $Version $Packages
    $files = @(Get-ChildItem -LiteralPath $source -File | Where-Object {
        $_.Name -match '(?i)\.nuspec$|^(license\.(txt|md)|third-party-notices\.txt)$'
    })
    if (-not @($files | Where-Object { $_.Name -match '(?i)\.nuspec$' })) {
        throw "Missing nuspec for $Package $Version."
    }
    foreach ($file in $files) {
        Add-ZipFile $Zip $file.FullName "metadata/$Package/$Version/$($file.Name)"
    }
}

function Update-ExactText {
    param([string]$Path, [string]$Old, [string]$New)
    $text = [IO.File]::ReadAllText($Path)
    $count = [regex]::Matches($text, [regex]::Escape($Old)).Count
    if ($count -ne 1) { throw "Expected one occurrence of '$Old' in $Path; found $count." }
    [IO.File]::WriteAllText($Path, $text.Replace($Old, $New), [Text.UTF8Encoding]::new($true))
}

if (-not $RepositoryRoot) { $RepositoryRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent }
$RepositoryRoot = (Resolve-Path -LiteralPath $RepositoryRoot).Path
$snmpPath = Join-Path $RepositoryRoot 'helpers\snmp\WhatsUpGoldPS.Snmp\lib\SharpSnmpLib-prebuilt.zip'
$sshPath = Join-Path $RepositoryRoot 'helpers\ssh\WhatsUpGoldPS.Ssh\lib\SSH.NET-prebuilt.zip'
$snmpOld = Get-BundledPackageVersion $snmpPath 'Lextm.SharpSnmpLib'
$sshOld = Get-BundledPackageVersion $sshPath 'SSH.NET'
$snmpNew = Get-LatestListedVersion 'Lextm.SharpSnmpLib'
$sshNew = Get-LatestListedVersion 'SSH.NET'
Write-Output "SharpSnmpLib: $snmpOld -> $snmpNew"
Write-Output "SSH.NET: $sshOld -> $sshNew"
if ([version]$snmpNew -lt [version]$snmpOld -or [version]$sshNew -lt [version]$sshOld) {
    throw 'NuGet returned an older listed version than the bundled version; refusing to downgrade.'
}
$updateSnmp = $ForceRebuild -or [version]$snmpNew -gt [version]$snmpOld
$updateSsh = $ForceRebuild -or [version]$sshNew -gt [version]$sshOld
if (-not $updateSnmp -and -not $updateSsh) { return }

$work = Join-Path ([IO.Path]::GetTempPath()) ('WUG-dependency-update-' + [guid]::NewGuid().ToString('N'))
$packages = Join-Path $work 'packages'
New-Item -ItemType Directory -Path $work -Force | Out-Null
try {
    if ($updateSnmp) {
        $source = Get-Package 'Lextm.SharpSnmpLib' $snmpNew $packages
        $snmpZip = Join-Path $work 'snmp.zip'
        $zip = [IO.Compression.ZipFile]::Open($snmpZip, [IO.Compression.ZipArchiveMode]::Update)
        try {
            foreach ($tfm in @('net471', 'net8.0')) {
                Add-ZipFile $zip (Join-Path $source "lib\$tfm\SharpSnmpLib.dll") "Release/$tfm/SharpSnmpLib.dll"
            }
            Add-PackageMetadata $zip 'Lextm.SharpSnmpLib' $snmpNew $packages
        }
        finally { $zip.Dispose() }
        $snmpAssembly = [Reflection.AssemblyName]::GetAssemblyName((Join-Path $source 'lib\net471\SharpSnmpLib.dll')).Version.ToString()
        $snmpHash = (Get-FileHash -LiteralPath $snmpZip -Algorithm SHA256).Hash
    }

    if ($updateSsh) {
        $project = Join-Path $work 'bundle.csproj'
        $xml = @"
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFrameworks>net462;netstandard2.0;net8.0</TargetFrameworks></PropertyGroup>
  <ItemGroup><PackageReference Include="SSH.NET" Version="$sshNew" /></ItemGroup>
</Project>
"@
        [IO.File]::WriteAllText($project, $xml, [Text.UTF8Encoding]::new($true))
        & dotnet restore $project --packages $packages --source 'https://api.nuget.org/v3/index.json' --nologo
        if ($LASTEXITCODE -ne 0) { throw "NuGet restore failed with exit code $LASTEXITCODE." }
        $assets = Get-Content -LiteralPath (Join-Path $work 'obj\project.assets.json') -Raw | ConvertFrom-Json
        $sshZip = Join-Path $work 'ssh.zip'
        $zip = [IO.Compression.ZipFile]::Open($sshZip, [IO.Compression.ZipArchiveMode]::Update)
        $metadata = @{}
        $assemblies = [ordered]@{}
        try {
            foreach ($tfm in @('net462', 'netstandard2.0', 'net8.0')) {
                $target = $assets.targets.$tfm
                if (-not $target) { throw "NuGet did not restore $tfm." }
                foreach ($library in $target.PSObject.Properties) {
                    if ($library.Value.type -ne 'package') { continue }
                    if ($library.Value.runtimeTargets) { throw "Package $($library.Name) contains runtime-specific assets requiring review." }
                    $parts = $library.Name -split '/', 2
                    $runtime = $library.Value.runtime
                    if (-not $runtime) { continue }
                    foreach ($asset in $runtime.PSObject.Properties) {
                        if (-not $asset.Name.EndsWith('.dll', [StringComparison]::OrdinalIgnoreCase)) { continue }
                        $source = Get-Package $parts[0] $parts[1] $packages
                        $file = Join-Path $source ($asset.Name.Replace('/', '\'))
                        $name = [IO.Path]::GetFileName($file)
                        Add-ZipFile $zip $file "Release/$tfm/$name"
                        $assemblies["$tfm/$name"] = $library.Name
                        $metadata[$library.Name] = $parts
                    }
                }
                if (-not $zip.GetEntry("Release/$tfm/Renci.SshNet.dll")) { throw "Missing SSH.NET assembly for $tfm." }
            }
            foreach ($legacy in @(
                @('System.Memory', '4.5.5', 'lib\net461\System.Memory.dll'),
                @('System.Buffers', '4.5.1', 'lib\net461\System.Buffers.dll'),
                @('System.Runtime.CompilerServices.Unsafe', '4.5.3', 'lib\net461\System.Runtime.CompilerServices.Unsafe.dll')
            )) {
                $source = Get-Package $legacy[0] $legacy[1] $packages
                $file = Join-Path $source $legacy[2]
                $name = [IO.Path]::GetFileName($file)
                Add-ZipFile $zip $file "Release/net462/legacy/$name"
                $assemblies["net462/legacy/$name"] = "$($legacy[0])/$($legacy[1])"
                $metadata["$($legacy[0])/$($legacy[1])"] = @($legacy[0], $legacy[1])
            }
            foreach ($key in @($metadata.Keys | Sort-Object)) {
                $parts = $metadata[$key]
                Add-PackageMetadata $zip $parts[0] $parts[1] $packages
            }
            $manifest = Join-Path $work 'assemblies.json'
            [IO.File]::WriteAllText($manifest, ($assemblies | ConvertTo-Json), [Text.UTF8Encoding]::new($true))
            Add-ZipFile $zip $manifest 'metadata/assemblies.json'
        }
        finally { $zip.Dispose() }
        $sshSource = Get-Package 'SSH.NET' $sshNew $packages
        $sshAssembly = [Reflection.AssemblyName]::GetAssemblyName((Join-Path $sshSource 'lib\net462\Renci.SshNet.dll')).Version.ToString()
        $sshHash = (Get-FileHash -LiteralPath $sshZip -Algorithm SHA256).Hash
    }

    $test = Join-Path $RepositoryRoot 'helpers\test\Invoke-WUGBundledDependencyTest.ps1'
    $readme = Join-Path $RepositoryRoot 'README.MD'
    if ($updateSnmp) {
        $loader = Join-Path $RepositoryRoot 'helpers\snmp\WhatsUpGoldPS.Snmp\Private\Get-SharpSnmpLibPackageLocal.ps1'
        $import = Join-Path $RepositoryRoot 'helpers\snmp\WhatsUpGoldPS.Snmp\Public\Import-SharpSnmpLib.ps1'
        $oldHash = (Get-FileHash -LiteralPath $snmpPath -Algorithm SHA256).Hash
        $oldZip = [IO.Compression.ZipFile]::OpenRead($snmpPath)
        try {
            $oldDll = Join-Path $work 'old-SharpSnmpLib.dll'
            [IO.Compression.ZipFileExtensions]::ExtractToFile($oldZip.GetEntry('Release/net471/SharpSnmpLib.dll'), $oldDll)
            $oldAssembly = [Reflection.AssemblyName]::GetAssemblyName($oldDll).Version.ToString()
        }
        finally { $oldZip.Dispose() }
        Update-ExactText $loader $oldHash $snmpHash
        Update-ExactText $import "'$oldAssembly'" "'$snmpAssembly'"
        Update-ExactText $test "'$oldAssembly'" "'$snmpAssembly'"
        Update-ExactText $readme "SharpSnmpLib $snmpOld" "SharpSnmpLib $snmpNew"
        Copy-Item -LiteralPath $snmpZip -Destination $snmpPath -Force
    }
    if ($updateSsh) {
        $module = Join-Path $RepositoryRoot 'helpers\ssh\WhatsUpGoldPS.Ssh\WhatsUpGoldPS.Ssh.psm1'
        $oldHash = (Get-FileHash -LiteralPath $sshPath -Algorithm SHA256).Hash
        $oldZip = [IO.Compression.ZipFile]::OpenRead($sshPath)
        try {
            $oldDll = Join-Path $work 'old-Renci.SshNet.dll'
            [IO.Compression.ZipFileExtensions]::ExtractToFile($oldZip.GetEntry('Release/net462/Renci.SshNet.dll'), $oldDll)
            $oldAssembly = [Reflection.AssemblyName]::GetAssemblyName($oldDll).Version.ToString()
        }
        finally { $oldZip.Dispose() }
        Update-ExactText $module $oldHash $sshHash
        Update-ExactText $module "'$oldAssembly'" "'$sshAssembly'"
        Update-ExactText $test "'$oldAssembly'" "'$sshAssembly'"
        Update-ExactText $readme "SSH.NET $sshOld" "SSH.NET $sshNew"
        Copy-Item -LiteralPath $sshZip -Destination $sshPath -Force
    }
    Write-Output 'Prebuilds updated. Review compatibility and sign all changed PowerShell files before merging.'
}
finally {
    if (Test-Path -LiteralPath $work -PathType Container) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDMQ9/z52MA6BXM
# UiYbjpSm3Joj7O6XJOq46Ai11ZIpmaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAr
# 2yp9X7+UNvj/upCCgov9qfWACexv6Cj1US7t23BzoDANBgkqhkiG9w0BAQEFAASC
# AgA9rnmk9IOpU0CN1aK1E/WmCIeEBsdCZma7kVs6HdITNMviiTEraoRv9BCrADEQ
# IR60uHJAIGc+B/62NFdzzHKNqSNeACGmobOmZFkJt3hRuhywxIOYhK3pMgYLZbZe
# Jn+8IQV+v/0d2ZJtUVXeVMkJ9Je/jinH7hEecY3BXKf+S8ZSfBHW3KYfoiUCzTVU
# 1Z00CtYhAYuC7S4lKHoJdqdXybm+ZeR7+2tXG2wREmwQ/0oqFkrY8JHxjGUkBPWg
# J2L/39KMlvVPf8Nan+8/SSSQki379cXXFIj2SUR36n1BCPNmME0PMfoFSLIOgDz1
# r2a0fI9YPBNl54CD5C91rgi6mYFn0ACwx/00K82VTkmiXGSqL/eHXGuDwwN3nfIg
# jwV9cjMF4obaDVto6n+OoQqQYZhP5t6dCJ6YlcbYy2cBHH0Uyq31fmnzmsKbzIaL
# PC9J4TgUWJYfydJX28Uv2E9jkCxatznJIBwvLkNsvMW9VLocPoSaj/ts0HSQlWNY
# IeveUzGq9lSQxoUQNJjiLGP5zW/2bpZS9dhrEm+XYfpjFIFo5hr0zWzio9yMBtRh
# C1bwqJl8WOaHwBIkYMU/TKEM0ni12invy8aBQgor/Npp6a9Ab0B6SHrRMr1sLEJW
# qKY8r4ANmk5OUBUfJk8eXaBddLZYxO93nBEwUPyPxLHFZKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjIxNjM0MzFaMC8GCSqGSIb3DQEJBDEiBCAUTWhcTxg5
# pz0bFs6I+nkVm0oyjLzyk8wJMQYbKoCOnzANBgkqhkiG9w0BAQEFAASCAgAo4xGd
# memerG7rLM5ltL4BK2QGC6n8gHRErMguoZ3GkbOYgw8XaJEcLQPl4z0jCFKZMwdw
# jdYSrtALy7Du9IK0e+ri6TPzSE+XbJ/Ctm12gDuVS5GYHZ05sGEy1fCXyJpEh6Rc
# 2W9ehDaGHfUUcOg7gwn4cQgZR/lMAs60A1mtPRb+OsghfojOPVvpib3vQu4o05MN
# B/G0qDvHSHAlyr2JqkyKUyAiGNzrXxqr7xk6ilGqal+JUeK319yKaEGcKxn6hb1r
# t6Et6g9j0eWJoFLvMgtCeYRHToQJReM7uFO4obhYKzauveaglG9sI11nonSzF9x2
# 39ClVE9tizLvn19V6nW5Idi5o1IjfAZ21nwWEQNW3jyuyDZ8oKm6qaIuGi2oq5Fl
# U01M8vzXAZnCKElNZgXduvAWEGRoxmQXoeatdIhPZey8ugNdUnUs1mCJA5TXekGh
# WL8su7MLu/riF6QoWoF3q1AHJbmhVNmhfrzVVpBJwZczTi4xqa265OcOdb6AKEXa
# eoWsw7zUH6O/WXzdgnLzBs7gR6auOtNwlxj8jEx+3b+kCfkvzKmGq+qKGZvAdt6N
# ix6EQ9NptEx6kU12o0+zCaj2ghjSb5UHP8z2MxuiomyyjQ/iHvtQOZF3k/oeDC9B
# va6QE4PqmfouHHWRr5tFAPZFgNfs3StNUNobXA==
# SIG # End signature block
