#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\functions\Connect-WUGServer.ps1')
. (Join-Path $PSScriptRoot '..\..\functions\Get-WUGAPIResponse.ps1')
. (Join-Path $PSScriptRoot '..\..\functions\Disconnect-WUGServer.ps1')
. (Join-Path $PSScriptRoot '..\..\functions\Get-WUGConnectionStatus.ps1')
. (Join-Path $PSScriptRoot '..\..\functions\Test-WUGCertificatePin.ps1')
. (Join-Path $PSScriptRoot '..\discovery\DiscoveryHelpers.ps1')
$root=Join-Path $env:TEMP ('WUG-ConnectionScope-' + [guid]::NewGuid().ToString('N'))
$savedLocal=$env:LOCALAPPDATA
$savedScope=$env:WUG_VAULT_SCOPE
$savedDefaults=$script:PSDefaultParameterValues
$savedCallback=[Net.ServicePointManager]::ServerCertificateValidationCallback
$savedGlobals=@{}
foreach ($name in @('WhatsUpServerBaseURI','WUGBearerHeaders','IgnoreSSLErrors','tokenUri','expiry','WUGRefreshToken','_WUGAllowedSSLHosts')) {
    $variable=Get-Variable -Name $name -Scope Global -ErrorAction SilentlyContinue
    $savedGlobals[$name]=@{Exists=$null -ne $variable;Value=$(if ($variable) {$variable.Value} else {$null})}
}
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$passed=0
$script:expectEmptyBody=$false
$script:emptyBodyRequests=0
function Assert-True {param([bool]$Value,[string]$Message) if(-not $Value){throw $Message}}
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
public sealed class WugPinnedJsonFixture : IDisposable {
    private readonly TcpListener listener;
    private readonly X509Certificate2 certificate;
    private readonly Task worker;
    public long RequestContentLength { get; private set; }
    public int Port { get { return ((IPEndPoint)listener.LocalEndpoint).Port; } }
    public bool Completed { get { return worker.IsCompleted; } }
    public WugPinnedJsonFixture(X509Certificate2 cert) {
        certificate = cert;
        RequestContentLength = -1;
        listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        worker = Task.Factory.StartNew(Serve);
    }
    private void Serve() {
        using (var client = listener.AcceptTcpClient())
        using (var stream = new SslStream(client.GetStream(), false)) {
            stream.AuthenticateAsServer(certificate, false, SslProtocols.Tls12, false);
            var reader = new StreamReader(stream, Encoding.ASCII);
            string line;
            while (!String.IsNullOrEmpty(line = reader.ReadLine())) {
                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)) {
                    RequestContentLength = Int64.Parse(line.Substring("Content-Length:".Length).Trim());
                }
            }
            byte[] body = Encoding.UTF8.GetBytes("{\"data\":{\"nested\":{\"value\":42}}}");
            byte[] headers = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n");
            stream.Write(headers, 0, headers.Length);
            stream.Write(body, 0, body.Length);
            stream.Flush();
        }
    }
    public void Complete() { worker.GetAwaiter().GetResult(); }
    public void Dispose() { listener.Stop(); }
}
'@
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    Add-Type -TypeDefinition @'
using System.Net;
using System.Net.Security;
using System.Threading.Tasks;
public static class WugConnectionCallbackWorker {
    public static bool Invoke(RemoteCertificateValidationCallback callback, string uri, SslPolicyErrors errors) {
        HttpWebRequest request = (HttpWebRequest)WebRequest.Create(uri);
        return Task.Factory.StartNew<bool>(() => callback(request, null, null, errors)).GetAwaiter().GetResult();
    }
}
'@
}
function Invoke-RestMethod {
    [CmdletBinding()]
    param($Uri,$Method,$Headers,$Body,[switch]$SkipCertificateCheck)
    if ($PSVersionTable.PSEdition -eq 'Core') {
        Assert-True $SkipCertificateCheck.IsPresent 'Core request did not receive scoped SSL option.'
        if ($script:expectInherited) {
            Assert-True ($PSDefaultParameterValues['Invoke-WebRequest:TimeoutSec'] -eq 17) 'Unrelated caller defaults were lost.'
        }
    }
    Assert-True ($Uri -like 'https://127.0.0.1:*') 'Unexpected non-fixture API URI.'
    if ($script:expectEmptyBody -and $Uri -notlike '*/token' -and @('POST','PUT') -contains $Method) {
        Assert-True ($PSBoundParameters.ContainsKey('Body')) 'Empty-body request did not bind Body.'
        Assert-True ($null -ne $Body -and $Body.Length -eq 0) 'Empty-body request did not pass a zero-length body.'
        $script:emptyBodyRequests++
    }
    $script:requestCount++
    if ($Uri -like '*/token') {
        return [pscustomobject]@{token_type='Bearer';access_token='offline-fixture-token';expires_in=3600;refresh_token='offline-fixture-refresh'}
    }
    return [pscustomobject]@{data=@([pscustomobject]@{id=818})}
}
try {
    $env:LOCALAPPDATA=Join-Path $root 'local'
    $env:WUG_VAULT_SCOPE='CurrentUser'
    . (Join-Path $PSScriptRoot '..\discovery\DiscoveryHelpers.ps1')
    $listener.Start()
    $port=([Net.IPEndPoint]$listener.LocalEndpoint).Port
    $pin=('A'*64)
    $savedPin=Save-WUGCertificatePin -HostName '127.0.0.1' -Port $port -Sha256 $pin -Provider 'PinTest'
    Assert-True ($savedPin.Sha256 -ceq $pin.ToLowerInvariant()) 'Certificate pin was not saved.'
    Assert-True ((Get-WUGCertificatePin -HostName '127.0.0.1' -Port $port -Provider 'PinTest').Sha256 -ceq $pin.ToLowerInvariant()) 'Certificate pin was not loaded.'
    Assert-True (Remove-WUGCertificatePin -HostName '127.0.0.1' -Port $port -Provider 'PinTest' -Confirm:$false) 'Certificate pin was not removed.'
    Assert-True ($null -eq (Get-WUGCertificatePin -HostName '127.0.0.1' -Port $port -Provider 'PinTest')) 'Removed certificate pin was still loaded.'
    $pinCallback=Get-WUGCertificatePinCallback -HostName '127.0.0.1' -Sha256 $pin
    Assert-True ($null -ne $pinCallback) 'Certificate pin callback was not created.'
    $rsa=[Security.Cryptography.RSA]::Create(2048)
    $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=fixture.invalid', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $generated=$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
    try { $certificate=[Security.Cryptography.X509Certificates.X509Certificate2]::new($generated.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx)) }
    finally { $generated.Dispose() }
    $expired=$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-3), [DateTimeOffset]::UtcNow.AddDays(-1))
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        $actualPin=[BitConverter]::ToString($sha.ComputeHash($certificate.RawData)).Replace('-','')
        $expiredPin=[BitConverter]::ToString($sha.ComputeHash($expired.RawData)).Replace('-','')
        $errors=[Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch -bor [Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors
        $fixtureRequest=[Net.HttpWebRequest]::Create('https://127.0.0.1/')
        $otherRequest=[Net.HttpWebRequest]::Create('https://other.invalid/')
        $callback=Get-WUGCertificatePinCallback -HostName '127.0.0.1' -Sha256 $actualPin -AllowCertificateNameMismatch
        Assert-True ($callback.Invoke($fixtureRequest,$certificate,$null,$errors)) 'A verified WUG pin must accept a name mismatch.'
        Assert-True (-not $callback.Invoke($otherRequest,$certificate,$null,$errors)) 'The WUG pin must not authenticate another request host.'
        Assert-True (-not $callback.Invoke($fixtureRequest,$null,$null,[Net.Security.SslPolicyErrors]::RemoteCertificateNotAvailable)) 'A missing certificate must be rejected.'
        $wrongCallback=Get-WUGCertificatePinCallback -HostName '127.0.0.1' -Sha256 ('0'*64) -AllowCertificateNameMismatch
        Assert-True (-not $wrongCallback.Invoke($fixtureRequest,$certificate,$null,$errors)) 'An incorrect pin must be rejected.'
        $expiredCallback=Get-WUGCertificatePinCallback -HostName '127.0.0.1' -Sha256 $expiredPin -AllowCertificateNameMismatch
        Assert-True (-not $expiredCallback.Invoke($fixtureRequest,$expired,$null,$errors)) 'An expired pinned certificate must be rejected.'
        $strictCallback=Get-WUGCertificatePinCallback -HostName '127.0.0.1' -Sha256 $actualPin
        Assert-True (-not $strictCallback.Invoke($fixtureRequest,$certificate,$null,$errors)) 'Other providers must still reject a name mismatch.'
        $fixture=[WugPinnedJsonFixture]::new($certificate)
        try {
            $json=Invoke-WUGPinnedHttpRequest -Uri "https://127.0.0.1:$($fixture.Port)/" -CertificatePin $actualPin -AllowCertificateNameMismatch
            Assert-True ($json.data.nested.value -eq 42) 'Pinned JSON response was not parsed correctly.'
            $fixture.Complete()
        }
        catch {
            if ($fixture.Completed) { $fixture.Complete() }
            throw
        }
        finally { $fixture.Dispose() }
        $passed++
        'PASS: Scoped certificate pin and nested JSON over HTTPS'
        $emptyBodyFixture=[WugPinnedJsonFixture]::new($certificate)
        try {
            $null=Invoke-WUGPinnedHttpRequest -Uri "https://127.0.0.1:$($emptyBodyFixture.Port)/" -Method POST -Body ([string]::Empty) -CertificatePin $actualPin -AllowCertificateNameMismatch
            $emptyBodyFixture.Complete()
            Assert-True ($emptyBodyFixture.RequestContentLength -eq 0) 'Pinned empty-body POST did not send Content-Length: 0.'
        }
        catch {
            if ($emptyBodyFixture.Completed) { $emptyBodyFixture.Complete() }
            throw
        }
        finally { $emptyBodyFixture.Dispose() }
        $passed++
        'PASS: Pinned empty-body request sends Content-Length: 0'
    }
    finally { $sha.Dispose(); $expired.Dispose(); $certificate.Dispose(); $rsa.Dispose() }
    $secret=[Security.SecureString]::new()
    try {
        foreach ($character in "127.0.0.1|$port|https|fixture-user|offline-fixture-password|True".ToCharArray()) { $secret.AppendChar($character) }
        $null=Save-DiscoveryCredential -Name 'WUG.Server' -SecureSecret $secret
    }
    finally {$secret.Dispose()}
    foreach ($withDefaults in @($false,$true)) {
        $script:expectInherited=$withDefaults
        $script:requestCount=0
        $script:PSDefaultParameterValues=$null
        if ($withDefaults) {$script:PSDefaultParameterValues=@{'Invoke-WebRequest:TimeoutSec'=17}}
        Connect-WUGServer -AutoConnect -ErrorAction Stop
        Assert-True ($global:WUGBearerHeaders.Authorization -eq 'Bearer offline-fixture-token') 'Auto-connect did not set token state.'
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            $callback = [Net.ServicePointManager]::ServerCertificateValidationCallback
            $invalid = [Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors
            Assert-True ([WugConnectionCallbackWorker]::Invoke($callback, 'https://127.0.0.1/', $invalid)) 'WUG callback rejected the selected host on a worker thread.'
            Assert-True (-not [WugConnectionCallbackWorker]::Invoke($callback, 'https://other.example/', $invalid)) 'WUG callback accepted a different host with invalid TLS.'
            Assert-True ([WugConnectionCallbackWorker]::Invoke($callback, 'https://other.example/', [Net.Security.SslPolicyErrors]::None)) 'WUG callback rejected a valid certificate for another host.'
        }
        $response=Get-WUGAPIResponse -Uri "$global:WhatsUpServerBaseURI/api/v1/devices/818" -Method GET
        Assert-True ($response.data[0].id -eq 818) 'API response shape changed.'
        Assert-True ($script:requestCount -eq 2) 'Unexpected request count.'
        $status=Get-WUGConnectionStatus
        Assert-True $status.Connected 'Connection status did not report the active authenticated session.'
        Assert-True ($status.Server -eq '127.0.0.1') 'Connection status returned the wrong server.'
        Assert-True ($status.Protocol -eq 'https') 'Connection status returned the wrong protocol.'
        Assert-True $status.Authenticated 'Connection status did not report authentication.'
        Assert-True $status.RefreshTokenAvailable 'Connection status did not expose refresh-token availability.'
        Assert-True $status.IgnoreCertificateErrors 'Connection status did not report the saved TLS opt-in.'
        if ($withDefaults) {
            Assert-True ($script:PSDefaultParameterValues.Count -eq 1) 'SSL defaults leaked into caller table.'
            Assert-True ($script:PSDefaultParameterValues['Invoke-WebRequest:TimeoutSec'] -eq 17) 'Caller defaults changed.'
        }
        else {Assert-True ($null -eq $script:PSDefaultParameterValues) 'Null caller defaults unexpectedly replaced.'}
        Disconnect-WUGServer
        Assert-True ($null -eq $global:WUGBearerHeaders) 'Disconnect did not clear session.'
        $passed++
        "PASS: Real vault auto-connect/API/disconnect with caller defaults=$withDefaults"
    }
    Connect-WUGServer -AutoConnect -ErrorAction Stop
    $script:expectEmptyBody=$true
    $script:emptyBodyRequests=0
    $script:requestCount=0
    $null=Get-WUGAPIResponse -Uri "$global:WhatsUpServerBaseURI/api/v1/devices/818/attributes/-" -Method POST -Body ([string]::Empty)
    $null=Get-WUGAPIResponse -Uri "$global:WhatsUpServerBaseURI/api/v1/devices/818/attributes/1" -Method PUT -Body ([string]::Empty)
    Assert-True ($script:emptyBodyRequests -eq 2) 'API helper did not forward both explicitly empty request bodies.'
    Assert-True ($script:requestCount -eq 2) 'Unexpected request count for empty-body checks.'
    $script:expectEmptyBody=$false
    Disconnect-WUGServer
    $passed++
    'PASS: API helper forwards explicit empty POST and PUT bodies'
    function Invoke-WUGPinnedHttpRequest {
        [CmdletBinding()]
        param($Uri,$Method,$Headers,$Body,$CertificatePin,[switch]$AllowCertificateNameMismatch)
        Assert-True ($CertificatePin -eq ('B'*64) -and $AllowCertificateNameMismatch) 'Explicit vault connection pin was not used.'
        return [pscustomobject]@{token_type='Bearer';access_token='offline-fixture-token';expires_in=3600;refresh_token='offline-fixture-refresh'}
    }
    Connect-WUGServer -AutoConnect -CertificatePin ('B'*64) -DoNotSave -ErrorAction Stop
    Assert-True ($global:WUGCertificatePin -eq ('B'*64)) 'Auto-connect overwrote the explicitly supplied certificate pin.'
    Disconnect-WUGServer
    $passed++
    'PASS: Explicit certificate pin overrides the saved vault value'
    "$passed connection-scope cases passed ($($PSVersionTable.PSEdition))."
}
finally {
    $listener.Stop()
    $script:PSDefaultParameterValues=$savedDefaults
    $env:LOCALAPPDATA=$savedLocal;$env:WUG_VAULT_SCOPE=$savedScope
    [Net.ServicePointManager]::ServerCertificateValidationCallback=$savedCallback
    foreach ($name in $savedGlobals.Keys) {
        if ($savedGlobals[$name].Exists) {Set-Variable -Name $name -Scope Global -Value $savedGlobals[$name].Value}
        else {Remove-Variable -Name $name -Scope Global -ErrorAction SilentlyContinue}
    }
    if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force}
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCD0R2ZolOJA0I5f
# yk5zq0NZU1ri4bpCfsY80AhrxIImaqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCCd
# mrJc2TqVdL9YAz3+tx3kxws6wZSszt7DhqetrAkP3TANBgkqhkiG9w0BAQEFAASC
# AgBPAuFGZdjCGa3tVk3CWMOTgW+7dCrpQe1yJ9rXh4gFSQQ1U2L/RAW/RkUZ/8Xi
# t63kMmiRbkBBePqOgwaqL5Kp82vQsYzs/NmVlCt50xMhYcvKj3OQgkf4qk18vvv+
# qscANCmGaYFUvLl98LylwLU4hkWm5CxNWzayZ12INb/S+CoYFpqKOrIUyd4UiMSo
# xf6BSgt8VhwFmjw4Ke9/l8q6j3hSzUUhVqxlThYPst8xX4dgksxekj0ye2O8xSgi
# hlagNKXA2RxP7HF/7YgQ+hMYWDb5dMCxgcVPg1KqAXh6V0SZoY0/5wl4Mjtdo0Gf
# M7XCxZp34TRrZohC2tJY6BZqu4lbm1XfH/xsXg6NTPxYz5Cu2ARPMWZdx43zxFei
# jl2+Fo2FS52JsCKWImixhbCAC3jkc0eq6vVcrMva8ekWEEXH1XFXotm77ThtWXmS
# XFvFDPGG3hPrqalfI0cQHb6D63HDdNiBkhss+RcnnukEcYtEDzKi5QKFgj8i6gnu
# 6IGjfLr4ngpm4gNy1sTAiR7xj7Ngys43Qr9KZwdOu9p6dZWgfBVWfP4oC1n3R4ws
# GPh9Qs7f7QI1IxAL/1jUdOGFDBKjklV/mpwAkia8Q4p6YiO3g3IsWgm/9b+aHloe
# 50K/BWS18l/R9/iYGPbQXjlMviZVawXUb9fGCixD0H4TYKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjgyMDM5MTJaMC8GCSqGSIb3DQEJBDEiBCDEni6FCo5h
# vMeA+YgQrS3F15fG78vmv+mCjHerRyozPTANBgkqhkiG9w0BAQEFAASCAgBgpQR7
# lSaYXjqHTa7Y06YGvhISNQyPCnCM+YWOVpE+G/vh2d2xSsJ0yO1FaOyr5flnbTf4
# hXPTiasKlIHCPz77QhA7nUTVN/aAraE8DJ3R1OGeC5ABaqRhQ1dGZu8X/DU4aE8Q
# SFQ5rUBNOXjQpcYpbOd2B33EDKg4jdLza7HJZvzIlMafUNV2xtOTLL3JO5TnFsBT
# hrgbbsvWNSoa1hfSiSQsLJvBgeiQokhg7KYWibGOuNCIQHW3EhdNB6lse/iDF3Wv
# xeTL5wRAx6Q7xVKlwZD418RZnpP6QSmzNnTEy+d6MxbuXdxOEwyw0Rek0725dtNH
# O/I7IwLojdMW+Y84WAYqbEZfCs0ysufBt7itfoYtX0SBb89QGfSzQsfxx9PGTi/3
# nt/FRfmLmHfgGbsJwpZ+RnWE2rZgDiI2FnXrq2Txc0ajF3mGvvJYV69ynMzOiSQg
# YdRs6OM0Iw2hNtOgX2J5JY7xqIXmmtHlnLFFfizRA82JQ4Z1BEjAOmCCErEm3jZV
# VghdxhAPbPX+XoPGgFaX3BqtcdQC2kAWftVXHUUoonopGdHhvtyjaYZCsbICh6n0
# TCjN+GZk3ZfyQq9P6KjEt1mL7+14TjOAvraxl38Q2X4elzluwO8ruUE8zs72rZE6
# sh4jUeJRRxOjaAPeG8/jQbIUfmPmfx9DjwAhmg==
# SIG # End signature block
