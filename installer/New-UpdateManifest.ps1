<#
  T249 (ADR-0014) - what a release publishes for the service's updater: update.json, which names the NSIS
  installer and says what it must contain, and update.json.sig, the raw RSA PKCS#1 v1.5 SHA-256 signature of
  the exact bytes of update.json. The service (crates/dnet-config/src/update_manifest.rs) believes nothing else.

  T260 (ADR-0016): given the phone's package (DNetEngine-<version>-android.apk) instead, it writes
  update-android.json and update-android.json.sig, which the Android app reads.

  The key is that of the certificate DNET_SIGN_THUMBPRINT names, in the current user's store: the one the
  installer itself is signed with (Sign-Files.ps1).

  -Certificate  a public certificate the signature must verify against. A release passes
                installer\dnet-engine-signing.cer, so a manifest the installed service would refuse is never
                published.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][string]$OutDir,
    [string]$Certificate
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Not `$installer`: names are not case-sensitive here, and that is the string parameter.
$setup = Get-Item -LiteralPath $Installer
if ($setup.Name -cnotmatch '^DNetEngine-((?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8}))-(x64-setup\.exe|android\.apk)$') {
    throw "Not the name of a release's file (DNetEngine-<version>-x64-setup.exe or -android.apk): $($setup.Name)"
}
$version = $Matches[1]
$manifest = if ($Matches[2] -eq 'android.apk') { 'update-android.json' } else { 'update.json' }

$thumbprint = $env:DNET_SIGN_THUMBPRINT
if ([string]::IsNullOrWhiteSpace($thumbprint)) {
    throw 'DNET_SIGN_THUMBPRINT is not set: there is no key to sign the manifest with.'
}
$signer = Get-Item -LiteralPath "Cert:\CurrentUser\My\$thumbprint"

$sha256 = (Get-FileHash -LiteralPath $setup.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
$json = '{{"version":"{0}","file":"{1}","size":{2},"sha256":"{3}"}}' -f $version, $setup.Name, $setup.Length, $sha256
# No byte order mark: the signature is over exactly these bytes.
$bytes = (New-Object System.Text.UTF8Encoding $false).GetBytes($json)

$rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($signer)
if ($null -eq $rsa) { throw "The certificate $thumbprint has no RSA private key." }
try {
    $signature = $rsa.SignData($bytes,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
} finally {
    $rsa.Dispose()
}

if ($Certificate) {
    $path = (Resolve-Path -LiteralPath $Certificate).ProviderPath
    $expected = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $path
    $public = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($expected)
    try {
        $good = $public.VerifyData($bytes, $signature,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } finally {
        $public.Dispose()
    }
    if (-not $good) {
        throw "The signature does not verify against ${Certificate}: installed copies would refuse this update."
    }
}

$out = (New-Item -ItemType Directory -Force -Path $OutDir).FullName
[System.IO.File]::WriteAllBytes((Join-Path $out $manifest), $bytes)
[System.IO.File]::WriteAllBytes((Join-Path $out "$manifest.sig"), $signature)
Write-Host "${manifest}: $json"
