<#
.SYNOPSIS
  Renders the winget manifests for a published release, checks them with winget, and (only when asked) opens the
  pull request to microsoft/winget-pkgs.

.DESCRIPTION
  The release workflow already attaches the rendered manifests (winget-manifests.zip). This does the same from a
  published release, so that nothing is typed by hand: it takes the installer's SHA-256 from the release's own
  SHA256SUMS.txt, fills installer/winget/*.yaml, and runs `winget validate`.

  -Submit opens the pull request with Microsoft's wingetcreate. It needs a GitHub token with public_repo scope
  (-Token, or wingetcreate asks you to sign in) and the Microsoft CLA signed by the account that opens it; the first
  time, the CLA bot comments on the pull request with what to do. Nothing is submitted without -Submit.

.EXAMPLE
  .\installer\Publish-Winget.ps1 -Version 0.2.2
  .\installer\Publish-Winget.ps1 -Version 0.2.2 -Submit
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [string]$Repository = 'nikhlgoel/dnet-engine',
    [switch]$Submit,
    [string]$Token
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$base = "https://github.com/$Repository/releases/download/v$Version"
$name = "DNetEngine-$Version-x64-setup.exe"

$sums = (Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt").Content
if ($sums -is [byte[]]) { $sums = [Text.Encoding]::UTF8.GetString($sums) }
$line = $sums -split "`n" | Where-Object { $_.Trim().EndsWith($name) } | Select-Object -First 1
if (-not $line) { throw "SHA256SUMS.txt of v$Version does not name $name" }
$sha = ($line.Trim() -split '\s+')[0].ToUpperInvariant()
if ($sha -notmatch '^[0-9A-F]{64}$') { throw "that is not a SHA-256: $sha" }

$out = Join-Path $repo "target/winget/$Version"
New-Item -ItemType Directory -Force $out | Out-Null
foreach ($template in Get-ChildItem (Join-Path $PSScriptRoot 'winget/*.yaml')) {
    $text = (Get-Content $template.FullName -Raw).Replace('${VERSION}', $Version).Replace('${INSTALLER_URL}', "$base/$name").Replace('${INSTALLER_SHA256}', $sha)
    if ($text.Contains('${')) { throw "$($template.Name) still has a placeholder" }
    [IO.File]::WriteAllText((Join-Path $out $template.Name), $text, (New-Object Text.UTF8Encoding($false)))
}

winget validate --manifest $out
if ($LASTEXITCODE -ne 0) { throw 'winget validate refused the manifests' }
Write-Host "Manifests are in $out"
Write-Host "To try the install from them on this computer (administrator, once: winget settings --enable LocalManifestFiles):"
Write-Host "  winget install --manifest `"$out`""

if (-not $Submit) {
    Write-Host "Nothing was submitted. To open the pull request: .\installer\Publish-Winget.ps1 -Version $Version -Submit"
    return
}
if (-not (Get-Command wingetcreate -ErrorAction SilentlyContinue)) {
    throw 'wingetcreate is not installed: winget install Microsoft.WingetCreate'
}
$arguments = @('submit', $out, '--prtitle', "New version: DNetEngine.DNetEngine version $Version")
if ($Token) { $arguments += @('--token', $Token) }
& wingetcreate @arguments
