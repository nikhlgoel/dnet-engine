<#
.SYNOPSIS
  T247 - installs the previous public release on a THROWAWAY machine, saves a server, installs the new build over it,
  and checks that the server and the service are still there. For the release workflow. Needs an administrator shell.

.DESCRIPTION
  Everyone who already has DNet Engine reaches a new release by installing over the old one. Two ways are tried:

    A. the new installer over the old version (what an upgrade does now, and what a winget upgrade does);
    B. the old version uninstalled first, keeping its settings, then the new one installed.

  The saved server is a made-up one at a documentation address (192.0.2.10). Nothing connects to it.

  It installs a Windows service and at the end removes it AND ITS SETTINGS. So it refuses to start where DNet Engine,
  its service or its data folder already exists.

  It does not reach the installer's "already installed" page: that page is only shown to a person.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Previous,
    [Parameter(Mandatory = $true)][string]$New,
    [Parameter(Mandatory = $true)][string]$Version,
    # xtask.exe built from the source of the version in -Previous: it saves the test server as that version would.
    [Parameter(Mandatory = $true)][string]$Seeder
)

$ErrorActionPreference = 'Continue'
$installDir = 'C:\Program Files\DNet Engine'
$dataDir = 'C:\ProgramData\DNet Engine'
$cli = Join-Path $installDir 'dnetctl.exe'
$label = 'upgrade-test'
$address = '192.0.2.10'
$script:failed = 0

function Pass($what) { Write-Host "PASS  $what" -ForegroundColor Green }
function Fail($what) { Write-Host "FAIL  $what" -ForegroundColor Red; $script:failed++ }
function Check($ok, $what) { if ($ok) { Pass $what } else { Fail $what } }
function Step($title) { Write-Host ''; Write-Host "== $title" -ForegroundColor Cyan }
function Stop-Test($why) { Write-Host "STOPPED  $why" -ForegroundColor Red; exit 1 }

# Waits for the installer only, not with -Wait: that also waits for what the installer started, and a quiet install
# starts the tray, which does not end.
function Install-Build($installer) {
    $p = Start-Process -FilePath $installer -ArgumentList '/S' -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit(300000)) { Stop-Test "$(Split-Path $installer -Leaf) did not finish within five minutes" }
    if ($p.ExitCode -ne 0) { Stop-Test "$(Split-Path $installer -Leaf) exited with $($p.ExitCode)" }
    Pass "installed $(Split-Path $installer -Leaf)"
}

# The saved servers, as the installed command-line tool lists them. The service needs a moment after an install.
function Get-Endpoints {
    for ($attempt = 1; $attempt -le 20; $attempt++) {
        $out = & $cli endpoints 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0) { return $out }
        Start-Sleep -Seconds 1
    }
    Stop-Test "the installed service did not answer: $out"
}

# The published version holds "add a server" for the person's approval, and a CI machine has nobody at its console to
# give it. So the server is written as the old version saves it, by that version's own developer tool (-Seeder), while
# its service is stopped.
function Add-TestServer {
    $dir = Join-Path ([IO.Path]::GetTempPath()) 'dnet-upgrade-test'
    New-Item -ItemType Directory -Force $dir | Out-Null
    $server = '{"server_port":443,"server_name":"example.com","spki_sha256_hex":"' + ('ab' * 32) +
        '","auth_password":"made-up-for-the-upgrade-test","obfs_password":"another-made-up-for-the-upgrade-test",' +
        '"origin_url":"http://example.com/"}'
    [IO.File]::WriteAllText((Join-Path $dir 'hy2-client.json'), $server)
    Get-Endpoints | Out-Null
    Get-Process -Name 'dnet-tray' -ErrorAction SilentlyContinue | Stop-Process -Force
    Stop-Service -Name 'DNetEngine' -Force
    try {
        $out = & $Seeder import-harness-endpoint --host $address --label $label --state-dir $dir 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { Stop-Test "the test server could not be saved: $out" }
    }
    finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        Start-Service -Name 'DNetEngine'
    }
    $line = (Get-Endpoints) -split "`r?`n" | Where-Object { $_ -match [regex]::Escape($address) } | Select-Object -First 1
    if (-not $line) { Stop-Test 'the old version does not list the test server it was given' }
    Pass 'the old version saved the test server'
    return ($line -split '\s+')[0]
}

function Test-Upgraded($id) {
    $service = Get-Service -Name 'DNetEngine' -ErrorAction SilentlyContinue
    Check ($service -and $service.Status -eq 'Running') 'the service is running'
    $line = (Get-Endpoints) -split "`r?`n" | Where-Object { $_ -match [regex]::Escape($address) } | Select-Object -First 1
    Check ([bool]($line -and $line.StartsWith($id) -and $line -match $label)) 'the saved server is still there, the same one'
    $installed = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\DNet Engine' -ErrorAction SilentlyContinue).DisplayVersion
    Check ($installed -eq $Version) "Windows lists version $installed (expected $Version)"
    $run = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).'DNet Engine'
    Check ([bool]$run) 'the tray still starts when someone signs in'
}

function Uninstall-KeepingSettings {
    $p = Start-Process -FilePath (Join-Path $installDir 'uninstall.exe') -ArgumentList '/S' -Wait -PassThru
    if ($p.ExitCode -ne 0) { Stop-Test "the uninstaller exited with $($p.ExitCode)" }
    Start-Sleep -Seconds 5
    if (Get-Service -Name 'DNetEngine' -ErrorAction SilentlyContinue) { Stop-Test 'the service was not removed' }
}

function Remove-Everything {
    & (Join-Path $installDir 'dnetd.exe') uninstall --remove-settings
    if ($LASTEXITCODE -ne 0) { Stop-Test 'the service and its settings could not be removed' }
    Uninstall-KeepingSettings
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Stop-Test 'run this from an ADMINISTRATOR PowerShell: it installs a Windows service' }
foreach ($path in @($Previous, $New, $Seeder)) { if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Stop-Test "no such file: $path" } }
if ((Test-Path $installDir) -or (Test-Path $dataDir) -or (Get-Service -Name 'DNetEngine' -ErrorAction SilentlyContinue)) {
    Stop-Test 'DNet Engine, or its settings, are already on this machine. This test removes them, so it runs only on a machine without them.'
}
$Previous = (Resolve-Path -LiteralPath $Previous).Path
$New = (Resolve-Path -LiteralPath $New).Path
$Seeder = (Resolve-Path -LiteralPath $Seeder).Path

Step 'A. the new version over the old one'
Install-Build $Previous
$id = Add-TestServer
Install-Build $New
Test-Upgraded $id
Remove-Everything

Step 'B. the old version removed first, its settings kept'
Install-Build $Previous
$id = Add-TestServer
Uninstall-KeepingSettings
Install-Build $New
Test-Upgraded $id
Remove-Everything

# A quiet install starts the tray (T247). A runner may have no desktop for it, so this only tidies up.
Get-Process -Name 'dnet-tray' -ErrorAction SilentlyContinue | Stop-Process -Force

Write-Host ''
if ($script:failed -gt 0) { Write-Host "$($script:failed) check(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'No check failed.' -ForegroundColor Green
exit 0
