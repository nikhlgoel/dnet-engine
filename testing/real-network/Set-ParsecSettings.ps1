<#
.SYNOPSIS
  Puts Parsec's advanced settings at the values that suit a stream that crosses DNet Engine, in one command, with a backup
  and a way back. Run it with Parsec CLOSED (quit it from its tray icon). No administrator rights are needed.

.DESCRIPTION
  Parsec keeps these settings in  %APPDATA%\Parsec\config.json  (and in  C:\ProgramData\Parsec\config.json  when it was
  installed for every user). This script changes only the keys named below, leaves every other setting as it is, saves
  the old file next to it as  config.json.bak-<time> , and checks that the new file is valid JSON before it replaces the
  old one (Parsec erases a config file that is not valid JSON). Parsec reads the file when it starts.

  The values (each key and its meaning is from Parsec's own list, "All Advanced Configuration Options"):

    The computer you SIT AT (client):
      client_decoder_10bit     false  10-bit colour costs latency and bandwidth and ignores the decoder setting
      client_vsync             0      VSync adds delay (Parsec says so); turn it back on if you see tearing
      client_audio_min_buffer_ms 75, client_audio_max_buffer_ms 150
                                      a little more audio buffer, because the path has jitter and audio crackles first
      client_overlay_warnings  1      keep Parsec's own network and hardware warnings visible

    The computer that is SHARED (host):
      encoder_bitrate          15     the most video Parsec may send, in Mbit/s (its default is 10). A higher cap makes
                                      every keyframe bigger and a lost packet more costly; a lower one is blurrier
      encoder_fps              60
      encoder_min_qp           5      Parsec's "Lowest latency"
      host_full_fps            false  not for full-screen games (Parsec says so)

  -Role client | host | both (default both: the same laptop can be either).
  -Show        prints the current value of each key and changes nothing.
  -Revert      puts back the newest backup.
  -Close       quits Parsec first instead of refusing to run while it is open.
  -ConfigPath  works on one file you name (used for testing this script).

.EXAMPLE
  .\Set-ParsecSettings.ps1 -Show
  .\Set-ParsecSettings.ps1
  .\Set-ParsecSettings.ps1 -Role host -Bitrate 12
  .\Set-ParsecSettings.ps1 -Revert
#>
[CmdletBinding()]
param(
    [ValidateSet('client', 'host', 'both')][string]$Role = 'both',
    [int]$Bitrate = 15,
    [switch]$Show,
    [switch]$Revert,
    [switch]$Close,
    [string]$ConfigPath = ''
)
$ErrorActionPreference = 'Stop'

$client = [ordered]@{
    client_decoder_10bit       = $false
    client_vsync               = 0
    client_audio_min_buffer_ms = 75
    client_audio_max_buffer_ms = 150
    client_overlay_warnings    = 1
}
$hostSide = [ordered]@{
    encoder_bitrate = $Bitrate
    encoder_fps     = 60
    encoder_min_qp  = 5
    host_full_fps   = $false
}
$wanted = [ordered]@{}
if ($Role -in 'client', 'both') { foreach ($k in $client.Keys) { $wanted[$k] = $client[$k] } }
if ($Role -in 'host', 'both') { foreach ($k in $hostSide.Keys) { $wanted[$k] = $hostSide[$k] } }

$files = @()
if ($ConfigPath) { $files += $ConfigPath }
else {
    foreach ($p in @((Join-Path $env:APPDATA 'Parsec\config.json'), (Join-Path $env:ProgramData 'Parsec\config.json'))) {
        if (Test-Path -LiteralPath $p) { $files += $p }
    }
}
if (-not $files) { throw 'No Parsec config.json found. Start Parsec once (so it writes one), quit it, and run this again.' }

if (-not $Show -and -not $ConfigPath) {
    $running = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^parsec' }
    if ($running) {
        if ($Close) {
            $running | Stop-Process -Force
            Start-Sleep -Seconds 2
        }
        else {
            throw 'Parsec is running. Quit it from its tray icon (right-click the icon, Quit), then run this again. Parsec rewrites its settings file when it closes, so a change made while it is open can be lost.'
        }
    }
}

function Read-Config([string]$path) {
    $raw = Get-Content -LiteralPath $path -Raw -Encoding UTF8
    $parsed = $raw | ConvertFrom-Json
    # The file is an array: a one-line comment, then one object of settings.
    $items = @($parsed)
    $settings = $items | Where-Object { $_ -isnot [string] } | Select-Object -First 1
    $header = $items | Where-Object { $_ -is [string] } | Select-Object -First 1
    if (-not $settings) { $settings = [pscustomobject]@{} }
    if (-not $header) { $header = 'See https://parsec.app/config for documentation and example. JSON must be valid before saving or file be will be erased.' }
    return @{ Header = $header; Settings = $settings }
}

function Get-Value($settings, [string]$key) {
    $p = $settings.PSObject.Properties[$key]
    if ($null -eq $p) { return '(not set: Parsec default)' }
    return $p.Value.value
}

foreach ($file in $files) {
    Write-Host ''
    Write-Host "== $file"
    if ($Revert) {
        $bak = Get-ChildItem -LiteralPath (Split-Path $file) -Filter "$(Split-Path $file -Leaf).bak-*" | Sort-Object Name | Select-Object -Last 1
        if (-not $bak) { Write-Host 'no backup to go back to'; continue }
        Copy-Item -LiteralPath $bak.FullName -Destination $file -Force
        Write-Host "put back $($bak.Name)"
        continue
    }
    $cfg = Read-Config $file
    $rows = foreach ($k in $wanted.Keys) {
        [pscustomobject]@{ Setting = $k; Was = (Get-Value $cfg.Settings $k); Now = $wanted[$k] }
    }
    $rows | Format-Table -AutoSize | Out-String | Write-Host
    if ($Show) { continue }

    foreach ($k in $wanted.Keys) {
        $entry = [pscustomobject]@{ value = $wanted[$k] }
        if ($cfg.Settings.PSObject.Properties[$k]) { $cfg.Settings.$k = $entry }
        else { $cfg.Settings | Add-Member -NotePropertyName $k -NotePropertyValue $entry }
    }
    $text = ConvertTo-Json -InputObject @($cfg.Header, $cfg.Settings) -Depth 10
    $null = $text | ConvertFrom-Json   # throws if it is not valid JSON; nothing is written then
    $bakPath = "$file.bak-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    Copy-Item -LiteralPath $file -Destination $bakPath
    [System.IO.File]::WriteAllText($file, $text, (New-Object System.Text.UTF8Encoding($false)))
    $check = Read-Config $file
    $bad = foreach ($k in $wanted.Keys) { if ("$(Get-Value $check.Settings $k)" -ne "$($wanted[$k])") { $k } }
    if ($bad) { Copy-Item -LiteralPath $bakPath -Destination $file -Force; throw "the saved file did not hold: $($bad -join ', '); the old file was put back" }
    Write-Host "saved. Old file kept as $(Split-Path $bakPath -Leaf). Start Parsec again for it to take effect."
}
