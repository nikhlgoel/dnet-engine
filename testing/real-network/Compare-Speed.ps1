<#
.SYNOPSIS
  One command that answers "is DNet Engine slowing my connection down?": the same downloads, direct and through each of
  DNet Engine's methods, one after the other, in the same minute. Run it in an ordinary PowerShell while you are on the
  network you want to test. It leaves DNet Engine DISCONNECTED when it ends.

.DESCRIPTION
  It disconnects DNet Engine at the end whatever state it found (it does not reconnect you). It saves the name of the network
  you are on (for example the Wi-Fi name) in the results file.

  Downloads come from the Netflix speed-test servers nearest to you (the ones fast.com uses), over HTTPS, one to several
  connections at once. Every test stops at a time limit or a data cap, whichever comes first, so it cannot spend more than
  about  (number of tests) x MaxMB  in total (default 120 MB each, about 700 MB for the whole run). Use -Quick for about
  a third of that.

  What it prints, per path (direct / Hysteria 2 / REALITY): Mbit/s with 1 connection and with 8. How to read it:
    - If DIRECT is already low (below about 20 Mbit/s), your connection is the limit right now, not DNet Engine. Run it
      again later, or on the other network (the phone on its own, home Wi-Fi).
    - If a method is far below DIRECT while DIRECT is high, that method is losing speed. Send the results file to whoever
      is helping you: it holds the numbers, the time and which network, no website you visited.
  The results are also saved to  Documents\DNet logs\speed-compare-<time>.json .

.EXAMPLE
  .\Compare-Speed.ps1
  .\Compare-Speed.ps1 -Quick -Note "phone hotspot, 5 bars"
#>
param(
    [int]$Seconds = 10,
    [int]$MaxMB = 120,
    [switch]$Quick,
    [string]$Note = '',
    [string[]]$Only = @(),
    [string]$Ctl = 'C:\Program Files\DNet Engine\dnetctl.exe'
)
if ($Quick) { $Seconds = 6; $MaxMB = 40 }
$flowsList = 1, 8
$paths = @(
    @{ name = 'direct (no DNet Engine)'; profile = $null; key = 'direct' },
    @{ name = 'Hysteria 2 (UDP)'; profile = 'hy2-default'; key = 'hy2' },
    @{ name = 'REALITY (TCP)'; profile = 'reality-default'; key = 'reality' }
)
if ($Only.Count) { $paths = $paths | Where-Object { $Only -contains $_.key } }
$dir = Join-Path $HOME 'Documents\DNet logs'
New-Item -ItemType Directory -Force $dir | Out-Null

function Ctl-Run { & $Ctl @args 2>&1 | Out-String }
$haveDnet = Test-Path $Ctl
$wasConnected = $false
if ($haveDnet) {
    $wasConnected = [bool](((Ctl-Run status) -split "`n" | Select-Object -First 1) -match '^Status:\s+Connected')
    if ($wasConnected -and ($paths | Where-Object { -not $_.profile })) {
        Write-Host 'DNet Engine is connected right now, so a "direct" row would really be measured through it: it is skipped. Disconnect first to include it.' -ForegroundColor Yellow
        $paths = $paths | Where-Object { $_.profile }
    }
}
if (-not $haveDnet -and ($paths | Where-Object { $_.profile })) { Write-Host "DNet Engine is not installed at $Ctl; testing direct only." -ForegroundColor Yellow; $paths = $paths | Where-Object { -not $_.profile } }

# The nearest test servers.
try {
    $raw = curl.exe -s -m 10 'https://api.fast.com/netflix/speedtest/v2?https=true&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=8'
    $targets = ($raw | ConvertFrom-Json).targets
    # Only addresses of Netflix's own delivery servers are used: the list comes from a web service, and a downloaded program
    # (curl) is given whatever is in it.
    $urls = @($targets | ForEach-Object { $_.url -replace '/speedtest\?', '/speedtest/range/0-25000000?' } |
        Where-Object { $_ -match '^https://[A-Za-z0-9.\-]+\.nflxvideo\.net/[A-Za-z0-9/?=&%_.\-]+$' })
    $where = (($targets | ForEach-Object { $_.location.city } | Sort-Object -Unique) -join ', ')
} catch { $urls = @() }
if (-not $urls.Count) { Write-Host 'Could not get the list of test servers (no internet?).' -ForegroundColor Red; return }
Write-Host "Test servers near you: $where" -ForegroundColor DarkGray

function Measure-Flows([int]$n, [int]$secs, [int]$capMB) {
    # One curl per connection, started straight away (background jobs take seconds to start on a slow machine). Each asks for
    # its share of the data cap as one range, and stops at the time limit whichever comes first.
    $perFlow = [long][math]::Min(200MB, [math]::Max(1MB, ($capMB * 1MB / $n)))
    $files = @(); $procs = @()
    $t0 = Get-Date
    for ($i = 1; $i -le $n; $i++) {
        $url = $urls[($i - 1) % $urls.Count] -replace 'range/0-25000000', "range/0-$perFlow"
        $f = Join-Path $env:TEMP ("dnet-speed-{0}-{1}.txt" -f $PID, $i)
        $files += $f
        $procs += Start-Process -FilePath curl.exe -ArgumentList ('-s -m {0} -o NUL -w %{{size_download}} "{1}"' -f $secs, $url) -RedirectStandardOutput $f -NoNewWindow -PassThru
    }
    $procs | Wait-Process -Timeout ($secs + 15) -ErrorAction SilentlyContinue
    $elapsed = [math]::Max(0.5, ((Get-Date) - $t0).TotalSeconds)
    $bytes = 0.0
    foreach ($f in $files) { $bytes += [double]((Get-Content $f -ErrorAction SilentlyContinue | Select-Object -First 1) -as [double]); Remove-Item $f -ErrorAction SilentlyContinue }
    [math]::Round($bytes * 8 / 1e6 / $elapsed, 1)
}

$results = [ordered]@{ time = (Get-Date -Format o); note = $Note; network = ((Get-NetConnectionProfile -ErrorAction SilentlyContinue | Select-Object -First 1).Name); rows = @() }
$row = @{}
try {
    foreach ($p in $paths) {
        if ($p.profile) {
            Ctl-Run disconnect | Out-Null; Start-Sleep 2
            Write-Host ("Connecting {0} ..." -f $p.name) -NoNewline
            Ctl-Run connect --profile $p.profile --accept-tier2 | Out-Null
            $ok = $false
            for ($i = 0; $i -lt 30; $i++) { Start-Sleep 2; if (((Ctl-Run status) -split "`n" | Select-Object -First 1) -match '^Status:\s+Connected') { $ok = $true; break } }
            if (-not $ok) { Write-Host ' did not connect; skipped.' -ForegroundColor Yellow; continue }
            Write-Host ' connected.'
            Start-Sleep 4
        }
        $speeds = @{}
        foreach ($n in $flowsList) { $speeds["$n"] = Measure-Flows $n $Seconds $MaxMB }
        $row[$p.key] = $speeds
        $results.rows += @{ path = $p.name; mbit_1 = $speeds['1']; mbit_8 = $speeds['8'] }
        Write-Host ('  {0,-26} 1 connection: {1,7} Mbit/s    8 connections: {2,7} Mbit/s' -f $p.name, $speeds['1'], $speeds['8'])
    }
} finally {
    if ($haveDnet) { Ctl-Run disconnect | Out-Null }
}
Write-Host ''
if ($row.direct) {
    $d = [math]::Max($row.direct['1'], $row.direct['8'])
    if ($d -lt 20) { Write-Host "Direct is only $d Mbit/s: your connection is the limit right now, not DNet Engine. Try again later or on another network." -ForegroundColor Yellow }
    else {
        foreach ($k in 'hy2', 'reality') {
            if ($row[$k]) {
                $m = [math]::Max($row[$k]['1'], $row[$k]['8'])
                $name = if ($k -eq 'hy2') { 'Hysteria 2' } else { 'REALITY' }
                Write-Host ('{0}: {1:N0}% of the direct speed.' -f $name, (100 * $m / $d))
            }
        }
    }
}
$file = Join-Path $dir ("speed-compare-{0:yyyyMMdd-HHmmss}.json" -f (Get-Date))
($results | ConvertTo-Json -Depth 5) | Set-Content -Encoding UTF8 $file
Write-Host "Saved: $file"
if ($haveDnet) { Write-Host 'DNet Engine is disconnected.' }
