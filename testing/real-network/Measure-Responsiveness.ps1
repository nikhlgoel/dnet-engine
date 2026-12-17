<#
.SYNOPSIS
  How much does the connection slow down for everything else while a download is running? That is what a video call, a game or
  a remote desktop feels as lag and jitter. Measures the delay of small requests when the line is quiet and again while it is busy.

.DESCRIPTION
  A tiny web request (to 1.1.1.1, port 80: a redirect, no page) is timed 15 times with nothing else happening, then 15 times
  while 4 downloads run (from the Netflix test servers, as Compare-Speed does). For each it prints the median, the 95th
  percentile and the jitter (how much one answer differs from the one before). The number that matters is the difference between
  quiet and busy: a connection that goes from 40 ms to 400 ms when busy has a queue somewhere that is too long ("bufferbloat").

  It spends at most about  (number of paths) x Flows x MaxMB  of data (default 4 x 25 MB = 100 MB per path), and stops each
  download at a time limit. It leaves DNet Engine DISCONNECTED when it ends. The results go to  Documents\DNet logs\ .

.EXAMPLE
  .\Measure-Responsiveness.ps1 -Only hy2
  .\Measure-Responsiveness.ps1 -Note "after the server's buffers were raised"
#>
param(
    [int]$Seconds = 8,
    [int]$Flows = 4,
    [int]$MaxMB = 25,
    [string]$Note = '',
    [string[]]$Only = @(),
    [string]$Ctl = 'C:\Program Files\DNet Engine\dnetctl.exe'
)
$paths = @(
    @{ name = 'direct (no DNet Engine)'; profile = $null; key = 'direct' },
    @{ name = 'Hysteria 2 (UDP)'; profile = 'hy2-default'; key = 'hy2' },
    @{ name = 'REALITY (TCP)'; profile = 'reality-default'; key = 'reality' }
)
if ($Only.Count) { $paths = $paths | Where-Object { $Only -contains $_.key } }
$dir = Join-Path $HOME 'Documents\DNet logs'
New-Item -ItemType Directory -Force $dir | Out-Null
function Ctl-Run { & $Ctl @args 2>&1 | Out-String }

$raw = curl.exe -s -m 10 'https://api.fast.com/netflix/speedtest/v2?https=true&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=4'
$urls = @(($raw | ConvertFrom-Json).targets | ForEach-Object { $_.url -replace '/speedtest\?', '/speedtest/range/0-25000000?' } |
    Where-Object { $_ -match '^https://[A-Za-z0-9.\-]+\.nflxvideo\.net/[A-Za-z0-9/?=&%_.\-]+$' })
if (-not $urls.Count) { Write-Host 'Could not get the list of test servers (no internet?).' -ForegroundColor Red; return }

# One timing: the time until the first byte of a tiny reply, in milliseconds ($null if it failed).
function Time-Request {
    $t = curl.exe -s -m 5 -o NUL -w '%{time_starttransfer}' 'http://1.1.1.1/' 2>$null
    $v = 0.0
    if ([double]::TryParse($t, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$v) -and $v -gt 0) { [math]::Round($v * 1000, 1) } else { $null }
}
function Summarise($samples) {
    $ok = @($samples | Where-Object { $null -ne $_ } | Sort-Object)
    if ($ok.Count -lt 3) { return @{ n = $ok.Count; median = $null; p95 = $null; jitter = $null; lost = $samples.Count - $ok.Count } }
    $median = $ok[[int][math]::Floor(($ok.Count - 1) * 0.5)]
    $p95 = $ok[[int][math]::Ceiling(($ok.Count - 1) * 0.95)]
    $seq = @($samples | Where-Object { $null -ne $_ })
    $d = 0.0; for ($i = 1; $i -lt $seq.Count; $i++) { $d += [math]::Abs($seq[$i] - $seq[$i - 1]) }
    @{ n = $ok.Count; median = $median; p95 = $p95; jitter = [math]::Round($d / [math]::Max(1, $seq.Count - 1), 1); lost = $samples.Count - $ok.Count }
}

$results = [ordered]@{ time = (Get-Date -Format o); note = $Note; rows = New-Object System.Collections.Generic.List[object] }
try {
    foreach ($p in $paths) {
        if ($p.profile) {
            Ctl-Run disconnect | Out-Null; Start-Sleep 2
            Ctl-Run connect --profile $p.profile --accept-tier2 | Out-Null
            $ok = $false
            for ($i = 0; $i -lt 30; $i++) { Start-Sleep 2; if (((Ctl-Run status) -split "`n" | Select-Object -First 1) -match '^Status:\s+Connected') { $ok = $true; break } }
            if (-not $ok) { Write-Host "$($p.name): did not connect; skipped." -ForegroundColor Yellow; continue }
            Start-Sleep 4
        }
        [void](Time-Request)   # warm up
        $quiet = 1..15 | ForEach-Object { Time-Request; Start-Sleep -Milliseconds 200 }
        # busy: start the downloads, give them a second to fill the line, then time the same requests
        $perFlow = [long]($MaxMB * 1MB)
        $procs = @()
        for ($i = 0; $i -lt $Flows; $i++) {
            $u = $urls[$i % $urls.Count] -replace 'range/0-25000000', "range/0-$perFlow"
            $procs += Start-Process -FilePath curl.exe -ArgumentList ('-s -m {0} -o NUL "{1}"' -f $Seconds, $u) -NoNewWindow -PassThru
        }
        Start-Sleep 1
        $busy = 1..15 | ForEach-Object { Time-Request; Start-Sleep -Milliseconds 100 }
        $procs | Wait-Process -Timeout ($Seconds + 10) -ErrorAction SilentlyContinue
        $q = Summarise $quiet; $b = Summarise $busy
        $row = [ordered]@{ path = $p.name; quiet = $q; busy = $b }
        $results.rows.Add($row)
        $extra = if ($q.median -and $b.median) { '{0:N0} ms worse' -f ($b.median - $q.median) } else { '' }
        Write-Host ('{0,-26} quiet: median {1,6} ms  p95 {2,6}  jitter {3,5}   busy: median {4,6} ms  p95 {5,6}  jitter {6,5}  lost {7}   {8}' -f $p.name, $q.median, $q.p95, $q.jitter, $b.median, $b.p95, $b.jitter, $b.lost, $extra)
    }
} finally {
    Ctl-Run disconnect | Out-Null
}
$file = Join-Path $dir ("responsiveness-{0:yyyyMMdd-HHmmss}.json" -f (Get-Date))
($results | ConvertTo-Json -Depth 6) | Set-Content -Encoding UTF8 $file
Write-Host "Saved: $file"
Write-Host 'DNet Engine is disconnected.'
