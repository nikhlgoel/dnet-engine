<#
.SYNOPSIS
  Records what the network and DNet Engine are doing, once every 2 seconds, while you test speeds yourself. Run it in an
  ordinary PowerShell, leave it running while you test (with and without DNet Engine), press Ctrl+C or let it end.

.DESCRIPTION
  It sends nothing anywhere and downloads nothing: no speed test of its own (so it spends none of your data). Each line of
  the file is one second-pair of facts:
    - DNet Engine: connected or not, which method, which server, how long, the counts the service keeps
    - the Wi-Fi/cable card: how much came in and went out, in Mbit/s (this is what shows your own speed test, with or
      without DNet Engine)
    - the delay to a public address (1.1.1.1) and whether the reply came back (a pause or loss shows up here)
  It holds no website names and no addresses you visit. It does record which server DNet Engine is using (its address) and the
  Wi-Fi/cable card's name; if your server's address is a secret from the network you are on, do not send the file around. The file goes to  Documents\DNet logs\  : send it to whoever helps
  you, or leave it for them. Write down in your own words when you started each speed test and what it showed (a note
  file, or the -Note parameter at the start): the recording and your notes together say what happened.

.EXAMPLE
  .\Record-Speed.ps1 -Minutes 15 -Note "home Wi-Fi, speedtest.net in the browser, first without DNet then with"
#>
param(
    [int]$Minutes = 30,
    [string]$Note = ''
)
$ctl = 'C:\Program Files\DNet Engine\dnetctl.exe'
$dir = Join-Path $HOME 'Documents\DNet logs'
New-Item -ItemType Directory -Force $dir | Out-Null
$file = Join-Path $dir ("record-{0:yyyyMMdd-HHmmss}.jsonl" -f (Get-Date))
function Ctl { try { (& $ctl @args 2>&1 | Out-String).Trim() } catch { "(dnetctl: $($_.Exception.Message))" } }
function Pick($text, $label) { ($text -split "`n" | Where-Object { $_ -match "^\s*$label" } | Select-Object -First 1) -replace "^\s*$label\s*:?\s*", '' }
function Card {
    $up = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | Select-Object -First 1
    if ($up) { $up.Name } else { $null }
}
$card = Card
$last = if ($card) { Get-NetAdapterStatistics -Name $card } else { $null }
$lastAt = Get-Date
$header = [ordered]@{
    kind = 'start'; time = (Get-Date -Format o); note = $Note; card = $card
    dnet = (Ctl version) ; status = (Ctl status)
    link_mbit = if ($card) { (Get-NetAdapter -Name $card).LinkSpeed } else { $null }
}
($header | ConvertTo-Json -Compress) | Add-Content -Encoding UTF8 $file
"Recording to $file for $Minutes minutes. Press Ctrl+C to stop. Test your speeds now."
$end = (Get-Date).AddMinutes($Minutes)
$ping = New-Object System.Net.NetworkInformation.Ping
while ((Get-Date) -lt $end) {
    Start-Sleep -Seconds 2
    $now = Get-Date
    $status = Ctl status
    $stats = Ctl stats
    $row = [ordered]@{
        kind = 'sample'; time = $now.ToString('o')
        dnet = (Pick $status 'Status'); profile = (Pick $status 'Profile'); endpoint = (Pick $status 'Endpoint')
        connected_for = (Pick $stats 'Connected for'); network_changes = (Pick $stats 'Network changes')
        method_switches = (Pick $stats 'Method switches'); poor_periods = (Pick $stats 'Poor-network periods')
    }
    if ($card) {
        $cur = Get-NetAdapterStatistics -Name $card
        $dt = ($now - $lastAt).TotalSeconds
        if ($dt -gt 0 -and $last) {
            $row.rx_mbit = [math]::Round(($cur.ReceivedBytes - $last.ReceivedBytes) * 8 / 1e6 / $dt, 2)
            $row.tx_mbit = [math]::Round(($cur.SentBytes - $last.SentBytes) * 8 / 1e6 / $dt, 2)
        }
        $last = $cur; $lastAt = $now
    }
    try { $r = $ping.Send('1.1.1.1', 1500); $row.ping_ms = if ($r.Status -eq 'Success') { $r.RoundtripTime } else { $null }; $row.ping = "$($r.Status)" } catch { $row.ping = 'error' }
    ($row | ConvertTo-Json -Compress) | Add-Content -Encoding UTF8 $file
}
(@{ kind = 'end'; time = (Get-Date -Format o); status = (Ctl status) } | ConvertTo-Json -Compress) | Add-Content -Encoding UTF8 $file
"Done: $file"
