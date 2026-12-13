<#
.SYNOPSIS
  Can two computers reach each other directly, the way Parsec, remote-desktop tools, video calls and games need? Run it on
  both computers at the same time, each with the other's address. Nothing is installed and almost no data is used.

.DESCRIPTION
  1. Run it on your computer. It asks a public STUN server what address the internet sees you at, and prints it (for
     example 130.210.108.141:51234). With DNet Engine connected that is the server's address; without it, your own
     network's.
  2. Send that line to the other person, and type theirs when asked (or pass it with -Peer). Do this on both sides within
     about a minute.
  3. Both programs now send small packets to each other at the same moment (that is how two computers behind routers find
     each other). If packets arrive both ways, a direct connection WORKS between these two computers on these two networks.
  4. Then it sends packets of several sizes and a short, gentle burst, and reports how many arrived. The burst is a few
     Mbit/s for five seconds, so it costs about 1 MB.

  It sends only to the address you typed and to the STUN servers. It holds nothing of yours.

.EXAMPLE
  .\Test-PeerLink.ps1
  .\Test-PeerLink.ps1 -Peer 203.0.113.9:40123 -RateMbit 2
#>
param(
    [string]$Peer = '',
    [string]$PeerFile = '',
    [double]$RateMbit = 1.5,
    [int]$PunchSeconds = 45
)
$ErrorActionPreference = 'Stop'
$sizes = 100, 600, 1000, 1200, 1350
$udp = New-Object System.Net.Sockets.UdpClient(0)
$sock = $udp.Client
$sock.ReceiveTimeout = 50
$buf = New-Object byte[] 4000
$enc = [System.Text.Encoding]::ASCII

function Get-PublicAddress {
    foreach ($t in @(@('stun.l.google.com', 19302), @('stun.cloudflare.com', 3478))) {
        try { $ip = ([System.Net.Dns]::GetHostAddresses($t[0]) | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).ToString() } catch { continue }
        for ($i = 0; $i -lt 3; $i++) {
            $req = New-Object byte[] 20
            $req[1] = 1; $req[4] = 0x21; $req[5] = 0x12; $req[6] = 0xA4; $req[7] = 0x42
            [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($req, 8, 12)
            [void]$sock.SendTo($req, (New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($ip), $t[1])))
            try {
                $n = $sock.Receive($buf)
                $p = 20
                while ($p + 4 -le $n) {
                    $ty = $buf[$p] * 256 + $buf[$p + 1]; $ln = $buf[$p + 2] * 256 + $buf[$p + 3]
                    if ($ty -eq 0x20) {
                        $port = ($buf[$p + 6] * 256 + $buf[$p + 7]) -bxor 0x2112
                        $addr = (($buf[$p + 8] -bxor 0x21), ($buf[$p + 9] -bxor 0x12), ($buf[$p + 10] -bxor 0xA4), ($buf[$p + 11] -bxor 0x42)) -join '.'
                        return "${addr}:$port"
                    }
                    $p += 4 + $ln + ((4 - ($ln % 4)) % 4)
                }
            } catch { }
        }
    }
    return $null
}

$mine = Get-PublicAddress
if (-not $mine) { Write-Host 'Could not reach a STUN server (UDP may be blocked on this network). Peer-to-peer programs cannot work here without a tunnel that carries UDP.' -ForegroundColor Red; return }
Write-Host ''
Write-Host "Your address as the internet sees it:  $mine" -ForegroundColor Cyan
Write-Host 'Send that line to the other person. Keep this window open: the port stays valid only while it runs.'
Write-Host ''

if ($PeerFile) {
    Write-Host "Waiting for the other address in $PeerFile ..."
    $until = (Get-Date).AddSeconds(120)
    while (-not (Test-Path $PeerFile) -and (Get-Date) -lt $until) { Start-Sleep -Milliseconds 300 }
    Start-Sleep -Milliseconds 400
    $Peer = (Get-Content $PeerFile -Raw).Trim()
}
if (-not $Peer) { $Peer = (Read-Host "Type the OTHER person's address (ip:port)").Trim() }
if ($Peer -notmatch '^(\d{1,3}(\.\d{1,3}){3}):(\d{1,5})$') { Write-Host "That is not an address like 1.2.3.4:5678: '$Peer'" -ForegroundColor Red; return }
$peerEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($Matches[1]), [int]$Matches[3])
$myIp = ($mine -split ':')[0]
if ($myIp -eq $Matches[1]) {
    Write-Host "Both addresses have the same IP ($myIp). That is normal when you both use the same DNet Engine server, or share one router." -ForegroundColor Yellow
}

$script:punch = 0; $script:ready = $false; $script:burst = 0; $script:sizeRx = @{}
function Pump([double]$dur, [scriptblock]$send, [double]$interval) {
    $end = (Get-Date).AddSeconds($dur); $next = Get-Date
    while ((Get-Date) -lt $end) {
        if ($send -and (Get-Date) -ge $next) { & $send; $next = $next.AddSeconds($interval) }
        $from = [System.Net.EndPoint](New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0))
        try { $n = $sock.ReceiveFrom($buf, [ref]$from) } catch { continue }
        # Only what comes from the other computer's address counts; a stray packet from anyone else is ignored.
        if (([System.Net.IPEndPoint]$from).Address.ToString() -ne $peerEp.Address.ToString()) { continue }
        $text = $enc.GetString($buf, 0, [math]::Min($n, 24))
        if ($text.StartsWith('P|')) { $script:punch++; if ($text.StartsWith('P|R')) { $script:ready = $true } }
        elseif ($text.StartsWith('S|')) { $sz = 0; if ([int]::TryParse($text.Split('|')[1], [ref]$sz)) { $script:sizeRx["$sz"] = 1 + [int]$script:sizeRx["$sz"] } }
        elseif ($text.StartsWith('B|')) { $script:burst++ }
    }
}
$punchSend = { $flag = if ($script:punch -gt 0) { 'R' } else { 'N' }; [void]$sock.SendTo($enc.GetBytes("P|$flag|" + ('x' * 20)), $peerEp) }

Write-Host "Trying to connect to $Peer (up to $PunchSeconds seconds; the other side must be running too) ..."
$start = Get-Date
while (((Get-Date) - $start).TotalSeconds -lt $PunchSeconds) {
    Pump 0.5 $punchSend 0.2
    if ($script:punch -gt 0 -and $script:ready) { break }
}
if ($script:punch -eq 0) {
    Write-Host ''
    Write-Host 'NO DIRECT CONNECTION: nothing came back from the other computer.' -ForegroundColor Red
    Write-Host '  Check that the other side typed YOUR address and is still running, then try again.'
    Write-Host '  If both sides were right, this pair of networks does not allow it (one of them blocks UDP, or changes the port for every destination).'
    return
}
Pump 3 $punchSend 0.2
Write-Host 'Connected. Measuring sizes and a short burst ...' -ForegroundColor Green

$script:size = 0; $script:cnt = 0
foreach ($z in $sizes) {
    $script:size = $z; $script:cnt = 0
    $sendSize = {
        $script:cnt++
        $head = $enc.GetBytes("S|$($script:size)|$($script:cnt)|")
        $b = New-Object byte[] $script:size
        [Array]::Copy($head, $b, $head.Length)
        for ($i = $head.Length; $i -lt $b.Length; $i++) { $b[$i] = 120 }
        [void]$sock.SendTo($b, $peerEp)
    }
    Pump 1.4 $sendSize 0.03
}
Pump 2 $null 0
$pkt = 1200; $pps = $RateMbit * 1e6 / 8 / $pkt
$bb = New-Object byte[] $pkt; $bh = $enc.GetBytes('B|'); [Array]::Copy($bh, $bb, 2); for ($i = 2; $i -lt $pkt; $i++) { $bb[$i] = 120 }
$sent = 0; $sw = [Diagnostics.Stopwatch]::StartNew()
while ($sw.Elapsed.TotalSeconds -lt 5) {
    $due = [int]($sw.Elapsed.TotalSeconds * $pps) - $sent
    if ($due -gt 400) { $due = 400 }
    for ($k = 0; $k -lt $due; $k++) { try { [void]$sock.SendTo($bb, $peerEp) } catch { }; $sent++ }
    $drain = 0
    while ($drain -lt 60 -and $sock.Poll(0, [System.Net.Sockets.SelectMode]::SelectRead)) {
        $drain++
        $from = [System.Net.EndPoint](New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0))
        try { $n = $sock.ReceiveFrom($buf, [ref]$from) } catch { break }
        if (([System.Net.IPEndPoint]$from).Address.ToString() -ne $peerEp.Address.ToString()) { continue }
        if ($buf[0] -eq 66 -and $buf[1] -eq 124) { $script:burst++ }
    }
}
Pump 3 $null 0

Write-Host ''
Write-Host 'DIRECT CONNECTION WORKS between these two computers.' -ForegroundColor Green
Write-Host 'Packets of each size that arrived from the other side (about 46 were sent per size by each side):'
foreach ($z in $sizes) { '  {0,5} bytes: {1}' -f $z, [int]$script:sizeRx["$z"] }
Write-Host ('Burst: you sent {0} packets (about {1:N1} Mbit/s for 5 s); the other side reports its own count, compare the two.' -f $sent, ($sent * $pkt * 8 / 5e6))
Write-Host ("        you received {0} packets from the other side." -f $script:burst)
Write-Host 'Compare "you sent" on one side with "you received" on the other: equal means nothing was lost.'
