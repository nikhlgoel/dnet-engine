<#
.SYNOPSIS
  Is this computer, on this network, ready for Parsec and the other remote-desktop tools? Run it on BOTH computers (with DNet
  Engine connected, the way you will use it). It checks what Parsec's own documentation says it needs, and tells you in plain
  words which Parsec error a failure would show.

.DESCRIPTION
  Parsec connects in steps (its connection-sequence page): (1) each side asks Parsec's STUN server for its public address over
  UDP port 3478; (2) each side sends that to the other through Parsec's websocket server over TCP 443; (3) both sides then try
  to reach each other at the same moment over UDP. A failure at each step shows a different error:

     step 2 failing -> -6101  "couldn't communicate with its servers"   (names do not resolve, or TCP 443 is blocked)
     step 1 failing -> -6024  "failed to connect to STUN servers"       (UDP 3478 is blocked, or the answer never arrives)
                       -6034  "UDP or STUN is not supported"            (the same, on a network that forbids UDP)
     step 3 failing -> -6023  "peer-to-peer connection failed"          (the two sides could not reach each other: use
                                                                         Test-PeerLink.ps1 on both at the same time)

  This script checks steps 1 and 2 and the three things that quietly break them through a tunnel: slow name lookups (a lookup
  that takes seconds makes Parsec give up), the same public port to every STUN server (otherwise the address Parsec hands over is
  wrong), and IPv6 being switched off in Windows (Parsec's error -6112 says it must be on, even if you use IPv4). It sends a
  handful of small packets and downloads nothing.

.EXAMPLE
  .\Check-RemoteTools.ps1
#>
$names = 'kessel-ws.parsec.app', 'kessel-api.parsec.app', 'public.parsec.app', 'stun.parsec.app'
$rows = New-Object System.Collections.Generic.List[object]
function Add-Row($ok, $what, $detail, $code = '') { $rows.Add([pscustomobject]@{ ok = $ok; what = $what; detail = $detail; code = $code }) }

# --- names: they must resolve, and quickly (a stalled lookup is what froze Parsec before DNet Engine 0.2.0)
foreach ($n in $names) {
    Clear-DnsClientCache
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Resolve-DnsName $n -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object Type -eq 'A'
    $ms = [int]$sw.Elapsed.TotalMilliseconds
    if (-not $r) { Add-Row $false "name $n" "does not resolve ($ms ms)" '-6101' }
    elseif ($ms -gt 2000) { Add-Row $false "name $n" "resolves, but took $ms ms: Parsec gives up on slow lookups" '-6101' }
    else { Add-Row $true "name $n" "resolves in $ms ms" }
}
# the kinds of question a program asks that a tunnel may answer slowly: an IPv6 address, a text record
foreach ($t in 'AAAA', 'TXT') {
    Clear-DnsClientCache
    $sw = [Diagnostics.Stopwatch]::StartNew()
    [void](Resolve-DnsName 'kessel-ws.parsec.app' -Type $t -DnsOnly -ErrorAction SilentlyContinue)
    $ms = [int]$sw.Elapsed.TotalMilliseconds
    if ($ms -gt 3000) { Add-Row $false "$t lookup" "took $ms ms: a program asking for this freezes that long (DNet Engine 0.2.0 or newer answers at once)" '-6101' }
    else { Add-Row $true "$t lookup" "answered in $ms ms" }
}

# --- step 2: TCP 443 to the websocket server (any HTTP answer, including an error, proves the path)
$code = curl.exe -s -m 10 -o NUL -w '%{http_code}' https://kessel-ws.parsec.app 2>$null
if ($code -and $code -ne '000') { Add-Row $true 'TCP 443 to Parsec (websocket)' "answered (HTTP $code)" } else { Add-Row $false 'TCP 443 to Parsec (websocket)' 'no answer' '-6101' }

# --- step 1: STUN over UDP 3478, one local port, to Parsec's server and two others: the public address must be the same port
$udp = New-Object System.Net.Sockets.UdpClient(0); $udp.Client.ReceiveTimeout = 3000
$seen = @{}
foreach ($t in @(@('stun.parsec.app', 3478), @('stun.l.google.com', 19302), @('stun.cloudflare.com', 3478))) {
    $ip = try { ([System.Net.Dns]::GetHostAddresses($t[0]) | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).ToString() } catch { $null }
    $got = $null
    if ($ip) {
        for ($i = 0; $i -lt 3 -and -not $got; $i++) {
            $req = New-Object byte[] 20; $req[1] = 1; $req[4] = 0x21; $req[5] = 0x12; $req[6] = 0xA4; $req[7] = 0x42
            [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($req, 8, 12)
            [void]$udp.Send($req, 20, $ip, $t[1])
            try {
                $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0); $d = $udp.Receive([ref]$ep); $p = 20
                while ($p + 4 -le $d.Length) {
                    $ty = $d[$p] * 256 + $d[$p + 1]; $ln = $d[$p + 2] * 256 + $d[$p + 3]
                    if ($ty -eq 0x20) { $got = @{ port = (($d[$p + 6] * 256 + $d[$p + 7]) -bxor 0x2112); ip = (($d[$p + 8] -bxor 0x21), ($d[$p + 9] -bxor 0x12), ($d[$p + 10] -bxor 0xA4), ($d[$p + 11] -bxor 0x42) -join '.') }; break }
                    $p += 4 + $ln + ((4 - ($ln % 4)) % 4)
                }
            } catch { }
        }
    }
    $seen[$t[0]] = $got
}
$parsec = $seen['stun.parsec.app']
if (-not $parsec) { Add-Row $false 'STUN to Parsec (UDP 3478)' 'no answer: UDP 3478 is blocked or does not come back' '-6024 / -6034' }
else {
    Add-Row $true 'STUN to Parsec (UDP 3478)' "answered: Parsec sees you at $($parsec.ip):$($parsec.port)"
    $ports = @($seen.Values | Where-Object { $_ } | ForEach-Object { $_.port } | Sort-Object -Unique)
    if ($ports.Count -le 1) { Add-Row $true 'same public port for every server' 'yes: the address Parsec hands to the other side is the one it will be reached on' }
    else { Add-Row $false 'same public port for every server' "no ($($ports -join ', ')): the address Parsec hands over would be wrong" '-6023' }
}
$udp.Close()

# --- IPv6 must be switched on in Windows even if you only use IPv4 (Parsec -6112 / -800097 / -800098)
$v6 = Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | Where-Object Enabled
if ($v6) { Add-Row $true 'IPv6 in Windows' 'switched on (Parsec needs it on, even for IPv4)' } else { Add-Row $false 'IPv6 in Windows' 'switched off on every adapter: Parsec refuses to run' '-6112' }

# --- what DNet Engine says, if it is here
$ctl = 'C:\Program Files\DNet Engine\dnetctl.exe'
if (Test-Path $ctl) {
    $status = ((& $ctl status 2>&1 | Out-String) -split "`n" | Select-Object -First 2) -join ' | '
    Add-Row ($status -match 'Connected') 'DNet Engine' ($status.Trim()) ''
}

Write-Host ''
foreach ($r in $rows) {
    $mark = if ($r.ok) { 'OK  ' } else { 'FAIL' }
    $color = if ($r.ok) { 'Green' } else { 'Red' }
    $tail = if ($r.code) { "   [Parsec $($r.code)]" } else { '' }
    Write-Host ("{0} {1,-34} {2}{3}" -f $mark, $r.what, $r.detail, $tail) -ForegroundColor $color
}
Write-Host ''
$bad = @($rows | Where-Object { -not $_.ok })
if (-not $bad.Count) {
    Write-Host 'Everything Parsec needs from this computer is in place. If a connection still fails with -6023, the two computers could not reach each other:' -ForegroundColor Green
    Write-Host 'run Test-PeerLink.ps1 on both at the same time (it says plainly whether a direct connection works between you).'
} else {
    Write-Host "$($bad.Count) thing(s) to fix on this computer before Parsec can work here. Run this on the other computer too: Parsec needs both sides." -ForegroundColor Yellow
}
