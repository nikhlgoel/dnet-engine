<#
.SYNOPSIS
  Gathers what DNet Engine knows about itself into one folder (and a .zip) under Documents\DNet logs\, to hand to whoever is
  helping. Run it after a test, in an ordinary PowerShell (no administrator needed once the installer has set the log
  folder's permissions).

.DESCRIPTION
  Collected: the service's own log (what it decided and why: which method, why it switched, why it failed), the events and
  counts it keeps, the state of its parts, versions, and the network picture (adapters, routes, name servers). NOT
  collected: any website you visited (the service does not log those unless someone switches that on, and this script does
  not), any password, any key, any credentials file. It DOES include the server's address and the Wi-Fi name (in the status and
  network pictures); do not send the .zip anywhere the network you are on could read it if the server's address must stay secret. The service's log holds times and reasons, not pages.
#>
param([int]$LogLines = 6000)
$ctl = 'C:\Program Files\DNet Engine\dnetctl.exe'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$root = Join-Path $HOME 'Documents\DNet logs'
$dir = Join-Path $root "collected-$stamp"
New-Item -ItemType Directory -Force $dir | Out-Null
function Save($name, $script) {
    try { (& $script 2>&1 | Out-String) | Set-Content -Encoding UTF8 (Join-Path $dir $name) } catch { "failed: $($_.Exception.Message)" | Set-Content (Join-Path $dir $name) }
}
Save 'versions.txt' { & $ctl version; Get-Content 'C:\Program Files\DNet Engine\*.txt' -ErrorAction SilentlyContinue | Select-Object -First 0; (Get-Item 'C:\Program Files\DNet Engine\dnetd.exe').LastWriteTime }
Save 'status.txt' { & $ctl status; '---'; & $ctl stats; '---'; & $ctl paths; '---'; & $ctl kill-switch status }
Save 'events.txt' { & $ctl events }
Save 'endpoints-and-profiles.txt' { & $ctl endpoints; '---'; & $ctl profiles }   # names and health only, no keys
Save 'service.txt' { sc.exe query DNetEngine; sc.exe qc DNetEngine; Get-Process dnetd, primary-core, amneziawg-go, dnet-tray -ErrorAction SilentlyContinue | Select-Object Name, Id, StartTime, @{n = 'MB'; e = { [math]::Round($_.WorkingSet64 / 1MB) } } | Format-Table | Out-String }
Save 'network.txt' {
    Get-NetAdapter | Format-Table Name, InterfaceDescription, Status, LinkSpeed | Out-String
    Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Format-Table InterfaceAlias, NextHop, RouteMetric | Out-String
    Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses | Format-Table InterfaceAlias, ServerAddresses | Out-String
    Get-NetConnectionProfile | Format-Table Name, InterfaceAlias, NetworkCategory | Out-String
}
# The service's own log, through the service (DNet Engine 0.2.0 and newer): the folder it lives in is open to administrators
# only, so the service hands over the last lines to the signed-in person. Older builds cannot, and the script says so.
$logText = (& $ctl logs --lines 2000 2>&1 | Out-String)
if ($LASTEXITCODE -eq 0 -and $logText.Trim()) {
    $logText | Set-Content -Encoding UTF8 (Join-Path $dir 'dnetd.log')
} else {
    $why = (($logText -split "`n" | Where-Object { $_ -match 'dnetctl:' } | Select-Object -First 1) -replace '^.*dnetctl:\s*', '')
    "The service's log could not be read through the service ($why). A service older than 0.2.0 cannot hand it over: install the current version." |
        Set-Content (Join-Path $dir 'dnetd.log.NOT-READ.txt')
}
# the newest recordings of Record-Speed.ps1 come along
Get-ChildItem $root -Filter 'record-*.jsonl' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 3 | Copy-Item -Destination $dir
$zip = "$dir.zip"
Compress-Archive -Path "$dir\*" -DestinationPath $zip -Force
"Collected in: $dir"
"Zip:          $zip"
