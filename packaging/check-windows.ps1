# Builds CyberGuardian.exe and checks that it starts, answers and shows its window.
$ErrorActionPreference = "Stop"
go build -trimpath -ldflags "-s -w -H=windowsgui" -o CyberGuardian.exe .
if ($LASTEXITCODE -ne 0) { throw "build failed" }
$app = Start-Process .\CyberGuardian.exe -PassThru
Start-Sleep 15
$page = (Invoke-WebRequest http://127.0.0.1:8787 -UseBasicParsing).Content
if ($page -notmatch 'data-token="(\w+)"') { throw "no page" }
$headers = @{ "X-Token" = $Matches[1] }
$state = Invoke-RestMethod http://127.0.0.1:8787/api/state -Headers $headers
$traffic = Invoke-RestMethod http://127.0.0.1:8787/api/traffic -Headers $headers
"online: $($state.online)  version: $($state.version)  received: $($traffic.counters.rx) bytes"
if ($null -eq $traffic.counters) { throw "no traffic figures" }
$window = Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" | Where-Object CommandLine -Match "--app=http://127.0.0.1:8787"
if (-not $window) { throw "no window" }
"window: open in Microsoft Edge"
$headers["Content-Type"] = "application/json"
foreach ($folder in "Desktop", "Programs") {
  $link = Join-Path ([Environment]::GetFolderPath($folder)) "Cyber Guardian.lnk"
  if (-not (Test-Path $link)) { throw "no icon: $link" }
  $target = (New-Object -ComObject WScript.Shell).CreateShortcut($link).TargetPath
  if ((Get-FileHash $target).Hash -ne (Get-FileHash .\CyberGuardian.exe).Hash) { throw "wrong target: $target" }
  "icon: $link -> $target"
}
"start menu: $((Get-StartApps | Where-Object Name -eq 'Cyber Guardian').AppID)"
"this computer: $($state.self.name) $($state.self.ip)"
if ($state.self.ip) {
  $base = $state.self.ip -replace '\.\d+$', ''
  $null = Invoke-RestMethod http://127.0.0.1:8787/api/settings -Method Post -Headers $headers -Body (@{ consent = $true; range = "$base.0/24" } | ConvertTo-Json)
  $null = Invoke-RestMethod http://127.0.0.1:8787/api/scan -Method Post -Headers $headers -Body "{}"
  do { Start-Sleep 1; $state = Invoke-RestMethod http://127.0.0.1:8787/api/state -Headers $headers } while ($state.scan.running)
  $state.devices | Format-Table ip, mac, hostname, type, online, self | Out-String
  "remembered by Windows:"; arp -a
  if (-not ($state.devices | Where-Object self)) { throw "this computer is missing" }
  if ($state.devices.Count -gt 20) { throw "too many devices" }
}
Stop-Process $app
