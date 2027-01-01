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
Stop-Process $app
