# Подмена системных функций автопроверки: вместо Windows служба-имитация (switchyard-dev) и её «мир».
$script:DataDir = $env:SY_DATA
$script:MockStopped = $false
$script:MockGapUntil = Get-Date
function World($Obj) { [void](Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:17999" -Body ($Obj | ConvertTo-Json -Compress)) }
function WorldNow { return (Invoke-RestMethod -Uri "http://127.0.0.1:17999") }
function Sys-IsAdmin { return $true }
function Sys-Info { return "имитация Windows, PowerShell $($PSVersionTable.PSVersion)" }
function Sys-UiInfo { return (Get-Content -LiteralPath (Join-Path $script:DataDir "public/ui.json") -Raw | ConvertFrom-Json) }
function Sys-ServiceStatus { if ($script:MockStopped) { return "Stopped" } return "Running" }
function Sys-StopService { $script:MockStopped = $true }
function Sys-StartService { $script:MockStopped = $false }
function Sys-KillSingBox { World @{ running = $false }; $script:MockGapUntil = (Get-Date).AddSeconds(3) }
function Sys-RemoveOldRule { }
function Sys-Firewall {
    $w = WorldNow
    $act = "NotConfigured"; if ($w.blocked) { $act = "Block" }
    $lock = "нет правила"
    if ($w.active) { $lock = "Any"; if ($w.lock -eq "locked") { $lock = "203.0.113.10" } }
    $own = 0; if ($w.active) { $own = 6 }
    return [pscustomobject]@{ Profiles = "Domain=$act Private=$act Public=$act"; Blocked = [bool]$w.blocked; Own = $own; Lock = $lock; Allow = 300 }
}
function Sys-Tail([string]$Path, [int]$Lines) {
    if (-not (Test-Path -LiteralPath $Path)) { return @("(файла нет: $Path)") }
    return @(Get-Content -LiteralPath $Path -Tail $Lines)
}
function Sys-Desktop { return "/tmp" }
function Sys-WindowLog { return "/tmp/no-window.log" }
# Какой адрес увидит сайт: решает состояние службы и её списки, как решил бы sing-box.
function Sys-Curl([string]$Url) {
    if ($script:MockStopped -or (Get-Date) -lt $script:MockGapUntil) { return "" }
    $s = Api "GET" "/api/state"
    $l = Api "GET" "/api/lists"
    $name = ([uri]$Url).Host
    $in = { param($list) foreach ($d in @($list)) { if ($name -eq $d -or $name.EndsWith("." + $d)) { return $true } } return $false }
    $homeIp = "95.31.1.2"; $vpnIp = "198.51.100.7"
    if ($s.phase -eq "off" -or $s.phase -eq "fallback") { return $homeIp }
    if ($s.phase -eq "blocked") { return "" }
    $path = "vpn"
    if (-not $s.split) { $path = "vpn" }
    elseif (@($l.apps) -contains "curl.exe") { $path = "direct" }
    elseif (@($l.vpnapps) -contains "curl.exe") { $path = "vpn" }
    elseif (& $in $l.vpn) { $path = "vpn" }
    elseif ($s.rest -eq "direct") { $path = "direct" }
    elseif ((& $in $l.direct) -or ($name.EndsWith(".ru") -and $env:SY_MOCK_RU -ne "broken")) { $path = "direct" }
    if ($path -eq "direct") { return $homeIp }
    if ($s.phase -eq "on") { return $vpnIp }
    return ""
}
# Страница сайта: в её тексте тот адрес, который увидел бы сайт.
# SY_MOCK_RU=mute: страницы открываются, но адреса не пишут. SY_MOCK_RU=broken: списки России не действуют.
function Sys-Page([string]$Url) {
    $ip = Sys-Curl $Url
    if ($ip -eq "") { return [pscustomobject]@{ Code = 0; Final = ""; Body = ""; Why = "curl 28: имитация, ответа нет" } }
    $body = "<html><p>Ваш IP адрес: <b>$ip</b>, соседний 1$ip</p></html>"
    if ($env:SY_MOCK_RU -eq "mute") { $body = "<html><p>Проверьте, что вы не робот</p></html>" }
    return [pscustomobject]@{ Code = 200; Final = $Url; Body = $body; Why = "" }
}
