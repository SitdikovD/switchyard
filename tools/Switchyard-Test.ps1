<#
  Автопроверка Switchyard.

  Запуск: ярлык «Switchyard, автопроверка» в меню «Пуск» или Run-Test.cmd рядом с этим файлом
  (права администратора он попросит сам).

  Скрипт сам подключает VPN, проверяет адреса, маршруты и kill switch: роняет sing-box,
  просит службу изобразить обрыв сервера, останавливает службу. Интернет будет пропадать
  примерно на пять-семь минут. В конце всё возвращается как было, отчёт ложится на рабочий стол.

  Обрыв изображается так: служба перезапускает sing-box с адресом сервера, по которому никто
  не отвечает. Для sing-box и для службы это неотличимо от настоящего обрыва. Если проверку
  прервать, служба сама вернёт настоящий адрес через шесть минут или при перезапуске.

  Если скрипт прервался и интернета нет, в PowerShell от администратора:
      Restart-Service Switchyard
      Set-NetFirewallProfile -All -DefaultOutboundAction Allow
#>
param(
    [string]$Report = "",
    [string]$Mock = "",     # файл с подменой системных функций: так скрипт проверяется без Windows
    [switch]$Yes            # не ждать Enter перед началом
)
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------- то, что трогает систему
# Всё, что читает или меняет Windows, собрано здесь.

$script:DataDir = ""
if ($env:ProgramData) { $script:DataDir = Join-Path $env:ProgramData "Switchyard" }

function Sys-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Sys-Info {
    $os = Get-CimInstance Win32_OperatingSystem
    return "$($os.Caption) $($os.Version), PowerShell $($PSVersionTable.PSVersion)"
}
function Sys-UiInfo {
    return (Get-Content -LiteralPath (Join-Path $script:DataDir "public\ui.json") -Raw | ConvertFrom-Json)
}
# Запрос как от обычной программы: куда он уйдёт, решает Switchyard.
# --ssl-no-revoke: перед соединением Windows проверяет, не отозван ли сертификат сайта, и ходит за этим
# на зарубежные адреса. Пока VPN лежит, они молчат, и curl ждёт их по полминуты, не глядя на свой -m:
# сайт на прямом пути выглядит неработающим. Для проверки маршрутов отзыв сертификата значения не имеет.
function Sys-Curl([string]$Url) {
    $ErrorActionPreference = "Continue"
    try {
        $out = & curl.exe -s -m 4 --ssl-no-revoke -A "curl/8.5.0" $Url
        return (($out | Out-String).Trim())
    } catch {
        return ""
    }
}
# Страница целиком, как её получил бы браузер: с переходами. Последней строкой curl дописывает код ответа,
# итоговый адрес и, если не вышло, причину (её умеет называть curl 7.75 и новее).
function Sys-Page([string]$Url) {
    $ErrorActionPreference = "Continue"
    $res = [pscustomobject]@{ Code = 0; Final = ""; Body = ""; Why = "" }
    try {
        $out = & curl.exe -s -L --max-redirs 3 -m 8 --ssl-no-revoke -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" -w "\n%{http_code} %{url_effective} %{exitcode} %{errormsg}" $Url
        $text = ($out | Out-String).TrimEnd()
        $cut = $text.LastIndexOf("`n")
        $tail = $text
        $body = ""
        if ($cut -ge 0) { $tail = $text.Substring($cut + 1); $body = $text.Substring(0, $cut) }
        if ($tail.Trim() -match '^(\d{3}) (\S+)(?: (\d+)(?: (.*))?)?$') {
            $res.Code = [int]$Matches[1]
            $res.Final = [string]$Matches[2]
            $res.Body = $body
            if ($Matches[3] -and $Matches[3] -ne "0") { $res.Why = ("curl " + $Matches[3] + ": " + [string]$Matches[4]).Trim(" :") }
        }
    } catch {
        $res.Code = 0
        $res.Why = [string]$_.Exception.Message
    }
    return $res
}
function Sys-ServiceStatus {
    $s = Get-Service -Name Switchyard -ErrorAction SilentlyContinue
    if ($null -eq $s) { return "нет" }
    return [string]$s.Status
}
function Sys-StopService { Stop-Service -Name Switchyard -Force }
function Sys-StartService { Start-Service -Name Switchyard }
function Sys-KillSingBox { Get-Process -Name sing-box -ErrorAction SilentlyContinue | Stop-Process -Force }
# Правило, которым обрыв изображала версия 1.2.0. Оно не действовало на sing-box; здесь только уборка.
function Sys-RemoveOldRule { Remove-NetFirewallRule -DisplayName "Switchyard TEST block server" -ErrorAction SilentlyContinue }
# Что сейчас в брандмауэре: закрыт ли выход по умолчанию, на месте ли правила Switchyard, куда пускают sing-box.
function Sys-Firewall {
    $profiles = @(Get-NetFirewallProfile -PolicyStore PersistentStore)
    $own = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Name).StartsWith("VPNKS-") })
    $lock = "нет правила"
    $box = $own | Where-Object { [string]$_.Name -eq "VPNKS-SingBox" } | Select-Object -First 1
    if ($null -ne $box) { $lock = (@(($box | Get-NetFirewallAddressFilter).RemoteAddress) -join ",") }
    return [pscustomobject]@{
        Profiles = (($profiles | ForEach-Object { "$($_.Name)=$($_.DefaultOutboundAction)" }) -join " ")
        Blocked  = (@($profiles | Where-Object { [string]$_.DefaultOutboundAction -ne "Block" }).Count -eq 0)
        Own      = $own.Count
        Lock     = $lock
        Allow    = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue).Count
    }
}
function Sys-Tail([string]$Path, [int]$Lines) {
    if (-not (Test-Path -LiteralPath $Path)) { return @("(файла нет: $Path)") }
    return @(Get-Content -LiteralPath $Path -Tail $Lines -Encoding UTF8)
}
function Sys-Desktop { return [Environment]::GetFolderPath("Desktop") }
function Sys-WindowLog { return (Join-Path $env:LocalAppData "Switchyard\window.log") }

if ($Mock) { . $Mock }

# ---------------------------------------------------------------- отчёт

$script:Lines = New-Object System.Collections.Generic.List[string]
$script:Verdicts = New-Object System.Collections.Generic.List[object]
$script:Started = Get-Date

function Say([string]$Text) {
    $line = "{0:HH:mm:ss}  {1}" -f (Get-Date), $Text
    $script:Lines.Add($line)
    Write-Host $line
}
function Section([string]$Title) {
    $script:Lines.Add("")
    $script:Lines.Add("== $Title")
    Write-Host ""
    Write-Host "== $Title" -ForegroundColor Cyan
}
# Итог одной проверки: ok, FAIL или "?" (проверить не удалось, это не провал).
function Verdict([string]$Name, $Ok, [string]$Detail = "") {
    $mark = "FAIL"
    if ($null -eq $Ok) { $mark = " ?  " } elseif ($Ok) { $mark = " ok " }
    $script:Verdicts.Add([pscustomobject]@{ Name = $Name; Mark = $mark; Detail = $Detail })
    $text = "[$mark] $Name"
    if ($Detail) { $text += ": $Detail" }
    $line = "{0:HH:mm:ss}  {1}" -f (Get-Date), $text
    $script:Lines.Add($line)
    $color = "Green"
    if ($mark -eq "FAIL") { $color = "Red" } elseif ($null -eq $Ok) { $color = "Yellow" }
    Write-Host $line -ForegroundColor $color
}

# ---------------------------------------------------------------- служба

$script:Ui = $null
function Api([string]$Method, [string]$Path, $Body = $null, [int]$TimeoutSec = 30, [switch]$Raw) {
    $req = [System.Net.WebRequest]::Create("http://127.0.0.1:$($script:Ui.port)$Path")
    $req.Method = $Method
    $req.Proxy = $null                       # никогда через системный прокси
    $req.Timeout = $TimeoutSec * 1000
    $req.ReadWriteTimeout = $TimeoutSec * 1000
    $req.Headers.Add("X-Switchyard-Token", [string]$script:Ui.token)
    if ($null -ne $Body) {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $Body -Depth 8 -Compress))
        $req.ContentType = "application/json"
        $req.ContentLength = $bytes.Length
        $stream = $req.GetRequestStream()
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Close()
    } elseif ($Method -ne "GET") {
        $req.ContentLength = 0
    }
    $failed = $false
    try {
        $resp = $req.GetResponse()
    } catch [System.Net.WebException] {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { throw }
        $failed = $true
    }
    $reader = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
    $text = $reader.ReadToEnd()
    $reader.Close()
    $resp.Close()
    if ($Raw -and -not $failed) { return $text }
    $data = $null
    if ($text) { try { $data = $text | ConvertFrom-Json } catch { $data = $null } }
    if ($failed) {
        $msg = "служба ответила ошибкой"
        if ($null -ne $data -and $data.error) { $msg = [string]$data.error }
        throw $msg
    }
    return $data
}
function GetState { return (Api "GET" "/api/state") }
function TryState { try { return (GetState) } catch { return $null } }
function SetSettings($Body, [int]$TimeoutSec = 900) { return (Api "PUT" "/api/settings" $Body $TimeoutSec) }
# Обрыв сервера понарошку: включает и снимает служба.
function Outage([bool]$On) { [void](Api "POST" "/api/drill" @{ on = $On } 60) }
function SetRoute([string]$What, [string]$Value, [string]$Track) {
    [void](Api "POST" "/api/route" @{ what = $What; value = $Value; track = $Track } 60)
}

# ждать, пока служба покажет нужное состояние
function WaitPhase([string[]]$Want, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    $last = "?"
    while ((Get-Date) -lt $deadline) {
        $s = TryState
        if ($null -ne $s) {
            $last = [string]$s.phase
            if ($Want -contains $last) { return $last }
        }
        Start-Sleep -Milliseconds 700
    }
    return $last
}

# ---------------------------------------------------------------- адреса

$script:HomeIp = ""
$script:VpnIp = ""
$IpRe = '^\d{1,3}(\.\d{1,3}){3}$'

# Зарубежный сервис: по обычным правилам идёт через VPN. Пусто значит "ответа нет".
function GetIp {
    $t = Sys-Curl "https://api.ipify.org"
    if ($t -match $IpRe) { return $t }
    return ""
}
# Второй зарубежный сервис: для него в тестах правил нет.
function GetIp2 {
    $t = Sys-Curl "https://checkip.amazonaws.com"
    if ($t -match $IpRe) { return $t }
    return ""
}
# Готовые списки России проверяются на сайтах зоны .ru: по спискам вся зона идёт напрямую.
# Первые пишут адрес посетителя прямо в тексте страницы, вторые просто должны открываться.
$RuEcho = @("https://2ip.ru/", "https://yandex.ru/internet")
$RuSites = @("https://ya.ru/", "https://www.gosuslugi.ru/", "https://mail.ru/", "https://2ip.ru/")
$script:UserVpn = @()
function HostOf([string]$Url) {
    try { return ([uri]$Url).Host.ToLower() } catch { return "" }
}
# Сайт, который хозяин сам отправил через VPN, для проверки списков России не годится.
function OnUserVpn([string]$Name) {
    foreach ($d in @($script:UserVpn)) {
        $d = ([string]$d).ToLower()
        if ($d -ne "" -and ($Name -eq $d -or $Name.EndsWith("." + $d))) { return $true }
    }
    return $false
}
function HasIp([string]$Text, [string]$Ip) {
    if ($Ip -eq "") { return $false }
    return ($Text -match ("(?<!\d)" + [regex]::Escape($Ip) + "(?!\d)"))
}
# Какой адрес видит российский сайт: "home", "vpn" или "" (страницы с адресом не ответили).
function RuSeen {
    foreach ($u in $RuEcho) {
        if (OnUserVpn (HostOf $u)) { continue }
        $p = Sys-Page $u
        if ($p.Code -lt 200 -or $p.Code -ge 400) { continue }
        $name = HostOf $p.Final
        # увели на другую зону: она по спискам может идти через VPN, такой ответ ничего не доказывает
        if (-not $name.EndsWith(".ru") -or (OnUserVpn $name)) { continue }
        if (HasIp $p.Body $script:HomeIp) { return [pscustomobject]@{ Seen = "home"; From = $name } }
        if (HasIp $p.Body $script:VpnIp) { return [pscustomobject]@{ Seen = "vpn"; From = $name } }
    }
    return [pscustomobject]@{ Seen = ""; From = "" }
}
# Открывается ли хоть один российский сайт. Пусто значит "ни один". Кто не ответил и почему, остаётся в $script:RuMisses.
$script:RuMisses = @()
function RuOpens {
    $script:RuMisses = @()
    foreach ($u in $RuSites) {
        $name = HostOf $u
        if (OnUserVpn $name) { continue }
        $p = Sys-Page $u
        if ($p.Code -ge 200) { return "$name ответил, код $($p.Code)" }
        $why = [string]$p.Why
        if ($why -eq "") { $why = "нет ответа" }
        $script:RuMisses += "${name}: $why"
    }
    return ""
}
function IpLabel([string]$Value) {
    if ($Value -eq "") { return "нет ответа" }
    if ($Value -eq $script:HomeIp) { return "$Value (домашний)" }
    if ($Value -eq $script:VpnIp) { return "$Value (VPN)" }
    return "$Value (неизвестный)"
}
# Ждать нужного адреса: правила подхватываются за пару секунд.
function WaitIp([string]$Want, [int]$Seconds = 20) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    $got = ""
    while ((Get-Date) -lt $deadline) {
        $got = GetIp
        if ($got -eq $Want) { return $got }
        Start-Sleep -Milliseconds 900
    }
    return $got
}
# То же для второго сервиса.
function WaitIp2([string]$Want, [int]$Seconds = 20) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    $got = ""
    while ((Get-Date) -lt $deadline) {
        $got = GetIp2
        if ($got -eq $Want) { return $got }
        Start-Sleep -Milliseconds 900
    }
    return $got
}
# Несколько проверок считаются непроверенными, если не получилось то, от чего они зависят.
function Unknown([string[]]$Names, [string]$Why) {
    foreach ($n in $Names) { Verdict $n $null $Why }
}
# Следить за адресом заданное время. Главное: домашний адрес не должен появиться ни разу.
function WatchIp([int]$Seconds, [scriptblock]$Until = $null, [switch]$Second) {
    $seen = New-Object System.Collections.Generic.List[string]
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if ($Second) { $seen.Add((GetIp2)) } else { $seen.Add((GetIp)) }
        if ($null -ne $Until -and (& $Until $seen[$seen.Count - 1])) { break }
        Start-Sleep -Milliseconds 800
    }
    $leaks = @($seen | Where-Object { $_ -eq $script:HomeIp }).Count
    $short = (($seen | ForEach-Object { if ($_ -eq "") { "-" } elseif ($_ -eq $script:VpnIp) { "V" } elseif ($_ -eq $script:HomeIp) { "H" } else { "?" } }) -join "")
    return [pscustomobject]@{ Leaks = $leaks; Trace = $short; Last = $seen[$seen.Count - 1]; Count = $seen.Count }
}

# ---------------------------------------------------------------- ход проверки

$initial = $null
$savedRoutes = $null
$serverIp = ""
$restore = $false

function Run-Tests {
    Section "Сведения"
    Sys-RemoveOldRule
    Say (Sys-Info)
    Say "Служба Switchyard: $(Sys-ServiceStatus)"
    $script:Ui = Sys-UiInfo
    $s = GetState
    $script:initial = $s
    Say "Версия $($s.version), $($s.engine)"
    Say "Состояние: $($s.phase), сервер $($s.server), конфиг «$($s.confName)»"
    Say "Настройки: kill switch=$($s.killSwitch), режим=$($s.mode), раздельное=$($s.split), остальное=$($s.rest)"
    if (-not $s.hasConfig) { throw "В Switchyard не загружен конфиг сервера: проверять нечего." }
    if ($null -eq $s.killSwitch -or $null -eq $s.drill) { throw "Эта версия Switchyard старше 1.2.1: поставь новую и запусти проверку снова." }
    $script:serverIp = ([string]$s.server) -replace ':\d+$', ''
    $script:savedRoutes = [string](Api "GET" "/api/routes/export" $null 30 -Raw)
    try { $script:UserVpn = @(($script:savedRoutes | ConvertFrom-Json).lists.vpn) } catch { $script:UserVpn = @() }
    $script:restore = $true

    Section "Домашний адрес"
    if ($s.desired) {
        Say "VPN включён: отключаю, чтобы узнать домашний адрес"
        [void](Api "POST" "/api/disconnect" $null 120)
    }
    [void](WaitPhase @("off") 20)
    $script:HomeIp = GetIp
    if ($script:HomeIp -eq "") { Start-Sleep -Seconds 3; $script:HomeIp = GetIp }
    if ($script:HomeIp -eq "") { throw "Без VPN нет ответа от api.ipify.org: нет интернета или сервис недоступен. Проверку не начать." }
    Say "Домашний адрес: $($script:HomeIp)"
    $fw = Sys-Firewall
    Say "Брандмауэр без VPN: $($fw.Profiles); правил Switchyard: $($fw.Own); разрешающих исходящих правил: $($fw.Allow)"
    Verdict "Без VPN выход не закрыт" (-not $fw.Blocked) $fw.Profiles

    Section "Подключение"
    [void](SetSettings @{ killSwitch = $true; mode = "strict"; split = $true; rest = "vpn" })
    $t0 = Get-Date
    $err = ""
    try { [void](Api "POST" "/api/connect" $null 900) } catch { $err = [string]$_ }
    $s = GetState
    $sec = [int]((Get-Date) - $t0).TotalSeconds
    Verdict "VPN подключился" ($s.phase -eq "on") "за $sec с, состояние $($s.phase) $err $($s.lastError)"
    if ($s.phase -ne "on") { throw "VPN не подключился: дальше проверять нечего." }
    $script:VpnIp = WaitIp ([string]$s.vpnIp) 20
    Verdict "Зарубежный сайт видит адрес VPN" ($script:VpnIp -ne "" -and $script:VpnIp -ne $script:HomeIp) "curl: $($script:VpnIp), на пульте: $($s.vpnIp)"
    if ($script:VpnIp -eq "" -or $script:VpnIp -eq $script:HomeIp) { $script:VpnIp = [string]$s.vpnIp }
    $s = GetState
    Verdict "Пульт показывает настоящий прямой адрес" ([string]$s.directIp -eq $script:HomeIp) "на пульте: $($s.directIp), на деле: $($script:HomeIp)"
    # российская страница, которая пишет адрес посетителя; если ни одна не ответила, списки России проверяются ниже, при обрыве
    $ru = RuSeen
    if ($ru.Seen -eq "home") {
        Verdict "Российский сайт видит домашний адрес" $true "$($ru.From) видит $($script:HomeIp) (домашний)"
    } elseif ($ru.Seen -eq "vpn") {
        Verdict "Российский сайт видит домашний адрес" $false "$($ru.From) видит $($script:VpnIp) (VPN)"
    } else {
        Say "Российские страницы с адресом не ответили: путь для сайтов России проверяется ниже, при обрыве"
    }
    $fw = Sys-Firewall
    Verdict "Kill switch закрыл выход в брандмауэре" ($fw.Blocked -and $fw.Own -ge 5) "$($fw.Profiles); правил Switchyard: $($fw.Own); sing-box пускают к: $($fw.Lock)"
    if ($s.openRules -and @($s.openRules).Count -gt 0) { Say "Не удалось закрыть правил: $(@($s.openRules).Count): $(@($s.openRules) -join '; ')" }

    Section "Маршруты"
    SetRoute "site" "ipify.org" "direct"
    Verdict "Сайт на пути «Напрямую» идёт мимо VPN" ((WaitIp $script:HomeIp) -eq $script:HomeIp) (IpLabel (GetIp))
    SetRoute "site" "ipify.org" "vpn"
    Verdict "Тот же сайт на пути «Через VPN» идёт через VPN" ((WaitIp $script:VpnIp) -eq $script:VpnIp) (IpLabel (GetIp))
    SetRoute "site" "ipify.org" "none"
    SetRoute "app" "curl.exe" "direct"
    Verdict "Программа на пути «Напрямую» идёт мимо VPN" ((WaitIp $script:HomeIp) -eq $script:HomeIp) (IpLabel (GetIp))
    SetRoute "app" "curl.exe" "none"
    Verdict "Без правила программа снова идёт через VPN" ((WaitIp $script:VpnIp) -eq $script:VpnIp) (IpLabel (GetIp))

    Section "Раздельное туннелирование выключено"
    SetRoute "site" "ipify.org" "direct"
    [void](WaitIp $script:HomeIp)
    [void](SetSettings @{ split = $false })
    [void](WaitPhase @("on") 60)
    Verdict "Правило «Напрямую» не действует: всё идёт через VPN" ((WaitIp $script:VpnIp 30) -eq $script:VpnIp) (IpLabel (GetIp))
    [void](SetSettings @{ split = $true })
    [void](WaitPhase @("on") 60)
    Verdict "После включения правило снова действует" ((WaitIp $script:HomeIp 30) -eq $script:HomeIp) (IpLabel (GetIp))
    SetRoute "site" "ipify.org" "none"

    Section "Обратный порядок: всё остальное напрямую"
    [void](SetSettings @{ rest = "direct" })
    [void](WaitPhase @("on") 60)
    Verdict "Сайт без правила идёт напрямую" ((WaitIp $script:HomeIp 30) -eq $script:HomeIp) (IpLabel (GetIp))
    SetRoute "site" "ipify.org" "vpn"
    Verdict "Сайт с пути «Через VPN» идёт через VPN" ((WaitIp $script:VpnIp 30) -eq $script:VpnIp) (IpLabel (GetIp))
    SetRoute "site" "ipify.org" "none"
    [void](SetSettings @{ rest = "vpn" })
    [void](WaitPhase @("on") 60)
    Verdict "Обычный порядок вернулся" ((WaitIp $script:VpnIp 30) -eq $script:VpnIp) (IpLabel (GetIp))

    Section "Kill switch: упал sing-box"
    Say "Обозначения в строке наблюдения: V адрес VPN, H домашний адрес, - нет ответа"
    Sys-KillSingBox
    Start-Sleep -Milliseconds 300
    $w = WatchIp 60 { $args[0] -eq $script:VpnIp }
    Verdict "Домашний адрес не показался ни разу" ($w.Leaks -eq 0) "$($w.Trace)"
    Verdict "VPN поднялся сам" ($w.Last -eq $script:VpnIp) "после $($w.Count) проверок: $(IpLabel $w.Last)"
    [void](WaitPhase @("on") 40)

    Section "Kill switch: сервер недоступен, строгий режим"
    Say "Обрыв изображает служба: sing-box направлен на адрес, который не отвечает"
    # ipify.org уходит на путь «Напрямую»: по нему видно прямой путь, а по второму сервису путь через VPN
    SetRoute "site" "ipify.org" "direct"
    [void](WaitIp $script:HomeIp)
    Outage $true
    $w = WatchIp 90 { $st = TryState; ($null -ne $st) -and ($st.phase -eq "blocked") } -Second
    $phase = WaitPhase @("blocked") 20
    $cut = ($phase -eq "blocked") -or $w.Trace.Contains("-")
    Verdict "Обрыв получился: VPN перестал отвечать" $cut "путь через VPN: $($w.Trace)"
    if ($cut) {
        Verdict "Служба закрыла весь интернет" ($phase -eq "blocked") "состояние $phase"
        Verdict "Пока служба замечала обрыв, утечки не было" ($w.Leaks -eq 0) "$($w.Trace)"
        $d = WaitIp "" 25
        Verdict "Прямой путь тоже закрыт" ($d -eq "") (IpLabel $d)
        $v = GetIp2
        Verdict "Путь через VPN не отвечает" ($v -eq "") (IpLabel $v)
        $fw = Sys-Firewall
        Verdict "В брандмауэре sing-box пускают только к серверу" ($fw.Lock -eq $script:serverIp) "к: $($fw.Lock)"
    } else {
        Unknown @("Служба закрыла весь интернет", "Пока служба замечала обрыв, утечки не было", "Прямой путь тоже закрыт", "Путь через VPN не отвечает", "В брандмауэре sing-box пускают только к серверу") "обрыв не получился"
    }

    Section "Kill switch: сервер недоступен, мягкий режим"
    if ($cut) {
        [void](SetSettings @{ mode = "soft" })
        $phase = WaitPhase @("reconnecting") 30
        Verdict "Служба оставила прямой трафик" ($phase -eq "reconnecting") "состояние $phase"
        Verdict "Сайт с пути «Напрямую» работает" ((WaitIp $script:HomeIp 30) -eq $script:HomeIp) (IpLabel (GetIp))
        $v = GetIp2
        Verdict "Сайт, который шёл через VPN, ждёт" ($v -eq "") (IpLabel $v)
        # VPN лежит, значит ответ мог прийти только напрямую: так проверяются готовые списки России
        $ruOpen = RuOpens
        $ruWhy = $ruOpen
        if ($ruOpen -eq "") { $ruWhy = "не открылся ни один: " + (($RuSites | ForEach-Object { HostOf $_ }) -join ", ") }
        Verdict "Российский сайт открывается, хотя VPN лежит" ($ruOpen -ne "") $ruWhy
        foreach ($m in @($script:RuMisses)) { Say "  не ответил $m" }
        [void](SetSettings @{ mode = "strict" })
        $phase = WaitPhase @("blocked") 30
        $d = WaitIp "" 25
        Verdict "Строгий режим снова закрыл прямой путь" ($phase -eq "blocked" -and $d -eq "") "состояние $phase, прямой путь: $(IpLabel $d)"
    } else {
        Unknown @("Служба оставила прямой трафик", "Сайт с пути «Напрямую» работает", "Сайт, который шёл через VPN, ждёт", "Российский сайт открывается, хотя VPN лежит", "Строгий режим снова закрыл прямой путь") "обрыв не получился"
    }

    Section "Kill switch: сервер вернулся"
    Outage $false
    $phase = WaitPhase @("on") 150
    Verdict "VPN вернулся сам" ($phase -eq "on") "состояние $phase"
    Verdict "Трафик снова идёт через VPN" ((WaitIp2 $script:VpnIp 40) -eq $script:VpnIp) (IpLabel (GetIp2))
    Verdict "Прямой путь снова работает" ((WaitIp $script:HomeIp 30) -eq $script:HomeIp) (IpLabel (GetIp))
    SetRoute "site" "ipify.org" "none"
    [void](WaitIp $script:VpnIp 20)

    Section "Kill switch: служба остановлена"
    Sys-StopService
    $w = WatchIp 14
    Verdict "Без службы наружу ничего не выходит" ($w.Leaks -eq 0 -and $w.Last -eq "") "$($w.Trace)"
    Sys-StartService
    Start-Sleep -Seconds 3
    try { $script:Ui = Sys-UiInfo } catch { Say "ui.json: $_" }
    $phase = WaitPhase @("on") 150
    Verdict "После запуска службы VPN поднялся сам" ($phase -eq "on") "состояние $phase"
    [void](WaitIp $script:VpnIp 30)

    Section "Kill switch выключен"
    $err = ""
    try { [void](SetSettings @{ killSwitch = $false }) } catch { $err = [string]$_ }
    $fw = Sys-Firewall
    Verdict "Брандмауэр возвращён" (-not $fw.Blocked -and $fw.Own -eq 0) "$($fw.Profiles); правил Switchyard: $($fw.Own) $err"
    Verdict "VPN при этом работает" ((WaitIp $script:VpnIp 20) -eq $script:VpnIp) (IpLabel (GetIp))
    Outage $true
    $phase = WaitPhase @("fallback") 90
    Verdict "При обрыве служба пустила трафик напрямую" ($phase -eq "fallback") "состояние $phase"
    Verdict "Интернет работает без VPN" ((WaitIp $script:HomeIp 30) -eq $script:HomeIp) (IpLabel (GetIp))
    Outage $false
    $phase = WaitPhase @("on") 150
    Verdict "Сервер вернулся: туннель поднялся сам" ($phase -eq "on") "состояние $phase"
    Verdict "Трафик снова идёт через VPN" ((WaitIp $script:VpnIp 30) -eq $script:VpnIp) (IpLabel (GetIp))
    $err = ""
    try { [void](SetSettings @{ killSwitch = $true }) } catch { $err = [string]$_ }
    $fw = Sys-Firewall
    Verdict "Kill switch включился обратно" ($fw.Blocked -and $fw.Own -ge 5) "$($fw.Profiles); правил Switchyard: $($fw.Own) $err"

    Section "Отключение"
    [void](Api "POST" "/api/disconnect" $null 120)
    $phase = WaitPhase @("off") 20
    Verdict "VPN отключился" ($phase -eq "off") "состояние $phase"
    Verdict "Интернет идёт напрямую" ((WaitIp $script:HomeIp 20) -eq $script:HomeIp) (IpLabel (GetIp))
    $fw = Sys-Firewall
    Verdict "Выход в брандмауэре открыт" (-not $fw.Blocked) $fw.Profiles
}

function Restore-All {
    Section "Возвращаю как было"
    if (-not $script:restore) { return }
    try {
        if ((Sys-ServiceStatus) -ne "Running") { Sys-StartService; Start-Sleep -Seconds 5 }
        $script:Ui = Sys-UiInfo
        try { Outage $false } catch { Say "учебный обрыв: $_" }
        if ($null -ne $script:savedRoutes) { [void](Api "POST" "/api/routes/import" @{ text = $script:savedRoutes } 120) }
        $i = $script:initial
        [void](SetSettings @{ killSwitch = [bool]$i.killSwitch; mode = [string]$i.mode; split = [bool]$i.split; rest = [string]$i.rest })
        $s = GetState
        if ($i.desired -and -not $s.desired) {
            Say "До проверки VPN был включён: подключаю"
            try { [void](Api "POST" "/api/connect" $null 900) } catch { Say "подключить не удалось: $_" }
        } elseif (-not $i.desired -and $s.desired) {
            [void](Api "POST" "/api/disconnect" $null 120)
        }
        $s = GetState
        Say "Состояние: $($s.phase); kill switch=$($s.killSwitch), режим=$($s.mode), раздельное=$($s.split), остальное=$($s.rest)"
        $same = ([bool]$s.killSwitch -eq [bool]$i.killSwitch) -and ([string]$s.mode -eq [string]$i.mode) -and ([bool]$s.split -eq [bool]$i.split) -and ([string]$s.rest -eq [string]$i.rest)
        Verdict "Настройки и правила возвращены" $same ""
    } catch {
        Verdict "Настройки и правила возвращены" $false ([string]$_)
    }
}

function Add-Logs {
    Section "Журнал службы (конец)"
    foreach ($l in (Sys-Tail (Join-Path $script:DataDir "switchyard.log") 150)) { $script:Lines.Add("  " + $l) }
    Section "Журнал брандмауэра (конец)"
    foreach ($l in (Sys-Tail (Join-Path $script:DataDir "firewall.log") 60)) { $script:Lines.Add("  " + $l) }
    Section "Журнал sing-box (конец)"
    foreach ($l in (Sys-Tail (Join-Path $script:DataDir "box.log") 40)) { $script:Lines.Add("  " + $l) }
    Section "Журнал окна"
    foreach ($l in (Sys-Tail (Sys-WindowLog) 30)) { $script:Lines.Add("  " + $l) }
    Section "Журнал установки"
    foreach ($l in (Sys-Tail (Join-Path $script:DataDir "install.log") 20)) { $script:Lines.Add("  " + $l) }
}

# ---------------------------------------------------------------- запуск

if (-not (Sys-IsAdmin)) {
    Write-Host "Нужны права администратора. Запусти ярлык «Switchyard, автопроверка» или Run-Test.cmd: они попросят их сами." -ForegroundColor Red
    if (-not $Yes) { [void](Read-Host "Enter, чтобы закрыть") }
    exit 2
}
Write-Host "Автопроверка Switchyard" -ForegroundColor Cyan
Write-Host "Интернет будет пропадать примерно на пять-семь минут: скрипт сам роняет VPN и проверяет, что наружу ничего не уходит."
Write-Host "Закрой загрузки и звонки. Окно Switchyard можно оставить открытым и смотреть, что происходит."
if (-not $Yes) { [void](Read-Host "Enter, чтобы начать; закрой окно, чтобы отменить") }

$crash = ""
try {
    Run-Tests
} catch {
    $crash = [string]$_
    Section "Проверка прервана"
    Say $crash
    if ($_.ScriptStackTrace) { $script:Lines.Add($_.ScriptStackTrace) }
} finally {
    try { Restore-All } catch { Say "при возврате настроек: $_" }
    try { Add-Logs } catch { Say "при сборе журналов: $_" }
}

$ok = @($script:Verdicts | Where-Object { $_.Mark -eq " ok " }).Count
$bad = @($script:Verdicts | Where-Object { $_.Mark -eq "FAIL" })
$unknown = @($script:Verdicts | Where-Object { $_.Mark -eq " ?  " }).Count
$head = New-Object System.Collections.Generic.List[string]
$head.Add("Автопроверка Switchyard, $($script:Started.ToString('dd.MM.yyyy HH:mm')), шла $([int]((Get-Date) - $script:Started).TotalMinutes) мин")
$head.Add("Прошло: $ok, не прошло: $($bad.Count), проверить не удалось: $unknown")
if ($crash) { $head.Add("ПРЕРВАНА: $crash") }
foreach ($v in $bad) {
    $t = "  FAIL $($v.Name)"
    if ($v.Detail) { $t += ": $($v.Detail)" }
    $head.Add($t)
}
if (-not $Report) { $Report = Join-Path (Sys-Desktop) ("switchyard-test-{0:yyyyMMdd-HHmm}.txt" -f $script:Started) }
$all = New-Object System.Collections.Generic.List[string]
$all.AddRange($head)
$all.AddRange($script:Lines)
[System.IO.File]::WriteAllLines($Report, $all, (New-Object System.Text.UTF8Encoding $true))

Write-Host ""
foreach ($l in $head) {
    $c = "Green"
    if ($bad.Count -gt 0 -or $crash) { $c = "Yellow" }
    Write-Host $l -ForegroundColor $c
}
Write-Host ""
Write-Host "Отчёт: $Report" -ForegroundColor Cyan
Write-Host "Пришли этот файл в чат."
if (-not $Yes) { [void](Read-Host "Enter, чтобы закрыть") }
if ($bad.Count -gt 0 -or $crash) { exit 1 }
exit 0
