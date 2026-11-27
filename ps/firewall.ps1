# firewall.ps1 - kill switch на брандмауэре Windows. Подключается из fw.ps1.
# Совместимо с Windows PowerShell 5.1. Перед подключением должны быть заданы:
#   $KS_Exe       полный путь к sing-box.exe (для него создаётся разрешающее правило)
#   $KS_StateDir  папка для резервной копии исходного состояния брандмауэра
#   $KS_LogFile   файл журнала

$KS_ProfilesBackup   = Join-Path $KS_StateDir "profiles.txt"
$KS_RestrictedBackup = Join-Path $KS_StateDir "restricted.txt"
$KS_DisabledBackup   = Join-Path $KS_StateDir "disabled.txt"
$KS_Reported   = @{}
$KS_Prefix     = "VPNKS-"
$KS_Group      = "Switchyard"
$KS_DefaultTunV4 = "172.19.0.1"
$KS_DefaultTunV6 = "fdfe:dcba:9876::1"
$KS_LanV4 = @("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255")
$KS_LanV6 = @("fe80::/10", "fc00::/7", "ff00::/8")
$KS_Utf8NoBom = New-Object System.Text.UTF8Encoding $false

function Write-KsLog([string]$Message) {
    try {
        if ((Test-Path -LiteralPath $KS_LogFile) -and (Get-Item -LiteralPath $KS_LogFile).Length -gt 1MB) {
            Move-Item -LiteralPath $KS_LogFile -Destination "$KS_LogFile.old" -Force
        }
        $line = "{0:yyyy-MM-dd HH:mm:ss}  брандмауэр: {1}" -f (Get-Date), $Message
        [System.IO.File]::AppendAllText($KS_LogFile, $line + "`r`n", $KS_Utf8NoBom)
    } catch { }
}

function Get-KsTunAddresses($Settings) {
    $list = @()
    if ($Settings -and $Settings.tunV4) { $list += [string]$Settings.tunV4 } else { $list += $KS_DefaultTunV4 }
    if ($Settings -and $Settings.tunV6) { $list += [string]$Settings.tunV6 } else { $list += $KS_DefaultTunV6 }
    return $list
}

function Get-KsCanonicalIp([string]$Text) {
    $t = $Text.Trim()
    # Брандмауэр может вернуть одиночный адрес с маской: 1.2.3.4/32 или 1.2.3.4/255.255.255.255
    if ($t -match '^(.+)/(32|128|255\.255\.255\.255)$') { $t = $Matches[1] }
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($t, [ref]$ip)) { return $ip.ToString().ToLowerInvariant() }
    return $t.ToLowerInvariant()
}

function Get-KsOwnRules {
    @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
        Where-Object { ([string]$_.Name).StartsWith($KS_Prefix) })
}

# Таблица "имя правила -> фильтр адресов" одним запросом (по одному правилу было бы очень медленно).
function Get-KsAddressFilterMap {
    $map = @{}
    try {
        foreach ($f in @(Get-NetFirewallAddressFilter -PolicyStore PersistentStore -All -ErrorAction Stop)) {
            $map[[string]$f.InstanceID] = $f
        }
    } catch { }
    return $map
}

function Get-KsRuleFilter($Rule, $Map) {
    $f = $Map[[string]$Rule.Name]
    if (-not $f -and $Rule.InstanceID) { $f = $Map[[string]$Rule.InstanceID] }
    if (-not $f) { $f = $Rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue | Select-Object -First 1 }
    return $f
}

# Чужие разрешающие исходящие правила (встроенные в Windows и добавленные программами).
function Get-KsForeignAllowRules {
    @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object {
        [string]$_.Direction -eq "Outbound" -and [string]$_.Action -eq "Allow" -and [string]$_.Enabled -eq "True" -and
        -not ([string]$_.Name).StartsWith($KS_Prefix)
    })
}

function Set-KsRuleLocalAddress($Rule, [string[]]$Addresses) {
    try {
        $Rule | Set-NetFirewallRule -LocalAddress $Addresses -ErrorAction Stop
        return $true
    } catch { return $false }
}

# При блокировке "по умолчанию" любое чужое разрешающее правило стало бы дырой: программа, для которой
# оно создано, ходила бы в сеть мимо VPN. Поэтому такие правила сужаются: разрешено только то, что
# выходит с адреса TUN-интерфейса. Пока sing-box работает, для программ ничего не меняется.
# Когда sing-box остановлен и TUN исчез, эти правила ничего не пропускают.
function Get-KsOpenForeignRules {
    $map = Get-KsAddressFilterMap
    $open = New-Object System.Collections.Generic.List[object]
    foreach ($r in Get-KsForeignAllowRules) {
        $f = Get-KsRuleFilter $r $map
        if (-not $f) { continue }
        $local = @($f.LocalAddress)
        if ($local.Count -eq 1 -and [string]$local[0] -eq "Any") { $open.Add($r) }
    }
    return $open.ToArray()
}

# Дописывает в файл состояния только те имена, которых там ещё нет.
function Add-KsStateLines([string]$Path, [string[]]$Names) {
    if (-not (Test-Path -LiteralPath $KS_StateDir)) { New-Item -ItemType Directory -Path $KS_StateDir | Out-Null }
    $have = @{}
    if (Test-Path -LiteralPath $Path) {
        foreach ($l in [System.IO.File]::ReadAllLines($Path)) { if ($l.Trim()) { $have[$l.Trim()] = $true } }
    }
    $new = [string[]]@($Names | Where-Object { $_ -and -not $have.ContainsKey($_) } | Select-Object -Unique)
    if ($new.Count -gt 0) { [System.IO.File]::AppendAllLines($Path, $new, $KS_Utf8NoBom) }
}

function Write-KsLogOnce([string]$Key, [string]$Message) {
    if ($KS_Reported.ContainsKey($Key)) { return }
    $KS_Reported[$Key] = $true
    Write-KsLog $Message
}

function Limit-KsForeignRules($Settings) {
    $tun = @(Get-KsTunAddresses $Settings)
    $todo = @(Get-KsOpenForeignRules)
    if ($todo.Count -eq 0) { return 0 }

    # Сначала записываем, что собираемся менять, и только потом меняем:
    # так остаётся след, даже если работу прервут посередине.
    Add-KsStateLines $KS_RestrictedBackup ([string[]]@($todo | ForEach-Object { [string]$_.Name }))

    $changed = 0
    foreach ($r in $todo) {
        $ok = Set-KsRuleLocalAddress $r $tun
        if (-not $ok) { $ok = Set-KsRuleLocalAddress $r @($tun[0]) }   # правило только для IPv4
        if (-not $ok) { $ok = Set-KsRuleLocalAddress $r @($tun[1]) }   # правило только для IPv6
        if (-not $ok) {
            # Сузить не вышло: выключаем правило до удаления kill switch. Пока sing-box работает,
            # программе хватает общего правила "всё через туннель".
            Add-KsStateLines $KS_DisabledBackup @([string]$r.Name)
            try {
                $r | Set-NetFirewallRule -Enabled False -ErrorAction Stop
                $ok = $true
                Write-KsLogOnce "off:$($r.Name)" "правило нельзя сузить, оно выключено до удаления kill switch: $($r.DisplayName)"
            } catch { }
        }
        if ($ok) { $changed++ }
        else { Write-KsLogOnce "open:$($r.Name)" "ВНИМАНИЕ: правило не удалось ни сузить, ни выключить: $($r.DisplayName). Его программа сможет ходить мимо VPN, пока sing-box остановлен." }
    }
    return $changed
}

# Возвращает суженные правила в исходное состояние (LocalAddress = Any).
function Restore-KsForeignRules($Settings) {
    $tun = @(@(Get-KsTunAddresses $Settings) + @($KS_DefaultTunV4, $KS_DefaultTunV6) | ForEach-Object { Get-KsCanonicalIp $_ } | Select-Object -Unique)
    $map = Get-KsAddressFilterMap
    $restored = 0
    $failed = 0
    $rules = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
        Where-Object { -not ([string]$_.Name).StartsWith($KS_Prefix) })
    foreach ($r in $rules) {
        $f = Get-KsRuleFilter $r $map
        if (-not $f) { continue }
        $local = @($f.LocalAddress | ForEach-Object { Get-KsCanonicalIp ([string]$_) })
        if ($local.Count -eq 0 -or ($local.Count -eq 1 -and $local[0] -eq "any")) { continue }
        # Наше правило: в LocalAddress только адреса TUN. Правила с другими адресами не трогаем.
        $onlyTun = (@($local | Where-Object { $tun -notcontains $_ }).Count -eq 0)
        if (-not $onlyTun) { continue }
        if (Set-KsRuleLocalAddress $r @("Any")) { $restored++ } else { $failed++; Write-Warning "Не удалось вернуть правило: $($r.Name)" }
    }
    # Правила, которые пришлось выключить, включаем обратно
    if (Test-Path -LiteralPath $KS_DisabledBackup) {
        $byName = @{}
        foreach ($r in $rules) { $byName[[string]$r.Name] = $r }
        foreach ($n in [System.IO.File]::ReadAllLines($KS_DisabledBackup)) {
            $r = $byName[$n.Trim()]
            if (-not $r -or [string]$r.Enabled -eq "True") { continue }
            try { $r | Set-NetFirewallRule -Enabled True -ErrorAction Stop; $restored++ }
            catch { $failed++; Write-Warning "Не удалось включить правило: $($r.Name)" }
        }
    }
    if ($failed -eq 0) {
        foreach ($f in $KS_RestrictedBackup, $KS_DisabledBackup) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
    }
    return $restored
}

function Save-KsProfiles {
    if (Test-Path -LiteralPath $KS_ProfilesBackup) { return }   # исходное состояние уже сохранено
    if (-not (Test-Path -LiteralPath $KS_StateDir)) { New-Item -ItemType Directory -Path $KS_StateDir | Out-Null }
    # Если наши правила уже есть (остались от прежней установки), то "Block" поставили мы сами,
    # а исходным было стандартное значение Windows.
    $leftover = (@(Get-KsOwnRules).Count -gt 0)
    $lines = @(Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object {
        $action = [string]$_.DefaultOutboundAction
        if ($leftover -and $action -eq "Block") { $action = "NotConfigured" }
        "{0}|{1}|{2}" -f $_.Name, [string]$_.Enabled, $action
    })
    if ($lines.Count -eq 0) { throw "Не удалось прочитать профили брандмауэра." }
    [System.IO.File]::WriteAllLines($KS_ProfilesBackup, [string[]]$lines, $KS_Utf8NoBom)
}

function Restore-KsProfiles([bool]$KillSwitchPresent) {
    $done = $false
    if (Test-Path -LiteralPath $KS_ProfilesBackup) {
        foreach ($line in [System.IO.File]::ReadAllLines($KS_ProfilesBackup)) {
            $p = $line.Split("|")
            if ($p.Count -ne 3) { continue }
            try {
                Set-NetFirewallProfile -Name $p[0] -Enabled $p[1] -DefaultOutboundAction $p[2] -ErrorAction Stop
                $done = $true
            } catch { Write-Warning "Профиль $($p[0]): $($_.Exception.Message)" }
        }
    }
    if (-not $done -and $KillSwitchPresent) {
        # Резервной копии нет, а наши правила на месте: блокировку ставили мы, возвращаем стандартное значение
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { [string]$_.DefaultOutboundAction -eq "Block" })) {
            Set-NetFirewallProfile -Name $p.Name -DefaultOutboundAction Allow
        }
    }
    if (Test-Path -LiteralPath $KS_ProfilesBackup) { Remove-Item -LiteralPath $KS_ProfilesBackup -Force }
}

function New-KsRule([string]$Suffix, [string]$Title, [hashtable]$Extra, [switch]$Optional) {
    $p = @{
        Name        = $KS_Prefix + $Suffix
        DisplayName = "Switchyard: $Title"
        Group       = $KS_Group
        Direction   = "Outbound"
        Action      = "Allow"
        Profile     = "Any"
        Enabled     = "True"
        ErrorAction = "Stop"
    }
    foreach ($k in $Extra.Keys) { $p[$k] = $Extra[$k] }
    try {
        New-NetFirewallRule @p | Out-Null
        return $true
    } catch {
        if ($Optional) { Write-KsLog "необязательное правило $Suffix не создано: $($_.Exception.Message)"; return $false }
        throw
    }
}

function Test-KsActive {
    if (Test-Path -LiteralPath $KS_ProfilesBackup) { return $true }
    return (@(Get-KsOwnRules).Count -gt 0)
}

# Включает kill switch. Возвращает число суженных чужих правил.
function Enable-KillSwitch($Settings) {
    $svc = Get-Service -Name "mpssvc" -ErrorAction SilentlyContinue
    if (-not $svc -or [string]$svc.Status -ne "Running") { throw "Служба брандмауэра Windows (mpssvc) не запущена." }
    $tun = @(Get-KsTunAddresses $Settings)

    Save-KsProfiles
    Get-KsOwnRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue

    # 1. Всё, что выходит с адреса TUN, то есть уже прошло через sing-box
    if (-not (New-KsRule "Tun" "всё через туннель" @{ LocalAddress = $tun } -Optional)) {
        New-KsRule "Tun" "всё через туннель" @{ LocalAddress = @($tun[0]) } | Out-Null
    }
    # 2. Сам sing-box: туннель к VPN-серверу и "прямой" трафик
    New-KsRule "SingBox" "sing-box" @{ Program = $KS_Exe } | Out-Null
    # 3. Локальная сеть, кроме DNS (порт 53): иначе при остановленном VPN запросы имён уходили бы роутеру и провайдеру
    $noDns = @("1-52", "54-65535")
    $lan = @($KS_LanV4 + $KS_LanV6)
    New-KsRule "LAN-TCP" "локальная сеть TCP" @{ RemoteAddress = $lan; Protocol = "TCP"; RemotePort = $noDns } | Out-Null
    New-KsRule "LAN-UDP" "локальная сеть UDP" @{ RemoteAddress = $lan; Protocol = "UDP"; RemotePort = $noDns } | Out-Null
    # 4. Получение адреса от роутера
    New-KsRule "DHCP4" "DHCP" @{ Protocol = "UDP"; LocalPort = "68"; RemotePort = "67" } | Out-Null
    # Необязательные: без них интернет работает, но локальная сеть ведёт себя привычнее
    New-KsRule "DHCP6" "DHCPv6" @{ Protocol = "UDP"; LocalPort = "546"; RemotePort = "547" } -Optional | Out-Null
    New-KsRule "LAN-ICMP4" "локальная сеть ICMP" @{ RemoteAddress = $KS_LanV4; Protocol = "ICMPv4" } -Optional | Out-Null
    New-KsRule "LAN-ICMP6" "локальная сеть ICMPv6" @{ RemoteAddress = $KS_LanV6; Protocol = "ICMPv6" } -Optional | Out-Null
    New-KsRule "NDP" "обнаружение соседей IPv6" @{ Protocol = "ICMPv6"; IcmpType = @("133", "135", "136") } -Optional | Out-Null
    New-KsRule "LAN-IGMP" "локальная сеть IGMP" @{ RemoteAddress = @("224.0.0.0/4"); Protocol = "2" } -Optional | Out-Null

    $n = Limit-KsForeignRules $Settings

    # Главное: всё, что не разрешено явно, блокируется
    Set-NetFirewallProfile -All -Enabled True -DefaultOutboundAction Block -ErrorAction Stop
    return $n
}

function Disable-KillSwitch($Settings) {
    $present = (@(Get-KsOwnRules).Count -gt 0)
    Restore-KsProfiles $present              # сначала профили: интернет возвращается сразу
    $n = Restore-KsForeignRules $Settings
    Get-KsOwnRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    return $n
}

# Строгий режим. Locked = sing-box может связаться только с VPN-сервером,
# то есть "прямой" трафик (российские сайты, программы из списка) тоже остановлен.
function Set-KsLock([bool]$Locked, $Settings) {
    $rule = Get-NetFirewallRule -PolicyStore PersistentStore -Name ($KS_Prefix + "SingBox") -ErrorAction Stop
    if ($Locked) { $rule | Set-NetFirewallRule -RemoteAddress ([string]$Settings.serverIp) -ErrorAction Stop }
    else         { $rule | Set-NetFirewallRule -RemoteAddress "Any" -ErrorAction Stop }
}

function Test-KillSwitchIntact {
    $bad = @(Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object {
        [string]$_.DefaultOutboundAction -ne "Block" -or [string]$_.Enabled -ne "True" })
    if ($bad.Count -gt 0) { return $false }
    $own = @{}
    foreach ($r in Get-KsOwnRules) { if ([string]$r.Enabled -eq "True") { $own[[string]$r.Name] = $true } }
    foreach ($need in "Tun", "SingBox", "LAN-TCP", "LAN-UDP", "DHCP4") {
        if (-not $own.ContainsKey($KS_Prefix + $need)) { return $false }
    }
    return $true
}

# Пауза: исходящие по умолчанию возвращаются к исходному значению, а правила и резервная копия остаются.
# Нужна для кнопки "Отключить": интернет сразу работает напрямую, а повторное включение занимает секунды.
function Suspend-KillSwitch {
    $done = $false
    if (Test-Path -LiteralPath $KS_ProfilesBackup) {
        foreach ($line in [System.IO.File]::ReadAllLines($KS_ProfilesBackup)) {
            $p = $line.Split("|")
            if ($p.Count -ne 3) { continue }
            Set-NetFirewallProfile -Name $p[0] -Enabled $p[1] -DefaultOutboundAction $p[2] -ErrorAction Stop
            $done = $true
        }
    }
    if (-not $done -and (@(Get-KsOwnRules).Count -gt 0)) {
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { [string]$_.DefaultOutboundAction -eq "Block" })) {
            Set-NetFirewallProfile -Name $p.Name -DefaultOutboundAction Allow -ErrorAction Stop
        }
    }
}

# Состояние правила sing-box: open (без ограничений), locked (только VPN-сервер), missing.
function Get-KsLockState {
    try {
        $rule = Get-NetFirewallRule -PolicyStore PersistentStore -Name ($KS_Prefix + "SingBox") -ErrorAction Stop
        $remote = @(($rule | Get-NetFirewallAddressFilter).RemoteAddress)
        if ($remote.Count -eq 1 -and [string]$remote[0] -eq "Any") { return "open" }
        return "locked"
    } catch { return "missing" }
}

function Test-KsBlocked {
    $profiles = @(Get-NetFirewallProfile -PolicyStore PersistentStore)
    if ($profiles.Count -eq 0) { return $false }
    return (@($profiles | Where-Object { [string]$_.DefaultOutboundAction -ne "Block" -or [string]$_.Enabled -ne "True" }).Count -eq 0)
}
