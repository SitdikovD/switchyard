# Logic tests of the kill switch over an imitation of the Windows Firewall.
# Run: pwsh -NoProfile -File tests/firewall/test-fw.ps1
param([string]$PsDir = (Join-Path $PSScriptRoot "../../ps"))
$ErrorActionPreference = "Stop"
$KS_Exe = "C:\Program Files\Switchyard\sing-box.exe"
$KS_StateDir = Join-Path ([IO.Path]::GetTempPath()) "switchyard-fwstate"
$KS_LogFile = Join-Path $KS_StateDir "firewall.log"
. (Join-Path $PsDir "firewall.ps1")
. (Join-Path $PSScriptRoot "fwmock.ps1")

$script:fail = 0
function Check([string]$What, $Actual, $Expected) {
    if ("$Actual" -eq "$Expected") { Write-Host "  ok   $What" }
    else { Write-Host "  FAIL $What : got '$Actual', expected '$Expected'" -ForegroundColor Red; $script:fail++ }
}
$S = [pscustomobject]@{ serverIp = "203.0.113.10"; serverPort = 51820; tunV4 = "172.19.0.1"; tunV6 = "fdfe:dcba:9876::1"; strict = $true }
$PHY = "192.168.1.5"; $TUN = "172.19.0.1"
$chrome = "C:\Program Files\Google\Chrome\chrome.exe"; $svchost = "C:\Windows\System32\svchost.exe"
$box = $KS_Exe

Remove-Item -Recurse -Force $KS_StateDir -ErrorAction SilentlyContinue
Reset-MockFirewall
$orig = Get-MockSnapshot

Write-Host "== before install"
Check "chrome direct allowed (no kill switch)" (Test-Outbound $chrome $PHY "8.8.8.8" "TCP" 443) "allow"
Check "Test-KsActive false" (Test-KsActive) $false

Write-Host "== enable"
$n = Enable-KillSwitch $S
Check "handled count (9 open foreign rules, 1 cannot be modified at all)" $n 8
Check "Test-KsActive true" (Test-KsActive) $true
Check "intact" (Test-KillSwitchIntact) $true
Check "profiles all Block" (@($global:FW.Profiles | Where-Object { $_.DefaultOutboundAction -ne "Block" }).Count) 0

Write-Host "== sing-box running (apps leave from TUN address)"
Check "chrome via TUN" (Test-Outbound $chrome $TUN "8.8.8.8" "TCP" 443) "allow"
Check "unknown app via TUN" (Test-Outbound "C:\x\any.exe" $TUN "1.2.3.4" "UDP" 9999) "allow"
Check "DNS client via TUN to tun DNS" (Test-Outbound $svchost $TUN "172.19.0.2" "UDP" 53) "allow"
Check "sing-box to VPN server" (Test-Outbound $box $PHY "203.0.113.10" "UDP" 51820) "allow"
Check "sing-box direct to RU site" (Test-Outbound $box $PHY "77.88.8.8" "TCP" 443) "allow"

Write-Host "== sing-box stopped (apps leave from physical address)"
Check "chrome direct blocked despite its own allow rule" (Test-Outbound $chrome $PHY "8.8.8.8" "TCP" 443) "block"
Check "steam direct blocked" (Test-Outbound "C:\Steam\steam.exe" $PHY "8.8.8.8" "TCP" 443) "block"
Check "unknown app blocked" (Test-Outbound "C:\x\any.exe" $PHY "8.8.8.8" "TCP" 443) "block"
Check "DNS to public resolver blocked" (Test-Outbound $svchost $PHY "8.8.8.8" "UDP" 53) "block"
Check "DNS to router blocked" (Test-Outbound $svchost $PHY "192.168.1.1" "UDP" 53) "block"
Check "DNS over TCP to router blocked" (Test-Outbound $svchost $PHY "192.168.1.1" "TCP" 53) "block"
Check "LAN file share allowed" (Test-Outbound "System" $PHY "192.168.1.10" "TCP" 445) "allow"
Check "router web UI allowed" (Test-Outbound $chrome $PHY "192.168.1.1" "TCP" 80) "allow"
Check "DHCP allowed" (Test-Outbound $svchost "0.0.0.0" "255.255.255.255" "UDP" 67 68) "allow"
Check "ping LAN allowed" (Test-Outbound "System" $PHY "192.168.1.1" "ICMPv4" 0) "allow"
Check "ping internet blocked" (Test-Outbound "System" $PHY "8.8.8.8" "ICMPv4" 0) "block"
Check "user-pinned rule untouched" (($global:FW.Rules | Where-Object Name -eq "User-Pinned").LocalAddress -join ",") "192.168.1.5"
Check "disabled rule untouched" (($global:FW.Rules | Where-Object Name -eq "Disabled-Allow").LocalAddress -join ",") "Any"
Check "inbound rule untouched" (($global:FW.Rules | Where-Object Name -eq "Some-Inbound").LocalAddress -join ",") "Any"
Check "block rule untouched" (($global:FW.Rules | Where-Object Name -eq "Some-Block").LocalAddress -join ",") "Any"
Check "ICMPv4 rule narrowed to v4 only" (($global:FW.Rules | Where-Object Name -eq "CoreNet-ICMP4-Out").LocalAddress -join ",") "172.19.0.1"
Check "ICMPv6 rule narrowed to v6 only" (($global:FW.Rules | Where-Object Name -eq "CoreNet-ICMP6-NDS-Out").LocalAddress -join ",") "fdfe:dcba:9876::1"
Check "rule that cannot be narrowed got disabled" (($global:FW.Rules | Where-Object Name -eq "Frozen-Rule").Enabled) "False"
Check "its program is blocked when sing-box is down" (Test-Outbound "C:\x\frozen.exe" $PHY "8.8.8.8" "TCP" 443) "block"
Check "its program works through TUN" (Test-Outbound "C:\x\frozen.exe" $TUN "8.8.8.8" "TCP" 443) "allow"
Check "unmodifiable rule reported as still open" (@(Get-KsOpenForeignRules | ForEach-Object Name) -join ",") "Locked-Rule"
Check "restricted.txt has no duplicates" (@(Get-Content $KS_RestrictedBackup | Group-Object | Where-Object Count -gt 1).Count) 0

Write-Host "== strict lock"
Check "lock state before" (Get-KsLockState) "open"
Set-KsLock $true $S
Check "locked: sing-box to server" (Test-Outbound $box $PHY "203.0.113.10" "UDP" 51820) "allow"
Check "locked: sing-box direct blocked" (Test-Outbound $box $PHY "77.88.8.8" "TCP" 443) "block"
Check "locked: sing-box DNS direct blocked" (Test-Outbound $box $PHY "77.88.8.8" "UDP" 53) "block"
Check "lock state text" (Get-KsLockState) "locked"
Set-KsLock $false $S
Check "unlocked: sing-box direct" (Test-Outbound $box $PHY "77.88.8.8" "TCP" 443) "allow"

Write-Host "== a program adds its own rule later; watchdog pass narrows it"
New-MockRule -Name "NewApp-Out" -Program "C:\x\newapp.exe"
Check "new rule is a hole until narrowed" (Test-Outbound "C:\x\newapp.exe" $PHY "8.8.8.8" "TCP" 443) "allow"
$n2 = Limit-KsForeignRules $S
Check "second pass narrowed exactly 1" $n2 1
Check "hole closed" (Test-Outbound "C:\x\newapp.exe" $PHY "8.8.8.8" "TCP" 443) "block"
Check "third pass narrows 0" (Limit-KsForeignRules $S) 0
Check "restricted.txt still has no duplicates" (@(Get-Content $KS_RestrictedBackup | Group-Object | Where-Object Count -gt 1).Count) 0

Write-Host "== firewall reset by someone; integrity check and repair"
Set-NetFirewallProfile -All -DefaultOutboundAction Allow
Check "not intact after reset" (Test-KillSwitchIntact) $false
Enable-KillSwitch $S | Out-Null
Check "intact after repair" (Test-KillSwitchIntact) $true
Get-NetFirewallRule -Name "VPNKS-Tun" | Remove-NetFirewallRule
Check "not intact when own rule deleted" (Test-KillSwitchIntact) $false
Enable-KillSwitch $S | Out-Null
Check "intact again" (Test-KillSwitchIntact) $true
Check "own rules not duplicated" (@($global:FW.Rules | Where-Object { $_.Name -like "VPNKS-*" } | Group-Object Name | Where-Object Count -gt 1).Count) 0

Write-Host "== uninstall"
$global:FW.Rules.Remove(($global:FW.Rules | Where-Object Name -eq "NewApp-Out")) # so that the snapshot is comparable
$r = Disable-KillSwitch $S
$after = Get-MockSnapshot
Check "everything restored exactly" (($after -join "`n") -eq ($orig -join "`n")) $true
if (($after -join "`n") -ne ($orig -join "`n")) { Compare-Object $orig $after | Format-Table | Out-String | Write-Host }
Check "Test-KsActive false" (Test-KsActive) $false
Check "state files removed" (@(Get-ChildItem $KS_StateDir -File -ErrorAction SilentlyContinue | Where-Object Name -in "profiles.txt","restricted.txt","disabled.txt").Count) 0
Check "chrome direct allowed again" (Test-Outbound $chrome $PHY "8.8.8.8" "TCP" 443) "allow"

Write-Host "== uninstall without state files and without settings (lost backup)"
Reset-MockFirewall
Enable-KillSwitch $S | Out-Null
Remove-Item -Recurse -Force $KS_StateDir
Disable-KillSwitch $null | Out-Null
Check "rules restored by address detection" (@($global:FW.Rules | Where-Object { ($_.LocalAddress -join ",") -match "172\.19|fdfe" }).Count) 0
Check "own rules removed" (@($global:FW.Rules | Where-Object { $_.Name -like "VPNKS-*" }).Count) 0
Check "no profile left blocked" (@($global:FW.Profiles | Where-Object { $_.DefaultOutboundAction -eq "Block" }).Count) 0
Check "user-pinned still pinned" (($global:FW.Rules | Where-Object Name -eq "User-Pinned").LocalAddress -join ",") "192.168.1.5"

Write-Host "== enable twice in a row keeps the original backup"
Reset-MockFirewall
$orig2 = Get-MockSnapshot
Enable-KillSwitch $S | Out-Null
Enable-KillSwitch $S | Out-Null
Disable-KillSwitch $S | Out-Null
Check "restored exactly after double enable" ((Get-MockSnapshot) -join "`n") ($orig2 -join "`n")

Write-Host "== bridge fw.ps1: enable / status / lock / suspend / resume / disable"
Reset-MockFirewall; Remove-Item -Recurse -Force $KS_StateDir -ErrorAction SilentlyContinue
$orig3 = Get-MockSnapshot
function Invoke-Fw([string]$Action, [string]$ServerIp = "203.0.113.10") {
    $line = & (Join-Path $PsDir "fw.ps1") -Action $Action -Exe $KS_Exe -StateDir $KS_StateDir -LogFile $KS_LogFile -ServerIp $ServerIp | Where-Object { "$_".StartsWith("KSRESULT ") } | Select-Object -Last 1
    return ("$line".Substring(9) | ConvertFrom-Json)
}
$r = Invoke-Fw "status"; Check "status before: active/blocked/intact/lock" "$($r.active) $($r.blocked) $($r.intact) $($r.lock)" "False False False missing"
$r = Invoke-Fw "enable"; Check "enable ok, narrowed 8, 1 open" "$($r.ok) $($r.narrowed) $($r.open -join ',')" "True 8 Locked-Rule"
$r = Invoke-Fw "status"; Check "status after enable" "$($r.active) $($r.blocked) $($r.intact) $($r.lock)" "True True True open"
$r = Invoke-Fw "lock"; $r = Invoke-Fw "status"; Check "locked" $r.lock "locked"
Check "locked: sing-box direct blocked" (Test-Outbound $box $PHY "77.88.8.8" "TCP" 443) "block"
$r = Invoke-Fw "unlock"; $r = Invoke-Fw "status"; Check "unlocked" $r.lock "open"
$r = Invoke-Fw "lock" ""; Check "lock without server ip fails cleanly" "$($r.ok)" "False"
$r = Invoke-Fw "suspend"; Check "suspend ok" $r.ok $true
$r = Invoke-Fw "status"; Check "suspended: active but not blocked" "$($r.active) $($r.blocked)" "True False"
Check "suspended: chrome direct works again" (Test-Outbound $chrome $PHY "8.8.8.8" "TCP" 443) "allow"
Check "suspended: profiles are back to the original values" (($global:FW.Profiles | ForEach-Object DefaultOutboundAction) -join ",") "NotConfigured,NotConfigured,Allow"
$r = Invoke-Fw "enable"; Check "resume ok, nothing new to narrow" "$($r.ok) $($r.narrowed)" "True 0"
Check "resumed: chrome direct blocked" (Test-Outbound $chrome $PHY "8.8.8.8" "TCP" 443) "block"
$r = Invoke-Fw "limit"; Check "limit ok" "$($r.ok) $($r.narrowed)" "True 0"
$r = Invoke-Fw "disable"; Check "disable ok" $r.ok $true
Check "after suspend+resume+disable everything is exactly as before" ((Get-MockSnapshot) -join "`n") ($orig3 -join "`n")

Write-Host "== leftovers of an older install: Block must not be recorded as the original state"
Reset-MockFirewall; Remove-Item -Recurse -Force $KS_StateDir -ErrorAction SilentlyContinue
$r = Invoke-Fw "enable"; Remove-Item -Recurse -Force $KS_StateDir     # old install's state is gone, rules and Block remain
$r = Invoke-Fw "enable"; $r = Invoke-Fw "disable"
Check "no profile left blocked" (@($global:FW.Profiles | Where-Object { $_.DefaultOutboundAction -eq "Block" }).Count) 0
Check "no narrowed rules left" (@($global:FW.Rules | Where-Object { ($_.LocalAddress -join ",") -match "172\.19|fdfe" }).Count) 0

Write-Host ""
if ($script:fail -eq 0) { Write-Host "ALL PASSED" -ForegroundColor Green } else { Write-Host "FAILED: $script:fail" -ForegroundColor Red; exit 1 }
