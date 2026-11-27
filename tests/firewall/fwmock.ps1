# In-memory imitation of the Windows Firewall cmdlets used by ps/firewall.ps1: the logic can be tested with pwsh on any system.
$global:FW = @{ Rules = New-Object System.Collections.ArrayList; Profiles = @(); Calls = 0 }

function New-MockRule {
    param([string]$Name, [string]$DisplayName = $Name, [string]$Group = "", [string]$Direction = "Outbound", [string]$Action = "Allow",
          [string]$Enabled = "True", [string[]]$Local = @("Any"), [string[]]$Remote = @("Any"), [string]$Program = "Any",
          [string]$Protocol = "Any", [string[]]$RemotePort = @("Any"), [string[]]$LocalPort = @("Any"), [bool]$Frozen = $false)
    $r = [pscustomobject]@{ Name = $Name; InstanceID = $Name; DisplayName = $DisplayName; Group = $Group; Direction = $Direction; Action = $Action
        Enabled = $Enabled; LocalAddress = $Local; RemoteAddress = $Remote; Program = $Program; Protocol = $Protocol
        RemotePort = $RemotePort; LocalPort = $LocalPort; Frozen = $Frozen }
    [void]$global:FW.Rules.Add($r)
}

function Reset-MockFirewall {
    $global:FW.Rules = New-Object System.Collections.ArrayList
    $global:FW.Profiles = @(
        [pscustomobject]@{ Name = "Domain";  Enabled = "True"; DefaultOutboundAction = "NotConfigured" },
        [pscustomobject]@{ Name = "Private"; Enabled = "True"; DefaultOutboundAction = "NotConfigured" },
        [pscustomobject]@{ Name = "Public";  Enabled = "True"; DefaultOutboundAction = "Allow" }
    )
    New-MockRule -Name "CoreNet-DNS-Out-UDP" -Program "C:\Windows\System32\svchost.exe" -Protocol "UDP" -RemotePort "53"
    New-MockRule -Name "CoreNet-DHCP-Out" -Protocol "UDP" -RemotePort "67" -LocalPort "68"
    New-MockRule -Name "CoreNet-ICMP6-NDS-Out" -Protocol "ICMPv6"
    New-MockRule -Name "CoreNet-ICMP4-Out" -Protocol "ICMPv4"
    New-MockRule -Name "{CHROME-GUID}" -DisplayName "Google Chrome" -Program "C:\Program Files\Google\Chrome\chrome.exe"
    New-MockRule -Name "Steam-Out" -Program "C:\Steam\steam.exe"
    New-MockRule -Name "Disabled-Allow" -Enabled "False" -Program "C:\x\disabled.exe"
    New-MockRule -Name "User-Pinned" -Program "C:\x\pinned.exe" -Local @("192.168.1.5")
    New-MockRule -Name "Some-Inbound" -Direction "Inbound" -Program "C:\x\server.exe"
    New-MockRule -Name "Some-Block" -Action "Block" -Program "C:\x\blocked.exe"
    New-MockRule -Name "Frozen-Rule" -Program "C:\x\frozen.exe" -Frozen $true
    New-MockRule -Name "Locked-Rule" -Program "C:\x\locked.exe"
    New-MockRule -Name "LocalSubnet-Out" -Program "C:\x\lanapp.exe" -Remote @("LocalSubnet")
}

function Get-NetFirewallRule {
    [CmdletBinding()] param([string]$PolicyStore, [string[]]$Name)
    $global:FW.Calls++
    if ($PolicyStore -and $PolicyStore -ne "PersistentStore") { throw "mock: unexpected store $PolicyStore" }
    if ($Name) {
        $hit = @($global:FW.Rules | Where-Object { $Name -contains $_.Name })
        if ($hit.Count -eq 0) { Write-Error "No MSFT_NetFirewallRule objects found with property 'InstanceID' equal to '$Name'"; return }
        return $hit
    }
    return @($global:FW.Rules)
}

function Get-NetFirewallAddressFilter {
    [CmdletBinding()] param([string]$PolicyStore, [switch]$All, [Parameter(ValueFromPipeline = $true)]$InputObject)
    begin { if ($All) { foreach ($r in @($global:FW.Rules)) { [pscustomobject]@{ InstanceID = $r.Name; LocalAddress = $r.LocalAddress; RemoteAddress = $r.RemoteAddress } } } }
    process { if ($InputObject) { [pscustomobject]@{ InstanceID = $InputObject.Name; LocalAddress = $InputObject.LocalAddress; RemoteAddress = $InputObject.RemoteAddress } } }
}

function Test-MockFamilyOk($Rule, [string[]]$Addresses) {
    foreach ($a in $Addresses) {
        if ($a -eq "Any") { continue }
        $v6 = $a.Contains(":")
        if ($Rule.Protocol -eq "ICMPv4" -and $v6) { return $false }
        if ($Rule.Protocol -eq "ICMPv6" -and -not $v6) { return $false }
        if ($Rule.Protocol -eq "2" -and $v6) { return $false }
    }
    return $true
}

function Set-NetFirewallRule {
    [CmdletBinding()] param([Parameter(ValueFromPipeline = $true)]$InputObject, [string[]]$LocalAddress, [string[]]$RemoteAddress, [string]$Enabled)
    process {
        if (-not $InputObject) { Write-Error "mock: no input"; return }
        if ($InputObject.Name -eq "Locked-Rule") { Write-Error "mock: rule cannot be modified at all"; return }
        $target = $global:FW.Rules | Where-Object { $_.Name -eq $InputObject.Name } | Select-Object -First 1
        if (-not $target) { Write-Error "mock: rule vanished"; return }
        if ($PSBoundParameters.ContainsKey("Enabled")) { $target.Enabled = $Enabled }
        if ($PSBoundParameters.ContainsKey("LocalAddress")) {
            if ($InputObject.Frozen) { Write-Error "mock: address cannot be modified"; return }
            if (-not (Test-MockFamilyOk $target $LocalAddress)) { Write-Error "mock: address family does not match protocol"; return }
            $target.LocalAddress = $LocalAddress
        }
        if ($PSBoundParameters.ContainsKey("RemoteAddress")) { $target.RemoteAddress = $RemoteAddress }
    }
}

function New-NetFirewallRule {
    [CmdletBinding()] param([string]$Name, [string]$DisplayName, [string]$Group, [string]$Direction, [string]$Action, [string]$Profile,
        [string]$Enabled, [string[]]$LocalAddress, [string[]]$RemoteAddress, [string]$Program, [string]$Protocol,
        [string[]]$LocalPort, [string[]]$RemotePort, [string[]]$IcmpType)
    if ($global:FW.Rules | Where-Object { $_.Name -eq $Name }) { Write-Error "mock: rule $Name already exists"; return }
    $probe = [pscustomobject]@{ Protocol = $Protocol }
    if ($LocalAddress -and -not (Test-MockFamilyOk $probe $LocalAddress)) { Write-Error "mock: bad family"; return }
    if ($RemoteAddress -and -not (Test-MockFamilyOk $probe $RemoteAddress)) { Write-Error "mock: bad family"; return }
    $p = @{ Name = $Name; DisplayName = $DisplayName; Group = $Group; Direction = $Direction; Action = $Action; Enabled = $Enabled }
    if ($LocalAddress) { $p.Local = $LocalAddress }
    if ($RemoteAddress) { $p.Remote = $RemoteAddress }
    if ($Program) { $p.Program = $Program }
    if ($Protocol) { $p.Protocol = $Protocol }
    if ($RemotePort) { $p.RemotePort = $RemotePort }
    if ($LocalPort) { $p.LocalPort = $LocalPort }
    New-MockRule @p
    return $global:FW.Rules[$global:FW.Rules.Count - 1]
}

function Remove-NetFirewallRule {
    [CmdletBinding()] param([Parameter(ValueFromPipeline = $true)]$InputObject)
    process { if ($InputObject) { $t = $global:FW.Rules | Where-Object { $_.Name -eq $InputObject.Name } | Select-Object -First 1; if ($t) { $global:FW.Rules.Remove($t) } } }
}

function Get-NetFirewallProfile { [CmdletBinding()] param([string]$PolicyStore) return @($global:FW.Profiles) }

function Set-NetFirewallProfile {
    [CmdletBinding()] param([switch]$All, [string]$Name, [string]$Enabled, [string]$DefaultOutboundAction)
    foreach ($p in $global:FW.Profiles) {
        if (-not $All -and $p.Name -ne $Name) { continue }
        if ($PSBoundParameters.ContainsKey("Enabled")) { $p.Enabled = $Enabled }
        if ($PSBoundParameters.ContainsKey("DefaultOutboundAction")) { $p.DefaultOutboundAction = $DefaultOutboundAction }
    }
    if ($env:FAKE_DIR) {
        $flag = Join-Path $env:FAKE_DIR "ks_on"
        $allBlock = @($global:FW.Profiles | Where-Object { $_.DefaultOutboundAction -ne "Block" }).Count -eq 0
        if ($allBlock) { Set-Content $flag "1" } elseif (Test-Path $flag) { Remove-Item $flag }
    }
}

function Get-Service { [CmdletBinding()] param([string]$Name) return [pscustomobject]@{ Name = $Name; Status = "Running" } }

# ---- evaluation of an outbound connection the way Windows Firewall does it (IPv4 only)
function ConvertTo-MockUInt([string]$Ip) { $b = [System.Net.IPAddress]::Parse($Ip).GetAddressBytes(); return ([uint64]$b[0] -shl 24) + ([uint64]$b[1] -shl 16) + ([uint64]$b[2] -shl 8) + [uint64]$b[3] }
function Test-MockAddr([string[]]$Spec, [string]$Ip) {
    foreach ($s in $Spec) {
        if ($s -eq "Any") { return $true }
        if ($s -eq "LocalSubnet") { if ($Ip.StartsWith("192.168.1.")) { return $true } else { continue } }
        if ($s.Contains(":")) { continue }
        if ($s.Contains("/")) {
            $parts = $s.Split("/"); $bits = [int]$parts[1]
            $mask = if ($bits -eq 0) { [uint64]0 } else { ([uint64]4294967295 -shl (32 - $bits)) -band [uint64]4294967295 }
            if (((ConvertTo-MockUInt $Ip) -band $mask) -eq ((ConvertTo-MockUInt $parts[0]) -band $mask)) { return $true }
        } elseif ($s -eq $Ip) { return $true }
    }
    return $false
}
function Test-MockPort([string[]]$Spec, [int]$Port) {
    foreach ($s in $Spec) {
        if ($s -eq "Any") { return $true }
        if ($s.Contains("-")) { $p = $s.Split("-"); if ($Port -ge [int]$p[0] -and $Port -le [int]$p[1]) { return $true } }
        elseif ([int]$s -eq $Port) { return $true }
    }
    return $false
}
function Test-Outbound([string]$Program, [string]$Local, [string]$Remote, [string]$Protocol, [int]$RemotePort, [int]$LocalPort = 50000) {
    $match = { param($r)
        $r.Direction -eq "Outbound" -and $r.Enabled -eq "True" -and
        ($r.Program -eq "Any" -or $r.Program -ieq $Program) -and
        ($r.Protocol -eq "Any" -or $r.Protocol -eq $Protocol) -and
        (Test-MockAddr $r.LocalAddress $Local) -and (Test-MockAddr $r.RemoteAddress $Remote) -and
        (Test-MockPort $r.RemotePort $RemotePort) -and (Test-MockPort $r.LocalPort $LocalPort) }
    foreach ($r in $global:FW.Rules) { if ($r.Action -eq "Block" -and (& $match $r)) { return "block" } }
    foreach ($r in $global:FW.Rules) { if ($r.Action -eq "Allow" -and (& $match $r)) { return "allow" } }
    $def = ($global:FW.Profiles | Where-Object { $_.Name -eq "Private" }).DefaultOutboundAction
    if ($def -eq "Block") { return "block" } else { return "allow" }
}
function Get-MockSnapshot {
    ($global:FW.Rules | Sort-Object Name | ForEach-Object { "{0}|{1}|{2}|{3}|{4}" -f $_.Name, $_.Enabled, ($_.LocalAddress -join ","), ($_.RemoteAddress -join ","), $_.Action }) +
    ($global:FW.Profiles | ForEach-Object { "{0}|{1}|{2}" -f $_.Name, $_.Enabled, $_.DefaultOutboundAction })
}
