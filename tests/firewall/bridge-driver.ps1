param([string]$Action)
# Prints the raw output of fw.ps1 run over the firewall imitation. State is kept between runs in a file.
. (Join-Path $PSScriptRoot "fwmock.ps1")
$tmp = [IO.Path]::GetTempPath()
$stateFile = Join-Path $tmp "switchyard-bridge-world.clixml"
$stateDir = Join-Path $tmp "switchyard-bridge-state"
if ($Action -eq "reset") { Remove-Item $stateFile -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force $stateDir -ErrorAction SilentlyContinue; "reset"; return }
if (Test-Path $stateFile) {
    $saved = Import-Clixml $stateFile
    $global:FW.Rules = New-Object System.Collections.ArrayList
    foreach ($r in $saved.Rules) { [void]$global:FW.Rules.Add([pscustomobject]@{ Name = $r.Name; InstanceID = $r.InstanceID; DisplayName = $r.DisplayName; Group = $r.Group; Direction = $r.Direction; Action = $r.Action; Enabled = $r.Enabled; LocalAddress = [string[]]@($r.LocalAddress); RemoteAddress = [string[]]@($r.RemoteAddress); Program = $r.Program; Protocol = $r.Protocol; RemotePort = [string[]]@($r.RemotePort); LocalPort = [string[]]@($r.LocalPort); Frozen = $r.Frozen }) }
    $global:FW.Profiles = @($saved.Profiles | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = $_.Enabled; DefaultOutboundAction = $_.DefaultOutboundAction } })
} else { Reset-MockFirewall }
$ip = "203.0.113.10"; $act = $Action
if ($Action -eq "lock-noip") { $act = "lock"; $ip = "" }
& (Join-Path $PSScriptRoot "../../ps/fw.ps1") -Action $act -Exe "C:\Program Files\Switchyard\sing-box.exe" -StateDir $stateDir -LogFile (Join-Path $stateDir "firewall.log") -ServerIp $ip
@{ Rules = @($global:FW.Rules); Profiles = $global:FW.Profiles } | Export-Clixml $stateFile -Depth 4
