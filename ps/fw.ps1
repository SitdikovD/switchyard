<#
  fw.ps1 - мост между службой Switchyard и брандмауэром Windows.
  Служба запускает его с действием и получает одну строку ответа: KSRESULT {json}
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet("enable", "disable", "suspend", "lock", "unlock", "limit", "status")][string]$Action,
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][string]$StateDir,
    [Parameter(Mandatory = $true)][string]$LogFile,
    [string]$ServerIp = "",
    [string]$TunV4 = "172.19.0.1",
    [string]$TunV6 = "fdfe:dcba:9876::1"
)
$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }

$KS_Exe = $Exe
$KS_StateDir = $StateDir
$KS_LogFile = $LogFile
. (Join-Path $PSScriptRoot "firewall.ps1")

# JSON только из ASCII: не зависит от кодировки консоли
function ConvertTo-FwJson($Value) {
    if ($null -eq $Value) { return "null" }
    if ($Value -is [bool]) { if ($Value) { return "true" } else { return "false" } }
    if ($Value -is [int] -or $Value -is [long]) { return "$Value" }
    if ($Value -is [string]) {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('"')
        foreach ($ch in $Value.ToCharArray()) {
            $code = [int]$ch
            if ($ch -eq '"') { [void]$sb.Append('\"') }
            elseif ($ch -eq '\') { [void]$sb.Append('\\') }
            elseif ($code -lt 32 -or $code -gt 126) { [void]$sb.Append(('\u{0:x4}' -f $code)) }
            else { [void]$sb.Append($ch) }
        }
        [void]$sb.Append('"')
        return $sb.ToString()
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($k in @($Value.Keys)) { $parts.Add((ConvertTo-FwJson ([string]$k)) + ":" + (ConvertTo-FwJson $Value[$k])) }
        return "{" + ($parts -join ",") + "}"
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($v in $Value) { $parts.Add((ConvertTo-FwJson $v)) }
        return "[" + ($parts -join ",") + "]"
    }
    return (ConvertTo-FwJson ([string]$Value))
}

$settings = New-Object psobject -Property @{ serverIp = $ServerIp; tunV4 = $TunV4; tunV6 = $TunV6 }
$result = [ordered]@{ ok = $true }
try {
    if (-not (Test-Path -LiteralPath $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
    switch ($Action) {
        "enable" {
            $result["narrowed"] = [int](Enable-KillSwitch $settings)
            $result["open"] = [string[]]@(Get-KsOpenForeignRules | ForEach-Object { [string]$_.DisplayName })
        }
        "disable" { $result["restored"] = [int](Disable-KillSwitch $settings) }
        "suspend" { Suspend-KillSwitch }
        "lock" {
            if (-not $ServerIp) { throw "ServerIp is required for lock" }
            Set-KsLock $true $settings
        }
        "unlock" { Set-KsLock $false $settings }
        "limit" { $result["narrowed"] = [int](Limit-KsForeignRules $settings) }
        "status" {
            $result["active"] = [bool](Test-KsActive)
            $result["blocked"] = [bool](Test-KsBlocked)
            $result["intact"] = [bool](Test-KillSwitchIntact)
            $result["lock"] = [string](Get-KsLockState)
        }
    }
} catch {
    $result = [ordered]@{ ok = $false; error = [string]$_.Exception.Message }
}
Write-Output ("KSRESULT " + (ConvertTo-FwJson $result))
if (-not $result["ok"]) { exit 1 }
exit 0
