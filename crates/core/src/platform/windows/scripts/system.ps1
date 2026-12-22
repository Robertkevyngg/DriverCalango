$script:Data.system = Invoke-Section 'Win32_OperatingSystem' {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $principal = New-Object System.Security.Principal.WindowsPrincipal ([System.Security.Principal.WindowsIdentity]::GetCurrent())
    [ordered]@{
        caption   = ConvertTo-Text $os.Caption
        version   = ConvertTo-Text $os.Version
        build     = ConvertTo-Text $os.BuildNumber
        # PROCESSOR_ARCHITECTURE nao e localizado (OSArchitecture e: "64 bits").
        arch      = ConvertTo-Text $env:PROCESSOR_ARCHITECTURE
        lastBoot  = $os.LastBootUpTime.ToUniversalTime().ToString('o', $script:Invariant)
        elevated  = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        psVersion = $PSVersionTable.PSVersion.ToString()
    }
}
$script:Data.machineGuid = Invoke-Section 'MachineGuid' {
    ConvertTo-Text (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
}
$script:Data.systemRestore = Invoke-Section 'SystemRestore' {
    $policy = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore' -ErrorAction SilentlyContinue
    if ($policy -and $policy.DisableSR -eq 1) { $false }
    else {
        # No Windows 10/11, volumes com Protecao do Sistema ativa ficam listados em SPP\Clients.
        $spp = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SPP\Clients' -ErrorAction SilentlyContinue
        $clients = if ($spp) { $spp.'{09F7EDC5-294E-4180-AFEF-FBBC99A0F131}' } else { $null }
        if ($null -ne $clients) {
            [bool](@($clients | Where-Object { $_ -and ([string]$_).Trim().Length -gt 0 }).Count -gt 0)
        } else {
            $sr = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -ErrorAction SilentlyContinue
            if ($null -eq $sr -or $null -eq $sr.RPSessionInterval) { $null } else { [bool]($sr.RPSessionInterval -ne 0) }
        }
    }
}
$script:Data.windowsUpdateManaged = Invoke-Section 'WindowsUpdatePolicy' {
    $au = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
    [bool]($au -and $au.UseWUServer -eq 1)
}
$script:Data.hardwareVendor = Invoke-Section 'Win32_ComputerSystem' {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    if ($cs) { ConvertTo-Text $cs.Manufacturer } else { $null }
}
$script:Data.power = Invoke-Section 'Win32_Battery' {
    $bats = @(Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue)
    if ($bats.Count -eq 0) { return $null }
    $anyDischarging = $false
    $acOrCharging = $false
    $anyFull = $false
    $pctSum = 0
    $pctCount = 0
    foreach ($b in $bats) {
        # BatteryStatus: 1/4/5/11 = descarregando; 2 = AC; 3 = 100% cheia; 6/7/8/9 = carregando.
        if ($b.BatteryStatus -in 1, 4, 5, 11) { $anyDischarging = $true }
        if ($b.BatteryStatus -in 2, 6, 7, 8, 9) { $acOrCharging = $true }
        if ($b.BatteryStatus -eq 3) { $anyFull = $true }
        if ($null -ne $b.EstimatedChargeRemaining) {
            $v = [int]$b.EstimatedChargeRemaining
            if ($v -ge 0 -and $v -le 100) {
                $pctSum += $v
                $pctCount += 1
            }
        }
    }
    $onAc = $acOrCharging -or ($anyFull -and (-not $anyDischarging))
    $pct = if ($pctCount -gt 0) { [int][Math]::Round($pctSum / $pctCount) } else { $null }
    [ordered]@{
        onAc           = $onAc
        batteryPercent = $pct
    }
}
$script:Data.rebootRequired = Invoke-Section 'RebootPending' {
    $cbs     = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    $cbsProg = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress'
    $cbsPkg  = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending'
    $wu      = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    [bool]($cbs -or $cbsProg -or $cbsPkg -or $wu)
}
$script:Data.freeDiskBytes = Invoke-Section 'FreeDiskSpace' {
    $drive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $drive.Replace("'", "")) -ErrorAction SilentlyContinue
    if ($disk -and $null -ne $disk.FreeSpace) { [uint64]$disk.FreeSpace } else { $null }
}
$script:Data.bitlockerProtected = Invoke-Section 'BitLocker' {
    $drive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    $vol = Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='{0}'" -f $drive.Replace("'", "")) -ErrorAction SilentlyContinue
    if ($vol -and $null -ne $vol.ProtectionStatus) { [bool]($vol.ProtectionStatus -eq 1) } else { $null }
}
