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
        $sr = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -ErrorAction SilentlyContinue
        if ($null -eq $sr -or $null -eq $sr.RPSessionInterval) { $null } else { [bool]($sr.RPSessionInterval -ne 0) }
    }
}
$script:Data.windowsUpdateManaged = Invoke-Section 'WindowsUpdatePolicy' {
    $au = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
    [bool]($au -and $au.UseWUServer -eq 1)
}
