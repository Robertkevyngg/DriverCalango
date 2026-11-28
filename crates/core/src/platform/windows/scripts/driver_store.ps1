# Lista pacotes oemNN.inf publicados no Driver Store, sem depender de texto localizado do pnputil.
# Distingue drivers ativos, extensoes DCH ativas e perifericos USB desconectados no momento.
$script:Data.packages = Invoke-Section 'DriverStore' {
    $inUseSet = @{}
    $dchSet = @{}
    $disconnectedSet = @{}

    foreach ($drv in @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction SilentlyContinue)) {
        if ($drv.InfName) {
            $inUseSet[$drv.InfName.ToLowerInvariant()] = $true
        }
    }

    # Inspeciona dispositivos PnP (presentes e desconectados) para capturar extensoes DCH
    # (DEVPKEY_Device_DriverExtendedInfs) e drivers de perifericos USB desconectados.
    if (Get-Command Get-PnpDevice -ErrorAction SilentlyContinue) {
        $allPnp = @(Get-PnpDevice -ErrorAction SilentlyContinue)
        foreach ($dev in $allPnp) {
            $id = $dev.InstanceId
            if (-not $id) { continue }
            $present = [bool]$dev.Present
            $infProp = Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue
            if ($infProp -and $infProp.Data) {
                $inf = ([string]$infProp.Data).ToLowerInvariant()
                if ($present) { $inUseSet[$inf] = $true }
                elseif (-not $inUseSet.ContainsKey($inf)) { $disconnectedSet[$inf] = $true }
            }
            $extProp = Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_DriverExtendedInfs' -ErrorAction SilentlyContinue
            if ($extProp -and $extProp.Data) {
                foreach ($rawExt in @($extProp.Data)) {
                    $ext = ([string]$rawExt).Split(':')[0].Trim().ToLowerInvariant()
                    if ($ext -match '^oem\d+\.inf$') {
                        if ($present) {
                            $inUseSet[$ext] = $true
                            $dchSet[$ext] = $true
                        } elseif (-not $inUseSet.ContainsKey($ext)) {
                            $disconnectedSet[$ext] = $true
                        }
                    }
                }
            }
        }
    }

    $repoRoot = Join-Path $env:SystemRoot 'System32\DriverStore\FileRepository'
    $items = Get-ChildItem -Path 'HKLM:\SYSTEM\DriverDatabase\DriverInfFiles\oem*.inf' -ErrorAction SilentlyContinue
    ,@($items | ForEach-Object {
        $oem = $_.PSChildName.ToLowerInvariant()
        $props = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue
        $active = if ($props) { ConvertTo-Text $props.Active } else { $null }
        $orig = $null
        $size = [int64]0
        if ($active) {
            $idx = $active.ToLowerInvariant().IndexOf('.inf_')
            if ($idx -gt 0) { $orig = $active.Substring(0, $idx + 4) }
            $pkgDir = Join-Path $repoRoot $active
            if (Test-Path -LiteralPath $pkgDir) {
                $sum = (Get-ChildItem -LiteralPath $pkgDir -File -Recurse -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
                if ($null -ne $sum) { $size = [int64]$sum }
            }
        }
        $isInUse = [bool]$inUseSet.ContainsKey($oem)
        [ordered]@{
            publishedName = $oem
            originalName  = $orig
            sizeBytes     = $size
            inUse         = $isInUse
            dchExtension  = [bool]$dchSet.ContainsKey($oem)
            disconnected  = [bool]((-not $isInUse) -and $disconnectedSet.ContainsKey($oem))
        }
    })
}
