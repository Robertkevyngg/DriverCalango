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

    # Inspeciona dispositivos PnP (presentes e desconectados) em lote via pipeline (evita
    # centenas de chamadas WMI individuais dentro de foreach que estouravam o timeout de 60 s).
    if (Get-Command Get-PnpDevice -ErrorAction SilentlyContinue) {
        $allPnp = @(Get-PnpDevice -ErrorAction SilentlyContinue)
        $presentMap = @{}
        $ids = New-Object System.Collections.Generic.List[string]
        foreach ($dev in $allPnp) {
            if ($dev.InstanceId) {
                $presentMap[$dev.InstanceId] = [bool]$dev.Present
                $ids.Add($dev.InstanceId)
            }
        }
        if ($ids.Count -gt 0) {
            $props = @($ids | Get-PnpDeviceProperty -KeyName @('DEVPKEY_Device_DriverInfPath', 'DEVPKEY_Device_DriverExtendedInfs') -ErrorAction SilentlyContinue)
            foreach ($prop in $props) {
                if (-not $prop -or -not $prop.Data -or -not $prop.InstanceId) { continue }
                $present = [bool]$presentMap[$prop.InstanceId]
                if ($prop.KeyName -eq 'DEVPKEY_Device_DriverInfPath') {
                    $inf = ([string]$prop.Data).ToLowerInvariant()
                    if ($present) { $inUseSet[$inf] = $true }
                    elseif (-not $inUseSet.ContainsKey($inf)) { $disconnectedSet[$inf] = $true }
                } elseif ($prop.KeyName -eq 'DEVPKEY_Device_DriverExtendedInfs') {
                    foreach ($rawExt in @($prop.Data)) {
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
