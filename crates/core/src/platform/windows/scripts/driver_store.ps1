# Lista pacotes oemNN.inf publicados no Driver Store, sem depender de texto localizado do pnputil.
$script:Data.packages = Invoke-Section 'DriverStore' {
    $inUseSet = @{}
    foreach ($drv in @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction SilentlyContinue)) {
        if ($drv.InfName) {
            $inUseSet[$drv.InfName.ToLowerInvariant()] = $true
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
        [ordered]@{
            publishedName = $oem
            originalName  = $orig
            sizeBytes     = $size
            inUse         = [bool]$inUseSet.ContainsKey($oem)
        }
    })
}
