# Busca somente-leitura no Windows Update Agent (nao exige administrador).
$script:Data.updates = Invoke-Section 'WindowsUpdate' {
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'DriverCalango'
    $searcher = $session.CreateUpdateSearcher()
    # 2 = ssWindowsUpdate: ignora o WSUS corporativo (so com opcao explicita).
    if ($script:Params -and $script:Params.direct) { $searcher.ServerSelection = 2 }
    $result = $searcher.Search("IsInstalled=0 and Type='Driver' and IsHidden=0")
    $list = New-Object System.Collections.ArrayList
    foreach ($u in $result.Updates) {
        [void]$list.Add([ordered]@{
            updateId           = ConvertTo-Text $u.Identity.UpdateID
            revision           = [int]$u.Identity.RevisionNumber
            title              = ConvertTo-Text $u.Title
            description        = ConvertTo-Text $u.Description
            driverClass        = ConvertTo-Text $u.DriverClass
            driverHardwareId   = ConvertTo-Text $u.DriverHardwareID
            driverManufacturer = ConvertTo-Text $u.DriverManufacturer
            driverModel        = ConvertTo-Text $u.DriverModel
            driverProvider     = ConvertTo-Text $u.DriverProvider
            driverDate         = ConvertTo-IsoDate $u.DriverVerDate
            maxDownloadSize    = [int64]$u.MaxDownloadSize
            rebootBehavior     = [int]$u.InstallationBehavior.RebootBehavior
        })
    }
    ,$list.ToArray()
}
