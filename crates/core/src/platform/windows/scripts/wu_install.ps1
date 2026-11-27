# Executado so pelo worker elevado. O WUA verifica a assinatura do pacote.
$script:Data.install = Invoke-Section 'WindowsUpdateInstall' {
    $id = ([guid]::Parse([string]$script:Params.updateId)).ToString()
    $revision = [int]$script:Params.revision
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'DriverCalango'
    $searcher = $session.CreateUpdateSearcher()
    if ($script:Params.direct) { $searcher.ServerSelection = 2 }
    $found = $searcher.Search("UpdateID='$id' and RevisionNumber=$revision")
    if ($found.Updates.Count -ne 1) { throw "a atualizacao $id (revisao $revision) nao esta mais disponivel" }
    $update = $found.Updates.Item(0)
    if (-not $update.EulaAccepted) { $update.AcceptEula() }
    $updates = New-Object -ComObject Microsoft.Update.UpdateColl
    [void]$updates.Add($update)
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $updates
    $download = $downloader.Download()
    if ($download.ResultCode -ne 2) { throw "download falhou (ResultCode $($download.ResultCode))" }
    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $updates
    $result = $installer.Install()
    [ordered]@{
        resultCode     = [int]$result.ResultCode
        rebootRequired = [bool]$result.RebootRequired
        hresult        = [int]$result.HResult
    }
}
