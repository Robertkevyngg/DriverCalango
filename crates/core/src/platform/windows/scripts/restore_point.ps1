# Executado so pelo worker elevado. O Windows cria no maximo 1 ponto a cada 24 h e, nesse
# caso, so emite um AVISO: o numero de sequencia antes/depois diz se foi criado.
$script:Data.restorePoint = Invoke-Section 'Checkpoint-Computer' {
    $label = [string]$script:Params.label
    $before = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Sort-Object SequenceNumber | Select-Object -Last 1)
    $warnings = $null
    Checkpoint-Computer -Description $label -RestorePointType 'DEVICE_DRIVER_INSTALL' -WarningVariable warnings -WarningAction SilentlyContinue
    $after = @(Get-ComputerRestorePoint | Sort-Object SequenceNumber | Select-Object -Last 1)
    $beforeSeq = 0; if ($before.Count -gt 0) { $beforeSeq = [int]$before[0].SequenceNumber }
    $afterSeq = 0; if ($after.Count -gt 0) { $afterSeq = [int]$after[0].SequenceNumber }
    [ordered]@{
        created        = ($afterSeq -gt $beforeSeq)
        sequenceNumber = $afterSeq
        warning        = ConvertTo-Text (@($warnings) -join ' ')
    }
}
