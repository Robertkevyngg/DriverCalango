# [Console]::Out.Write evita a formatacao do host (quebra de linha em 80/120 colunas).
$envelope = [ordered]@{
    schema = 1
    ok     = ($script:Errors.Count -eq 0)
    data   = $script:Data
    errors = @($script:Errors)
}
[Console]::Out.Write((ConvertTo-Json -InputObject $envelope -Depth 8 -Compress))
