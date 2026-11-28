# DriverCalango - preludio comum. Saida: UM objeto JSON (envelope) em UTF-8 no stdout.
# Parametros chegam em JSON pela variavel DRIVERCALANGO_PARAMS: nunca interpolados no script.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$script:Errors = New-Object System.Collections.ArrayList
$script:Data = [ordered]@{}
$script:Params = $null
if ($env:DRIVERCALANGO_PARAMS) { $script:Params = $env:DRIVERCALANGO_PARAMS | ConvertFrom-Json }
$script:Invariant = [System.Globalization.CultureInfo]::InvariantCulture

# Falha de uma secao vira entrada em "errors"; as demais secoes continuam.
function Invoke-Section([string]$Origin, [scriptblock]$Body) {
    try { & $Body }
    catch {
        [void]$script:Errors.Add([ordered]@{ origin = $Origin; message = $_.Exception.Message })
        $null
    }
}

# Data de driver em cultura invariante sem converter para UTC (Win32_PnPSignedDriver.DriverDate
# ja chega em meia-noite local; chamar ToUniversalTime desloca -1 dia em fusos UTC+).
function ConvertTo-IsoDate($Value) {
    if ($null -eq $Value) { return $null }
    return ([datetime]$Value).ToString('yyyy-MM-dd', $script:Invariant)
}

function ConvertTo-Text($Value) {
    if ($null -eq $Value) { return $null }
    $text = [string]$Value
    if ($text.Length -eq 0) { return $null }
    return $text
}
