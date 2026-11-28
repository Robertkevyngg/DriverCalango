# Assinatura Authenticode de um arquivo, ou do catalogo (.cat) declarado num .inf,
# conferindo tambem via Test-FileCatalog que os arquivos do pacote batem com o catalogo.
$script:Data.signature = Invoke-Section 'Get-AuthenticodeSignature' {
    $path = [string]$script:Params.path
    $pkgDir = [string]$script:Params.packageDir
    if ($script:Params.inf) {
        $inf = [string]$script:Params.inf
        $folder = [System.IO.Path]::GetFullPath((Split-Path -Parent $inf)).TrimEnd('\')
        $inVer = $false; $cat = $null
        foreach ($raw in (Get-Content -LiteralPath $inf)) {
            $t = $raw.Trim()
            if ($t -match '^\[([^\]]+)\]') { $inVer = ($Matches[1] -ieq 'Version'); continue }
            if ($inVer -and $t -match '^CatalogFile(\.[A-Za-z0-9._]+)?\s*=\s*([^;]+)') {
                $val = $Matches[2].Trim().Trim('"')
                if ($Matches[1] -ieq '.NTamd64' -or -not $cat) { $cat = $val }
                if ($Matches[1] -ieq '.NTamd64') { break }
            }
        }
        if (-not $cat) { throw 'o .inf nao declara CatalogFile em [Version]' }
        $path = [System.IO.Path]::GetFullPath((Join-Path $folder $cat))
        # O catalogo precisa estar dentro da pasta do pacote (sem ..\ para fora).
        if (-not $path.StartsWith($folder + '\', [System.StringComparison]::OrdinalIgnoreCase)) { throw 'CatalogFile aponta para fora do pacote' }
        if (-not $pkgDir) { $pkgDir = $folder }
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    if ($sig.Status -eq 'Valid' -and $pkgDir) {
        if (-not (Get-Command Test-FileCatalog -ErrorAction SilentlyContinue)) {
            throw 'Test-FileCatalog indisponivel para validar os arquivos do pacote contra o catalogo'
        }
        $catResult = Test-FileCatalog -CatalogFilePath $path -Path $pkgDir -Detailed
        if ($catResult.Status -ne 'Valid') {
            throw ('os arquivos do pacote nao conferem com o catalogo assinado: ' + $catResult.Status)
        }
    }
    $cert = $sig.SignerCertificate
    [ordered]@{
        path       = $path
        status     = $sig.Status.ToString()
        message    = ConvertTo-Text $sig.StatusMessage
        signer     = $(if ($cert) { ConvertTo-Text $cert.Subject } else { $null })
        thumbprint = $(if ($cert) { ConvertTo-Text $cert.Thumbprint } else { $null })
        issuer     = $(if ($cert) { ConvertTo-Text $cert.Issuer } else { $null })
    }
}
