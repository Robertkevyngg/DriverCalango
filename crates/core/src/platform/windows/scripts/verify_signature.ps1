# Assinatura Authenticode de um arquivo, ou do catalogo (.cat) declarado num .inf,
# conferindo tambem via Test-FileCatalog que os arquivos cobertos pelo catalogo (incluindo o .inf
# alvo, mesmo em pacotes multi-INF) batem exatamente com os hashes assinados.
$script:Data.signature = Invoke-Section 'Get-AuthenticodeSignature' {
    $path = [string]$script:Params.path
    $pkgDir = [string]$script:Params.packageDir
    $infName = [string]$script:Params.infName
    if ($script:Params.inf) {
        $inf = [string]$script:Params.inf
        if (-not $infName) { $infName = Split-Path -Leaf $inf }
        $folder = [System.IO.Path]::GetFullPath((Split-Path -Parent $inf)).TrimEnd('\')
        $archTag = switch ($env:PROCESSOR_ARCHITECTURE) {
            'ARM64' { '.ntarm64' }
            'x86'   { '.ntx86' }
            default { '.ntamd64' }
        }
        $inVer = $false; $cat = $null; $bestScore = -1
        foreach ($raw in (Get-Content -LiteralPath $inf)) {
            $t = $raw.Trim()
            if ($t -match '^\[([^\]]+)\]') { $inVer = ($Matches[1] -ieq 'Version'); continue }
            if ($inVer -and $t -match '^CatalogFile(\.[A-Za-z0-9._]+)?\s*=\s*([^;]+)') {
                $dec = if ($Matches[1]) { $Matches[1].ToLowerInvariant() } else { '' }
                $val = $Matches[2].Trim().Trim('"')
                $score = if ($dec -eq $archTag) { 3 }
                         elseif ($dec.StartsWith($archTag + '.')) { 2 }
                         elseif ($dec -eq '.nt') { 1 }
                         elseif ($dec -eq '') { 0 }
                         else { -1 }
                if ($score -gt $bestScore) {
                    $bestScore = $score
                    $cat = $val
                }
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
            # Pacotes multi-INF oficiais (Intel/NVIDIA/Realtek/Microsoft Update Catalog) falham no
            # Status global porque ha outros .inf/.cat na mesma pasta. Verificamos entao que TODOS os
            # arquivos assinados no catalogo existem na pasta com hash identico e que o .inf alvo esta entre eles.
            $catItems = $catResult.CatalogItems
            $pathItems = $catResult.PathItems
            $verified = ($null -ne $catItems -and $catItems.Count -gt 0 -and $null -ne $pathItems)
            if ($verified) {
                $pathLookup = @{}
                foreach ($k in $pathItems.Keys) {
                    $pathLookup[([string]$k).Replace('/', '\').ToLowerInvariant()] = [string]$pathItems[$k]
                }
                $infCovered = [string]::IsNullOrEmpty($infName)
                $targetLeaf = if ($infName) { $infName.ToLowerInvariant() } else { '' }
                foreach ($k in $catItems.Keys) {
                    $norm = ([string]$k).Replace('/', '\').ToLowerInvariant()
                    $expectedHash = [string]$catItems[$k]
                    if (-not $pathLookup.ContainsKey($norm) -or ($pathLookup[$norm] -ine $expectedHash)) {
                        $verified = $false
                        break
                    }
                    if ($targetLeaf -and ($norm -eq $targetLeaf)) {
                        $infCovered = $true
                    }
                }
                if (-not $infCovered) { $verified = $false }
            }
            if (-not $verified) {
                throw ('os arquivos do pacote nao conferem com o catalogo assinado: ' + $catResult.Status)
            }
        }
    }
    $cert = $sig.SignerCertificate
    $rootSubject = $null
    $chainError = $null
    if ($cert) {
        try {
            $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
            # Drivers WHQL antigos permanecem validos indefinidamente via countersignature
            # timestamp (ja conferida por WinVerifyTrust em $sig.Status -eq 'Valid').
            if ($sig.Status -eq 'Valid' -and $null -ne $sig.TimeStamperCertificate) {
                $chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::IgnoreNotTimeValid
            }
            if ($chain.Build($cert) -and $chain.ChainElements.Count -gt 0) {
                $rootSubject = ConvertTo-Text $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Subject
            } else {
                $chainError = 'cadeia X.509 nao validada pelo sistema'
            }
        } catch {
            $chainError = ConvertTo-Text $_.Exception.Message
        }
    }
    [ordered]@{
        path        = $path
        status      = $sig.Status.ToString()
        message     = $(if ($chainError) { $chainError } else { ConvertTo-Text $sig.StatusMessage })
        signer      = $(if ($cert) { ConvertTo-Text $cert.Subject } else { $null })
        thumbprint  = $(if ($cert) { ConvertTo-Text $cert.Thumbprint } else { $null })
        issuer      = $(if ($cert) { ConvertTo-Text $cert.Issuer } else { $null })
        rootSubject = $rootSubject
    }
}
