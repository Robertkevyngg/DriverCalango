# Inicia o worker do DriverCalango e espera ele terminar. Com "elevate", pelo UAC
# (Start-Process -Verb RunAs): recusa no prompt = erro Win32 1223 (ERROR_CANCELLED).
$script:Data.elevation = Invoke-Section 'Start-Process' {
    $options = @{
        FilePath     = [string]$script:Params.exe
        ArgumentList = [string]$script:Params.arguments
        WindowStyle  = 'Hidden'
        PassThru     = $true
        Wait         = $true
    }
    if ($script:Params.elevate) { $options.Verb = 'RunAs' }
    try {
        $process = Start-Process @options
        [ordered]@{ started = $true; cancelled = $false; exitCode = $process.ExitCode }
    } catch {
        $inner = $_.Exception.InnerException
        if ($inner -is [System.ComponentModel.Win32Exception] -and $inner.NativeErrorCode -eq 1223) {
            [ordered]@{ started = $false; cancelled = $true; exitCode = $null }
        } else { throw }
    }
}
