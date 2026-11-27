# ",@(...)": impede o PowerShell de "desembrulhar" uma lista de 1 item ao retornar.
$script:Data.devices = Invoke-Section 'Win32_PnPEntity' {
    ,@(Get-CimInstance -ClassName Win32_PnPEntity | ForEach-Object {
        [ordered]@{
            id            = ConvertTo-Text $_.PNPDeviceID
            name          = ConvertTo-Text $_.Name
            pnpClass      = ConvertTo-Text $_.PNPClass
            classGuid     = ConvertTo-Text $_.ClassGuid
            manufacturer  = ConvertTo-Text $_.Manufacturer
            service       = ConvertTo-Text $_.Service
            hardwareIds   = @($_.HardwareID | Where-Object { $_ })
            compatibleIds = @($_.CompatibleID | Where-Object { $_ })
            errorCode     = $_.ConfigManagerErrorCode
            present       = $_.Present
        }
    })
}
$script:Data.drivers = Invoke-Section 'Win32_PnPSignedDriver' {
    ,@(Get-CimInstance -ClassName Win32_PnPSignedDriver | Where-Object { $_.DeviceID } | ForEach-Object {
        [ordered]@{
            deviceId = ConvertTo-Text $_.DeviceID
            version  = ConvertTo-Text $_.DriverVersion
            date     = ConvertTo-IsoDate $_.DriverDate
            provider = ConvertTo-Text $_.DriverProviderName
            infName  = ConvertTo-Text $_.InfName
            isSigned = $_.IsSigned
            signer   = ConvertTo-Text $_.Signer
        }
    })
}
