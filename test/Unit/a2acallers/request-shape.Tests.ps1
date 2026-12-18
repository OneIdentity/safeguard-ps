# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

# A2A callers authenticate with a client certificate and send their requests through Invoke-RestMethod,
# so requests are captured there: method, URI, A2A authorization, decoded JSON body, and certificate mode.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath a2acallers | ForEach-Object { Import-Module $_ }

    $script:CertFile = Join-Path $PSScriptRoot '..\..\TestData\CERTS\UserCert.pfx'
    $script:CertPassword = ConvertTo-SecureString 'a' -AsPlainText -Force
    $script:CertObject = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
        (Resolve-Path $script:CertFile).Path, $script:CertPassword)
    $script:Secret = ConvertTo-SecureString 'N3w-Secret' -AsPlainText -Force

    function ConvertTo-SgPsSortedJson {
        param($Value)
        # Compare JSON values without depending on property order.
        $sort = {
            param($Item)
            if ($null -eq $Item -or $Item -is [string] -or $Item -is [ValueType]) { return ,$Item }
            if ($Item -is [System.Collections.IDictionary] -or $Item -is [pscustomobject]) {
                $shape = [ordered]@{}
                $names = if ($Item -is [System.Collections.IDictionary]) { $Item.Keys } else { $Item.PSObject.Properties.Name }
                foreach ($name in ($names | Sort-Object -CaseSensitive)) { $shape[$name] = & $sort $Item.$name }
                return $shape
            }
            return ,@(foreach ($element in $Item) { & $sort $element })
        }
        ConvertTo-Json -InputObject (& $sort $Value) -Depth 100 -Compress
    }
}

AfterAll {
    $script:CertObject.Dispose()
}

Describe 'A2A caller request shape' {
    BeforeEach {
        $script:SavedSession = Save-SgPsUnitSession
        Set-SgPsUnitSession -Session $null
        Mock Invoke-SafeguardMethod -ModuleName sg-utilities { throw "Unexpected Core request: $Method $RelativeUrl" }
        $script:Requests = @()
        Mock Invoke-RestMethod -ModuleName a2acallers {
            $script:Requests += [pscustomobject]@{
                Method = $Method
                Uri = $Uri
                Authorization = $Headers['Authorization']
                Body = if ($null -ne $Body) { [System.Text.Encoding]::UTF8.GetString($Body) } else { $null }
                Thumbprint = $CertificateThumbprint
                CertificateThumbprint = if ($Certificate) { $Certificate.Thumbprint } else { $null }
            }
        }
    }

    AfterEach {
        Restore-SgPsUnitSession $script:SavedSession
    }

    It '<Case>' -ForEach @(
        @{
            Case = 'Set-SafeguardA2aPassword puts the plain password as a JSON string using a store thumbprint'
            Invoke = { Set-SafeguardA2aPassword 'sg.test' 'api-key' -Thumbprint 'ABC123' -NewPassword $script:Secret }
            Method = 'PUT'; Url = 'https://sg.test/service/a2a/v4/Credentials/Password'; Body = 'N3w-Secret'; Mode = 'Thumbprint'
        }
        @{
            Case = 'Set-SafeguardA2aPassword uses a certificate object and the requested API version'
            Invoke = { Set-SafeguardA2aPassword 'sg.test' 'api-key' -CertificateObject $script:CertObject -NewPassword $script:Secret -Version 3 }
            Method = 'PUT'; Url = 'https://sg.test/service/a2a/v3/Credentials/Password'; Body = 'N3w-Secret'; Mode = 'Certificate'
        }
        @{
            Case = 'Set-SafeguardA2aPassword loads a PFX certificate file'
            Invoke = { Set-SafeguardA2aPassword 'sg.test' 'api-key' -CertificateFile $script:CertFile -Password $script:CertPassword -NewPassword $script:Secret }
            Method = 'PUT'; Url = 'https://sg.test/service/a2a/v4/Credentials/Password'; Body = 'N3w-Secret'; Mode = 'Certificate'
        }
        @{
            Case = 'Set-SafeguardA2aPrivateKey puts the key and passphrase without a key format by default'
            Invoke = { Set-SafeguardA2aPrivateKey 'sg.test' 'api-key' -Thumbprint 'ABC123' -PrivateKey 'KEYDATA' -PrivateKeyPassphrase $script:Secret }
            Method = 'PUT'; Url = 'https://sg.test/service/a2a/v4/Credentials/SshKey'
            Body = @{ PrivateKey = 'KEYDATA'; Passphrase = 'N3w-Secret' }; Mode = 'Thumbprint'
        }
        @{
            Case = 'Set-SafeguardA2aPrivateKey normalizes the key format query value'
            Invoke = { Set-SafeguardA2aPrivateKey 'sg.test' 'api-key' -CertificateObject $script:CertObject -KeyFormat putty -PrivateKey 'KEYDATA' -PrivateKeyPassphrase $script:Secret }
            Method = 'PUT'; Url = 'https://sg.test/service/a2a/v4/Credentials/SshKey?keyFormat=Putty'
            Body = @{ PrivateKey = 'KEYDATA'; Passphrase = 'N3w-Secret' }; Mode = 'Certificate'
        }
        @{
            Case = 'Set-SafeguardA2aPrivateKey loads a PFX certificate file'
            Invoke = { Set-SafeguardA2aPrivateKey 'sg.test' 'api-key' -CertificateFile $script:CertFile -Password $script:CertPassword -KeyFormat Ssh2 -PrivateKey 'KEYDATA' -PrivateKeyPassphrase $script:Secret }
            Method = 'PUT'; Url = 'https://sg.test/service/a2a/v4/Credentials/SshKey?keyFormat=Ssh2'
            Body = @{ PrivateKey = 'KEYDATA'; Passphrase = 'N3w-Secret' }; Mode = 'Certificate'
        }
        @{
            Case = 'New-SafeguardA2aAccessRequest brokers a request by names'
            Invoke = { New-SafeguardA2aAccessRequest 'sg.test' 'broker-key' -Thumbprint 'ABC123' 'jdoe' 'linux1' 'root' Password }
            Method = 'POST'; Url = 'https://sg.test/service/a2a/v4/AccessRequests'; Mode = 'Thumbprint'; ApiKey = 'broker-key'
            Body = @{ ForUser = 'jdoe'; AssetName = 'linux1'; AccountName = 'root'; AccessRequestType = 'Password' }
        }
        @{
            Case = 'New-SafeguardA2aAccessRequest omits the account name for a session without one'
            Invoke = { New-SafeguardA2aAccessRequest 'sg.test' 'broker-key' -CertificateObject $script:CertObject 'jdoe' 'linux1' -AccessRequestType SSH }
            Method = 'POST'; Url = 'https://sg.test/service/a2a/v4/AccessRequests'; Mode = 'Certificate'; ApiKey = 'broker-key'
            Body = @{ ForUser = 'jdoe'; AssetName = 'linux1'; AccessRequestType = 'SSH' }
        }
        @{
            Case = 'New-SafeguardA2aAccessRequest brokers by IDs with every optional field and maps the RDP alias'
            Invoke = {
                New-SafeguardA2aAccessRequest 'sg.test' 'broker-key' -CertificateFile $script:CertFile -Password $script:CertPassword `
                    -ForUserId 17 -AssetIdToUse 11 -AccountIdToUse 21 -AccessRequestType RDP -ForProviderName 'corp.test' -Emergency -ReasonCode 4 `
                    -ReasonComment 'Outage' -TicketNumber 'INC-1' -RequestedFor '2026-12-18T10:00:00Z' `
                    -RequestedDurationDays 1 -RequestedDurationHours 2 -RequestedDurationMinutes 30
            }
            Method = 'POST'; Url = 'https://sg.test/service/a2a/v4/AccessRequests'; Mode = 'Certificate'; ApiKey = 'broker-key'
            Body = @{
                ForUserId = 17; AssetId = 11; AccountId = 21; AccessRequestType = 'RemoteDesktop'; ForProvider = 'corp.test'; IsEmergency = $true
                ReasonCodeId = 4; ReasonComment = 'Outage'; TicketNumber = 'INC-1'; RequestedFor = '2026-12-18T10:00:00Z'
                RequestedDurationDays = 1; RequestedDurationHours = 2; RequestedDurationMinutes = 30
            }
        }
        @{
            Case = 'New-SafeguardA2aAccessRequest sends a reason code name without a Core session'
            Invoke = {
                New-SafeguardA2aAccessRequest 'sg.test' 'broker-key' -Thumbprint 'ABC123' 'jdoe' 'linux1' 'root' Password -ReasonCode 'Scheduled Maintenance'
            }
            Method = 'POST'; Url = 'https://sg.test/service/a2a/v4/AccessRequests'; Mode = 'Thumbprint'; ApiKey = 'broker-key'
            Body = @{ ForUser = 'jdoe'; AssetName = 'linux1'; AccountName = 'root'; AccessRequestType = 'Password'; ReasonCode = 'Scheduled Maintenance' }
        }
        @{
            Case = 'New-SafeguardA2aAccessRequest sends a numeric reason code string as an ID'
            Invoke = {
                New-SafeguardA2aAccessRequest 'sg.test' 'broker-key' -Thumbprint 'ABC123' 'jdoe' 'linux1' 'root' Password -ReasonCode '004'
            }
            Method = 'POST'; Url = 'https://sg.test/service/a2a/v4/AccessRequests'; Mode = 'Thumbprint'; ApiKey = 'broker-key'
            Body = @{ ForUser = 'jdoe'; AssetName = 'linux1'; AccountName = 'root'; AccessRequestType = 'Password'; ReasonCodeId = 4 }
        }
        @{
            Case = 'New-SafeguardA2aAccessRequest leaves the request type to the appliance when omitted by name'
            Invoke = { New-SafeguardA2aAccessRequest 'sg.test' 'broker-key' -Thumbprint 'ABC123' 'jdoe' 'linux1' 'root' }
            Method = 'POST'; Url = 'https://sg.test/service/a2a/v4/AccessRequests'; Mode = 'Thumbprint'; ApiKey = 'broker-key'
            Body = @{ ForUser = 'jdoe'; AssetName = 'linux1'; AccountName = 'root' }
        }
        @{
            Case = 'New-SafeguardA2aAccessRequest leaves the request type to the appliance when omitted by ID'
            Invoke = { New-SafeguardA2aAccessRequest 'sg.test' 'broker-key' -Thumbprint 'ABC123' -ForUserId 17 -AssetIdToUse 11 -AccountIdToUse 21 }
            Method = 'POST'; Url = 'https://sg.test/service/a2a/v4/AccessRequests'; Mode = 'Thumbprint'; ApiKey = 'broker-key'
            Body = @{ ForUserId = 17; AssetId = 11; AccountId = 21 }
        }
        @{
            Case = 'New-SafeguardA2aAccessRequest maps the RDP application aliases'
            Invoke = { New-SafeguardA2aAccessRequest 'sg.test' 'broker-key' -Thumbprint 'ABC123' -ForUserId 17 -AssetIdToUse 11 -AccessRequestType RDPApp }
            Method = 'POST'; Url = 'https://sg.test/service/a2a/v4/AccessRequests'; Mode = 'Thumbprint'; ApiKey = 'broker-key'
            Body = @{ ForUserId = 17; AssetId = 11; AccessRequestType = 'RemoteDesktopApplication' }
        }
    ) {
        & $Invoke | Out-Null

        Should -Invoke Invoke-SafeguardMethod -ModuleName sg-utilities -Exactly -Times 0
        $script:Requests.Count | Should -Be 1
        $request = $script:Requests[0]
        $request.Method | Should -Be $Method
        $request.Uri | Should -BeExactly $Url
        $expectedKey = if ($ApiKey) { $ApiKey } else { 'api-key' }
        $request.Authorization | Should -BeExactly "A2A $expectedKey"
        ConvertTo-SgPsSortedJson (ConvertFrom-Json $request.Body) | Should -BeExactly (ConvertTo-SgPsSortedJson $Body)
        if ($Mode -eq 'Thumbprint') {
            $request.Thumbprint | Should -Be 'ABC123'
            $request.CertificateThumbprint | Should -BeNullOrEmpty
        }
        else {
            $request.Thumbprint | Should -BeNullOrEmpty
            $request.CertificateThumbprint | Should -Be $script:CertObject.Thumbprint
        }
    }
}
