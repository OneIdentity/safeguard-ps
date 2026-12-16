# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath federation | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'federation'; Resolver = 'Resolve-SafeguardExternalFederationIdentityProviderId'; Path = 'IdentityProviders'; Fields = @('Name')
       Noun = 'external federation identity provider'; Nouns = 'external federation identity providers'
       Extra = @{ TypeReferenceName = 'ExternalFederation' }; NoIdPassThrough = $true }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe 'Resolve-SafeguardExternalFederationIdentityProviderId provider type' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName federation {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
    }

    It 'reads ID <Label> and checks its provider type' -TestCases @(
        @{ Label = '7'; Value = 7 }
        @{ Label = "'7'"; Value = '7' }
        @{ Label = 'object Id 7'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET IdentityProviders/7' = { [pscustomobject]@{ Id = 7; TypeReferenceName = 'ExternalFederation' } }
        }
        Resolve-SafeguardExternalFederationIdentityProviderId $Value | Should -Be 7
        $script:RequestMock.Requests.Count | Should -Be 1
    }

    It 'rejects an ID for a different provider type' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET IdentityProviders/7' = { [pscustomobject]@{ Id = 7; TypeReferenceName = 'ActiveDirectory' } }
        }
        { Resolve-SafeguardExternalFederationIdentityProviderId 7 } |
            Should -Throw "Identity provider '7' is of type 'ActiveDirectory', not ExternalFederation"
    }

    It 'ignores providers of other types when matching by name' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET IdentityProviders' = { [pscustomobject]@{ Id = 1; Name = 'IdP'; TypeReferenceName = 'Local' } }
        }
        { Resolve-SafeguardExternalFederationIdentityProviderId 'IdP' } |
            Should -Throw "Unable to find external federation identity provider named 'IdP'"
    }
}
