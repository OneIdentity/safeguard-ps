# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath federation | ForEach-Object { Import-Module $_ }
}

Describe 'Resolve-SafeguardExternalFederationIdentityProviderId' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName federation {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    It 'reads <Case> and checks its provider type' -TestCases @(
        @{ Case = 'an integer'; Value = 7 }
        @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET IdentityProviders/7' = { [pscustomobject]@{ Id = 7; TypeReferenceName = 'ExternalFederation' } }
        }
        Resolve-SafeguardExternalFederationIdentityProviderId $Value | Should -Be 7
    }

    It 'rejects an ID for a different provider type' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET IdentityProviders/7' = { [pscustomobject]@{ Id = 7; TypeReferenceName = 'ActiveDirectory' } }
        }
        { Resolve-SafeguardExternalFederationIdentityProviderId 7 } |
            Should -Throw "Identity provider '7' is of type 'ActiveDirectory', not ExternalFederation"
    }

    It 'resolves a single unwrapped provider by escaped name' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET IdentityProviders' = { [pscustomobject]@{ Id = 42; TypeReferenceName = 'ExternalFederation' } }
        }
        Resolve-SafeguardExternalFederationIdentityProviderId "O'Brien IdP" | Should -Be 42
        $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'O\'Brien IdP'"
    }

    It 'ignores providers of other types when matching by name' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET IdentityProviders' = { [pscustomobject]@{ Id = 1; TypeReferenceName = 'Local' } }
        }
        { Resolve-SafeguardExternalFederationIdentityProviderId 'IdP' } |
            Should -Throw "Unable to find external federation identity provider matching 'IdP'"
    }

    It 'throws with the count when the name is ambiguous' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET IdentityProviders' = {
                [pscustomobject]@{ Id = 1; TypeReferenceName = 'ExternalFederation' }
                [pscustomobject]@{ Id = 2; TypeReferenceName = 'ExternalFederation' }
            }
        }
        { Resolve-SafeguardExternalFederationIdentityProviderId 'IdP' } |
            Should -Throw "Found 2 external federation identity providers matching 'IdP'"
    }
}
