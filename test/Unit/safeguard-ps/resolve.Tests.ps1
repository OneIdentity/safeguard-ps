# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

Describe 'Resolve-ProviderToRstsId' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
        Import-Module (Get-SgPsUnitImportPath safeguard-ps | Select-Object -First 1)
    }

    BeforeEach {
        Mock Invoke-RestMethod -ModuleName safeguard-ps {
            [pscustomobject]@{ RstsProviderId = 'local'; Name = 'Local' }
            [pscustomobject]@{ RstsProviderId = 'ad-3f2a'; Name = 'corp.example' }
            [pscustomobject]@{ RstsProviderId = 'certificate'; Name = 'Certificate' }
        }
    }

    It 'maps <Provider> to <Expected> by <Rule>' -TestCases @(
        @{ Rule = 'case-insensitive provider ID'; Provider = 'LOCAL'; Expected = 'local' }
        @{ Rule = 'case-insensitive name'; Provider = 'Corp.Example'; Expected = 'ad-3f2a' }
        @{ Rule = 'partial provider ID'; Provider = 'cert'; Expected = 'certificate' }
    ) {
        InModuleScope safeguard-ps -Parameters @{ Provider = $Provider } {
            param($Provider)
            Resolve-ProviderToRstsId 'example.test' 4 $Provider
        } | Should -BeExactly $Expected
        Should -Invoke Invoke-RestMethod -ModuleName safeguard-ps -Times 1 -Exactly -ParameterFilter {
            $Uri -eq 'https://example.test/service/core/v4/AuthenticationProviders'
        }
    }

    It 'lists known providers when nothing matches' {
        { InModuleScope safeguard-ps { Resolve-ProviderToRstsId 'example.test' 4 'zzz' } } |
            Should -Throw ([WildcardPattern]::Escape("Unable to find identity provider matching 'zzz' in (local [Local], ad-3f2a [corp.example], certificate [Certificate])"))
    }

    It 'returns the provider unchanged when <Case>' -TestCases @(
        @{ Case = 'the provider list cannot be read'; Response = { throw 'unreachable' } }
        @{ Case = 'no providers are returned'; Response = { } }
    ) {
        Mock Invoke-RestMethod -ModuleName safeguard-ps $Response
        InModuleScope safeguard-ps { Resolve-ProviderToRstsId 'example.test' 4 'custom' } | Should -BeExactly 'custom'
    }
}
