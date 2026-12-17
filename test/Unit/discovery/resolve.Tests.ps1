# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath assetpartitions, discovery | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'discovery'; Resolver = 'Resolve-SafeguardAccountDiscoveryScheduleId'; Path = 'AssetPartitions/AccountDiscoverySchedules'
       Fields = @('Name'); Noun = 'account discovery schedule'; Nouns = 'account discovery schedules' }
    @{ Module = 'discovery'; Resolver = 'Resolve-SafeguardAccountDiscoveryScheduleId'; Path = 'AssetPartitions/3/AccountDiscoverySchedules'
       Fields = @('Name'); Noun = 'account discovery schedule'; Nouns = 'account discovery schedules'
       Arguments = @{ AssetPartitionId = 3 }; Scope = ' in asset partition (Id=3)'
       IdScope = @{ Path = 'AssetPartitions/3/AccountDiscoverySchedules'; Filter = 'Id eq {0}' } }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe 'Resolve-SafeguardAccountDiscoveryScheduleId partition scope' {
    BeforeEach {
        Set-SgPsUnitSession @{ Appliance = '192.0.2.10'; AccessToken = 'unit-test-token'; Version = 4; AssetPartitionId = 5 }
        Mock Invoke-SafeguardMethod -ModuleName discovery {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
    }

    It 'uses the session asset partition' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET AssetPartitions/5/AccountDiscoverySchedules' = { [pscustomobject]@{ Id = 42; Name = 'Nightly' } }
        }
        Resolve-SafeguardAccountDiscoveryScheduleId 'Nightly' | Should -Be 42
    }
}
