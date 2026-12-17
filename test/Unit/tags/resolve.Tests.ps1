# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath assetpartitions, tags | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'tags'; Resolver = 'Resolve-SafeguardTagId'; Path = 'AssetPartitions/Tags'; Fields = @('Name')
       Noun = 'tag'; Nouns = 'tags'; Extra = @{ AssetPartitionId = 3 }; NoIdPassThrough = $true
       Hint = 'specify the tag by Id or specify an asset partition'
       Invoke = { param($Value) $partition = 0; Resolve-SafeguardTagId -AssetPartitionId ([ref]$partition) $Value } }
    @{ Module = 'tags'; Resolver = 'Resolve-SafeguardTagId -AssetPartitionId 3'; Path = 'AssetPartitions/3/Tags'; Fields = @('Name')
       Noun = 'tag'; Nouns = 'tags'; Extra = @{ AssetPartitionId = 3 }; NoIdPassThrough = $true; Scope = ' in asset partition (Id=3)'
       Invoke = { param($Value) $partition = 3; Resolve-SafeguardTagId -AssetPartitionId ([ref]$partition) $Value } }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe 'Resolve-SafeguardTagId partition' {
    BeforeEach {
        Set-SgPsUnitSession
        Mock Invoke-SafeguardMethod -ModuleName tags {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:PartitionId = 0
    }

    It 'reads ID <Label> and returns the tag partition' -TestCases @(
        @{ Label = '7'; Value = 7 }
        @{ Label = "'7'"; Value = '7' }
        @{ Label = 'object Id 7'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET AssetPartitions/Tags/7' = { [pscustomobject]@{ Id = 7; AssetPartitionId = 3 } }
        }
        Resolve-SafeguardTagId -AssetPartitionId ([ref]$script:PartitionId) $Value | Should -Be 7
        $script:PartitionId | Should -Be 3
        $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id,AssetPartitionId'
    }

    It 'returns the partition of a tag found by name' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET AssetPartitions/Tags' = { [pscustomobject]@{ Id = 42; Name = 'Prod'; AssetPartitionId = 4 } }
        }
        Resolve-SafeguardTagId -AssetPartitionId ([ref]$script:PartitionId) 'Prod' | Should -Be 42
        $script:PartitionId | Should -Be 4
    }
}
