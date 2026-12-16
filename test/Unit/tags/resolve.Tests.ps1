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

Describe 'Resolve-SafeguardTagId' {
    BeforeEach {
        Set-SgPsUnitSession
        Mock Invoke-SafeguardMethod -ModuleName tags {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
        $script:PartitionId = 0
    }

    It 'reads <Case> and returns the tag partition' -TestCases @(
        @{ Case = 'an integer ID'; Value = 7 }
        @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET AssetPartitions/Tags/7' = { [pscustomobject]@{ Id = 7; AssetPartitionId = 3 } }
        }
        Resolve-SafeguardTagId -AssetPartitionId ([ref]$script:PartitionId) $Value | Should -Be 7
        $script:PartitionId | Should -Be 3
        $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id,AssetPartitionId'
    }

    It 'resolves a single unwrapped tag by escaped name <Case>' -TestCases @(
        @{ Case = 'across partitions'; Partition = 0; Path = 'AssetPartitions/Tags' }
        @{ Case = 'within a partition'; Partition = 3; Path = 'AssetPartitions/3/Tags' }
    ) {
        $script:PartitionId = $Partition
        $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { [pscustomobject]@{ Id = 42; AssetPartitionId = 3 } } }
        Resolve-SafeguardTagId -AssetPartitionId ([ref]$script:PartitionId) "O'Brien" | Should -Be 42
        $script:PartitionId | Should -Be 3
        $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'O\'Brien'"
    }

    It 'reports a missing tag' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/Tags' = { } }
        { Resolve-SafeguardTagId -AssetPartitionId ([ref]$script:PartitionId) 'Prod' } | Should -Throw "Unable to find tag 'Prod'."
    }

    It 'asks for a partition when the name is ambiguous across partitions' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET AssetPartitions/Tags' = {
                [pscustomobject]@{ Id = 1; AssetPartitionId = 3 }
                [pscustomobject]@{ Id = 2; AssetPartitionId = 4 }
            }
        }
        { Resolve-SafeguardTagId -AssetPartitionId ([ref]$script:PartitionId) 'Prod' } |
            Should -Throw "Found 2 tags matching 'Prod'. Specify an Asset Partition to get a unique tag."
    }
}
