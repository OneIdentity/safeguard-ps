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

Describe 'Resolve-SafeguardAccountDiscoveryScheduleId' {
    BeforeEach {
        Set-SgPsUnitSession
        Mock Invoke-SafeguardMethod -ModuleName discovery {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    It 'passes through <Case> without a partition or request' -TestCases @(
        @{ Case = 'an integer'; Value = 7 }
        @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        Resolve-SafeguardAccountDiscoveryScheduleId $Value | Should -Be 7
        $script:RequestMock.Requests.Count | Should -Be 0
    }

    It 'checks that an ID exists in the partition' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/3/AccountDiscoverySchedules' = { [pscustomobject]@{ Id = 7 } } }
        Resolve-SafeguardAccountDiscoveryScheduleId 7 -AssetPartitionId 3 | Should -Be 7
        $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly 'Id eq 7'

        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/3/AccountDiscoverySchedules' = { } }
        { Resolve-SafeguardAccountDiscoveryScheduleId 7 -AssetPartitionId 3 } |
            Should -Throw "Unable to find account discovery schedule matching '7' in asset partition (Id=3)"
    }

    It 'resolves a single unwrapped schedule by name <Case>' -TestCases @(
        @{ Case = 'across partitions'; Partition = 0; Path = 'AssetPartitions/AccountDiscoverySchedules' }
        @{ Case = 'within a partition'; Partition = 3; Path = 'AssetPartitions/3/AccountDiscoverySchedules' }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { [pscustomobject]@{ Id = 42 } } }
        Resolve-SafeguardAccountDiscoveryScheduleId 'Nightly' -AssetPartitionId $Partition | Should -Be 42
        $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'Nightly'"
        $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id'
    }

    It 'retries with a q search when the filter request fails' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET AssetPartitions/AccountDiscoverySchedules' = {
                param($Request)
                if ($Request.Parameters.filter) { throw 'filter rejected' }
                [pscustomobject]@{ Id = 43 }
            }
        }
        Resolve-SafeguardAccountDiscoveryScheduleId 'Nightly' | Should -Be 43
        $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'Nightly'
    }

    It 'reports none and ambiguous matches with the partition suffix' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/3/AccountDiscoverySchedules' = { } }
        { Resolve-SafeguardAccountDiscoveryScheduleId 'Nightly' -AssetPartitionId 3 } |
            Should -Throw "Unable to find account discovery schedule matching 'Nightly' in asset partition (Id=3)"

        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET AssetPartitions/3/AccountDiscoverySchedules' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } }
        }
        { Resolve-SafeguardAccountDiscoveryScheduleId 'Nightly' -AssetPartitionId 3 } |
            Should -Throw "Found 2 account discovery schedules matching 'Nightly' in asset partition (Id=3)"
    }
}
