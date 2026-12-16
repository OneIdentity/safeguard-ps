# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath assetpartitions, passwordschedules | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}

Describe 'Password profile item resolvers' {
    BeforeDiscovery {
        $script:ItemTypes = @(
            @{ ItemType = 'PasswordRule'; Wrapper = 'Resolve-SafeguardAccountPasswordRuleId'; Collection = 'PasswordRules'; Noun = 'account password rule' }
            @{ ItemType = 'CheckSchedule'; Wrapper = 'Resolve-SafeguardPasswordCheckScheduleId'; Collection = 'CheckSchedules'; Noun = 'password check schedule' }
            @{ ItemType = 'ChangeSchedule'; Wrapper = 'Resolve-SafeguardPasswordChangeScheduleId'; Collection = 'ChangeSchedules'; Noun = 'password change schedule' }
            @{ ItemType = 'Profile'; Wrapper = 'Resolve-SafeguardPasswordProfileId'; Collection = 'Profiles'; Noun = 'password profile' }
        )
    }

    BeforeEach {
        Set-SgPsUnitSession
        Mock Invoke-SafeguardMethod -ModuleName passwordschedules {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    Context 'Resolve-SafeguardProfileItemId -ItemType <ItemType>' -ForEach $script:ItemTypes {
        It 'passes through <Case> without a partition or request' -TestCases @(
            @{ Case = 'an integer'; Value = 7 }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        ) {
            Resolve-SafeguardProfileItemId -ItemType $ItemType $Value | Should -Be 7
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'checks that an ID exists in the partition' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET AssetPartitions/3/$Collection" = { } }
            { Resolve-SafeguardProfileItemId -ItemType $ItemType -AssetPartitionId 3 7 } |
                Should -Throw "Unable to find $Noun matching '7' in asset partition (Id=3)"
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly 'Id eq 7 and AssetPartitionId eq 3'
        }

        It 'resolves a single unwrapped item by name <Case>' -TestCases @(
            @{ Case = 'across partitions'; Partition = 0; Prefix = 'AssetPartitions' }
            @{ Case = 'within a partition'; Partition = 3; Prefix = 'AssetPartitions/3' }
        ) {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Prefix/$Collection" = { [pscustomobject]@{ Id = 42 } } }
            Resolve-SafeguardProfileItemId -ItemType $ItemType -AssetPartitionId $Partition 'Nightly' | Should -Be 42
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'Nightly'"
            $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id'
        }

        It 'retries with a q search when the filter request fails' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                "Core GET AssetPartitions/$Collection" = {
                    param($Request)
                    if ($Request.Parameters.filter) { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 43 }
                }
            }
            Resolve-SafeguardProfileItemId -ItemType $ItemType 'Nightly' | Should -Be 43
            $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'Nightly'
        }

        It 'reports none and ambiguous matches with the partition suffix' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET AssetPartitions/3/$Collection" = { } }
            { Resolve-SafeguardProfileItemId -ItemType $ItemType -AssetPartitionId 3 'Nightly' } |
                Should -Throw "Unable to find $Noun matching 'Nightly' in asset partition (Id=3)"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                "Core GET AssetPartitions/3/$Collection" = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } }
            }
            { Resolve-SafeguardProfileItemId -ItemType $ItemType -AssetPartitionId 3 'Nightly' } |
                Should -Throw "Found 2 $($Noun)s matching 'Nightly' in asset partition (Id=3)"
        }

        It '<Wrapper> resolves by name through the matching collection' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET AssetPartitions/$Collection" = { [pscustomobject]@{ Id = 44 } } }
            & $Wrapper 'Nightly' | Should -Be 44
        }

        It '<Wrapper> scopes a numeric AssetPartition' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET AssetPartitions/3/$Collection" = { [pscustomobject]@{ Id = 44 } } }
            & $Wrapper -AssetPartition 3 'Nightly' | Should -Be 44
        }
    }
}
