# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath assetpartitions, groups | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'assetpartitions'; Resolver = 'Resolve-SafeguardAssetPartitionId'; Path = 'AssetPartitions'; Fields = @('Name')
       Noun = 'asset partition'; Nouns = 'asset partitions' }
    @{ Module = 'assetpartitions'; Resolver = 'Resolve-SafeguardAssetPartitionId -RequireExactName'; Path = 'AssetPartitions'; Fields = @('Name')
       Noun = 'asset partition'; Nouns = 'asset partitions'; Invoke = { param($Value) Resolve-SafeguardAssetPartitionId $Value -RequireExactName } }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe 'Asset partition resolvers' {
    BeforeEach {
        Set-SgPsUnitSession
        Mock Invoke-SafeguardMethod -ModuleName assetpartitions {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    Context 'Resolve-SafeguardAssetPartitionId' {
        It 'passes through the Macrocosm partition ID <Label>' -TestCases @(
            @{ Label = '-1'; Value = -1 }
            @{ Label = "'-1'"; Value = '-1' }
        ) {
            Resolve-SafeguardAssetPartitionId $Value | Should -Be -1
            $script:RequestMock.Requests.Count | Should -Be 0
        }
    }
    Context 'Resolve-AssetPartitionIdFromSafeguardSession' {
        It 'prefers an explicit AssetPartitionId' {
            Set-SgPsUnitSession @{ Appliance = '192.0.2.10'; AccessToken = 'unit-test-token'; AssetPartitionId = 5 }
            Resolve-AssetPartitionIdFromSafeguardSession -AssetPartitionId 9 -AssetPartition 'Ignored' | Should -Be 9
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'resolves an AssetPartition name and forwards -RequireExactName' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetPartitions' = { [pscustomobject]@{ Id = 8; Name = 'Lab' } }
            }
            Resolve-AssetPartitionIdFromSafeguardSession -AssetPartition 'Lab' -RequireExactName | Should -Be 8
            $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id,Name'
        }

        It 'uses the session partition when none is specified' {
            Set-SgPsUnitSession @{ Appliance = '192.0.2.10'; AccessToken = 'unit-test-token'; AssetPartitionId = 5 }
            Resolve-AssetPartitionIdFromSafeguardSession -UseDefault | Should -Be 5
        }

        It 'returns <Expected> without a session partition when UseDefault is <UseDefault>' -TestCases @(
            @{ UseDefault = $true; Expected = -1 }
            @{ UseDefault = $false; Expected = 0 }
        ) {
            [int](Resolve-AssetPartitionIdFromSafeguardSession -UseDefault:$UseDefault) | Should -Be $Expected
        }
    }

    Context 'Resolve-SafeguardAssetPartitionOwners' {
        BeforeEach {
            Mock Get-SafeguardUser -ModuleName assetpartitions { [pscustomobject]@{ Id = [int]"$UserToGet".Length } }
            Mock Resolve-SafeguardGroupId -ModuleName assetpartitions { 20 }
            Mock Get-SafeguardUserGroup -ModuleName assetpartitions { [pscustomobject]@{ Id = $GroupToGet } }
        }

        It 'resolves users and exact-name groups into de-duplicated owner references' {
            $owners = @(Resolve-SafeguardAssetPartitionOwners -UserList 'abc', 'xyz', 'abcd' -GroupList 'Admins')
            $owners.Id | Should -Be @(3, 4, 20)
            $owners[0] | Should -BeOfType [hashtable]
            Should -Invoke Resolve-SafeguardGroupId -ModuleName assetpartitions -Times 1 -Exactly -ParameterFilter {
                $GroupType -eq 'User' -and $Group -eq 'Admins' -and $RequireExactName
            }
        }

        It 'rejects an empty <List> entry before any lookup' -TestCases @(
            @{ List = 'UserList' }
            @{ List = 'GroupList' }
        ) {
            $params = @{ $List = @('  ') }
            { Resolve-SafeguardAssetPartitionOwners @params } | Should -Throw "-$List entries must identify an owner by ID or name."
            Should -Invoke Get-SafeguardUser -ModuleName assetpartitions -Times 0 -Exactly
            Should -Invoke Resolve-SafeguardGroupId -ModuleName assetpartitions -Times 0 -Exactly
        }

        It 'throws when a principal does not resolve to an owner ID' {
            Mock Get-SafeguardUser -ModuleName assetpartitions { [pscustomobject]@{ Id = $null } }
            { Resolve-SafeguardAssetPartitionOwners -UserList 'ghost' } |
                Should -Throw "-UserList entry 'ghost' did not resolve to a single owner ID."
        }
    }
}
