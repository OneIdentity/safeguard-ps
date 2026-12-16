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

Describe 'Asset partition resolvers' {
    BeforeEach {
        Set-SgPsUnitSession
        Mock Invoke-SafeguardMethod -ModuleName assetpartitions {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    Context 'Resolve-SafeguardAssetPartitionId' {
        It 'passes through <Case> without a request' -TestCases @(
            @{ Case = 'an integer'; Value = 7; Exact = $false }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 }; Exact = $false }
            @{ Case = 'an integer with -RequireExactName'; Value = 7; Exact = $true }
        ) {
            Resolve-SafeguardAssetPartitionId $Value -RequireExactName:$Exact | Should -Be 7
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'resolves a single unwrapped partition by name' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetPartitions' = { [pscustomobject]@{ Id = 42 } }
            }
            Resolve-SafeguardAssetPartitionId 'Lab' | Should -Be 42
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'Lab'"
            $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id'
        }

        It 'retries with a q search when the filter request fails' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetPartitions' = {
                    param($Request)
                    if ($Request.Parameters.filter) { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 43 }
                }
            }
            Resolve-SafeguardAssetPartitionId 'Lab' | Should -Be 43
            $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'Lab'
        }

        It 'throws when nothing matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions' = { } }
            { Resolve-SafeguardAssetPartitionId 'Lab' } | Should -Throw "Unable to find asset partition matching 'Lab'"
        }

        It 'throws with the count when the name is ambiguous' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetPartitions' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } }
            }
            { Resolve-SafeguardAssetPartitionId 'Lab' } | Should -Throw "Found 2 asset partitions matching 'Lab'"
        }

        It 'escapes the name and keeps only case-insensitive exact matches with -RequireExactName' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetPartitions' = {
                    [pscustomobject]@{ Id = 1; Name = "o'brien lab" }
                    [pscustomobject]@{ Id = 2; Name = "O'Brien Lab 2" }
                }
            }
            Resolve-SafeguardAssetPartitionId "O'Brien Lab" -RequireExactName | Should -Be 1
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'O\'Brien Lab'"
            $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id,Name'
        }

        It 'reports exact-name misses and ambiguity with -RequireExactName' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetPartitions' = { [pscustomobject]@{ Id = 1; Name = 'Lab 2' } }
            }
            { Resolve-SafeguardAssetPartitionId 'Lab' -RequireExactName } | Should -Throw "Unable to find asset partition named 'Lab'"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetPartitions' = { [pscustomobject]@{ Id = 1; Name = 'Lab' }; [pscustomobject]@{ Id = 2; Name = 'LAB' } }
            }
            { Resolve-SafeguardAssetPartitionId 'Lab' -RequireExactName } |
                Should -Throw "Found 2 asset partitions named 'Lab'; specify the asset partition by Id"
        }

        It 'does not fall back to a q search with -RequireExactName' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions' = { throw 'filter rejected' } }
            { Resolve-SafeguardAssetPartitionId 'Lab' -RequireExactName } | Should -Throw '*filter rejected*'
            $script:RequestMock.Requests.Count | Should -Be 1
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
