# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath assetpartitions, assets | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}

Describe 'Resolve-SafeguardAsset - single result handling' {
    It 'Returns correct asset object when API returns a single asset' {
        $singleAsset = [PSCustomObject]@{ Id = 55; Name = "myserver"; NetworkAddress = "10.1.1.1" }

        Mock Invoke-SafeguardMethod {
            $singleAsset
        } -ModuleName assets

        Mock Resolve-AssetPartitionIdFromSafeguardSession {
            return $null
        } -ModuleName assets

        $result = Resolve-SafeguardAsset -Appliance "fake" -AccessToken "fake" -Insecure "myserver"
        $result.Id | Should -Be 55
    }

    It 'Throws with correct count when multiple assets match' {
        $multipleAssets = @(
            [PSCustomObject]@{ Id = 1; Name = "srv1" },
            [PSCustomObject]@{ Id = 2; Name = "srv2" }
        )

        Mock Invoke-SafeguardMethod {
            $multipleAssets
        } -ModuleName assets

        Mock Resolve-AssetPartitionIdFromSafeguardSession {
            return $null
        } -ModuleName assets

        { Resolve-SafeguardAsset -Appliance "fake" -AccessToken "fake" -Insecure "ambiguous" } |
            Should -Throw "*Found 2 assets*"
    }
}

Describe 'Asset resolvers' {
    BeforeEach {
        Set-SgPsUnitSession
        Mock Invoke-SafeguardMethod -ModuleName assets {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    Context 'Resolve-SafeguardAsset' {
        It 'reads an asset by ID <Case>' -TestCases @(
            @{ Case = 'without a partition'; Partition = 0; Path = 'Assets'; Filter = 'Id eq 5' }
            @{ Case = 'within a partition'; Partition = 3; Path = 'AssetPartitions/3/Assets'; Filter = 'Id eq 5 and AssetPartitionId eq 3' }
        ) {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                "Core GET $Path" = { [pscustomobject]@{ Id = 5; Name = 'srv' } }
            }
            $asset = if ($Partition) { Resolve-SafeguardAsset 5 -AssetPartitionId $Partition } else { Resolve-SafeguardAsset ([pscustomobject]@{ Id = 5 }) }
            $asset.Name | Should -BeExactly 'srv'
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly $Filter
        }

        It 'throws when an asset ID is not in the partition' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/3/Assets' = { } }
            { Resolve-SafeguardAsset 5 -AssetPartitionId 3 } | Should -Throw "Unable to find asset matching '5' in asset partition (Id=3)"
        }

        It 'falls back from Name to NetworkAddress' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Assets' = {
                    param($Request)
                    if ($Request.Parameters.filter -like 'NetworkAddress*') { [pscustomobject]@{ Id = 6; Name = 'srv' } }
                }
            }
            (Resolve-SafeguardAsset '10.0.0.1').Id | Should -Be 6
            $script:RequestMock.Requests.Parameters.filter | Should -Be @("Name ieq '10.0.0.1'", "NetworkAddress ieq '10.0.0.1'")
        }

        It 'throws when no asset matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Assets' = { } }
            { Resolve-SafeguardAsset 'srv' } | Should -Throw "Unable to find asset matching 'srv'"
        }
    }

    Context 'Resolve-SafeguardAssetId' {
        It 'passes through <Case> without a request' -TestCases @(
            @{ Case = 'an integer'; Value = 5 }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 5 } }
        ) {
            Resolve-SafeguardAssetId $Value | Should -Be 5
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'checks that an asset ID exists in the partition' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/3/Assets' = { [pscustomobject]@{ Id = 5 } } }
            Resolve-SafeguardAssetId 5 -AssetPartitionId 3 | Should -Be 5
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly 'Id eq 5 and AssetPartitionId eq 3'

            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/3/Assets' = { } }
            { Resolve-SafeguardAssetId 5 -AssetPartitionId 3 } | Should -Throw "Unable to find asset matching '5' in asset partition (Id=3)"
        }

        It 'resolves a single unwrapped asset by name <Case>' -TestCases @(
            @{ Case = 'without a partition'; Partition = 0; Path = 'Assets' }
            @{ Case = 'within a partition'; Partition = 3; Path = 'AssetPartitions/3/Assets' }
        ) {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { [pscustomobject]@{ Id = 42 } } }
            Resolve-SafeguardAssetId 'srv' -AssetPartitionId $Partition | Should -Be 42
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'srv'"
            $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id'
        }

        It 'uses the session asset partition' {
            Set-SgPsUnitSession @{ Appliance = '192.0.2.10'; AccessToken = 'unit-test-token'; AssetPartitionId = 4 }
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/4/Assets' = { [pscustomobject]@{ Id = 42 } } }
            Resolve-SafeguardAssetId 'srv' | Should -Be 42
        }

        It 'falls back from Name to NetworkAddress' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Assets' = {
                    param($Request)
                    if ($Request.Parameters.filter -like 'NetworkAddress*') { [pscustomobject]@{ Id = 6 } }
                }
            }
            Resolve-SafeguardAssetId 'srv.example' | Should -Be 6
            $script:RequestMock.Requests[1].Parameters.filter | Should -BeExactly "NetworkAddress ieq 'srv.example'"
        }

        It 'retries with a q search when the filter request fails' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Assets' = {
                    param($Request)
                    if ($Request.Parameters.filter) { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 7 }
                }
            }
            Resolve-SafeguardAssetId 'srv' | Should -Be 7
            $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'srv'
            $script:RequestMock.Requests[1].Parameters.fields | Should -BeExactly 'Id'
        }

        It 'reports none and ambiguous matches with the partition suffix' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/3/Assets' = { } }
            { Resolve-SafeguardAssetId 'srv' -AssetPartitionId 3 } | Should -Throw "Unable to find asset matching 'srv' in asset partition (Id=3)"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetPartitions/3/Assets' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } }
            }
            { Resolve-SafeguardAssetId 'srv' -AssetPartitionId 3 } | Should -Throw "Found 2 assets matching 'srv' in asset partition (Id=3)"
        }
    }

    Context 'Resolve-SafeguardAssetAccountId' {
        It 'passes through <Case> without a request' -TestCases @(
            @{ Case = 'an integer'; Value = 9 }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 9 } }
        ) {
            Resolve-SafeguardAssetAccountId $Value | Should -Be 9
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'searches <Path> <Case>' -TestCases @(
            @{ Case = 'without scope'; Arguments = @{}; Path = 'AssetAccounts' }
            @{ Case = 'on an asset'; Arguments = @{ AssetId = 4 }; Path = 'Assets/4/Accounts' }
            @{ Case = 'in a partition'; Arguments = @{ AssetPartitionId = 3 }; Path = 'AssetPartitions/3/Accounts' }
        ) {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { [pscustomobject]@{ Id = 44 } } }
            Resolve-SafeguardAssetAccountId 'root' @Arguments | Should -Be 44
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'root'"
            $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id'
        }

        It 'resolves the asset name before searching its accounts' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Assets' = { [pscustomobject]@{ Id = 4 } }
                'Core GET Assets/4/Accounts' = { [pscustomobject]@{ Id = 44 } }
            }
            Resolve-SafeguardAssetAccountId 'root' -Asset 'srv' | Should -Be 44
            $script:RequestMock.Requests.RelativeUrl | Should -Be @('Assets', 'Assets/4/Accounts')
        }

        It 'checks an account ID on the asset and in the partition' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Assets/4/Accounts' = { [pscustomobject]@{ Id = 9 } }
                'Core GET AssetPartitions/3/Accounts' = { }
            }
            { Resolve-SafeguardAssetAccountId 9 -AssetId 4 -AssetPartitionId 3 } |
                Should -Throw "Unable to find account matching '9' on asset (Id=4) in asset partition (Id=3)"
            $script:RequestMock.Requests.Parameters.filter | Should -Be @('Id eq 9', 'Id eq 9')
        }

        It 'retries with a q search when the filter request fails' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetAccounts' = {
                    param($Request)
                    if ($Request.Parameters.filter) { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 45 }
                }
            }
            Resolve-SafeguardAssetAccountId 'root' | Should -Be 45
            $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'root'
        }

        It 'reports none and ambiguous matches with the asset suffix' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Assets/4/Accounts' = { } }
            { Resolve-SafeguardAssetAccountId 'root' -AssetId 4 } | Should -Throw "Unable to find account matching 'root' on asset (Id=4)"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Assets/4/Accounts' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } }
            }
            { Resolve-SafeguardAssetAccountId 'root' -AssetId 4 } | Should -Throw "Found 2 accounts matching 'root' on asset (Id=4)"
        }
    }
}
