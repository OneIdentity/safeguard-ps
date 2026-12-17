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
            [PSCustomObject]@{ Id = 1; Name = "ambiguous" },
            [PSCustomObject]@{ Id = 2; Name = "AMBIGUOUS" }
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

Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'assets'; Resolver = 'Resolve-SafeguardAssetId'; Path = 'Assets'; Fields = @('Name', 'NetworkAddress')
       Noun = 'asset'; Nouns = 'assets' }
    @{ Module = 'assets'; Resolver = 'Resolve-SafeguardAssetId -AssetPartitionId 3'; Path = 'AssetPartitions/3/Assets'; Fields = @('Name', 'NetworkAddress')
       Noun = 'asset'; Nouns = 'assets'; Scope = ' in asset partition (Id=3)'
       IdScope = @{ Path = 'AssetPartitions/3/Assets'; Filter = 'Id eq {0} and AssetPartitionId eq 3' }
       Invoke = { param($Value) Resolve-SafeguardAssetId $Value -AssetPartitionId 3 } }
    @{ Module = 'assets'; Resolver = 'Resolve-SafeguardAsset'; Path = 'Assets'; Fields = @('Name', 'NetworkAddress')
       Noun = 'asset'; Nouns = 'assets'; NoIdPassThrough = $true
       Invoke = { param($Value) (Resolve-SafeguardAsset $Value).Id } }
    @{ Module = 'assets'; Resolver = 'Resolve-SafeguardAssetAccountId'; Path = 'AssetAccounts'; Fields = @('Name')
       Noun = 'account'; Nouns = 'accounts' }
    @{ Module = 'assets'; Resolver = 'Resolve-SafeguardAssetAccountId -AssetId 4'; Path = 'Assets/4/Accounts'; Fields = @('Name')
       Noun = 'account'; Nouns = 'accounts'; Scope = ' on asset (Id=4)'; Arguments = @{ AssetId = 4 } }
    @{ Module = 'assets'; Resolver = 'Resolve-SafeguardAssetAccountId -AssetPartitionId 3'; Path = 'AssetPartitions/3/Accounts'; Fields = @('Name')
       Noun = 'account'; Nouns = 'accounts'; Scope = ' in asset partition (Id=3)'; Arguments = @{ AssetPartitionId = 3 }
       IdScope = @{ Path = 'AssetPartitions/3/Accounts'; Filter = 'Id eq {0}' } }
    @{ Module = 'assets'; Resolver = 'Resolve-SafeguardAssetAccountId -AssetId 4 -AssetPartitionId 3'; Path = 'Assets/4/Accounts'; Fields = @('Name')
       Noun = 'account'; Nouns = 'accounts'; Scope = ' on asset (Id=4) in asset partition (Id=3)'
       Arguments = @{ AssetId = 4; AssetPartitionId = 3 }
       IdScope = @{ Path = 'AssetPartitions/3/Accounts'; Filter = 'Id eq {0}'; Scope = ' in asset partition (Id=3)' } }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe 'Asset resolver scope' {
    BeforeEach {
        Set-SgPsUnitSession
        Mock Invoke-SafeguardMethod -ModuleName assets {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    It 'Resolve-SafeguardAsset reads ID <Label> <Case>' -TestCases @(
        @{ Label = '5'; Value = 5; Case = 'without a partition'; Partition = 0; Path = 'Assets'; Filter = 'Id eq 5' }
        @{ Label = "'5'"; Value = '5'; Case = 'without a partition'; Partition = 0; Path = 'Assets'; Filter = 'Id eq 5' }
        @{ Label = 'object Id 5'; Value = [pscustomobject]@{ Id = 5 }; Case = 'within a partition'; Partition = 3
           Path = 'AssetPartitions/3/Assets'; Filter = 'Id eq 5 and AssetPartitionId eq 3' }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { [pscustomobject]@{ Id = 5; Name = 'srv' } } }
        (Resolve-SafeguardAsset $Value -AssetPartitionId $Partition).Name | Should -BeExactly 'srv'
        $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly $Filter
    }

    It 'Resolve-SafeguardAsset reports an asset ID outside the partition' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/3/Assets' = { } }
        { Resolve-SafeguardAsset 5 -AssetPartitionId 3 } | Should -Throw "Unable to find asset with Id '5' in asset partition (Id=3)"
    }

    It 'passes through IDs without a partition and without a request' {
        Resolve-SafeguardAssetId 5 | Should -Be 5
        Resolve-SafeguardAssetAccountId 9 -AssetId 4 | Should -Be 9
        $script:RequestMock.Requests.Count | Should -Be 0
    }

    It 'verifies an account ID in the session partition' {
        Set-SgPsUnitSession @{ Appliance = '192.0.2.10'; AccessToken = 'unit-test-token'; AssetPartitionId = 4 }
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/4/Accounts' = { } }
        { Resolve-SafeguardAssetAccountId 9 -AssetId 4 } | Should -Throw "Unable to find account with Id '9' in asset partition (Id=4)"
        $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly 'Id eq 9'
    }

    It 'uses the session asset partition' {
        Set-SgPsUnitSession @{ Appliance = '192.0.2.10'; AccessToken = 'unit-test-token'; AssetPartitionId = 4 }
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetPartitions/4/Assets' = { [pscustomobject]@{ Id = 42; Name = 'srv' } } }
        Resolve-SafeguardAssetId 'srv' | Should -Be 42
    }

    It 'resolves the asset name before searching its accounts' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Assets' = { [pscustomobject]@{ Id = 4; Name = 'srv' } }
            'Core GET Assets/4/Accounts' = { [pscustomobject]@{ Id = 44; Name = 'root' } }
        }
        Resolve-SafeguardAssetAccountId 'root' -Asset 'srv' | Should -Be 44
        $script:RequestMock.Requests.RelativeUrl | Should -Be @('Assets', 'Assets/4/Accounts')
    }
}
