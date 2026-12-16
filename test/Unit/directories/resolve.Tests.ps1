# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath assets, directories | ForEach-Object { Import-Module $_ }
}

Describe 'Resolve-SafeguardDirectoryId - single result handling' {
    It 'Returns correct ID when API returns a single directory object' {
        # Simulate single PSCustomObject (as PS 5.1 delivers from Invoke-RestMethod)
        $singleDirectory = [PSCustomObject]@{ Id = 42; Name = "test.corp"; NetworkAddress = "10.0.0.1" }

        Mock Invoke-SafeguardMethod {
            # First call (Name filter) returns the single object
            $singleDirectory
        } -ModuleName directories

        $result = Resolve-SafeguardDirectoryId -Appliance "fake" -AccessToken "fake" -Insecure "test.corp"
        $result | Should -Be 42
    }

    It 'Returns correct ID when directory found via DomainName filter (third query)' {
        $callCount = 0
        $singleDirectory = [PSCustomObject]@{ Id = 99; Name = "dc1.test.corp"; NetworkAddress = "10.0.0.2" }

        Mock Invoke-SafeguardMethod {
            $script:callCount++
            if ($script:callCount -le 2) {
                # First two queries (Name, NetworkAddress) return empty
                return @()
            }
            # Third query (DomainName) returns the single object
            $singleDirectory
        } -ModuleName directories

        $script:callCount = 0
        $result = Resolve-SafeguardDirectoryId -Appliance "fake" -AccessToken "fake" -Insecure "test.corp"
        $result | Should -Be 99
    }

    It 'Throws when no directory is found' {
        Mock Invoke-SafeguardMethod {
            return @()
        } -ModuleName directories

        { Resolve-SafeguardDirectoryId -Appliance "fake" -AccessToken "fake" -Insecure "nonexistent" } |
            Should -Throw "*Unable to find directory*"
    }

    It 'Throws with correct count when multiple directories match' {
        $multipleResults = @(
            [PSCustomObject]@{ Id = 1; Name = "dir1" },
            [PSCustomObject]@{ Id = 2; Name = "dir2" }
        )

        Mock Invoke-SafeguardMethod {
            $multipleResults
        } -ModuleName directories

        { Resolve-SafeguardDirectoryId -Appliance "fake" -AccessToken "fake" -Insecure "ambiguous" } |
            Should -Throw "*Found 2 directories*"
    }
}

Describe 'Resolve-SafeguardDirectoryIdentityProviderId - single result handling' {
    It 'Returns correct ID when API returns a single identity provider' {
        $singleIdp = [PSCustomObject]@{ Id = 77; Name = "ad.corp" }

        Mock Invoke-SafeguardMethod {
            $singleIdp
        } -ModuleName directories

        $result = Resolve-SafeguardDirectoryIdentityProviderId -Appliance "fake" -AccessToken "fake" -Insecure "ad.corp"
        $result | Should -Be 77
    }
}

Describe 'Directory resolvers' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName directories {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    It '<Resolver> passes through <Case> without a request' -TestCases @(
        @{ Resolver = 'Resolve-SafeguardDirectoryIdentityProviderId'; Case = 'an integer'; Value = 7 }
        @{ Resolver = 'Resolve-SafeguardDirectoryIdentityProviderId'; Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        @{ Resolver = 'Resolve-SafeguardDirectoryId'; Case = 'an integer'; Value = 7 }
        @{ Resolver = 'Resolve-SafeguardDirectoryId'; Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        @{ Resolver = 'Resolve-SafeguardDirectoryAccountId'; Case = 'an integer'; Value = 7 }
        @{ Resolver = 'Resolve-SafeguardDirectoryAccountId'; Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        & $Resolver $Value | Should -Be 7
        $script:RequestMock.Requests.Count | Should -Be 0
    }

    Context 'Resolve-SafeguardDirectoryIdentityProviderId' {
        It 'falls back from Name to domain name' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET IdentityProviders' = {
                    param($Request)
                    if ($Request.Parameters.Filter -like 'DirectoryProperties*') { [pscustomobject]@{ Id = 78 } }
                }
            }
            Resolve-SafeguardDirectoryIdentityProviderId 'corp.example' | Should -Be 78
            $script:RequestMock.Requests.Parameters.Filter |
                Should -Be @("Name ieq 'corp.example'", "DirectoryProperties.Domains.DomainName ieq 'corp.example'")
        }

        It 'retries with a q search when the filter request fails' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET IdentityProviders' = {
                    param($Request)
                    if ($Request.Parameters.Filter) { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 79 }
                }
            }
            Resolve-SafeguardDirectoryIdentityProviderId 'corp' | Should -Be 79
            $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'corp'
        }

        It 'reports none and ambiguous matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET IdentityProviders' = { } }
            { Resolve-SafeguardDirectoryIdentityProviderId 'corp' } |
                Should -Throw "Unable to find directory identity provider matching 'corp'"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET IdentityProviders' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } }
            }
            { Resolve-SafeguardDirectoryIdentityProviderId 'corp' } |
                Should -Throw "Found 2 directory identity providers matching 'corp'"
        }
    }

    Context 'Resolve-SafeguardDirectoryId' {
        It 'searches directory assets by Name, NetworkAddress, then domain name' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Assets' = { } }
            { Resolve-SafeguardDirectoryId 'corp' } | Should -Throw "Unable to find directory matching 'corp'"
            $script:RequestMock.Requests.Parameters.filter | Should -Be @(
                "IsDirectory eq true and Name ieq 'corp'"
                "IsDirectory eq true and NetworkAddress ieq 'corp'"
                "IsDirectory eq true and DirectoryAssetProperties.Domains.DomainName ieq 'corp'"
            )
        }

        It 'propagates filter errors without a q search' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Assets' = { throw 'filter rejected' } }
            { Resolve-SafeguardDirectoryId 'corp' } | Should -Throw '*filter rejected*'
            $script:RequestMock.Requests.Count | Should -Be 1
        }
    }

    Context 'Resolve-SafeguardDirectoryAccountId' {
        It 'searches <Path> <Case>' -TestCases @(
            @{ Case = 'without a directory'; Arguments = @{}; Path = 'AssetAccounts' }
            @{ Case = 'on a directory'; Arguments = @{ DirectoryId = 4 }; Path = 'Assets/4/Accounts' }
        ) {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { [pscustomobject]@{ Id = 44 } } }
            Resolve-SafeguardDirectoryAccountId 'svc' @Arguments | Should -Be 44
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'svc'"
        }

        It 'retries with a q search when the filter request fails' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetAccounts' = {
                    param($Request)
                    if ($Request.Parameters.filter) { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 45 }
                }
            }
            Resolve-SafeguardDirectoryAccountId 'svc' | Should -Be 45
            $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'svc'
        }

        It 'reports none and ambiguous matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetAccounts' = { } }
            { Resolve-SafeguardDirectoryAccountId 'svc' } | Should -Throw "Unable to find account matching 'svc'"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetAccounts' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } }
            }
            { Resolve-SafeguardDirectoryAccountId 'svc' } | Should -Throw "Found 2 accounts matching 'svc'"
        }
    }

    Context 'Resolve-SafeguardDirectoryAccountTarget' {
        BeforeEach {
            Mock Resolve-SafeguardAssetId -ModuleName directories { 4 }
            Mock Resolve-SafeguardAssetAccountId -ModuleName directories { 44 }
            Mock Test-SafeguardDirectoryParentAsset -ModuleName directories { $true }
        }

        It 'resolves the account within the specified directory' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetAccounts/44' = { [pscustomobject]@{ Id = 44; Name = 'svc'; Asset = [pscustomobject]@{ Id = 4 } } }
            }
            $target = Resolve-SafeguardDirectoryAccountTarget 'svc' -Directory 'corp'
            $target.AccountId | Should -Be 44
            $target.DirectoryId | Should -Be 4
            $target.ParentId | Should -Be 4
            $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id,Name,Asset.Id'
            Should -Invoke Resolve-SafeguardAssetAccountId -ModuleName directories -Times 1 -Exactly -ParameterFilter { $AssetId -eq 4 }
            Should -Invoke Test-SafeguardDirectoryParentAsset -ModuleName directories -Times 2 -Exactly
        }

        It 'uses the account parent when no directory is specified' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetAccounts/44' = { [pscustomobject]@{ Id = 44; Name = 'svc'; Asset = [pscustomobject]@{ Id = 6 } } }
            }
            $target = Resolve-SafeguardDirectoryAccountTarget 44
            $target.DirectoryId | Should -BeNullOrEmpty
            $target.ParentId | Should -Be 6
            Should -Invoke Resolve-SafeguardAssetId -ModuleName directories -Times 0 -Exactly
        }

        It 'rejects an account whose parent is a different directory' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetAccounts/44' = { [pscustomobject]@{ Id = 44; Name = 'svc'; Asset = [pscustomobject]@{ Id = 6 } } }
            }
            { Resolve-SafeguardDirectoryAccountTarget 'svc' -Directory 'corp' } |
                Should -Throw "Account 'svc' (Id=44) does not belong to directory (Id=4)"
        }

        It 'throws when the parent asset cannot be read' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetAccounts/44' = { [pscustomobject]@{ Id = 44 } } }
            { Resolve-SafeguardDirectoryAccountTarget 44 } | Should -Throw 'Unable to determine the parent asset of account (Id=44)'
        }
    }
}
