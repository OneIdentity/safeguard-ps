# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath assets, directories | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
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
        $singleDirectory = [PSCustomObject]@{ Id = 99; Name = "dc1.test.corp"; NetworkAddress = "10.0.0.2"
            DirectoryAssetProperties = [PSCustomObject]@{ Domains = @([PSCustomObject]@{ DomainName = "test.corp" }) } }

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
            [PSCustomObject]@{ Id = 1; Name = "ambiguous" },
            [PSCustomObject]@{ Id = 2; Name = "AMBIGUOUS" }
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

Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'directories'; Resolver = 'Resolve-SafeguardDirectoryIdentityProviderId'; Path = 'IdentityProviders'
       Fields = @('Name', 'DirectoryProperties.Domains.DomainName'); Noun = 'directory identity provider'; Nouns = 'directory identity providers' }
    @{ Module = 'directories'; Resolver = 'Resolve-SafeguardDirectoryId'; Path = 'Assets'; Prefilter = 'IsDirectory eq true'
       Fields = @('Name', 'NetworkAddress', 'DirectoryAssetProperties.Domains.DomainName'); Noun = 'directory'; Nouns = 'directories' }
    @{ Module = 'directories'; Resolver = 'Resolve-SafeguardDirectoryAccountId'; Path = 'AssetAccounts'; Fields = @('Name')
       Noun = 'account'; Nouns = 'accounts' }
    @{ Module = 'directories'; Resolver = 'Resolve-SafeguardDirectoryAccountId -DirectoryId 4'; Path = 'Assets/4/Accounts'; Fields = @('Name')
       Noun = 'account'; Nouns = 'accounts'; Scope = ' on directory (Id=4)'; Arguments = @{ DirectoryId = 4 } }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe 'Directory resolvers' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName directories {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    It '<Resolver> matches any of several domain names' -TestCases @(
        @{ Resolver = 'Resolve-SafeguardDirectoryIdentityProviderId'; Path = 'IdentityProviders'; Property = 'DirectoryProperties' }
        @{ Resolver = 'Resolve-SafeguardDirectoryId'; Path = 'Assets'; Property = 'DirectoryAssetProperties' }
    ) {
        $script:Property = $Property
        $script:RequestMock = New-SgPsUnitRequestMock @{
            "Core GET $Path" = {
                param($Request)
                if ($Request.Parameters.filter -like '*DomainName ieq*') {
                    [pscustomobject]@{
                        Id = 42; Name = 'Corp'
                        $script:Property = [pscustomobject]@{
                            Domains = @([pscustomobject]@{ DomainName = 'corp.example' }, [pscustomobject]@{ DomainName = 'child.corp.example' })
                        }
                    }
                }
            }
        }
        & $Resolver 'CHILD.corp.example' | Should -Be 42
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
