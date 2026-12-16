# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath deleted | ForEach-Object { Import-Module $_ }
}

Describe 'Deleted object resolvers' {
    BeforeDiscovery {
        $script:Resolvers = @(
            @{ Resolver = 'Resolve-SafeguardDeletedAssetId'; Path = 'Deleted/Assets'; Noun = 'asset'; Nouns = 'assets'
               Suffix = ' in deleted assets'; Filters = @("Name ieq 'x'", "NetworkAddress ieq 'x'") }
            @{ Resolver = 'Resolve-SafeguardDeletedAssetAccountId'; Path = 'Deleted/AssetAccounts'; Noun = 'asset account'; Nouns = 'asset accounts'
               Suffix = ' in deleted asset accounts'; Filters = @("Name ieq 'x'") }
            @{ Resolver = 'Resolve-SafeguardDeletedUserId'; Path = 'Deleted/Users'; Noun = 'user'; Nouns = 'users'
               Suffix = ' in deleted users'; Filters = @("Name ieq 'x' or DisplayName ieq 'x'") }
        )
    }

    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName deleted {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
    }

    Context '<Resolver>' -ForEach $script:Resolvers {
        It 'checks that <Case> exists' -TestCases @(
            @{ Case = 'an integer ID'; Value = 7 }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        ) {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { [pscustomobject]@{ Id = 7 } } }
            & $Resolver $Value | Should -Be 7
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly 'Id eq 7'
        }

        It 'throws when an ID is not deleted' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { } }
            { & $Resolver 7 } | Should -Throw "Unable to find $Noun matching '7'$Suffix"
        }

        It 'resolves a single unwrapped result by name' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { [pscustomobject]@{ Id = 42 } } }
            & $Resolver 'x' | Should -Be 42
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly $Filters[0]
            $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id'
        }

        It 'tries each name filter and reports no match' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { } }
            { & $Resolver 'x' } | Should -Throw "Unable to find $Noun matching 'x'$Suffix"
            $script:RequestMock.Requests.Parameters.filter | Should -Be $Filters
        }

        It 'retries with a q search when the filter request fails' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                "Core GET $Path" = {
                    param($Request)
                    if ($Request.Parameters.filter) { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 43 }
                }
            }
            & $Resolver 'x' | Should -Be 43
            $script:RequestMock.Requests[-1].Parameters.q | Should -BeExactly 'x'
        }

        It 'throws with the count when the name is ambiguous' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } } }
            { & $Resolver 'x' } | Should -Throw "Found 2 $Nouns matching 'x'$Suffix"
        }
    }
}
