# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath users, groups | ForEach-Object { Import-Module $_ }
}

Describe 'Group resolvers' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName groups {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    Context 'Resolve-SafeguardGroupId' {
        It 'passes through <Case> without a request' -TestCases @(
            @{ Case = 'an integer'; Value = 7; Exact = $false }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 }; Exact = $false }
            @{ Case = 'an integer with -RequireExactName'; Value = 7; Exact = $true }
        ) {
            Resolve-SafeguardGroupId User $Value -RequireExactName:$Exact | Should -Be 7
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'maps group type <Type> to <Path>' -TestCases @(
            @{ Type = 'user'; Path = 'UserGroups' }
            @{ Type = 'ASSET'; Path = 'AssetGroups' }
            @{ Type = 'Account'; Path = 'AccountGroups' }
        ) {
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { [pscustomobject]@{ Id = 42 } } }
            Resolve-SafeguardGroupId $Type 'Ops' | Should -Be 42
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'Ops'"
        }

        It 'escapes apostrophes in the name' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET UserGroups' = { [pscustomobject]@{ Id = 42 } } }
            Resolve-SafeguardGroupId User "O'Brien" | Should -Be 42
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'O\'Brien'"
        }

        It 'reports none and ambiguous matches with the group type' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetGroups' = { } }
            { Resolve-SafeguardGroupId Asset 'Ops' } | Should -Throw "Unable to find asset group matching 'Ops'"

            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetGroups' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } } }
            { Resolve-SafeguardGroupId Asset 'Ops' } | Should -Throw "Found 2 asset groups matching 'Ops'"
        }

        It 'propagates filter errors without a q search' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET UserGroups' = { throw 'filter rejected' } }
            { Resolve-SafeguardGroupId User 'Ops' } | Should -Throw '*filter rejected*'
            $script:RequestMock.Requests.Count | Should -Be 1
        }

        It 'keeps only case-insensitive exact matches with -RequireExactName' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AccountGroups' = { [pscustomobject]@{ Id = 1; Name = 'ops' }; [pscustomobject]@{ Id = 2; Name = 'Ops 2' } }
            }
            Resolve-SafeguardGroupId Account 'Ops' -RequireExactName | Should -Be 1
            $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id,Name'
        }

        It 'reports exact-name misses and ambiguity with -RequireExactName' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET UserGroups' = { [pscustomobject]@{ Id = 1; Name = 'Ops 2' } } }
            { Resolve-SafeguardGroupId User 'Ops' -RequireExactName } | Should -Throw "Unable to find user group named 'Ops'"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET UserGroups' = { [pscustomobject]@{ Id = 1; Name = 'Ops' }; [pscustomobject]@{ Id = 2; Name = 'OPS' } }
            }
            { Resolve-SafeguardGroupId User 'Ops' -RequireExactName } |
                Should -Throw "Found 2 user groups named 'Ops'; specify the group by Id"
        }
    }

    Context 'Resolve-SafeguardUserGroupAuthenticationProviderId' {
        It 'rejects an empty provider' {
            Mock Get-SafeguardAuthenticationProvider -ModuleName groups { throw 'Unexpected lookup' }
            { Resolve-SafeguardUserGroupAuthenticationProviderId '' } |
                Should -Throw 'An authentication provider ID, name, or object must be specified'
        }

        It 'verifies <Case> exists' -TestCases @(
            @{ Case = 'an integer'; Value = 7 }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        ) {
            Mock Get-SafeguardAuthenticationProvider -ModuleName groups { [pscustomobject]@{ Id = 7; Name = 'Local' } }
            Resolve-SafeguardUserGroupAuthenticationProviderId $Value | Should -Be 7
            Should -Invoke Get-SafeguardAuthenticationProvider -ModuleName groups -Times 1 -Exactly -ParameterFilter { $ProviderToGet -eq 7 }
        }

        It 'reports a missing provider ID' {
            Mock Get-SafeguardAuthenticationProvider -ModuleName groups { throw 'Not found' }
            { Resolve-SafeguardUserGroupAuthenticationProviderId 7 } | Should -Throw "Unable to find authentication provider with ID '7'"
        }

        It 'accepts only a case-insensitive exact name match' {
            Mock Get-SafeguardAuthenticationProvider -ModuleName groups {
                [pscustomobject]@{ Id = 7; Name = 'corp.example' }
                [pscustomobject]@{ Id = 8; Name = 'corp.example.sub' }
            }
            Resolve-SafeguardUserGroupAuthenticationProviderId 'CORP.example' | Should -Be 7
        }

        It 'reports similar providers when no name matches exactly' {
            Mock Get-SafeguardAuthenticationProvider -ModuleName groups { [pscustomobject]@{ Id = 8; Name = 'corp.example.sub' } }
            { Resolve-SafeguardUserGroupAuthenticationProviderId 'corp.example' } |
                Should -Throw "Unable to find authentication provider named 'corp.example', similar providers: corp.example.sub (8)"
        }

        It 'reports no providers and ambiguous exact names' {
            Mock Get-SafeguardAuthenticationProvider -ModuleName groups { }
            { Resolve-SafeguardUserGroupAuthenticationProviderId 'corp' } | Should -Throw "Unable to find authentication provider named 'corp'"

            Mock Get-SafeguardAuthenticationProvider -ModuleName groups { [pscustomobject]@{ Id = 1; Name = 'corp' }; [pscustomobject]@{ Id = 2; Name = 'CORP' } }
            { Resolve-SafeguardUserGroupAuthenticationProviderId 'corp' } |
                Should -Throw "Found 2 authentication providers named 'corp', specify the provider ID instead"
        }
    }
}
