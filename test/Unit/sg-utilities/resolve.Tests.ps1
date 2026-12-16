# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath assetpartitions, assets, directories, sg-utilities | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}

Describe 'Shared resolvers' {
    BeforeEach {
        Set-SgPsUnitSession
        foreach ($module in 'assets', 'directories', 'sg-utilities') {
            Mock Invoke-SafeguardMethod -ModuleName $module {
                Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
            }
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    Context 'Asset and account fallbacks to directories' {
        It 'Resolve-SafeguardAssetId passes through <Case> without a request' -TestCases @(
            @{ Case = 'an integer'; Value = 7 }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        ) {
            sg-utilities\Resolve-SafeguardAssetId $Value | Should -Be 7
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'Resolve-SafeguardAssetId resolves a directory when no asset matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Assets' = {
                    param($Request)
                    if ($Request.Parameters.filter -like 'IsDirectory eq true and Name*') { [pscustomobject]@{ Id = 42 } }
                }
            }
            sg-utilities\Resolve-SafeguardAssetId 'corp' | Should -Be 42
        }

        It 'Resolve-SafeguardAssetId reports when neither an asset nor a directory matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Assets' = { } }
            { sg-utilities\Resolve-SafeguardAssetId 'corp' } | Should -Throw "Cannot determine asset ID for 'corp'"
        }

        It 'Resolve-SafeguardAccountIdWithoutAssetId returns a single unwrapped asset account' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetAccounts' = { [pscustomobject]@{ Id = 44 } } }
            Resolve-SafeguardAccountIdWithoutAssetId 'root' | Should -Be 44
            $script:RequestMock.Requests.Count | Should -Be 1
        }

        It 'Resolve-SafeguardAccountIdWithoutAssetId retries through directory accounts' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetAccounts' = {
                    param($Request)
                    if ($script:RequestMock.Requests.Count -gt 1) { [pscustomobject]@{ Id = 45 } }
                }
            }
            Resolve-SafeguardAccountIdWithoutAssetId 'svc' | Should -Be 45
            $script:RequestMock.Requests.Count | Should -Be 2
        }

        It 'Resolve-SafeguardAccountIdWithoutAssetId reports when no account matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetAccounts' = { } }
            { Resolve-SafeguardAccountIdWithoutAssetId 'svc' } | Should -Throw "Cannot determine account ID for 'svc'"
        }

        It 'Resolve-SafeguardAccountIdWithAssetId searches the asset, then the directory, accounts' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Assets/4/Accounts' = {
                    param($Request)
                    if ($script:RequestMock.Requests.Count -gt 1) { [pscustomobject]@{ Id = 46 } }
                }
            }
            Resolve-SafeguardAccountIdWithAssetId 4 'svc' | Should -Be 46
            $script:RequestMock.Requests.RelativeUrl | Should -Be @('Assets/4/Accounts', 'Assets/4/Accounts')
        }
    }

    Context 'Resolve-ReasonCodeId' {
        It 'passes through <Case> without a request' -TestCases @(
            @{ Case = 'an integer'; Value = 7 }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        ) {
            Resolve-ReasonCodeId $Value | Should -Be 7
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'resolves a single unwrapped reason code by name' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET ReasonCodes' = { [pscustomobject]@{ Id = 42 } } }
            Resolve-ReasonCodeId 'Audit' | Should -Be 42
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'Audit'"
        }

        It 'retries with a q search when the filter request fails' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET ReasonCodes' = {
                    param($Request)
                    if ($Request.Parameters.filter) { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 43 }
                }
            }
            Resolve-ReasonCodeId 'Audit' | Should -Be 43
            $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'Audit'
        }

        It 'reports none and ambiguous matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET ReasonCodes' = { } }
            { Resolve-ReasonCodeId 'Audit' } | Should -Throw "Unable to find reason code registration matching 'Audit'"

            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET ReasonCodes' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } } }
            { Resolve-ReasonCodeId 'Audit' } | Should -Throw "Found 2 reason code registration matching 'Audit'"
        }
    }

    Context 'Resolve-DomainNameFromIdentityProvider' {
        BeforeEach {
            Mock Write-Host -ModuleName sg-utilities { }
        }

        It 'returns the domain of a <Case>' -TestCases @(
            @{ Case = 'single domain'; Provider = [pscustomobject]@{ DirectoryProperties = [pscustomobject]@{ Domains = [pscustomobject]@{ DomainName = 'corp.example' } } } }
            @{ Case = 'one-element domain list'; Provider = [pscustomobject]@{ DirectoryProperties = [pscustomobject]@{ Domains = @([pscustomobject]@{ DomainName = 'corp.example' }) } } }
            @{ Case = 'legacy Domains property'; Provider = [pscustomobject]@{ Domains = [pscustomobject]@{ DomainName = 'corp.example' } } }
        ) {
            Mock Get-SafeguardDirectoryIdentityProvider -ModuleName sg-utilities { $Provider }
            Resolve-DomainNameFromIdentityProvider -IdentityProvider 'corp' | Should -BeExactly 'corp.example'
        }

        It 'selects the domain matching the provider name from several domains' {
            Mock Get-SafeguardDirectoryIdentityProvider -ModuleName sg-utilities {
                [pscustomobject]@{ DirectoryProperties = [pscustomobject]@{ Domains = @(
                    [pscustomobject]@{ DomainName = 'corp.example' }
                    [pscustomobject]@{ DomainName = 'sub.corp.example' }
                ) } }
            }
            Mock Read-Host -ModuleName sg-utilities { throw 'Unexpected prompt' }
            Resolve-DomainNameFromIdentityProvider -IdentityProvider 'SUB.corp.example' | Should -BeExactly 'sub.corp.example'
        }

        It 'prompts for a domain when several exist and none matches the provider name' {
            Mock Get-SafeguardDirectoryIdentityProvider -ModuleName sg-utilities {
                [pscustomobject]@{ DirectoryProperties = [pscustomobject]@{ Domains = @(
                    [pscustomobject]@{ DomainName = 'a.example' }
                    [pscustomobject]@{ DomainName = 'b.example' }
                ) } }
            }
            Mock Read-Host -ModuleName sg-utilities { '1' }
            Resolve-DomainNameFromIdentityProvider -IdentityProvider 'corp' | Should -BeExactly 'b.example'
            Should -Invoke Read-Host -ModuleName sg-utilities -Times 1 -Exactly
        }

        It 'returns nothing when the provider is not found' {
            Mock Get-SafeguardDirectoryIdentityProvider -ModuleName sg-utilities { }
            Resolve-DomainNameFromIdentityProvider -IdentityProvider 'corp' | Should -BeNullOrEmpty
        }
    }

    Context 'Resolve-SafeguardAssignedPrincipalUser' {
        BeforeEach {
            Mock Get-SafeguardAssignmentCollection -ModuleName sg-utilities {
                if ($RelativeUrl -eq 'UserGroups/20/Members') {
                    [pscustomobject]@{ Id = 2 }
                    [pscustomobject]@{ Id = 3 }
                }
                elseif ($RelativeUrl -eq 'Identities') {
                    $Parameters.filter | Should -BeExactly 'Id in [2,3]'
                    [pscustomobject]@{ Id = 2; PrincipalKind = 'User'; Name = 'b' }
                    [pscustomobject]@{ Id = 3; PrincipalKind = 'User'; Name = 'c' }
                }
                else { throw "Unexpected request: $RelativeUrl" }
            }
            $script:Context = @{ Role = 'Approver'; PolicyId = 5; EntitlementId = 6; SetIndex = 0 }
        }

        It 'expands direct and group grants into sorted users' {
            $cache = @{}
            $users = @(Resolve-SafeguardAssignedPrincipalUser -GrantContext $script:Context -Cache $cache -Principals @(
                [pscustomobject]@{ Id = 3; PrincipalKind = 'User'; Name = 'c' }
                [pscustomobject]@{ Id = 20; PrincipalKind = 'Group'; Name = 'Ops' }
            ))
            $users.Id | Should -Be @(2, 3)
            $users[0].Grants.Source | Should -Be @('Group')
            $users[1].Grants.Source | Should -Be @('Direct', 'Group')
            $users[1].Grants[1].GroupName | Should -BeExactly 'Ops'
            $users[1].Grants[0].PolicyId | Should -Be 5
            $cache['Groups'][20] | Should -Be @(2, 3)
        }

        It 'reuses cached group members and identities' {
            $cache = @{}
            $principal = [pscustomobject]@{ Id = 20; PrincipalKind = 'Group'; Name = 'Ops' }
            $null = Resolve-SafeguardAssignedPrincipalUser -GrantContext $script:Context -Cache $cache -Principals $principal
            $null = Resolve-SafeguardAssignedPrincipalUser -GrantContext $script:Context -Cache $cache -Principals $principal
            Should -Invoke Get-SafeguardAssignmentCollection -ModuleName sg-utilities -Times 2 -Exactly
        }

        It 'strips required fields the caller did not request' {
            $users = @(Resolve-SafeguardAssignedPrincipalUser -GrantContext $script:Context -Cache @{} -Fields Name -Principals @(
                [pscustomobject]@{ Id = 20; PrincipalKind = 'Group'; Name = 'Ops' }
            ))
            $users[0].PSObject.Properties.Name | Should -Be @('Name', 'Grants')
            Should -Invoke Get-SafeguardAssignmentCollection -ModuleName sg-utilities -Times 1 -Exactly -ParameterFilter {
                $RelativeUrl -eq 'Identities' -and $Parameters.fields -eq 'Name,Id,PrincipalKind'
            }
        }

        It 'rejects an unexpected principal kind' {
            { Resolve-SafeguardAssignedPrincipalUser -GrantContext $script:Context -Cache @{} -Principals ([pscustomobject]@{ Id = 9; PrincipalKind = 'Role' }) } |
                Should -Throw "Unable to expand assigned Approver principal Id 9 with unexpected PrincipalKind 'Role'"
        }
    }
}
