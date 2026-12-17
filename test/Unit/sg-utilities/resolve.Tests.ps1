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
Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'sg-utilities'; Resolver = 'Resolve-ReasonCodeId'; Path = 'ReasonCodes'; Fields = @('Name')
       Noun = 'reason code'; Nouns = 'reason codes' }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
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

    Context 'Resolve-SafeguardAssetOrDirectoryId' {
        It 'passes through ID <Label> without a request' -TestCases @(
            @{ Label = '7'; Value = 7 }
            @{ Label = "'7'"; Value = '7' }
            @{ Label = 'object Id 7'; Value = [pscustomobject]@{ Id = 7 } }
        ) {
            Resolve-SafeguardAssetOrDirectoryId $Value | Should -Be 7
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'resolves a directory when no asset matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Assets' = {
                    param($Request)
                    if ($Request.Parameters.filter -like 'IsDirectory eq true and Name*') { [pscustomobject]@{ Id = 42; Name = 'corp' } }
                    else { [pscustomobject]@{ Id = 1; Name = 'corp2'; NetworkAddress = 'corp2' } }
                }
            }
            Resolve-SafeguardAssetOrDirectoryId 'corp' | Should -Be 42
        }

        It 'reports when neither an asset nor a directory matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Assets' = { } }
            $thrown = { Resolve-SafeguardAssetOrDirectoryId 'corp' } | Should -Throw "Unable to find asset or directory matching 'corp'" -PassThru
            $thrown.Exception | Should -BeOfType ([System.Management.Automation.ItemNotFoundException])
        }

        It 'does not fall back to directories when <Case>' -TestCases @(
            @{ Case = 'the asset name is ambiguous'; Expected = "Found 2 assets matching 'corp'; specify the asset by Id"
               Response = { [pscustomobject]@{ Id = 1; Name = 'corp' }; [pscustomobject]@{ Id = 2; Name = 'CORP' } } }
            @{ Case = 'the asset request fails'; Expected = '*Forbidden*'; Response = { throw 'Forbidden' } }
        ) {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Assets' = $Response }
            { Resolve-SafeguardAssetOrDirectoryId 'corp' } | Should -Throw $Expected
            $script:RequestMock.Requests.Count | Should -Be 1
        }
    }

    Context 'Account fallbacks to directory accounts' {
        It 'Resolve-SafeguardAccountIdWithoutAssetId returns a single unwrapped asset account' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetAccounts' = { [pscustomobject]@{ Id = 44; Name = 'root' } } }
            Resolve-SafeguardAccountIdWithoutAssetId 'root' | Should -Be 44
            $script:RequestMock.Requests.Count | Should -Be 1
        }

        It 'Resolve-SafeguardAccountIdWithoutAssetId retries through directory accounts' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AssetAccounts' = {
                    param($Request)
                    if ($script:RequestMock.Requests.Count -gt 1) { [pscustomobject]@{ Id = 45; Name = 'svc' } }
                }
            }
            Resolve-SafeguardAccountIdWithoutAssetId 'svc' | Should -Be 45
            $script:RequestMock.Requests.Count | Should -Be 2
        }

        It 'Resolve-SafeguardAccountIdWithoutAssetId reports when no account matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AssetAccounts' = { } }
            { Resolve-SafeguardAccountIdWithoutAssetId 'svc' } | Should -Throw "Unable to find account named 'svc'"
        }

        It 'Resolve-SafeguardAccountIdWithAssetId searches the asset, then the directory, accounts' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Assets/4/Accounts' = {
                    param($Request)
                    if ($script:RequestMock.Requests.Count -gt 1) { [pscustomobject]@{ Id = 46; Name = 'svc' } }
                }
            }
            Resolve-SafeguardAccountIdWithAssetId 4 'svc' | Should -Be 46
            $script:RequestMock.Requests.RelativeUrl | Should -Be @('Assets/4/Accounts', 'Assets/4/Accounts')
        }

        It 'Resolve-SafeguardAccountIdWithAssetId reports the asset scope when nothing matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Assets/4/Accounts' = { } }
            { Resolve-SafeguardAccountIdWithAssetId 4 'svc' } | Should -Throw "Unable to find account named 'svc' on asset (Id=4)"
        }

        It '<Resolver> does not fall back when the account name is ambiguous' -TestCases @(
            @{ Resolver = 'Resolve-SafeguardAccountIdWithoutAssetId'; Path = 'AssetAccounts'; Invoke = { Resolve-SafeguardAccountIdWithoutAssetId 'svc' } }
            @{ Resolver = 'Resolve-SafeguardAccountIdWithAssetId'; Path = 'Assets/4/Accounts'; Invoke = { Resolve-SafeguardAccountIdWithAssetId 4 'svc' } }
        ) {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                "Core GET $Path" = { [pscustomobject]@{ Id = 1; Name = 'svc' }; [pscustomobject]@{ Id = 2; Name = 'SVC' } }
            }
            { & $Invoke } | Should -Throw 'Found 2 accounts named*'
            $script:RequestMock.Requests.Count | Should -Be 1
        }

        It '<Resolver> does not accept an ID outside the session partition through the directory fallback' -TestCases @(
            @{ Resolver = 'Resolve-SafeguardAssetOrDirectoryId'; Path = 'AssetPartitions/5/Assets'; Noun = 'asset'
               Invoke = { Resolve-SafeguardAssetOrDirectoryId 9 } }
            @{ Resolver = 'Resolve-SafeguardAccountIdWithoutAssetId'; Path = 'AssetPartitions/5/Accounts'; Noun = 'account'
               Invoke = { Resolve-SafeguardAccountIdWithoutAssetId 9 } }
            @{ Resolver = 'Resolve-SafeguardAccountIdWithAssetId'; Path = 'AssetPartitions/5/Accounts'; Noun = 'account'
               Invoke = { Resolve-SafeguardAccountIdWithAssetId 4 9 } }
        ) {
            Set-SgPsUnitSession @{ Appliance = '192.0.2.10'; AccessToken = 'unit-test-token'; AssetPartitionId = 5 }
            $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { } }
            { & $Invoke } | Should -Throw "Unable to find $Noun with Id '9' in asset partition (Id=5)"
            @($script:RequestMock.Requests.RelativeUrl) | Should -Be @($Path)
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
