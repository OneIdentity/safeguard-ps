# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath sg-utilities, users, groups, policies | ForEach-Object { Import-Module $_ }
}

# Qualified asset\account and entitlement\policy names are covered in _common/qualified-names.Tests.ps1.
Describe 'Policy resolvers' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName policies {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    It '<Resolver> passes through <Case> without a request' -TestCases @(
        @{ Resolver = 'Resolve-SafeguardPolicyAssetId'; Case = 'an integer'; Value = 7 }
        @{ Resolver = 'Resolve-SafeguardPolicyAssetId'; Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        @{ Resolver = 'Resolve-SafeguardPolicyAccountId'; Case = 'an integer'; Value = 7 }
        @{ Resolver = 'Resolve-SafeguardPolicyAccountId'; Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        @{ Resolver = 'Resolve-SafeguardAccessPolicyId'; Case = 'an integer'; Value = 7 }
        @{ Resolver = 'Resolve-SafeguardAccessPolicyId'; Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        @{ Resolver = 'Resolve-SafeguardAccessPolicyCopySourceId'; Case = 'an integer'; Value = 7 }
        @{ Resolver = 'Resolve-SafeguardAccessPolicyCopySourceId'; Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        & $Resolver $Value | Should -Be 7
        $script:RequestMock.Requests.Count | Should -Be 0
    }

    Context 'Resolve-SafeguardPolicyAssetId' {
        It 'falls back from Name to NetworkAddress with escaped exact matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET PolicyAssets' = {
                    param($Request)
                    if ($Request.Parameters.filter -like 'Name*') { [pscustomobject]@{ Id = 1; Name = "O'Brien srv"; NetworkAddress = 'x' } }
                    else { [pscustomobject]@{ Id = 42; Name = 'other'; NetworkAddress = "o'brien" } }
                }
            }
            Resolve-SafeguardPolicyAssetId "O'Brien" | Should -Be 42
            $script:RequestMock.Requests.Parameters.filter | Should -Be @("Name ieq 'O\'Brien'", "NetworkAddress ieq 'O\'Brien'")
        }

        It 'reports none and ambiguous matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET PolicyAssets' = { } }
            { Resolve-SafeguardPolicyAssetId 'srv' } | Should -Throw "Unable to find policy asset matching 'srv'"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET PolicyAssets' = { [pscustomobject]@{ Id = 1; Name = 'srv' }; [pscustomobject]@{ Id = 2; Name = 'SRV' } }
            }
            { Resolve-SafeguardPolicyAssetId 'srv' } | Should -Throw "Found 2 policy assets matching 'srv'"
        }
    }

    Context 'Resolve-SafeguardPolicyAccountId' {
        It 'scopes a plain name to -AssetId' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET PolicyAccounts' = { [pscustomobject]@{ Id = 44; Name = 'root'; Asset = [pscustomobject]@{ Id = 4 } } }
            }
            Resolve-SafeguardPolicyAccountId -AssetId 4 'root' | Should -Be 44
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Asset.Id eq 4 and Name ieq 'root'"
        }

        It 'rejects a qualified name for a different asset than -AssetId' {
            Mock Resolve-SafeguardPolicyAssetId -ModuleName policies { 5 }
            { Resolve-SafeguardPolicyAccountId -AssetId 4 'srv\root' } |
                Should -Throw "Qualified account 'srv\root' does not belong to the specified asset Id 4"
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'reports none and ambiguous matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET PolicyAccounts' = { } }
            { Resolve-SafeguardPolicyAccountId 'root' } | Should -Throw "Unable to find policy account matching 'root'"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET PolicyAccounts' = {
                    [pscustomobject]@{ Id = 1; Name = 'root'; Asset = [pscustomobject]@{ Id = 4 } }
                    [pscustomobject]@{ Id = 2; Name = 'root'; Asset = [pscustomobject]@{ Id = 5 } }
                }
            }
            { Resolve-SafeguardPolicyAccountId 'root' } | Should -Throw "Found 2 policy accounts matching 'root'"
        }
    }

    Context 'Resolve-SafeguardAccessPolicyId' {
        It 'resolves a single unwrapped policy within an entitlement' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AccessPolicies' = { [pscustomobject]@{ Id = 42 } } }
            Resolve-SafeguardAccessPolicyId -EntitlementId 3 'Admin' | Should -Be 42
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "RoleId eq 3 and Name ieq 'Admin'"
        }

        It 'keeps the entitlement scope when retrying with a q search' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AccessPolicies' = {
                    param($Request)
                    if ($Request.Parameters.filter -like '*Name*') { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 43 }
                }
            }
            Resolve-SafeguardAccessPolicyId -EntitlementId 3 'Admin' | Should -Be 43
            $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'Admin'
            $script:RequestMock.Requests[1].Parameters.filter | Should -BeExactly 'RoleId eq 3'
        }

        It 'reports none and ambiguous matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AccessPolicies' = { } }
            { Resolve-SafeguardAccessPolicyId 'Admin' } | Should -Throw "Unable to find access policy matching 'Admin'"

            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AccessPolicies' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } } }
            { Resolve-SafeguardAccessPolicyId 'Admin' } | Should -Throw "Found 2 access policies matching 'Admin'"
        }

        It 'escapes and exactly matches the name with -RequireExactName' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AccessPolicies' = {
                    [pscustomobject]@{ Id = 1; Name = "o'brien"; RoleId = 3 }
                    [pscustomobject]@{ Id = 2; Name = "O'Brien 2"; RoleId = 3 }
                    [pscustomobject]@{ Id = 3; Name = "O'Brien"; RoleId = 9 }
                }
            }
            Resolve-SafeguardAccessPolicyId -EntitlementId 3 "O'Brien" -RequireExactName | Should -Be 1
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "RoleId eq 3 and Name ieq 'O\'Brien'"
        }

        It 'reports exact-name misses and ambiguity with -RequireExactName' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AccessPolicies' = { } }
            { Resolve-SafeguardAccessPolicyId -EntitlementId 3 'Admin' -RequireExactName } |
                Should -Throw "Unable to find access policy named 'Admin' in entitlement Id 3"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AccessPolicies' = {
                    [pscustomobject]@{ Id = 1; Name = 'Admin'; RoleId = 3; RoleName = 'Ops' }
                    [pscustomobject]@{ Id = 2; Name = 'admin'; RoleId = 4; RoleName = 'Dev' }
                }
            }
            { Resolve-SafeguardAccessPolicyId 'Admin' -RequireExactName } | Should -Throw (
                "Access policy name 'Admin' is ambiguous: Id 1 in entitlement 'Ops' (Id 3); Id 2 in entitlement 'Dev' (Id 4). " +
                'Specify the entitlement or the policy Id')
        }
    }

    Context 'Resolve-SafeguardExactEntitlementId' {
        It 'verifies <Case> by reading the entitlement' -TestCases @(
            @{ Case = 'an integer'; Value = 7 }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        ) {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Roles/7' = { [pscustomobject]@{ Id = 7; Name = 'Ops' } } }
            Resolve-SafeguardExactEntitlementId $Value | Should -Be 7
        }

        It 'reports a missing entitlement ID' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Roles/7' = { throw 'Not found' } }
            { Resolve-SafeguardExactEntitlementId 7 } | Should -Throw 'Unable to find entitlement with Id 7'
        }

        It 'escapes and exactly matches the name' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Roles' = { [pscustomobject]@{ Id = 1; Name = "o'brien" }; [pscustomobject]@{ Id = 2; Name = "O'Brien 2" } }
            }
            Resolve-SafeguardExactEntitlementId "O'Brien" | Should -Be 1
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'O\'Brien'"
        }

        It 'reports none and ambiguous matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Roles' = { } }
            { Resolve-SafeguardExactEntitlementId 'Ops' } | Should -Throw "Unable to find entitlement named 'Ops'"

            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Roles' = { [pscustomobject]@{ Id = 1; Name = 'Ops' }; [pscustomobject]@{ Id = 2; Name = 'OPS' } } }
            { Resolve-SafeguardExactEntitlementId 'Ops' } | Should -Throw "Found 2 entitlements named 'Ops'; specify the entitlement by Id"
        }
    }

    Context 'Resolve-SafeguardAccessPolicyCopySourceId' {
        It 'rejects an empty source' {
            { Resolve-SafeguardAccessPolicyCopySourceId ' ' } | Should -Throw 'Access policy to copy cannot be null or empty'
        }

        It 'resolves an unqualified name across entitlements' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AccessPolicies' = { [pscustomobject]@{ Id = 42; Name = 'Admin'; RoleId = 3 } } }
            Resolve-SafeguardAccessPolicyCopySourceId 'admin' | Should -Be 42
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'admin'"
        }

        It 'reports none and ambiguous unqualified names' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AccessPolicies' = { } }
            { Resolve-SafeguardAccessPolicyCopySourceId 'Admin' } | Should -Throw "Unable to find access policy named 'Admin'"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET AccessPolicies' = {
                    [pscustomobject]@{ Id = 1; Name = 'Admin'; RoleId = 3; RoleName = 'Ops' }
                    [pscustomobject]@{ Id = 2; Name = 'Admin'; RoleId = 4; RoleName = 'Dev' }
                }
            }
            { Resolve-SafeguardAccessPolicyCopySourceId 'Admin' } | Should -Throw (
                "Access policy name 'Admin' is ambiguous: Id 1 in entitlement 'Ops' (Id 3); Id 2 in entitlement 'Dev' (Id 4). " +
                "Specify it as 'entitlement\policy' or by Id")
        }
    }

    Context 'Resolve-SafeguardAccessPolicyApproverSets' {
        BeforeEach {
            Mock Get-SafeguardUser -ModuleName policies { [pscustomobject]@{ Id = 100 + "$UserToGet".Length } }
            Mock Resolve-SafeguardGroupId -ModuleName policies { 20 }
            Mock Get-SafeguardUserGroup -ModuleName policies { [pscustomobject]@{ Id = $GroupToGet } }
        }

        It 'resolves users and exact-name groups into approver sets' {
            $sets = @(Resolve-SafeguardAccessPolicyApproverSets -ApproverSets @(
                @{ RequiredApprovers = '2'; ApproverUsers = 'ab', 'abc'; ApproverGroups = 'Ops' }
                [pscustomobject]@{ RequiredApprovers = 1; ApproverGroups = @('Ops') }
            ))
            $sets.Count | Should -Be 2
            $sets[0].RequiredApprovers | Should -Be 2
            $sets[0].Approvers.Id | Should -Be @(102, 103, 20)
            $sets[0].Approvers.PrincipalKind | Should -Be @('User', 'User', 'Group')
            $sets[1].Approvers.PrincipalKind | Should -Be @('Group')
            Should -Invoke Resolve-SafeguardGroupId -ModuleName policies -Times 2 -Exactly -ParameterFilter {
                $GroupType -eq 'User' -and $Group -eq 'Ops' -and $RequireExactName
            }
        }

        It 'rejects <Case>' -TestCases @(
            @{ Case = 'no sets'; Sets = @(); Message = 'ApproverSets must contain at least one descriptor.' }
            @{ Case = 'a non-descriptor'; Sets = @('Ops'); Message = 'Each approval set must be a descriptor with RequiredApprovers and ApproverUsers and/or ApproverGroups.' }
            @{ Case = 'unknown keys'; Sets = @(@{ RequiredApprovers = 1; Approvers = 'x' }); Message = 'Approval descriptors support only RequiredApprovers, ApproverUsers, and ApproverGroups.' }
            @{ Case = 'a zero quorum'; Sets = @(@{ RequiredApprovers = 0; ApproverUsers = 'a' }); Message = 'RequiredApprovers must be an integer greater than or equal to 1.' }
            @{ Case = 'a boolean quorum'; Sets = @(@{ RequiredApprovers = $true; ApproverUsers = 'a' }); Message = 'RequiredApprovers must be an integer greater than or equal to 1.' }
            @{ Case = 'an empty principal'; Sets = @(@{ RequiredApprovers = 1; ApproverUsers = @(' ') }); Message = 'Approval principals must not be null or empty.' }
            @{ Case = 'no principals'; Sets = @(@{ RequiredApprovers = 1 }); Message = 'Each approval set requires at least one principal.' }
        ) {
            { Resolve-SafeguardAccessPolicyApproverSets -ApproverSets $Sets } | Should -Throw $Message
        }

        It 'rejects a principal that does not resolve uniquely' {
            Mock Get-SafeguardUser -ModuleName policies { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } }
            { Resolve-SafeguardAccessPolicyApproverSets -ApproverSets @(@{ RequiredApprovers = 1; ApproverUsers = 'jdoe' }) } |
                Should -Throw "Unable to resolve approval User 'jdoe' uniquely."
        }
    }

    Context 'Resolve-SafeguardAccessPolicyScopeItems' {
        BeforeEach {
            Mock Resolve-SafeguardPolicyAccountId -ModuleName policies { 11 }
            Mock Resolve-SafeguardPolicyAssetId -ModuleName policies { 12 }
            Mock Get-SafeguardPolicyAccount -ModuleName policies { [pscustomobject]@{ Id = 11 } }
            Mock Get-SafeguardPolicyAsset -ModuleName policies { [pscustomobject]@{ Id = 12 } }
            Mock Resolve-SafeguardGroupId -ModuleName policies { if ($GroupType -eq 'Account') { 13 } else { 14 } }
            Mock Get-SafeguardAccountGroup -ModuleName policies { [pscustomobject]@{ Id = 13 } }
            Mock Get-SafeguardAssetGroup -ModuleName policies { [pscustomobject]@{ Id = 14 } }
        }

        It 'builds typed scope items in account, asset, account group, asset group order' {
            $items = @(Resolve-SafeguardAccessPolicyScopeItems -ScopeAccounts 'root' -ScopeAssets 'srv' -ScopeAccountGroups 'AG' -ScopeAssetGroups 'SG')
            $items.Id | Should -Be @(11, 12, 13, 14)
            $items.ScopeItemType | Should -Be @('Account', 'Asset', 'AccountGroup', 'AssetGroup')
            Should -Invoke Resolve-SafeguardGroupId -ModuleName policies -Times 2 -Exactly -ParameterFilter { $RequireExactName }
        }

        It 'validates only ID inputs with -ValidateIds' {
            $null = Resolve-SafeguardAccessPolicyScopeItems -ScopeAccounts 'root', 11 -ScopeAssets ([pscustomobject]@{ Id = 12 }), 'srv' -ValidateIds
            Should -Invoke Get-SafeguardPolicyAccount -ModuleName policies -Times 1 -Exactly
            Should -Invoke Get-SafeguardPolicyAsset -ModuleName policies -Times 1 -Exactly
        }

        It 'does not validate IDs by default' {
            $null = Resolve-SafeguardAccessPolicyScopeItems -ScopeAccounts 11 -ScopeAssets 12
            Should -Invoke Get-SafeguardPolicyAccount -ModuleName policies -Times 0 -Exactly
            Should -Invoke Get-SafeguardPolicyAsset -ModuleName policies -Times 0 -Exactly
        }
    }
}
