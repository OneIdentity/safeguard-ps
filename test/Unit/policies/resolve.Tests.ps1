# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath sg-utilities, users, groups, policies | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
BeforeDiscovery {
    $policy = @{ Module = 'policies'; Path = 'AccessPolicies'; Fields = @('Name'); Noun = 'access policy'; Nouns = 'access policies'
                 Extra = @{ RoleId = 3; RoleName = 'Ops' } }
    $ambiguous = "Access policy name '<name>' is ambiguous: Id 1 in entitlement 'Ops' (Id 3); Id 2 in entitlement 'Ops' (Id 3). "
    $script:Specs = @(
        @{ Module = 'policies'; Resolver = 'Resolve-SafeguardPolicyAssetId'; Path = 'PolicyAssets'; Fields = @('Name', 'NetworkAddress')
           Noun = 'policy asset'; Nouns = 'policy assets' }
        @{ Module = 'policies'; Resolver = 'Resolve-SafeguardPolicyAccountId'; Path = 'PolicyAccounts'; Fields = @('Name')
           Noun = 'policy account'; Nouns = 'policy accounts' }
        @{ Module = 'policies'; Resolver = 'Resolve-SafeguardPolicyAccountId -AssetId 4'; Path = 'PolicyAccounts'; Fields = @('Name')
           Noun = 'policy account'; Nouns = 'policy accounts'; Prefilter = 'Asset.Id eq 4'; Extra = @{ 'Asset.Id' = 4 }
           Scope = ' on policy asset (Id=4)'; Arguments = @{ AssetId = 4 } }
        $policy + @{ Resolver = 'Resolve-SafeguardAccessPolicyId'; AmbiguousMessage = $ambiguous + 'Specify the entitlement or the policy Id' }
        $policy + @{ Resolver = 'Resolve-SafeguardAccessPolicyId -RequireExactName'; Arguments = @{ RequireExactName = $true }
                     AmbiguousMessage = $ambiguous + 'Specify the entitlement or the policy Id' }
        $policy + @{ Resolver = 'Resolve-SafeguardAccessPolicyId -EntitlementId 3'; Arguments = @{ EntitlementId = 3 }
                     Prefilter = 'RoleId eq 3'; Scope = ' in entitlement Id 3'
                     AmbiguousMessage = $ambiguous + 'Specify the entitlement or the policy Id' }
        $policy + @{ Resolver = 'Resolve-SafeguardAccessPolicyCopySourceId'
                     AmbiguousMessage = $ambiguous + "Specify it as 'entitlement\policy' or by Id" }
        @{ Module = 'policies'; Resolver = 'Resolve-SafeguardExactEntitlementId'; Path = 'Roles'; Fields = @('Name')
           Noun = 'entitlement'; Nouns = 'entitlements' }
    )
}

# Qualified asset\account and entitlement\policy names are also covered in _common/qualified-names.Tests.ps1.
Describe '<Resolver> contract' -ForEach $script:Specs {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe 'Policy resolvers' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName policies {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    Context 'Resolve-SafeguardPolicyAccountId' {
        It 'rejects a qualified name for a different asset than -AssetId' {
            Mock Resolve-SafeguardPolicyAssetId -ModuleName policies { 5 }
            { Resolve-SafeguardPolicyAccountId -AssetId 4 'srv\root' } |
                Should -Throw "Qualified account 'srv\root' does not belong to the specified asset Id 4"
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'names the qualifying asset when a qualified account is missing' {
            Mock Resolve-SafeguardPolicyAssetId -ModuleName policies { 5 }
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET PolicyAccounts' = { } }
            { Resolve-SafeguardPolicyAccountId 'srv\root' } | Should -Throw "Unable to find policy account named 'root' on policy asset 'srv'"
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Asset.Id eq 5 and Name ieq 'root'"
        }
    }

    Context 'Resolve-SafeguardAccessPolicyCopySourceId' {
        It 'names the qualifying entitlement when a qualified policy is missing' {
            Mock Resolve-SafeguardExactEntitlementId -ModuleName policies { 7 }
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET AccessPolicies' = { } }
            { Resolve-SafeguardAccessPolicyCopySourceId 'Ops\Admin' } | Should -Throw "Unable to find access policy named 'Admin' in entitlement 'Ops'"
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
