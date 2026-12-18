# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

$policyAccount = @{ Id = 77; Name = 'jdoe-adm'; Asset = @{ Id = 50; Name = 'corp.test' } }
$otherAccount = @{ Id = 78; Name = 'other-adm'; Asset = @{ Id = 50; Name = 'corp.test' } }
$policyAccountRead = @{ Route = 'GET PolicyAccounts/77'; Response = $policyAccount }
$userRead = @{ Route = 'GET Users/17'; Response = @{ Id = 17; Name = 'jdoe' } }
$sourcePolicy = @{
    Id = 12; Name = 'Linux Password'; RoleId = 3; RoleName = 'Prod'; Priority = 1; CreatedByUserId = 1
    Description = 'Source'; ExpirationDate = $null
    RequesterProperties = @{ RequireReasonCode = $true }; ApproverProperties = @{ RequireApproval = $false }
    AccessRequestProperties = @{ AccessRequestType = 'Password'; AllowSimultaneousAccess = $false }
    ScopeItems = @(@{ Id = 21; ScopeItemType = 'Account' }); ApproverSets = @(); ReasonCodes = @(@{ Id = 4 })
}

Describe 'Policy request shape' -ForEach @(@{
    Modules = @('policies', 'users')
    Cases = @(
        @{
            Case = 'Add-SafeguardUserLinkedAccount puts the account as the only linked account'
            Invoke = { Add-SafeguardUserLinkedAccount 17 50 77 }
            Requests = @(
                $policyAccountRead
                $userRead
                @{ Route = 'GET Users/17/LinkedPolicyAccounts'; Response = @() }
                @{ Route = 'PUT Users/17/LinkedPolicyAccounts'; Body = @($policyAccount) }
            )
        }
        @{
            Case = 'Add-SafeguardUserLinkedAccount appends to one existing linked account'
            Invoke = { Add-SafeguardUserLinkedAccount 17 50 77 }
            Requests = @(
                $policyAccountRead
                $userRead
                @{ Route = 'GET Users/17/LinkedPolicyAccounts'; Response = @($otherAccount) }
                @{ Route = 'PUT Users/17/LinkedPolicyAccounts'; Body = @($otherAccount, $policyAccount) }
            )
        }
        @{
            Case = 'Add-SafeguardUserLinkedAccount appends to two existing linked accounts'
            Invoke = { Add-SafeguardUserLinkedAccount 17 50 77 }
            Requests = @(
                $policyAccountRead
                $userRead
                @{ Route = 'GET Users/17/LinkedPolicyAccounts'; Response = @($otherAccount, @{ Id = 79; Name = 'third'; Asset = @{ Id = 51 } }) }
                @{ Route = 'PUT Users/17/LinkedPolicyAccounts'; Body = @($otherAccount, @{ Id = 79; Name = 'third'; Asset = @{ Id = 51 } }, $policyAccount) }
            )
        }
        @{
            Case = 'Remove-SafeguardUserLinkedAccount keeps the other linked accounts'
            Invoke = { Remove-SafeguardUserLinkedAccount 17 50 77 }
            Requests = @(
                $policyAccountRead
                $userRead
                @{ Route = 'GET Users/17/LinkedPolicyAccounts'; Response = @($otherAccount, $policyAccount) }
                @{ Route = 'PUT Users/17/LinkedPolicyAccounts'; Body = @($otherAccount) }
            )
        }
        @{
            Case = 'Remove-SafeguardUserLinkedAccount clears the last linked account with an empty JSON array'
            Invoke = { Remove-SafeguardUserLinkedAccount 17 50 77 }
            Requests = @(
                $policyAccountRead
                $userRead
                @{ Route = 'GET Users/17/LinkedPolicyAccounts'; Response = @($policyAccount) }
                @{ Route = 'PUT Users/17/LinkedPolicyAccounts'; JsonBody = '[]' }
            )
        }
        @{
            Case = 'Copy-SafeguardAccessPolicy posts only the writable source properties into the target entitlement'
            Invoke = { Copy-SafeguardAccessPolicy 12 -TargetEntitlement 7 -NamePrefix 'Lab ' -NameSuffix ' copy' }
            Requests = @(
                @{ Route = 'GET Roles/7'; Query = @{ fields = 'Name' }; Response = @{ Name = 'Lab' } }
                @{ Route = 'GET AccessPolicies/12'; Response = $sourcePolicy }
                @{ Route = 'GET AccessPolicies'; Query = @{ filter = 'RoleId eq 7'; fields = 'Id,Name' }; Response = @(@{ Id = 40; Name = 'Linux Password' }) }
                @{ Route = 'POST AccessPolicies'; Response = @{ Id = 41; Name = 'Lab Linux Password copy' }; JsonShape = @{
                       RoleId = 7; Name = 'Lab Linux Password copy'; Description = 'Source'; ExpirationDate = $null
                       RequesterProperties = @{ RequireReasonCode = $true }; ApproverProperties = @{ RequireApproval = $false }
                       AccessRequestProperties = @{ AccessRequestType = 'Password'; AllowSimultaneousAccess = $false }
                       ScopeItems = @(@{ Id = 21; ScopeItemType = 'Account' }); ApproverSets = @(); ReasonCodes = @(@{ Id = 4 })
                   } }
            )
        }
        @{
            Case = 'Copy-SafeguardAccessPolicy rejects a name already used in the target entitlement before posting'
            Invoke = { Copy-SafeguardAccessPolicy 12 -TargetEntitlement 7 }
            Throws = "*already has access policies with these names: 'Linux Password' (Id 40)*"
            Requests = @(
                @{ Route = 'GET Roles/7'; Query = @{ fields = 'Name' }; Response = @{ Name = 'Lab' } }
                @{ Route = 'GET AccessPolicies/12'; Response = $sourcePolicy }
                @{ Route = 'GET AccessPolicies'; Query = @{ filter = 'RoleId eq 7'; fields = 'Id,Name' }; Response = @(@{ Id = 40; Name = 'Linux Password' }) }
            )
        }
    )
}) {
    . (Join-Path $PSScriptRoot '..\RequestShapeContract.ps1')
}
