# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

$userRead = @{ Route = 'GET Users/17'; Response = @{ Id = 17; Name = 'jdoe' } }
$groupRead = @{ Route = 'GET UserGroups/31'; Response = @{ Id = 31; Name = 'Operators' } }
$entitlementByName = @{
    Route = 'GET Roles'; Query = @{ fields = 'Id,Name'; filter = "Name ieq 'Operators'" }; Response = @(@{ Id = 7; Name = 'Operators' })
}
$entitlementRead = @{ Route = 'GET Roles/7'; Response = @{ Id = 7; Name = 'Operators'; Members = @() } }

Describe 'Entitlement request shape' -ForEach @(@{
    Modules = @('entitlements', 'users', 'groups')
    Cases = @(
        @{
            Case = 'New-SafeguardEntitlement creates an entitlement with user and group members'
            Invoke = { New-SafeguardEntitlement 'Operators' -Description 'Ops' -MemberUsers 17 -MemberGroups 31 }
            Requests = @(
                $userRead
                $groupRead
                @{ Route = 'POST Roles'; Body = @{
                       Name = 'Operators'; Description = 'Ops'
                       Members = @(@{ Id = 17; PrincipalKind = 'User' }, @{ Id = 31; PrincipalKind = 'Group' })
                   }; Response = @{ Id = 7; Name = 'Operators' } }
            )
        }
        @{
            Case = 'New-SafeguardEntitlement sends null members and no description by default'
            Invoke = { New-SafeguardEntitlement 'Operators' }
            Requests = @(@{ Route = 'POST Roles'; Body = @{ Name = 'Operators'; Members = $null }; Response = @{ Id = 7; Name = 'Operators' } })
        }
        @{
            Case = 'Remove-SafeguardEntitlement resolves the name and deletes the role'
            Invoke = { Remove-SafeguardEntitlement 'Operators' }
            Requests = @($entitlementByName, @{ Route = 'DELETE Roles/7' })
        }
        @{
            Case = 'Edit-SafeguardEntitlement changes the description and preserves members and other fields'
            Invoke = { Edit-SafeguardEntitlement 7 -Description 'New' }
            Requests = @(
                @{ Route = 'GET Roles/7'; Response = @{
                       Id = 7; Name = 'Operators'; Description = 'Old'; Priority = 2
                       Members = @(@{ Id = 17; PrincipalKind = 'User'; Name = 'jdoe' })
                   } }
                @{ Route = 'PUT Roles/7'; Body = @{
                       Id = 7; Name = 'Operators'; Description = 'New'; Priority = 2
                       Members = @(@{ Id = 17; PrincipalKind = 'User'; Name = 'jdoe' })
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardEntitlement replaces members when member users are given'
            Invoke = { Edit-SafeguardEntitlement 'Operators' -Name 'Renamed' -MemberUsers 17 }
            Requests = @(
                $entitlementByName
                @{ Route = 'GET Roles/7'; Response = @{ Id = 7; Name = 'Operators'; Members = @(@{ Id = 31; PrincipalKind = 'Group' }) } }
                $userRead
                @{ Route = 'PUT Roles/7'; Body = @{ Id = 7; Name = 'Renamed'; Members = @(@{ Id = 17; PrincipalKind = 'User' }) } }
            )
        }
        @{
            Case = 'Edit-SafeguardEntitlement puts a piped entitlement object as-is'
            Invoke = { [pscustomobject]@{ Id = 7; Name = 'Piped'; Members = @() } | Edit-SafeguardEntitlement }
            Requests = @(@{ Route = 'PUT Roles/7'; Body = @{ Id = 7; Name = 'Piped'; Members = @() } })
        }
        @{
            Case = 'Add-SafeguardEntitlementMember posts user and group identities to the add operation'
            Invoke = { Add-SafeguardEntitlementMember 'Operators' -Users 17 -Groups 31 }
            Requests = @(
                $entitlementByName
                $userRead
                $groupRead
                @{ Route = 'POST Roles/7/Members/Add'; Body = @(@{ Id = 17; PrincipalKind = 'User' }, @{ Id = 31; PrincipalKind = 'Group' }) }
                $entitlementRead
            )
        }
        @{
            Case = 'Remove-SafeguardEntitlementMember posts a one-item array to the remove operation'
            Invoke = { Remove-SafeguardEntitlementMember 7 -Groups 31 }
            Requests = @($groupRead, @{ Route = 'POST Roles/7/Members/Remove'; Body = @(@{ Id = 31; PrincipalKind = 'Group' }) }, $entitlementRead)
        }
        @{
            Case = 'Add-SafeguardEntitlementMember requires users or groups before any request'
            Invoke = { Add-SafeguardEntitlementMember 7 }
            Throws = 'You must specify -Users, -Groups, or both'
            Requests = @()
        }
    )
}) {
    . (Join-Path $PSScriptRoot '..\RequestShapeContract.ps1')
}
