# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

$membershipCases = foreach ($group in @(
    @{
        Path = 'UserGroups/7/Members'; Group = 'UserGroups/7'
        Read = @{
            Route = 'GET Users/17'; Query = @{ fields = 'Id,Name,PrimaryAuthenticationProvider.Id,DirectoryProperties' }
            Response = @{ Id = 17; Name = 'Pat'; PrimaryAuthenticationProvider = @{ Id = -1 } }
        }
        Body = @(@{ Id = 17; Name = 'Pat'; PrimaryAuthenticationProvider = @{ Id = -1 } })
        Add = { Add-SafeguardUserGroupMember 7 17 }; Remove = { Remove-SafeguardUserGroupMember 7 17 }
        Noun = 'UserGroupMember'
    }
    @{
        Path = 'AssetGroups/7/Assets'; Group = 'AssetGroups/7'
        Read = @{ Route = 'GET Assets/11'; Query = @{ fields = 'Id,Name' }; Response = @{ Id = 11; Name = 'host' } }
        Body = @(@{ Id = 11; Name = 'host' })
        Add = { Add-SafeguardAssetGroupMember 7 11 }; Remove = { Remove-SafeguardAssetGroupMember 7 11 }
        Noun = 'AssetGroupMember'
    }
    @{
        Path = 'AccountGroups/7/Accounts'; Group = 'AccountGroups/7'
        Read = @{
            Route = 'GET AssetAccounts/21'; Query = @{ fields = 'Asset.Id,Id,Asset.Name,Asset.NetworkAddress,Name' }
            Response = @{ Id = 21; Name = 'login'; Asset = @{ Id = 11; Name = 'host'; NetworkAddress = 'host.example.test' } }
        }
        Body = @(@{ Id = 21; Name = 'login'; Asset = @{ Id = 11; Name = 'host'; NetworkAddress = 'host.example.test' } })
        Add = { Add-SafeguardAccountGroupMember 7 '11\21' }; Remove = { Remove-SafeguardAccountGroupMember 7 '11\21' }
        Noun = 'AccountGroupMember'
    }
)) {
    foreach ($operation in 'Add', 'Remove') {
        @{
            Case = "$operation-Safeguard$($group.Noun) sends an array of resolved members and reads back the group"
            Invoke = $group[$operation]
            Requests = @(
                $group.Read
                @{ Route = "POST $($group.Path)/$operation"; Body = $group.Body }
                @{ Route = "GET $($group.Group)"; Response = @{ Id = 7; Name = 'Lab' } }
            )
        }
    }
}

$rule = @{
    Description = $null; Enabled = $true
    RuleConditionGroup = @{
        LogicalJoinType = 'And'
        Children = @(@{
            TaggingGroupingCondition = @{ ObjectAttribute = 'Name'; CompareType = 'Contains'; CompareValue = 'lab' }
            TaggingGroupingConditionGroup = $null
        })
    }
}

Describe 'Group request shape' -ForEach @(@{
    Modules = @('groups', 'users', 'assets', 'directories')
    Cases = $membershipCases + @(
        @{
            Case = 'New-SafeguardUserGroup uses the local parameter set without directory properties'
            Invoke = { New-SafeguardUserGroup 'Local operators' -Description 'Testing' }
            Requests = @(@{ Route = 'POST UserGroups'; Body = @{ Name = 'Local operators'; Description = 'Testing' } })
        }
        @{
            Case = 'New-SafeguardUserGroup puts explicit directory options under the sync properties'
            Invoke = {
                New-SafeguardUserGroup 'Directory operators' -Directory 9 -DomainName 'example.test' `
                    -LinkDirectoryAccounts $false -PrimaryAuthenticationProvider 5 -AdminRoles Auditor
            }
            Requests = @(
                @{ Route = 'GET IdentityProviders/9'; Response = @{ Id = 9; Name = 'Lab'; IsDirectory = $true } }
                @{ Route = 'POST UserGroups'; Body = @{
                       Name = 'Directory operators'; DirectoryProperties = @{ DirectoryId = 9; DomainName = 'example.test' }
                       DirectoryGroupSyncProperties = @{ LinkDirectoryAccounts = $false; PrimaryAuthenticationProviderId = 5; AdminRoles = @('Auditor') }
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardUserGroup resets the provider ID without clearing other sync properties'
            Invoke = { Edit-SafeguardUserGroup 7 -ResetPrimaryAuthenticationProvider }
            Requests = @(
                @{ Route = 'GET UserGroups/7'; Response = @{
                       Id = 7; Name = 'Lab'; DirectoryProperties = @{ DirectoryId = 9 }
                       DirectoryGroupSyncProperties = @{ LinkDirectoryAccounts = $true; PrimaryAuthenticationProviderId = 5; AdminRoles = @('Auditor') }
                   } }
                @{ Route = 'PUT UserGroups/7'; Body = @{
                       Id = 7; Name = 'Lab'; DirectoryProperties = @{ DirectoryId = 9 }
                       DirectoryGroupSyncProperties = @{ LinkDirectoryAccounts = $true; PrimaryAuthenticationProviderId = $null; AdminRoles = @('Auditor') }
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardUserGroup rejects setting and resetting the provider together'
            Invoke = { Edit-SafeguardUserGroup 7 -PrimaryAuthenticationProvider 5 -ResetPrimaryAuthenticationProvider }
            Requests = @(@{ Route = 'GET UserGroups/7'; Response = @{ Id = 7; Name = 'Lab'; DirectoryProperties = @{ DirectoryId = 9 } } })
            Throws = '*cannot be specified together*'
        }
        @{
            Case = 'Remove-SafeguardUserGroup sends a bodyless delete'
            Invoke = { Remove-SafeguardUserGroup 7 }
            Requests = @(@{ Route = 'DELETE UserGroups/7' })
        }
        @{
            Case = 'Sync-SafeguardUserGroupAuthenticationProvider requests the provider synchronization action'
            Invoke = { Sync-SafeguardUserGroupAuthenticationProvider 7 }
            Requests = @(@{ Route = 'POST UserGroups/7/SynchronizeAndUpdateProviders' })
        }
        @{
            Case = 'New-SafeguardAssetGroup creates an asset group rather than an account group'
            Invoke = { New-SafeguardAssetGroup 'Lab' -Description 'Testing' }
            Requests = @(@{ Route = 'POST AssetGroups'; Body = @{ Name = 'Lab'; Description = 'Testing' } })
        }
        @{
            Case = 'Edit-SafeguardAssetGroup pipes an object straight to PUT'
            Invoke = { [pscustomobject]@{ Id = 7; Name = 'Lab'; Description = 'Changed' } | Edit-SafeguardAssetGroup }
            Requests = @(@{ Route = 'PUT AssetGroups/7'; Body = @{ Id = 7; Name = 'Lab'; Description = 'Changed' } })
        }
        @{
            Case = 'Remove-SafeguardAssetGroup deletes the group without touching its members'
            Invoke = { Remove-SafeguardAssetGroup 7 }
            Requests = @(@{ Route = 'DELETE AssetGroups/7' })
        }
        @{
            Case = 'New-SafeguardAccountGroup creates an account group rather than an asset group'
            Invoke = { New-SafeguardAccountGroup 'Lab' -Description 'Testing' }
            Requests = @(@{ Route = 'POST AccountGroups'; Body = @{ Name = 'Lab'; Description = 'Testing' } })
        }
        @{
            Case = 'Edit-SafeguardAccountGroup changes the description while preserving the name and accounts'
            Invoke = { Edit-SafeguardAccountGroup 7 -Description 'Changed' }
            Requests = @(
                @{ Route = 'GET AccountGroups/7'; Response = @{ Id = 7; Name = 'Lab'; Description = 'Old'; Accounts = @(@{ Id = 21 }) } }
                @{ Route = 'PUT AccountGroups/7'; Body = @{ Id = 7; Name = 'Lab'; Description = 'Changed'; Accounts = @(@{ Id = 21 }) } }
            )
        }
        @{
            Case = 'Remove-SafeguardAccountGroup sends a bodyless delete'
            Invoke = { Remove-SafeguardAccountGroup 7 }
            Requests = @(@{ Route = 'DELETE AccountGroups/7' })
        }
        @{
            Case = 'New-SafeguardDynamicAccountGroup sends the rule as a nested account rule'
            Invoke = { New-SafeguardDynamicAccountGroup 'Lab' -Description 'Testing' -GroupingRule "([Name contains 'lab'])" }
            Requests = @(@{
                Route = 'POST AccountGroups'; Body = @{ Name = 'Lab'; Description = 'Testing'; IsDynamic = $true; GroupingRule = $rule }
                Response = @{ Id = 7; Name = 'Lab'; IsDynamic = $true; GroupingRule = $rule }
            })
        }
        @{
            Case = 'Edit-SafeguardDynamicAccountGroup replaces the rule and preserves the description'
            Invoke = { Edit-SafeguardDynamicAccountGroup 7 -GroupingRule "([Name contains 'lab'])" }
            Requests = @(
                @{ Route = 'GET AccountGroups/7'; Response = @{ Id = 7; Name = 'Lab'; Description = 'Keep'; IsDynamic = $true; GroupingRule = $null } }
                @{
                    Route = 'PUT AccountGroups/7'; Body = @{ Id = 7; Name = 'Lab'; Description = 'Keep'; IsDynamic = $true; GroupingRule = $rule }
                    Response = @{ Id = 7; Name = 'Lab'; IsDynamic = $true; GroupingRule = $rule }
                }
            )
        }
        @{
            Case = 'New-SafeguardDynamicAssetGroup uses the AssetGroupingRule property'
            Invoke = { New-SafeguardDynamicAssetGroup 'Lab' -Description 'Testing' -GroupingRule "([Name contains 'lab'])" }
            Requests = @(@{
                Route = 'POST AssetGroups'; Body = @{ Name = 'Lab'; Description = 'Testing'; IsDynamic = $true; AssetGroupingRule = $rule }
                Response = @{ Id = 7; Name = 'Lab'; IsDynamic = $true; AssetGroupingRule = $rule }
            })
        }
        @{
            Case = 'Edit-SafeguardDynamicAssetGroup preserves its existing rule on a description-only edit'
            Invoke = { Edit-SafeguardDynamicAssetGroup 7 -Description 'Changed' }
            Requests = @(
                @{ Route = 'GET AssetGroups/7'; Response = @{ Id = 7; Name = 'Lab'; Description = 'Old'; IsDynamic = $true; AssetGroupingRule = $rule } }
                @{
                    Route = 'PUT AssetGroups/7'; Body = @{ Id = 7; Name = 'Lab'; Description = 'Changed'; IsDynamic = $true; AssetGroupingRule = $rule }
                    Response = @{ Id = 7; Name = 'Lab'; IsDynamic = $true; AssetGroupingRule = $rule }
                }
            )
        }
    )
}) {
    . (Join-Path $PSScriptRoot '..\RequestShapeContract.ps1')
}
