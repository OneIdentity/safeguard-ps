# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

$assetRead = @{ Route = 'GET Assets/11'; Query = @{ fields = 'Id,AssetPartitionId' }; Response = @{ Id = 11; AssetPartitionId = 7 } }
$accountRead = @{
    Route = 'GET AssetAccounts/21'; Query = @{ fields = 'Id,Asset.AssetPartitionId' }
    Response = @{ Id = 21; Asset = @{ AssetPartitionId = 7 } }
}
$tagRead = @{ Route = 'GET AssetPartitions/7/Tags/31'; Query = @{ fields = 'Id,AssetPartitionId' }; Response = @{ Id = 31; AssetPartitionId = 7 } }
$tagReadByName = @{
    Route = 'GET AssetPartitions/7/Tags'; Query = @{ fields = 'Id,AssetPartitionId,Name'; filter = "Name ieq 'Lab'" }
    Response = @{ Id = 31; Name = 'Lab'; AssetPartitionId = 7 }
}

Describe 'Tag request shape' -ForEach @(@{
    Modules = @('tags', 'assets', 'assetpartitions', 'users')
    Cases = @(
        @{
            Case = 'New-SafeguardTag sends a rule on the selected partition'
            Invoke = {
                New-SafeguardTag -AssetPartitionId 7 -Name 'Lab' -Description 'Testing' -AssetTaggingRule ([pscustomobject]@{
                    Enabled = $true; RuleConditionGroup = @{
                        LogicalJoinType = 'And'
                        Children = @(@{ TaggingGroupingCondition = @{ ObjectAttribute = 'Name'; CompareType = 'Contains'; CompareValue = 'lab' } })
                    }
                })
            }
            Requests = @(@{ Route = 'POST AssetPartitions/7/Tags'; Body = @{
                Name = 'Lab'; AssetPartitionId = 7; Description = 'Testing'; AssetTaggingRule = @{
                    Enabled = $true; RuleConditionGroup = @{
                        LogicalJoinType = 'And'
                        Children = @(@{ TaggingGroupingCondition = @{ ObjectAttribute = 'Name'; CompareType = 'Contains'; CompareValue = 'lab' } })
                    }
                }
            } })
        }
        @{
            Case = 'Update-SafeguardTag updates the partition tag and preserves its partition identity'
            Invoke = {
                Update-SafeguardTag -AssetPartitionId 7 31 'Renamed' -Description 'New' -Owner 17 `
                    -AssetTaggingRule ([pscustomobject]@{ Enabled = $false; Description = 'Asset rule' }) `
                    -AssetAccountTaggingRule ([pscustomobject]@{ Enabled = $false; Description = 'Account rule' })
            }
            Requests = @(
                $tagRead
                @{ Route = 'GET AssetPartitions/7/Tags/31'; Response = @{
                       Id = 31; Name = 'Lab'; Description = 'Old'; AssetPartitionId = 7; AssetPartitionName = 'Sandbox'
                       ManagedBy = @(); AssetTaggingRule = $null; AssetAccountTaggingRule = $null
                   } }
                @{ Route = 'GET Users/17'; Response = @{ Id = 17; Name = 'owner' } }
                @{ Route = 'PUT AssetPartitions/7/Tags/31'; Body = @{
                       Id = 31; Name = 'Renamed'; Description = 'New'; AssetPartitionId = 7; AssetPartitionName = 'Sandbox'
                       ManagedBy = @(@{ Id = 17; Name = 'owner' })
                       AssetTaggingRule = @{ Enabled = $false; Description = 'Asset rule' }
                       AssetAccountTaggingRule = @{ Enabled = $false; Description = 'Account rule' }
                   } }
            )
        }
        @{
            Case = 'Remove-SafeguardTag deletes a tag scoped by partition'
            Invoke = { Remove-SafeguardTag -AssetPartitionId 7 31 }
            Requests = @($tagRead, @{ Route = 'DELETE AssetPartitions/7/Tags/31' })
        }
        @{
            Case = 'Add-SafeguardAssetTag resolves a tag name in the asset partition'
            Invoke = { Add-SafeguardAssetTag -Asset 11 -Tag 'Lab' }
            Requests = @($assetRead, $tagReadByName, @{ Route = 'POST Assets/11/Tags/Add'; Body = @(@{ Id = 31 }) })
        }
        @{
            Case = 'Remove-SafeguardAssetTag posts tag references to the remove action'
            Invoke = { Remove-SafeguardAssetTag -Asset 11 -Tag 31 }
            Requests = @($assetRead, $tagRead, @{ Route = 'POST Assets/11/Tags/Remove'; Body = @(@{ Id = 31 }) })
        }
        @{
            Case = 'Update-SafeguardAssetTag replaces static tags with a one-item array'
            Invoke = { Update-SafeguardAssetTag -Asset 11 -Tag 31 }
            Requests = @($assetRead, $tagRead, @{ Route = 'PUT Assets/11/Tags'; Body = @(@{ Id = 31 }) })
        }
        @{
            Case = 'Update-SafeguardAssetTag clears tags with an empty JSON array'
            Invoke = { Update-SafeguardAssetTag -Asset 11 -Tag @() }
            Requests = @($assetRead, @{ Route = 'PUT Assets/11/Tags'; JsonBody = '[]' })
        }
        @{
            Case = 'Add-SafeguardAssetAccountTag resolves the tag in the parent asset partition'
            Invoke = { Add-SafeguardAssetAccountTag -Account 21 -Tag 'Lab' }
            Requests = @($accountRead, $tagReadByName, @{ Route = 'POST AssetAccounts/21/Tags/Add'; Body = @(@{ Id = 31 }) })
        }
        @{
            Case = 'Remove-SafeguardAssetAccountTag posts tag references to the remove action'
            Invoke = { Remove-SafeguardAssetAccountTag -Account 21 -Tag 31 }
            Requests = @($accountRead, $tagRead, @{ Route = 'POST AssetAccounts/21/Tags/Remove'; Body = @(@{ Id = 31 }) })
        }
        @{
            Case = 'Update-SafeguardAssetAccountTag replaces tags on the account, not the asset'
            Invoke = { Update-SafeguardAssetAccountTag -Account 21 -Tag 31 }
            Requests = @($accountRead, $tagRead, @{ Route = 'PUT AssetAccounts/21/Tags'; Body = @(@{ Id = 31 }) })
        }
        @{
            Case = 'Update-SafeguardAssetAccountTag clears tags with an empty JSON array'
            Invoke = { Update-SafeguardAssetAccountTag -Account 21 -Tag @() }
            Requests = @($accountRead, @{ Route = 'PUT AssetAccounts/21/Tags'; JsonBody = '[]' })
        }
    )
}) {
    . (Join-Path $PSScriptRoot '..\RequestShapeContract.ps1')
}
