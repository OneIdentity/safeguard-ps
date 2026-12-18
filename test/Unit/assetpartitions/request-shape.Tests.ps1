# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

Describe 'Asset partition request shape' -ForEach @(@{
    Modules = @('assetpartitions', 'users', 'groups')
    Cases = @(
        @{
            Case = 'New-SafeguardAssetPartition includes resolved owners'
            Invoke = { New-SafeguardAssetPartition 'Lab' -Description 'Testing' -Owners 17 }
            Requests = @(
                @{ Route = 'GET Users/17'; Response = @{ Id = 17; Name = 'owner' } }
                @{ Route = 'POST AssetPartitions'; Body = @{ Name = 'Lab'; Description = 'Testing'; ManagedBy = @(@{ Id = 17; Name = 'owner' }) } }
            )
        }
        @{
            Case = 'Edit-SafeguardAssetPartition preserves attributes not being edited'
            Invoke = { Edit-SafeguardAssetPartition 7 -Description 'New' }
            Requests = @(
                @{ Route = 'GET AssetPartitions/7'; Response = @{ Id = 7; Name = 'Lab'; Description = 'Old'; ManagedBy = @(@{ Id = 17 }) } }
                @{ Route = 'PUT AssetPartitions/7'; Body = @{ Id = 7; Name = 'Lab'; Description = 'New'; ManagedBy = @(@{ Id = 17 }) } }
            )
        }
        @{
            Case = 'Edit-SafeguardAssetPartition pipes complete objects without reading them first'
            Invoke = {
                [pscustomobject]@{ Id = 7; Name = 'Lab' }, [pscustomobject]@{ Id = 8; Name = 'Staging' } |
                    Edit-SafeguardAssetPartition
            }
            Requests = @(
                @{ Route = 'PUT AssetPartitions/7'; Body = @{ Id = 7; Name = 'Lab' } }
                @{ Route = 'PUT AssetPartitions/8'; Body = @{ Id = 8; Name = 'Staging' } }
            )
        }
        @{
            Case = 'Remove-SafeguardAssetPartition passes failover partition as a query parameter'
            Invoke = { Remove-SafeguardAssetPartition 7 -FailoverPartition 8 }
            Requests = @(@{ Route = 'DELETE AssetPartitions/7'; Query = @{ failoverPartitionId = 8 } })
        }
        @{
            Case = 'Remove-SafeguardAssetPartition omits the failover query when not supplied'
            Invoke = { Remove-SafeguardAssetPartition 7 }
            Requests = @(@{ Route = 'DELETE AssetPartitions/7' })
        }
        @{
            Case = 'Add-SafeguardAssetPartitionOwner resolves user and group IDs for an add'
            Invoke = { Add-SafeguardAssetPartitionOwner 7 -UserList 17 -GroupList 18 }
            Requests = @(
                @{ Route = 'GET Users/17'; Query = @{ fields = 'Id' }; Response = @{ Id = 17 } }
                @{ Route = 'GET UserGroups/18'; Query = @{ fields = 'Id' }; Response = @{ Id = 18 } }
                @{ Route = 'POST AssetPartitions/7/ManagedBy/Add'; Body = @(@{ Id = 17 }, @{ Id = 18 }) }
            )
        }
        @{
            Case = 'Remove-SafeguardAssetPartitionOwner passes a single owner as an array'
            Invoke = { Remove-SafeguardAssetPartitionOwner 7 -UserList 17 }
            Requests = @(
                @{ Route = 'GET Users/17'; Query = @{ fields = 'Id' }; Response = @{ Id = 17 } }
                @{ Route = 'POST AssetPartitions/7/ManagedBy/Remove'; Body = @(@{ Id = 17 }) }
            )
        }
    )
}) {
    . (Join-Path $PSScriptRoot '..\RequestShapeContract.ps1')
}
