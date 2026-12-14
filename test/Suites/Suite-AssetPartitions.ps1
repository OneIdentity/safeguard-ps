@{
    Name        = "Asset Partitions"
    Description = "Tests asset partition CRUD, enter/exit, and owner management"
    Modules     = @("assetpartitions")
    SetupModules = @("groups", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $testPartition = "${prefix}_Partition1"
        $testPartition2 = "${prefix}_Partition2"
        $testOwnerUser = "${prefix}_PartOwner"
        $testOtherOwner = "${prefix}_PartOtherOwner"
        $testOwnerGroup = "${prefix}_PartOwnerGroup"

        # Pre-cleanup
        Remove-SgPsStaleTestObject -Collection "AssetPartitions" -Name $testPartition
        Remove-SgPsStaleTestObject -Collection "AssetPartitions" -Name $testPartition2
        Remove-SgPsStaleTestObject -Collection "UserGroups" -Name $testOwnerGroup
        Remove-SgPsStaleTestObject -Collection "Users" -Name $testOwnerUser
        Remove-SgPsStaleTestObject -Collection "Users" -Name $testOtherOwner

        # Create a user to serve as partition owner
        $secPwd = ConvertTo-SecureString "Owner1234!abcXYZ" -AsPlainText -Force
        $owner = New-SafeguardUser -Insecure -Provider -1 -NewUserName $testOwnerUser `
            -FirstName $prefix -LastName "Partition Owner" -Password $secPwd
        $Context.SuiteData["OwnerId"] = $owner.Id
        $Context.SuiteData["OwnerName"] = $testOwnerUser

        Register-SgPsTestCleanup -Description "Delete partition owner user" -Action {
            param($Ctx)
            try { Remove-SafeguardUser -Insecure $Ctx.SuiteData['OwnerId'] } catch {}
        }

        # The second user shares a display name to exercise ambiguous user lookup.
        $otherOwner = New-SafeguardUser -Insecure -Provider -1 -NewUserName $testOtherOwner `
            -FirstName $owner.FirstName -LastName $owner.LastName -Password $secPwd
        $Context.SuiteData["OtherOwnerId"] = $otherOwner.Id
        $Context.SuiteData["AmbiguousOwnerName"] = $owner.DisplayName
        Register-SgPsTestCleanup -Description "Delete unrelated partition owner" -Action {
            param($Ctx)
            Remove-SafeguardUser -Insecure $Ctx.SuiteData["OtherOwnerId"] | Out-Null
        }

        $group = New-SafeguardUserGroup -Insecure $testOwnerGroup
        $Context.SuiteData["OwnerGroupId"] = $group.Id
        $Context.SuiteData["OwnerGroupName"] = $testOwnerGroup
        Register-SgPsTestCleanup -Description "Delete partition owner group" -Action {
            param($Ctx)
            Remove-SafeguardUserGroup -Insecure $Ctx.SuiteData["OwnerGroupId"] | Out-Null
        }
        Add-SafeguardUserGroupMember -Insecure $group.Id -UserList $owner.Id,$otherOwner.Id | Out-Null

        $Context.SuiteData["TestPartition"] = $testPartition
        $Context.SuiteData["TestPartition2"] = $testPartition2
    }

    Execute = {
        param($Context)

        $testPartition = $Context.SuiteData["TestPartition"]
        $testPartition2 = $Context.SuiteData["TestPartition2"]
        $ownerName = $Context.SuiteData["OwnerName"]

        # --- Get-SafeguardAssetPartition (list all) ---
        Test-SgPsAssert "Get-SafeguardAssetPartition lists partitions" {
            $partitions = Get-SafeguardAssetPartition -Insecure
            @($partitions).Count -gt 0
        }

        # --- New-SafeguardAssetPartition ---
        Test-SgPsAssert "New-SafeguardAssetPartition creates a partition" {
            $partition = New-SafeguardAssetPartition -Insecure -Name $testPartition `
                -Description "Integration test partition"
            $Context.SuiteData["PartitionId"] = $partition.Id

            Register-SgPsTestCleanup -Description "Delete test partition $testPartition" -Action {
                param($Ctx)
                try { Remove-SafeguardAssetPartition -Insecure $Ctx.SuiteData['PartitionId'] } catch {}
            }

            $null -ne $partition.Id -and $partition.Name -eq $testPartition
        }

        # --- Get-SafeguardAssetPartition by ID ---
        Test-SgPsAssert "Get-SafeguardAssetPartition by ID" {
            $partition = Get-SafeguardAssetPartition -Insecure $Context.SuiteData["PartitionId"]
            $partition.Name -eq $testPartition
        }

        # --- Get-SafeguardAssetPartition by Name ---
        Test-SgPsAssert "Get-SafeguardAssetPartition by Name" {
            $partition = Get-SafeguardAssetPartition -Insecure $testPartition
            $partition.Name -eq $testPartition
        }

        # --- Edit-SafeguardAssetPartition (attributes) ---
        Test-SgPsAssert "Edit-SafeguardAssetPartition updates attributes" {
            $updated = Edit-SafeguardAssetPartition -Insecure $Context.SuiteData["PartitionId"] `
                -Description "Updated description"
            $updated.Description -eq "Updated description"
        }

        # --- Edit-SafeguardAssetPartition (object) ---
        Test-SgPsAssert "Edit-SafeguardAssetPartition with object" {
            $partition = Get-SafeguardAssetPartition -Insecure $Context.SuiteData["PartitionId"]
            $partition.Description = "Modified via object"
            $edited = Edit-SafeguardAssetPartition -Insecure -AssetPartitionObject $partition
            $edited.Description -eq "Modified via object"
        }
        Test-SgPsAssert "Edit-SafeguardAssetPartition changes persisted" {
            $readback = Get-SafeguardAssetPartition -Insecure $Context.SuiteData["PartitionId"]
            $readback.Description -eq "Modified via object"
        }

        # --- Add-SafeguardAssetPartitionOwner ---
        Test-SgPsAssert "Add-SafeguardAssetPartitionOwner adds an owner" {
            Add-SafeguardAssetPartitionOwner -Insecure $Context.SuiteData["PartitionId"] `
                -UserList @($ownerName)
            $owners = Get-SafeguardAssetPartitionOwner -Insecure $Context.SuiteData["PartitionId"]
            $found = @($owners) | Where-Object { $_.Name -eq $ownerName }
            $null -ne $found
        }

        # --- Get-SafeguardAssetPartitionOwner ---
        Test-SgPsAssert "Get-SafeguardAssetPartitionOwner lists owners" {
            $owners = Get-SafeguardAssetPartitionOwner -Insecure $Context.SuiteData["PartitionId"]
            @($owners).Count -gt 0
        }

        # --- Remove-SafeguardAssetPartitionOwner ---
        Test-SgPsAssert "Remove-SafeguardAssetPartitionOwner removes an owner" {
            Remove-SafeguardAssetPartitionOwner -Insecure $Context.SuiteData["PartitionId"] `
                -UserList @($ownerName)
            $owners = Get-SafeguardAssetPartitionOwner -Insecure $Context.SuiteData["PartitionId"]
            $found = @($owners) | Where-Object { $_.Name -eq $ownerName }
            $null -eq $found
        }

        $partitionId = $Context.SuiteData["PartitionId"]
        $ownerId = $Context.SuiteData["OwnerId"]
        $otherOwnerId = $Context.SuiteData["OtherOwnerId"]
        $groupId = $Context.SuiteData["OwnerGroupId"]
        $groupName = $Context.SuiteData["OwnerGroupName"]
        $ambiguousName = $Context.SuiteData["AmbiguousOwnerName"]

        Test-SgPsAssert "Group-only add uses the current partition and keeps the group intact" {
            $null = Add-SafeguardAssetPartitionOwner -Insecure $partitionId $otherOwnerId
            Enter-SafeguardAssetPartition -Insecure $partitionId
            try {
                $added = @(Add-SafeguardAssetPartitionOwner -Insecure -GroupList $groupName)
            } finally {
                Exit-SafeguardAssetPartition
            }
            $owners = @(Get-SafeguardAssetPartitionOwner -Insecure $partitionId)
            $added.Id -contains $groupId -and
                @($owners | Where-Object { $_.Id -eq $groupId -and $_.PrincipalKind -eq "Group" }).Count -eq 1 -and
                $owners.Id -contains $otherOwnerId -and $owners.Id -notcontains $ownerId
        }

        Test-SgPsAssert "Group-only remove by ID preserves a member who is also a direct owner" {
            $null = Remove-SafeguardAssetPartitionOwner -Insecure $partitionId -GroupList $groupId
            $owners = @(Get-SafeguardAssetPartitionOwner -Insecure $partitionId)
            $owners.Id -notcontains $groupId -and $owners.Id -contains $otherOwnerId
        }

        $testRejectedOwners = {
            param($command)

            $before = @(Get-SafeguardAssetPartitionOwner -Insecure $partitionId)
            Test-SgPsAssertThrows "$command rejects a user name in GroupList" {
                $null = & $command -Insecure $partitionId -UserList $ownerId -GroupList $groupId,$ownerName
            } -ExpectedMessage "Unable to find user group named '$ownerName'"
            Test-SgPsAssertThrows "$command rejects an ambiguous user name" {
                $null = & $command -Insecure $partitionId -UserList $ownerId,$ambiguousName -GroupList $groupId
            } -ExpectedMessage "users matching '$ambiguousName'"
            Test-SgPsAssertThrows "$command rejects an invalid group ID" {
                $null = & $command -Insecure $partitionId -UserList $ownerId -GroupList $otherOwnerId
            }

            foreach ($case in @(
                @{ Label = "omitted lists"; Arguments = @{}; Message = "Specify at least one owner" }
                @{ Label = "an empty UserList"; Arguments = @{ UserList = @(); GroupList = $groupId }; Message = "UserList" }
                @{ Label = "an empty GroupList"; Arguments = @{ UserList = $ownerId; GroupList = @() }; Message = "GroupList" }
                @{ Label = "a null UserList"; Arguments = @{ UserList = $null; GroupList = $groupId }; Message = "UserList" }
                @{ Label = "a null GroupList"; Arguments = @{ UserList = $ownerId; GroupList = $null }; Message = "GroupList" }
                @{ Label = "a null group entry"; Arguments = @{ UserList = $ownerId; GroupList = @($groupId, $null) }; Message = "GroupList" }
                @{ Label = "a false group entry"; Arguments = @{ UserList = $ownerId; GroupList = @($groupId, $false) }; Message = "GroupList" }
            )) {
                $arguments = $case.Arguments
                Test-SgPsAssertThrows "$command rejects $($case.Label)" {
                    $null = & $command -Insecure $partitionId @arguments
                } -ExpectedMessage $case.Message
            }

            Test-SgPsAssert "$command leaves all owners unchanged after rejected inputs" {
                $after = @(Get-SafeguardAssetPartitionOwner -Insecure $partitionId)
                $null -eq (Compare-Object $before $after -Property Id,PrincipalKind)
            }
        }

        & $testRejectedOwners "Add-SafeguardAssetPartitionOwner"

        Test-SgPsAssert "Mixed add deduplicates IDs and preserves unrelated owners" {
            $null = Add-SafeguardAssetPartitionOwner -Insecure $partitionId $ownerName,$ownerId -GroupList $groupId,$groupName
            $owners = @(Get-SafeguardAssetPartitionOwner -Insecure $partitionId)
            @($owners | Where-Object { $_.Id -eq $ownerId -and $_.PrincipalKind -eq "User" }).Count -eq 1 -and
                @($owners | Where-Object { $_.Id -eq $groupId -and $_.PrincipalKind -eq "Group" }).Count -eq 1 -and
                $owners.Id -contains $otherOwnerId
        }

        & $testRejectedOwners "Remove-SafeguardAssetPartitionOwner"

        Test-SgPsAssert "Mixed remove accepts duplicate user and group references and preserves unrelated owners" {
            $null = Remove-SafeguardAssetPartitionOwner -Insecure $testPartition `
                -UserList $ownerId,$ownerName -GroupList $groupName,$groupId
            $owners = @(Get-SafeguardAssetPartitionOwner -Insecure $partitionId)
            $owners.Id -notcontains $ownerId -and $owners.Id -notcontains $groupId -and $owners.Id -contains $otherOwnerId
        }

        # --- Enter-SafeguardAssetPartition ---
        Test-SgPsAssert "Enter-SafeguardAssetPartition sets partition context" {
            Enter-SafeguardAssetPartition -Insecure $Context.SuiteData["PartitionId"]
            $current = Get-SafeguardCurrentAssetPartition -Insecure
            $null -ne $current -and $current.Id -eq $Context.SuiteData["PartitionId"]
        }

        # --- Exit-SafeguardAssetPartition ---
        Test-SgPsAssert "Exit-SafeguardAssetPartition clears partition context" {
            Exit-SafeguardAssetPartition -Insecure
            # Should no longer be in a partition -- CurrentAssetPartition should be null/empty
            $notInPartition = $false
            try {
                $current = Get-SafeguardCurrentAssetPartition -Insecure
                $notInPartition = ($null -eq $current)
            } catch {
                # Throws if not in a partition -- that's the expected behavior
                $notInPartition = $true
            }
            $notInPartition
        }

        # --- New-SafeguardAssetPartition (second, for remove test) ---
        Test-SgPsAssert "New-SafeguardAssetPartition second partition" {
            $partition2 = New-SafeguardAssetPartition -Insecure -Name $testPartition2
            $Context.SuiteData["Partition2Id"] = $partition2.Id

            Register-SgPsTestCleanup -Description "Delete test partition $testPartition2" -Action {
                param($Ctx)
                try { Remove-SafeguardAssetPartition -Insecure $Ctx.SuiteData['Partition2Id'] } catch {}
            }

            $null -ne $partition2.Id
        }

        # --- Remove-SafeguardAssetPartition ---
        Test-SgPsAssert "Remove-SafeguardAssetPartition deletes a partition" {
            Remove-SafeguardAssetPartition -Insecure $Context.SuiteData["Partition2Id"]
            $found = $false
            try {
                $null = Get-SafeguardAssetPartition -Insecure $Context.SuiteData["Partition2Id"]
                $found = $true
            } catch {}
            -not $found
        }
    }

    Cleanup = {
        param($Context)
        # Make sure we exit any partition context
        try { Exit-SafeguardAssetPartition } catch {}
        # Registered cleanups handle remaining deletion
    }
}
