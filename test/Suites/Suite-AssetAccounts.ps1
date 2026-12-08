@{
    Name        = "Asset Account Management"
    Description = "Tests asset account CRUD, password management, enable/disable operations, partition-scoped resolution, and elevation groups"
    Tags        = @("accounts", "core")

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $testAsset = "${prefix}_AcctAsset"
        $testAccount = "${prefix}_Account1"
        $testAccount2 = "${prefix}_Account2"
        $testPassword = "AcctTest1234!abcXYZ"
        $scopedPartition = "${prefix}_ScopedPartition"
        $scopedAsset = "${prefix}_ScopedAsset"
        $scopedAccount = "${prefix}_ScopedAccount"

        # Pre-cleanup (accounts before assets due to dependency)
        Remove-SgPsStaleTestObject -Collection "AssetAccounts" -Name $testAccount
        Remove-SgPsStaleTestObject -Collection "AssetAccounts" -Name $testAccount2
        Remove-SgPsStaleTestObject -Collection "Assets" -Name $testAsset
        Remove-SgPsStaleTestObject -Collection "AssetAccounts" -Name $scopedAccount
        Remove-SgPsStaleTestObject -Collection "Assets" -Name $scopedAsset
        Remove-SgPsStaleTestObject -Collection "AssetPartitions" -Name $scopedPartition

        # Create a parent asset for account tests
        $asset = New-SafeguardAsset -Insecure -DisplayName $testAsset `
            -Platform 521 -NetworkAddress "10.0.1.100" `
            -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery
        $Context.SuiteData["AssetId"] = $asset.Id
        $Context.SuiteData["AssetName"] = $testAsset

        Register-SgPsTestCleanup -Description "Delete parent asset $testAsset" -Action {
            param($Ctx)
            try { Remove-SafeguardAsset -Insecure $Ctx.SuiteData['AssetId'] } catch {}
        }

        $Context.SuiteData["TestAccount"] = $testAccount
        $Context.SuiteData["TestAccount2"] = $testAccount2
        $Context.SuiteData["TestPassword"] = $testPassword

        $owner = New-SafeguardUser -Insecure -Provider -1 -NewUserName "${prefix}_AccountOwner" `
            -Password (ConvertTo-SecureString ("Owner9!aA" + [guid]::NewGuid().ToString("N")) -AsPlainText -Force)
        $Context.SuiteData["OwnerId"] = $owner.Id
        Register-SgPsTestCleanup -Description "Delete account ownership test user" -Action {
            param($Ctx)
            Remove-SafeguardUser -Insecure $Ctx.SuiteData["OwnerId"] | Out-Null
        }
        $group = New-SafeguardUserGroup -Insecure "${prefix}_AccountOwners"
        $Context.SuiteData["OwnerGroupId"] = $group.Id
        Register-SgPsTestCleanup -Description "Delete account ownership test group" -Action {
            param($Ctx)
            Remove-SafeguardUserGroup -Insecure $Ctx.SuiteData["OwnerGroupId"] | Out-Null
        }

        $partition = New-SafeguardAssetPartition -Insecure -Name $scopedPartition
        $Context.SuiteData["ScopedPartitionId"] = $partition.Id
        $Context.SuiteData["ScopedPartitionName"] = $partition.Name
        Register-SgPsTestCleanup -Description "Delete partition-scoped test partition" -Action {
            param($Ctx)
            Remove-SafeguardAssetPartition -Insecure $Ctx.SuiteData["ScopedPartitionId"] | Out-Null
        }

        $asset = New-SafeguardAsset -Insecure -DisplayName $scopedAsset `
            -AssetPartitionId $partition.Id -Platform 521 -NetworkAddress "10.0.1.101" `
            -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery
        $Context.SuiteData["ScopedAssetId"] = $asset.Id
        $Context.SuiteData["ScopedAssetName"] = $asset.Name
        Register-SgPsTestCleanup -Description "Delete partition-scoped test asset" -Action {
            param($Ctx)
            Remove-SafeguardAsset -Insecure $Ctx.SuiteData["ScopedAssetId"] | Out-Null
        }

        $account = New-SafeguardAssetAccount -Insecure -ParentAsset $asset.Id `
            -AssetPartitionId $partition.Id -NewAccountName $scopedAccount `
            -Description "Partition-scoped test account"
        $Context.SuiteData["ScopedAccountId"] = $account.Id
        $Context.SuiteData["ScopedAccountName"] = $account.Name
        Register-SgPsTestCleanup -Description "Delete partition-scoped test account" -Action {
            param($Ctx)
            Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData["ScopedAccountId"] | Out-Null
        }
        $account.Disabled = $true
        Edit-SafeguardAssetAccount -Insecure -AccountObject $account | Out-Null
    }

    Execute = {
        param($Context)

        $assetId = $Context.SuiteData["AssetId"]
        $testAccount = $Context.SuiteData["TestAccount"]
        $testAccount2 = $Context.SuiteData["TestAccount2"]
        $testPassword = $Context.SuiteData["TestPassword"]

        # --- Get-SafeguardAssetAccount (list all) ---
        Test-SgPsAssert "Get-SafeguardAssetAccount lists accounts" {
            $list = @(Get-SafeguardAssetAccount -Insecure)
            $list -is [Array]
        }

        # --- New-SafeguardAssetAccount ---
        Test-SgPsAssert "New-SafeguardAssetAccount creates an account" {
            $account = New-SafeguardAssetAccount -Insecure -ParentAsset $assetId `
                -NewAccountName $testAccount
            $Context.SuiteData["AccountId"] = $account.Id

            Register-SgPsTestCleanup -Description "Delete test account $testAccount" -Action {
                param($Ctx)
                try { Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData['AccountId'] } catch {}
            }

            $null -ne $account.Id -and $account.Name -eq $testAccount
        }

        Test-SgPsAssert "Get-SafeguardAssetAccount pages accounts across assets" {
            $first = @(Get-SafeguardAssetAccount -Insecure -Page 0 -Limit 1 -Fields Id,Name)
            $second = @(Get-SafeguardAssetAccount -Insecure -Page 1 -Limit 1 -Fields Id,Name)
            $first.Count -eq 1 -and $second.Count -eq 1 -and $null -ne $first[0].Id -and
                $null -ne $second[0].Id -and $first[0].Id -ne $second[0].Id -and
                $second[0].Name -and $null -eq $second[0].PSObject.Properties["Description"]
        }

        Test-SgPsAssert "Get-SafeguardAssetAccount without paging matches the appliance default list" {
            Test-SgPsDefaultListMatchesApi -RelativeUrl AssetAccounts -GetDefault {
                Get-SafeguardAssetAccount -Insecure -Fields Id }
        }

        Test-SgPsAssert "Get-SafeguardAssetAccount paging loop returns every account exactly once" {
            Test-SgPsPagedListComplete -RelativeUrl AssetAccounts -GetPage {
                param($Page, $Limit) Get-SafeguardAssetAccount -Insecure -Page $Page -Limit $Limit -Fields Id }
        }

        Test-SgPsAssert "Asset and account paging respect partition scope" {
            $partitionId = $Context.SuiteData["ScopedPartitionId"]
            $assets = @(Get-SafeguardAsset -Insecure -AssetPartitionId $partitionId -Page 0 -Limit 1 -Fields Id)
            $accounts = @(Get-SafeguardAssetAccount -Insecure -AssetPartitionId $partitionId -Page 0 -Limit 1 -Fields Id)
            # Direct assignment preserves the empty array emitted by Invoke-SafeguardMethod.
            $emptyAssetPage = Get-SafeguardAsset -Insecure -AssetPartitionId $partitionId -Page 1 -Limit 1
            $emptyAccountPage = Get-SafeguardAssetAccount -Insecure -AssetPartitionId $partitionId -Page 1 -Limit 1
            $assets.Count -eq 1 -and $assets[0].Id -eq $Context.SuiteData["ScopedAssetId"] -and
                $accounts.Count -eq 1 -and $accounts[0].Id -eq $Context.SuiteData["ScopedAccountId"] -and
                $emptyAssetPage.Count -eq 0 -and $emptyAccountPage.Count -eq 0
        }

        Test-SgPsAssertThrows "Get-SafeguardAssetAccount rejects paging for a single account" {
            Get-SafeguardAssetAccount -Insecure -AccountToGet $Context.SuiteData["AccountId"] -Page 0
        } -ExpectedMessage "Parameter set cannot be resolved"

        # --- Get-SafeguardAssetAccount by asset and account ---
        Test-SgPsAssert "Get-SafeguardAssetAccount by asset and account ID" {
            $account = Get-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"]
            $account.Name -eq $testAccount
        }

        # --- Get-SafeguardAssetAccount for specific asset ---
        Test-SgPsAssert "Get-SafeguardAssetAccount for specific asset" {
            $accounts = Get-SafeguardAssetAccount -Insecure $assetId
            $found = @($accounts) | Where-Object { $_.Name -eq $testAccount }
            $null -ne $found
        }

        # --- Get-SafeguardAssetAccount with Fields ---
        Test-SgPsAssert "Get-SafeguardAssetAccount with Fields" {
            $account = Get-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"] `
                -Fields "Id","Name","Asset"
            $null -ne $account.Id -and $null -ne $account.Asset
        }

        # --- Edit-SafeguardAssetAccount (attributes) ---
        Test-SgPsAssert "Edit-SafeguardAssetAccount updates description" {
            $updated = Edit-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"] `
                -Description "Updated by integration test"
            $updated.Description -eq "Updated by integration test"
        }

        # --- Edit-SafeguardAssetAccount (object) ---
        Test-SgPsAssert "Edit-SafeguardAssetAccount with AccountObject" {
            $account = Get-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"]
            $account.Description = "Modified via object"
            $edited = Edit-SafeguardAssetAccount -Insecure -AccountObject $account
            $edited.Description -eq "Modified via object"
        }
        Test-SgPsAssert "Edit-SafeguardAssetAccount changes persisted" {
            $readback = Get-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"]
            $readback.Description -eq "Modified via object"
        }

        # --- Edit-SafeguardAssetAccount via pipeline ---
        Test-SgPsAssert "Edit-SafeguardAssetAccount via pipeline" {
            $acct = Get-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"]
            $acct.Description = "Pipeline edit"
            $edited = $acct | Edit-SafeguardAssetAccount -Insecure
            $edited.Description -eq "Pipeline edit"
        }
        Test-SgPsAssert "Edit-SafeguardAssetAccount pipeline edit persisted" {
            $readback = Get-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"]
            $readback.Description -eq "Pipeline edit"
        }

        # --- Find-SafeguardAssetAccount (search string) ---
        Test-SgPsAssert "Find-SafeguardAssetAccount by search string" {
            $results = Find-SafeguardAssetAccount -Insecure $testAccount
            $found = @($results) | Where-Object { $_.Name -eq $testAccount }
            $null -ne $found
        }

        # --- Find-SafeguardAssetAccount (query filter) ---
        Test-SgPsAssert "Find-SafeguardAssetAccount with QueryFilter" {
            $results = Find-SafeguardAssetAccount -Insecure -QueryFilter "Name eq '$testAccount'"
            $found = @($results) | Where-Object { $_.Name -eq $testAccount }
            $null -ne $found
        }

        # --- Set-SafeguardAssetAccountPassword ---
        Test-SgPsAssert "Set-SafeguardAssetAccountPassword sets password in vault" {
            $secPwd = ConvertTo-SecureString $testPassword -AsPlainText -Force
            Set-SafeguardAssetAccountPassword -Insecure $assetId $Context.SuiteData["AccountId"] `
                -NewPassword $secPwd
            # Verify account has password set
            $account = Get-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"]
            $account.HasPassword -eq $true
        }

        # --- Disable-SafeguardAssetAccount ---
        Test-SgPsAssert "Disable-SafeguardAssetAccount disables account" {
            Disable-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"]
            $account = Get-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"]
            $account.Disabled -eq $true
        }

        # --- Enable-SafeguardAssetAccount ---
        Test-SgPsAssert "Enable-SafeguardAssetAccount re-enables account" {
            Enable-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"]
            $account = Get-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["AccountId"]
            $account.Disabled -eq $false
        }

        # --- New-SafeguardAssetAccount (second, for remove test) ---
        Test-SgPsAssert "New-SafeguardAssetAccount second account" {
            $account2 = New-SafeguardAssetAccount -Insecure -ParentAsset $assetId `
                -NewAccountName $testAccount2 -Description "For removal test"
            $Context.SuiteData["Account2Id"] = $account2.Id

            Register-SgPsTestCleanup -Description "Delete test account $testAccount2" -Action {
                param($Ctx)
                try { Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData['Account2Id'] } catch {}
            }

            $null -ne $account2.Id
        }

        Test-SgPsAssert "Get-SafeguardAssetAccount pages accounts of a specific asset" {
            $first = @(Get-SafeguardAssetAccount -Insecure $assetId -Page 0 -Limit 1 -Fields Id)
            $second = @(Get-SafeguardAssetAccount -Insecure $assetId -Page 1 -Limit 1 -Fields Id)
            $expectedIds = @($Context.SuiteData["AccountId"], $Context.SuiteData["Account2Id"])
            $first.Count -eq 1 -and $second.Count -eq 1 -and $first[0].Id -ne $second[0].Id -and
                $first[0].Id -in $expectedIds -and $second[0].Id -in $expectedIds
        }

        Test-SgPsAssert "Get-SafeguardAssetAccount paging loop returns every account of a specific asset" {
            Test-SgPsPagedListComplete -RelativeUrl "Assets/$assetId/Accounts" -GetPage {
                param($Page, $Limit) Get-SafeguardAssetAccount -Insecure $assetId -Page $Page -Limit $Limit -Fields Id }
        }

        # --- Remove-SafeguardAssetAccount ---
        Test-SgPsAssert "Remove-SafeguardAssetAccount deletes account" {
            Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Context.SuiteData["Account2Id"]
            $found = $false
            try {
                $null = Get-SafeguardAssetAccount -Insecure $assetId $Context.SuiteData["Account2Id"]
                $found = $true
            } catch {}
            -not $found
        }

        $scopedAccountId = $Context.SuiteData["ScopedAccountId"]
        $scopedAccountName = $Context.SuiteData["ScopedAccountName"]
        $scopedAssetId = $Context.SuiteData["ScopedAssetId"]
        $scopedAssetName = $Context.SuiteData["ScopedAssetName"]
        $partitionId = $Context.SuiteData["ScopedPartitionId"]
        $partitionName = $Context.SuiteData["ScopedPartitionName"]

        $duplicate = New-SafeguardAssetAccount -Insecure -ParentAsset $assetId -NewAccountName $scopedAccountName
        $Context.SuiteData["DuplicateOwnerAccountId"] = $duplicate.Id
        Register-SgPsTestCleanup -Description "Delete duplicate-name ownership test account" -Action {
            param($Ctx)
            Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData["DuplicateOwnerAccountId"] | Out-Null
        }

        Test-SgPsAssert "Account owner getter emits no objects after explicit clearing" {
            Invoke-SafeguardMethod -Insecure Core PUT "AssetAccounts/$scopedAccountId/ManagedBy" -JsonBody "[]" | Out-Null
            @(Get-SafeguardAssetAccountOwner -Insecure -AccountToGet $scopedAccountId).Count -eq 0
        }
        Test-SgPsAssert "Account ownership supports assigned users and groups independently of asset ownership" {
            $body = @(
                @{ Id = $Context.SuiteData["OwnerId"]; PrincipalKind = "User" }
                @{ Id = $Context.SuiteData["OwnerGroupId"]; PrincipalKind = "Group" }
            )
            Invoke-SafeguardMethod -Insecure Core PUT "AssetAccounts/$scopedAccountId/ManagedBy" -Body $body | Out-Null
            Invoke-SafeguardMethod -Insecure Core PUT "Assets/$scopedAssetId/ManagedBy" -Body $body | Out-Null
            $raw = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$scopedAccountId" -Parameters @{ fields = "Id,ManagedBy" }
            $keys = ($raw.ManagedBy | ForEach-Object { "$($_.PrincipalKind):$($_.Id)" } | Sort-Object) -join ","
            $keys -eq "Group:$($Context.SuiteData['OwnerGroupId']),User:$($Context.SuiteData['OwnerId'])"
        }
        foreach ($case in @(
            @{ Label = "account ID"; Arguments = @{ AccountToGet = $scopedAccountId } }
            @{ Label = "asset and account IDs"; Arguments = @{ AssetToGet = $scopedAssetId; AccountToGet = $scopedAccountId } }
            @{ Label = "names and partition ID"; Arguments = @{ AssetToGet = $scopedAssetName; AccountToGet = $scopedAccountName; AssetPartitionId = $partitionId } }
            @{ Label = "account name and partition name"; Arguments = @{ AccountToGet = $scopedAccountName; AssetPartition = $partitionName } }
            @{ Label = "objects and partition object"; Arguments = @{ AssetToGet = @{ Id = $scopedAssetId }; AccountToGet = @{ Id = $scopedAccountId }; AssetPartition = @{ Id = $partitionId } } }
            @{ Label = "partition ID precedence"; Arguments = @{ AccountToGet = $scopedAccountId; AssetPartitionId = $partitionId; AssetPartition = "${partitionName}_Missing" } }
        )) {
            $arguments = $case.Arguments
            Test-SgPsAssert "Account owner getter returns exact principal IDs/kinds using $($case.Label)" {
                $before = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$scopedAccountId/ManagedBy" -JsonOutput
                $owners = @(Get-SafeguardAssetAccountOwner -Insecure @arguments -Fields Id,PrincipalKind)
                $keys = ($owners | ForEach-Object { "$($_.PrincipalKind):$($_.Id)" } | Sort-Object) -join ","
                $after = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$scopedAccountId/ManagedBy" -JsonOutput
                $owners.Count -eq 2 -and @($owners[0].PSObject.Properties.Name).Count -eq 2 -and
                    $keys -eq "Group:$($Context.SuiteData['OwnerGroupId']),User:$($Context.SuiteData['OwnerId'])" -and $before -ceq $after
            }
        }
        Test-SgPsAssert "Owner getters respect named and current partition scope" {
            Enter-SafeguardAssetPartition -Insecure $partitionId
            try {
                $assetOwners = @(Get-SafeguardAssetOwner -Insecure $scopedAssetName -Fields Id,PrincipalKind)
                $accountOwners = @(Get-SafeguardAssetAccountOwner -Insecure -AccountToGet $scopedAccountName -Fields Id,PrincipalKind)
                $explicitOwners = @(Get-SafeguardAssetOwner -Insecure @{ Id = $scopedAssetId } -AssetPartition $partitionName -Fields Id,PrincipalKind)
                $assetOwners.Count -eq 2 -and $accountOwners.Count -eq 2 -and $explicitOwners.Count -eq 2 -and
                    ($assetOwners | ConvertTo-Json -Depth 100 -Compress) -ceq ($accountOwners | ConvertTo-Json -Depth 100 -Compress) -and
                    ($assetOwners | ConvertTo-Json -Depth 100 -Compress) -ceq ($explicitOwners | ConvertTo-Json -Depth 100 -Compress)
            } finally { Exit-SafeguardAssetPartition }
        }
        Test-SgPsAssertThrows "Account owner getter rejects mismatched asset and account IDs without partition scoping" {
            Get-SafeguardAssetAccountOwner -Insecure $assetId $scopedAccountId
        } -ExpectedMessage "does not belong"
        Test-SgPsAssertThrows "Account owner getter rejects an account from another partition" {
            Get-SafeguardAssetAccountOwner -Insecure -AccountToGet $scopedAccountId -AssetPartitionId -1
        } -ExpectedMessage "Unable to find"
        Test-SgPsAssertThrows "Asset owner getter rejects an asset from another partition" {
            Get-SafeguardAssetOwner -Insecure $scopedAssetId -AssetPartitionId -1
        } -ExpectedMessage "Unable to find"
        Test-SgPsAssertThrows "Account owner getter rejects an unknown ID" {
            Get-SafeguardAssetAccountOwner -Insecure -AccountToGet ([int]::MaxValue)
        } -ExpectedMessage "404"
        Test-SgPsAssertThrows "Account owner getter rejects an unknown account name" {
            Get-SafeguardAssetAccountOwner -Insecure $scopedAssetId "${scopedAccountName}_Missing"
        } -ExpectedMessage "Unable to find"
        Test-SgPsAssertThrows "Account owner getter rejects an ambiguous unscoped account name" {
            Get-SafeguardAssetAccountOwner -Insecure -AccountToGet $scopedAccountName
        } -ExpectedMessage "Found 2 accounts"
        Test-SgPsAssertThrows "Account owner getter rejects invalid principal fields" {
            Get-SafeguardAssetAccountOwner -Insecure -AccountToGet $scopedAccountId -Fields NotAnIdentityField
        } -ExpectedMessage "70002"
        Test-SgPsAssert "Account owner getter supports principal field exclusion" {
            $owners = @(Get-SafeguardAssetAccountOwner -Insecure -AccountToGet $scopedAccountId -Fields "-Name")
            $owners.Count -eq 2 -and $owners[0].Id -and $null -eq $owners[0].PSObject.Properties["Name"]
        }

        Test-SgPsAssert "Account owner getter observes removals without changing asset assignments or generic account output" {
            Invoke-SafeguardMethod -Insecure Core PUT "AssetAccounts/$scopedAccountId/ManagedBy" -JsonBody "[]" | Out-Null
            $raw = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$scopedAccountId" -Parameters @{ fields = "Id,ManagedBy" }
            $generic = Get-SafeguardAssetAccount -Insecure -AccountToGet $scopedAccountId -Fields Id,ManagedBy
            @(Get-SafeguardAssetAccountOwner -Insecure -AccountToGet $scopedAccountId).Count -eq 0 -and
                @($raw.ManagedBy).Count -eq 0 -and
                ($generic | ConvertTo-Json -Depth 100 -Compress) -ceq ($raw | ConvertTo-Json -Depth 100 -Compress) -and
                @(Get-SafeguardAssetOwner -Insecure $scopedAssetId).Count -eq 2
        }

        # --- Partition-scoped account resolution ---
        foreach ($case in @(
            @{ Label = "account ID and partition ID"; Arguments = @{ AccountToGet = $scopedAccountId; AssetPartitionId = $partitionId } }
            @{ Label = "account ID and partition name"; Arguments = @{ AccountToGet = $scopedAccountId; AssetPartition = $partitionName } }
            @{ Label = "asset ID, account ID and partition ID"; Arguments = @{ AssetToGet = $scopedAssetId; AccountToGet = $scopedAccountId; AssetPartitionId = $partitionId } }
            @{ Label = "account name and partition ID"; Arguments = @{ AccountToGet = $scopedAccountName; AssetPartitionId = $partitionId } }
        )) {
            $arguments = $case.Arguments
            Test-SgPsAssert "Get-SafeguardAssetAccount resolves in a partition by $($case.Label)" {
                $account = Get-SafeguardAssetAccount -Insecure @arguments
                $account.Id -eq $scopedAccountId -and $account.Name -eq $scopedAccountName
            }
        }
        Test-SgPsAssert "Get-SafeguardAssetAccount resolves an account ID in the current partition" {
            Enter-SafeguardAssetPartition -Insecure $partitionId
            try {
                (Get-SafeguardAssetAccount -Insecure -AccountToGet $scopedAccountId).Id -eq $scopedAccountId
            } finally {
                Exit-SafeguardAssetPartition
            }
        }
        Test-SgPsAssert "Edit-SafeguardAssetAccount resolves in a partition by account name" {
            $updated = Edit-SafeguardAssetAccount -Insecure -AccountToEdit $scopedAccountName `
                -AssetPartitionId $partitionId -Description "Partition resolver test"
            $restored = Edit-SafeguardAssetAccount -Insecure -AccountToEdit $scopedAccountId `
                -AssetPartitionId $partitionId -Description "Partition-scoped test account"
            $updated.Description -eq "Partition resolver test" -and $restored.Description -eq "Partition-scoped test account"
        }
        Test-SgPsAssertThrows "Get-SafeguardAssetAccount rejects an account ID from another partition" {
            $null = Get-SafeguardAssetAccount -Insecure -AccountToGet $Context.SuiteData["AccountId"] `
                -AssetPartitionId $partitionId
        } -ExpectedMessage "Unable to find account matching"
        Test-SgPsAssertThrows "Get-SafeguardAssetAccount rejects an account ID outside the current partition" {
            Enter-SafeguardAssetPartition -Insecure $partitionId
            try {
                $null = Get-SafeguardAssetAccount -Insecure -AccountToGet $Context.SuiteData["AccountId"]
            } finally {
                Exit-SafeguardAssetPartition
            }
        } -ExpectedMessage "Unable to find account matching"

        $initialGroups = @("Target Operators", "Target Auditors")
        $unrelatedProperties = @("Id", "Name", "Description", "DomainName", "Asset",
            "AssetPartitionId", "PasswordProfile", "Disabled", "HasPassword")
        $accountBefore = Get-SafeguardAssetAccount -Insecure -AccountToGet $scopedAccountId
        $unrelatedBefore = $accountBefore | Select-Object -Property $unrelatedProperties |
            ConvertTo-Json -Depth 100 -Compress

        Test-SgPsAssert "Elevation-group getter emits no entries for an empty list" {
            @(Get-SafeguardAccountElevationGroup -Insecure -AccountToGet $scopedAccountId).Count -eq 0
        }

        Edit-SafeguardAssetAccount -Insecure -AccountToEdit $scopedAccountId `
            -PrivilegeGroupMembershipList $initialGroups | Out-Null

        foreach ($case in @(
            @{ Label = "asset/account IDs"; Arguments = @{ AssetToGet = $scopedAssetId; AccountToGet = $scopedAccountId } }
            @{ Label = "account ID alone"; Arguments = @{ AccountToGet = $scopedAccountId } }
            @{ Label = "asset/account names and partition ID"; Arguments = @{ AssetToGet = $scopedAssetName; AccountToGet = $scopedAccountName; AssetPartitionId = $partitionId } }
            @{ Label = "account name and partition name"; Arguments = @{ AccountToGet = $scopedAccountName; AssetPartition = $partitionName } }
            @{ Label = "asset/account objects"; Arguments = @{ AssetToGet = $accountBefore.Asset; AccountToGet = $accountBefore } }
            @{ Label = "partition ID precedence"; Arguments = @{ AccountToGet = $scopedAccountId; AssetPartitionId = $partitionId; AssetPartition = "${partitionName}_Missing" } }
        )) {
            $arguments = $case.Arguments
            Test-SgPsAssert "Elevation-group getter returns strings using $($case.Label)" {
                $groups = @(Get-SafeguardAccountElevationGroup -Insecure @arguments)
                $groups.Count -eq 2 -and $groups[0] -is [string] -and $groups[1] -is [string] -and
                    ($groups -join "|") -ceq ($initialGroups -join "|")
            }
        }

        Test-SgPsAssert "Elevation-group setter returns the updated account after replacement" {
            $updated = Set-SafeguardAccountElevationGroup -Insecure $scopedAssetId $scopedAccountId `
                -PrivilegeGroupMembershipList @("Target Reviewers")
            $updated.Id -eq $scopedAccountId -and @($updated.PrivilegeGroupMembershipList).Count -eq 1 -and
                $updated.PrivilegeGroupMembershipList[0] -ceq "Target Reviewers"
        }
        Test-SgPsAssert "Elevation-group replacement persists without merging" {
            $readback = Get-SafeguardAssetAccount -Insecure -AccountToGet $scopedAccountId
            @($readback.PrivilegeGroupMembershipList).Count -eq 1 -and
                $readback.PrivilegeGroupMembershipList[0] -ceq "Target Reviewers"
        }
        Test-SgPsAssert "Elevation-group replacement preserves unrelated account properties" {
            $readback = Get-SafeguardAssetAccount -Insecure -AccountToGet $scopedAccountId
            ($readback | Select-Object -Property $unrelatedProperties |
                ConvertTo-Json -Depth 100 -Compress) -ceq $unrelatedBefore
        }

        foreach ($case in @(
            @{ Label = "account ID alone"; Arguments = @{ AccountToEdit = $scopedAccountId } }
            @{ Label = "asset/account names and partition ID"; Arguments = @{ AssetToEdit = $scopedAssetName; AccountToEdit = $scopedAccountName; AssetPartitionId = $partitionId } }
            @{ Label = "account name and partition name"; Arguments = @{ AccountToEdit = $scopedAccountName; AssetPartition = $partitionName } }
            @{ Label = "asset/account objects"; Arguments = @{ AssetToEdit = $accountBefore.Asset; AccountToEdit = $accountBefore } }
            @{ Label = "partition ID precedence"; Arguments = @{ AccountToEdit = $scopedAccountId; AssetPartitionId = $partitionId; AssetPartition = "${partitionName}_Missing" } }
        )) {
            $arguments = $case.Arguments
            $replacementGroups = @("Target $($case.Label.Replace('/', ' '))")
            Test-SgPsAssert "Elevation-group setter replaces the list using $($case.Label)" {
                $updated = Set-SafeguardAccountElevationGroup -Insecure @arguments `
                    -PrivilegeGroupMembershipList $replacementGroups
                $readback = Get-SafeguardAssetAccount -Insecure -AccountToGet $scopedAccountId
                $updated.Id -eq $scopedAccountId -and @($readback.PrivilegeGroupMembershipList).Count -eq 1 -and
                    $readback.PrivilegeGroupMembershipList[0] -ceq $replacementGroups[0]
            }
        }

        Test-SgPsAssert "Elevation-group wrappers honor the current partition" {
            Enter-SafeguardAssetPartition -Insecure $partitionId
            try {
                $updated = Set-SafeguardAccountElevationGroup -Insecure -AccountToEdit $scopedAccountName `
                    -PrivilegeGroupMembershipList $initialGroups
                $groups = @(Get-SafeguardAccountElevationGroup -Insecure -AccountToGet $scopedAccountName)
                $readback = Get-SafeguardAssetAccount -Insecure -AccountToGet $scopedAccountId
                $updated.Id -eq $scopedAccountId -and $groups.Count -eq 2 -and
                    ($groups -join "|") -ceq ($initialGroups -join "|") -and
                    ($readback.PrivilegeGroupMembershipList -join "|") -ceq ($initialGroups -join "|")
            } finally {
                Exit-SafeguardAssetPartition
            }
        }

        foreach ($command in @("Get-SafeguardAccountElevationGroup", "Set-SafeguardAccountElevationGroup")) {
            $selector = if ($command -like "Get-*") { "AccountToGet" } else { "AccountToEdit" }
            $arguments = @{ Insecure = $true; ErrorAction = "Stop" }
            if ($command -like "Set-*") { $arguments.PrivilegeGroupMembershipList = @("Target Rejected") }

            Test-SgPsAssertThrows "$command propagates account-name lookup failures" {
                $arguments[$selector] = "${scopedAccountName}_Missing"
                $null = & $command @arguments
            } -ExpectedMessage "Unable to find account matching"
            Test-SgPsAssertThrows "$command propagates account-ID API failures" {
                $arguments[$selector] = [int]::MaxValue
                $null = & $command @arguments
            }
            Test-SgPsAssertThrows "$command rejects an account in a different partition" {
                $arguments[$selector] = $scopedAccountId
                $null = & $command @arguments -AssetPartitionId -1
            } -ExpectedMessage "Unable to find account matching"
            Test-SgPsAssertThrows "$command propagates authentication failures" {
                $arguments[$selector] = $scopedAccountId
                $null = & $command @arguments -Appliance $Context.Appliance -AccessToken "invalid-test-token"
            }
        }
        Test-SgPsAssertThrows "Elevation-group setter rejects a null list" {
            $null = Set-SafeguardAccountElevationGroup -Insecure -AccountToEdit $scopedAccountId `
                -PrivilegeGroupMembershipList $null
        } -ExpectedMessage "PrivilegeGroupMembershipList"

        # A non-interactive child rejects omitted mandatory parameters instead of prompting.
        foreach ($case in @(
            @{ Label = "getter account selector"; Invocation = "Get-SafeguardAccountElevationGroup"; Parameter = "AccountToGet" }
            @{ Label = "setter account selector"; Invocation = "Set-SafeguardAccountElevationGroup -PrivilegeGroupMembershipList @()"; Parameter = "AccountToEdit" }
            @{ Label = "setter list"; Invocation = "Set-SafeguardAccountElevationGroup -AccountToEdit 1"; Parameter = "PrivilegeGroupMembershipList" }
        )) {
            Test-SgPsAssert "Elevation-group wrappers reject an omitted $($case.Label)" {
                $modulePath = Join-Path $Context.ModuleRoot "safeguard-ps.psd1"
                $escapedPath = $modulePath.Replace("'", "''")
                $script = "Import-Module '$escapedPath'; try { $($case.Invocation); exit 1 } catch { " +
                    "if (`$_.FullyQualifiedErrorId -like 'MissingMandatoryParameter*' -and " +
                    "`$_.Exception.Message -like '*$($case.Parameter)*') { exit 0 }; exit 2 }"
                & pwsh -NoProfile -NonInteractive -Command $script
                $LASTEXITCODE -eq 0
            }
        }
        Test-SgPsAssert "Rejected elevation-group updates leave the list and unrelated properties unchanged" {
            $readback = Get-SafeguardAssetAccount -Insecure -AccountToGet $scopedAccountId
            @($readback.PrivilegeGroupMembershipList).Count -eq 2 -and
                ($readback.PrivilegeGroupMembershipList -join "|") -ceq ($initialGroups -join "|") -and
                ($readback | Select-Object -Property $unrelatedProperties |
                    ConvertTo-Json -Depth 100 -Compress) -ceq $unrelatedBefore
        }

        Test-SgPsAssert "Elevation-group setter returns an empty list after explicit clearing" {
            $updated = Set-SafeguardAccountElevationGroup -Insecure -AccountToEdit $scopedAccountId `
                -PrivilegeGroupMembershipList @()
            $updated.Id -eq $scopedAccountId -and @($updated.PrivilegeGroupMembershipList).Count -eq 0
        }
        Test-SgPsAssert "Elevation-group clearing persists and the getter emits no entries" {
            $readback = Get-SafeguardAssetAccount -Insecure -AccountToGet $scopedAccountId
            @($readback.PrivilegeGroupMembershipList).Count -eq 0 -and
                @(Get-SafeguardAccountElevationGroup -Insecure -AccountToGet $scopedAccountId).Count -eq 0
        }
        Test-SgPsAssert "Elevation-group clearing preserves unrelated account properties" {
            $readback = Get-SafeguardAssetAccount -Insecure -AccountToGet $scopedAccountId
            ($readback | Select-Object -Property $unrelatedProperties |
                ConvertTo-Json -Depth 100 -Compress) -ceq $unrelatedBefore
        }
    }

    Cleanup = {
        param($Context)
        # Registered cleanups handle deletion in LIFO order (accounts before asset)
    }
}
