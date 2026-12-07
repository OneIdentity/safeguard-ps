@{
    Name        = "Asset Account Management"
    Description = "Tests asset account CRUD, password management, enable/disable operations, and partition-scoped resolution"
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
        $partitionId = $Context.SuiteData["ScopedPartitionId"]
        $partitionName = $Context.SuiteData["ScopedPartitionName"]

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
    }

    Cleanup = {
        param($Context)
        # Registered cleanups handle deletion in LIFO order (accounts before asset)
    }
}
