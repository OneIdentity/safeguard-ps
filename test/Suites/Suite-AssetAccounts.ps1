@{
    Name        = "Asset Account Management"
    Description = "Tests asset account CRUD, application classification, namespaces, object-based creation, password management, enable/disable operations, partition-scoped resolution, and elevation groups"
    Modules     = @("assets")
    SetupModules = @("assetpartitions", "groups", "passwordprofiles", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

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

        # Asset names are unique appliance-wide, so shared resolution uses the network address fallback
        $sharedPartition = New-SafeguardAssetPartition -Insecure -Name "${prefix}_SharedAddressPartition"
        $Context.SuiteData["SharedPartitionId"] = $sharedPartition.Id
        $Context.SuiteData["SharedPartitionName"] = $sharedPartition.Name
        Register-SgPsTestCleanup -Description "Delete shared-address test partition" -Action {
            param($Ctx)
            Remove-SafeguardAssetPartition -Insecure $Ctx.SuiteData["SharedPartitionId"] | Out-Null
        }
        $sharedAddress = "$($prefix.ToLowerInvariant())-shared.test"
        $Context.SuiteData["SharedAddress"] = $sharedAddress
        $Context.SuiteData["SharedAddressAssets"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete shared-address ownership test assets" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["SharedAddressAssets"]) { Remove-SafeguardAsset -Insecure $item.Id | Out-Null }
        }
        foreach ($target in @(@{ Suffix = "Default"; PartitionId = -1 }, @{ Suffix = "Scoped"; PartitionId = $sharedPartition.Id })) {
            $Context.SuiteData["SharedAddressAssets"].Add((New-SafeguardAsset -Insecure -DisplayName "${prefix}_SharedAddress$($target.Suffix)" `
                -AssetPartitionId $target.PartitionId -Platform 521 -NetworkAddress $sharedAddress `
                -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery))
        }

        # Creation fixtures for application-account classification, namespaces, and object creation.
        # Kubernetes Secrets (569) and SPP Accounts (571) are built-in platforms that use AccountNamespace;
        # the API exposes no capability flag for namespace usage.
        $createAccountNames = @("AppClass", "OrdClass", "NsK8s", "NsK8sDefault", "NsSpp", "NsSppMissing",
            "ObjParent", "ObjByName", "ObjFull", "ObjTemplate", "ObjMismatch", "ObjNoParent", "Positional", "AppSupported", "OrdSupported",
            "AppSupportedObj", "ObjByAddress", "ObjAppUnsupported", "ObjMismatchName") |
            ForEach-Object { "${prefix}_C_$_" }
        $Context.SuiteData["CreateAccountNames"] = $createAccountNames
        foreach ($name in $createAccountNames) { Remove-SgPsStaleTestObject -Collection "AssetAccounts" -Name $name }
        foreach ($suffix in @("Other", "K8s", "SppAccts", "AppSupported")) {
            Remove-SgPsStaleTestObject -Collection "Assets" -Name "${prefix}_C_Asset$suffix"
        }
        $Context.SuiteData["CreateAssets"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete account-creation fixture assets" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["CreateAssets"]) { try { Remove-SafeguardAsset -Insecure $item.Id | Out-Null } catch {} }
        }
        foreach ($fixture in @(@{ Suffix = "Other"; Platform = 500 }, @{ Suffix = "K8s"; Platform = 569 }, @{ Suffix = "SppAccts"; Platform = 571 })) {
            $created = New-SafeguardAsset -Insecure -DisplayName "${prefix}_C_Asset$($fixture.Suffix)" `
                -Platform $fixture.Platform -NetworkAddress "$($prefix.ToLowerInvariant())-c-$($fixture.Suffix.ToLowerInvariant()).test" `
                -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery
            $Context.SuiteData["CreateAssets"].Add($created)
            $Context.SuiteData["CreateAsset$($fixture.Suffix)"] = $created
        }
        Remove-SgPsStaleTestObject -Collection "AssetPartitions/-1/PasswordProfiles" -Name "${prefix}_C_Profile"
        # A non-default profile proves the object's PasswordProfile is honored rather than defaulted
        $defaultProfileId = (Get-SafeguardAssetPartition -Insecure -1).DefaultProfileId
        $pwProfile = Copy-SafeguardPasswordProfile -Insecure -AssetPartitionId -1 -ProfileToCopy $defaultProfileId -CopyName "${prefix}_C_Profile"
        $Context.SuiteData["CreateProfileId"] = $pwProfile.Id
        Register-SgPsTestCleanup -Description "Delete account-creation password profile" -Action {
            param($Ctx)
            try { Remove-SafeguardPasswordProfile -Insecure -AssetPartitionId -1 $Ctx.SuiteData["CreateProfileId"] | Out-Null } catch {}
        }
        # Registered after the assets so LIFO cleanup removes accounts first
        $Context.SuiteData["CreatedAccountIds"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete account-creation test accounts" -Action {
            param($Ctx)
            foreach ($id in $Ctx.SuiteData["CreatedAccountIds"]) { try { Remove-SafeguardAssetAccount -Insecure -AccountToDelete $id | Out-Null } catch {} }
        }

        $Context.SuiteData["OwnerPagingGroups"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete ownership paging groups" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["OwnerPagingGroups"]) {
                Remove-SafeguardUserGroup -Insecure $item.Id | Out-Null
            }
        }
        for ($i = 0; $i -lt 101; $i++) {
            $Context.SuiteData["OwnerPagingGroups"].Add((New-SafeguardUserGroup -Insecure "${prefix}_OwnerPage$i"))
        }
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
        Test-SgPsAssertThrows "Asset owner getter rejects a network address shared across partitions without scoping" {
            Get-SafeguardAssetOwner -Insecure $Context.SuiteData["SharedAddress"]
        } -ExpectedMessage "Found 2 assets"
        Test-SgPsAssert "Asset owner getter resolves a shared network address within each named partition" {
            $defaultAsset = $Context.SuiteData["SharedAddressAssets"][0]
            $scopedSharedAsset = $Context.SuiteData["SharedAddressAssets"][1]
            Invoke-SafeguardMethod -Insecure Core PUT "Assets/$($defaultAsset.Id)/ManagedBy" -Body @(
                @{ Id = $Context.SuiteData["OwnerId"]; PrincipalKind = "User" }
            ) | Out-Null
            Invoke-SafeguardMethod -Insecure Core PUT "Assets/$($scopedSharedAsset.Id)/ManagedBy" -Body @(
                @{ Id = $Context.SuiteData["OwnerGroupId"]; PrincipalKind = "Group" }
            ) | Out-Null
            $defaultOwners = @(Get-SafeguardAssetOwner -Insecure $Context.SuiteData["SharedAddress"] -AssetPartitionId -1 -Fields Id,PrincipalKind)
            $scopedOwners = @(Get-SafeguardAssetOwner -Insecure $Context.SuiteData["SharedAddress"] -AssetPartition $Context.SuiteData["SharedPartitionName"] -Fields Id,PrincipalKind)
            $rawDefault = @(Invoke-SafeguardMethod -Insecure Core GET "Assets/$($defaultAsset.Id)/ManagedBy")
            $rawScoped = @(Invoke-SafeguardMethod -Insecure Core GET "Assets/$($scopedSharedAsset.Id)/ManagedBy")
            $defaultOwners.Count -eq 1 -and "$($defaultOwners[0].PrincipalKind):$($defaultOwners[0].Id)" -eq "User:$($Context.SuiteData['OwnerId'])" -and
                $scopedOwners.Count -eq 1 -and "$($scopedOwners[0].PrincipalKind):$($scopedOwners[0].Id)" -eq "Group:$($Context.SuiteData['OwnerGroupId'])" -and
                $rawDefault.Count -eq 1 -and $rawDefault[0].Id -eq $defaultOwners[0].Id -and
                $rawScoped.Count -eq 1 -and $rawScoped[0].Id -eq $scopedOwners[0].Id
        }
        Test-SgPsAssert "Owner getters accept explicit connection details" {
            $connection = @{ Appliance = $Context.Appliance; AccessToken = $SafeguardSession.AccessToken; Insecure = $true }
            $assetOwners = @(Get-SafeguardAssetOwner @connection $scopedAssetId -Fields Id,PrincipalKind)
            $accountOwners = @(Get-SafeguardAssetAccountOwner @connection -AccountToGet $scopedAccountName -AssetPartitionId $partitionId -Fields Id,PrincipalKind)
            $expected = "Group:$($Context.SuiteData['OwnerGroupId']),User:$($Context.SuiteData['OwnerId'])"
            (($assetOwners | ForEach-Object { "$($_.PrincipalKind):$($_.Id)" } | Sort-Object) -join ",") -eq $expected -and
                (($accountOwners | ForEach-Object { "$($_.PrincipalKind):$($_.Id)" } | Sort-Object) -join ",") -eq $expected
        }
        Test-SgPsAssert "Owner getters read every assigned owner across pages exactly once" {
            $pagingAccountId = $Context.SuiteData["DuplicateOwnerAccountId"]
            $body = @($Context.SuiteData["OwnerPagingGroups"] | ForEach-Object { @{ Id = $_.Id; PrincipalKind = "Group" } })
            $expected = ($Context.SuiteData["OwnerPagingGroups"].Id | Sort-Object) -join ","
            Invoke-SafeguardMethod -Insecure Core PUT "Assets/$assetId/ManagedBy" -Body $body | Out-Null
            Invoke-SafeguardMethod -Insecure Core PUT "AssetAccounts/$pagingAccountId/ManagedBy" -Body $body | Out-Null
            try {
                $assetCount = Invoke-SafeguardMethod -Insecure Core GET "Assets/$assetId/ManagedBy" -Parameters @{ count = $true }
                $accountCount = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$pagingAccountId/ManagedBy" -Parameters @{ count = $true }
                $assetOwners = @(Get-SafeguardAssetOwner -Insecure $assetId -Fields Id,PrincipalKind)
                $accountOwners = @(Get-SafeguardAssetAccountOwner -Insecure -AccountToGet $pagingAccountId -Fields Id,PrincipalKind)
                $assetCount -eq 101 -and $accountCount -eq 101 -and
                    $assetOwners.Count -eq 101 -and (($assetOwners.Id | Sort-Object) -join ",") -eq $expected -and
                    $accountOwners.Count -eq 101 -and (($accountOwners.Id | Sort-Object) -join ",") -eq $expected -and
                    @($assetOwners + $accountOwners | Where-Object PrincipalKind -ne "Group").Count -eq 0
            } finally {
                Invoke-SafeguardMethod -Insecure Core PUT "Assets/$assetId/ManagedBy" -JsonBody "[]" | Out-Null
                Invoke-SafeguardMethod -Insecure Core PUT "AssetAccounts/$pagingAccountId/ManagedBy" -JsonBody "[]" | Out-Null
            }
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
        } -ExpectedMessage "Unable to find account with Id '$($Context.SuiteData["AccountId"])' in asset partition (Id=$partitionId)"
        Test-SgPsAssertThrows "Get-SafeguardAssetAccount rejects an account ID outside the current partition" {
            Enter-SafeguardAssetPartition -Insecure $partitionId
            try {
                $null = Get-SafeguardAssetAccount -Insecure -AccountToGet $Context.SuiteData["AccountId"]
            } finally {
                Exit-SafeguardAssetPartition
            }
        } -ExpectedMessage "Unable to find account with Id '$($Context.SuiteData["AccountId"])' in asset partition (Id=$partitionId)"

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
            } -ExpectedMessage "Unable to find account named '${scopedAccountName}_Missing'"
            Test-SgPsAssertThrows "$command propagates account-ID API failures" {
                $arguments[$selector] = [int]::MaxValue
                $null = & $command @arguments
            }
            Test-SgPsAssertThrows "$command rejects an account in a different partition" {
                $arguments[$selector] = $scopedAccountId
                $null = & $command @arguments -AssetPartitionId -1
            } -ExpectedMessage "Unable to find account with Id '$scopedAccountId' in asset partition (Id=-1)"
            Test-SgPsAssertThrows "$command propagates authentication failures" {
                $arguments[$selector] = $scopedAccountId
                $null = & $command @arguments -Appliance $Context.Appliance -AccessToken "invalid-test-token"
            }
        }
        Test-SgPsAssertThrows "Elevation-group setter rejects a null list" {
            $null = Set-SafeguardAccountElevationGroup -Insecure -AccountToEdit $scopedAccountId `
                -PrivilegeGroupMembershipList $null
        } -ExpectedMessage "PrivilegeGroupMembershipList"

        # --- Elevation-group parent validation: an account selector must belong to the supplied asset ---
        $defaultAssetId = $Context.SuiteData["AssetId"]
        $defaultAccountId = $Context.SuiteData["AccountId"]
        $defaultBefore = Get-SafeguardAssetAccount -Insecure -AccountToGet $defaultAccountId |
            Select-Object -Property ($unrelatedProperties + "PrivilegeGroupMembershipList") |
            ConvertTo-Json -Depth 100 -Compress
        $forgedAccount = Get-SafeguardAssetAccount -Insecure -AccountToGet $scopedAccountId
        $forgedAccount.Asset.Id = $defaultAssetId
        foreach ($case in @(
            @{ Label = "numeric IDs"; Asset = $defaultAssetId; Account = $scopedAccountId }
            @{ Label = "numeric IDs in reverse"; Asset = $scopedAssetId; Account = $defaultAccountId }
            @{ Label = "an account object with a forged parent"; Asset = $defaultAssetId; Account = $forgedAccount }
        )) {
            $mismatch = $case
            Test-SgPsAssertThrows "Elevation-group getter rejects a mismatched asset and account using $($mismatch.Label)" {
                $null = Get-SafeguardAccountElevationGroup -Insecure -AssetToGet $mismatch.Asset -AccountToGet $mismatch.Account
            } -ExpectedMessage "does not belong to asset"
            Test-SgPsAssertThrows "Elevation-group setter rejects a mismatched asset and account using $($mismatch.Label)" {
                $null = Set-SafeguardAccountElevationGroup -Insecure -AssetToEdit $mismatch.Asset -AccountToEdit $mismatch.Account `
                    -PrivilegeGroupMembershipList @("Target Mismatch")
            } -ExpectedMessage "does not belong to asset"
        }
        Test-SgPsAssert "Rejected mismatched elevation-group updates leave the other asset's account unchanged" {
            (Get-SafeguardAssetAccount -Insecure -AccountToGet $defaultAccountId |
                Select-Object -Property ($unrelatedProperties + "PrivilegeGroupMembershipList") |
                ConvertTo-Json -Depth 100 -Compress) -ceq $defaultBefore
        }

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
        # --- Account creation: application classification, namespaces, and complete object creation ---
        $prefix = $Context.TestPrefix
        $otherAsset = $Context.SuiteData["CreateAssetOther"]
        $k8sAsset = $Context.SuiteData["CreateAssetK8s"]
        $sppAsset = $Context.SuiteData["CreateAssetSppAccts"]
        $createdIds = $Context.SuiteData["CreatedAccountIds"]
        $countAccountsNamed = {
            param($Name)
            $found = Invoke-SafeguardMethod -Insecure Core GET AssetAccounts -Parameters @{ filter = "Name eq '$Name'"; fields = "Id" }
            @($found | Where-Object { $null -ne $_.Id }).Count
        }
        $newTracked = {
            param([hashtable]$Splat)
            $created = New-SafeguardAssetAccount -Insecure @Splat
            if ($created.Id) { $createdIds.Add($created.Id) }
            $created
        }

        Test-SgPsAssert "New-SafeguardAssetAccount keeps attribute positions and defaults to the attribute set" {
            $cmd = Get-Command New-SafeguardAssetAccount
            $attr = $cmd.ParameterSets | Where-Object Name -eq "Attributes"
            $parent = $attr.Parameters | Where-Object Name -eq "ParentAsset"
            $acctName = $attr.Parameters | Where-Object Name -eq "NewAccountName"
            $obj = ($cmd.ParameterSets | Where-Object Name -eq "Object").Parameters
            $cmd.DefaultParameterSet -eq "Attributes" -and $parent.Position -eq 0 -and $parent.IsMandatory -and
                $acctName.Position -eq 1 -and $acctName.IsMandatory -and
                ($obj | Where-Object Name -eq "AccountObject").IsMandatory -and
                -not ($obj | Where-Object Name -eq "ParentAsset").IsMandatory
        }

        Test-SgPsAssert "Edit-SafeguardAssetAccount does not expose IsApplicationAccount" {
            -not (Get-Command Edit-SafeguardAssetAccount).Parameters.ContainsKey("IsApplicationAccount")
        }

        Test-SgPsAssert "Fixture platforms do not report API-key application account support" {
            $other = Invoke-SafeguardMethod -Insecure Core GET "Platforms/$($otherAsset.PlatformId)"
            $k8s = Invoke-SafeguardMethod -Insecure Core GET "Platforms/$($k8sAsset.PlatformId)"
            $other.PasswordFeatureProperties.SupportsApiKeyApplicationAccounts -eq $false -and
                $k8s.PasswordFeatureProperties.SupportsApiKeyApplicationAccounts -eq $false
        }

        Test-SgPsAssert "IsApplicationAccount true is normalized to false on a platform without the capability" {
            $created = & $newTracked @{ ParentAsset = $otherAsset.Id; NewAccountName = "${prefix}_C_AppClass"; IsApplicationAccount = $true }
            $readback = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
            $readback.Asset.Id -eq $otherAsset.Id -and $readback.IsApplicationAccount -eq $false
        }

        Test-SgPsAssert "IsApplicationAccount false creates an ordinary account" {
            $created = & $newTracked @{ ParentAsset = $otherAsset.Id; NewAccountName = "${prefix}_C_OrdClass"; IsApplicationAccount = $false }
            $readback = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
            $readback.Name -eq "${prefix}_C_OrdClass" -and $readback.IsApplicationAccount -eq $false
        }

        # Starling Connect platforms need a connector registration, so the suite does not create them.
        # ApiKeyTarget.Asset opts in to an existing asset on such a platform instead.
        $apiKeyTarget = $Context.Environment.ApiKeyTarget
        $supporting = @(Invoke-SafeguardMethod -Insecure Core GET Platforms -Parameters @{
            filter = "PasswordFeatureProperties.SupportsApiKeyApplicationAccounts eq true and PlatformFamily ne 'StarlingConnect'" } |
            Where-Object { $null -ne $_.Id })
        if ($supporting.Count -gt 0) {
            Test-SgPsAssert "Application and ordinary accounts on a platform supporting API-key application accounts" {
                $platform = $supporting[0]
                $asset = New-SafeguardAsset -Insecure -DisplayName "${prefix}_C_AssetAppSupported" -Platform $platform.Id `
                    -NetworkAddress "$($prefix.ToLowerInvariant())-c-appsupported.test" -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery
                $Context.SuiteData["CreateAssets"].Add($asset)
                $app = & $newTracked @{ ParentAsset = $asset.Id; NewAccountName = "${prefix}_C_AppSupported"; IsApplicationAccount = $true }
                $ord = & $newTracked @{ ParentAsset = $asset.Id; NewAccountName = "${prefix}_C_OrdSupported" }
                (Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($app.Id)").IsApplicationAccount -eq $true -and
                    (Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($ord.Id)").IsApplicationAccount -eq $false
            }
        }
        elseif (Test-SgPsRequires -Capability ApiKeyTarget -Context $Context `
                -TestName "Application accounts on a platform supporting API-key application accounts") {
            $apiKeyAsset = Get-SafeguardAsset -Insecure $apiKeyTarget.Asset
            $apiKeyAssetBefore = $apiKeyAsset | ConvertTo-Json -Depth 100 -Compress
            Test-SgPsAssert "Configured asset platform reports API-key application account support" {
                (Invoke-SafeguardMethod -Insecure Core GET "Platforms/$($apiKeyAsset.PlatformId)").PasswordFeatureProperties.SupportsApiKeyApplicationAccounts -eq $true
            }
            Test-SgPsAssert "Named -IsApplicationAccount creates an application account on a supporting platform" {
                $created = & $newTracked @{ ParentAsset = $apiKeyAsset.Id; NewAccountName = "${prefix}_C_AppSupported"; IsApplicationAccount = $true }
                $r = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
                $r.Asset.Id -eq $apiKeyAsset.Id -and $r.IsApplicationAccount -eq $true
            }
            Test-SgPsAssert "AccountObject IsApplicationAccount creates an application account on a supporting platform" {
                $created = & $newTracked @{ AccountObject = @{ Name = "${prefix}_C_AppSupportedObj"; IsApplicationAccount = $true
                    Asset = @{ Name = $apiKeyAsset.Name } } }
                $r = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
                $r.Asset.Id -eq $apiKeyAsset.Id -and $r.IsApplicationAccount -eq $true
            }
            # Directory-backed platforms only accept ordinary accounts that exist remotely, so the name is supplied
            $ordName = $apiKeyTarget.OrdinaryAccount
            $ordinaryTest = "Ordinary account on a supporting platform is not an application account"
            if (Test-SgPsRequires -Capability ApiKeyOrdinaryAccount -Context $Context -TestName $ordinaryTest) {
                Test-SgPsAssert $ordinaryTest {
                    if (@(Get-SafeguardAssetAccount -Insecure $apiKeyAsset.Id -Fields Name |
                            Where-Object Name -eq $ordName).Count) {
                        throw "ApiKeyTarget.OrdinaryAccount is already registered on the configured asset; refusing to alter it."
                    }
                    $splat = @{ ParentAsset = $apiKeyAsset.Id; NewAccountName = $ordName }
                    if ($apiKeyTarget.OrdinaryDomain) { $splat.DomainName = $apiKeyTarget.OrdinaryDomain }
                    $created = & $newTracked $splat
                    $r = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
                    $r.Asset.Id -eq $apiKeyAsset.Id -and $r.IsApplicationAccount -eq $false
                }
            }
            Test-SgPsAssert "Configured asset record is unchanged" {
                (Get-SafeguardAsset -Insecure $apiKeyAsset.Id | ConvertTo-Json -Depth 100 -Compress) -ceq $apiKeyAssetBefore
            }
        }

        Test-SgPsAssert "AccountNamespace is stored on a Kubernetes Secrets account" {
            $created = & $newTracked @{ ParentAsset = $k8sAsset.Id; NewAccountName = "${prefix}_C_NsK8s"; AccountNamespace = "sgps-ns1" }
            (Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)").AccountNamespace -ceq "sgps-ns1"
        }

        Test-SgPsAssert "Omitted AccountNamespace uses the API default on Kubernetes Secrets" {
            $created = & $newTracked @{ ParentAsset = $k8sAsset.Id; NewAccountName = "${prefix}_C_NsK8sDefault" }
            (Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)").AccountNamespace -ceq "default"
        }

        Test-SgPsAssert "AccountNamespace is stored as the remote asset on an SPP Accounts account" {
            $created = & $newTracked @{ ParentAsset = $sppAsset.Name; NewAccountName = "${prefix}_C_NsSpp"; AccountNamespace = "remote-asset-1" }
            $readback = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
            $readback.Asset.Id -eq $sppAsset.Id -and $readback.AccountNamespace -ceq "remote-asset-1"
        }

        Test-SgPsAssertThrows "Missing required AccountNamespace surfaces the API validation error" {
            & $newTracked @{ ParentAsset = $sppAsset.Id; NewAccountName = "${prefix}_C_NsSppMissing" }
        } -ExpectedMessage "AccountNamespace"
        Test-SgPsAssert "Failed namespace validation created no account" {
            (& $countAccountsNamed "${prefix}_C_NsSppMissing") -eq 0
        }

        Test-SgPsAssert "Positional ordinary creation still works without classification fields" {
            $created = New-SafeguardAssetAccount -Insecure $Context.SuiteData["AssetName"] "${prefix}_C_Positional" -Description "positional"
            if ($created.Id) { $createdIds.Add($created.Id) }
            $readback = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
            $readback.Asset.Id -eq $assetId -and $readback.Description -eq "positional" -and $readback.IsApplicationAccount -eq $false
        }

        Test-SgPsAssert "AccountObject creation uses -ParentAsset when the object has no Asset" {
            $object = @{ Name = "${prefix}_C_ObjParent"; Description = "object via parent" }
            $created = & $newTracked @{ ParentAsset = $otherAsset.Name; AccountObject = $object }
            $readback = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
            $readback.Asset.Id -eq $otherAsset.Id -and $readback.Description -eq "object via parent" -and -not $object.ContainsKey("Asset")
        }

        Test-SgPsAssert "AccountObject creation resolves Asset.Name without mutating the caller object" {
            $object = [PSCustomObject]@{ Name = "${prefix}_C_ObjByName"; Asset = [PSCustomObject]@{ Name = $otherAsset.Name } }
            $created = & $newTracked @{ AccountObject = $object }
            $readback = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
            $readback.Asset.Id -eq $otherAsset.Id -and
                @($object.Asset.PSObject.Properties.Name) -join "," -eq "Name" -and $object.Asset.Name -eq $otherAsset.Name
        }

        Test-SgPsAssert "AccountObject creation preserves profile, request properties, and namespace" {
            $object = @{
                Name = "${prefix}_C_ObjFull"; Description = "full object"; AccountNamespace = "obj-ns"
                Asset = @{ Id = $k8sAsset.Id }
                PasswordProfile = @{ Id = $Context.SuiteData["CreateProfileId"] }
                RequestProperties = @{ AllowPasswordRequest = $false; AllowSessionRequest = $false; AllowSshKeyRequest = $false
                    AllowApiKeyRequest = $true; AllowFileRequest = $false }
            }
            $created = & $newTracked @{ ParentAsset = $k8sAsset.Id; AccountObject = $object }
            $Context.SuiteData["ObjFullId"] = $created.Id
            $r = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
            $r.Asset.Id -eq $k8sAsset.Id -and $r.Description -eq "full object" -and $r.AccountNamespace -ceq "obj-ns" -and
                $r.PasswordProfile.Id -eq $Context.SuiteData["CreateProfileId"] -and
                $r.RequestProperties.AllowPasswordRequest -eq $false -and $r.RequestProperties.AllowSessionRequest -eq $false -and
                $r.RequestProperties.AllowSshKeyRequest -eq $false -and $r.RequestProperties.AllowApiKeyRequest -eq $true -and
                $r.RequestProperties.AllowFileRequest -eq $false
        }

        Test-SgPsAssert "AccountObject creation accepts a full GET object as a template" {
            $template = Get-SafeguardAssetAccount -Insecure -AccountToGet $Context.SuiteData["ObjFullId"]
            $template.Name = "${prefix}_C_ObjTemplate"
            $templateJson = $template | ConvertTo-Json -Depth 100 -Compress
            $output = @(New-SafeguardAssetAccount -Insecure -AccountObject $template -Verbose 4>&1)
            $created = $output | Where-Object { $_ -isnot [System.Management.Automation.VerboseRecord] } | Select-Object -First 1
            if ($created.Id) { $createdIds.Add($created.Id) }
            # The request body is the verbose record that follows the request-body marker
            $messages = @($output | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] } | ForEach-Object { $_.Message })
            $marker = [array]::IndexOf($messages, "---Request Body---")
            $sent = $messages[$marker + 1] | ConvertFrom-Json
            $sentNames = @($sent.PSObject.Properties.Name)
            $responseOnly = @("Id", "CreatedDate", "CreatedByUserId", "CreatedByUserDisplayName", "Disabled",
                "IsServiceAccount", "Tags", "ManagedBy", "HasPassword", "HasApiKeys", "DirectoryProperties")
            $r = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
            $marker -ge 0 -and -not ($responseOnly | Where-Object { $sentNames -contains $_ }) -and
                $sentNames -contains "PasswordProfile" -and $sentNames -contains "RequestProperties" -and
                $sentNames -contains "AccountNamespace" -and
                $created.Id -ne $Context.SuiteData["ObjFullId"] -and $r.Name -eq "${prefix}_C_ObjTemplate" -and
                $r.Asset.Id -eq $k8sAsset.Id -and $r.AccountNamespace -ceq "obj-ns" -and
                $r.PasswordProfile.Id -eq $Context.SuiteData["CreateProfileId"] -and
                $r.RequestProperties.AllowPasswordRequest -eq $false -and $r.RequestProperties.AllowApiKeyRequest -eq $true -and
                ($template | ConvertTo-Json -Depth 100 -Compress) -ceq $templateJson
        }

        Test-SgPsAssert "AccountObject creation resolves Asset.NetworkAddress" {
            $created = & $newTracked @{ AccountObject = @{ Name = "${prefix}_C_ObjByAddress"; Asset = @{ NetworkAddress = $otherAsset.NetworkAddress } } }
            (Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)").Asset.Id -eq $otherAsset.Id
        }

        Test-SgPsAssert "AccountObject IsApplicationAccount true is normalized to false on a platform without the capability" {
            $created = & $newTracked @{ ParentAsset = $otherAsset.Id; AccountObject = @{ Name = "${prefix}_C_ObjAppUnsupported"; IsApplicationAccount = $true } }
            $r = Invoke-SafeguardMethod -Insecure Core GET "AssetAccounts/$($created.Id)"
            $r.Asset.Id -eq $otherAsset.Id -and $r.IsApplicationAccount -eq $false
        }

        Test-SgPsAssertThrows "AccountObject creation rejects a parent that differs from the object's Asset" {
            & $newTracked @{ ParentAsset = $assetId; AccountObject = @{ Name = "${prefix}_C_ObjMismatch"; Asset = @{ Id = $otherAsset.Id } } }
        } -ExpectedMessage "does not match"
        Test-SgPsAssert "Mismatched parent created no account" {
            (& $countAccountsNamed "${prefix}_C_ObjMismatch") -eq 0
        }

        Test-SgPsAssertThrows "AccountObject creation rejects a parent name that differs from the object's Asset name" {
            & $newTracked @{ ParentAsset = $k8sAsset.Name; AccountObject = @{ Name = "${prefix}_C_ObjMismatchName"; Asset = @{ Name = $otherAsset.Name } } }
        } -ExpectedMessage "does not match"
        Test-SgPsAssert "Mismatched parent name created no account" {
            (& $countAccountsNamed "${prefix}_C_ObjMismatchName") -eq 0
        }

        Test-SgPsAssertThrows "AccountObject creation requires a parent asset" {
            & $newTracked @{ AccountObject = @{ Name = "${prefix}_C_ObjNoParent" } }
        } -ExpectedMessage "parent asset is required"
        Test-SgPsAssert "Missing parent created no account" {
            (& $countAccountsNamed "${prefix}_C_ObjNoParent") -eq 0
        }
    }

    Cleanup = {
        param($Context)
        # Registered cleanups handle deletion in LIFO order (accounts before asset)
    }
}
