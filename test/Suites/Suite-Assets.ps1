@{
    Name        = "Asset Management"
    Description = "Tests asset CRUD, find, edit, and discovery operations"
    Modules     = @("assets")
    SetupModules = @("directories", "groups", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $testAsset = "${prefix}_Asset1"
        $testAsset2 = "${prefix}_Asset2"

        # Pre-cleanup
        Remove-SgPsStaleTestObject -Collection "Assets" -Name $testAsset
        Remove-SgPsStaleTestObject -Collection "Assets" -Name $testAsset2

        $Context.SuiteData["TestAsset"] = $testAsset
        $Context.SuiteData["TestAsset2"] = $testAsset2

        $owner = New-SafeguardUser -Insecure -Provider -1 -NewUserName "${prefix}_AssetOwner" `
            -Password (ConvertTo-SecureString ("Owner9!aA" + [guid]::NewGuid().ToString("N")) -AsPlainText -Force)
        $Context.SuiteData["OwnerId"] = $owner.Id
        Register-SgPsTestCleanup -Description "Delete asset ownership test user" -Action {
            param($Ctx)
            Remove-SafeguardUser -Insecure $Ctx.SuiteData["OwnerId"] | Out-Null
        }
        $group = New-SafeguardUserGroup -Insecure "${prefix}_AssetOwners"
        $Context.SuiteData["OwnerGroupId"] = $group.Id
        Register-SgPsTestCleanup -Description "Delete asset ownership test group" -Action {
            param($Ctx)
            Remove-SafeguardUserGroup -Insecure $Ctx.SuiteData["OwnerGroupId"] | Out-Null
        }
    }

    Execute = {
        param($Context)

        $testAsset = $Context.SuiteData["TestAsset"]
        $testAsset2 = $Context.SuiteData["TestAsset2"]

        # --- Get-SafeguardAsset (list all) ---
        Test-SgPsAssert "Get-SafeguardAsset lists assets" {
            $list = @(Get-SafeguardAsset -Insecure)
            $list -is [Array]
        }

        # --- New-SafeguardAsset (Linux platform, no service account) ---
        Test-SgPsAssert "New-SafeguardAsset creates an asset" {
            $asset = New-SafeguardAsset -Insecure -DisplayName $testAsset `
                -Platform 521 -NetworkAddress "10.0.0.100" `
                -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery
            $Context.SuiteData["AssetId"] = $asset.Id

            Register-SgPsTestCleanup -Description "Delete test asset $testAsset" -Action {
                param($Ctx)
                try { Remove-SafeguardAsset -Insecure $Ctx.SuiteData['AssetId'] } catch {}
            }

            $null -ne $asset.Id -and $asset.Name -eq $testAsset
        }

        Test-SgPsAssert "Asset owner getter emits no objects after explicit assignment clearing" {
            $id = $Context.SuiteData["AssetId"]
            Invoke-SafeguardMethod -Insecure Core PUT "Assets/$id/ManagedBy" -JsonBody "[]" | Out-Null
            @(Get-SafeguardAssetOwner -Insecure $id).Count -eq 0 -and
                (Invoke-SafeguardMethod -Insecure Core GET "Assets/$id/ManagedBy" -Parameters @{ count = $true }) -eq 0
        }
        Test-SgPsAssert "Asset ownership supports direct users and groups" {
            $id = $Context.SuiteData["AssetId"]
            Invoke-SafeguardMethod -Insecure Core PUT "Assets/$id/ManagedBy" -Body @(
                @{ Id = $Context.SuiteData["OwnerId"]; PrincipalKind = "User" }
                @{ Id = $Context.SuiteData["OwnerGroupId"]; PrincipalKind = "Group" }
            ) | Out-Null
            $readback = Invoke-SafeguardMethod -Insecure Core GET "Assets/$id" -Parameters @{ fields = "Id,ManagedBy" }
            $keys = ($readback.ManagedBy | ForEach-Object { "$($_.PrincipalKind):$($_.Id)" } | Sort-Object) -join ","
            $keys -eq "Group:$($Context.SuiteData['OwnerGroupId']),User:$($Context.SuiteData['OwnerId'])"
        }
        foreach ($selector in @($Context.SuiteData["AssetId"], $testAsset, @{ Id = $Context.SuiteData["AssetId"] })) {
            Test-SgPsAssert "Asset owner getter preserves exact assignments with selector $selector" {
                $id = $Context.SuiteData["AssetId"]
                $before = Invoke-SafeguardMethod -Insecure Core GET "Assets/$id" -Parameters @{ fields = "Id,Name,ManagedBy" } -JsonOutput
                $owners = @(Get-SafeguardAssetOwner -Insecure $selector -Fields Id,PrincipalKind)
                $keys = ($owners | ForEach-Object { "$($_.PrincipalKind):$($_.Id)" } | Sort-Object) -join ","
                $after = Invoke-SafeguardMethod -Insecure Core GET "Assets/$id" -Parameters @{ fields = "Id,Name,ManagedBy" } -JsonOutput
                $owners.Count -eq 2 -and @($owners[0].PSObject.Properties.Name).Count -eq 2 -and
                    $keys -eq "Group:$($Context.SuiteData['OwnerGroupId']),User:$($Context.SuiteData['OwnerId'])" -and $before -ceq $after
            }
        }
        Test-SgPsAssert "Asset owner getter supports identity field exclusion" {
            $owners = @(Get-SafeguardAssetOwner -Insecure $Context.SuiteData["AssetId"] -Fields "-Name")
            $owners.Count -eq 2 -and $owners[0].Id -and $null -eq $owners[0].PSObject.Properties["Name"]
        }
        Test-SgPsAssertThrows "Asset owner getter rejects invalid identity fields" {
            Get-SafeguardAssetOwner -Insecure $Context.SuiteData["AssetId"] -Fields NotAnIdentityField
        } -ExpectedMessage "70002"
        Test-SgPsAssert "Asset owner getter reflects persisted removal and leaves generic getter output unchanged" {
            $id = $Context.SuiteData["AssetId"]
            Invoke-SafeguardMethod -Insecure Core PUT "Assets/$id/ManagedBy" -JsonBody "[]" | Out-Null
            $generic = Get-SafeguardAsset -Insecure $id -Fields Id,Name,ManagedBy | ConvertTo-Json -Depth 100 -Compress
            $raw = Invoke-SafeguardMethod -Insecure Core GET "Assets/$id" -Parameters @{ fields = "Id,Name,ManagedBy" } |
                ConvertTo-Json -Depth 100 -Compress
            @(Get-SafeguardAssetOwner -Insecure $id).Count -eq 0 -and $generic -ceq $raw
        }
        Test-SgPsAssertThrows "Asset owner getter propagates a nonexistent ID" {
            Get-SafeguardAssetOwner -Insecure ([int]::MaxValue)
        } -ExpectedMessage "404"
        Test-SgPsAssertThrows "Asset owner getter rejects an unknown name" {
            Get-SafeguardAssetOwner -Insecure "$($Context.TestPrefix)_MissingAsset"
        } -ExpectedMessage "Unable to find"

        # --- Get-SafeguardAsset by ID ---
        Test-SgPsAssert "Get-SafeguardAsset by ID" {
            $asset = Get-SafeguardAsset -Insecure $Context.SuiteData["AssetId"]
            $asset.Name -eq $testAsset
        }

        # --- Get-SafeguardAsset by Name ---
        Test-SgPsAssert "Get-SafeguardAsset by Name" {
            $asset = Get-SafeguardAsset -Insecure $testAsset
            $asset.Name -eq $testAsset
        }

        # --- Get-SafeguardAsset with Fields ---
        Test-SgPsAssert "Get-SafeguardAsset with Fields" {
            $asset = Get-SafeguardAsset -Insecure $Context.SuiteData["AssetId"] `
                -Fields "Id","Name","NetworkAddress"
            $null -ne $asset.Id -and $asset.NetworkAddress -eq "10.0.0.100"
        }

        # --- Edit-SafeguardAsset (attributes) ---
        Test-SgPsAssert "Edit-SafeguardAsset updates attributes" {
            $updated = Edit-SafeguardAsset -Insecure $Context.SuiteData["AssetId"] `
                -Description "Updated by integration test" -NetworkAddress "10.0.0.101"
            $updated.Description -eq "Updated by integration test" -and $updated.NetworkAddress -eq "10.0.0.101"
        }

        # --- Edit-SafeguardAsset (object) ---
        Test-SgPsAssert "Edit-SafeguardAsset with AssetObject" {
            $asset = Get-SafeguardAsset -Insecure $Context.SuiteData["AssetId"]
            $asset.Description = "Modified via object"
            $edited = Edit-SafeguardAsset -Insecure -AssetObject $asset
            $edited.Description -eq "Modified via object"
        }
        Test-SgPsAssert "Edit-SafeguardAsset changes persisted" {
            $readback = Get-SafeguardAsset -Insecure $Context.SuiteData["AssetId"]
            $readback.Description -eq "Modified via object" -and $readback.NetworkAddress -eq "10.0.0.101"
        }

        # --- Edit-SafeguardAsset via pipeline ---
        Test-SgPsAssert "Edit-SafeguardAsset via pipeline" {
            $asset = Get-SafeguardAsset -Insecure $Context.SuiteData["AssetId"]
            $asset.Description = "Pipeline edit"
            $edited = $asset | Edit-SafeguardAsset -Insecure
            $edited.Description -eq "Pipeline edit"
        }
        Test-SgPsAssert "Edit-SafeguardAsset pipeline edit persisted" {
            $readback = Get-SafeguardAsset -Insecure $Context.SuiteData["AssetId"]
            $readback.Description -eq "Pipeline edit"
        }

        # --- Find-SafeguardAsset (search string) ---
        Test-SgPsAssert "Find-SafeguardAsset by search string" {
            $results = Find-SafeguardAsset -Insecure $testAsset
            $found = @($results) | Where-Object { $_.Name -eq $testAsset }
            $null -ne $found
        }

        # --- Find-SafeguardAsset (query filter) ---
        Test-SgPsAssert "Find-SafeguardAsset with QueryFilter" {
            $results = Find-SafeguardAsset -Insecure -QueryFilter "Name eq '$testAsset'"
            $found = @($results) | Where-Object { $_.Name -eq $testAsset }
            $null -ne $found
        }

        # --- New-SafeguardAsset (second asset for remove test) ---
        Test-SgPsAssert "New-SafeguardAsset second asset" {
            $asset2 = New-SafeguardAsset -Insecure -DisplayName $testAsset2 `
                -Platform 521 -NetworkAddress "10.0.0.102" `
                -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery
            $Context.SuiteData["Asset2Id"] = $asset2.Id

            Register-SgPsTestCleanup -Description "Delete test asset $testAsset2" -Action {
                param($Ctx)
                try { Remove-SafeguardAsset -Insecure $Ctx.SuiteData['Asset2Id'] } catch {}
            }

            $null -ne $asset2.Id
        }

        Test-SgPsAssert "Get-SafeguardAsset pages assets with field projection" {
            $first = @(Get-SafeguardAsset -Insecure -Page 0 -Limit 1 -Fields Id,Name)
            $second = @(Get-SafeguardAsset -Insecure -Page 1 -Limit 1 -Fields Id,Name)
            $first.Count -eq 1 -and $second.Count -eq 1 -and $null -ne $first[0].Id -and
                $null -ne $second[0].Id -and $first[0].Id -ne $second[0].Id -and
                $first[0].Name -and $null -eq $second[0].PSObject.Properties["NetworkAddress"]
        }

        Test-SgPsAssert "Get-SafeguardAsset without paging matches the appliance default list" {
            Test-SgPsDefaultListMatchesApi -RelativeUrl Assets -GetDefault { Get-SafeguardAsset -Insecure -Fields Id }
        }

        Test-SgPsAssert "Get-SafeguardAsset paging loop returns every asset exactly once" {
            Test-SgPsPagedListComplete -RelativeUrl Assets -GetPage {
                param($Page, $Limit) Get-SafeguardAsset -Insecure -Page $Page -Limit $Limit -Fields Id }
        }

        Test-SgPsAssertThrows "Get-SafeguardAsset rejects paging for a single asset" {
            Get-SafeguardAsset -Insecure -AssetToGet $Context.SuiteData["AssetId"] -Limit 1
        } -ExpectedMessage "Parameter set cannot be resolved"

        # --- Remove-SafeguardAsset ---
        Test-SgPsAssert "Remove-SafeguardAsset deletes an asset" {
            Remove-SafeguardAsset -Insecure $Context.SuiteData["Asset2Id"]
            $found = $false
            try {
                $null = Get-SafeguardAsset -Insecure $Context.SuiteData["Asset2Id"]
                $found = $true
            } catch {}
            -not $found
        }

        $prefix = $Context.TestPrefix
        $assetName = "${prefix}_DirPwdAsset"
        $directoryName = "${prefix}_DirPwdDirectory"
        $accountName = "${prefix}_DirPwdAccount"
        $domain = "$($prefix.ToLowerInvariant())-dirpwd.example.invalid"
        Remove-SgPsStaleTestObject -Collection Assets -Name $assetName
        Remove-SgPsStaleTestObject -Collection Assets -Name $directoryName

        # Other Directory supports synthetic accounts without a reachable domain controller.
        $directory = Invoke-SafeguardMethod -Insecure Core POST Assets -Body @{
            Name = $directoryName; NetworkAddress = $domain; AssetPartitionId = -1; PlatformId = 553
            DirectoryAssetProperties = @{ DomainName = $domain; Domains = @(@{ DomainName = $domain }) }
            ConnectionProperties = @{ ServiceAccountCredentialType = "None" }
        }
        $directoryId = $directory.Id
        Register-SgPsTestCleanup -Description "Delete DirectoryPassword test directory" -Action ({
            param($Ctx)
            Remove-SafeguardAsset -Insecure $directoryId
        }.GetNewClosure())

        $account = New-SafeguardDirectoryAccount -Insecure $directoryId $accountName
        $accountId = $account.Id
        Register-SgPsTestCleanup -Description "Delete DirectoryPassword test account" -Action ({
            param($Ctx)
            Remove-SafeguardAssetAccount -Insecure -AccountToDelete $accountId
        }.GetNewClosure())
        Set-SafeguardAssetAccountPassword -Insecure -AccountToSet $accountId `
            -NewPassword (ConvertTo-SecureString "DirPwdTest123!xyzABC" -AsPlainText -Force) | Out-Null

        Test-SgPsAssert "New-SafeguardAsset with DirectoryPassword resolves directory by domain name" {
            $newAsset = New-SafeguardAsset -Insecure -DisplayName $assetName `
                -Platform 521 -NetworkAddress "$($prefix.ToLowerInvariant())-dirpwd-asset.example.invalid" `
                -ServiceAccountCredentialType "DirectoryPassword" -ServiceAccountDomainName $domain `
                -ServiceAccountName $accountName -NoSshHostKeyDiscovery
            $Context.SuiteData["DirPwdAssetId"] = $newAsset.Id
            Register-SgPsTestCleanup -Description "Delete DirectoryPassword test asset" -Action {
                param($Ctx)
                Remove-SafeguardAsset -Insecure $Ctx.SuiteData['DirPwdAssetId']
            }
            $null -ne $newAsset.Id -and $newAsset.ConnectionProperties.ServiceAccountId -eq $accountId
        }

        Test-SgPsAssert "DirectoryPassword asset persisted with correct service account" {
            if (-not $Context.SuiteData["DirPwdAssetId"]) { throw "The DirectoryPassword test asset was not created." }
            $readback = Get-SafeguardAsset -Insecure $Context.SuiteData["DirPwdAssetId"]
            $readback.Name -eq $assetName -and $readback.ConnectionProperties.ServiceAccountId -eq $accountId
        }
    }

    Cleanup = {
        param($Context)
        # Registered cleanups handle remaining asset deletion
    }
}
