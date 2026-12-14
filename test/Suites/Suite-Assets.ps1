@{
    Name        = "Asset Management"
    Description = "Tests asset CRUD, find, edit, and discovery operations"
    Modules     = @("assets")
    SetupModules = @("groups", "safeguard-ps", "users")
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

        # --- New-SafeguardAsset with DirectoryPassword (issue #601 regression) ---
        # When the directory asset name does not match the domain name,
        # New-SafeguardAsset should still resolve the directory by domain name.
        Test-SgPsAssert "New-SafeguardAsset with DirectoryPassword resolves directory by domain name" {
            # Find a directory asset to use
            $directories = @(Invoke-SafeguardMethod -Insecure Core GET "Assets" `
                -Parameters @{ filter = "IsDirectory eq true" })
            if ($directories.Count -eq 0)
            {
                Write-Host "      SKIP: No directory assets on appliance" -ForegroundColor Yellow
                return $true
            }
            $dir = $directories[0]
            $dirId = $dir.Id
            $originalName = $dir.Name
            $domainName = ($dir.DirectoryAssetProperties.Domains |
                Where-Object { $_.DomainName -eq $dir.DirectoryAssetProperties.ForestRootDomain } |
                Select-Object -First 1).DomainName
            if (-not $domainName)
            {
                $domainName = $dir.DirectoryAssetProperties.Domains[0].DomainName
            }
            if (-not $domainName)
            {
                Write-Host "      SKIP: Cannot determine domain name for directory '$originalName'" -ForegroundColor Yellow
                return $true
            }

            # Find a service account under this directory
            $accounts = @(Invoke-SafeguardMethod -Insecure Core GET "Assets/$dirId/Accounts" `
                -Parameters @{ fields = "Id,Name" })
            if ($accounts.Count -eq 0)
            {
                Write-Host "      SKIP: No accounts under directory '$originalName'" -ForegroundColor Yellow
                return $true
            }
            $svcAccount = $accounts[0]

            # Rename the directory so Name no longer matches the domain name
            $prefix = $Context.TestPrefix
            $renamedName = "${prefix}_RenamedDir"
            $dirObj = Invoke-SafeguardMethod -Insecure Core GET "Assets/$dirId"
            $dirObj.Name = $renamedName
            Invoke-SafeguardMethod -Insecure Core PUT "Assets/$dirId" -Body $dirObj | Out-Null

            # Register cleanup to restore original name immediately
            $Context.SuiteData["DirId"] = $dirId
            $Context.SuiteData["OriginalDirName"] = $originalName
            Register-SgPsTestCleanup -Description "Restore directory name to '$originalName'" -Action {
                param($Ctx)
                try {
                    $d = Invoke-SafeguardMethod -Insecure Core GET "Assets/$($Ctx.SuiteData['DirId'])"
                    $d.Name = $Ctx.SuiteData['OriginalDirName']
                    Invoke-SafeguardMethod -Insecure Core PUT "Assets/$($Ctx.SuiteData['DirId'])" -Body $d | Out-Null
                } catch {}
            }

            $assetName = "${prefix}_DirPwdAsset"
            Remove-SgPsStaleTestObject -Collection "Assets" -Name $assetName
            try
            {
                $newAsset = New-SafeguardAsset -Insecure -DisplayName $assetName `
                    -Platform 521 -NetworkAddress "10.255.255.1" `
                    -ServiceAccountCredentialType "DirectoryPassword" `
                    -ServiceAccountDomainName $domainName `
                    -ServiceAccountName $svcAccount.Name `
                    -NoSshHostKeyDiscovery
                $Context.SuiteData["DirPwdAssetId"] = $newAsset.Id

                Register-SgPsTestCleanup -Description "Delete DirectoryPassword test asset" -Action {
                    param($Ctx)
                    try { Remove-SafeguardAsset -Insecure $Ctx.SuiteData['DirPwdAssetId'] } catch {}
                }

                $null -ne $newAsset.Id -and
                    $newAsset.ConnectionProperties.ServiceAccountId -eq $svcAccount.Id
            }
            finally
            {
                # Restore directory name inline so subsequent tests are not affected
                $dirObj2 = Invoke-SafeguardMethod -Insecure Core GET "Assets/$dirId"
                $dirObj2.Name = $originalName
                Invoke-SafeguardMethod -Insecure Core PUT "Assets/$dirId" -Body $dirObj2 | Out-Null
            }
        }

        Test-SgPsAssert "DirectoryPassword asset persisted with correct service account" {
            if (-not $Context.SuiteData.ContainsKey("DirPwdAssetId")) { return $true }
            $prefix = $Context.TestPrefix
            $readback = Get-SafeguardAsset -Insecure $Context.SuiteData["DirPwdAssetId"]
            $readback.Name -eq "${prefix}_DirPwdAsset" -and
                $null -ne $readback.ConnectionProperties.ServiceAccountId
        }
    }

    Cleanup = {
        param($Context)
        # Registered cleanups handle remaining asset deletion
    }
}
