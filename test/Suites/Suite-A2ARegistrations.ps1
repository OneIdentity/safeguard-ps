@{
    Name        = "A2A Registrations"
    Description = "Tests A2A registration CRUD, credential retrieval config, and API keys"
    Modules     = @("a2a")
    SetupModules = @("assets", "certificates", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $testA2a = "${prefix}_A2aReg1"
        $testA2a2 = "${prefix}_A2aReg2"
        $testA2a3 = "${prefix}_A2aReg3"
        $testUser = "${prefix}_A2aUser"
        $testAsset = "${prefix}_A2aAsset"
        $testAccount = "${prefix}_A2aAcct"

        # Locate test certificate files for cert user creation
        $certDir = Join-Path $Context.TestRoot "TestData\CERTS"
        if (-not (Test-Path $certDir)) {
            throw "Test certificate directory not found: $certDir"
        }
        $rootPem = Join-Path $certDir "RootCA.pem"
        $intPem = Join-Path $certDir "IntermediateCA.pem"
        $userPfx = Join-Path $certDir "UserCert.pfx"

        # Compute thumbprints
        $rootCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($rootPem)
        $Context.SuiteData["RootThumbprint"] = $rootCert.Thumbprint

        $intCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($intPem)
        $Context.SuiteData["IntThumbprint"] = $intCert.Thumbprint

        $userCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($userPfx, "a")
        $Context.SuiteData["UserThumbprint"] = $userCert.Thumbprint

        # Pre-cleanup
        Remove-SgPsStaleTestObject -Collection "A2ARegistrations" -Name $testA2a
        Remove-SgPsStaleTestObject -Collection "A2ARegistrations" -Name $testA2a2
        Remove-SgPsStaleTestObject -Collection "A2ARegistrations" -Name $testA2a3
        Remove-SgPsStaleTestObject -Collection "AssetAccounts" -Name $testAccount
        Remove-SgPsStaleTestObject -Collection "Assets" -Name $testAsset
        Remove-SgPsStaleTestObject -Collection "Users" -Name $testUser
        try { Uninstall-SafeguardTrustedCertificate -Insecure $Context.SuiteData["IntThumbprint"] } catch {}
        try { Uninstall-SafeguardTrustedCertificate -Insecure $Context.SuiteData["RootThumbprint"] } catch {}

        $Context.SuiteData["TestA2a"] = $testA2a
        $Context.SuiteData["TestA2a2"] = $testA2a2
        $Context.SuiteData["TestA2a3"] = $testA2a3

        # Install trusted cert chain (required for cert user)
        Install-SafeguardTrustedCertificate -Insecure $rootPem
        Register-SgPsTestCleanup -Description "Uninstall RootCA" -Action {
            param($Ctx)
            try { Uninstall-SafeguardTrustedCertificate -Insecure $Ctx.SuiteData['RootThumbprint'] } catch {}
        }
        Install-SafeguardTrustedCertificate -Insecure $intPem
        Register-SgPsTestCleanup -Description "Uninstall IntermediateCA" -Action {
            param($Ctx)
            try { Uninstall-SafeguardTrustedCertificate -Insecure $Ctx.SuiteData['IntThumbprint'] } catch {}
        }

        # Create certificate user from the DER-encoded public certificate
        $user = New-SafeguardUser -Insecure -Provider Certificate -NewUserName $testUser `
            -CertificateFile (Join-Path $certDir "UserCert.cer")
        $Context.SuiteData["UserId"] = $user.Id
        $Context.SuiteData["TestUser"] = $testUser
        Register-SgPsTestCleanup -Description "Delete A2A user" -Action {
            param($Ctx)
            try { Remove-SafeguardUser -Insecure $Ctx.SuiteData['UserId'] } catch {}
        }
        if ((Get-SafeguardUser -Insecure $user.Id).PrimaryAuthenticationProvider.Identity -ne $Context.SuiteData["UserThumbprint"]) {
            throw "Certificate user identity does not match the UserCert thumbprint"
        }

        # Create asset and account for credential retrieval config
        $asset = New-SafeguardAsset -Insecure -DisplayName $testAsset `
            -Platform 521 -NetworkAddress "10.0.7.100" `
            -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery
        $Context.SuiteData["AssetId"] = $asset.Id
        $Context.SuiteData["TestAsset"] = $testAsset

        $account = New-SafeguardAssetAccount -Insecure -ParentAsset $asset.Id -NewAccountName $testAccount
        $Context.SuiteData["AccountId"] = $account.Id
        $Context.SuiteData["TestAccount"] = $testAccount

        Register-SgPsTestCleanup -Description "Delete A2A account" -Action {
            param($Ctx)
            try { Remove-SafeguardAssetAccount -Insecure $Ctx.SuiteData['AssetId'] $Ctx.SuiteData['AccountId'] } catch {}
        }
        Register-SgPsTestCleanup -Description "Delete A2A asset" -Action {
            param($Ctx)
            try { Remove-SafeguardAsset -Insecure $Ctx.SuiteData['AssetId'] } catch {}
        }
    }

    Execute = {
        param($Context)

        $testA2a = $Context.SuiteData["TestA2a"]
        $testA2a2 = $Context.SuiteData["TestA2a2"]

        # --- Get-SafeguardA2aServiceStatus ---
        Test-SgPsAssert "Get-SafeguardA2aServiceStatus returns status" {
            $status = Get-SafeguardA2aServiceStatus -Insecure
            $null -ne $status
        }

        # --- Get-SafeguardA2a (list) ---
        Test-SgPsAssert "Get-SafeguardA2a lists registrations" {
            $regs = Get-SafeguardA2a -Insecure
            $null -ne $regs
        }

        # --- New-SafeguardA2a ---
        Test-SgPsAssert "New-SafeguardA2a creates a registration" {
            $reg = New-SafeguardA2a -Insecure $testA2a -CertificateUser $Context.SuiteData["TestUser"] `
                -Description "Test A2A registration"
            $Context.SuiteData["A2aId"] = $reg.Id

            Register-SgPsTestCleanup -Description "Delete A2A registration $testA2a" -Action {
                param($Ctx)
                try { Remove-SafeguardA2a -Insecure $Ctx.SuiteData['A2aId'] } catch {}
            }
            $reg.AppName -eq $testA2a
        }

        # --- Get-SafeguardA2a by ID ---
        Test-SgPsAssert "Get-SafeguardA2a by ID" {
            $reg = Get-SafeguardA2a -Insecure $Context.SuiteData["A2aId"]
            $reg.AppName -eq $testA2a
        }

        # --- Get-SafeguardA2a by Name ---
        Test-SgPsAssert "Get-SafeguardA2a by Name" {
            $reg = Get-SafeguardA2a -Insecure $testA2a
            $reg.Id -eq $Context.SuiteData["A2aId"]
        }

        Test-SgPsAssert "New-SafeguardA2a leaves omitted flags at appliance defaults" {
            $reg = Get-SafeguardA2a -Insecure $Context.SuiteData["A2aId"]
            $false -eq $reg.BidirectionalEnabled -and $false -eq $reg.Disabled
        }

        Test-SgPsAssert "New-SafeguardA2a persists explicitly enabled flags" {
            $reg = New-SafeguardA2a -Insecure $Context.SuiteData["TestA2a3"] $Context.SuiteData["UserId"] `
                -BidirectionalEnabled $true -Disabled $true
            $Context.SuiteData["A2a3Id"] = $reg.Id
            Register-SgPsTestCleanup -Description "Delete disabled A2A registration" -Action {
                param($Ctx)
                $null = Remove-SafeguardA2a -Insecure $Ctx.SuiteData["A2a3Id"]
            }
            $readback = Get-SafeguardA2a -Insecure $reg.Id
            $readback.BidirectionalEnabled -and $readback.Disabled
        }

        # --- Edit-SafeguardA2a (attributes) ---
        Test-SgPsAssert "Edit-SafeguardA2a updates description" {
            $updated = Edit-SafeguardA2a -Insecure $Context.SuiteData["A2aId"] -Description "Updated A2A desc"
            $updated.Description -eq "Updated A2A desc"
        }

        # --- Edit-SafeguardA2a with object ---
        Test-SgPsAssert "Edit-SafeguardA2a with object" {
            $reg = Get-SafeguardA2a -Insecure $Context.SuiteData["A2aId"]
            $reg.Description = "Modified via object"
            $updated = Edit-SafeguardA2a -Insecure -A2aObject $reg
            $updated.Description -eq "Modified via object"
        }
        Test-SgPsAssert "Edit-SafeguardA2a changes persisted" {
            $readback = Get-SafeguardA2a -Insecure $Context.SuiteData["A2aId"]
            $readback.Description -eq "Modified via object"
        }

        Test-SgPsAssert "Edit-SafeguardA2a sets true flags without changing other fields" {
            $id = $Context.SuiteData["A2aId"]
            $before = Get-SafeguardA2a -Insecure $id
            $null = Edit-SafeguardA2a -Insecure $id -BidirectionalEnabled $true -Disabled $true
            $after = Get-SafeguardA2a -Insecure $id
            $after.BidirectionalEnabled -and $after.Disabled -and
                $after.AppName -eq $before.AppName -and $after.Description -eq $before.Description -and
                $after.CertificateUserId -eq $before.CertificateUserId -and
                $after.VisibleToCertificateUsers -eq $before.VisibleToCertificateUsers
        }
        Test-SgPsAssert "Edit-SafeguardA2a preserves omitted flags" {
            $id = $Context.SuiteData["A2aId"]
            $null = Edit-SafeguardA2a -Insecure $id -Description "Flags left unchanged"
            $after = Get-SafeguardA2a -Insecure $id
            $after.BidirectionalEnabled -and $after.Disabled -and $after.Description -eq "Flags left unchanged"
        }
        Test-SgPsAssert "Edit-SafeguardA2a persists explicit false flags" {
            $id = $Context.SuiteData["A2aId"]
            $null = Edit-SafeguardA2a -Insecure $id -BidirectionalEnabled $false -Disabled $false
            $after = Get-SafeguardA2a -Insecure $id
            $false -eq $after.BidirectionalEnabled -and $false -eq $after.Disabled
        }

        # --- Add-SafeguardA2aCredentialRetrieval ---
        Test-SgPsAssert "Add-SafeguardA2aCredentialRetrieval adds account" {
            $result = Add-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"] `
                -Asset $Context.SuiteData["TestAsset"] -Account $Context.SuiteData["TestAccount"]
            $null -ne $result
        }
        Test-SgPsAssert "Add-SafeguardA2aCredentialRetrieval account persisted" {
            $creds = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"] `
                -Asset $Context.SuiteData["TestAsset"] -Account $Context.SuiteData["TestAccount"]
            $null -ne $creds
        }

        # --- Get-SafeguardA2aCredentialRetrieval ---
        Test-SgPsAssert "Get-SafeguardA2aCredentialRetrieval lists accounts" {
            $creds = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"] `
                -Asset $Context.SuiteData["TestAsset"] -Account $Context.SuiteData["TestAccount"]
            $null -ne $creds
        }

        # --- Get-SafeguardA2aCredentialRetrieval list all (no filter) ---
        Test-SgPsAssert "Get-SafeguardA2aCredentialRetrieval list all returns accounts" {
            $creds = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"]
            $list = @($creds)
            $list.Count -ge 1 -and ($list | Where-Object { $_.AccountName -eq $Context.SuiteData["TestAccount"] })
        }

        # --- Get-SafeguardA2aCredentialRetrieval with matching QueryFilter ---
        Test-SgPsAssert "Get-SafeguardA2aCredentialRetrieval with matching QueryFilter" {
            $creds = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"] `
                -QueryFilter "AccountName eq '$($Context.SuiteData["TestAccount"])'"
            $list = @($creds)
            $list.Count -ge 1 -and $list[0].AccountName -eq $Context.SuiteData["TestAccount"]
        }

        # --- Get-SafeguardA2aCredentialRetrieval with non-matching QueryFilter ---
        Test-SgPsAssert "Get-SafeguardA2aCredentialRetrieval with non-matching QueryFilter returns empty" {
            $creds = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"] `
                -QueryFilter "AccountName eq 'NonExistent_ZZZ_999'"
            if ($null -eq $creds) { return $true }
            @($creds).Count -eq 0
        }

        # --- Get-SafeguardA2aCredentialRetrieval with malformed QueryFilter ---
        Test-SgPsAssert "Get-SafeguardA2aCredentialRetrieval with malformed QueryFilter throws" {
            $threw = $false
            try {
                $null = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"] `
                    -QueryFilter "this is not a valid filter!!!"
            } catch {
                $threw = $true
            }
            $threw
        }

        # --- Get-SafeguardA2aCredentialRetrieval with invalid filter operator ---
        Test-SgPsAssert "Get-SafeguardA2aCredentialRetrieval with invalid filter operator throws" {
            $threw = $false
            try {
                $null = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"] `
                    -QueryFilter "AccountName INVALIDOP 'foo'"
            } catch {
                $threw = $true
            }
            $threw
        }

        # --- Get-SafeguardA2aCredentialRetrieval with Fields ---
        Test-SgPsAssert "Get-SafeguardA2aCredentialRetrieval with Fields limits properties" {
            $creds = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"] `
                -Fields AccountName,AccountId
            $list = @($creds)
            $list.Count -ge 1 -and $null -ne $list[0].AccountName -and $null -ne $list[0].AccountId
        }

        # --- Get-SafeguardA2aCredentialRetrieval with OrderBy ---
        Test-SgPsAssert "Get-SafeguardA2aCredentialRetrieval with OrderBy succeeds" {
            $creds = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"] `
                -OrderBy AccountName
            $list = @($creds)
            $list.Count -ge 1
        }

        # --- Get-SafeguardA2aCredentialRetrieval with QueryFilter and Fields combined ---
        Test-SgPsAssert "Get-SafeguardA2aCredentialRetrieval QueryFilter with Fields combined" {
            $creds = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"] `
                -QueryFilter "AccountName eq '$($Context.SuiteData["TestAccount"])'" `
                -Fields AccountName
            $list = @($creds)
            $list.Count -ge 1 -and $list[0].AccountName -eq $Context.SuiteData["TestAccount"]
        }

        # --- Get-SafeguardA2aCredentialRetrievalApiKey ---
        Test-SgPsAssert "Get-SafeguardA2aCredentialRetrievalApiKey returns key" {
            $key = Get-SafeguardA2aCredentialRetrievalApiKey -Insecure $Context.SuiteData["A2aId"] `
                -Asset $Context.SuiteData["TestAsset"] -Account $Context.SuiteData["TestAccount"]
            $null -ne $key -and $key.Length -gt 0
        }

        # --- Reset-SafeguardA2aCredentialRetrievalApiKey ---
        Test-SgPsAssert "Reset-SafeguardA2aCredentialRetrievalApiKey regenerates key" {
            $oldKey = Get-SafeguardA2aCredentialRetrievalApiKey -Insecure $Context.SuiteData["A2aId"] `
                -Asset $Context.SuiteData["TestAsset"] -Account $Context.SuiteData["TestAccount"]
            Reset-SafeguardA2aCredentialRetrievalApiKey -Insecure $Context.SuiteData["A2aId"] `
                -Asset $Context.SuiteData["TestAsset"] -Account $Context.SuiteData["TestAccount"]
            $newKey = Get-SafeguardA2aCredentialRetrievalApiKey -Insecure $Context.SuiteData["A2aId"] `
                -Asset $Context.SuiteData["TestAsset"] -Account $Context.SuiteData["TestAccount"]
            $newKey -ne $oldKey
        }

        # --- Remove-SafeguardA2aCredentialRetrieval ---
        Test-SgPsAssert "Remove-SafeguardA2aCredentialRetrieval removes account" {
            Remove-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"] `
                -Asset $Context.SuiteData["TestAsset"] -Account $Context.SuiteData["TestAccount"]
            $creds = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2aId"]
            $list = @($creds)
            -not ($list | Where-Object { $_.AccountName -eq $Context.SuiteData["TestAccount"] })
        }

        # --- Get-SafeguardA2aAccessRequestBroker ---
        Test-SgPsAssert "Get-SafeguardA2aAccessRequestBroker handles no broker config" {
            try {
                $broker = Get-SafeguardA2aAccessRequestBroker -Insecure $Context.SuiteData["A2aId"]
                # If it returns something, that's valid
                $null -ne $broker
            } catch {
                # 404 is expected when no broker is configured
                $_.Exception.Message -match "404|Not Found"
            }
        }

        # --- New-SafeguardA2a (second, for remove test) ---
        Test-SgPsAssert "New-SafeguardA2a second registration" {
            $reg2 = New-SafeguardA2a -Insecure $testA2a2 -CertificateUser $Context.SuiteData["TestUser"] `
                -BidirectionalEnabled $false -Disabled $false
            $Context.SuiteData["A2a2Id"] = $reg2.Id

            Register-SgPsTestCleanup -Description "Delete A2A registration $testA2a2" -Action {
                param($Ctx)
                try { Remove-SafeguardA2a -Insecure $Ctx.SuiteData['A2a2Id'] } catch {}
            }
            $reg2.AppName -eq $testA2a2
        }
        Test-SgPsAssert "Get-SafeguardA2a pages registrations with field projection" {
            $first = @(Get-SafeguardA2a -Insecure -Page 0 -Limit 1 -Fields Id,AppName)
            $second = @(Get-SafeguardA2a -Insecure -Page 1 -Limit 1 -Fields Id,AppName)
            $first.Count -eq 1 -and $second.Count -eq 1 -and $null -ne $first[0].Id -and
                $null -ne $second[0].Id -and $first[0].Id -ne $second[0].Id -and
                $second[0].AppName -and $null -eq $second[0].PSObject.Properties["Description"]
        }

        Test-SgPsAssert "Get-SafeguardA2a without paging matches the appliance default list" {
            Test-SgPsDefaultListMatchesApi -RelativeUrl A2ARegistrations -GetDefault { Get-SafeguardA2a -Insecure -Fields Id }
        }

        Test-SgPsAssert "Get-SafeguardA2a paging loop returns every registration exactly once" {
            Test-SgPsPagedListComplete -RelativeUrl A2ARegistrations -GetPage {
                param($Page, $Limit) Get-SafeguardA2a -Insecure -Page $Page -Limit $Limit -Fields Id }
        }

        Test-SgPsAssert "Get-SafeguardA2a projects fields for a registration resolved by name" {
            $reg = Get-SafeguardA2a -Insecure $testA2a2 -Fields Id,AppName
            $reg.Id -eq $Context.SuiteData["A2a2Id"] -and $reg.AppName -eq $testA2a2 -and
                $null -eq $reg.PSObject.Properties["Description"]
        }

        Test-SgPsAssertThrows "Get-SafeguardA2a rejects paging for a single registration" {
            Get-SafeguardA2a -Insecure -A2aToGet $testA2a2 -Limit 1
        } -ExpectedMessage "Parameter set cannot be resolved"

        Test-SgPsAssert "New-SafeguardA2a persists explicitly false flags" {
            $reg = Get-SafeguardA2a -Insecure $Context.SuiteData["A2a2Id"]
            $false -eq $reg.BidirectionalEnabled -and $false -eq $reg.Disabled
        }

        Test-SgPsAssert "Add-SafeguardA2aCredentialRetrieval accepts a legacy asset account object" {
            $id = $Context.SuiteData["A2a2Id"]
            $accountId = $Context.SuiteData["AccountId"]
            $account = Get-SafeguardAssetAccount -Insecure $Context.SuiteData["AssetId"] $accountId
            $null = Add-SafeguardA2aCredentialRetrieval -Insecure $id -AccountObj $account
            $retrieval = Get-SafeguardA2aCredentialRetrieval -Insecure $id -Account $accountId
            $retrieval.AccountId -eq $accountId -and $retrieval.AssetId -eq $Context.SuiteData["AssetId"]
        }
        Test-SgPsAssert "Add-SafeguardA2aCredentialRetrieval accepts getter output on the pipeline" {
            $accountId = $Context.SuiteData["AccountId"]
            $source = Get-SafeguardA2aCredentialRetrieval -Insecure $Context.SuiteData["A2a2Id"] -Account $accountId
            $target = $Context.SuiteData["A2aId"]
            $null = $source | Add-SafeguardA2aCredentialRetrieval -Insecure $target -IpRestrictions "192.0.2.1"
            $retrieval = Get-SafeguardA2aCredentialRetrieval -Insecure $target -Account $accountId
            $retrieval.AccountId -eq $accountId -and $retrieval.AssetId -eq $source.AssetId -and
                $retrieval.ApiKey -ne $source.ApiKey -and @($retrieval.IpRestrictions).Count -eq 1 -and
                $retrieval.IpRestrictions[0] -eq "192.0.2.1"
        }
        Test-SgPsAssert "Add-SafeguardA2aCredentialRetrieval rejects invalid object IDs without mutation" {
            $target = $Context.SuiteData["A2a3Id"]
            $accountId = $Context.SuiteData["AccountId"]
            $invalidObjects = @(
                @{ AssetId = $Context.SuiteData["AssetId"] }
                @{ AccountId = 0; Id = $accountId }
                @{ AccountId = "not-an-id"; Id = $accountId }
                @{ Id = $accountId; AssetId = "not-an-id" }
            )
            foreach ($invalid in $invalidObjects) {
                try {
                    $null = Add-SafeguardA2aCredentialRetrieval -Insecure $target -AccountObj $invalid
                    return $false
                } catch {
                    if ($_.Exception.Message -notlike "AccountObj *positive integer*") { throw }
                }
            }
            -not (Get-SafeguardA2aCredentialRetrieval -Insecure $target)
        }

        # --- Remove-SafeguardA2a ---
        Test-SgPsAssert "Remove-SafeguardA2a deletes a registration" {
            Remove-SafeguardA2a -Insecure $Context.SuiteData["A2a2Id"]
            $remaining = Get-SafeguardA2a -Insecure
            $list = @($remaining)
            -not ($list | Where-Object { $_.Id -eq $Context.SuiteData["A2a2Id"] })
        }
    }

    Cleanup = {
        param($Context)
    }
}
