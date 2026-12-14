@{
    Name        = "User Management"
    Description = "Tests user CRUD, password, enable/disable, and search operations"
    Modules     = @("users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $testUser = "${prefix}_User1"
        $testUser2 = "${prefix}_User2"
        $testUser2Renamed = "${prefix}_User2Renamed"
        $testCertUser = "${prefix}_CertUser"
        $testPassword = "Test1234!abcXYZ"
        $certInputUsers = @{
            Pem = "${prefix}_CertPemUser"; Der = "${prefix}_CertDerUser"; Object = "${prefix}_CertObjUser"
            Alias = "${prefix}_CertAliasUser"; Rejected = "${prefix}_CertRejectedUser"
        }

        # Pre-cleanup: remove stale objects from previous failed runs
        Remove-SgPsStaleTestObject -Collection "Users" -Name $testUser
        Remove-SgPsStaleTestObject -Collection "Users" -Name $testUser2
        Remove-SgPsStaleTestObject -Collection "Users" -Name $testUser2Renamed
        Remove-SgPsStaleTestObject -Collection "Users" -Name $testCertUser
        foreach ($name in $certInputUsers.Values) { Remove-SgPsStaleTestObject -Collection "Users" -Name $name }

        $Context.SuiteData["TestUser"] = $testUser
        $Context.SuiteData["TestUser2"] = $testUser2
        $Context.SuiteData["TestUser2Renamed"] = $testUser2Renamed
        $Context.SuiteData["TestCertUser"] = $testCertUser
        $Context.SuiteData["TestPassword"] = $testPassword
        $Context.SuiteData["CertInputUsers"] = $certInputUsers
        $Context.SuiteData["CertDir"] = Join-Path $Context.TestRoot "TestData\CERTS"
    }

    Execute = {
        param($Context)

        $testUser = $Context.SuiteData["TestUser"]
        $testUser2 = $Context.SuiteData["TestUser2"]
        $testUser2Renamed = $Context.SuiteData["TestUser2Renamed"]
        $testCertUser = $Context.SuiteData["TestCertUser"]
        $testPassword = $Context.SuiteData["TestPassword"]

        # --- Get-SafeguardUser (list all) ---
        Test-SgPsAssert "Get-SafeguardUser lists users" {
            $users = Get-SafeguardUser -Insecure
            @($users).Count -gt 0
        }

        Test-SgPsAssert "Get-SafeguardUser returns consecutive zero-based pages with field projection" {
            $users = @(Get-SafeguardUser -Insecure -Fields Id,Name)
            $first = @(Get-SafeguardUser -Insecure -Limit 1 -Fields Id,Name)
            $second = @(Get-SafeguardUser -Insecure -Page 1 -Limit 1 -Fields Id,Name)
            $users.Count -ge 2 -and $first.Count -eq 1 -and $second.Count -eq 1 -and
                $first[0].Id -eq $users[0].Id -and $second[0].Id -eq $users[1].Id -and
                $first[0].Name -eq $users[0].Name -and $null -eq $second[0].PSObject.Properties["FirstName"]
        }

        Test-SgPsAssert "Get-SafeguardUser without paging matches the appliance default list" {
            Test-SgPsDefaultListMatchesApi -RelativeUrl Users -GetDefault { Get-SafeguardUser -Insecure -Fields Id }
        }

        Test-SgPsAssert "Get-SafeguardUser paging loop returns every user exactly once" {
            Test-SgPsPagedListComplete -RelativeUrl Users -GetPage {
                param($Page, $Limit) Get-SafeguardUser -Insecure -Page $Page -Limit $Limit -Fields Id }
        }

        Test-SgPsAssertThrows "Get-SafeguardUser rejects a negative page" {
            Get-SafeguardUser -Insecure -Page -1
        } -ExpectedMessage "parameter 'Page'"

        Test-SgPsAssertThrows "Get-SafeguardUser rejects a zero page size" {
            Get-SafeguardUser -Insecure -Limit 0
        } -ExpectedMessage "parameter 'Limit'"

        Test-SgPsAssertThrows "Get-SafeguardUser rejects paging for a single user" {
            Get-SafeguardUser -Insecure -UserToGet Admin -Page 0
        } -ExpectedMessage "Parameter set cannot be resolved"

        # --- New-SafeguardUser ---
        Test-SgPsAssert "New-SafeguardUser creates a local user" {
            $secPwd = ConvertTo-SecureString $testPassword -AsPlainText -Force
            $user = New-SafeguardUser -Insecure -Provider -1 -NewUserName $testUser `
                -FirstName "Test" -LastName "User1" -Description "Integration test user" `
                -AdminRoles "Auditor" -Password $secPwd
            $Context.SuiteData["UserId"] = $user.Id

            Register-SgPsTestCleanup -Description "Delete test user $testUser" -Action {
                param($Ctx)
                try { Remove-SafeguardUser -Insecure $Ctx.SuiteData['UserId'] } catch {}
            }

            $null -ne $user.Id -and $user.Name -eq $testUser
        }

        # --- Get-SafeguardUser by ID ---
        Test-SgPsAssert "Get-SafeguardUser by ID" {
            $user = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $user.Name -eq $testUser -and $user.FirstName -eq "Test"
        }

        # --- Get-SafeguardUser by Name ---
        Test-SgPsAssert "Get-SafeguardUser by Name" {
            $user = Get-SafeguardUser -Insecure $testUser
            $user.Name -eq $testUser
        }

        # --- Get-SafeguardUser with Fields filter ---
        Test-SgPsAssert "Get-SafeguardUser with Fields" {
            $user = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"] -Fields "Id","Name","FirstName"
            $null -ne $user.Id -and $user.Name -eq $testUser
        }

        # --- Edit-SafeguardUser ---
        Test-SgPsAssert "Edit-SafeguardUser updates attributes" {
            $updated = Edit-SafeguardUser -Insecure $Context.SuiteData["UserId"] `
                -Description "Updated description" -LastName "Updated"
            $updated.Description -eq "Updated description" -and $updated.LastName -eq "Updated"
        }

        # --- Edit-SafeguardUser with object ---
        Test-SgPsAssert "Edit-SafeguardUser with UserObject" {
            $user = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $user.FirstName = "Modified"
            $edited = Edit-SafeguardUser -Insecure -UserObject $user
            $edited.FirstName -eq "Modified"
        }
        Test-SgPsAssert "Edit-SafeguardUser with UserObject persisted" {
            $readback = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $readback.FirstName -eq "Modified" -and $readback.Description -eq "Updated description" -and $readback.LastName -eq "Updated"
        }

        # --- Edit-SafeguardUser via pipeline ---
        Test-SgPsAssert "Edit-SafeguardUser via pipeline" {
            $user = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $user.Description = "Pipeline edit"
            $edited = $user | Edit-SafeguardUser -Insecure
            $edited.Description -eq "Pipeline edit"
        }
        Test-SgPsAssert "Edit-SafeguardUser pipeline edit persisted" {
            $readback = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $readback.Description -eq "Pipeline edit"
        }

        # --- AllowPersonalAccounts ---
        Test-SgPsAssert "New-SafeguardUser without -AllowPersonalAccounts leaves it disabled" {
            (Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]).AllowPersonalAccounts -eq $false
        }
        Test-SgPsAssert "Edit-SafeguardUser -AllowPersonalAccounts `$true enables personal accounts" {
            $edited = Edit-SafeguardUser -Insecure $Context.SuiteData["UserId"] -AllowPersonalAccounts $true
            $readback = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $edited.AllowPersonalAccounts -eq $true -and $readback.AllowPersonalAccounts -eq $true
        }
        Test-SgPsAssert "Edit-SafeguardUser without -AllowPersonalAccounts preserves the setting" {
            Edit-SafeguardUser -Insecure $Context.SuiteData["UserId"] -Description "Preserve personal accounts" | Out-Null
            $readback = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $readback.AllowPersonalAccounts -eq $true -and $readback.Description -eq "Preserve personal accounts"
        }
        Test-SgPsAssert "Edit-SafeguardUser with UserObject preserves AllowPersonalAccounts" {
            $user = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $user.Description = "Object edit preserves personal accounts"
            Edit-SafeguardUser -Insecure -UserObject $user | Out-Null
            (Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]).AllowPersonalAccounts -eq $true
        }
        Test-SgPsAssert "Edit-SafeguardUser -AllowPersonalAccounts `$false disables personal accounts" {
            Edit-SafeguardUser -Insecure $Context.SuiteData["UserId"] -AllowPersonalAccounts $false | Out-Null
            (Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]).AllowPersonalAccounts -eq $false
        }
        Test-SgPsAssertThrows "Edit-SafeguardUser rejects a non-boolean -AllowPersonalAccounts value" {
            Edit-SafeguardUser -Insecure $Context.SuiteData["UserId"] -AllowPersonalAccounts "yes"
        } -ExpectedMessage "AllowPersonalAccounts"
        Test-SgPsAssertThrows "Edit-SafeguardUser rejects -AllowPersonalAccounts with -UserObject" {
            $user = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            Edit-SafeguardUser -Insecure -UserObject $user -AllowPersonalAccounts $true
        } -ExpectedMessage "Parameter set cannot be resolved"

        # --- Edit-SafeguardUser admin roles ---
        Test-SgPsAssert "Edit-SafeguardUser -AdminRoles replaces admin roles" {
            # The user was created with Auditor (which the appliance expands to include sub-auditor roles).
            Edit-SafeguardUser -Insecure $Context.SuiteData["UserId"] -AdminRoles "AssetAdmin" | Out-Null
            $roles = @((Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]).AdminRoles)
            $roles -contains "AssetAdmin" -and $roles -notcontains "Auditor"
        }
        Test-SgPsAssertThrows "Edit-SafeguardUser rejects an unknown admin role" {
            Edit-SafeguardUser -Insecure $Context.SuiteData["UserId"] -AdminRoles "NotARole"
        } -ExpectedMessage "parameter 'AdminRoles'"
        Test-SgPsAssertThrows "Edit-SafeguardUser rejects an unknown user" {
            Edit-SafeguardUser -Insecure "${testUser}_DoesNotExist" -Description "x"
        } -ExpectedMessage "Unable to find user"

        # --- Certificate user with AllowPersonalAccounts ---
        Test-SgPsAssert "New-SafeguardUser creates a certificate user with -AllowPersonalAccounts `$true" {
            # The thumbprint does not need a matching certificate to create the user.
            $thumbprint = "45AB2B8D1F7C4F3C6E0B5E9A4D2C1B0A99887766"
            $certUser = New-SafeguardUser -Insecure -Provider Certificate -NewUserName $testCertUser `
                -Thumbprint $thumbprint -AllowPersonalAccounts $true
            $Context.SuiteData["CertUserId"] = $certUser.Id

            Register-SgPsTestCleanup -Description "Delete test user $testCertUser" -Action {
                param($Ctx)
                try { Remove-SafeguardUser -Insecure $Ctx.SuiteData['CertUserId'] } catch {}
            }

            $readback = Get-SafeguardUser -Insecure $certUser.Id
            $readback.AllowPersonalAccounts -eq $true -and
                $readback.PrimaryAuthenticationProvider.Id -eq -2 -and
                $readback.PrimaryAuthenticationProvider.Identity -eq $thumbprint
        }

        # --- New-SafeguardUser certificate file / object inputs ---
        $certDir = $Context.SuiteData["CertDir"]
        $certInputUsers = $Context.SuiteData["CertInputUsers"]
        # Expected thumbprints are computed independently with the .NET loader
        $expectedThumbprint = {
            param($Path)
            $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Path)
            try { $c.Thumbprint } finally { $c.Dispose() }
        }
        $userAbsent = {
            param($Name)
            # Find-SafeguardUser emits an empty result as a single array object, so filter rather than count
            $found = Find-SafeguardUser -Insecure -QueryFilter "Name eq '$Name'"
            @($found | Where-Object { $null -ne $_ -and $_.Name -eq $Name }).Count -eq 0
        }
        $newCertInputUser = {
            param($Key, [hashtable]$CertArgs)
            $name = $certInputUsers[$Key]
            $user = New-SafeguardUser -Insecure -Provider Certificate -NewUserName $name @CertArgs
            $Context.SuiteData["CertInputUserId_$Key"] = $user.Id
            $cleanupKey = "CertInputUserId_$Key"
            Register-SgPsTestCleanup -Description "Delete test user $name" -Action {
                param($Ctx)
                try { Remove-SafeguardUser -Insecure $Ctx.SuiteData[$cleanupKey] } catch {}
            }.GetNewClosure()
            $user
        }

        Test-SgPsAssert "New-SafeguardUser -CertificateFile derives the thumbprint from a PEM file" {
            $pem = Join-Path $certDir "UserCert.pem"
            $expected = & $expectedThumbprint $pem
            $user = & $newCertInputUser "Pem" @{ CertificateFile = $pem }
            $readback = Get-SafeguardUser -Insecure $user.Id
            $user.PrimaryAuthenticationProvider.Identity -eq $expected -and
                $readback.Name -eq $certInputUsers["Pem"] -and
                $readback.PrimaryAuthenticationProvider.Id -eq -2 -and
                $readback.PrimaryAuthenticationProvider.Identity -eq $expected
        }

        Test-SgPsAssert "New-SafeguardUser -CertificateFile derives the thumbprint from a DER file" {
            $der = Join-Path $certDir "RootCA.cer"
            $expected = & $expectedThumbprint $der
            $user = & $newCertInputUser "Der" @{ CertificateFile = $der }
            $readback = Get-SafeguardUser -Insecure $user.Id
            $readback.PrimaryAuthenticationProvider.Id -eq -2 -and
                $readback.PrimaryAuthenticationProvider.Identity -eq $expected
        }

        Test-SgPsAssert "New-SafeguardUser -CertificateObject uses the object's thumbprint and leaves it usable" {
            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $certDir "IntermediateCA.cer"))
            try {
                $expected = $cert.Thumbprint
                $user = & $newCertInputUser "Object" @{ CertificateObject = $cert }
                $readback = Get-SafeguardUser -Insecure $user.Id
                $readback.PrimaryAuthenticationProvider.Id -eq -2 -and
                    $readback.PrimaryAuthenticationProvider.Identity -eq $expected -and
                    $cert.Handle -ne [IntPtr]::Zero -and $cert.Thumbprint -eq $expected
            } finally { $cert.Dispose() }
        }

        Test-SgPsAssert "New-SafeguardUser accepts -Certificate as an alias for -CertificateObject" {
            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $certDir "CertAuthCA.pem"))
            try {
                $expected = $cert.Thumbprint
                $user = & $newCertInputUser "Alias" @{ Certificate = $cert }
                (Get-SafeguardUser -Insecure $user.Id).PrimaryAuthenticationProvider.Identity -eq $expected
            } finally { $cert.Dispose() }
        }

        $rejectedName = $certInputUsers["Rejected"]
        $pemPath = Join-Path $certDir "UserCert.pem"
        $exclusiveCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($pemPath)
        try {
            $parameterSetCases = @(
                @{ Label = "-CertificateFile with -Thumbprint"; Args = @{ CertificateFile = $pemPath; Thumbprint = $exclusiveCert.Thumbprint } },
                @{ Label = "-CertificateObject with -Thumbprint"; Args = @{ CertificateObject = $exclusiveCert; Thumbprint = $exclusiveCert.Thumbprint } },
                @{ Label = "-CertificateFile with -CertificateObject"; Args = @{ CertificateFile = $pemPath; CertificateObject = $exclusiveCert } }
            )
            foreach ($case in $parameterSetCases) {
                $caseArgs = $case.Args
                Test-SgPsAssertThrows "New-SafeguardUser rejects $($case.Label)" {
                    New-SafeguardUser -Insecure -Provider Certificate -NewUserName $rejectedName @caseArgs
                } -ExpectedMessage "Parameter set cannot be resolved"
            }
        } finally { $exclusiveCert.Dispose() }

        $chainFile = Join-Path ([System.IO.Path]::GetTempPath()) "$($Context.TestPrefix)_chain.pem"
        (Get-Content -Raw $pemPath) + (Get-Content -Raw (Join-Path $certDir "RootCA.pem")) | Set-Content -Path $chainFile -NoNewline
        try {
            $invalidFileCases = @(
                @{ Label = "a PFX file"; Path = (Join-Path $certDir "UserCert.pfx"); Message = "is not a PEM or DER encoded X.509 certificate" },
                @{ Label = "a private key file"; Path = (Join-Path $certDir "UserCert.pvk"); Message = "is not a PEM or DER encoded X.509 certificate" },
                @{ Label = "a non-certificate file"; Path = (Join-Path $certDir "README.md"); Message = "is not a PEM or DER encoded X.509 certificate" },
                @{ Label = "a PEM file with multiple certificates"; Path = $chainFile; Message = "must contain only one certificate" },
                @{ Label = "a missing file"; Path = (Join-Path $certDir "DoesNotExist.pem"); Message = "does not exist" }
            )
            foreach ($case in $invalidFileCases) {
                $casePath = $case.Path
                Test-SgPsAssertThrows "New-SafeguardUser -CertificateFile rejects $($case.Label)" {
                    New-SafeguardUser -Insecure -Provider Certificate -NewUserName $rejectedName -CertificateFile $casePath
                } -ExpectedMessage $case.Message
            }
        } finally {
            Remove-Item -Path $chainFile -ErrorAction SilentlyContinue
        }

        Test-SgPsAssertThrows "New-SafeguardUser -CertificateObject rejects an empty certificate object" {
            New-SafeguardUser -Insecure -Provider Certificate -NewUserName $rejectedName `
                -CertificateObject ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new())
        } -ExpectedMessage "does not contain a certificate"

        Test-SgPsAssertThrows "New-SafeguardUser rejects -CertificateFile with the Local provider" {
            New-SafeguardUser -Insecure -Provider Local -NewUserName $rejectedName -CertificateFile $pemPath -NoPassword
        } -ExpectedMessage "can only be used with the Certificate identity provider"

        Test-SgPsAssertThrows "New-SafeguardUser rejects -CertificateObject with a provider ID other than Certificate" {
            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($pemPath)
            try {
                New-SafeguardUser -Insecure -Provider -1 -NewUserName $rejectedName -CertificateObject $cert -NoPassword
            } finally { $cert.Dispose() }
        } -ExpectedMessage "can only be used with the Certificate identity provider"

        Test-SgPsAssert "Rejected certificate inputs did not create a user" {
            # The PEM user exists, which proves the absence check can detect a created user
            (& $userAbsent $rejectedName) -and -not (& $userAbsent $certInputUsers["Pem"])
        }

        # --- Find-SafeguardUser ---
        Test-SgPsAssert "Find-SafeguardUser by search string" {
            $results = Find-SafeguardUser -Insecure $testUser
            $found = @($results) | Where-Object { $_.Name -eq $testUser }
            $null -ne $found
        }

        # --- Find-SafeguardUser with QueryFilter ---
        Test-SgPsAssert "Find-SafeguardUser with QueryFilter" {
            $results = Find-SafeguardUser -Insecure -QueryFilter "Name eq '$testUser'"
            $found = @($results) | Where-Object { $_.Name -eq $testUser }
            $null -ne $found
        }

        # --- Set-SafeguardUserPassword ---
        Test-SgPsAssert "Set-SafeguardUserPassword changes password" {
            $newPassword = "NewPass5678!defGHI"
            $secPwd = ConvertTo-SecureString $newPassword -AsPlainText -Force
            Set-SafeguardUserPassword -Insecure $Context.SuiteData["UserId"] -Password $secPwd
            $Context.SuiteData["TestPassword"] = $newPassword
            # Verify by logging in as the test user
            $token = Connect-SgPsTestUser -Username $testUser -Password $newPassword
            Disconnect-Safeguard -Appliance $Context.Appliance -AccessToken $token -Insecure
            $null -ne $token
        }

        # --- User preferences ---
        Test-SgPsAssert "Set-SafeguardUserPreference sets a preference" {
            $pref = Set-SafeguardUserPreference -Insecure $Context.SuiteData["UserId"] `
                settings.myrequests.show_launch_button "false"
            $pref.Name -eq "settings.myrequests.show_launch_button" -and $pref.Value -eq "false"
        }
        Test-SgPsAssert "Get-SafeguardUserPreference reads the preference back" {
            $pref = Get-SafeguardUserPreference -Insecure $testUser settings.myrequests.show_launch_button
            $pref.Value -eq "false"
        }
        Test-SgPsAssert "Remove-SafeguardUserPreference removes the preference" {
            Remove-SafeguardUserPreference -Insecure $Context.SuiteData["UserId"] settings.myrequests.show_launch_button
            $found = $true
            try {
                $null = Get-SafeguardUserPreference -Insecure $Context.SuiteData["UserId"] settings.myrequests.show_launch_button
            } catch { $found = $false }
            -not $found
        }

        # --- Disable-SafeguardUser ---
        Test-SgPsAssert "Disable-SafeguardUser disables a user" {
            $result = Disable-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $result.Disabled -eq $true
        }

        # --- Enable-SafeguardUser ---
        Test-SgPsAssert "Enable-SafeguardUser re-enables a user" {
            $result = Enable-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $result.Disabled -eq $false
        }
        Test-SgPsAssertThrows "Disable-SafeguardUser rejects an unknown user" {
            Disable-SafeguardUser -Insecure "${testUser}_DoesNotExist"
        } -ExpectedMessage "Unable to find user"

        # --- New-SafeguardUser with -NoPassword ---
        Test-SgPsAssert "New-SafeguardUser with -NoPassword" {
            $user2 = New-SafeguardUser -Insecure -Provider -1 -NewUserName $testUser2 -NoPassword
            $Context.SuiteData["User2Id"] = $user2.Id

            Register-SgPsTestCleanup -Description "Delete test user $testUser2" -Action {
                param($Ctx)
                try { Remove-SafeguardUser -Insecure $Ctx.SuiteData['User2Id'] } catch {}
            }

            $null -ne $user2.Id -and $user2.Name -eq $testUser2
        }

        Test-SgPsAssert "Get-SafeguardUser resolves an exact display name" {
            $source = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $found = Get-SafeguardUser -Insecure $source.DisplayName
            $found.Id -eq $source.Id -and $found.Name -eq $testUser
        }
        Test-SgPsAssert "Get-SafeguardUser resolves provider-qualified login and display names" {
            $source = Get-SafeguardUser -Insecure $Context.SuiteData["UserId"]
            $login = Get-SafeguardUser -Insecure "local\$($testUser.ToUpperInvariant())"
            $display = Get-SafeguardUser -Insecure "Local\$($source.DisplayName)"
            $login.Id -eq $source.Id -and $display.Id -eq $source.Id
        }
        Test-SgPsAssert "Get-SafeguardUser prefers a login name over another user's display name" {
            $second = Get-SafeguardUser -Insecure $Context.SuiteData["User2Id"]
            $second.FirstName = $testUser
            $second.LastName = $null
            Edit-SafeguardUser -Insecure -UserObject $second | Out-Null
            $readback = Get-SafeguardUser -Insecure $second.Id
            $readback.DisplayName -eq $testUser -and
                (Get-SafeguardUser -Insecure $testUser).Id -eq $Context.SuiteData["UserId"] -and
                (Get-SafeguardUser -Insecure "Local\$testUser").Id -eq $Context.SuiteData["UserId"]
        }
        Test-SgPsAssertThrows "Get-SafeguardUser rejects a different provider without unqualified fallback" {
            Get-SafeguardUser -Insecure "DoesNotExist\$testUser"
        } -ExpectedMessage "Unable to find user"
        Test-SgPsAssertThrows "Get-SafeguardUser rejects additional backslashes" {
            Get-SafeguardUser -Insecure "Local\$testUser\extra"
        } -ExpectedMessage "expected format"
        Test-SgPsAssertThrows "Get-SafeguardUser rejects an empty qualified-name part" {
            Get-SafeguardUser -Insecure "Local\"
        } -ExpectedMessage "expected format"

        # --- Rename-SafeguardUser ---
        Test-SgPsAssert "Rename-SafeguardUser renames a user" {
            Rename-SafeguardUser -Insecure $Context.SuiteData["User2Id"] $testUser2Renamed | Out-Null
            $readback = Get-SafeguardUser -Insecure $Context.SuiteData["User2Id"]
            $readback.Name -eq $testUser2Renamed -and (Get-SafeguardUser -Insecure $testUser2Renamed).Id -eq $readback.Id
        }
        Test-SgPsAssertThrows "Rename-SafeguardUser rejects an unknown user" {
            Rename-SafeguardUser -Insecure "${testUser}_DoesNotExist" "${testUser}_Other"
        } -ExpectedMessage "Unable to find user"

        # --- Remove-SafeguardUser ---
        Test-SgPsAssertThrows "Remove-SafeguardUser rejects an unknown user" {
            Remove-SafeguardUser -Insecure "${testUser}_DoesNotExist"
        } -ExpectedMessage "Unable to find user"
        Test-SgPsAssert "Remove-SafeguardUser deletes a user" {
            Remove-SafeguardUser -Insecure $Context.SuiteData["User2Id"]
            # Verify the user is gone
            $found = $false
            try {
                $null = Get-SafeguardUser -Insecure $Context.SuiteData["User2Id"]
                $found = $true
            } catch {}
            -not $found
        }
    }

    Cleanup = {
        param($Context)
        # Registered cleanup handles remaining user deletion
    }
}
