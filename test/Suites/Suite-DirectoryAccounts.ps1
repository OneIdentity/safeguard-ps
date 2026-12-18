@{
    Name        = "Directory Account Wrappers"
    Description = "Tests legacy directory account cmdlets: parent IsDirectory validation, enumeration, and object edits"
    Modules     = @("directories")
    SetupModules = @("assets", "passwordprofiles", "passwordschedules", "safeguard-ps")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $dirAssetName = "${prefix}_DirAcctDir"
        $nixAssetName = "${prefix}_DirAcctNix"
        $domainName = "$($prefix.ToLower())dir.test"
        $names = @{
            Dir1 = "${prefix}_DirAcct1"; Dir2 = "${prefix}_DirAcct2"; Dir3 = "${prefix}_DirAcct3"
            Nix = "${prefix}_DirAcctNix1"; Rejected = "${prefix}_DirAcctRejected"
        }

        foreach ($n in $names.Values) { Remove-SgPsStaleTestObject -Collection "AssetAccounts" -Name $n }
        Remove-SgPsStaleTestObject -Collection "Assets" -Name $dirAssetName
        Remove-SgPsStaleTestObject -Collection "Assets" -Name $nixAssetName

        # A fresh appliance has only its default profile, so provision a non-default profile to assign.
        $profileNames = @{
            Profile = "${prefix}_DirAcctProfile"; Rule = "${prefix}_DirAcctRule"
            Check = "${prefix}_DirAcctCheck"; Change = "${prefix}_DirAcctChange"
        }
        @(Get-SafeguardPasswordProfile -Insecure) | Where-Object { $_.Name -eq $profileNames.Profile } |
            ForEach-Object { Remove-SafeguardPasswordProfile -Insecure $_.Id | Out-Null }
        @(Get-SafeguardAccountPasswordRule -Insecure) | Where-Object { $_.Name -eq $profileNames.Rule } |
            ForEach-Object { Remove-SafeguardAccountPasswordRule -Insecure $_.Id | Out-Null }
        @(Get-SafeguardPasswordCheckSchedule -Insecure) | Where-Object { $_.Name -eq $profileNames.Check } |
            ForEach-Object { Remove-SafeguardPasswordCheckSchedule -Insecure $_.Id | Out-Null }
        @(Get-SafeguardPasswordChangeSchedule -Insecure) | Where-Object { $_.Name -eq $profileNames.Change } |
            ForEach-Object { Remove-SafeguardPasswordChangeSchedule -Insecure $_.Id | Out-Null }

        $Context.SuiteData["ProfileRuleId"] = (New-SafeguardAccountPasswordRule -Insecure $profileNames.Rule).Id
        Register-SgPsTestCleanup -Description "Delete password rule $($profileNames.Rule)" -Action {
            param($Ctx)
            try { Remove-SafeguardAccountPasswordRule -Insecure $Ctx.SuiteData['ProfileRuleId'] } catch {}
        }
        $Context.SuiteData["ProfileCheckId"] = (New-SafeguardPasswordCheckSchedule -Insecure $profileNames.Check).Id
        Register-SgPsTestCleanup -Description "Delete check schedule $($profileNames.Check)" -Action {
            param($Ctx)
            try { Remove-SafeguardPasswordCheckSchedule -Insecure $Ctx.SuiteData['ProfileCheckId'] } catch {}
        }
        $Context.SuiteData["ProfileChangeId"] = (New-SafeguardPasswordChangeSchedule -Insecure $profileNames.Change).Id
        Register-SgPsTestCleanup -Description "Delete change schedule $($profileNames.Change)" -Action {
            param($Ctx)
            try { Remove-SafeguardPasswordChangeSchedule -Insecure $Ctx.SuiteData['ProfileChangeId'] } catch {}
        }
        $Context.SuiteData["ProfileId"] = (New-SafeguardPasswordProfile -Insecure $profileNames.Profile `
            -PasswordRuleToSet $profileNames.Rule -CheckScheduleToSet $profileNames.Check -ChangeScheduleToSet $profileNames.Change).Id
        Register-SgPsTestCleanup -Description "Delete password profile $($profileNames.Profile)" -Action {
            param($Ctx)
            try { Remove-SafeguardPasswordProfile -Insecure $Ctx.SuiteData['ProfileId'] } catch {}
        }

        # New-SafeguardAsset cannot create directory assets, so use the generic "Other Directory" platform directly
        $dirAsset = Invoke-SafeguardMethod -Insecure Core POST Assets -Body @{
            Name = $dirAssetName; AssetPartitionId = -1; PlatformId = 553; NetworkAddress = $domainName
            DirectoryAssetProperties = @{ DomainName = $domainName; Domains = @(@{ DomainName = $domainName }) }
            ConnectionProperties = @{ ServiceAccountCredentialType = "None" }
        }
        $Context.SuiteData["DirAssetId"] = $dirAsset.Id
        Register-SgPsTestCleanup -Description "Delete directory asset $dirAssetName" -Action {
            param($Ctx)
            try { Remove-SafeguardAsset -Insecure $Ctx.SuiteData['DirAssetId'] } catch {}
        }

        $nixAsset = New-SafeguardAsset -Insecure -DisplayName $nixAssetName -Platform 521 -NetworkAddress "10.0.1.101" `
            -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery
        $Context.SuiteData["NixAssetId"] = $nixAsset.Id
        Register-SgPsTestCleanup -Description "Delete non-directory asset $nixAssetName" -Action {
            param($Ctx)
            try { Remove-SafeguardAsset -Insecure $Ctx.SuiteData['NixAssetId'] } catch {}
        }

        $nixAcct = New-SafeguardAssetAccount -Insecure -ParentAsset $nixAsset.Id -NewAccountName $names.Nix -Description "Nix original"
        $Context.SuiteData["NixAcctId"] = $nixAcct.Id
        Register-SgPsTestCleanup -Description "Delete non-directory account" -Action {
            param($Ctx)
            try { Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData['NixAcctId'] } catch {}
        }

        $Context.SuiteData["DirAssetName"] = $dirAssetName
        $Context.SuiteData["NixAssetName"] = $nixAssetName
        $Context.SuiteData["DomainName"] = $domainName
        $Context.SuiteData["Names"] = $names
    }

    Execute = {
        param($Context)

        $prefix = $Context.TestPrefix
        $dirId = $Context.SuiteData["DirAssetId"]
        $nixId = $Context.SuiteData["NixAssetId"]
        $nixAcctId = $Context.SuiteData["NixAcctId"]
        $dirAssetName = $Context.SuiteData["DirAssetName"]
        $nixAssetName = $Context.SuiteData["NixAssetName"]
        $domainName = $Context.SuiteData["DomainName"]
        $names = $Context.SuiteData["Names"]
        $badId = 2147483000

        # =========================================
        # New-SafeguardDirectoryAccount
        # =========================================
        Test-SgPsAssert "New-SafeguardDirectoryAccount creates account by directory name" {
            $acct = New-SafeguardDirectoryAccount -Insecure $dirAssetName $names.Dir1 -Description "Original description" `
                -DistinguishedName "cn=$($names.Dir1),dc=example,dc=test"
            $Context.SuiteData["Dir1Id"] = $acct.Id
            Register-SgPsTestCleanup -Description "Delete directory account 1" -Action {
                param($Ctx)
                try { Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData['Dir1Id'] } catch {}
            }
            $acct.Name -eq $names.Dir1 -and $acct.Asset.Id -eq $dirId -and $acct.DomainName -eq $domainName
        }
        Test-SgPsAssert "New-SafeguardDirectoryAccount creates account by directory ID" {
            $acct = New-SafeguardDirectoryAccount -Insecure $dirId $names.Dir2
            $Context.SuiteData["Dir2Id"] = $acct.Id
            Register-SgPsTestCleanup -Description "Delete directory account 2" -Action {
                param($Ctx)
                try { Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData['Dir2Id'] } catch {}
            }
            $acct.Name -eq $names.Dir2 -and $acct.Asset.Id -eq $dirId
        }
        Test-SgPsAssert "New-SafeguardDirectoryAccount creates account by directory object" {
            $dirObj = Get-SafeguardAsset -Insecure $dirId
            $acct = New-SafeguardDirectoryAccount -Insecure $dirObj $names.Dir3
            $Context.SuiteData["Dir3Id"] = $acct.Id
            Register-SgPsTestCleanup -Description "Delete directory account 3" -Action {
                param($Ctx)
                try { Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData['Dir3Id'] } catch {}
            }
            $acct.Name -eq $names.Dir3 -and $acct.Asset.Id -eq $dirId
        }
        Test-SgPsAssertThrows "New-SafeguardDirectoryAccount rejects non-directory parent by name" {
            New-SafeguardDirectoryAccount -Insecure $nixAssetName $names.Rejected
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssertThrows "New-SafeguardDirectoryAccount rejects non-directory parent by ID" {
            New-SafeguardDirectoryAccount -Insecure $nixId $names.Rejected
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssertThrows "New-SafeguardDirectoryAccount rejects non-directory parent by object" {
            New-SafeguardDirectoryAccount -Insecure (Get-SafeguardAsset -Insecure $nixId) $names.Rejected
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssert "No account created by rejected New-SafeguardDirectoryAccount calls" {
            -not @(Get-SafeguardAssetAccount -Insecure -AssetToGet $nixId | Where-Object { $_.Name -eq $names.Rejected })
        }

        # =========================================
        # Get-SafeguardDirectoryAccount (targeted)
        # =========================================
        Test-SgPsAssert "Get-SafeguardDirectoryAccount by directory name and account name" {
            $acct = Get-SafeguardDirectoryAccount -Insecure $dirAssetName $names.Dir1
            $acct.Id -eq $Context.SuiteData["Dir1Id"]
        }
        Test-SgPsAssert "Get-SafeguardDirectoryAccount by directory ID and account ID" {
            $acct = Get-SafeguardDirectoryAccount -Insecure $dirId $Context.SuiteData["Dir2Id"]
            $acct.Name -eq $names.Dir2
        }
        Test-SgPsAssert "Get-SafeguardDirectoryAccount by directory and account objects" {
            $dirObj = Get-SafeguardAsset -Insecure $dirId
            $acctObj = Get-SafeguardAssetAccount -Insecure -AccountToGet $Context.SuiteData["Dir3Id"]
            $acct = Get-SafeguardDirectoryAccount -Insecure $dirObj $acctObj
            $acct.Name -eq $names.Dir3
        }
        Test-SgPsAssert "Get-SafeguardDirectoryAccount account-only by ID with Fields" {
            $acct = Get-SafeguardDirectoryAccount -Insecure -AccountToGet $Context.SuiteData["Dir1Id"] -Fields Id,Name
            $props = @($acct.PSObject.Properties.Name)
            $acct.Name -eq $names.Dir1 -and $props.Count -eq 2 -and $props -contains "Id" -and $props -contains "Name"
        }
        Test-SgPsAssert "Get-SafeguardDirectoryAccount account-only by name" {
            $acct = Get-SafeguardDirectoryAccount -Insecure -AccountToGet $names.Dir2
            $acct.Id -eq $Context.SuiteData["Dir2Id"]
        }
        Test-SgPsAssertThrows "Get-SafeguardDirectoryAccount rejects account on non-directory asset" {
            Get-SafeguardDirectoryAccount -Insecure -AccountToGet $nixAcctId
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssertThrows "Get-SafeguardDirectoryAccount rejects non-directory asset ID for enumeration" {
            Get-SafeguardDirectoryAccount -Insecure $nixId
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssertThrows "Get-SafeguardDirectoryAccount rejects parent/account mismatch" {
            Get-SafeguardDirectoryAccount -Insecure $dirId $nixAcctId
        } -ExpectedMessage "does not belong to directory"
        Test-SgPsAssertThrows "Get-SafeguardDirectoryAccount surfaces invalid account ID" {
            Get-SafeguardDirectoryAccount -Insecure -AccountToGet $badId
        }
        Test-SgPsAssertThrows "Get-SafeguardDirectoryAccount surfaces invalid directory ID" {
            Get-SafeguardDirectoryAccount -Insecure $badId
        }
        Test-SgPsAssert "Get-SafeguardDirectoryAccount scoped enumeration of a directory" {
            $ids = @(Get-SafeguardDirectoryAccount -Insecure $dirId | ForEach-Object { $_.Id })
            $ids.Count -eq 3 -and $ids -contains $Context.SuiteData["Dir1Id"] -and $ids -contains $Context.SuiteData["Dir3Id"]
        }

        # =========================================
        # Unscoped Get / Find (parent classification)
        # =========================================
        Test-SgPsAssert "Get-SafeguardDirectoryAccount unscoped includes only directory-parent accounts" {
            $all = @(Get-SafeguardDirectoryAccount -Insecure)
            $ids = @($all | ForEach-Object { $_.Id })
            $mine = @($all | Where-Object { $_.Asset.Id -eq $dirId })
            $ids -contains $Context.SuiteData["Dir1Id"] -and $ids -notcontains $nixAcctId -and $mine.Count -eq 3
        }
        Test-SgPsAssert "Get-SafeguardDirectoryAccount unscoped preserves Fields projection without DomainName" {
            $all = @(Get-SafeguardDirectoryAccount -Insecure -Fields Id,Name)
            $ids = @($all | ForEach-Object { $_.Id })
            $extra = @($all | Where-Object { @($_.PSObject.Properties.Name | Where-Object { $_ -notin @("Id","Name") }).Count -gt 0 })
            $ids -contains $Context.SuiteData["Dir2Id"] -and $ids -notcontains $nixAcctId -and $extra.Count -eq 0
        }
        Test-SgPsAssert "Get-SafeguardDirectoryAccount unscoped preserves nested Asset projection" {
            $all = @(Get-SafeguardDirectoryAccount -Insecure -Fields "Id,Asset.Name")
            $acct = $all | Where-Object { $_.Id -eq $Context.SuiteData["Dir1Id"] }
            $null -ne $acct -and $acct.Asset.Name -eq $dirAssetName -and
                @($acct.Asset.PSObject.Properties.Name) -notcontains "Id" -and $all.Id -notcontains $nixAcctId
        }
        Test-SgPsAssert "Find-SafeguardDirectoryAccount search excludes non-directory accounts" {
            $ids = @(Find-SafeguardDirectoryAccount -Insecure "${prefix}_DirAcct" | ForEach-Object { $_.Id })
            $ids.Count -eq 3 -and $ids -notcontains $nixAcctId
        }
        Test-SgPsAssert "Find-SafeguardDirectoryAccount query filter excludes non-directory accounts" {
            $nix = @(Find-SafeguardDirectoryAccount -Insecure -QueryFilter "Name eq '$($names.Nix)'")
            $dir = @(Find-SafeguardDirectoryAccount -Insecure -QueryFilter "Name eq '$($names.Dir1)'" -Fields Id,Name)
            $nix.Count -eq 0 -and $dir.Count -eq 1 -and $dir[0].Id -eq $Context.SuiteData["Dir1Id"] -and
                @($dir[0].PSObject.Properties.Name).Count -eq 2
        }
        Test-SgPsAssert "Find-SafeguardDirectoryAccount reuses parent lookups within an invocation" {
            $verbose = @(Find-SafeguardDirectoryAccount -Insecure "${prefix}_DirAcct" -Verbose 4>&1 |
                Where-Object { $_ -is [System.Management.Automation.VerboseRecord] } | ForEach-Object { $_.Message })
            $dirLookups = @($verbose | Where-Object { $_ -match "^Url=.*/Assets/$dirId\?" })
            $nixLookups = @($verbose | Where-Object { $_ -match "^Url=.*/Assets/$nixId\?" })
            $dirLookups.Count -eq 1 -and $nixLookups.Count -eq 1
        }

        # =========================================
        # Edit-SafeguardDirectoryAccount
        # =========================================
        Test-SgPsAssert "Edit-SafeguardDirectoryAccount applies Description and PasswordProfile.Id edits" {
            $profileId = $Context.SuiteData["ProfileId"]
            $acct = Get-SafeguardDirectoryAccount -Insecure $dirId $Context.SuiteData["Dir1Id"]
            $acct.Description = "Edited description"
            $acct.PasswordProfile.Id = $profileId
            $edited = Edit-SafeguardDirectoryAccount -Insecure -AccountObject $acct
            $readback = Get-SafeguardAssetAccount -Insecure -AccountToGet $Context.SuiteData["Dir1Id"]
            $edited.Description -eq "Edited description" -and $readback.Description -eq "Edited description" -and
                $readback.PasswordProfile.Id -eq $profileId
        }
        Test-SgPsAssert "Edit-SafeguardDirectoryAccount preserves unrelated properties" {
            $readback = Get-SafeguardAssetAccount -Insecure -AccountToGet $Context.SuiteData["Dir1Id"]
            $readback.Name -eq $names.Dir1 -and $readback.Asset.Id -eq $dirId -and
                $readback.DistinguishedName -eq "cn=$($names.Dir1),dc=example,dc=test" -and $readback.DomainName -eq $domainName
        }
        Test-SgPsAssert "Edit-SafeguardDirectoryAccount via pipeline" {
            $acct = Get-SafeguardDirectoryAccount -Insecure -AccountToGet $Context.SuiteData["Dir1Id"]
            $acct.Description = "Pipeline description"
            $acct.PasswordProfile.Id = -1
            $null = $acct | Edit-SafeguardDirectoryAccount -Insecure
            $readback = Get-SafeguardAssetAccount -Insecure -AccountToGet $Context.SuiteData["Dir1Id"]
            $readback.Description -eq "Pipeline description" -and $readback.PasswordProfile.Id -eq -1 -and
                $readback.DistinguishedName -eq "cn=$($names.Dir1),dc=example,dc=test"
        }
        Test-SgPsAssertThrows "Edit-SafeguardDirectoryAccount rejects object without an Id" {
            Edit-SafeguardDirectoryAccount -Insecure -AccountObject ([pscustomobject]@{ Name = "x"; Description = "y" })
        } -ExpectedMessage "valid account Id"
        Test-SgPsAssertThrows "Edit-SafeguardDirectoryAccount surfaces invalid account ID" {
            Edit-SafeguardDirectoryAccount -Insecure -AccountObject ([pscustomobject]@{ Id = $badId; Description = "y" })
        }
        Test-SgPsAssertThrows "Edit-SafeguardDirectoryAccount rejects account on non-directory asset" {
            $acct = Get-SafeguardAssetAccount -Insecure -AccountToGet $nixAcctId
            $acct.Description = "Should not persist"
            Edit-SafeguardDirectoryAccount -Insecure -AccountObject $acct
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssertThrows "Edit-SafeguardDirectoryAccount ignores caller-modified parent metadata" {
            $acct = Get-SafeguardAssetAccount -Insecure -AccountToGet $nixAcctId
            $acct.Asset.Id = $dirId
            $acct.Description = "Should not persist"
            Edit-SafeguardDirectoryAccount -Insecure -AccountObject $acct
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssert "Non-directory account unchanged after rejected edits" {
            (Get-SafeguardAssetAccount -Insecure -AccountToGet $nixAcctId).Description -eq "Nix original"
        }

        # =========================================
        # Password operations
        # =========================================
        Test-SgPsAssert "Set-SafeguardDirectoryAccountPassword sets password by names" {
            $secret = ConvertTo-SecureString "DirAcct1234!abcXYZ" -AsPlainText -Force
            $null = Set-SafeguardDirectoryAccountPassword -Insecure $dirAssetName $names.Dir2 -NewPassword $secret
            (Get-SafeguardAssetAccount -Insecure -AccountToGet $Context.SuiteData["Dir2Id"]).HasPassword -eq $true
        }
        Test-SgPsAssertThrows "Set-SafeguardDirectoryAccountPassword rejects account on non-directory asset" {
            $secret = ConvertTo-SecureString "DirAcct1234!abcXYZ" -AsPlainText -Force
            Set-SafeguardDirectoryAccountPassword -Insecure -AccountToSet $nixAcctId -NewPassword $secret
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssertThrows "Set-SafeguardDirectoryAccountPassword rejects parent/account mismatch" {
            $secret = ConvertTo-SecureString "DirAcct1234!abcXYZ" -AsPlainText -Force
            Set-SafeguardDirectoryAccountPassword -Insecure $dirId $nixAcctId -NewPassword $secret
        } -ExpectedMessage "does not belong to directory"
        Test-SgPsAssert "Non-directory account has no password after rejected sets" {
            (Get-SafeguardAssetAccount -Insecure -AccountToGet $nixAcctId).HasPassword -eq $false
        }
        Test-SgPsAssert "New-SafeguardDirectoryAccountRandomPassword generates for directory account" {
            $generated = New-SafeguardDirectoryAccountRandomPassword -Insecure $dirId $Context.SuiteData["Dir3Id"]
            -not [string]::IsNullOrEmpty([string]$generated)
        }
        Test-SgPsAssertThrows "New-SafeguardDirectoryAccountRandomPassword rejects account on non-directory asset" {
            New-SafeguardDirectoryAccountRandomPassword -Insecure -AccountToUse $nixAcctId
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssertThrows "Test-SafeguardDirectoryAccountPassword rejects account on non-directory asset" {
            Test-SafeguardDirectoryAccountPassword -Insecure -AccountToUse $nixAcctId
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssertThrows "Test-SafeguardDirectoryAccountPassword rejects non-directory parent selector" {
            Test-SafeguardDirectoryAccountPassword -Insecure $nixAssetName $names.Nix
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssertThrows "Invoke-SafeguardDirectoryAccountPasswordChange rejects account on non-directory asset" {
            Invoke-SafeguardDirectoryAccountPasswordChange -Insecure -AccountToUse $nixAcctId
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssertThrows "Invoke-SafeguardDirectoryAccountPasswordChange rejects parent/account mismatch" {
            Invoke-SafeguardDirectoryAccountPasswordChange -Insecure $dirId $nixAcctId
        } -ExpectedMessage "does not belong to directory"

        # =========================================
        # Remove-SafeguardDirectoryAccount
        # =========================================
        Test-SgPsAssertThrows "Remove-SafeguardDirectoryAccount rejects account on non-directory asset" {
            Remove-SafeguardDirectoryAccount -Insecure -AccountToDelete $nixAcctId
        } -ExpectedMessage "is not a directory"
        Test-SgPsAssertThrows "Remove-SafeguardDirectoryAccount rejects parent/account mismatch" {
            Remove-SafeguardDirectoryAccount -Insecure $dirAssetName $nixAcctId
        } -ExpectedMessage "does not belong to directory"
        Test-SgPsAssert "Non-directory account still exists after rejected removals" {
            (Get-SafeguardAssetAccount -Insecure -AccountToGet $nixAcctId).Id -eq $nixAcctId
        }
        Test-SgPsAssert "Remove-SafeguardDirectoryAccount by directory object and account name" {
            Remove-SafeguardDirectoryAccount -Insecure (Get-SafeguardAsset -Insecure $dirId) $names.Dir3
            -not @(Get-SafeguardAssetAccount -Insecure -AssetToGet $dirId | Where-Object { $_.Id -eq $Context.SuiteData["Dir3Id"] })
        }
        Test-SgPsAssert "Remove-SafeguardDirectoryAccount account-only by ID" {
            Remove-SafeguardDirectoryAccount -Insecure -AccountToDelete $Context.SuiteData["Dir2Id"]
            -not @(Get-SafeguardAssetAccount -Insecure -AssetToGet $dirId | Where-Object { $_.Id -eq $Context.SuiteData["Dir2Id"] })
        }
    }

    Cleanup = {
        param($Context)
    }
}
