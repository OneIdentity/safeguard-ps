@{
    Name        = "SSH Key Profiles"
    Description = "Tests SSH key profile CRUD, copy, and rename"
    Modules     = @("sshkeyprofiles")
    SetupModules = @("sshkeyschedules")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $profileName = "${prefix}_SshKeyProfile"
        $profileName2 = "${prefix}_SshKeyProfile2"
        $profileCopyName = "${prefix}_SshKeyProfileCopy"
        $checkName = "${prefix}_SshChkSched"
        $changeName = "${prefix}_SshChgSched"
        $discoveryName = "${prefix}_SshDiscSched"

        # Pre-cleanup
        try {
            $profiles = Get-SafeguardSshKeyProfile -Insecure
            @($profiles) | Where-Object { $_.Name -match $prefix } | ForEach-Object {
                try { Remove-SafeguardSshKeyProfile -Insecure $_.Id } catch {}
            }
        } catch {}
        try {
            $checks = Get-SafeguardSshKeyCheckSchedule -Insecure
            @($checks) | Where-Object { $_.Name -match $prefix } | ForEach-Object {
                try { Remove-SafeguardSshKeyCheckSchedule -Insecure $_.Id } catch {}
            }
        } catch {}
        try {
            $changes = Get-SafeguardSshKeyChangeSchedule -Insecure
            @($changes) | Where-Object { $_.Name -match $prefix } | ForEach-Object {
                try { Remove-SafeguardSshKeyChangeSchedule -Insecure $_.Id } catch {}
            }
        } catch {}
        try {
            $discoveries = Get-SafeguardSshKeyDiscoverySchedule -Insecure
            @($discoveries) | Where-Object { $_.Name -match $prefix } | ForEach-Object {
                try { Remove-SafeguardSshKeyDiscoverySchedule -Insecure $_.Id } catch {}
            }
        } catch {}

        $Context.SuiteData["ProfileName"] = $profileName
        $Context.SuiteData["ProfileName2"] = $profileName2
        $Context.SuiteData["ProfileCopyName"] = $profileCopyName
        $Context.SuiteData["CheckName"] = $checkName
        $Context.SuiteData["ChangeName"] = $changeName
        $Context.SuiteData["DiscoveryName"] = $discoveryName

        # Profiles reference check, change, and discovery schedules.
        $Context.SuiteData["CheckId"] = (New-SafeguardSshKeyCheckSchedule -Insecure $checkName).Id
        Register-SgPsTestCleanup -Description "Delete SSH key check schedule" -Action {
            param($Ctx)
            try { Remove-SafeguardSshKeyCheckSchedule -Insecure $Ctx.SuiteData['CheckId'] } catch {}
        }
        $Context.SuiteData["ChangeId"] = (New-SafeguardSshKeyChangeSchedule -Insecure $changeName).Id
        Register-SgPsTestCleanup -Description "Delete SSH key change schedule" -Action {
            param($Ctx)
            try { Remove-SafeguardSshKeyChangeSchedule -Insecure $Ctx.SuiteData['ChangeId'] } catch {}
        }
        $Context.SuiteData["DiscoveryId"] = (New-SafeguardSshKeyDiscoverySchedule -Insecure $discoveryName).Id
        Register-SgPsTestCleanup -Description "Delete SSH key discovery schedule" -Action {
            param($Ctx)
            try { Remove-SafeguardSshKeyDiscoverySchedule -Insecure $Ctx.SuiteData['DiscoveryId'] } catch {}
        }
    }

    Execute = {
        param($Context)

        # =========================================
        # SSH Key Profiles
        # =========================================

        # --- Get-SafeguardSshKeyProfile (list) ---
        Test-SgPsAssert "Get-SafeguardSshKeyProfile lists profiles" {
            $profiles = Get-SafeguardSshKeyProfile -Insecure
            $null -ne $profiles
        }

        # --- New-SafeguardSshKeyProfile ---
        Test-SgPsAssert "New-SafeguardSshKeyProfile creates a profile" {
            $sshProfile = New-SafeguardSshKeyProfile -Insecure `
                $Context.SuiteData["ProfileName"] `
                -CheckScheduleToSet $Context.SuiteData["CheckName"] `
                -ChangeScheduleToSet $Context.SuiteData["ChangeName"] `
                -DiscoveryScheduleToSet $Context.SuiteData["DiscoveryName"]
            $Context.SuiteData["ProfileId"] = $sshProfile.Id

            Register-SgPsTestCleanup -Description "Delete SSH key profile" -Action {
                param($Ctx)
                try { Remove-SafeguardSshKeyProfile -Insecure $Ctx.SuiteData['ProfileId'] } catch {}
            }
            $sshProfile.Name -eq $Context.SuiteData["ProfileName"]
        }

        # --- Get-SafeguardSshKeyProfile by ID ---
        Test-SgPsAssert "Get-SafeguardSshKeyProfile by ID" {
            $sshProfile = Get-SafeguardSshKeyProfile -Insecure $Context.SuiteData["ProfileId"]
            $sshProfile.Name -eq $Context.SuiteData["ProfileName"]
        }

        # --- Get-SafeguardSshKeyProfile by Name ---
        Test-SgPsAssert "Get-SafeguardSshKeyProfile by Name" {
            $sshProfile = Get-SafeguardSshKeyProfile -Insecure $Context.SuiteData["ProfileName"]
            $sshProfile.Id -eq $Context.SuiteData["ProfileId"]
        }

        # --- Edit-SafeguardSshKeyProfile ---
        Test-SgPsAssert "Edit-SafeguardSshKeyProfile updates description" {
            $updated = Edit-SafeguardSshKeyProfile -Insecure `
                $Context.SuiteData["ProfileId"] -Description "Updated profile desc"
            $updated.Description -eq "Updated profile desc"
        }

        # --- Edit-SafeguardSshKeyProfile via pipeline ---
        Test-SgPsAssert "Edit-SafeguardSshKeyProfile via pipeline" {
            $profObj = Get-SafeguardSshKeyProfile -Insecure $Context.SuiteData["ProfileId"]
            $profObj.Description = "Pipeline profile edit"
            $edited = $profObj | Edit-SafeguardSshKeyProfile -Insecure
            $edited.Description -eq "Pipeline profile edit"
        }
        Test-SgPsAssert "Edit-SafeguardSshKeyProfile pipeline edit persisted" {
            $readback = Get-SafeguardSshKeyProfile -Insecure $Context.SuiteData["ProfileId"]
            $readback.Description -eq "Pipeline profile edit"
        }

        # --- Copy-SafeguardSshKeyProfile ---
        Test-SgPsAssert "Copy-SafeguardSshKeyProfile creates a copy" {
            $copy = Copy-SafeguardSshKeyProfile -Insecure `
                $Context.SuiteData["ProfileId"] $Context.SuiteData["ProfileCopyName"]
            $Context.SuiteData["ProfileCopyId"] = $copy.Id

            Register-SgPsTestCleanup -Description "Delete copied SSH key profile" -Action {
                param($Ctx)
                try { Remove-SafeguardSshKeyProfile -Insecure $Ctx.SuiteData['ProfileCopyId'] } catch {}
            }
            $copy.Name -eq $Context.SuiteData["ProfileCopyName"]
        }

        # --- Rename-SafeguardSshKeyProfile ---
        Test-SgPsAssert "Rename-SafeguardSshKeyProfile renames the copy" {
            Rename-SafeguardSshKeyProfile -Insecure `
                $Context.SuiteData["ProfileCopyId"] "$($Context.SuiteData['ProfileCopyName'])_Renamed" | Out-Null
            $readback = Get-SafeguardSshKeyProfile -Insecure $Context.SuiteData["ProfileCopyId"]
            $readback.Name -eq "$($Context.SuiteData['ProfileCopyName'])_Renamed"
        }

        # --- Remove-SafeguardSshKeyProfile (the copy) ---
        Test-SgPsAssert "Remove-SafeguardSshKeyProfile deletes the copy" {
            Remove-SafeguardSshKeyProfile -Insecure $Context.SuiteData["ProfileCopyId"]
            $remaining = Get-SafeguardSshKeyProfile -Insecure
            $list = @($remaining)
            -not ($list | Where-Object { $_.Id -eq $Context.SuiteData["ProfileCopyId"] })
        }
    }

    Cleanup = {
        param($Context)
    }
}
