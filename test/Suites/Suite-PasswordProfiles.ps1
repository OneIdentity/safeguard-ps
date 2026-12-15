@{
    Name        = "Password Profiles"
    Description = "Tests password profile CRUD"
    Modules     = @("passwordprofiles")
    SetupModules = @("passwordschedules")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $profileName = "${prefix}_PwdProfile"
        $profileName2 = "${prefix}_PwdProfile2"
        $checkName = "${prefix}_ChkSched"
        $changeName = "${prefix}_ChgSched"
        $ruleName = "${prefix}_PwdRule"

        # Pre-cleanup
        try {
            $profiles = Get-SafeguardPasswordProfile -Insecure
            @($profiles) | Where-Object { $_.Name -match $prefix } | ForEach-Object {
                try { Remove-SafeguardPasswordProfile -Insecure $_.Id } catch {}
            }
        } catch {}
        try {
            $checks = Get-SafeguardPasswordCheckSchedule -Insecure
            @($checks) | Where-Object { $_.Name -match $prefix } | ForEach-Object {
                try { Remove-SafeguardPasswordCheckSchedule -Insecure $_.Id } catch {}
            }
        } catch {}
        try {
            $changes = Get-SafeguardPasswordChangeSchedule -Insecure
            @($changes) | Where-Object { $_.Name -match $prefix } | ForEach-Object {
                try { Remove-SafeguardPasswordChangeSchedule -Insecure $_.Id } catch {}
            }
        } catch {}
        try {
            $rules = Get-SafeguardAccountPasswordRule -Insecure
            @($rules) | Where-Object { $_.Name -match $prefix } | ForEach-Object {
                try { Remove-SafeguardAccountPasswordRule -Insecure $_.Id } catch {}
            }
        } catch {}

        $Context.SuiteData["ProfileName"] = $profileName
        $Context.SuiteData["ProfileName2"] = $profileName2
        $Context.SuiteData["CheckName"] = $checkName
        $Context.SuiteData["ChangeName"] = $changeName
        $Context.SuiteData["RuleName"] = $ruleName

        # Profiles reference a password rule and check and change schedules.
        $Context.SuiteData["CheckId"] = (New-SafeguardPasswordCheckSchedule -Insecure $checkName).Id
        Register-SgPsTestCleanup -Description "Delete check schedule" -Action {
            param($Ctx)
            try { Remove-SafeguardPasswordCheckSchedule -Insecure $Ctx.SuiteData['CheckId'] } catch {}
        }
        $Context.SuiteData["ChangeId"] = (New-SafeguardPasswordChangeSchedule -Insecure $changeName).Id
        Register-SgPsTestCleanup -Description "Delete change schedule" -Action {
            param($Ctx)
            try { Remove-SafeguardPasswordChangeSchedule -Insecure $Ctx.SuiteData['ChangeId'] } catch {}
        }
        $Context.SuiteData["RuleId"] = (New-SafeguardAccountPasswordRule -Insecure $ruleName).Id
        Register-SgPsTestCleanup -Description "Delete password rule" -Action {
            param($Ctx)
            try { Remove-SafeguardAccountPasswordRule -Insecure $Ctx.SuiteData['RuleId'] } catch {}
        }
    }

    Execute = {
        param($Context)

        # =========================================
        # Password Profiles
        # =========================================

        # --- Get-SafeguardPasswordProfile (list) ---
        Test-SgPsAssert "Get-SafeguardPasswordProfile lists profiles" {
            $profiles = Get-SafeguardPasswordProfile -Insecure
            $null -ne $profiles
        }

        # --- New-SafeguardPasswordProfile ---
        Test-SgPsAssert "New-SafeguardPasswordProfile creates a profile" {
            $pwdProfile = New-SafeguardPasswordProfile -Insecure `
                $Context.SuiteData["ProfileName"] `
                -PasswordRuleToSet $Context.SuiteData["RuleName"] `
                -CheckScheduleToSet $Context.SuiteData["CheckName"] `
                -ChangeScheduleToSet $Context.SuiteData["ChangeName"]
            $Context.SuiteData["ProfileId"] = $pwdProfile.Id

            Register-SgPsTestCleanup -Description "Delete password profile" -Action {
                param($Ctx)
                try { Remove-SafeguardPasswordProfile -Insecure $Ctx.SuiteData['ProfileId'] } catch {}
            }
            $pwdProfile.Name -eq $Context.SuiteData["ProfileName"]
        }

        # --- Get-SafeguardPasswordProfile by ID ---
        Test-SgPsAssert "Get-SafeguardPasswordProfile by ID" {
            $pwdProfile = Get-SafeguardPasswordProfile -Insecure $Context.SuiteData["ProfileId"]
            $pwdProfile.Name -eq $Context.SuiteData["ProfileName"]
        }

        # --- Get-SafeguardPasswordProfile by Name ---
        Test-SgPsAssert "Get-SafeguardPasswordProfile by Name" {
            $pwdProfile = Get-SafeguardPasswordProfile -Insecure $Context.SuiteData["ProfileName"]
            $pwdProfile.Id -eq $Context.SuiteData["ProfileId"]
        }

        # --- Edit-SafeguardPasswordProfile ---
        Test-SgPsAssert "Edit-SafeguardPasswordProfile updates description" {
            $updated = Edit-SafeguardPasswordProfile -Insecure `
                $Context.SuiteData["ProfileId"] -Description "Updated profile desc"
            $updated.Description -eq "Updated profile desc"
        }

        # --- Edit-SafeguardPasswordProfile via pipeline ---
        Test-SgPsAssert "Edit-SafeguardPasswordProfile via pipeline" {
            $profObj = Get-SafeguardPasswordProfile -Insecure $Context.SuiteData["ProfileId"]
            $profObj.Description = "Pipeline profile edit"
            $edited = $profObj | Edit-SafeguardPasswordProfile -Insecure
            $edited.Description -eq "Pipeline profile edit"
        }
        Test-SgPsAssert "Edit-SafeguardPasswordProfile pipeline edit persisted" {
            $readback = Get-SafeguardPasswordProfile -Insecure $Context.SuiteData["ProfileId"]
            $readback.Description -eq "Pipeline profile edit"
        }

        # --- New-SafeguardPasswordProfile (second, for delete) ---
        Test-SgPsAssert "New-SafeguardPasswordProfile second profile" {
            $profile2 = New-SafeguardPasswordProfile -Insecure `
                $Context.SuiteData["ProfileName2"] `
                -PasswordRuleToSet $Context.SuiteData["RuleName"] `
                -CheckScheduleToSet $Context.SuiteData["CheckName"] `
                -ChangeScheduleToSet $Context.SuiteData["ChangeName"]
            $Context.SuiteData["Profile2Id"] = $profile2.Id

            Register-SgPsTestCleanup -Description "Delete second password profile" -Action {
                param($Ctx)
                try { Remove-SafeguardPasswordProfile -Insecure $Ctx.SuiteData['Profile2Id'] } catch {}
            }
            $profile2.Name -eq $Context.SuiteData["ProfileName2"]
        }

        # --- Remove-SafeguardPasswordProfile ---
        Test-SgPsAssert "Remove-SafeguardPasswordProfile deletes a profile" {
            Remove-SafeguardPasswordProfile -Insecure $Context.SuiteData["Profile2Id"]
            $remaining = Get-SafeguardPasswordProfile -Insecure
            $list = @($remaining)
            -not ($list | Where-Object { $_.Id -eq $Context.SuiteData["Profile2Id"] })
        }
    }

    Cleanup = {
        param($Context)
    }
}
