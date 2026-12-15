@{
    Name        = "Password Schedules"
    Description = "Tests password rule, check schedule, and change schedule CRUD"
    Modules     = @("passwordschedules")
    SetupModules = @("passwordprofiles")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $checkName = "${prefix}_ChkSched"
        $changeName = "${prefix}_ChgSched"
        $ruleName = "${prefix}_PwdRule"

        # Pre-cleanup (stale profiles block deleting the schedules and rules they reference)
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

        $Context.SuiteData["CheckName"] = $checkName
        $Context.SuiteData["ChangeName"] = $changeName
        $Context.SuiteData["RuleName"] = $ruleName
    }

    Execute = {
        param($Context)

        # =========================================
        # Password Check Schedules
        # =========================================

        # --- Get-SafeguardPasswordCheckSchedule (list) ---
        Test-SgPsAssert "Get-SafeguardPasswordCheckSchedule lists schedules" {
            $schedules = Get-SafeguardPasswordCheckSchedule -Insecure
            $null -ne $schedules
        }

        # --- New-SafeguardPasswordCheckSchedule ---
        Test-SgPsAssert "New-SafeguardPasswordCheckSchedule creates a schedule" {
            $sched = New-SafeguardPasswordCheckSchedule -Insecure $Context.SuiteData["CheckName"]
            $Context.SuiteData["CheckId"] = $sched.Id

            Register-SgPsTestCleanup -Description "Delete check schedule" -Action {
                param($Ctx)
                try { Remove-SafeguardPasswordCheckSchedule -Insecure $Ctx.SuiteData['CheckId'] } catch {}
            }
            $sched.Name -eq $Context.SuiteData["CheckName"]
        }

        # --- Get-SafeguardPasswordCheckSchedule by ID ---
        Test-SgPsAssert "Get-SafeguardPasswordCheckSchedule by ID" {
            $sched = Get-SafeguardPasswordCheckSchedule -Insecure $Context.SuiteData["CheckId"]
            $sched.Name -eq $Context.SuiteData["CheckName"]
        }

        # --- Edit-SafeguardPasswordCheckSchedule ---
        Test-SgPsAssert "Edit-SafeguardPasswordCheckSchedule updates schedule" {
            $updated = Edit-SafeguardPasswordCheckSchedule -Insecure `
                $Context.SuiteData["CheckId"] -Description "Updated check schedule"
            $updated.Description -eq "Updated check schedule"
        }

        # --- Edit-SafeguardPasswordCheckSchedule via pipeline ---
        Test-SgPsAssert "Edit-SafeguardPasswordCheckSchedule via pipeline" {
            $sched = Get-SafeguardPasswordCheckSchedule -Insecure $Context.SuiteData["CheckId"]
            $sched.Description = "Pipeline check edit"
            $edited = $sched | Edit-SafeguardPasswordCheckSchedule -Insecure
            $edited.Description -eq "Pipeline check edit"
        }
        Test-SgPsAssert "Edit-SafeguardPasswordCheckSchedule pipeline edit persisted" {
            $readback = Get-SafeguardPasswordCheckSchedule -Insecure $Context.SuiteData["CheckId"]
            $readback.Description -eq "Pipeline check edit"
        }

        # =========================================
        # Password Change Schedules
        # =========================================

        # --- Get-SafeguardPasswordChangeSchedule (list) ---
        Test-SgPsAssert "Get-SafeguardPasswordChangeSchedule lists schedules" {
            $schedules = Get-SafeguardPasswordChangeSchedule -Insecure
            $null -ne $schedules
        }

        # --- New-SafeguardPasswordChangeSchedule ---
        Test-SgPsAssert "New-SafeguardPasswordChangeSchedule creates a schedule" {
            $sched = New-SafeguardPasswordChangeSchedule -Insecure $Context.SuiteData["ChangeName"]
            $Context.SuiteData["ChangeId"] = $sched.Id

            Register-SgPsTestCleanup -Description "Delete change schedule" -Action {
                param($Ctx)
                try { Remove-SafeguardPasswordChangeSchedule -Insecure $Ctx.SuiteData['ChangeId'] } catch {}
            }
            $sched.Name -eq $Context.SuiteData["ChangeName"]
        }

        # --- Get-SafeguardPasswordChangeSchedule by ID ---
        Test-SgPsAssert "Get-SafeguardPasswordChangeSchedule by ID" {
            $sched = Get-SafeguardPasswordChangeSchedule -Insecure $Context.SuiteData["ChangeId"]
            $sched.Name -eq $Context.SuiteData["ChangeName"]
        }

        # --- Edit-SafeguardPasswordChangeSchedule ---
        Test-SgPsAssert "Edit-SafeguardPasswordChangeSchedule updates schedule" {
            $updated = Edit-SafeguardPasswordChangeSchedule -Insecure `
                $Context.SuiteData["ChangeId"] -Description "Updated change schedule"
            $updated.Description -eq "Updated change schedule"
        }

        # --- Edit-SafeguardPasswordChangeSchedule via pipeline ---
        Test-SgPsAssert "Edit-SafeguardPasswordChangeSchedule via pipeline" {
            $sched = Get-SafeguardPasswordChangeSchedule -Insecure $Context.SuiteData["ChangeId"]
            $sched.Description = "Pipeline change edit"
            $edited = $sched | Edit-SafeguardPasswordChangeSchedule -Insecure
            $edited.Description -eq "Pipeline change edit"
        }
        Test-SgPsAssert "Edit-SafeguardPasswordChangeSchedule pipeline edit persisted" {
            $readback = Get-SafeguardPasswordChangeSchedule -Insecure $Context.SuiteData["ChangeId"]
            $readback.Description -eq "Pipeline change edit"
        }

        # =========================================
        # Account Password Rules
        # =========================================

        # --- Get-SafeguardAccountPasswordRule (list) ---
        Test-SgPsAssert "Get-SafeguardAccountPasswordRule lists rules" {
            $rules = Get-SafeguardAccountPasswordRule -Insecure
            $null -ne $rules
        }

        # --- New-SafeguardAccountPasswordRule ---
        Test-SgPsAssert "New-SafeguardAccountPasswordRule creates a rule" {
            $rule = New-SafeguardAccountPasswordRule -Insecure $Context.SuiteData["RuleName"]
            $Context.SuiteData["RuleId"] = $rule.Id

            Register-SgPsTestCleanup -Description "Delete password rule" -Action {
                param($Ctx)
                try { Remove-SafeguardAccountPasswordRule -Insecure $Ctx.SuiteData['RuleId'] } catch {}
            }
            $rule.Name -eq $Context.SuiteData["RuleName"]
        }

        # --- Get-SafeguardAccountPasswordRule by ID ---
        Test-SgPsAssert "Get-SafeguardAccountPasswordRule by ID" {
            $rule = Get-SafeguardAccountPasswordRule -Insecure $Context.SuiteData["RuleId"]
            $rule.Name -eq $Context.SuiteData["RuleName"]
        }

        # --- Edit-SafeguardAccountPasswordRule ---
        Test-SgPsAssert "Edit-SafeguardAccountPasswordRule updates rule" {
            $updated = Edit-SafeguardAccountPasswordRule -Insecure `
                $Context.SuiteData["RuleId"] -Description "Updated password rule"
            $updated.Description -eq "Updated password rule"
        }

        # --- Edit-SafeguardAccountPasswordRule via pipeline ---
        Test-SgPsAssert "Edit-SafeguardAccountPasswordRule via pipeline" {
            $rule = Get-SafeguardAccountPasswordRule -Insecure $Context.SuiteData["RuleId"]
            $rule.Description = "Pipeline rule edit"
            $edited = $rule | Edit-SafeguardAccountPasswordRule -Insecure
            $edited.Description -eq "Pipeline rule edit"
        }
        Test-SgPsAssert "Edit-SafeguardAccountPasswordRule pipeline edit persisted" {
            $readback = Get-SafeguardAccountPasswordRule -Insecure $Context.SuiteData["RuleId"]
            $readback.Description -eq "Pipeline rule edit"
        }

        # =========================================
        # Cleanup schedules and rules
        # =========================================

        # --- Remove-SafeguardPasswordChangeSchedule ---
        Test-SgPsAssert "Remove-SafeguardPasswordChangeSchedule deletes a schedule" {
            Remove-SafeguardPasswordChangeSchedule -Insecure $Context.SuiteData["ChangeId"]
            $remaining = Get-SafeguardPasswordChangeSchedule -Insecure
            $list = @($remaining)
            -not ($list | Where-Object { $_.Id -eq $Context.SuiteData["ChangeId"] })
        }

        # --- Remove-SafeguardPasswordCheckSchedule ---
        Test-SgPsAssert "Remove-SafeguardPasswordCheckSchedule deletes a schedule" {
            Remove-SafeguardPasswordCheckSchedule -Insecure $Context.SuiteData["CheckId"]
            $remaining = Get-SafeguardPasswordCheckSchedule -Insecure
            $list = @($remaining)
            -not ($list | Where-Object { $_.Id -eq $Context.SuiteData["CheckId"] })
        }

        # --- Remove-SafeguardAccountPasswordRule ---
        Test-SgPsAssert "Remove-SafeguardAccountPasswordRule deletes a rule" {
            Remove-SafeguardAccountPasswordRule -Insecure $Context.SuiteData["RuleId"]
            $remaining = Get-SafeguardAccountPasswordRule -Insecure
            $list = @($remaining)
            -not ($list | Where-Object { $_.Id -eq $Context.SuiteData["RuleId"] })
        }
    }

    Cleanup = {
        param($Context)
    }
}
