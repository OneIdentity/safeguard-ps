@{
    Name        = "SSH Key Schedules"
    Description = "Tests SSH key check schedule, change schedule, and discovery schedule CRUD"
    Modules     = @("sshkeyschedules")
    SetupModules = @("sshkeyprofiles")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $checkName = "${prefix}_SshChkSched"
        $changeName = "${prefix}_SshChgSched"
        $discoveryName = "${prefix}_SshDiscSched"

        # Pre-cleanup (stale profiles block deleting the schedules they reference)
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

        $Context.SuiteData["CheckName"] = $checkName
        $Context.SuiteData["ChangeName"] = $changeName
        $Context.SuiteData["DiscoveryName"] = $discoveryName
    }

    Execute = {
        param($Context)

        # =========================================
        # SSH Key Check Schedules
        # =========================================

        # --- Get-SafeguardSshKeyCheckSchedule (list) ---
        Test-SgPsAssert "Get-SafeguardSshKeyCheckSchedule lists schedules" {
            $schedules = Get-SafeguardSshKeyCheckSchedule -Insecure
            $null -ne $schedules
        }

        # --- New-SafeguardSshKeyCheckSchedule ---
        Test-SgPsAssert "New-SafeguardSshKeyCheckSchedule creates a schedule" {
            $sched = New-SafeguardSshKeyCheckSchedule -Insecure $Context.SuiteData["CheckName"]
            $Context.SuiteData["CheckId"] = $sched.Id

            Register-SgPsTestCleanup -Description "Delete SSH key check schedule" -Action {
                param($Ctx)
                try { Remove-SafeguardSshKeyCheckSchedule -Insecure $Ctx.SuiteData['CheckId'] } catch {}
            }
            $sched.Name -eq $Context.SuiteData["CheckName"]
        }

        # --- Get-SafeguardSshKeyCheckSchedule by ID ---
        Test-SgPsAssert "Get-SafeguardSshKeyCheckSchedule by ID" {
            $sched = Get-SafeguardSshKeyCheckSchedule -Insecure $Context.SuiteData["CheckId"]
            $sched.Name -eq $Context.SuiteData["CheckName"]
        }

        # --- Edit-SafeguardSshKeyCheckSchedule ---
        Test-SgPsAssert "Edit-SafeguardSshKeyCheckSchedule updates schedule" {
            $updated = Edit-SafeguardSshKeyCheckSchedule -Insecure `
                $Context.SuiteData["CheckId"] -Description "Updated check schedule"
            $updated.Description -eq "Updated check schedule"
        }

        # --- Edit-SafeguardSshKeyCheckSchedule via pipeline ---
        Test-SgPsAssert "Edit-SafeguardSshKeyCheckSchedule via pipeline" {
            $sched = Get-SafeguardSshKeyCheckSchedule -Insecure $Context.SuiteData["CheckId"]
            $sched.Description = "Pipeline check edit"
            $edited = $sched | Edit-SafeguardSshKeyCheckSchedule -Insecure
            $edited.Description -eq "Pipeline check edit"
        }
        Test-SgPsAssert "Edit-SafeguardSshKeyCheckSchedule pipeline edit persisted" {
            $readback = Get-SafeguardSshKeyCheckSchedule -Insecure $Context.SuiteData["CheckId"]
            $readback.Description -eq "Pipeline check edit"
        }

        # =========================================
        # SSH Key Change Schedules
        # =========================================

        # --- Get-SafeguardSshKeyChangeSchedule (list) ---
        Test-SgPsAssert "Get-SafeguardSshKeyChangeSchedule lists schedules" {
            $schedules = Get-SafeguardSshKeyChangeSchedule -Insecure
            $null -ne $schedules
        }

        # --- New-SafeguardSshKeyChangeSchedule ---
        Test-SgPsAssert "New-SafeguardSshKeyChangeSchedule creates a schedule" {
            $sched = New-SafeguardSshKeyChangeSchedule -Insecure $Context.SuiteData["ChangeName"]
            $Context.SuiteData["ChangeId"] = $sched.Id

            Register-SgPsTestCleanup -Description "Delete SSH key change schedule" -Action {
                param($Ctx)
                try { Remove-SafeguardSshKeyChangeSchedule -Insecure $Ctx.SuiteData['ChangeId'] } catch {}
            }
            $sched.Name -eq $Context.SuiteData["ChangeName"]
        }

        # --- Get-SafeguardSshKeyChangeSchedule by ID ---
        Test-SgPsAssert "Get-SafeguardSshKeyChangeSchedule by ID" {
            $sched = Get-SafeguardSshKeyChangeSchedule -Insecure $Context.SuiteData["ChangeId"]
            $sched.Name -eq $Context.SuiteData["ChangeName"]
        }

        # --- Edit-SafeguardSshKeyChangeSchedule ---
        Test-SgPsAssert "Edit-SafeguardSshKeyChangeSchedule updates schedule" {
            $updated = Edit-SafeguardSshKeyChangeSchedule -Insecure `
                $Context.SuiteData["ChangeId"] -Description "Updated change schedule"
            $updated.Description -eq "Updated change schedule"
        }

        # --- Edit-SafeguardSshKeyChangeSchedule via pipeline ---
        Test-SgPsAssert "Edit-SafeguardSshKeyChangeSchedule via pipeline" {
            $sched = Get-SafeguardSshKeyChangeSchedule -Insecure $Context.SuiteData["ChangeId"]
            $sched.Description = "Pipeline change edit"
            $edited = $sched | Edit-SafeguardSshKeyChangeSchedule -Insecure
            $edited.Description -eq "Pipeline change edit"
        }
        Test-SgPsAssert "Edit-SafeguardSshKeyChangeSchedule pipeline edit persisted" {
            $readback = Get-SafeguardSshKeyChangeSchedule -Insecure $Context.SuiteData["ChangeId"]
            $readback.Description -eq "Pipeline change edit"
        }

        # =========================================
        # SSH Key Discovery Schedules
        # =========================================

        # --- Get-SafeguardSshKeyDiscoverySchedule (list) ---
        Test-SgPsAssert "Get-SafeguardSshKeyDiscoverySchedule lists schedules" {
            $schedules = Get-SafeguardSshKeyDiscoverySchedule -Insecure
            $null -ne $schedules
        }

        # --- New-SafeguardSshKeyDiscoverySchedule ---
        Test-SgPsAssert "New-SafeguardSshKeyDiscoverySchedule creates a schedule" {
            $sched = New-SafeguardSshKeyDiscoverySchedule -Insecure $Context.SuiteData["DiscoveryName"]
            $Context.SuiteData["DiscoveryId"] = $sched.Id

            Register-SgPsTestCleanup -Description "Delete SSH key discovery schedule" -Action {
                param($Ctx)
                try { Remove-SafeguardSshKeyDiscoverySchedule -Insecure $Ctx.SuiteData['DiscoveryId'] } catch {}
            }
            $sched.Name -eq $Context.SuiteData["DiscoveryName"]
        }

        # --- Get-SafeguardSshKeyDiscoverySchedule by ID ---
        Test-SgPsAssert "Get-SafeguardSshKeyDiscoverySchedule by ID" {
            $sched = Get-SafeguardSshKeyDiscoverySchedule -Insecure $Context.SuiteData["DiscoveryId"]
            $sched.Name -eq $Context.SuiteData["DiscoveryName"]
        }

        # --- Edit-SafeguardSshKeyDiscoverySchedule ---
        Test-SgPsAssert "Edit-SafeguardSshKeyDiscoverySchedule updates schedule" {
            $updated = Edit-SafeguardSshKeyDiscoverySchedule -Insecure `
                $Context.SuiteData["DiscoveryId"] -Description "Updated discovery schedule"
            $updated.Description -eq "Updated discovery schedule"
        }

        # --- Edit-SafeguardSshKeyDiscoverySchedule via pipeline ---
        Test-SgPsAssert "Edit-SafeguardSshKeyDiscoverySchedule via pipeline" {
            $sched = Get-SafeguardSshKeyDiscoverySchedule -Insecure $Context.SuiteData["DiscoveryId"]
            $sched.Description = "Pipeline discovery edit"
            $edited = $sched | Edit-SafeguardSshKeyDiscoverySchedule -Insecure
            $edited.Description -eq "Pipeline discovery edit"
        }
        Test-SgPsAssert "Edit-SafeguardSshKeyDiscoverySchedule pipeline edit persisted" {
            $readback = Get-SafeguardSshKeyDiscoverySchedule -Insecure $Context.SuiteData["DiscoveryId"]
            $readback.Description -eq "Pipeline discovery edit"
        }

        # =========================================
        # Cleanup schedules
        # =========================================

        # --- Remove-SafeguardSshKeyDiscoverySchedule ---
        Test-SgPsAssert "Remove-SafeguardSshKeyDiscoverySchedule deletes a schedule" {
            Remove-SafeguardSshKeyDiscoverySchedule -Insecure $Context.SuiteData["DiscoveryId"]
            $remaining = Get-SafeguardSshKeyDiscoverySchedule -Insecure
            $list = @($remaining)
            -not ($list | Where-Object { $_.Id -eq $Context.SuiteData["DiscoveryId"] })
        }

        # --- Remove-SafeguardSshKeyChangeSchedule ---
        Test-SgPsAssert "Remove-SafeguardSshKeyChangeSchedule deletes a schedule" {
            Remove-SafeguardSshKeyChangeSchedule -Insecure $Context.SuiteData["ChangeId"]
            $remaining = Get-SafeguardSshKeyChangeSchedule -Insecure
            $list = @($remaining)
            -not ($list | Where-Object { $_.Id -eq $Context.SuiteData["ChangeId"] })
        }

        # --- Remove-SafeguardSshKeyCheckSchedule ---
        Test-SgPsAssert "Remove-SafeguardSshKeyCheckSchedule deletes a schedule" {
            Remove-SafeguardSshKeyCheckSchedule -Insecure $Context.SuiteData["CheckId"]
            $remaining = Get-SafeguardSshKeyCheckSchedule -Insecure
            $list = @($remaining)
            -not ($list | Where-Object { $_.Id -eq $Context.SuiteData["CheckId"] })
        }
    }

    Cleanup = {
        param($Context)
    }
}
