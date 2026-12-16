@{
    Name        = "AuditLogPlatformScripts"
    Description = "Tests platform script change audit log cmdlet"
    Modules     = @("auditlog")
    SetupModules = @("customplatforms")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)
        Import-Module (Join-Path $PSScriptRoot "AuditTestHelpers.psm1")
        $name = "$($Context.TestPrefix)_AuditPlatform"
        Remove-SgPsStaleTestObject -Collection Platforms -Name $name
        $platform = New-SafeguardCustomPlatform -Insecure $name
        $Context.SuiteData["PlatformId"] = $platform.Id
        Register-SgPsTestCleanup -Description "Delete audit custom platform" -Action {
            param($Ctx)
            Remove-SafeguardCustomPlatform -Insecure $Ctx.SuiteData["PlatformId"] -ForceDelete
        }
        $source = Join-Path $PSScriptRoot "..\TestData\GenericLinuxWithSSHKeySupport.json"
        $scriptId = ($name -replace '[^a-zA-Z0-9]', '')
        $scriptFile = Join-Path ([System.IO.Path]::GetTempPath()) "$name.json"
        try {
            (Get-Content -LiteralPath $source -Raw).Replace('ExampleLinuxScript', $scriptId) |
                Set-Content -LiteralPath $scriptFile -NoNewline
            Import-SafeguardCustomPlatformScript -Insecure $platform.Id -ScriptFile $scriptFile | Out-Null
        }
        finally {
            if (Test-Path -LiteralPath $scriptFile) { Remove-Item -LiteralPath $scriptFile -Force }
        }
        $audit = Wait-SgPsTestAuditEntry -Description "the test platform script import" -ReadEntry {
            $result = Get-SafeguardAuditLogPlatformScript -Insecure -PlatformId $platform.Id
            foreach ($entry in $result) { if ($entry.Id) { return $entry } }
        }
        $Context.SuiteData["LogId"] = [string]$audit.Id
    }

    Execute = {
        param($Context)

        # =======================================================
        # Access check
        # =======================================================

        Test-SgPsAssert "Has access to PlatformScripts audit endpoint" {
            $null -ne (Get-SafeguardAuditLogPlatformScript -Insecure -PlatformId $Context.SuiteData["PlatformId"])
        }

        # =======================================================
        # List mode
        # =======================================================

        Test-SgPsAssert "List returns array or empty" {
            $result = Get-SafeguardAuditLogPlatformScript -Insecure
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "List with QueryFilter" {
            $result = Get-SafeguardAuditLogPlatformScript -Insecure `
                -QueryFilter "PlatformDisplayName contains 'Linux'"
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "List with Fields" {
            $result = Get-SafeguardAuditLogPlatformScript -Insecure `
                -Fields "Id","LogTime","PlatformId","PlatformDisplayName"
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "List with JsonOutput" {
            $json = Get-SafeguardAuditLogPlatformScript -Insecure -JsonOutput
            $null -eq $json -or $json -is [string]
        }

        # =======================================================
        # ByPlatform mode
        # =======================================================

        Test-SgPsAssert "ByPlatform returns results for known platform" {
            $pid2 = $Context.SuiteData["PlatformId"]
            $result = Get-SafeguardAuditLogPlatformScript -Insecure -PlatformId $pid2
            $null -ne $result -and
                (($result -is [Array] -and $result.Count -gt 0) -or $result -is [PSCustomObject])
        }

        Test-SgPsAssert "ByPlatform all entries have matching PlatformId" {
            $pid2 = $Context.SuiteData["PlatformId"]
            $result = Get-SafeguardAuditLogPlatformScript -Insecure -PlatformId $pid2
            $entries = if ($result -is [Array]) { $result } else { @($result) }
            $allMatch = $true
            foreach ($e in $entries)
            {
                if ([int]$e.PlatformId -ne $pid2) { $allMatch = $false; break }
            }
            $allMatch
        }

        Test-SgPsAssert "ByPlatform with QueryFilter" {
            $pid2 = $Context.SuiteData["PlatformId"]
            $result = Get-SafeguardAuditLogPlatformScript -Insecure -PlatformId $pid2 `
                -QueryFilter "PlatformDisplayName ne 'nonexistent'"
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        # =======================================================
        # Detail mode
        # =======================================================

        Test-SgPsAssert "Detail returns script content" {
            $pid2 = $Context.SuiteData["PlatformId"]
            $lid = $Context.SuiteData["LogId"]
            $detail = Get-SafeguardAuditLogPlatformScript -Insecure `
                -PlatformId $pid2 -LogId $lid
            # Detail endpoint returns the script content (string or object), not metadata
            $null -ne $detail
        }

        Test-SgPsAssert "Detail returns non-empty content" {
            $pid2 = $Context.SuiteData["PlatformId"]
            $lid = $Context.SuiteData["LogId"]
            $detail = Get-SafeguardAuditLogPlatformScript -Insecure `
                -PlatformId $pid2 -LogId $lid
            if ($detail -is [string]) { $detail.Length -gt 0 }
            else { $null -ne $detail }
        }

        Test-SgPsAssert "Detail with JsonOutput returns string" {
            $pid2 = $Context.SuiteData["PlatformId"]
            $lid = $Context.SuiteData["LogId"]
            $result = Get-SafeguardAuditLogPlatformScript -Insecure `
                -PlatformId $pid2 -LogId $lid -JsonOutput
            $null -eq $result -or $result -is [string]
        }

        # =======================================================
        # Raw mode
        # =======================================================

        Test-SgPsAssert "Raw returns script content" {
            $pid2 = $Context.SuiteData["PlatformId"]
            $lid = $Context.SuiteData["LogId"]
            $rawContent = Get-SafeguardAuditLogPlatformScript -Insecure `
                -PlatformId $pid2 -LogId $lid -Raw
            # Raw should return non-null content (script JSON or text)
            $null -ne $rawContent
        }

        # =======================================================
        # Error cases
        # =======================================================

        Test-SgPsAssert "Rejects PlatformId of 0" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogPlatformScript -Insecure -PlatformId 0
            }
            catch { $threw = $true }
            $threw
        }

        Test-SgPsAssert "Rejects negative PlatformId" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogPlatformScript -Insecure -PlatformId -1
            }
            catch { $threw = $true }
            $threw
        }

        Test-SgPsAssert "Rejects empty LogId" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogPlatformScript -Insecure -PlatformId 1 -LogId ""
            }
            catch { $threw = $true }
            $threw
        }
    }

    Cleanup = {
        param($Context)
    }
}
