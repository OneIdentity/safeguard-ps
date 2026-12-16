@{
    Name        = "AuditLogObjectChanges"
    Description = "Tests object change and discovery drill-down audit log cmdlets"
    Modules     = @("auditlog")
    SetupModules = @("users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)
        Import-Module (Join-Path $PSScriptRoot "AuditTestHelpers.psm1")
        $name = "$($Context.TestPrefix)_AuditObjectChange"
        Remove-SgPsStaleTestObject -Collection Users -Name $name
        $user = New-SafeguardUser -Insecure -Provider -1 -NewUserName $name -NoPassword
        $Context.SuiteData["TestObjectId"] = [string]$user.Id
        Register-SgPsTestCleanup -Description "Delete audit object-change user" -Action {
            param($Ctx)
            Remove-SafeguardUser -Insecure $Ctx.SuiteData["TestObjectId"]
        }
        $change = Wait-SgPsTestAuditEntry -Description "the test user creation" -ReadEntry {
            $changes = Get-SafeguardAuditLogObjectChange -Insecure User -ObjectId $user.Id `
                -QueryFilter "EventName eq 'UserCreated'"
            foreach ($entry in $changes) { if ($entry.Id) { return $entry } }
        }
        $Context.SuiteData["TestLogId"] = [string]$change.Id
    }

    Execute = {
        param($Context)

        # =======================================================
        # Get-SafeguardAuditLogObjectChange -- ByType
        # =======================================================

        Test-SgPsAssert "ObjectChange ByType returns results for User" {
            $result = Get-SafeguardAuditLogObjectChange -Insecure User `
                -StartDate (Get-Date).AddDays(-30)
            $result -is [Array] -and $result.Count -gt 0
        }

        Test-SgPsAssert "ObjectChange ByType with StartDate and EndDate" {
            $start = (Get-Date).AddDays(-7)
            $end = (Get-Date)
            $result = Get-SafeguardAuditLogObjectChange -Insecure User `
                -StartDate $start -EndDate $end
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "ObjectChange ByType with QueryFilter" {
            $result = Get-SafeguardAuditLogObjectChange -Insecure User `
                -StartDate (Get-Date).AddDays(-30) `
                -QueryFilter "EventName eq 'UserCreated'"
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "ObjectChange ByType with Fields" {
            $result = Get-SafeguardAuditLogObjectChange -Insecure User `
                -StartDate (Get-Date).AddDays(-30) `
                -Fields "Id","LogTime","EventName","ObjectName"
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "ObjectChange ByType with JsonOutput" {
            $json = Get-SafeguardAuditLogObjectChange -Insecure User `
                -StartDate (Get-Date).AddDays(-1) -JsonOutput
            $null -eq $json -or $json -is [string]
        }

        Test-SgPsAssert "ObjectChange accepts various object types" {
            # Test with a type that may or may not have data
            $result = Get-SafeguardAuditLogObjectChange -Insecure IdentityProvider `
                -StartDate (Get-Date).AddDays(-30)
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        # =======================================================
        # Get-SafeguardAuditLogObjectChange -- ByObject
        # =======================================================

        Test-SgPsAssert "ObjectChange ByObject returns changes for a specific object" {
            $objId = $Context.SuiteData["TestObjectId"]
            $result = Get-SafeguardAuditLogObjectChange -Insecure User `
                -ObjectId $objId -StartDate (Get-Date).AddDays(-30)
            $result -is [Array] -and $result.Count -gt 0
        }

        Test-SgPsAssert "ObjectChange ByObject all entries have matching ObjectId" {
            $objId = $Context.SuiteData["TestObjectId"]
            $result = Get-SafeguardAuditLogObjectChange -Insecure User `
                -ObjectId $objId -StartDate (Get-Date).AddDays(-30)
            $allMatch = $true
            foreach ($entry in $result)
            {
                if ([string]$entry.ObjectId -ne $objId)
                {
                    $allMatch = $false
                    break
                }
            }
            $allMatch
        }

        # =======================================================
        # Get-SafeguardAuditLogObjectChange -- Detail
        # =======================================================

        Test-SgPsAssert "ObjectChange Detail returns a single entry" {
            $objId = $Context.SuiteData["TestObjectId"]
            $logId = $Context.SuiteData["TestLogId"]
            $detail = Get-SafeguardAuditLogObjectChange -Insecure User `
                -ObjectId $objId -LogId $logId
            $null -ne $detail -and $detail.Id -eq $logId
        }

        Test-SgPsAssert "ObjectChange Detail has expected properties" {
            $objId = $Context.SuiteData["TestObjectId"]
            $logId = $Context.SuiteData["TestLogId"]
            $detail = Get-SafeguardAuditLogObjectChange -Insecure User `
                -ObjectId $objId -LogId $logId
            $null -ne $detail.EventName -and
                $null -ne $detail.LogTime -and
                [string]$detail.ObjectId -eq $objId
        }

        Test-SgPsAssert "ObjectChange Detail with Fields limits output" {
            $objId = $Context.SuiteData["TestObjectId"]
            $logId = $Context.SuiteData["TestLogId"]
            $detail = Get-SafeguardAuditLogObjectChange -Insecure User `
                -ObjectId $objId -LogId $logId -Fields "Id","EventName"
            $null -ne $detail -and $null -ne $detail.Id
        }

        # =======================================================
        # Error cases
        # =======================================================

        Test-SgPsAssert "ObjectChange rejects StartDate later than EndDate" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogObjectChange -Insecure User `
                    -StartDate (Get-Date) -EndDate (Get-Date).AddDays(-7)
            }
            catch { $threw = $_ -match "StartDate must not be later" }
            $threw
        }

        Test-SgPsAssert "ObjectChange rejects empty ObjectType" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogObjectChange -Insecure ""
            }
            catch { $threw = $true }
            $threw
        }

        Test-SgPsAssert "ObjectChange handles nonexistent ObjectType gracefully" {
            # API should return empty or 400 for nonsense types
            $threw = $false
            try {
                $result = Get-SafeguardAuditLogObjectChange -Insecure "FakeTypeXyz123" `
                    -StartDate (Get-Date).AddDays(-1)
                # If no error, result should be empty
                $null -eq $result -or ($result -is [Array] -and $result.Count -eq 0)
            }
            catch {
                # API rejected the type -- also acceptable
                $threw = $true
            }
            $threw -or ($null -eq $result -or ($result -is [Array] -and $result.Count -eq 0))
        }

        # =======================================================
        # Get-SafeguardAuditLogDiscoveredItem
        # =======================================================

        $discoveryTest = "DiscoveredItem with valid DiscoveryType and LogId"
        if (Test-SgPsRequires -Capability DiscoveryAuditHistory -Context $Context -TestName $discoveryTest) {
            Test-SgPsAssert $discoveryTest {
                $result = Get-SafeguardAuditLogDiscoveredItem -Insecure Accounts `
                    -DiscoveryLogId $Context.Environment.AuditHistory.DiscoveryLogId
                $null -ne $result -and @($result | ForEach-Object { $_ }).Count -gt 0
            }
        }

        Test-SgPsAssert "DiscoveredItem rejects invalid DiscoveryType" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogDiscoveredItem -Insecure "SshKeys" `
                    -DiscoveryLogId "fake"
            }
            catch { $threw = $true }
            $threw
        }

        Test-SgPsAssert "DiscoveredItem rejects empty DiscoveryLogId" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogDiscoveredItem -Insecure Accounts `
                    -DiscoveryLogId ""
            }
            catch { $threw = $true }
            $threw
        }

        Test-SgPsAssert "DiscoveredItem handles nonexistent LogId" {
            # API should return 404 or empty for a fake ID
            $threw = $false
            try {
                $result = Get-SafeguardAuditLogDiscoveredItem -Insecure Accounts `
                    -DiscoveryLogId "00000000-0000-0000-0000-000000000000"
                $null -eq $result -or ($result -is [Array] -and $result.Count -eq 0)
            }
            catch {
                $threw = $true
            }
            $threw -or ($null -eq $result -or ($result -is [Array] -and $result.Count -eq 0))
        }
    }

    Cleanup = {
        param($Context)
    }
}
