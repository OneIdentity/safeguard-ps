@{
    Name        = "AuditLogAccessRequests"
    Description = "Tests access request activity and session audit log drill-down cmdlets"
    Modules     = @("auditlog")
    SetupModules = @("assets", "entitlements", "policies", "requests", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)
        Import-Module (Join-Path $PSScriptRoot "AuditTestHelpers.psm1")
        $name = "$($Context.TestPrefix)_AuditRequest"
        Remove-SgPsStaleTestObject -Collection AccessPolicies -Name $name
        Remove-SgPsStaleTestObject -Collection Roles -Name $name
        Remove-SgPsStaleTestObject -Collection Assets -Name $name
        Remove-SgPsStaleTestObject -Collection Users -Name $name

        $password = "AuditRequest123!xyzABC"
        $securePassword = ConvertTo-SecureString $password -AsPlainText -Force
        $user = New-SafeguardUser -Insecure -Provider -1 -NewUserName $name -Password $securePassword
        $userId = $user.Id
        Register-SgPsTestCleanup -Description "Delete audit requester" -Action ({
            param($Ctx)
            Remove-SafeguardUser -Insecure $userId
        }.GetNewClosure())

        $asset = New-SafeguardAsset -Insecure -DisplayName $name -Platform 521 `
            -NetworkAddress "$($name.Replace('_', '-').ToLowerInvariant()).example.invalid" `
            -ServiceAccountCredentialType None -NoSshHostKeyDiscovery
        $assetId = $asset.Id
        Register-SgPsTestCleanup -Description "Delete audit request asset" -Action ({
            param($Ctx)
            Remove-SafeguardAsset -Insecure $assetId
        }.GetNewClosure())
        $account = New-SafeguardAssetAccount -Insecure -ParentAsset $assetId -NewAccountName $name
        $accountId = $account.Id
        Register-SgPsTestCleanup -Description "Delete audit request account" -Action ({
            param($Ctx)
            Remove-SafeguardAssetAccount -Insecure -AccountToDelete $accountId
        }.GetNewClosure())
        Set-SafeguardAssetAccountPassword -Insecure -AccountToSet $accountId -NewPassword $securePassword | Out-Null

        $entitlement = New-SafeguardEntitlement -Insecure $name -MemberUsers $userId
        $entitlementId = $entitlement.Id
        Register-SgPsTestCleanup -Description "Delete audit request entitlement" -Action ({
            param($Ctx)
            Remove-SafeguardEntitlement -Insecure $entitlementId
        }.GetNewClosure())
        $policy = Add-SafeguardAccessPolicy -Insecure $entitlementId $name Password -ScopeAccounts $accountId `
            -ChangePasswordAfterCheckin $false
        $policyId = $policy.Id
        Register-SgPsTestCleanup -Description "Delete audit request policy" -Action ({
            param($Ctx)
            Remove-SafeguardAccessPolicy -Insecure $policyId
        }.GetNewClosure())

        $token = Connect-SgPsTestUser -Username $name -Password $password
        $connection = @{ Appliance = $Context.Appliance; AccessToken = $token; Insecure = $true }
        Register-SgPsTestCleanup -Description "Disconnect audit requester" -Action ({
            param($Ctx)
            Disconnect-Safeguard @connection
        }.GetNewClosure())

        $request = New-SafeguardAccessRequest @connection -AssetToUse $assetId -AccountToUse $accountId `
            -AccessRequestType Password -NoClipboard -AllFields
        $requestId = [string]$request.Id
        Register-SgPsTestCleanup -Description "Close audit test request" -Action ({
            param($Ctx)
            Close-SafeguardAccessRequest @connection -RequestId $requestId | Out-Null
        }.GetNewClosure())
        $Context.SuiteData["RequestId"] = $requestId
        $Context.SuiteData["FirstActivity"] = Wait-SgPsTestAuditEntry -Description "the test access request" -ReadEntry {
            $activities = Get-SafeguardAuditLogAccessRequestActivity -Insecure -RequestId $requestId
            foreach ($entry in $activities) { if ($entry.Id -or $entry.LogId) { return $entry } }
        }
    }

    Execute = {
        param($Context)

        # =======================================================
        # Get-SafeguardAuditLogAccessRequestActivity -- List mode
        # =======================================================

        Test-SgPsAssert "Activity list returns array (default)" {
            $result = Get-SafeguardAuditLogAccessRequestActivity -Insecure
            # Empty array or populated array are both valid
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "Activity list with StartDate" {
            $result = Get-SafeguardAuditLogAccessRequestActivity -Insecure `
                -StartDate (Get-Date).AddDays(-7)
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "Activity list with StartDate and EndDate" {
            $start = (Get-Date).AddDays(-7)
            $end = (Get-Date).AddDays(-1)
            $result = Get-SafeguardAuditLogAccessRequestActivity -Insecure `
                -StartDate $start -EndDate $end
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "Activity list with QueryFilter" {
            $result = Get-SafeguardAuditLogAccessRequestActivity -Insecure `
                -QueryFilter "EventName eq 'AccessRequestCreated'"
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "Activity list with Fields" {
            $result = Get-SafeguardAuditLogAccessRequestActivity -Insecure `
                -Fields "Id","LogTime","EventName"
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "Activity list with JsonOutput" {
            $json = Get-SafeguardAuditLogAccessRequestActivity -Insecure -JsonOutput
            $null -eq $json -or $json -is [string]
        }

        # --- Activity drill-down ---

        Test-SgPsAssert "Activity drill-down by RequestId" {
            $result = Get-SafeguardAuditLogAccessRequestActivity -Insecure `
                -RequestId $Context.SuiteData["RequestId"]
            $null -ne $result
        }

        Test-SgPsAssert "Activity detail by RequestId and LogId" {
            $entry = $Context.SuiteData["FirstActivity"]
            # The API may use Id or LogId as the detail key
            $logId = if ($null -ne $entry.Id) { [string]$entry.Id } else { [string]$entry.LogId }
            $detail = Get-SafeguardAuditLogAccessRequestActivity -Insecure `
                -RequestId $Context.SuiteData["RequestId"] -LogId $logId
            $null -ne $detail
        }

        # --- Activity error cases ---

        Test-SgPsAssert "Activity throws when UserId used with RequestId" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogAccessRequestActivity -Insecure `
                    -RequestId "fake" -UserId 1
            }
            catch { $threw = $_ -match "only supported on the top-level" }
            $threw
        }

        Test-SgPsAssert "Activity throws when AssetId used with RequestId" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogAccessRequestActivity -Insecure `
                    -RequestId "fake" -AssetId 1
            }
            catch { $threw = $_ -match "only supported on the top-level" }
            $threw
        }

        Test-SgPsAssert "Activity throws when AccountId used with RequestId" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogAccessRequestActivity -Insecure `
                    -RequestId "fake" -AccountId 1
            }
            catch { $threw = $_ -match "only supported on the top-level" }
            $threw
        }

        Test-SgPsAssert "Activity rejects UserId of 0" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogAccessRequestActivity -Insecure -UserId 0
            }
            catch { $threw = $true }
            $threw
        }

        # =======================================================
        # Get-SafeguardAuditLogAccessRequestSession -- List mode
        # =======================================================

        Test-SgPsAssert "Session list returns array (default)" {
            $result = Get-SafeguardAuditLogAccessRequestSession -Insecure
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "Session list with StartDate" {
            $result = Get-SafeguardAuditLogAccessRequestSession -Insecure `
                -StartDate (Get-Date).AddDays(-7)
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "Session list with Fields" {
            $result = Get-SafeguardAuditLogAccessRequestSession -Insecure `
                -Fields "Id","LogTime","EventName"
            $null -eq $result -or $result -is [Array] -or $result -is [PSCustomObject]
        }

        Test-SgPsAssert "Session list with JsonOutput" {
            $json = Get-SafeguardAuditLogAccessRequestSession -Insecure -JsonOutput
            $null -eq $json -or $json -is [string]
        }

        $sessionTests = @("Session drill-down by RequestId", "Session drill-down by RequestId and SessionId")
        if (Test-SgPsRequires -Capability SessionAuditHistory -Context $Context -TestName $sessionTests) {
            $history = $Context.Environment.AuditHistory
            Test-SgPsAssert $sessionTests[0] {
                $result = Get-SafeguardAuditLogAccessRequestSession -Insecure -RequestId $history.SessionRequestId
                @($result | ForEach-Object { $_ } | Where-Object { $_.SessionId -gt 0 }).Count -gt 0
            }
            Test-SgPsAssert $sessionTests[1] {
                $sessionId = [int]$history.SessionId
                $result = Get-SafeguardAuditLogAccessRequestSession -Insecure `
                    -RequestId $history.SessionRequestId -SessionId $sessionId
                @($result | ForEach-Object { $_ } | Where-Object SessionId -eq $sessionId).Count -gt 0
            }
        }

        # --- Session error cases ---

        Test-SgPsAssert "Session throws when SessionId used without RequestId" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogAccessRequestSession -Insecure -SessionId 1
            }
            catch { $threw = $_ -match "requires -RequestId" }
            $threw
        }

        Test-SgPsAssert "Session throws when UserId used with RequestId" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogAccessRequestSession -Insecure `
                    -RequestId "fake" -UserId 1
            }
            catch { $threw = $_ -match "only supported on the top-level" }
            $threw
        }

        Test-SgPsAssert "Session rejects SessionId of 0" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogAccessRequestSession -Insecure `
                    -RequestId "fake" -SessionId 0
            }
            catch { $threw = $true }
            $threw
        }

        Test-SgPsAssert "Session rejects negative SessionId" {
            $threw = $false
            try {
                $null = Get-SafeguardAuditLogAccessRequestSession -Insecure `
                    -RequestId "fake" -SessionId -1
            }
            catch { $threw = $true }
            $threw
        }
    }

    Cleanup = {
        param($Context)
    }
}
