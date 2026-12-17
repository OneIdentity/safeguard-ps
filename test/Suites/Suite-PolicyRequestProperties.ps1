@{
    Name        = "Access Policy Request Properties"
    Description = "Tests access policy access request properties and session account resolution"
    Modules     = @("policies")
    SetupModules = @("assets", "directories", "entitlements", "groups", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        Import-Module (Join-Path (Join-Path $Context.TestRoot "Suites") "PolicyTestHelpers.psm1")
        New-SgPsPolicyBaseFixture -Context $Context -IncludeScopeFixture
    }

    Execute = {
        param($Context)

        Import-Module (Join-Path (Join-Path $Context.TestRoot "Suites") "PolicyTestHelpers.psm1")

        $scopeAsset = $Context.SuiteData["ScopeAsset"]

        $requestPolicyName = "$($Context.TestPrefix)_RequestProperties"
        $sessionDirectoryName = "$($Context.TestPrefix)_SessionDirectory"
        $sessionDomainName = "$($Context.TestPrefix.ToLowerInvariant())-session.example.invalid"
        $uniqueAccountName = "$($Context.TestPrefix)_SessionAccount"
        $idAccountName = "$($Context.TestPrefix)_SessionAccountById"
        $sharedAccountName = $Context.SuiteData["TestAccount"]
        Remove-SgPsStaleTestObject -Collection "AccessPolicies" -Name $requestPolicyName
        Remove-SgPsStaleTestObject -Collection "Assets" -Name $sessionDirectoryName

        $Context.SuiteData["SessionAccounts"] = @{}
        Test-SgPsAssert "Create directory accounts for the session policy fixture" {
            # The generic Other Directory platform does not need an external directory connection.
            $directory = Invoke-SafeguardMethod -Insecure Core POST Assets -Body @{
                Name = $sessionDirectoryName; NetworkAddress = $sessionDomainName; AssetPartitionId = -1; PlatformId = 553
                DirectoryAssetProperties = @{ DomainName = $sessionDomainName; Domains = @(@{ DomainName = $sessionDomainName }) }
                ConnectionProperties = @{ ServiceAccountCredentialType = "None" }
            }
            $Context.SuiteData["SessionDirectoryId"] = $directory.Id
            Register-SgPsTestCleanup -Description "Delete session directory" -Action {
                param($Ctx)
                Remove-SafeguardAsset -Insecure $Ctx.SuiteData["SessionDirectoryId"]
            }
            foreach ($accountName in @($uniqueAccountName, $idAccountName, $sharedAccountName)) {
                $account = New-SafeguardDirectoryAccount -Insecure $directory.Id $accountName
                $Context.SuiteData["SessionAccounts"][$accountName] = $account
                $accountId = $account.Id
                Register-SgPsTestCleanup -Description "Delete session account $accountName" -Action ({
                    param($Ctx)
                    Remove-SafeguardAssetAccount -Insecure -AccountToDelete $accountId
                }.GetNewClosure())
            }
            $Context.SuiteData["SessionAccounts"].Count -eq 3
        }
        $sessionAccounts = $Context.SuiteData["SessionAccounts"]
        if ($sessionAccounts.Count -ne 3) { return }
        $uniqueAccount = $sessionAccounts[$uniqueAccountName]
        $qualifiedSessionAccount = "$sessionDirectoryName\$sharedAccountName"

        Test-SgPsAssert "Add-SafeguardAccessPolicy still accepts individual access request settings" {
            $policy = Add-SafeguardAccessPolicy -Insecure -Entitlement $Context.SuiteData["EntitlementId"] `
                -Name $requestPolicyName -Description "Session policy settings to preserve" -AccessRequestType RDP `
                -ScopeAssets $Context.SuiteData["AssetId"], $scopeAsset.Id -ApproverUsers $Context.SuiteData["UserId"] `
                -SessionAccessAccountType UserSupplied `
                -AllowSimultaneousAccess $true -MaximumSimultaneousReleases 7 -IncludePasswordRelease $true -ChangePasswordAfterCheckin $true
            $Context.SuiteData["RequestPropertiesPolicyId"] = $policy.Id
            Register-SgPsTestCleanup -Description "Delete access request properties test policy" -Action {
                param($Ctx)
                Remove-SafeguardAccessPolicy -Insecure $Ctx.SuiteData["RequestPropertiesPolicyId"]
            }
            $readback = Get-SafeguardAccessPolicyAccessRequestProperty -Insecure $policy.Id
            $readback.AccessRequestType -eq "RemoteDesktop" -and $readback.SessionAccessAccountType -eq "UserSupplied" -and
                $readback.AllowSimultaneousAccess -eq $true -and $readback.MaximumSimultaneousReleases -eq 7
        }

        $requestPolicyId = $Context.SuiteData["RequestPropertiesPolicyId"]
        if (-not $requestPolicyId) { return }

        Test-SgPsAssert "Edit-SafeguardAccessPolicy still sets individual request properties without replacing the others" {
            $updated = Edit-SafeguardAccessPolicy -Insecure $requestPolicyId -ChangePasswordAfterCheckin $false
            $readback = Get-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId
            $updated.AccessRequestProperties.ChangePasswordAfterCheckin -eq $false -and
                $readback.ChangePasswordAfterCheckin -eq $false -and $readback.SessionAccessAccountType -eq "UserSupplied" -and
                $readback.MaximumSimultaneousReleases -eq 7
        }

        function Get-NonRequestPolicyConfiguration([int]$PolicyId) {
            $config = Get-SgPsPolicyConfiguration $PolicyId | ConvertFrom-Json -AsHashtable
            $config.Remove("AccessRequestProperties")
            $config | ConvertTo-Json -Depth 100 -Compress
        }

        Test-SgPsAssert "Access request fixture has non-default scope, approver, and session settings to preserve" {
            $policy = Get-SafeguardAccessPolicy -Insecure $requestPolicyId
            $policy | Add-Member -NotePropertyName SessionProperties -NotePropertyValue @{ RdpShowWallpaper = $true } -Force
            $policy.AccessRequestProperties.SessionAccessAccountType = "PolicySpecific"
            $policy.AccessRequestProperties | Add-Member -NotePropertyName SessionAccessAccounts `
                -NotePropertyValue @(Get-SafeguardPolicyAccount -Insecure -AccountToGet $uniqueAccount.Id) -Force
            $policy.AccessRequestProperties.ChangePasswordAfterCheckin = $true
            Edit-SafeguardAccessPolicy -Insecure -AccessPolicyObject $policy | Out-Null

            $readback = Get-SafeguardAccessPolicy -Insecure $requestPolicyId
            if ($readback.ScopeItems.Count -ne 2 -or $readback.ApproverProperties.RequireApproval -ne $true -or
                $readback.ApproverSets[0].Approvers[0].Id -ne $Context.SuiteData["UserId"] -or
                $readback.SessionProperties.RdpShowWallpaper -ne $true -or
                $readback.AccessRequestProperties.SessionAccessAccounts[0].Id -ne $uniqueAccount.Id) {
                throw "Unexpected fixture: scope count $($readback.ScopeItems.Count), require approval '$($readback.ApproverProperties.RequireApproval)', approver '$($readback.ApproverSets.Approvers.Id)', wallpaper '$($readback.SessionProperties.RdpShowWallpaper)', accounts '$($readback.AccessRequestProperties.SessionAccessAccounts.Id)'"
            }
            $true
        }
        $nonRequestBefore = Get-NonRequestPolicyConfiguration $requestPolicyId
        $requestIdentityBefore = Get-SgPsPolicyIdentity $requestPolicyId

        $properties = Get-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId
        $properties | Add-Member -NotePropertyName ChangePasswordAfterCheckin -NotePropertyValue $false -Force
        $properties | Add-Member -NotePropertyName TerminateExpiredSessions -NotePropertyValue $true -Force
        if ($properties.PSObject.Properties["EnableGroupElevationSelection"]) {
            $properties.EnableGroupElevationSelection = $true
        }

        Test-SgPsAssert "Set-SafeguardAccessPolicyAccessRequestProperty returns the updated policy and preserves accounts from the supplied object" {
            $updated = Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyName -AccessRequestProperties $properties
            $updated.Id -eq $requestPolicyId -and $updated.AccessRequestProperties.TerminateExpiredSessions -eq $true -and
                $updated.AccessRequestProperties.SessionAccessAccounts.Count -eq 1 -and
                $updated.AccessRequestProperties.SessionAccessAccounts[0].Id -eq $uniqueAccount.Id
        }
        Test-SgPsAssert "The complete getter object persists, including explicit false and appliance-supported fields" {
            $readback = Get-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId
            foreach ($field in $properties.PSObject.Properties) {
                $expected = ConvertTo-Json -InputObject $field.Value -Depth 100 -Compress
                $actual = ConvertTo-Json -InputObject $readback.($field.Name) -Depth 100 -Compress
                if ($actual -cne $expected) { throw "$($field.Name) expected $expected; got $actual" }
            }
            $true
        }

        $replacement = @{
            AccessRequestType = "RemoteDesktop"; SessionAccessAccountType = "UserSupplied"; SessionAccessAccounts = @()
            AllowSimultaneousAccess = $true; ChangePasswordAfterCheckin = $false
        }
        Test-SgPsAssert "Access request replacement resets omitted settings instead of merging them" {
            Set-SafeguardAccessPolicyAccessRequestProperty -Appliance $Context.Appliance -AccessToken $SafeguardSession["AccessToken"] `
                -Insecure $requestPolicyId -AccessRequestProperties $replacement | Out-Null
            $readback = Get-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId
            $readback.MaximumSimultaneousReleases -eq 1 -and $readback.TerminateExpiredSessions -eq $false -and
                $readback.ChangePasswordAfterCheckin -eq $false -and $readback.SessionAccessAccountType -eq "UserSupplied" -and
                $readback.SessionAccessAccounts.Count -eq 0
        }

        $replacement.SessionAccessAccounts = @(@{ Id = [int]::MaxValue })
        $expectedAccountIds = $sessionAccounts.Values.Id | Sort-Object
        Test-SgPsAssert "Convenience accounts resolve IDs, unique names, and qualified names and take precedence over the supplied object" {
            $updated = Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId -AccessRequestProperties $replacement `
                -SessionAccessAccounts $sessionAccounts[$idAccountName].Id, $uniqueAccountName, $qualifiedSessionAccount.ToUpperInvariant()
            $updated.AccessRequestProperties.SessionAccessAccountType -eq "PolicySpecific" -and
                (($updated.AccessRequestProperties.SessionAccessAccounts.Id | Sort-Object) -join ",") -eq ($expectedAccountIds -join ",") -and
                $replacement.SessionAccessAccountType -eq "UserSupplied" -and $replacement.SessionAccessAccounts[0].Id -eq [int]::MaxValue
        }
        Test-SgPsAssert "Resolved session account IDs and PolicySpecific type persist" {
            $readback = Get-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId
            $readback.SessionAccessAccountType -eq "PolicySpecific" -and
                (($readback.SessionAccessAccounts.Id | Sort-Object) -join ",") -eq ($expectedAccountIds -join ",")
        }

        $beforeErrors = Get-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId
        foreach ($invalid in @(
                @{ Name = "null"; Value = $null; Message = "argument is null" }
                @{ Name = "JSON text"; Value = '{"AccessRequestType":"Ssh"}'; Message = "API-shaped object or dictionary" }
                @{ Name = "an array"; Value = @(@{ AccessRequestType = "Ssh" }); Message = "API-shaped object or dictionary" }
                @{ Name = "a missing AccessRequestType"; Value = @{}; Message = "non-empty AccessRequestType string" }
            )) {
            Test-SgPsAssertThrows "Access request replacement rejects $($invalid.Name)" {
                Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId -AccessRequestProperties $invalid.Value
            } -ExpectedMessage $invalid.Message
        }
        Test-SgPsAssertThrows "Access request replacement rejects ambiguous session account names" {
            Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId -AccessRequestProperties $beforeErrors `
                -SessionAccessAccounts $sharedAccountName
        } -ExpectedMessage "policy accounts named '$sharedAccountName'"
        Test-SgPsAssertThrows "Access request replacement rejects an unknown session account" {
            Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId -AccessRequestProperties $beforeErrors `
                -SessionAccessAccounts "$($Context.TestPrefix)_MissingAccount"
        } -ExpectedMessage "Unable to find policy account named '$($Context.TestPrefix)_MissingAccount'"
        Test-SgPsAssertThrows "Access request replacement rejects an unknown session account ID" {
            Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId -AccessRequestProperties $beforeErrors `
                -SessionAccessAccounts ([int]::MaxValue)
        } -ExpectedMessage "404: Not Found"
        Test-SgPsAssertThrows "Access request replacement does not treat a null session account list as clearing" {
            Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId -AccessRequestProperties $beforeErrors `
                -SessionAccessAccounts $null
        } -ExpectedMessage "argument is null"
        Test-SgPsAssertThrows "Access request replacement rejects an unknown policy" {
            Set-SafeguardAccessPolicyAccessRequestProperty -Insecure "$($requestPolicyName)_Missing" -AccessRequestProperties $beforeErrors
        } -ExpectedMessage "Unable to find access policy named '$($requestPolicyName)_Missing'"
        Test-SgPsAssertThrows "Access request replacement surfaces appliance validation errors" {
            Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId -AccessRequestProperties $beforeErrors `
                -SessionAccessAccounts $Context.SuiteData["AccountId"]
        } -ExpectedMessage "Only policy accounts with an account type of 'Directory'"
        Test-SgPsAssert "Rejected replacements leave access request properties unchanged" {
            $readback = Get-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId
            ($readback | ConvertTo-Json -Depth 100 -Compress) -ceq ($beforeErrors | ConvertTo-Json -Depth 100 -Compress)
        }

        Test-SgPsAssert "Replacing the account type and list clears the accounts and preserves unrelated policy settings" {
            $replacement.SessionAccessAccounts = @()
            Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId -AccessRequestProperties $replacement | Out-Null
            $readback = Get-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId
            $readback.SessionAccessAccountType -eq "UserSupplied" -and $readback.SessionAccessAccounts.Count -eq 0 -and
                $beforeErrors.SessionAccessAccounts.Count -eq 3 -and
                (Get-NonRequestPolicyConfiguration $requestPolicyId) -ceq $nonRequestBefore -and
                (Get-SgPsPolicyIdentity $requestPolicyId) -ceq $requestIdentityBefore
        }

        Test-SgPsAssert "Create a PolicyAdmin-only identity for session account resolution" {
            $userName = "$($Context.TestPrefix)_PolicyOnly"
            Remove-SgPsStaleTestObject -Collection "Users" -Name $userName
            $password = "PolicyOnly123!xyzABC"
            $user = New-SafeguardUser -Insecure -Provider -1 -NewUserName $userName -AdminRoles PolicyAdmin `
                -Password (ConvertTo-SecureString $password -AsPlainText -Force)
            $Context.SuiteData["PolicyOnlyUserId"] = $user.Id
            Register-SgPsTestCleanup -Description "Delete PolicyAdmin-only user" -Action {
                param($Ctx)
                Remove-SafeguardUser -Insecure $Ctx.SuiteData["PolicyOnlyUserId"]
            }
            $token = Connect-SgPsTestUser -Username $userName -Password $password
            $Context.SuiteData["PolicyOnlyToken"] = $token
            Register-SgPsTestCleanup -Description "Disconnect PolicyAdmin-only user" -Action {
                param($Ctx)
                Disconnect-Safeguard -Appliance $Ctx.Appliance -AccessToken $Ctx.SuiteData["PolicyOnlyToken"] -Insecure
            }
            $me = Get-SafeguardLoggedInUser -Appliance $Context.Appliance -AccessToken $token -Insecure
            $me.Id -eq $user.Id -and @($me.AdminRoles).Count -eq 1 -and $me.AdminRoles -contains "PolicyAdmin"
        }
        if (-not $Context.SuiteData["PolicyOnlyToken"]) { return }
        $policyConnection = @{ Appliance = $Context.Appliance; AccessToken = $Context.SuiteData["PolicyOnlyToken"]; Insecure = $true }

        Test-SgPsAssertThrows "PolicyAdmin-only user cannot retrieve asset accounts" {
            Get-SafeguardAssetAccount @policyConnection -AccountToGet $uniqueAccount.Id
        } -ExpectedMessage "403: Forbidden"
        Test-SgPsAssertThrows "PolicyAdmin-only user cannot retrieve assets" {
            Get-SafeguardAsset @policyConnection -AssetToGet $Context.SuiteData["SessionDirectoryId"]
        } -ExpectedMessage "403: Forbidden"
        Test-SgPsAssert "PolicyAdmin-only user resolves session accounts by ID, name, and directory-qualified name" {
            $updated = Set-SafeguardAccessPolicyAccessRequestProperty @policyConnection $requestPolicyName `
                -AccessRequestProperties $replacement `
                -SessionAccessAccounts $sessionAccounts[$idAccountName].Id, $uniqueAccountName, $qualifiedSessionAccount
            $readback = Get-SafeguardAccessPolicyAccessRequestProperty @policyConnection $requestPolicyId
            $updated.AccessRequestProperties.SessionAccessAccountType -eq "PolicySpecific" -and
                $readback.SessionAccessAccountType -eq "PolicySpecific" -and
                (($readback.SessionAccessAccounts.Id | Sort-Object) -join ",") -eq ($expectedAccountIds -join ",") -and
                (Get-NonRequestPolicyConfiguration $requestPolicyId) -ceq $nonRequestBefore
        }
    }

    Cleanup = {
        param($Context)
    }
}
