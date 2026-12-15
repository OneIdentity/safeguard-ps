@{
    Name        = "Access Policies"
    Description = "Tests access policy CRUD, scope listing, and policy asset and account lookup"
    Modules     = @("policies")
    SetupModules = @("assets", "entitlements", "groups", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        Import-Module (Join-Path (Join-Path $Context.TestRoot "Suites") "PolicyTestHelpers.psm1")
        New-SgPsPolicyBaseFixture -Context $Context
        $Context.SuiteData["TestPolicy"] = "$($Context.TestPrefix)_Policy1"
        $Context.SuiteData["TestPolicy2"] = "$($Context.TestPrefix)_Policy2"
    }

    Execute = {
        param($Context)

        $testPolicy = $Context.SuiteData["TestPolicy"]
        $testPolicy2 = $Context.SuiteData["TestPolicy2"]

        # --- Get-SafeguardAccessPolicy (list) ---
        Test-SgPsAssert "Get-SafeguardAccessPolicy lists policies" {
            $policies = Get-SafeguardAccessPolicy -Insecure
            $null -ne $policies
        }

        # --- Add-SafeguardAccessPolicy ---
        Test-SgPsAssert "Add-SafeguardAccessPolicy creates a policy" {
            $acctRef = "$($Context.SuiteData['TestAsset'])\$($Context.SuiteData['TestAccount'])"
            $policy = Add-SafeguardAccessPolicy -Insecure `
                -Entitlement $Context.SuiteData["TestEntitlement"] `
                -Name $testPolicy `
                -AccessRequestType "Password" `
                -ScopeAccounts $acctRef
            $Context.SuiteData["PolicyId"] = $policy.Id

            Register-SgPsTestCleanup -Description "Delete policy $testPolicy" -Action {
                param($Ctx)
                try { Remove-SafeguardAccessPolicy -Insecure $Ctx.SuiteData['PolicyId'] } catch {}
            }
            $policy.Name -eq $testPolicy
        }

        # --- Get-SafeguardAccessPolicy by ID ---
        Test-SgPsAssert "Get-SafeguardAccessPolicy by ID" {
            $policy = Get-SafeguardAccessPolicy -Insecure -PolicyToGet $Context.SuiteData["PolicyId"]
            $policy.Name -eq $testPolicy
        }

        Test-SgPsAssert "Add-SafeguardAccessPolicy still persists its qualified account scope" {
            $policy = Get-SafeguardAccessPolicy -Insecure -PolicyToGet $Context.SuiteData["PolicyId"]
            $policy.ScopeItems.Count -eq 1 -and $policy.ScopeItems[0].Id -eq $Context.SuiteData["AccountId"] -and
                $policy.ScopeItems[0].ScopeItemType -eq "Account"
        }

        # --- Get-SafeguardAccessPolicy by entitlement ---
        Test-SgPsAssert "Get-SafeguardAccessPolicy by entitlement" {
            $policies = Get-SafeguardAccessPolicy -Insecure -EntitlementToGet $Context.SuiteData["EntitlementId"]
            $list = @($policies)
            $list.Count -ge 1 -and ($list | Where-Object { $_.Id -eq $Context.SuiteData["PolicyId"] })
        }

        # --- Get-SafeguardAccessPolicy with Fields ---
        Test-SgPsAssert "Get-SafeguardAccessPolicy with Fields" {
            $policy = Get-SafeguardAccessPolicy -Insecure -PolicyToGet $Context.SuiteData["PolicyId"] -Fields "Id","Name","AccessRequestProperties"
            $null -ne $policy.Id -and $null -ne $policy.Name
        }

        # --- Edit-SafeguardAccessPolicy (description) ---
        Test-SgPsAssert "Edit-SafeguardAccessPolicy updates description" {
            $updated = Edit-SafeguardAccessPolicy -Insecure -PolicyToEdit $Context.SuiteData["PolicyId"] -Description "Updated policy"
            $updated.Description -eq "Updated policy"
        }

        # --- Edit-SafeguardAccessPolicy with NoApproval ---
        Test-SgPsAssert "Edit-SafeguardAccessPolicy sets NoApproval" {
            $updated = Edit-SafeguardAccessPolicy -Insecure -PolicyToEdit $Context.SuiteData["PolicyId"] -NoApproval
            $updated.ApproverProperties.RequireApproval -eq $false
        }

        # --- Edit-SafeguardAccessPolicy with object ---
        Test-SgPsAssert "Edit-SafeguardAccessPolicy with object" {
            $policy = Get-SafeguardAccessPolicy -Insecure -PolicyToGet $Context.SuiteData["PolicyId"]
            $policy | Add-Member -NotePropertyName Description -NotePropertyValue "Modified via object" -Force
            $updated = Edit-SafeguardAccessPolicy -Insecure -AccessPolicyObject $policy
            $updated.Description -eq "Modified via object"
        }
        Test-SgPsAssert "Edit-SafeguardAccessPolicy changes persisted" {
            $readback = Get-SafeguardAccessPolicy -Insecure -PolicyToGet $Context.SuiteData["PolicyId"]
            $readback.Description -eq "Modified via object" -and $readback.ApproverProperties.RequireApproval -eq $false
        }

        # --- Get-SafeguardAccessPolicyScopeItem ---
        Test-SgPsAssert "Get-SafeguardAccessPolicyScopeItem lists scope" {
            $items = Get-SafeguardAccessPolicyScopeItem -Insecure $Context.SuiteData["PolicyId"]
            $list = @($items)
            $list.Count -ge 1
        }

        # --- Get-SafeguardAccessPolicyAccessRequestProperty ---
        Test-SgPsAssert "Get-SafeguardAccessPolicyAccessRequestProperty returns properties" {
            $props = Get-SafeguardAccessPolicyAccessRequestProperty -Insecure $Context.SuiteData["PolicyId"]
            $null -ne $props
        }

        # --- Get-SafeguardPolicyAsset ---
        Test-SgPsAssert "Get-SafeguardPolicyAsset lists policy-accessible assets" {
            $assets = Get-SafeguardPolicyAsset -Insecure
            $null -ne $assets
        }

        # --- Get-SafeguardPolicyAccount ---
        Test-SgPsAssert "Get-SafeguardPolicyAccount lists policy-accessible accounts" {
            $accounts = Get-SafeguardPolicyAccount -Insecure
            $null -ne $accounts
        }

        # --- Add-SafeguardAccessPolicy (second, for remove test) ---
        Test-SgPsAssert "Add-SafeguardAccessPolicy second policy" {
            $policy2 = Add-SafeguardAccessPolicy -Insecure `
                -Entitlement $Context.SuiteData["TestEntitlement"] `
                -Name $testPolicy2 `
                -AccessRequestType "Password" `
                -ScopeAccountGroups $Context.SuiteData["AccountGroupId"]
            $Context.SuiteData["Policy2Id"] = $policy2.Id

            Register-SgPsTestCleanup -Description "Delete policy $testPolicy2" -Action {
                param($Ctx)
                try { Remove-SafeguardAccessPolicy -Insecure $Ctx.SuiteData['Policy2Id'] } catch {}
            }
            $policy2.Name -eq $testPolicy2
        }

        # --- Remove-SafeguardAccessPolicy ---
        Test-SgPsAssert "Remove-SafeguardAccessPolicy deletes a policy" {
            Remove-SafeguardAccessPolicy -Insecure $Context.SuiteData["Policy2Id"]
            $remaining = Get-SafeguardAccessPolicy -Insecure -EntitlementToGet $Context.SuiteData["EntitlementId"]
            $list = @($remaining)
            -not ($list | Where-Object { $_.Id -eq $Context.SuiteData["Policy2Id"] })
        }

        Test-SgPsAssert "Get-SafeguardPolicyAccount resolves an asset-qualified account name" {
            $qualified = "$($Context.SuiteData['TestAsset'])\$($Context.SuiteData['TestAccount'])"
            $found = Get-SafeguardPolicyAccount -Insecure -AccountToGet $qualified.ToUpperInvariant()
            $found.Id -eq $Context.SuiteData["AccountId"] -and $found.Asset.Id -eq $Context.SuiteData["AssetId"]
        }
        Test-SgPsAssertThrows "Get-SafeguardPolicyAccount rejects malformed qualified names" {
            Get-SafeguardPolicyAccount -Insecure -AccountToGet "asset\account\extra"
        } -ExpectedMessage "expected format"
    }

    Cleanup = {
        param($Context)
    }
}
