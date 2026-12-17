@{
    Name        = "Access Policy Scope"
    Description = "Tests access policy scope replacement, clearing, and name resolution"
    Modules     = @("policies")
    SetupModules = @("assets", "entitlements", "groups", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        Import-Module (Join-Path (Join-Path $Context.TestRoot "Suites") "PolicyTestHelpers.psm1")
        New-SgPsPolicyBaseFixture -Context $Context -IncludeScopeFixture
        New-SgPsPolicyCopyFixture -Context $Context
    }

    Execute = {
        param($Context)

        Import-Module (Join-Path (Join-Path $Context.TestRoot "Suites") "PolicyTestHelpers.psm1")

        $names = $Context.SuiteData["CopyNames"]
        $richId = $Context.SuiteData["CopyRichId"]
        $Context.SuiteData["RichIdentityBefore"] = Get-SgPsPolicyIdentity $richId

        function Get-ScopeItemKeys($Items) {
            ($Items | ForEach-Object { "$($_.ScopeItemType):$($_.Id)" } | Sort-Object) -join ","
        }
        function Get-NonScopePolicyConfiguration([int]$PolicyId) {
            $config = Get-SgPsPolicyConfiguration $PolicyId | ConvertFrom-Json -AsHashtable
            $config.Remove("ScopeItems")
            $config.Remove("Sub_ScopeItems")
            $config | ConvertTo-Json -Depth 100 -Compress
        }

        $scopeAsset = $Context.SuiteData["ScopeAsset"]
        $scopeGroup = $Context.SuiteData["ScopeAssetGroup"]
        $scopeAccountName = "$($scopeAsset.Name)\$($Context.SuiteData['TestAccount'])"
        $scopeBefore = Get-NonScopePolicyConfiguration $richId
        $scopeExpected = (@(
            "Account:$($Context.SuiteData['AccountId'])"
            "Account:$($Context.SuiteData['ScopeAccountId'])"
            "Asset:$($Context.SuiteData['AssetId'])"
            "AccountGroup:$($Context.SuiteData['AccountGroupId'])"
            "AssetGroup:$($scopeGroup.Id)"
        ) | Sort-Object) -join ","
        $twinId = $Context.SuiteData["CopyRichBId"]
        $twinBefore = Get-SgPsPolicyConfiguration $twinId

        Test-SgPsAssert "Set-SafeguardAccessPolicyScopeItem resolves mixed IDs, names, and objects" {
            $updated = Set-SafeguardAccessPolicyScopeItem -Insecure $names["Rich"] -EntitlementToEdit $names["SrcA"] `
                -ScopeAccounts $Context.SuiteData["AccountId"], $scopeAccountName `
                -ScopeAssets $Context.SuiteData["TestAsset"] -ScopeAccountGroups $Context.SuiteData["TestAccountGroup"] `
                -ScopeAssetGroups $scopeGroup
            $updated.Id -eq $richId -and (Get-ScopeItemKeys $updated.ScopeItems) -eq $scopeExpected
        }
        Test-SgPsAssert "Mixed scope persists only on the entitlement-qualified policy" {
            $policy = Get-SafeguardAccessPolicy -Insecure $richId
            (Get-ScopeItemKeys $policy.ScopeItems) -eq $scopeExpected -and (Get-SgPsPolicyConfiguration $twinId) -eq $twinBefore
        }

        Test-SgPsAssert "Set-SafeguardAccessPolicyScopeItem replaces the entire scope with one item" {
            $updated = Set-SafeguardAccessPolicyScopeItem -Appliance $Context.Appliance -AccessToken $SafeguardSession["AccessToken"] `
                -Insecure @{ Id = $richId } -ScopeAssets $scopeAsset.Id
            (Get-ScopeItemKeys $updated.ScopeItems) -eq "Asset:$($scopeAsset.Id)"
        }
        Test-SgPsAssert "Scope replacement removes omitted categories and preserves other policy settings" {
            $policy = Get-SafeguardAccessPolicy -Insecure $richId
            (Get-ScopeItemKeys $policy.ScopeItems) -eq "Asset:$($scopeAsset.Id)" -and
                (Get-NonScopePolicyConfiguration $richId) -eq $scopeBefore -and
                (Get-SgPsPolicyIdentity $richId) -eq $Context.SuiteData["RichIdentityBefore"]
        }

        Test-SgPsAssertThrows "Set-SafeguardAccessPolicyScopeItem rejects an ambiguous policy name" {
            Set-SafeguardAccessPolicyScopeItem -Insecure $names["Rich"] -ScopeAssets $scopeAsset.Id
        } -ExpectedMessage "Access policy name '$($names['Rich'])' is ambiguous"
        Test-SgPsAssertThrows "Set-SafeguardAccessPolicyScopeItem rejects an ambiguous account name" {
            Set-SafeguardAccessPolicyScopeItem -Insecure $richId -ScopeAccounts $Context.SuiteData["TestAccount"]
        } -ExpectedMessage "Found 2 policy accounts named '$($Context.SuiteData["TestAccount"])'"
        Test-SgPsAssertThrows "Set-SafeguardAccessPolicyScopeItem rejects an unknown policy" {
            Set-SafeguardAccessPolicyScopeItem -Insecure "$($Context.TestPrefix)_MissingPolicy" -Clear
        } -ExpectedMessage "Unable to find access policy named '$($Context.TestPrefix)_MissingPolicy'"
        Test-SgPsAssertThrows "Set-SafeguardAccessPolicyScopeItem rejects an unknown scope name" {
            Set-SafeguardAccessPolicyScopeItem -Insecure $richId -ScopeAccountGroups "$($Context.TestPrefix)_MissingGroup"
        } -ExpectedMessage "Unable to find account group named '$($Context.TestPrefix)_MissingGroup'"
        Test-SgPsAssertThrows "Set-SafeguardAccessPolicyScopeItem reports a server error for an unknown asset ID" {
            Set-SafeguardAccessPolicyScopeItem -Insecure $richId -ScopeAssets ([int]::MaxValue)
        } -ExpectedMessage "404: Not Found"
        Test-SgPsAssertThrows "Set-SafeguardAccessPolicyScopeItem reports a server error for an unknown account ID" {
            Set-SafeguardAccessPolicyScopeItem -Insecure $richId -ScopeAccounts @{ Id = [int]::MaxValue }
        } -ExpectedMessage "404: Not Found"
        Test-SgPsAssertThrows "Set-SafeguardAccessPolicyScopeItem requires at least one scope item or Clear" {
            Set-SafeguardAccessPolicyScopeItem -Insecure $richId
        } -ExpectedMessage "Specify at least one scope item or use -Clear"
        Test-SgPsAssertThrows "An empty scope array alone does not clear the policy" {
            Set-SafeguardAccessPolicyScopeItem -Insecure $richId -ScopeAssets @()
        } -ExpectedMessage "Specify at least one scope item or use -Clear"
        Test-SgPsAssertThrows "Clear cannot be combined with populated scope inputs" {
            Set-SafeguardAccessPolicyScopeItem -Insecure $richId -Clear -ScopeAssets $scopeAsset.Id
        } -ExpectedMessage "-Clear cannot be combined"
        Test-SgPsAssertThrows "An empty group identifier does not select all groups" {
            Set-SafeguardAccessPolicyScopeItem -Insecure $richId -ScopeAccountGroups ""
        } -ExpectedMessage "must contain only non-empty scope items"
        Test-SgPsAssert "Rejected scope changes leave the existing scope intact" {
            $policy = Get-SafeguardAccessPolicy -Insecure $richId
            (Get-ScopeItemKeys $policy.ScopeItems) -eq "Asset:$($scopeAsset.Id)"
        }

        Test-SgPsAssert "Set-SafeguardAccessPolicyScopeItem clears scope explicitly" {
            $updated = Set-SafeguardAccessPolicyScopeItem -Insecure $richId -Clear -ScopeAssets @()
            $updated.Id -eq $richId -and $null -ne $updated.ScopeItems -and $updated.ScopeItems.Count -eq 0
        }
        Test-SgPsAssert "Explicit clearing persists and preserves other policy settings" {
            $policy = Get-SafeguardAccessPolicy -Insecure $richId
            $null -ne $policy.ScopeItems -and $policy.ScopeItems.Count -eq 0 -and
                (Get-NonScopePolicyConfiguration $richId) -eq $scopeBefore -and
                (Get-SgPsPolicyIdentity $richId) -eq $Context.SuiteData["RichIdentityBefore"]
        }

        Test-SgPsAssert "Edit-SafeguardAccessPolicy keeps its existing scope input and clearing behavior" {
            $updated = Edit-SafeguardAccessPolicy -Insecure $twinId -ScopeAccounts $scopeAccountName
            $readback = Get-SafeguardAccessPolicy -Insecure $twinId
            $expected = "Account:$($Context.SuiteData['ScopeAccountId'])"
            $cleared = Edit-SafeguardAccessPolicy -Insecure $twinId -ScopeAccounts @()
            $clearReadback = Get-SafeguardAccessPolicy -Insecure $twinId
            (Get-ScopeItemKeys $updated.ScopeItems) -eq $expected -and (Get-ScopeItemKeys $readback.ScopeItems) -eq $expected -and
                $cleared.ScopeItems.Count -eq 0 -and $null -ne $clearReadback.ScopeItems -and $clearReadback.ScopeItems.Count -eq 0
        }
    }

    Cleanup = {
        param($Context)
    }
}
