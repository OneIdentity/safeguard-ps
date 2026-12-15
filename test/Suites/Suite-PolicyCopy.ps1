@{
    Name        = "Access Policy Copy"
    Description = "Tests Copy-SafeguardAccessPolicy and New-SafeguardEntitlement -CopyAccessPolicy"
    Modules     = @("entitlements", "policies")
    SetupModules = @("assets", "groups", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        Import-Module (Join-Path (Join-Path $Context.TestRoot "Suites") "PolicyTestHelpers.psm1")
        New-SgPsPolicyBaseFixture -Context $Context
        New-SgPsPolicyCopyFixture -Context $Context
    }

    Execute = {
        param($Context)

        Import-Module (Join-Path (Join-Path $Context.TestRoot "Suites") "PolicyTestHelpers.psm1")

        # ====================================================================
        # Copy-SafeguardAccessPolicy and New-SafeguardEntitlement -CopyAccessPolicy
        # ====================================================================
        $names = $Context.SuiteData["CopyNames"]
        $richId = $Context.SuiteData["CopyRichId"]
        $sessionId = $Context.SuiteData["CopySessionId"]
        $failsId = $Context.SuiteData["CopyFailsId"]
        $srcAId = $Context.SuiteData["CopySrcAId"]
        $targetId = $Context.SuiteData["CopyTargetId"]

        $Context.SuiteData["RichBefore"] = Get-SgPsPolicyConfiguration $richId
        $Context.SuiteData["SessionBefore"] = Get-SgPsPolicyConfiguration $sessionId
        $Context.SuiteData["RichIdentityBefore"] = Get-SgPsPolicyIdentity $richId
        $Context.SuiteData["SessionIdentityBefore"] = Get-SgPsPolicyIdentity $sessionId

        Test-SgPsAssert "Copy fixture: rich policy has nested approver, reviewer, contact, reason, and scope settings" {
            $p = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$richId"
            @($p.ApproverSets).Count -eq 1 -and @($p.ApproverSets[0].Approvers).Count -eq 2 -and @($p.Reviewers).Count -eq 1 -and
                @($p.NotificationContacts).Count -eq 1 -and @($p.ReasonCodes).Count -eq 1 -and @($p.ScopeItems).Count -eq 3 -and
                $p.HourlyRestrictionProperties.EnableHourlyRestrictions -and $null -ne $p.ExpirationDate
        }

        Test-SgPsAssertThrows "Copy-SafeguardAccessPolicy rejects a name found in more than one entitlement" {
            Copy-SafeguardAccessPolicy -Insecure $names["Rich"] -TargetEntitlement $targetId
        } -ExpectedMessage "is ambiguous"
        Test-SgPsAssertThrows "Copy-SafeguardAccessPolicy rejects additional backslashes" {
            Copy-SafeguardAccessPolicy -Insecure "$($names['SrcA'])\$($names['Rich'])\extra" -TargetEntitlement $targetId
        } -ExpectedMessage "expected format"
        Test-SgPsAssertThrows "Copy-SafeguardAccessPolicy rejects an empty qualified-name part" {
            Copy-SafeguardAccessPolicy -Insecure "$($names['SrcA'])\" -TargetEntitlement $targetId
        } -ExpectedMessage "expected format"
        Test-SgPsAssert "Ambiguous name created nothing in the target" {
            @(Get-SgPsRolePolicy $targetId).Count -eq 0
        }

        Test-SgPsAssertThrows "Copy-SafeguardAccessPolicy rejects a qualified name not in that entitlement" {
            Copy-SafeguardAccessPolicy -Insecure "$($names['SrcB'])\$($names['Session'])" -TargetEntitlement $targetId
        } -ExpectedMessage "in entitlement '$($names['SrcB'])'"

        Test-SgPsAssertThrows "Copy-SafeguardAccessPolicy rejects a qualified name with an unknown entitlement" {
            Copy-SafeguardAccessPolicy -Insecure "$($names['SrcA'])_DoesNotExist\$($names['Session'])" -TargetEntitlement $targetId
        } -ExpectedMessage "Unable to find entitlement named"

        Test-SgPsAssertThrows "Copy-SafeguardAccessPolicy rejects the same source specified twice" {
            Copy-SafeguardAccessPolicy -Insecure $richId, "$($names['SrcA'])\$($names['Rich'])" -TargetEntitlement $targetId
        } -ExpectedMessage "more than once"

        Test-SgPsAssertThrows "Copy-SafeguardAccessPolicy rejects an unknown policy name" {
            Copy-SafeguardAccessPolicy -Insecure "$($names['Rich'])_DoesNotExist" -TargetEntitlement $targetId
        } -ExpectedMessage "Unable to find access policy"

        # --- Single policy by entitlement\policy name ---
        Test-SgPsAssert "Copy-SafeguardAccessPolicy copies a single policy by entitlement\policy name" {
            $copies = @(Copy-SafeguardAccessPolicy -Insecure "$($names['SrcA'])\$($names['Rich'])" -TargetEntitlement $names["Target"])
            $Context.SuiteData["RichCopyId"] = $copies[0].Id
            $copies.Count -eq 1 -and $copies[0].Name -eq $names["Rich"] -and $copies[0].Id -ne $richId
        }
        Test-SgPsAssert "Copied policy is owned by the target entitlement" {
            (Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($Context.SuiteData['RichCopyId'])").RoleId -eq $targetId
        }
        Test-SgPsAssert "Copied policy configuration matches the source" {
            $copy = Get-SgPsPolicyConfiguration $Context.SuiteData["RichCopyId"]
            if ($copy -ne $Context.SuiteData["RichBefore"]) { throw "Source: $($Context.SuiteData['RichBefore'])`nCopy: $copy" }
            $true
        }
        Test-SgPsAssert "Source policy Id, owner, priority, and configuration are unchanged" {
            (Get-SgPsPolicyIdentity $richId) -eq $Context.SuiteData["RichIdentityBefore"] -and
                (Get-SgPsPolicyConfiguration $richId) -eq $Context.SuiteData["RichBefore"]
        }

        # --- Shallow-copy check: changing the copy must not change the source ---
        Test-SgPsAssert "Editing nested settings on the copy leaves the source unchanged" {
            $copyId = $Context.SuiteData["RichCopyId"]
            $copy = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$copyId"
            $copy.ApproverSets[0].Approvers = @($copy.ApproverSets[0].Approvers | Select-Object -First 1)
            $copy.HourlyRestrictionProperties.MondayValidHours = @(20)
            $copy.ScopeItems = @($copy.ScopeItems | Select-Object -First 1)
            Invoke-SafeguardMethod -Insecure Core PUT "AccessPolicies/$copyId" -Body $copy | Out-Null
            $edited = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$copyId"
            $valid = @($edited.ApproverSets[0].Approvers).Count -eq 1 -and
                ([DateTimeOffset]$edited.ExpirationDate).UtcDateTime -eq ([DateTimeOffset]$copy.ExpirationDate).UtcDateTime -and
                $edited.HourlyRestrictionProperties.EnableHourlyRestrictions -eq $copy.HourlyRestrictionProperties.EnableHourlyRestrictions -and
                (Get-SgPsPolicyConfiguration $richId) -eq $Context.SuiteData["RichBefore"]
            foreach ($day in @("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")) {
                $valid = $valid -and ($edited.HourlyRestrictionProperties."${day}ValidHours" -join ",") -eq
                    ($copy.HourlyRestrictionProperties."${day}ValidHours" -join ",")
            }
            $valid
        }

        # --- Duplicate-name prevalidation ---
        Test-SgPsAssertThrows "Copy-SafeguardAccessPolicy rejects a name already used in the target" {
            Copy-SafeguardAccessPolicy -Insecure $sessionId, $richId -TargetEntitlement $targetId
        } -ExpectedMessage "already has access policies with these names"
        Test-SgPsAssert "Duplicate-name failure created nothing (prevalidated)" {
            $list = @(Get-SgPsRolePolicy $targetId)
            $list.Count -eq 1 -and $list[0].Id -eq $Context.SuiteData["RichCopyId"]
        }
        Test-SgPsAssertThrows "Copy-SafeguardAccessPolicy rejects a name differing only by case" {
            Copy-SafeguardAccessPolicy -Insecure $Context.SuiteData["CopyRichBId"] -TargetEntitlement $targetId
        } -ExpectedMessage "already has access policies with these names"

        # --- Multiple policies by Id and object, with prefix/suffix ---
        Test-SgPsAssert "Copy-SafeguardAccessPolicy copies multiple policies by Id and object in order" {
            $sessionObject = Get-SafeguardAccessPolicy -Insecure -PolicyToGet $sessionId
            $copies = @(Copy-SafeguardAccessPolicy -Insecure $richId, $sessionObject -TargetEntitlement $targetId -NamePrefix "Lab-" -NameSuffix "-2")
            $Context.SuiteData["MultiCopyIds"] = @($copies | ForEach-Object { $_.Id })
            $list = @(Get-SgPsRolePolicy $targetId)
            $copies.Count -eq 2 -and $copies[0].Name -eq "Lab-$($names['Rich'])-2" -and $copies[1].Name -eq "Lab-$($names['Session'])-2" -and
                $list.Count -eq 3 -and $list[1].Id -eq $copies[0].Id -and $list[2].Id -eq $copies[1].Id
        }
        Test-SgPsAssert "Multiple copies match their sources" {
            (Get-SgPsPolicyConfiguration $Context.SuiteData["MultiCopyIds"][0]) -eq $Context.SuiteData["RichBefore"] -and
                (Get-SgPsPolicyConfiguration $Context.SuiteData["MultiCopyIds"][1]) -eq $Context.SuiteData["SessionBefore"]
        }
        Test-SgPsAssert "Session source policy is unchanged" {
            (Get-SgPsPolicyIdentity $sessionId) -eq $Context.SuiteData["SessionIdentityBefore"] -and
                (Get-SgPsPolicyConfiguration $sessionId) -eq $Context.SuiteData["SessionBefore"]
        }

        # --- Qualified names from different entitlements in one call ---
        Test-SgPsAssert "Copy-SafeguardAccessPolicy copies policies from different entitlements in one call" {
            $copies = @(Copy-SafeguardAccessPolicy -Insecure "$($names['SrcA'])\$($names['Session'])", "$($names['SrcB'])\$($names['Rich'])" `
                            -TargetEntitlement $targetId -NameSuffix "-Q")
            $copies.Count -eq 2 -and $copies[0].Name -eq "$($names['Session'])-Q" -and
                $copies[1].Name -eq "$($names['Rich'].ToUpperInvariant())-Q" -and
                (Get-SgPsPolicyConfiguration $copies[0].Id) -eq $Context.SuiteData["SessionBefore"] -and
                (Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($Context.SuiteData['CopyRichBId'])").RoleId -eq $Context.SuiteData["CopySrcBId"]
        }

        Test-SgPsAssertThrows "Copy-SafeguardAccessPolicy rejects two copies with the same final name" {
            Copy-SafeguardAccessPolicy -Insecure $richId, $Context.SuiteData["CopyRichBId"] -TargetEntitlement $targetId -NameSuffix "-3"
        } -ExpectedMessage "More than one copied access policy"

        # --- Partial failure: best effort, nothing rolled back ---
        Test-SgPsAssert "Copy-SafeguardAccessPolicy reports a partial failure without rolling back" {
            $before = @(Get-SgPsRolePolicy $targetId).Count
            $caught = $null
            try { $null = Copy-SafeguardAccessPolicy -Insecure $sessionId, $failsId -TargetEntitlement $targetId -NameSuffix "-PF" }
            catch { $caught = $_ }
            if (-not $caught) { throw "Expected a partial-failure error" }
            $detail = $caught.TargetObject
            $after = @(Get-SgPsRolePolicy $targetId)
            $kept = $after | Where-Object { $_.Name -eq "$($names['Session'])-PF" }
            $caught.FullyQualifiedErrorId -like "SafeguardAccessPolicyCopyIncomplete*" -and
                $caught.Exception.Message -like "*Copied 1 of 2*" -and
                $detail.EntitlementId -eq $targetId -and -not $detail.EntitlementCreated -and
                @($detail.Succeeded).Count -eq 1 -and $detail.Succeeded[0].SourceId -eq $sessionId -and $detail.Succeeded[0].NewId -eq $kept.Id -and
                @($detail.Failed).Count -eq 1 -and $detail.Failed[0].SourceId -eq $failsId -and $detail.Failed[0].Message -like "*50185*" -and
                $after.Count -eq ($before + 1)
        }
        Test-SgPsAssert "Partial failure left the failing source policy unchanged" {
            $p = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$failsId"
            $p.RoleId -eq $srcAId -and $p.Name -eq $names["Fails"]
        }

        # --- New-SafeguardEntitlement -CopyAccessPolicy ---
        Test-SgPsAssertThrows "New-SafeguardEntitlement copy options require CopyAccessPolicy" {
            New-SafeguardEntitlement -Insecure $names["NewEntlBad"] -CopyAccessPolicyNameSuffix "-x"
        } -ExpectedMessage "require CopyAccessPolicy"
        Test-SgPsAssertThrows "New-SafeguardEntitlement rejects an ambiguous policy before creating the entitlement" {
            New-SafeguardEntitlement -Insecure $names["NewEntlBad"] -CopyAccessPolicy $names["Rich"]
        } -ExpectedMessage "is ambiguous"
        Test-SgPsAssert "Rejected New-SafeguardEntitlement created no entitlement" {
            @(Invoke-SafeguardMethod -Insecure Core GET Roles -Parameters @{ filter = "Name eq '$($names['NewEntlBad'])'" } | Where-Object { $null -ne $_ -and $_.Id }).Count -eq 0
        }

        Test-SgPsAssert "New-SafeguardEntitlement -CopyAccessPolicy returns one entitlement with the copies" {
            $out = @(New-SafeguardEntitlement -Insecure $names["NewEntl"] -Description "Copied" `
                        -CopyAccessPolicy "$($names['SrcA'])\$($names['Rich'])", "$($names['SrcA'])\$($names['Session'])")
            if ($out.Count -ge 1 -and $out[0].Id) { $Context.SuiteData["CopyRoleIds"].Add([int]$out[0].Id) }
            $Context.SuiteData["NewEntlId"] = $out[0].Id
            $list = @(Get-SgPsRolePolicy $out[0].Id)
            $out.Count -eq 1 -and $out[0].Name -eq $names["NewEntl"] -and $out[0].Description -eq "Copied" -and
                $list.Count -eq 2 -and $list[0].Name -eq $names["Rich"] -and $list[1].Name -eq $names["Session"]
        }
        Test-SgPsAssert "New-SafeguardEntitlement copies match their sources" {
            $list = @(Get-SgPsRolePolicy $Context.SuiteData["NewEntlId"])
            (Get-SgPsPolicyConfiguration $list[0].Id) -eq $Context.SuiteData["RichBefore"] -and
                (Get-SgPsPolicyConfiguration $list[1].Id) -eq $Context.SuiteData["SessionBefore"] -and
                (Get-SgPsPolicyIdentity $richId) -eq $Context.SuiteData["RichIdentityBefore"]
        }

        Test-SgPsAssert "New-SafeguardEntitlement keeps the entitlement and successful copies on partial failure" {
            $caught = $null
            try { $null = New-SafeguardEntitlement -Insecure $names["NewEntlPartial"] -CopyAccessPolicy $sessionId, $failsId }
            catch { $caught = $_ }
            $role = @(Invoke-SafeguardMethod -Insecure Core GET Roles -Parameters @{ filter = "Name eq '$($names['NewEntlPartial'])'" } | Where-Object { $null -ne $_ -and $_.Id })
            if ($role.Count -eq 1) { $Context.SuiteData["CopyRoleIds"].Add([int]$role[0].Id) }
            if (-not $caught) { throw "Expected a partial-failure error" }
            $detail = $caught.TargetObject
            $list = if ($role.Count -eq 1) { @(Get-SgPsRolePolicy $role[0].Id) } else { @() }
            $caught.FullyQualifiedErrorId -like "SafeguardAccessPolicyCopyIncomplete*" -and
                $detail.EntitlementCreated -and $detail.EntitlementId -eq $role[0].Id -and
                @($detail.Succeeded).Count -eq 1 -and @($detail.Failed).Count -eq 1 -and
                $list.Count -eq 1 -and $list[0].Id -eq $detail.Succeeded[0].NewId
        }
    }

    Cleanup = {
        param($Context)
    }
}
