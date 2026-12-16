@{
    Name        = "Access Policy Principals"
    Description = "Tests access policy requester, reviewer, and approver getters and group expansion"
    Modules     = @("entitlements", "policies")
    SetupModules = @("assets", "groups", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        Import-Module (Join-Path (Join-Path $Context.TestRoot "Suites") "PolicyTestHelpers.psm1")
        New-SgPsPolicyBaseFixture -Context $Context

        $prefix = $Context.TestPrefix
        $user = [pscustomobject]@{ Id = $Context.SuiteData["UserId"] }

        $Context.SuiteData["AssignmentUsers"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete assigned-principal test users" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["AssignmentUsers"]) { Remove-SafeguardUser -Insecure $item.Id | Out-Null }
        }
        foreach ($suffix in @("SecondApprover", "ReportingOutsider")) {
            $password = "Principal9!aA" + [guid]::NewGuid().ToString("N")
            $identity = New-SafeguardUser -Insecure -Provider -1 -NewUserName "${prefix}_$suffix" `
                -Password (ConvertTo-SecureString $password -AsPlainText -Force)
            $Context.SuiteData["AssignmentUsers"].Add($identity)
            if ($suffix -eq "ReportingOutsider") {
                $Context.SuiteData["OutsiderName"] = $identity.Name
                $Context.SuiteData["OutsiderPassword"] = $password
            }
        }
        $assignmentGroup = New-SafeguardUserGroup -Insecure "${prefix}_AssignedGroup"
        $Context.SuiteData["AssignmentGroupId"] = $assignmentGroup.Id
        Register-SgPsTestCleanup -Description "Delete assigned-principal test group" -Action {
            param($Ctx)
            Remove-SafeguardUserGroup -Insecure $Ctx.SuiteData["AssignmentGroupId"] | Out-Null
        }
        Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($assignmentGroup.Id)/Members/Add" -Body @(
            @{ Id = $user.Id }, @{ Id = $Context.SuiteData["AssignmentUsers"][0].Id }
        ) | Out-Null

        $Context.SuiteData["AssignmentRoles"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete assigned-principal test entitlements" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["AssignmentRoles"]) {
                Remove-SafeguardEntitlement -Insecure $item.Id | Out-Null
                $count = Invoke-SafeguardMethod -Insecure Core GET Roles -Parameters @{ filter = "Id eq $($item.Id)"; count = $true }
                if ($count -ne 0) { throw "Assigned-principal entitlement was not deleted" }
            }
        }
        $assignmentRole = New-SafeguardEntitlement -Insecure "${prefix}_AssignedRole" -MemberUsers $user.Id -MemberGroups $assignmentGroup.Id
        $Context.SuiteData["AssignmentRoles"].Add($assignmentRole)
        $emptyRole = New-SafeguardEntitlement -Insecure "${prefix}_EmptyAssignedRole"
        $Context.SuiteData["AssignmentRoles"].Add($emptyRole)

        $Context.SuiteData["AssignmentPolicies"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete assigned-principal test policies" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["AssignmentPolicies"]) {
                Invoke-SafeguardMethod -Insecure Core DELETE "AccessPolicies/$($item.Id)" | Out-Null
                $count = Invoke-SafeguardMethod -Insecure Core GET AccessPolicies -Parameters @{ filter = "Id eq $($item.Id)"; count = $true }
                if ($count -ne 0) { throw "Assigned-principal policy was not deleted" }
            }
        }
        $assignmentPolicy = Invoke-SafeguardMethod -Insecure Core POST AccessPolicies -Body @{
            Name = "${prefix}_AssignedPolicy"; RoleId = $assignmentRole.Id
            AccessRequestProperties = @{ AccessRequestType = "Password" }
            RequesterProperties = @{ RequireReasonComment = $true; RequireServiceTicket = $false }
            ApproverProperties = @{ RequireApproval = $true }
            ApproverSets = @(
                @{ RequiredApprovers = 2; Approvers = @(@{ Id = $user.Id; PrincipalKind = "User" }, @{ Id = $assignmentGroup.Id; PrincipalKind = "Group" }) }
                @{ RequiredApprovers = 1; Approvers = @(@{ Id = $Context.SuiteData["AssignmentUsers"][0].Id; PrincipalKind = "User" }) }
            )
            ReviewerProperties = @{ RequiredReviewers = 2; RequireReviewerComment = $true }
            Reviewers = @(@{ Id = $user.Id; PrincipalKind = "User" }, @{ Id = $assignmentGroup.Id; PrincipalKind = "Group" })
        }
        $Context.SuiteData["AssignmentPolicies"].Add($assignmentPolicy)
        $emptyPolicy = Invoke-SafeguardMethod -Insecure Core POST AccessPolicies -Body @{
            Name = $assignmentPolicy.Name; RoleId = $emptyRole.Id
            AccessRequestProperties = @{ AccessRequestType = "Password" }; ApproverProperties = @{ RequireApproval = $false }
        }
        $Context.SuiteData["AssignmentPolicies"].Add($emptyPolicy)

        $Context.SuiteData["PrincipalPagingGroups"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete policy principal paging groups" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["PrincipalPagingGroups"]) { Remove-SafeguardUserGroup -Insecure $item.Id | Out-Null }
        }
        for ($i = 0; $i -lt 101; $i++) {
            $pagingGroup = New-SafeguardUserGroup -Insecure "${prefix}_PrincipalPage$i"
            $Context.SuiteData["PrincipalPagingGroups"].Add($pagingGroup)
            # Empty groups do not count as available reviewers or approvers
            Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($pagingGroup.Id)/Members/Add" -Body @(@{ Id = $user.Id }) | Out-Null
        }
        $pagingPrincipals = @($Context.SuiteData["PrincipalPagingGroups"] | ForEach-Object { @{ Id = $_.Id; PrincipalKind = "Group" } })
        $pagingPolicy = Invoke-SafeguardMethod -Insecure Core POST AccessPolicies -Body @{
            Name = "${prefix}_PagingPolicy"; RoleId = $assignmentRole.Id
            AccessRequestProperties = @{ AccessRequestType = "Password" }
            ApproverProperties = @{ RequireApproval = $true }
            ApproverSets = @($pagingPrincipals | ForEach-Object { @{ RequiredApprovers = 1; Approvers = @($_) } })
            ReviewerProperties = @{ RequiredReviewers = 1 }
            Reviewers = $pagingPrincipals
        }
        $Context.SuiteData["PagingPolicyId"] = $pagingPolicy.Id
        Register-SgPsTestCleanup -Description "Delete policy principal paging policy" -Action {
            param($Ctx)
            Invoke-SafeguardMethod -Insecure Core DELETE "AccessPolicies/$($Ctx.SuiteData['PagingPolicyId'])" | Out-Null
            $count = Invoke-SafeguardMethod -Insecure Core GET AccessPolicies -Parameters @{ filter = "Id eq $($Ctx.SuiteData['PagingPolicyId'])"; count = $true }
            if ($count -ne 0) { throw "Policy principal paging policy was not deleted" }
        }

        # Group-expansion fixtures. Users X1 and X2 deliberately share a DisplayName.
        $Context.SuiteData["ExpandUsers"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete group-expansion test users" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["ExpandUsers"]) { Remove-SafeguardUser -Insecure $item.Id | Out-Null }
            foreach ($item in $Ctx.SuiteData["ExpandUsers"]) {
                $count = Invoke-SafeguardMethod -Insecure Core GET Users -Parameters @{ filter = "Id eq $($item.Id)"; count = $true }
                if ($count -ne 0) { throw "Group-expansion user $($item.Id) was not deleted" }
            }
        }
        for ($i = 0; $i -le 5; $i++) {
            $userBody = @{ Name = "${prefix}_X$i"; PrimaryAuthenticationProvider = @{ Id = -1 } }
            if ($i -in 1, 2) { $userBody.FirstName = $prefix; $userBody.LastName = "Twin" }
            $Context.SuiteData["ExpandUsers"].Add((Invoke-SafeguardMethod -Insecure Core POST Users -Body $userBody))
        }
        $x = $Context.SuiteData["ExpandUsers"]
        $Context.SuiteData["ExpandGroups"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete group-expansion test groups" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["ExpandGroups"]) { Remove-SafeguardUserGroup -Insecure $item.Id | Out-Null }
        }
        foreach ($suffix in @("XGroupA", "XGroupB", "XGroupEmpty")) {
            $Context.SuiteData["ExpandGroups"].Add((New-SafeguardUserGroup -Insecure "${prefix}_$suffix"))
        }
        $xg = $Context.SuiteData["ExpandGroups"]
        Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($xg[0].Id)/Members/Add" -Body @(@{ Id = $x[0].Id }, @{ Id = $x[1].Id }, @{ Id = $x[2].Id }) | Out-Null
        Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($xg[1].Id)/Members/Add" -Body @(@{ Id = $x[1].Id }, @{ Id = $x[2].Id }, @{ Id = $x[3].Id }) | Out-Null
        # Empty groups are rejected as approvers or reviewers, so X5 is removed after the policy is created.
        Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($xg[2].Id)/Members/Add" -Body @(@{ Id = $x[5].Id }) | Out-Null

        # 101 members exceed the 100-item page used to read group members and resolve identities.
        $Context.SuiteData["ExpandBigUsers"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete group-expansion paging users" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["ExpandBigUsers"]) { Remove-SafeguardUser -Insecure $item.Id | Out-Null }
        }
        for ($i = 0; $i -lt 101; $i++) {
            $Context.SuiteData["ExpandBigUsers"].Add((Invoke-SafeguardMethod -Insecure Core POST Users -Body @{
                Name = "${prefix}_XBig$i"; PrimaryAuthenticationProvider = @{ Id = -1 } }))
        }
        $bigGroup = New-SafeguardUserGroup -Insecure "${prefix}_XGroupBig"
        $Context.SuiteData["ExpandBigGroupId"] = $bigGroup.Id
        Register-SgPsTestCleanup -Description "Delete group-expansion paging group" -Action {
            param($Ctx)
            Remove-SafeguardUserGroup -Insecure $Ctx.SuiteData["ExpandBigGroupId"] | Out-Null
        }
        Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($bigGroup.Id)/Members/Add" `
            -Body @($Context.SuiteData["ExpandBigUsers"] | ForEach-Object { @{ Id = $_.Id } }) | Out-Null

        $Context.SuiteData["ExpandRoles"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete group-expansion test entitlements" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["ExpandRoles"]) {
                Remove-SafeguardEntitlement -Insecure $item.Id | Out-Null
                $count = Invoke-SafeguardMethod -Insecure Core GET Roles -Parameters @{ filter = "Id eq $($item.Id)"; count = $true }
                if ($count -ne 0) { throw "Group-expansion entitlement was not deleted" }
            }
        }
        $Context.SuiteData["ExpandRoles"].Add((New-SafeguardEntitlement -Insecure "${prefix}_XRole" `
            -MemberUsers $x[2].Id, $x[4].Id -MemberGroups $xg[0].Id, $xg[1].Id, $xg[2].Id))
        $Context.SuiteData["ExpandRoles"].Add((New-SafeguardEntitlement -Insecure "${prefix}_XEmptyGroupRole" -MemberGroups $xg[2].Id))

        $Context.SuiteData["ExpandPolicies"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete group-expansion test policies" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["ExpandPolicies"]) {
                Invoke-SafeguardMethod -Insecure Core DELETE "AccessPolicies/$($item.Id)" | Out-Null
                $count = Invoke-SafeguardMethod -Insecure Core GET AccessPolicies -Parameters @{ filter = "Id eq $($item.Id)"; count = $true }
                if ($count -ne 0) { throw "Group-expansion policy was not deleted" }
            }
        }
        $Context.SuiteData["ExpandPolicies"].Add((Invoke-SafeguardMethod -Insecure Core POST AccessPolicies -Body @{
            Name = "${prefix}_XPolicy"; RoleId = $Context.SuiteData["ExpandRoles"][0].Id
            AccessRequestProperties = @{ AccessRequestType = "Password" }
            ApproverProperties = @{ RequireApproval = $true }
            ApproverSets = @(
                @{ RequiredApprovers = 2; Approvers = @(@{ Id = $xg[0].Id; PrincipalKind = "Group" }, @{ Id = $x[2].Id; PrincipalKind = "User" }) }
                @{ RequiredApprovers = 1; Approvers = @(@{ Id = $xg[0].Id; PrincipalKind = "Group" }, @{ Id = $xg[1].Id; PrincipalKind = "Group" }) }
                @{ RequiredApprovers = 1; Approvers = @(@{ Id = $xg[2].Id; PrincipalKind = "Group" }) }
            )
            ReviewerProperties = @{ RequiredReviewers = 1 }
            Reviewers = @(@{ Id = $xg[1].Id; PrincipalKind = "Group" }, @{ Id = $x[4].Id; PrincipalKind = "User" }, @{ Id = $xg[2].Id; PrincipalKind = "Group" })
        }))
        Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($xg[2].Id)/Members/Remove" -Body @(@{ Id = $x[5].Id }) | Out-Null

        $Context.SuiteData["ExpandRoles"].Add((New-SafeguardEntitlement -Insecure "${prefix}_XBigRole" -MemberGroups $Context.SuiteData["ExpandBigGroupId"]))
        $Context.SuiteData["ExpandPolicies"].Add((Invoke-SafeguardMethod -Insecure Core POST AccessPolicies -Body @{
            Name = "${prefix}_XBigPolicy"; RoleId = $Context.SuiteData["ExpandRoles"][2].Id
            AccessRequestProperties = @{ AccessRequestType = "Password" }
            ApproverProperties = @{ RequireApproval = $true }
            ApproverSets = @(@{ RequiredApprovers = 1; Approvers = @(@{ Id = $Context.SuiteData["ExpandBigGroupId"]; PrincipalKind = "Group" }) })
            ReviewerProperties = @{ RequiredReviewers = 1 }
            Reviewers = @(@{ Id = $Context.SuiteData["ExpandBigGroupId"]; PrincipalKind = "Group" })
        }))
    }

    Execute = {
        param($Context)

        function Get-AssignmentKeys($Items) {
            ($Items | ForEach-Object { "$($_.PrincipalKind):$($_.Id)" } | Sort-Object) -join ","
        }
        $assignedPolicy = $Context.SuiteData["AssignmentPolicies"][0]
        $emptyAssignedPolicy = $Context.SuiteData["AssignmentPolicies"][1]
        $assignedRole = $Context.SuiteData["AssignmentRoles"][0]
        $emptyAssignedRole = $Context.SuiteData["AssignmentRoles"][1]
        $assignedExpected = "Group:$($Context.SuiteData['AssignmentGroupId']),User:$($Context.SuiteData['UserId'])"
        $assignmentBefore = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($assignedPolicy.Id)" -JsonOutput
        foreach ($case in @(
            @{ Label = "policy ID"; Arguments = @{ PolicyToGet = $assignedPolicy.Id } }
            @{ Label = "policy object"; Arguments = @{ PolicyToGet = $assignedPolicy } }
            @{ Label = "qualified policy name"; Arguments = @{ PolicyToGet = "$($assignedRole.Name)\$($assignedPolicy.Name)" } }
            @{ Label = "policy name and entitlement name"; Arguments = @{ PolicyToGet = $assignedPolicy.Name; EntitlementToGet = $assignedRole.Name } }
            @{ Label = "policy name and entitlement ID"; Arguments = @{ PolicyToGet = $assignedPolicy.Name; EntitlementToGet = $assignedRole.Id } }
            @{ Label = "policy object and entitlement object"; Arguments = @{ PolicyToGet = $assignedPolicy; EntitlementToGet = $assignedRole } }
        )) {
            $arguments = $case.Arguments
            Test-SgPsAssert "Requester getter reports the containing entitlement assignments using $($case.Label)" {
                $members = @(Get-SafeguardAccessPolicyRequester -Insecure @arguments -Fields Id,PrincipalKind)
                $raw = Invoke-SafeguardMethod -Insecure Core GET "Roles/$($assignedRole.Id)/Members"
                $members.Count -eq 2 -and (Get-AssignmentKeys $members) -eq $assignedExpected -and
                    (Get-AssignmentKeys $raw) -eq $assignedExpected -and @($members[0].PSObject.Properties.Name).Count -eq 2
            }
            Test-SgPsAssert "Reviewer getter preserves assigned identity representation using $($case.Label)" {
                $reviewers = @(Get-SafeguardAccessPolicyReviewer -Insecure @arguments -Fields Id,PrincipalKind)
                $raw = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($assignedPolicy.Id)"
                $reviewers.Count -eq 2 -and (Get-AssignmentKeys $reviewers) -eq $assignedExpected -and
                    (Get-AssignmentKeys $raw.Reviewers) -eq $assignedExpected -and
                    $raw.ReviewerProperties.RequiredReviewers -eq 2 -and @($reviewers[0].PSObject.Properties.Name).Count -eq 2
            }
            Test-SgPsAssert "Approver getter preserves independent sets and distinct quorums using $($case.Label)" {
                $sets = @(Get-SafeguardAccessPolicyApprover -Insecure @arguments -Fields Id,PrincipalKind)
                $raw = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($assignedPolicy.Id)"
                $first = @($sets | Where-Object RequiredApprovers -eq 2)
                $second = @($sets | Where-Object RequiredApprovers -eq 1)
                $sets.Count -eq 2 -and $first.Count -eq 1 -and $second.Count -eq 1 -and
                    (Get-AssignmentKeys $first[0].Approvers) -eq $assignedExpected -and
                    (Get-AssignmentKeys $second[0].Approvers) -eq "User:$($Context.SuiteData['AssignmentUsers'][0].Id)" -and
                    @($first[0].PSObject.Properties.Name).Count -eq 2 -and @($first[0].Approvers[0].PSObject.Properties.Name).Count -eq 2 -and
                    @($raw.ApproverSets).Count -eq 2 -and
                    (Get-AssignmentKeys ($raw.ApproverSets | Where-Object RequiredApprovers -eq 2).Approvers) -eq $assignedExpected
            }
        }
        Test-SgPsAssert "Principal getters do not mutate the policy and generic getter output is unchanged" {
            $after = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($assignedPolicy.Id)" -JsonOutput
            $generic = Get-SafeguardAccessPolicy -Insecure $assignedPolicy.Id | ConvertTo-Json -Depth 100 -Compress
            $raw = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($assignedPolicy.Id)" | ConvertTo-Json -Depth 100 -Compress
            $assignmentBefore -ceq $after -and $generic -ceq $raw
        }
        Test-SgPsAssert "Policy principal getters accept explicit connection details" {
            $connection = @{ Appliance = $Context.Appliance; AccessToken = $SafeguardSession.AccessToken; Insecure = $true }
            $qualified = "$($assignedRole.Name)\$($assignedPolicy.Name)"
            $requesters = @(Get-SafeguardAccessPolicyRequester @connection $qualified -Fields Id,PrincipalKind)
            $reviewers = @(Get-SafeguardAccessPolicyReviewer @connection $qualified -Fields Id,PrincipalKind)
            $sets = @(Get-SafeguardAccessPolicyApprover @connection $qualified -Fields Id,PrincipalKind)
            (Get-AssignmentKeys $requesters) -eq $assignedExpected -and (Get-AssignmentKeys $reviewers) -eq $assignedExpected -and
                $sets.Count -eq 2 -and (Get-AssignmentKeys ($sets | Where-Object RequiredApprovers -eq 2).Approvers) -eq $assignedExpected
        }
        Test-SgPsAssert "Reviewer and approver getters read every assignment across pages exactly once" {
            $id = $Context.SuiteData["PagingPolicyId"]
            $expected = ($Context.SuiteData["PrincipalPagingGroups"].Id | Sort-Object) -join ","
            $rawReviewerCount = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$id/Reviewers" -Parameters @{ count = $true }
            $rawSetCount = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$id/ApproverSets" -Parameters @{ count = $true }
            $reviewers = @(Get-SafeguardAccessPolicyReviewer -Insecure $id -Fields Id,PrincipalKind)
            $sets = @(Get-SafeguardAccessPolicyApprover -Insecure $id -Fields Id,PrincipalKind)
            $setApprovers = @($sets | ForEach-Object { @($_.Approvers) })
            $rawReviewerCount -eq 101 -and $rawSetCount -eq 101 -and
                $reviewers.Count -eq 101 -and (($reviewers.Id | Sort-Object) -join ",") -eq $expected -and
                @($reviewers | Where-Object PrincipalKind -ne "Group").Count -eq 0 -and
                $sets.Count -eq 101 -and @($sets | Where-Object { $_.RequiredApprovers -ne 1 -or @($_.Approvers).Count -ne 1 }).Count -eq 0 -and
                (($setApprovers.Id | Sort-Object) -join ",") -eq $expected
        }
        Test-SgPsAssert "Approver getters keep approver sets that look identical across pages" {
            # Each set holds a distinct group; projecting away Ids makes all 101 sets identical across the page boundary.
            $id = $Context.SuiteData["PagingPolicyId"]
            $full = @(Get-SafeguardAccessPolicyApprover -Insecure $id)
            $projected = @(Get-SafeguardAccessPolicyApprover -Insecure $id -Fields PrincipalKind)
            $resolved = @(Get-SafeguardAccessPolicyApprover -Insecure $id -ResolveGroups -Fields Id)
            $fullGroupIds = @($full | ForEach-Object { @($_.Approvers)[0].Id }) -join ","
            $resolvedGroupIds = @($resolved | ForEach-Object { @(@($_.Approvers)[0].Grants)[0].GroupId }) -join ","
            $full.Count -eq 101 -and $projected.Count -eq 101 -and
                @($projected | Where-Object {
                    $_.RequiredApprovers -ne 1 -or @($_.Approvers).Count -ne 1 -or
                    @($_.Approvers)[0].PrincipalKind -ne "Group" -or $null -ne @($_.Approvers)[0].Id
                }).Count -eq 0 -and
                $resolved.Count -eq 101 -and ((@($resolved.SetIndex) -join ",") -eq ((0..100) -join ",")) -and
                @($resolved | Where-Object { $_.RequiredApprovers -ne 1 -or @($_.Approvers).Count -ne 1 }).Count -eq 0 -and
                $resolvedGroupIds -eq $fullGroupIds
        }
        foreach ($command in @("Get-SafeguardAccessPolicyApprover", "Get-SafeguardAccessPolicyReviewer", "Get-SafeguardAccessPolicyRequester")) {
            Test-SgPsAssert "$command emits no objects for empty assignments" {
                @(& $command -Insecure $emptyAssignedPolicy.Id).Count -eq 0
            }
            Test-SgPsAssertThrows "$command rejects an ambiguous unqualified policy name" {
                & $command -Insecure $assignedPolicy.Name
            } -ExpectedMessage "ambiguous"
            Test-SgPsAssertThrows "$command rejects a conflicting entitlement and policy object" {
                & $command -Insecure -PolicyToGet $assignedPolicy -EntitlementToGet $emptyAssignedRole
            } -ExpectedMessage "does not belong"
            Test-SgPsAssertThrows "$command rejects an unknown policy ID" {
                & $command -Insecure ([int]::MaxValue)
            } -ExpectedMessage "404"
            Test-SgPsAssertThrows "$command rejects an unknown policy name" {
                & $command -Insecure "$($Context.TestPrefix)_MissingAssignedPolicy"
            } -ExpectedMessage "Unable to find"
            Test-SgPsAssertThrows "$command rejects malformed qualification" {
                & $command -Insecure "$($assignedRole.Name)\"
            } -ExpectedMessage "Unable to parse"
            Test-SgPsAssertThrows "$command validates identity fields rather than policy fields" {
                & $command -Insecure $assignedPolicy.Id -Fields RoleId
            } -ExpectedMessage "70002"
            Test-SgPsAssert "$command supports principal field exclusion without losing context" {
                $items = @(& $command -Insecure $assignedPolicy.Id -Fields "-Name")
                if ($command -eq "Get-SafeguardAccessPolicyApprover") {
                    $items.Count -eq 2 -and $items[0].RequiredApprovers -ge 1 -and
                        $items[0].Approvers[0].Id -and $null -eq $items[0].Approvers[0].PSObject.Properties["Name"]
                } else {
                    $items.Count -eq 2 -and $items[0].Id -and $null -eq $items[0].PSObject.Properties["Name"]
                }
            }
        }
        $restrictedToken = Connect-SgPsTestUser -Username $Context.SuiteData["OutsiderName"] -Password $Context.SuiteData["OutsiderPassword"]
        try {
            foreach ($case in @(
                @{ Command = "Get-SafeguardAccessPolicyApprover"; Arguments = @{ PolicyToGet = $assignedPolicy.Id } }
                @{ Command = "Get-SafeguardAccessPolicyReviewer"; Arguments = @{ PolicyToGet = $assignedPolicy.Id } }
                @{ Command = "Get-SafeguardAccessPolicyRequester"; Arguments = @{ PolicyToGet = $assignedPolicy.Id } }
                @{ Command = "Get-SafeguardEntitlementMember"; Arguments = @{ EntitlementToGet = $assignedRole.Id } }
                @{ Command = "Get-SafeguardAssetOwner"; Arguments = @{ AssetToGet = $Context.SuiteData["AssetId"] } }
                @{ Command = "Get-SafeguardAssetAccountOwner"; Arguments = @{ AccountToGet = $Context.SuiteData["AccountId"] } }
            )) {
                $command = $case.Command
                $arguments = $case.Arguments
                Test-SgPsAssertThrows "$command preserves authorization failures for a non-admin user" {
                    & $command -Appliance $Context.Appliance -AccessToken $restrictedToken -Insecure @arguments
                } -ExpectedMessage "403: Forbidden"
                if ($command -notlike "*Owner") {
                    Test-SgPsAssertThrows "$command expansion preserves authorization failures for a non-admin user" {
                        & $command -Appliance $Context.Appliance -AccessToken $restrictedToken -Insecure @arguments -ResolveGroups
                    } -ExpectedMessage "403: Forbidden"
                }
            }
        } finally {
            Disconnect-Safeguard -Appliance $Context.Appliance -AccessToken $restrictedToken -Insecure
        }
        Test-SgPsAssert "Policy principal getters observe independently persisted assignment changes" {
            $policy = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($assignedPolicy.Id)"
            $policy.ApproverSets = @(@{ RequiredApprovers = 1; Approvers = @(@{ Id = $Context.SuiteData["AssignmentGroupId"]; PrincipalKind = "Group" }) })
            $policy.Reviewers = @(@{ Id = $Context.SuiteData["AssignmentUsers"][0].Id; PrincipalKind = "User" })
            $policy.ReviewerProperties.RequiredReviewers = 1
            Invoke-SafeguardMethod -Insecure Core PUT "AccessPolicies/$($policy.Id)" -Body $policy | Out-Null
            Remove-SafeguardEntitlementMember -Insecure $assignedRole.Id -Groups $Context.SuiteData["AssignmentGroupId"] | Out-Null
            $raw = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($policy.Id)"
            $sets = @(Get-SafeguardAccessPolicyApprover -Insecure $policy.Id)
            $sets.Count -eq 1 -and $sets[0].RequiredApprovers -eq 1 -and
                (Get-AssignmentKeys $sets[0].Approvers) -eq "Group:$($Context.SuiteData['AssignmentGroupId'])" -and
                (Get-AssignmentKeys $raw.ApproverSets[0].Approvers) -eq (Get-AssignmentKeys $sets[0].Approvers) -and
                (Get-AssignmentKeys (Get-SafeguardAccessPolicyReviewer -Insecure $policy.Id)) -eq "User:$($Context.SuiteData['AssignmentUsers'][0].Id)" -and
                (Get-AssignmentKeys (Get-SafeguardAccessPolicyRequester -Insecure $policy.Id)) -eq "User:$($Context.SuiteData['UserId'])"
        }
        Test-SgPsAssert "Policy principal getters observe cleared assignments and retain request and review settings" {
            $policy = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($assignedPolicy.Id)"
            $policy.ApproverProperties.RequireApproval = $false
            $policy.ApproverSets = @()
            $policy.ReviewerProperties.RequiredReviewers = 0
            $policy.Reviewers = @()
            Invoke-SafeguardMethod -Insecure Core PUT "AccessPolicies/$($policy.Id)" -Body $policy | Out-Null
            Remove-SafeguardEntitlementMember -Insecure $assignedRole.Id -Users $Context.SuiteData["UserId"] | Out-Null
            $raw = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($policy.Id)"
            $memberCount = Invoke-SafeguardMethod -Insecure Core GET "Roles/$($assignedRole.Id)/Members" -Parameters @{ count = $true }
            @(Get-SafeguardAccessPolicyApprover -Insecure $policy.Id).Count -eq 0 -and
                @(Get-SafeguardAccessPolicyReviewer -Insecure $policy.Id).Count -eq 0 -and
                @(Get-SafeguardAccessPolicyRequester -Insecure $policy.Id).Count -eq 0 -and $memberCount -eq 0 -and
                @($raw.ApproverSets).Count -eq 0 -and @($raw.Reviewers).Count -eq 0 -and
                $raw.RequesterProperties.RequireReasonComment -eq $true -and $raw.RequesterProperties.RequireServiceTicket -eq $false -and
                $raw.ReviewerProperties.RequireReviewerComment -eq $true
        }

        # --- Group expansion (-ResolveGroups) ---
        # Expectations come from the fixture definitions, confirmed against raw API readback, never from the cmdlets under test.
        $x = $Context.SuiteData["ExpandUsers"]
        $xg = $Context.SuiteData["ExpandGroups"]
        $xRole = $Context.SuiteData["ExpandRoles"][0]
        $xEmptyGroupRole = $Context.SuiteData["ExpandRoles"][1]
        $xBigRole = $Context.SuiteData["ExpandRoles"][2]
        $xPolicy = $Context.SuiteData["ExpandPolicies"][0]
        $xBigPolicy = $Context.SuiteData["ExpandPolicies"][1]
        $gA = "G$($xg[0].Id)"; $gB = "G$($xg[1].Id)"
        function Format-ExpectedGrant($Map) {
            ($Map.GetEnumerator() | Sort-Object { [int]$_.Key } | ForEach-Object { "$($_.Key)=" + ((@($_.Value) | Sort-Object) -join "+") }) -join ";"
        }
        function Get-ExpandedKeys($Users) {
            (@($Users) | Sort-Object { [int]$_.Id } | ForEach-Object {
                "$($_.Id)=" + ((@($_.Grants) | ForEach-Object { if ($_.Source -eq "Direct") { "D" } else { "G$($_.GroupId)" } } | Sort-Object) -join "+")
            }) -join ";"
        }
        function Test-GrantContext($Users, $Role, $PolicyId, $EntitlementId, $SetIndex) {
            $groupNames = @{}; foreach ($g in $xg) { $groupNames[[int]$g.Id] = $g.Name }
            $bad = @(@($Users) | ForEach-Object { @($_.Grants) } | Where-Object {
                $_.Role -ne $Role -or $_.PolicyId -ne $PolicyId -or $_.EntitlementId -ne $EntitlementId -or $_.SetIndex -ne $SetIndex -or
                ($_.Source -eq "Direct" -and ($null -ne $_.GroupId -or $null -ne $_.GroupName)) -or
                ($_.Source -eq "Group" -and $_.GroupName -ne $groupNames[[int]$_.GroupId]) -or
                $_.Source -notin "Direct", "Group" -or @($_.PSObject.Properties.Name).Count -ne 7
            })
            $bad.Count -eq 0
        }
        function Test-ExpandedOrder($Users) {
            $ids = @(@($Users).Id)
            $sorted = @($ids | Sort-Object { [int]$_ })
            $grantsOrdered = @(@($Users) | Where-Object {
                $keys = @(@($_.Grants) | ForEach-Object { if ($_.Source -eq "Direct") { -1 } else { [int]$_.GroupId } })
                ($keys -join ",") -ne ((@($keys) | Sort-Object) -join ",")
            }).Count -eq 0
            ($ids -join ",") -eq ($sorted -join ",") -and $grantsOrdered
        }
        $memberExpected = Format-ExpectedGrant @{
            "$($x[0].Id)" = @($gA); "$($x[1].Id)" = @($gA, $gB); "$($x[2].Id)" = @("D", $gA, $gB); "$($x[3].Id)" = @($gB); "$($x[4].Id)" = @("D")
        }
        $set0Expected = Format-ExpectedGrant @{ "$($x[0].Id)" = @($gA); "$($x[1].Id)" = @($gA); "$($x[2].Id)" = @("D", $gA) }
        $set1Expected = Format-ExpectedGrant @{ "$($x[0].Id)" = @($gA); "$($x[1].Id)" = @($gA, $gB); "$($x[2].Id)" = @($gA, $gB); "$($x[3].Id)" = @($gB) }
        $reviewerExpected = Format-ExpectedGrant @{ "$($x[1].Id)" = @($gB); "$($x[2].Id)" = @($gB); "$($x[3].Id)" = @($gB); "$($x[4].Id)" = @("D") }
        $bigIds = (@($Context.SuiteData["ExpandBigUsers"].Id) | Sort-Object { [int]$_ }) -join ","

        Test-SgPsAssert "Group-expansion fixtures match independent API readback" {
            $groupIds = { param($id) (@(Invoke-SafeguardMethod -Insecure Core GET "UserGroups/$id/Members" -Parameters @{ fields = "Id"; limit = 1000 } | ForEach-Object { $_ }).Id | Sort-Object { [int]$_ }) -join "," }
            $raw = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($xPolicy.Id)"
            $twins = @(Invoke-SafeguardMethod -Insecure Core GET Identities -Parameters @{ filter = "Id in [$($x[1].Id),$($x[2].Id)]"; fields = "Id,DisplayName" } | ForEach-Object { $_ })
            (& $groupIds $xg[0].Id) -eq "$($x[0].Id),$($x[1].Id),$($x[2].Id)" -and
                (& $groupIds $xg[1].Id) -eq "$($x[1].Id),$($x[2].Id),$($x[3].Id)" -and
                (& $groupIds $xg[2].Id) -eq "" -and
                (& $groupIds $Context.SuiteData["ExpandBigGroupId"]) -eq $bigIds -and
                (Get-AssignmentKeys (Invoke-SafeguardMethod -Insecure Core GET "Roles/$($xRole.Id)/Members")) -eq
                    ((@("Group:$($xg[0].Id)", "Group:$($xg[1].Id)", "Group:$($xg[2].Id)", "User:$($x[2].Id)", "User:$($x[4].Id)") | Sort-Object) -join ",") -and
                @($raw.ApproverSets).Count -eq 3 -and
                (Get-AssignmentKeys $raw.Reviewers) -eq ((@("Group:$($xg[1].Id)", "Group:$($xg[2].Id)", "User:$($x[4].Id)") | Sort-Object) -join ",") -and
                $twins.Count -eq 2 -and $twins[0].DisplayName -eq $twins[1].DisplayName -and $twins[0].Id -ne $twins[1].Id
        }
        foreach ($selector in @($xRole.Id, $xRole.Name, $xRole)) {
            Test-SgPsAssert "Entitlement member expansion returns distinct users with every grant using $selector" {
                $users = @(Get-SafeguardEntitlementMember -Insecure $selector -ResolveGroups)
                (Get-ExpandedKeys $users) -eq $memberExpected -and (Test-ExpandedOrder $users) -and
                    (Test-GrantContext -Users $users -Role "EntitlementMember" -PolicyId $null -EntitlementId $xRole.Id -SetIndex $null) -and
                    @($users | Where-Object PrincipalKind -ne "User").Count -eq 0
            }
        }
        foreach ($case in @(
            @{ Label = "policy ID"; Arguments = @{ PolicyToGet = $xPolicy.Id } }
            @{ Label = "qualified policy name"; Arguments = @{ PolicyToGet = "$($xRole.Name)\$($xPolicy.Name)" } }
            @{ Label = "policy object and entitlement name"; Arguments = @{ PolicyToGet = $xPolicy; EntitlementToGet = $xRole.Name } }
        )) {
            $arguments = $case.Arguments
            Test-SgPsAssert "Requester expansion reports inherited entitlement users using $($case.Label)" {
                $users = @(Get-SafeguardAccessPolicyRequester -Insecure @arguments -ResolveGroups)
                (Get-ExpandedKeys $users) -eq $memberExpected -and (Test-ExpandedOrder $users) -and
                    (Test-GrantContext -Users $users -Role "Requester" -PolicyId $xPolicy.Id -EntitlementId $xRole.Id -SetIndex $null)
            }
            Test-SgPsAssert "Reviewer expansion reports distinct users with every grant using $($case.Label)" {
                $users = @(Get-SafeguardAccessPolicyReviewer -Insecure @arguments -ResolveGroups)
                (Get-ExpandedKeys $users) -eq $reviewerExpected -and (Test-ExpandedOrder $users) -and
                    (Test-GrantContext -Users $users -Role "Reviewer" -PolicyId $xPolicy.Id -EntitlementId $null -SetIndex $null)
            }
            Test-SgPsAssert "Approver expansion preserves set boundaries, quorums, and per-set provenance using $($case.Label)" {
                $sets = @(Get-SafeguardAccessPolicyApprover -Insecure @arguments -ResolveGroups)
                $sets.Count -eq 3 -and
                    (($sets.SetIndex) -join ",") -eq "0,1,2" -and (($sets.RequiredApprovers) -join ",") -eq "2,1,1" -and
                    (Get-ExpandedKeys $sets[0].Approvers) -eq $set0Expected -and (Test-GrantContext -Users $sets[0].Approvers -Role "Approver" -PolicyId $xPolicy.Id -EntitlementId $null -SetIndex 0) -and
                    (Get-ExpandedKeys $sets[1].Approvers) -eq $set1Expected -and (Test-GrantContext -Users $sets[1].Approvers -Role "Approver" -PolicyId $xPolicy.Id -EntitlementId $null -SetIndex 1) -and
                    (Test-ExpandedOrder $sets[0].Approvers) -and (Test-ExpandedOrder $sets[1].Approvers) -and
                    $sets[2].Approvers -is [array] -and @($sets[2].Approvers).Count -eq 0 -and
                    @($sets | Where-Object { (@($_.PSObject.Properties.Name) -join ",") -ne "SetIndex,RequiredApprovers,Approvers" }).Count -eq 0
            }
        }
        Test-SgPsAssert "Users sharing a display name remain distinct after expansion" {
            $users = @(Get-SafeguardEntitlementMember -Insecure $xRole.Id -ResolveGroups -Fields Id,DisplayName)
            $twins = @($users | Where-Object { $_.Id -in $x[1].Id, $x[2].Id })
            $twins.Count -eq 2 -and $twins[0].DisplayName -eq $twins[1].DisplayName -and $users.Count -eq 5
        }
        Test-SgPsAssert "Raw mode still returns original assignments and approval-set structure" {
            $raw = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($xPolicy.Id)"
            $rawMembers = Invoke-SafeguardMethod -Insecure Core GET "Roles/$($xRole.Id)/Members"
            $sets = @(Get-SafeguardAccessPolicyApprover -Insecure $xPolicy.Id -Fields Id,PrincipalKind)
            (Get-AssignmentKeys (Get-SafeguardEntitlementMember -Insecure $xRole.Id)) -eq (Get-AssignmentKeys $rawMembers) -and
                (Get-AssignmentKeys (Get-SafeguardAccessPolicyRequester -Insecure $xPolicy.Id)) -eq (Get-AssignmentKeys $rawMembers) -and
                (Get-AssignmentKeys (Get-SafeguardAccessPolicyReviewer -Insecure $xPolicy.Id)) -eq (Get-AssignmentKeys $raw.Reviewers) -and
                $sets.Count -eq 3 -and (($sets.RequiredApprovers) -join ",") -eq "2,1,1" -and
                $null -eq $sets[0].PSObject.Properties["SetIndex"] -and
                (Get-AssignmentKeys $sets[0].Approvers) -eq (Get-AssignmentKeys $raw.ApproverSets[0].Approvers) -and
                (Get-AssignmentKeys $sets[1].Approvers) -eq (Get-AssignmentKeys $raw.ApproverSets[1].Approvers) -and
                (Get-AssignmentKeys $sets[2].Approvers) -eq "Group:$($xg[2].Id)" -and
                @(Get-SafeguardEntitlementMember -Insecure $xRole.Id | Where-Object { $_.PSObject.Properties["Grants"] }).Count -eq 0
        }
        Test-SgPsAssert "Expansion of empty assignments and empty groups emits nothing" {
            @(Get-SafeguardEntitlementMember -Insecure $emptyAssignedRole.Id -ResolveGroups).Count -eq 0 -and
                @(Get-SafeguardEntitlementMember -Insecure $xEmptyGroupRole.Id -ResolveGroups).Count -eq 0 -and
                @(Get-SafeguardAccessPolicyRequester -Insecure $emptyAssignedPolicy.Id -ResolveGroups).Count -eq 0 -and
                @(Get-SafeguardAccessPolicyReviewer -Insecure $emptyAssignedPolicy.Id -ResolveGroups).Count -eq 0 -and
                @(Get-SafeguardAccessPolicyApprover -Insecure $emptyAssignedPolicy.Id -ResolveGroups).Count -eq 0
        }
        Test-SgPsAssert "Expansion reads every group member and identity across pages" {
            $count = Invoke-SafeguardMethod -Insecure Core GET "UserGroups/$($Context.SuiteData['ExpandBigGroupId'])/Members" -Parameters @{ count = $true }
            $members = @(Get-SafeguardEntitlementMember -Insecure $xBigRole.Id -ResolveGroups -Fields Id)
            $requesters = @(Get-SafeguardAccessPolicyRequester -Insecure $xBigPolicy.Id -ResolveGroups -Fields Id)
            $reviewers = @(Get-SafeguardAccessPolicyReviewer -Insecure $xBigPolicy.Id -ResolveGroups -Fields Id)
            $sets = @(Get-SafeguardAccessPolicyApprover -Insecure $xBigPolicy.Id -ResolveGroups -Fields Id)
            $count -eq 101 -and $sets.Count -eq 1 -and
                @($members, $requesters, $reviewers, @($sets[0].Approvers) | Where-Object {
                    (@($_.Id) -join ",") -ne $bigIds -or @($_ | Where-Object { @($_.Grants).Count -ne 1 -or $_.Grants[0].Source -ne "Group" }).Count -ne 0
                }).Count -eq 0
        }
        Test-SgPsAssert "Field projection keeps identity, completeness, and provenance" {
            $names = @{}; foreach ($u in $x) { $names[$u.Name] = $u.Id }
            $byName = @(Get-SafeguardEntitlementMember -Insecure $xRole.Id -ResolveGroups -Fields Name)
            $byNameKeys = Get-ExpandedKeys @($byName | ForEach-Object { [pscustomobject]@{ Id = $names[$_.Name]; Grants = $_.Grants } })
            $excluded = @(Get-SafeguardAccessPolicyRequester -Insecure $xPolicy.Id -ResolveGroups -Fields "-Id,PrincipalKind")
            $excludedSets = @(Get-SafeguardAccessPolicyApprover -Insecure $xPolicy.Id -ResolveGroups -Fields "-Id,PrincipalKind")
            $excludedReviewers = @(Get-SafeguardAccessPolicyReviewer -Insecure $xPolicy.Id -ResolveGroups -Fields "-Id,PrincipalKind")
            $noIdentityFields = { param($Users) @(@($Users) | Where-Object { $_.PSObject.Properties["Id"] -or $_.PSObject.Properties["PrincipalKind"] -or -not $_.Name }).Count -eq 0 }
            $toKeyed = { param($Users) @(@($Users) | ForEach-Object { [pscustomobject]@{ Id = $names[$_.Name]; Grants = $_.Grants } }) }
            $sets = @(Get-SafeguardAccessPolicyApprover -Insecure $xPolicy.Id -ResolveGroups -Fields Name)
            $reviewers = @(Get-SafeguardAccessPolicyReviewer -Insecure $xPolicy.Id -ResolveGroups -Fields Id)
            $byName.Count -eq 5 -and $byNameKeys -eq $memberExpected -and
                @($byName | Where-Object { (@($_.PSObject.Properties.Name) -join ",") -ne "Name,Grants" }).Count -eq 0 -and
                $excluded.Count -eq 5 -and @($excluded | Where-Object { $_.PSObject.Properties["Id"] -or $_.PSObject.Properties["PrincipalKind"] -or -not $_.Name }).Count -eq 0 -and
                (Get-ExpandedKeys @($excluded | ForEach-Object { [pscustomobject]@{ Id = $names[$_.Name]; Grants = $_.Grants } })) -eq $memberExpected -and
                $sets.Count -eq 3 -and @($sets[1].Approvers).Count -eq 4 -and
                @($sets | ForEach-Object { @($_.Approvers) } | Where-Object { (@($_.PSObject.Properties.Name) -join ",") -ne "Name,Grants" }).Count -eq 0 -and
                (Get-ExpandedKeys $reviewers) -eq $reviewerExpected -and
                @($reviewers | Where-Object { (@($_.PSObject.Properties.Name) -join ",") -ne "Id,Grants" }).Count -eq 0 -and
                $excludedSets.Count -eq 3 -and (& $noIdentityFields $excludedSets[0].Approvers) -and (& $noIdentityFields $excludedSets[1].Approvers) -and
                (Get-ExpandedKeys (& $toKeyed $excludedSets[0].Approvers)) -eq $set0Expected -and
                (Get-ExpandedKeys (& $toKeyed $excludedSets[1].Approvers)) -eq $set1Expected -and
                (& $noIdentityFields $excludedReviewers) -and (Get-ExpandedKeys (& $toKeyed $excludedReviewers)) -eq $reviewerExpected
        }
        Test-SgPsAssert "Expansion observes group membership changes on the next invocation" {
            $x5 = $x[5].Id
            $hasX5 = {
                $m = @(Get-SafeguardEntitlementMember -Insecure $xRole.Id -ResolveGroups -Fields Id | Where-Object Id -eq $x5)
                $q = @(Get-SafeguardAccessPolicyRequester -Insecure $xPolicy.Id -ResolveGroups -Fields Id | Where-Object Id -eq $x5)
                $r = @(Get-SafeguardAccessPolicyReviewer -Insecure $xPolicy.Id -ResolveGroups -Fields Id | Where-Object Id -eq $x5)
                $s = @(Get-SafeguardAccessPolicyApprover -Insecure $xPolicy.Id -ResolveGroups -Fields Id)
                @($m.Count, $q.Count, $r.Count, @($s[1].Approvers | Where-Object Id -eq $x5).Count, @($s[0].Approvers | Where-Object Id -eq $x5).Count) -join ","
            }
            $before = & $hasX5
            Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($xg[1].Id)/Members/Add" -Body @(@{ Id = $x5 }) | Out-Null
            try {
                $during = & $hasX5
                $grant = @(Get-SafeguardAccessPolicyReviewer -Insecure $xPolicy.Id -ResolveGroups | Where-Object Id -eq $x5)[0].Grants
            } finally {
                Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($xg[1].Id)/Members/Remove" -Body @(@{ Id = $x5 }) | Out-Null
            }
            $after = & $hasX5
            $before -eq "0,0,0,0,0" -and $during -eq "1,1,1,1,0" -and $after -eq "0,0,0,0,0" -and
                @($grant).Count -eq 1 -and $grant[0].Source -eq "Group" -and $grant[0].GroupId -eq $xg[1].Id
        }
        Test-SgPsAssert "Expansion accepts explicit connection details" {
            $connection = @{ Appliance = $Context.Appliance; AccessToken = $SafeguardSession.AccessToken; Insecure = $true }
            $qualified = "$($xRole.Name)\$($xPolicy.Name)"
            $sets = @(Get-SafeguardAccessPolicyApprover @connection $qualified -ResolveGroups)
            (Get-ExpandedKeys (Get-SafeguardEntitlementMember @connection $xRole.Name -ResolveGroups)) -eq $memberExpected -and
                (Get-ExpandedKeys (Get-SafeguardAccessPolicyRequester @connection $qualified -ResolveGroups)) -eq $memberExpected -and
                (Get-ExpandedKeys (Get-SafeguardAccessPolicyReviewer @connection $qualified -ResolveGroups)) -eq $reviewerExpected -and
                $sets.Count -eq 3 -and (Get-ExpandedKeys $sets[1].Approvers) -eq $set1Expected
        }
        Test-SgPsAssertThrows "Entitlement member expansion rejects a missing name" {
            Get-SafeguardEntitlementMember -Insecure "$($Context.TestPrefix)_MissingExpandRole" -ResolveGroups
        }
        Test-SgPsAssertThrows "Entitlement member expansion propagates a nonexistent ID" {
            Get-SafeguardEntitlementMember -Insecure ([int]::MaxValue) -ResolveGroups
        } -ExpectedMessage "404"
        Test-SgPsAssertThrows "Entitlement member expansion validates identity fields" {
            Get-SafeguardEntitlementMember -Insecure $xRole.Id -ResolveGroups -Fields NotAnIdentityField
        } -ExpectedMessage "70002"
        foreach ($command in @("Get-SafeguardAccessPolicyApprover", "Get-SafeguardAccessPolicyReviewer", "Get-SafeguardAccessPolicyRequester")) {
            Test-SgPsAssertThrows "$command expansion rejects an ambiguous unqualified policy name" {
                & $command -Insecure $assignedPolicy.Name -ResolveGroups
            } -ExpectedMessage "ambiguous"
            Test-SgPsAssertThrows "$command expansion rejects an unknown policy ID" {
                & $command -Insecure ([int]::MaxValue) -ResolveGroups
            } -ExpectedMessage "404"
            Test-SgPsAssertThrows "$command expansion rejects an unknown policy name" {
                & $command -Insecure "$($Context.TestPrefix)_MissingExpandPolicy" -ResolveGroups
            } -ExpectedMessage "Unable to find"
            Test-SgPsAssertThrows "$command expansion rejects malformed qualification" {
                & $command -Insecure "$($xRole.Name)\" -ResolveGroups
            } -ExpectedMessage "Unable to parse"
            Test-SgPsAssertThrows "$command expansion validates identity fields" {
                & $command -Insecure $xPolicy.Id -ResolveGroups -Fields RoleId
            } -ExpectedMessage "70002"
        }
    }

    Cleanup = {
        param($Context)
    }
}
