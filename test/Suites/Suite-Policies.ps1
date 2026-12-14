@{
    Name        = "Access Policies"
    Description = "Tests access policy CRUD, scope items, and properties"
    Modules     = @("entitlements", "policies", "requests")
    SetupModules = @("assets", "directories", "groups", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $testEntitlement = "${prefix}_PolEntl"
        $testPolicy = "${prefix}_Policy1"
        $testPolicy2 = "${prefix}_Policy2"
        $testAsset = "${prefix}_PolAsset"
        $testAccount = "${prefix}_PolAcct"
        $testUser = "${prefix}_PolUser"
        $testAccountGroup = "${prefix}_PolAcctGrp"

        # Pre-cleanup
        Remove-SgPsStaleTestObject -Collection "Roles" -Name $testEntitlement
        Remove-SgPsStaleTestObject -Collection "AccountGroups" -Name $testAccountGroup
        Remove-SgPsStaleTestObject -Collection "AssetAccounts" -Name $testAccount
        Remove-SgPsStaleTestObject -Collection "Assets" -Name $testAsset
        Remove-SgPsStaleTestObject -Collection "Users" -Name $testUser

        $Context.SuiteData["TestPolicy"] = $testPolicy
        $Context.SuiteData["TestPolicy2"] = $testPolicy2

        # Create prerequisite objects: user, asset, account, account group, entitlement
        $secPwd = ConvertTo-SecureString "Pol1234!xyzABC" -AsPlainText -Force
        $user = New-SafeguardUser -Insecure -Provider -1 -NewUserName $testUser -Password $secPwd
        $Context.SuiteData["UserId"] = $user.Id
        Register-SgPsTestCleanup -Description "Delete policy user" -Action {
            param($Ctx)
            Remove-SafeguardUser -Insecure $Ctx.SuiteData['UserId']
        }

        $asset = New-SafeguardAsset -Insecure -DisplayName $testAsset `
            -Platform 521 -NetworkAddress "$($prefix.ToLowerInvariant())-policy.example.invalid" `
            -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery
        $Context.SuiteData["AssetId"] = $asset.Id
        $Context.SuiteData["TestAsset"] = $testAsset
        Register-SgPsTestCleanup -Description "Delete policy asset" -Action {
            param($Ctx)
            Remove-SafeguardAsset -Insecure $Ctx.SuiteData['AssetId']
        }

        $account = New-SafeguardAssetAccount -Insecure -ParentAsset $asset.Id -NewAccountName $testAccount
        $Context.SuiteData["AccountId"] = $account.Id
        $Context.SuiteData["TestAccount"] = $testAccount
        Register-SgPsTestCleanup -Description "Delete policy account" -Action {
            param($Ctx)
            Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData['AccountId']
        }

        $acctGroup = New-SafeguardAccountGroup -Insecure $testAccountGroup
        $Context.SuiteData["AccountGroupId"] = $acctGroup.Id
        $Context.SuiteData["TestAccountGroup"] = $testAccountGroup
        Register-SgPsTestCleanup -Description "Delete policy account group" -Action {
            param($Ctx)
            Remove-SafeguardAccountGroup -Insecure $Ctx.SuiteData['AccountGroupId']
        }
        $acctRef = "${testAsset}\${testAccount}"
        Add-SafeguardAccountGroupMember -Insecure $testAccountGroup -AccountList $acctRef

        # Create entitlement with the user as a member
        $entl = New-SafeguardEntitlement -Insecure $testEntitlement -MemberUsers $testUser
        $Context.SuiteData["EntitlementId"] = $entl.Id
        $Context.SuiteData["TestEntitlement"] = $testEntitlement

        Register-SgPsTestCleanup -Description "Delete policy entitlement" -Action {
            param($Ctx)
            Remove-SafeguardEntitlement -Insecure $Ctx.SuiteData['EntitlementId']
        }

        # Scope replacement needs a second asset with a duplicate account name.
        $scopeAssetName = "${prefix}_ScopeAsset"
        $scopeAssetGroupName = "${prefix}_ScopeAssetGroup"
        Remove-SgPsStaleTestObject -Collection "AssetGroups" -Name $scopeAssetGroupName
        Remove-SgPsStaleTestObject -Collection "Assets" -Name $scopeAssetName

        $scopeAsset = New-SafeguardAsset -Insecure -DisplayName $scopeAssetName -Platform 521 `
            -NetworkAddress "$($prefix.ToLowerInvariant())-scope.example.invalid" `
            -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery
        $Context.SuiteData["ScopeAsset"] = $scopeAsset
        Register-SgPsTestCleanup -Description "Delete scope test asset" -Action {
            param($Ctx)
            Remove-SafeguardAsset -Insecure $Ctx.SuiteData["ScopeAsset"].Id
        }

        $scopeAccount = New-SafeguardAssetAccount -Insecure -ParentAsset $scopeAsset.Id -NewAccountName $testAccount
        $Context.SuiteData["ScopeAccountId"] = $scopeAccount.Id
        Register-SgPsTestCleanup -Description "Delete scope test account" -Action {
            param($Ctx)
            Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData["ScopeAccountId"]
        }

        $scopeAssetGroup = New-SafeguardAssetGroup -Insecure $scopeAssetGroupName
        $Context.SuiteData["ScopeAssetGroup"] = $scopeAssetGroup
        Register-SgPsTestCleanup -Description "Delete scope test asset group" -Action {
            param($Ctx)
            Remove-SafeguardAssetGroup -Insecure $Ctx.SuiteData["ScopeAssetGroup"].Id
        }

        # --- Fixtures for copying access policies ---
        $copySrcA = "${prefix}_CopySrcA"
        $copySrcB = "${prefix}_CopySrcB"
        $copyTarget = "${prefix}_CopyTarget"
        $copyNewEntl = "${prefix}_CopyNewEntl"
        $copyNewEntlBad = "${prefix}_CopyNewEntlBad"
        $copyNewEntlPartial = "${prefix}_CopyNewEntlPartial"
        $copyReason = "${prefix}_CopyReason"
        $copyApprovers = "${prefix}_CopyApprovers"
        $copyEmptied = "${prefix}_CopyEmptied"
        foreach ($name in @($copySrcA, $copySrcB, $copyTarget, $copyNewEntl, $copyNewEntlBad, $copyNewEntlPartial)) {
            Remove-SgPsStaleTestObject -Collection "AccessPolicies" -Name $name
            Remove-SgPsStaleTestObject -Collection "Roles" -Name $name
        }
        Remove-SgPsStaleTestObject -Collection "ReasonCodes" -Name $copyReason
        Remove-SgPsStaleTestObject -Collection "UserGroups" -Name $copyApprovers
        Remove-SgPsStaleTestObject -Collection "UserGroups" -Name $copyEmptied

        $Context.SuiteData["CopyRoleIds"] = [System.Collections.Generic.List[int]]::new()
        $Context.SuiteData["CopyNames"] = @{
            SrcA = $copySrcA; SrcB = $copySrcB; Target = $copyTarget
            NewEntl = $copyNewEntl; NewEntlBad = $copyNewEntlBad; NewEntlPartial = $copyNewEntlPartial
            Rich = "${prefix}_CopyRich"; Session = "${prefix}_CopySession"; Fails = "${prefix}_CopyFails"
        }

        # Deletes every policy in each entitlement created for copy tests, then the entitlements,
        # then the supporting reason code and groups.
        Register-SgPsTestCleanup -Description "Delete copy-test reason code and groups" -Action {
            param($Ctx)
            foreach ($key in @('CopyReasonId', 'CopyApproversId', 'CopyEmptiedId')) {
                if ($Ctx.SuiteData[$key]) {
                    $path = if ($key -eq 'CopyReasonId') { "ReasonCodes" } else { "UserGroups" }
                    try { Invoke-SafeguardMethod -Insecure Core DELETE "$path/$($Ctx.SuiteData[$key])" | Out-Null } catch {}
                }
            }
        }
        Register-SgPsTestCleanup -Description "Delete copy-test policies and entitlements" -Action {
            param($Ctx)
            foreach ($roleId in @($Ctx.SuiteData['CopyRoleIds'])) {
                try {
                    $policies = @(Invoke-SafeguardMethod -Insecure Core GET AccessPolicies -Parameters @{ filter = "RoleId eq $roleId"; fields = "Id" })
                    foreach ($p in $policies) { if ($p.Id) { try { Invoke-SafeguardMethod -Insecure Core DELETE "AccessPolicies/$($p.Id)" | Out-Null } catch {} } }
                } catch {}
                try { Invoke-SafeguardMethod -Insecure Core DELETE "Roles/$roleId" | Out-Null } catch {}
            }
        }

        foreach ($key in @('SrcA', 'SrcB', 'Target')) {
            $role = New-SafeguardEntitlement -Insecure $Context.SuiteData["CopyNames"][$key]
            $Context.SuiteData["CopyRoleIds"].Add([int]$role.Id)
            $Context.SuiteData["Copy${key}Id"] = $role.Id
        }

        $reason = Invoke-SafeguardMethod -Insecure Core POST ReasonCodes -Body @{ Name = $copyReason; Description = "Reason for copy tests" }
        $Context.SuiteData["CopyReasonId"] = $reason.Id
        $approvers = New-SafeguardUserGroup -Insecure $copyApprovers
        $Context.SuiteData["CopyApproversId"] = $approvers.Id
        $emptied = New-SafeguardUserGroup -Insecure $copyEmptied
        $Context.SuiteData["CopyEmptiedId"] = $emptied.Id
        Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($emptied.Id)/Members/Add" -JsonBody "[{`"Id`":$($user.Id)}]" | Out-Null

        # A policy that touches every writable area, including nested approver/reviewer/scope objects.
        $rich = @{
            Name = $Context.SuiteData["CopyNames"]["Rich"]; Description = "Rich policy for copy tests"; RoleId = $Context.SuiteData["CopySrcAId"]
            ExpirationDate = (Get-Date).ToUniversalTime().Date.AddDays(60).ToString("yyyy-MM-ddTHH:mm:ssZ")
            RequesterProperties = @{ DefaultReleaseDurationDays = 0; DefaultReleaseDurationHours = 3; DefaultReleaseDurationMinutes = 15
                                     MaximumReleaseDurationDays = 1; MaximumReleaseDurationHours = 2; MaximumReleaseDurationMinutes = 30
                                     AllowCustomDuration = $true; RequireReasonCode = $true; RequireReasonComment = $true; RequireServiceTicket = $false }
            ApproverProperties = @{ RequireApproval = $true; PendingApprovalEscalationEnabled = $true
                                    PendingApprovalDurationBeforeEscalationDays = 0; PendingApprovalDurationBeforeEscalationHours = 4; PendingApprovalDurationBeforeEscalationMinutes = 0 }
            ReviewerProperties = @{ RequiredReviewers = 1; RequireReviewerComment = $true; AllowSubsequentAccessRequestsWithoutReview = $false
                                    PendingReviewEscalationEnabled = $true; PendingReviewDurationBeforeEscalationDays = 1; PendingReviewDurationBeforeEscalationHours = 0; PendingReviewDurationBeforeEscalationMinutes = 0 }
            AccessRequestProperties = @{ AccessRequestType = "Password"; AllowSimultaneousAccess = $true; MaximumSimultaneousReleases = 3; ChangePasswordAfterCheckin = $false }
            EmergencyAccessProperties = @{ AllowEmergencyAccess = $true; IgnoreHourlyRestrictions = $true }
            HourlyRestrictionProperties = @{ EnableHourlyRestrictions = $true; MondayValidHours = @(8, 9, 10, 11); TuesdayValidHours = @(13, 14); WednesdayValidHours = @()
                                             ThursdayValidHours = @(); FridayValidHours = @(1); SaturdayValidHours = @(); SundayValidHours = @() }
            ApproverSets = @(@{ RequiredApprovers = 1; Approvers = @(@{ Id = $user.Id; PrincipalKind = "User" }, @{ Id = $approvers.Id; PrincipalKind = "Group" }) })
            Reviewers = @(@{ Id = $user.Id; PrincipalKind = "User" })
            NotificationContacts = @(@{ ContactType = "ApprovalEscalation"; ContactAddress = "copytest@example.com" })
            ReasonCodes = @(@{ Id = $reason.Id; Name = $reason.Name; Description = $reason.Description })
            ScopeItems = @(@{ Id = $account.Id; ScopeItemType = "Account" }, @{ Id = $acctGroup.Id; ScopeItemType = "AccountGroup" }, @{ Id = $asset.Id; ScopeItemType = "Asset" })
        }
        $Context.SuiteData["CopyRichId"] = (Invoke-SafeguardMethod -Insecure Core POST AccessPolicies -Body $rich).Id

        $session = @{
            Name = $Context.SuiteData["CopyNames"]["Session"]; RoleId = $Context.SuiteData["CopySrcAId"]
            AccessRequestProperties = @{ AccessRequestType = "Ssh"; SessionAccessAccountType = "UserSupplied" }
            SessionProperties = @{ RdpShowWallpaper = $false }
            ApproverProperties = @{ RequireApproval = $false }
            ScopeItems = @(@{ Id = $asset.Id; ScopeItemType = "Asset" })
        }
        $Context.SuiteData["CopySessionId"] = (Invoke-SafeguardMethod -Insecure Core POST AccessPolicies -Body $session).Id

        # Same name as the rich policy except for case, in a different entitlement. Names are
        # case-insensitive, so this makes the rich policy name ambiguous.
        $Context.SuiteData["CopyRichBId"] = (Invoke-SafeguardMethod -Insecure Core POST AccessPolicies -Body @{
            Name = $Context.SuiteData["CopyNames"]["Rich"].ToUpperInvariant(); RoleId = $Context.SuiteData["CopySrcBId"]
            AccessRequestProperties = @{ AccessRequestType = "Password" }; ApproverProperties = @{ RequireApproval = $false }
        }).Id

        # Valid when created, but its only reviewer group is emptied afterwards, so the appliance
        # rejects any copy of it. This drives the partial-failure tests.
        $Context.SuiteData["CopyFailsId"] = (Invoke-SafeguardMethod -Insecure Core POST AccessPolicies -Body @{
            Name = $Context.SuiteData["CopyNames"]["Fails"]; RoleId = $Context.SuiteData["CopySrcAId"]
            AccessRequestProperties = @{ AccessRequestType = "Password" }; ApproverProperties = @{ RequireApproval = $false }
            ReviewerProperties = @{ RequiredReviewers = 1 }; Reviewers = @(@{ Id = $emptied.Id; PrincipalKind = "Group" })
        }).Id
        Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($emptied.Id)/Members/Remove" -JsonBody "[{`"Id`":$($user.Id)}]" | Out-Null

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

        $testPolicy = $Context.SuiteData["TestPolicy"]
        $testPolicy2 = $Context.SuiteData["TestPolicy2"]

        # Isolated identities and entitlement keep other policy priorities out of workflow tests.
        $advancedUsers = @{}
        foreach ($kind in "Requester", "First", "Second", "Third") {
            $password = "Advanced9!aA" + [guid]::NewGuid().ToString("N")
            $identity = New-SafeguardUser -Insecure -Provider -1 -NewUserName "$($Context.TestPrefix)_Advanced$kind" `
                -Password (ConvertTo-SecureString $password -AsPlainText -Force)
            $advancedUsers[$kind] = @{ Id = $identity.Id; Name = $identity.Name; Password = $password }
            $identityId = $identity.Id
            Register-SgPsTestCleanup -Description "Delete advanced policy $kind" -Action ({
                param($Ctx)
                Remove-SafeguardUser -Insecure $identityId | Out-Null
                if ((Invoke-SafeguardMethod -Insecure Core GET Users -Parameters @{ filter = "Id eq $identityId"; count = $true }) -ne 0) {
                    throw "Advanced policy identity remains after cleanup"
                }
            }.GetNewClosure())
        }
        $advancedGroup = New-SafeguardUserGroup -Insecure "$($Context.TestPrefix)_AdvancedGroup"
        $groupId = $advancedGroup.Id
        Register-SgPsTestCleanup -Description "Delete advanced approver group" -Action ({
            param($Ctx)
            Remove-SafeguardUserGroup -Insecure $groupId | Out-Null
        }.GetNewClosure())
        Add-SafeguardUserGroupMember -Insecure $groupId -UserList @($advancedUsers.First.Id, $advancedUsers.Second.Id) | Out-Null
        $advancedRole = New-SafeguardEntitlement -Insecure "$($Context.TestPrefix)_AdvancedRole" -MemberUsers $advancedUsers.Requester.Id
        $roleId = $advancedRole.Id
        Register-SgPsTestCleanup -Description "Delete advanced entitlement" -Action ({
            param($Ctx)
            Remove-SafeguardEntitlement -Insecure $roleId | Out-Null
        }.GetNewClosure())
        $advancedTarget = New-SafeguardEntitlement -Insecure "$($Context.TestPrefix)_AdvancedCopyRole"
        $advancedTargetId = $advancedTarget.Id
        Register-SgPsTestCleanup -Description "Delete advanced copy entitlement" -Action ({
            param($Ctx)
            Remove-SafeguardEntitlement -Insecure $advancedTargetId | Out-Null
        }.GetNewClosure())
        $sets = @(
            @{ RequiredApprovers = 2; ApproverGroups = @($advancedGroup.Name) }
            @{ RequiredApprovers = 1; ApproverUsers = @("local\$($advancedUsers.Third.Name)") }
        )
        $expiry = [DateTimeOffset]::Now.ToOffset([TimeSpan]::FromHours(-7)).AddDays(60)
        # The appliance persists expiration with second precision.
        $expiry = $expiry.AddTicks(-($expiry.Ticks % [TimeSpan]::TicksPerSecond))
        $days = @("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
        $hours = @{}
        for ($i = 0; $i -lt $days.Count; $i++) { $hours["$($days[$i])ValidHours"] = @(0, ($i + 1), 23, ($i + 1)) }
        $advanced = Add-SafeguardAccessPolicy -Insecure $roleId "$($Context.TestPrefix)_AdvancedPolicy" Password `
            -ScopeAccounts $Context.SuiteData["AccountId"] -ApproverSets $sets -ExpirationDate $expiry `
            -ChangePasswordAfterCheckin $false @hours
        $policyId = $advanced.Id
        Register-SgPsTestCleanup -Description "Delete advanced policy" -Action ({
            param($Ctx)
            Remove-SafeguardAccessPolicy -Insecure $policyId | Out-Null
            if ((Invoke-SafeguardMethod -Insecure Core GET AccessPolicies -Parameters @{ filter = "Id eq $policyId"; count = $true }) -ne 0) {
                throw "Advanced policy remains after cleanup"
            }
        }.GetNewClosure())
        Test-SgPsAssert "Advanced Add persists independent group-backed quorums and offset-aware expiry" {
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId"
            $read.ApproverProperties.RequireApproval -eq $true -and $read.ApproverSets.Count -eq 2 -and
                $read.ApproverSets[0].RequiredApprovers -eq 2 -and $read.ApproverSets[0].Approvers.Count -eq 1 -and
                $read.ApproverSets[0].Approvers[0].Id -eq $groupId -and $read.ApproverSets[0].Approvers[0].PrincipalKind -eq "Group" -and
                $read.ApproverSets[1].RequiredApprovers -eq 1 -and $read.ApproverSets[1].Approvers.Count -eq 1 -and
                $read.ApproverSets[1].Approvers[0].Id -eq $advancedUsers.Third.Id -and
                $read.ApproverSets[1].Approvers[0].PrincipalKind -eq "User" -and
                ([DateTimeOffset]$read.ExpirationDate).UtcDateTime -eq $expiry.UtcDateTime
        }
        foreach ($day in $days) {
            Test-SgPsAssert "Advanced Add persists $day hours as a set without enabling restrictions" {
                $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId"
                $expected = @(0, ([array]::IndexOf($days, $day) + 1), 23) -join ","
                ($read.HourlyRestrictionProperties."${day}ValidHours" -join ",") -eq $expected -and
                    $read.HourlyRestrictionProperties.EnableHourlyRestrictions -eq $false
            }
        }
        Test-SgPsAssert "Approval replacement preserves escalation and omitted advanced inputs" {
            $read = Get-SafeguardAccessPolicy -Insecure $policyId
            $read.ApproverProperties.PendingApprovalEscalationEnabled = $true
            $read.ApproverProperties.PendingApprovalDurationBeforeEscalationHours = 4
            $read | Edit-SafeguardAccessPolicy -Insecure | Out-Null
            Edit-SafeguardAccessPolicy -Insecure $policyId -ApproverSets $sets -NoApproval:$false | Out-Null
            Edit-SafeguardAccessPolicy -Insecure $policyId -Description "Preserved advanced inputs" | Out-Null
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId"
            $read.ApproverProperties.PendingApprovalEscalationEnabled -eq $true -and
                $read.ApproverProperties.PendingApprovalDurationBeforeEscalationHours -eq 4 -and
                $read.ApproverSets.Count -eq 2 -and $read.ApproverSets[0].RequiredApprovers -eq 2 -and
                ([DateTimeOffset]$read.ExpirationDate).UtcDateTime -eq $expiry.UtcDateTime -and
                ($read.HourlyRestrictionProperties.SundayValidHours -join ",") -eq "0,7,23"
        }
        foreach ($setter in @("Request", "Session", "Scope")) {
            Test-SgPsAssert "$setter setter preserves persisted expiry and all seven enabled schedules" {
                Edit-SafeguardAccessPolicy -Insecure $policyId -EnableHourlyRestrictions $true | Out-Null
                if ($setter -eq "Session") {
                    Edit-SafeguardAccessPolicy -Insecure $policyId -AccessRequestType RemoteDesktop | Out-Null
                }
                $before = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId"
                switch ($setter) {
                    "Request" {
                        $properties = $before.AccessRequestProperties
                        $properties.AllowSimultaneousAccess = -not $properties.AllowSimultaneousAccess
                        Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $policyId -AccessRequestProperties $properties | Out-Null
                    }
                    "Session" {
                        $properties = $before.SessionProperties
                        $properties.RdpShowWallpaper = -not $properties.RdpShowWallpaper
                        Set-SafeguardAccessPolicySessionProperty -Insecure $policyId -SessionProperties $properties | Out-Null
                    }
                    "Scope" {
                        Set-SafeguardAccessPolicyScopeItem -Insecure $policyId -ScopeAccounts $Context.SuiteData["ScopeAccountId"] | Out-Null
                    }
                }
                $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId"
                $valid = ([DateTimeOffset]$read.ExpirationDate).UtcDateTime -eq $expiry.UtcDateTime -and
                    $read.HourlyRestrictionProperties.EnableHourlyRestrictions -eq $true
                foreach ($day in $days) {
                    $valid = $valid -and ($read.HourlyRestrictionProperties."${day}ValidHours" -join ",") -eq
                        (@(0, ([array]::IndexOf($days, $day) + 1), 23) -join ",")
                }
                switch ($setter) {
                    "Request" { $valid = $valid -and $read.AccessRequestProperties.AllowSimultaneousAccess -eq $properties.AllowSimultaneousAccess }
                    "Session" {
                        $valid = $valid -and $read.SessionProperties.RdpShowWallpaper -eq $properties.RdpShowWallpaper
                        Edit-SafeguardAccessPolicy -Insecure $policyId -AccessRequestType Password | Out-Null
                    }
                    "Scope" {
                        $valid = $valid -and $read.ScopeItems.Count -eq 1 -and
                            $read.ScopeItems[0].Id -eq $Context.SuiteData["ScopeAccountId"] -and $read.ScopeItems[0].ScopeItemType -eq "Account"
                        Set-SafeguardAccessPolicyScopeItem -Insecure $policyId -ScopeAccounts $Context.SuiteData["AccountId"] | Out-Null
                    }
                }
                Edit-SafeguardAccessPolicy -Insecure $policyId -EnableHourlyRestrictions $false | Out-Null
                $valid
            }
        }
        Test-SgPsAssert "Mixed principal descriptors resolve IDs and objects without expanding groups" {
            Edit-SafeguardAccessPolicy -Insecure $policyId -ApproverSets @(
                [PSCustomObject]@{ RequiredApprovers = 2; ApproverGroups = @(@{ Id = $groupId }); ApproverUsers = @($advancedUsers.Third.Id) }
                @{ RequiredApprovers = 1; ApproverUsers = @(@{ Id = $advancedUsers.First.Id }); ApproverGroups = @() }
            ) | Out-Null
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId"
            $principals = @($read.ApproverSets[0].Approvers | ForEach-Object { "$($_.PrincipalKind):$($_.Id)" } | Sort-Object)
            $valid = $read.ApproverSets.Count -eq 2 -and $read.ApproverSets[0].RequiredApprovers -eq 2 -and
                ($principals -join ",") -eq "Group:$groupId,User:$($advancedUsers.Third.Id)" -and
                $read.ApproverSets[1].Approvers[0].Id -eq $advancedUsers.First.Id
            Edit-SafeguardAccessPolicy -Insecure $policyId -ApproverSets $sets | Out-Null
            $valid
        }
        Test-SgPsAssert "Reporting and expansion retain the new set boundaries and group quorum" {
            $assigned = @(Get-SafeguardAccessPolicyApprover -Insecure -PolicyToGet $policyId)
            $expanded = @(Get-SafeguardAccessPolicyApprover -Insecure -PolicyToGet $policyId -ResolveGroups)
            $assigned.Count -eq 2 -and $assigned[0].RequiredApprovers -eq 2 -and $assigned[0].Approvers.Count -eq 1 -and
                $assigned[0].Approvers[0].PrincipalKind -eq "Group" -and
                $expanded.Count -eq 2 -and $expanded[0].RequiredApprovers -eq 2 -and $expanded[0].Approvers.Count -eq 2 -and
                (@($expanded[0].Approvers | ForEach-Object Id | Sort-Object) -join ",") -eq
                ((@($advancedUsers.First.Id, $advancedUsers.Second.Id) | Sort-Object) -join ",")
        }
        $beforeInvalid = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId" -JsonOutput
        foreach ($invalid in @(
            @{ ApproverSets = $null }, @{ ApproverSets = @() }, @{ ApproverSets = @($null) },
            @{ ApproverSets = @(@{ RequiredApprovers = 0; ApproverUsers = @($advancedUsers.First.Id) }) },
            @{ ApproverSets = @(@{ RequiredApprovers = 1.5; ApproverUsers = @($advancedUsers.First.Id) }) },
            @{ ApproverSets = @(@{ RequiredApprovers = 1 }) },
            @{ ApproverSets = @(@{ RequiredApprovers = 1; ApproverUsers = @("missing-$([guid]::NewGuid())") }) },
            @{ ApproverSets = @(@{ RequiredApprovers = 1; ApproverUsers = @($null) }) },
            @{ ApproverSets = @(@{ RequiredApprovers = 1; Approvers = @(@{ Id = 1 }) }) },
            @{ ApproverSets = $sets; ApproverUsers = @() },
            @{ ApproverSets = $sets; ApproverGroups = @() },
            @{ ApproverSets = $sets; NoApproval = $true },
            @{ MondayValidHours = @(-1) }, @{ TuesdayValidHours = @(24) },
            @{ WednesdayValidHours = @(1.5) }, @{ ThursdayValidHours = @("1.5") },
            @{ FridayValidHours = @($null) }, @{ SaturdayValidHours = $null },
            @{ SundayValidHours = @($true) }
        )) {
            Test-SgPsAssertThrows "Advanced Edit rejects invalid input $($invalid | ConvertTo-Json -Depth 100 -Compress)" {
                Edit-SafeguardAccessPolicy -Insecure $policyId @invalid
            }
            if (-not $invalid.ContainsKey("NoApproval")) {
                $invalidName = "$($Context.TestPrefix)_RejectedAdvanced"
                Test-SgPsAssertThrows "Advanced Add rejects invalid input before creation" {
                    Add-SafeguardAccessPolicy -Insecure $roleId $invalidName Password @invalid
                }
                Test-SgPsAssert "Rejected advanced Add creates no policy" {
                    (Invoke-SafeguardMethod -Insecure Core GET AccessPolicies -Parameters @{ filter = "RoleId eq $roleId and Name eq '$invalidName'"; count = $true }) -eq 0
                }
            }
        }
        Test-SgPsAssert "Rejected advanced edits leave the complete policy unchanged" {
            (Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId" -JsonOutput) -eq $beforeInvalid
        }

        $requesterToken = Connect-SgPsTestUser -Username $advancedUsers.Requester.Name -Password $advancedUsers.Requester.Password
        Set-SafeguardAssetAccountPassword -Insecure $Context.SuiteData["AssetId"] $Context.SuiteData["AccountId"] `
            -NewPassword (ConvertTo-SecureString ("Advanced9!aA" + [guid]::NewGuid().ToString("N")) -AsPlainText -Force) | Out-Null
        $requestConnection = @{ Appliance = $Context.Appliance; AccessToken = $requesterToken; Insecure = $true }
        $requestArguments = @{ AssetToUse = $Context.SuiteData["AssetId"]; AccountToUse = $Context.SuiteData["AccountId"]; AccessRequestType = "Password"; AllFields = $true; NoClipboard = $true }
        $requestIds = [System.Collections.Generic.List[string]]::new()
        Register-SgPsTestCleanup -Description "Close advanced policy requests" -Action ({
            param($Ctx)
            foreach ($id in $requestIds) { Close-SafeguardAccessRequest @requestConnection $id | Out-Null }
        }.GetNewClosure())
        Test-SgPsAssert "Two group identities and a separate set must all approve a real request" {
            $request = New-SafeguardAccessRequest @requestConnection @requestArguments
            $requestIds.Add($request.Id)
            if ($request.State -ne "PendingApproval") { throw "Expected pending approval before any votes" }
            foreach ($kind in "First", "Second", "Third") {
                $token = Connect-SgPsTestUser -Username $advancedUsers[$kind].Name -Password $advancedUsers[$kind].Password
                Approve-SafeguardAccessRequest -Appliance $Context.Appliance -AccessToken $token -Insecure $request.Id -AllFields | Out-Null
                $state = (Invoke-SafeguardMethod @requestConnection Core GET "AccessRequests/$($request.Id)").State
                if ($kind -ne "Third" -and $state -ne "PendingApproval") { throw "Approval advanced before both independent sets were satisfied" }
            }
            $read = Invoke-SafeguardMethod @requestConnection Core GET "AccessRequests/$($request.Id)"
            Close-SafeguardAccessRequest @requestConnection $request.Id | Out-Null
            $requestIds.Remove($request.Id) | Out-Null
            $read.State -in @("Approved", "RequestAvailable")
        }
        Test-SgPsAssert "All seven schedules survive disable and explicit empty Monday/null expiration clear only those leaves" {
            Edit-SafeguardAccessPolicy -Insecure $policyId -EnableHourlyRestrictions $true | Out-Null
            Edit-SafeguardAccessPolicy -Insecure $policyId -EnableHourlyRestrictions $false -MondayValidHours @() -ExpirationDate $null | Out-Null
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId"
            $valid = $read.HourlyRestrictionProperties.EnableHourlyRestrictions -eq $false -and
                $read.HourlyRestrictionProperties.MondayValidHours.Count -eq 0 -and $null -eq $read.ExpirationDate
            foreach ($day in $days | Select-Object -Skip 1) {
                $valid = $valid -and ($read.HourlyRestrictionProperties."${day}ValidHours" -join ",") -eq (@(0, ([array]::IndexOf($days, $day) + 1), 23) -join ",")
            }
            $valid
        }
        Test-SgPsAssert "Enabled empty schedules deny requests and disabled schedules allow automatic requests" {
            $emptyDays = @{}
            foreach ($day in $days) { $emptyDays["${day}ValidHours"] = @() }
            Edit-SafeguardAccessPolicy -Insecure $policyId -NoApproval -EnableHourlyRestrictions $true @emptyDays | Out-Null
            $denied = $false
            try {
                $unexpected = New-SafeguardAccessRequest @requestConnection @requestArguments
                $requestIds.Add($unexpected.Id)
            } catch {
                if ($_.Exception.Message -match "90018|password|authentication") { throw }
                Write-Host "Schedule denial: $($_.Exception.Message)"
                $denied = $true
            }
            if (-not $denied) { throw "Enabled empty schedules unexpectedly allowed a request" }
            Edit-SafeguardAccessPolicy -Insecure $policyId -EnableHourlyRestrictions $false | Out-Null
            $automatic = New-SafeguardAccessRequest @requestConnection @requestArguments
            $requestIds.Add($automatic.Id)
            $automaticRead = Invoke-SafeguardMethod @requestConnection Core GET "AccessRequests/$($automatic.Id)"
            Close-SafeguardAccessRequest @requestConnection $automatic.Id | Out-Null
            $requestIds.Remove($automatic.Id) | Out-Null
            $automaticRead.State -in @("Approved", "RequestAvailable")
        }
        Test-SgPsAssert "Enabled all-hour schedules permit an automatic request without changing appliance time" {
            $allHours = @{}
            foreach ($day in $days) { $allHours["${day}ValidHours"] = @(0..23) }
            Edit-SafeguardAccessPolicy -Insecure $policyId -EnableHourlyRestrictions $true @allHours | Out-Null
            $allowed = New-SafeguardAccessRequest @requestConnection @requestArguments
            $requestIds.Add($allowed.Id)
            $allowedRead = Invoke-SafeguardMethod @requestConnection Core GET "AccessRequests/$($allowed.Id)"
            Close-SafeguardAccessRequest @requestConnection $allowed.Id | Out-Null
            $requestIds.Remove($allowed.Id) | Out-Null
            Edit-SafeguardAccessPolicy -Insecure $policyId -EnableHourlyRestrictions $false | Out-Null
            $allowedRead.State -in @("Approved", "RequestAvailable")
        }
        Test-SgPsAssert "Expired policies deny requests until expiration is explicitly cleared" {
            Edit-SafeguardAccessPolicy -Insecure $policyId -ExpirationDate ([DateTimeOffset]::UtcNow.AddDays(-2)) | Out-Null
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId"
            $denied = $false
            try {
                $unexpected = New-SafeguardAccessRequest @requestConnection @requestArguments
                $requestIds.Add($unexpected.Id)
            } catch {
                if ($_.Exception.Message -match "90018|password|authentication") { throw }
                Write-Host "Expiry denial: $($_.Exception.Message)"
                $denied = $true
            }
            Edit-SafeguardAccessPolicy -Insecure $policyId -ExpirationDate $null | Out-Null
            $cleared = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId"
            $denied -and $read.IsExpired -eq $true -and $null -eq $cleared.ExpirationDate -and $cleared.IsExpired -eq $false
        }
        Test-SgPsAssert "Copy preserves advanced configuration and source independently" {
            Edit-SafeguardAccessPolicy -Insecure $policyId -ApproverSets $sets -ExpirationDate $expiry @hours | Out-Null
            $sourceBefore = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId" -JsonOutput
            $copy = Copy-SafeguardAccessPolicy -Insecure $policyId -TargetEntitlement $advancedTargetId
            $copyId = $copy.Id
            Register-SgPsTestCleanup -Description "Delete advanced policy copy" -Action ({
                param($Ctx)
                Remove-SafeguardAccessPolicy -Insecure $copyId | Out-Null
            }.GetNewClosure())
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$copyId"
            $valid = $read.RoleId -eq $advancedTargetId -and $read.ApproverSets.Count -eq 2 -and
                $read.ApproverSets[0].RequiredApprovers -eq 2 -and $read.ApproverSets[0].Approvers[0].Id -eq $groupId -and
                $read.ApproverSets[1].Approvers[0].Id -eq $advancedUsers.Third.Id -and
                ([DateTimeOffset]$read.ExpirationDate).UtcDateTime -eq $expiry.UtcDateTime -and
                $read.HourlyRestrictionProperties.EnableHourlyRestrictions -eq $false -and
                (Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId" -JsonOutput) -eq $sourceBefore
            foreach ($day in $days) {
                $valid = $valid -and ($read.HourlyRestrictionProperties."${day}ValidHours" -join ",") -eq
                    (@(0, ([array]::IndexOf($days, $day) + 1), 23) -join ",")
            }
            $copyExpiry = $expiry.AddDays(1)
            $copyHours = @{}
            foreach ($day in $days) { $copyHours["${day}ValidHours"] = @(12, 22) }
            $copyHours.MondayValidHours = @()
            Edit-SafeguardAccessPolicy -Insecure $copyId -ExpirationDate $copyExpiry -EnableHourlyRestrictions $true @copyHours | Out-Null
            $edited = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$copyId"
            $valid = $valid -and ([DateTimeOffset]$edited.ExpirationDate).UtcDateTime -eq $copyExpiry.UtcDateTime -and
                $edited.HourlyRestrictionProperties.EnableHourlyRestrictions -eq $true -and
                (Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId" -JsonOutput) -eq $sourceBefore
            foreach ($day in $days) {
                $valid = $valid -and ($edited.HourlyRestrictionProperties."${day}ValidHours" -join ",") -eq
                    ($copyHours["${day}ValidHours"] -join ",")
            }
            $valid
        }
        function Get-AdvancedPolicyShape([int]$Id) {
            # Approval-set IDs are appliance-assigned, so compare set content rather than raw set objects.
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$Id"
            [ordered]@{
                ApproverProperties = $read.ApproverProperties
                ApproverSets = @($read.ApproverSets | ForEach-Object {
                    @{ RequiredApprovers = $_.RequiredApprovers; Approvers = @($_.Approvers | ForEach-Object { "$($_.PrincipalKind):$($_.Id)" }) }
                })
                ExpirationDate = if ($read.ExpirationDate) { ([DateTimeOffset]$read.ExpirationDate).UtcDateTime.ToString("o") } else { $null }
                HourlyRestrictionProperties = $read.HourlyRestrictionProperties
                AccessRequestProperties = $read.AccessRequestProperties
                SessionProperties = $read.SessionProperties
                ScopeItems = @($read.ScopeItems | ForEach-Object { "$($_.ScopeItemType):$($_.Id)" })
            } | ConvertTo-Json -Depth 100 -Compress
        }
        Test-SgPsAssert "Whole-object pipeline Edit round-trips advanced configuration unchanged" {
            $before = Get-AdvancedPolicyShape $policyId
            Get-SafeguardAccessPolicy -Insecure $policyId | Edit-SafeguardAccessPolicy -Insecure | Out-Null
            $after = Get-AdvancedPolicyShape $policyId
            if ($after -ne $before) { throw "Round trip changed the policy: $before => $after" }
            $true
        }
        Test-SgPsAssert "Whole-object pipeline Add reproduces advanced configuration" {
            $object = Get-SafeguardAccessPolicy -Insecure $policyId
            $object.PSObject.Properties.Remove("Id")
            $object.Name = "$($Context.TestPrefix)_AdvancedWhole"
            $object.RoleId = $advancedTargetId
            $whole = $object | Add-SafeguardAccessPolicy -Insecure
            $wholeId = $whole.Id
            Register-SgPsTestCleanup -Description "Delete advanced whole-object policy" -Action ({
                param($Ctx)
                Remove-SafeguardAccessPolicy -Insecure $wholeId | Out-Null
            }.GetNewClosure())
            $expected = Get-AdvancedPolicyShape $policyId
            $actual = Get-AdvancedPolicyShape $wholeId
            if ($actual -ne $expected) { throw "Whole-object Add differs: $expected => $actual" }
            $wholeId -ne $policyId
        }
        Test-SgPsAssert "Add without advanced inputs keeps API defaults for approval, expiration, and hours" {
            $plain = Add-SafeguardAccessPolicy -Insecure $advancedTargetId "$($Context.TestPrefix)_AdvancedPlain" Password `
                -ScopeAccounts $Context.SuiteData["AccountId"]
            $plainId = $plain.Id
            Register-SgPsTestCleanup -Description "Delete advanced plain policy" -Action ({
                param($Ctx)
                Remove-SafeguardAccessPolicy -Insecure $plainId | Out-Null
            }.GetNewClosure())
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$plainId"
            $valid = $read.ApproverProperties.RequireApproval -eq $false -and @($read.ApproverSets).Count -eq 0 -and
                $null -eq $read.ExpirationDate -and $read.HourlyRestrictionProperties.EnableHourlyRestrictions -eq $false
            foreach ($day in $days) { $valid = $valid -and @($read.HourlyRestrictionProperties."${day}ValidHours").Count -eq 0 }
            $valid
        }
        Test-SgPsAssert "Legacy approvers still build one quorum-one set that a single approval satisfies" {
            Edit-SafeguardAccessPolicy -Insecure $policyId -ApproverUsers $advancedUsers.Third.Id -ApproverGroups $groupId | Out-Null
            Edit-SafeguardAccessPolicy -Insecure $policyId -Description "Legacy approvers with omitted inputs" | Out-Null
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId"
            $principals = @($read.ApproverSets[0].Approvers | ForEach-Object { "$($_.PrincipalKind):$($_.Id)" } | Sort-Object) -join ","
            if (-not ($read.ApproverProperties.RequireApproval -and @($read.ApproverSets).Count -eq 1 -and
                    $read.ApproverSets[0].RequiredApprovers -eq 1 -and $principals -eq "Group:$groupId,User:$($advancedUsers.Third.Id)")) {
                throw "Unexpected legacy approval configuration: $($read.ApproverSets | ConvertTo-Json -Depth 100 -Compress)"
            }
            $request = New-SafeguardAccessRequest @requestConnection @requestArguments
            $requestIds.Add($request.Id)
            if ($request.State -ne "PendingApproval") { throw "Expected pending approval before the vote" }
            $token = Connect-SgPsTestUser -Username $advancedUsers.First.Name -Password $advancedUsers.First.Password
            Approve-SafeguardAccessRequest -Appliance $Context.Appliance -AccessToken $token -Insecure $request.Id -AllFields | Out-Null
            $state = (Invoke-SafeguardMethod @requestConnection Core GET "AccessRequests/$($request.Id)").State
            Close-SafeguardAccessRequest @requestConnection $request.Id | Out-Null
            $requestIds.Remove($request.Id) | Out-Null
            $state -in @("Approved", "RequestAvailable")
        }
        Test-SgPsAssert "NoApproval still clears sets and yields automatic approval" {
            Edit-SafeguardAccessPolicy -Insecure $policyId -NoApproval | Out-Null
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$policyId"
            $request = New-SafeguardAccessRequest @requestConnection @requestArguments
            $requestIds.Add($request.Id)
            Close-SafeguardAccessRequest @requestConnection $request.Id | Out-Null
            $requestIds.Remove($request.Id) | Out-Null
            $read.ApproverProperties.RequireApproval -eq $false -and @($read.ApproverSets).Count -eq 0 -and
                $request.State -in @("Approved", "RequestAvailable")
        }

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

        # ====================================================================
        # Copy-SafeguardAccessPolicy and New-SafeguardEntitlement -CopyAccessPolicy
        # ====================================================================
        $names = $Context.SuiteData["CopyNames"]
        $richId = $Context.SuiteData["CopyRichId"]
        $sessionId = $Context.SuiteData["CopySessionId"]
        $failsId = $Context.SuiteData["CopyFailsId"]
        $srcAId = $Context.SuiteData["CopySrcAId"]
        $targetId = $Context.SuiteData["CopyTargetId"]
        $subCollections = @("ApproverSets", "Reviewers", "NotificationContacts", "ReasonCodes", "ScopeItems")
        $notCompared = @("Id", "Name", "RoleId", "RoleName", "RolePriority", "Priority", "CreatedDate", "CreatedByUserId",
                         "CreatedByUserDisplayName", "IsExpired", "AccountCount", "AssetCount", "AccountGroupCount",
                         "AssetGroupCount", "InvalidConnectionPolicy")

        # Canonical JSON of a policy's configuration read independently from the appliance:
        # every non-computed property plus each sub-collection endpoint, sorted by property name.
        function Get-PolicyConfiguration([int]$PolicyId) {
            $policy = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$PolicyId"
            $canon = [ordered]@{}
            foreach ($prop in ($policy.PSObject.Properties.Name | Sort-Object)) {
                if ($prop -notin $notCompared) { $canon[$prop] = $policy.$prop }
            }
            foreach ($sub in $subCollections) {
                $canon["Sub_$sub"] = @(Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$PolicyId/$sub" | Where-Object { $null -ne $_ -and "$_" -ne "" })
            }
            $canon | ConvertTo-Json -Depth 100 -Compress
        }
        function Get-PolicyIdentity([int]$PolicyId) {
            $p = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$PolicyId"
            "$($p.Id)|$($p.Name)|$($p.RoleId)|$($p.Priority)"
        }
        function Get-RolePolicies([int]$RoleId) {
            @(Invoke-SafeguardMethod -Insecure Core GET AccessPolicies -Parameters @{ filter = "RoleId eq $RoleId"; fields = "Id,Name,Priority"; orderby = "Priority" } |
                Where-Object { $null -ne $_ -and $_.Id })
        }

        $Context.SuiteData["RichBefore"] = Get-PolicyConfiguration $richId
        $Context.SuiteData["SessionBefore"] = Get-PolicyConfiguration $sessionId
        $Context.SuiteData["RichIdentityBefore"] = Get-PolicyIdentity $richId
        $Context.SuiteData["SessionIdentityBefore"] = Get-PolicyIdentity $sessionId

        Test-SgPsAssert "Get-SafeguardPolicyAccount resolves an asset-qualified account name" {
            $qualified = "$($Context.SuiteData['TestAsset'])\$($Context.SuiteData['TestAccount'])"
            $found = Get-SafeguardPolicyAccount -Insecure -AccountToGet $qualified.ToUpperInvariant()
            $found.Id -eq $Context.SuiteData["AccountId"] -and $found.Asset.Id -eq $Context.SuiteData["AssetId"]
        }
        Test-SgPsAssertThrows "Get-SafeguardPolicyAccount rejects malformed qualified names" {
            Get-SafeguardPolicyAccount -Insecure -AccountToGet "asset\account\extra"
        } -ExpectedMessage "expected format"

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
            (Get-RolePolicies $targetId).Count -eq 0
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
            $copy = Get-PolicyConfiguration $Context.SuiteData["RichCopyId"]
            if ($copy -ne $Context.SuiteData["RichBefore"]) { throw "Source: $($Context.SuiteData['RichBefore'])`nCopy: $copy" }
            $true
        }
        Test-SgPsAssert "Source policy Id, owner, priority, and configuration are unchanged" {
            (Get-PolicyIdentity $richId) -eq $Context.SuiteData["RichIdentityBefore"] -and
                (Get-PolicyConfiguration $richId) -eq $Context.SuiteData["RichBefore"]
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
                (Get-PolicyConfiguration $richId) -eq $Context.SuiteData["RichBefore"]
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
            $list = Get-RolePolicies $targetId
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
            $list = Get-RolePolicies $targetId
            $copies.Count -eq 2 -and $copies[0].Name -eq "Lab-$($names['Rich'])-2" -and $copies[1].Name -eq "Lab-$($names['Session'])-2" -and
                $list.Count -eq 3 -and $list[1].Id -eq $copies[0].Id -and $list[2].Id -eq $copies[1].Id
        }
        Test-SgPsAssert "Multiple copies match their sources" {
            (Get-PolicyConfiguration $Context.SuiteData["MultiCopyIds"][0]) -eq $Context.SuiteData["RichBefore"] -and
                (Get-PolicyConfiguration $Context.SuiteData["MultiCopyIds"][1]) -eq $Context.SuiteData["SessionBefore"]
        }
        Test-SgPsAssert "Session source policy is unchanged" {
            (Get-PolicyIdentity $sessionId) -eq $Context.SuiteData["SessionIdentityBefore"] -and
                (Get-PolicyConfiguration $sessionId) -eq $Context.SuiteData["SessionBefore"]
        }

        # --- Qualified names from different entitlements in one call ---
        Test-SgPsAssert "Copy-SafeguardAccessPolicy copies policies from different entitlements in one call" {
            $copies = @(Copy-SafeguardAccessPolicy -Insecure "$($names['SrcA'])\$($names['Session'])", "$($names['SrcB'])\$($names['Rich'])" `
                            -TargetEntitlement $targetId -NameSuffix "-Q")
            $copies.Count -eq 2 -and $copies[0].Name -eq "$($names['Session'])-Q" -and
                $copies[1].Name -eq "$($names['Rich'].ToUpperInvariant())-Q" -and
                (Get-PolicyConfiguration $copies[0].Id) -eq $Context.SuiteData["SessionBefore"] -and
                (Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$($Context.SuiteData['CopyRichBId'])").RoleId -eq $Context.SuiteData["CopySrcBId"]
        }

        Test-SgPsAssertThrows "Copy-SafeguardAccessPolicy rejects two copies with the same final name" {
            Copy-SafeguardAccessPolicy -Insecure $richId, $Context.SuiteData["CopyRichBId"] -TargetEntitlement $targetId -NameSuffix "-3"
        } -ExpectedMessage "More than one copied access policy"

        # --- Partial failure: best effort, nothing rolled back ---
        Test-SgPsAssert "Copy-SafeguardAccessPolicy reports a partial failure without rolling back" {
            $before = (Get-RolePolicies $targetId).Count
            $caught = $null
            try { $null = Copy-SafeguardAccessPolicy -Insecure $sessionId, $failsId -TargetEntitlement $targetId -NameSuffix "-PF" }
            catch { $caught = $_ }
            if (-not $caught) { throw "Expected a partial-failure error" }
            $detail = $caught.TargetObject
            $after = Get-RolePolicies $targetId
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
            $list = Get-RolePolicies $out[0].Id
            $out.Count -eq 1 -and $out[0].Name -eq $names["NewEntl"] -and $out[0].Description -eq "Copied" -and
                $list.Count -eq 2 -and $list[0].Name -eq $names["Rich"] -and $list[1].Name -eq $names["Session"]
        }
        Test-SgPsAssert "New-SafeguardEntitlement copies match their sources" {
            $list = Get-RolePolicies $Context.SuiteData["NewEntlId"]
            (Get-PolicyConfiguration $list[0].Id) -eq $Context.SuiteData["RichBefore"] -and
                (Get-PolicyConfiguration $list[1].Id) -eq $Context.SuiteData["SessionBefore"] -and
                (Get-PolicyIdentity $richId) -eq $Context.SuiteData["RichIdentityBefore"]
        }

        Test-SgPsAssert "New-SafeguardEntitlement keeps the entitlement and successful copies on partial failure" {
            $caught = $null
            try { $null = New-SafeguardEntitlement -Insecure $names["NewEntlPartial"] -CopyAccessPolicy $sessionId, $failsId }
            catch { $caught = $_ }
            $role = @(Invoke-SafeguardMethod -Insecure Core GET Roles -Parameters @{ filter = "Name eq '$($names['NewEntlPartial'])'" } | Where-Object { $null -ne $_ -and $_.Id })
            if ($role.Count -eq 1) { $Context.SuiteData["CopyRoleIds"].Add([int]$role[0].Id) }
            if (-not $caught) { throw "Expected a partial-failure error" }
            $detail = $caught.TargetObject
            $list = if ($role.Count -eq 1) { Get-RolePolicies $role[0].Id } else { @() }
            $caught.FullyQualifiedErrorId -like "SafeguardAccessPolicyCopyIncomplete*" -and
                $detail.EntitlementCreated -and $detail.EntitlementId -eq $role[0].Id -and
                @($detail.Succeeded).Count -eq 1 -and @($detail.Failed).Count -eq 1 -and
                $list.Count -eq 1 -and $list[0].Id -eq $detail.Succeeded[0].NewId
        }

        # Run after the copy tests so scope changes cannot affect their source fixture.
        function Get-ScopeItemKeys($Items) {
            ($Items | ForEach-Object { "$($_.ScopeItemType):$($_.Id)" } | Sort-Object) -join ","
        }
        function Get-NonScopePolicyConfiguration([int]$PolicyId) {
            $config = Get-PolicyConfiguration $PolicyId | ConvertFrom-Json -AsHashtable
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
        $twinBefore = Get-PolicyConfiguration $twinId

        Test-SgPsAssert "Set-SafeguardAccessPolicyScopeItem resolves mixed IDs, names, and objects" {
            $updated = Set-SafeguardAccessPolicyScopeItem -Insecure $names["Rich"] -EntitlementToEdit $names["SrcA"] `
                -ScopeAccounts $Context.SuiteData["AccountId"], $scopeAccountName `
                -ScopeAssets $Context.SuiteData["TestAsset"] -ScopeAccountGroups $Context.SuiteData["TestAccountGroup"] `
                -ScopeAssetGroups $scopeGroup
            $updated.Id -eq $richId -and (Get-ScopeItemKeys $updated.ScopeItems) -eq $scopeExpected
        }
        Test-SgPsAssert "Mixed scope persists only on the entitlement-qualified policy" {
            $policy = Get-SafeguardAccessPolicy -Insecure $richId
            (Get-ScopeItemKeys $policy.ScopeItems) -eq $scopeExpected -and (Get-PolicyConfiguration $twinId) -eq $twinBefore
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
                (Get-PolicyIdentity $richId) -eq $Context.SuiteData["RichIdentityBefore"]
        }

        Test-SgPsAssertThrows "Set-SafeguardAccessPolicyScopeItem rejects an ambiguous policy name" {
            Set-SafeguardAccessPolicyScopeItem -Insecure $names["Rich"] -ScopeAssets $scopeAsset.Id
        } -ExpectedMessage "Access policy name '$($names['Rich'])' is ambiguous"
        Test-SgPsAssertThrows "Set-SafeguardAccessPolicyScopeItem rejects an ambiguous account name" {
            Set-SafeguardAccessPolicyScopeItem -Insecure $richId -ScopeAccounts $Context.SuiteData["TestAccount"]
        } -ExpectedMessage "Found 2 policy accounts matching"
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
                (Get-PolicyIdentity $richId) -eq $Context.SuiteData["RichIdentityBefore"]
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
            $config = Get-PolicyConfiguration $PolicyId | ConvertFrom-Json -AsHashtable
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
        $requestIdentityBefore = Get-PolicyIdentity $requestPolicyId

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
        } -ExpectedMessage "policy accounts matching"
        Test-SgPsAssertThrows "Access request replacement rejects an unknown session account" {
            Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $requestPolicyId -AccessRequestProperties $beforeErrors `
                -SessionAccessAccounts "$($Context.TestPrefix)_MissingAccount"
        } -ExpectedMessage "Unable to find policy account matching"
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
                (Get-PolicyIdentity $requestPolicyId) -ceq $requestIdentityBefore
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
