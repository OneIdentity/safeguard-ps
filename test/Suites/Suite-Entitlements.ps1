@{
    Name        = "Entitlements"
    Description = "Tests entitlement CRUD and member management"
    Modules     = @("entitlements")
    SetupModules = @("groups", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = $Context.TestPrefix
        $testEntitlement = "${prefix}_Entl1"
        $testEntitlement2 = "${prefix}_Entl2"
        $testUser = "${prefix}_EntlUser"
        $testGroup = "${prefix}_EntlGrp"

        # Pre-cleanup
        Remove-SgPsStaleTestObject -Collection "Roles" -Name $testEntitlement
        Remove-SgPsStaleTestObject -Collection "Roles" -Name $testEntitlement2
        Remove-SgPsStaleTestObject -Collection "UserGroups" -Name $testGroup
        Remove-SgPsStaleTestObject -Collection "Users" -Name $testUser

        $Context.SuiteData["TestEntitlement"] = $testEntitlement
        $Context.SuiteData["TestEntitlement2"] = $testEntitlement2

        # Create a user and group for entitlement membership tests
        $secPwd = ConvertTo-SecureString "Entl1234!xyzABC" -AsPlainText -Force
        $user = New-SafeguardUser -Insecure -Provider -1 -NewUserName $testUser -Password $secPwd
        $Context.SuiteData["UserId"] = $user.Id
        $Context.SuiteData["TestUser"] = $testUser
        Register-SgPsTestCleanup -Description "Delete entitlement test user" -Action {
            param($Ctx)
            Remove-SafeguardUser -Insecure $Ctx.SuiteData["UserId"] | Out-Null
        }

        $group = New-SafeguardUserGroup -Insecure $testGroup
        $Context.SuiteData["GroupId"] = $group.Id
        $Context.SuiteData["TestGroup"] = $testGroup

        Register-SgPsTestCleanup -Description "Delete entitlement test group" -Action {
            param($Ctx)
            try { Remove-SafeguardUserGroup -Insecure $Ctx.SuiteData['GroupId'] } catch {}
        }
        $Context.SuiteData["PagingGroups"] = [System.Collections.Generic.List[object]]::new()
        Register-SgPsTestCleanup -Description "Delete membership paging groups" -Action {
            param($Ctx)
            foreach ($item in $Ctx.SuiteData["PagingGroups"]) {
                Remove-SafeguardUserGroup -Insecure $item.Id | Out-Null
            }
        }
        for ($i = 0; $i -lt 101; $i++) {
            $item = New-SafeguardUserGroup -Insecure "${prefix}_MemberPage$i"
            $Context.SuiteData["PagingGroups"].Add($item)
        }
        $pagingRole = New-SafeguardEntitlement -Insecure "${prefix}_MemberPages" -MemberGroups $Context.SuiteData["PagingGroups"].Id
        $Context.SuiteData["PagingRoleId"] = $pagingRole.Id
        Register-SgPsTestCleanup -Description "Delete membership paging entitlement" -Action {
            param($Ctx)
            Remove-SafeguardEntitlement -Insecure $Ctx.SuiteData["PagingRoleId"] | Out-Null
            $count = Invoke-SafeguardMethod -Insecure Core GET Roles -Parameters @{ filter = "Id eq $($Ctx.SuiteData['PagingRoleId'])"; count = $true }
            if ($count -ne 0) { throw "Membership paging entitlement was not deleted" }
        }
    }

    Execute = {
        param($Context)

        $testEntitlement = $Context.SuiteData["TestEntitlement"]
        $testEntitlement2 = $Context.SuiteData["TestEntitlement2"]

        # --- Get-SafeguardEntitlement (list) ---
        Test-SgPsAssert "Get-SafeguardEntitlement lists entitlements" {
            $entitlements = Get-SafeguardEntitlement -Insecure
            $null -ne $entitlements
        }

        # --- New-SafeguardEntitlement ---
        Test-SgPsAssert "New-SafeguardEntitlement creates an entitlement" {
            $entl = New-SafeguardEntitlement -Insecure $testEntitlement -Description "Test entitlement"
            $Context.SuiteData["EntitlementId"] = $entl.Id

            Register-SgPsTestCleanup -Description "Delete entitlement $testEntitlement" -Action {
                param($Ctx)
                try { Remove-SafeguardEntitlement -Insecure $Ctx.SuiteData['EntitlementId'] } catch {}
            }
            $entl.Name -eq $testEntitlement
        }

        # --- New-SafeguardEntitlement without CopyAccessPolicy ---
        Test-SgPsAssert "New-SafeguardEntitlement without CopyAccessPolicy returns one entitlement with no policies" {
            $out = @(Get-SafeguardEntitlement -Insecure $Context.SuiteData["EntitlementId"])
            $policies = @(Invoke-SafeguardMethod -Insecure Core GET AccessPolicies `
                            -Parameters @{ filter = "RoleId eq $($Context.SuiteData['EntitlementId'])"; fields = "Id" } | Where-Object { $null -ne $_ -and $_.Id })
            $out.Count -eq 1 -and $out[0].Description -eq "Test entitlement" -and $policies.Count -eq 0
        }
        Test-SgPsAssert "New-SafeguardEntitlement without CopyAccessPolicy emits a single object" {
            $out = @(New-SafeguardEntitlement -Insecure $testEntitlement2)
            $Context.SuiteData["Entitlement2Id"] = $out[0].Id
            Register-SgPsTestCleanup -Description "Delete entitlement $testEntitlement2 (single output check)" -Action {
                param($Ctx)
                try { Remove-SafeguardEntitlement -Insecure $Ctx.SuiteData['Entitlement2Id'] } catch {}
            }
            $ok = $out.Count -eq 1 -and $out[0].Name -eq $testEntitlement2
            Remove-SafeguardEntitlement -Insecure $out[0].Id | Out-Null
            $ok
        }

        # --- Get-SafeguardEntitlement by ID ---
        Test-SgPsAssert "Get-SafeguardEntitlement by ID" {
            $entl = Get-SafeguardEntitlement -Insecure $Context.SuiteData["EntitlementId"]
            $entl.Name -eq $testEntitlement
        }

        # --- Get-SafeguardEntitlement by Name ---
        Test-SgPsAssert "Get-SafeguardEntitlement by Name" {
            $entl = Get-SafeguardEntitlement -Insecure $testEntitlement
            $entl.Id -eq $Context.SuiteData["EntitlementId"]
        }

        # --- Get-SafeguardEntitlement with Fields ---
        Test-SgPsAssert "Get-SafeguardEntitlement with Fields" {
            $entl = Get-SafeguardEntitlement -Insecure $Context.SuiteData["EntitlementId"] -Fields "Id","Name","Description"
            $null -ne $entl.Id -and $null -ne $entl.Name
        }

        # --- Get-SafeguardEntitlementMember ---
        Test-SgPsAssert "Entitlement member getter emits no objects for empty membership" {
            @(Get-SafeguardEntitlementMember -Insecure $Context.SuiteData["EntitlementId"]).Count -eq 0
        }

        Test-SgPsAssert "Entitlement member getter reads every assigned group across pages exactly once" {
            $id = $Context.SuiteData["PagingRoleId"]
            $count = Invoke-SafeguardMethod -Insecure Core GET "Roles/$id/Members" -Parameters @{ count = $true }
            $members = @(Get-SafeguardEntitlementMember -Insecure $id -Fields Id,PrincipalKind)
            $expected = ($Context.SuiteData["PagingGroups"].Id | Sort-Object) -join ","
            $count -eq 101 -and $members.Count -eq 101 -and
                (($members.Id | Sort-Object) -join ",") -eq $expected -and
                @($members | Where-Object PrincipalKind -ne "Group").Count -eq 0
        }

        # --- Edit-SafeguardEntitlement (attributes) ---
        Test-SgPsAssert "Edit-SafeguardEntitlement updates description" {
            $updated = Edit-SafeguardEntitlement -Insecure $Context.SuiteData["EntitlementId"] -Description "Updated description"
            $updated.Description -eq "Updated description"
        }

        # --- Edit-SafeguardEntitlement with object ---
        Test-SgPsAssert "Edit-SafeguardEntitlement with EntitlementObject" {
            $entl = Get-SafeguardEntitlement -Insecure $Context.SuiteData["EntitlementId"]
            $entl.Description = "Modified via object"
            $updated = Edit-SafeguardEntitlement -Insecure -EntitlementObject $entl
            $updated.Description -eq "Modified via object"
        }
        Test-SgPsAssert "Edit-SafeguardEntitlement changes persisted" {
            $readback = Get-SafeguardEntitlement -Insecure $Context.SuiteData["EntitlementId"]
            $readback.Description -eq "Modified via object"
        }

        # --- Add-SafeguardEntitlementMember (user) ---
        Test-SgPsAssert "Add-SafeguardEntitlementMember adds a user" {
            Add-SafeguardEntitlementMember -Insecure $Context.SuiteData["EntitlementId"] -Users $Context.SuiteData["TestUser"]
            $entl = Get-SafeguardEntitlement -Insecure $Context.SuiteData["EntitlementId"]
            $hasUser = @($entl.Members) | Where-Object { $_.Id -eq $Context.SuiteData["UserId"] }
            $null -ne $hasUser
        }

        # --- Add-SafeguardEntitlementMember (group) ---
        Test-SgPsAssert "Add-SafeguardEntitlementMember adds a group" {
            Add-SafeguardEntitlementMember -Insecure $Context.SuiteData["EntitlementId"] -Groups $Context.SuiteData["TestGroup"]
            $entl = Get-SafeguardEntitlement -Insecure $Context.SuiteData["EntitlementId"]
            $hasGroup = @($entl.Members) | Where-Object { $_.Id -eq $Context.SuiteData["GroupId"] }
            $null -ne $hasGroup
        }

        # --- Verify members via Get ---
        Test-SgPsAssert "Entitlement has user and group members" {
            $entl = Get-SafeguardEntitlement -Insecure $Context.SuiteData["EntitlementId"]
            $members = @($entl.Members)
            $hasUser = $members | Where-Object { $_.Id -eq $Context.SuiteData["UserId"] }
            $hasGroup = $members | Where-Object { $_.Id -eq $Context.SuiteData["GroupId"] }
            $null -ne $hasUser -and $null -ne $hasGroup
        }

        # --- Get-SafeguardEntitlementMember ---
        foreach ($selector in @($Context.SuiteData["EntitlementId"], $testEntitlement, @{ Id = $Context.SuiteData["EntitlementId"] })) {
            Test-SgPsAssert "Entitlement member getter preserves exact user/group assignments using $selector" {
                $id = $Context.SuiteData["EntitlementId"]
                $before = Invoke-SafeguardMethod -Insecure Core GET "Roles/$id/Members" -JsonOutput
                $members = @(Get-SafeguardEntitlementMember -Insecure $selector -Fields Id,PrincipalKind)
                $actual = ($members | ForEach-Object { "$($_.PrincipalKind):$($_.Id)" } | Sort-Object) -join ","
                $expected = "Group:$($Context.SuiteData['GroupId']),User:$($Context.SuiteData['UserId'])"
                $after = Invoke-SafeguardMethod -Insecure Core GET "Roles/$id/Members" -JsonOutput
                $members.Count -eq 2 -and $actual -eq $expected -and $before -ceq $after -and
                    @($members[0].PSObject.Properties.Name).Count -eq 2
            }
        }
        Test-SgPsAssert "Entitlement member getter accepts explicit connection details" {
            $members = @(Get-SafeguardEntitlementMember -Appliance $Context.Appliance -AccessToken $SafeguardSession.AccessToken `
                -Insecure $Context.SuiteData["EntitlementId"] -Fields Id)
            $members.Count -eq 2 -and $Context.SuiteData["UserId"] -in $members.Id -and $Context.SuiteData["GroupId"] -in $members.Id
        }
        Test-SgPsAssertThrows "Entitlement member getter rejects a missing name" {
            Get-SafeguardEntitlementMember -Insecure "$($Context.TestPrefix)_MissingEntitlement"
        } -ExpectedMessage "Unable to find"
        Test-SgPsAssertThrows "Entitlement member getter propagates a nonexistent ID" {
            Get-SafeguardEntitlementMember -Insecure ([int]::MaxValue)
        } -ExpectedMessage "404"
        Test-SgPsAssertThrows "Entitlement member getter rejects invalid identity fields" {
            Get-SafeguardEntitlementMember -Insecure $Context.SuiteData["EntitlementId"] -Fields NotAnIdentityField
        } -ExpectedMessage "70002"
        Test-SgPsAssert "Entitlement member expansion merges direct and group grants for one user" {
            $id = $Context.SuiteData["EntitlementId"]; $userId = $Context.SuiteData["UserId"]; $groupId = $Context.SuiteData["GroupId"]
            $groupEmpty = @(Invoke-SafeguardMethod -Insecure Core GET "UserGroups/$groupId/Members" -Parameters @{ fields = "Id" } | ForEach-Object { $_ } | Where-Object Id).Count -eq 0
            Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$groupId/Members/Add" -Body @(@{ Id = $userId }) | Out-Null
            try {
                $users = @(Get-SafeguardEntitlementMember -Insecure $id -ResolveGroups)
            } finally {
                Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$groupId/Members/Remove" -Body @(@{ Id = $userId }) | Out-Null
            }
            $grants = @($users[0].Grants)
            $groupEmpty -and $users.Count -eq 1 -and $users[0].Id -eq $userId -and $grants.Count -eq 2 -and
                $grants[0].Source -eq "Direct" -and $null -eq $grants[0].GroupId -and
                $grants[1].Source -eq "Group" -and $grants[1].GroupId -eq $groupId -and
                @($grants | Where-Object { $_.Role -ne "EntitlementMember" -or $_.EntitlementId -ne $id }).Count -eq 0 -and
                (@(Get-SafeguardEntitlementMember -Insecure $id -ResolveGroups -Fields Id).Id -join ",") -eq "$userId" -and
                @(Get-SafeguardEntitlementMember -Insecure $id -ResolveGroups)[0].Grants.Count -eq 1
        }

        # --- Remove-SafeguardEntitlementMember (user) ---
        Test-SgPsAssert "Remove-SafeguardEntitlementMember removes a user" {
            Remove-SafeguardEntitlementMember -Insecure $Context.SuiteData["EntitlementId"] -Users $Context.SuiteData["TestUser"]
            $entl = Get-SafeguardEntitlement -Insecure $Context.SuiteData["EntitlementId"]
            $hasUser = @($entl.Members) | Where-Object { $_.Id -eq $Context.SuiteData["UserId"] }
            $null -eq $hasUser
        }

        # --- Remove-SafeguardEntitlementMember (group) ---
        Test-SgPsAssert "Remove-SafeguardEntitlementMember removes a group" {
            Remove-SafeguardEntitlementMember -Insecure $Context.SuiteData["EntitlementId"] -Groups $Context.SuiteData["TestGroup"]
            $entl = Get-SafeguardEntitlement -Insecure $Context.SuiteData["EntitlementId"]
            $hasGroup = @($entl.Members) | Where-Object { $_.Id -eq $Context.SuiteData["GroupId"] }
            $null -eq $hasGroup
        }

        # --- Get-SafeguardEntitlementMember after removals ---
        Test-SgPsAssert "Entitlement member getter observes persisted member removals" {
            $id = $Context.SuiteData["EntitlementId"]
            $count = Invoke-SafeguardMethod -Insecure Core GET "Roles/$id/Members" -Parameters @{ count = $true }
            $count -eq 0 -and @(Get-SafeguardEntitlementMember -Insecure $id).Count -eq 0
        }

        # --- New-SafeguardEntitlement (second, for remove test) ---
        Test-SgPsAssert "New-SafeguardEntitlement second entitlement" {
            $entl2 = New-SafeguardEntitlement -Insecure $testEntitlement2
            $Context.SuiteData["Entitlement2Id"] = $entl2.Id

            Register-SgPsTestCleanup -Description "Delete entitlement $testEntitlement2" -Action {
                param($Ctx)
                try { Remove-SafeguardEntitlement -Insecure $Ctx.SuiteData['Entitlement2Id'] } catch {}
            }
            $entl2.Name -eq $testEntitlement2
        }

        # --- Remove-SafeguardEntitlement ---
        Test-SgPsAssert "Remove-SafeguardEntitlement deletes an entitlement" {
            Remove-SafeguardEntitlement -Insecure $Context.SuiteData["Entitlement2Id"]
            $remaining = Get-SafeguardEntitlement -Insecure
            $list = @($remaining)
            -not ($list | Where-Object { $_.Id -eq $Context.SuiteData["Entitlement2Id"] })
        }
    }

    Cleanup = {
        param($Context)
    }
}
