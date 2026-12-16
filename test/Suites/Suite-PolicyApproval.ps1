@{
    Name        = "Access Policy Approval"
    Description = "Tests access policy approval sets, hourly restrictions, and expiration, including their effect on real requests"
    Modules     = @("policies", "requests")
    SetupModules = @("assets", "entitlements", "groups", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        Import-Module (Join-Path (Join-Path $Context.TestRoot "Suites") "PolicyTestHelpers.psm1")
        New-SgPsPolicyBaseFixture -Context $Context -IncludeScopeFixture
    }

    Execute = {
        param($Context)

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
    }

    Cleanup = {
        param($Context)
    }
}
