#Requires -Version 7.0
<#
.SYNOPSIS
    Shared fixtures and readback helpers for the access policy integration suites.

.DESCRIPTION
    Suites import this module by path in each phase that uses it. Fixture functions store
    object IDs and names in $Context.SuiteData and register cleanup for every object they create.
#>

$script:PolicySubCollections = @("ApproverSets", "Reviewers", "NotificationContacts", "ReasonCodes", "ScopeItems")
$script:PolicyNotCompared = @("Id", "Name", "RoleId", "RoleName", "RolePriority", "Priority", "CreatedDate", "CreatedByUserId",
    "CreatedByUserDisplayName", "IsExpired", "AccountCount", "AssetCount", "AccountGroupCount",
    "AssetGroupCount", "InvalidConnectionPolicy")

function New-SgPsPolicyBaseFixture {
    <#
    .SYNOPSIS
        Create the user, asset, account, account group, and entitlement used by access policy suites.

    .DESCRIPTION
        Sets UserId, AssetId, TestAsset, AccountId, TestAccount, AccountGroupId, TestAccountGroup,
        EntitlementId, and TestEntitlement in SuiteData. With -IncludeScopeFixture, also creates a
        second asset holding an account with the same name, and an asset group, and sets ScopeAsset,
        ScopeAccountId, and ScopeAssetGroup.

    .PARAMETER Context
        Test context.

    .PARAMETER IncludeScopeFixture
        Also create the second asset, its duplicate-named account, and an asset group.

    .EXAMPLE
        New-SgPsPolicyBaseFixture -Context $Context -IncludeScopeFixture
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Context,

        [switch]$IncludeScopeFixture
    )

    $prefix = $Context.TestPrefix
    $testEntitlement = "${prefix}_PolEntl"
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

    if (-not $IncludeScopeFixture) { return }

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
}

function New-SgPsPolicyCopyFixture {
    <#
    .SYNOPSIS
        Create the source and target entitlements and source policies used by copy and scope tests.

    .DESCRIPTION
        Requires New-SgPsPolicyBaseFixture first. Sets CopyNames, CopyRoleIds, CopySrcAId, CopySrcBId,
        CopyTargetId, CopyReasonId, CopyApproversId, CopyEmptiedId, CopyRichId, CopySessionId,
        CopyRichBId, and CopyFailsId in SuiteData.

    .PARAMETER Context
        Test context.

    .EXAMPLE
        New-SgPsPolicyCopyFixture -Context $Context
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Context
    )

    $prefix = $Context.TestPrefix
    $userId = $Context.SuiteData["UserId"]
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
    Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($emptied.Id)/Members/Add" -JsonBody "[{`"Id`":$userId}]" | Out-Null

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
        ApproverSets = @(@{ RequiredApprovers = 1; Approvers = @(@{ Id = $userId; PrincipalKind = "User" }, @{ Id = $approvers.Id; PrincipalKind = "Group" }) })
        Reviewers = @(@{ Id = $userId; PrincipalKind = "User" })
        NotificationContacts = @(@{ ContactType = "ApprovalEscalation"; ContactAddress = "copytest@example.com" })
        ReasonCodes = @(@{ Id = $reason.Id; Name = $reason.Name; Description = $reason.Description })
        ScopeItems = @(@{ Id = $Context.SuiteData["AccountId"]; ScopeItemType = "Account" }, @{ Id = $Context.SuiteData["AccountGroupId"]; ScopeItemType = "AccountGroup" }, @{ Id = $Context.SuiteData["AssetId"]; ScopeItemType = "Asset" })
    }
    $Context.SuiteData["CopyRichId"] = (Invoke-SafeguardMethod -Insecure Core POST AccessPolicies -Body $rich).Id

    $session = @{
        Name = $Context.SuiteData["CopyNames"]["Session"]; RoleId = $Context.SuiteData["CopySrcAId"]
        AccessRequestProperties = @{ AccessRequestType = "Ssh"; SessionAccessAccountType = "UserSupplied" }
        SessionProperties = @{ RdpShowWallpaper = $false }
        ApproverProperties = @{ RequireApproval = $false }
        ScopeItems = @(@{ Id = $Context.SuiteData["AssetId"]; ScopeItemType = "Asset" })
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
    Invoke-SafeguardMethod -Insecure Core POST "UserGroups/$($emptied.Id)/Members/Remove" -JsonBody "[{`"Id`":$userId}]" | Out-Null
}

function Get-SgPsPolicyConfiguration {
    <#
    .SYNOPSIS
        Canonical JSON of a policy's configuration read independently from the appliance.

    .DESCRIPTION
        Includes every non-computed property plus each sub-collection endpoint, sorted by property name.

    .PARAMETER PolicyId
        Access policy ID.

    .EXAMPLE
        Get-SgPsPolicyConfiguration 12
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, Position = 0)]
        [int]$PolicyId
    )

    $policy = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$PolicyId"
    $canon = [ordered]@{}
    foreach ($prop in ($policy.PSObject.Properties.Name | Sort-Object)) {
        if ($prop -notin $script:PolicyNotCompared) { $canon[$prop] = $policy.$prop }
    }
    foreach ($sub in $script:PolicySubCollections) {
        $canon["Sub_$sub"] = @(Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$PolicyId/$sub" | Where-Object { $null -ne $_ -and "$_" -ne "" })
    }
    $canon | ConvertTo-Json -Depth 100 -Compress
}

function Get-SgPsPolicyIdentity {
    <#
    .SYNOPSIS
        Policy Id, name, owning entitlement, and priority as one comparable string.

    .PARAMETER PolicyId
        Access policy ID.

    .EXAMPLE
        Get-SgPsPolicyIdentity 12
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, Position = 0)]
        [int]$PolicyId
    )

    $p = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$PolicyId"
    "$($p.Id)|$($p.Name)|$($p.RoleId)|$($p.Priority)"
}

function Get-SgPsRolePolicy {
    <#
    .SYNOPSIS
        Policies owned by an entitlement, in priority order.

    .PARAMETER RoleId
        Entitlement ID.

    .EXAMPLE
        Get-SgPsRolePolicy 7
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory, Position = 0)]
        [int]$RoleId
    )

    Invoke-SafeguardMethod -Insecure Core GET AccessPolicies -Parameters @{ filter = "RoleId eq $RoleId"; fields = "Id,Name,Priority"; orderby = "Priority" } |
        Where-Object { $null -ne $_ -and $_.Id }
}

Export-ModuleMember -Function New-SgPsPolicyBaseFixture, New-SgPsPolicyCopyFixture, Get-SgPsPolicyConfiguration,
    Get-SgPsPolicyIdentity, Get-SgPsRolePolicy
