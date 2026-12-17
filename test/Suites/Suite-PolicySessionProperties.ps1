@{
    Name        = "Access Policy Session Properties"
    Description = "Session replacement, RDP overlays and reference resolution, API validation, and Add/Edit compatibility"
    Modules     = @("policies", "requests")
    SetupModules = @("assets", "directories", "entitlements", "safeguard-ps", "sessionjoin", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = "$($Context.TestPrefix)_SessionProps"
        $Context.SuiteData["Names"] = @{
            Role = "${prefix}_Role"; OtherRole = "${prefix}_OtherRole"; User = "${prefix}_Approver"
            Host = "${prefix}_Host"; OtherHost = "${prefix}_OtherHost"
            Account = "${prefix}_Login"; Shared = "${prefix}_Shared"
            App = "${prefix}_App"; Desktop = "${prefix}_Desktop"
            ErrorApp = "${prefix}_ErrorApp"; ErrorDesktop = "${prefix}_ErrorDesktop"; Password = "${prefix}_Password"
            Dir = "${prefix}_Dir"; DirLogin = "${prefix}_DirLogin"; Domain = "$($prefix.ToLowerInvariant())dir.test"
        }
        $names = $Context.SuiteData["Names"]
        foreach ($key in "App", "Desktop", "ErrorApp", "ErrorDesktop", "Password") {
            Remove-SgPsStaleTestObject -Collection AccessPolicies -Name $names[$key]
        }
        Remove-SgPsStaleTestObject -Collection Roles -Name $names.Role
        Remove-SgPsStaleTestObject -Collection Roles -Name $names.OtherRole
        foreach ($key in "Host", "OtherHost", "Dir") {
            Remove-SgPsStaleTestObject -Collection Assets -Name $names[$key]
        }
        Remove-SgPsStaleTestObject -Collection Users -Name $names.User

        $user = New-SafeguardUser -Insecure -Provider -1 -NewUserName $names.User `
            -Password (ConvertTo-SecureString "SessionProps123!xyzABC" -AsPlainText -Force)
        $Context.SuiteData["UserId"] = $user.Id
        Register-SgPsTestCleanup -Description "Delete session property approver" -Action {
            param($Ctx)
            Remove-SafeguardUser -Insecure $Ctx.SuiteData["UserId"]
        }

        foreach ($key in "Host", "OtherHost") {
            $asset = New-SafeguardAsset -Insecure -DisplayName $names[$key] -Platform 547 `
                -NetworkAddress "$($names[$key].ToLowerInvariant()).example.invalid" `
                -ServiceAccountCredentialType None -NoSshHostKeyDiscovery
            $Context.SuiteData[$key] = $asset
            $assetId = $asset.Id
            Register-SgPsTestCleanup -Description "Delete session property asset $key" -Action ({
                param($Ctx)
                Remove-SafeguardAsset -Insecure $assetId
            }.GetNewClosure())

            $account = New-SafeguardAssetAccount -Insecure -ParentAsset $asset.Id -NewAccountName $names.Shared
            $Context.SuiteData["${key}Shared"] = $account
            $accountId = $account.Id
            Register-SgPsTestCleanup -Description "Delete session property shared account $key" -Action ({
                param($Ctx)
                Remove-SafeguardAssetAccount -Insecure -AccountToDelete $accountId
            }.GetNewClosure())
        }
        $account = New-SafeguardAssetAccount -Insecure -ParentAsset $Context.SuiteData["Host"].Id -NewAccountName $names.Account
        $Context.SuiteData["Account"] = $account
        Register-SgPsTestCleanup -Description "Delete session property login account" -Action {
            param($Ctx)
            Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData["Account"].Id
        }

        # New-SafeguardAsset cannot create directory assets, so use the generic "Other Directory" platform directly.
        $dirAsset = Invoke-SafeguardMethod -Insecure Core POST Assets -Body @{
            Name = $names.Dir; AssetPartitionId = -1; PlatformId = 553; NetworkAddress = $names.Domain
            DirectoryAssetProperties = @{ DomainName = $names.Domain; Domains = @(@{ DomainName = $names.Domain }) }
            ConnectionProperties = @{ ServiceAccountCredentialType = "None" }
        }
        $Context.SuiteData["Dir"] = $dirAsset
        Register-SgPsTestCleanup -Description "Delete session property directory" -Action {
            param($Ctx)
            Remove-SafeguardAsset -Insecure $Ctx.SuiteData["Dir"].Id
        }
        $Context.SuiteData["DirLogin"] = New-SafeguardDirectoryAccount -Insecure $dirAsset.Id $names.DirLogin
        Register-SgPsTestCleanup -Description "Delete session property directory login" -Action {
            param($Ctx)
            Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData["DirLogin"].Id
        }

        $role = New-SafeguardEntitlement -Insecure $names.Role -MemberUsers $user.Id
        $Context.SuiteData["RoleId"] = $role.Id
        Register-SgPsTestCleanup -Description "Delete session property entitlement" -Action {
            param($Ctx)
            Remove-SafeguardEntitlement -Insecure $Ctx.SuiteData["RoleId"]
        }
        $otherRole = New-SafeguardEntitlement -Insecure $names.OtherRole
        $Context.SuiteData["OtherRoleId"] = $otherRole.Id
        Register-SgPsTestCleanup -Description "Delete ambiguous session policy entitlement" -Action {
            param($Ctx)
            Remove-SafeguardEntitlement -Insecure $Ctx.SuiteData["OtherRoleId"]
        }

        foreach ($key in "App", "Desktop", "ErrorApp", "ErrorDesktop", "Password") {
            $parameters = @{
                Entitlement = $role.Id; Name = $names[$key]; Description = "Session property preservation"
                ScopeAccounts = @($account.Id); ApproverUsers = @($user.Id)
                AllowSimultaneousAccess = $true; MaximumSimultaneousReleases = 7; ChangePasswordAfterCheckin = $false
            }
            if ($key -in @("App", "ErrorApp")) {
                $policy = Add-SafeguardAccessPolicy -Insecure -AccessPolicyObject @{
                    Name = $names[$key]; RoleId = $role.Id; Description = $parameters.Description
                    ScopeItems = @(@{ Id = $account.Id; ScopeItemType = "Account" })
                    AccessRequestProperties = @{
                        AccessRequestType = "RemoteDesktopApplication"; AllowSimultaneousAccess = $true
                        MaximumSimultaneousReleases = 7; ChangePasswordAfterCheckin = $false
                    }
                    ApproverProperties = @{ RequireApproval = $true }
                    ApproverSets = @(@{ RequiredApprovers = 1; Approvers = @(@{ Id = $user.Id; PrincipalKind = "User" }) })
                    SessionProperties = @{
                        RdpShowWallpaper = $true
                        RemoteDesktopApplicationProperties = @{
                            ApplicationHostAssetId = $Context.SuiteData["Host"].Id; ApplicationHostAccountId = $account.Id
                            ApplicationHostLoginAccount = Get-SafeguardPolicyAccount -Insecure -AccountToGet $account.Id
                            ApplicationDisplayName = "Original application"; ApplicationProgram = "notepad.exe"
                            ApplicationCmdLine = "original arguments"
                        }
                    }
                }
            } else {
                $parameters.AccessRequestType = if ($key -eq "Password") { "Password" } else { "RDP" }
                $policy = Add-SafeguardAccessPolicy -Insecure @parameters
            }
            $Context.SuiteData["${key}Id"] = $policy.Id
            $policyId = $policy.Id
            Register-SgPsTestCleanup -Description "Delete session property policy $key" -Action ({
                param($Ctx)
                Remove-SafeguardAccessPolicy -Insecure $policyId
            }.GetNewClosure())
        }

        $policy = Get-SafeguardAccessPolicy -Insecure $Context.SuiteData["AppId"]
        $policy.RequesterProperties.RequireReasonComment = $true
        $policy.ReviewerProperties.RequiredReviewers = 1
        $policy.Reviewers = @(@{ Id = $user.Id; PrincipalKind = "User" })
        $policy.EmergencyAccessProperties.AllowEmergencyAccess = $true
        $policy.SessionProperties.RdpShowWallpaper = $true
        Edit-SafeguardAccessPolicy -Insecure -AccessPolicyObject $policy | Out-Null
        $Context.SuiteData["DesktopDefaults"] = Get-SafeguardAccessPolicySessionProperty -Insecure $Context.SuiteData["DesktopId"] |
            ConvertTo-Json -Depth 100 -Compress

    }

    Execute = {
        param($Context)

        $names = $Context.SuiteData["Names"]
        $appId = $Context.SuiteData["AppId"]
        $desktopId = $Context.SuiteData["DesktopId"]
        $errorAppId = $Context.SuiteData["ErrorAppId"]
        $errorDesktopId = $Context.SuiteData["ErrorDesktopId"]
        $hostAsset = $Context.SuiteData["Host"]
        $otherHost = $Context.SuiteData["OtherHost"]
        $account = $Context.SuiteData["Account"]
        $otherAccount = $Context.SuiteData["OtherHostShared"]

        $linkedRdpTests = @(
            "Access requests carry the policy wallpaper setting for the session module"
            "Connection leaves update independently using the stored partner value"
            "Copy preserves valid session connection references without changing the source"
            "API-shaped session connection fields persist without convenience lookups"
        )
        $connection = if (Test-SgPsRequires -Capability LinkedSpsRdp -Context $Context -TestName $linkedRdpTests) {
            Import-Module (Join-Path $PSScriptRoot "SessionTestHelpers.psm1")
            Get-SgPsTestLinkedRdpPolicy -PolicyId $Context.Environment.Sps.LinkedRdpPolicy
        }

        Remove-SgPsStaleTestObject -Collection AccessPolicies -Name "$($Context.TestPrefix)_AdvancedSession"
        Remove-SgPsStaleTestObject -Collection AccessPolicies -Name "$($Context.TestPrefix)_AdvancedWallpaper"
        $advanced = Add-SafeguardAccessPolicy -Insecure $Context.SuiteData["RoleId"] "$($Context.TestPrefix)_AdvancedSession" RDPApp `
            -ScopeAccounts $account.Id -RdpApplicationHostAsset $hostAsset.Id -RdpApplicationHostAccount $account.Id `
            -RdpApplicationDisplayName "Advanced application" `
            -RdpApplicationProgram "notepad.exe" -RdpApplicationCmdLine "advanced arguments"
        $advancedId = $advanced.Id
        Register-SgPsTestCleanup -Description "Delete advanced session policy" -Action ({
            param($Ctx)
            Remove-SafeguardAccessPolicy -Insecure $advancedId | Out-Null
        }.GetNewClosure())
        $advancedBefore = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$advancedId"
        Test-SgPsAssert "Session convenience Add preserves seven RDP application mappings" {
            $rdp = $advancedBefore.SessionProperties.RemoteDesktopApplicationProperties
            $valid = $rdp.ApplicationHostAssetId -eq $hostAsset.Id -and $rdp.ApplicationHostAccountId -eq $account.Id -and
                $rdp.ApplicationDisplayName -eq "Advanced application" -and [string]::IsNullOrEmpty($rdp.ApplicationAlias) -and
                $rdp.ApplicationProgram -eq "notepad.exe" -and $rdp.ApplicationCmdLine -eq "advanced arguments"
            if (-not $valid) { throw "Unexpected session settings: $($advancedBefore.SessionProperties | ConvertTo-Json -Depth 100 -Compress)" }
            $valid
        }
        Test-SgPsAssert "RDP alias replaces the program through existing leaf mappings" {
            Edit-SafeguardAccessPolicy -Insecure $advancedId -RdpApplicationProgram "" -RdpApplicationCmdLine "" -RdpApplicationAlias "advanced-alias" | Out-Null
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$advancedId"
            $read.SessionProperties.RemoteDesktopApplicationProperties.ApplicationAlias -eq "advanced-alias" -and
                [string]::IsNullOrEmpty($read.SessionProperties.RemoteDesktopApplicationProperties.ApplicationProgram)
        }
        $advancedBefore = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$advancedId"
        $rdpBefore = $advancedBefore.SessionProperties.RemoteDesktopApplicationProperties | ConvertTo-Json -Depth 100 -Compress
        # A dedicated account keeps access requests from matching the suite's other RDP policies.
        # Requests require a stored password; this account belongs to a disposable non-routable asset.
        Set-SafeguardAssetAccountPassword -Insecure -AccountToSet $otherAccount.Id `
            -NewPassword (ConvertTo-SecureString "Wallpaper123!xyzABC" -AsPlainText -Force) | Out-Null
        $wallpaperParameters = @{ ScopeAccounts = @($otherAccount.Id); RdpShowWallpaper = $true }
        if ($connection) {
            $wallpaperParameters.SessionModuleConnectionId = $connection.SessionModuleConnectionId
            $wallpaperParameters.SessionConnectionPolicyRef = $connection.Id
        }
        $wallpaperPolicy = Add-SafeguardAccessPolicy -Insecure $Context.SuiteData["RoleId"] "$($Context.TestPrefix)_AdvancedWallpaper" RDP `
            @wallpaperParameters
        $wallpaperId = $wallpaperPolicy.Id
        Register-SgPsTestCleanup -Description "Delete advanced wallpaper policy" -Action ({
            param($Ctx)
            Remove-SafeguardAccessPolicy -Insecure $wallpaperId | Out-Null
        }.GetNewClosure())
        Test-SgPsAssert "Desktop Add persists explicit true wallpaper" {
            (Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$wallpaperId").SessionProperties.RdpShowWallpaper -eq $true
        }
        Test-SgPsAssert "Explicit false wallpaper updates a leaf and omission preserves it and RDP settings" {
            Edit-SafeguardAccessPolicy -Insecure $wallpaperId -RdpShowWallpaper $false | Out-Null
            Edit-SafeguardAccessPolicy -Insecure $wallpaperId -Description "Wallpaper omission" | Out-Null
            Edit-SafeguardAccessPolicy -Insecure $advancedId -RdpShowWallpaper $false | Out-Null
            Edit-SafeguardAccessPolicy -Insecure $advancedId -Description "Session leaf preservation" | Out-Null
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$advancedId"
            (Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$wallpaperId").SessionProperties.RdpShowWallpaper -eq $false -and
                $read.SessionProperties.RdpShowWallpaper -eq $false -and
                ($read.SessionProperties.RemoteDesktopApplicationProperties | ConvertTo-Json -Depth 100 -Compress) -eq $rdpBefore
        }
        if ($connection) {
            Test-SgPsAssert $linkedRdpTests[0] {
                $token = Connect-SgPsTestUser -Username $names.User -Password "SessionProps123!xyzABC"
                $userConnection = @{ Appliance = $Context.Appliance; AccessToken = $token; Insecure = $true }
                Register-SgPsTestCleanup -Description "Disconnect wallpaper requester" -Action ({
                    param($Ctx)
                    Disconnect-Safeguard @userConnection
                }.GetNewClosure())
                $observed = foreach ($show in $true, $false) {
                    Edit-SafeguardAccessPolicy -Insecure $wallpaperId -RdpShowWallpaper $show | Out-Null
                    $request = New-SafeguardAccessRequest @userConnection -AssetToUse $otherHost.Id -AccountToUse $otherAccount.Id `
                        -AccessRequestType RDP -AllFields -NoClipboard
                    try {
                        $requestRead = Invoke-SafeguardMethod @userConnection Core GET "AccessRequests/$($request.Id)"
                        $requestRead.AccessRequestType -eq "RemoteDesktop" -and $requestRead.SessionRdpShowWallpaper -eq $show
                    } finally {
                        Close-SafeguardAccessRequest @userConnection $request.Id | Out-Null
                    }
                }
                @($observed | Where-Object { $_ -eq $true }).Count -eq 2
            }
        }
        if ($connection) {
            Test-SgPsAssert $linkedRdpTests[1] {
                Edit-SafeguardAccessPolicy -Insecure $advancedId -SessionModuleConnectionId $connection.SessionModuleConnectionId | Out-Null
                Edit-SafeguardAccessPolicy -Insecure $advancedId -SessionConnectionPolicyRef $connection.Id | Out-Null
                $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$advancedId"
                $read.SessionProperties.SessionModuleConnectionId -eq $connection.SessionModuleConnectionId -and
                    $read.SessionProperties.SessionConnectionPolicyRef -eq $connection.Id -and
                    $read.InvalidConnectionPolicy -eq $false -and
                    ($read.SessionProperties.RemoteDesktopApplicationProperties | ConvertTo-Json -Depth 100 -Compress) -eq $rdpBefore
            }
            Test-SgPsAssert $linkedRdpTests[2] {
                $source = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$advancedId" -JsonOutput
                $copy = Copy-SafeguardAccessPolicy -Insecure $advancedId -TargetEntitlement $Context.SuiteData["OtherRoleId"]
                $copyId = $copy.Id
                Register-SgPsTestCleanup -Description "Delete advanced session copy" -Action ({
                    param($Ctx)
                    Remove-SafeguardAccessPolicy -Insecure $copyId | Out-Null
                }.GetNewClosure())
                $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$copyId"
                $read.SessionProperties.SessionModuleConnectionId -eq $connection.SessionModuleConnectionId -and
                    $read.SessionProperties.SessionConnectionPolicyRef -eq $connection.Id -and
                    ($read.SessionProperties.RemoteDesktopApplicationProperties | ConvertTo-Json -Depth 100 -Compress) -eq $rdpBefore -and
                    (Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$advancedId" -JsonOutput) -eq $source
            }
        }
        Test-SgPsAssert "Null connection ID and empty reference clear only those leaves" {
            Edit-SafeguardAccessPolicy -Insecure $advancedId -SessionModuleConnectionId $null -SessionConnectionPolicyRef "" | Out-Null
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$advancedId"
            $null -eq $read.SessionProperties.SessionModuleConnectionId -and
                $null -eq $read.SessionProperties.SessionConnectionPolicyRef -and $read.SessionProperties.RdpShowWallpaper -eq $false -and
                ($read.SessionProperties.RemoteDesktopApplicationProperties | ConvertTo-Json -Depth 100 -Compress) -eq $rdpBefore
        }
        Test-SgPsAssert "Invalid connection choice preserves actual API rejection or saved invalid status" {
            try {
                $updated = Edit-SafeguardAccessPolicy -Insecure $advancedId -SessionModuleConnectionId ([int]::MaxValue) -SessionConnectionPolicyRef "missing-policy"
            } catch {
                if ($_.Exception.Message -notmatch "Invalid|connection|700|600") { throw }
                return $true
            }
            $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$advancedId"
            $updated.InvalidConnectionPolicy -eq $true -and $read.InvalidConnectionPolicy -eq $true
        }
        $sshTest = "Advanced connection references support an actual SSH target session"
        if (Test-SgPsRequires -Capability SessionTarget -Context $Context -TestName $sshTest) {
            $sessionTarget = $Context.Environment.SessionTarget
            Test-SgPsAssert $sshTest {
                $target = Get-SafeguardPolicyAccount -Insecure -AssetToGet $sessionTarget.Asset -AccountToGet $sessionTarget.Account
                $sshConnection = Invoke-SafeguardMethod -Insecure Core GET "Cluster/SessionModules/ConnectionPolicies" |
                    Where-Object { $_.Protocol -eq "Ssh" -and -not $_.IsPolicyDisabled -and $_.PolicyCapabilities -contains "SppInitiated" } |
                    Select-Object -First 1
                if (-not $sshConnection) { throw "No enabled SPP-initiated SSH connection is provisioned" }
                Remove-SgPsStaleTestObject -Collection AccessPolicies -Name "$($Context.TestPrefix)_AdvancedSsh"
                $sshPolicy = Add-SafeguardAccessPolicy -Insecure $Context.SuiteData["RoleId"] "$($Context.TestPrefix)_AdvancedSsh" Ssh `
                    -ScopeAccounts $target.Id -ChangePasswordAfterCheckin $false `
                    -SessionModuleConnectionId $sshConnection.SessionModuleConnectionId -SessionConnectionPolicyRef $sshConnection.Id
                $sshPolicyId = $sshPolicy.Id
                Register-SgPsTestCleanup -Description "Delete advanced SSH policy" -Action ({
                    param($Ctx)
                    Remove-SafeguardAccessPolicy -Insecure $sshPolicyId | Out-Null
                }.GetNewClosure())
                $read = Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$sshPolicyId"
                if ($read.InvalidConnectionPolicy -or $read.SessionProperties.SessionConnectionPolicyRef -ne $sshConnection.Id) {
                    throw "SSH connection references were not valid on independent readback"
                }
                $token = Connect-SgPsTestUser -Username $names.User -Password "SessionProps123!xyzABC"
                $userConnection = @{ Appliance = $Context.Appliance; AccessToken = $token; Insecure = $true }
                Register-SgPsTestCleanup -Description "Disconnect SSH requester" -Action ({
                    param($Ctx)
                    Disconnect-Safeguard @userConnection
                }.GetNewClosure())
                $request = New-SafeguardAccessRequest @userConnection -AssetToUse $target.Asset.Id -AccountToUse $target.Id -AccessRequestType Ssh -AllFields -NoClipboard
                try {
                    $url = Get-SafeguardAccessRequestSshUrl @userConnection $request.Id
                    $python = $sessionTarget.Python
                    $clientScript = Join-Path $PSScriptRoot "..\TestData\PolicySshSession.py"
                    # Pass ticket-bearing data over stdin, never process arguments or logs.
                    $output = @{ ConnectionUri = $url } | ConvertTo-Json -Depth 100 -Compress | & $python $clientScript 2>&1
                    if ($LASTEXITCODE -ne 0 -or ($output -join "`n") -notmatch "^sgps-session-ok$") {
                        throw "SSH target command failed (exit $LASTEXITCODE): $($output -join '; ')"
                    }
                    # SPS brokers the credential, so WasCheckedOut stays false; the request's session record proves the launch.
                    $requestRead = Invoke-SafeguardMethod @userConnection Core GET "AccessRequests/$($request.Id)"
                    $requestRead.SessionModuleConnectionId -eq $sshConnection.SessionModuleConnectionId -and
                        $requestRead.SessionConnectionPolicyRef -eq $sshConnection.Id -and @($requestRead.Sessions).Count -ge 1
                } finally {
                    Close-SafeguardAccessRequest @userConnection $request.Id | Out-Null
                    $closed = Invoke-SafeguardMethod @userConnection Core GET "AccessRequests/$($request.Id)"
                    if ($closed.State -in @("PendingApproval", "RequestAvailable", "SessionInitialized")) { throw "SSH request was not closed" }
                }
            }
        }

        function Get-NonSessionConfiguration([int]$PolicyId) {
            $policy = Get-SafeguardAccessPolicy -Insecure $PolicyId
            $configuration = [ordered]@{}
            foreach ($name in ($policy.PSObject.Properties.Name | Sort-Object)) {
                if ($name -notin @("SessionProperties", "InvalidConnectionPolicy")) {
                    $configuration[$name] = $policy.$name
                }
            }
            foreach ($collection in "ScopeItems", "ApproverSets", "Reviewers", "NotificationContacts", "ReasonCodes") {
                $configuration["Sub_$collection"] = @(Invoke-SafeguardMethod -Insecure Core GET "AccessPolicies/$PolicyId/$collection")
            }
            $configuration | ConvertTo-Json -Depth 100 -Compress
        }

        Test-SgPsAssert "Add still persists complete API-shaped RDP application objects" {
            $policy = Get-SafeguardAccessPolicy -Insecure $appId
            $rdp = $policy.SessionProperties.RemoteDesktopApplicationProperties
            $policy.AccessRequestProperties.AccessRequestType -eq "RemoteDesktopApplication" -and
                $rdp.ApplicationHostAssetId -eq $hostAsset.Id -and $rdp.ApplicationHostAccountId -eq $account.Id -and
                $rdp.ApplicationDisplayName -eq "Original application" -and [string]::IsNullOrEmpty($rdp.ApplicationAlias) -and
                $rdp.ApplicationProgram -eq "notepad.exe" -and $rdp.ApplicationCmdLine -eq "original arguments"
        }
        Test-SgPsAssert "Session fixture has non-default unrelated settings to preserve" {
            $policy = Get-SafeguardAccessPolicy -Insecure $appId
            $policy.ScopeItems.Count -eq 1 -and $policy.ScopeItems[0].Id -eq $account.Id -and
                $policy.ApproverProperties.RequireApproval -eq $true -and $policy.ApproverSets[0].Approvers[0].Id -eq $Context.SuiteData["UserId"] -and
                $policy.ReviewerProperties.RequiredReviewers -eq 1 -and $policy.Reviewers[0].Id -eq $Context.SuiteData["UserId"] -and
                $policy.RequesterProperties.RequireReasonComment -eq $true -and $policy.EmergencyAccessProperties.AllowEmergencyAccess -eq $true -and
                $policy.AccessRequestProperties.MaximumSimultaneousReleases -eq 7 -and $policy.AccessRequestProperties.ChangePasswordAfterCheckin -eq $false
        }
        $nonSessionBefore = Get-NonSessionConfiguration $appId
        $initial = Get-SafeguardAccessPolicySessionProperty -Insecure $appId
        $initial.RdpShowWallpaper = $false

        Test-SgPsAssert "Session setter accepts a getter object by policy name and returns the complete updated policy" {
            $updated = Set-SafeguardAccessPolicySessionProperty -Insecure $names.App -SessionProperties $initial
            $updated.Id -eq $appId -and $updated.Name -eq $names.App -and
                $updated.SessionProperties.RdpShowWallpaper -eq $false -and $updated.ScopeItems[0].Id -eq $account.Id
        }
        Test-SgPsAssert "Every supplied v4 getter field persists, including nested fields and explicit false" {
            $readback = Get-SafeguardAccessPolicySessionProperty -Insecure $appId
            ($readback | ConvertTo-Json -Depth 100 -Compress) -ceq ($initial | ConvertTo-Json -Depth 100 -Compress)
        }

        $replacement = @{
            RdpShowWallpaper = $false
            RemoteDesktopApplicationProperties = @{
                ApplicationHostAssetId = $hostAsset.Id; ApplicationHostAccountId = $account.Id
                ApplicationHostLoginAccount = Get-SafeguardPolicyAccount -Insecure -AccountToGet $account.Id
                ApplicationDisplayName = "Replacement"; ApplicationProgram = "calc.exe"; ApplicationHostUserSupplied = $false
            }
        }
        Test-SgPsAssert "Session setter replaces the nested application object rather than merging old fields" {
            $updated = Set-SafeguardAccessPolicySessionProperty -Appliance $Context.Appliance -AccessToken $SafeguardSession.AccessToken `
                -Insecure $appId -SessionProperties $replacement
            $rdp = $updated.SessionProperties.RemoteDesktopApplicationProperties
            $rdp.ApplicationDisplayName -eq "Replacement" -and $rdp.ApplicationProgram -eq "calc.exe" -and
                [string]::IsNullOrEmpty($rdp.ApplicationAlias) -and [string]::IsNullOrEmpty($rdp.ApplicationCmdLine)
        }
        Test-SgPsAssert "Omitted application settings remain reset on independent readback" {
            $readback = Get-SafeguardAccessPolicySessionProperty -Insecure $appId
            $rdp = $readback.RemoteDesktopApplicationProperties
            $readback.RdpShowWallpaper -eq $false -and $rdp.ApplicationDisplayName -eq "Replacement" -and
                $rdp.ApplicationProgram -eq "calc.exe" -and $rdp.ApplicationHostUserSupplied -eq $false -and
                [string]::IsNullOrEmpty($rdp.ApplicationAlias) -and [string]::IsNullOrEmpty($rdp.ApplicationCmdLine)
        }

        $dirAsset = $Context.SuiteData["Dir"]
        $dirLogin = $Context.SuiteData["DirLogin"]
        function Test-ResolvedReference($Rdp, $Reference) {
            $Rdp.ApplicationHostAssetId -eq $Reference.ExpectedAsset -and $Rdp.ApplicationHostAsset.Id -eq $Reference.ExpectedAsset -and
                $Rdp.ApplicationHostAccountId -eq $Reference.ExpectedAccount -and $Rdp.ApplicationHostLoginAccount.Id -eq $Reference.ExpectedAccount -and
                $Rdp.ApplicationHostLoginAccount.Asset.Id -eq $Reference.ExpectedLoginAsset
        }
        foreach ($reference in @(
            @{ Label = "IDs"; Asset = $hostAsset.Id; Account = $account.Id; ExpectedAsset = $hostAsset.Id; ExpectedAccount = $account.Id; ExpectedLoginAsset = $hostAsset.Id }
            @{ Label = "names"; Asset = $names.Host; Account = $names.Account; ExpectedAsset = $hostAsset.Id; ExpectedAccount = $account.Id; ExpectedLoginAsset = $hostAsset.Id }
            @{ Label = "qualified names"; Asset = $names.OtherHost.ToUpperInvariant(); Account = "$($names.OtherHost)\$($names.Shared)"; ExpectedAsset = $otherHost.Id; ExpectedAccount = $otherAccount.Id; ExpectedLoginAsset = $otherHost.Id }
            @{ Label = "objects and network address"; Asset = $hostAsset.NetworkAddress; Account = @{ Id = $account.Id }; ExpectedAsset = $hostAsset.Id; ExpectedAccount = $account.Id; ExpectedLoginAsset = $hostAsset.Id }
            @{ Label = "a directory account ID"; Asset = $hostAsset.Id; Account = $dirLogin.Id; ExpectedAsset = $hostAsset.Id; ExpectedAccount = $dirLogin.Id; ExpectedLoginAsset = $dirAsset.Id }
            @{ Label = "a directory-qualified directory account"; Asset = $names.OtherHost; Account = "$($names.Dir)\$($names.DirLogin)"; ExpectedAsset = $otherHost.Id; ExpectedAccount = $dirLogin.Id; ExpectedLoginAsset = $dirAsset.Id }
            @{ Label = "a domain-qualified directory account name"; Asset = $hostAsset; Account = "$($names.Domain)\$($names.DirLogin)"; ExpectedAsset = $hostAsset.Id; ExpectedAccount = $dirLogin.Id; ExpectedLoginAsset = $dirAsset.Id }
        )) {
            Test-SgPsAssert "RDP convenience inputs resolve $($reference.Label) and return complete references" {
                $updated = Set-SafeguardAccessPolicySessionProperty -Insecure $appId -SessionProperties $replacement `
                    -RdpApplicationHostAsset $reference.Asset -RdpApplicationHostAccount $reference.Account
                Test-ResolvedReference -Rdp $updated.SessionProperties.RemoteDesktopApplicationProperties -Reference $reference
            }
            Test-SgPsAssert "RDP $($reference.Label) resolution persists" {
                Test-ResolvedReference -Rdp (Get-SafeguardAccessPolicySessionProperty -Insecure $appId).RemoteDesktopApplicationProperties -Reference $reference
            }
        }
        Test-SgPsAssert "An API-shaped directory login reference persists without convenience lookups" {
            $directoryReplacement = @{
                RemoteDesktopApplicationProperties = @{
                    ApplicationHostAssetId = $hostAsset.Id; ApplicationHostAccountId = $dirLogin.Id
                    ApplicationHostLoginAccount = Get-SafeguardPolicyAccount -Insecure -AccountToGet $dirLogin.Id
                    ApplicationDisplayName = "Directory replacement"; ApplicationAlias = "directory-replacement"
                }
            }
            Set-SafeguardAccessPolicySessionProperty -Insecure $appId -SessionProperties $directoryReplacement | Out-Null
            $rdp = (Get-SafeguardAccessPolicySessionProperty -Insecure $appId).RemoteDesktopApplicationProperties
            (Test-ResolvedReference -Rdp $rdp -Reference @{ ExpectedAsset = $hostAsset.Id; ExpectedAccount = $dirLogin.Id; ExpectedLoginAsset = $dirAsset.Id }) -and
                $rdp.ApplicationHostLoginAccount.AccountType -eq "Directory" -and $rdp.ApplicationAlias -eq "directory-replacement" -and
                [string]::IsNullOrEmpty($rdp.ApplicationProgram)
        }

        $mixed = [pscustomobject]@{
            RdpShowWallpaper = $true
            RemoteDesktopApplicationProperties = [pscustomobject]@{
                ApplicationHostAssetId = [int]::MaxValue; ApplicationHostAccountId = [int]::MaxValue
                ApplicationDisplayName = "Object name"; ApplicationAlias = "retained-alias"
                ApplicationProgram = "old.exe"; ApplicationCmdLine = "old arguments"; ApplicationHostUserSupplied = $true
            }
        }
        $mixedBefore = $mixed | ConvertTo-Json -Depth 100 -Compress
        Test-SgPsAssert "Explicit RDP convenience values override conflicts, including false and empty strings" {
            $updated = Set-SafeguardAccessPolicySessionProperty -Insecure -PolicyToEdit @{ Id = $appId } -SessionProperties $mixed `
                -RdpApplicationHostAsset @{ Id = $hostAsset.Id } -RdpApplicationHostAccount $account.Id `
                -RdpApplicationDisplayName "Convenience name" -RdpApplicationProgram "" `
                -RdpApplicationCmdLine "" -RdpApplicationHostUserSupplied:$false
            $rdp = $updated.SessionProperties.RemoteDesktopApplicationProperties
            $rdp.ApplicationHostAssetId -eq $hostAsset.Id -and $rdp.ApplicationHostAccountId -eq $account.Id -and
                $rdp.ApplicationHostUserSupplied -eq $false -and $rdp.ApplicationDisplayName -eq "Convenience name" -and
                [string]::IsNullOrEmpty($rdp.ApplicationProgram) -and [string]::IsNullOrEmpty($rdp.ApplicationCmdLine)
        }
        Test-SgPsAssert "Mixed input preserves unoverridden fields, persists overlays, and does not mutate the caller" {
            $readback = Get-SafeguardAccessPolicySessionProperty -Insecure $appId
            $rdp = $readback.RemoteDesktopApplicationProperties
            # The appliance normalizes wallpaper to false for application policies.
            $readback.RdpShowWallpaper -eq $false -and $rdp.ApplicationAlias -eq "retained-alias" -and
                $rdp.ApplicationDisplayName -eq "Convenience name" -and [string]::IsNullOrEmpty($rdp.ApplicationProgram) -and
                $rdp.ApplicationHostUserSupplied -eq $false -and [string]::IsNullOrEmpty($rdp.ApplicationCmdLine) -and
                ($mixed | ConvertTo-Json -Depth 100 -Compress) -ceq $mixedBefore
        }
        Test-SgPsAssert "Alias and program convenience inputs can switch the application launch mode" {
            $properties = Get-SafeguardAccessPolicySessionProperty -Insecure $appId
            $updated = Set-SafeguardAccessPolicySessionProperty -Insecure $appId -SessionProperties $properties `
                -RdpApplicationAlias "" -RdpApplicationProgram "new.exe"
            $readback = Get-SafeguardAccessPolicySessionProperty -Insecure $appId
            $updated.SessionProperties.RemoteDesktopApplicationProperties.ApplicationProgram -eq "new.exe" -and
                $readback.RemoteDesktopApplicationProperties.ApplicationProgram -eq "new.exe" -and
                [string]::IsNullOrEmpty($readback.RemoteDesktopApplicationProperties.ApplicationAlias) -and
                $readback.RemoteDesktopApplicationProperties.ApplicationDisplayName -eq "Convenience name" -and
                $properties.RemoteDesktopApplicationProperties.ApplicationAlias -eq "retained-alias"
        }
        Test-SgPsAssert "RDP convenience inputs create a missing nested object without merging existing settings" {
            $updated = Set-SafeguardAccessPolicySessionProperty -Insecure $appId -SessionProperties @{} `
                -RdpApplicationHostAsset $hostAsset.Id -RdpApplicationHostUserSupplied `
                -RdpApplicationDisplayName "Convenience only" -RdpApplicationAlias "convenience-only"
            $readback = Get-SafeguardAccessPolicySessionProperty -Insecure $appId
            $updated.SessionProperties.RemoteDesktopApplicationProperties.ApplicationHostUserSupplied -eq $true -and
                $readback.RemoteDesktopApplicationProperties.ApplicationAlias -eq "convenience-only" -and
                [string]::IsNullOrEmpty($readback.RemoteDesktopApplicationProperties.ApplicationProgram) -and
                $readback.RdpShowWallpaper -eq $false
        }
        Test-SgPsAssert "Session replacements preserve every unrelated policy field and subcollection" {
            (Get-NonSessionConfiguration $appId) -ceq $nonSessionBefore
        }

        Test-SgPsAssert "Edit retains its existing partial RDP overlay behavior" {
            $before = Get-SafeguardAccessPolicySessionProperty -Insecure $appId
            $updated = Edit-SafeguardAccessPolicy -Insecure $appId -RdpApplicationDisplayName "Edited application" `
                -RdpApplicationAlias "" -RdpApplicationProgram "edited.exe"
            $readback = Get-SafeguardAccessPolicySessionProperty -Insecure $appId
            $updated.SessionProperties.RemoteDesktopApplicationProperties.ApplicationDisplayName -eq "Edited application" -and
                $readback.RemoteDesktopApplicationProperties.ApplicationDisplayName -eq "Edited application" -and
                [string]::IsNullOrEmpty($readback.RemoteDesktopApplicationProperties.ApplicationAlias) -and
                $readback.RemoteDesktopApplicationProperties.ApplicationHostAssetId -eq $before.RemoteDesktopApplicationProperties.ApplicationHostAssetId -and
                $readback.RemoteDesktopApplicationProperties.ApplicationHostUserSupplied -eq $before.RemoteDesktopApplicationProperties.ApplicationHostUserSupplied -and
                (Get-NonSessionConfiguration $appId) -ceq $nonSessionBefore
        }
        Test-SgPsAssert "Existing Add/Edit object parameter sets do not bind the new SessionProperties parameter" {
            $add = Get-Command Add-SafeguardAccessPolicy
            $edit = Get-Command Edit-SafeguardAccessPolicy
            -not $add.Parameters.ContainsKey("SessionProperties") -and -not $edit.Parameters.ContainsKey("SessionProperties") -and
                $add.Parameters["AccessPolicyObject"].ParameterSets["Object"].ValueFromPipeline -and
                $edit.Parameters["AccessPolicyObject"].ParameterSets["Object"].ValueFromPipeline
        }

        Test-SgPsAssert "A desktop getter object round-trips with its default application subobject" {
            $properties = Get-SafeguardAccessPolicySessionProperty -Insecure $desktopId
            $updated = Set-SafeguardAccessPolicySessionProperty -Insecure $desktopId -SessionProperties $properties
            $readback = Get-SafeguardAccessPolicySessionProperty -Insecure $desktopId
            $updated.Id -eq $desktopId -and
                ($readback | ConvertTo-Json -Depth 100 -Compress) -ceq ($properties | ConvertTo-Json -Depth 100 -Compress)
        }
        if ($connection) {
            $connectionProperties = @{
                SessionModuleConnectionId = $connection.SessionModuleConnectionId
                SessionConnectionPolicyRef = $connection.Id; RdpShowWallpaper = $true
            }
            Test-SgPsAssert $linkedRdpTests[3] {
                $updated = Set-SafeguardAccessPolicySessionProperty -Insecure $desktopId -SessionProperties $connectionProperties
                $readback = Get-SafeguardAccessPolicySessionProperty -Insecure $desktopId
                $updated.SessionProperties.SessionModuleConnectionId -eq $connection.SessionModuleConnectionId -and
                    $readback.SessionModuleConnectionId -eq $connection.SessionModuleConnectionId -and
                    $readback.SessionConnectionPolicyRef -eq $connection.Id -and $readback.RdpShowWallpaper -eq $true
            }
        } else {
            Set-SafeguardAccessPolicySessionProperty -Insecure $desktopId -SessionProperties @{ RdpShowWallpaper = $true } | Out-Null
        }
        Test-SgPsAssert "An empty session object resets omitted top-level fields rather than retaining old settings" {
            $updated = Set-SafeguardAccessPolicySessionProperty -Insecure $desktopId -SessionProperties @{}
            $readback = Get-SafeguardAccessPolicySessionProperty -Insecure $desktopId
            $updated.SessionProperties.RdpShowWallpaper -eq $false -and $readback.RdpShowWallpaper -eq $false -and
                $null -eq $readback.SessionModuleConnectionId -and [string]::IsNullOrEmpty($readback.SessionConnectionPolicyRef) -and
                ($readback | ConvertTo-Json -Depth 100 -Compress) -ceq $Context.SuiteData["DesktopDefaults"]
        }

        $beforeErrors = Get-SafeguardAccessPolicy -Insecure $errorAppId | ConvertTo-Json -Depth 100 -Compress
        foreach ($invalid in @(
            @{ Label = "null"; Value = $null; Message = "argument is null" }
            @{ Label = "JSON text"; Value = '{"RdpShowWallpaper":true}'; Message = "API-shaped object or dictionary" }
            @{ Label = "an array"; Value = @(@{ RdpShowWallpaper = $true }); Message = "API-shaped object or dictionary" }
            @{ Label = "a scalar"; Value = 42; Message = "API-shaped object or dictionary" }
            @{ Label = "a non-string key"; Value = @{ 1 = "bad" }; Message = "non-empty property names" }
            @{ Label = "a blank key"; Value = @{ " " = "bad" }; Message = "non-empty property names" }
            @{ Label = "a blank object property"; Value = [pscustomobject]@{ " " = "bad" }; Message = "non-empty property names" }
            @{ Label = "nested JSON"; Value = @{ RemoteDesktopApplicationProperties = '{}' }; Message = "RemoteDesktopApplicationProperties must be an API-shaped" }
            @{ Label = "a nested array"; Value = @{ RemoteDesktopApplicationProperties = @(@{}) }; Message = "RemoteDesktopApplicationProperties must be an API-shaped" }
            @{ Label = "a malformed nested key"; Value = @{ RemoteDesktopApplicationProperties = @{ 1 = "bad" } }; Message = "RemoteDesktopApplicationProperties must contain only non-empty" }
        )) {
            Test-SgPsAssertThrows "Session replacement rejects $($invalid.Label)" {
                Set-SafeguardAccessPolicySessionProperty -Insecure $errorAppId -SessionProperties $invalid.Value
            } -ExpectedMessage $invalid.Message
        }
        foreach ($invalidReference in @(
            @{ Label = "unknown asset"; Parameters = @{ RdpApplicationHostAsset = "$($names.Host)_Missing" }; Message = "Unable to find policy asset matching" }
            @{ Label = "unknown account"; Parameters = @{ RdpApplicationHostAccount = "$($names.Account)_Missing" }; Message = "Unable to find policy account named '$($names.Account)_Missing'" }
            @{ Label = "ambiguous account"; Parameters = @{ RdpApplicationHostAccount = $names.Shared }; Message = "policy accounts named '$($names.Shared)'" }
            @{ Label = "malformed qualified account"; Parameters = @{ RdpApplicationHostAccount = "host\account\extra" }; Message = "asset\account" }
            @{ Label = "null host"; Parameters = @{ RdpApplicationHostAsset = $null }; Message = "null or empty" }
            @{ Label = "empty account"; Parameters = @{ RdpApplicationHostAccount = "" }; Message = "null or empty" }
            @{ Label = "unknown asset ID"; Parameters = @{ RdpApplicationHostAsset = [int]::MaxValue }; Message = "404: Not Found" }
            @{ Label = "unknown account ID"; Parameters = @{ RdpApplicationHostAccount = [int]::MaxValue }; Message = "404: Not Found" }
        )) {
            Test-SgPsAssertThrows "Session replacement rejects $($invalidReference.Label)" {
                $parameters = $invalidReference.Parameters
                Set-SafeguardAccessPolicySessionProperty -Insecure $errorAppId -SessionProperties $replacement @parameters
            } -ExpectedMessage $invalidReference.Message
        }
        Test-SgPsAssertThrows "Session replacement rejects an unknown policy name" {
            Set-SafeguardAccessPolicySessionProperty -Insecure "$($names.App)_Missing" -SessionProperties @{}
        } -ExpectedMessage "Unable to find access policy named '$($names.App)_Missing'"
        Test-SgPsAssertThrows "Session replacement preserves the API not-found error for an unknown policy ID" {
            Set-SafeguardAccessPolicySessionProperty -Insecure ([int]::MaxValue) -SessionProperties @{}
        } -ExpectedMessage "404: Not Found"
        Test-SgPsAssertThrows "Application alias and program conflicts retain appliance validation errors" {
            $properties = Get-SafeguardAccessPolicySessionProperty -Insecure $errorAppId
            Set-SafeguardAccessPolicySessionProperty -Insecure $errorAppId -SessionProperties $properties -RdpApplicationAlias "conflicting-alias"
        } -ExpectedMessage "ApplicationAlias field or the ApplicationProgram field"
        Test-SgPsAssertThrows "Session replacement rejects an ambiguous policy name" {
            $policy = Add-SafeguardAccessPolicy -Insecure -Entitlement $Context.SuiteData["OtherRoleId"] `
                -Name $names.ErrorDesktop -AccessRequestType RDP
            $policyId = $policy.Id
            Register-SgPsTestCleanup -Description "Delete ambiguous session policy" -Action ({
                param($Ctx)
                Remove-SafeguardAccessPolicy -Insecure $policyId
            }.GetNewClosure())
            Set-SafeguardAccessPolicySessionProperty -Insecure $names.ErrorDesktop -SessionProperties @{}
        } -ExpectedMessage "Access policy name '$($names.ErrorDesktop)' is ambiguous"
        Test-SgPsAssert "Rejected replacements leave the complete RDP policy unchanged" {
            (Get-SafeguardAccessPolicy -Insecure $errorAppId | ConvertTo-Json -Depth 100 -Compress) -ceq $beforeErrors
        }

        foreach ($policyId in @($errorDesktopId, $Context.SuiteData["PasswordId"])) {
            $before = Get-SafeguardAccessPolicy -Insecure $policyId | ConvertTo-Json -Depth 100 -Compress
            foreach ($applicationInput in @(
                @{ SessionProperties = @{ RemoteDesktopApplicationProperties = @{ ApplicationAlias = "unsupported" } } }
                @{ SessionProperties = @{}; RdpApplicationHostUserSupplied = $false }
                @{ SessionProperties = @{}; RdpApplicationDisplayName = "" }
            )) {
                Test-SgPsAssertThrows "Non-application policy $policyId rejects object and explicitly bound convenience settings" {
                    Set-SafeguardAccessPolicySessionProperty -Insecure $policyId @applicationInput
                } -ExpectedMessage "only be set when AccessRequestType is RemoteDesktopApplication"
            }
            Test-SgPsAssert "Unsupported application settings leave policy $policyId unchanged" {
                (Get-SafeguardAccessPolicy -Insecure $policyId | ConvertTo-Json -Depth 100 -Compress) -ceq $before
            }
        }

        foreach ($invalidConnection in @(
            @{ SessionModuleConnectionId = [int]::MaxValue; SessionConnectionPolicyRef = "missing-policy"; RdpShowWallpaper = $true }
            @{ SessionModuleConnectionId = $connectionPolicy.SessionModuleConnectionId; SessionConnectionPolicyRef = "missing-policy"; RdpShowWallpaper = $false }
        )) {
            Test-SgPsAssert "Session connection validation and status match a direct full-policy edit for $($invalidConnection.SessionModuleConnectionId)" {
                $original = Get-SafeguardAccessPolicy -Insecure $errorDesktopId
                $candidate = Get-SafeguardAccessPolicy -Insecure $errorDesktopId
                $candidate.SessionProperties = $invalidConnection
                $directError = $null
                $direct = $null
                try { $direct = Edit-SafeguardAccessPolicy -Insecure -AccessPolicyObject $candidate }
                catch { $directError = $_.Exception.Message }
                Edit-SafeguardAccessPolicy -Insecure -AccessPolicyObject $original | Out-Null

                $setterError = $null
                $updated = $null
                try { $updated = Set-SafeguardAccessPolicySessionProperty -Insecure $errorDesktopId -SessionProperties $invalidConnection }
                catch { $setterError = $_.Exception.Message }
                $readback = Get-SafeguardAccessPolicy -Insecure $errorDesktopId
                if ($directError) {
                    $setterError -ceq $directError -and
                        ($readback.SessionProperties | ConvertTo-Json -Depth 100 -Compress) -ceq ($original.SessionProperties | ConvertTo-Json -Depth 100 -Compress)
                } else {
                    $null -eq $setterError -and $updated.InvalidConnectionPolicy -eq $direct.InvalidConnectionPolicy -and
                        $readback.InvalidConnectionPolicy -eq $direct.InvalidConnectionPolicy -and
                        ($readback.SessionProperties | ConvertTo-Json -Depth 100 -Compress) -ceq ($direct.SessionProperties | ConvertTo-Json -Depth 100 -Compress)
                }
            }
        }
    }

    Cleanup = { param($Context) }
}
