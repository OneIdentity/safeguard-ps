@{
    Name        = "Access Policy RDP Application Host"
    Description = "Add/Edit RDP application host asset and login account conveniences with local and directory login accounts"
    Modules     = @("policies")
    SetupModules = @("assetpartitions", "assets", "directories", "entitlements", "safeguard-ps")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $prefix = "$($Context.TestPrefix)_RdpHost"
        $Context.SuiteData["Names"] = @{
            Role = "${prefix}_Role"; Host = "${prefix}_Host"; OtherHost = "${prefix}_OtherHost"
            Account = "${prefix}_Login"; Shared = "${prefix}_Shared"
            Dir = "${prefix}_Dir"; OtherDir = "${prefix}_OtherDir"; DirLogin = "${prefix}_DirLogin"
            Domain = "$($prefix.ToLowerInvariant())dir.test"; OtherDomain = "$($prefix.ToLowerInvariant())otherdir.test"
            AddIds = "${prefix}_AddIds"; AddNames = "${prefix}_AddNames"; AddObjects = "${prefix}_AddObjects"
            AddUserSupplied = "${prefix}_AddUserSupplied"; AddError = "${prefix}_AddError"
            AddDirId = "${prefix}_AddDirId"; AddDirQualified = "${prefix}_AddDirQualified"
            AddDirDomain = "${prefix}_AddDirDomain"; AddDirObject = "${prefix}_AddDirObject"; AddAd = "${prefix}_AddAd"
        }
        $names = $Context.SuiteData["Names"]
        foreach ($key in "AddIds", "AddNames", "AddObjects", "AddUserSupplied", "AddError", "AddDirId", "AddDirQualified", "AddDirDomain", "AddDirObject", "AddAd") {
            Remove-SgPsStaleTestObject -Collection AccessPolicies -Name $names[$key]
        }
        Remove-SgPsStaleTestObject -Collection Roles -Name $names.Role
        foreach ($key in "Host", "OtherHost", "Dir", "OtherDir") {
            Remove-SgPsStaleTestObject -Collection Assets -Name $names[$key]
        }

        foreach ($key in "Host", "OtherHost") {
            $asset = New-SafeguardAsset -Insecure -DisplayName $names[$key] -Platform 547 `
                -NetworkAddress "$($names[$key].ToLowerInvariant()).example.invalid" `
                -ServiceAccountCredentialType None -NoSshHostKeyDiscovery
            $Context.SuiteData[$key] = $asset
            $assetId = $asset.Id
            Register-SgPsTestCleanup -Description "Delete RDP host asset $key" -Action ({
                param($Ctx)
                Remove-SafeguardAsset -Insecure $assetId
            }.GetNewClosure())

            $account = New-SafeguardAssetAccount -Insecure -ParentAsset $asset.Id -NewAccountName $names.Shared
            $Context.SuiteData["${key}Shared"] = $account
            $accountId = $account.Id
            Register-SgPsTestCleanup -Description "Delete RDP host shared account $key" -Action ({
                param($Ctx)
                Remove-SafeguardAssetAccount -Insecure -AccountToDelete $accountId
            }.GetNewClosure())
        }
        $account = New-SafeguardAssetAccount -Insecure -ParentAsset $Context.SuiteData["Host"].Id -NewAccountName $names.Account
        $Context.SuiteData["Account"] = $account
        Register-SgPsTestCleanup -Description "Delete RDP host login account" -Action {
            param($Ctx)
            Remove-SafeguardAssetAccount -Insecure -AccountToDelete $Ctx.SuiteData["Account"].Id
        }

        # Two isolated directories hold same-named accounts so plain names are ambiguous and qualified names are not.
        # New-SafeguardAsset cannot create directory assets, so use the generic "Other Directory" platform directly.
        foreach ($directory in @(@{ Key = "Dir"; Domain = $names.Domain }, @{ Key = "OtherDir"; Domain = $names.OtherDomain })) {
            $dirAsset = Invoke-SafeguardMethod -Insecure Core POST Assets -Body @{
                Name = $names[$directory.Key]; AssetPartitionId = -1; PlatformId = 553; NetworkAddress = $directory.Domain
                DirectoryAssetProperties = @{ DomainName = $directory.Domain; Domains = @(@{ DomainName = $directory.Domain }) }
                ConnectionProperties = @{ ServiceAccountCredentialType = "None" }
            }
            $Context.SuiteData[$directory.Key] = $dirAsset
            $dirAssetId = $dirAsset.Id
            Register-SgPsTestCleanup -Description "Delete RDP login directory $($directory.Key)" -Action ({
                param($Ctx)
                Remove-SafeguardAsset -Insecure $dirAssetId
            }.GetNewClosure())

            $dirAccount = New-SafeguardDirectoryAccount -Insecure $dirAsset.Id $names.DirLogin
            $Context.SuiteData["$($directory.Key)Login"] = $dirAccount
            $dirAccountId = $dirAccount.Id
            Register-SgPsTestCleanup -Description "Delete RDP directory login account $($directory.Key)" -Action ({
                param($Ctx)
                Remove-SafeguardAssetAccount -Insecure -AccountToDelete $dirAccountId
            }.GetNewClosure())
        }

        $role = New-SafeguardEntitlement -Insecure $names.Role
        $Context.SuiteData["RoleId"] = $role.Id
        Register-SgPsTestCleanup -Description "Delete RDP host entitlement" -Action {
            param($Ctx)
            Remove-SafeguardEntitlement -Insecure $Ctx.SuiteData["RoleId"]
        }

    }

    Execute = {
        param($Context)

        $names = $Context.SuiteData["Names"]
        $roleId = $Context.SuiteData["RoleId"]
        $hostAsset = $Context.SuiteData["Host"]
        $otherHost = $Context.SuiteData["OtherHost"]
        $account = $Context.SuiteData["Account"]
        $otherAccount = $Context.SuiteData["OtherHostShared"]
        $dirAsset = $Context.SuiteData["Dir"]
        $otherDir = $Context.SuiteData["OtherDir"]
        $dirLogin = $Context.SuiteData["DirLogin"]
        $otherDirLogin = $Context.SuiteData["OtherDirLogin"]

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
        function Get-RdpProperties([int]$PolicyId) {
            (Get-SafeguardAccessPolicy -Insecure $PolicyId).SessionProperties.RemoteDesktopApplicationProperties
        }
        function New-RdpApplicationPolicy([string]$Name, [hashtable]$Rdp) {
            $policy = Add-SafeguardAccessPolicy -Insecure -Entitlement $roleId -Name $Name -AccessRequestType RDPApp `
                -ScopeAccounts @($account.Id) @Rdp
            $policyId = $policy.Id
            Register-SgPsTestCleanup -Description "Delete Add RDP application policy $Name" -Action ({
                param($Ctx)
                Remove-SafeguardAccessPolicy -Insecure $policyId
            }.GetNewClosure())
            $policy
        }
        function Test-RdpHostReference($Rdp, [int]$AssetId, [int]$AccountId, [int]$LoginAssetId) {
            $Rdp.ApplicationHostAssetId -eq $AssetId -and $Rdp.ApplicationHostAsset.Id -eq $AssetId -and
                $Rdp.ApplicationHostAccountId -eq $AccountId -and
                $Rdp.ApplicationHostLoginAccount.Id -eq $AccountId -and $Rdp.ApplicationHostLoginAccount.Asset.Id -eq $LoginAssetId -and
                $Rdp.ApplicationHostUserSupplied -eq $false
        }

        # Local login accounts on the host asset
        foreach ($reference in @(
            @{ Label = "IDs"; Key = "AddIds"; Asset = $hostAsset.Id; Account = $account.Id; ExpectedAccount = $account.Id; LoginAsset = $hostAsset.Id }
            @{ Label = "names"; Key = "AddNames"; Asset = $names.Host; Account = $names.Account; ExpectedAccount = $account.Id; LoginAsset = $hostAsset.Id }
            @{ Label = "objects and a qualified name"; Key = "AddObjects"; Asset = $hostAsset
               Account = "$($names.Host)\$($names.Shared)"; ExpectedAccount = $Context.SuiteData["HostShared"].Id; LoginAsset = $hostAsset.Id }
            # Directory login accounts belong to the directory asset rather than the host
            @{ Label = "a directory account ID"; Key = "AddDirId"; Asset = $hostAsset.Id; Account = $dirLogin.Id
               ExpectedAccount = $dirLogin.Id; LoginAsset = $dirAsset.Id }
            @{ Label = "a directory-qualified directory account"; Key = "AddDirQualified"; Asset = $names.Host
               Account = "$($names.Dir)\$($names.DirLogin)"; ExpectedAccount = $dirLogin.Id; LoginAsset = $dirAsset.Id }
            @{ Label = "a domain-qualified directory account"; Key = "AddDirDomain"; Asset = $hostAsset
               Account = "$($names.OtherDomain)\$($names.DirLogin)"; ExpectedAccount = $otherDirLogin.Id; LoginAsset = $otherDir.Id }
            @{ Label = "a directory account object"; Key = "AddDirObject"; Asset = $hostAsset.Id
               Account = (Get-SafeguardDirectoryAccount -Insecure $dirAsset.Id $dirLogin.Id); ExpectedAccount = $dirLogin.Id; LoginAsset = $dirAsset.Id }
        )) {
            Test-SgPsAssert "Add RDP stored-login conveniences resolve $($reference.Label) and return the complete reference" {
                $policy = New-RdpApplicationPolicy $names[$reference.Key] @{
                    RdpApplicationHostAsset = $reference.Asset; RdpApplicationHostAccount = $reference.Account
                    RdpApplicationDisplayName = "Added $($reference.Label)"; RdpApplicationProgram = "notepad.exe"
                    RdpApplicationCmdLine = "added arguments"
                }
                $Context.SuiteData["$($reference.Key)Id"] = $policy.Id
                $rdp = $policy.SessionProperties.RemoteDesktopApplicationProperties
                (Test-RdpHostReference -Rdp $rdp -AssetId $hostAsset.Id -AccountId $reference.ExpectedAccount -LoginAssetId $reference.LoginAsset) -and
                    $rdp.ApplicationDisplayName -eq "Added $($reference.Label)" -and $rdp.ApplicationProgram -eq "notepad.exe" -and
                    $rdp.ApplicationCmdLine -eq "added arguments"
            }
            Test-SgPsAssert "Add RDP stored-login $($reference.Label) resolution persists" {
                $policy = Get-SafeguardAccessPolicy -Insecure $Context.SuiteData["$($reference.Key)Id"]
                $rdp = $policy.SessionProperties.RemoteDesktopApplicationProperties
                $policy.AccessRequestProperties.AccessRequestType -eq "RemoteDesktopApplication" -and
                    (Test-RdpHostReference -Rdp $rdp -AssetId $hostAsset.Id -AccountId $reference.ExpectedAccount -LoginAssetId $reference.LoginAsset) -and
                    $rdp.ApplicationDisplayName -eq "Added $($reference.Label)" -and $rdp.ApplicationProgram -eq "notepad.exe" -and
                    [string]::IsNullOrEmpty($rdp.ApplicationAlias) -and $policy.ScopeItems[0].Id -eq $account.Id
            }
        }
        Test-SgPsAssert "Directory login references identify the directory account rather than a host account" {
            $rdp = Get-RdpProperties $Context.SuiteData["AddDirQualifiedId"]
            $rdp.ApplicationHostLoginAccount.AccountType -eq "Directory" -and
                $rdp.ApplicationHostLoginAccount.DomainName -eq $names.Domain -and
                $rdp.ApplicationHostLoginAccount.Asset.Name -eq $names.Dir
        }

        $adTests = @(
            "Add RDP stored-login conveniences resolve an Active Directory account"
            "Add RDP Active Directory login resolution persists"
            "Edit RDP host convenience keeps an Active Directory login when the host changes"
        )
        if (Test-SgPsRequires -Capability ActiveDirectory -Context $Context -TestName $adTests) {
            $ad = $Context.Environment.ActiveDirectory
            $adName = "$($Context.TestPrefix)_RdpHost_Ad"
            $partitionName = "$($Context.TestPrefix)_RdpHost_AdPartition"
            Remove-SgPsStaleTestObject -Collection Assets -Name $adName
            Remove-SgPsStaleTestObject -Collection AssetPartitions -Name $partitionName
            $partition = New-SafeguardAssetPartition -Insecure -Name $partitionName
            $partitionId = $partition.Id
            Register-SgPsTestCleanup -Description "Delete RDP Active Directory partition" -Action ({
                param($Ctx)
                Remove-SafeguardAssetPartition -Insecure $partitionId
            }.GetNewClosure())
            $adAsset = New-SafeguardDirectory -Insecure -DisplayName $adName -AssetPartitionId $partitionId `
                -ServiceAccountDomainName $ad.Domain -ServiceAccountName $ad.Username `
                -ServiceAccountPassword (ConvertTo-SecureString $ad.Password -AsPlainText -Force)
            $adAssetId = $adAsset.Id
            Register-SgPsTestCleanup -Description "Delete RDP Active Directory asset and its service account record" -Action ({
                param($Ctx)
                Remove-SafeguardAsset -Insecure -AssetToDelete $adAssetId -AssetPartitionId $partitionId
            }.GetNewClosure())
            $adAccountId = $adAsset.ConnectionProperties.ServiceAccountId
            if (-not $adAccountId) { throw "The disposable Active Directory asset did not return a service account ID." }
            $adAccount = Get-SafeguardDirectoryAccount -Insecure $adAssetId $adAccountId

            Test-SgPsAssert $adTests[0] {
                $policy = New-RdpApplicationPolicy $names.AddAd @{
                    RdpApplicationHostAsset = $hostAsset.Id; RdpApplicationHostAccount = "$($adAsset.Name)\$($adAccount.Name)"
                    RdpApplicationDisplayName = "Active Directory login"; RdpApplicationAlias = "ad-login"
                }
                $Context.SuiteData["AddAdId"] = $policy.Id
                Test-RdpHostReference -Rdp $policy.SessionProperties.RemoteDesktopApplicationProperties `
                    -AssetId $hostAsset.Id -AccountId $adAccount.Id -LoginAssetId $adAsset.Id
            }
            Test-SgPsAssert $adTests[1] {
                $rdp = Get-RdpProperties $Context.SuiteData["AddAdId"]
                (Test-RdpHostReference -Rdp $rdp -AssetId $hostAsset.Id -AccountId $adAccount.Id -LoginAssetId $adAsset.Id) -and
                    $rdp.ApplicationHostLoginAccount.AccountType -eq "Directory" -and $rdp.ApplicationAlias -eq "ad-login"
            }
            Test-SgPsAssert $adTests[2] {
                $policyId = $Context.SuiteData["AddAdId"]
                $updated = Edit-SafeguardAccessPolicy -Insecure $policyId -RdpApplicationHostAsset $otherHost.Id
                (Test-RdpHostReference -Rdp $updated.SessionProperties.RemoteDesktopApplicationProperties `
                    -AssetId $otherHost.Id -AccountId $adAccount.Id -LoginAssetId $adAsset.Id) -and
                    (Test-RdpHostReference -Rdp (Get-RdpProperties $policyId) -AssetId $otherHost.Id -AccountId $adAccount.Id -LoginAssetId $adAsset.Id)
            }
        }

        Test-SgPsAssert "Add RDP user-supplied login persists without a stored account" {
            $policy = New-RdpApplicationPolicy $names.AddUserSupplied @{
                RdpApplicationHostAsset = $names.Host; RdpApplicationHostUserSupplied = $true
                RdpApplicationDisplayName = "User supplied"; RdpApplicationAlias = "user-supplied"
            }
            $rdp = Get-RdpProperties $policy.Id
            $rdp.ApplicationHostAssetId -eq $hostAsset.Id -and $rdp.ApplicationHostUserSupplied -eq $true -and
                -not $rdp.ApplicationHostAccountId -and -not $rdp.ApplicationHostLoginAccount.Id -and
                $rdp.ApplicationAlias -eq "user-supplied" -and [string]::IsNullOrEmpty($rdp.ApplicationProgram)
        }
        foreach ($invalidAccount in @(
            @{ Label = "unknown"; Account = "$($names.Account)_Missing"; Message = "Unable to find policy account named '$($names.Account)_Missing'" }
            @{ Label = "ambiguous local"; Account = $names.Shared; Message = "policy accounts named '$($names.Shared)'" }
            @{ Label = "ambiguous directory"; Account = $names.DirLogin; Message = "policy accounts named '$($names.DirLogin)'" }
            @{ Label = "unknown directory-qualified"; Account = "$($names.Dir)\$($names.Account)"; Message = "Unable to find policy account named '$($names.Account)' on policy asset '$($names.Dir)'" }
            @{ Label = "off-host local"; Account = $otherAccount.Id; Message = "60377" }
        )) {
            Test-SgPsAssertThrows "Add rejects an $($invalidAccount.Label) RDP login account" {
                New-RdpApplicationPolicy $names.AddError @{
                    RdpApplicationHostAsset = $hostAsset.Id; RdpApplicationHostAccount = $invalidAccount.Account
                    RdpApplicationDisplayName = "Invalid"; RdpApplicationAlias = "invalid"
                }
            } -ExpectedMessage $invalidAccount.Message
            Test-SgPsAssert "A rejected Add with an $($invalidAccount.Label) login account creates no policy" {
                @(Get-SafeguardAccessPolicy -Insecure | Where-Object { $_.Name -eq $names.AddError }).Count -eq 0
            }
        }

        $editId = $Context.SuiteData["AddIdsId"]
        $editNonSessionBefore = Get-NonSessionConfiguration $editId
        $hostShared = $Context.SuiteData["HostShared"].Id
        Test-SgPsAssert "Edit login account convenience alone replaces only the login account reference" {
            $updated = Edit-SafeguardAccessPolicy -Insecure $editId -RdpApplicationHostAccount "$($names.Host)\$($names.Shared)"
            $readback = Get-RdpProperties $editId
            (Test-RdpHostReference -Rdp $updated.SessionProperties.RemoteDesktopApplicationProperties -AssetId $hostAsset.Id -AccountId $hostShared -LoginAssetId $hostAsset.Id) -and
                (Test-RdpHostReference -Rdp $readback -AssetId $hostAsset.Id -AccountId $hostShared -LoginAssetId $hostAsset.Id) -and
                $readback.ApplicationDisplayName -eq "Added IDs" -and $readback.ApplicationProgram -eq "notepad.exe" -and
                $readback.ApplicationCmdLine -eq "added arguments"
        }
        Test-SgPsAssertThrows "Edit preserves the appliance error when the host moves away from its local login account" {
            Edit-SafeguardAccessPolicy -Insecure $editId -RdpApplicationHostAsset $otherHost.Id
        } -ExpectedMessage "60377"
        Test-SgPsAssertThrows "Edit rejects an unknown RDP login account" {
            Edit-SafeguardAccessPolicy -Insecure $editId -RdpApplicationHostAccount "$($names.Account)_Missing"
        } -ExpectedMessage "Unable to find policy account named '$($names.Account)_Missing'"
        Test-SgPsAssertThrows "Edit rejects an ambiguous directory login account name" {
            Edit-SafeguardAccessPolicy -Insecure $editId -RdpApplicationHostAccount $names.DirLogin
        } -ExpectedMessage "policy accounts named '$($names.DirLogin)'"
        Test-SgPsAssert "Rejected Edit host conveniences leave the stored references unchanged" {
            Test-RdpHostReference -Rdp (Get-RdpProperties $editId) -AssetId $hostAsset.Id -AccountId $hostShared -LoginAssetId $hostAsset.Id
        }
        Test-SgPsAssert "Edit login account convenience replaces a local login with a directory login" {
            $updated = Edit-SafeguardAccessPolicy -Insecure $editId -RdpApplicationHostAccount "$($names.Domain)\$($names.DirLogin)"
            (Test-RdpHostReference -Rdp $updated.SessionProperties.RemoteDesktopApplicationProperties -AssetId $hostAsset.Id -AccountId $dirLogin.Id -LoginAssetId $dirAsset.Id) -and
                (Test-RdpHostReference -Rdp (Get-RdpProperties $editId) -AssetId $hostAsset.Id -AccountId $dirLogin.Id -LoginAssetId $dirAsset.Id)
        }
        Test-SgPsAssert "Edit host convenience alone moves the host and keeps a directory login" {
            $updated = Edit-SafeguardAccessPolicy -Insecure $editId -RdpApplicationHostAsset $names.OtherHost
            $readback = Get-RdpProperties $editId
            (Test-RdpHostReference -Rdp $updated.SessionProperties.RemoteDesktopApplicationProperties -AssetId $otherHost.Id -AccountId $dirLogin.Id -LoginAssetId $dirAsset.Id) -and
                (Test-RdpHostReference -Rdp $readback -AssetId $otherHost.Id -AccountId $dirLogin.Id -LoginAssetId $dirAsset.Id) -and
                $readback.ApplicationDisplayName -eq "Added IDs" -and $readback.ApplicationProgram -eq "notepad.exe"
        }
        Test-SgPsAssert "Edit login account convenience switches between directories" {
            $otherDirObject = Get-SafeguardDirectoryAccount -Insecure $otherDir.Id $otherDirLogin.Id
            $updated = Edit-SafeguardAccessPolicy -Insecure $editId -RdpApplicationHostAccount $otherDirObject
            (Test-RdpHostReference -Rdp $updated.SessionProperties.RemoteDesktopApplicationProperties -AssetId $otherHost.Id -AccountId $otherDirLogin.Id -LoginAssetId $otherDir.Id) -and
                (Test-RdpHostReference -Rdp (Get-RdpProperties $editId) -AssetId $otherHost.Id -AccountId $otherDirLogin.Id -LoginAssetId $otherDir.Id)
        }
        Test-SgPsAssert "Edit RDP host conveniences replace a directory login with a local login on the new host" {
            $updated = Edit-SafeguardAccessPolicy -Insecure $editId -RdpApplicationHostAsset $hostAsset.Id `
                -RdpApplicationHostAccount $account.Id
            $readback = Get-RdpProperties $editId
            (Test-RdpHostReference -Rdp $updated.SessionProperties.RemoteDesktopApplicationProperties -AssetId $hostAsset.Id -AccountId $account.Id -LoginAssetId $hostAsset.Id) -and
                (Test-RdpHostReference -Rdp $readback -AssetId $hostAsset.Id -AccountId $account.Id -LoginAssetId $hostAsset.Id) -and
                $readback.ApplicationHostLoginAccount.AccountType -ne "Directory"
        }
        Test-SgPsAssert "Edit RDP host conveniences replace the stored host asset and local login account references" {
            $updated = Edit-SafeguardAccessPolicy -Insecure $editId -RdpApplicationHostAsset $otherHost.Id `
                -RdpApplicationHostAccount $otherAccount.Id
            $readback = Get-RdpProperties $editId
            (Test-RdpHostReference -Rdp $updated.SessionProperties.RemoteDesktopApplicationProperties -AssetId $otherHost.Id -AccountId $otherAccount.Id -LoginAssetId $otherHost.Id) -and
                (Test-RdpHostReference -Rdp $readback -AssetId $otherHost.Id -AccountId $otherAccount.Id -LoginAssetId $otherHost.Id) -and
                $readback.ApplicationDisplayName -eq "Added IDs" -and $readback.ApplicationProgram -eq "notepad.exe" -and
                $readback.ApplicationCmdLine -eq "added arguments"
        }
        Test-SgPsAssert "Edit RDP host conveniences preserve unrelated policy configuration" {
            (Get-NonSessionConfiguration $editId) -ceq $editNonSessionBefore
        }
    }

    Cleanup = { param($Context) }
}
