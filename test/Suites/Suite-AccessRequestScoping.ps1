@{
    Name        = "Access Request Scoping"
    Description = "Tests account and asset scope from a requester's perspective"
    Modules     = @("policies", "requests", "sessionjoin")
    SetupModules = @("assets", "directories", "entitlements", "safeguard-ps", "users")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)
        $ErrorActionPreference = "Stop"

        $prefix = "$($Context.TestPrefix)_ReqScope"
        $requesterName = "${prefix}_User"
        $entitlementName = "${prefix}_Entitlement"
        $assets = [ordered]@{ Account = 521; Session = 557; OtherSession = 557 }
        $directoryName = "${prefix}_Directory"
        foreach ($type in "Password", "SshKey", "File", "RemoteDesktop") {
            Remove-SgPsStaleTestObject -Collection "AccessPolicies" -Name "${prefix}_${type}"
        }
        Remove-SgPsStaleTestObject -Collection "Roles" -Name $entitlementName
        Remove-SgPsStaleTestObject -Collection "Users" -Name $requesterName
        foreach ($name in (@($assets.Keys | ForEach-Object { "${prefix}_$_" }) + $directoryName)) {
            Remove-SgPsStaleTestObject -Collection "Assets" -Name $name
        }

        $requesterPassword = "Scope!$([guid]::NewGuid().ToString('N'))"
        $password = ConvertTo-SecureString $requesterPassword -AsPlainText -Force
        $user = New-SafeguardUser -Insecure -Provider -1 -NewUserName $requesterName -Password $password
        $Context.SuiteData["RequesterId"] = $user.Id
        Register-SgPsTestCleanup -Description "Delete scoping requester" -Action {
            param($Ctx)
            Remove-SafeguardUser -Insecure $Ctx.SuiteData["RequesterId"]
        }

        $Context.SuiteData["AssetIds"] = @{}
        foreach ($kind in $assets.Keys) {
            $name = "${prefix}_$kind"
            $asset = New-SafeguardAsset -Insecure -DisplayName $name -Platform $assets[$kind] `
                -NetworkAddress "$($name.Replace('_', '-').ToLowerInvariant()).example.invalid" `
                -ServiceAccountCredentialType "None" -NoSshHostKeyDiscovery
            $assetId = $asset.Id
            Register-SgPsTestCleanup -Description "Delete test asset $name" -Action ({
                param($Ctx)
                Remove-SafeguardAsset -Insecure $assetId
            }.GetNewClosure())
            $Context.SuiteData["AssetIds"][$kind] = $assetId
        }

        $targetId = $Context.SuiteData["AssetIds"]["Account"]
        $Context.SuiteData["AccountIds"] = @(foreach ($suffix in "Allowed", "Other") {
            $account = New-SafeguardAssetAccount -Insecure -ParentAsset $targetId -NewAccountName "${prefix}_${suffix}"
            $accountId = $account.Id
            Register-SgPsTestCleanup -Description "Delete test account ${prefix}_${suffix}" -Action ({
                param($Ctx)
                Remove-SafeguardAssetAccount -Insecure -AccountToDelete $accountId
            }.GetNewClosure())
            Set-SafeguardAssetAccountPassword -Insecure $targetId $accountId -NewPassword $password | Out-Null
            $rsa = [System.Security.Cryptography.RSA]::Create(2048)
            try {
                $privateKey = [Convert]::ToBase64String($rsa.ExportRSAPrivateKey(), [Base64FormattingOptions]::InsertLineBreaks)
                Set-SafeguardAssetAccountSshKey -Insecure -AssetPartition -1 -AssetToSet $targetId -AccountToSet $accountId `
                    -PrivateKey "-----BEGIN RSA PRIVATE KEY-----`n$privateKey`n-----END RSA PRIVATE KEY-----" | Out-Null
            } finally {
                $rsa.Dispose()
            }
            $path = [System.IO.Path]::GetTempFileName()
            try {
                [System.IO.File]::WriteAllText($path, "Request scope fixture")
                Invoke-SafeguardMethod -Insecure Core PUT "AssetAccounts/$accountId/SecureFile" `
                    -ContentType "application/octet-stream" -InFile $path -Parameters @{ fileName = "scope-fixture.txt" } | Out-Null
            } finally {
                Remove-Item -LiteralPath $path
            }
            $accountId
        })

        # The generic Other Directory platform does not need an external directory connection.
        $domain = "$($directoryName.Replace('_', '-').ToLowerInvariant()).example.invalid"
        $directory = Invoke-SafeguardMethod -Insecure Core POST Assets -Body @{
            Name = $directoryName; NetworkAddress = $domain; AssetPartitionId = -1; PlatformId = 553
            DirectoryAssetProperties = @{ DomainName = $domain; Domains = @(@{ DomainName = $domain }) }
            ConnectionProperties = @{ ServiceAccountCredentialType = "None" }
        }
        $Context.SuiteData["DirectoryId"] = $directory.Id
        Register-SgPsTestCleanup -Description "Delete session directory" -Action {
            param($Ctx)
            Remove-SafeguardAsset -Insecure $Ctx.SuiteData["DirectoryId"]
        }
        $Context.SuiteData["DirectoryAccounts"] = @(foreach ($suffix in "Linked", "PolicySpecific") {
            $account = New-SafeguardDirectoryAccount -Insecure $directory.Id "${prefix}_${suffix}"
            $accountId = $account.Id
            Register-SgPsTestCleanup -Description "Delete directory account ${prefix}_${suffix}" -Action ({
                param($Ctx)
                Remove-SafeguardAssetAccount -Insecure -AccountToDelete $accountId
            }.GetNewClosure())
            Set-SafeguardAssetAccountPassword -Insecure $directory.Id $accountId -NewPassword $password | Out-Null
            $account
        })
        Add-SafeguardUserLinkedAccount -Insecure $user.Id $directory.Id $Context.SuiteData["DirectoryAccounts"][0].Id | Out-Null
        Register-SgPsTestCleanup -Description "Unlink requester directory account" -Action {
            param($Ctx)
            Remove-SafeguardUserLinkedAccount -Insecure $Ctx.SuiteData["RequesterId"] $Ctx.SuiteData["DirectoryId"] $Ctx.SuiteData["DirectoryAccounts"][0].Id
        }

        $entitlement = New-SafeguardEntitlement -Insecure $entitlementName -MemberUsers $user.Id
        $Context.SuiteData["EntitlementId"] = $entitlement.Id
        Register-SgPsTestCleanup -Description "Delete scoping entitlement" -Action {
            param($Ctx)
            Remove-SafeguardEntitlement -Insecure $Ctx.SuiteData["EntitlementId"]
        }
        $Context.SuiteData["PolicyNamePrefix"] = $prefix
        $Context.SuiteData["RequesterToken"] = Connect-SgPsTestUser -Username $requesterName -Password $requesterPassword
        Register-SgPsTestCleanup -Description "Disconnect scoping requester" -Action {
            param($Ctx)
            Disconnect-Safeguard -Appliance $Ctx.Appliance -AccessToken $Ctx.SuiteData["RequesterToken"] -Insecure
        }
    }

    Execute = {
        param($Context)
        $data = $Context.SuiteData
        $requester = @{ Appliance = $Context.Appliance; AccessToken = $data["RequesterToken"]; Insecure = $true }

        Test-SgPsAssert "Adding a second linked account preserves the first" {
            $first, $second = $data["DirectoryAccounts"]
            try {
                Add-SafeguardUserLinkedAccount -Insecure $data["RequesterId"] $data["DirectoryId"] $second.Id | Out-Null
                $linked = @(Get-SafeguardUserLinkedAccount -Insecure $data["RequesterId"] | ForEach-Object { $_ })
                $linked.Count -eq 2 -and $linked.Id -contains $first.Id -and $linked.Id -contains $second.Id
            } finally {
                Remove-SafeguardUserLinkedAccount -Insecure $data["RequesterId"] $data["DirectoryId"] $second.Id | Out-Null
            }
        }

        function New-ScopingPolicy([string]$Type) {
            $policy = Add-SafeguardAccessPolicy -Insecure -Entitlement $data["EntitlementId"] `
                -Name "$($data['PolicyNamePrefix'])_$Type" -AccessRequestType $Type `
                -ChangePasswordAfterCheckin $false -ChangeSshKeyAfterCheckin $false
            $policyId = $policy.Id
            Register-SgPsTestCleanup -Description "Delete $Type scoping policy" -Action ({
                param($Ctx)
                Remove-SafeguardAccessPolicy -Insecure $policyId
            }.GetNewClosure())
            $policy
        }

        function Test-ScopedRequest([string]$Type, [int]$PolicyId, [int]$AssetId, [int]$AccountId, [int]$OtherAssetId, [string]$SessionAccountType) {
            # The requester API includes policy IDs and account types that the flattened cmdlet omits.
            $assetIds = if ($OtherAssetId) { "$AssetId,$OtherAssetId" } else { "$AssetId" }
            $visible = @(Invoke-SafeguardMethod @requester Core GET "Me/RequestEntitlements" -Parameters @{
                    accessRequestType = $Type; assetIds = $assetIds
                } | Where-Object { $_.Policy.Id -eq $PolicyId })
            if ($visible.Count -ne 1 -or $visible[0].Asset.Id -ne $AssetId -or $visible[0].Account.Id -ne $AccountId -or
                $visible[0].Policy.AccessRequestProperties.AccessRequestType -ne $Type) {
                throw "Expected only asset $AssetId and account $AccountId for $Type; got: $($visible | ForEach-Object { "$($_.Asset.Id)/$($_.Account.Id)" })"
            }
            if ($SessionAccountType -and $visible[0].Policy.AccessRequestProperties.SessionAccessAccountType -ne $SessionAccountType) {
                throw "Expected session account type $SessionAccountType."
            }

            $request = New-SafeguardAccessRequest @requester -AssetToUse $AssetId -AccountToUse $AccountId `
                -AccessRequestType $Type -NoClipboard -AllFields
            try {
                $readback = Get-SafeguardAccessRequest @requester -RequestId $request.Id -AllFields
                $readback.PolicyId -eq $PolicyId -and $readback.AssetId -eq $AssetId -and
                    $readback.AccountId -eq $AccountId -and $readback.AccessRequestType -eq $Type
            } finally {
                if ($request.Id) {
                    Close-SafeguardAccessRequest @requester -RequestId $request.Id | Out-Null
                }
            }
        }

        foreach ($type in "Password", "SshKey", "File") {
            Test-SgPsAssert "$type requests are limited to the scoped account" {
                $policy = New-ScopingPolicy $type
                Set-SafeguardAccessPolicyScopeItem -Insecure $policy.Id -ScopeAccounts $data["AccountIds"][0] | Out-Null
                Test-ScopedRequest -Type $type -PolicyId $policy.Id -AssetId $data["AssetIds"]["Account"] -AccountId $data["AccountIds"][0]
            }
        }

        $linkedTestName = "Asset-scoped sessions use the requester's linked directory account"
        $directoryTestName = "Asset-scoped sessions use the policy-specific directory account instead of the linked account"
        if (-not (Test-SgPsRequires -Capability LinkedSpsRdp -Context $Context -TestName $linkedTestName, $directoryTestName)) { return }
        Import-Module (Join-Path $PSScriptRoot "SessionTestHelpers.psm1")
        $connection = Get-SgPsTestLinkedRdpPolicy -PolicyId $Context.Environment.Sps.LinkedRdpPolicy

        $sessionAsset = @{ AssetId = $data["AssetIds"]["Session"]; OtherAssetId = $data["AssetIds"]["OtherSession"] }
        Test-SgPsAssert $linkedTestName {
            $policy = New-ScopingPolicy "RemoteDesktop"
            $data["SessionPolicyId"] = $policy.Id
            $policy = Set-SafeguardAccessPolicyScopeItem -Insecure $policy.Id -ScopeAssets $sessionAsset.AssetId
            $policy | Add-Member -NotePropertyName SessionProperties -NotePropertyValue @{
                SessionModuleConnectionId = $connection.SessionModuleConnectionId
                SessionConnectionPolicyRef = $connection.Id
            } -Force
            Edit-SafeguardAccessPolicy -Insecure -AccessPolicyObject $policy | Out-Null
            Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $policy.Id -AccessRequestProperties @{
                AccessRequestType = "RemoteDesktop"; SessionAccessAccountType = "LinkedAccount"
            } | Out-Null
            Test-ScopedRequest @sessionAsset -Type "RemoteDesktop" -PolicyId $policy.Id `
                -AccountId $data["DirectoryAccounts"][0].Id -SessionAccountType "LinkedAccount"
        }

        Test-SgPsAssert $directoryTestName {
            $policyId = $data["SessionPolicyId"]
            if (-not $policyId) { throw "The asset-scoped session policy was not created." }
            $account = $data["DirectoryAccounts"][1]
            Set-SafeguardAccessPolicyAccessRequestProperty -Insecure $policyId -AccessRequestProperties @{
                AccessRequestType = "RemoteDesktop"; SessionAccessAccountType = "UserSupplied"
            } -SessionAccessAccounts "$($account.Asset.Name)\$($account.Name)" | Out-Null
            Test-ScopedRequest @sessionAsset -Type "RemoteDesktop" -PolicyId $policyId -AccountId $account.Id -SessionAccountType "PolicySpecific"
        }
    }

    Cleanup = {
        param($Context)
    }
}
