@{
    Name        = "Directory Creation"
    Description = "Tests AD controller selection and AD/LDAP asset names and partitions"
    Modules     = @("directories")
    SetupModules = @("assetpartitions", "assets")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        $adConfigured = $env:SGPS_DIRECTORY_DOMAIN -and $env:SGPS_DIRECTORY_USERNAME -and
            $env:SGPS_DIRECTORY_PASSWORD -and $env:SGPS_DIRECTORY_CONTROLLERS
        $ldapConfigured = $env:SGPS_LDAP_ADDRESS -and $env:SGPS_LDAP_BINDDN -and $env:SGPS_LDAP_PASSWORD
        $Context.SuiteData["AdConfigured"] = $adConfigured
        $Context.SuiteData["LdapConfigured"] = $ldapConfigured
        if (-not $adConfigured -and -not $ldapConfigured) { return }

        $partitionName = "$($Context.TestPrefix)_DirectoryCreation"
        Remove-SgPsStaleTestObject -Collection "AssetPartitions" -Name $partitionName
        $partition = New-SafeguardAssetPartition -Insecure -Name $partitionName
        $Context.SuiteData["Partition"] = $partition
        Register-SgPsTestCleanup -Description "Delete directory creation partition" -Action {
            param($Ctx)
            Remove-SafeguardAssetPartition -Insecure $Ctx.SuiteData["Partition"].Id
        }
        $Context.SuiteData["AssetIds"] = [System.Collections.Generic.List[int]]::new()
        Register-SgPsTestCleanup -Description "Delete created directory assets" -Action {
            param($Ctx)
            foreach ($id in $Ctx.SuiteData["AssetIds"]) {
                Remove-SafeguardAsset -Insecure -AssetToDelete $id -AssetPartitionId $Ctx.SuiteData["Partition"].Id
            }
        }
    }

    Execute = {
        param($Context)

        $partition = $Context.SuiteData["Partition"]
        $adTests = @(
            "AD directory preserves a single explicit controller and partition ID precedence"
            "AD directory preserves multiple controllers and a partition selected by name"
            "AD directory defaults to DNS discovery when controllers are omitted"
        )
        if (-not $Context.SuiteData["AdConfigured"]) {
            foreach ($name in $adTests) {
                Test-SgPsSkip $name "Set SGPS_DIRECTORY_DOMAIN, SGPS_DIRECTORY_USERNAME, SGPS_DIRECTORY_PASSWORD, and SGPS_DIRECTORY_CONTROLLERS"
            }
        }
        else {
            $controllers = @($env:SGPS_DIRECTORY_CONTROLLERS.Split(',') | ForEach-Object { $_.Trim() })
            $password = ConvertTo-SecureString $env:SGPS_DIRECTORY_PASSWORD -AsPlainText -Force
            $cases = @(
                @{
                    Name = $adTests[0]
                    Arguments = @{
                        DomainController = @($controllers[0])
                        DisplayName = "$($Context.TestPrefix)_AdSingle"
                        AssetPartition = "$($Context.TestPrefix)_MissingPartition"
                        AssetPartitionId = $partition.Id
                    }
                    Controllers = @($controllers[0])
                    DisplayName = "$($Context.TestPrefix)_AdSingle"
                }
                @{
                    Name = $adTests[1]
                    Arguments = @{
                        DomainController = $controllers
                        DisplayName = "$($Context.TestPrefix)_AdMultiple"
                        AssetPartition = $partition.Name
                    }
                    Controllers = $controllers
                    DisplayName = "$($Context.TestPrefix)_AdMultiple"
                }
                @{
                    Name = $adTests[2]
                    Arguments = @{
                        AssetPartitionId = $partition.Id
                        DisplayName = "$($Context.TestPrefix)_AdDns"
                    }
                    Controllers = @()
                    DisplayName = "$($Context.TestPrefix)_AdDns"
                }
            )
            foreach ($case in $cases) {
                if ($case.Name -eq $adTests[1] -and $controllers.Count -lt 2) {
                    Test-SgPsSkip $case.Name "Set at least two comma-separated SGPS_DIRECTORY_CONTROLLERS"
                    continue
                }
                Test-SgPsAssert $case.Name {
                    $arguments = $case.Arguments
                    $created = New-SafeguardDirectory -Insecure -ServiceAccountDomainName $env:SGPS_DIRECTORY_DOMAIN `
                        -ServiceAccountName $env:SGPS_DIRECTORY_USERNAME -ServiceAccountPassword $password @arguments
                    $Context.SuiteData["AssetIds"].Add($created.Id)
                    try {
                        $readback = Get-SafeguardAsset -Insecure -AssetToGet $created.Id -AssetPartitionId $partition.Id
                        foreach ($asset in @($created, $readback)) {
                            if ($asset.Name -ne $case.DisplayName -or $asset.AssetPartitionId -ne $partition.Id) { return $false }
                            $actual = @($asset.DirectoryAssetProperties.DomainControllers | ForEach-Object { $_.NetworkAddress })
                            if ($actual.Count -ne $case.Controllers.Count) { return $false }
                            if (@($case.Controllers | Where-Object { $_ -notin $actual }).Count) { return $false }
                        }
                        $true
                    }
                    finally {
                        # A service account cannot belong to two directory assets in the same partition.
                        Remove-SafeguardAsset -Insecure -AssetToDelete $created.Id -AssetPartitionId $partition.Id
                        $null = $Context.SuiteData["AssetIds"].Remove($created.Id)
                    }
                }
            }
        }

        $ldapTest = "LDAP directory preserves its network address, custom name, partition, and TLS defaults"
        if (-not $Context.SuiteData["LdapConfigured"]) {
            Test-SgPsSkip $ldapTest "Set SGPS_LDAP_ADDRESS, SGPS_LDAP_BINDDN, and SGPS_LDAP_PASSWORD for an LDAPS server"
        }
        else {
            Test-SgPsAssert $ldapTest {
                $password = ConvertTo-SecureString $env:SGPS_LDAP_PASSWORD -AsPlainText -Force
                $displayName = "$($Context.TestPrefix)_Ldap"
                $created = New-SafeguardDirectory -Insecure -Platform 526 -NetworkAddress $env:SGPS_LDAP_ADDRESS `
                    -ServiceAccountDistinguishedName $env:SGPS_LDAP_BINDDN -ServiceAccountPassword $password `
                    -DisplayName $displayName -AssetPartition $partition.Name -DoNotVerifyServerSslCertificate
                $Context.SuiteData["AssetIds"].Add($created.Id)
                $readback = Get-SafeguardAsset -Insecure -AssetToGet $created.Id -AssetPartitionId $partition.Id
                foreach ($asset in @($created, $readback)) {
                    if ($asset.Name -ne $displayName -or $asset.AssetPartitionId -ne $partition.Id -or
                        $asset.NetworkAddress -ne $env:SGPS_LDAP_ADDRESS -or $asset.ConnectionProperties.Port -ne 636 -or
                        -not $asset.ConnectionProperties.UseSslEncryption) { return $false }
                }
                $true
            }
        }

        # Schema mapping tests use a directory identity provider that already exists on the appliance.
        $schemaTests = @(
            "Get-SafeguardDirectoryIdentityProviderSchemaMapping Group returns the mapping object"
            "Get-SafeguardDirectoryIdentityProviderSchemaMapping Group keeps list console output"
            "Set-SafeguardDirectoryIdentityProviderSchemaMapping Group returns the saved mapping object"
        )
        $directory = @(Get-SafeguardDirectoryIdentityProvider -Insecure) |
            Where-Object { $null -ne $_.DirectoryProperties.SchemaProperties.GroupProperties } | Select-Object -First 1
        if (-not $directory) {
            foreach ($name in $schemaTests) {
                Test-SgPsSkip $name "Requires an existing directory identity provider on the appliance"
            }
        }
        else {
            $expectedGroup = $directory.DirectoryProperties.SchemaProperties.GroupProperties

            Test-SgPsAssert $schemaTests[0] {
                $mapping = Get-SafeguardDirectoryIdentityProviderSchemaMapping -Insecure $directory.Id Group
                $mapping.GetType().FullName -notlike "Microsoft.PowerShell.Commands.Internal.Format.*" -and
                    $mapping.PSObject.TypeNames[0] -eq "Safeguard.DirectoryGroupSchemaMapping" -and
                    $mapping.GroupClassType -eq $expectedGroup.GroupClassType -and
                    $mapping.MemberAttribute -eq $expectedGroup.MemberAttribute
            }

            Test-SgPsAssert $schemaTests[1] {
                $text = Get-SafeguardDirectoryIdentityProviderSchemaMapping -Insecure $directory.Id Group | Out-String
                $text -match '(?m)^GroupClassType\s+:' -and $text -match '(?m)^MemberAttribute\s+:'
            }

            # Saving the current mapping unchanged verifies the return value without altering the directory.
            Test-SgPsAssert $schemaTests[2] {
                $current = Get-SafeguardDirectoryIdentityProviderSchemaMapping -Insecure $directory.Id Group
                $saved = Set-SafeguardDirectoryIdentityProviderSchemaMapping -Insecure $directory.Id Group $current
                $saved.GetType().FullName -notlike "Microsoft.PowerShell.Commands.Internal.Format.*" -and
                    $saved.PSObject.TypeNames[0] -eq "Safeguard.DirectoryGroupSchemaMapping" -and
                    $saved.GroupClassType -eq $expectedGroup.GroupClassType -and
                    $saved.NameAttribute -eq $expectedGroup.NameAttribute
            }
        }
    }

    Cleanup = { param($Context) }
}
