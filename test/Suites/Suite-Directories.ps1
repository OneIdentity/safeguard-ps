@{
    Name        = "Directory Creation"
    Description = "Tests AD controller selection and AD/LDAP asset names and partitions"
    Modules     = @("directories")
    SetupModules = @("assetpartitions", "assets")
    Requires    = @()
    Tags        = @()

    Setup = {
        param($Context)

        if (-not (Test-SgPsRequires -Capability ActiveDirectory -Context $Context) -and
            -not (Test-SgPsRequires -Capability Ldap -Context $Context)) { return }

        foreach ($suffix in "AdSingle", "AdMultiple", "AdDns", "Ldap") {
            Remove-SgPsStaleTestObject -Collection Assets -Name "$($Context.TestPrefix)_$suffix"
        }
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
        if (Test-SgPsRequires -Capability ActiveDirectory -Context $Context -TestName $adTests) {
            $ad = $Context.Environment.ActiveDirectory
            $controllers = @($ad.Controllers)
            $password = ConvertTo-SecureString $ad.Password -AsPlainText -Force
            $cases = @(
                @{
                    Name = $adTests[0]
                    Capability = "ActiveDirectoryController"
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
                    Capability = "ActiveDirectoryControllerPair"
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
                if ($case.Capability -and -not (Test-SgPsRequires -Capability $case.Capability -Context $Context -TestName $case.Name)) {
                    continue
                }
                Test-SgPsAssert $case.Name {
                    $arguments = $case.Arguments
                    $created = New-SafeguardDirectory -Insecure -ServiceAccountDomainName $ad.Domain `
                        -ServiceAccountName $ad.Username -ServiceAccountPassword $password @arguments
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
        if (Test-SgPsRequires -Capability Ldap -Context $Context -TestName $ldapTest) {
            $ldap = $Context.Environment.Ldap
            Test-SgPsAssert $ldapTest {
                $password = ConvertTo-SecureString $ldap.Password -AsPlainText -Force
                $displayName = "$($Context.TestPrefix)_Ldap"
                $created = New-SafeguardDirectory -Insecure -Platform 526 -NetworkAddress $ldap.Address `
                    -ServiceAccountDistinguishedName $ldap.BindDn -ServiceAccountPassword $password `
                    -DisplayName $displayName -AssetPartition $partition.Name -DoNotVerifyServerSslCertificate
                $Context.SuiteData["AssetIds"].Add($created.Id)
                $readback = Get-SafeguardAsset -Insecure -AssetToGet $created.Id -AssetPartitionId $partition.Id
                foreach ($asset in @($created, $readback)) {
                    if ($asset.Name -ne $displayName -or $asset.AssetPartitionId -ne $partition.Id -or
                        $asset.NetworkAddress -ne $ldap.Address -or $asset.ConnectionProperties.Port -ne 636 -or
                        -not $asset.ConnectionProperties.UseSslEncryption) { return $false }
                }
                $true
            }
        }

        $schemaTests = @(
            "Get-SafeguardDirectoryIdentityProviderSchemaMapping Group returns the mapping object"
            "Get-SafeguardDirectoryIdentityProviderSchemaMapping Group keeps list console output"
            "Set-SafeguardDirectoryIdentityProviderSchemaMapping Group returns the saved mapping object"
        )
        if (Test-SgPsRequires -Capability ActiveDirectory -Context $Context -TestName $schemaTests) {
            $ad = $Context.Environment.ActiveDirectory
            $name = "$($Context.TestPrefix)_DirectorySchema"
            Remove-SgPsStaleTestObject -Collection IdentityProviders -Name $name
            $directory = New-SafeguardDirectoryIdentityProvider -Insecure -DisplayName $name `
                -ServiceAccountDomainName $ad.Domain -ServiceAccountName $ad.Username `
                -ServiceAccountPassword (ConvertTo-SecureString $ad.Password -AsPlainText -Force)
            $id = $directory.Id
            Register-SgPsTestCleanup -Description "Delete directory schema identity provider" -Action ({
                param($Ctx)
                Remove-SafeguardDirectoryIdentityProvider -Insecure $id
            }.GetNewClosure())

            $expectedGroup = (Get-SafeguardDirectoryIdentityProvider -Insecure $id).DirectoryProperties.SchemaProperties.GroupProperties
            if (-not $expectedGroup) {
                throw "The disposable Active Directory identity provider did not return a group schema mapping."
            }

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

            # Saving the current mapping verifies the return value without changing the schema.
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
