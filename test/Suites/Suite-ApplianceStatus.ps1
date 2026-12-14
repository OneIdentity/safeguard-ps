@{
    Name        = "Appliance Status"
    Description = "Tests read-only appliance status, version, health, time, name, and state"
    Modules     = @("clustering", "maintenance", "safeguard-ps")
    Requires    = @()
    Tags        = @("core-smoke", "readonly")

    Setup = {
        param($Context)
    }

    Execute = {
        param($Context)

        # --- Get-SafeguardStatus ---
        Test-SgPsAssert "Get-SafeguardStatus returns appliance status" {
            $status = Get-SafeguardStatus -Appliance $Context.Appliance -Insecure
            $null -ne $status
        }

        # --- Get-SafeguardVersion ---
        Test-SgPsAssert "Get-SafeguardVersion returns version info" {
            $version = Get-SafeguardVersion -Appliance $Context.Appliance -Insecure
            $null -ne $version -and $null -ne $version.Build
        }

        # --- Test-SafeguardVersion ---
        Test-SgPsAssert "Test-SafeguardVersion validates appliance version" {
            $result = Test-SafeguardVersion -Appliance $Context.Appliance -Insecure "2.0"
            $result -eq $true
        }

        # --- Get-SafeguardApplianceName ---
        Test-SgPsAssert "Get-SafeguardApplianceName returns name" {
            $name = Get-SafeguardApplianceName -Insecure
            $null -ne $name -and $name.Length -gt 0
        }

        # --- Get-SafeguardTime ---
        Test-SgPsAssert "Get-SafeguardTime returns current time" {
            $time = Get-SafeguardTime -Appliance $Context.Appliance -Insecure
            $null -ne $time
        }

        # --- Get-SafeguardHealth ---
        Test-SgPsAssert "Get-SafeguardHealth returns health status" {
            $health = Get-SafeguardHealth -Insecure
            $null -ne $health
        }

        # --- Get-SafeguardHealth with ForceUpdate ---
        Test-SgPsAssert "Get-SafeguardHealth with ForceUpdate" {
            $health = Get-SafeguardHealth -Insecure -ForceUpdate
            $null -ne $health
        }

        # --- Get-SafeguardApplianceState ---
        Test-SgPsAssert "Get-SafeguardApplianceState returns state" {
            $state = Get-SafeguardApplianceState -Insecure
            $null -ne $state
        }

        # --- Get-SafeguardClusterHealth ---
        $members = @(Invoke-SafeguardMethod -Insecure Core GET "Cluster/Members")
        $Context.SuiteData["ClusterMembers"] = $members

        Test-SgPsAssert "Get-SafeguardClusterHealth returns one health object per member matching the API" {
            $list = @(Get-SafeguardClusterHealth -Insecure)
            if ($list.Count -ne $members.Count -or $list.Count -lt 1) { return $false }
            foreach ($item in $list) {
                if ($item.GetType().FullName -like "Microsoft.PowerShell.Commands.Internal.Format.*") { return $false }
                if ($item.PSObject.TypeNames[0] -ne "Safeguard.ClusterHealth") { return $false }
            }
            $expected = @($members | ForEach-Object { $_.Health.ApplianceId }) | Sort-Object
            $actual = @($list | ForEach-Object { $_.ApplianceId }) | Sort-Object
            (Compare-Object $expected $actual).Count -eq 0
        }

        Test-SgPsAssert "Get-SafeguardClusterHealth properties are directly accessible" {
            $health = @(Get-SafeguardClusterHealth -Insecure)[0]
            $member = $members | Where-Object { $_.Health.ApplianceId -eq $health.ApplianceId }
            $null -ne $health.AccessWorkflow -and $health.AccessWorkflow.Status -eq $member.Health.AccessWorkflow.Status
        }

        Test-SgPsAssert "Get-SafeguardClusterHealth -Member returns that member's health object" {
            $member = $members[0]
            $health = @(Get-SafeguardClusterHealth -Insecure -Member $member.Id)
            $health.Count -eq 1 -and $health[0].ApplianceId -eq $member.Health.ApplianceId -and
                $health[0].PSObject.TypeNames[0] -eq "Safeguard.ClusterHealth"
        }

        foreach ($category in @("AuditLog", "ClusterCommunication", "ClusterConnectivity", "AccessWorkflow",
                                "PolicyData", "ResourceUsage", "SessionsModule", "HardwareSecurityModule")) {
            Test-SgPsAssert "Get-SafeguardClusterHealth -Category $category returns status objects matching the API" {
                $expected = @($members | ForEach-Object { $_.Health.$category } | Where-Object { $null -ne $_ })
                $actual = @(Get-SafeguardClusterHealth -Insecure -Category $category)
                if ($expected.Count -lt 1 -or $actual.Count -ne $expected.Count) { return $false }
                for ($i = 0; $i -lt $actual.Count; $i++) {
                    if ($actual[$i].PSObject.TypeNames[0] -ne "Safeguard.ClusterHealthStatus") { return $false }
                    if ($actual[$i].Status -ne $expected[$i].Status) { return $false }
                }
                $true
            }
        }

        Test-SgPsAssert "Get-SafeguardClusterHealth -Category SessionModule is an alias for SessionsModule" {
            $alias = @(Get-SafeguardClusterHealth -Insecure -Category SessionModule)
            $actual = @(Get-SafeguardClusterHealth -Insecure -Category SessionsModule)
            $alias.Count -ge 1 -and $alias.Count -eq $actual.Count -and
                (Compare-Object @($alias.Status) @($actual.Status)).Count -eq 0
        }

        Test-SgPsAssert "Get-SafeguardClusterHealth -Category NodeConnectivity returns node objects matching the API" {
            $expected = @($members | ForEach-Object { $_.Health.ClusterConnectivity.NodeConnectivity } | Where-Object { $null -ne $_ })
            $actual = @(Get-SafeguardClusterHealth -Insecure -Category NodeConnectivity)
            if ($actual.Count -ne $expected.Count) { return $false }
            foreach ($node in $actual) {
                if ($node.PSObject.TypeNames[0] -ne "Safeguard.ClusterNodeConnectivity") { return $false }
                if ($null -eq $node.PSObject.Properties["IsReachable"]) { return $false }
            }
            $true
        }

        Test-SgPsAssert "Get-SafeguardClusterHealth keeps list-style console output" {
            $full = Get-SafeguardClusterHealth -Insecure -Member $members[0].Id | Out-String
            $category = Get-SafeguardClusterHealth -Insecure -Member $members[0].Id -Category AuditLog | Out-String
            $full -match '(?m)^ApplianceId\s+:' -and $full -match '(?m)^AccessWorkflow\s+:' -and
                $category -match '(?m)^Status\s+:' -and $category -match '(?m)^ErrorCode\s+:'
        }

        Test-SgPsAssert "Get-SafeguardClusterHealth rejects an unknown category" {
            try {
                $null = Get-SafeguardClusterHealth -Insecure -Category NotACategory
                $false
            }
            catch {
                $_.FullyQualifiedErrorId -like "ParameterArgumentValidationError*"
            }
        }

        Test-SgPsAssert "Get-SafeguardClusterHealth fails for an unknown member" {
            try {
                $null = Get-SafeguardClusterHealth -Insecure -Member "$($Context.TestPrefix)_NoSuchMember"
                $false
            }
            catch { $true }
        }

        # --- Get-SafeguardApplianceUptime ---
        Test-SgPsAssert "Get-SafeguardApplianceUptime returns uptime" {
            $uptime = Get-SafeguardApplianceUptime -Insecure
            $null -ne $uptime
        }

        # --- Get-SafeguardApplianceAvailability ---
        Test-SgPsAssert "Get-SafeguardApplianceAvailability returns availability" {
            $avail = Get-SafeguardApplianceAvailability -Appliance $Context.Appliance -Insecure
            $null -ne $avail
        }

        # --- Get-SafeguardApplianceVerification ---
        Test-SgPsAssert "Get-SafeguardApplianceVerification returns result" {
            $verify = Get-SafeguardApplianceVerification -Insecure
            $null -ne $verify
        }

        # --- Get-SafeguardTls12OnlyStatus ---
        Test-SgPsAssert "Get-SafeguardTls12OnlyStatus returns status (8.x) or is removed (9.0+)" {
            # The TLS 1.2 Only setting was removed in Safeguard 9.0, which negotiates TLS 1.3.
            # On 8.x the cmdlet returns a boolean; on 9.0+ it warns and returns nothing.
            $major = (Get-SafeguardVersion -Appliance $Context.Appliance -Insecure).Major
            $tls = Get-SafeguardTls12OnlyStatus -Insecure -WarningAction SilentlyContinue
            if ($major -ge 9) { $null -eq $tls } else { $tls -is [bool] }
        }

        # --- Get-SafeguardApplianceDnsSuffix ---
        Test-SgPsAssert "Get-SafeguardApplianceDnsSuffix returns DNS suffix" {
            $suffix = Get-SafeguardApplianceDnsSuffix -Insecure
            # May be null/empty but should not throw; verify type is string or null
            $null -eq $suffix -or $suffix -is [string]
        }
    }

    Cleanup = {
        param($Context)
    }
}
