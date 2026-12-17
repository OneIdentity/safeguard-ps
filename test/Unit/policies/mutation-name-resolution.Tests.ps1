#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

# Named mutation targets and written principals must resolve to one exact (case-insensitive)
# name match before any write is sent.

Describe 'Mutation name resolution' {
    BeforeAll {
        $src = Join-Path $PSScriptRoot '..\..\..\src'
        Import-Module (Join-Path $src 'safeguard-ps.psd1') -Force
        foreach ($module in 'sg-utilities', 'groups', 'entitlements', 'policies', 'assetpartitions') {
            Import-Module (Join-Path $src "$module.psm1")
        }
        $script:ApiModules = 'groups', 'entitlements', 'policies', 'assetpartitions'

        # Routes every Web API call through fixtures keyed by "<url>|<filter>" and records it.
        $script:FakeApi = {
            param($Method, $RelativeUrl, $Parameters, $Body)
            $script:Calls.Add([pscustomobject]@{
                Method = $Method; Url = $RelativeUrl; Filter = $Parameters.filter; Q = $Parameters.q; Body = $Body
            })
            if ($Method -ne 'GET') { return [pscustomobject]@{ Id = 1 } }
            $key = "$RelativeUrl|$($Parameters.filter)"
            if ($script:Failures.Contains($key)) { throw "Simulated API error for $key" }
            if ($RelativeUrl -match '/(\d+)$') { return [pscustomobject]@{ Id = [int]$Matches[1]; Name = 'by-id'; Description = $null } }
            if ($null -ne $Parameters.q) { throw "Unexpected broad search: $RelativeUrl q=$($Parameters.q)" }
            $script:Responses[$key]
        }

        function script:Get-Writes { @($script:Calls | Where-Object { $_.Method -ne 'GET' }) }

        function script:NamedItem([int]$Id, [string]$Name) { [pscustomobject]@{ Id = $Id; Name = $Name } }
        function script:PolicyItem([int]$Id, [string]$Name, [int]$RoleId, [string]$RoleName) {
            [pscustomobject]@{ Id = $Id; Name = $Name; RoleId = $RoleId; RoleName = $RoleName }
        }
    }

    BeforeEach {
        $script:Calls = [System.Collections.Generic.List[object]]::new()
        $script:Responses = @{}
        $script:Failures = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($module in $script:ApiModules) {
            Mock Invoke-SafeguardMethod { & $script:FakeApi $Method $RelativeUrl $Parameters $Body } -ModuleName $module
        }
    }

    Describe 'Asset partition owner writes' {
        It 'Writes only the exact partition and group among escaped decoys (<Cmdlet>)' -ForEach @(
            @{ Cmdlet = 'Add-SafeguardAssetPartitionOwner'; Action = 'Add' },
            @{ Cmdlet = 'Remove-SafeguardAssetPartitionOwner'; Action = 'Remove' }
        ) {
            $script:Responses["AssetPartitions|Name ieq 'Lab\'s \*'"] = @((NamedItem 7 "Lab's 1"), (NamedItem 5 "LAB'S *"))
            $script:Responses["UserGroups|Name ieq 'O\'Brien\\\*'"] = @((NamedItem 30 "O'Brien"), (NamedItem 31 "o'brien\*"), (NamedItem 32 "O'Brien\*2"))

            & $Cmdlet "Lab's *" -GroupList "O'Brien\*" | Out-Null

            $writes = @(Get-Writes)
            $writes.Count | Should -Be 1
            $writes[0].Url | Should -BeExactly "AssetPartitions/5/ManagedBy/$Action"
            @($writes[0].Body).Id | Should -Be @(31)
        }

        It 'Rejects a near-match group without writing' {
            $script:Responses["UserGroups|Name ieq 'Admins'"] = @(NamedItem 40 'Admins2')
            { Add-SafeguardAssetPartitionOwner 5 -GroupList 'Admins' } | Should -Throw "*Unable to find user group named 'Admins'*"
            @(Get-Writes).Count | Should -Be 0
        }

        It 'Rejects duplicate exact group names without writing' {
            $script:Responses["UserGroups|Name ieq 'Admins'"] = @((NamedItem 41 'Admins'), (NamedItem 42 'ADMINS'))
            { Remove-SafeguardAssetPartitionOwner 5 -GroupList 'Admins' } | Should -Throw '*Found 2 user groups named*specify the group by Id*'
            @(Get-Writes).Count | Should -Be 0
        }

        It 'Rejects a near-match partition without writing' {
            $script:Responses["AssetPartitions|Name ieq 'Lab'"] = @(NamedItem 7 'Lab 2')
            { Add-SafeguardAssetPartitionOwner 'Lab' -GroupList 31 } | Should -Throw "*Unable to find asset partition named 'Lab'*"
            @(Get-Writes).Count | Should -Be 0
        }

        It 'Surfaces a filter error instead of falling back to a broad search' {
            [void]$script:Failures.Add("AssetPartitions|Name ieq 'Lab'")
            { Add-SafeguardAssetPartitionOwner 'Lab' -GroupList 31 } | Should -Throw '*Simulated API error*'
            @($script:Calls | Where-Object { $null -ne $_.Q }).Count | Should -Be 0
            @(Get-Writes).Count | Should -Be 0
        }

        It 'Keeps ID and object inputs without name lookups' {
            Add-SafeguardAssetPartitionOwner ([pscustomobject]@{ Id = 5 }) -GroupList 31, ([pscustomobject]@{ Id = 32 }) | Out-Null
            @($script:Calls | Where-Object { $_.Filter }).Count | Should -Be 0
            (Get-Writes)[0].Url | Should -BeExactly 'AssetPartitions/5/ManagedBy/Add'
            @((Get-Writes)[0].Body).Id | Should -Be @(31, 32)
        }
    }

    Describe 'Access policy writes' {
        It 'Edits only the exact policy within the exact entitlement among decoys' {
            $script:Responses["Roles|Name ieq 'O\'Brien'"] = @((NamedItem 8 "O'Brien 2"), (NamedItem 9 "o'brien"))
            $script:Responses["AccessPolicies|RoleId eq 9 and Name ieq 'Ops\*'"] = @((PolicyItem 122 'Ops1' 9 'x'), (PolicyItem 123 'OPS*' 9 'x'))

            Edit-SafeguardAccessPolicy 'Ops*' -EntitlementToEdit "O'Brien" -Description 'updated' | Out-Null

            $writes = @(Get-Writes)
            $writes.Count | Should -Be 1
            $writes[0].Method | Should -Be 'PUT'
            $writes[0].Url | Should -BeExactly 'AccessPolicies/123'
        }

        It 'Rejects a single near-match policy without deleting' {
            $script:Responses["AccessPolicies|Name ieq 'Ops policy'"] = @(PolicyItem 124 'Ops policy 2' 9 'Ent')
            { Remove-SafeguardAccessPolicy 'Ops policy' } | Should -Throw "*Unable to find access policy named 'Ops policy'*"
            @(Get-Writes).Count | Should -Be 0
        }

        It 'Rejects duplicate exact policy names across entitlements without deleting' {
            $script:Responses["AccessPolicies|Name ieq 'Ops'"] = @((PolicyItem 125 'Ops' 9 'Ent A'), (PolicyItem 126 'ops' 10 'Ent B'))
            { Remove-SafeguardAccessPolicy 'Ops' } | Should -Throw "*ambiguous*Id 125 in entitlement 'Ent A'*Id 126 in entitlement 'Ent B'*"
            @(Get-Writes).Count | Should -Be 0
        }

        It 'Rejects a near-match entitlement without deleting' {
            $script:Responses["Roles|Name ieq 'Ent'"] = @(NamedItem 9 'Ent 2')
            { Remove-SafeguardAccessPolicy 123 -Entitlement 'Ent' } | Should -Throw "*Unable to find entitlement named 'Ent'*"
            @(Get-Writes).Count | Should -Be 0
        }

        It 'Surfaces an entitlement filter error instead of falling back to a broad search' {
            [void]$script:Failures.Add("Roles|Name ieq 'Ent'")
            { Remove-SafeguardAccessPolicy 123 -Entitlement 'Ent' } | Should -Throw '*Simulated API error*'
            @($script:Calls | Where-Object { $null -ne $_.Q }).Count | Should -Be 0
            @(Get-Writes).Count | Should -Be 0
        }

        It 'Writes the exact approver group among escaped decoys' {
            $script:Responses["UserGroups|Name ieq 'O\'Brien\\\*'"] = @((NamedItem 30 "O'Brien"), (NamedItem 31 "O'BRIEN\*"))
            Add-SafeguardAccessPolicy 9 'New policy' Password -ApproverGroups "O'Brien\*" | Out-Null
            $writes = @(Get-Writes)
            $writes.Count | Should -Be 1
            $writes[0].Body.ApproverSets[0].Approvers[0].Id | Should -Be 31
            $writes[0].Body.ApproverSets[0].Approvers[0].PrincipalKind | Should -Be 'Group'
        }

        It 'Rejects a near-match approver group without creating a policy' {
            $script:Responses["UserGroups|Name ieq 'Approvers'"] = @(NamedItem 33 'Approvers 2')
            { Add-SafeguardAccessPolicy 9 'New policy' Password -ApproverGroups 'Approvers' } | Should -Throw '*Unable to find user group named*'
            @(Get-Writes).Count | Should -Be 0
        }

        It 'Rejects duplicate exact approver-set group names without editing' {
            $script:Responses["UserGroups|Name ieq 'Approvers'"] = @((NamedItem 34 'Approvers'), (NamedItem 35 'approvers'))
            { Edit-SafeguardAccessPolicy 123 -ApproverSets @(@{ RequiredApprovers = 1; ApproverGroups = 'Approvers' }) } |
                Should -Throw '*Found 2 user groups named*'
            @(Get-Writes).Count | Should -Be 0
        }

        It 'Writes the exact scope asset group and rejects a near match' {
            $script:Responses["AssetGroups|Name ieq 'Linux'"] = @((NamedItem 50 'Linux servers'), (NamedItem 51 'LINUX'))
            Set-SafeguardAccessPolicyScopeItem 123 -ScopeAssetGroups 'Linux' | Out-Null
            $writes = @(Get-Writes)
            $writes.Count | Should -Be 1
            $writes[0].Url | Should -BeExactly 'AccessPolicies/123'
            @($writes[0].Body.ScopeItems).Id | Should -Be @(51)

            $script:Calls.Clear()
            $script:Responses["AccountGroups|Name ieq 'Linux'"] = @(NamedItem 52 'Linux root')
            { Set-SafeguardAccessPolicyScopeItem 123 -ScopeAccountGroups 'Linux' } | Should -Throw '*Unable to find account group named*'
            @(Get-Writes).Count | Should -Be 0
        }
    }

    Describe 'Read-only resolution requires an exact name' {
        It 'Rejects the only result returned for a policy read when it is a near match' {
            $script:Responses["AccessPolicies|Name ieq 'Ops'"] = @(PolicyItem 127 'Ops 2' 9 'Ent')
            { Resolve-SafeguardAccessPolicyId 'Ops' } | Should -Throw "*Unable to find access policy named 'Ops'*"
        }
    }
}
