#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.0.0' }

# Assignment collections page until an empty page; a page that repeats an earlier page must fail
# instead of looping, while legitimate full and short pages keep their returned order.

Describe 'Assignment collection paging' {
    BeforeAll {
        $src = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'src'
        Import-Module (Join-Path $src 'safeguard-ps.psd1') -Force
        foreach ($module in 'sg-utilities', 'policies') {
            Import-Module (Join-Path $src "$module.psm1")
        }

        # Serves "<url>" -> list of pages; pages past the list are empty. Mirrors Invoke-SafeguardMethod,
        # which enumerates non-empty JSON arrays and emits an empty array as one unenumerated object.
        $script:FakeApi = {
            param($Method, $RelativeUrl, $Parameters)
            $script:Calls.Add([pscustomobject]@{ Method = $Method; Url = $RelativeUrl; Page = $Parameters.page; Limit = $Parameters.limit })
            if ($RelativeUrl -eq 'AccessPolicies/7') { return [pscustomobject]@{ Id = 7; RoleId = 3 } }
            if (-not $script:Pages.ContainsKey($RelativeUrl)) { throw "Unexpected request: $Method $RelativeUrl" }
            $pages = $script:Pages[$RelativeUrl]
            if ($pages -is [scriptblock]) { $page = @(& $pages $Parameters.page) }
            elseif ($Parameters.page -lt $pages.Count) { $page = @($pages[$Parameters.page]) }
            else { $page = @() }
            if ($page.Count -gt 0) { $page } else { , $page }
        }

        function script:Get-Collection([string]$Url) {
            InModuleScope sg-utilities -Parameters @{ Url = $Url } {
                param($Url)
                Get-SafeguardAssignmentCollection -RelativeUrl $Url
            }
        }
        function script:Principal([int]$Id, [string]$Name) { [pscustomobject]@{ Id = $Id; Name = $Name; PrincipalKind = 'User' } }
        function script:ApproverSet([int]$Required, [object[]]$Approvers) {
            [pscustomobject]@{ RequiredApprovers = $Required; Approvers = $Approvers }
        }
    }

    BeforeEach {
        $script:Calls = [System.Collections.Generic.List[object]]::new()
        $script:Pages = @{}
        foreach ($module in 'sg-utilities', 'policies') {
            Mock Invoke-SafeguardMethod { & $script:FakeApi $Method $RelativeUrl $Parameters } -ModuleName $module
        }
    }

    It 'fails on the first repeated page instead of looping' {
        $page = @((Principal 1 'one'), (Principal 2 'two'))
        $script:Pages['Roles/5/Members'] = { param($PageNumber) $page }.GetNewClosure()

        { Get-Collection 'Roles/5/Members' } |
            Should -Throw "*'Roles/5/Members': page 1 repeated page 0 (2 items); the collection is incomplete*"
        $script:Calls.Count | Should -Be 2
    }

    It 'fails when pages cycle back to an earlier page' {
        $a = @((Principal 1 'one'))
        $b = @((Principal 2 'two'))
        $script:Pages['Identities'] = { param($PageNumber) if ($PageNumber % 2 -eq 0) { $a } else { $b } }.GetNewClosure()

        { Get-Collection 'Identities' } | Should -Throw "*'Identities': page 2 repeated page 0 (1 items)*"
        $script:Calls.Count | Should -Be 3
    }

    It 'continues past full and short pages and stops at the first empty page' {
        $script:Pages['Roles/5/Members'] = @(
            @((Principal 1 'one'), (Principal 2 'two')),
            @((Principal 3 'three')),
            @((Principal 4 'four'), (Principal 5 'five'))
        )

        $result = @(Get-Collection 'Roles/5/Members')

        @($result.Id) | Should -Be @(1, 2, 3, 4, 5)
        @($script:Calls.Page) | Should -Be @(0, 1, 2, 3)
        @($script:Calls | Where-Object { $_.Limit -ne 100 }).Count | Should -Be 0
    }

    It 'returns nothing when the first page is empty' {
        $script:Pages['Roles/5/Members'] = @()

        @(Get-Collection 'Roles/5/Members').Count | Should -Be 0
        $script:Calls.Count | Should -Be 1
    }

    Context 'Approver sets without Ids' {
        BeforeEach {
            # Identical-looking sets are authored separately and must all be kept, in order.
            $alice = Principal 11 'alice'
            $bob = Principal 12 'bob'
            $carol = Principal 13 'carol'
            $script:SetPages = @(
                @((ApproverSet 1 @($alice, $bob)), (ApproverSet 1 @($alice, $bob))),
                @((ApproverSet 1 @($alice, $bob))),
                @((ApproverSet 2 @($carol, $alice)), (ApproverSet 1 @($carol)))
            )
            $script:Pages['AccessPolicies/7/ApproverSets'] = $script:SetPages
            $script:Pages['Identities'] = @(, @($alice, $bob, $carol))
        }

        It 'returns every set with unchanged order, boundaries and quorum' {
            # Sets are serialized one at a time because Windows PowerShell can wrap a whole array as {"value":[...]}.
            $expected = @($script:SetPages | ForEach-Object { $_ } | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 100 -Compress })

            $result = @(Get-SafeguardAccessPolicyApprover -PolicyToGet ([pscustomobject]@{ Id = 7 }) |
                ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 100 -Compress })

            $result.Count | Should -Be 5
            for ($i = 0; $i -lt $expected.Count; $i++) { $result[$i] | Should -BeExactly $expected[$i] }
        }

        It 'keeps SetIndex and RequiredApprovers aligned when resolving groups' {
            $result = @(Get-SafeguardAccessPolicyApprover -PolicyToGet ([pscustomobject]@{ Id = 7 }) -ResolveGroups)

            @($result.SetIndex) | Should -Be @(0, 1, 2, 3, 4)
            @($result.RequiredApprovers) | Should -Be @(1, 1, 1, 2, 1)
            for ($i = 0; $i -lt 3; $i++) { @($result[$i].Approvers.Id) | Should -Be @(11, 12) }
            @($result[3].Approvers.Id) | Should -Be @(11, 13)
            @($result[4].Approvers.Id) | Should -Be @(13)
            @($result[3].Approvers[0].Grants.SetIndex) | Should -Be @(3)
        }

        It 'fails rather than returning a partial report when approver set pages stop progressing' {
            $sets = $script:SetPages[0]
            $script:Pages['AccessPolicies/7/ApproverSets'] = { param($PageNumber) $sets }.GetNewClosure()

            { Get-SafeguardAccessPolicyApprover -PolicyToGet ([pscustomobject]@{ Id = 7 }) -ResolveGroups } |
                Should -Throw "*'AccessPolicies/7/ApproverSets': page 1 repeated page 0*"
            @($script:Calls | Where-Object { $_.Url -eq 'AccessPolicies/7/ApproverSets' }).Count | Should -Be 2
        }
    }
}
