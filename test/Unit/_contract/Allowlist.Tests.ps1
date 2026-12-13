#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1')
}

Describe 'Contract allowlist' {
    It 'Declares every contract section and DynamicModule' {
        $allowlist = Get-SgPsContractAllowlist
        $expected = @(Get-SgPsContractSectionName) + 'DynamicModule'
        @($expected | Where-Object { -not $allowlist.ContainsKey($_) }) | Should -BeNullOrEmpty
        @($allowlist.Keys | Where-Object { $expected -notcontains $_ }) | Should -BeNullOrEmpty
    }

    It 'Gives every entry a reason' {
        $allowlist = Get-SgPsContractAllowlist
        $missing = foreach ($section in $allowlist.Keys) {
            foreach ($key in $allowlist[$section].Keys) {
                if ([string]::IsNullOrWhiteSpace([string]$allowlist[$section][$key])) { "$section '$key'" }
            }
        }
        Assert-SgPsNoContractViolation $missing
    }

    It 'Lists only DynamicModule files that exist and are not in the manifest' {
        $inventory = Get-SgPsContractInventory
        $problems = foreach ($name in $inventory.Allowlist.DynamicModule.Keys) {
            $file = $inventory.Files | Where-Object Name -eq $name
            if (-not $file) { "DynamicModule '$name' does not exist in src" }
            elseif ($file.IsLoaded) { "DynamicModule '$name' is already the root or a nested module" }
        }
        Assert-SgPsNoContractViolation $problems
    }
}
