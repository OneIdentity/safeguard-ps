#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1') -Force
    $script:Modules = Get-SgPsContractModuleName | ForEach-Object { @{ Name = $_ } }
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1')
}

Describe 'Exported command help' {
    It 'Gives exports in <Name> a synopsis, description, and example' -ForEach $script:Modules {
        Assert-SgPsNoContractViolation (Get-SgPsUnallowedViolation -Section Help -Module $Name)
    }

    It 'Has no stale Help allowlist entries' {
        Assert-SgPsNoContractViolation (Get-SgPsStaleAllowlistEntry -Section Help)
    }
}
