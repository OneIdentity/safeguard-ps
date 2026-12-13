#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1') -Force
    $script:Modules = Get-SgPsContractModuleName | ForEach-Object { @{ Name = $_ } }
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1')
}

Describe 'ConvertTo-Json depth' {
    It 'Passes -Depth 100 in <Name>' -ForEach $script:Modules {
        Assert-SgPsNoContractViolation (Get-SgPsUnallowedViolation -Section ConvertToJsonDepth -Module $Name)
    }

    It 'Has no stale ConvertToJsonDepth allowlist entries' {
        Assert-SgPsNoContractViolation (Get-SgPsStaleAllowlistEntry -Section ConvertToJsonDepth)
    }
}
