#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1') -Force
    $script:Modules = Get-SgPsContractModuleName | ForEach-Object { @{ Name = $_ } }
    $script:Sections = @(
        @{ Section = 'MissingBoilerplate'; Rule = 'ErrorAction and Verbose preference lines are present' }
        @{ Section = 'BoilerplateOutsideBegin'; Rule = 'pipeline functions set preferences in begin{}' }
    )
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1')
}

Describe 'Exported function boilerplate: <Rule>' -ForEach $script:Sections {
    It 'Holds for <Name>' -ForEach $script:Modules {
        Assert-SgPsNoContractViolation (Get-SgPsUnallowedViolation -Section $Section -Module $Name)
    }

    It 'Has no stale <Section> allowlist entries' {
        Assert-SgPsNoContractViolation (Get-SgPsStaleAllowlistEntry -Section $Section)
    }
}
