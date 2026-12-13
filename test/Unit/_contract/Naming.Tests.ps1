#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1') -Force
    $script:Modules = Get-SgPsContractModuleName | ForEach-Object { @{ Name = $_ } }
    $script:Sections = @(
        @{ Section = 'UnapprovedVerb'; Rule = 'use approved verbs' }
        @{ Section = 'NounPrefix'; Rule = 'prefix nouns with Safeguard' }
        @{ Section = 'PluralNoun'; Rule = 'use singular nouns' }
    )
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1')
}

Describe 'Exported command naming: <Rule>' -ForEach $script:Sections {
    It 'Holds for <Name>' -ForEach $script:Modules {
        Assert-SgPsNoContractViolation (Get-SgPsUnallowedViolation -Section $Section -Module $Name)
    }

    It 'Has no stale <Section> allowlist entries' {
        Assert-SgPsNoContractViolation (Get-SgPsStaleAllowlistEntry -Section $Section)
    }
}
