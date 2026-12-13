#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1') -Force
    $script:Files = Get-SgPsContractFileName | ForEach-Object { @{ Name = $_ } }
    $script:Sections = @(
        @{ Section = 'NonAscii'; Rule = 'ASCII only (a leading UTF-8 BOM is allowed)' }
        @{ Section = 'ParseError'; Rule = 'parses without errors' }
        @{ Section = 'Ps7Syntax'; Rule = 'no PowerShell 7-only syntax' }
    )
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1')
}

Describe 'Windows PowerShell 5.1 source compatibility: <Rule>' -ForEach $script:Sections {
    It 'Holds for <Name>' -ForEach $script:Files {
        Assert-SgPsNoContractViolation (Get-SgPsUnallowedViolation -Section $Section -Module $Name)
    }

    It 'Has no stale <Section> allowlist entries' {
        Assert-SgPsNoContractViolation (Get-SgPsStaleAllowlistEntry -Section $Section)
    }
}
