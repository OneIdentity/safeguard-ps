#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1') -Force
    $script:Sections = @('ManifestFile', 'ManifestExport', 'ManifestAlias', 'DuplicateFunction') |
        ForEach-Object { @{ Section = $_ } }
    $script:Modules = Get-SgPsContractModuleName | ForEach-Object { @{ Name = $_ } }
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'ContractTestHelpers.psm1')
}

Describe 'Module manifest' {
    It 'Has no <Section> violations' -ForEach $script:Sections {
        Assert-SgPsNoContractViolation (Get-SgPsUnallowedViolation -Section $Section)
    }

    It 'Has no stale <Section> allowlist entries' -ForEach $script:Sections {
        Assert-SgPsNoContractViolation (Get-SgPsStaleAllowlistEntry -Section $Section)
    }

    Context 'Unexported public-looking functions' {
        It 'Exports or allowlists Verb-Safeguard* functions in <Name>' -ForEach $script:Modules {
            Assert-SgPsNoContractViolation (Get-SgPsUnallowedViolation -Section UnexportedFunction -Module $Name)
        }

        It 'Has no stale UnexportedFunction allowlist entries' {
            Assert-SgPsNoContractViolation (Get-SgPsStaleAllowlistEntry -Section UnexportedFunction)
        }
    }

    Context 'Imported module' {
        BeforeAll {
            $script:Inventory = Get-SgPsContractInventory
            $script:Module = Import-Module (Join-Path $script:Inventory.SourceRoot 'safeguard-ps.psd1') -Force -PassThru |
                Where-Object Name -eq 'safeguard-ps'
        }

        AfterAll {
            Remove-Module -Name safeguard-ps -Force -ErrorAction SilentlyContinue
        }

        It 'Exports exactly the manifest functions' {
            $differences = Compare-Object @($script:Inventory.Manifest.FunctionsToExport) @($script:Module.ExportedFunctions.Keys) |
                ForEach-Object { "$($_.InputObject) ($($_.SideIndicator))" }
            Assert-SgPsNoContractViolation $differences
        }

        It 'Exports exactly the manifest aliases, each resolving to an exported function' {
            $differences = Compare-Object @($script:Inventory.Manifest.AliasesToExport) @($script:Module.ExportedAliases.Keys) |
                ForEach-Object { "$($_.InputObject) ($($_.SideIndicator))" }
            $unresolved = foreach ($alias in $script:Module.ExportedAliases.Values) {
                if (-not $script:Module.ExportedFunctions.ContainsKey([string]$alias.ResolvedCommandName)) {
                    "$($alias.Name) -> '$($alias.ResolvedCommandName)'"
                }
            }
            Assert-SgPsNoContractViolation (@($differences) + @($unresolved))
        }
    }
}
