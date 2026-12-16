#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot 'SuiteMetadataTestHelpers.psm1') -Force
    $script:Suites = @(Get-SgPsSuiteMetadataInventory | ForEach-Object { @{ Suite = $_; Name = $_.Name } })
}

BeforeAll {
    $sourceRoot = Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))) 'src'
    $testRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    Import-Module (Join-Path $testRoot 'SafeguardPsTestEnvironment.psm1')
    $script:Capabilities = @(Get-SgPsEnvironmentCapability)
    $script:ModuleNames = @(Get-ChildItem -LiteralPath $sourceRoot -Filter '*.psm1' |
        ForEach-Object BaseName)
    $script:TagNames = @('core-smoke', 'readonly', 'optional', 'disruptive', 'signalr', 'auth')
}

Describe 'E2E suite metadata' {
    It '<Name> declares primary modules, requirements, and controlled tags' -ForEach $script:Suites {
        $Suite.ParseErrors | Should -BeNullOrEmpty
        $Suite.Metadata.ContainsKey('Modules') | Should -BeTrue
        $Suite.Metadata.Modules.Count | Should -BeGreaterThan 0
        $Suite.Metadata.ContainsKey('Requires') | Should -BeTrue
        foreach ($capability in $Suite.Metadata.Requires) {
            $capability | Should -BeIn $script:Capabilities
        }
        @($Suite.Metadata.Requires | Sort-Object -Unique).Count | Should -Be $Suite.Metadata.Requires.Count
        $Suite.Metadata.ContainsKey('Tags') | Should -BeTrue
        foreach ($tag in $Suite.Metadata.Tags) {
            $tag | Should -BeIn $script:TagNames
        }
        if ($Suite.Metadata.Tags -contains 'core-smoke') {
            $Suite.Metadata.Tags | Should -Not -Contain 'optional'
            $Suite.Metadata.Tags | Should -Not -Contain 'disruptive'
        }
    }

    It '<Name> declares only existing, nonduplicated module names' -ForEach $script:Suites {
        $modules = @($Suite.Metadata.Modules) + @($Suite.Metadata.SetupModules)
        foreach ($module in $modules) {
            $module | Should -BeIn $script:ModuleNames
        }
        @($modules | Sort-Object -Unique).Count | Should -Be $modules.Count
    }

    It '<Name> accounts for every literal Safeguard command reference' -ForEach $script:Suites {
        $modules = @($Suite.Metadata.Modules) + @($Suite.Metadata.SetupModules)
        $violations = foreach ($call in $Suite.Calls) {
            if ($call.Command -eq 'Test-SgPsSkip') {
                "$Name must use Requires or Test-SgPsRequires instead of recording skips directly"
            }
            elseif (-not $call.Modules) {
                "Unknown Safeguard command: $($call.Command)"
            }
            elseif (-not @($call.Modules | Where-Object { $_ -in $modules })) {
                "$($call.Command) belongs to $($call.Modules -join ', '), not declared by $Name"
            }
        }
        $violations | Should -BeNullOrEmpty
    }
}

Describe 'Suite loading diagnostics' -Skip:($PSVersionTable.PSVersion.Major -lt 7) {
    BeforeAll {
        $testRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
        Import-Module (Join-Path $testRoot 'SafeguardPsTestFramework.psm1') -Force
    }

    It 'Reports missing Modules without discarding the suite definition' {
        $file = Join-Path $TestDrive 'Suite-Missing.ps1'
        Set-Content -LiteralPath $file -Value '@{ Name = "Missing"; Tags = @() }'
        $warnings = @()
        $suite = Import-SgPsTestSuite -SuiteFile $file -WarningVariable warnings -WarningAction SilentlyContinue
        $suite.Name | Should -Be 'Missing'
        $warnings.Count | Should -Be 1
        $warnings[0].Message | Should -Match 'missing Modules'
    }

    It 'Loads declared Modules without a warning' {
        $file = Join-Path $TestDrive 'Suite-Declared.ps1'
        Set-Content -LiteralPath $file -Value '@{ Name = "Declared"; Modules = @("users"); Tags = @() }'
        $warnings = @()
        $suite = Import-SgPsTestSuite -SuiteFile $file -WarningVariable warnings -WarningAction SilentlyContinue
        $suite.Modules | Should -Contain 'users'
        $warnings | Should -BeNullOrEmpty
    }
}

Describe 'Static suite command scanning' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot 'SuiteMetadataTestHelpers.psm1')
    }

    It 'Finds nested, qualified, helper, and unknown command literals without executing code' {
        $file = Join-Path $TestDrive 'Suite-Static.ps1'
        Set-Content -LiteralPath $file -Value @(
            'throw "Suite bodies must not execute during discovery"'
            '@{'
            '    Name = "Static"; Modules = @("users"); Requires = @(); Tags = @()'
            '    Setup = { & "safeguard-ps\New-SafeguardUser" }'
            '    Execute = {'
            '        Test-SgPsAssert "Nested call" { Get-SafeguardUser }'
            '        Test-SgPsPagedListComplete -CommandName "Get-SafeguardAsset"'
            '        Get-SafeguardNonexistentCommand'
            '        # Remove-SafeguardUser is only a comment.'
            '        $label = "Edit-SafeguardUser is only prose"'
            '    }'
            '}'
        )
        $suite = Get-SgPsSuiteMetadataInventory -Path $file
        $suite.Metadata.Modules | Should -Contain 'users'
        $suite.Calls.Count | Should -Be 4
        ($suite.Calls | Where-Object Command -eq 'New-SafeguardUser').Modules | Should -Contain 'users'
        ($suite.Calls | Where-Object Command -eq 'Get-SafeguardUser').Modules | Should -Contain 'users'
        ($suite.Calls | Where-Object Command -eq 'Get-SafeguardAsset').Modules | Should -Contain 'assets'
        ($suite.Calls | Where-Object Command -eq 'Get-SafeguardNonexistentCommand').Modules | Should -BeNullOrEmpty
    }

    It 'Leaves absent primary metadata absent instead of inferring it from calls' {
        $file = Join-Path $TestDrive 'Suite-MissingMetadata.ps1'
        Set-Content -LiteralPath $file -Value '@{ Name = "Missing"; Execute = { Get-SafeguardUser } }'
        $suite = Get-SgPsSuiteMetadataInventory -Path $file
        $suite.Metadata.ContainsKey('Modules') | Should -BeFalse
        $suite.Calls.Command | Should -Contain 'Get-SafeguardUser'
    }

    It 'Includes command references from a suite helper module the suite names' {
        $root = Join-Path $TestDrive 'HelperSuites'
        New-Item -ItemType Directory -Path $root | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'Fixtures.psm1') -Value 'function New-Fixture { New-SafeguardAsset }'
        Set-Content -LiteralPath (Join-Path $root 'Suite-WithHelper.ps1') -Value @(
            '@{ Name = "Helper"; Modules = @("users"); Requires = @(); Tags = @()'
            '    Execute = { Import-Module (Join-Path $PSScriptRoot "Fixtures.psm1"); Get-SafeguardUser } }'
        )
        $suite = Get-SgPsSuiteMetadataInventory -Path $root
        $suite.Helpers | Should -Be 'Fixtures.psm1'
        $suite.Calls.Command -join ',' | Should -Be 'Get-SafeguardUser,New-SafeguardAsset'
        ($suite.Calls | Where-Object Command -eq 'New-SafeguardAsset').Modules | Should -Contain 'assets'
    }
}
