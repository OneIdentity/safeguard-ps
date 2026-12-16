#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\..\SafeguardPsTestSelection.psm1')
}

Describe 'Changed paths to test targets' {
    It 'combines and deduplicates feature, suite, and unit changes without counting docs' {
        $change = Get-SgPsTestChange @(
            'src/policies.psm1', 'src/assets.psm1', 'src/assets.psm1',
            'test/Suites/Suite-Users.ps1', 'test/Unit/a2acallers/request.Tests.ps1', 'test/README.md'
        )

        $change.Modules -join ',' | Should -Be 'assets,policies'
        $change.UnitModules -join ',' | Should -Be '_contract,a2acallers,assets,policies'
        $change.Suites -join ',' | Should -Be 'Users'
        $change.CoreSmoke | Should -BeFalse
        $change.AllUnitTests | Should -BeFalse
    }

    It 'selects core smoke and all unit tests for <Path>' -TestCases @(
        @{ Path = 'src/safeguard-ps.psm1'; Module = 'safeguard-ps' }
        @{ Path = 'src/sg-utilities.psm1'; Module = 'sg-utilities' }
        @{ Path = 'src/ps-utilities.psm1'; Module = 'ps-utilities' }
        @{ Path = 'src/sslhandling.psm1'; Module = 'sslhandling' }
        @{ Path = 'src/signalr-utilities.psm1'; Module = 'signalr-utilities' }
        @{ Path = 'src/grouptag-utilities.psm1'; Module = 'grouptag-utilities' }
        @{ Path = 'src/safeguard-ps.psd1'; Module = 'safeguard-ps' }
        @{ Path = 'src/safeguard-ps.format.ps1xml'; Module = 'safeguard-ps' }
    ) {
        param($Path, $Module)
        $change = Get-SgPsTestChange $Path
        $change.CoreSmoke | Should -BeTrue
        $change.AllUnitTests | Should -BeTrue
        $change.Modules -join ',' | Should -Be $Module
    }

    It 'scopes test infrastructure changes to the affected runners for <Path>' -TestCases @(
        @{ Path = 'test/SafeguardPsTestFramework.psm1'; Smoke = $true; Unit = $false }
        @{ Path = 'test/Invoke-SafeguardPsTests.ps1'; Smoke = $true; Unit = $false }
        @{ Path = 'test/Invoke-SafeguardPsUnitTests.ps1'; Smoke = $false; Unit = $true }
        @{ Path = 'test/Unit/UnitTestHelpers.psm1'; Smoke = $false; Unit = $true }
        @{ Path = 'test/SafeguardPsTestSelection.psm1'; Smoke = $true; Unit = $true }
    ) {
        param($Path, $Smoke, $Unit)
        $change = Get-SgPsTestChange $Path
        $change.CoreSmoke | Should -Be $Smoke
        $change.AllUnitTests | Should -Be $Unit
    }

    It 'selects core smoke and the environment unit tests for environment infrastructure changes' {
        $change = Get-SgPsTestChange @('test/SafeguardPsTestEnvironment.psm1', 'test/TestEnvironment.example.psd1')
        $change.CoreSmoke | Should -BeTrue
        $change.AllUnitTests | Should -BeFalse
        $change.UnitModules | Should -Be '_common'
    }

    It 'selects only the suites that name a changed suite helper module' {
        $root = Join-Path $TestDrive 'Suites'
        New-Item -ItemType Directory -Path $root | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'Suite-UsesHelper.ps1') -Value 'Import-Module "Shared.psm1"'
        Set-Content -LiteralPath (Join-Path $root 'Suite-AlsoUsesHelper.ps1') -Value '# Shared.psm1'
        Set-Content -LiteralPath (Join-Path $root 'Suite-Unrelated.ps1') -Value 'Import-Module "Other.psm1"'

        $change = Get-SgPsTestChange 'test/Suites/Shared.psm1' -SuiteRoot $root
        $change.Suites -join ',' | Should -Be 'AlsoUsesHelper,UsesHelper'
        $change.CoreSmoke | Should -BeFalse
        (Get-SgPsTestChange 'test/Suites/Shared.psm1').Suites.Count | Should -Be 0
    }

    It 'does not fall back to a full run for docs-only changes' {
        $change = Get-SgPsTestChange @('README.md', 'test/Unit/assets/README.md')
        $change.Modules.Count | Should -Be 0
        $change.UnitModules.Count | Should -Be 0
        $change.Suites.Count | Should -Be 0
        $change.CoreSmoke | Should -BeFalse
        $change.AllUnitTests | Should -BeFalse
        Get-SgPsSuiteSelectionReason -Name Connect -Tags core-smoke -Change $change |
            Should -BeNullOrEmpty
    }
}

Describe 'Integration suite selection' {
    It 'intersects name, module, and tag filters and lets exclusions veto an explicit match' {
        $filters = @{
            Name = 'AssetAccounts'; Modules = 'assets'; Tags = 'readonly'
            Suite = @('Users', 'Asset*'); Module = @('Assets', 'users'); Tag = @('auth', 'readonly')
        }
        Get-SgPsSuiteSelectionReason @filters | Should -Be 'suite: Asset*; module: assets; tag: readonly'
        Get-SgPsSuiteSelectionReason @filters -ExcludeSuite 'Asset*' | Should -BeNullOrEmpty
        $filters.Tag = 'auth'
        Get-SgPsSuiteSelectionReason @filters | Should -BeNullOrEmpty
    }

    It 'selects direct suite changes, shared-module matches, and smoke, but not unrelated suites' {
        $change = Get-SgPsTestChange @('src/sg-utilities.psm1', 'test/Suites/Suite-Users.ps1')
        Get-SgPsSuiteSelectionReason -Name Connect -Tags core-smoke -Change $change |
            Should -Be 'changed (core-smoke)'
        Get-SgPsSuiteSelectionReason -Name Users -Modules users -Change $change |
            Should -Be 'changed (suite file)'
        Get-SgPsSuiteSelectionReason -Name Shared -Modules sg-utilities -Change $change |
            Should -Be 'changed (module: sg-utilities)'
        Get-SgPsSuiteSelectionReason -Name Assets -Modules assets -Change $change | Should -BeNullOrEmpty
        Get-SgPsSuiteSelectionReason -Name Connect -Tags core-smoke -Change $change -Suite Users |
            Should -BeNullOrEmpty
    }

    It 'requires explicit suite selection for optional suites, even with matching tags and changes' {
        $filters = @{
            Name = 'BackupRestore'; Modules = 'archives'; Tags = @('optional', 'disruptive')
            Tag = 'optional'; Module = 'archives'
            Change = Get-SgPsTestChange 'test/Suites/Suite-BackupRestore.ps1'
        }
        Get-SgPsSuiteSelectionReason @filters -IncludeDisruptive | Should -BeNullOrEmpty
        Get-SgPsSuiteSelectionReason @filters -Suite 'Backup*' | Should -Match '^suite: Backup\*;'
        Get-SgPsSuiteSelectionReason -Name BackupRestore -Tags $filters.Tags -Suite '*' |
            Should -Be 'suite: *'
    }

    It 'does not automatically include a non-optional disruptive suite without the flag' {
        $filters = @{ Name = 'Disruptive'; Modules = 'assets'; Tags = 'disruptive'; Module = 'assets' }
        Get-SgPsSuiteSelectionReason @filters | Should -BeNullOrEmpty
        Get-SgPsSuiteSelectionReason @filters -IncludeDisruptive | Should -Be 'module: assets'
        Get-SgPsSuiteSelectionReason -Name Assets -Modules assets | Should -Be 'default selection'
    }
}
