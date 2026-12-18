#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    $script:TestRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    Import-Module (Join-Path $script:TestRoot 'SafeguardPsTestEnvironment.psm1') -Force
    $script:VariableNames = @(
        'SGPS_APPLIANCE', 'SGPS_ADMIN_USERNAME', 'SGPS_ADMIN_PASSWORD',
        'SGPS_SPS_APPLIANCE', 'SGPS_SPS_USER', 'SGPS_SPS_PASSWORD',
        'SGPS_DIRECTORY_DOMAIN', 'SGPS_DIRECTORY_USERNAME', 'SGPS_DIRECTORY_PASSWORD',
        'SGPS_DIRECTORY_CONTROLLERS', 'SGPS_DEVICECODE_E2E',
        'SGPS_SPS_LINKED_RDP_POLICY', 'SGPS_SPS_RDP_CONNECTION', 'SGPS_INTERACTIVE_CONSOLE'
    )
}

Describe 'Integration test environment' {
    BeforeEach {
        $script:OriginalValues = @{}
        foreach ($name in $script:VariableNames) {
            $script:OriginalValues[$name] = [Environment]::GetEnvironmentVariable($name)
            [Environment]::SetEnvironmentVariable($name, $null)
        }
        $script:File = Join-Path $TestDrive '[test]-environment.psd1'
        @'
@{
    Appliance = @{ Address = 'file.test'; AdminUserName = 'fixture-admin' }
    Sps = @{ Address = 'sps.test'; Password = 'fixture-only' }
    ActiveDirectory = @{
        Domain = 'directory.test'; Username = 'fixture-user'; Password = 'fixture-only'
        Controllers = @('primary.test', 'secondary.test')
    }
    DeviceCode = @{ Enabled = $false }
}
'@ | Set-Content -LiteralPath $script:File
    }

    AfterEach {
        foreach ($name in $script:VariableNames) {
            [Environment]::SetEnvironmentVariable($name, $script:OriginalValues[$name])
        }
    }

    It 'Loads data without env vars and preserves defaults for omitted values' {
        $environment = Import-SgPsTestEnvironment -EnvironmentFile $script:File
        $environment.Appliance.Address | Should -Be 'file.test'
        $environment.Appliance.AdminUserName | Should -Be 'fixture-admin'
        $environment.Appliance.AdminPassword | Should -Be 'Admin123'
        $environment.Sps.User | Should -Be 'admin'
        $environment.ActiveDirectory.Controllers | Should -Be @('primary.test', 'secondary.test')
        Get-SgPsMissingEnvironmentReason -Environment $environment -Capability Sps,ActiveDirectory | Should -BeNullOrEmpty
        Get-SgPsMissingEnvironmentReason -Environment $environment -Capability DeviceCode | Should -Match 'DeviceCode\.Enabled'
    }

    It 'Applies explicit parameters, then env variables, then file values per field' {
        $env:SGPS_APPLIANCE = 'env.test'
        $env:SGPS_ADMIN_USERNAME = 'env-admin'
        $env:SGPS_DIRECTORY_CONTROLLERS = ' replacement.test, , another.test '
        $env:SGPS_DEVICECODE_E2E = '1'
        $environment = Import-SgPsTestEnvironment -EnvironmentFile $script:File -RunnerParameters @{
            Appliance = 'explicit.test'; SpsPassword = ''
        }
        $environment.Appliance.Address | Should -Be 'explicit.test'
        $environment.Appliance.AdminUserName | Should -Be 'env-admin'
        $environment.Sps.Address | Should -Be 'sps.test'
        $environment.ActiveDirectory.Controllers | Should -Be @('replacement.test', 'another.test')
        Get-SgPsMissingEnvironmentReason -Environment $environment -Capability DeviceCode | Should -BeNullOrEmpty
        Get-SgPsMissingEnvironmentReason -Environment $environment -Capability Sps | Should -Match 'Sps\.Password'
    }

    It 'Reports only missing settings for an incomplete capability' {
        $env:SGPS_DIRECTORY_CONTROLLERS = ' , '
        $env:SGPS_DIRECTORY_PASSWORD = ' '
        $environment = Import-SgPsTestEnvironment -EnvironmentFile $script:File
        $environment.ActiveDirectory.Controllers | Should -BeNullOrEmpty
        Get-SgPsMissingEnvironmentReason -Environment $environment -Capability ActiveDirectory |
            Should -Be 'Missing test environment settings: ActiveDirectory.Password (see TestEnvironment.example.psd1)'
    }

    It 'Treats domain controllers as optional for ActiveDirectory' {
        '@{ ActiveDirectory = @{ Domain = "directory.test"; Username = "fixture-user"; Password = "fixture-only" } }' |
            Set-Content -LiteralPath $script:File
        $environment = Import-SgPsTestEnvironment -EnvironmentFile $script:File
        Get-SgPsMissingEnvironmentReason -Environment $environment -Capability ActiveDirectory | Should -BeNullOrEmpty
    }

    It 'Checks the required controller count without gating AD DNS discovery' {
        $env:SGPS_DIRECTORY_CONTROLLERS = 'primary.test, PRIMARY.test'
        $environment = Import-SgPsTestEnvironment -EnvironmentFile $script:File
        Get-SgPsMissingEnvironmentReason -Environment $environment -Capability ActiveDirectoryController | Should -BeNullOrEmpty
        Get-SgPsMissingEnvironmentReason -Environment $environment -Capability ActiveDirectoryControllerPair |
            Should -Match 'ActiveDirectory\.Controllers \(at least two distinct controllers\)'
        $env:SGPS_DIRECTORY_CONTROLLERS = $null
        $environment = Import-SgPsTestEnvironment -EnvironmentFile $script:File
        Get-SgPsMissingEnvironmentReason -Environment $environment -Capability ActiveDirectoryControllerPair | Should -BeNullOrEmpty
    }

    It 'Separates linked RDP references from SPS API credentials and connection mutation' {
        $env:SGPS_SPS_LINKED_RDP_POLICY = 'lab-policy-id'
        $environment = Import-SgPsTestEnvironment -EnvironmentFile $script:File -RunnerParameters @{ SpsPassword = '' }
        $environment.Sps.LinkedRdpPolicy | Should -Be 'lab-policy-id'
        Get-SgPsMissingEnvironmentReason -Environment $environment -Capability LinkedSpsRdp | Should -BeNullOrEmpty
        Get-SgPsMissingEnvironmentReason -Environment $environment -Capability Sps,SpsRdpConnection |
            Should -Be 'Missing test environment settings: Sps.Password, Sps.RdpConnection (see TestEnvironment.example.psd1)'
    }

    It 'Rejects explicit missing files and invalid settings without echoing values' {
        { Import-SgPsTestEnvironment -EnvironmentFile (Join-Path $TestDrive 'missing.psd1') } |
            Should -Throw '*Test environment file not found*'
        '@{ DeviceCode = @{ Enabled = "fixture-only" } }' | Set-Content -LiteralPath $script:File
        { Import-SgPsTestEnvironment -EnvironmentFile $script:File } |
            Should -Throw 'Invalid type for test environment setting ''DeviceCode.Enabled''.*'
    }

    Context 'Environment requirements in the integration runner' -Skip:($PSVersionTable.PSVersion.Major -lt 7) {
        BeforeAll {
            Import-Module (Join-Path $script:TestRoot 'SafeguardPsTestFramework.psm1') -Force
            $script:Runner = Join-Path $script:TestRoot 'Invoke-SafeguardPsTests.ps1'
        }

        It 'Shows the same missing setting in both previews and skips the whole suite without connecting' {
            $arguments = @{ EnvironmentFile = $script:File; Suite = 'SpsApi'; SpsPassword = '' }
            $expected = 'Missing test environment settings: Sps.Password (see TestEnvironment.example.psd1)'
            foreach ($mode in 'ListOnly', 'ListSuites') {
                $arguments[$mode] = $true
                (& $script:Runner @arguments 6>&1) -join "`n" | Should -Match ([regex]::Escape($expected))
                $LASTEXITCODE | Should -Be 0
                $arguments.Remove($mode)
            }
            $reportPath = Join-Path $TestDrive 'skipped.json'
            $output = (& $script:Runner @arguments -ReportPath $reportPath 6>&1) -join "`n"
            $LASTEXITCODE | Should -Be 0
            $output | Should -Not -Match 'Importing safeguard-ps module|\[(Setup|Execute|Cleanup)\]'
            $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
            $report.Summary.TotalSkip | Should -Be 1
            $report.Suites[0].Tests[0].Status | Should -Be 'Skip'
            $report.Suites[0].Tests[0].Message | Should -Be $expected
        }

        It 'Does not flag a suite configured solely through the file' {
            $output = (& $script:Runner -EnvironmentFile $script:File -Suite SpsApi -ListOnly 6>&1) -join "`n"
            $LASTEXITCODE | Should -Be 0
            $output | Should -Match 'SpsApi:'
            $output | Should -Not -Match 'would skip'
        }

        It 'Executes a suite with a file-only requirement and skips only dependent tests in it' {
            $suitePath = Join-Path $TestDrive 'Suite-Fixture.ps1'
            @'
@{
    Name = 'Fixture'; Modules = @('sessionapi'); Requires = @('Sps')
    Setup = { param($Context) $Context.SuiteData['Address'] = $Context.Environment.Sps.Address }
    Execute = {
        param($Context)
        Test-SgPsAssert 'Setup receives configured settings' { $Context.SuiteData['Address'] -eq 'sps.test' }
        if (Test-SgPsRequires -Context $Context -Capability DeviceCode -TestName 'Approval', 'Polling') {
            throw 'DeviceCode should not be configured'
        }
    }
    Cleanup = { param($Context) $Context.SuiteData['CleanedUp'] = $true }
}
'@ | Set-Content -LiteralPath $suitePath
            $environment = Import-SgPsTestEnvironment -EnvironmentFile $script:File
            $context = New-SgPsTestContext -Environment $environment
            Invoke-SgPsTestSuite -Context $context -SuiteFile $suitePath
            $context.SuiteData['CleanedUp'] | Should -BeTrue
            $result = $context.SuiteResults[0]
            $result.ExecuteError | Should -BeNullOrEmpty
            $result.Tests.Name | Should -Be @('Setup receives configured settings', 'Approval', 'Polling')
            $result.Tests.Status | Should -Be @('Pass', 'Skip', 'Skip')
        }

        It 'Counts a broken configured fixture as a failing integration run' {
            $suitePath = Join-Path $TestDrive 'Suite-BrokenFixture.ps1'
            @'
@{
    Name = 'Broken Fixture'; Modules = @('sessionapi'); Requires = @('Sps')
    Execute = {
        param($Context)
        Test-SgPsAssert 'Independent check' { $true }
        throw 'Configured SPS rule is absent'
    }
}
'@ | Set-Content -LiteralPath $suitePath
            $environment = Import-SgPsTestEnvironment -EnvironmentFile $script:File
            $context = New-SgPsTestContext -Environment $environment
            Invoke-SgPsTestSuite -Context $context -SuiteFile $suitePath
            $result = $context.SuiteResults[0]
            $result.Tests.Status | Should -Be @('Pass', 'Fail')
            $result.Tests[1].Message | Should -Be 'Configured SPS rule is absent'
            Write-SgPsTestReport -Context $context | Should -Be 1
        }

        It 'Reports the tests of a suite whose Setup failed as not run' {
            $suitePath = Join-Path $TestDrive 'Suite-SetupFailure.ps1'
            @'
@{
    Name = 'Setup Failure'; Modules = @('sessionapi'); Requires = @()
    Setup = { param($Context) throw 'Fixture create failed' }
    Execute = {
        param($Context)
        Test-SgPsAssert 'First' { $true }
        if (Test-SgPsRequires -Context $Context -Capability Sps -TestName 'Second') {
            Test-SgPsAssertEqual 'Second' 1 1
        }
        foreach ($i in 1..3) { Test-SgPsAssert "Looped $i" { $true } }
    }
}
'@ | Set-Content -LiteralPath $suitePath
            $context = New-SgPsTestContext -Environment (Import-SgPsTestEnvironment -EnvironmentFile $script:File)
            Invoke-SgPsTestSuite -Context $context -SuiteFile $suitePath
            $result = $context.SuiteResults[0]
            $result.NotRun | Should -Be 3
            $result.Tests.Name | Should -Be @('Suite Setup')
            $result.Tests.Status | Should -Be @('Fail')
            Write-SgPsTestReport -Context $context | Should -Be 1
            $reportPath = Join-Path $TestDrive 'setup-failure.json'
            Export-SgPsTestReport -Context $context -OutputPath $reportPath
            $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
            $report.Suites[0].NotRun | Should -Be 3
            $report.Summary.TotalNotRun | Should -Be 3
        }
    }
}
