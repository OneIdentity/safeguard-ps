#Requires -Version 5.1

<#
.SYNOPSIS
    Run the offline safeguard-ps unit tests with the pinned Pester release.

.PARAMETER Module
    Run only the named directories under test/Unit. Include _common explicitly
    when running shared tests by module.

.PARAMETER Path
    Run specific .Tests.ps1 files or directories, relative to the caller.
    Cannot be combined with -Module or -ChangedSince.

.PARAMETER ChangedSince
    Run unit tests affected by committed changes from the merge base of this Git ref and HEAD.
    Cannot be combined with -Module or -Path.

.PARAMETER OutputFormat
    Write a test-results report in the specified format. Defaults to NUnitXml
    when -ResultPath is supplied without a format.

.PARAMETER ResultPath
    Write a test-results report to this path. If only -OutputFormat is supplied,
    the report is written to testResults.xml in the current directory.

.PARAMETER CodeCoverage
    Write JaCoCo coverage for src/*.psm1 to coverage.xml in the current directory.
    Coverage is informational and does not affect the exit code.

.PARAMETER CI
    Exit with a nonzero status if the test run fails.

.EXAMPLE
    .\test\Invoke-SafeguardPsUnitTests.ps1 -Module policies -CI -ResultPath testResults.xml
#>
[CmdletBinding(DefaultParameterSetName = 'All')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ByModule')]
    [ValidatePattern('^[a-zA-Z0-9_-]+$')]
    [string[]]$Module,

    [Parameter(Mandatory, ParameterSetName = 'ByPath')]
    [string[]]$Path,

    [Parameter(Mandatory, ParameterSetName = 'ByChange')]
    [ValidateNotNullOrEmpty()]
    [string]$ChangedSince,

    [ValidateSet('NUnitXml', 'NUnit2.5', 'NUnit3', 'JUnitXml')]
    [string]$OutputFormat = 'NUnitXml',

    [ValidateNotNullOrEmpty()]
    [string]$ResultPath = 'testResults.xml',

    [switch]$CodeCoverage,
    [switch]$CI
)

$ErrorActionPreference = 'Stop'
$unitRoot = Join-Path $PSScriptRoot 'Unit'
$selection = switch ($PSCmdlet.ParameterSetName) {
    'ByModule' { foreach ($name in $Module) { Join-Path $unitRoot $name } }
    'ByPath' { $Path }
    'ByChange' {
        Import-Module (Join-Path $PSScriptRoot 'SafeguardPsTestSelection.psm1')
        $changedPaths = Get-SgPsTestChangedPath -RepositoryRoot (Split-Path -Parent $PSScriptRoot) -Ref $ChangedSince
        $change = Get-SgPsTestChange -ChangedPath $changedPaths
        if ($change.AllUnitTests) {
            $unitRoot
        }
        else {
            foreach ($name in $change.UnitModules) {
                $directory = Join-Path $unitRoot $name
                if ((Test-Path -LiteralPath $directory -PathType Container) -and
                    (Get-ChildItem -LiteralPath $directory -Recurse -File -Filter '*.Tests.ps1' |
                        Select-Object -First 1)) {
                    $directory
                }
            }
        }
    }
    'All' { $unitRoot }
}

if ($PSCmdlet.ParameterSetName -eq 'ByChange' -and -not $selection) {
    Write-Host "No unit tests matched the committed changes since '$ChangedSince'."
    return
}

$testPaths = foreach ($entry in $selection) {
    $item = Get-Item -LiteralPath $entry
    if ($item -is [System.IO.DirectoryInfo]) {
        if (-not (Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Filter '*.Tests.ps1' |
                Select-Object -First 1)) {
            throw "No unit test files found in '$($item.FullName)'."
        }
    }
    elseif ($item -isnot [System.IO.FileInfo] -or $item.Name -notlike '*.Tests.ps1' -or
            $PSCmdlet.ParameterSetName -eq 'ByModule') {
        throw "Not a unit test file or directory: '$entry'."
    }
    $item.FullName
}

$pesterVersion = [version]'5.8.0'
$loadedPester = Get-Module -Name Pester
if ($loadedPester | Where-Object Version -ne $pesterVersion) {
    throw "The unit tests require Pester $pesterVersion. Start a fresh PowerShell process with -NoProfile."
}
if (-not (Get-Module -Name Pester -ListAvailable | Where-Object Version -eq $pesterVersion)) {
    Write-Host "Installing Pester $pesterVersion from PSGallery..."
    # Windows PowerShell ships a Microsoft-signed Pester 3. Install the pin side by side.
    Install-Module -Name Pester -RequiredVersion $pesterVersion -Repository PSGallery `
        -Scope CurrentUser -Force -SkipPublisherCheck
}
Import-Module -Name Pester -RequiredVersion $pesterVersion

$configuration = New-PesterConfiguration
$configuration.Run.Path = @($testPaths)
$configuration.Run.PassThru = $true
$configuration.Output.Verbosity = 'Detailed'
if ($PSBoundParameters.ContainsKey('ResultPath') -or $PSBoundParameters.ContainsKey('OutputFormat')) {
    $configuration.TestResult.Enabled = $true
    $configuration.TestResult.OutputFormat = $OutputFormat
    $configuration.TestResult.OutputPath = $ResultPath
}
if ($CodeCoverage) {
    $sourceRoot = Join-Path (Split-Path -Parent $PSScriptRoot) 'src'
    $configuration.CodeCoverage.Enabled = $true
    $configuration.CodeCoverage.Path = @(Get-ChildItem -LiteralPath $sourceRoot -File -Filter '*.psm1' |
        Select-Object -ExpandProperty FullName)
    $configuration.CodeCoverage.OutputFormat = 'JaCoCo'
    $configuration.CodeCoverage.OutputPath = 'coverage.xml'
}

$result = Invoke-Pester -Configuration $configuration
if ($result.TotalCount -eq 0) {
    throw 'Pester did not discover any unit tests in the selected paths.'
}
if ($CI -and $result.Result -ne 'Passed') {
    exit 1
}
