#Requires -Version 7.0
<#
.SYNOPSIS
    safeguard-ps Integration Test Runner

.DESCRIPTION
    Discovers and runs test suites from the Suites/ directory against a live
    Safeguard appliance. Each suite follows Setup -> Execute -> Cleanup lifecycle
    with continue-on-failure semantics and structured reporting.

.PARAMETER Appliance
    Safeguard appliance network address (required).

.PARAMETER AdminUserName
    Bootstrap admin username. Default: "Admin".

.PARAMETER AdminPassword
    Bootstrap admin password. Default: "Admin123".

.PARAMETER SpsAppliance
    Optional Safeguard for Privileged Sessions appliance address.

.PARAMETER SpsUser
    SPS admin username. Default: "admin".

.PARAMETER SpsPassword
    SPS admin password. Required if SpsAppliance is specified.

.PARAMETER EnvironmentFile
    PowerShell data file with test environment settings. Defaults to TestEnvironment.psd1
    alongside this script if present. Explicit parameters override environment variables,
    which override file settings.

.PARAMETER Suite
    Run only the specified suite(s) by name. Accepts wildcards.
    Example: -Suite "Connect","Users"

.PARAMETER ExcludeSuite
    Skip the specified suite(s) by name. Accepts wildcards.

.PARAMETER Module
    Select suites declaring any of these primary source module basenames.

.PARAMETER Tag
    Select suites with any of these tags. Does not opt into optional or disruptive suites.

.PARAMETER ChangedSince
    Select suites affected by committed changes from the merge base of this Git ref and HEAD.

.PARAMETER IncludeDisruptive
    Allow filters other than -Suite to select disruptive suites. Optional suites still require -Suite.

.PARAMETER ListOnly
    Preview the selected suites, selection reasons, and missing suite requirements without connecting.

.PARAMETER ListSuites
    List suite metadata and missing suite requirements without connecting. Supply filters to narrow the inventory.

.PARAMETER ReportPath
    Optional path to export JSON test report.

.PARAMETER TestPrefix
    Prefix for test objects created on the appliance. Default: "SgPsTest".

.EXAMPLE
    # Run all suites
    ./Invoke-SafeguardPsTests.ps1 -Appliance 192.168.117.15 -AdminPassword root4EDMZ

.EXAMPLE
    # Run specific suites
    ./Invoke-SafeguardPsTests.ps1 -Appliance 192.168.117.15 -AdminPassword root4EDMZ -Suite Connect,Users

.EXAMPLE
    # List available suites
    ./Invoke-SafeguardPsTests.ps1 -ListSuites
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false, Position = 0)]
    [string]$Appliance,

    [Parameter()]
    [string]$AdminUserName,

    [Parameter()]
    [string]$AdminPassword,

    [Parameter()]
    [string]$SpsAppliance,

    [Parameter()]
    [string]$SpsUser,

    [Parameter()]
    [string]$SpsPassword,

    [Parameter()]
    [string[]]$Suite,

    [Parameter()]
    [string[]]$ExcludeSuite,

    [Parameter()]
    [string[]]$Module,

    [Parameter()]
    [string[]]$Tag,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$ChangedSince,

    [Parameter()]
    [switch]$IncludeDisruptive,

    [Parameter()]
    [switch]$ListOnly,

    [Parameter()]
    [switch]$ListSuites,

    [Parameter()]
    [string]$ReportPath,

    [Parameter()]
    [string]$TestPrefix = "SgPsTest",

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$EnvironmentFile
)

if ($PSVersionTable.PSVersion.Major -lt 7) {
    Write-Error "This test runner requires PowerShell 7 or later. Install pwsh from https://aka.ms/powershell"
    exit 1
}

$ErrorActionPreference = "Continue"

Import-Module (Join-Path $PSScriptRoot 'SafeguardPsTestEnvironment.psm1') -ErrorAction Stop
$environmentArgs = @{ RunnerParameters = $PSBoundParameters }
if ($PSBoundParameters.ContainsKey('EnvironmentFile')) { $environmentArgs.EnvironmentFile = $EnvironmentFile }
$environment = Import-SgPsTestEnvironment @environmentArgs

Import-Module (Join-Path $PSScriptRoot 'SafeguardPsTestSelection.psm1') -ErrorAction Stop
$change = if ($ChangedSince) {
    $changedPaths = Get-SgPsTestChangedPath -RepositoryRoot (Split-Path -Parent $PSScriptRoot) -Ref $ChangedSince
    Get-SgPsTestChange -ChangedPath $changedPaths -SuiteRoot (Join-Path $PSScriptRoot 'Suites')
}

# Import the framework module
$frameworkModule = Join-Path $PSScriptRoot "SafeguardPsTestFramework.psm1"
if (-not (Test-Path $frameworkModule)) {
    Write-Error "Framework module not found: $frameworkModule"
    exit 1
}
Import-Module $frameworkModule -Force

# Discover suite files
$suitesDir = Join-Path $PSScriptRoot "Suites"
if (-not (Test-Path $suitesDir)) {
    Write-Error "Suites directory not found: $suitesDir"
    exit 1
}

$suiteFiles = Get-ChildItem -Path $suitesDir -Filter "Suite-*.ps1" | Sort-Object Name

if ($suiteFiles.Count -eq 0) {
    Write-Warning "No suite files found in $suitesDir"
    exit 0
}

$filters = @{
    Suite = $Suite
    ExcludeSuite = $ExcludeSuite
    Module = $Module
    Tag = $Tag
    Change = $change
    IncludeDisruptive = $IncludeDisruptive
}
$fullInventory = $ListSuites -and -not ($ListOnly -or $Suite -or $ExcludeSuite -or $Module -or
    $Tag -or $ChangedSince -or $IncludeDisruptive)
$namesOnly = $Suite -and -not ($Module -or $Tag -or $ChangedSince)

if ($ListSuites -and -not $ListOnly) {
    Write-Host ""
    Write-Host "Available Test Suites:" -ForegroundColor Cyan
    Write-Host ("-" * 60) -ForegroundColor DarkGray
}

$selectedSuites = @(foreach ($file in $suiteFiles) {
    $shortName = $file.BaseName -replace '^Suite-', ''
    if ($namesOnly) {
        $reason = Get-SgPsSuiteSelectionReason -Name $shortName @filters
        if (-not $reason) { continue }
    }

    $def = Import-SgPsTestSuite -SuiteFile $file.FullName
    if (-not ($fullInventory -or $namesOnly)) {
        $reason = Get-SgPsSuiteSelectionReason -Name $shortName -Modules $def.Modules -Tags $def.Tags @filters
        if (-not $reason) {
            if (-not ($ListOnly -or $ListSuites -or $Suite -or $Module -or $Tag -or $ChangedSince) -and
                'optional' -in $def.Tags) {
                Write-Host "  Skipping optional suite: $shortName (use -Suite to include)" -ForegroundColor DarkYellow
            }
            continue
        }
    }

    $skipReason = Get-SgPsMissingEnvironmentReason -Environment $environment -Capability $def.Requires
    if ($ListOnly) {
        $status = if ($skipReason) { "$reason; would skip: $skipReason" } else { $reason }
        Write-Host "  ${shortName}: $status"
    }
    elseif ($ListSuites) {
        $tags = "[$($def.Tags -join ', ')]"
        Write-Host "  $($shortName.PadRight(30)) $($def.Name)" -ForegroundColor White
        if ($def.Description) {
            Write-Host "    $($def.Description)" -ForegroundColor DarkGray
        }
        $modules = if ($def.Modules) { $def.Modules -join ', ' } else { "<missing>" }
        Write-Host "    Modules: [$modules]" -ForegroundColor DarkGray
        if ($def.SetupModules) {
            Write-Host "    SetupModules: [$($def.SetupModules -join ', ')]" -ForegroundColor DarkGray
        }
        Write-Host "    Tags: $tags" -ForegroundColor DarkGray
        Write-Host "    Requires: [$($def.Requires -join ', ')]" -ForegroundColor DarkGray
        if ($skipReason) { Write-Host "    Would skip: $skipReason" -ForegroundColor DarkYellow }
    }
    [pscustomobject]@{ File = $file; SkipReason = $skipReason }
})

if ($selectedSuites.Count -eq 0) {
    Write-Warning "No suites matched the specified filters."
    exit 0
}

if ($ListOnly -or $ListSuites) { exit 0 }

$context = New-SgPsTestContext -Environment $environment -TestPrefix $TestPrefix
if (-not ($selectedSuites | Where-Object { -not $_.SkipReason })) {
    foreach ($entry in $selectedSuites) {
        Invoke-SgPsTestSuite -SuiteFile $entry.File.FullName -Context $context
    }
    Write-SgPsTestReport -Context $context | Out-Null
    if ($ReportPath) { Export-SgPsTestReport -OutputPath $ReportPath -Context $context }
    exit 0
}

if ([string]::IsNullOrWhiteSpace($context.Appliance)) {
    Write-Error "Set the test appliance using -Appliance, SGPS_APPLIANCE, or Appliance.Address in the environment file."
    exit 1
}

# --- Initialize ---
Write-Host ""
Write-Host ("=" * 66) -ForegroundColor Cyan
Write-Host "  safeguard-ps Integration Tests" -ForegroundColor Cyan
Write-Host ("=" * 66) -ForegroundColor Cyan
Write-Host "  Appliance:  $($context.Appliance)" -ForegroundColor White
Write-Host "  Suites:     $(@($selectedSuites).Count) selected" -ForegroundColor White
Write-Host ("=" * 66) -ForegroundColor Cyan

# --- Import safeguard-ps module ---
Write-Host ""
Write-Host "Importing safeguard-ps module..." -ForegroundColor Yellow
try {
    Import-SgPsModule -Context $context
    Write-Host "  Module imported from: $($context.ModuleRoot)" -ForegroundColor Green
}
catch {
    Write-Host "  Failed to import module: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# --- Ensure Resource Owner grant is enabled ---
# Modern SPP versions disable the Resource Owner grant by default. The test runner
# and most test suites rely on it for Connect-Safeguard. Use PKCE (which doesn't
# need ROG) to connect, check the setting, and enable it if necessary.
Write-Host ""
Write-Host "Checking Resource Owner grant type..." -ForegroundColor Yellow
$resourceOwnerWasDisabled = $false
$originalGrantTypes = $null
try {
    $secPwd = ConvertTo-SecureString $context.AdminPassword -AsPlainText -Force
    Connect-Safeguard -Appliance $context.Appliance -IdentityProvider "Local" `
        -Username $context.AdminUserName -Password $secPwd -Insecure -Pkce

    $settings = Invoke-SafeguardMethod -Insecure Core GET Settings
    $grantTypeSetting = $settings | Where-Object { $_.Name -eq "Allowed OAuth2 Grant Types" }
    if ($grantTypeSetting) {
        $originalGrantTypes = $grantTypeSetting.Value
        $grantTypes = ($originalGrantTypes -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }
        $hasResourceOwner = $grantTypes | Where-Object { $_ -ieq "ResourceOwner" }
        if (-not $hasResourceOwner) {
            Write-Host "  Resource Owner grant is disabled -- enabling for test run..." -ForegroundColor Yellow
            $grantTypes += "ResourceOwner"
            $newValue = ($grantTypes -join ", ")
            $body = @{ Value = $newValue }
            Invoke-SafeguardMethod -Insecure Core PUT "Settings/$($grantTypeSetting.Name)" -Body $body | Out-Null
            $resourceOwnerWasDisabled = $true
            Write-Host "  Enabled Resource Owner grant (was: '$originalGrantTypes')." -ForegroundColor Green
        } else {
            Write-Host "  Resource Owner grant is already enabled." -ForegroundColor Green
        }
    } else {
        Write-Host "  Warning: 'Allowed OAuth2 Grant Types' setting not found -- skipping." -ForegroundColor DarkYellow
    }

    Disconnect-Safeguard
}
catch {
    Write-Host "  Warning: could not check/enable Resource Owner grant: $($_.Exception.Message)" -ForegroundColor DarkYellow
    Write-Host "  Attempting to continue -- Resource Owner grant may already be enabled." -ForegroundColor DarkYellow
    try { Disconnect-Safeguard } catch { }
}

# --- Connect to appliance ---
Write-Host ""
Write-Host "Connecting to appliance..." -ForegroundColor Yellow
try {
    Connect-SgPsTestSession -Context $context
    Write-Host "  Connected as: $($context.AdminUserName)" -ForegroundColor Green
}
catch {
    Write-Host "  Failed to connect: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# --- Global pre-cleanup (runs BEFORE RunAdmin creation to avoid deleting it) ---
Write-Host ""
Write-Host "Pre-cleanup: removing stale objects from previous runs..." -ForegroundColor Yellow
Clear-SgPsStaleTestEnvironment -Context $context

# --- Ensure full admin privileges ---
# The bootstrap admin may not have all roles (e.g., AssetAdmin, PolicyAdmin).
# Create a temporary full-admin user and reconnect as that user for the test run.
Write-Host ""
Write-Host "Ensuring full admin privileges..." -ForegroundColor Yellow
$testAdminName = "$($context.TestPrefix)_RunAdmin"
$testAdminPassword = "RunAdmin9876!xyzQWE"
$testAdminCreated = $false
try {
    # Check if current user has AssetAdmin role
    $me = Get-SafeguardLoggedInUser -Insecure
    $hasAllRoles = ($me.AdminRoles -contains "AssetAdmin") -and ($me.AdminRoles -contains "PolicyAdmin")
    if (-not $hasAllRoles) {
        Write-Host "  Bootstrap admin missing roles -- creating full-admin user..." -ForegroundColor Yellow
        $secPwd = ConvertTo-SecureString $testAdminPassword -AsPlainText -Force
        $runAdmin = New-SafeguardUser -Insecure -Provider -1 -NewUserName $testAdminName `
            -AdminRoles @('GlobalAdmin','Auditor','AssetAdmin','ApplianceAdmin','PolicyAdmin','UserAdmin','HelpdeskAdmin','OperationsAdmin') `
            -Password $secPwd
        $context | Add-Member -NotePropertyName RunAdminId -NotePropertyValue $runAdmin.Id -Force
        $context | Add-Member -NotePropertyName RunAdminName -NotePropertyValue $testAdminName -Force
        $context | Add-Member -NotePropertyName RunAdminPassword -NotePropertyValue $testAdminPassword -Force
        $testAdminCreated = $true

        # Reconnect as the full-admin user
        Disconnect-Safeguard
        $secPwd = ConvertTo-SecureString $testAdminPassword -AsPlainText -Force
        Connect-Safeguard -Appliance $context.Appliance -IdentityProvider "Local" `
            -Username $testAdminName -Password $secPwd -Insecure
        Write-Host "  Connected as full-admin: $testAdminName" -ForegroundColor Green
    } else {
        Write-Host "  Admin has full roles." -ForegroundColor Green
    }
}
catch {
    Write-Host "  Warning: could not create full-admin user: $($_.Exception.Message)" -ForegroundColor DarkYellow
    Write-Host "  Continuing with bootstrap admin -- some tests may fail." -ForegroundColor DarkYellow
}

# --- Run suites ---
foreach ($entry in $selectedSuites) {
    Invoke-SgPsTestSuite -SuiteFile $entry.File.FullName -Context $context
}

# --- Report ---
$failCount = Write-SgPsTestReport -Context $context

if ($ReportPath) {
    Export-SgPsTestReport -OutputPath $ReportPath -Context $context
}

# --- Cleanup run admin and disconnect ---
if ($testAdminCreated) {
    try {
        # Reconnect as original admin to delete the run admin
        Disconnect-Safeguard
        $secPwd = ConvertTo-SecureString $context.AdminPassword -AsPlainText -Force
        Connect-Safeguard -Appliance $context.Appliance -IdentityProvider "Local" `
            -Username $context.AdminUserName -Password $secPwd -Insecure
        Remove-SafeguardUser -Insecure $context.RunAdminId
        Write-Host "Cleaned up run admin user." -ForegroundColor DarkGray
    }
    catch {
        Write-Host "Warning: could not delete run admin: $($_.Exception.Message)" -ForegroundColor DarkYellow
    }
}

# --- Restore Resource Owner grant setting if we changed it ---
if ($resourceOwnerWasDisabled) {
    Write-Host "Restoring: disabling Resource Owner grant (was disabled before tests)..." -ForegroundColor Yellow
    try {
        Disconnect-Safeguard
        $secPwd = ConvertTo-SecureString $context.AdminPassword -AsPlainText -Force
        Connect-Safeguard -Appliance $context.Appliance -IdentityProvider "Local" `
            -Username $context.AdminUserName -Password $secPwd -Insecure -Pkce
        $body = @{ Value = $originalGrantTypes }
        Invoke-SafeguardMethod -Insecure Core PUT "Settings/Allowed OAuth2 Grant Types" -Body $body | Out-Null
        Write-Host "  Resource Owner grant restored to: '$originalGrantTypes'" -ForegroundColor Green
    }
    catch {
        Write-Host "  Warning: could not restore Resource Owner grant: $($_.Exception.Message)" -ForegroundColor DarkYellow
    }
}

try {
    Disconnect-Safeguard
}
catch {
    # Silently ignore disconnect errors
}

# Exit with appropriate code for CI
if ($failCount -gt 0) {
    exit 1
}
exit 0
