function Get-SgPsTestChangedPath {
    <#
    .SYNOPSIS
        Return repo-relative paths changed between the Git merge base and HEAD.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$RepositoryRoot,

        [Parameter(Mandatory)]
        [string]$Ref
    )

    $git = Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $commit = & $git -C $RepositoryRoot rev-parse --verify --quiet --end-of-options "${Ref}^{commit}"
    if ($LASTEXITCODE -ne 0) {
        throw "Cannot resolve '$Ref' to a Git commit in '$RepositoryRoot'."
    }

    # Include both sides of renames so a move can affect more than one test target.
    $paths = & $git -C $RepositoryRoot diff --name-only --no-renames -z "$commit...HEAD" --
    if ($LASTEXITCODE -ne 0) {
        throw "Cannot compare '$Ref' with HEAD in '$RepositoryRoot'."
    }
    ($paths -join "`n") -split "`0" | Where-Object { $_ -ne '' }
}

function Get-SgPsTestChange {
    <#
    .SYNOPSIS
        Map Git paths to integration suites, unit test folders, and shared coverage.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string[]]$ChangedPath,

        # Directory of Suite-*.ps1 files, used to find the suites that name a changed suite helper module.
        [string]$SuiteRoot
    )

    $modules = @()
    $unitModules = @()
    $suites = @()
    $coreSmoke = $false
    $allUnitTests = $false
    $sharedModules = @('safeguard-ps', 'sg-utilities', 'ps-utilities', 'sslhandling',
        'signalr-utilities', 'grouptag-utilities')

    foreach ($path in $ChangedPath) {
        switch -Regex ($path) {
            '^src/([^/]+)\.psm1$' {
                $moduleName = $Matches[1]
                $modules += $moduleName
                $unitModules += $moduleName, '_contract'
                if ($moduleName -in $sharedModules) {
                    $coreSmoke = $true
                    $allUnitTests = $true
                }
            }
            '^src/(safeguard-ps\.psd1|safeguard-ps\.format\.ps1xml)$' {
                $modules += 'safeguard-ps'
                $coreSmoke = $true
                $allUnitTests = $true
            }
            '^test/Suites/Suite-([^/]+)\.ps1$' { $suites += $Matches[1] }
            '^test/Suites/([^/]+\.psm1)$' {
                $helperName = $Matches[1]
                if ($SuiteRoot -and (Test-Path -LiteralPath $SuiteRoot -PathType Container)) {
                    foreach ($file in Get-ChildItem -LiteralPath $SuiteRoot -Filter 'Suite-*.ps1') {
                        if ((Get-Content -LiteralPath $file.FullName -Raw).Contains($helperName)) {
                            $suites += $file.BaseName -replace '^Suite-', ''
                        }
                    }
                }
            }
            '^test/(Invoke-SafeguardPsTests\.ps1|SafeguardPsTestFramework\.psm1)$' { $coreSmoke = $true }
            '^test/(SafeguardPsTestEnvironment\.psm1|TestEnvironment\.example\.psd1)$' {
                $coreSmoke = $true
                $unitModules += '_common'
            }
            '^test/SafeguardPsTestSelection\.psm1$' {
                $coreSmoke = $true
                $allUnitTests = $true
            }
            '^test/(Invoke-SafeguardPsUnitTests\.ps1|Unit/[^/]+\.ps(m1|1|d1))$' { $allUnitTests = $true }
            '^test/Unit/([^/]+)/.+\.ps(m1|1|d1)$' { $unitModules += $Matches[1] }
        }
    }

    [pscustomobject]@{
        Modules = @($modules | Sort-Object -Unique)
        UnitModules = @($unitModules | Sort-Object -Unique)
        Suites = @($suites | Sort-Object -Unique)
        CoreSmoke = $coreSmoke
        AllUnitTests = $allUnitTests
    }
}

function Get-SgPsSuiteSelectionReason {
    <#
    .SYNOPSIS
        Explain why a suite matches the filters, or emit nothing if it is excluded.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$Name,

        [string[]]$Modules,
        [string[]]$Tags,
        [string[]]$Suite,
        [string[]]$ExcludeSuite,
        [string[]]$Module,
        [string[]]$Tag,
        [pscustomobject]$Change,
        [switch]$IncludeDisruptive
    )

    $reasons = @()
    if ($Suite) {
        $patterns = @($Suite | Where-Object { $Name -like $_ })
        if (-not $patterns) { return }
        $reasons += "suite: $($patterns -join ', ')"
    }
    elseif ('optional' -in $Tags -or ('disruptive' -in $Tags -and -not $IncludeDisruptive)) {
        return
    }

    if ($Module) {
        $matched = @($Modules | Where-Object { $_ -in $Module })
        if (-not $matched) { return }
        $reasons += "module: $($matched -join ', ')"
    }

    if ($Tag) {
        $matched = @($Tags | Where-Object { $_ -in $Tag })
        if (-not $matched) { return }
        $reasons += "tag: $($matched -join ', ')"
    }

    if ($Change) {
        $changed = @()
        $matched = @($Modules | Where-Object { $_ -in $Change.Modules })
        if ($matched) { $changed += "module: $($matched -join ', ')" }
        if ($Name -in $Change.Suites) { $changed += 'suite file' }
        if ($Change.CoreSmoke -and 'core-smoke' -in $Tags) { $changed += 'core-smoke' }
        if (-not $changed) { return }
        $reasons += "changed ($($changed -join '; '))"
    }

    foreach ($pattern in $ExcludeSuite) {
        if ($Name -like $pattern) { return }
    }

    if ($reasons) { $reasons -join '; ' }
    else { 'default selection' }
}

Export-ModuleMember -Function Get-SgPsTestChangedPath, Get-SgPsTestChange, Get-SgPsSuiteSelectionReason
