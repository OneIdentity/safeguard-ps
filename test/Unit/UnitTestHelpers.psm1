$script:SourceRoot = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'src'

function Get-SgPsUnitImportPath {
    <#
    .SYNOPSIS
        Get the checkout manifest and selected module paths in import order.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[a-zA-Z0-9_-]+$')]
        [string[]]$Module
    )

    Join-Path $script:SourceRoot 'safeguard-ps.psd1'
    foreach ($name in $Module) {
        Join-Path $script:SourceRoot "$name.psm1"
    }
}

function New-SgPsUnitRequestMock {
    <#
    .SYNOPSIS
        Create a fresh request log and response routes keyed by Service Method RelativeUrl.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Routes
    )

    [pscustomobject]@{
        Routes = $Routes
        Requests = [System.Collections.Generic.List[object]]::new()
    }
}

function Invoke-SgPsUnitRequestMock {
    <#
    .SYNOPSIS
        Record a mocked API request and respond through an explicit fixture route.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$RequestMock,
        [Parameter(Mandatory)]
        [string]$Service,
        [Parameter(Mandatory)]
        [string]$Method,
        [Parameter(Mandatory)]
        [string]$RelativeUrl,
        [hashtable]$Parameters,
        [object]$Body
    )

    $request = [pscustomobject]@{
        Service = $Service
        Method = $Method
        RelativeUrl = $RelativeUrl
        Parameters = $Parameters
        Body = $Body
    }
    $RequestMock.Requests.Add($request)

    $key = "$Service $Method $RelativeUrl"
    if (-not $RequestMock.Routes.ContainsKey($key)) {
        throw "Unexpected request: $key"
    }
    & $RequestMock.Routes[$key] $request
}

function Save-SgPsUnitSession {
    <#
    .SYNOPSIS
        Snapshot the current Safeguard session, including whether the variable exists.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $variable = Get-Variable -Name SafeguardSession -Scope Global -ErrorAction SilentlyContinue
    if ($null -eq $variable) {
        return [pscustomobject]@{ Exists = $false; Value = $null }
    }
    [pscustomobject]@{ Exists = $true; Value = $variable.Value }
}

function Set-SgPsUnitSession {
    <#
    .SYNOPSIS
        Replace the global Safeguard session with synthetic, custom, or null state.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [hashtable]$Session = @{ Appliance = '192.0.2.10'; AccessToken = 'unit-test-token'; Version = 4 }
    )

    $global:SafeguardSession = $Session
}

function Restore-SgPsUnitSession {
    <#
    .SYNOPSIS
        Restore the Safeguard session saved by Save-SgPsUnitSession.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$SavedSession
    )

    if ($SavedSession.Exists) {
        $global:SafeguardSession = $SavedSession.Value
    }
    elseif (Get-Variable -Name SafeguardSession -Scope Global -ErrorAction SilentlyContinue) {
        Remove-Variable -Name SafeguardSession -Scope Global
    }
}

Export-ModuleMember -Function Get-SgPsUnitImportPath, New-SgPsUnitRequestMock, Invoke-SgPsUnitRequestMock,
    Save-SgPsUnitSession, Set-SgPsUnitSession, Restore-SgPsUnitSession
