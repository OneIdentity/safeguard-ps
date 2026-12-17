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
        [object]$Body,
        [string]$JsonBody
    )

    $request = [pscustomobject]@{
        Service = $Service
        Method = $Method
        RelativeUrl = $RelativeUrl
        Parameters = $Parameters
        Body = $Body
        JsonBody = $JsonBody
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

function New-SgPsUnitFilterRejection {
    <#
    .SYNOPSIS
        Create the HTTP 400 exception Invoke-SafeguardMethod throws when the appliance rejects a query.
    #>
    [CmdletBinding()]
    [OutputType([System.Exception])]
    param(
        [string]$Message = 'Invalid filter'
    )

    if (-not ([System.Management.Automation.PSTypeName]'Ex.SafeguardMethodException').Type) {
        # The module defines the exception type on first use.
        $root = Get-Module safeguard-ps | Select-Object -First 1
        if (-not $root) { throw 'Import safeguard-ps before creating API exceptions.' }
        $record = [System.Management.Automation.ErrorRecord]::new([System.Exception]::new('init'), 'init', 'NotSpecified', $null)
        try { & $root { param($Record) Out-SafeguardExceptionIfPossible $Record } $record } catch { $null = $_ }
    }
    New-Object Ex.SafeguardMethodException -ArgumentList @(400, 'Bad Request', 70000, $Message, '{}')
}

function New-SgPsUnitResolverResult {
    <#
    .SYNOPSIS
        Build an API result object with an ID and values at dotted property paths.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [int]$Id,
        [string]$IdProperty = 'Id',
        [hashtable]$Values = @{}
    )

    $root = [ordered]@{}
    if ($IdProperty -ne 'Id') {
        # A decoy Id proves the resolver returns the requested ID property.
        $root['Id'] = $Id + 1000
    }
    $paths = [ordered]@{ $IdProperty = $Id }
    foreach ($key in $Values.Keys) { $paths[$key] = $Values[$key] }
    foreach ($path in $paths.Keys) {
        $node = $root
        $segments = $path -split '\.'
        for ($i = 0; $i -lt $segments.Count - 1; $i++) {
            if (-not $node.Contains($segments[$i])) { $node[$segments[$i]] = [ordered]@{} }
            $node = $node[$segments[$i]]
        }
        $node[$segments[-1]] = $paths[$path]
    }
    ConvertTo-SgPsUnitObject $root
}

function ConvertTo-SgPsUnitObject {
    <#
    .SYNOPSIS
        Convert nested ordered dictionaries into PSCustomObjects.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Node
    )

    if ($Node -is [System.Collections.IDictionary]) {
        $properties = [ordered]@{}
        foreach ($key in $Node.Keys) { $properties[$key] = ConvertTo-SgPsUnitObject $Node[$key] }
        return [pscustomobject]$properties
    }
    $Node
}

Export-ModuleMember -Function Get-SgPsUnitImportPath, New-SgPsUnitRequestMock, Invoke-SgPsUnitRequestMock,
    Save-SgPsUnitSession, Set-SgPsUnitSession, Restore-SgPsUnitSession, New-SgPsUnitFilterRejection,
    New-SgPsUnitResolverResult
