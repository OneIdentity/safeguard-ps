$script:EnvironmentVariables = @{
    Appliance = @{ Address = 'SGPS_APPLIANCE'; AdminUserName = 'SGPS_ADMIN_USERNAME'; AdminPassword = 'SGPS_ADMIN_PASSWORD' }
    Sps = @{ Address = 'SGPS_SPS_APPLIANCE'; User = 'SGPS_SPS_USER'; Password = 'SGPS_SPS_PASSWORD' }
    ActiveDirectory = @{
        Domain = 'SGPS_DIRECTORY_DOMAIN'; Username = 'SGPS_DIRECTORY_USERNAME'
        Password = 'SGPS_DIRECTORY_PASSWORD'; Controllers = 'SGPS_DIRECTORY_CONTROLLERS'
    }
    Ldap = @{ Address = 'SGPS_LDAP_ADDRESS'; BindDn = 'SGPS_LDAP_BINDDN'; Password = 'SGPS_LDAP_PASSWORD' }
    KeyDiscoveryTarget = @{ Account = 'SGPS_KEYDISCOVERY_ACCOUNT' }
    DirectoryGroup = @{
        Directory = 'SGPS_USERGROUP_DIRECTORY'; Group = 'SGPS_USERGROUP_DIRECTORYGROUP'; Domain = 'SGPS_USERGROUP_DOMAIN'
    }
    SessionTarget = @{
        Asset = 'SGPS_POLICY_SESSION_TARGET'; Account = 'SGPS_POLICY_SESSION_ACCOUNT'; Python = 'SGPS_POLICY_SESSION_PYTHON'
    }
    DeviceCode = @{ Enabled = 'SGPS_DEVICECODE_E2E' }
    ApiKeyTarget = @{
        Asset = 'SGPS_APIKEY_ASSET'; OrdinaryAccount = 'SGPS_APIKEY_ORDINARY_ACCOUNT'; OrdinaryDomain = 'SGPS_APIKEY_ORDINARY_DOMAIN'
    }
}

$script:RequiredSettings = @{
    Sps = @('Address', 'User', 'Password')
    # Controllers are optional: DNS discovery needs only the service account.
    ActiveDirectory = @('Domain', 'Username', 'Password')
    Ldap = @('Address', 'BindDn', 'Password')
    KeyDiscoveryTarget = @('Account')
    DirectoryGroup = @('Directory', 'Group')
    SessionTarget = @('Asset', 'Account')
    DeviceCode = @('Enabled')
    ApiKeyTarget = @('Asset')
}

function Get-SgPsEnvironmentCapability {
    <#
    .SYNOPSIS
        Lists the capability names that suites can declare in Requires.
    #>
    $script:RequiredSettings.Keys | Sort-Object
}

function Import-SgPsTestEnvironment {
    <#
    .SYNOPSIS
        Resolves integration test settings from explicit parameters, environment variables, and a data file.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [ValidateNotNullOrEmpty()]
        [string]$EnvironmentFile,

        [System.Collections.IDictionary]$RunnerParameters = @{}
    )

    $fileSettings = @{}
    if (-not $PSBoundParameters.ContainsKey('EnvironmentFile')) {
        $defaultFile = Join-Path $PSScriptRoot 'TestEnvironment.psd1'
        if (Test-Path -LiteralPath $defaultFile -ErrorAction Stop) {
            $EnvironmentFile = $defaultFile
        }
    }
    if ($EnvironmentFile) {
        if (-not (Test-Path -LiteralPath $EnvironmentFile -PathType Leaf -ErrorAction Stop)) {
            throw "Test environment file not found: '$EnvironmentFile'."
        }
        try {
            $fileSettings = Import-PowerShellDataFile -LiteralPath $EnvironmentFile -ErrorAction Stop
        }
        catch {
            # Parser diagnostics may quote the offending line, including credentials.
            throw "Cannot read test environment file '$EnvironmentFile'. Use a valid PowerShell data file containing a hashtable."
        }
        foreach ($section in $fileSettings.Keys) {
            if (-not $script:EnvironmentVariables.ContainsKey($section)) {
                throw "Unknown section in test environment file '$EnvironmentFile'. See TestEnvironment.example.psd1."
            }
            if ($fileSettings[$section] -isnot [hashtable]) {
                throw "Test environment section '$section' must be a hashtable."
            }
            foreach ($key in $fileSettings[$section].Keys) {
                if (-not $script:EnvironmentVariables[$section].ContainsKey($key)) {
                    throw "Unknown setting in test environment section '$section'. See TestEnvironment.example.psd1."
                }
                $value = $fileSettings[$section][$key]
                $valid = switch ("$section.$key") {
                    'ActiveDirectory.Controllers' { $value -is [array] -and -not @($value | Where-Object { $_ -isnot [string] }).Count }
                    'DeviceCode.Enabled' { $value -is [bool] }
                    default { $value -is [string] }
                }
                if (-not $valid) {
                    throw "Invalid type for test environment setting '$section.$key'. See TestEnvironment.example.psd1."
                }
            }
        }
    }

    $defaults = @{
        Appliance = @{ AdminUserName = 'Admin'; AdminPassword = 'Admin123' }
        Sps = @{ User = 'admin' }
        ActiveDirectory = @{ Controllers = @() }
        SessionTarget = @{ Python = 'python' }
        DeviceCode = @{ Enabled = $false }
    }
    $parameterNames = @{
        Appliance = @{ Address = 'Appliance'; AdminUserName = 'AdminUserName'; AdminPassword = 'AdminPassword' }
        Sps = @{ Address = 'SpsAppliance'; User = 'SpsUser'; Password = 'SpsPassword' }
    }
    $environment = @{}
    foreach ($section in $script:EnvironmentVariables.Keys) {
        $settings = @{}
        foreach ($key in $script:EnvironmentVariables[$section].Keys) {
            $parameter = if ($parameterNames.ContainsKey($section)) { $parameterNames[$section][$key] }
            $override = [Environment]::GetEnvironmentVariable($script:EnvironmentVariables[$section][$key])
            $value = $null
            if ($parameter -and $parameter -in $RunnerParameters.Keys) {
                $value = $RunnerParameters[$parameter]
            }
            elseif (-not [string]::IsNullOrEmpty($override)) {
                switch ("$section.$key") {
                    'ActiveDirectory.Controllers' { $value = $override.Split(',') }
                    'DeviceCode.Enabled' { $value = $true } # Preserve the legacy nonempty-variable opt-in.
                    default { $value = $override }
                }
            }
            elseif ($fileSettings.ContainsKey($section) -and $fileSettings[$section].ContainsKey($key)) {
                $value = $fileSettings[$section][$key]
            }
            elseif ($defaults.ContainsKey($section)) {
                $value = $defaults[$section][$key]
            }
            $settings[$key] = $value
        }
        $environment[$section] = $settings
    }
    $environment.ActiveDirectory.Controllers = @($environment.ActiveDirectory.Controllers |
        ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if (-not $environment.SessionTarget.Python) { $environment.SessionTarget.Python = 'python' }
    $environment
}

function Get-SgPsMissingEnvironmentReason {
    <#
    .SYNOPSIS
        Describes missing settings for the requested capabilities, or emits nothing if they are all configured.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Environment,

        [string[]]$Capability
    )

    $missing = @(foreach ($name in $Capability) {
        if (-not $script:RequiredSettings.ContainsKey($name)) {
            throw "Unknown test environment capability '$name'."
        }
        foreach ($key in $script:RequiredSettings[$name]) {
            $value = $Environment[$name][$key]
            if (-not $value -or ($value -is [string] -and [string]::IsNullOrWhiteSpace($value))) {
                "$name.$key"
            }
        }
    })
    if ($missing.Count) {
        "Missing test environment settings: $($missing -join ', ') (see TestEnvironment.example.psd1)"
    }
}

Export-ModuleMember -Function Import-SgPsTestEnvironment, Get-SgPsEnvironmentCapability, Get-SgPsMissingEnvironmentReason
