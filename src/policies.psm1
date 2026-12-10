<# Copyright (c) 2026 One Identity LLC. All rights reserved. #>
class SafeguardPolicyHoursAttribute : System.Management.Automation.ArgumentTransformationAttribute
{
    [object] Transform([System.Management.Automation.EngineIntrinsics]$engineIntrinsics, [object]$inputData)
    {
        # Validate before int[] binding can round fractions or convert null elements to zero.
        if ($null -eq $inputData) { throw "Allowed hours must not be null. Use an empty array to clear a day." }
        foreach ($hour in $inputData)
        {
            if ($null -eq $hour -or $hour -is [bool] -or [string]$hour -notmatch '^\d{1,2}$' -or [int]$hour -gt 23)
            {
                throw "Allowed hours must be integers from 0 through 23."
            }
        }
        return $inputData
    }
}

# Resolve descriptors without expanding group membership or carrying API set IDs.
function Resolve-SafeguardAccessPolicyApproverSets
{
    [CmdletBinding()]
    [OutputType([object[]], [hashtable])]
    Param(
        [string]$Appliance,
        [object]$AccessToken,
        [switch]$Insecure,
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$ApproverSets
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    if (-not $ApproverSets -or $ApproverSets.Count -eq 0) { throw "ApproverSets must contain at least one descriptor." }
    $local:Connection = @{ Appliance = $Appliance; AccessToken = $AccessToken; Insecure = $Insecure }
    foreach ($local:Set in $ApproverSets)
    {
        if ($local:Set -isnot [System.Collections.IDictionary] -and $local:Set -isnot [PSCustomObject])
        {
            throw "Each approval set must be a descriptor with RequiredApprovers and ApproverUsers and/or ApproverGroups."
        }
        $local:Keys = if ($local:Set -is [System.Collections.IDictionary]) { @($local:Set.Keys) } else { @($local:Set.PSObject.Properties.Name) }
        if (@($local:Keys | Where-Object { $_ -notin @("RequiredApprovers", "ApproverUsers", "ApproverGroups") }).Count -gt 0)
        {
            throw "Approval descriptors support only RequiredApprovers, ApproverUsers, and ApproverGroups."
        }
        $local:Quorum = $local:Set.RequiredApprovers
        if ($null -eq $local:Quorum -or $local:Quorum -is [bool] -or [string]$local:Quorum -notmatch '^[1-9]\d*$' -or
            $null -eq ($local:Quorum -as [int]))
        {
            throw "RequiredApprovers must be an integer greater than or equal to 1."
        }
        [object[]]$local:Principals = @()
        foreach ($local:Kind in "User", "Group")
        {
            $local:Selectors = if ($local:Kind -eq "User") { $local:Set.ApproverUsers } else { $local:Set.ApproverGroups }
            foreach ($local:Selector in $local:Selectors)
            {
                if ($null -eq $local:Selector -or [string]::IsNullOrWhiteSpace([string]$local:Selector))
                {
                    throw "Approval principals must not be null or empty."
                }
                if ($local:Kind -eq "User")
                {
                    $local:Resolved = @(Get-SafeguardUser @local:Connection -UserToGet $local:Selector)
                }
                else
                {
                    Import-Module -Name "$PSScriptRoot\groups.psm1" -Scope Local
                    $local:Resolved = @(Get-SafeguardUserGroup @local:Connection `
                        -GroupToGet (Resolve-SafeguardGroupId @local:Connection User $local:Selector -RequireExactName))
                }
                if ($local:Resolved.Count -ne 1 -or -not $local:Resolved[0].Id)
                {
                    throw "Unable to resolve approval $($local:Kind) '$local:Selector' uniquely."
                }
                $local:Principals += @{ Id = $local:Resolved[0].Id; PrincipalKind = $local:Kind }
            }
        }
        if ($local:Principals.Count -eq 0) { throw "Each approval set requires at least one principal." }
        @{ RequiredApprovers = [int]$local:Quorum; Approvers = $local:Principals }
    }
}

function Set-SafeguardAccessPolicyAuthoringInput
{
    [CmdletBinding()]
    Param(
        [object]$Policy,
        [System.Collections.IDictionary]$BoundParameters
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    foreach ($local:Container in "SessionProperties", "HourlyRestrictionProperties")
    {
        $local:Fields = if ($local:Container -eq "SessionProperties")
        {
            @("SessionModuleConnectionId", "SessionConnectionPolicyRef", "RdpShowWallpaper")
        }
        else
        {
            @("EnableHourlyRestrictions", "MondayValidHours", "TuesdayValidHours", "WednesdayValidHours",
              "ThursdayValidHours", "FridayValidHours", "SaturdayValidHours", "SundayValidHours")
        }
        if (@($local:Fields | Where-Object { $BoundParameters.ContainsKey($_) }).Count -eq 0) { continue }
        $local:Properties = @{}
        if ($Policy.$local:Container -is [System.Collections.IDictionary])
        {
            foreach ($local:Key in $Policy.$local:Container.Keys) { $local:Properties[$local:Key] = $Policy.$local:Container[$local:Key] }
        }
        elseif ($null -ne $Policy.$local:Container)
        {
            foreach ($local:Property in $Policy.$local:Container.PSObject.Properties) { $local:Properties[$local:Property.Name] = $local:Property.Value }
        }
        foreach ($local:Field in $local:Fields)
        {
            if (-not $BoundParameters.ContainsKey($local:Field)) { continue }
            $local:Value = $BoundParameters[$local:Field]
            if ($local:Field -like "*ValidHours") { $local:Value = @($local:Value | Sort-Object -Unique) }
            if ($local:Field -eq "SessionConnectionPolicyRef" -and $local:Value -eq "") { $local:Value = $null }
            $local:Properties[$local:Field] = $local:Value
        }
        if ($Policy -is [System.Collections.IDictionary]) { $Policy[$local:Container] = $local:Properties }
        else { $Policy | Add-Member -MemberType NoteProperty -Name $local:Container -Value $local:Properties -Force }
    }
    if ($BoundParameters.ContainsKey("ExpirationDate"))
    {
        $local:Expiration = $null
        if ($null -ne $BoundParameters["ExpirationDate"]) { $local:Expiration = $BoundParameters["ExpirationDate"].ToString("o") }
        if ($Policy -is [System.Collections.IDictionary]) { $Policy["ExpirationDate"] = $local:Expiration }
        else { $Policy | Add-Member -MemberType NoteProperty -Name ExpirationDate -Value $local:Expiration -Force }
    }
}

# Helper
function Resolve-SafeguardPolicyAssetId
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$Asset
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    if ($Asset.Id -as [int])
    {
        $Asset = $Asset.Id
    }

    if (-not ($Asset -as [int]))
    {
        Import-Module -Name "$PSScriptRoot\sg-utilities.psm1" -Scope Local
        $local:Assets = @()
        foreach ($local:Field in "Name", "NetworkAddress")
        {
            $local:Assets = @(Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET PolicyAssets `
                                 -Parameters @{ filter = "$local:Field ieq '$(ConvertTo-SafeguardFilterStringLiteral ([string]$Asset))'" } |
                Where-Object { $null -ne $_ -and $_.Id -and [string]::Equals([string]$_.$local:Field, [string]$Asset, [System.StringComparison]::OrdinalIgnoreCase) })
            if ($local:Assets.Count -gt 0) { break }
        }
        if (-not $local:Assets)
        {
            throw "Unable to find policy asset matching '$Asset'"
        }
        if ($local:Assets.Count -ne 1)
        {
            throw "Found $($local:Assets.Count) policy assets matching '$Asset'"
        }
        $local:Assets[0].Id
    }
    else
    {
        $Asset
    }
}
function Resolve-SafeguardPolicyAccountId
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$false)]
        [int]$AssetId,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$Account
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    if ($Account.Id -as [int])
    {
        $Account = $Account.Id
    }

    if (-not ($Account -as [int]))
    {
        $local:RelativeUrl = "PolicyAccounts"
        $local:PreFilter = ""
        if ($AssetId)
        {
            $local:PreFilter = "Asset.Id eq $AssetId and "
        }
        Import-Module -Name "$PSScriptRoot\sg-utilities.psm1" -Scope Local
        $local:NameParts = Split-SafeguardQualifiedName ([string]$Account) -Format 'asset\account'
        if ($null -ne $local:NameParts.Parent)
        {
            $local:ResolvedAssetId = (Resolve-SafeguardPolicyAssetId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $local:NameParts.Parent)
            if ($AssetId -and $AssetId -ne $local:ResolvedAssetId)
            {
                throw "Qualified account '$Account' does not belong to the specified asset Id $AssetId"
            }
            $AssetId = $local:ResolvedAssetId
            $local:PreFilter = "Asset.Id eq $($local:ResolvedAssetId) and "
        }
        $local:Accounts = @(Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET $local:RelativeUrl `
                               -Parameters @{ filter = "$($local:PreFilter)Name ieq '$(ConvertTo-SafeguardFilterStringLiteral $local:NameParts.Name)'" } |
            Where-Object {
                $null -ne $_ -and $_.Id -and
                [string]::Equals([string]$_.Name, $local:NameParts.Name, [System.StringComparison]::OrdinalIgnoreCase) -and
                (-not $AssetId -or $_.Asset.Id -eq $AssetId)
            })
        if (-not $local:Accounts)
        {
            throw "Unable to find policy account matching '$Account'"
        }
        if ($local:Accounts.Count -ne 1)
        {
            throw "Found $($local:Accounts.Count) policy accounts matching '$Account'"
        }
        $local:Accounts[0].Id
    }
    else
    {
        $Account
    }
}
function Resolve-SafeguardAccessPolicyId
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$false)]
        [int]$EntitlementId,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$AccessPolicy,
        [Parameter(Mandatory=$false)]
        [switch]$RequireExactName
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    if ($AccessPolicy.Id -as [int])
    {
        $AccessPolicy = $AccessPolicy.Id
    }

    if (-not ($AccessPolicy -as [int]) -and $RequireExactName)
    {
        # Writes must not fall back to a broad search that could select a different policy.
        Import-Module -Name "$PSScriptRoot\sg-utilities.psm1" -Scope Local
        $local:Name = [string]$AccessPolicy
        $local:PreFilter = ""
        $local:Within = ""
        if ($PSBoundParameters.ContainsKey("EntitlementId"))
        {
            $local:PreFilter = "RoleId eq $EntitlementId and "
            $local:Within = " in entitlement Id $EntitlementId"
        }
        $local:AccessPolicies = @(Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET AccessPolicies `
                                      -Parameters @{ filter = "$($local:PreFilter)Name ieq '$(ConvertTo-SafeguardFilterStringLiteral $local:Name)'"; fields = "Id,Name,RoleId,RoleName" } |
            Where-Object { $null -ne $_ -and $_.Id -and [string]::Equals([string]$_.Name, $local:Name, [System.StringComparison]::OrdinalIgnoreCase) -and
                (-not $PSBoundParameters.ContainsKey("EntitlementId") -or $_.RoleId -eq $EntitlementId) })
        if ($local:AccessPolicies.Count -eq 0)
        {
            throw "Unable to find access policy named '$($local:Name)'$($local:Within)"
        }
        if ($local:AccessPolicies.Count -gt 1)
        {
            $local:Where = ($local:AccessPolicies | ForEach-Object { "Id $($_.Id) in entitlement '$($_.RoleName)' (Id $($_.RoleId))" }) -join "; "
            throw "Access policy name '$($local:Name)' is ambiguous: $($local:Where). Specify the entitlement or the policy Id"
        }
        $local:AccessPolicies[0].Id
    }
    elseif (-not ($AccessPolicy -as [int]))
    {
        $local:Filter = "Name ieq '$AccessPolicy'"
        if ($PSBoundParameters.ContainsKey("EntitlementId"))
        {
            $local:Filter = "RoleId eq $EntitlementId and $($local:Filter)"
        }
        try
        {
            $local:AccessPolicies = @(Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET AccessPolicies `
                                 -Parameters @{ filter = $local:Filter })
        }
        catch
        {
            Write-Verbose $_
            Write-Verbose "Caught exception with ieq filter, trying with q parameter"
            $local:Params = @{ q = $AccessPolicy }
            if ($PSBoundParameters.ContainsKey("EntitlementId"))
            {
                $local:Params["filter"] = "RoleId eq $EntitlementId"
            }
            $local:AccessPolicies = @(Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET AccessPolicies `
                                 -Parameters $local:Params)
        }
        if (-not $local:AccessPolicies)
        {
            throw "Unable to find access policy matching '$AccessPolicy'"
        }
        if ($local:AccessPolicies.Count -ne 1)
        {
            throw "Found $($local:AccessPolicies.Count) access policies matching '$AccessPolicy'"
        }
        $local:AccessPolicies[0].Id
    }
    else
    {
        $AccessPolicy
    }
}
function Get-SafeguardAssignmentAccessPolicy
{
    [CmdletBinding()]
    [OutputType([object])]
    Param(
        [string]$Appliance,
        [object]$AccessToken,
        [switch]$Insecure,
        [object]$EntitlementToGet,
        [Parameter(Mandatory=$true)]
        [object]$PolicyToGet
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Connection = @{ Appliance = $Appliance; AccessToken = $AccessToken; Insecure = $Insecure }
    $local:Selector = $PolicyToGet
    if ($PSBoundParameters.ContainsKey("EntitlementToGet"))
    {
        Import-Module -Name "$PSScriptRoot\entitlements.psm1" -Scope Local
        $local:EntitlementId = Resolve-SafeguardEntitlementId @local:Connection $EntitlementToGet
        if ($PolicyToGet -is [string] -and -not ($PolicyToGet -as [int]) -and $PolicyToGet -notmatch "\\")
        {
            $local:Selector = "$($local:EntitlementId)\$PolicyToGet"
        }
    }
    $local:PolicyId = Resolve-SafeguardAccessPolicyCopySourceId @local:Connection $local:Selector
    $local:Policy = Invoke-SafeguardMethod @local:Connection Core GET "AccessPolicies/$($local:PolicyId)" -Parameters @{ fields = "Id,RoleId" }
    if ($PSBoundParameters.ContainsKey("EntitlementToGet") -and $local:Policy.RoleId -ne $local:EntitlementId)
    {
        throw "Access policy Id $($local:PolicyId) does not belong to entitlement Id $($local:EntitlementId)"
    }
    $local:Policy
}

function Set-SafeguardRdpApplicationHostReference
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true)]
        [object]$RdpApplicationProperties,
        [Parameter(Mandatory=$false)]
        [object]$HostAsset,
        [Parameter(Mandatory=$false)]
        [object]$HostAccount
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Values = [ordered]@{}
    if ($PSBoundParameters.ContainsKey("HostAsset"))
    {
        $local:Asset = Get-SafeguardPolicyAsset -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -AssetToGet $HostAsset
        $local:Values.ApplicationHostAssetId = $local:Asset.Id
        $local:Values.ApplicationHostAsset = $local:Asset
    }
    if ($PSBoundParameters.ContainsKey("HostAccount"))
    {
        $local:Account = Get-SafeguardPolicyAccount -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -AccountToGet $HostAccount
        $local:Values.ApplicationHostAccountId = $local:Account.Id
        # The API validates the login account's parent asset even when its ID is supplied.
        $local:Values.ApplicationHostLoginAccount = $local:Account
    }
    foreach ($local:Name in $local:Values.Keys)
    {
        if ($RdpApplicationProperties -is [System.Collections.IDictionary])
        {
            $RdpApplicationProperties[$local:Name] = $local:Values[$local:Name]
        }
        else
        {
            Add-Member -InputObject $RdpApplicationProperties -MemberType NoteProperty -Name $local:Name -Value $local:Values[$local:Name] -Force
        }
    }
}

<#
.SYNOPSIS
Get assets and directories managed by Safeguard for which policy can be created
via the Web API.

.DESCRIPTION
Policy assets are those that may be used by policy administrators to create entitlements
and access policies to grant privileged access to Safeguard users.  Policy assets include
both assets and directories.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER AssetToGet
An integer containing the ID of the asset or directory to get or a string containing the name.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Get-SafeguardPolicyAsset -AccessToken $token -Appliance 10.5.32.54 -Insecure

.EXAMPLE
Get-SafeguardPolicyAsset "example.domain"
#>
function Get-SafeguardPolicyAsset
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$false,Position=0)]
        [object]$AssetToGet
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    if ($PSBoundParameters.ContainsKey("AssetToGet"))
    {
        $local:AssetId = Resolve-SafeguardPolicyAssetId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $AssetToGet
        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "PolicyAssets/$($local:AssetId)"
    }
    else
    {
        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET PolicyAssets
    }
}

<#
.SYNOPSIS
Search for a policy asset in Safeguard via the Web API.

.DESCRIPTION
Search for a policy asset in Safeguard for any string fields containing the SearchString.
Policy assets are those that may be used by policy administrators to create entitlements
and access policies to grant privileged access to Safeguard users.  Policy assets include
both assets and directories.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER SearchString
A string to search for in the policy asset.

.PARAMETER QueryFilter
A string to pass to the -filter query parameter in the Safeguard Web API.

.PARAMETER Fields
An array of the policy asset property names to return.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Find-SafeguardPolicyAsset -AccessToken $token -Appliance 10.5.32.54 -Insecure

.EXAMPLE
Find-SafeguardPolicyAsset "HP-UX"

.EXAMPLE
Find-SafeguardPolicyAsset -QueryFilter "AllowSessionRequests eq False"

.EXAMPLE
Find-SafeguardPolicyAsset -QueryFilter "Disabled eq True" -Fields Id,Name
#>
function Find-SafeguardPolicyAsset
{
    [CmdletBinding(DefaultParameterSetName="Search")]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0,ParameterSetName="Search")]
        [string]$SearchString,
        [Parameter(Mandatory=$true,Position=0,ParameterSetName="Query")]
        [string]$QueryFilter,
        [Parameter(Mandatory=$false)]
        [string[]]$Fields
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    if ($PSCmdlet.ParameterSetName -eq "Search")
    {
        $local:Parameters = @{ q = $SearchString }
        if ($Fields)
        {
            $local:Parameters["fields"] = ($Fields -join ",")
        }
        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET PolicyAssets `
            -Parameters $local:Parameters
    }
    else
    {
        $local:Parameters = @{ filter = $QueryFilter }
        if ($Fields)
        {
            $local:Parameters["fields"] = ($Fields -join ",")
        }
        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET PolicyAssets `
            -Parameters $local:Parameters
    }
}

<#
.SYNOPSIS
Get accounts from assets and directories managed by Safeguard for which policy can be created
via the Web API.

.DESCRIPTION
Policy accounts are those that may be used by policy administrators to create entitlements
and access policies to grant privileged access to Safeguard users.  Policy assets include
both assets and directories.  Policy accounts contain both asset accounts and directory accounts.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER AssetToGet
An integer containing the ID of the asset or directory to get or a string containing the name.

.PARAMETER AccountToGet
An integer containing the ID of the account or its exact, case-insensitive name.
Use 'asset\account' to restrict lookup to one asset. Qualified names must contain
exactly two nonempty parts. Use an ID or object for names containing backslashes.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Get-SafeguardPolicyAccount -AccessToken $token -Appliance 10.5.32.54 -Insecure

.EXAMPLE
Get-SafeguardPolicyAccount "example.domain" "Administrator"

.EXAMPLE
Get-SafeguardPolicyAccount "aix232lc.my.domain" "dbadmin"
#>
function Get-SafeguardPolicyAccount
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$false,Position=0)]
        [object]$AssetToGet,
        [Parameter(Mandatory=$false,Position=1)]
        [object]$AccountToGet
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    if ($PSBoundParameters.ContainsKey("AssetToGet"))
    {
        $local:AssetId = (Resolve-SafeguardPolicyAssetId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $AssetToGet)
        if ($PSBoundParameters.ContainsKey("AccountToGet"))
        {
            $local:AccountId = (Resolve-SafeguardPolicyAccountId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -AssetId $local:AssetId $AccountToGet)
            Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "PolicyAccounts/$($local:AccountId)"
        }
        else
        {
            Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "PolicyAccounts" `
                -Parameters @{ Filter = "Asset.Id eq $($local:AssetId)"}
        }
    }
    else
    {
        if ($PSBoundParameters.ContainsKey("AccountToGet"))
        {
            $local:AccountId = (Resolve-SafeguardPolicyAccountId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $AccountToGet)
            Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "PolicyAccounts/$($local:AccountId)"
        }
        else
        {
            Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET PolicyAccounts
        }
    }
}

<#
.SYNOPSIS
Search for a policy account in Safeguard via the Web API.

.DESCRIPTION
Search for a policy account in Safeguard for any string fields containing the SearchString.
Policy accounts are those that may be used by policy administrators to create entitlements
and access policies to grant privileged access to Safeguard users.  Policy assets include
both assets and directories.  Policy accounts contain both asset accounts and directory accounts.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER SearchString
A string to search for in the policy account.

.PARAMETER QueryFilter
A string to pass to the -filter query parameter in the Safeguard Web API.

.PARAMETER Fields
An array of the event property names to return.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Find-SafeguardPolicyAccount -AccessToken $token -Appliance 10.5.32.54 -Insecure

.EXAMPLE
Find-SafeguardPolicyAccount "root"

.EXAMPLE
Find-SafeguardPolicyAccount -QueryFilter "IsServiceAccount eq True"
#>
function Find-SafeguardPolicyAccount
{
    [CmdletBinding(DefaultParameterSetName="Search")]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0,ParameterSetName="Search")]
        [string]$SearchString,
        [Parameter(Mandatory=$true,Position=0,ParameterSetName="Query")]
        [string]$QueryFilter,
        [Parameter(Mandatory=$false)]
        [string[]]$Fields
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    if ($PSCmdlet.ParameterSetName -eq "Search")
    {
        $local:Parameters = @{ q = $SearchString }
        if ($Fields)
        {
            $local:Parameters["fields"] = ($Fields -join ",")
        }
        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET PolicyAccounts `
            -Parameters $local:Parameters
    }
    else
    {
        $local:Parameters = @{ filter = $QueryFilter }
        if ($Fields)
        {
            $local:Parameters["fields"] = ($Fields -join ",")
        }
        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET PolicyAccounts `
            -Parameters $local:Parameters
    }
}

<#
.SYNOPSIS
Get access policies in Safeguard via the Web API.

.DESCRIPTION
Policy assets are created by policy administrators to grant privileged access to Safeguard users.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER EntitlementToGet
An integer containing the ID of the entitlement to get or a string containing the name.

.PARAMETER PolicyToGet
An integer containing the ID of the access policy to get or a string containing the name.

.PARAMETER Fields
An array of the access policy property names to return.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Get-SafeguardAccessPolicy -AccessToken $token -Appliance 10.5.32.54 -Insecure

.EXAMPLE
Get-SafeguardAccessPolicy "Test Access Policy"

.EXAMPLE
Get-SafeguardAccessPolicy -EntitlementToGet "Domain Administrator"

.EXAMPLE
Get-SafeguardAccessPolicy 123
#>
function Get-SafeguardAccessPolicy
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$false)]
        [object]$EntitlementToGet,
        [Parameter(Mandatory=$false,Position=0)]
        [object]$PolicyToGet,
        [Parameter(Mandatory=$false)]
        [string[]]$Fields
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Parameters = $null
    if ($PSBoundParameters.ContainsKey("EntitlementToGet") -and $EntitlementToGet)
    {
        Import-Module -Name "$PSScriptRoot\entitlements.psm1" -Scope Local
        $local:EntitlementId = Resolve-SafeguardEntitlementId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $EntitlementToGet
        $local:Parameters = @{ Filter = "RoleId eq $($local:EntitlementId)" }
    }
    if ($Fields)
    {
        if ($local:Parameters)
        {
            $local:Parameters["fields"] = ($Fields -join ",")
        }
        else
        {
            $local:Parameters = @{ fields = ($Fields -join ",")}
        }
    }

    if ($PSBoundParameters.ContainsKey("PolicyToGet") -and $PolicyToGet)
    {
        $local:AccessPolicyId = Resolve-SafeguardAccessPolicyId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $PolicyToGet
        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core `
            GET "AccessPolicies/$($local:AccessPolicyId)" -Parameters $local:Parameters
    }
    else
    {
        if ($PSBoundParameters.ContainsKey("EntitlementToGet") -and $EntitlementToGet)
        {
            Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core `
                GET AccessPolicies -Parameters $local:Parameters
        }
        else
        {
            Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core `
                GET AccessPolicies -Parameters $local:Parameters
        }
    }
}

<#
.SYNOPSIS
Get the assigned approval sets of an access policy.

.DESCRIPTION
Returns all sets from AccessPolicies/{id}/ApproverSets. Each object retains
RequiredApprovers and its Approvers array, including empty sets. Groups remain
groups; set boundaries and quorum metadata are never flattened. No sets emits
no objects. This reports assignments, not effective approval eligibility.

With ResolveGroups, one object is still returned per approval set, with SetIndex
(0-based position in API order), RequiredApprovers, and Approvers containing the
distinct users of that set, ordered by Id. Assigned groups are expanded one level
through UserGroups/{id}/Members. Each user appears once per set (and may appear
in several sets) with a Grants array recording every direct or group source.
Grant records have the properties Role ('Approver'), Source ('Direct' or
'Group'), GroupId, GroupName, PolicyId, EntitlementId (null), and SetIndex.
Grants are provenance only: a user counts once toward RequiredApprovers no
matter how many grants they have. A set whose groups have no members returns
an empty Approvers array. An unreadable group, unresolved user identity, or
unexpected principal shape is a terminating error rather than a partial result.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
Bearer token for the Safeguard Web API. Omit to use the current session.

.PARAMETER Insecure
Ignore verification of the appliance SSL certificate.

.PARAMETER EntitlementToGet
Optional entitlement ID, name, or object. Qualifies policy names and must match
the containing entitlement even when the policy is supplied by ID or object.

.PARAMETER PolicyToGet
Policy ID, object with an Id, exact name, or entitlement\policy qualified name.
Ambiguous names and mismatched entitlements are errors.

.PARAMETER Fields
Property names of the principals inside Approvers, not policy or approval-set
properties. RequiredApprovers and Approvers remain present. Uses the API fields
syntax, including a leading '-' to exclude principal properties. With
ResolveGroups, these select user identity properties; Id and PrincipalKind are
still retrieved internally but only returned when selected, and SetIndex,
RequiredApprovers, Approvers, and Grants are always returned.

.PARAMETER ResolveGroups
Expand assigned user groups within each approval set and return distinct users
with grant provenance.

.INPUTS
None.

.OUTPUTS
Approval-set objects containing RequiredApprovers and an Approvers array.

.EXAMPLE
Get-SafeguardAccessPolicyApprover "Operations\Root Password" -Fields Id,Name,PrincipalKind

.EXAMPLE
Get-SafeguardAccessPolicyApprover "Operations\Root Password" -ResolveGroups | ForEach-Object { "Set $($_.SetIndex) needs $($_.RequiredApprovers) of: $($_.Approvers.Name -join ', ')" }

.EXAMPLE
$sets = @(Get-SafeguardAccessPolicyApprover -PolicyToGet $policy -EntitlementToGet $entitlement)
#>
function Get-SafeguardAccessPolicyApprover
{
    [CmdletBinding(PositionalBinding=$false)]
    [OutputType([object[]])]
    Param(
        [string]$Appliance,
        [object]$AccessToken,
        [switch]$Insecure,
        [ValidateNotNullOrEmpty()]
        [object]$EntitlementToGet,
        [Parameter(Mandatory=$true,Position=0)]
        [ValidateNotNullOrEmpty()]
        [object]$PolicyToGet,
        [string[]]$Fields,
        [switch]$ResolveGroups
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    Import-Module -Name "$PSScriptRoot\sg-utilities.psm1" -Scope Local -Function Get-SafeguardAssignmentCollection,Resolve-SafeguardAssignedPrincipalUser
    $local:Connection = @{ Appliance = $Appliance; AccessToken = $AccessToken; Insecure = $Insecure }
    $local:Scope = @{}
    if ($PSBoundParameters.ContainsKey("EntitlementToGet")) { $local:Scope["EntitlementToGet"] = $EntitlementToGet }
    $local:Policy = Get-SafeguardAssignmentAccessPolicy @local:Connection @local:Scope -PolicyToGet $PolicyToGet
    if ($ResolveGroups)
    {
        $local:Sets = @(Get-SafeguardAssignmentCollection @local:Connection -RelativeUrl "AccessPolicies/$($local:Policy.Id)/ApproverSets")
        # One cache spans all sets so a group reused across sets is read once per invocation.
        $local:Cache = @{}
        for ($local:Index = 0; $local:Index -lt $local:Sets.Count; $local:Index++)
        {
            $local:Set = $local:Sets[$local:Index]
            $local:SetPrincipals = @()
            if ($null -ne $local:Set.Approvers) { $local:SetPrincipals = @($local:Set.Approvers) }
            $local:Approvers = [object[]]@(Resolve-SafeguardAssignedPrincipalUser @local:Connection -Principals $local:SetPrincipals `
                -Fields $Fields -Cache $local:Cache `
                -GrantContext @{ Role = "Approver"; PolicyId = $local:Policy.Id; SetIndex = $local:Index })
            [pscustomobject]@{
                SetIndex = $local:Index
                RequiredApprovers = $local:Set.RequiredApprovers
                Approvers = $local:Approvers
            }
        }
        return
    }
    $local:Parameters = @{}
    if ($Fields)
    {
        $local:FieldList = $Fields -join ","
        $local:Exclude = $local:FieldList.StartsWith("-")
        if ($local:Exclude) { $local:FieldList = $local:FieldList.Substring(1) }
        $local:NestedFields = (($local:FieldList -split "," | ForEach-Object { "Approvers.$_" }) -join ",")
        if ($local:Exclude) { $local:Parameters["fields"] = "-$($local:NestedFields)" }
        else { $local:Parameters["fields"] = "RequiredApprovers,$($local:NestedFields)" }
    }
    Get-SafeguardAssignmentCollection @local:Connection -RelativeUrl "AccessPolicies/$($local:Policy.Id)/ApproverSets" -Parameters $local:Parameters
}

<#
.SYNOPSIS
Get the reviewer principals assigned to an access policy.

.DESCRIPTION
Returns all identities from AccessPolicies/{id}/Reviewers. Groups remain groups.
These are assigned reviewers, not effective reviewers of a particular request.
Review quorum and other review settings remain in the policy's ReviewerProperties;
they are not identities. Empty assignments emit no objects. Lookup, ambiguity,
scope mismatch, and API authorization failures are not suppressed.

With ResolveGroups, assigned groups are expanded one level through
UserGroups/{id}/Members and one identity object is returned per distinct user,
ordered by Id, with a Grants array recording every direct or group source.
Grant records have the properties Role ('Reviewer'), Source ('Direct' or
'Group'), GroupId, GroupName, PolicyId, EntitlementId (null), and SetIndex
(null). An unreadable group, unresolved user identity, or unexpected principal
shape is a terminating error rather than a partial result.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
Bearer token for the Safeguard Web API. Omit to use the current session.

.PARAMETER Insecure
Ignore verification of the appliance SSL certificate.

.PARAMETER EntitlementToGet
Optional entitlement ID, name, or object. Qualifies names and must match the policy.

.PARAMETER PolicyToGet
Policy ID, object with an Id, exact name, or entitlement\policy qualified name.

.PARAMETER Fields
Reviewer identity properties to return, not policy or ReviewerProperties settings.
Uses the API fields syntax, including a leading '-' to exclude properties. With
ResolveGroups, Id and PrincipalKind are still retrieved internally but only
returned when selected, and Grants is always returned.

.PARAMETER ResolveGroups
Expand assigned user groups and return distinct users with grant provenance.

.INPUTS
None.

.OUTPUTS
Assigned Safeguard user and group identity objects, or with ResolveGroups, user
identity objects with a Grants property.

.EXAMPLE
Get-SafeguardAccessPolicyReviewer "Root Password" -EntitlementToGet "Operations" -Fields Id,PrincipalKind

.EXAMPLE
Get-SafeguardAccessPolicyReviewer "Operations\Root Password" -ResolveGroups -Fields Id,Name

.EXAMPLE
$reviewers = @(Get-SafeguardAccessPolicyReviewer -PolicyToGet $policy)
#>
function Get-SafeguardAccessPolicyReviewer
{
    [CmdletBinding(PositionalBinding=$false)]
    [OutputType([object[]])]
    Param(
        [string]$Appliance,
        [object]$AccessToken,
        [switch]$Insecure,
        [ValidateNotNullOrEmpty()]
        [object]$EntitlementToGet,
        [Parameter(Mandatory=$true,Position=0)]
        [ValidateNotNullOrEmpty()]
        [object]$PolicyToGet,
        [string[]]$Fields,
        [switch]$ResolveGroups
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    Import-Module -Name "$PSScriptRoot\sg-utilities.psm1" -Scope Local -Function Get-SafeguardAssignmentCollection,New-SafeguardListQueryParameter,Resolve-SafeguardAssignedPrincipalUser
    $local:Connection = @{ Appliance = $Appliance; AccessToken = $AccessToken; Insecure = $Insecure }
    $local:Scope = @{}
    if ($PSBoundParameters.ContainsKey("EntitlementToGet")) { $local:Scope["EntitlementToGet"] = $EntitlementToGet }
    $local:Policy = Get-SafeguardAssignmentAccessPolicy @local:Connection @local:Scope -PolicyToGet $PolicyToGet
    if ($ResolveGroups)
    {
        $local:Principals = @(Get-SafeguardAssignmentCollection @local:Connection -RelativeUrl "AccessPolicies/$($local:Policy.Id)/Reviewers" `
            -Parameters @{ fields = "Id,PrincipalKind,Name"; orderby = "Id" })
        Resolve-SafeguardAssignedPrincipalUser @local:Connection -Principals $local:Principals -Fields $Fields -Cache @{} `
            -GrantContext @{ Role = "Reviewer"; PolicyId = $local:Policy.Id }
        return
    }
    $local:Parameters = New-SafeguardListQueryParameter $PSBoundParameters
    $local:Parameters["orderby"] = "Id"
    Get-SafeguardAssignmentCollection @local:Connection -RelativeUrl "AccessPolicies/$($local:Policy.Id)/Reviewers" -Parameters $local:Parameters
}

<#
.SYNOPSIS
Get an access policy's requester assignments through its containing entitlement.

.DESCRIPTION
Convenience traversal from a policy's RoleId to Roles/{id}/Members, equivalent to
Get-SafeguardEntitlementMember on that entitlement. A policy belongs to one
entitlement; users and groups are assigned to the entitlement, not directly to
the policy. Returns all assigned principals without expanding groups or evaluating
runtime eligibility unless ResolveGroups is specified. RequesterProperties contains
request settings, not people, and is never returned here. Empty membership emits
no objects. Lookup, ambiguity, scope mismatch, and API authorization failures are
not suppressed.

With ResolveGroups, assigned groups are expanded one level through
UserGroups/{id}/Members and one identity object is returned per distinct user,
ordered by Id, with a Grants array recording every direct or group source.
Grant records have the properties Role ('Requester'), Source ('Direct' or
'Group'), GroupId, GroupName, PolicyId, EntitlementId (the policy's RoleId), and
SetIndex (null). This reports assignments, not whether a user can currently
request access. An unreadable group, unresolved user identity, or unexpected
principal shape is a terminating error rather than a partial result.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
Bearer token for the Safeguard Web API. Omit to use the current session.

.PARAMETER Insecure
Ignore verification of the appliance SSL certificate.

.PARAMETER EntitlementToGet
Optional entitlement ID, name, or object. Qualifies names and must match the policy.

.PARAMETER PolicyToGet
Policy ID, object with an Id, exact name, or entitlement\policy qualified name.

.PARAMETER Fields
Entitlement member identity properties to return, not policy or request settings.
Uses the API fields syntax, including a leading '-' to exclude properties. With
ResolveGroups, Id and PrincipalKind are still retrieved internally but only
returned when selected, and Grants is always returned.

.PARAMETER ResolveGroups
Expand assigned user groups and return distinct users with grant provenance.

.INPUTS
None.

.OUTPUTS
Assigned Safeguard user and group identity objects from the containing entitlement,
or with ResolveGroups, user identity objects with a Grants property.

.EXAMPLE
Get-SafeguardAccessPolicyRequester "Operations\Root Password" -Fields Id,Name,PrincipalKind

.EXAMPLE
Get-SafeguardAccessPolicyRequester "Operations\Root Password" -ResolveGroups

.EXAMPLE
Get-SafeguardAccessPolicyRequester -PolicyToGet $policy -EntitlementToGet $entitlement

.LINK
Get-SafeguardEntitlementMember
#>
function Get-SafeguardAccessPolicyRequester
{
    [CmdletBinding(PositionalBinding=$false)]
    [OutputType([object[]])]
    Param(
        [string]$Appliance,
        [object]$AccessToken,
        [switch]$Insecure,
        [ValidateNotNullOrEmpty()]
        [object]$EntitlementToGet,
        [Parameter(Mandatory=$true,Position=0)]
        [ValidateNotNullOrEmpty()]
        [object]$PolicyToGet,
        [string[]]$Fields,
        [switch]$ResolveGroups
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Connection = @{ Appliance = $Appliance; AccessToken = $AccessToken; Insecure = $Insecure }
    $local:Scope = @{}
    if ($PSBoundParameters.ContainsKey("EntitlementToGet")) { $local:Scope["EntitlementToGet"] = $EntitlementToGet }
    $local:Policy = Get-SafeguardAssignmentAccessPolicy @local:Connection @local:Scope -PolicyToGet $PolicyToGet
    if (-not $local:Policy.RoleId)
    {
        throw "Access policy Id $($local:Policy.Id) did not return a containing entitlement RoleId"
    }
    if ($ResolveGroups)
    {
        Import-Module -Name "$PSScriptRoot\sg-utilities.psm1" -Scope Local -Function Get-SafeguardAssignmentCollection,Resolve-SafeguardAssignedPrincipalUser
        $local:Principals = @(Get-SafeguardAssignmentCollection @local:Connection -RelativeUrl "Roles/$($local:Policy.RoleId)/Members" `
            -Parameters @{ fields = "Id,PrincipalKind,Name"; orderby = "Id" })
        Resolve-SafeguardAssignedPrincipalUser @local:Connection -Principals $local:Principals -Fields $Fields -Cache @{} `
            -GrantContext @{ Role = "Requester"; PolicyId = $local:Policy.Id; EntitlementId = $local:Policy.RoleId }
        return
    }
    Get-SafeguardEntitlementMember @local:Connection -EntitlementToGet $local:Policy.RoleId -Fields $Fields
}

<#
.SYNOPSIS
Get scope items of an access policy in Safeguard via the Web API.

.DESCRIPTION
Scope items is a set of accounts, assets, account groups and asset groups that are explicitely assigned to an access policy

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER PolicyToGet
An integer containing the ID  or a string containing the name of the access policy for which scope item to get.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Get-SafeguardAccessPolicyScopeItem testAccessPolicy

.EXAMPLE
Get-SafeguardAccessPolicyScopeItem 123
#>
function Get-SafeguardAccessPolicyScopeItem
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$PolicyToGet
    )

    $local:AccessPolicy
    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:AccessPolicyId = Resolve-SafeguardAccessPolicyId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $PolicyToGet
    Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "AccessPolicies/$($local:AccessPolicyId)/ScopeItems"
}

<#
.SYNOPSIS
Get the access request properties of a Safeguard access policy.

.DESCRIPTION
Access request properties of an access policy are the settings configured for the access being requested.
Use Set-SafeguardAccessPolicyAccessRequestProperty to replace these settings.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER PolicyToGet
An integer containing the ID or a string containing the name of the access policy for which access request properties to get.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Get-SafeguardAccessPolicyAccessRequestProperty testAccessPolicy

.EXAMPLE
Get-SafeguardAccessPolicyAccessRequestProperty 123

.LINK
Set-SafeguardAccessPolicyAccessRequestProperty
#>
function Get-SafeguardAccessPolicyAccessRequestProperty
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$PolicyToGet
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:AccessPolicyId = Resolve-SafeguardAccessPolicyId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $PolicyToGet
    $local:AccessPolicy = Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "AccessPolicies/$($local:AccessPolicyId)"
    return $($local:AccessPolicy).AccessRequestProperties
}

<#
.SYNOPSIS
Get the session properties of a Safeguard access policy.

.DESCRIPTION
Session properties configure session connections and Remote Desktop applications.
Use Set-SafeguardAccessPolicySessionProperty to replace these settings.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER PolicyToGet
An integer containing the ID or a string containing the name of the access policy for which session properties to get.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Get-SafeguardAccessPolicySessionProperty testAccessPolicy

.EXAMPLE
Get-SafeguardAccessPolicySessionProperty 123

.LINK
Set-SafeguardAccessPolicySessionProperty
#>
function Get-SafeguardAccessPolicySessionProperty
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$PolicyToGet
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:AccessPolicyId = Resolve-SafeguardAccessPolicyId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $PolicyToGet
    $local:AccessPolicy = Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "AccessPolicies/$($local:AccessPolicyId)"
    return $($local:AccessPolicy).SessionProperties
}

<#
.SYNOPSIS
Get linked accounts for a user in Safeguard via the Web API.

.DESCRIPTION
Get the linked accounts for a user that have been added to Safeguard. Users can log into Safeguard.
All users can request access to passwords or sessions based on policy. Depending
on policy some users can request access via linked accounts.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER UserToGet
An integer containing an ID  or a string containing the name of the user for which the linked accounts to return.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Get-SafeguardUserLinkedAccount -AccessToken $token -Appliance 10.5.32.54 -Insecure

.EXAMPLE
Get-SafeguardUserLinkedAccount petrsnd

.EXAMPLE
Get-SafeguardUserLinkedAccount 123
#>
function Get-SafeguardUserLinkedAccount
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$UserToGet
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:UserId = (Get-SafeguardUser -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $UserToGet).Id
    Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "Users/$local:UserId/LinkedPolicyAccounts"
}

<#
.SYNOPSIS
Add a linked account for a user in Safeguard via the Web API.

.DESCRIPTION
Add a linked account to a Safeguard user. Users can log into Safeguard. All
users can request access to passwords or sessions based on policy. Depending
on policy some users can request access via linked accounts.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER UserToSet
An integer containing an ID or a string containing the name of the user for which to add a linked account.

.PARAMETER DirectoryToAdd
An integer containing the ID of the directory or a string containing the name of the directory for the account to add.

.PARAMETER AccountToAdd
An integer containing the ID of the account or a string containing the name of the account to add.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Add-SafeguardUser -AccessToken $token -Appliance 10.5.32.54 -Insecure

.EXAMPLE
Add-SafeguardUserLinkedAccount petrsnd testdirectory.corp petrsnd-adm
#>
function Add-SafeguardUserLinkedAccount
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$UserToSet,
        [Parameter(Mandatory=$true,Position=1)]
        [object]$DirectoryToAdd,
        [Parameter(Mandatory=$true,Position=2)]
        [object]$AccountToAdd
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:PolicyAccount = (Get-SafeguardPolicyAccount -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $DirectoryToAdd $AccountToAdd)
    if (-not $local:PolicyAccount)
    {
        throw "Unable to locate specified policy account"
    }
    $local:UserId = (Get-SafeguardUser -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $UserToSet).Id

    $local:LinkedAccounts = (Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core `
        GET "Users/$local:UserId/LinkedPolicyAccounts")

    $local:LinkedAccounts += $local:PolicyAccount[0]

     Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core `
        PUT "Users/$local:UserId/LinkedPolicyAccounts" -Body $local:LinkedAccounts
}

<#
.SYNOPSIS
Remove a linked account from a user in Safeguard via the Web API.

.DESCRIPTION
Remove a linked account from a Safeguard user. Users can log into Safeguard. All
users can request access to passwords or sessions based on policy. Depending
on policy some users can request access via linked accounts.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER UserToSet
An integer containing an ID or a string containing the name of the user for which to add a linked account.

.PARAMETER DirectoryToRemove
An integer containing the ID of the directory or a string containing the name of the directory for the account to remove.

.PARAMETER AccountToRemove
An integer containing the ID of the account or a string containing the name of the account to remove.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Remove-SafeguardUser -AccessToken $token -Appliance 10.5.32.54 -Insecure

.EXAMPLE
Remove-SafeguardUserLinkedAccount petrsnd testdirectory.corp petrsnd-adm
#>
function Remove-SafeguardUserLinkedAccount
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$UserToSet,
        [Parameter(Mandatory=$true,Position=1)]
        [object]$DirectoryToRemove,
        [Parameter(Mandatory=$true,Position=2)]
        [object]$AccountToRemove
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:PolicyAccount = (Get-SafeguardPolicyAccount -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $DirectoryToRemove $AccountToRemove)
    if (-not $local:PolicyAccount)
    {
        throw "Unable to locate specified policy account"
    }
    $local:UserId = (Get-SafeguardUser -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $UserToSet).Id

    $local:LinkedAccounts = (Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core `
        GET "Users/$local:UserId/LinkedPolicyAccounts")

    $local:LinkedAccountsToSet = @()
    $local:LinkedAccounts | ForEach-Object {
        if (-not ($_.Asset.Id -eq $local:PolicyAccount.Asset.Id -and $_.Id -eq $local:PolicyAccount.Id))
        {
            $local:LinkedAccountsToSet += $_
        }
     }

    if (-not $local:LinkedAccountsToSet)
    {
        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core `
            PUT "Users/$local:UserId/LinkedPolicyAccounts" -JsonBody "[]"
    }
    else
    {
        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core `
            PUT "Users/$local:UserId/LinkedPolicyAccounts" -Body $local:LinkedAccountsToSet
    }
}

# Helper to build ScopeItems array from convenience parameters
function Resolve-SafeguardAccessPolicyScopeItems
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$false)]
        [object[]]$ScopeAccounts,
        [Parameter(Mandatory=$false)]
        [object[]]$ScopeAssets,
        [Parameter(Mandatory=$false)]
        [object[]]$ScopeAccountGroups,
        [Parameter(Mandatory=$false)]
        [object[]]$ScopeAssetGroups,
        [Parameter(Mandatory=$false)]
        [switch]$ValidateIds
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    [object[]]$local:ScopeItems = @()

    foreach ($local:Account in $ScopeAccounts)
    {
        $local:AccountId = (Resolve-SafeguardPolicyAccountId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $local:Account)
        # The policy PUT may silently ignore unknown IDs; names were already looked up.
        if ($ValidateIds -and (($local:Account.Id -as [int]) -or ($local:Account -as [int])))
        {
            $null = Get-SafeguardPolicyAccount -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -AccountToGet $local:AccountId
        }
        $local:ScopeItems += @{ Id = $local:AccountId; ScopeItemType = "Account" }
    }

    foreach ($local:Asset in $ScopeAssets)
    {
        $local:AssetId = (Resolve-SafeguardPolicyAssetId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $local:Asset)
        if ($ValidateIds -and (($local:Asset.Id -as [int]) -or ($local:Asset -as [int])))
        {
            $null = Get-SafeguardPolicyAsset -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -AssetToGet $local:AssetId
        }
        $local:ScopeItems += @{ Id = $local:AssetId; ScopeItemType = "Asset" }
    }

    foreach ($local:AccountGroup in $ScopeAccountGroups)
    {
        Import-Module -Name "$PSScriptRoot\groups.psm1" -Scope Local
        $local:GroupId = (Get-SafeguardAccountGroup -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure `
            (Resolve-SafeguardGroupId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Account $local:AccountGroup -RequireExactName)).Id
        $local:ScopeItems += @{ Id = $local:GroupId; ScopeItemType = "AccountGroup" }
    }

    foreach ($local:AssetGroup in $ScopeAssetGroups)
    {
        Import-Module -Name "$PSScriptRoot\groups.psm1" -Scope Local
        $local:GroupId = (Get-SafeguardAssetGroup -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure `
            (Resolve-SafeguardGroupId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Asset $local:AssetGroup -RequireExactName)).Id
        $local:ScopeItems += @{ Id = $local:GroupId; ScopeItemType = "AssetGroup" }
    }

    $local:ScopeItems
}

<#
.SYNOPSIS
Add an access policy to an entitlement in Safeguard via the Web API.

.DESCRIPTION
Add an access policy to an existing entitlement in Safeguard. Access policies define what
assets and accounts can be requested and the type of access (password, session, etc.).

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER Entitlement
An integer containing the ID or a string containing the name of the entitlement to add the policy to.

.PARAMETER Name
The name of the new access policy.

.PARAMETER AccessRequestType
The type of access being granted (Password, RemoteDesktop, Ssh, Telnet, SshKey, RemoteDesktopApplication, ApiKey, File).

.PARAMETER Description
A string containing a description of the access policy.

.PARAMETER Priority
An integer for the priority of this policy within its entitlement. Set to 0 for lowest priority.
Default is max priority plus 1 (highest).

.PARAMETER ScopeAccounts
An array of account IDs or names to include in the policy scope.

.PARAMETER ScopeAssets
An array of asset IDs or names to include in the policy scope.

.PARAMETER ScopeAccountGroups
An array of account group IDs or names to include in the policy scope.

.PARAMETER ScopeAssetGroups
An array of asset group IDs or names to include in the policy scope.

.PARAMETER SessionAccessAccountType
How to authenticate to assets for session access (None, UserSupplied, LinkedAccount, PolicySpecific).
Use LinkedAccount to use the requesting user's linked accounts.
Use PolicySpecific with -SessionAccessAccounts to specify shared or directory accounts.

.PARAMETER SessionAccessAccounts
An array of account IDs or asset\account names to use as session access accounts.
Only used when SessionAccessAccountType is PolicySpecific.
Use asset\account syntax (e.g. "server01\svc-account") to specify accounts.

.PARAMETER AllowLinkedAccountPasswordAccess
Switch to allow linked accounts to be requested for password access.

.PARAMETER AllowSimultaneousAccess
Whether to allow more than one access request to be active at the same time (default: false).

.PARAMETER MaximumSimultaneousReleases
Maximum number of times access can be granted during the same time period (1-99, default: 1).

.PARAMETER ChangePasswordAfterCheckin
Whether to change the account password after an access request is checked in (default: true).

.PARAMETER ChangeSshKeyAfterCheckin
Whether to change the SSH key pair after an access request is checked in (default: true).

.PARAMETER IncludePasswordRelease
Whether to include the password with session or file access requests (default: false).

.PARAMETER IncludeSshKeyRelease
Whether to include the SSH key with session or file access requests (default: false).

.PARAMETER TerminateExpiredSessions
Whether to terminate active sessions when the access request expires (default: false).

.PARAMETER PassphraseProtectSshKey
Whether the SSH private key will be encrypted upon check out (default: true).

.PARAMETER UseAltLoginName
Whether to use the AltLoginName AD attribute for a session connection launch string (default: false).

.PARAMETER LinkedAccountScopeFiltering
Whether to filter linked accounts using scope filtering (default: false).

.PARAMETER RdpApplicationHostAsset
An asset ID or name of the host asset for Remote Desktop Application sessions.
Use asset\account syntax for -RdpApplicationHostAccount to specify the login account.

.PARAMETER RdpApplicationHostAccount
An account ID or asset\account name for the login account on the RDP application host.
Sets both ApplicationHostAccountId and the ApplicationHostLoginAccount reference.

.PARAMETER RdpApplicationHostUserSupplied
Switch to indicate that the credentials for the application host are user-supplied.

.PARAMETER RdpApplicationDisplayName
The display name of the remote application.

.PARAMETER RdpApplicationAlias
The alias of the remote application (Windows Server).

.PARAMETER RdpApplicationProgram
The path to the remote application program (e.g. path to OI-SG-RemoteApp-Launcher.exe).

.PARAMETER RdpApplicationCmdLine
The command line arguments for the remote application.

.PARAMETER ApproverUsers
An array of user IDs or names to add as approvers. When specified, approval will be required.
A single approver set is created with all specified users and groups.
Use provider\user syntax (e.g. "local\admin") to uniquely identify users from a specific identity provider.

.PARAMETER ApproverGroups
An array of user group IDs or names to add as approvers. When specified, approval will be required.
A single approver set is created with all specified users and groups.

.PARAMETER AccessPolicyObject
An object containing the access policy to create. Use this for advanced configuration
(multiple approver sets, session properties, hourly restrictions, etc.).

.PARAMETER ApproverSets
Replaces the complete approval set list and enables approval. Each descriptor contains
RequiredApprovers (integer >= 1) and ApproverUsers and/or ApproverGroups (IDs, names,
or objects accepted by the corresponding getters). Groups remain group references and
can satisfy a quorum greater than the number of directly listed principals.
Cannot be combined with legacy ApproverUsers or ApproverGroups.

.PARAMETER SessionModuleConnectionId
The v4 SessionProperties connection ID. Explicit null clears it. To find a
connection, list enabled connection policies for a trusted SPS cluster using
`Invoke-SafeguardMethod Core GET "Cluster/SessionModules/ConnectionPolicies"`
and use its SessionModuleConnectionId.

.PARAMETER SessionConnectionPolicyRef
The v4 SessionProperties connection policy reference. Explicit empty string clears it
to null. Use the Id from an enabled connection policy on a trusted SPS cluster. The
API may save invalid choices with InvalidConnectionPolicy=true.

.PARAMETER RdpShowWallpaper
The v4 wallpaper setting included with the policy's session settings and forwarded as
SessionRdpShowWallpaper on RDP access requests for session handling. Explicit false
disables it. The appliance may normalize this setting for application sessions.
Older recording, clipboard, command-detection, SFTP/SCP, and X11 fields are not v4
convenience controls.

.PARAMETER ExpirationDate
Absolute expiration as an offset-aware ISO 8601 timestamp. Null clears expiration;
omission leaves the API default. This is not a checkout or escalation duration.

.PARAMETER EnableHourlyRestrictions
Enables or disables weekly restrictions. Hours alone do not enable restrictions.
Enabled restrictions with no allowed hours do not grant unrestricted access.

.PARAMETER MondayValidHours
Integer hours 0-23 in appliance time semantics. Duplicates are set membership.
Empty arrays clear a day; null lists and fractional hours are rejected. No timezone
conversion is performed. Omitted days are empty and restrictions default to disabled.

.PARAMETER TuesdayValidHours
Tuesday allowed hours; same rules as MondayValidHours.

.PARAMETER WednesdayValidHours
Wednesday allowed hours; same rules as MondayValidHours.

.PARAMETER ThursdayValidHours
Thursday allowed hours; same rules as MondayValidHours.

.PARAMETER FridayValidHours
Friday allowed hours; same rules as MondayValidHours.

.PARAMETER SaturdayValidHours
Saturday allowed hours; same rules as MondayValidHours.

.PARAMETER SundayValidHours
Sunday allowed hours; same rules as MondayValidHours.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Add-SafeguardAccessPolicy -Entitlement "Lab Administrator" -Name "SSH Access" -AccessRequestType Ssh

.EXAMPLE
Add-SafeguardAccessPolicy -Entitlement 5 -Name "Password Access" -AccessRequestType Password -ScopeAccounts "root","admin"

.EXAMPLE
Add-SafeguardAccessPolicy -Entitlement 5 -Name "Approved Access" -AccessRequestType Password -ApproverUsers "admin1","admin2"

.EXAMPLE
Add-SafeguardAccessPolicy -Entitlement "Lab Admin" -Name "SSH Linked" -AccessRequestType Ssh -ScopeAssets "server01" -SessionAccessAccountType LinkedAccount

.EXAMPLE
Add-SafeguardAccessPolicy -Entitlement "Lab Admin" -Name "SSH Shared" -AccessRequestType Ssh -ScopeAssets "server01" -SessionAccessAccountType PolicySpecific -SessionAccessAccounts "server01\svc-admin"

.EXAMPLE
Add-SafeguardAccessPolicy -Entitlement "Lab Admin" -Name "App Access" -AccessRequestType RDPApp -RdpApplicationHostAsset "rdphost01" -RdpApplicationHostAccount "rdphost01\svc-login" -RdpApplicationDisplayName "MyApp" -RdpApplicationAlias "myapp"

.EXAMPLE
Add-SafeguardAccessPolicy -AccessPolicyObject $policyObj

.EXAMPLE
$sets = @(
    @{ RequiredApprovers = 2; ApproverGroups = @("Operations Approvers") }
    @{ RequiredApprovers = 1; ApproverUsers = @("local\security-reviewer") }
)
Add-SafeguardAccessPolicy 5 "Multi-stage approval" Password -ApproverSets $sets `
    -ExpirationDate ([DateTimeOffset]"2027-01-31T18:00:00-07:00") `
    -EnableHourlyRestrictions $true -MondayValidHours @(8,9,10) -FridayValidHours @(0,23)

Creates two approval stages. The group-backed quorum can be satisfied by multiple
members of the group; allowed hours use appliance time.

.EXAMPLE
$trustedSessionModules = @(Get-SafeguardSessionCluster | Where-Object Trusted | Select-Object -ExpandProperty Id)
$connectionPolicy = Invoke-SafeguardMethod Core GET "Cluster/SessionModules/ConnectionPolicies" |
    Where-Object {
        $_.SessionModuleConnectionId -in $trustedSessionModules -and $_.Protocol -eq "Rdp" -and
        -not $_.IsPolicyDisabled -and $_.PolicyCapabilities -contains "CredentialInjection" -and
        $_.PolicyCapabilities -contains "SppInitiated"
    } | Select-Object -First 1
if (-not $connectionPolicy) { throw "No enabled SPP-initiated RDP connection policy was found on a trusted SPS cluster." }

Add-SafeguardAccessPolicy -Entitlement "Lab Administrator" -Name "RDP with SPS" -AccessRequestType RDP `
    -ScopeAssets "server01" -SessionAccessAccountType LinkedAccount `
    -SessionModuleConnectionId $connectionPolicy.SessionModuleConnectionId `
    -SessionConnectionPolicyRef $connectionPolicy.Id -RdpShowWallpaper $true

The connection policy Id and session module ID come from the same enabled SPS policy.
#>
function Add-SafeguardAccessPolicy
{
    [CmdletBinding(DefaultParameterSetName="Attributes")]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(ParameterSetName="Attributes",Mandatory=$true,Position=0)]
        [object]$Entitlement,
        [Parameter(ParameterSetName="Attributes",Mandatory=$true,Position=1)]
        [string]$Name,
        [Parameter(ParameterSetName="Attributes",Mandatory=$true,Position=2)]
        [ValidateSet("Password","SSH","SSHKey","RemoteDesktop","RDP","Telnet","SshKey","RemoteDesktopApplication","RDPApplication","RDPApp","ApiKey","APIKey","File",IgnoreCase=$true)]
        [string]$AccessRequestType,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$Description,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [int]$Priority,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ScopeAccounts,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ScopeAssets,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ScopeAccountGroups,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ScopeAssetGroups,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [ValidateSet("None","UserSupplied","LinkedAccount","PolicySpecific",IgnoreCase=$true)]
        [string]$SessionAccessAccountType,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$SessionAccessAccounts,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [switch]$AllowLinkedAccountPasswordAccess,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$AllowSimultaneousAccess,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [ValidateRange(1,99)]
        [int]$MaximumSimultaneousReleases,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$ChangePasswordAfterCheckin,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$ChangeSshKeyAfterCheckin,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$IncludePasswordRelease,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$IncludeSshKeyRelease,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$TerminateExpiredSessions,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$PassphraseProtectSshKey,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$UseAltLoginName,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$LinkedAccountScopeFiltering,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object]$RdpApplicationHostAsset,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object]$RdpApplicationHostAccount,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [switch]$RdpApplicationHostUserSupplied,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$RdpApplicationDisplayName,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$RdpApplicationAlias,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$RdpApplicationProgram,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$RdpApplicationCmdLine,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ApproverUsers,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ApproverGroups,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ApproverSets,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [Nullable[int]]$SessionModuleConnectionId,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$SessionConnectionPolicyRef,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$RdpShowWallpaper,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [Nullable[DateTimeOffset]]$ExpirationDate,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$EnableHourlyRestrictions,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$MondayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$TuesdayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$WednesdayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$ThursdayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$FridayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$SaturdayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$SundayValidHours,
        [Parameter(ParameterSetName="Object",Mandatory=$true,ValueFromPipeline=$true)]
        [object]$AccessPolicyObject
    )

    process
    {
        if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
        if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

        if ($PsCmdlet.ParameterSetName -eq "Object")
        {
            if (-not $AccessPolicyObject)
            {
                throw "AccessPolicyObject must not be null"
            }
        }
        else
        {
            if ($PSBoundParameters.ContainsKey("ApproverSets") -and
                ($PSBoundParameters.ContainsKey("ApproverUsers") -or $PSBoundParameters.ContainsKey("ApproverGroups")))
            {
                throw "ApproverSets cannot be combined with ApproverUsers or ApproverGroups."
            }
            Import-Module -Name "$PSScriptRoot\entitlements.psm1" -Scope Local
            $local:EntitlementId = Resolve-SafeguardEntitlementId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $Entitlement -RequireExactName

            # Normalize access request type aliases
            if ($AccessRequestType -ieq "RDP") { $AccessRequestType = "RemoteDesktop" }
            elseif ($AccessRequestType -ieq "RDPApplication" -or $AccessRequestType -ieq "RDPApp") { $AccessRequestType = "RemoteDesktopApplication" }
            elseif ($AccessRequestType -ieq "SSH") { $AccessRequestType = "Ssh" }
            elseif ($AccessRequestType -ieq "SSHKey") { $AccessRequestType = "SshKey" }
            elseif ($AccessRequestType -ieq "APIKey") { $AccessRequestType = "ApiKey" }

            $AccessPolicyObject = @{
                Name = $Name;
                RoleId = $local:EntitlementId;
                AccessRequestProperties = @{
                    AccessRequestType = $AccessRequestType
                }
            }

            if ($PSBoundParameters.ContainsKey("Description")) { $AccessPolicyObject.Description = $Description }
            if ($PSBoundParameters.ContainsKey("Priority")) { $AccessPolicyObject.Priority = $Priority }

            if ($PSBoundParameters.ContainsKey("ScopeAccounts") -or $PSBoundParameters.ContainsKey("ScopeAssets") -or `
                $PSBoundParameters.ContainsKey("ScopeAccountGroups") -or $PSBoundParameters.ContainsKey("ScopeAssetGroups"))
            {
                $AccessPolicyObject.ScopeItems = @(Resolve-SafeguardAccessPolicyScopeItems -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure `
                    -ScopeAccounts $ScopeAccounts -ScopeAssets $ScopeAssets -ScopeAccountGroups $ScopeAccountGroups -ScopeAssetGroups $ScopeAssetGroups)
            }

            if ($PSBoundParameters.ContainsKey("SessionAccessAccountType"))
            {
                $AccessPolicyObject.AccessRequestProperties.SessionAccessAccountType = $SessionAccessAccountType
            }
            if ($PSBoundParameters.ContainsKey("SessionAccessAccounts"))
            {
                [object[]]$local:SessionAccounts = @()
                foreach ($local:SessionAccount in $SessionAccessAccounts)
                {
                    $local:AccountId = (Resolve-SafeguardPolicyAccountId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $local:SessionAccount)
                    $local:SessionAccounts += @{ Id = $local:AccountId }
                }
                $AccessPolicyObject.AccessRequestProperties.SessionAccessAccountType = "PolicySpecific"
                $AccessPolicyObject.AccessRequestProperties.SessionAccessAccounts = @($local:SessionAccounts)
            }
            if ($AllowLinkedAccountPasswordAccess)
            {
                $AccessPolicyObject.AccessRequestProperties.AllowLinkedAccountPasswordAccess = $true
            }
            if ($PSBoundParameters.ContainsKey("AllowSimultaneousAccess")) { $AccessPolicyObject.AccessRequestProperties.AllowSimultaneousAccess = $AllowSimultaneousAccess }
            if ($PSBoundParameters.ContainsKey("MaximumSimultaneousReleases")) { $AccessPolicyObject.AccessRequestProperties.MaximumSimultaneousReleases = $MaximumSimultaneousReleases }
            if ($PSBoundParameters.ContainsKey("ChangePasswordAfterCheckin")) { $AccessPolicyObject.AccessRequestProperties.ChangePasswordAfterCheckin = $ChangePasswordAfterCheckin }
            if ($PSBoundParameters.ContainsKey("ChangeSshKeyAfterCheckin")) { $AccessPolicyObject.AccessRequestProperties.ChangeSshKeyAfterCheckin = $ChangeSshKeyAfterCheckin }
            if ($PSBoundParameters.ContainsKey("IncludePasswordRelease")) { $AccessPolicyObject.AccessRequestProperties.IncludePasswordRelease = $IncludePasswordRelease }
            if ($PSBoundParameters.ContainsKey("IncludeSshKeyRelease")) { $AccessPolicyObject.AccessRequestProperties.IncludeSshKeyRelease = $IncludeSshKeyRelease }
            if ($PSBoundParameters.ContainsKey("TerminateExpiredSessions")) { $AccessPolicyObject.AccessRequestProperties.TerminateExpiredSessions = $TerminateExpiredSessions }
            if ($PSBoundParameters.ContainsKey("PassphraseProtectSshKey")) { $AccessPolicyObject.AccessRequestProperties.PassphraseProtectSshKey = $PassphraseProtectSshKey }
            if ($PSBoundParameters.ContainsKey("UseAltLoginName")) { $AccessPolicyObject.AccessRequestProperties.UseAltLoginName = $UseAltLoginName }
            if ($PSBoundParameters.ContainsKey("LinkedAccountScopeFiltering")) { $AccessPolicyObject.AccessRequestProperties.LinkedAccountScopeFiltering = $LinkedAccountScopeFiltering }

            # Remote Desktop Application properties
            if ($PSBoundParameters.ContainsKey("RdpApplicationHostAsset") -or $PSBoundParameters.ContainsKey("RdpApplicationHostAccount") -or `
                $PSBoundParameters.ContainsKey("RdpApplicationDisplayName") -or $PSBoundParameters.ContainsKey("RdpApplicationAlias") -or `
                $PSBoundParameters.ContainsKey("RdpApplicationProgram") -or $PSBoundParameters.ContainsKey("RdpApplicationCmdLine") -or `
                $RdpApplicationHostUserSupplied)
            {
                if ($AccessRequestType -ne "RemoteDesktopApplication")
                {
                    throw "RDP application properties can only be set when AccessRequestType is RemoteDesktopApplication (or RDPApplication/RDPApp)"
                }
                $local:RdpAppProps = @{}
                $local:HostReference = @{}
                if ($PSBoundParameters.ContainsKey("RdpApplicationHostAsset")) { $local:HostReference.HostAsset = $RdpApplicationHostAsset }
                if ($PSBoundParameters.ContainsKey("RdpApplicationHostAccount")) { $local:HostReference.HostAccount = $RdpApplicationHostAccount }
                Set-SafeguardRdpApplicationHostReference -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure `
                    -RdpApplicationProperties $local:RdpAppProps @local:HostReference
                if ($RdpApplicationHostUserSupplied) { $local:RdpAppProps.ApplicationHostUserSupplied = $true }
                if ($PSBoundParameters.ContainsKey("RdpApplicationDisplayName")) { $local:RdpAppProps.ApplicationDisplayName = $RdpApplicationDisplayName }
                if ($PSBoundParameters.ContainsKey("RdpApplicationAlias")) { $local:RdpAppProps.ApplicationAlias = $RdpApplicationAlias }
                if ($PSBoundParameters.ContainsKey("RdpApplicationProgram")) { $local:RdpAppProps.ApplicationProgram = $RdpApplicationProgram }
                if ($PSBoundParameters.ContainsKey("RdpApplicationCmdLine")) { $local:RdpAppProps.ApplicationCmdLine = $RdpApplicationCmdLine }
                $AccessPolicyObject.SessionProperties = @{
                    RemoteDesktopApplicationProperties = $local:RdpAppProps
                }
            }

            if ($PSBoundParameters.ContainsKey("ApproverUsers") -or $PSBoundParameters.ContainsKey("ApproverGroups"))
            {
                # Build a single approver set from all specified users and groups
                [object[]]$local:Approvers = @()
                foreach ($local:User in $ApproverUsers)
                {
                    $local:ResolvedUser = (Get-SafeguardUser -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -UserToGet $local:User)
                    $local:Approvers += @{ Id = $local:ResolvedUser.Id; PrincipalKind = "User" }
                }
                foreach ($local:Group in $ApproverGroups)
                {
                    Import-Module -Name "$PSScriptRoot\groups.psm1" -Scope Local
                    $local:ResolvedGroup = (Get-SafeguardUserGroup -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure `
                        -GroupToGet (Resolve-SafeguardGroupId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure User $local:Group -RequireExactName))
                    $local:Approvers += @{ Id = $local:ResolvedGroup.Id; PrincipalKind = "Group" }
                }
                $AccessPolicyObject.ApproverProperties = @{ RequireApproval = $true }
                $AccessPolicyObject.ApproverSets = @(@{
                    RequiredApprovers = 1;
                    Approvers = @($local:Approvers)
                })
            }
            else
            {
                # Default to automatic approval when no approvers are specified
                $AccessPolicyObject.ApproverProperties = @{ RequireApproval = $false }
            }
            if ($PSBoundParameters.ContainsKey("ApproverSets"))
            {
                $AccessPolicyObject.ApproverSets = @(Resolve-SafeguardAccessPolicyApproverSets -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -ApproverSets $ApproverSets)
                $AccessPolicyObject.ApproverProperties.RequireApproval = $true
            }
            Set-SafeguardAccessPolicyAuthoringInput -Policy $AccessPolicyObject -BoundParameters $PSBoundParameters
        }

        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core POST AccessPolicies -Body $AccessPolicyObject
    }
}

<#
.SYNOPSIS
Remove an access policy from Safeguard via the Web API.

.DESCRIPTION
Remove an access policy from Safeguard. The access policy will be permanently deleted.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER PolicyToDelete
An integer containing the ID or a string containing the name of the access policy to delete.

.PARAMETER Entitlement
An integer containing the ID or a string containing the name of the entitlement to qualify
the access policy lookup in case multiple policies share the same name.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Remove-SafeguardAccessPolicy "SSH Access"

.EXAMPLE
Remove-SafeguardAccessPolicy "SSH Access" -Entitlement "Lab Administrator"

.EXAMPLE
Remove-SafeguardAccessPolicy 123
#>
function Remove-SafeguardAccessPolicy
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$PolicyToDelete,
        [Parameter(Mandatory=$false)]
        [object]$Entitlement
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:ResolveParams = @{}
    if ($PSBoundParameters.ContainsKey("Entitlement"))
    {
        Import-Module -Name "$PSScriptRoot\entitlements.psm1" -Scope Local
        $local:ResolveParams["EntitlementId"] = (Resolve-SafeguardEntitlementId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $Entitlement -RequireExactName)
    }

    $local:AccessPolicyId = Resolve-SafeguardAccessPolicyId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure @local:ResolveParams $PolicyToDelete -RequireExactName
    Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core DELETE "AccessPolicies/$($local:AccessPolicyId)"
}

<#
.SYNOPSIS
Edit an existing access policy in Safeguard via the Web API.

.DESCRIPTION
Edit an existing access policy in Safeguard. Access policies define what assets and accounts
can be requested and the type of access (password, session, etc.).

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER PolicyToEdit
An integer containing the ID or a string containing the name of the access policy to edit.

.PARAMETER EntitlementToEdit
An integer containing the ID or a string containing the name of the entitlement to qualify
the access policy lookup in case multiple policies share the same name.

.PARAMETER Name
A string containing the new name for the access policy.

.PARAMETER Description
A string containing the new description for the access policy.

.PARAMETER Priority
An integer for the priority of this policy within its entitlement. Set to 0 for lowest priority.

.PARAMETER AccessRequestType
The type of access being granted (Password, RemoteDesktop, Ssh, Telnet, SshKey, RemoteDesktopApplication, ApiKey, File).

.PARAMETER ScopeAccounts
An array of account IDs or names to set as the policy scope (replaces existing scope accounts).

.PARAMETER ScopeAssets
An array of asset IDs or names to set as the policy scope (replaces existing scope assets).

.PARAMETER ScopeAccountGroups
An array of account group IDs or names to set as the policy scope (replaces existing scope account groups).

.PARAMETER ScopeAssetGroups
An array of asset group IDs or names to set as the policy scope (replaces existing scope asset groups).

.PARAMETER SessionAccessAccountType
How to authenticate to assets for session access (None, UserSupplied, LinkedAccount, PolicySpecific).
Use LinkedAccount to use the requesting user's linked accounts.
Use PolicySpecific with -SessionAccessAccounts to specify shared or directory accounts.

.PARAMETER SessionAccessAccounts
An array of account IDs or asset\account names to use as session access accounts.
Only used when SessionAccessAccountType is PolicySpecific.
Use asset\account syntax (e.g. "server01\svc-account") to specify accounts.

.PARAMETER AllowLinkedAccountPasswordAccess
Switch to allow linked accounts to be requested for password access.

.PARAMETER AllowSimultaneousAccess
Whether to allow more than one access request to be active at the same time.

.PARAMETER MaximumSimultaneousReleases
Maximum number of times access can be granted during the same time period (1-99).

.PARAMETER ChangePasswordAfterCheckin
Whether to change the account password after an access request is checked in.

.PARAMETER ChangeSshKeyAfterCheckin
Whether to change the SSH key pair after an access request is checked in.

.PARAMETER IncludePasswordRelease
Whether to include the password with session or file access requests.

.PARAMETER IncludeSshKeyRelease
Whether to include the SSH key with session or file access requests.

.PARAMETER TerminateExpiredSessions
Whether to terminate active sessions when the access request expires.

.PARAMETER PassphraseProtectSshKey
Whether the SSH private key will be encrypted upon check out.

.PARAMETER UseAltLoginName
Whether to use the AltLoginName AD attribute for a session connection launch string.

.PARAMETER LinkedAccountScopeFiltering
Whether to filter linked accounts using scope filtering.

.PARAMETER RdpApplicationHostAsset
An asset ID or name of the host asset for Remote Desktop Application sessions.

.PARAMETER RdpApplicationHostAccount
An account ID or asset\account name for the login account on the RDP application host.
Sets both ApplicationHostAccountId and the ApplicationHostLoginAccount reference.

.PARAMETER RdpApplicationHostUserSupplied
Switch to indicate that the credentials for the application host are user-supplied.

.PARAMETER RdpApplicationDisplayName
The display name of the remote application.

.PARAMETER RdpApplicationAlias
The alias of the remote application (Windows Server).

.PARAMETER RdpApplicationProgram
The path to the remote application program (e.g. path to OI-SG-RemoteApp-Launcher.exe).

.PARAMETER RdpApplicationCmdLine
The command line arguments for the remote application.

.PARAMETER ApproverUsers
An array of user IDs or names to set as approvers. When specified, approval will be required.
A single approver set is created with all specified users and groups (replaces existing approver sets).
Use provider\user syntax (e.g. "local\admin") to uniquely identify users from a specific identity provider.

.PARAMETER ApproverGroups
An array of user group IDs or names to set as approvers. When specified, approval will be required.
A single approver set is created with all specified users and groups (replaces existing approver sets).

.PARAMETER NoApproval
Switch to disable approval requirement (automatic approval). Removes existing approver sets.

.PARAMETER AccessPolicyObject
An object containing the existing access policy with desired properties set.

.PARAMETER ApproverSets
Replaces all approval sets and enables approval, preserving other ApproverProperties
including escalation. Descriptors contain RequiredApprovers (integer >= 1) and
ApproverUsers and/or ApproverGroups accepted by the user/group getters. Groups are not
expanded and may satisfy a quorum greater than the directly listed principal count.
Cannot be combined with legacy approvers or active NoApproval. Omission preserves sets.

.PARAMETER SessionModuleConnectionId
Updates only this v4 SessionProperties leaf. Null clears it; omission preserves it.
The other connection value need not be supplied if it is already stored. To find a
connection, list policies with `Invoke-SafeguardMethod Core GET
"Cluster/SessionModules/ConnectionPolicies"` and choose an enabled policy on a trusted
SPS cluster with the required protocol and capabilities.

.PARAMETER SessionConnectionPolicyRef
Updates only this v4 connection reference. Empty string clears it to null; omission
preserves it. Use the Id from an enabled policy on a trusted SPS cluster. Invalid
references may be saved with InvalidConnectionPolicy=true.

.PARAMETER RdpShowWallpaper
Updates only the v4 wallpaper leaf; false disables it. Other session and RDP application
settings are retained. Unlike Set-SafeguardAccessPolicySessionProperty, these inputs do
not replace SessionProperties. SPP forwards the value as SessionRdpShowWallpaper on RDP
access requests for session handling. The appliance may normalize it for application
sessions. Older recording, clipboard, command-detection, SFTP/SCP, and X11 fields are
not v4 controls.

.PARAMETER ExpirationDate
Absolute offset-aware expiration serialized as ISO 8601. Null clears it; omission
preserves it. Attribute edits omit computed IsExpired from the update payload.
This parameter does not change checkout/escalation durations.

.PARAMETER EnableHourlyRestrictions
Updates only the enable flag. Disabling retains schedules; supplying hours does not
enable restrictions. Enabled restrictions without allowed hours are not unrestricted.

.PARAMETER MondayValidHours
Replaces only Monday's integer hours 0-23, with duplicates treated as set membership.
Empty arrays clear the day; null lists and fractional hours are rejected. Omitted days
are preserved. Uses appliance time interpretation without timezone conversion.

.PARAMETER TuesdayValidHours
Tuesday allowed hours; same rules as MondayValidHours.

.PARAMETER WednesdayValidHours
Wednesday allowed hours; same rules as MondayValidHours.

.PARAMETER ThursdayValidHours
Thursday allowed hours; same rules as MondayValidHours.

.PARAMETER FridayValidHours
Friday allowed hours; same rules as MondayValidHours.

.PARAMETER SaturdayValidHours
Saturday allowed hours; same rules as MondayValidHours.

.PARAMETER SundayValidHours
Sunday allowed hours; same rules as MondayValidHours.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API.

.EXAMPLE
Edit-SafeguardAccessPolicy -PolicyToEdit "SSH Access" -Description "Updated description"

.EXAMPLE
Edit-SafeguardAccessPolicy -PolicyToEdit "SSH Access" -EntitlementToEdit "Lab Administrator" -Description "Updated"

.EXAMPLE
Edit-SafeguardAccessPolicy -PolicyToEdit 123 -ScopeAccounts "root","admin"

.EXAMPLE
Edit-SafeguardAccessPolicy -PolicyToEdit "SSH Access" -ApproverUsers "admin1","admin2"

.EXAMPLE
Edit-SafeguardAccessPolicy -PolicyToEdit "SSH Access" -NoApproval

.EXAMPLE
$obj = Get-SafeguardAccessPolicy "SSH Access"; $obj.Description = "New desc"; Edit-SafeguardAccessPolicy -AccessPolicyObject $obj

.EXAMPLE
Edit-SafeguardAccessPolicy 123 -RdpShowWallpaper $false -SessionConnectionPolicyRef "" `
    -SessionModuleConnectionId $null -ExpirationDate $null -MondayValidHours @() `
    -EnableHourlyRestrictions $false

Clear the specified leaves while retaining other session settings and six day schedules.

.EXAMPLE
Edit-SafeguardAccessPolicy 123 -ApproverSets @(
    @{ RequiredApprovers = 2; ApproverGroups = @("Operations Approvers") }
    @{ RequiredApprovers = 1; ApproverUsers = @("local\security-reviewer") }
)

Replace all approval sets without replacing escalation settings.

.EXAMPLE
Edit-SafeguardAccessPolicy 123 -EnableHourlyRestrictions $true `
    -MondayValidHours @(9..16) -TuesdayValidHours @(9..16) `
    -WednesdayValidHours @(9..16) -ThursdayValidHours @(9..16) -FridayValidHours @(9..16)

Allow requests during hour slots 9-16 on weekdays, using appliance time. Omitted days
retain their existing schedules.
#>
function Edit-SafeguardAccessPolicy
{
    [CmdletBinding(DefaultParameterSetName="Attributes")]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(ParameterSetName="Attributes",Mandatory=$true,Position=0)]
        [object]$PolicyToEdit,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object]$EntitlementToEdit,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$Name,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$Description,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [int]$Priority,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [ValidateSet("Password","SSH","SSHKey","RemoteDesktop","RDP","Telnet","SshKey","RemoteDesktopApplication","RDPApplication","RDPApp","ApiKey","APIKey","File",IgnoreCase=$true)]
        [string]$AccessRequestType,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ScopeAccounts,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ScopeAssets,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ScopeAccountGroups,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ScopeAssetGroups,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [ValidateSet("None","UserSupplied","LinkedAccount","PolicySpecific",IgnoreCase=$true)]
        [string]$SessionAccessAccountType,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$SessionAccessAccounts,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [switch]$AllowLinkedAccountPasswordAccess,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$AllowSimultaneousAccess,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [ValidateRange(1,99)]
        [int]$MaximumSimultaneousReleases,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$ChangePasswordAfterCheckin,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$ChangeSshKeyAfterCheckin,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$IncludePasswordRelease,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$IncludeSshKeyRelease,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$TerminateExpiredSessions,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$PassphraseProtectSshKey,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$UseAltLoginName,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$LinkedAccountScopeFiltering,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object]$RdpApplicationHostAsset,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object]$RdpApplicationHostAccount,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [switch]$RdpApplicationHostUserSupplied,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$RdpApplicationDisplayName,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$RdpApplicationAlias,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$RdpApplicationProgram,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$RdpApplicationCmdLine,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ApproverUsers,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ApproverGroups,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [object[]]$ApproverSets,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [Nullable[int]]$SessionModuleConnectionId,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [string]$SessionConnectionPolicyRef,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$RdpShowWallpaper,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [Nullable[DateTimeOffset]]$ExpirationDate,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [bool]$EnableHourlyRestrictions,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$MondayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$TuesdayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$WednesdayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$ThursdayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$FridayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$SaturdayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [SafeguardPolicyHoursAttribute()]
        [int[]]$SundayValidHours,
        [Parameter(ParameterSetName="Attributes",Mandatory=$false)]
        [switch]$NoApproval,
        [Parameter(ParameterSetName="Object",Mandatory=$true,ValueFromPipeline=$true)]
        [object]$AccessPolicyObject
    )

    process
    {
        if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
        if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

        if ($PsCmdlet.ParameterSetName -eq "Object" -and -not $AccessPolicyObject)
        {
            throw "AccessPolicyObject must not be null"
        }

        if ($PsCmdlet.ParameterSetName -eq "Attributes")
        {
            if ($PSBoundParameters.ContainsKey("ApproverSets") -and
                ($PSBoundParameters.ContainsKey("ApproverUsers") -or $PSBoundParameters.ContainsKey("ApproverGroups") -or $NoApproval))
            {
                throw "ApproverSets cannot be combined with ApproverUsers, ApproverGroups, or active NoApproval."
            }
            $local:ResolveParams = @{}
            if ($PSBoundParameters.ContainsKey("EntitlementToEdit"))
            {
                Import-Module -Name "$PSScriptRoot\entitlements.psm1" -Scope Local
                $local:ResolveParams["EntitlementId"] = (Resolve-SafeguardEntitlementId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $EntitlementToEdit -RequireExactName)
            }

            $local:AccessPolicyId = Resolve-SafeguardAccessPolicyId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure @local:ResolveParams $PolicyToEdit -RequireExactName
            $AccessPolicyObject = (Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "AccessPolicies/$($local:AccessPolicyId)")

            # Keep computed expiry and backing masks out of the attribute update payload.
            $AccessPolicyObject.PSObject.Properties.Remove("IsExpired")
            if ($null -ne $AccessPolicyObject.HourlyRestrictionProperties)
            {
                foreach ($local:Mask in "MonHourly", "TueHourly", "WedHourly", "ThuHourly", "FriHourly", "SatHourly", "SunHourly")
                {
                    $AccessPolicyObject.HourlyRestrictionProperties.PSObject.Properties.Remove($local:Mask)
                }
            }

            if ($PSBoundParameters.ContainsKey("Name")) { $AccessPolicyObject.Name = $Name }
            if ($PSBoundParameters.ContainsKey("Description")) { $AccessPolicyObject.Description = $Description }
            if ($PSBoundParameters.ContainsKey("Priority")) { $AccessPolicyObject.Priority = $Priority }
            if ($PSBoundParameters.ContainsKey("AccessRequestType"))
            {
                # Normalize access request type aliases
                if ($AccessRequestType -ieq "RDP") { $AccessRequestType = "RemoteDesktop" }
                elseif ($AccessRequestType -ieq "RDPApplication" -or $AccessRequestType -ieq "RDPApp") { $AccessRequestType = "RemoteDesktopApplication" }
                elseif ($AccessRequestType -ieq "SSH") { $AccessRequestType = "Ssh" }
                elseif ($AccessRequestType -ieq "SSHKey") { $AccessRequestType = "SshKey" }
                elseif ($AccessRequestType -ieq "APIKey") { $AccessRequestType = "ApiKey" }

                if (-not $AccessPolicyObject.AccessRequestProperties) { $AccessPolicyObject.AccessRequestProperties = @{} }
                $AccessPolicyObject.AccessRequestProperties.AccessRequestType = $AccessRequestType
            }

            if ($PSBoundParameters.ContainsKey("ScopeAccounts") -or $PSBoundParameters.ContainsKey("ScopeAssets") -or `
                $PSBoundParameters.ContainsKey("ScopeAccountGroups") -or $PSBoundParameters.ContainsKey("ScopeAssetGroups"))
            {
                $AccessPolicyObject.ScopeItems = @(Resolve-SafeguardAccessPolicyScopeItems -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure `
                    -ScopeAccounts $ScopeAccounts -ScopeAssets $ScopeAssets -ScopeAccountGroups $ScopeAccountGroups -ScopeAssetGroups $ScopeAssetGroups)
            }

            if ($PSBoundParameters.ContainsKey("SessionAccessAccountType") -or $PSBoundParameters.ContainsKey("SessionAccessAccounts") -or $AllowLinkedAccountPasswordAccess)
            {
                if (-not $AccessPolicyObject.AccessRequestProperties) { $AccessPolicyObject.AccessRequestProperties = @{} }
            }
            if ($PSBoundParameters.ContainsKey("SessionAccessAccountType"))
            {
                $AccessPolicyObject.AccessRequestProperties.SessionAccessAccountType = $SessionAccessAccountType
            }
            if ($PSBoundParameters.ContainsKey("SessionAccessAccounts"))
            {
                [object[]]$local:SessionAccounts = @()
                foreach ($local:SessionAccount in $SessionAccessAccounts)
                {
                    $local:AccountId = (Resolve-SafeguardPolicyAccountId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $local:SessionAccount)
                    $local:SessionAccounts += @{ Id = $local:AccountId }
                }
                $AccessPolicyObject.AccessRequestProperties.SessionAccessAccountType = "PolicySpecific"
                $AccessPolicyObject.AccessRequestProperties.SessionAccessAccounts = @($local:SessionAccounts)
            }
            if ($AllowLinkedAccountPasswordAccess)
            {
                $AccessPolicyObject.AccessRequestProperties.AllowLinkedAccountPasswordAccess = $true
            }
            if ($PSBoundParameters.ContainsKey("AllowSimultaneousAccess")) { $AccessPolicyObject.AccessRequestProperties.AllowSimultaneousAccess = $AllowSimultaneousAccess }
            if ($PSBoundParameters.ContainsKey("MaximumSimultaneousReleases")) { $AccessPolicyObject.AccessRequestProperties.MaximumSimultaneousReleases = $MaximumSimultaneousReleases }
            if ($PSBoundParameters.ContainsKey("ChangePasswordAfterCheckin")) { $AccessPolicyObject.AccessRequestProperties.ChangePasswordAfterCheckin = $ChangePasswordAfterCheckin }
            if ($PSBoundParameters.ContainsKey("ChangeSshKeyAfterCheckin")) { $AccessPolicyObject.AccessRequestProperties.ChangeSshKeyAfterCheckin = $ChangeSshKeyAfterCheckin }
            if ($PSBoundParameters.ContainsKey("IncludePasswordRelease")) { $AccessPolicyObject.AccessRequestProperties.IncludePasswordRelease = $IncludePasswordRelease }
            if ($PSBoundParameters.ContainsKey("IncludeSshKeyRelease")) { $AccessPolicyObject.AccessRequestProperties.IncludeSshKeyRelease = $IncludeSshKeyRelease }
            if ($PSBoundParameters.ContainsKey("TerminateExpiredSessions")) { $AccessPolicyObject.AccessRequestProperties.TerminateExpiredSessions = $TerminateExpiredSessions }
            if ($PSBoundParameters.ContainsKey("PassphraseProtectSshKey")) { $AccessPolicyObject.AccessRequestProperties.PassphraseProtectSshKey = $PassphraseProtectSshKey }
            if ($PSBoundParameters.ContainsKey("UseAltLoginName")) { $AccessPolicyObject.AccessRequestProperties.UseAltLoginName = $UseAltLoginName }
            if ($PSBoundParameters.ContainsKey("LinkedAccountScopeFiltering")) { $AccessPolicyObject.AccessRequestProperties.LinkedAccountScopeFiltering = $LinkedAccountScopeFiltering }

            # Remote Desktop Application properties
            if ($PSBoundParameters.ContainsKey("RdpApplicationHostAsset") -or $PSBoundParameters.ContainsKey("RdpApplicationHostAccount") -or `
                $PSBoundParameters.ContainsKey("RdpApplicationDisplayName") -or $PSBoundParameters.ContainsKey("RdpApplicationAlias") -or `
                $PSBoundParameters.ContainsKey("RdpApplicationProgram") -or $PSBoundParameters.ContainsKey("RdpApplicationCmdLine") -or `
                $RdpApplicationHostUserSupplied)
            {
                $local:EffectiveType = $AccessPolicyObject.AccessRequestProperties.AccessRequestType
                if ($local:EffectiveType -ne "RemoteDesktopApplication")
                {
                    throw "RDP application properties can only be set when AccessRequestType is RemoteDesktopApplication (current type: $($local:EffectiveType))"
                }
                if (-not $AccessPolicyObject.SessionProperties) { $AccessPolicyObject.SessionProperties = @{} }
                if (-not $AccessPolicyObject.SessionProperties.RemoteDesktopApplicationProperties) { $AccessPolicyObject.SessionProperties.RemoteDesktopApplicationProperties = @{} }
                $local:RdpAppProps = $AccessPolicyObject.SessionProperties.RemoteDesktopApplicationProperties
                $local:HostReference = @{}
                if ($PSBoundParameters.ContainsKey("RdpApplicationHostAsset")) { $local:HostReference.HostAsset = $RdpApplicationHostAsset }
                if ($PSBoundParameters.ContainsKey("RdpApplicationHostAccount")) { $local:HostReference.HostAccount = $RdpApplicationHostAccount }
                Set-SafeguardRdpApplicationHostReference -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure `
                    -RdpApplicationProperties $local:RdpAppProps @local:HostReference
                if ($RdpApplicationHostUserSupplied) { $local:RdpAppProps.ApplicationHostUserSupplied = $true }
                if ($PSBoundParameters.ContainsKey("RdpApplicationDisplayName")) { $local:RdpAppProps.ApplicationDisplayName = $RdpApplicationDisplayName }
                if ($PSBoundParameters.ContainsKey("RdpApplicationAlias")) { $local:RdpAppProps.ApplicationAlias = $RdpApplicationAlias }
                if ($PSBoundParameters.ContainsKey("RdpApplicationProgram")) { $local:RdpAppProps.ApplicationProgram = $RdpApplicationProgram }
                if ($PSBoundParameters.ContainsKey("RdpApplicationCmdLine")) { $local:RdpAppProps.ApplicationCmdLine = $RdpApplicationCmdLine }
            }

            if ($PSBoundParameters.ContainsKey("ApproverUsers") -or $PSBoundParameters.ContainsKey("ApproverGroups"))
            {
                [object[]]$local:Approvers = @()
                foreach ($local:User in $ApproverUsers)
                {
                    $local:ResolvedUser = (Get-SafeguardUser -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -UserToGet $local:User)
                    $local:Approvers += @{ Id = $local:ResolvedUser.Id; PrincipalKind = "User" }
                }
                foreach ($local:Group in $ApproverGroups)
                {
                    Import-Module -Name "$PSScriptRoot\groups.psm1" -Scope Local
                    $local:ResolvedGroup = (Get-SafeguardUserGroup -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure `
                        -GroupToGet (Resolve-SafeguardGroupId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure User $local:Group -RequireExactName))
                    $local:Approvers += @{ Id = $local:ResolvedGroup.Id; PrincipalKind = "Group" }
                }
                $AccessPolicyObject.ApproverProperties = @{ RequireApproval = $true }
                $AccessPolicyObject.ApproverSets = @(@{
                    RequiredApprovers = 1;
                    Approvers = @($local:Approvers)
                })
            }
            elseif ($NoApproval)
            {
                $AccessPolicyObject.ApproverProperties = @{ RequireApproval = $false }
                $AccessPolicyObject.ApproverSets = @()
            }
            if ($PSBoundParameters.ContainsKey("ApproverSets"))
            {
                $AccessPolicyObject.ApproverSets = @(Resolve-SafeguardAccessPolicyApproverSets -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -ApproverSets $ApproverSets)
                if (-not $AccessPolicyObject.ApproverProperties) { $AccessPolicyObject.ApproverProperties = @{} }
                $AccessPolicyObject.ApproverProperties.RequireApproval = $true
            }
            Set-SafeguardAccessPolicyAuthoringInput -Policy $AccessPolicyObject -BoundParameters $PSBoundParameters
        }

        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core PUT "AccessPolicies/$($AccessPolicyObject.Id)" -Body $AccessPolicyObject
    }
}

<#
.SYNOPSIS
Replace the access request properties of a Safeguard access policy.

.DESCRIPTION
Replaces the complete AccessRequestProperties subobject, without merging omitted fields
from the current policy. Read the current properties first if you want to retain any of
their values. The cmdlet reads and updates the full policy to preserve settings outside
this subobject, including scope, approvers, and session properties.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER PolicyToEdit
The ID, name, or object with an Id of the policy to update. Use the ID if the name
is ambiguous.

.PARAMETER AccessRequestProperties
A mandatory API-shaped object or dictionary, such as the output of
Get-SafeguardAccessPolicyAccessRequestProperty. Include AccessRequestType and all values
you want to retain. Current fields include SessionAccessAccountType, SessionAccessAccounts,
AllowLinkedAccountPasswordAccess, AllowSimultaneousAccess, MaximumSimultaneousReleases,
ChangePasswordAfterCheckin, ChangeSshKeyAfterCheckin, IncludePasswordRelease,
IncludeSshKeyRelease, TerminateExpiredSessions, PassphraseProtectSshKey, UseAltLoginName,
LinkedAccountScopeFiltering, and EnableGroupElevationSelection. Supported fields and
combinations depend on the appliance version and request type.

.PARAMETER SessionAccessAccounts
Optional directory account IDs, names, or objects with an Id for a policy-specific
session account list on an asset-scoped policy. Use asset\account to qualify an account
with its directory asset when the account name is not globally unique. When supplied,
this parameter sets SessionAccessAccountType to PolicySpecific and overrides the object's
SessionAccessAccounts. To remove policy-specific accounts, set an applicable
non-PolicySpecific type and an empty list in AccessRequestProperties and omit this
parameter. If omitted, the account type and list are used as provided in
AccessRequestProperties.

.INPUTS
None.

.OUTPUTS
The updated access policy returned by the Safeguard Web API.

.EXAMPLE
$properties = Get-SafeguardAccessPolicyAccessRequestProperty "SSH Access"
$properties.TerminateExpiredSessions = $true
Set-SafeguardAccessPolicyAccessRequestProperty "SSH Access" -AccessRequestProperties $properties

Replace the access request properties with the modified object returned by the getter.

.EXAMPLE
$properties = Get-SafeguardAccessPolicyAccessRequestProperty 123
Set-SafeguardAccessPolicyAccessRequestProperty 123 -AccessRequestProperties $properties `
    -SessionAccessAccounts 456, "example.domain\svc-backup"

Set policy-specific session accounts on an asset-scoped session policy.

.EXAMPLE
$properties = Get-SafeguardAccessPolicyAccessRequestProperty 123
$properties.SessionAccessAccountType = "UserSupplied"
$properties.SessionAccessAccounts = @()
Set-SafeguardAccessPolicyAccessRequestProperty 123 -AccessRequestProperties $properties

Switch an asset-scoped session policy to user-supplied credentials and remove its existing
policy-specific accounts. Do not pass -SessionAccessAccounts when changing the account type.

.LINK
Get-SafeguardAccessPolicyAccessRequestProperty
#>
function Set-SafeguardAccessPolicyAccessRequestProperty
{
    [CmdletBinding(PositionalBinding=$false)]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [ValidateNotNullOrEmpty()]
        [object]$PolicyToEdit,
        [Parameter(Mandatory=$true)]
        [ValidateNotNull()]
        [object]$AccessRequestProperties,
        [Parameter(Mandatory=$false)]
        [ValidateNotNull()]
        [object[]]$SessionAccessAccounts
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    # Copy the entire shape so convenience overrides do not mutate the caller's object.
    $local:Properties = [ordered]@{}
    if ($AccessRequestProperties -is [System.Collections.IDictionary])
    {
        foreach ($local:Entry in $AccessRequestProperties.GetEnumerator())
        {
            if ($local:Entry.Key -isnot [string] -or [string]::IsNullOrWhiteSpace($local:Entry.Key))
            {
                throw "AccessRequestProperties must contain only non-empty property names."
            }
            $local:Properties[$local:Entry.Key] = $local:Entry.Value
        }
    }
    elseif ($AccessRequestProperties -is [PSCustomObject])
    {
        foreach ($local:Property in $AccessRequestProperties.PSObject.Properties)
        {
            $local:Properties[$local:Property.Name] = $local:Property.Value
        }
    }
    else
    {
        throw "AccessRequestProperties must be an API-shaped object or dictionary."
    }
    if ($local:Properties.AccessRequestType -isnot [string] -or [string]::IsNullOrWhiteSpace($local:Properties.AccessRequestType))
    {
        throw "AccessRequestProperties must include a non-empty AccessRequestType string."
    }

    $local:Connection = @{ AccessToken = $AccessToken; Appliance = $Appliance; Insecure = $Insecure }
    $local:AccessPolicyId = Resolve-SafeguardAccessPolicyId @local:Connection $PolicyToEdit -RequireExactName
    if ($PSBoundParameters.ContainsKey("SessionAccessAccounts"))
    {
        $local:Properties.SessionAccessAccountType = "PolicySpecific"
        $local:Properties.SessionAccessAccounts = @(foreach ($local:Account in $SessionAccessAccounts)
        {
            if (-not $local:Account -or ($local:Account -is [string] -and [string]::IsNullOrWhiteSpace($local:Account)))
            {
                throw "SessionAccessAccounts must contain only non-empty account references."
            }
            $local:PolicyAccount = Get-SafeguardPolicyAccount @local:Connection -AccountToGet $local:Account
            # The API validates the parent asset ID as well as the account ID.
            @{ Id = $local:PolicyAccount.Id; Asset = @{ Id = $local:PolicyAccount.Asset.Id } }
        })
    }

    $local:Policy = Get-SafeguardAccessPolicy @local:Connection -PolicyToGet $local:AccessPolicyId
    $local:Policy | Add-Member -NotePropertyName AccessRequestProperties -NotePropertyValue $local:Properties -Force
    Edit-SafeguardAccessPolicy @local:Connection -AccessPolicyObject $local:Policy
}

<#
.SYNOPSIS
Replace the session properties of a Safeguard access policy.

.DESCRIPTION
Replaces the complete SessionProperties subobject, without merging omitted fields from
the current policy. Omitted settings are reset according to appliance defaults. Read the
current properties first to retain their values. All supplied API-supported properties
are passed through. The full policy is read and updated to preserve unrelated settings,
including access request properties, scope, approvals, and reviewers.

Explicitly supplied RDP application convenience inputs override the corresponding fields
in the supplied RemoteDesktopApplicationProperties object, preserving its other fields.
The supplied object is not modified. Application settings require a
RemoteDesktopApplication access request type. Session connection settings are validated
by the appliance; API errors are returned without substituting defaults.
The appliance may normalize settings that do not apply to the access request type.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER PolicyToEdit
The ID, name, or object with an Id of the policy to update. Use the ID if the name
is ambiguous.

.PARAMETER SessionProperties
A mandatory API-shaped object or dictionary, such as the output of
Get-SafeguardAccessPolicySessionProperty. Current v4 fields are SessionModuleConnectionId,
SessionConnectionPolicyRef, RdpShowWallpaper, and RemoteDesktopApplicationProperties.
Include all values you want to retain; an empty dictionary requests appliance defaults.
Supported fields and combinations depend on the appliance version and access request type.
For application objects with a stored login account, retain the getter's
ApplicationHostLoginAccount reference, including Asset.Id, or supply
-RdpApplicationHostAccount to populate it. ApplicationAlias and ApplicationProgram are
mutually exclusive; ApplicationCmdLine is supported with ApplicationProgram.

.PARAMETER RdpApplicationHostAsset
An asset ID, name, network address, or object with an Id for the application host.
Overrides ApplicationHostAssetId and its ApplicationHostAsset reference in the nested object.

.PARAMETER RdpApplicationHostAccount
An account ID, unique name, or object with an Id for the application host login.
Use asset\account to qualify an ambiguous account name. Overrides ApplicationHostAccountId
and its ApplicationHostLoginAccount reference in the nested object.

.PARAMETER RdpApplicationHostUserSupplied
Whether the application host credentials are user-supplied. Explicitly passing
-RdpApplicationHostUserSupplied:$false overrides a true value in the nested object.

.PARAMETER RdpApplicationDisplayName
Overrides ApplicationDisplayName in the supplied nested object.

.PARAMETER RdpApplicationAlias
Overrides ApplicationAlias in the supplied nested object.

.PARAMETER RdpApplicationProgram
Overrides ApplicationProgram in the supplied nested object.

.PARAMETER RdpApplicationCmdLine
Overrides ApplicationCmdLine in the supplied nested object. An explicit empty string
clears the command line according to appliance behavior.

.INPUTS
None.

.OUTPUTS
The updated access policy returned by the Safeguard Web API.

.EXAMPLE
$properties = Get-SafeguardAccessPolicySessionProperty "RDP Access"
$properties.RdpShowWallpaper = $false
Set-SafeguardAccessPolicySessionProperty "RDP Access" -SessionProperties $properties

Replace session properties using a modified getter object, retaining its other settings.

.EXAMPLE
Set-SafeguardAccessPolicySessionProperty 123 -SessionProperties @{ RdpShowWallpaper = $false }

Replace the entire session subobject. Existing session connection and application
settings are not merged into this object; other policy configuration is preserved.

.EXAMPLE
$properties = @{
    RdpShowWallpaper = $false
    RemoteDesktopApplicationProperties = @{
        ApplicationDisplayName = "Original name"
        ApplicationAlias = "notepad"
        ApplicationHostUserSupplied = $true
    }
}
Set-SafeguardAccessPolicySessionProperty "App Access" -SessionProperties $properties `
    -RdpApplicationHostAsset "rdphost01" -RdpApplicationHostAccount "rdphost01\svc-login" `
    -RdpApplicationDisplayName "Notepad" -RdpApplicationHostUserSupplied:$false

Resolve host references and override the display name and credential mode, preserving
the supplied application alias. The input object is unchanged.

.LINK
Get-SafeguardAccessPolicySessionProperty
#>
function Set-SafeguardAccessPolicySessionProperty
{
    [CmdletBinding(PositionalBinding=$false)]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [ValidateNotNullOrEmpty()]
        [object]$PolicyToEdit,
        [Parameter(Mandatory=$true)]
        [ValidateNotNull()]
        [object]$SessionProperties,
        [Parameter(Mandatory=$false)]
        [ValidateNotNullOrEmpty()]
        [object]$RdpApplicationHostAsset,
        [Parameter(Mandatory=$false)]
        [ValidateNotNullOrEmpty()]
        [object]$RdpApplicationHostAccount,
        [Parameter(Mandatory=$false)]
        [switch]$RdpApplicationHostUserSupplied,
        [Parameter(Mandatory=$false)]
        [string]$RdpApplicationDisplayName,
        [Parameter(Mandatory=$false)]
        [string]$RdpApplicationAlias,
        [Parameter(Mandatory=$false)]
        [string]$RdpApplicationProgram,
        [Parameter(Mandatory=$false)]
        [string]$RdpApplicationCmdLine
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    # Copy both writable containers so overlays do not mutate the caller's object.
    $local:Properties = [ordered]@{}
    foreach ($local:Shape in @(
        @{ Name = "SessionProperties"; Value = $SessionProperties }
        @{ Name = "RemoteDesktopApplicationProperties"; Value = $SessionProperties.RemoteDesktopApplicationProperties }
    ))
    {
        if ($local:Shape.Name -ne "SessionProperties" -and $null -eq $local:Shape.Value) { continue }
        $local:Copy = [ordered]@{}
        if ($local:Shape.Value -is [System.Collections.IDictionary])
        {
            foreach ($local:Entry in $local:Shape.Value.GetEnumerator())
            {
                if ($local:Entry.Key -isnot [string] -or [string]::IsNullOrWhiteSpace($local:Entry.Key))
                {
                    throw "$($local:Shape.Name) must contain only non-empty property names."
                }
                $local:Copy[$local:Entry.Key] = $local:Entry.Value
            }
        }
        elseif ($local:Shape.Value -is [PSCustomObject])
        {
            foreach ($local:Property in $local:Shape.Value.PSObject.Properties)
            {
                if ([string]::IsNullOrWhiteSpace($local:Property.Name))
                {
                    throw "$($local:Shape.Name) must contain only non-empty property names."
                }
                $local:Copy[$local:Property.Name] = $local:Property.Value
            }
        }
        else
        {
            throw "$($local:Shape.Name) must be an API-shaped object or dictionary."
        }
        if ($local:Shape.Name -eq "SessionProperties") { $local:Properties = $local:Copy }
        else { $local:Properties.RemoteDesktopApplicationProperties = $local:Copy }
    }

    $local:HasRdpInput = @($PSBoundParameters.Keys | Where-Object { $_ -like "RdpApplication*" }).Count -gt 0
    $local:Connection = @{ AccessToken = $AccessToken; Appliance = $Appliance; Insecure = $Insecure }
    $local:AccessPolicyId = Resolve-SafeguardAccessPolicyId @local:Connection $PolicyToEdit -RequireExactName
    $local:Policy = Get-SafeguardAccessPolicy @local:Connection -PolicyToGet $local:AccessPolicyId
    # Non-application getters also return an application object with null/false defaults.
    $local:HasRdpSettings = @($local:Properties.RemoteDesktopApplicationProperties.Values | Where-Object { $_ }).Count -gt 0
    if ($local:HasRdpInput -or $local:HasRdpSettings)
    {
        if ($local:Policy.AccessRequestProperties.AccessRequestType -ne "RemoteDesktopApplication")
        {
            throw "RDP application properties can only be set when AccessRequestType is RemoteDesktopApplication (current type: $($local:Policy.AccessRequestProperties.AccessRequestType))"
        }
        if ($null -eq $local:Properties.RemoteDesktopApplicationProperties)
        {
            $local:Properties.RemoteDesktopApplicationProperties = [ordered]@{}
        }
        $local:RdpAppProps = $local:Properties.RemoteDesktopApplicationProperties
        $local:HostReference = @{}
        if ($PSBoundParameters.ContainsKey("RdpApplicationHostAsset")) { $local:HostReference.HostAsset = $RdpApplicationHostAsset }
        if ($PSBoundParameters.ContainsKey("RdpApplicationHostAccount")) { $local:HostReference.HostAccount = $RdpApplicationHostAccount }
        Set-SafeguardRdpApplicationHostReference @local:Connection -RdpApplicationProperties $local:RdpAppProps @local:HostReference
        if ($PSBoundParameters.ContainsKey("RdpApplicationHostUserSupplied"))
        {
            $local:RdpAppProps.ApplicationHostUserSupplied = [bool]$RdpApplicationHostUserSupplied
        }
        foreach ($local:Suffix in "DisplayName", "Alias", "Program", "CmdLine")
        {
            $local:ParameterName = "RdpApplication$local:Suffix"
            if ($PSBoundParameters.ContainsKey($local:ParameterName))
            {
                $local:RdpAppProps["Application$local:Suffix"] = $PSBoundParameters[$local:ParameterName]
            }
        }
    }

    $local:Policy | Add-Member -NotePropertyName SessionProperties -NotePropertyValue $local:Properties -Force
    Edit-SafeguardAccessPolicy @local:Connection -AccessPolicyObject $local:Policy
}

<#
.SYNOPSIS
Replace or clear the scope items of an access policy in Safeguard via the Web API.

.DESCRIPTION
Replaces the complete scope with the specified accounts, assets, account groups, and asset
groups. Scope categories can be mixed in one call. Omitted categories are removed, not
preserved. Other access policy settings are left unchanged. To remove all scope items,
use -Clear.

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER PolicyToEdit
The ID, name, or object with an Id of the access policy whose scope to replace.

.PARAMETER EntitlementToEdit
The ID, name, or object with an Id of the entitlement. Use this to qualify a policy name
when more than one entitlement has a policy with that name.

.PARAMETER ScopeAccounts
Account IDs, names, or objects with an Id. Use asset\account to qualify an account name
when the same name appears on more than one asset.

.PARAMETER ScopeAssets
Asset IDs, names, or objects with an Id.

.PARAMETER ScopeAccountGroups
Account group IDs, names, or objects with an Id.

.PARAMETER ScopeAssetGroups
Asset group IDs, names, or objects with an Id.

.PARAMETER Clear
Remove all scope items. Cannot be combined with populated scope inputs.

.INPUTS
None.

.OUTPUTS
The updated access policy returned by the Safeguard Web API.

.EXAMPLE
Set-SafeguardAccessPolicyScopeItem 123 -ScopeAccounts 456, "Server01\svc-backup" -ScopeAssetGroups "Production Servers"

Replace policy 123's scope with two accounts and an asset group.

.EXAMPLE
Set-SafeguardAccessPolicyScopeItem "Operations Policy" -EntitlementToEdit "Operations" -ScopeAssets "Server01"

Replace the named policy's entire scope with a single asset.

.EXAMPLE
Set-SafeguardAccessPolicyScopeItem 123 -Clear

Remove all scope items from policy 123.

.LINK
Get-SafeguardAccessPolicyScopeItem
#>
function Set-SafeguardAccessPolicyScopeItem
{
    [CmdletBinding(PositionalBinding=$false)]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$PolicyToEdit,
        [Parameter(Mandatory=$false)]
        [object]$EntitlementToEdit,
        [Parameter(Mandatory=$false)]
        [object[]]$ScopeAccounts,
        [Parameter(Mandatory=$false)]
        [object[]]$ScopeAssets,
        [Parameter(Mandatory=$false)]
        [object[]]$ScopeAccountGroups,
        [Parameter(Mandatory=$false)]
        [object[]]$ScopeAssetGroups,
        [Parameter(Mandatory=$false)]
        [switch]$Clear
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:HasScope = $ScopeAccounts.Count -gt 0 -or $ScopeAssets.Count -gt 0 -or `
        $ScopeAccountGroups.Count -gt 0 -or $ScopeAssetGroups.Count -gt 0
    if ($Clear -and $local:HasScope)
    {
        throw "-Clear cannot be combined with populated scope inputs."
    }
    if (-not $Clear -and -not $local:HasScope)
    {
        throw "Specify at least one scope item or use -Clear."
    }

    # Empty group identifiers would cause the group getters to list all groups.
    foreach ($local:ParameterName in "ScopeAccounts", "ScopeAssets", "ScopeAccountGroups", "ScopeAssetGroups")
    {
        foreach ($local:Item in $PSBoundParameters[$local:ParameterName])
        {
            if (-not $local:Item -or ($local:Item -is [string] -and [string]::IsNullOrWhiteSpace($local:Item)))
            {
                throw "-$local:ParameterName must contain only non-empty scope items."
            }
        }
    }

    $local:Connection = @{ AccessToken = $AccessToken; Appliance = $Appliance; Insecure = $Insecure }
    $local:ResolveParams = @{}
    if ($PSBoundParameters.ContainsKey("EntitlementToEdit"))
    {
        Import-Module -Name "$PSScriptRoot\entitlements.psm1" -Scope Local
        $local:ResolveParams["EntitlementId"] = Resolve-SafeguardEntitlementId @local:Connection $EntitlementToEdit -RequireExactName
    }
    $local:AccessPolicyId = Resolve-SafeguardAccessPolicyId @local:Connection @local:ResolveParams $PolicyToEdit -RequireExactName

    $local:ScopeItems = @()
    if (-not $Clear)
    {
        $local:ScopeItems = @(Resolve-SafeguardAccessPolicyScopeItems @local:Connection -ValidateIds `
            -ScopeAccounts $ScopeAccounts -ScopeAssets $ScopeAssets -ScopeAccountGroups $ScopeAccountGroups -ScopeAssetGroups $ScopeAssetGroups)
    }

    $local:Policy = Get-SafeguardAccessPolicy @local:Connection -PolicyToGet $local:AccessPolicyId
    $local:Policy | Add-Member -NotePropertyName ScopeItems -NotePropertyValue $local:ScopeItems -Force
    Edit-SafeguardAccessPolicy @local:Connection -AccessPolicyObject $local:Policy
}

function Resolve-SafeguardExactEntitlementId
{
    [CmdletBinding()]
    [OutputType([int])]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$Entitlement
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    Import-Module -Name "$PSScriptRoot\sg-utilities.psm1" -Scope Local
    if ($null -ne $Entitlement.Id -and ($Entitlement.Id -as [int]))
    {
        $Entitlement = $Entitlement.Id
    }

    if ($Entitlement -as [int])
    {
        try
        {
            $local:Role = (Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "Roles/$([int]$Entitlement)" `
                               -Parameters @{ fields = "Id,Name" })
        }
        catch
        {
            Write-Verbose $_
            throw "Unable to find entitlement with Id $Entitlement"
        }
        return [int]$local:Role.Id
    }

    $local:Name = [string]$Entitlement
    $local:Roles = @(Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET Roles `
                         -Parameters @{ filter = "Name ieq '$(ConvertTo-SafeguardFilterStringLiteral $local:Name)'"; fields = "Id,Name" }) |
        Where-Object { $null -ne $_ -and $_.Id -and [string]::Equals([string]$_.Name, $local:Name, [System.StringComparison]::OrdinalIgnoreCase) }
    $local:Roles = @($local:Roles)
    if ($local:Roles.Count -eq 0)
    {
        throw "Unable to find entitlement named '$($local:Name)'"
    }
    if ($local:Roles.Count -gt 1)
    {
        throw "Found $($local:Roles.Count) entitlements named '$($local:Name)'; specify the entitlement by Id"
    }
    [int]$local:Roles[0].Id
}

function Resolve-SafeguardAccessPolicyCopySourceId
{
    [CmdletBinding()]
    [OutputType([int])]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object]$AccessPolicy
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    if ($null -eq $AccessPolicy -or ($AccessPolicy -is [string] -and [string]::IsNullOrWhiteSpace($AccessPolicy)))
    {
        throw "Access policy to copy cannot be null or empty"
    }
    if ($null -ne $AccessPolicy.Id -and ($AccessPolicy.Id -as [int]))
    {
        return [int]$AccessPolicy.Id
    }
    if ($AccessPolicy -as [int])
    {
        return [int]$AccessPolicy
    }

    $local:Name = [string]$AccessPolicy
    $local:PreFilter = ""
    $local:Within = ""
    Import-Module -Name "$PSScriptRoot\sg-utilities.psm1" -Scope Local
    $local:NameParts = Split-SafeguardQualifiedName $local:Name -Format 'entitlement\policy'
    if ($null -ne $local:NameParts.Parent)
    {
        $local:EntitlementId = (Resolve-SafeguardExactEntitlementId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $local:NameParts.Parent)
        $local:PreFilter = "RoleId eq $($local:EntitlementId) and "
        $local:Within = " in entitlement '$($local:NameParts.Parent)'"
        $local:Name = $local:NameParts.Name
    }
    $local:Found = @(@(Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET AccessPolicies `
                             -Parameters @{ filter = "$($local:PreFilter)Name ieq '$(ConvertTo-SafeguardFilterStringLiteral $local:Name)'"; fields = "Id,Name,RoleId,RoleName" }) |
        Where-Object { $null -ne $_ -and $_.Id -and [string]::Equals([string]$_.Name, $local:Name, [System.StringComparison]::OrdinalIgnoreCase) -and
            ($null -eq $local:NameParts.Parent -or $_.RoleId -eq $local:EntitlementId) })
    if ($local:Found.Count -eq 0)
    {
        throw "Unable to find access policy named '$($local:Name)'$($local:Within)"
    }
    if ($local:Found.Count -gt 1)
    {
        $local:Where = ($local:Found | ForEach-Object { "Id $($_.Id) in entitlement '$($_.RoleName)' (Id $($_.RoleId))" }) -join "; "
        throw "Access policy name '$($local:Name)' is ambiguous: $($local:Where). Specify it as 'entitlement\policy' or by Id"
    }
    [int]$local:Found[0].Id
}

# Builds a validated, self-contained copy plan without creating anything. Each item holds
# a deep-cloned request body made from the writable properties of the source policy.
function New-SafeguardAccessPolicyCopyPlan
{
    [CmdletBinding()]
    [OutputType([object[]],[System.Array])]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true)]
        [object[]]$PolicyToCopy,
        [Parameter(Mandatory=$false)]
        [int]$TargetEntitlementId,
        [Parameter(Mandatory=$false)]
        [string]$NamePrefix,
        [Parameter(Mandatory=$false)]
        [string]$NameSuffix
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    # Server-assigned or computed properties (Id, RoleId, RoleName, Priority, created-by fields,
    # counts, IsExpired, InvalidConnectionPolicy) are intentionally excluded.
    $local:WritableProperties = @("Description","ExpirationDate","RequesterProperties","ApproverProperties","ReviewerProperties",
                                  "AccessRequestProperties","SessionProperties","EmergencyAccessProperties","HourlyRestrictionProperties",
                                  "ApproverSets","Reviewers","NotificationContacts","ReasonCodes","ScopeItems")

    $local:SourceIds = New-Object 'System.Collections.Generic.HashSet[int]'
    $local:FinalNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $local:Plan = @()
    foreach ($local:Policy in $PolicyToCopy)
    {
        $local:SourceId = (Resolve-SafeguardAccessPolicyCopySourceId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $local:Policy)
        if (-not $local:SourceIds.Add($local:SourceId))
        {
            throw "Access policy Id $($local:SourceId) was specified more than once"
        }
        try
        {
            $local:Source = (Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "AccessPolicies/$($local:SourceId)")
        }
        catch
        {
            Write-Verbose $_
            throw "Unable to find access policy with Id $($local:SourceId)"
        }

        $local:FinalName = "$NamePrefix$($local:Source.Name)$NameSuffix"
        if ($local:FinalName.Length -gt 255)
        {
            throw "Copied access policy name '$($local:FinalName)' exceeds the maximum length of 255 characters"
        }
        if (-not $local:FinalNames.Add($local:FinalName))
        {
            throw "More than one copied access policy would be named '$($local:FinalName)'"
        }

        # Deep clone so the plan shares no nested objects with the source response.
        $local:Clone = ($local:Source | ConvertTo-Json -Depth 100 | ConvertFrom-Json)
        $local:Body = [ordered]@{ Name = $local:FinalName }
        foreach ($local:Property in $local:WritableProperties)
        {
            if ($local:Clone.PSObject.Properties.Name -contains $local:Property)
            {
                $local:Body[$local:Property] = $local:Clone.$local:Property
            }
        }
        $local:Plan += [pscustomobject]@{
            SourceId = $local:SourceId
            SourceName = [string]$local:Source.Name
            SourceEntitlementId = [int]$local:Source.RoleId
            SourceEntitlementName = [string]$local:Source.RoleName
            Name = $local:FinalName
            Body = ($local:Body | ConvertTo-Json -Depth 100)
        }
    }

    if ($PSBoundParameters.ContainsKey("TargetEntitlementId"))
    {
        $local:Existing = @(@(Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET AccessPolicies `
                                  -Parameters @{ filter = "RoleId eq $TargetEntitlementId"; fields = "Id,Name" }) | Where-Object { $null -ne $_ -and $_.Id })
        $local:Conflicts = @($local:Existing | Where-Object { $local:FinalNames.Contains([string]$_.Name) } | ForEach-Object { "'$($_.Name)' (Id $($_.Id))" })
        if ($local:Conflicts.Count -gt 0)
        {
            throw "The target entitlement already has access policies with these names: $($local:Conflicts -join ', '). Use a name prefix or suffix"
        }
    }

    ,$local:Plan
}

# Creates the copies described by a copy plan. Every item is attempted; nothing is rolled back.
# If any item fails, a single terminating error describes what was and was not copied.
function Invoke-SafeguardAccessPolicyCopyPlan
{
    [CmdletBinding()]
    [OutputType([object])]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true)]
        [object[]]$Plan,
        [Parameter(Mandatory=$true)]
        [int]$TargetEntitlementId,
        [Parameter(Mandatory=$false)]
        [string]$TargetEntitlementName,
        [Parameter(Mandatory=$false)]
        [switch]$EntitlementCreated
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Succeeded = @()
    $local:Failed = @()
    foreach ($local:Item in $Plan)
    {
        try
        {
            # The planned body is a JSON object without RoleId; prepend RoleId rather than re-parsing it.
            $local:JsonBody = "{`"RoleId`":$TargetEntitlementId," + $local:Item.Body.TrimStart().Substring(1)
            $local:New = (Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core POST AccessPolicies `
                              -JsonBody $local:JsonBody)
            $local:Succeeded += [pscustomobject]@{ SourceId = $local:Item.SourceId; SourceName = $local:Item.SourceName; NewId = $local:New.Id; Name = $local:New.Name }
            $local:New
        }
        catch
        {
            Write-Verbose $_
            $local:Failed += [pscustomobject]@{ SourceId = $local:Item.SourceId; SourceName = $local:Item.SourceName; Name = $local:Item.Name; Message = $_.Exception.Message }
        }
    }

    if ($local:Failed.Count -gt 0)
    {
        $local:Target = "entitlement '$TargetEntitlementName' (Id $TargetEntitlementId)"
        $local:Message = "Copied $($local:Succeeded.Count) of $($Plan.Count) access policies to $($local:Target); nothing was rolled back."
        if ($EntitlementCreated)
        {
            $local:Message = "Created $($local:Target), but copied only $($local:Succeeded.Count) of $($Plan.Count) access policies; the entitlement and successful copies were kept."
        }
        if ($local:Succeeded.Count -gt 0)
        {
            $local:Message += " Succeeded: " + (($local:Succeeded | ForEach-Object { "'$($_.SourceName)' (Id $($_.SourceId)) -> Id $($_.NewId)" }) -join "; ") + "."
        }
        $local:Message += " Failed: " + (($local:Failed | ForEach-Object { "'$($_.SourceName)' (Id $($_.SourceId)): $($_.Message)" }) -join "; ")
        $local:Detail = [pscustomobject]@{
            EntitlementId = $TargetEntitlementId
            EntitlementName = $TargetEntitlementName
            EntitlementCreated = [bool]$EntitlementCreated
            Succeeded = $local:Succeeded
            Failed = $local:Failed
        }
        $local:ErrorRecord = New-Object System.Management.Automation.ErrorRecord (New-Object System.Exception $local:Message), `
            "SafeguardAccessPolicyCopyIncomplete", ([System.Management.Automation.ErrorCategory]::InvalidResult), $local:Detail
        throw $local:ErrorRecord
    }
}

<#
.SYNOPSIS
Copy access policies into an entitlement in Safeguard via the Web API.

.DESCRIPTION
Create new access policies in the target entitlement that duplicate the configuration of
existing access policies. This is a copy: the source policies and their entitlements are
never modified. Copies keep the requester, approver, reviewer, access request, session,
emergency access, hourly restriction, scope, approver set, reviewer, notification contact,
reason code, description, and expiration settings of the source. References to users,
groups, assets, accounts, and other objects are kept as-is, so the copy refers to the same
objects as the source on the same appliance.

Source policies are resolved by Id, by policy object, or by exact name. A name may be
qualified with its entitlement as 'entitlement\policy'. An unqualified name that matches
policies in more than one entitlement is rejected; qualify it or use an Id to disambiguate.
Qualified names must have exactly two nonempty parts. Names containing additional
backslashes are rejected; use an Id or object for literal backslashes. All sources and
final names are validated before anything is created. A copy keeps its source name unless
-NamePrefix or -NameSuffix is given, and the command fails before creating anything if a
final name is already used in the target entitlement (case-insensitive) or would be used by
more than one copy.

Copies are created in the order given and are added below the existing access policies of
the target entitlement. Every copy is attempted. If any copy is rejected by the appliance,
the successful copies are kept (nothing is rolled back) and a terminating error with
FullyQualifiedErrorId 'SafeguardAccessPolicyCopyIncomplete' is thrown. Its TargetObject
lists the successful copies (source Id and new Id) and the failures (source Id and message).

.PARAMETER Appliance
IP address or hostname of a Safeguard appliance.

.PARAMETER AccessToken
A string containing the bearer token to be used with Safeguard Web API.

.PARAMETER Insecure
Ignore verification of Safeguard appliance SSL certificate.

.PARAMETER PolicyToCopy
An array identifying the access policies to copy. Each element is an access policy ID, an
access policy object, or an exact access policy name in one of these forms:
  'policy'              Matched in every entitlement; rejected if more than one matches.
  'entitlement\policy'  Matched only in the named entitlement.
A name containing exactly one backslash is always treated as 'entitlement\policy', so a
qualified name must have two nonempty parts. Additional backslashes are rejected; use an
ID or object for a policy whose name contains a backslash.

.PARAMETER TargetEntitlement
An integer containing the ID, a string containing the exact name, or an object identifying
the entitlement that will own the copies.

.PARAMETER NamePrefix
A string to prepend to the name of each copy.

.PARAMETER NameSuffix
A string to append to the name of each copy.

.INPUTS
None.

.OUTPUTS
JSON response from Safeguard Web API for each new access policy.

.EXAMPLE
Copy-SafeguardAccessPolicy "Linux Password" -TargetEntitlement "Lab Administrator"

.EXAMPLE
Copy-SafeguardAccessPolicy "Prod Operators\Linux Password","Prod Admins\Linux SSH" -TargetEntitlement "Lab Operators" -NameSuffix " (Lab)"

.EXAMPLE
Copy-SafeguardAccessPolicy 12,15 -TargetEntitlement 7
#>
function Copy-SafeguardAccessPolicy
{
    [CmdletBinding()]
    [OutputType([object])]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true,Position=0)]
        [object[]]$PolicyToCopy,
        [Parameter(Mandatory=$true,Position=1)]
        [object]$TargetEntitlement,
        [Parameter(Mandatory=$false)]
        [string]$NamePrefix,
        [Parameter(Mandatory=$false)]
        [string]$NameSuffix
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:TargetId = (Resolve-SafeguardExactEntitlementId -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $TargetEntitlement)
    $local:TargetName = (Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET "Roles/$($local:TargetId)" `
                             -Parameters @{ fields = "Name" }).Name

    $local:Plan = (New-SafeguardAccessPolicyCopyPlan -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -PolicyToCopy $PolicyToCopy `
                       -TargetEntitlementId $local:TargetId -NamePrefix $NamePrefix -NameSuffix $NameSuffix)

    Invoke-SafeguardAccessPolicyCopyPlan -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -Plan $local:Plan `
        -TargetEntitlementId $local:TargetId -TargetEntitlementName $local:TargetName
}