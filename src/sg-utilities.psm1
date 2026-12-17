<# Copyright (c) 2026 One Identity LLC. All rights reserved. #>
# This file contains random Safeguard utilities required by some modules
# Nothing is exported from here
function ConvertTo-SafeguardFilterStringLiteral
{
    [CmdletBinding()]
    [OutputType([string])]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [AllowEmptyString()]
        [string]$Value
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $Value.Replace('\', '\\').Replace("'", "\'").Replace('*', '\*')
}

function Split-SafeguardQualifiedName
{
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [string]$Value,
        [Parameter(Mandatory=$true)]
        [string]$Format,
        [Parameter(Mandatory=$false)]
        [switch]$RequireQualified
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Parts = $Value -split "\\"
    if ($local:Parts.Length -gt 2 -or [string]::IsNullOrWhiteSpace($local:Parts[0]) -or
        ($local:Parts.Length -eq 2 -and [string]::IsNullOrWhiteSpace($local:Parts[1])) -or
        ($RequireQualified -and $local:Parts.Length -ne 2))
    {
        throw "Unable to parse '$Value' using expected format of '$Format'. Each part must be nonempty; names containing backslashes must be specified by Id or object."
    }
    if ($local:Parts.Length -eq 2)
    {
        return [pscustomobject]@{ Parent = $local:Parts[0]; Name = $local:Parts[1] }
    }
    [pscustomobject]@{ Parent = $null; Name = $Value }
}

function ConvertTo-ResolverId
{
    [CmdletBinding()]
    [OutputType([int])]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [AllowNull()]
        [AllowEmptyString()]
        [object]$Value
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    # Returns nothing when the value is not an ID; every integer is an ID, including built-in zero and negative IDs.
    $local:Candidate = $Value
    if ($local:Candidate -is [System.Collections.IDictionary])
    {
        if (-not $local:Candidate.Contains("Id")) { return }
        $local:Candidate = $local:Candidate["Id"]
    }
    elseif ($null -ne $local:Candidate -and $local:Candidate -isnot [string] -and $local:Candidate -isnot [System.ValueType])
    {
        $local:Property = $local:Candidate.PSObject.Properties["Id"]
        if (-not $local:Property) { return }
        $local:Candidate = $local:Property.Value
    }
    if ($local:Candidate -is [int] -or $local:Candidate -is [long] -or $local:Candidate -is [System.Int16] -or $local:Candidate -is [byte])
    {
        return [int]$local:Candidate
    }
    $local:Parsed = 0
    if ($local:Candidate -is [string] -and
        [int]::TryParse($local:Candidate.Trim(), [System.Globalization.NumberStyles]::AllowLeadingSign,
                        [System.Globalization.CultureInfo]::InvariantCulture, [ref]$local:Parsed))
    {
        return $local:Parsed
    }
}

function Assert-ResolverName
{
    [CmdletBinding()]
    [OutputType([string])]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [AllowNull()]
        [AllowEmptyString()]
        [object]$Value,
        [Parameter(Mandatory=$true)]
        [string]$Noun
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value))
    {
        $local:Article = "a"
        if ($Noun -match "^[aeio]") { $local:Article = "an" }
        throw "Specify $($local:Article) $Noun by Id or name"
    }
    [string]$Value
}

function Get-ResolverPathValue
{
    [CmdletBinding()]
    [OutputType([object])]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [AllowNull()]
        [object]$InputObject,
        [Parameter(Mandatory=$true,Position=1)]
        [string]$Path
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    # Collections along a dotted path are flattened, so a nested list matches if any element matches.
    $local:Values = @($InputObject)
    foreach ($local:Segment in ($Path -split "\."))
    {
        $local:Next = @()
        foreach ($local:Item in $local:Values)
        {
            if ($null -eq $local:Item) { continue }
            if ($local:Item -is [System.Collections.IDictionary])
            {
                if ($local:Item.Contains($local:Segment)) { $local:Next += @($local:Item[$local:Segment]) }
            }
            elseif ($local:Item.PSObject.Properties[$local:Segment])
            {
                $local:Next += @($local:Item.PSObject.Properties[$local:Segment].Value)
            }
        }
        $local:Values = @($local:Next | Where-Object { $null -ne $_ })
    }
    $local:Values
}

function Test-FilterRejection
{
    [CmdletBinding()]
    [OutputType([bool])]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [object]$ErrorRecord
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Exception = $ErrorRecord
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $local:Exception = $ErrorRecord.Exception }
    while ($null -ne $local:Exception)
    {
        $local:Status = $local:Exception.PSObject.Properties["HttpStatusCode"]
        if ($local:Status -and [int]$local:Status.Value -eq 400) { return $true }
        $local:Exception = $local:Exception.InnerException
    }
    $false
}

function Find-ResolverMatch
{
    [CmdletBinding()]
    [OutputType([object[]])]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [object]$AccessToken,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true)]
        [string]$Name,
        [Parameter(Mandatory=$true)]
        [string]$RelativeUrl,
        [Parameter(Mandatory=$true)]
        [string[]]$Field,
        [Parameter(Mandatory=$true)]
        [string]$Noun,
        [Parameter(Mandatory=$true)]
        [string]$Nouns,
        [Parameter(Mandatory=$false)]
        [string]$Prefilter,
        [Parameter(Mandatory=$false)]
        [hashtable]$Parameters = @{},
        [Parameter(Mandatory=$false)]
        [string[]]$Fields,
        [Parameter(Mandatory=$false)]
        [hashtable]$Require = @{},
        [Parameter(Mandatory=$false)]
        [string]$IdProperty = "Id",
        [Parameter(Mandatory=$false)]
        [string]$Verb,
        [Parameter(Mandatory=$false)]
        [string]$Scope,
        [Parameter(Mandatory=$false)]
        [string]$SpecifyNoun,
        [Parameter(Mandatory=$false)]
        [string]$Hint,
        [Parameter(Mandatory=$false)]
        [switch]$AllMatches
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:BaseParameters = @{}
    foreach ($local:Key in $Parameters.Keys) { $local:BaseParameters[$local:Key] = $Parameters[$local:Key] }
    if ($Fields)
    {
        # The exact-match post-filter needs the matched fields and the ID in each result.
        $local:Projection = @($Fields) + @($Field) + @($Require.Keys) + @($IdProperty) | Select-Object -Unique
        $local:BaseParameters["fields"] = ($local:Projection -join ",")
    }

    $local:Accept = {
        param($Item, $Path)
        if ($null -eq $Item) { return $false }
        $local:Values = @(Get-ResolverPathValue $Item $Path)
        foreach ($local:Value in $local:Values)
        {
            if ([string]::Equals([string]$local:Value, $Name, [System.StringComparison]::OrdinalIgnoreCase))
            {
                foreach ($local:RequiredPath in $Require.Keys)
                {
                    $local:Actual = @(Get-ResolverPathValue $Item $local:RequiredPath | Where-Object {
                        [string]::Equals([string]$_, [string]$Require[$local:RequiredPath], [System.StringComparison]::OrdinalIgnoreCase) })
                    if ($local:Actual.Count -eq 0) { return $false }
                }
                return $true
            }
        }
        $false
    }

    # Requests run in the calling module's scope so they behave like requests made by the resolver itself.
    $local:CallerModule = $PSCmdlet.SessionState.Module
    $local:Get = {
        param($AccessToken, $Appliance, $Insecure, $RelativeUrl, $Parameters)
        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET $RelativeUrl -Parameters $Parameters
    }
    $local:Send = {
        param($Parameters)
        if ($CallerModule) { & $CallerModule $Get $AccessToken $Appliance $Insecure.IsPresent $RelativeUrl $Parameters }
        else { & $Get $AccessToken $Appliance $Insecure.IsPresent $RelativeUrl $Parameters }
    }
    $local:Escaped = ConvertTo-SafeguardFilterStringLiteral $Name
    $local:Matched = @()
    $local:Searched = $null
    foreach ($local:CurrentField in $Field)
    {
        $local:Request = @{}
        foreach ($local:Key in $local:BaseParameters.Keys) { $local:Request[$local:Key] = $local:BaseParameters[$local:Key] }
        $local:Condition = "$($local:CurrentField) ieq '$($local:Escaped)'"
        if ($Prefilter) { $local:Condition = "$Prefilter and $($local:Condition)" }
        $local:Request["filter"] = $local:Condition
        try
        {
            $local:Results = @(& $local:Send $local:Request)
        }
        catch
        {
            if (-not (Test-FilterRejection $_)) { throw }
            Write-Verbose "Filter '$($local:Condition)' was rejected, searching with the q parameter"
            $local:Request = @{}
            foreach ($local:Key in $local:BaseParameters.Keys) { $local:Request[$local:Key] = $local:BaseParameters[$local:Key] }
            $local:Request["q"] = $Name
            if ($Prefilter) { $local:Request["filter"] = $Prefilter }
            $local:Searched = @(& $local:Send $local:Request)
            break
        }
        $local:Matched = @($local:Results | Where-Object { & $local:Accept $_ $local:CurrentField })
        if ($local:Matched.Count -gt 0) { break }
    }
    if ($null -ne $local:Searched)
    {
        foreach ($local:CurrentField in $Field)
        {
            $local:Matched = @($local:Searched | Where-Object { & $local:Accept $_ $local:CurrentField })
            if ($local:Matched.Count -gt 0) { break }
        }
    }

    # The same object can be returned more than once, for example an account granted by several policies.
    $local:Unique = @()
    $local:SeenIds = @{}
    foreach ($local:Item in $local:Matched)
    {
        $local:Key = [string](@(Get-ResolverPathValue $local:Item $IdProperty) | Select-Object -First 1)
        if (-not $local:SeenIds.ContainsKey($local:Key))
        {
            $local:SeenIds[$local:Key] = $true
            $local:Unique += $local:Item
        }
    }

    if (-not $Verb)
    {
        $Verb = "matching"
        if ($Field.Count -eq 1 -and $Field[0] -eq "Name") { $Verb = "named" }
    }
    if ($local:Unique.Count -eq 0)
    {
        throw (New-Object System.Management.Automation.ItemNotFoundException "Unable to find $Noun $Verb '$Name'$Scope")
    }
    if ($local:Unique.Count -gt 1 -and -not $AllMatches)
    {
        if (-not $Hint)
        {
            if (-not $SpecifyNoun) { $SpecifyNoun = $Noun }
            $Hint = "specify the $SpecifyNoun by Id"
        }
        throw "Found $($local:Unique.Count) $Nouns $Verb '$Name'$Scope; $Hint"
    }
    # With -AllMatches the caller receives the array as a single pipeline object.
    if ($AllMatches) { return ,$local:Unique }
    $local:Unique[0]
}

function Confirm-ResolverIdInScope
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
        [Parameter(Mandatory=$true)]
        [int]$Id,
        [Parameter(Mandatory=$true)]
        [string]$RelativeUrl,
        [Parameter(Mandatory=$true)]
        [string]$Filter,
        [Parameter(Mandatory=$true)]
        [string]$Noun,
        [Parameter(Mandatory=$false)]
        [string]$Scope
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Get = {
        param($AccessToken, $Appliance, $Insecure, $RelativeUrl, $Parameters)
        Invoke-SafeguardMethod -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure Core GET $RelativeUrl -Parameters $Parameters
    }
    $local:Parameters = @{ filter = $Filter; fields = "Id" }
    $local:CallerModule = $PSCmdlet.SessionState.Module
    if ($local:CallerModule)
    {
        $local:Items = @(& $local:CallerModule $local:Get $AccessToken $Appliance $Insecure.IsPresent $RelativeUrl $local:Parameters)
    }
    else
    {
        $local:Items = @(& $local:Get $AccessToken $Appliance $Insecure.IsPresent $RelativeUrl $local:Parameters)
    }
    # An empty JSON array can arrive as a single empty-array object, so flatten before matching.
    $local:Found = @($local:Items | ForEach-Object { $_ } | Where-Object { $null -ne $_ -and (ConvertTo-ResolverId $_) -eq $Id })
    if ($local:Found.Count -eq 0)
    {
        throw (New-Object System.Management.Automation.ItemNotFoundException "Unable to find $Noun with Id '$Id'$Scope")
    }
    $Id
}

function New-SafeguardListQueryParameter
{
    [CmdletBinding()]
    [OutputType([hashtable])]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [System.Collections.Generic.IDictionary[string,object]]$BoundParameters
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    # Only bound paging values are sent so omitted options keep the appliance default page.
    $local:Parameters = @{}
    if ($BoundParameters.ContainsKey("Fields") -and $BoundParameters["Fields"]) { $local:Parameters["fields"] = ($BoundParameters["Fields"] -join ",") }
    if ($BoundParameters.ContainsKey("Page")) { $local:Parameters["page"] = $BoundParameters["Page"] }
    if ($BoundParameters.ContainsKey("Limit")) { $local:Parameters["limit"] = $BoundParameters["Limit"] }
    $local:Parameters
}

function Get-SafeguardAssignmentCollection
{
    [CmdletBinding()]
    [OutputType([object[]])]
    Param(
        [string]$Appliance,
        [object]$AccessToken,
        [switch]$Insecure,
        [Parameter(Mandatory=$true)]
        [string]$RelativeUrl,
        [hashtable]$Parameters = @{}
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Query = $Parameters.Clone()
    $local:Query["page"] = 0
    $local:Query["limit"] = 100
    # Only an empty page ends the loop, so a page that repeats an earlier one would never terminate.
    # Whole pages are compared in returned order because items such as approver sets have no Id.
    $local:SeenPages = @{}
    $local:Hasher = [System.Security.Cryptography.SHA256]::Create()
    try
    {
        do
        {
            # Assigned rather than wrapped in @() because an empty response arrives as one unenumerated empty array.
            $local:Response = Invoke-SafeguardMethod -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure `
                Core GET $RelativeUrl -Parameters $local:Query
            $local:Items = @()
            if ($null -ne $local:Response) { $local:Items = @($local:Response) }
            if ($local:Items.Count -gt 0)
            {
                $local:PageJson = ConvertTo-Json -InputObject $local:Items -Depth 100 -Compress
                $local:PageKey = [System.BitConverter]::ToString(
                    $local:Hasher.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($local:PageJson)))
                if ($local:SeenPages.ContainsKey($local:PageKey))
                {
                    throw ("Paging made no progress for '{0}': page {1} repeated page {2} ({3} items); the collection is incomplete" -f `
                        $RelativeUrl, $local:Query["page"], $local:SeenPages[$local:PageKey], $local:Items.Count)
                }
                $local:SeenPages[$local:PageKey] = $local:Query["page"]
                foreach ($local:Item in $local:Items)
                {
                    $local:Item
                }
            }
            $local:Query["page"]++
            # An empty page, rather than a short page, also handles appliance page-size caps.
        } while ($local:Items.Count -gt 0)
    }
    finally
    {
        $local:Hasher.Dispose()
    }
}

function Get-SafeguardPrincipalFieldProjection
{
    [CmdletBinding()]
    [OutputType([hashtable])]
    Param(
        [string[]]$Fields,
        [string[]]$Required = @(),
        [string]$Prefix = ""
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    # Required properties are always fetched; Strip lists those the caller did not ask to see.
    $local:Result = @{ ApiFields = $null; Strip = @() }
    if (-not $Fields) { return $local:Result }
    $local:FieldList = ($Fields -join ",").Trim()
    $local:Exclude = $local:FieldList.StartsWith("-")
    $local:Names = @($local:FieldList -split "," | ForEach-Object { $_.Trim().TrimStart("-") } | Where-Object { $_ })
    if ($local:Exclude)
    {
        $local:Result.Strip = @($Required | Where-Object { $local:Names -contains $_ })
        $local:Kept = @($local:Names | Where-Object { $Required -notcontains $_ })
        if ($local:Kept.Count -gt 0)
        {
            $local:Result.ApiFields = "-" + (($local:Kept | ForEach-Object { "$Prefix$_" }) -join ",")
        }
    }
    else
    {
        $local:Result.Strip = @($Required | Where-Object { $local:Names -notcontains $_ })
        $local:All = @($local:Names) + @($local:Result.Strip)
        $local:Result.ApiFields = (($local:All | ForEach-Object { "$Prefix$_" }) -join ",")
    }
    $local:Result
}

function Resolve-SafeguardAssignedPrincipalUser
{
    [CmdletBinding()]
    [OutputType([object[]])]
    Param(
        [string]$Appliance,
        [object]$AccessToken,
        [switch]$Insecure,
        [Parameter(Mandatory=$true)]
        [AllowEmptyCollection()]
        [object[]]$Principals,
        [Parameter(Mandatory=$true)]
        [hashtable]$GrantContext,
        [string[]]$Fields,
        [Parameter(Mandatory=$true)]
        [hashtable]$Cache
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Connection = @{ Appliance = $Appliance; AccessToken = $AccessToken; Insecure = $Insecure }
    $local:Role = $GrantContext["Role"]
    # The cache is owned by one top-level invocation so later calls observe membership changes.
    if (-not $Cache.ContainsKey("Groups")) { $Cache["Groups"] = @{} }
    if (-not $Cache.ContainsKey("Identities")) { $Cache["Identities"] = @{} }

    $local:Grants = @{}
    $local:GrantKeys = @{}
    foreach ($local:Principal in $Principals)
    {
        $local:Id = $local:Principal.Id -as [int]
        $local:Kind = "$($local:Principal.PrincipalKind)"
        $local:Sources = @()
        if ($local:Kind -eq "User")
        {
            $local:Sources = @(@{ UserId = $local:Id; Source = "Direct"; GroupId = $null; GroupName = $null })
        }
        elseif ($local:Kind -eq "Group")
        {
            if (-not $Cache["Groups"].ContainsKey($local:Id))
            {
                $Cache["Groups"][$local:Id] = @(Get-SafeguardAssignmentCollection @local:Connection -RelativeUrl "UserGroups/$($local:Id)/Members" `
                    -Parameters @{ fields = "Id"; orderby = "Id" } | ForEach-Object { $_.Id -as [int] })
            }
            $local:Sources = @($Cache["Groups"][$local:Id] | ForEach-Object {
                @{ UserId = $_; Source = "Group"; GroupId = $local:Id; GroupName = $local:Principal.Name }
            })
        }
        else
        {
            throw "Unable to expand assigned $($local:Role) principal Id $($local:Id) with unexpected PrincipalKind '$($local:Kind)'"
        }
        foreach ($local:Source in $local:Sources)
        {
            $local:Key = "$($local:Source.UserId)|$($local:Source.Source)|$($local:Source.GroupId)"
            if ($local:GrantKeys.ContainsKey($local:Key)) { continue }
            $local:GrantKeys[$local:Key] = $true
            if (-not $local:Grants.ContainsKey($local:Source.UserId)) { $local:Grants[$local:Source.UserId] = @() }
            $local:Grants[$local:Source.UserId] += [pscustomobject]@{
                Role = $local:Role
                Source = $local:Source.Source
                GroupId = $local:Source.GroupId
                GroupName = $local:Source.GroupName
                PolicyId = $GrantContext["PolicyId"]
                EntitlementId = $GrantContext["EntitlementId"]
                SetIndex = $GrantContext["SetIndex"]
            }
        }
    }

    $local:Projection = Get-SafeguardPrincipalFieldProjection -Fields $Fields -Required "Id","PrincipalKind"
    $local:Missing = @($local:Grants.Keys | Where-Object { -not $Cache["Identities"].ContainsKey($_) } | Sort-Object)
    for ($local:Offset = 0; $local:Offset -lt $local:Missing.Count; $local:Offset += 100)
    {
        $local:Chunk = @($local:Missing[$local:Offset..([Math]::Min($local:Offset + 99, $local:Missing.Count - 1))])
        $local:Parameters = @{ filter = "Id in [$($local:Chunk -join ',')]"; orderby = "Id" }
        if ($local:Projection.ApiFields) { $local:Parameters["fields"] = $local:Projection.ApiFields }
        foreach ($local:Identity in (Get-SafeguardAssignmentCollection @local:Connection -RelativeUrl "Identities" -Parameters $local:Parameters))
        {
            $local:IdentityId = $local:Identity.Id -as [int]
            $Cache["Identities"][$local:IdentityId] = $local:Identity
        }
    }

    foreach ($local:UserId in ($local:Grants.Keys | Sort-Object))
    {
        $local:User = $Cache["Identities"][$local:UserId].PSObject.Copy()
        foreach ($local:Name in $local:Projection.Strip) { $local:User.PSObject.Properties.Remove($local:Name) }
        $local:UserGrants = [object[]]@($local:Grants[$local:UserId] | Sort-Object @{ Expression = { if ($_.Source -eq "Direct") { 0 } else { 1 } } }, GroupId)
        Add-Member -InputObject $local:User -MemberType NoteProperty -Name "Grants" -Value $local:UserGrants
        $local:User
    }
}

function Out-SafeguardExceptionIfPossible
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [object]$PsExceptionObject
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:ThrownException = $PsExceptionObject.Exception

    if (-not ([System.Management.Automation.PSTypeName]"Ex.SafeguardMethodException").Type)
    {
        Add-Type -TypeDefinition @"
using System;

namespace Ex
{
    public class SafeguardMethodException : System.Exception
    {
        public SafeguardMethodException()
            : base("Unknown SafeguardMethodException") {}
        public SafeguardMethodException(int httpCode, string httpMessage, int errorCode, string errorMessage, string errorJson)
            : base(httpCode + ": " + httpMessage + " -- " + errorCode + ": " + errorMessage)
        {
            HttpStatusCode = httpCode;
            ErrorCode = errorCode;
            ErrorMessage = errorMessage;
            ErrorJson = errorJson;
        }
        public SafeguardMethodException(int httpCode, string httpMessage, string errorMessage, string errorJson)
            : base(httpCode + ": " + httpMessage + " -- " + errorMessage)
        {
            HttpStatusCode = httpCode;
            ErrorCode = 0;
            ErrorMessage = errorMessage;
            ErrorJson = errorJson;
        }
        public SafeguardMethodException(string message, Exception innerException)
            : base(message, innerException) {}
        public int HttpStatusCode { get; set; }
        public int ErrorCode { get; set; }
        public string ErrorMessage { get; set; }
        public string ErrorJson { get; set; }
    }
}
"@
    }
    $local:ExceptionToThrow = $local:ThrownException
    if ($local:ThrownException.Response)
    {
        Write-Verbose "---Response Status---"
        if ($local:ThrownException.Response | Get-Member StatusDescription -MemberType Properties)
        {
            $local:StatusDescription = $local:ThrownException.Response.StatusDescription
        }
        elseif ($local:ThrownException.Response | Get-Member ReasonPhrase -MemberType Properties)
        {
            $local:StatusDescription = $local:ThrownException.Response.ReasonPhrase
        }
        Write-Verbose "$([int]$local:ThrownException.Response.StatusCode) $($local:StatusDescription)"
        Write-Verbose "---Response Body---"
        $local:ResponseBody = $PsExceptionObject.ErrorDetails.Message
        if (-not $local:ResponseBody)
        {
            Write-Verbose "Unable to read ErrorDetails.Message, trying to read response stream"
            try
            {
                # try to read again, some runtimes and PowerShell versions fail to populate ErrorDetails
                if ($local:ThrownException.Response | Get-Member GetResponseStream)
                {
                    $local:Reader = [System.IO.StreamReader]::new($local:ThrownException.Response.GetResponseStream())
                    $local:ResponseBody = $local:Reader.ReadToEnd()
                    $local:Reader.Close()
                }
                else
                {
                    $local:Reader = [System.IO.StreamReader]::new($local:ThrownException.Response.Content.ReadAsStream())
                    $local:ResponseBody = $local:Reader.ReadToEnd()
                    $local:Reader.Close()
                }
            }
            catch {}
        }
        if ($local:ResponseBody)
        {
            Write-Verbose $local:ResponseBody
            try # try/catch is a workaround for this bug in PowerShell:
            {   # https://stackoverflow.com/questions/41272128/does-convertfrom-json-respect-erroraction
                $local:ResponseObject = (ConvertFrom-Json $local:ResponseBody) # -ErrorAction SilentlyContinue
            }
            catch {}
            if ($local:ResponseObject.Code) # Safeguard error
            {
                $local:Message = $local:ResponseObject.Message
                if ($local:ResponseObject.ModelState)
                {
                    $local:Properties = ($local:ResponseObject.ModelState | Get-Member | Where-Object { $_.MemberType -eq "NoteProperty" }).Name
                    $local:Properties | ForEach-Object {
                        $local:Message += (" " + $_ + ": " + ($local:ResponseObject.ModelState."$_" -join ","))
                    }
                }
                $local:ExceptionToThrow = (New-Object Ex.SafeguardMethodException -ArgumentList @(
                    [int]$local:ThrownException.Response.StatusCode, $local:StatusDescription,
                    $local:ResponseObject.Code, $local:Message, $local:ResponseBody
                ))
            }
            elseif ($local:ResponseObject.error.type) # sps error
            {
                $local:Message = "$($local:ResponseObject.error.type): $($local:ResponseObject.error.message)"
                # SPS validation failures (e.g. SemanticError) put the actionable reason in details.errors
                foreach ($local:Detail in @($local:ResponseObject.error.details.errors))
                {
                    if (-not $local:Detail.message) { continue }
                    $local:Message += " | $($local:Detail.message)"
                    if ($local:Detail.paths) { $local:Message += " ($(@($local:Detail.paths) -join ', '))" }
                }
                $local:ExceptionToThrow = (New-Object Ex.SafeguardMethodException -ArgumentList @(
                    [int]$local:ThrownException.Response.StatusCode, $local:StatusDescription,
                    $local:Message, $local:ResponseBody
                ))
            }
            elseif ($local:ResponseObject.error_description) # rSTS error
            {
                $local:ExceptionToThrow = (New-Object Ex.SafeguardMethodException -ArgumentList @(
                    [int]$local:ThrownException.Response.StatusCode, $local:StatusDescription,
                    $local:ResponseObject.error_description, $local:ResponseBody
                ))
            }
            else # ??
            {
                $local:ExceptionToThrow = (New-Object Ex.SafeguardMethodException -ArgumentList @(
                    [int]$local:ThrownException.Response.StatusCode, $local:StatusDescription,
                    "<could not parse response content>", $local:ResponseBody
                ))
            }
        }
        else # ??
        {
            $local:ResponseBody = "<unable to retrieve response content>"
            if ($local:ThrownException.Response | Get-Member ContentLength)
            {
                if ($local:ThrownException.Response.ContentLength -eq 0)
                {
                    $local:ErrorDescription = "<no content in response>"
                }
                else
                {
                    $local:ErrorDescription = "<could not read response content>"
                }
            }
            elseif ($local:ThrownException.Response | Get-Member Content)
            {
                if (($local:ThrownException.Response.Content.Headers | Where-Object { $_.Key -eq "Content-Length" }).Value[0] -eq 0)
                {
                    $local:ErrorDescription = "<no content in response>"
                }
                else
                {
                    $local:ErrorDescription = "<could not read response content>"
                }
            }
            $local:ExceptionToThrow = (New-Object Ex.SafeguardMethodException -ArgumentList @(
                [int]$local:ThrownException.Response.StatusCode, $local:StatusDescription,
                0, $local:ErrorDescription, $local:ResponseBody
            ))
        }
    }
    if ($local:ThrownException.Status -eq "TrustFailure" -or $local:ThrownException.Message.StartsWith("The SSL connection could not be established"))
    {
        Write-Host -ForegroundColor Magenta "To ignore SSL/TLS trust failure use the -Insecure parameter to bypass server certificate validation."
    }
    Write-Verbose "---Exception---"
    $local:ThrownException | Format-List * -Force | Out-String | Write-Verbose
    if ($local:ThrownException.InnerException)
    {
        Write-Verbose "---Inner Exception---"
        $local:ThrownException.InnerException | Format-List * -Force | Out-String | Write-Verbose
    }
    throw $local:ExceptionToThrow
}
function New-LongRunningTaskException
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [string]$TaskResult,
        [Parameter(Mandatory=$true,Position=1)]
        [object]$TaskResponse
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    if (-not ([System.Management.Automation.PSTypeName]"Ex.SafeguardLongRunningTaskException").Type)
    {
        Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Management.Automation;

namespace Ex
{
    public class SafeguardTaskLog
    {
        public SafeguardTaskLog(PSObject log)
        {
            Timestamp =  log.Properties["Timestamp"].Value.ToString();
            Status = log.Properties["Status"].Value.ToString();
            Message = log.Properties["Message"].Value.ToString();
        }
        public string Timestamp { get; set; }
        public string Status { get; set; }
        public string Message { get; set; }
        public override string ToString()
        {
            return Timestamp.ToString() + " Status=" + Status + " Message=" + Message;
        }
    }
    public class SafeguardLongRunningTaskException : System.Exception
    {
        public SafeguardLongRunningTaskException()
            : base("Unknown SafeguardLongRunningTaskException") {}
        public SafeguardLongRunningTaskException(string message, PSObject[] log)
            : base(message)
        {
            var list = new List<SafeguardTaskLog>();
            foreach (var entry in log)
                list.Add(new SafeguardTaskLog(entry));
            TaskLog = list.ToArray();
        }
        public SafeguardTaskLog[] TaskLog { get; set; }
    }
}
"@
    }

    (New-Object Ex.SafeguardLongRunningTaskException -ArgumentList @($TaskResult, $TaskResponse.Log))
}
function Test-SafeguardMinVersionInternal
{
    [CmdletBinding()]
    [OutputType([bool])]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$true)]
        [ValidatePattern("^\d+\.\d+")]
        [string]$MinVersion
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    [int]$local:Major,[int]$local:Minor = $MinVersion.split(".")
    $local:CurrentVersion = (Invoke-SafeguardMethod -Anonymous -Appliance $Appliance -Insecure:$Insecure Appliance GET Version -RetryVersion 2)
    if (([int]$local:CurrentVersion.Major) -gt $local:Major `
        -or (([int]$local:CurrentVersion.Major) -eq $local:Major -and ([int]$local:CurrentVersion.Minor) -ge $local:Minor))
    {
        $true
    }
    else
    {
        $false
    }
}
function Wait-ForSafeguardStatus
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$false)]
        [int]$Version,
        [Parameter(Mandatory=$false)]
        [int]$Timeout = 600,
        [Parameter(Mandatory=$true)]
        [string]$DesiredStatus
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    Start-Sleep 5 # up front wait to solve new transition timing issues

    $local:StartTime = (Get-Date)
    $local:Status = "Unreachable"
    $local:TimeElapsed = 10
    if ($Timeout -lt 10) { $Timeout = 10 }
    do {
        Write-Progress -Activity "Waiting for $DesiredStatus Status" -Status "Current: $($local:Status)" -PercentComplete (($local:TimeElapsed / $Timeout) * 100)
        try
        {
            $local:Status = (Get-SafeguardStatus -Appliance $Appliance -Insecure:$Insecure -Version $Version).ApplianceCurrentState
        }
        catch {}
        Start-Sleep 2
        $local:TimeElapsed = (((Get-Date) - $local:StartTime).TotalSeconds)
        if ($local:TimeElapsed -gt $Timeout)
        {
            throw "Timed out waiting for $DesiredStatus Status, timeout was $Timeout seconds"
        }
    } until ($local:Status -ieq $DesiredStatus)
    Write-Progress -Activity "Waiting for $DesiredStatus Status" -Status "Current: $($local:Status)" -PercentComplete 100
}
function Wait-ForSafeguardOnlineStatus
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$false)]
        [string]$Appliance,
        [Parameter(Mandatory=$false)]
        [switch]$Insecure,
        [Parameter(Mandatory=$false)]
        [int]$Version,
        [Parameter(Mandatory=$false)]
        [int]$Timeout = 600
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    Wait-ForSafeguardStatus -Appliance $Appliance -Insecure:$Insecure -Timeout $Timeout -DesiredStatus "Online" -Version $Version
    Write-Host "Safeguard is back online."
}

function Wait-ForSessionModuleState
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
        [string]$ContainerState,
        [Parameter(Mandatory=$false,Position=1)]
        [string]$ModuleState,
        [Parameter(Mandatory=$false,Position=2)]
        [int]$Timeout = 180
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:StartTime = (Get-Date)
    if ($ContainerState -and $ModuleState)
    {
        $local:DesiredStatus = "$ContainerState, $ModuleState"
    }
    elseif ($ContainerState)
    {
        $local:DesiredStatus = "$ContainerState, Any"
    }
    elseif ($ModuleState)
    {
        $local:DesiredStatus = "Any, $ModuleState"
    }
    else
    {
        $local:DesiredStatus = "Any, Any"
    }
    $local:StatusString = "Unreachable, Unreachable"
    $local:TimeElapsed = 4
    do {
        Write-Progress -Activity "Waiting for Session Module Status: $($local:DesiredStatus)" -Status "Current: $($local:StatusString)" -PercentComplete (($local:TimeElapsed / $Timeout) * 100)
        try
        {
            $local:StateFound = $false
            $local:Status = (Get-SafeguardSessionContainerStatus -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure)
            $local:StatusString = "$($local:Status.SessionContainerState), $($local:Status.SessionModuleState)"
            if ($ContainerState -and $ModuleState)
            {
                $local:StateFound = ($local:Status.SessionContainerState -eq $ContainerState -and $local:Status.SessionModuleState -eq $ModuleState)
            }
            elseif ($ContainerState)
            {
                $local:StateFound = ($local:Status.SessionContainerState -eq $ContainerState)
            }
            elseif ($ModuleState)
            {
                $local:StateFound = ($local:Status.SessionModuleState -eq $ModuleState)
            }
            else
            {
                $local:StateFound = $true
            }
        }
        catch
        {
            $local:StatusString = "Unreachable, Unreachable"
        }
        Start-Sleep 2
        $local:TimeElapsed = (((Get-Date) - $local:StartTime).TotalSeconds)
        if ($local:TimeElapsed -gt $Timeout)
        {
            throw "Timed out waiting for Session Module Status, timeout was $Timeout seconds"
        }
    } until ($local:StateFound)
    Write-Progress -Activity "Waiting for Session Module Status: $($local:DesiredStatus)" -Status "Current: $($local:StatusString)" -PercentComplete 100
}

function Wait-ForClusterOperation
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
        [int]$Timeout = 600
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:StartTime = (Get-Date)
    $local:Status = "Unknown"
    $local:TimeElapsed = 10
    do {
        Write-Progress -Activity "Waiting for cluster operation to finish" -Status "Cluster Operation: $($local:Status)" -PercentComplete (($local:TimeElapsed / $Timeout) * 100)
        try
        {
            $local:Status = (Invoke-SafeguardMethod -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure Core GET "Cluster/Status").Operation
        }
        catch {}
        Start-Sleep 2
        $local:TimeElapsed = (((Get-Date) - $local:StartTime).TotalSeconds)
        if ($local:TimeElapsed -gt $Timeout)
        {
            throw "Timed out waiting for cluster operation to finish, timeout was $Timeout seconds"
        }
    } until ($local:Status -eq "None")
    Write-Progress -Activity "Waiting for cluster operation to finish" -Status "Current: $($local:Status)" -PercentComplete 100
    Write-Host "Safeguard cluster operation completed...~$($local:TimeElapsed) seconds"
}

function Wait-ForPatchDistribution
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
        [int]$Timeout = 600
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:TimeElapsed = 0

    if ((Invoke-SafeguardMethod -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure Core GET "Cluster/Members").Count -gt 1)
    {
        $local:StartTime = (Get-Date)
        $local:Status = "Unknown"
        $local:TimeElapsed = 10
        do {
            Write-Progress -Activity "Waiting for patch distribution" -Status "Cluster Operation: $($local:Status)" -PercentComplete (($local:TimeElapsed / $Timeout) * 100)
            try
            {
                $local:Members = (Invoke-SafeguardMethod -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure Core GET "Cluster/Status/PatchDistribution").Members
                $local:StagingStatuses = ($local:Members.StagingStatus | Sort-Object)
                $local:Status = $local:StagingStatuses -join ","
            }
            catch {}
            Start-Sleep 2
            $local:TimeElapsed = (((Get-Date) - $local:StartTime).TotalSeconds)
            if ($local:TimeElapsed -gt $Timeout)
            {
                throw "Timed out waiting for cluster operation to finish, timeout was $Timeout seconds"
            }
        } until (@($local:StagingStatuses | Select-Object -Unique).Count -eq 1 -and $local:StagingStatuses[0] -eq "Staged")
        Write-Progress -Activity "Waiting for patch distribution" -Status "Current: $($local:Status)" -PercentComplete 100
    }
    Write-Host "Safeguard patch distribution completed...~$($local:TimeElapsed) seconds"
}

function Resolve-SafeguardAssetOrDirectoryId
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
        [AllowEmptyString()]
        [object]$Asset
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Id = ConvertTo-ResolverId $Asset
    if ($null -ne $local:Id)
    {
        Import-Module -Name "$PSScriptRoot\assets.psm1" -Scope Local
        return (Resolve-SafeguardAssetId -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure $local:Id)
    }
    $local:Name = Assert-ResolverName $Asset -Noun "asset or directory"

    try
    {
        Import-Module -Name "$PSScriptRoot\assets.psm1" -Scope Local
        Resolve-SafeguardAssetId -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure $local:Name
    }
    catch [System.Management.Automation.ItemNotFoundException]
    {
        Write-Verbose "Unable to resolve to asset ID, trying directories"
        try
        {
            Import-Module -Name "$PSScriptRoot\directories.psm1" -Scope Local
            Resolve-SafeguardDirectoryId -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure $local:Name
        }
        catch [System.Management.Automation.ItemNotFoundException]
        {
            throw (New-Object System.Management.Automation.ItemNotFoundException "Unable to find asset or directory matching '$($local:Name)'")
        }
    }
}

function Resolve-SafeguardAccountIdWithoutAssetId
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
        [AllowEmptyString()]
        [object]$Account
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    Import-Module -Name "$PSScriptRoot\assets.psm1" -Scope Local
    # Directory resolvers pass IDs through, so only names fall back to directories.
    if ($null -ne (ConvertTo-ResolverId $Account))
    {
        return (Resolve-SafeguardAssetAccountId -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure $Account)
    }
    try
    {
        Resolve-SafeguardAssetAccountId -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure $Account
    }
    catch [System.Management.Automation.ItemNotFoundException]
    {
        Write-Verbose "Unable to resolve to asset account ID, trying directories"
        $local:AssetError = $_
        try
        {
            Import-Module -Name "$PSScriptRoot\directories.psm1" -Scope Local
            Resolve-SafeguardDirectoryAccountId -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure $Account
        }
        catch [System.Management.Automation.ItemNotFoundException]
        {
            throw $local:AssetError
        }
    }
}

function Resolve-SafeguardAccountIdWithAssetId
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
        [int]$AssetId,
        [Parameter(Mandatory=$true,Position=1)]
        [AllowEmptyString()]
        [object]$Account
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    Import-Module -Name "$PSScriptRoot\assets.psm1" -Scope Local
    # Directory resolvers pass IDs through, so only names fall back to directories.
    if ($null -ne (ConvertTo-ResolverId $Account))
    {
        return (Resolve-SafeguardAssetAccountId -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure -AssetId $AssetId $Account)
    }
    try
    {
        Resolve-SafeguardAssetAccountId -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure -AssetId $AssetId $Account
    }
    catch [System.Management.Automation.ItemNotFoundException]
    {
        Write-Verbose "Unable to resolve to asset account ID, trying directories"
        $local:AssetError = $_
        try
        {
            Import-Module -Name "$PSScriptRoot\directories.psm1" -Scope Local
            Resolve-SafeguardDirectoryAccountId -Appliance $Appliance -AccessToken $AccessToken -Insecure:$Insecure -DirectoryId $AssetId $Account
        }
        catch [System.Management.Automation.ItemNotFoundException]
        {
            throw $local:AssetError
        }
    }
}

function Resolve-ReasonCodeId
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
        [AllowEmptyString()]
        [object]$ReasonCode
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:Id = ConvertTo-ResolverId $ReasonCode
    if ($null -ne $local:Id) { return $local:Id }
    $local:Name = Assert-ResolverName $ReasonCode -Noun "reason code"
    (Find-ResolverMatch -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure -Name $local:Name `
        -RelativeUrl "ReasonCodes" -Field "Name" -Noun "reason code" -Nouns "reason codes").Id
}

function Resolve-DomainNameFromIdentityProvider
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
        [object]$IdentityProvider
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:DirectoryIdentityProvider = (Get-SafeguardDirectoryIdentityProvider -AccessToken $AccessToken -Appliance $Appliance -Insecure:$Insecure $IdentityProvider)
    if ($local:DirectoryIdentityProvider)
    {
        $local:Domains = $local:DirectoryIdentityProvider.DirectoryProperties.Domains
        if ($null -eq $local:Domains) # backwards compat
        {
            $local:Domains = $local:DirectoryIdentityProvider.Domains
        }
        if (-not ($local:Domains -is [array]))
        {
            $local:DomainName = $local:Domains.DomainName
        }
        else
        {
            if ($local:Domains.Count -eq 1)
            {
                $local:DomainName = $local:Domains[0].DomainName
            }
            elseif ($local:Domains | Where-Object { $_.DomainName -ieq $IdentityProvider })
            {
                $local:DomainName = ($local:Domains | Where-Object { $_.DomainName -ieq $IdentityProvider }).DomainName
            }
            else
            {
                Write-Host "Domains in Directory ($IdentityProvider):"
                Write-Host "["
                for ($local:i = 0; $local:i -lt $local:Domains.Count; $local:i++)
                {
                    Write-Host ("    {0,3} - {1}" -f $local:i, $local:Domains[$local:i].DomainName)
                }
                Write-Host "]"
                $local:DomainNameIndex = (Read-Host "Select a DomainName by number")
                $local:DomainName = $local:Domains[$local:DomainNameIndex].DomainName
            }
        }
        $local:DomainName
    }
}

# Helper function for formatting dates (useful for passing to audit log query parameters)
function Format-UtcDateTimeAsString
{
    [CmdletBinding()]
    [OutputType([string])]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [DateTime]$DateTime
    )

    "$($DateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"))"
}
function Format-DateTimeAsString
{
    [CmdletBinding()]
    [OutputType([string])]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [DateTime]$DateTime
    )

    "$($DateTime.ToString("yyyy-MM-ddTHH:mm:sszzz"))"
}
# Helper function to get begin time for audit log
function Get-EntireAuditLogStartDateAsString
{
    [CmdletBinding()]
    Param(
    )

    Format-DateTimeAsString ((Get-Date -Month 1 -Day 1 -Year 2017 -Hour 0 -Minute 0 -Second 0).ToUniversalTime())
}
# Helper function to determine the IPv6 address of the VPN adapter
function Get-VpnIpv6Address
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [string]$ApplianceId
    )

    if ($ApplianceId.Length -eq 12)
    {
        # Hardware
        $local:Bytes = ($ApplianceId -replace '^0x', '' -split "(?<=\G\w{2})(?=\w{2})" | ForEach-Object { [Convert]::ToByte( $_, 16 ) })
        $local:Bytes[0] = $local:Bytes[0] -bor 0x02
        $local:Bytes += $local:Bytes[4]
        $local:Bytes += $local:Bytes[5]
        $local:Bytes[5] = $local:Bytes[3]
        $local:Bytes[4] = 0xfe
        $local:Bytes[3] = 0xff
    }
    else
    {
        # VM
        $local:Bytes = ($ApplianceId.Substring(0,16) -replace '^0x', '' -split "(?<=\G\w{2})(?=\w{2})" | ForEach-Object { [Convert]::ToByte( $_, 16 ) })
        $local:Bytes[0] = $local:Bytes[0] -band 0xfd
    }

    ("fd70:616e:6761:6561:" + [System.BitConverter]::ToString($local:Bytes).Replace("-","").Insert(12,":").Insert(8,":").Insert(4,":")).ToLower()
}
