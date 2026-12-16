# Copyright (c) 2026 One Identity LLC. All rights reserved.
# Shared resolver contract cases. Dot-source inside a Describe or Context that runs -ForEach over
# resolver specs with these keys:
#   Module      Module whose Invoke-SafeguardMethod calls are mocked.
#   Resolver    Display name; its first word is the command for the default Invoke.
#   Invoke      Optional scriptblock taking the value to resolve; defaults to & $Resolver $Value @Arguments.
#   Arguments   Optional extra arguments for the default Invoke.
#   Path        Collection queried by name.
#   Fields      Name lookup fields, in precedence order (dotted paths allowed).
#   Prefilter   Optional filter condition ANDed before each field condition and sent with a q search.
#   Noun/Nouns  Singular and plural nouns used in messages.
#   SpecifyNoun Optional noun in "specify the <noun> by Id"; defaults to Noun.
#   Verb        Optional 'named' or 'matching'; defaults to 'named' only for a lone Name field.
#   Scope       Optional message suffix such as " in asset partition (Id=3)".
#   IdProperty  Optional result property holding the ID (dotted path allowed); defaults to Id.
#   NoIdPassThrough  Set when the resolver must read the object for an ID.
#   Extra       Optional properties added to every name lookup result.
#   Hint        Optional ambiguity clause; defaults to "specify the <SpecifyNoun> by Id".
#   Qualify     Optional format string that wraps the name, such as 'corp\{0}'; messages show the bare name and Scope.
#   AmbiguousMessage  Optional full ambiguity message, with <name> standing for the name.

BeforeEach {
    Set-SgPsUnitSession
    Mock Invoke-SafeguardMethod -ModuleName $Module {
        Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
    }
    $script:RequestMock = New-SgPsUnitRequestMock @{}

    $script:Name = "O'Brien*"
    $script:Escaped = "O\'Brien\*"
    $script:Given = if ($Qualify) { $Qualify -f $script:Name } else { $script:Name }
    $script:Splat = if ($Arguments) { $Arguments } else { @{} }
    $script:Call = if ($Invoke) { $Invoke } else { { param($Value) & ($Resolver -split ' ')[0] $Value @script:Splat } }
    $script:Pre = if ($Prefilter) { "$Prefilter and " } else { '' }
    $script:VerbText = if ($Verb) { $Verb } elseif ($Fields.Count -eq 1 -and $Fields[0] -eq 'Name') { 'named' } else { 'matching' }
    $script:Specify = if ($SpecifyNoun) { $SpecifyNoun } else { $Noun }
    $script:HintText = if ($Hint) { $Hint } else { "specify the $($script:Specify) by Id" }
    $script:Article = if ($Noun -match '^[aeio]') { 'an' } else { 'a' }
    $script:IdPath = if ($IdProperty) { $IdProperty } else { 'Id' }
    $script:Result = {
        param([int]$Id, [string]$Field, [string]$Value)
        $values = @{ $Field = $Value }
        if ($Extra) { foreach ($key in $Extra.Keys) { $values[$key] = $Extra[$key] } }
        New-SgPsUnitResolverResult -Id $Id -IdProperty $script:IdPath -Values $values
    }
}

It 'passes through ID <Label> without a request' -Skip:([bool]$NoIdPassThrough) -TestCases @(
    @{ Label = '7'; Value = 7 }
    @{ Label = "'7'"; Value = '7' }
    @{ Label = 'object Id 7'; Value = [pscustomobject]@{ Id = 7; Name = 'ignored' } }
    @{ Label = "dictionary Id '7'"; Value = @{ Id = '7' } }
) {
    & $script:Call $Value | Should -Be 7
    $script:RequestMock.Requests.Count | Should -Be 0
}

It 'rejects non-positive ID <Label>' -TestCases @(
    @{ Label = '0'; Value = 0; Text = '0' }
    @{ Label = "'-3'"; Value = '-3'; Text = '-3' }
    @{ Label = 'object Id 0'; Value = [pscustomobject]@{ Id = 0 }; Text = '0' }
) {
    { & $script:Call $Value } | Should -Throw ([WildcardPattern]::Escape("Invalid $Noun Id '$Text'; specify a positive Id or a name"))
    $script:RequestMock.Requests.Count | Should -Be 0
}

It 'rejects a blank value <Label>' -TestCases @(
    @{ Label = 'empty'; Value = '' }
    @{ Label = 'whitespace'; Value = '  ' }
) {
    { & $script:Call $Value } | Should -Throw "Specify $($script:Article) $Noun by Id or name"
    $script:RequestMock.Requests.Count | Should -Be 0
}

It 'escapes the name and returns only the exact match from a single unwrapped result set' {
    $script:RequestMock = New-SgPsUnitRequestMock @{
        "Core GET $Path" = {
            & $script:Result 1 $Fields[0] "O'Brien* 2"
            & $script:Result 42 $Fields[0] "o'brien*"
        }
    }
    & $script:Call $script:Given | Should -Be 42
    $script:RequestMock.Requests.Count | Should -Be 1
    $parameters = $script:RequestMock.Requests[0].Parameters
    $parameters.filter | Should -BeExactly "$($script:Pre)$($Fields[0]) ieq '$($script:Escaped)'"
    if ($parameters.ContainsKey('fields')) {
        # The exact-match post-filter needs every matched field and the ID in the response.
        $returned = @($parameters.fields -split ',')
        foreach ($required in @($Fields) + $script:IdPath) { $returned | Should -Contain $required }
    }
}

It 'queries each field in order and reports no exact match' {
    $script:RequestMock = New-SgPsUnitRequestMock @{
        "Core GET $Path" = { param($Request) & $script:Result 1 $Fields[0] 'near match' }
    }
    $thrown = { & $script:Call $script:Given } |
        Should -Throw ([WildcardPattern]::Escape("Unable to find $Noun $($script:VerbText) '$($script:Name)'$Scope")) -PassThru
    # Wrappers that fall back to another collection catch only this type.
    $thrown.Exception | Should -BeOfType ([System.Management.Automation.ItemNotFoundException])
    $expected = @($Fields | ForEach-Object { "$($script:Pre)$_ ieq '$($script:Escaped)'" })
    @($script:RequestMock.Requests.Parameters.filter) | Should -Be $expected
}

It 'uses a later field when earlier fields have no exact match' -Skip:($Fields.Count -lt 2) {
    $script:RequestMock = New-SgPsUnitRequestMock @{
        "Core GET $Path" = {
            param($Request)
            if ($Request.Parameters.filter -like "*$($Fields[-1]) ieq*") { & $script:Result 43 $Fields[-1] $script:Name }
            else { & $script:Result 1 $Fields[0] 'near match' }
        }
    }
    & $script:Call $script:Given | Should -Be 43
    $script:RequestMock.Requests.Count | Should -Be $Fields.Count
}

It 'reports the count of exact matches' {
    $script:RequestMock = New-SgPsUnitRequestMock @{
        "Core GET $Path" = {
            & $script:Result 1 $Fields[0] $script:Name
            & $script:Result 2 $Fields[0] $script:Name.ToUpperInvariant()
        }
    }
    $expected = if ($AmbiguousMessage) { $AmbiguousMessage.Replace('<name>', $script:Name) }
                else { "Found 2 $Nouns $($script:VerbText) '$($script:Name)'$Scope; $($script:HintText)" }
    { & $script:Call $script:Given } | Should -Throw ([WildcardPattern]::Escape($expected))
}

It 'retries a rejected filter with one exact-matched q search' {
    $script:RequestMock = New-SgPsUnitRequestMock @{
        "Core GET $Path" = {
            param($Request)
            if (-not $Request.Parameters.q) { throw (New-SgPsUnitFilterRejection) }
            & $script:Result 1 $Fields[0] "O'Brien* 2"
            & $script:Result 44 $Fields[-1] $script:Name
        }
    }
    & $script:Call $script:Given | Should -Be 44
    $script:RequestMock.Requests.Count | Should -Be 2
    $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly $script:Name
    if ($Prefilter) { $script:RequestMock.Requests[1].Parameters.filter | Should -BeExactly $Prefilter }
    else { $script:RequestMock.Requests[1].Parameters.ContainsKey('filter') | Should -BeFalse }
}

It 'propagates other request errors without retrying' {
    $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { throw 'Forbidden' } }
    { & $script:Call $script:Given } | Should -Throw '*Forbidden*'
    $script:RequestMock.Requests.Count | Should -Be 1
}
