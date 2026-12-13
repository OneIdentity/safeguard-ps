$script:SourceRoot = Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))) 'src'
$script:AllowlistPath = Join-Path $PSScriptRoot 'ContractAllowlist.psd1'
$script:Inventory = $null
$script:ViolationCache = @{}

$script:ErrorActionPattern = 'if\s*\(\s*-not\s+\$PSBoundParameters\.ContainsKey\(\s*["'']ErrorAction["'']\s*\)\s*\)\s*\{\s*\$ErrorActionPreference\s*=\s*["'']Stop["'']\s*;?\s*\}'
$script:VerbosePattern = 'if\s*\(\s*-not\s+\$PSBoundParameters\.ContainsKey\(\s*["'']Verbose["'']\s*\)\s*\)\s*\{\s*\$VerbosePreference\s*=\s*\$PSCmdlet\.GetVariableValue\(\s*["'']VerbosePreference["'']\s*\)\s*;?\s*\}'

# Token kinds and AST types that exist only in PowerShell 7. Compared by name so this
# module still loads on Windows PowerShell 5.1, where the parser rejects them outright.
$script:Ps7TokenKinds = @('QuestionQuestion', 'QuestionQuestionEquals', 'QuestionDot', 'QuestionLBracket',
    'AndAnd', 'OrOr')
$script:Ps7AstTypes = @('TernaryExpressionAst', 'PipelineChainAst')

$script:SectionProducer = [ordered]@{
    ManifestFile = 'Get-SgPsManifestViolation'
    ManifestExport = 'Get-SgPsManifestViolation'
    ManifestAlias = 'Get-SgPsManifestViolation'
    DuplicateFunction = 'Get-SgPsManifestViolation'
    UnexportedFunction = 'Get-SgPsManifestViolation'
    Help = 'Get-SgPsHelpViolation'
    UnapprovedVerb = 'Get-SgPsNamingViolation'
    NounPrefix = 'Get-SgPsNamingViolation'
    PluralNoun = 'Get-SgPsNamingViolation'
    MissingBoilerplate = 'Get-SgPsBoilerplateViolation'
    BoilerplateOutsideBegin = 'Get-SgPsBoilerplateViolation'
    ConvertToJsonDepth = 'Get-SgPsConvertToJsonViolation'
    NonAscii = 'Get-SgPsSourceCompatibilityViolation'
    ParseError = 'Get-SgPsSourceCompatibilityViolation'
    Ps7Syntax = 'Get-SgPsSourceCompatibilityViolation'
}

function Get-SgPsContractAllowlist {
    <#
    .SYNOPSIS
        Load the contract allowlist, keyed by contract section.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    Import-PowerShellDataFile -LiteralPath $script:AllowlistPath
}

function Get-SgPsContractSectionName {
    <#
    .SYNOPSIS
        Get every contract section name; the allowlist declares each one plus DynamicModule.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $script:SectionProducer.Keys | ForEach-Object { $_ }
}

function Get-SgPsContractInventory {
    <#
    .SYNOPSIS
        Parse the module manifest and every src script file once per session.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    if ($null -ne $script:Inventory) {
        return $script:Inventory
    }

    $manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $script:SourceRoot 'safeguard-ps.psd1')
    $allowlist = Get-SgPsContractAllowlist
    $loadedNames = @($manifest.RootModule) + @($manifest.NestedModules)

    $files = foreach ($item in Get-ChildItem -LiteralPath $script:SourceRoot -File | Sort-Object Name) {
        if ($item.Extension -notin '.ps1', '.psm1', '.psd1', '.ps1xml') {
            continue
        }
        $ast = $null
        $tokens = $null
        $errors = $null
        if ($item.Extension -ne '.ps1xml') {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($item.FullName, [ref]$tokens,
                [ref]$errors)
        }
        $functions = @()
        if ($item.Extension -eq '.psm1') {
            $functions = @($ast.EndBlock.Statements |
                Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] })
        }
        [pscustomobject]@{
            Name = $item.Name
            Path = $item.FullName
            Extension = $item.Extension
            IsLoaded = $loadedNames -contains $item.Name
            IsDynamic = $allowlist.DynamicModule.ContainsKey($item.Name)
            Ast = $ast
            Tokens = @($tokens)
            ParseErrors = @($errors)
            Functions = $functions
        }
    }
    $modules = @($files | Where-Object Extension -eq '.psm1')

    $functionIndex = @{}
    foreach ($file in $modules) {
        foreach ($function in $file.Functions) {
            if (-not $functionIndex.ContainsKey($function.Name)) {
                $functionIndex[$function.Name] = [System.Collections.Generic.List[object]]::new()
            }
            $functionIndex[$function.Name].Add([pscustomobject]@{ Module = $file.Name; Ast = $function; File = $file })
        }
    }

    $exportDefinition = [ordered]@{}
    foreach ($name in $manifest.FunctionsToExport) {
        if ($functionIndex.ContainsKey($name)) {
            $definition = $functionIndex[$name] | Where-Object { $_.File.IsLoaded } | Select-Object -First 1
            if ($definition) {
                $exportDefinition[$name] = $definition
            }
        }
    }

    $aliases = foreach ($file in $modules) {
        $commands = $file.Ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst] -and
                $node.GetCommandName() -in 'New-Alias', 'Set-Alias'
            }, $true)
        foreach ($command in $commands) {
            $bound = [System.Management.Automation.Language.StaticParameterBinder]::BindCommand($command, $true)
            $aliasName = $null
            $target = $null
            if ($bound.BoundParameters.ContainsKey('Name')) { $aliasName = $bound.BoundParameters['Name'].ConstantValue }
            if ($bound.BoundParameters.ContainsKey('Value')) { $target = $bound.BoundParameters['Value'].ConstantValue }
            [pscustomobject]@{
                Name = $aliasName
                Target = $target
                Module = $file.Name
                Line = $command.Extent.StartLineNumber
            }
        }
    }

    $script:Inventory = [pscustomobject]@{
        SourceRoot = $script:SourceRoot
        Manifest = $manifest
        Allowlist = $allowlist
        Files = @($files)
        FunctionIndex = $functionIndex
        ExportDefinition = $exportDefinition
        Aliases = @($aliases)
    }
    $script:Inventory
}

function Get-SgPsContractModuleName {
    <#
    .SYNOPSIS
        Get every src script file name, for per-module test cases.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    (Get-SgPsContractInventory).Files | Where-Object Extension -in '.ps1', '.psm1' |
        Select-Object -ExpandProperty Name
}

function Get-SgPsContractFileName {
    <#
    .SYNOPSIS
        Get every src file subject to source compatibility checks.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    (Get-SgPsContractInventory).Files | Select-Object -ExpandProperty Name
}

function New-SgPsContractViolation {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string]$Section,
        [Parameter(Mandatory)]
        [string]$Module,
        [Parameter(Mandatory)]
        [string]$Key,
        [Parameter(Mandatory)]
        [string]$Message
    )

    [pscustomobject]@{ Section = $Section; Module = $Module; Key = $Key; Message = $Message }
}

function Get-SgPsManifestViolation {
    [CmdletBinding()]
    param()

    $inventory = Get-SgPsContractInventory
    $manifest = $inventory.Manifest
    $exports = @($manifest.FunctionsToExport)
    $root = [string]$manifest.RootModule

    foreach ($name in @($manifest.RootModule) + @($manifest.NestedModules) + @($manifest.FormatsToProcess)) {
        if (-not (Test-Path -LiteralPath (Join-Path $inventory.SourceRoot $name) -PathType Leaf)) {
            New-SgPsContractViolation -Section 'ManifestFile' -Module $root -Key $name `
                -Message "Manifest references missing file '$name'"
        }
    }
    foreach ($file in $inventory.Files | Where-Object { $_.Extension -eq '.psm1' -and -not $_.IsLoaded -and -not $_.IsDynamic }) {
        New-SgPsContractViolation -Section 'ManifestFile' -Module $file.Name -Key $file.Name `
            -Message "$($file.Name) is not the root module, a nested module, or an allowlisted DynamicModule"
    }

    foreach ($group in $exports | Group-Object | Where-Object Count -gt 1) {
        New-SgPsContractViolation -Section 'ManifestExport' -Module $root -Key $group.Name `
            -Message "FunctionsToExport lists $($group.Name) $($group.Count) times"
    }
    foreach ($name in $exports | Select-Object -Unique) {
        if (-not $inventory.ExportDefinition.Contains($name)) {
            New-SgPsContractViolation -Section 'ManifestExport' -Module $root -Key $name `
                -Message "FunctionsToExport lists $name, which no root or nested module defines"
        }
    }

    foreach ($name in $inventory.FunctionIndex.Keys) {
        $modules = @($inventory.FunctionIndex[$name] | Select-Object -ExpandProperty Module -Unique)
        if ($modules.Count -gt 1) {
            New-SgPsContractViolation -Section 'DuplicateFunction' -Module $modules[0] -Key $name `
                -Message "$name is defined in more than one module: $($modules -join ', ')"
        }
        # Resolve-Safeguard* helpers are internal by convention.
        if ($name -match '^[A-Za-z]+-Safeguard' -and $name -notmatch '^Resolve-Safeguard' -and $exports -notcontains $name) {
            foreach ($module in $modules) {
                New-SgPsContractViolation -Section 'UnexportedFunction' -Module $module -Key $name `
                    -Message "$name in $module looks public but is not in FunctionsToExport"
            }
        }
    }

    $declared = @($manifest.AliasesToExport)
    $defined = @($inventory.Aliases | Select-Object -ExpandProperty Name)
    foreach ($alias in $inventory.Aliases) {
        if (-not $alias.Name -or -not $alias.Target) {
            New-SgPsContractViolation -Section 'ManifestAlias' -Module $alias.Module -Key "$($alias.Module):$($alias.Line)" `
                -Message "$($alias.Module):$($alias.Line) defines an alias without a constant -Name and -Value"
            continue
        }
        if ($declared -notcontains $alias.Name) {
            New-SgPsContractViolation -Section 'ManifestAlias' -Module $alias.Module -Key $alias.Name `
                -Message "Alias $($alias.Name) is defined in $($alias.Module) but not listed in AliasesToExport"
        }
        if ($exports -notcontains $alias.Target) {
            New-SgPsContractViolation -Section 'ManifestAlias' -Module $alias.Module -Key $alias.Name `
                -Message "Alias $($alias.Name) targets $($alias.Target), which is not an exported function"
        }
    }
    foreach ($name in $declared) {
        if ($defined -notcontains $name) {
            New-SgPsContractViolation -Section 'ManifestAlias' -Module $root -Key $name `
                -Message "AliasesToExport lists $name, which no module defines with New-Alias"
        }
    }
}

function Get-SgPsHelpViolation {
    [CmdletBinding()]
    param()

    foreach ($definition in (Get-SgPsContractInventory).ExportDefinition.Values) {
        $name = $definition.Ast.Name
        $help = $definition.Ast.GetHelpContent()
        $missing = @()
        if ($null -eq $help) {
            $missing = @('comment-based help')
        }
        else {
            if ([string]::IsNullOrWhiteSpace($help.Synopsis)) { $missing += 'Synopsis' }
            if ([string]::IsNullOrWhiteSpace($help.Description)) { $missing += 'Description' }
            if (@($help.Examples | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -eq 0) {
                $missing += 'Example'
            }
        }
        if ($missing) {
            New-SgPsContractViolation -Section 'Help' -Module $definition.Module -Key $name `
                -Message "$name is missing $($missing -join ', ')"
        }
    }
}

function Get-SgPsNamingViolation {
    [CmdletBinding()]
    param()

    $inventory = Get-SgPsContractInventory
    $verbs = @(Get-Verb | Select-Object -ExpandProperty Verb)
    $items = @(foreach ($definition in $inventory.ExportDefinition.Values) {
            [pscustomobject]@{ Name = $definition.Ast.Name; Module = $definition.Module; Kind = 'Function' }
        }) + @(foreach ($alias in $inventory.Aliases | Where-Object Name) {
            [pscustomobject]@{ Name = $alias.Name; Module = $alias.Module; Kind = 'Alias' }
        })

    foreach ($item in $items) {
        $verb, $noun = $item.Name -split '-', 2
        if ($verbs -notcontains $verb) {
            New-SgPsContractViolation -Section 'UnapprovedVerb' -Module $item.Module -Key $item.Name `
                -Message "$($item.Kind) $($item.Name) uses unapproved verb '$verb'"
        }
        if ("$noun" -cnotlike 'Safeguard*') {
            New-SgPsContractViolation -Section 'NounPrefix' -Module $item.Module -Key $item.Name `
                -Message "$($item.Kind) $($item.Name) noun does not start with 'Safeguard'"
        }
        # A final PascalCase word ending in 's' is treated as plural unless it ends in
        # ss/us/is (Access, Status, Analysis) or is a known singular term.
        $lastWord = [regex]::Match("$noun", '[A-Z][^A-Z]*$').Value
        if ($lastWord -cmatch 's$' -and $lastWord -cnotmatch '(ss|us|is)$' -and $lastWord -cnotin 'Sps', 'Windows') {
            New-SgPsContractViolation -Section 'PluralNoun' -Module $item.Module -Key $item.Name `
                -Message "$($item.Kind) $($item.Name) appears to use a plural noun ('$lastWord')"
        }
    }
}

function Get-SgPsBoilerplateViolation {
    [CmdletBinding()]
    param()

    foreach ($definition in (Get-SgPsContractInventory).ExportDefinition.Values) {
        $name = $definition.Ast.Name
        $body = $definition.Ast.Body
        $text = $body.Extent.Text
        if ($text -notmatch $script:ErrorActionPattern -or $text -notmatch $script:VerbosePattern) {
            New-SgPsContractViolation -Section 'MissingBoilerplate' -Module $definition.Module -Key $name `
                -Message "$name is missing the standard ErrorAction/Verbose preference boilerplate"
            continue
        }
        if ($null -ne $body.BeginBlock -or $null -ne $body.ProcessBlock) {
            $beginText = ''
            if ($body.BeginBlock) { $beginText = $body.BeginBlock.Extent.Text }
            if ($beginText -notmatch $script:ErrorActionPattern -or $beginText -notmatch $script:VerbosePattern) {
                New-SgPsContractViolation -Section 'BoilerplateOutsideBegin' -Module $definition.Module -Key $name `
                    -Message "$name uses begin/process blocks but its boilerplate is not in begin{}"
            }
        }
    }
}

function Get-SgPsConvertToJsonViolation {
    [CmdletBinding()]
    param()

    foreach ($file in (Get-SgPsContractInventory).Files | Where-Object Extension -in '.ps1', '.psm1') {
        $commands = $file.Ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst] -and
                $node.GetCommandName() -eq 'ConvertTo-Json'
            }, $true)
        foreach ($command in $commands) {
            $bound = [System.Management.Automation.Language.StaticParameterBinder]::BindCommand($command, $true)
            if ($bound.BoundParameters.ContainsKey('Depth') -and "$($bound.BoundParameters['Depth'].ConstantValue)" -eq '100') {
                continue
            }
            $parent = $command.Parent
            while ($parent -and $parent -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) {
                $parent = $parent.Parent
            }
            $functionName = '<script>'
            if ($parent) { $functionName = $parent.Name }
            $commandText = ($command.Extent.Text -replace '\s+', ' ').Trim()
            New-SgPsContractViolation -Section 'ConvertToJsonDepth' -Module $file.Name `
                -Key "$($file.Name)|$functionName|$commandText" `
                -Message "$($file.Name):$($command.Extent.StartLineNumber) in $functionName does not pass -Depth 100: $commandText"
        }
    }
}

function Get-SgPsSourceCompatibilityViolation {
    [CmdletBinding()]
    param()

    foreach ($file in (Get-SgPsContractInventory).Files) {
        $bytes = [System.IO.File]::ReadAllBytes($file.Path)
        $start = 0
        if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
            $start = 3
        }
        $line = 1
        for ($i = $start; $i -lt $bytes.Length; $i++) {
            if ($bytes[$i] -eq 10) {
                $line++
            }
            elseif ($bytes[$i] -gt 127) {
                New-SgPsContractViolation -Section 'NonAscii' -Module $file.Name -Key "$($file.Name):$line" `
                    -Message ("{0}:{1} contains non-ASCII byte 0x{2:X2}" -f $file.Name, $line, $bytes[$i])
                while ($i + 1 -lt $bytes.Length -and $bytes[$i + 1] -ne 10) { $i++ }
            }
        }

        if ($null -eq $file.Ast) {
            continue
        }
        foreach ($parseError in $file.ParseErrors) {
            $errorLine = $parseError.Extent.StartLineNumber
            New-SgPsContractViolation -Section 'ParseError' -Module $file.Name -Key "$($file.Name):$errorLine" `
                -Message "$($file.Name):$errorLine does not parse: $($parseError.Message)"
        }
        foreach ($token in $file.Tokens) {
            if ($script:Ps7TokenKinds -contains $token.Kind.ToString()) {
                $tokenLine = $token.Extent.StartLineNumber
                New-SgPsContractViolation -Section 'Ps7Syntax' -Module $file.Name -Key "$($file.Name):$tokenLine" `
                    -Message "$($file.Name):$tokenLine uses PowerShell 7 operator '$($token.Text)'"
            }
        }
        $nodes = $file.Ast.FindAll({
                param($node)
                ($script:Ps7AstTypes -contains $node.GetType().Name) -or
                ($node -is [System.Management.Automation.Language.ScriptBlockAst] -and
                    $node.PSObject.Properties['CleanBlock'] -and $null -ne $node.CleanBlock)
            }, $true)
        foreach ($node in $nodes) {
            $nodeLine = $node.Extent.StartLineNumber
            $construct = $node.GetType().Name
            if ($node -is [System.Management.Automation.Language.ScriptBlockAst]) { $construct = 'clean block' }
            New-SgPsContractViolation -Section 'Ps7Syntax' -Module $file.Name -Key "$($file.Name):$nodeLine" `
                -Message "$($file.Name):$nodeLine uses PowerShell 7 syntax ($construct)"
        }
    }
}

function Get-SgPsContractViolation {
    <#
    .SYNOPSIS
        Get every violation in the given contract sections, before allowlist filtering.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string[]]$Section
    )

    foreach ($name in $Section) {
        if (-not $script:SectionProducer.Contains($name)) {
            throw "Unknown contract section '$name'."
        }
    }
    $producers = $Section | ForEach-Object { $script:SectionProducer[$_] } | Select-Object -Unique
    $violations = foreach ($producer in $producers) {
        if (-not $script:ViolationCache.ContainsKey($producer)) {
            $script:ViolationCache[$producer] = @(& $producer)
        }
        $script:ViolationCache[$producer]
    }
    $violations | Where-Object { $Section -contains $_.Section }
}

function Get-SgPsUnallowedViolation {
    <#
    .SYNOPSIS
        Get violation messages, optionally for one module, that the allowlist does not excuse.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string[]]$Section,
        [string]$Module
    )

    $allowlist = (Get-SgPsContractInventory).Allowlist
    $violations = Get-SgPsContractViolation -Section $Section
    if ($PSBoundParameters.ContainsKey('Module')) {
        $violations = $violations | Where-Object Module -eq $Module
    }
    $violations | Where-Object { -not $allowlist[$_.Section].ContainsKey($_.Key) } |
        Select-Object -ExpandProperty Message
}

function Get-SgPsStaleAllowlistEntry {
    <#
    .SYNOPSIS
        Get allowlist entries in the given sections that no longer match a violation.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string[]]$Section
    )

    $allowlist = (Get-SgPsContractInventory).Allowlist
    $violations = @(Get-SgPsContractViolation -Section $Section)
    foreach ($name in $Section) {
        $keys = @($violations | Where-Object Section -eq $name | Select-Object -ExpandProperty Key)
        foreach ($entry in $allowlist[$name].Keys) {
            if ($keys -notcontains $entry) {
                "$name allowlist entry '$entry' no longer matches a violation; remove it"
            }
        }
    }
}

function Assert-SgPsNoContractViolation {
    <#
    .SYNOPSIS
        Fail with every message listed when any contract violation remains.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]]$Violation
    )

    $messages = @($Violation | Where-Object { $_ })
    if ($messages.Count -gt 0) {
        throw ("{0} contract violation(s):`n  {1}" -f $messages.Count, ($messages -join "`n  "))
    }
}

Export-ModuleMember -Function Get-SgPsContractAllowlist, Get-SgPsContractSectionName, Get-SgPsContractInventory,
    Get-SgPsContractModuleName, Get-SgPsContractFileName, Get-SgPsContractViolation, Get-SgPsUnallowedViolation,
    Get-SgPsStaleAllowlistEntry, Assert-SgPsNoContractViolation
