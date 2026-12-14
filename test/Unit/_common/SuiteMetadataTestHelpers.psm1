Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) '_contract\ContractTestHelpers.psm1')

function Get-SgPsSuiteMetadataInventory {
    <#
    .SYNOPSIS
        Read suite metadata and literal Safeguard command references without executing suites.
    .PARAMETER Path
        Suite directory or file. Defaults to the checkout's integration suites.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Path
    )

    $inventory = Get-SgPsContractInventory
    $commandModules = @{}
    foreach ($name in $inventory.FunctionIndex.Keys) {
        $commandModules[$name] = @($inventory.FunctionIndex[$name].Module |
            ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_) } | Sort-Object -Unique)
    }
    foreach ($alias in $inventory.Aliases) {
        if ($alias.Name -and $commandModules.ContainsKey($alias.Target)) {
            $commandModules[$alias.Name] = $commandModules[$alias.Target]
        }
    }

    if (-not $Path) {
        $Path = Join-Path (Split-Path -Parent $inventory.SourceRoot) 'test\Suites'
    }
    foreach ($file in Get-ChildItem -LiteralPath $Path -Filter 'Suite-*.ps1' | Sort-Object Name) {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName,
            [ref]$tokens, [ref]$errors)
        $definition = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.HashtableAst] -and
            @($node.KeyValuePairs.Item1.Value) -contains 'Execute'
        }, $false)
        $metadata = @{ SetupModules = @() }
        if ($definition) {
            foreach ($pair in $definition.KeyValuePairs) {
                if ($pair.Item1.Value -in 'Modules', 'SetupModules', 'Requires', 'Tags') {
                    $metadata[$pair.Item1.Value] = @($pair.Item2.SafeGetValue())
                }
            }
        }

        # Exact string literals also cover commands passed to paging helpers or invoked with &.
        $commands = @($ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
            $node.Value -match '^(?:[^\\]+\\)?[A-Za-z]+-Safeguard\w+$'
        }, $true) | ForEach-Object { ($_.Value -split '\\')[-1] } | Sort-Object -Unique)
        $calls = foreach ($command in $commands) {
            [pscustomobject]@{ Command = $command; Modules = @($commandModules[$command]) }
        }
        [pscustomobject]@{
            Name = $file.BaseName -replace '^Suite-', ''
            Path = $file.FullName
            Metadata = $metadata
            ParseErrors = @($errors)
            Calls = @($calls)
        }
    }
}

Export-ModuleMember -Function Get-SgPsSuiteMetadataInventory
