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
        $findCommands = {
            param($Ast)
            @($Ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
                $node.Value -match '^(?:[^\\]+\\)?(?:[A-Za-z]+-Safeguard\w+|Test-SgPsSkip)$'
            }, $true) | ForEach-Object { ($_.Value -split '\\')[-1] })
        }
        $commands = @(& $findCommands $ast)
        # Suite helper modules beside the suite count as part of each suite that names them.
        $helperNames = @($ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
            $node.Value -match '\.psm1$'
        }, $true) | ForEach-Object { Split-Path -Leaf $_.Value } | Sort-Object -Unique)
        $helpers = @()
        foreach ($helperName in $helperNames) {
            $helperPath = Join-Path $file.DirectoryName $helperName
            if (Test-Path -LiteralPath $helperPath -PathType Leaf) {
                $helpers += $helperName
                $helperErrors = $null
                $helperAst = [System.Management.Automation.Language.Parser]::ParseFile($helperPath,
                    [ref]$null, [ref]$helperErrors)
                $errors = @($errors) + @($helperErrors)
                $commands += & $findCommands $helperAst
            }
        }
        $commands = @($commands | Sort-Object -Unique)
        $calls = foreach ($command in $commands) {
            [pscustomobject]@{ Command = $command; Modules = @($commandModules[$command]) }
        }
        [pscustomobject]@{
            Name = $file.BaseName -replace '^Suite-', ''
            Path = $file.FullName
            Metadata = $metadata
            ParseErrors = @($errors)
            Helpers = $helpers
            Calls = @($calls)
        }
    }
}

Export-ModuleMember -Function Get-SgPsSuiteMetadataInventory
