# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath grouptag-utilities | ForEach-Object { Import-Module $_ }
}

Describe 'Dynamic rule value resolvers' {
    It '<Resolver> accepts <Value> case-insensitively' -TestCases @(
        @{ Resolver = 'Resolve-ObjectAttributeForAccount'; Value = 'assetname' }
        @{ Resolver = 'Resolve-ObjectAttributeForAccount'; Value = 'ObjectSid' }
        @{ Resolver = 'Resolve-ObjectAttributeForAsset'; Value = 'NETWORKADDRESS' }
        @{ Resolver = 'Resolve-LogicalJoinType'; Value = 'or' }
    ) {
        $parameter = if ($Resolver -eq 'Resolve-LogicalJoinType') { 'LogicalJoinType' } else { 'ObjectAttribute' }
        $arguments = @{ $parameter = $Value }
        & $Resolver @arguments | Should -BeExactly $Value
    }

    It '<Resolver> rejects <Value>' -TestCases @(
        @{ Resolver = 'Resolve-ObjectAttributeForAccount'; Value = 'NetworkAddress' }
        @{ Resolver = 'Resolve-ObjectAttributeForAsset'; Value = 'AssetName' }
        @{ Resolver = 'Resolve-LogicalJoinType'; Value = 'Xor' }
    ) {
        $parameter = if ($Resolver -eq 'Resolve-LogicalJoinType') { 'LogicalJoinType' } else { 'ObjectAttribute' }
        $arguments = @{ $parameter = $Value }
        { & $Resolver @arguments } | Should -Throw "*$Value*"
    }
}
