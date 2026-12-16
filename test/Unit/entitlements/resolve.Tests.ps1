# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath entitlements | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'entitlements'; Resolver = 'Resolve-SafeguardEntitlementId'; Path = 'Roles'; Fields = @('Name')
       Noun = 'entitlement'; Nouns = 'entitlements' }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe '<Resolver> -RequireExactName contract' -ForEach @(
    @{ Module = 'entitlements'; Resolver = 'Resolve-SafeguardEntitlementId'; Path = 'Roles'; Fields = @('Name')
       Noun = 'entitlement'; Nouns = 'entitlements'; Arguments = @{ RequireExactName = $true } }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}
