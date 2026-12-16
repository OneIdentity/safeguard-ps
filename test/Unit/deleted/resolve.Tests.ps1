# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath deleted | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'deleted'; Resolver = 'Resolve-SafeguardDeletedAssetId'; Path = 'Deleted/Assets'; Fields = @('Name', 'NetworkAddress')
       Noun = 'deleted asset'; Nouns = 'deleted assets' }
    @{ Module = 'deleted'; Resolver = 'Resolve-SafeguardDeletedAssetAccountId'; Path = 'Deleted/AssetAccounts'; Fields = @('Name')
       Noun = 'deleted asset account'; Nouns = 'deleted asset accounts' }
    @{ Module = 'deleted'; Resolver = 'Resolve-SafeguardDeletedUserId'; Path = 'Deleted/Users'; Fields = @('Name', 'DisplayName')
       Noun = 'deleted user'; Nouns = 'deleted users' }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}
