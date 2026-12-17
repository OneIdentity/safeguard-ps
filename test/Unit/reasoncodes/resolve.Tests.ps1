# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath reasoncodes | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}

Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'reasoncodes'; Resolver = 'Resolve-SafeguardReasonCodeId'; Path = 'ReasonCodes'; Fields = @('Name')
       Noun = 'reason code'; Nouns = 'reason codes' }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}
