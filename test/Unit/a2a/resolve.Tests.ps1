# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath a2a | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'a2a'; Resolver = 'Resolve-SafeguardA2aId'; Path = 'A2ARegistrations'; Fields = @('AppName', 'CertificateUser')
       Noun = 'A2A registration'; Nouns = 'A2A registrations' }
    @{ Module = 'a2a'; Resolver = 'Resolve-SafeguardA2aAccountId'; Path = 'A2ARegistrations/5/RetrievableAccounts'; Fields = @('AccountName')
       IdProperty = 'AccountId'; Verb = 'named'; Noun = 'A2A account'; Nouns = 'A2A accounts'
       Invoke = { param($Value) Resolve-SafeguardA2aAccountId 5 $Value } }
    @{ Module = 'a2a'; Resolver = 'Resolve-SafeguardA2aAccountId -Asset'; Path = 'A2ARegistrations/5/RetrievableAccounts'; Fields = @('AccountName')
       IdProperty = 'AccountId'; Verb = 'named'; Noun = 'A2A account'; Nouns = 'A2A accounts'
       Prefilter = "AssetName ieq 'O\'Neil'"; Scope = " on asset 'O'Neil'"
       Invoke = { param($Value) Resolve-SafeguardA2aAccountId 5 $Value -Asset "O'Neil" } }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}
