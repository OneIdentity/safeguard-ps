# Known exceptions to the contract tests in this folder. Every entry maps a violation key to the
# reason it is accepted. Remove an entry when the code is fixed; a stale entry fails the tests.
#
# Keys: function or alias name, except ConvertToJsonDepth ('<file>|<function>|<command text>' with
# whitespace collapsed) and the source checks ('<file>:<line>').
@{
    # src/*.psm1 files deliberately absent from NestedModules because cmdlets import them on demand.
    DynamicModule = @{
        'grouptag-utilities.psm1' = 'Imported with -Scope Local by groups.psm1 dynamic group cmdlets.'
    }

    ManifestFile = @{}

    ManifestExport = @{}

    ManifestAlias = @{}

    DuplicateFunction = @{
        'Resolve-SafeguardAssetId' = 'sg-utilities.psm1 wraps the assets.psm1 resolver with a directory fallback under the same name; each caller depends on its import scope.'
    }

    # Verb-Safeguard* functions that are internal helpers. Resolve-Safeguard* helpers are
    # internal by convention and are not listed.
    UnexportedFunction = @{
        'ConvertTo-SafeguardFilterStringLiteral' = 'Internal sg-utilities helper that escapes filter string literals.'
        'Get-SafeguardAssignmentCollection' = 'Internal sg-utilities helper that pages assignment collections.'
        'Get-SafeguardPrincipalFieldProjection' = 'Internal sg-utilities helper that builds principal field projections.'
        'New-SafeguardListQueryParameter' = 'Internal sg-utilities helper that builds list query parameters.'
        'Out-SafeguardExceptionIfPossible' = 'Internal sg-utilities helper that rethrows Web API errors.'
        'Split-SafeguardQualifiedName' = 'Internal sg-utilities helper that parses qualified names.'
        'Test-SafeguardMinVersionInternal' = 'Internal sg-utilities helper for appliance version checks.'
        'New-SafeguardUrl' = 'Internal root-module helper that builds Web API URLs.'
        'Get-SafeguardSslPreferences' = 'Internal sslhandling helper for TLS settings.'
        'Get-SafeguardTlsEnumName' = 'Internal sslhandling helper for TLS settings.'
        'Get-SafeguardTlsVersionSet' = 'Internal sslhandling helper for TLS settings.'
        'Get-SafeguardWebRequestPreference' = 'Internal sslhandling helper for TLS settings.'
        'Invoke-SafeguardA2aCredentialRetrieval' = 'Internal a2acallers helper shared by the A2A credential cmdlets.'
        'Invoke-SafeguardA2aMethodWithCertificate' = 'Internal a2acallers helper that sends certificate-authenticated requests.'
        'Select-SafeguardOwnerField' = 'Internal assets helper that shapes owner fields in request bodies.'
        'Get-SafeguardDirectoryAccountProjection' = 'Internal directories helper that builds directory account projections.'
        'Select-SafeguardDirectoryParentAccount' = 'Internal directories helper that filters directory parent accounts.'
        'Test-SafeguardDirectoryParentAsset' = 'Internal directories helper that tests for directory parent assets.'
        'Get-SafeguardGroup' = 'Internal groups helper behind the user, asset, and account group cmdlets.'
        'New-SafeguardGroup' = 'Internal groups helper behind the user, asset, and account group cmdlets.'
        'Edit-SafeguardGroup' = 'Internal groups helper behind the user, asset, and account group cmdlets.'
        'Remove-SafeguardGroup' = 'Internal groups helper behind the user, asset, and account group cmdlets.'
        'Test-SafeguardSecureSslRemoved' = 'Internal maintenance helper that detects the removed TLS 1.2 Only setting.'
        'Get-SafeguardProfileItem' = 'Internal passwordschedules helper behind the password profile item cmdlets.'
        'Copy-SafeguardProfileItem' = 'Internal passwordschedules helper behind the password profile item cmdlets.'
        'Rename-SafeguardProfileItem' = 'Internal passwordschedules helper behind the password profile item cmdlets.'
        'Remove-SafeguardProfileItem' = 'Internal passwordschedules helper behind the password profile item cmdlets.'
        'Get-SafeguardSshKeyProfileItem' = 'Internal sshkeyschedules helper behind the SSH key profile item cmdlets.'
        'Copy-SafeguardSshKeyProfileItem' = 'Internal sshkeyschedules helper behind the SSH key profile item cmdlets.'
        'Rename-SafeguardSshKeyProfileItem' = 'Internal sshkeyschedules helper behind the SSH key profile item cmdlets.'
        'Remove-SafeguardSshKeyProfileItem' = 'Internal sshkeyschedules helper behind the SSH key profile item cmdlets.'
        'Get-SafeguardAssignmentAccessPolicy' = 'Internal policies helper for policy assignment lookups.'
        'New-SafeguardAccessPolicyCopyPlan' = 'Internal policies helper behind Copy-SafeguardAccessPolicy.'
        'Invoke-SafeguardAccessPolicyCopyPlan' = 'Internal policies helper behind Copy-SafeguardAccessPolicy.'
        'Set-SafeguardAccessPolicyAuthoringInput' = 'Internal policies helper that applies access policy authoring parameters.'
        'Set-SafeguardRdpApplicationHostReference' = 'Internal policies helper that applies RDP application host references.'
        'Get-SafeguardSessionClusterInternal' = 'Internal sessionjoin helper for session cluster lookups.'
    }

    Help = @{}

    UnapprovedVerb = @{}

    NounPrefix = @{
        'Open-CsvInExcel' = 'Generic CSV utility exported by name since early releases; renaming breaks callers.'
    }

    PluralNoun = @{
        'Invoke-SafeguardShowRoutes' = 'Published cmdlet name; renaming breaks callers.'
        'Get-SafeguardPurgeSettings' = 'Published cmdlet name; renaming breaks callers.'
        'Update-SafeguardPurgeSettings' = 'Published cmdlet name; renaming breaks callers.'
        'Reset-SafeguardPurgeSettings' = 'Published cmdlet name; renaming breaks callers.'
        'Get-SafeguardDebugSettings' = 'Published cmdlet name; renaming breaks callers.'
        'Set-SafeguardDebugSettings' = 'Published cmdlet name; renaming breaks callers.'
    }

    MissingBoilerplate = @{
        'Get-SafeguardApplianceDnsName' = 'Predates the boilerplate convention.'
        'Test-SafeguardSpsFirmware' = 'Predates the boilerplate convention.'
        'Get-SafeguardClusterSummary' = 'Predates the boilerplate convention.'
        'Get-SafeguardA2aCredentialRetrievalInformation' = 'Predates the boilerplate convention.'
        'Clear-SafeguardA2aAccessRequestBrokerIpRestriction' = 'Predates the boilerplate convention.'
        'New-SafeguardUserImportTemplate' = 'Predates the boilerplate convention.'
        'Import-SafeguardUser' = 'Predates the boilerplate convention.'
        'New-SafeguardAssetImportTemplate' = 'Predates the boilerplate convention.'
        'Import-SafeguardAsset' = 'Predates the boilerplate convention.'
        'New-SafeguardAssetAccountImportTemplate' = 'Predates the boilerplate convention.'
        'Import-SafeguardAssetAccount' = 'Predates the boilerplate convention.'
        'New-SafeguardAssetAccountPasswordImportTemplate' = 'Predates the boilerplate convention.'
        'Import-SafeguardAssetAccountPassword' = 'Predates the boilerplate convention.'
        'New-SafeguardAssetAccountSshKeyImportTemplate' = 'Predates the boilerplate convention.'
        'Import-SafeguardAssetAccountSshKey' = 'Predates the boilerplate convention.'
        'Get-SafeguardCommand' = 'Management shell helper that predates the boilerplate convention.'
        'Get-SafeguardBanner' = 'Management shell helper that predates the boilerplate convention.'
    }

    # Pipeline functions with a process{} block and no begin{} block that apply the
    # boilerplate inside process{}.
    BoilerplateOutsideBegin = @{
        'Edit-SafeguardArchiveServer' = 'Applies the boilerplate in process{}; no begin{} block.'
        'Edit-SafeguardAsset' = 'Applies the boilerplate in process{}; no begin{} block.'
        'Edit-SafeguardAssetPartition' = 'Applies the boilerplate in process{}; no begin{} block.'
        'Edit-SafeguardDirectoryIdentityProvider' = 'Applies the boilerplate in process{}; no begin{} block.'
        'Edit-SafeguardDirectory' = 'Applies the boilerplate in process{}; no begin{} block.'
        'Add-SafeguardAccessPolicy' = 'Applies the boilerplate in process{}; no begin{} block.'
        'Edit-SafeguardAccessPolicy' = 'Applies the boilerplate in process{}; no begin{} block.'
        'Edit-SafeguardA2a' = 'Applies the boilerplate in process{}; no begin{} block.'
        'Edit-SafeguardEntitlement' = 'Applies the boilerplate in process{}; no begin{} block.'
    }

    ConvertToJsonDepth = @{
        'a2acallers.psm1|Invoke-SafeguardA2aMethodWithCertificate|ConvertTo-Json -InputObject $Headers' = 'Verbose logging of a flat header hashtable.'
        'grouptag-utilities.psm1|Convert-ConditionToString|ConvertTo-Json $Condition -Compress' = 'Error message text for a condition missing a required field.'
        'grouptag-utilities.psm1|Convert-ConditionGroupToString|ConvertTo-Json $ConditionGroup -Compress' = 'Error message text for a condition group missing a required field.'
        'maintenance.psm1|Send-PatchFile|ConvertTo-Json $local:JsonData' = 'Verbose logging of a flat upload status object.'
        'maintenance.psm1|Import-SafeguardBackup|ConvertTo-Json $local:JsonData' = 'Verbose logging of a flat upload status object.'
        'safeguard-ps.psm1|Invoke-WithoutBody|ConvertTo-Json -InputObject $Parameters' = 'Verbose logging of flat query parameters.'
        'safeguard-ps.psm1|Invoke-WithBody|ConvertTo-Json -InputObject $Parameters' = 'Verbose logging of flat query parameters.'
        'safeguard-ps.psm1|Invoke-SafeguardMethod|ConvertTo-Json -InputObject $local:Headers' = 'Verbose logging of a flat header hashtable.'
        'sessionapi.psm1|Invoke-SpsWithBody|ConvertTo-Json -InputObject $Parameters' = 'Verbose logging of flat query parameters.'
        'sessionapi.psm1|Invoke-SpsWithoutBody|ConvertTo-Json -InputObject $Parameters' = 'Verbose logging of flat query parameters.'
        'sessionapi.psm1|Invoke-SafeguardSpsMethod|ConvertTo-Json -InputObject $local:Headers' = 'Verbose logging of a flat header hashtable.'
        'sessionjoin.psm1|Join-SafeguardSessionCluster|ConvertTo-Json -InputObject @{ enabled = $true; listen_address = $local:NicRef }' = 'Flat request body.'
        'sessionjoin.psm1|Join-SafeguardSessionCluster|ConvertTo-Json -InputObject @{ status = "commit" }' = 'Flat request body.'
        'sessionjoin.psm1|Join-SafeguardSessionCluster|ConvertTo-Json -InputObject @{ spp = $Appliance; spp_api_token = $AccessToken; spp_cert_chain = $local:SppCertData }' = 'Flat request body.'
        'settings.psm1|Test-SafeguardUserPassword|ConvertTo-Json $local:PasswordPlainText' = 'Serializes a single string as the request body.'
    }

    NonAscii = @{}

    ParseError = @{}

    Ps7Syntax = @{}
}
