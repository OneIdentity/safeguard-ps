# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath syslog | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'syslog'; Resolver = 'Resolve-SafeguardSyslogServerId'; Path = 'SyslogServers'; Fields = @('Name', 'NetworkAddress')
       Noun = 'syslog server'; Nouns = 'syslog servers' }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}
