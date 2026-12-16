# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath syslog | ForEach-Object { Import-Module $_ }
}

Describe 'Resolve-SafeguardSyslogServerId' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName syslog {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    It 'checks that <Case> exists' -TestCases @(
        @{ Case = 'an integer ID'; Value = 7 }
        @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET SyslogServers' = { [pscustomobject]@{ Id = 7 } } }
        Resolve-SafeguardSyslogServerId $Value | Should -Be 7
        $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly 'Id eq 7'
    }

    It 'throws when an ID does not exist' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET SyslogServers' = { } }
        { Resolve-SafeguardSyslogServerId 7 } | Should -Throw "Unable to find syslog server matching '7' in syslog server"
    }

    It 'resolves a single unwrapped server, falling back from Name to NetworkAddress' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET SyslogServers' = {
                param($Request)
                if ($Request.Parameters.filter -like 'NetworkAddress*') { [pscustomobject]@{ Id = 42 } }
            }
        }
        Resolve-SafeguardSyslogServerId 'logs' | Should -Be 42
        $script:RequestMock.Requests.Parameters.filter | Should -Be @("Name ieq 'logs'", "NetworkAddress ieq 'logs'")
        $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id'
    }

    It 'retries with a q search when the filter request fails' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET SyslogServers' = {
                param($Request)
                if ($Request.Parameters.filter) { throw 'filter rejected' }
                [pscustomobject]@{ Id = 43 }
            }
        }
        Resolve-SafeguardSyslogServerId 'logs' | Should -Be 43
        $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'logs'
    }

    It 'reports none and ambiguous matches' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET SyslogServers' = { } }
        { Resolve-SafeguardSyslogServerId 'logs' } | Should -Throw "Unable to find syslog server matching 'logs' in syslog server"

        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET SyslogServers' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } } }
        { Resolve-SafeguardSyslogServerId 'logs' } | Should -Throw "Found 2 syslog server matching 'logs' in syslog server"
    }
}
