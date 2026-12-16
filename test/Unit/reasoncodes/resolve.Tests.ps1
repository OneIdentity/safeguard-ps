# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath reasoncodes | ForEach-Object { Import-Module $_ }
}

Describe 'Resolve-SafeguardReasonCodeId' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName reasoncodes {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    It 'passes through <Case> without a request' -TestCases @(
        @{ Case = 'an integer'; Value = 7 }
        @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        Resolve-SafeguardReasonCodeId $Value | Should -Be 7
        $script:RequestMock.Requests.Count | Should -Be 0
    }

    It 'resolves a single unwrapped reason code by name' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET ReasonCodes' = { [pscustomobject]@{ Id = 42 } } }
        Resolve-SafeguardReasonCodeId 'Audit' | Should -Be 42
        $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'Audit'"
    }

    It 'retries with a q search when the filter request fails' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET ReasonCodes' = {
                param($Request)
                if ($Request.Parameters.filter) { throw 'filter rejected' }
                [pscustomobject]@{ Id = 43 }
            }
        }
        Resolve-SafeguardReasonCodeId 'Audit' | Should -Be 43
        $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'Audit'
    }

    It 'reports none and ambiguous matches' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET ReasonCodes' = { } }
        { Resolve-SafeguardReasonCodeId 'Audit' } | Should -Throw "Unable to find reason code matching 'Audit'"

        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET ReasonCodes' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } } }
        { Resolve-SafeguardReasonCodeId 'Audit' } | Should -Throw "Found 2 reason codes matching 'Audit'"
    }
}
