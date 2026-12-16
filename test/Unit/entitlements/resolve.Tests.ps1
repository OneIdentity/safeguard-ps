# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath entitlements | ForEach-Object { Import-Module $_ }
}

Describe 'Resolve-SafeguardEntitlementId' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName entitlements {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    It 'passes through <Case> without a request' -TestCases @(
        @{ Case = 'an integer'; Value = 7; Exact = $false }
        @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 }; Exact = $false }
        @{ Case = 'an integer with -RequireExactName'; Value = 7; Exact = $true }
    ) {
        Resolve-SafeguardEntitlementId $Value -RequireExactName:$Exact | Should -Be 7
        $script:RequestMock.Requests.Count | Should -Be 0
    }

    It 'resolves a single unwrapped entitlement by name' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Roles' = { [pscustomobject]@{ Id = 42 } } }
        Resolve-SafeguardEntitlementId 'Admins' | Should -Be 42
        $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'Admins'"
    }

    It 'retries with a q search when the filter request fails' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Roles' = {
                param($Request)
                if ($Request.Parameters.filter) { throw 'filter rejected' }
                [pscustomobject]@{ Id = 43 }
            }
        }
        Resolve-SafeguardEntitlementId 'Admins' | Should -Be 43
        $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'Admins'
    }

    It 'reports none and ambiguous matches' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Roles' = { } }
        { Resolve-SafeguardEntitlementId 'Admins' } | Should -Throw "Unable to find Entitlement matching 'Admins'"

        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Roles' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } } }
        { Resolve-SafeguardEntitlementId 'Admins' } | Should -Throw "Found 2 Entitlements matching 'Admins'"
    }

    Context '-RequireExactName' {
        It 'escapes the name and keeps only case-insensitive exact matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Roles' = {
                    [pscustomobject]@{ Id = 1; Name = "o'brien admins" }
                    [pscustomobject]@{ Id = 2; Name = "O'Brien Admins 2" }
                }
            }
            Resolve-SafeguardEntitlementId "O'Brien Admins" -RequireExactName | Should -Be 1
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "Name ieq 'O\'Brien Admins'"
            $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id,Name'
        }

        It 'reports exact-name misses and ambiguity' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Roles' = { [pscustomobject]@{ Id = 1; Name = 'Admins 2' } } }
            { Resolve-SafeguardEntitlementId 'Admins' -RequireExactName } | Should -Throw "Unable to find entitlement named 'Admins'"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Roles' = { [pscustomobject]@{ Id = 1; Name = 'Admins' }; [pscustomobject]@{ Id = 2; Name = 'ADMINS' } }
            }
            { Resolve-SafeguardEntitlementId 'Admins' -RequireExactName } |
                Should -Throw "Found 2 entitlements named 'Admins'; specify the entitlement by Id"
        }

        It 'does not fall back to a q search' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Roles' = { throw 'filter rejected' } }
            { Resolve-SafeguardEntitlementId 'Admins' -RequireExactName } | Should -Throw '*filter rejected*'
            $script:RequestMock.Requests.Count | Should -Be 1
        }
    }
}
