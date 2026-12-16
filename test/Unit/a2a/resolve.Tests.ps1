# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath a2a | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
    Set-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}

Describe 'A2A resolvers' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName a2a {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    Context 'Resolve-SafeguardA2aId' {
        It 'passes through <Case> without a request' -TestCases @(
            @{ Case = 'an integer'; Value = 7 }
            @{ Case = 'a numeric string'; Value = '7' }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7; AppName = 'App' } }
        ) {
            Resolve-SafeguardA2aId $Value | Should -Be 7
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'resolves a single unwrapped registration by AppName' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET A2ARegistrations' = { [pscustomobject]@{ Id = 42; AppName = 'App' } }
            }
            Resolve-SafeguardA2aId 'App' | Should -Be 42
            $script:RequestMock.Requests.Count | Should -Be 1
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "AppName ieq 'App'"
        }

        It 'falls back to CertificateUser when no AppName matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET A2ARegistrations' = {
                    param($Request)
                    if ($Request.Parameters.filter -like 'CertificateUser*') { [pscustomobject]@{ Id = 43 } }
                }
            }
            Resolve-SafeguardA2aId 'CertUser' | Should -Be 43
            $script:RequestMock.Requests.Parameters.filter |
                Should -Be @("AppName ieq 'CertUser'", "CertificateUser ieq 'CertUser'")
        }

        It 'throws when nothing matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET A2ARegistrations' = { } }
            { Resolve-SafeguardA2aId 'Missing' } | Should -Throw "Unable to find A2A registration matching 'Missing'"
        }

        It 'throws with the count when the name is ambiguous' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET A2ARegistrations' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } }
            }
            { Resolve-SafeguardA2aId 'Dup' } | Should -Throw "Found 2 A2A registration matching 'Dup'"
        }
    }

    Context 'Resolve-SafeguardA2aAccountId' {
        It 'passes through <Case> without a request' -TestCases @(
            @{ Case = 'an integer'; Value = 9 }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 9 } }
        ) {
            Resolve-SafeguardA2aAccountId 3 $Value | Should -Be 9
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'returns the AccountId of a single unwrapped retrievable account' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET A2ARegistrations/3/RetrievableAccounts' = { [pscustomobject]@{ Id = 1; AccountId = 55 } }
            }
            Resolve-SafeguardA2aAccountId 3 'root' | Should -Be 55
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "AccountName ieq 'root'"
        }

        It 'adds the asset name to the filter' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET A2ARegistrations/3/RetrievableAccounts' = { [pscustomobject]@{ AccountId = 55 } }
            }
            Resolve-SafeguardA2aAccountId 3 'root' -Asset 'server' | Should -Be 55
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeLike "AccountName ieq 'root'*AssetName ieq 'server'"
        }

        It 'retries with a q search when the filter request fails' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET A2ARegistrations/3/RetrievableAccounts' = {
                    param($Request)
                    if ($Request.Parameters.filter) { throw 'filter rejected' }
                    [pscustomobject]@{ AccountId = 56 }
                }
            }
            Resolve-SafeguardA2aAccountId 3 'root' | Should -Be 56
            $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'root'
        }

        It 'throws when nothing matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET A2ARegistrations/3/RetrievableAccounts' = { } }
            { Resolve-SafeguardA2aAccountId 3 'root' } | Should -Throw "Unable to find a2a account matching 'root'"
        }

        It 'throws with the count when the name is ambiguous' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET A2ARegistrations/3/RetrievableAccounts' = { [pscustomobject]@{ AccountId = 1 }; [pscustomobject]@{ AccountId = 2 } }
            }
            { Resolve-SafeguardA2aAccountId 3 'root' } | Should -Throw "Found 2 a2a accounts matching 'root'"
        }
    }
}
