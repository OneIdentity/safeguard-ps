# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath datatypes | ForEach-Object { Import-Module $_ }
}

Describe 'Interactive data type resolvers' {
    BeforeEach {
        Mock Write-Host -ModuleName datatypes { }
        Mock Read-Host -ModuleName datatypes { throw 'Unexpected prompt' }
        Mock Invoke-SafeguardMethod -ModuleName datatypes {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    It '<Resolver> passes through <Case> without a request' -TestCases @(
        @{ Resolver = 'Resolve-SafeguardPlatform'; Case = 'an integer'; Value = 521 }
        @{ Resolver = 'Resolve-SafeguardPlatform'; Case = 'an object Id'; Value = [pscustomobject]@{ Id = 521 } }
        @{ Resolver = 'Resolve-SafeguardLdapDirectoryPlatform'; Case = 'an integer'; Value = 521 }
        @{ Resolver = 'Resolve-SafeguardLdapDirectoryPlatform'; Case = 'an object Id'; Value = [pscustomobject]@{ Id = 521 } }
    ) {
        & $Resolver $Value | Should -Be 521
        $script:RequestMock.Requests.Count | Should -Be 0
    }

    Context 'Resolve-SafeguardPlatform' {
        It 'resolves a single unwrapped platform by display name' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Platforms' = { [pscustomobject]@{ Id = 521; DisplayName = 'Linux' } } }
            Resolve-SafeguardPlatform 'Linux' | Should -Be 521
            $script:RequestMock.Requests[0].Parameters.filter | Should -BeExactly "DisplayName icontains 'Linux' and Id ge 500"
        }

        It 'retries with contains when icontains is rejected' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Platforms' = {
                    param($Request)
                    if ($Request.Parameters.filter -like '*icontains*') { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 522 }
                }
            }
            Resolve-SafeguardPlatform 'Linux' | Should -Be 522
            $script:RequestMock.Requests[1].Parameters.filter | Should -BeExactly "DisplayName contains 'Linux' and Id ge 500"
        }

        It 'falls back to Find-SafeguardPlatform and then reports no match' {
            Mock Find-SafeguardPlatform -ModuleName datatypes { [pscustomobject]@{ Id = 523 } }
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Platforms' = { } }
            Resolve-SafeguardPlatform 'Linux' | Should -Be 523

            Mock Find-SafeguardPlatform -ModuleName datatypes { }
            { Resolve-SafeguardPlatform 'Nope' } | Should -Throw "Unable to find platform matching 'Nope'..."
        }

        It 'escapes the search text in both filters' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Platforms' = {
                    param($Request)
                    if ($Request.Parameters.filter -like '*icontains*') { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 526 }
                }
            }
            Resolve-SafeguardPlatform "O'Brien*" | Should -Be 526
            @($script:RequestMock.Requests.Parameters.filter) | Should -Be @(
                "DisplayName icontains 'O\'Brien\*' and Id ge 500"
                "DisplayName contains 'O\'Brien\*' and Id ge 500")
        }

        It 'prompts until an ambiguous search is narrowed to an ID' {
            Mock Read-Host -ModuleName datatypes { '524' }
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Platforms' = { [pscustomobject]@{ Id = 524; DisplayName = 'A' }; [pscustomobject]@{ Id = 525; DisplayName = 'B' } }
            }
            Resolve-SafeguardPlatform 'Win' | Should -Be 524
            Should -Invoke Read-Host -ModuleName datatypes -Times 1 -Exactly
        }
    }

    Context 'Resolve-SafeguardLdapDirectoryPlatform' {
        It 'searches directory platforms by display name' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Platforms' = { [pscustomobject]@{ Id = 530 } } }
            Resolve-SafeguardLdapDirectoryPlatform 'OpenLDAP' | Should -Be 530
            $parameters = $script:RequestMock.Requests[0].Parameters
            $parameters.filter | Should -BeExactly "DisplayName icontains 'OpenLDAP' and DeviceClass eq 'Directory' and Id ne 522 and Id ge 500"
            $parameters.fields | Should -BeExactly 'Id,DisplayName'
        }

        It 'falls back to a q search within directory platforms' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Platforms' = {
                    param($Request)
                    if ($Request.Parameters.q) { [pscustomobject]@{ Id = 531 } }
                }
            }
            Resolve-SafeguardLdapDirectoryPlatform 'LDAP' | Should -Be 531
            $script:RequestMock.Requests[1].Parameters.filter | Should -BeExactly "Id ge 500 and Id ne 522 and DeviceClass eq 'Directory'"
        }

        It 'escapes the search text in filters but not in the q search' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Platforms' = {
                    param($Request)
                    if ($Request.Parameters.filter -like '*icontains*') { throw 'filter rejected' }
                    if ($Request.Parameters.q) { [pscustomobject]@{ Id = 534 } }
                }
            }
            Resolve-SafeguardLdapDirectoryPlatform "O'Brien*" | Should -Be 534
            $requests = $script:RequestMock.Requests
            $requests[0].Parameters.filter | Should -BeExactly "DisplayName icontains 'O\'Brien\*' and DeviceClass eq 'Directory' and Id ne 522 and Id ge 500"
            $requests[1].Parameters.filter | Should -BeExactly "DisplayName contains 'O\'Brien\*' and DeviceClass eq 'Directory' and Id ne 522 and Id ge 500"
            $requests[2].Parameters.q | Should -BeExactly "O'Brien*"
        }

        It 'reports no match' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Platforms' = { } }
            { Resolve-SafeguardLdapDirectoryPlatform 'Nope' } | Should -Throw "Unable to find platform matching 'Nope'..."
        }

        It 'prompts when the search is ambiguous' {
            Mock Read-Host -ModuleName datatypes { '532' }
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Platforms' = { [pscustomobject]@{ Id = 532 }; [pscustomobject]@{ Id = 533 } }
            }
            Resolve-SafeguardLdapDirectoryPlatform 'LDAP' | Should -Be 532
        }
    }

    Context 'Resolve-SafeguardServiceAccountCredentialType' {
        It 're-prompts until a listed option is chosen' {
            $script:Answers = [System.Collections.Generic.Queue[string]]::new([string[]]@('9', '-1', 'x', '', '2'))
            Mock Read-Host -ModuleName datatypes { $script:Answers.Dequeue() }
            Resolve-SafeguardServiceAccountCredentialType | Should -BeExactly 'SshKey'
            Should -Invoke Read-Host -ModuleName datatypes -Times 5 -Exactly
        }

        It 'writes only the option list to the host' {
            Mock Read-Host -ModuleName datatypes { '0' }
            Resolve-SafeguardServiceAccountCredentialType | Should -BeExactly 'None'
            Should -Invoke Write-Host -ModuleName datatypes -Times 0 -Exactly -ParameterFilter {
                # -Object collects remaining arguments, so inspect each written value.
                @($Object | Where-Object { $_ -isnot [string] }).Count -gt 0
            }
        }
    }
}
