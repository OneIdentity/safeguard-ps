# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath users | ForEach-Object { Import-Module $_ }
}

Describe 'Resolve-SafeguardUser - single result handling' {
    It 'Returns correct ID when API returns a single user' {
        $singleUser = [PSCustomObject]@{ Id = 101; Name = "jdoe"; DisplayName = "John Doe" }

        Mock Invoke-SafeguardMethod {
            $singleUser
        } -ModuleName users

        $result = Resolve-SafeguardUserId -Appliance "fake" -AccessToken "fake" -Insecure "jdoe"
        $result | Should -Be 101
    }
}

# Qualified provider\user names, precedence, and escaping are covered in _common/qualified-names.Tests.ps1.
Describe 'User resolvers' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName users {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    It 'Resolve-SafeguardUserId passes through <Case> without a request' -TestCases @(
        @{ Case = 'an integer'; Value = 7 }
        @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        Resolve-SafeguardUserId $Value | Should -Be 7
        $script:RequestMock.Requests.Count | Should -Be 0
    }

    It 'Resolve-SafeguardUserObject reads <Case> by ID' -TestCases @(
        @{ Case = 'an integer'; Value = 7 }
        @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Users/7' = { [pscustomobject]@{ Id = 7; Name = 'jdoe' } } }
        (Resolve-SafeguardUserObject $Value).Name | Should -BeExactly 'jdoe'
    }

    It 'Resolve-SafeguardUserObject returns the matched user object' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Users' = { [pscustomobject]@{ Id = 7; Name = 'jdoe'; DisplayName = 'John Doe' } }
        }
        (Resolve-SafeguardUserObject 'JDOE').DisplayName | Should -BeExactly 'John Doe'
        $script:RequestMock.Requests.Count | Should -Be 1
    }

    It 'throws after both login and display names miss' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Users' = { } }
        { Resolve-SafeguardUserId 'ghost' } | Should -Throw "Unable to find user matching 'ghost'"
        $script:RequestMock.Requests.Parameters.filter | Should -Be @("Name ieq 'ghost'", "DisplayName ieq 'ghost'")
    }

    It 'ignores server results that are not exact name matches' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Users' = { [pscustomobject]@{ Id = 7; Name = 'jdoe2'; DisplayName = 'jdoe2' } } }
        { Resolve-SafeguardUserId 'jdoe' } | Should -Throw "Unable to find user matching 'jdoe'"
    }
}
