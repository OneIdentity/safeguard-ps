# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath users | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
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

# Qualified provider\user parsing, precedence, and escaping are also covered in _common/qualified-names.Tests.ps1.
Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'users'; Resolver = 'Resolve-SafeguardUserId'; Path = 'Users'; Fields = @('Name', 'DisplayName')
       Noun = 'user'; Nouns = 'users' }
    @{ Module = 'users'; Resolver = 'Resolve-SafeguardUserId provider\user'; Path = 'Users'; Fields = @('Name', 'DisplayName')
       Noun = 'user'; Nouns = 'users'; Qualify = "P'rovider\{0}"; Prefilter = "IdentityProvider.Name ieq 'P\'rovider'"
       Extra = @{ 'IdentityProvider.Name' = "p'rovider" }; Scope = " in identity provider 'P'rovider'"
       Invoke = { param($Value) Resolve-SafeguardUserId $Value } }
    @{ Module = 'users'; Resolver = 'Resolve-SafeguardUserObject'; Path = 'Users'; Fields = @('Name', 'DisplayName')
       Noun = 'user'; Nouns = 'users'; NoIdPassThrough = $true
       Invoke = { param($Value) (Resolve-SafeguardUserObject $Value).Id } }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe 'Resolve-SafeguardUserObject' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName users {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
    }

    It 'reads ID <Label>' -TestCases @(
        @{ Label = '7'; Value = 7 }
        @{ Label = "'7'"; Value = '7' }
        @{ Label = 'object Id 7'; Value = [pscustomobject]@{ Id = 7 } }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Users/7' = { [pscustomobject]@{ Id = 7; Name = 'jdoe' } } }
        (Resolve-SafeguardUserObject $Value).Name | Should -BeExactly 'jdoe'
    }

    It 'returns the matched user object' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Users' = { [pscustomobject]@{ Id = 7; Name = 'jdoe'; DisplayName = 'John Doe' } }
        }
        (Resolve-SafeguardUserObject 'JDOE').DisplayName | Should -BeExactly 'John Doe'
        $script:RequestMock.Requests.Count | Should -Be 1
    }

    It 'rejects a result from another provider after a q search' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Users' = {
                param($Request)
                if (-not $Request.Parameters.q) { throw (New-SgPsUnitFilterRejection) }
                [pscustomobject]@{ Id = 7; Name = 'jdoe'; IdentityProvider = [pscustomobject]@{ Name = 'Other' } }
            }
        }
        { Resolve-SafeguardUserObject 'Local\jdoe' } | Should -Throw "Unable to find user matching 'jdoe' in identity provider 'Local'"
    }
}
