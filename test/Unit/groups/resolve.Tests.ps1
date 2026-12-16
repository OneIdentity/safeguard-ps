# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath users, groups | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
BeforeDiscovery {
    $script:Specs = foreach ($type in 'User', 'Asset', 'Account') {
        foreach ($exact in $false, $true) {
            $suffix = if ($exact) { ' -RequireExactName' } else { '' }
            @{ Module = 'groups'; Resolver = "Resolve-SafeguardGroupId $type$suffix"; Path = "$($type)Groups"; Fields = @('Name')
               Noun = "$($type.ToLower()) group"; Nouns = "$($type.ToLower()) groups"; SpecifyNoun = 'group'
               Invoke = [scriptblock]::Create("param(`$Value) Resolve-SafeguardGroupId $type `$Value$suffix") }
        }
    }
}

Describe '<Resolver> contract' -ForEach $script:Specs {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe 'Resolve-SafeguardGroupId group type' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName groups {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
    }

    It 'maps group type <Type> to <Path>' -TestCases @(
        @{ Type = 'user'; Path = 'UserGroups' }
        @{ Type = 'ASSET'; Path = 'AssetGroups' }
        @{ Type = 'Account'; Path = 'AccountGroups' }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET $Path" = { [pscustomobject]@{ Id = 42; Name = 'Ops' } } }
        Resolve-SafeguardGroupId $Type 'Ops' | Should -Be 42
    }
}

Describe 'Resolve-SafeguardUserGroupAuthenticationProviderId' {
    BeforeEach {
        Mock Get-SafeguardAuthenticationProvider -ModuleName groups { throw 'Unexpected lookup' }
    }

    It 'passes through ID <Label> without a lookup' -TestCases @(
        @{ Label = '7'; Value = 7 }
        @{ Label = "'7'"; Value = '7' }
        @{ Label = 'object Id 7'; Value = [pscustomobject]@{ Id = 7 } }
        @{ Label = "dictionary Id '7'"; Value = @{ Id = '7' } }
    ) {
        Resolve-SafeguardUserGroupAuthenticationProviderId $Value | Should -Be 7
        Should -Invoke Get-SafeguardAuthenticationProvider -ModuleName groups -Times 0 -Exactly
    }

    It 'rejects non-positive ID <Label>' -TestCases @(
        @{ Label = '0'; Value = 0; Text = '0' }
        @{ Label = "'-3'"; Value = '-3'; Text = '-3' }
    ) {
        { Resolve-SafeguardUserGroupAuthenticationProviderId $Value } |
            Should -Throw "Invalid authentication provider Id '$Text'; specify a positive Id or a name"
    }

    It 'rejects a blank provider <Label>' -TestCases @(
        @{ Label = 'empty'; Value = '' }
        @{ Label = 'whitespace'; Value = '  ' }
    ) {
        { Resolve-SafeguardUserGroupAuthenticationProviderId $Value } | Should -Throw 'Specify an authentication provider by Id or name'
    }

    It 'accepts only a case-insensitive exact name match' {
        Mock Get-SafeguardAuthenticationProvider -ModuleName groups {
            [pscustomobject]@{ Id = 7; Name = 'corp.example' }
            [pscustomobject]@{ Id = 8; Name = 'corp.example.sub' }
        }
        Resolve-SafeguardUserGroupAuthenticationProviderId 'CORP.example' | Should -Be 7
    }

    It 'reports similar providers when no name matches exactly' {
        Mock Get-SafeguardAuthenticationProvider -ModuleName groups { [pscustomobject]@{ Id = 8; Name = 'corp.example.sub' } }
        { Resolve-SafeguardUserGroupAuthenticationProviderId 'corp.example' } |
            Should -Throw "Unable to find authentication provider named 'corp.example', similar providers: corp.example.sub (8)"
    }

    It 'reports no providers and ambiguous exact names' {
        Mock Get-SafeguardAuthenticationProvider -ModuleName groups { }
        { Resolve-SafeguardUserGroupAuthenticationProviderId 'corp' } | Should -Throw "Unable to find authentication provider named 'corp'"

        Mock Get-SafeguardAuthenticationProvider -ModuleName groups { [pscustomobject]@{ Id = 1; Name = 'corp' }; [pscustomobject]@{ Id = 2; Name = 'CORP' } }
        { Resolve-SafeguardUserGroupAuthenticationProviderId 'corp' } |
            Should -Throw "Found 2 authentication providers named 'corp'; specify the authentication provider by Id"
    }
}
