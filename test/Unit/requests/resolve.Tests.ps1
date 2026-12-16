# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath requests | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
Describe '<Resolver> contract' -ForEach @(
    @{ Module = 'requests'; Resolver = 'Resolve-SafeguardRequestableAssetId'; Path = 'Me/AccessRequestAssets'; Fields = @('Name', 'NetworkAddress')
       Noun = 'requestable asset'; Nouns = 'requestable assets' }
    @{ Module = 'requests'; Resolver = 'Resolve-SafeguardRequestableAccountId'; Path = 'Me/RequestEntitlements'; Fields = @('Account.Name')
       IdProperty = 'Account.Id'; Verb = 'named'; Noun = 'requestable account'; Nouns = 'requestable accounts'
       Arguments = @{ AssetId = 4; AccessRequestType = 'Password' } }
) {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe 'Resolve-SafeguardRequestableAccountId entitlement scope' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName requests {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
    }

    It 'returns one account granted by several policies' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Me/RequestEntitlements' = {
                [pscustomobject]@{ Account = [pscustomobject]@{ Id = 44; Name = 'root' }; Policy = 1 }
                [pscustomobject]@{ Account = [pscustomobject]@{ Id = 44; Name = 'root' }; Policy = 2 }
            }
        }
        Resolve-SafeguardRequestableAccountId -AssetId 4 'root' -AccessRequestType Password | Should -Be 44
        $parameters = $script:RequestMock.Requests[0].Parameters
        $parameters.assetIds | Should -BeExactly '4'
        $parameters.AccessRequestType | Should -BeExactly 'Password'
    }

    It 'keeps the asset and request type on the q search' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Me/RequestEntitlements' = {
                param($Request)
                if ($Request.Parameters.filter) { throw (New-SgPsUnitFilterRejection) }
                [pscustomobject]@{ Account = [pscustomobject]@{ Id = 45; Name = 'root' } }
            }
        }
        Resolve-SafeguardRequestableAccountId -AssetId 4 'root' -AccessRequestType Password | Should -Be 45
        $script:RequestMock.Requests[1].Parameters.assetIds | Should -BeExactly '4'
        $script:RequestMock.Requests[1].Parameters.AccessRequestType | Should -BeExactly 'Password'
    }
}
