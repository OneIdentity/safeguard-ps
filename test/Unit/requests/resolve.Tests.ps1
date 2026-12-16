# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath requests | ForEach-Object { Import-Module $_ }
}

Describe 'Requestable object resolvers' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName requests {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
        $script:RequestMock = New-SgPsUnitRequestMock @{}
    }

    Context 'Resolve-SafeguardRequestableAssetId' {
        It 'passes through <Case> without a request' -TestCases @(
            @{ Case = 'an integer'; Value = 7 }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 7 } }
        ) {
            Resolve-SafeguardRequestableAssetId $Value | Should -Be 7
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'resolves a single unwrapped asset, falling back from Name to NetworkAddress' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Me/AccessRequestAssets' = {
                    param($Request)
                    if ($Request.Parameters.filter -like 'NetworkAddress*') { [pscustomobject]@{ Id = 42 } }
                }
            }
            Resolve-SafeguardRequestableAssetId 'srv' | Should -Be 42
            $script:RequestMock.Requests.Parameters.filter | Should -Be @("Name ieq 'srv'", "NetworkAddress ieq 'srv'")
        }

        It 'retries with a q search when the filter request fails' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Me/AccessRequestAssets' = {
                    param($Request)
                    if ($Request.Parameters.filter) { throw 'filter rejected' }
                    [pscustomobject]@{ Id = 43 }
                }
            }
            Resolve-SafeguardRequestableAssetId 'srv' | Should -Be 43
            $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'srv'
        }

        It 'reports none and ambiguous matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Me/AccessRequestAssets' = { } }
            { Resolve-SafeguardRequestableAssetId 'srv' } | Should -Throw "Unable to find a requestable asset matching 'srv'"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Me/AccessRequestAssets' = { [pscustomobject]@{ Id = 1 }; [pscustomobject]@{ Id = 2 } }
            }
            { Resolve-SafeguardRequestableAssetId 'srv' } | Should -Throw "Found 2 requestable assets matching 'srv'"
        }
    }

    Context 'Resolve-SafeguardRequestableAccountId' {
        It 'passes through <Case> without a request' -TestCases @(
            @{ Case = 'an integer'; Value = 9 }
            @{ Case = 'an object Id'; Value = [pscustomobject]@{ Id = 9 } }
        ) {
            Resolve-SafeguardRequestableAccountId -AssetId 4 $Value | Should -Be 9
            $script:RequestMock.Requests.Count | Should -Be 0
        }

        It 'returns the unique account from the asset entitlements' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Me/RequestEntitlements' = {
                    [pscustomobject]@{ Account = [pscustomobject]@{ Id = 44; Name = 'root' }; Policy = 1 }
                    [pscustomobject]@{ Account = [pscustomobject]@{ Id = 44; Name = 'root' }; Policy = 2 }
                }
            }
            Resolve-SafeguardRequestableAccountId -AssetId 4 'root' -AccessRequestType Password | Should -Be 44
            $parameters = $script:RequestMock.Requests[0].Parameters
            $parameters.filter | Should -BeExactly "Account.Name ieq 'root'"
            $parameters.assetIds | Should -BeExactly '4'
            $parameters.AccessRequestType | Should -BeExactly 'Password'
        }

        It 'retries with a q search when the filter request fails' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Me/RequestEntitlements' = {
                    param($Request)
                    if ($Request.Parameters.filter) { throw 'filter rejected' }
                    [pscustomobject]@{ Account = [pscustomobject]@{ Id = 45 } }
                }
            }
            Resolve-SafeguardRequestableAccountId -AssetId 4 'root' | Should -Be 45
            $script:RequestMock.Requests[1].Parameters.q | Should -BeExactly 'root'
            $script:RequestMock.Requests[1].Parameters.assetIds | Should -BeExactly '4'
        }

        It 'reports none and ambiguous matches' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Me/RequestEntitlements' = { } }
            { Resolve-SafeguardRequestableAccountId -AssetId 4 'root' } | Should -Throw "Unable to find a requestable account matching 'root'"

            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Me/RequestEntitlements' = {
                    [pscustomobject]@{ Account = [pscustomobject]@{ Id = 1 } }
                    [pscustomobject]@{ Account = [pscustomobject]@{ Id = 2 } }
                }
            }
            { Resolve-SafeguardRequestableAccountId -AssetId 4 'root' } | Should -Throw "Found 2 requestable accounts matching 'root'"
        }
    }
}
