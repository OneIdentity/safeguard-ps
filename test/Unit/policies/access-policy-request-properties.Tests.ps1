#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    $src = Join-Path $PSScriptRoot '..\..\..\src'
    Import-Module (Join-Path $src 'safeguard-ps.psd1') -Force
    Import-Module (Join-Path $src 'policies.psm1')
}

Describe 'Set-SafeguardAccessPolicyAccessRequestProperty' {
    It 'uses only policy endpoints to resolve session account <Reference>' -ForEach @(
        @{ Reference = 456 }
        @{ Reference = 'svc-account' }
        @{ Reference = 'directory\svc-account' }
    ) {
        Mock Invoke-SafeguardMethod { throw "Unexpected request: $Method $RelativeUrl" } -ModuleName policies
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{ Id = 5; Name = 'directory' }
        } -ModuleName policies -ParameterFilter { $Method -eq 'GET' -and $RelativeUrl -eq 'PolicyAssets' }
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{ Id = 456; Name = 'svc-account'; Asset = @{ Id = 5 } }
        } -ModuleName policies -ParameterFilter {
            $Method -eq 'GET' -and $RelativeUrl -in @('PolicyAccounts', 'PolicyAccounts/456')
        }
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{ Id = 123; AccessRequestProperties = @{ AccessRequestType = 'RemoteDesktop' } }
        } -ModuleName policies -ParameterFilter { $Method -eq 'GET' -and $RelativeUrl -eq 'AccessPolicies/123' }
        Mock Invoke-SafeguardMethod { $Body } -ModuleName policies -ParameterFilter {
            $Method -eq 'PUT' -and $RelativeUrl -eq 'AccessPolicies/123'
        }

        $updated = Set-SafeguardAccessPolicyAccessRequestProperty 123 `
            -AccessRequestProperties @{ AccessRequestType = 'RemoteDesktop' } -SessionAccessAccounts $Reference

        $updated.AccessRequestProperties.SessionAccessAccountType | Should -BeExactly 'PolicySpecific'
        $updated.AccessRequestProperties.SessionAccessAccounts.Count | Should -Be 1
        $updated.AccessRequestProperties.SessionAccessAccounts[0].Id | Should -Be 456
        $updated.AccessRequestProperties.SessionAccessAccounts[0].Asset.Id | Should -Be 5
        Should -Invoke Invoke-SafeguardMethod -ModuleName policies -Times 0 -Exactly -ParameterFilter {
            $RelativeUrl -match '^(Assets|AssetAccounts)(/|$)'
        }
    }

    It 'replaces the supplied account type and list without mutating the input' {
        Mock Invoke-SafeguardMethod { throw "Unexpected request: $Method $RelativeUrl" } -ModuleName policies
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{ Id = 456; Name = 'svc-account'; Asset = @{ Id = 5 } }
        } -ModuleName policies -ParameterFilter { $Method -eq 'GET' -and $RelativeUrl -eq 'PolicyAccounts/456' }
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{
                Id = 123
                AccessRequestProperties = [pscustomobject]@{
                    AccessRequestType = 'RemoteDesktop'
                    SessionAccessAccountType = 'PolicySpecific'
                    SessionAccessAccounts = @(@{ Id = 456; Asset = @{ Id = 5 } })
                }
            }
        } -ModuleName policies -ParameterFilter { $Method -eq 'GET' -and $RelativeUrl -eq 'AccessPolicies/123' }
        Mock Invoke-SafeguardMethod { $Body } -ModuleName policies -ParameterFilter {
            $Method -eq 'PUT' -and $RelativeUrl -eq 'AccessPolicies/123'
        }

        $properties = [pscustomobject]@{
            AccessRequestType = 'RemoteDesktop'
            SessionAccessAccountType = 'UserSupplied'
            SessionAccessAccounts = @(@{ Id = 789; Asset = @{ Id = 6 } })
        }
        $updated = Set-SafeguardAccessPolicyAccessRequestProperty 123 -AccessRequestProperties $properties -SessionAccessAccounts 456

        $updated.AccessRequestProperties.SessionAccessAccountType | Should -BeExactly 'PolicySpecific'
        $updated.AccessRequestProperties.SessionAccessAccounts.Count | Should -Be 1
        $updated.AccessRequestProperties.SessionAccessAccounts[0].Id | Should -Be 456
        $updated.AccessRequestProperties.SessionAccessAccounts[0].Asset.Id | Should -Be 5
        $properties.SessionAccessAccounts[0].Id | Should -Be 789
        $properties.SessionAccessAccountType | Should -BeExactly 'UserSupplied'
        Should -Invoke Invoke-SafeguardMethod -ModuleName policies -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'PUT' -and $RelativeUrl -eq 'AccessPolicies/123'
        }
    }
}
