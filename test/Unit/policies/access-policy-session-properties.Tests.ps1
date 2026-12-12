#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    $src = Join-Path $PSScriptRoot '..\..\..\src'
    Import-Module (Join-Path $src 'safeguard-ps.psd1') -Force
    Import-Module (Join-Path $src 'policies.psm1')
}

Describe 'Set-SafeguardAccessPolicySessionProperty payload preservation' {
    BeforeEach {
        Mock Invoke-SafeguardMethod { throw "Unexpected request: $Method $RelativeUrl" } -ModuleName policies
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{
                Id = 123; Name = 'Application policy'; ScopeItems = @(@{ Id = 456; ScopeItemType = 'Account' })
                AccessRequestProperties = @{ AccessRequestType = 'RemoteDesktopApplication'; IncludePasswordRelease = $true }
                SessionProperties = @{ RdpShowWallpaper = $true; SessionConnectionPolicyRef = 'old-reference' }
            }
        } -ModuleName policies -ParameterFilter { $Method -eq 'GET' -and $RelativeUrl -eq 'AccessPolicies/123' }
        Mock Invoke-SafeguardMethod { $Body } -ModuleName policies -ParameterFilter {
            $Method -eq 'PUT' -and $RelativeUrl -eq 'AccessPolicies/123'
        }
    }

    It 'returns one session object from the getter without leading null output' {
        $properties = @(Get-SafeguardAccessPolicySessionProperty 123)

        $properties.Count | Should -Be 1
        $properties[0].RdpShowWallpaper | Should -BeTrue
        $properties[0].SessionConnectionPolicyRef | Should -BeExactly 'old-reference'
    }

    It 'preserves additional properties and false values in a <Shape> without merging or mutating input' -ForEach @(
        @{ Shape = 'dictionary' }
        @{ Shape = 'getter-shaped object' }
    ) {
        $nested = [ordered]@{
            ApplicationAlias = 'retained'; ApplicationHostUserSupplied = $true
            AdditionalApplicationSetting = @{ Enabled = $false; Values = @('first', 'second') }
        }
        $properties = [ordered]@{
            RdpShowWallpaper = $false
            AdditionalSessionSetting = @{ Enabled = $false; Values = @() }
            RemoteDesktopApplicationProperties = $nested
        }
        if ($Shape -eq 'getter-shaped object') {
            $properties = [pscustomobject]$properties
            $properties.RemoteDesktopApplicationProperties = [pscustomobject]$nested
        }
        $before = $properties | ConvertTo-Json -Depth 100 -Compress

        $updated = Set-SafeguardAccessPolicySessionProperty 123 -SessionProperties $properties `
            -RdpApplicationDisplayName 'Overlaid' -RdpApplicationHostUserSupplied:$false

        $updated.SessionProperties.RdpShowWallpaper | Should -BeFalse
        $updated.SessionProperties.SessionConnectionPolicyRef | Should -BeNullOrEmpty
        $updated.SessionProperties.AdditionalSessionSetting.Enabled | Should -BeFalse
        $updated.SessionProperties.AdditionalSessionSetting.Values.Count | Should -Be 0
        $rdp = $updated.SessionProperties.RemoteDesktopApplicationProperties
        $rdp.ApplicationAlias | Should -BeExactly 'retained'
        $rdp.ApplicationDisplayName | Should -BeExactly 'Overlaid'
        $rdp.ApplicationHostUserSupplied | Should -BeFalse
        $rdp.AdditionalApplicationSetting.Enabled | Should -BeFalse
        $rdp.AdditionalApplicationSetting.Values | Should -Be @('first', 'second')
        $updated.AccessRequestProperties.IncludePasswordRelease | Should -BeTrue
        $updated.ScopeItems[0].Id | Should -Be 456
        ($properties | ConvertTo-Json -Depth 100 -Compress) | Should -BeExactly $before
    }

    It 'resolves application references using only policy endpoints and includes the required parent asset' {
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{ Id = 5; Name = 'host' }
        } -ModuleName policies -ParameterFilter {
            $Method -eq 'GET' -and $RelativeUrl -in @('PolicyAssets', 'PolicyAssets/5')
        }
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{ Id = 456; Name = 'login'; Asset = @{ Id = 5 } }
        } -ModuleName policies -ParameterFilter {
            $Method -eq 'GET' -and $RelativeUrl -in @('PolicyAccounts', 'PolicyAccounts/456')
        }

        $updated = Set-SafeguardAccessPolicySessionProperty 123 -SessionProperties @{} `
            -RdpApplicationHostAsset 'host' -RdpApplicationHostAccount 'host\login'

        $rdp = $updated.SessionProperties.RemoteDesktopApplicationProperties
        $rdp.ApplicationHostAssetId | Should -Be 5
        $rdp.ApplicationHostAsset.Id | Should -Be 5
        $rdp.ApplicationHostAccountId | Should -Be 456
        $rdp.ApplicationHostLoginAccount.Id | Should -Be 456
        $rdp.ApplicationHostLoginAccount.Asset.Id | Should -Be 5
        Should -Invoke Invoke-SafeguardMethod -ModuleName policies -Times 0 -Exactly -ParameterFilter {
            $RelativeUrl -match '^(Assets|AssetAccounts)(/|$)'
        }
    }

    It 'passes wallpaper through unchanged for appliance-side access-type normalization' {
        $updated = Set-SafeguardAccessPolicySessionProperty 123 -SessionProperties @{ RdpShowWallpaper = $true }

        $updated.SessionProperties.RdpShowWallpaper | Should -BeTrue
    }

    It 'accepts the default application subobject returned by non-application getters' {
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{ Id = 123; AccessRequestProperties = @{ AccessRequestType = 'RemoteDesktop' } }
        } -ModuleName policies -ParameterFilter { $Method -eq 'GET' -and $RelativeUrl -eq 'AccessPolicies/123' }
        $properties = [pscustomobject]@{
            RdpShowWallpaper = $true
            RemoteDesktopApplicationProperties = [pscustomobject]@{
                ApplicationHostAssetId = $null; ApplicationHostAccountId = $null
                ApplicationAlias = $null; ApplicationHostUserSupplied = $false
            }
        }

        $updated = Set-SafeguardAccessPolicySessionProperty 123 -SessionProperties $properties

        $updated.SessionProperties.RdpShowWallpaper | Should -BeTrue
        $updated.SessionProperties.RemoteDesktopApplicationProperties.ApplicationHostUserSupplied | Should -BeFalse
    }
}
