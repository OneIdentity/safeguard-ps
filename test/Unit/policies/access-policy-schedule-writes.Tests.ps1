#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'UnitTestHelpers.psm1')
    $manifest, $policyModule = Get-SgPsUnitImportPath -Module policies
    Import-Module $manifest -Force
    Import-Module $policyModule
    $script:Days = @('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')
    $script:Masks = @('MonHourly', 'TueHourly', 'WedHourly', 'ThuHourly', 'FriHourly', 'SatHourly', 'SunHourly')
}

Describe 'Access policy schedule write payloads' {
    BeforeEach {
        $schedule = [ordered]@{ EnableHourlyRestrictions = $true }
        for ($i = 0; $i -lt $script:Days.Count; $i++) {
            $schedule["$($script:Days[$i])ValidHours"] = @(0, ($i + 1), 23)
            $schedule[$script:Masks[$i]] = 8388609 + [int][Math]::Pow(2, ($i + 1))
        }
        $script:PolicyJson = [ordered]@{
            Id = 123; Name = 'Scheduled policy'; Description = 'Retain description'; Priority = 7
            ExpirationDate = '2030-06-01T12:00:00-07:00'; IsExpired = $false
            HourlyRestrictionProperties = $schedule
            AccessRequestProperties = @{ AccessRequestType = 'Password'; AllowSimultaneousAccess = $true }
            SessionProperties = @{ RdpShowWallpaper = $true; TerminateExpiredSessions = $true }
            ScopeItems = @(@{ Id = 456; ScopeItemType = 'Account' })
            ApproverProperties = @{ RequireApproval = $false }
            AdditionalProperty = @{ Enabled = $false; Values = @('first', 'second') }
        } | ConvertTo-Json -Depth 100 -Compress
        $script:Captured = $null
        $script:RequestMock = New-SgPsUnitRequestMock -Routes @{
            'Core GET AccessPolicies/123' = {
                $policy = $script:PolicyJson | ConvertFrom-Json
                # Newer PowerShell JSON readers convert timestamps; the API exposes this field as a string.
                $policy.ExpirationDate = '2030-06-01T12:00:00-07:00'
                $policy
            }
            'Core PUT AccessPolicies/123' = {
                param($Request)
                $script:Captured = $Request.Body | ConvertTo-Json -Depth 100 -Compress | ConvertFrom-Json
                $script:Captured.ExpirationDate = $Request.Body.ExpirationDate
                # A write response is deliberately not the captured payload.
                [pscustomobject]@{ Id = 123 }
            }
        }
        Mock Invoke-SafeguardMethod {
            Invoke-SgPsUnitRequestMock -RequestMock $script:RequestMock -Service $Service `
                -Method $Method -RelativeUrl $RelativeUrl -Parameters $Parameters -Body $Body
        } -ModuleName policies
    }

    It 'omits computed fields while preserving every authorable property on an unrelated named edit' {
        Edit-SafeguardAccessPolicy 123 -Description 'Updated description' | Out-Null

        $script:Captured.PSObject.Properties.Name | Should -Not -Contain 'IsExpired'
        foreach ($mask in $script:Masks) {
            $script:Captured.HourlyRestrictionProperties.PSObject.Properties.Name | Should -Not -Contain $mask
        }
        $expected = $script:PolicyJson | ConvertFrom-Json
        $expected.ExpirationDate = '2030-06-01T12:00:00-07:00'
        $expected.Description = 'Updated description'
        $expected.PSObject.Properties.Remove('IsExpired')
        foreach ($mask in $script:Masks) { $expected.HourlyRestrictionProperties.PSObject.Properties.Remove($mask) }
        ($script:Captured | ConvertTo-Json -Depth 100 -Compress) |
            Should -BeExactly ($expected | ConvertTo-Json -Depth 100 -Compress)
        Should -Invoke Invoke-SafeguardMethod -ModuleName policies -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'PUT' -and $RelativeUrl -eq 'AccessPolicies/123'
        }
    }

    It 'updates expiry and daily hours without retaining stale computed masks or changing omitted leaves' {
        $expiry = [DateTimeOffset]'2031-07-02T09:30:00+05:30'
        Edit-SafeguardAccessPolicy 123 -ExpirationDate $expiry -TuesdayValidHours @(23, 4, 4, 0) | Out-Null

        $script:Captured.PSObject.Properties.Name | Should -Not -Contain 'IsExpired'
        foreach ($mask in $script:Masks) {
            $script:Captured.HourlyRestrictionProperties.PSObject.Properties.Name | Should -Not -Contain $mask
        }
        ([DateTimeOffset]$script:Captured.ExpirationDate).EqualsExact($expiry) | Should -BeTrue
        $script:Captured.HourlyRestrictionProperties.TuesdayValidHours | Should -Be @(0, 4, 23)
        $script:Captured.HourlyRestrictionProperties.EnableHourlyRestrictions | Should -BeTrue
        $before = $script:PolicyJson | ConvertFrom-Json
        foreach ($day in $script:Days | Where-Object { $_ -ne 'Tuesday' }) {
            $script:Captured.HourlyRestrictionProperties."${day}ValidHours" |
                Should -Be $before.HourlyRestrictionProperties."${day}ValidHours"
        }
        foreach ($property in @('Name', 'Description', 'Priority', 'AccessRequestProperties', 'SessionProperties',
                                'ScopeItems', 'ApproverProperties', 'AdditionalProperty')) {
            ($script:Captured.$property | ConvertTo-Json -Depth 100 -Compress) |
                Should -BeExactly ($before.$property | ConvertTo-Json -Depth 100 -Compress)
        }
    }

    It 'distinguishes omitted expiry from an explicit clear and preserves empty days and explicit false' -ForEach @(
        @{ ClearExpiry = $false }
        @{ ClearExpiry = $true }
    ) {
        $arguments = @{
            EnableHourlyRestrictions = $false; MondayValidHours = @()
            RdpShowWallpaper = $false; AllowSimultaneousAccess = $false
        }
        if ($ClearExpiry) { $arguments.ExpirationDate = $null }
        Edit-SafeguardAccessPolicy 123 @arguments | Out-Null

        $script:Captured.PSObject.Properties.Name | Should -Contain 'ExpirationDate'
        if ($ClearExpiry) { $script:Captured.ExpirationDate | Should -BeNullOrEmpty }
        else { $script:Captured.ExpirationDate | Should -BeExactly '2030-06-01T12:00:00-07:00' }
        $script:Captured.HourlyRestrictionProperties.MondayValidHours.Count | Should -Be 0
        $script:Captured.HourlyRestrictionProperties.EnableHourlyRestrictions | Should -BeFalse
        $script:Captured.SessionProperties.RdpShowWallpaper | Should -BeFalse
        $script:Captured.AccessRequestProperties.AllowSimultaneousAccess | Should -BeFalse
        foreach ($day in $script:Days | Select-Object -Skip 1) {
            $script:Captured.HourlyRestrictionProperties."${day}ValidHours" |
                Should -Be @(0, ([array]::IndexOf($script:Days, $day) + 1), 23)
        }
        $script:Captured.PSObject.Properties.Name | Should -Not -Contain 'IsExpired'
        foreach ($mask in $script:Masks) {
            $script:Captured.HourlyRestrictionProperties.PSObject.Properties.Name | Should -Not -Contain $mask
        }
    }

    It 'passes a raw GET-derived object through unchanged, including caller-supplied computed keys' {
        $policy = $script:PolicyJson | ConvertFrom-Json
        $policy.ExpirationDate = '2030-06-01T12:00:00-07:00'
        Edit-SafeguardAccessPolicy -AccessPolicyObject $policy | Out-Null

        ($script:Captured | ConvertTo-Json -Depth 100 -Compress) | Should -BeExactly $script:PolicyJson
        ($policy | ConvertTo-Json -Depth 100 -Compress) | Should -BeExactly $script:PolicyJson
        Should -Invoke Invoke-SafeguardMethod -ModuleName policies -Times 0 -Exactly -ParameterFilter { $Method -eq 'GET' }
    }
}
