# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

Describe 'Password profile-item requests' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
        Get-SgPsUnitImportPath passwordschedules | ForEach-Object { Import-Module $_ }
    }

    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName passwordschedules {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
    }

    It 'selects the partition collection and field projection for <Kind>' -TestCases @(
        @{ Kind = 'PasswordRule'; Collection = 'PasswordRules' }
        @{ Kind = 'CheckSchedule'; Collection = 'CheckSchedules' }
        @{ Kind = 'ChangeSchedule'; Collection = 'ChangeSchedules' }
        @{ Kind = 'Profile'; Collection = 'Profiles' }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            "Core GET AssetPartitions/7/$Collection" = { [pscustomobject]@{ Id = 42; Name = 'Nightly' } }
        }
        $result = Get-SafeguardProfileItem -AssetPartitionId 7 -ItemType $Kind -Fields Id,Name
        $result.Id | Should -Be 42
        $result.Name | Should -Be 'Nightly'
        $script:RequestMock.Requests.Count | Should -Be 1
        $script:RequestMock.Requests[0].Parameters.fields | Should -Be 'Id,Name'
    }

    It 'copies a schedule under a new name without posting the source ID' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET AssetPartitions/7/CheckSchedules' = {
                param($Request)
                $Request.Parameters.filter | Should -Be 'Id eq 42 and AssetPartitionId eq 7'
                [pscustomobject]@{ Id = 42 }
            }
            'Core GET AssetPartitions/7/CheckSchedules/42' = {
                [pscustomobject]@{ Id = 42; Name = 'Original'; StartHour = 17 }
            }
            'Core POST AssetPartitions/7/CheckSchedules' = { [pscustomobject]@{ Id = 100; Name = 'Copy' } }
        }
        $result = Copy-SafeguardProfileItem -AssetPartitionId 7 -ItemType CheckSchedule 42 'Copy'
        $result.Id | Should -Be 100
        $script:RequestMock.Requests.Method | Should -Be @('GET', 'GET', 'POST')
        $body = $script:RequestMock.Requests[2].Body
        $body.Id | Should -Be 0
        $body.Name | Should -Be 'Copy'
        $body.StartHour | Should -Be 17
    }
}
