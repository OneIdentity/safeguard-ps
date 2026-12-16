# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

Describe 'SSH key profile-item requests' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
        Get-SgPsUnitImportPath sshkeyschedules | ForEach-Object { Import-Module $_ }
    }

    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName sshkeyschedules {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
    }

    It 'selects the partition collection and field projection for <Kind>' -TestCases @(
        @{ Kind = 'CheckSchedule'; Collection = 'SshKeyCheckSchedules' }
        @{ Kind = 'ChangeSchedule'; Collection = 'SshKeyChangeSchedules' }
        @{ Kind = 'DiscoverySchedule'; Collection = 'SshKeyDiscoverySchedules' }
        @{ Kind = 'Profile'; Collection = 'SshKeyProfiles' }
    ) {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            "Core GET AssetPartitions/7/$Collection" = { [pscustomobject]@{ Id = 42; Name = 'Nightly' } }
        }
        $result = Get-SafeguardSshKeyProfileItem -AssetPartitionId 7 -ItemType $Kind -Fields Id,Name
        $result.Id | Should -Be 42
        $result.Name | Should -Be 'Nightly'
        $script:RequestMock.Requests.Count | Should -Be 1
        $script:RequestMock.Requests[0].Parameters.fields | Should -Be 'Id,Name'
    }

    It 'renames the existing discovery schedule without changing its recurrence' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET AssetPartitions/7/SshKeyDiscoverySchedules' = {
                param($Request)
                $Request.Parameters.filter | Should -Be 'Id eq 42 and AssetPartitionId eq 7'
                [pscustomobject]@{ Id = 42 }
            }
            'Core GET AssetPartitions/7/SshKeyDiscoverySchedules/42' = {
                [pscustomobject]@{ Id = 42; Name = 'Original'; RepeatInterval = 3 }
            }
            'Core PUT AssetPartitions/7/SshKeyDiscoverySchedules/42' = {
                param($Request)
                $Request.Body
            }
        }
        $result = Rename-SafeguardSshKeyProfileItem -AssetPartitionId 7 -ItemType DiscoverySchedule 42 'New Name'
        $script:RequestMock.Requests.Method | Should -Be @('GET', 'GET', 'PUT')
        $result.Id | Should -Be 42
        $result.Name | Should -Be 'New Name'
        $result.RepeatInterval | Should -Be 3
    }
}
