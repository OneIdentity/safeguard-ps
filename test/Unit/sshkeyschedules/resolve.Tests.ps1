# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath assetpartitions, sshkeyschedules | ForEach-Object { Import-Module $_ }
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}
BeforeDiscovery {
    $script:ItemTypes = @(
        @{ ItemType = 'CheckSchedule'; Wrapper = 'Resolve-SafeguardSshKeyCheckScheduleId'; Collection = 'SshKeyCheckSchedules'; Noun = 'SSH key check schedule' }
        @{ ItemType = 'ChangeSchedule'; Wrapper = 'Resolve-SafeguardSshKeyChangeScheduleId'; Collection = 'SshKeyChangeSchedules'; Noun = 'SSH key change schedule' }
        @{ ItemType = 'DiscoverySchedule'; Wrapper = 'Resolve-SafeguardSshKeyDiscoveryScheduleId'; Collection = 'SshKeyDiscoverySchedules'; Noun = 'SSH key discovery schedule' }
        @{ ItemType = 'Profile'; Wrapper = 'Resolve-SafeguardSshKeyProfileId'; Collection = 'SshKeyProfiles'; Noun = 'SSH key profile' }
    )
    $script:Specs = foreach ($item in $script:ItemTypes) {
        $base = @{ Module = 'sshkeyschedules'; Fields = @('Name'); Noun = $item.Noun; Nouns = "$($item.Noun)s" }
        $base + @{ Resolver = "Resolve-SafeguardSshKeyProfileItemId -ItemType $($item.ItemType)"; Path = "AssetPartitions/$($item.Collection)"
                   Invoke = [scriptblock]::Create("param(`$Value) Resolve-SafeguardSshKeyProfileItemId -ItemType $($item.ItemType) `$Value") }
        $base + @{ Resolver = "Resolve-SafeguardSshKeyProfileItemId -ItemType $($item.ItemType) -AssetPartitionId 3"; Path = "AssetPartitions/3/$($item.Collection)"
                   Scope = ' in asset partition (Id=3)'
                   IdScope = @{ Path = "AssetPartitions/3/$($item.Collection)"; Filter = 'Id eq {0} and AssetPartitionId eq 3' }
                   Invoke = [scriptblock]::Create("param(`$Value) Resolve-SafeguardSshKeyProfileItemId -ItemType $($item.ItemType) -AssetPartitionId 3 `$Value") }
        $base + @{ Resolver = $item.Wrapper; Path = "AssetPartitions/$($item.Collection)" }
        $base + @{ Resolver = "$($item.Wrapper) -AssetPartitionId 3"; Path = "AssetPartitions/3/$($item.Collection)"
                   Scope = ' in asset partition (Id=3)'
                   IdScope = @{ Path = "AssetPartitions/3/$($item.Collection)"; Filter = 'Id eq {0} and AssetPartitionId eq 3' }
                   Invoke = [scriptblock]::Create("param(`$Value) $($item.Wrapper) -AssetPartitionId 3 `$Value") }
    }
}

Describe '<Resolver> contract' -ForEach $script:Specs {
    . (Join-Path $PSScriptRoot '..\ResolverContract.ps1')
}

Describe '<Wrapper> partition scope' -ForEach $script:ItemTypes {
    BeforeEach {
        Set-SgPsUnitSession
        Mock Invoke-SafeguardMethod -ModuleName sshkeyschedules {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
    }

    It 'scopes a numeric AssetPartition' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET AssetPartitions/3/$Collection" = { [pscustomobject]@{ Id = 44; Name = 'Nightly' } } }
        & $Wrapper -AssetPartition 3 'Nightly' | Should -Be 44
    }

    It 'uses the session asset partition' {
        Set-SgPsUnitSession @{ Appliance = '192.0.2.10'; AccessToken = 'unit-test-token'; Version = 4; AssetPartitionId = 5 }
        $script:RequestMock = New-SgPsUnitRequestMock @{ "Core GET AssetPartitions/5/$Collection" = { [pscustomobject]@{ Id = 45; Name = 'Nightly' } } }
        & $Wrapper 'Nightly' | Should -Be 45
    }
}
