#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'UnitTestHelpers.psm1')
    $src = Join-Path $PSScriptRoot '..\..\..\src'
    Import-Module (Join-Path $src 'safeguard-ps.psd1') -Force
    Import-Module (Join-Path $src 'assets.psm1')
    Import-Module (Join-Path $src 'assetpartitions.psm1')
    $script:SavedSession = Save-SgPsUnitSession
}

AfterAll {
    Restore-SgPsUnitSession -SavedSession $script:SavedSession
}

Describe 'Account elevation groups validate the persisted parent' {
    BeforeEach {
        Set-SgPsUnitSession -Session $null
        $script:Assets = @(
            [pscustomobject]@{ Id = 11; Name = 'asset-a'; AssetPartitionId = 7 }
            [pscustomobject]@{ Id = 22; Name = 'asset-b'; AssetPartitionId = 8 }
        )
        $script:Accounts = @(
            [pscustomobject]@{
                Id = 101; Name = 'login-a'; Asset = @{ Id = 11 }
                PrivilegeGroupMembershipList = @('old-a')
                Description = 'keep-a'; DomainName = 'domain-a'
                PasswordProfile = @{ Id = 31 }; Custom = @{ Enabled = $false; Values = @('a', 'b') }
            }
            [pscustomobject]@{
                Id = 202; Name = 'login-b'; Asset = @{ Id = 22 }
                PrivilegeGroupMembershipList = @('old-b')
                Description = 'keep-b'; DomainName = 'domain-b'
                PasswordProfile = @{ Id = 32 }; Custom = @{ Enabled = $true; Values = @('c') }
            }
        )
        Mock Invoke-SafeguardMethod { throw "Unexpected request: $Method $RelativeUrl" } -ModuleName assets
        Mock Invoke-SafeguardMethod { throw "Unexpected partition request: $Method $RelativeUrl" } -ModuleName assetpartitions
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{ Id = 7; Name = 'partition-a' }
        } -ModuleName assetpartitions -ParameterFilter {
            $Method -eq 'GET' -and $RelativeUrl -eq 'AssetPartitions' -and $Parameters.filter -eq "Name ieq 'partition-a'"
        }
        Mock Invoke-SafeguardMethod {
            $candidates = $script:Assets
            if ($RelativeUrl -match '^AssetPartitions/(\d+)/Assets$') {
                $partitionId = [int]$Matches[1]
                $candidates = @($candidates | Where-Object AssetPartitionId -EQ $partitionId)
            }
            if ($Parameters.filter -match "^Name ieq '([^']+)'$") {
                $candidates | Where-Object Name -EQ $Matches[1]
            }
            elseif ($Parameters.filter -match '^Id eq (\d+) and AssetPartitionId eq (\d+)$') {
                $candidates | Where-Object Id -EQ ([int]$Matches[1])
            }
            else { throw "Unexpected asset filter: $($Parameters.filter)" }
        } -ModuleName assets -ParameterFilter {
            $Method -eq 'GET' -and $RelativeUrl -match '^(Assets|AssetPartitions/\d+/Assets)$'
        }
        Mock Invoke-SafeguardMethod {
            $candidates = $script:Accounts
            if ($RelativeUrl -match '^Assets/(\d+)/Accounts$') {
                $assetId = [int]$Matches[1]
                $candidates = @($candidates | Where-Object { $_.Asset.Id -eq $assetId })
            }
            elseif ($RelativeUrl -match '^AssetPartitions/(\d+)/Accounts$') {
                $partitionId = [int]$Matches[1]
                $assetIds = @($script:Assets | Where-Object AssetPartitionId -EQ $partitionId | Select-Object -ExpandProperty Id)
                $candidates = @($candidates | Where-Object { $_.Asset.Id -in $assetIds })
            }
            if ($Parameters.filter -match '^Id eq (\d+)$') {
                $candidates | Where-Object Id -EQ ([int]$Matches[1])
            }
            elseif ($Parameters.filter -match "^Name ieq '([^']+)'$") {
                $candidates | Where-Object Name -EQ $Matches[1]
            }
            else { throw "Unexpected account filter: $($Parameters.filter)" }
        } -ModuleName assets -ParameterFilter {
            $Method -eq 'GET' -and $RelativeUrl -match '^(AssetAccounts|Assets/\d+/Accounts|AssetPartitions/\d+/Accounts)$'
        }
        Mock Invoke-SafeguardMethod {
            $id = [int]($RelativeUrl -split '/')[-1]
            # Return a detached API-shaped record so local mutation is not persistence.
            $script:Accounts | Where-Object Id -EQ $id | ConvertTo-Json -Depth 100 | ConvertFrom-Json
        } -ModuleName assets -ParameterFilter {
            $Method -eq 'GET' -and $RelativeUrl -match '^AssetAccounts/\d+$'
        }
        Mock Invoke-SafeguardMethod {
            $Body
        } -ModuleName assets -ParameterFilter {
            $Method -eq 'PUT' -and $RelativeUrl -match '^AssetAccounts/\d+$'
        }
    }

    It 'rejects a mismatched <Selector> without output or PUTs' -ForEach @(
        @{ Selector = 'numeric ID'; Asset = 11; Account = 202 }
        @{ Selector = 'object with forged parent'; Asset = 11; Account = [pscustomobject]@{ Id = '202'; Asset = @{ Id = 11 } } }
        @{ Selector = 'asset object'; Asset = [pscustomobject]@{ Id = 11 }; Account = 202 }
        @{ Selector = 'asset name'; Asset = 'asset-a'; Account = 202 }
    ) {
        $output = [System.Collections.Generic.List[object]]::new()
        { Get-SafeguardAccountElevationGroup $Asset $Account | ForEach-Object { $output.Add($_) } } |
            Should -Throw '*Account Id 202 does not belong to asset Id 11*'
        { Set-SafeguardAccountElevationGroup $Asset $Account -PrivilegeGroupMembershipList @('new') } |
            Should -Throw '*Account Id 202 does not belong to asset Id 11*'

        $output.Count | Should -Be 0
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -Times 0 -Exactly -ParameterFilter { $Method -eq 'PUT' }
        $script:Accounts[0].PrivilegeGroupMembershipList | Should -Be @('old-a')
        $script:Accounts[1].PrivilegeGroupMembershipList | Should -Be @('old-b')
    }

    It 'resolves a same-parent <Selector> and replaces or clears with one PUT' -ForEach @(
        @{ Selector = 'numeric pair'; Asset = 11; Account = 101; Groups = @('new-a', 'new-b') }
        @{ Selector = 'object pair'; Asset = [pscustomobject]@{ Id = 11 }; Account = [pscustomobject]@{ Id = 101 }; Groups = @() }
        @{ Selector = 'name pair'; Asset = 'asset-a'; Account = 'login-a'; Groups = @('replacement') }
    ) {
        @(Get-SafeguardAccountElevationGroup $Asset $Account) | Should -Be @('old-a')
        $updated = Set-SafeguardAccountElevationGroup $Asset $Account -PrivilegeGroupMembershipList $Groups

        $updated.Id | Should -Be 101
        @($updated.PrivilegeGroupMembershipList) | Should -Be $Groups
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'PUT' -and $RelativeUrl -eq 'AssetAccounts/101' -and $Body.Id -eq 101 -and
            $Body.Asset.Id -eq 11 -and $Body.Description -eq 'keep-a' -and $Body.DomainName -eq 'domain-a' -and
            $Body.PasswordProfile.Id -eq 31 -and $Body.Custom.Enabled -eq $false -and
            ($Body.Custom.Values -join ',') -eq 'a,b' -and
            ($Body.PrivilegeGroupMembershipList -join ',') -eq ($Groups -join ',')
        }
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -Times 1 -Exactly -ParameterFilter { $Method -eq 'PUT' }
    }

    It 'preserves account-ID-only calls with one account read and one PUT' {
        @(Get-SafeguardAccountElevationGroup -AccountToGet 202) | Should -Be @('old-b')
        $updated = Set-SafeguardAccountElevationGroup -AccountToEdit 202 -PrivilegeGroupMembershipList @()

        $updated.Id | Should -Be 202
        @($updated.PrivilegeGroupMembershipList).Count | Should -Be 0
        $updated.Description | Should -BeExactly 'keep-b'
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -Times 2 -Exactly -ParameterFilter {
            $Method -eq 'GET' -and $RelativeUrl -eq 'AssetAccounts/202'
        }
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'PUT' -and $RelativeUrl -eq 'AssetAccounts/202' -and $Body.Asset.Id -eq 22
        }
    }

    It 'preserves <Scope> partition resolution and rejects accounts outside it' -ForEach @(
        @{ Scope = 'explicit ID'; Parameters = @{ AssetPartitionId = 7 } }
        @{ Scope = 'explicit name'; Parameters = @{ AssetPartition = 'partition-a' } }
        @{ Scope = 'session'; Parameters = @{} }
        @{ Scope = 'explicit ID overriding name and session'; Parameters = @{ AssetPartitionId = 7; AssetPartition = 8 } }
    ) {
        if ($Scope -eq 'session') { $global:SafeguardSession = @{ AssetPartitionId = 7 } }
        elseif ($Scope -eq 'explicit ID overriding name and session') { $global:SafeguardSession = @{ AssetPartitionId = 8 } }
        @(Get-SafeguardAccountElevationGroup @Parameters -AssetToGet 11 -AccountToGet 101) | Should -Be @('old-a')
        $updated = Set-SafeguardAccountElevationGroup @Parameters -AssetToEdit 11 -AccountToEdit 101 `
            -PrivilegeGroupMembershipList @('scoped')
        $updated.PrivilegeGroupMembershipList | Should -Be @('scoped')
        { Get-SafeguardAccountElevationGroup @Parameters -AccountToGet 202 } | Should -Throw '*Unable to find account*'
        { Set-SafeguardAccountElevationGroup @Parameters -AccountToEdit 202 -PrivilegeGroupMembershipList @() } |
            Should -Throw '*Unable to find account*'
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -Times 1 -Exactly -ParameterFilter { $Method -eq 'PUT' }
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -Times 0 -Exactly -ParameterFilter {
            $Method -eq 'PUT' -and $RelativeUrl -eq 'AssetAccounts/202'
        }
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -ParameterFilter {
            $Method -eq 'GET' -and $RelativeUrl -eq 'AssetPartitions/7/Accounts' -and $Parameters.filter -eq 'Id eq 101'
        }
    }

    It 'fails closed when the persisted account has no parent' {
        $script:Accounts[0].Asset = $null

        { Get-SafeguardAccountElevationGroup 11 101 } | Should -Throw '*does not belong to asset Id 11*'
        { Set-SafeguardAccountElevationGroup 11 101 -PrivilegeGroupMembershipList @() } |
            Should -Throw '*does not belong to asset Id 11*'
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -Times 0 -Exactly -ParameterFilter { $Method -eq 'PUT' }
    }

    It 'emits no groups for a supported empty list' {
        $script:Accounts[0].PrivilegeGroupMembershipList = @()

        @(Get-SafeguardAccountElevationGroup 11 101).Count | Should -Be 0
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -Times 0 -Exactly -ParameterFilter { $Method -eq 'PUT' }
    }

    It 'propagates persisted account read errors without PUTs' {
        Mock Invoke-SafeguardMethod { throw 'account read denied' } -ModuleName assets -ParameterFilter {
            $Method -eq 'GET' -and $RelativeUrl -eq 'AssetAccounts/101'
        }
        { Get-SafeguardAccountElevationGroup 11 101 } | Should -Throw '*account read denied*'
        { Set-SafeguardAccountElevationGroup 11 101 -PrivilegeGroupMembershipList @() } | Should -Throw '*account read denied*'
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -Times 0 -Exactly -ParameterFilter { $Method -eq 'PUT' }
    }

    It 'propagates PUT errors' {
        Mock Invoke-SafeguardMethod { throw 'account write denied' } -ModuleName assets -ParameterFilter { $Method -eq 'PUT' }
        { Set-SafeguardAccountElevationGroup 11 101 -PrivilegeGroupMembershipList @() } | Should -Throw '*account write denied*'
        Should -Invoke Invoke-SafeguardMethod -ModuleName assets -Times 1 -Exactly -ParameterFilter { $Method -eq 'PUT' }
    }
}
