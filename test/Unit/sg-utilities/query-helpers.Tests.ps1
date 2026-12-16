# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

Describe 'Safeguard query helpers' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
        Get-SgPsUnitImportPath sg-utilities | ForEach-Object { Import-Module $_ }
    }

    It 'escapes apostrophes, wildcards, and backslashes as literal filter data' {
        ConvertTo-SafeguardFilterStringLiteral "LAB\O'Brien*" | Should -BeExactly "LAB\\O\'Brien\*"
        ConvertTo-SafeguardFilterStringLiteral '' | Should -BeExactly ''
    }

    It 'sends explicit page zero and limit without adding omitted query options' {
        $bound = [System.Collections.Generic.Dictionary[string,object]]::new()
        (New-SafeguardListQueryParameter $bound).Count | Should -Be 0
        $bound['Page'] = 0
        $bound['Limit'] = 10
        $bound['Fields'] = @('Id', 'Name')
        $query = New-SafeguardListQueryParameter $bound
        $query.Count | Should -Be 3
        $query.page | Should -Be 0
        $query.limit | Should -Be 10
        $query.fields | Should -BeExactly 'Id,Name'
    }

    It 'projects <Fields> while retaining fields needed for identity resolution' -TestCases @(
        @{ Fields = @('Name'); ApiFields = 'User.Name,User.Id'; Strip = 'Id' }
        @{ Fields = @('-Id', '-Description'); ApiFields = '-User.Description'; Strip = 'Id' }
        @{ Fields = @('-Id'); ApiFields = $null; Strip = 'Id' }
        @{ Fields = $null; ApiFields = $null; Strip = $null }
    ) {
        $projection = Get-SafeguardPrincipalFieldProjection $Fields -Required Id -Prefix 'User.'
        $projection.ApiFields | Should -Be $ApiFields
        @($projection.Strip) | Should -Be @($Strip | Where-Object { $_ })
    }

    It 'stops paging when a null response follows a single item and preserves the caller query' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Roles/7/Members' = {
                param($Request)
                $Request.Parameters.limit | Should -Be 100
                $Request.Parameters.fields | Should -Be 'Id'
                switch ($Request.Parameters.page) {
                    0 { [pscustomobject]@{ Id = 42 } }
                    1 { return $null }
                    default { throw "Unexpected page $($Request.Parameters.page)" }
                }
            }
        }
        Mock Invoke-SafeguardMethod -ModuleName sg-utilities {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters
        }
        $query = @{ fields = 'Id' }
        $items = @(Get-SafeguardAssignmentCollection -RelativeUrl 'Roles/7/Members' -Parameters $query)
        $items.Count | Should -Be 1
        $items[0].Id | Should -Be 42
        $script:RequestMock.Requests.Count | Should -Be 2
        $query.Count | Should -Be 1
    }
}
