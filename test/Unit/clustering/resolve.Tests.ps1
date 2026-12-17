# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath clustering | ForEach-Object { Import-Module $_ }
}

Describe 'Cluster member resolvers' {
    BeforeEach {
        Mock Invoke-SafeguardMethod -ModuleName clustering {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
        }
    }

    It 'reads a member directly by ID' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Cluster/Members/abc123' = { [pscustomobject]@{ Id = 'abc123'; Name = 'node1' } } }
        (Resolve-MemberAppliance 'abc123').Name | Should -BeExactly 'node1'
        $script:RequestMock.Requests[0].Parameters.fields | Should -BeExactly 'Id,IsLeader,Name,Ipv4Address,Ipv6Address,SslCertificateThumbprint,EnrolledSince'
    }

    It 'adds Health to the projection with -WithHealth' {
        $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Cluster/Members/abc123' = { [pscustomobject]@{ Id = 'abc123' } } }
        $null = Resolve-MemberAppliance 'abc123' -WithHealth
        $script:RequestMock.Requests[0].Parameters.fields | Should -BeLike '*,EnrolledSince,Health'
    }

    It 'searches by ID, name, or address when the direct read fails' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Cluster/Members/node1' = { throw 'Not found' }
            'Core GET Cluster/Members' = { [pscustomobject]@{ Id = 'abc123'; Name = 'node1' } }
        }
        Resolve-MemberApplianceId 'node1' | Should -BeExactly 'abc123'
        $script:RequestMock.Requests[1].Parameters.filter |
            Should -BeExactly "(Id ieq 'node1') or (Name ieq 'node1') or (Ipv4Address eq 'node1') or (Ipv6Address ieq 'node1')"
    }

    It 'throws when no member matches' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Cluster/Members/node9' = { throw 'Not found' }
            'Core GET Cluster/Members' = { }
        }
        { Resolve-MemberAppliance 'node9' } | Should -Throw "Unable to find cluster member matching 'node9'"
    }

    It 'escapes the search text in the filter' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            "Core GET Cluster/Members/O'Brien*" = { throw 'Not found' }
            'Core GET Cluster/Members' = { [pscustomobject]@{ Id = 'abc123'; Name = "o'brien*" } }
        }
        Resolve-MemberApplianceId "O'Brien*" | Should -BeExactly 'abc123'
        $script:RequestMock.Requests[1].Parameters.filter |
            Should -BeExactly "(Id ieq 'O\'Brien\*') or (Name ieq 'O\'Brien\*') or (Ipv4Address eq 'O\'Brien\*') or (Ipv6Address ieq 'O\'Brien\*')"
    }

    It 'matches the <Field> exactly' -TestCases @(
        @{ Field = 'Id'; Member = [pscustomobject]@{ Id = 'NODE1'; Name = 'x' } }
        @{ Field = 'Name'; Member = [pscustomobject]@{ Id = 'abc123'; Name = 'Node1' } }
        @{ Field = 'Ipv4Address'; Member = [pscustomobject]@{ Id = 'abc123'; Ipv4Address = 'node1' } }
        @{ Field = 'Ipv6Address'; Member = [pscustomobject]@{ Id = 'abc123'; Ipv6Address = 'NODE1' } }
    ) {
        $script:Member = $Member
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Cluster/Members/node1' = { throw 'Not found' }
            'Core GET Cluster/Members' = { [pscustomobject]@{ Id = 'zzz'; Name = 'node10' }; $script:Member }
        }
        Resolve-MemberApplianceId 'node1' | Should -BeExactly $Member.Id
    }

    It 'ignores members that do not match exactly' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Cluster/Members/node1' = { throw 'Not found' }
            'Core GET Cluster/Members' = { [pscustomobject]@{ Id = 'abc123'; Name = 'node10' } }
        }
        { Resolve-MemberAppliance 'node1' } | Should -Throw "Unable to find cluster member matching 'node1'"
    }

    It 'reports ambiguous members' {
        $script:RequestMock = New-SgPsUnitRequestMock @{
            'Core GET Cluster/Members/node1' = { throw 'Not found' }
            'Core GET Cluster/Members' = { [pscustomobject]@{ Id = 'a'; Name = 'node1' }; [pscustomobject]@{ Id = 'b'; Ipv4Address = 'node1' } }
        }
        { Resolve-MemberAppliance 'node1' } | Should -Throw "Found 2 cluster members matching 'node1'; specify the cluster member by Id"
    }
}
