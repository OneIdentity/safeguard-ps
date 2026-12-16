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
}
