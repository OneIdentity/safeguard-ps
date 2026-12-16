# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

Describe 'Local PowerShell utilities' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
        Get-SgPsUnitImportPath ps-utilities | ForEach-Object { Import-Module $_ }
    }

    It 'returns <Expected> for IP address input <Address>' -TestCases @(
        @{ Address = '192.0.2.10'; Expected = $true }
        @{ Address = '2001:db8::1'; Expected = $true }
        @{ Address = '192.0.2.256'; Expected = $false }
        @{ Address = 'host.example.test'; Expected = $false }
    ) {
        Test-IpAddress $Address | Should -Be $Expected
    }

    It 'encodes binary certificate contents without text conversion' {
        $path = Join-Path $TestDrive 'example.der'
        [IO.File]::WriteAllBytes($path, [byte[]]@(0, 255, 128, 42))
        Get-CertificateFileContents $path | Should -BeExactly 'AP+AKg=='
    }

    It 'rejects files that are not public certificates' {
        $path = Join-Path $TestDrive 'malformed.pem'
        Set-Content -LiteralPath $path -Value 'not a certificate' -Encoding Ascii
        { Import-PublicCertificateFile $path } | Should -Throw '*not a PEM or DER encoded X.509 certificate*'
        { Import-PublicCertificateFile $TestDrive } | Should -Throw '*is not a file*'
    }

    It 'finds a tool in the first matching search tree' {
        $first = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'first')).FullName
        $second = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'second')).FullName
        $nested = (New-Item -ItemType Directory -Path (Join-Path $first 'nested')).FullName
        $expected = Join-Path $nested 'tool'
        Set-Content -LiteralPath $expected -Value 'first tool'
        Set-Content -LiteralPath (Join-Path $second 'tool') -Value 'second tool'
        Get-Tool @($first, $second) 'tool' | Should -BeExactly $expected
        { Get-Tool @($first, $second) 'missing' } | Should -Throw '*Unable to find missing*'
    }
}
