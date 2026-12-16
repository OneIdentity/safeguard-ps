# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

Describe 'Safeguard request internals' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
        Import-Module (Get-SgPsUnitImportPath safeguard-ps | Select-Object -First 1)
    }

    It 'builds a versioned URL without a query for empty parameters' {
        InModuleScope safeguard-ps {
            New-SafeguardUrl 'example.test:8443' Appliance 4 'Status' -Parameters @{} |
                Should -BeExactly 'https://example.test:8443/service/appliance/v4/Status'
        }
    }

    It 'encodes quoted filter values and paging in a versioned URL' {
        InModuleScope safeguard-ps {
            $query = [ordered]@{ filter = "Name eq 'A & B'"; page = 0 }
            $url = [uri](New-SafeguardUrl 'example.test' Core 4 'Assets' -Parameters $query)
            $url.AbsolutePath | Should -BeExactly '/service/core/v4/Assets'
            $options = $url.Query.TrimStart('?') -split '&'
            $options.Count | Should -Be 2
            [uri]::UnescapeDataString($options[0]) | Should -BeExactly "filter=Name eq 'A & B'"
            $options[1] | Should -BeExactly 'page=0'
        }
    }

    It 'reports <Expected> for an rSTS PKCE error' -TestCases @(
        @{ Details = '{"error_description":"Invalid credentials"}'; Expected = 'Invalid credentials' }
        @{ Details = '{"Message":"Invalid session"}'; Expected = 'Invalid session' }
        @{ Details = '  Invalid password.  '; Expected = 'Invalid password.' }
        @{ Details = $null; Expected = 'Transport failed' }
    ) {
        InModuleScope safeguard-ps -Parameters @{ Details = $Details; Expected = $Expected } {
            param($Details, $Expected)
            $exception = [InvalidOperationException]::new('Transport failed')
            $record = [Management.Automation.ErrorRecord]::new($exception, 'Failed', 'InvalidOperation', $null)
            if ($Details) { $record.ErrorDetails = [Management.Automation.ErrorDetails]::new($Details) }
            Get-RstsPkceErrorMessage $record 'Sign-in failed' | Should -BeExactly "Sign-in failed: $Expected"
        }
    }

    It 'preserves <Shape> at the REST output boundary' -TestCases @(
        @{ Shape = 'a single object'; ExpectedIds = @(7); ExpectedOutputCount = 1 }
        @{ Shape = 'a nonempty array'; ExpectedIds = @(7, 8); ExpectedOutputCount = 2 }
        @{ Shape = 'an empty array'; ExpectedIds = @(); ExpectedOutputCount = 1 }
        @{ Shape = 'null'; ExpectedIds = @(); ExpectedOutputCount = 0 }
    ) {
        $script:FixtureShape = $Shape
        Mock Invoke-RestMethod -ModuleName safeguard-ps {
            $Method | Should -Be 'GET'
            $Uri.AbsolutePath | Should -BeExactly '/service/core/v4/Assets'
            $Headers.Authorization | Should -BeExactly 'Bearer unit-test-token'
            switch ($script:FixtureShape) {
                'a single object' { [pscustomobject]@{ Id = 7 } }
                'a nonempty array' { ,@([pscustomobject]@{ Id = 7 }, [pscustomobject]@{ Id = 8 }) }
                'an empty array' { ,@() }
                'null' { return $null }
                default { throw "Unexpected fixture shape: $script:FixtureShape" }
            }
        }
        $result = @(InModuleScope safeguard-ps {
            Invoke-Internal 'example.test' Core GET 4 Assets @{ Authorization = 'Bearer unit-test-token' }
        })
        $result.Count | Should -Be $ExpectedOutputCount
        if ($Shape -eq 'an empty array') {
            ($result[0] -is [array]) | Should -BeTrue
            $result[0].Count | Should -Be 0
        }
        else {
            @($result | ForEach-Object Id) | Should -Be $ExpectedIds
        }
        Should -Invoke Invoke-RestMethod -ModuleName safeguard-ps -Times 1 -Exactly
    }

    It 'serializes a nested object once and sends raw JSON unchanged' {
        Mock Invoke-RestMethod -ModuleName safeguard-ps {
            $Method | Should -Be 'POST'
            $Headers['Content-Type'] | Should -BeExactly 'application/json'
            [Text.Encoding]::UTF8.GetString([byte[]]$Body)
        }
        InModuleScope safeguard-ps {
            $headers = @{ 'Content-Type' = 'application/json' }
            $payload = @{ Item = @{ Details = @{ Settings = @{ Name = 'Nested' } } } }
            $sent = Invoke-Internal 'example.test' Core POST 4 Assets $headers -Body $payload
            ($sent | ConvertFrom-Json).Item.Details.Settings.Name | Should -BeExactly 'Nested'
            $raw = '{ "Name": "As sent" }'
            Invoke-Internal 'example.test' Core POST 4 Assets $headers -JsonBody $raw | Should -BeExactly $raw
        }
    }
}
