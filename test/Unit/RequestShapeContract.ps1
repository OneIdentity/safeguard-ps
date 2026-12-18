# Copyright (c) 2026 One Identity LLC. All rights reserved.
# Dot-source inside a Describe with Modules (the cmdlet module plus API-calling dependencies), optional
# ManifestModules, and Cases. Modules are imported from their .psm1 files. ManifestModules are used
# where the manifest loads them (the root safeguard-ps module, or a module such as certificates whose
# standalone import leaves aliases behind that break later manifest reloads). Each case supplies an
# Invoke scriptblock and an ordered Requests list.
# A request specifies Route ("METHOD RelativeUrl"), optional Service (default Core), optional Query
# and Body, JsonBody, or JsonShape (raw JSON compared by structure), and an optional Response fixture.
# A case with Throws specifies an expected error message.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'UnitTestHelpers.psm1')
    if ($Modules) { Get-SgPsUnitImportPath $Modules | ForEach-Object { Import-Module $_ } }
    else {
        # Pester mocks the instance Get-Module -All lists, which can be a stale copy after an earlier
        # file reloaded the manifest, so remove those copies before importing it.
        Get-Module -All (@('safeguard-ps') + @($ManifestModules)) | Remove-Module -Force
        Import-Module (Join-Path $PSScriptRoot '..\..\src\safeguard-ps.psd1')
    }
    $script:SavedSession = Save-SgPsUnitSession

    function ConvertTo-SgPsRequestShape {
        param($Value)

        # Compare JSON types and array order without depending on property order.
        if ($null -eq $Value -or $Value -is [string] -or $Value -is [ValueType]) {
            return ,$Value
        }
        if ($Value -is [System.Collections.IDictionary] -or $Value -is [pscustomobject]) {
            $shape = [ordered]@{}
            if ($Value -is [System.Collections.IDictionary]) {
                foreach ($key in ($Value.Keys | Sort-Object -CaseSensitive)) {
                    $shape[$key] = ConvertTo-SgPsRequestShape $Value[$key]
                }
            }
            else {
                foreach ($property in ($Value.PSObject.Properties | Sort-Object Name -CaseSensitive)) {
                    $shape[$property.Name] = ConvertTo-SgPsRequestShape $property.Value
                }
            }
            return $shape
        }
        if ($Value -is [System.Collections.IList]) {
            return ,@(
                foreach ($item in $Value) { ConvertTo-SgPsRequestShape $item }
            )
        }
        return ,$Value
    }
}

AfterAll {
    Restore-SgPsUnitSession $script:SavedSession
}

BeforeEach {
    Set-SgPsUnitSession
    foreach ($moduleName in @($Modules) + @($ManifestModules)) {
        if (-not $moduleName) { continue }
        Mock Invoke-SafeguardMethod -ModuleName $moduleName {
            Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl `
                -Parameters $Parameters -Body (ConvertTo-SgPsRequestShape $Body) -JsonBody $JsonBody
        }
    }
}

It '<Case>' -ForEach $Cases {
    $script:ExpectedRequests = @($Requests | Where-Object { $null -ne $_ })
    $routes = @{}
    foreach ($expected in $script:ExpectedRequests) {
        if (-not $expected.Service) { $expected.Service = 'Core' }
        $routes["$($expected.Service) $($expected.Route)"] = {
            param($Request)
            $next = $script:ExpectedRequests[$script:RequestMock.Requests.Count - 1]
            if ($null -eq $next -or "$($Request.Service) $($Request.Method) $($Request.RelativeUrl)" -ine "$($next.Service) $($next.Route)") {
                throw "Unexpected request order: $($Request.Service) $($Request.Method) $($Request.RelativeUrl); expected '$($next.Service) $($next.Route)'"
            }
            if ($next.ContainsKey('Response')) {
                # Each read returns a fresh object, as it would over HTTP. Like Invoke-SafeguardMethod,
                # nonempty arrays are enumerated and an empty array is emitted as one object.
                $json = ConvertTo-Json -InputObject @{ Value = $next.Response } -Depth 100
                $value = (ConvertFrom-Json -InputObject $json).Value
                if ($value -is [array] -and $value.Count -eq 0) { ,$value } else { $value }
            }
        }
    }
    $script:RequestMock = New-SgPsUnitRequestMock $routes

    if ($Throws) { { & $Invoke } | Should -Throw $Throws }
    else { & $Invoke | Out-Null }

    $script:RequestMock.Requests.Count | Should -Be $script:ExpectedRequests.Count
    for ($i = 0; $i -lt $script:ExpectedRequests.Count; $i++) {
        $actual = $script:RequestMock.Requests[$i]
        $expected = $script:ExpectedRequests[$i]
        $actual.Service | Should -Be $expected.Service
        $method, $url = $expected.Route -split ' ', 2
        $actual.Method | Should -Be $method
        $actual.RelativeUrl | Should -BeExactly $url
        $query = if ($actual.Parameters) { $actual.Parameters } else { @{} }
        $expectedQuery = if ($expected.Query) { $expected.Query } else { @{} }
        ConvertTo-Json -InputObject (ConvertTo-SgPsRequestShape $query) -Depth 100 -Compress |
            Should -BeExactly (ConvertTo-Json -InputObject (ConvertTo-SgPsRequestShape $expectedQuery) -Depth 100 -Compress) `
                -Because "$($expected.Route) must send the expected query"
        ConvertTo-Json -InputObject $actual.Body -Depth 100 -Compress |
            Should -BeExactly (ConvertTo-Json -InputObject (ConvertTo-SgPsRequestShape $expected.Body) -Depth 100 -Compress) `
                -Because "$($expected.Route) must send the expected body"
        if ($expected.ContainsKey('JsonShape')) {
            # Raw JSON whose whitespace varies by PowerShell version is compared by structure.
            ConvertTo-Json -InputObject (ConvertTo-SgPsRequestShape (ConvertFrom-Json -InputObject $actual.JsonBody)) -Depth 100 -Compress |
                Should -BeExactly (ConvertTo-Json -InputObject (ConvertTo-SgPsRequestShape $expected.JsonShape) -Depth 100 -Compress) `
                    -Because "$($expected.Route) must send the expected raw JSON structure"
        }
        else {
            $actual.JsonBody | Should -BeExactly ([string]$expected.JsonBody) -Because "$($expected.Route) must send the expected raw JSON"
        }
    }
}
