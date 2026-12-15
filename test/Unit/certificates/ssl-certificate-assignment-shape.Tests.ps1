#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeDiscovery {
    $cases = @(
        @{ Name = "Set empty"; Initial = @(); Expected = @("target"); Clear = $false },
        @{ Name = "Set singleton"; Initial = @("other"); Expected = @("other", "target"); Clear = $false },
        @{ Name = "Set multiple"; Initial = @("other", "peer"); Expected = @("other", "peer", "target"); Clear = $false },
        @{ Name = "Repeat singleton"; Initial = @("target"); Expected = @("target"); Clear = $false },
        @{ Name = "Repeat multiple"; Initial = @("other", "target"); Expected = @("other", "target"); Clear = $false },
        @{ Name = "Clear empty"; Initial = @(); Expected = @(); Clear = $true },
        @{ Name = "Clear last"; Initial = @("target"); Expected = @(); Clear = $true },
        @{ Name = "Clear to singleton"; Initial = @("other", "target"); Expected = @("other"); Clear = $true },
        @{ Name = "Clear to multiple"; Initial = @("other", "target", "peer"); Expected = @("other", "peer"); Clear = $true },
        @{ Name = "Clear absent singleton"; Initial = @("other"); Expected = @("other"); Clear = $true }
    )
    $script:ShapeCases = foreach ($preserveArray in @($false, $true)) {
        foreach ($defaultResolution in @($false, $true)) {
            foreach ($case in $cases) {
                $case + @{ PreserveArray = $preserveArray; DefaultResolution = $defaultResolution }
            }
        }
    }
}

BeforeAll {
    $source = Get-Content (Join-Path $PSScriptRoot '..\..\..\src\certificates.psm1') -Raw
    # The certificate functions run in an isolated module with a recording REST stub, so the
    # stub cannot replace a live session's request handler.
    $script:ShapeModule = New-Module -ScriptBlock {
        param($Source)
        . ([scriptblock]::Create($Source))
        $script:Assignments = @()
        $script:Requests = @()
        $script:StatusReads = 0
        function Invoke-SafeguardMethod {
            param($Service, $Method, $RelativeUrl, $Body, $JsonBody, $AccessToken, $Appliance,
                [switch]$Insecure, [switch]$Anonymous)
            if ($Service -eq "Notification" -and $Method -eq "GET" -and $RelativeUrl -eq "Status") {
                $script:StatusReads++
                return [pscustomobject]@{ ApplianceId = "target" }
            }
            if ($Service -ne "Core" -or $RelativeUrl -ne "SslCertificates/test/Appliances") {
                throw "Unexpected request: $Service $Method $RelativeUrl"
            }
            if ($Method -eq "GET") {
                if ($script:PreserveArray) { Write-Output -NoEnumerate -InputObject $script:Assignments }
                else { $script:Assignments }
                return
            }
            if ($Method -ne "PUT") { throw "Unexpected method: $Method" }
            $json = if ($JsonBody) { $JsonBody } else { ConvertTo-Json -InputObject $Body -Depth 100 -Compress }
            if (-not $json.StartsWith("[")) { throw "PUT body must be a JSON array: $json" }
            $script:Requests += $json
            # Windows PowerShell emits a parsed JSON array as one object; enumerate it explicitly.
            $script:Assignments = @(($json | ConvertFrom-Json) | ForEach-Object { $_ })
        }
    } -ArgumentList $source
}

AfterAll {
    Remove-Module $script:ShapeModule -ErrorAction Stop
}

Describe 'SSL certificate appliance assignment request shape' {
    It '<Name>, default resolution=<DefaultResolution>, REST array preserved=<PreserveArray>' -ForEach $script:ShapeCases {
        $result = & $script:ShapeModule {
            param($Case)
            $script:PreserveArray = $Case.PreserveArray
            $script:Assignments = @($Case.Initial | ForEach-Object { [pscustomobject]@{ Id = $_; Name = "Preserved $_" } })
            $script:Requests = @()
            $script:StatusReads = 0
            $parameters = @{ Thumbprint = "test"; Appliance = "local-shape-check"; Insecure = $true }
            if (-not $Case.DefaultResolution) { $parameters.ApplianceId = "target" }
            if ($Case.Clear) { Clear-SafeguardSslCertificateForAppliance @parameters }
            else { Set-SafeguardSslCertificateForAppliance @parameters }
            $names = @{}
            foreach ($assignment in $script:Assignments) { $names[$assignment.Id] = $assignment.Name }
            [pscustomobject]@{
                Ids = @($script:Assignments | ForEach-Object { $_.Id })
                Names = $names
                RequestCount = $script:Requests.Count
                StatusReads = $script:StatusReads
            }
        } $_

        ($result.Ids -join ",") | Should -BeExactly ($Expected -join ",") -Because "unexpected assignments"
        $result.RequestCount | Should -Be 1 -Because "each call sends one PUT"
        foreach ($id in @($Initial | Where-Object { $_ -in $Expected })) {
            $result.Names[$id] | Should -Be "Preserved $id" -Because "existing assignment properties must be kept"
        }
        $result.StatusReads | Should -Be ([int]$DefaultResolution) -Because "the appliance ID is resolved only by default"
    }
}
