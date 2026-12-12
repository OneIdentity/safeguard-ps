#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    $src = Join-Path $PSScriptRoot '..\..\..\src'
    Import-Module (Join-Path $src 'safeguard-ps.psd1') -Force
    Import-Module (Join-Path $src 'assets.psm1')
    Import-Module (Join-Path $src 'directories.psm1')
    $script:SavedSession = $global:SafeguardSession

    # Applies the API fields syntax to a synthetic record: a leading '-' excludes every listed
    # field, otherwise only the listed (optionally nested) fields are returned.
    function script:ConvertTo-SimulatedProjection
    {
        param([object]$Item, [string]$Fields)

        $copy = $Item | ConvertTo-Json -Depth 10 | ConvertFrom-Json
        if (-not $Fields) { return $copy }
        if ($Fields.StartsWith('-'))
        {
            foreach ($name in ($Fields.Substring(1) -split ',' | ForEach-Object { $_.Trim().TrimStart('-') }))
            {
                $parts = $name -split '\.', 2
                if ($parts.Count -eq 1) { $copy.PSObject.Properties.Remove($parts[0]) }
                elseif ($copy.($parts[0])) { $copy.($parts[0]).PSObject.Properties.Remove($parts[1]) }
            }
            return $copy
        }
        $result = [ordered]@{}
        foreach ($name in ($Fields -split ',' | ForEach-Object { $_.Trim() }))
        {
            $parts = $name -split '\.', 2
            if ($parts.Count -eq 1) { $result[$parts[0]] = $copy.($parts[0]) }
            else
            {
                if (-not $result.Contains($parts[0])) { $result[$parts[0]] = [ordered]@{} }
                $result[$parts[0]][$parts[1]] = $copy.($parts[0]).($parts[1])
            }
        }
        $result | ConvertTo-Json -Depth 10 | ConvertFrom-Json
    }

    function script:Get-PropertyName
    {
        param([object]$Item)
        @($Item.PSObject.Properties.Name) -join ','
    }
}

AfterAll {
    $global:SafeguardSession = $script:SavedSession
}

Describe 'Unscoped directory account projections' {
    BeforeEach {
        $global:SafeguardSession = $null
        $script:Requests = [System.Collections.Generic.List[object]]::new()
        $script:ParentRequests = [System.Collections.Generic.List[object]]::new()
        $script:Parents = @{
            10 = [pscustomobject]@{ Id = 10; Name = 'corp.example'; IsDirectory = $true }
            20 = [pscustomobject]@{ Id = 20; Name = 'domain-joined-server'; IsDirectory = $false }
        }
        # Order is significant: the directory results must keep the API order (3 before 1).
        $script:Accounts = @(
            [pscustomobject]@{ Id = 3; Name = 'svc-c'; Description = 'third'; DomainName = 'corp.example'; Asset = [pscustomobject]@{ Id = 10; Name = 'corp.example' } }
            [pscustomobject]@{ Id = 2; Name = 'svc-b'; Description = 'second'; DomainName = 'corp.example'; Asset = [pscustomobject]@{ Id = 20; Name = 'domain-joined-server' } }
            [pscustomobject]@{ Id = 1; Name = 'svc-a'; Description = 'first'; DomainName = 'corp.example'; Asset = [pscustomobject]@{ Id = 10; Name = 'corp.example' } }
        )

        Mock Invoke-SafeguardMethod { throw "Unexpected request: $Method $RelativeUrl" } -ModuleName assets
        Mock Invoke-SafeguardMethod { throw "Unexpected request: $Method $RelativeUrl" } -ModuleName directories
        Mock Invoke-SafeguardMethod {
            $script:Requests.Add([pscustomobject]@{ Url = $RelativeUrl; Parameters = $Parameters.Clone() })
            foreach ($account in $script:Accounts) { ConvertTo-SimulatedProjection $account $Parameters['fields'] }
        } -ModuleName assets -ParameterFilter { $Method -eq 'GET' -and $RelativeUrl -eq 'AssetAccounts' }
        Mock Invoke-SafeguardMethod {
            $script:ParentRequests.Add([pscustomobject]@{ Url = $RelativeUrl; Parameters = $Parameters.Clone() })
            $script:Parents[[int]($RelativeUrl -replace '^Assets/', '')]
        } -ModuleName directories -ParameterFilter { $Method -eq 'GET' -and $RelativeUrl -match '^Assets/\d+$' }

        $script:Commands = @{
            Get = { param($Fields) if ($PSBoundParameters.ContainsKey('Fields')) { Get-SafeguardDirectoryAccount -Fields $Fields } else { Get-SafeguardDirectoryAccount } }
            FindSearch = { param($Fields) if ($PSBoundParameters.ContainsKey('Fields')) { Find-SafeguardDirectoryAccount 'svc' -Fields $Fields } else { Find-SafeguardDirectoryAccount 'svc' } }
            FindQuery = { param($Fields) if ($PSBoundParameters.ContainsKey('Fields')) { Find-SafeguardDirectoryAccount -QueryFilter "Name sw 'svc'" -Fields $Fields } else { Find-SafeguardDirectoryAccount -QueryFilter "Name sw 'svc'" } }
        }
    }

    $cases = @(@{ Command = 'Get' }, @{ Command = 'FindSearch' }, @{ Command = 'FindQuery' })

    It '<Command> preserves the search or query and the API order, and classifies each parent once' -TestCases $cases {
        $result = @(& $script:Commands[$Command])

        $result.Id | Should -Be @(3, 1)
        $script:Requests.Count | Should -Be 1
        $request = $script:Requests[0].Parameters
        switch ($Command)
        {
            'Get' { $request.ContainsKey('q') | Should -BeFalse; $request.ContainsKey('filter') | Should -BeFalse }
            'FindSearch' { $request['q'] | Should -Be 'svc'; $request.ContainsKey('filter') | Should -BeFalse }
            'FindQuery' { $request['filter'] | Should -Be "Name sw 'svc'"; $request.ContainsKey('q') | Should -BeFalse }
        }
        @($script:ParentRequests.Url | Sort-Object) | Should -Be @('Assets/10', 'Assets/20')
        @($script:ParentRequests | ForEach-Object { $_.Parameters['fields'] } | Select-Object -Unique) | Should -Be 'Id,Name,IsDirectory'
    }

    It '<Command> sends no fields by default and returns the full records' -TestCases $cases {
        $result = @(& $script:Commands[$Command])

        $script:Requests[0].Parameters.ContainsKey('fields') | Should -BeFalse
        $result.Id | Should -Be @(3, 1)
        Get-PropertyName $result[0] | Should -Be 'Id,Name,Description,DomainName,Asset'
        $result[0].Asset.Id | Should -Be 10
    }

    It '<Command> adds Asset.Id to an include list and removes the whole Asset afterward' -TestCases $cases {
        $result = @(& $script:Commands[$Command] -Fields 'Id', 'Name')

        $script:Requests[0].Parameters['fields'] | Should -Be 'Id,Name,Asset.Id'
        $result.Id | Should -Be @(3, 1)
        $result | ForEach-Object { Get-PropertyName $_ | Should -Be 'Id,Name' }
    }

    It '<Command> sends an include list that already returns Asset unchanged' -TestCases $cases {
        $result = @(& $script:Commands[$Command] -Fields 'Id,Asset')

        $script:Requests[0].Parameters['fields'] | Should -Be 'Id,Asset'
        $result.Id | Should -Be @(3, 1)
        Get-PropertyName $result[0] | Should -Be 'Id,Asset'
        Get-PropertyName $result[0].Asset | Should -Be 'Id,Name'
    }

    It '<Command> adds Asset.Id to a nested include and removes only Asset.Id afterward' -TestCases $cases {
        $result = @(& $script:Commands[$Command] -Fields 'Id,Asset.Name')

        $script:Requests[0].Parameters['fields'] | Should -Be 'Id,Asset.Name,Asset.Id'
        $result.Id | Should -Be @(3, 1)
        Get-PropertyName $result[0] | Should -Be 'Id,Asset'
        Get-PropertyName $result[0].Asset | Should -Be 'Name'
        $result[0].Asset.Name | Should -Be 'corp.example'
    }

    It '<Command> sends an unrelated exclusion unchanged and keeps Asset' -TestCases $cases {
        $result = @(& $script:Commands[$Command] -Fields '-Description')

        $script:Requests[0].Parameters['fields'] | Should -Be '-Description'
        $result.Id | Should -Be @(3, 1)
        Get-PropertyName $result[0] | Should -Be 'Id,Name,DomainName,Asset'
        Get-PropertyName $result[0].Asset | Should -Be 'Id,Name'
    }

    It '<Command> sends an exclusion that only names nested non-ID parent fields unchanged' -TestCases $cases {
        $result = @(& $script:Commands[$Command] -Fields '-Description,Asset.Name')

        $script:Requests[0].Parameters['fields'] | Should -Be '-Description,Asset.Name'
        $result.Id | Should -Be @(3, 1)
        Get-PropertyName $result[0].Asset | Should -Be 'Id'
    }

    It '<Command> honors an explicit Asset exclusion after classifying with it' -TestCases $cases {
        $result = @(& $script:Commands[$Command] -Fields '-Description', 'Asset')

        $script:Requests[0].Parameters['fields'] | Should -Be '-Description'
        $result.Id | Should -Be @(3, 1)
        $result | ForEach-Object { Get-PropertyName $_ | Should -Be 'Id,Name,DomainName' }
    }

    It '<Command> honors an explicit Asset.Id exclusion after classifying with it' -TestCases $cases {
        $result = @(& $script:Commands[$Command] -Fields '-Asset.Id')

        $script:Requests[0].Parameters.ContainsKey('fields') | Should -BeFalse
        $result.Id | Should -Be @(3, 1)
        Get-PropertyName $result[0] | Should -Be 'Id,Name,Description,DomainName,Asset'
        Get-PropertyName $result[0].Asset | Should -Be 'Name'
    }

    It '<Command> honors a bare Asset exclusion' -TestCases $cases {
        $result = @(& $script:Commands[$Command] -Fields '-Asset')

        $script:Requests[0].Parameters.ContainsKey('fields') | Should -BeFalse
        $result.Id | Should -Be @(3, 1)
        $result | ForEach-Object { Get-PropertyName $_ | Should -Be 'Id,Name,Description,DomainName' }
    }

    It '<Command> reports a missing parent asset ID instead of dropping the account' -TestCases $cases {
        $script:Accounts[0].Asset = $null

        { & $script:Commands[$Command] -Fields '-Description' } | Should -Throw '*Unable to determine the parent asset*svc-c*'
    }

    It '<Command> reports a parent whose classification cannot be read' -TestCases $cases {
        $script:Parents.Remove(20)

        { & $script:Commands[$Command] -Fields '-Description' } | Should -Throw '*Unable to read parent asset (Id=20)*'
    }
}

Describe 'Scoped directory account projections' {
    BeforeEach {
        $global:SafeguardSession = $null
        $script:Requests = [System.Collections.Generic.List[object]]::new()
        Mock Invoke-SafeguardMethod { throw "Unexpected request: $Method $RelativeUrl" } -ModuleName assets
        Mock Invoke-SafeguardMethod { throw "Unexpected request: $Method $RelativeUrl" } -ModuleName directories
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{ Id = 10; Name = 'corp.example'; IsDirectory = $true }
        } -ModuleName directories -ParameterFilter { $Method -eq 'GET' -and $RelativeUrl -eq 'Assets/10' }
        Mock Invoke-SafeguardMethod {
            [pscustomobject]@{ Id = 10; Name = 'corp.example' }
        } -ModuleName assets -ParameterFilter { $Method -eq 'GET' -and $RelativeUrl -eq 'Assets' }
        Mock Invoke-SafeguardMethod {
            $script:Requests.Add([pscustomobject]@{ Url = $RelativeUrl; Parameters = $Parameters.Clone() })
            [pscustomobject]@{ Id = 1; Name = 'svc-a'; DomainName = 'corp.example' }
        } -ModuleName assets -ParameterFilter { $Method -eq 'GET' -and $RelativeUrl -eq 'Assets/10/Accounts' }
    }

    It 'passes the caller projection through unchanged' {
        $result = @(Get-SafeguardDirectoryAccount -DirectoryToGet 10 -Fields '-Description,Asset')

        $script:Requests.Count | Should -Be 1
        $script:Requests[0].Parameters['fields'] | Should -Be '-Description,Asset'
        $result.Id | Should -Be 1
    }
}
