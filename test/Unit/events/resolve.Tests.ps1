# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
    Get-SgPsUnitImportPath events | ForEach-Object { Import-Module $_ }
}

Describe 'Event resolvers' {
    Context 'Resolve-Event' {
        BeforeEach {
            Mock Write-Host -ModuleName events { }
            Mock Read-Host -ModuleName events { throw 'Unexpected prompt' }
            Mock Invoke-SafeguardMethod -ModuleName events {
                Invoke-SgPsUnitRequestMock $script:RequestMock $Service $Method $RelativeUrl -Parameters $Parameters -Body $Body
            }
            $script:Catalog = {
                [pscustomobject]@{ Name = 'UserCreated'; Category = 'UserAuthorization'; Description = 'A user was created' }
                [pscustomobject]@{ Name = 'UserDeleted'; Category = 'UserAuthorization'; Description = 'A user was deleted' }
                [pscustomobject]@{ Name = 'AssetCreated'; Category = 'AssetManagement'; Description = 'An asset was created' }
            }
        }

        It 'returns an exact event name without a search' {
            $script:RequestMock = New-SgPsUnitRequestMock @{ 'Core GET Events/UserCreated' = { [pscustomobject]@{ Name = 'UserCreated' } } }
            (Resolve-Event 'UserCreated').Name | Should -BeExactly 'UserCreated'
            $script:RequestMock.Requests.Count | Should -Be 1
        }

        It 'reads the only event whose <Field> matches' -TestCases @(
            @{ Field = 'name'; Search = 'AssetCreat' }
            @{ Field = 'category'; Search = 'AssetManage' }
        ) {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                "Core GET Events/$Search" = { throw 'Not found' }
                'Core GET Events' = $script:Catalog
                'Core GET Events/AssetCreated' = { [pscustomobject]@{ Name = 'AssetCreated' } }
            }
            (Resolve-Event $Search).Name | Should -BeExactly 'AssetCreated'
        }

        It 'searches descriptions when names and categories do not match' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Events/gone' = { throw 'Not found' }
                'Core GET Events' = {
                    param($Request)
                    if ($Request.Parameters.filter) { [pscustomobject]@{ Name = 'UserDeleted' } }
                    else { & $script:Catalog }
                }
                'Core GET Events/UserDeleted' = { [pscustomobject]@{ Name = 'UserDeleted' } }
            }
            (Resolve-Event 'gone').Name | Should -BeExactly 'UserDeleted'
            $script:RequestMock.Requests[3].Parameters.filter | Should -BeExactly "Description icontains 'gone'"
        }

        It 'escapes the search text in the description filter' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                "Core GET Events/O'Brien*" = { throw 'Not found' }
                'Core GET Events' = {
                    param($Request)
                    if ($Request.Parameters.filter) { [pscustomobject]@{ Name = 'UserDeleted' } }
                    else { & $script:Catalog }
                }
                'Core GET Events/UserDeleted' = { [pscustomobject]@{ Name = 'UserDeleted' } }
            }
            (Resolve-Event "O'Brien*").Name | Should -BeExactly 'UserDeleted'
            $script:RequestMock.Requests[3].Parameters.filter | Should -BeExactly "Description icontains 'O\'Brien\*'"
        }

        It 'matches names and categories literally rather than as a regex' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Events/(' = { throw 'Not found' }
                'Core GET Events' = { param($Request) if (-not $Request.Parameters.filter) { & $script:Catalog } }
            }
            { Resolve-Event '(' } | Should -Throw "Unable to find event matching '('..."
        }

        It 'prompts when several events match' {
            Mock Read-Host -ModuleName events { 'UserDeleted' }
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Events/User' = { throw 'Not found' }
                'Core GET Events' = $script:Catalog
                'Core GET Events/UserDeleted' = { [pscustomobject]@{ Name = 'UserDeleted' } }
            }
            (Resolve-Event 'User').Name | Should -BeExactly 'UserDeleted'
            Should -Invoke Read-Host -ModuleName events -Times 1 -Exactly
        }

        It 'reports no match' {
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Events/zzz' = { throw 'Not found' }
                'Core GET Events' = { param($Request) if (-not $Request.Parameters.filter) { & $script:Catalog } }
            }
            { Resolve-Event 'zzz' } | Should -Throw "Unable to find event matching 'zzz'..."
        }

        It 'reports no match when the description search returns an empty array' {
            # Invoke-SafeguardMethod emits an empty JSON array as one empty-array object.
            $script:RequestMock = New-SgPsUnitRequestMock @{
                'Core GET Events/zzz' = { throw 'Not found' }
                'Core GET Events' = { param($Request) if ($Request.Parameters.filter) { , @() } else { & $script:Catalog } }
            }
            { Resolve-Event 'zzz' } | Should -Throw "Unable to find event matching 'zzz'..."
            @($script:RequestMock.Requests.RelativeUrl) | Should -Not -Contain 'Events/'
        }
    }

    Context 'Resolve-SubscriptionEvent' {
        BeforeEach {
            Mock Get-SafeguardEventName -ModuleName events { 'UserCreated', 'UserDeleted' }
        }

        It 'builds subscription event references for valid names' {
            $events = @(Resolve-SubscriptionEvent -EventsToValidate 'UserCreated', 'UserDeleted')
            $events.Name | Should -Be @('UserCreated', 'UserDeleted')
            $events[0] | Should -BeOfType [hashtable]
        }

        It 'validates against the requested event type' {
            $null = Resolve-SubscriptionEvent -TypeOfEvent User -EventsToValidate 'UserCreated'
            Should -Invoke Get-SafeguardEventName -ModuleName events -Times 1 -Exactly -ParameterFilter { $TypeOfEvent -eq 'User' }
        }

        It 'lists every invalid name' {
            { Resolve-SubscriptionEvent -TypeOfEvent User -EventsToValidate 'UserCreated', 'Bogus', 'Other' } |
                Should -Throw 'The following are not valid User events: Bogus,Other.'
        }
    }
}
