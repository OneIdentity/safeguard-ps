# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

Describe 'SignalR SSE frames' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
        Get-SgPsUnitImportPath signalr-utilities | ForEach-Object { Import-Module $_ }

        function New-SseReader([string]$Text) {
            [IO.StreamReader]::new([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($Text)))
        }
        function New-SignalRTestEvent([string]$Name, [int]$Id) {
            '{{"type":1,"target":"NotifyEventAsync","arguments":[{{"Name":"{0}","Id":{1}}}]}}' -f $Name, $Id
        }
    }

    AfterEach {
        if ($reader) { $reader.Dispose() }
    }

    It 'joins data lines, ignores metadata, and reads a final block without a trailing blank line' {
        $reader = New-SseReader ": comment`r`nid: 9`r`ndata: first`r`ndata:  second`r`n`r`ndata:last"
        Read-SignalRSseDataBlock $reader | Should -BeExactly "first`n second"
        Read-SignalRSseDataBlock $reader | Should -BeExactly 'last'
        Read-SignalRSseDataBlock $reader | Should -BeNullOrEmpty
    }

    It 'consumes the handshake without consuming the next SSE block' {
        $rs = [char]0x1e
        $reader = New-SseReader "data: {}$rs`n`ndata: $(New-SignalRTestEvent 'Changed' 3)$rs`n`n"
        Read-SignalRHandshakeResponse $reader
        $eventRecord = Read-SignalREvents $reader
        $eventRecord.EventName | Should -Be 'Changed'
        $eventRecord.EventBody.Id | Should -Be 3
    }

    It 'reports handshake rejection and a stream that ends before the handshake' {
        $reader = New-SseReader ('data: {"error":"Protocol rejected"}' + [char]0x1e)
        { Read-SignalRHandshakeResponse $reader } | Should -Throw '*handshake error: Protocol rejected*'
        { Read-SignalRHandshakeResponse $reader } | Should -Throw '*stream closed before handshake completed*'
    }

    It 'dispatches only matching events before close, ignoring pings and bad JSON' {
        $frames = 'not json', '{"type":6}', (New-SignalRTestEvent 'Other' 1),
            (New-SignalRTestEvent 'Changed' 2), '{"type":7}', (New-SignalRTestEvent 'Changed' 3)
        $reader = New-SseReader "data: $($frames -join [char]0x1e)`n`n"
        $result = @(Read-SignalREvents $reader -EventFilter @{ Changed = $true } -Handler {
            param($Name, $Body)
            "$Name/$($Body.Id)"
        })
        $result.Count | Should -Be 1
        $result[0] | Should -BeExactly 'Changed/2'
    }

    It 'permits retry for a WebException without an HTTP response' {
        $failure = [Net.WebException]::new('Timed out', [Net.WebExceptionStatus]::Timeout)
        $record = [Management.Automation.ErrorRecord]::new($failure, 'Timeout', 'ConnectionError', $null)
        Test-SignalRFatalError $record | Should -BeFalse
    }

    It 'negotiates an SSE token with bearer authentication' {
        Mock Invoke-RestMethod -ModuleName signalr-utilities {
            $Method | Should -Be 'POST'
            $Uri.AbsoluteUri | Should -BeExactly 'https://example.test/service/event/signalr/negotiate?negotiateVersion=1'
            $Headers.Authorization | Should -BeExactly 'Bearer unit-test-token'
            @{ connectionToken = 'connection-123'; availableTransports = @(@{ transport = 'ServerSentEvents' }) }
        }
        Get-SignalRConnectionToken -Appliance example.test -AccessToken 'unit-test-token' |
            Should -BeExactly 'connection-123'
    }

    It 'rejects negotiation when the server does not offer SSE' {
        Mock Invoke-RestMethod -ModuleName signalr-utilities {
            @{ connectionToken = 'connection-123'; availableTransports = @(@{ transport = 'WebSockets' }) }
        }
        { Get-SignalRConnectionToken -Appliance example.test -AccessToken 'unit-test-token' } |
            Should -Throw '*does not support ServerSentEvents*'
    }

    It 'sends a record-terminated JSON handshake with an escaped connection token' {
        Mock Invoke-RestMethod -ModuleName signalr-utilities {
            $Method | Should -Be 'POST'
            $Uri.AbsoluteUri | Should -BeExactly 'https://example.test/service/event/signalr?id=a%2Bb%2F%3D'
            $Headers.Authorization | Should -BeExactly 'Bearer unit-test-token'
            $json = [Text.Encoding]::UTF8.GetString([byte[]]$Body)
            $json[$json.Length - 1] | Should -Be ([char]0x1e)
            $frame = $json.Substring(0, $json.Length - 1) | ConvertFrom-Json
            $frame.protocol | Should -BeExactly 'json'
            $frame.version | Should -Be 1
        }
        Send-SignalRHandshake -Appliance example.test -ConnectionToken 'a+b/=' -AccessToken 'unit-test-token'
        Should -Invoke Invoke-RestMethod -ModuleName signalr-utilities -Times 1 -Exactly
    }
}
