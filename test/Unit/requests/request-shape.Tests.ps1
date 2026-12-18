# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

$requestId = '8518-1-18B1694CF1C0-0026'
$launchReadQuery = @{ fields = 'Id,AccessRequestType,State,TicketNumber,IsEmergency,AssetId,AssetName,AssetNetworkAddress,AccountId,AccountDomainName,AccountName' }
function New-CloseCase {
    param([string]$Case, [string]$State, [int]$RequesterId, [string[]]$AdminRoles, [string]$Action)
    $requests = @(
        @{ Route = "GET AccessRequests/$requestId"; Response = @{ Id = $requestId; State = $State; RequesterId = $RequesterId } }
        @{ Route = 'GET Me'; Query = @{ fields = 'Id,AdminRoles' }; Response = @{ Id = 17; AdminRoles = $AdminRoles } }
    )
    if ($Action) { $requests += @{ Route = "POST AccessRequests/$requestId/$Action"; Response = @{ Id = $requestId } } }
    @{ Case = $Case; Invoke = [scriptblock]::Create("Close-SafeguardAccessRequest '$requestId'"); Requests = $requests }
}

Describe 'Access request shape' -ForEach @(@{
    Modules = @()
    ManifestModules = @('requests', 'safeguard-ps')
    Cases = @(
        @{
            Case = 'New-SafeguardAccessRequest posts asset, account, and type IDs'
            Invoke = { New-SafeguardAccessRequest 11 21 Password -NoClipboard }
            Requests = @(@{ Route = 'POST AccessRequests'; Body = @{ AssetId = 11; AccountId = 21; AccessRequestType = 'Password' }; Response = @{ Id = $requestId } })
        }
        @{
            Case = 'New-SafeguardAccessRequest resolves requestable asset and account names'
            Invoke = { New-SafeguardAccessRequest 'linux1' 'root' SSHKey -NoClipboard }
            Requests = @(
                @{ Route = 'GET Me/AccessRequestAssets'; Query = @{ filter = "Name ieq 'linux1'" }; Response = @(@{ Id = 11; Name = 'linux1' }) }
                @{ Route = 'GET Me/RequestEntitlements'; Query = @{ AccessRequestType = 'SSHKey'; assetIds = '11'; filter = "Account.Name ieq 'root'" }
                   Response = @(@{ Account = @{ Id = 21; Name = 'root' } }) }
                @{ Route = 'POST AccessRequests'; Body = @{ AssetId = 11; AccountId = 21; AccessRequestType = 'SSHKey' }; Response = @{ Id = $requestId } }
            )
        }
        @{
            Case = 'New-SafeguardAccessRequest sends an RDP session without an account and with every optional field'
            Invoke = {
                New-SafeguardAccessRequest 11 -AccessRequestType RDP -Emergency -ReasonCode 4 -ReasonComment 'Outage' -TicketNumber 'INC-1' `
                    -RequestedDurationDays 1 -RequestedDurationHours 2 -RequestedDurationMinutes 30 -NoClipboard
            }
            Requests = @(@{ Route = 'POST AccessRequests'; Response = @{ Id = $requestId }; Body = @{
                AssetId = 11; AccessRequestType = 'RemoteDesktop'; IsEmergency = $true; ReasonCodeId = 4; ReasonComment = 'Outage'
                TicketNumber = 'INC-1'; RequestedDurationDays = 1; RequestedDurationHours = 2; RequestedDurationMinutes = 30
            } })
        }
        @{
            Case = 'New-SafeguardAccessRequest maps the RDP application alias'
            Invoke = { New-SafeguardAccessRequest 11 21 RDPApp -NoClipboard }
            Requests = @(@{ Route = 'POST AccessRequests'; Body = @{ AssetId = 11; AccountId = 21; AccessRequestType = 'RemoteDesktopApplication' }; Response = @{ Id = $requestId } })
        }
        @{
            Case = 'Edit-SafeguardAccessRequest posts a comment as a JSON string body'
            Invoke = { Edit-SafeguardAccessRequest '8518-1-18B1694CF1C0-0026' deny -Comment 'Not now' }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/Deny"; Body = 'Not now'; Response = @{ Id = $requestId } })
        }
        @{
            Case = 'Edit-SafeguardAccessRequest maps the CheckOut alias and forwards query parameters'
            Invoke = { Edit-SafeguardAccessRequest '8518-1-18B1694CF1C0-0026' checkout -Parameters @{ extra = 'x' } }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/CheckOutPassword"; Query = @{ extra = 'x' }; Response = 'secret' })
        }
        @{
            Case = 'Edit-SafeguardAccessRequest takes the request ID from piped request objects'
            Invoke = { @([pscustomobject]@{ Id = 'R1' }, [pscustomobject]@{ Id = 'R2' }) | Edit-SafeguardAccessRequest -Action CheckIn }
            Requests = @(
                @{ Route = 'POST AccessRequests/R1/CheckIn'; Response = @{ Id = 'R1' } }
                @{ Route = 'POST AccessRequests/R2/CheckIn'; Response = @{ Id = 'R2' } }
            )
        }
        @{
            Case = 'Approve-SafeguardAccessRequest posts to the Approve action'
            Invoke = { Approve-SafeguardAccessRequest '8518-1-18B1694CF1C0-0026' }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/Approve"; Response = @{ Id = $requestId } })
        }
        @{
            Case = 'Deny-SafeguardAccessRequest posts to the Deny action'
            Invoke = { Deny-SafeguardAccessRequest '8518-1-18B1694CF1C0-0026' -AllFields }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/Deny"; Response = @{ Id = $requestId } })
        }
        @{
            Case = 'Assert-SafeguardAccessRequest posts to the Review action'
            Invoke = { Assert-SafeguardAccessRequest '8518-1-18B1694CF1C0-0026' }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/Review"; Response = @{ Id = $requestId } })
        }
        @{
            Case = 'Get-SafeguardAccessRequestPassword checks out the password'
            Invoke = { Get-SafeguardAccessRequestPassword '8518-1-18B1694CF1C0-0026' }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/CheckOutPassword"; Response = 'secret' })
        }
        @{
            Case = 'Copy-SafeguardAccessRequestPassword checks out the password for the clipboard'
            Invoke = { Mock Set-Clipboard -ModuleName requests {}; Copy-SafeguardAccessRequestPassword '8518-1-18B1694CF1C0-0026' }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/CheckOutPassword"; Response = 'secret' })
        }
        @{
            Case = 'Get-SafeguardAccessRequestApiKey checks out API keys'
            Invoke = { Get-SafeguardAccessRequestApiKey '8518-1-18B1694CF1C0-0026' }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/CheckOutApiKeys"; Response = @(@{ ClientId = 'id' }) })
        }
        @{
            Case = 'Get-SafeguardAccessRequestSshKey -Raw checks out the key in the default format'
            Invoke = { Get-SafeguardAccessRequestSshKey '8518-1-18B1694CF1C0-0026' -Raw }
            Requests = @(
                @{ Route = "GET AccessRequests/$requestId"; Response = @{ Id = $requestId; AccountName = 'root'; AccountId = 21 } }
                @{ Route = "POST AccessRequests/$requestId/CheckOutSshKey"; Query = @{ keyFormat = 'OpenSsh' }; Response = @{ PrivateKey = 'KEY' } }
            )
        }
        @{
            Case = 'Get-SafeguardAccessRequestSshKey -Raw passes the requested key format'
            Invoke = { Get-SafeguardAccessRequestSshKey '8518-1-18B1694CF1C0-0026' -KeyFormat Putty -Raw }
            Requests = @(
                @{ Route = "GET AccessRequests/$requestId"; Response = @{ Id = $requestId } }
                @{ Route = "POST AccessRequests/$requestId/CheckOutSshKey"; Query = @{ keyFormat = 'Putty' }; Response = @{ PrivateKey = 'KEY' } }
            )
        }
        @{
            Case = 'Get-SafeguardAccessRequestSshUrl initializes a session'
            Invoke = { Get-SafeguardAccessRequestSshUrl '8518-1-18B1694CF1C0-0026' }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/InitializeSession"; Response = @{ SshConnectionString = 'ssh'; ConnectionUri = 'ssh://x' } })
        }
        @{
            Case = 'Get-SafeguardAccessRequestRdpUrl initializes a session'
            Invoke = { Get-SafeguardAccessRequestRdpUrl '8518-1-18B1694CF1C0-0026' }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/InitializeSession"; Response = @{ RdpConnectionString = 'rdp'; ConnectionUri = 'rdp://x' } })
        }
        @{
            Case = 'Get-SafeguardAccessRequestRdpFile initializes a session'
            Invoke = { Get-SafeguardAccessRequestRdpFile '8518-1-18B1694CF1C0-0026' -OutFile (Join-Path $TestDrive 'request.rdp') }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/InitializeSession"; Response = @{ RdpConnectionFile = 'full address:s:x' } })
        }
        @{
            Case = 'Start-SafeguardAccessRequestSession uses the explicit connection for SSH'
            Invoke = {
                # Shadow the client without requiring OpenSSH to be installed.
                InModuleScope requests { function script:ssh {} }
                try {
                    Start-SafeguardAccessRequestSession '8518-1-18B1694CF1C0-0026' -Appliance 'other.sg.test' -AccessToken 'other-token' -Insecure
                    Should -Invoke Invoke-SafeguardMethod -ModuleName requests -Exactly -Times 2 -ParameterFilter {
                        $Appliance -eq 'other.sg.test' -and $AccessToken -eq 'other-token' -and $Insecure
                    }
                } finally {
                    InModuleScope requests { Remove-Item Function:\script:ssh }
                }
            }
            Requests = @(
                @{ Route = "GET AccessRequests/$requestId"; Query = $launchReadQuery; Response = @{ Id = $requestId; AccessRequestType = 'Ssh' } }
                @{ Route = "POST AccessRequests/$requestId/InitializeSession"; Response = @{ SshConnectionString = 'ssh'; ConnectionUri = 'ssh://x' } }
            )
        }
        @{
            Case = 'Start-SafeguardAccessRequestSession uses the explicit connection for RDP'
            Invoke = {
                Mock Out-File -ModuleName requests -RemoveParameterType Encoding {}
                # The RDP path is invoked with &, which can run a no-op script block instead.
                Mock Resolve-Path -ModuleName requests { [pscustomobject]@{ Path = {} } }
                Start-SafeguardAccessRequestSession '8518-1-18B1694CF1C0-0026' -Appliance 'other.sg.test' -AccessToken 'other-token' -Insecure
                Should -Invoke Invoke-SafeguardMethod -ModuleName requests -Exactly -Times 2 -ParameterFilter {
                    $Appliance -eq 'other.sg.test' -and $AccessToken -eq 'other-token' -and $Insecure
                }
            }
            Requests = @(
                @{ Route = "GET AccessRequests/$requestId"; Query = $launchReadQuery; Response = @{ Id = $requestId; AccessRequestType = 'RemoteDesktop' } }
                @{ Route = "POST AccessRequests/$requestId/InitializeSession"; Response = @{ RdpConnectionFile = 'full address:s:x' } }
            )
        }
        @{
            Case = 'Start-SafeguardAccessRequestWebSession initializes a session and opens the SRA URL'
            Invoke = { Mock Start-Process -ModuleName requests {}; Start-SafeguardAccessRequestWebSession '8518-1-18B1694CF1C0-0026' }
            Requests = @(@{ Route = "POST AccessRequests/$requestId/InitializeSession"; Response = @{ SraConnectionUri = 'https://sra' } })
        }
        (New-CloseCase -Case 'Close-SafeguardAccessRequest cancels a pending request of the requester' -State 'PendingApproval' -RequesterId 17 -Action 'Cancel')
        (New-CloseCase -Case 'Close-SafeguardAccessRequest checks in a checked-out request of the requester' -State 'PasswordCheckedOut' -RequesterId 17 -Action 'CheckIn')
        (New-CloseCase -Case 'Close-SafeguardAccessRequest closes a checked-in request of the requester' -State 'RequestCheckedIn' -RequesterId 17 -Action 'Close')
        (New-CloseCase -Case 'Close-SafeguardAccessRequest acknowledges an expired request of the requester' -State 'Expired' -RequesterId 17 -Action 'Acknowledge')
        (New-CloseCase -Case 'Close-SafeguardAccessRequest does nothing for a complete request' -State 'Complete' -RequesterId 17)
        (New-CloseCase -Case 'Close-SafeguardAccessRequest closes another requester''s request as a policy admin' -State 'PasswordCheckedOut' -RequesterId 99 -AdminRoles 'PolicyAdmin' -Action 'Close')
        @{
            Case = 'Close-SafeguardAccessRequest rejects another requester''s request without policy admin'
            Invoke = { Close-SafeguardAccessRequest '8518-1-18B1694CF1C0-0026' }
            Throws = "You didn't request '$requestId' and you are not a policy admin"
            Requests = @(
                @{ Route = "GET AccessRequests/$requestId"; Response = @{ Id = $requestId; State = 'Approved'; RequesterId = 99 } }
                @{ Route = 'GET Me'; Query = @{ fields = 'Id,AdminRoles' }; Response = @{ Id = 17; AdminRoles = @('UserAdmin') } }
            )
        }
    )
}) {
    . (Join-Path $PSScriptRoot '..\RequestShapeContract.ps1')
}
