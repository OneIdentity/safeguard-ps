# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

$a2aByName = @{
    Route = 'GET A2ARegistrations'; Query = @{ filter = "AppName ieq 'Ticket System'" }
    Response = @(@{ Id = 5; AppName = 'Ticket System' })
}
$retrievableByName = @{
    Route = 'GET A2ARegistrations/5/RetrievableAccounts'; Query = @{ filter = "AssetName ieq 'linux1' and AccountName ieq 'root'" }
    Response = @(@{ AccountId = 21; AccountName = 'root'; AssetName = 'linux1' })
}
$retrievable = @{
    Id = 21; AccountId = 21; AccountName = 'root'; AssetId = 11; AssetName = 'linux1'; ApiKey = 'key'; IpRestrictions = @('10.0.0.1')
}
$broker = @{
    Users = @(@{ UserId = 17; UserName = 'broker' }); Groups = @(@{ GroupId = 31; Name = 'Brokers' })
    IpRestrictions = @('10.0.0.1'); ApiKey = 'key'
}

Describe 'A2A request shape' -ForEach @(@{
    Modules = @('a2a', 'users', 'groups', 'assets', 'sg-utilities')
    Cases = @(
        @{
            Case = 'Enable-SafeguardA2aService posts to the appliance service'
            Invoke = { Enable-SafeguardA2aService }
            Requests = @(@{ Service = 'Appliance'; Route = 'POST A2AService/Enable' })
        }
        @{
            Case = 'Disable-SafeguardA2aService posts to the appliance service'
            Invoke = { Disable-SafeguardA2aService }
            Requests = @(@{ Service = 'Appliance'; Route = 'POST A2AService/Disable' })
        }
        @{
            Case = 'New-SafeguardA2a sends only the required fields by default'
            Invoke = { New-SafeguardA2a 'Ticket System' 17 }
            Requests = @(@{ Route = 'POST A2ARegistrations'; Body = @{ CertificateUserId = 17; AppName = 'Ticket System' } })
        }
        @{
            Case = 'New-SafeguardA2a sends optional fields including explicit false values'
            Invoke = { New-SafeguardA2a 'Ticket System' 17 -Description 'Tickets' -VisibleToCertificateUsers -BidirectionalEnabled $true -Disabled $false }
            Requests = @(@{ Route = 'POST A2ARegistrations'; Body = @{
                CertificateUserId = 17; AppName = 'Ticket System'; Description = 'Tickets'
                VisibleToCertificateUsers = $true; BidirectionalEnabled = $true; Disabled = $false
            } })
        }
        @{
            Case = 'Remove-SafeguardA2a resolves a registration name and deletes it'
            Invoke = { Remove-SafeguardA2a 'Ticket System' }
            Requests = @($a2aByName, @{ Route = 'DELETE A2ARegistrations/5' })
        }
        @{
            Case = 'Edit-SafeguardA2a changes only the bound fields and preserves the rest'
            Invoke = { Edit-SafeguardA2a 5 -Description 'New' -CertificateUser 18 -VisibleToCertificateUsers:$false -BidirectionalEnabled $true }
            Requests = @(
                @{ Route = 'GET A2ARegistrations/5'; Response = @{
                       Id = 5; AppName = 'Ticket System'; Description = 'Old'; CertificateUserId = 17
                       VisibleToCertificateUsers = $true; Disabled = $true; CreatedByUserId = 1
                   } }
                @{ Route = 'PUT A2ARegistrations/5'; Body = @{
                       Id = 5; AppName = 'Ticket System'; Description = 'New'; CertificateUserId = 18
                       VisibleToCertificateUsers = $false; Disabled = $true; CreatedByUserId = 1; BidirectionalEnabled = $true
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardA2a renames and disables without touching omitted fields'
            Invoke = { Edit-SafeguardA2a 5 -Name 'Renamed' -Disabled $true }
            Requests = @(
                @{ Route = 'GET A2ARegistrations/5'; Response = @{ Id = 5; AppName = 'Old'; VisibleToCertificateUsers = $true; BidirectionalEnabled = $true } }
                @{ Route = 'PUT A2ARegistrations/5'; Body = @{ Id = 5; AppName = 'Renamed'; VisibleToCertificateUsers = $true; BidirectionalEnabled = $true; Disabled = $true } }
            )
        }
        @{
            Case = 'Edit-SafeguardA2a puts a piped registration object as-is'
            Invoke = { [pscustomobject]@{ Id = 5; AppName = 'Piped'; Description = 'D' } | Edit-SafeguardA2a }
            Requests = @(@{ Route = 'PUT A2ARegistrations/5'; Body = @{ Id = 5; AppName = 'Piped'; Description = 'D' } })
        }
        @{
            Case = 'Add-SafeguardA2aCredentialRetrieval resolves asset and account names'
            Invoke = { Add-SafeguardA2aCredentialRetrieval 'Ticket System' 'linux1' 'root' -IpRestrictions '10.0.0.1', '10.0.0.2' }
            Requests = @(
                $a2aByName
                @{ Route = 'GET Assets'; Query = @{ fields = 'Id,Name,NetworkAddress'; filter = "Name ieq 'linux1'" }; Response = @(@{ Id = 11; Name = 'linux1' }) }
                @{ Route = 'GET Assets/11/Accounts'; Query = @{ fields = 'Id,Name'; filter = "Name ieq 'root'" }; Response = @(@{ Id = 21; Name = 'root' }) }
                @{ Route = 'POST A2ARegistrations/5/RetrievableAccounts'; Body = @{ AssetId = 11; AccountId = 21; IpRestrictions = @('10.0.0.1', '10.0.0.2') } }
            )
        }
        @{
            Case = 'Add-SafeguardA2aCredentialRetrieval accepts piped account objects'
            Invoke = { @([pscustomobject]@{ Id = 21; AssetId = 11 }, [pscustomobject]@{ AccountId = 22 }) | Add-SafeguardA2aCredentialRetrieval 5 }
            Requests = @(
                @{ Route = 'POST A2ARegistrations/5/RetrievableAccounts'; Body = @{ AccountId = 21; AssetId = 11 } }
                @{ Route = 'POST A2ARegistrations/5/RetrievableAccounts'; Body = @{ AccountId = 22 } }
            )
        }
        @{
            Case = 'Add-SafeguardA2aCredentialRetrieval rejects an invalid IP restriction before any request'
            Invoke = { Add-SafeguardA2aCredentialRetrieval 5 -Account 21 -IpRestrictions 'not-an-ip' }
            Throws = "IP restriction 'not-an-ip' is not an IP address"
            Requests = @()
        }
        @{
            Case = 'Remove-SafeguardA2aCredentialRetrieval resolves the account within the registration'
            Invoke = { Remove-SafeguardA2aCredentialRetrieval 5 'linux1' 'root' }
            Requests = @($retrievableByName, @{ Route = 'DELETE A2ARegistrations/5/RetrievableAccounts/21' })
        }
        @{
            Case = 'Remove-SafeguardA2aCredentialRetrieval uses the AccountId of an account object'
            Invoke = { Remove-SafeguardA2aCredentialRetrieval 5 -AccountObj ([pscustomobject]@{ Id = 99; AccountId = 21 }) }
            Requests = @(@{ Route = 'DELETE A2ARegistrations/5/RetrievableAccounts/21' })
        }
        @{
            Case = 'Set-SafeguardA2aCredentialRetrievalIpRestriction replaces only the IP restrictions'
            Invoke = { Set-SafeguardA2aCredentialRetrievalIpRestriction 5 'linux1' 'root' -IpRestrictions '10.0.0.2', '10.0.0.3' }
            Requests = @(
                $retrievableByName
                @{ Route = 'GET A2ARegistrations/5/RetrievableAccounts/21'; Response = $retrievable }
                @{ Route = 'PUT A2ARegistrations/5/RetrievableAccounts/21'; Body = @{
                       Id = 21; AccountId = 21; AccountName = 'root'; AssetId = 11; AssetName = 'linux1'; ApiKey = 'key'
                       IpRestrictions = @('10.0.0.2', '10.0.0.3')
                   }; Response = $retrievable }
            )
        }
        @{
            Case = 'Clear-SafeguardA2aCredentialRetrievalIpRestriction nulls the IP restrictions of an account object'
            Invoke = { Clear-SafeguardA2aCredentialRetrievalIpRestriction 5 -AccountObj ([pscustomobject]@{ AccountId = 21 }) }
            Requests = @(
                @{ Route = 'GET A2ARegistrations/5/RetrievableAccounts/21'; Response = $retrievable }
                @{ Route = 'PUT A2ARegistrations/5/RetrievableAccounts/21'; Body = @{
                       Id = 21; AccountId = 21; AccountName = 'root'; AssetId = 11; AssetName = 'linux1'; ApiKey = 'key'; IpRestrictions = $null
                   } }
            )
        }
        @{
            Case = 'Reset-SafeguardA2aCredentialRetrievalApiKey posts to the account ApiKey action'
            Invoke = { Reset-SafeguardA2aCredentialRetrievalApiKey 'Ticket System' 'linux1' 'root' }
            Requests = @($a2aByName, $retrievableByName, @{ Route = 'POST A2ARegistrations/5/RetrievableAccounts/21/ApiKey' })
        }
        @{
            Case = 'Set-SafeguardA2aAccessRequestBroker sends user and group references and IP restrictions'
            Invoke = { Set-SafeguardA2aAccessRequestBroker 5 -Users 17, 18 -Groups 31 -IpRestrictions '10.0.0.1' }
            Requests = @(@{ Route = 'PUT A2ARegistrations/5/AccessRequestBroker'; Body = @{
                Users = @(@{ UserId = 17 }, @{ UserId = 18 }); Groups = @(@{ GroupId = 31 }); IpRestrictions = @('10.0.0.1')
            } })
        }
        @{
            Case = 'Set-SafeguardA2aAccessRequestBroker sends groups alone when no users are given'
            Invoke = { Set-SafeguardA2aAccessRequestBroker 5 -Groups 31 }
            Requests = @(@{ Route = 'PUT A2ARegistrations/5/AccessRequestBroker'; Body = @{ Groups = @(@{ GroupId = 31 }) } })
        }
        @{
            Case = 'Set-SafeguardA2aAccessRequestBroker requires users or groups before any request'
            Invoke = { Set-SafeguardA2aAccessRequestBroker 5 }
            Throws = 'You must specify either Users or Groups or both'
            Requests = @()
        }
        @{
            Case = 'Clear-SafeguardA2aAccessRequestBroker deletes the broker'
            Invoke = { Clear-SafeguardA2aAccessRequestBroker 'Ticket System' }
            Requests = @($a2aByName, @{ Route = 'DELETE A2ARegistrations/5/AccessRequestBroker' })
        }
        @{
            Case = 'Set-SafeguardA2aAccessRequestBrokerIpRestriction replaces only the IP restrictions'
            Invoke = { Set-SafeguardA2aAccessRequestBrokerIpRestriction 5 -IpRestrictions '10.0.0.9' }
            Requests = @(
                @{ Route = 'GET A2ARegistrations/5/AccessRequestBroker'; Response = $broker }
                @{ Route = 'PUT A2ARegistrations/5/AccessRequestBroker'; Body = @{
                       Users = @(@{ UserId = 17; UserName = 'broker' }); Groups = @(@{ GroupId = 31; Name = 'Brokers' })
                       IpRestrictions = @('10.0.0.9'); ApiKey = 'key'
                   }; Response = $broker }
            )
        }
        @{
            Case = 'Clear-SafeguardA2aAccessRequestBrokerIpRestriction nulls only the IP restrictions'
            Invoke = { Clear-SafeguardA2aAccessRequestBrokerIpRestriction 5 }
            Requests = @(
                @{ Route = 'GET A2ARegistrations/5/AccessRequestBroker'; Response = $broker }
                @{ Route = 'PUT A2ARegistrations/5/AccessRequestBroker'; Body = @{
                       Users = @(@{ UserId = 17; UserName = 'broker' }); Groups = @(@{ GroupId = 31; Name = 'Brokers' })
                       IpRestrictions = $null; ApiKey = 'key'
                   } }
            )
        }
        @{
            Case = 'Reset-SafeguardA2aAccessRequestBrokerApiKey posts to the broker ApiKey action'
            Invoke = { Reset-SafeguardA2aAccessRequestBrokerApiKey 5 }
            Requests = @(@{ Route = 'POST A2ARegistrations/5/AccessRequestBroker/ApiKey' })
        }
    )
}) {
    . (Join-Path $PSScriptRoot '..\RequestShapeContract.ps1')
}
