# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

$assetRead = @{ Route = 'GET Assets'; Query = @{ filter = 'Id eq 11' }; Response = @{ Id = 11; Name = 'host'; IsDirectory = $false } }
$accountScopeCheck = @{ Route = 'GET AssetPartitions/7/Accounts'; Query = @{ fields = 'Id'; filter = 'Id eq 21' }; Response = @{ Id = 21 } }
$directoryRead = @{ Route = 'GET Assets/11'; Response = @{ Id = 11; Name = 'Directory'; IsDirectory = $true; AssetPartitionId = 7 } }

Describe 'Asset request shape' -ForEach @(@{
    Modules = @('assets', 'assetpartitions', 'datatypes', 'runningtasks')
    Cases = @(
        @{
            Case = 'Invoke-SafeguardAssetSshHostKeyDiscovery discovers the key and updates only that field'
            Invoke = { Invoke-SafeguardAssetSshHostKeyDiscovery 11 -AcceptSshHostKey -ExtendedLogging }
            Requests = @(
                @{ Route = 'GET Assets/11'; Response = @{
                       Id = 11; Name = 'host'; AssetPartitionId = 7; SshHostKey = $null
                       ConnectionProperties = @{ Port = 22 }
                   } }
                @{ Route = 'POST Assets/11/DiscoverSshHostKey'; Query = @{ extendedLogging = $true }; Response = @{
                       SshHostKey = 'fixture host key'; Fingerprint = 'fixture fingerprint'
                   } }
                @{ Route = 'PUT Assets/11'; Body = @{
                       Id = 11; Name = 'host'; AssetPartitionId = 7; SshHostKey = @{ SshHostKey = 'fixture host key' }
                       ConnectionProperties = @{ Port = 22 }
                   } }
            )
        }
        @{
            Case = 'Invoke-SafeguardAssetAccountDiscovery requests discovery scoped to the asset'
            Invoke = { Invoke-SafeguardAssetAccountDiscovery 11 -ExtendedLogging }
            Requests = @(@{ Route = 'POST Assets/11/DiscoverAccounts'; Query = @{ extendedLogging = $true } })
        }
        @{
            Case = 'Invoke-SafeguardAssetServiceDiscovery requests service discovery without extended logging by default'
            Invoke = { Invoke-SafeguardAssetServiceDiscovery 11 }
            Requests = @(@{ Route = 'POST Assets/11/DiscoverServices' })
        }
        @{
            Case = 'New-SafeguardAsset creates an unmanaged asset in the specified partition'
            Invoke = {
                Mock Get-SafeguardPlatform -ModuleName assets { [pscustomobject]@{ Id = 99; PlatformType = 'Other' } } -ParameterFilter { $Platform -eq 99 }
                New-SafeguardAsset -Platform 99 -DisplayName 'Unmanaged' -NetworkAddress 'host.example.test' `
                    -AssetPartitionId 7 -Description 'Testing'
            }
            Requests = @(
                @{ Route = 'POST Assets'; Body = @{
                       Name = 'Unmanaged'; NetworkAddress = 'host.example.test'; Description = 'Testing'
                       PlatformId = 99; AssetPartitionId = 7
                       ConnectionProperties = @{ ServiceAccountCredentialType = 'None' }; DirectoryAssetProperties = @{}
                   } }
            )
        }
        @{
            Case = 'Test-SafeguardAsset sends extendedLogging only as a query parameter'
            Invoke = { Test-SafeguardAsset 11 -ExtendedLogging }
            Requests = @(@{ Route = 'POST Assets/11/TestConnection'; Query = @{ extendedLogging = $true } })
        }
        @{
            Case = 'Remove-SafeguardAsset resolves the exact name within the active partition before deleting'
            Invoke = {
                Set-SgPsUnitSession @{ Appliance = '192.0.2.10'; AccessToken = 'unit-test-token'; AssetPartitionId = 7; Version = 4 }
                Remove-SafeguardAsset 'host'
            }
            Requests = @(
                @{ Route = 'GET AssetPartitions/7/Assets'; Query = @{ fields = 'Id,Name,NetworkAddress'; filter = "Name ieq 'host'" }; Response = @{
                       Id = 11; Name = 'host'; NetworkAddress = 'host.example.test'
                   } }
                @{ Route = 'DELETE Assets/11' }
            )
        }
        @{
            Case = 'Edit-SafeguardAsset changes the description while explicitly retaining SSL and preserving other connection settings'
            Invoke = { Edit-SafeguardAsset 11 -Description 'Changed' -UseSslEncryption $true }
            Requests = @(
                @{ Route = 'GET Assets/11'; Response = @{
                       Id = 11; Name = 'host'; Description = 'Old'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 636; UseSslEncryption = $true; VerifySslCertificate = $true }
                   } }
                @{ Route = 'PUT Assets/11'; Body = @{
                       Id = 11; Name = 'host'; Description = 'Changed'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 636; UseSslEncryption = $true; VerifySslCertificate = $true }
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardAsset leaves SSL settings as read when neither SSL parameter is passed'
            Invoke = { Edit-SafeguardAsset 11 -Description 'Changed' }
            Requests = @(
                @{ Route = 'GET Assets/11'; Response = @{
                       Id = 11; Name = 'host'; Description = 'Old'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 636; UseSslEncryption = $true; VerifySslCertificate = $true }
                   } }
                @{ Route = 'PUT Assets/11'; Body = @{
                       Id = 11; Name = 'host'; Description = 'Changed'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 636; UseSslEncryption = $true; VerifySslCertificate = $true }
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardAsset turns off certificate verification when SSL is explicitly disabled'
            Invoke = { Edit-SafeguardAsset 11 -UseSslEncryption $false }
            Requests = @(
                @{ Route = 'GET Assets/11'; Response = @{
                       Id = 11; Name = 'host'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 636; UseSslEncryption = $true; VerifySslCertificate = $true }
                   } }
                @{ Route = 'PUT Assets/11'; Body = @{
                       Id = 11; Name = 'host'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 636; UseSslEncryption = $false; VerifySslCertificate = $false }
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardAsset enables SSL without changing certificate verification as read'
            Invoke = { Edit-SafeguardAsset 11 -UseSslEncryption $true }
            Requests = @(
                @{ Route = 'GET Assets/11'; Response = @{
                       Id = 11; Name = 'host'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 389; UseSslEncryption = $false; VerifySslCertificate = $false }
                   } }
                @{ Route = 'PUT Assets/11'; Body = @{
                       Id = 11; Name = 'host'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 389; UseSslEncryption = $true; VerifySslCertificate = $false }
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardAsset enables SSL and certificate verification when both are passed'
            Invoke = { Edit-SafeguardAsset 11 -UseSslEncryption $true -VerifyServerSslCertificate $true }
            Requests = @(
                @{ Route = 'GET Assets/11'; Response = @{
                       Id = 11; Name = 'host'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 389; UseSslEncryption = $false; VerifySslCertificate = $false }
                   } }
                @{ Route = 'PUT Assets/11'; Body = @{
                       Id = 11; Name = 'host'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 389; UseSslEncryption = $true; VerifySslCertificate = $true }
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardAsset changes only certificate verification when it is passed alone'
            Invoke = { Edit-SafeguardAsset 11 -VerifyServerSslCertificate $false }
            Requests = @(
                @{ Route = 'GET Assets/11'; Response = @{
                       Id = 11; Name = 'host'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 636; UseSslEncryption = $true; VerifySslCertificate = $true }
                   } }
                @{ Route = 'PUT Assets/11'; Body = @{
                       Id = 11; Name = 'host'; AssetPartitionId = 7
                       ConnectionProperties = @{ Port = 636; UseSslEncryption = $true; VerifySslCertificate = $false }
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardAsset sets the access key secret without changing other connection settings'
            Invoke = { Edit-SafeguardAsset 11 -ServiceAccountSecretKey 'new secret fixture' }
            Requests = @(
                @{ Route = 'GET Assets/11'; Response = @{
                       Id = 11; Name = 'cloud'; AssetPartitionId = 7
                       ConnectionProperties = @{
                           ServiceAccountCredentialType = 'AccessKey'; AccessKeyId = 'key id'; SecretKey = $null; HasSecretKey = $true
                           UseSslEncryption = $true; VerifySslCertificate = $true
                       }
                   } }
                @{ Route = 'PUT Assets/11'; Body = @{
                       Id = 11; Name = 'cloud'; AssetPartitionId = 7
                       ConnectionProperties = @{
                           ServiceAccountCredentialType = 'AccessKey'; AccessKeyId = 'key id'; SecretKey = 'new secret fixture'; HasSecretKey = $true
                           UseSslEncryption = $true; VerifySslCertificate = $true
                       }
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardAsset leaves the access key secret as read when it is not passed'
            Invoke = { Edit-SafeguardAsset 11 -Description 'Changed' }
            Requests = @(
                @{ Route = 'GET Assets/11'; Response = @{
                       Id = 11; Name = 'cloud'; AssetPartitionId = 7; Description = 'Old'
                       ConnectionProperties = @{
                           ServiceAccountCredentialType = 'AccessKey'; AccessKeyId = 'key id'; SecretKey = $null; HasSecretKey = $true
                           UseSslEncryption = $true; VerifySslCertificate = $true
                       }
                   } }
                @{ Route = 'PUT Assets/11'; Body = @{
                       Id = 11; Name = 'cloud'; AssetPartitionId = 7; Description = 'Changed'
                       ConnectionProperties = @{
                           ServiceAccountCredentialType = 'AccessKey'; AccessKeyId = 'key id'; SecretKey = $null; HasSecretKey = $true
                           UseSslEncryption = $true; VerifySslCertificate = $true
                       }
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardAsset uses the pipeline object directly'
            Invoke = { [pscustomobject]@{ Id = 11; Name = 'host'; AssetPartitionId = 7; Description = 'Changed' } | Edit-SafeguardAsset }
            Requests = @(@{ Route = 'PUT Assets/11'; Body = @{ Id = 11; Name = 'host'; AssetPartitionId = 7; Description = 'Changed' } })
        }
        @{
            Case = 'Sync-SafeguardDirectoryAsset reads the asset before submitting the asset sync action'
            Invoke = { Sync-SafeguardDirectoryAsset 11 }
            Requests = @($directoryRead, @{ Route = 'POST Assets/11/Synchronize' })
        }
        @{
            Case = 'New-SafeguardAssetAccount sends the parent ID, namespace, and explicit false flag'
            Invoke = {
                New-SafeguardAssetAccount 11 'app-secret' -AccountNamespace 'payments' -IsApplicationAccount $false -Description 'Testing'
            }
            Requests = @(
                $assetRead
                @{ Route = 'POST AssetAccounts'; Body = @{
                       Asset = @{ Id = 11 }; Name = 'app-secret'; AccountNamespace = 'payments'; IsApplicationAccount = $false; Description = 'Testing'
                   } }
            )
        }
        @{
            Case = 'New-SafeguardAssetAccount uses the object parameter set without posting response-only fields'
            Invoke = {
                New-SafeguardAssetAccount -AccountObject ([pscustomobject]@{
                    Id = 21; Name = 'clone'; Asset = @{ Id = 11; Name = 'host' }; HasPassword = $true; Tags = @(@{ Id = 31 })
                    PasswordProfile = @{ Id = 40 }; Description = 'Template'
                })
            }
            Requests = @(
                $assetRead
                @{ Route = 'POST AssetAccounts'; Body = @{
                       Name = 'clone'; Asset = @{ Id = 11 }; PasswordProfile = @{ Id = 40 }; Description = 'Template'
                   } }
            )
        }
        @{
            Case = 'New-SafeguardAssetAccount rejects conflicting parent selectors without creating the account'
            Invoke = { New-SafeguardAssetAccount -ParentAsset 12 -AccountObject @{ Name = 'clone'; Asset = @{ Id = 11 } } }
            Requests = @(
                @{ Route = 'GET Assets'; Query = @{ filter = 'Id eq 12' }; Response = @{ Id = 12; Name = 'other' } }
                $assetRead
            )
            Throws = '*does not match the AccountObject Asset*'
        }
        @{
            Case = 'Edit-SafeguardAssetAccount preserves the profile and asset when replacing the description'
            Invoke = { Edit-SafeguardAssetAccount -AccountToEdit 21 -Description '' }
            Requests = @(
                @{ Route = 'GET AssetAccounts/21'; Response = @{ Id = 21; Name = 'login'; Asset = @{ Id = 11 }; PasswordProfile = @{ Id = 40 }; Description = 'Old' } }
                @{ Route = 'PUT AssetAccounts/21'; Body = @{ Id = 21; Name = 'login'; Asset = @{ Id = 11 }; PasswordProfile = @{ Id = 40 }; Description = '' } }
            )
        }
        @{
            Case = 'Set-SafeguardAccountElevationGroup clears membership with an empty array while keeping unrelated fields'
            Invoke = { Set-SafeguardAccountElevationGroup -AccountToEdit 21 -PrivilegeGroupMembershipList @() }
            Requests = @(
                @{ Route = 'GET AssetAccounts/21'; Response = @{
                       Id = 21; Name = 'login'; Asset = @{ Id = 11 }; PasswordProfile = @{ Id = 40 }; PrivilegeGroupMembershipList = @('wheel')
                   } }
                @{ Route = 'PUT AssetAccounts/21'; Body = @{
                       Id = 21; Name = 'login'; Asset = @{ Id = 11 }; PasswordProfile = @{ Id = 40 }; PrivilegeGroupMembershipList = @()
                   } }
            )
        }
        @{
            Case = 'Enable-SafeguardAssetAccount sends a bodyless Enable action'
            Invoke = { Enable-SafeguardAssetAccount -Account 21 }
            Requests = @(@{ Route = 'POST AssetAccounts/21/Enable' })
        }
        @{
            Case = 'Disable-SafeguardAssetAccount sends a bodyless Disable action'
            Invoke = { Disable-SafeguardAssetAccount -Account 21 }
            Requests = @(@{ Route = 'POST AssetAccounts/21/Disable' })
        }
        @{
            Case = 'Set-SafeguardAssetAccountPassword sends only the password as a JSON string'
            Invoke = { Set-SafeguardAssetAccountPassword -AccountToSet 21 -NewPassword (ConvertTo-SecureString 'account password' -AsPlainText -Force) }
            Requests = @(@{ Route = 'PUT AssetAccounts/21/Password'; Body = 'account password' })
        }
        @{
            Case = 'New-SafeguardAssetAccountRandomPassword uses password generation, not password change'
            Invoke = { New-SafeguardAssetAccountRandomPassword -AccountToUse 21 }
            Requests = @(@{ Route = 'POST AssetAccounts/21/GeneratePassword' })
        }
        @{
            Case = 'Test-SafeguardAssetAccountPassword requests a password check without a body'
            Invoke = { Test-SafeguardAssetAccountPassword -AccountToUse 21 }
            Requests = @(@{ Route = 'POST AssetAccounts/21/CheckPassword' })
        }
        @{
            Case = 'Invoke-SafeguardAssetAccountPasswordChange sends extended logging in the query'
            Invoke = { Invoke-SafeguardAssetAccountPasswordChange -AccountToUse 21 -ExtendedLogging }
            Requests = @(@{ Route = 'POST AssetAccounts/21/ChangePassword'; Query = @{ extendedLogging = $true } })
        }
        @{
            Case = 'Test-SafeguardAssetAccountSshKey submits the key check rather than a password check'
            Invoke = { Test-SafeguardAssetAccountSshKey -AccountToUse 21 -ExtendedLogging }
            Requests = @(@{ Route = 'POST AssetAccounts/21/CheckSshKey'; Query = @{ extendedLogging = $true } })
        }
        @{
            Case = 'Invoke-SafeguardAssetAccountSshKeyChange submits the key change rather than a password change'
            Invoke = { Invoke-SafeguardAssetAccountSshKeyChange -AccountToUse 21 }
            Requests = @(@{ Route = 'POST AssetAccounts/21/ChangeSshKey' })
        }
        @{
            Case = 'Invoke-SafeguardAssetAccountAuthorizedKeyDiscovery reads results after the discovery task completes'
            Invoke = { Invoke-SafeguardAssetAccountAuthorizedKeyDiscovery -AccountToUse 21 -ExtendedLogging }
            Requests = @(
                @{ Route = 'POST AssetAccounts/21/DiscoverSshKeys'; Query = @{ extendedLogging = $true }; Response = @{ RequestStatus = @{ Id = 47 } } }
                @{ Route = 'GET RunningTasks/DiscoverSshKeys/47'; Response = @{ RequestStatus = @{ State = 'Success'; PercentComplete = 100 } } }
                @{ Route = 'GET AssetAccounts/21/DiscoveredSshKeys' }
            )
        }
        @{
            Case = 'Remove-SafeguardAssetAccount sends DELETE to the account rather than the parent'
            Invoke = { Remove-SafeguardAssetAccount -AccountToDelete 21 }
            Requests = @(@{ Route = 'DELETE AssetAccounts/21' })
        }
        @{
            Case = 'Set-SafeguardAssetAccountSshKey sends an OpenSSH key object and passphrase'
            Invoke = {
                Set-SafeguardAssetAccountSshKey -AssetPartition 7 -AssetToSet 11 -AccountToSet 21 `
                    -PrivateKey 'test key fixture' -Passphrase 'test passphrase'
            }
            Requests = @(
                $accountScopeCheck
                @{ Route = 'PUT AssetAccounts/21/SshKey'; Query = @{ keyFormat = 'OpenSsh' }; Body = @{
                       PrivateKey = 'test key fixture'; Passphrase = 'test passphrase'
                   } }
            )
        }
        @{
            Case = 'Import-SafeguardAsset maps CSV fields and does not discover host keys'
            Invoke = {
                Mock Get-SafeguardPlatform -ModuleName assets { [pscustomobject]@{ Id = 510; PlatformType = 'Linux' } } -ParameterFilter { $Platform -eq 510 }
                $csv = Join-Path $TestDrive 'assets.csv'
                @('DisplayName,Platform,NetworkAddress,Port,ServiceAccountCredentialType', 'Imported,Test Linux,host.example.test,2222,None') |
                    Set-Content -LiteralPath $csv
                Push-Location $TestDrive
                try { Import-SafeguardAsset $csv } finally { Pop-Location }
            }
            Requests = @(
                @{ Route = 'GET Platforms'; Query = @{ Filter = "DisplayName icontains 'Test Linux' and Id ge 500" }; Response = @{
                       Id = 510; DisplayName = 'Test Linux'
                   } }
                @{ Route = 'POST Assets'; Body = @{
                       Name = 'Imported'; NetworkAddress = 'host.example.test'; Description = ''
                       PlatformId = 510; AssetPartitionId = -1
                       ConnectionProperties = @{ ServiceAccountCredentialType = 'None'; Port = 2222 }; DirectoryAssetProperties = @{}
                   }; Response = @{ Id = 11; Platform = @{ ConnectionProperties = @{ SupportsSshTransport = $true } } } }
            )
        }
        @{
            Case = 'Import-SafeguardAssetAccount maps account and parent columns to a create request'
            Invoke = {
                $csv = Join-Path $TestDrive 'accounts.csv'
                @('ParentAsset,NewAccountName,Description', '11,imported,Testing') | Set-Content -LiteralPath $csv
                Push-Location $TestDrive
                try { Import-SafeguardAssetAccount $csv } finally { Pop-Location }
            }
            Requests = @(
                $assetRead
                @{ Route = 'POST AssetAccounts'; Body = @{ Asset = @{ Id = 11 }; Name = 'imported'; Description = 'Testing' } }
            )
        }
        @{
            Case = 'Import-SafeguardAssetAccountPassword maps the CSV password to a scalar request'
            Invoke = {
                $csv = Join-Path $TestDrive 'passwords.csv'
                @('AssetPartition,AssetToSet,AccountToSet,NewPassword', '7,11,21,imported password') | Set-Content -LiteralPath $csv
                Push-Location $TestDrive
                try { Import-SafeguardAssetAccountPassword $csv } finally { Pop-Location }
            }
            Requests = @($accountScopeCheck, @{ Route = 'PUT AssetAccounts/21/Password'; Body = 'imported password' })
        }
        @{
            Case = 'Import-SafeguardAssetAccountSshKey maps an unencrypted key to an OpenSSH request'
            Invoke = {
                $csv = Join-Path $TestDrive 'keys.csv'
                @('AssetPartition,AssetToSet,AccountToSet,PrivateKey', '7,11,21,test key fixture') | Set-Content -LiteralPath $csv
                Push-Location $TestDrive
                try { Import-SafeguardAssetAccountSshKey $csv } finally { Pop-Location }
            }
            Requests = @(
                $accountScopeCheck
                @{ Route = 'PUT AssetAccounts/21/SshKey'; Query = @{ keyFormat = 'OpenSsh' }; Body = @{
                       PrivateKey = 'test key fixture'; Passphrase = ''
                   } }
            )
        }
        @{
            Case = 'Import-SafeguardAssetAccountSshKey sends the CSV passphrase verbatim for an encrypted key'
            Invoke = {
                $csv = Join-Path $TestDrive 'encrypted-keys.csv'
                @('AssetPartition,AssetToSet,AccountToSet,PrivateKey,Passphrase', '7,11,21,test key fixture,csv passphrase') |
                    Set-Content -LiteralPath $csv
                Push-Location $TestDrive
                try { Import-SafeguardAssetAccountSshKey $csv } finally { Pop-Location }
            }
            Requests = @(
                $accountScopeCheck
                @{ Route = 'PUT AssetAccounts/21/SshKey'; Query = @{ keyFormat = 'OpenSsh' }; Body = @{
                       PrivateKey = 'test key fixture'; Passphrase = 'csv passphrase'
                   } }
            )
        }
        @{
            Case = 'Import-SafeguardAssetAccountSshKey keeps the empty passphrase when the passphrase column is blank'
            Invoke = {
                $csv = Join-Path $TestDrive 'mixed-keys.csv'
                @('AssetPartition,AssetToSet,AccountToSet,PrivateKey,Passphrase', '7,11,21,test key fixture,') |
                    Set-Content -LiteralPath $csv
                Push-Location $TestDrive
                try { Import-SafeguardAssetAccountSshKey $csv } finally { Pop-Location }
            }
            Requests = @(
                $accountScopeCheck
                @{ Route = 'PUT AssetAccounts/21/SshKey'; Query = @{ keyFormat = 'OpenSsh' }; Body = @{
                       PrivateKey = 'test key fixture'; Passphrase = ''
                   } }
            )
        }
    )
}) {
    . (Join-Path $PSScriptRoot '..\RequestShapeContract.ps1')
}
