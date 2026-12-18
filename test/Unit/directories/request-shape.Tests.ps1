# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

$parentCheck = @{ Route = 'GET Assets/11'; Query = @{ fields = 'Id,Name,IsDirectory' }; Response = @{ Id = 11; Name = 'Directory'; IsDirectory = $true } }
$accountRead = @{
    Route = 'GET AssetAccounts/21'; Query = @{ fields = 'Id,Name,Asset.Id' }
    Response = @{ Id = 21; Name = 'login'; Asset = @{ Id = 11 } }
}
$directoryRead = @{ Route = 'GET Assets/11'; Response = @{ Id = 11; Name = 'Directory'; IsDirectory = $true; AssetPartitionId = 7 } }
$directoryScopeCheck = @{
    Route = 'GET AssetPartitions/7/Assets'; Query = @{ fields = 'Id'; filter = 'Id eq 11 and AssetPartitionId eq 7' }
    Response = @{ Id = 11 }
}
$identityProvider = @{
    Id = 9; Name = 'Login directory'; TypeReferenceName = 'Ldap'; NetworkAddress = 'ldap.example.test'
    DirectoryProperties = @{
        ConnectionProperties = @{ Port = 636; UseSslEncryption = $true }
        SchemaProperties = @{
            UserProperties = @{ UserNameAttribute = 'uid' }
            GroupProperties = @{ NameAttribute = 'cn'; MemberAttribute = 'member' }
        }
    }
}

Describe 'Directory request shape' -ForEach @(@{
    Modules = @('directories', 'assets', 'datatypes', 'assetpartitions')
    Cases = @(
        @{
            Case = 'New-SafeguardDirectoryIdentityProvider posts nested Active Directory bind credentials'
            Invoke = {
                New-SafeguardDirectoryIdentityProvider -DisplayName 'Login directory' -Description 'Testing' `
                    -ServiceAccountDomainName 'example.test' -ServiceAccountName 'bind' `
                    -ServiceAccountPassword (ConvertTo-SecureString 'bind fixture' -AsPlainText -Force)
            }
            Requests = @(@{ Route = 'POST IdentityProviders'; Body = @{
                Name = 'Login directory'; Description = 'Testing'; TypeReferenceName = 'ActiveDirectory'
                DirectoryProperties = @{
                    ConnectionProperties = @{
                        ServiceAccountDomainName = 'example.test'; ServiceAccountName = 'bind'; ServiceAccountPassword = 'bind fixture'
                    }
                }
            } })
        }
        @{
            Case = 'New-SafeguardDirectoryIdentityProvider posts the LDAP server as a domain controller with TLS on by default'
            Invoke = {
                New-SafeguardDirectoryIdentityProvider -DisplayName 'Login directory' -NetworkAddress 'ldap.example.test' `
                    -ServiceAccountDistinguishedName 'cn=bind,dc=example,dc=test' `
                    -ServiceAccountPassword (ConvertTo-SecureString 'bind fixture' -AsPlainText -Force)
            }
            Requests = @(@{ Route = 'POST IdentityProviders'; Body = @{
                Name = 'Login directory'; TypeReferenceName = 'Ldap'
                DirectoryProperties = @{
                    DomainControllers = @(@{ NetworkAddress = 'ldap.example.test' })
                    ConnectionProperties = @{
                        UseSslEncryption = $true; VerifySslCertificate = $true
                        ServiceAccountDistinguishedName = 'cn=bind,dc=example,dc=test'; ServiceAccountPassword = 'bind fixture'
                    }
                }
            } })
        }
        @{
            Case = 'New-SafeguardDirectoryIdentityProvider nests the LDAP port and disabled TLS under directory connection properties'
            Invoke = {
                New-SafeguardDirectoryIdentityProvider -DisplayName 'Login directory' -Description 'Testing' -NetworkAddress 'ldap.example.test' `
                    -Port 389 -NoSslEncryption -ServiceAccountDistinguishedName 'cn=bind,dc=example,dc=test' `
                    -ServiceAccountPassword (ConvertTo-SecureString 'bind fixture' -AsPlainText -Force)
            }
            Requests = @(@{ Route = 'POST IdentityProviders'; Body = @{
                Name = 'Login directory'; Description = 'Testing'; TypeReferenceName = 'Ldap'
                DirectoryProperties = @{
                    DomainControllers = @(@{ NetworkAddress = 'ldap.example.test' })
                    ConnectionProperties = @{
                        Port = 389; UseSslEncryption = $false; VerifySslCertificate = $false
                        ServiceAccountDistinguishedName = 'cn=bind,dc=example,dc=test'; ServiceAccountPassword = 'bind fixture'
                    }
                }
            } })
        }
        @{
            Case = 'New-SafeguardDirectoryIdentityProvider keeps LDAP TLS but skips certificate verification when requested'
            Invoke = {
                New-SafeguardDirectoryIdentityProvider -DisplayName 'Login directory' -NetworkAddress 'ldap.example.test' `
                    -DoNotVerifyServerSslCertificate -ServiceAccountDistinguishedName 'cn=bind,dc=example,dc=test' `
                    -ServiceAccountPassword (ConvertTo-SecureString 'bind fixture' -AsPlainText -Force)
            }
            Requests = @(@{ Route = 'POST IdentityProviders'; Body = @{
                Name = 'Login directory'; TypeReferenceName = 'Ldap'
                DirectoryProperties = @{
                    DomainControllers = @(@{ NetworkAddress = 'ldap.example.test' })
                    ConnectionProperties = @{
                        UseSslEncryption = $true; VerifySslCertificate = $false
                        ServiceAccountDistinguishedName = 'cn=bind,dc=example,dc=test'; ServiceAccountPassword = 'bind fixture'
                    }
                }
            } })
        }
        @{
            Case = 'Remove-SafeguardDirectoryIdentityProvider deletes an identity provider rather than an asset'
            Invoke = { Remove-SafeguardDirectoryIdentityProvider 9 }
            Requests = @(@{ Route = 'DELETE IdentityProviders/9' })
        }
        @{
            Case = 'Edit-SafeguardDirectoryIdentityProvider preserves schema while updating the address and port'
            Invoke = { Edit-SafeguardDirectoryIdentityProvider 9 -NetworkAddress 'new.example.test' -Port 1636 }
            Requests = @(
                @{ Route = 'GET IdentityProviders/9'; Response = $identityProvider }
                @{ Route = 'PUT IdentityProviders/9'; Body = @{
                       Id = 9; Name = 'Login directory'; TypeReferenceName = 'Ldap'; NetworkAddress = 'new.example.test'
                       DirectoryProperties = @{
                           ConnectionProperties = @{ Port = 1636; UseSslEncryption = $true }
                           SchemaProperties = @{
                               UserProperties = @{ UserNameAttribute = 'uid' }
                               GroupProperties = @{ NameAttribute = 'cn'; MemberAttribute = 'member' }
                           }
                       }
                   } }
            )
        }
        @{
            Case = 'Sync-SafeguardDirectoryIdentityProvider asks for a full identity sync via query'
            Invoke = { Sync-SafeguardDirectoryIdentityProvider 9 -FullSync }
            Requests = @(@{ Route = 'POST IdentityProviders/9/Synchronize'; Query = @{ fullSync = $true } })
        }
        @{
            Case = 'Sync-SafeguardDirectoryIdentityProvider does not send the unsupported extendedLogging option'
            Invoke = { Sync-SafeguardDirectoryIdentityProvider 9 -FullSync -ExtendedLogging -WarningAction SilentlyContinue }
            Requests = @(@{ Route = 'POST IdentityProviders/9/Synchronize'; Query = @{ fullSync = $true } })
        }
        @{
            Case = 'Sync-SafeguardDirectoryIdentityProvider sends no query options by default'
            Invoke = { Sync-SafeguardDirectoryIdentityProvider 9 }
            Requests = @(@{ Route = 'POST IdentityProviders/9/Synchronize' })
        }
        @{
            Case = 'Set-SafeguardDirectoryIdentityProviderSchemaMapping changes only user mappings'
            Invoke = { Set-SafeguardDirectoryIdentityProviderSchemaMapping 9 User @{ UserNameAttribute = 'sAMAccountName' } }
            Requests = @(
                @{ Route = 'GET IdentityProviders/9'; Response = $identityProvider }
                @{ Route = 'PUT IdentityProviders/9'; Body = @{
                       Id = 9; Name = 'Login directory'; TypeReferenceName = 'Ldap'; NetworkAddress = 'ldap.example.test'
                       DirectoryProperties = @{
                           ConnectionProperties = @{ Port = 636; UseSslEncryption = $true }
                           SchemaProperties = @{
                               UserProperties = @{ UserNameAttribute = 'sAMAccountName' }
                               GroupProperties = @{ NameAttribute = 'cn'; MemberAttribute = 'member' }
                           }
                       }
                   } }
            )
        }
        @{
            Case = 'Set-SafeguardDirectoryIdentityProviderSchemaMapping changes only group mappings'
            Invoke = { Set-SafeguardDirectoryIdentityProviderSchemaMapping 9 Group @{ NameAttribute = 'cn'; MemberAttribute = 'uniqueMember' } }
            Requests = @(
                @{ Route = 'GET IdentityProviders/9'; Response = $identityProvider }
                @{ Route = 'PUT IdentityProviders/9'; Body = @{
                       Id = 9; Name = 'Login directory'; TypeReferenceName = 'Ldap'; NetworkAddress = 'ldap.example.test'
                       DirectoryProperties = @{
                           ConnectionProperties = @{ Port = 636; UseSslEncryption = $true }
                           SchemaProperties = @{
                               UserProperties = @{ UserNameAttribute = 'uid' }
                               GroupProperties = @{ NameAttribute = 'cn'; MemberAttribute = 'uniqueMember' }
                           }
                       }
                   } }
            )
        }
        @{
            Case = 'New-SafeguardDirectory creates an LDAP asset with the explicit partition and LDAPS default port'
            Invoke = {
                Mock Get-SafeguardPlatform -ModuleName assets { [pscustomobject]@{ Id = 501; PlatformType = 'Ldap' } } -ParameterFilter { $Platform -eq 501 }
                New-SafeguardDirectory -Platform 501 -AssetPartitionId 7 -NetworkAddress 'ldap.example.test' `
                    -ServiceAccountDistinguishedName 'cn=bind,dc=example,dc=test' -Description 'Managed LDAP' `
                    -ServiceAccountPassword (ConvertTo-SecureString 'bind fixture' -AsPlainText -Force)
            }
            Requests = @(
                @{ Route = 'POST Assets'; Body = @{
                       Name = 'ldap.example.test'; NetworkAddress = 'ldap.example.test'; Description = 'Managed LDAP'
                       AssetPartitionId = 7; PlatformId = 501; DirectoryAssetProperties = @{}
                       ConnectionProperties = @{
                           Port = 636; ServiceAccountCredentialType = 'password'; ServiceAccountName = ''
                           ServiceAccountDistinguishedName = 'cn=bind,dc=example,dc=test'; ServiceAccountPassword = 'bind fixture'
                       }
                   } }
            )
        }
        @{
            Case = 'New-SafeguardDirectory includes AD domain and explicit domain controller settings'
            Invoke = {
                Mock Get-SafeguardPlatform -ModuleName assets {
                    [pscustomobject]@{ Id = 500; PlatformType = 'ActiveDirectory' }
                } -ParameterFilter { $Platform -eq 500 }
                New-SafeguardDirectory -ServiceAccountDomainName 'example.test' -ServiceAccountName 'bind' `
                    -ServiceAccountPassword (ConvertTo-SecureString 'bind fixture' -AsPlainText -Force) -DomainController 'dc.example.test'
            }
            Requests = @(
                @{ Route = 'GET Platforms'; Query = @{
                       orderby = 'Id'; filter = "DisplayName icontains 'Active Directory' or Name icontains 'Active Directory'"
                   }; Response = @{ Id = 500; DisplayName = 'Active Directory' } }
                @{ Route = 'POST Assets'; Body = @{
                       Name = 'example.test'; NetworkAddress = 'example.test'; Description = ''; AssetPartitionId = -1; PlatformId = 500
                       ConnectionProperties = @{
                           ServiceAccountCredentialType = 'password'; ServiceAccountDomainName = 'example.test'
                           ServiceAccountName = 'bind'; ServiceAccountPassword = 'bind fixture'
                       }
                       DirectoryAssetProperties = @{
                           DomainName = 'example.test'; Domains = @(@{ DomainName = 'example.test' })
                           DomainControllers = @(@{ NetworkAddress = 'dc.example.test'; ServerType = 'DomainController' })
                       }
                   } }
            )
        }
        @{
            Case = 'Test-SafeguardDirectory submits the asset connection job'
            Invoke = { Test-SafeguardDirectory 11 }
            Requests = @(@{ Route = 'POST Assets/11/TestConnection' })
        }
        @{
            Case = 'Remove-SafeguardDirectory deletes the directory asset'
            Invoke = { Remove-SafeguardDirectory 11 }
            Requests = @(@{ Route = 'DELETE Assets/11' })
        }
        @{
            Case = 'Edit-SafeguardDirectory changes the nested port while preserving TLS and the partition'
            Invoke = { Edit-SafeguardDirectory 11 -Port 1636 }
            Requests = @(
                @{ Route = 'GET Assets/11'; Response = @{
                       Id = 11; Name = 'Directory'; AssetPartitionId = 7; IsDirectory = $true
                       ConnectionProperties = @{ Port = 636; UseSslEncryption = $true; VerifySslCertificate = $true }
                   } }
                @{ Route = 'PUT Assets/11'; Body = @{
                       Id = 11; Name = 'Directory'; AssetPartitionId = 7; IsDirectory = $true
                       ConnectionProperties = @{ Port = 1636; UseSslEncryption = $true; VerifySslCertificate = $true }
                   } }
            )
        }
        @{
            Case = 'Sync-SafeguardDirectory verifies the asset classification before targeting the asset sync action'
            Invoke = { Sync-SafeguardDirectory 11 -AssetPartition 7 }
            Requests = @($directoryScopeCheck, $directoryScopeCheck, $directoryRead, @{ Route = 'POST Assets/11/Synchronize' })
        }
        @{
            Case = 'New-SafeguardDirectoryAccount verifies the parent type and sends the directory identity fields'
            Invoke = {
                New-SafeguardDirectoryAccount 11 'login' -DomainName 'example.test' `
                    -DistinguishedName 'uid=login,dc=example,dc=test' -Description 'Testing'
            }
            Requests = @(
                $parentCheck
                @{ Route = 'GET Assets'; Query = @{ filter = 'Id eq 11' }; Response = @{
                       Id = 11; Name = 'Directory'; IsDirectory = $true
                       DirectoryAssetProperties = @{ Domains = @(@{ DomainName = 'example.test' }) }
                   } }
                @{ Route = 'POST AssetAccounts'; Body = @{
                       Asset = @{ Id = 11 }; Name = 'login'; Description = 'Testing'; DomainName = 'example.test'
                       DistinguishedName = 'uid=login,dc=example,dc=test'
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardDirectoryAccount accepts a pipeline account after validating the persisted parent'
            Invoke = { [pscustomobject]@{ Id = 21; Name = 'login'; Asset = @{ Id = 11 }; Description = 'Changed' } | Edit-SafeguardDirectoryAccount }
            Requests = @(
                $accountRead
                $parentCheck
                @{ Route = 'PUT AssetAccounts/21'; Body = @{ Id = 21; Name = 'login'; Asset = @{ Id = 11 }; Description = 'Changed' } }
            )
        }
        @{
            Case = 'Set-SafeguardDirectoryAccountPassword sends the password string only after checking the parent'
            Invoke = { Set-SafeguardDirectoryAccountPassword -AccountToSet 21 -NewPassword (ConvertTo-SecureString 'directory password' -AsPlainText -Force) }
            Requests = @($accountRead, $parentCheck, @{ Route = 'PUT AssetAccounts/21/Password'; Body = 'directory password' })
        }
        @{
            Case = 'New-SafeguardDirectoryAccountRandomPassword targets the directory account rather than its parent'
            Invoke = { New-SafeguardDirectoryAccountRandomPassword -AccountToUse 21 }
            Requests = @($accountRead, $parentCheck, @{ Route = 'POST AssetAccounts/21/GeneratePassword' })
        }
        @{
            Case = 'Test-SafeguardDirectoryAccountPassword submits a check without sending a password'
            Invoke = { Test-SafeguardDirectoryAccountPassword -AccountToUse 21 }
            Requests = @($accountRead, $parentCheck, @{ Route = 'POST AssetAccounts/21/CheckPassword' })
        }
        @{
            Case = 'Invoke-SafeguardDirectoryAccountPasswordChange submits a change rather than a check action'
            Invoke = { Invoke-SafeguardDirectoryAccountPasswordChange -AccountToUse 21 }
            Requests = @($accountRead, $parentCheck, @{ Route = 'POST AssetAccounts/21/ChangePassword' })
        }
        @{
            Case = 'Remove-SafeguardDirectoryAccount deletes the verified account rather than its directory'
            Invoke = { Remove-SafeguardDirectoryAccount -AccountToDelete 21 }
            Requests = @($accountRead, $parentCheck, @{ Route = 'DELETE AssetAccounts/21' })
        }
        @{
            Case = 'Remove-SafeguardDirectoryAccount sends no DELETE for a non-directory parent'
            Invoke = { Remove-SafeguardDirectoryAccount -AccountToDelete 21 }
            Requests = @(
                $accountRead
                @{ Route = 'GET Assets/11'; Query = @{ fields = 'Id,Name,IsDirectory' }; Response = @{ Id = 11; Name = 'Computer'; IsDirectory = $false } }
            )
            Throws = '*is not a directory*'
        }
    )
}) {
    . (Join-Path $PSScriptRoot '..\RequestShapeContract.ps1')
}
