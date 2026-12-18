# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

Describe 'User request shape' -ForEach @(@{
    Modules = @('users')
    Cases = @(
        @{
            Case = 'Set-SafeguardAuthenticationProviderAsDefault resolves the provider by name'
            Invoke = { Set-SafeguardAuthenticationProviderAsDefault 'Lab' }
            Requests = @(
                @{ Route = 'GET AuthenticationProviders'; Query = @{ filter = "Name ieq 'Lab'" }; Response = @{ Id = 5; Name = 'Lab' } }
                @{ Route = 'POST AuthenticationProviders/5/ForceAsDefault' }
            )
        }
        @{
            Case = 'Clear-SafeguardAuthenticationProviderAsDefault sends a bodyless action'
            Invoke = { Clear-SafeguardAuthenticationProviderAsDefault }
            Requests = @(@{ Route = 'POST AuthenticationProviders/ClearDefault' })
        }
        @{
            Case = 'New-SafeguardUser validates and sets a local password separately from creation'
            Invoke = {
                New-SafeguardUser -Provider -1 -NewUserName 'local-user' -FirstName 'Pat' -AdminRoles Auditor `
                    -Password (ConvertTo-SecureString 'unit test password' -AsPlainText -Force)
            }
            Requests = @(
                @{ Route = 'GET IdentityProviders'; Response = @(@{ Id = -1; Name = 'Local' }, @{ Id = -2; Name = 'Certificate' }) }
                @{ Route = 'POST Users/ValidatePassword'; Body = 'unit test password' }
                @{ Route = 'POST Users'; Body = @{
                       Name = 'local-user'; FirstName = 'Pat'; AdminRoles = @('Auditor'); PrimaryAuthenticationProvider = @{ Id = -1 }
                   }; Response = @{ Id = 19; Name = 'local-user' } }
                @{ Route = 'PUT Users/19/Password'; Body = 'unit test password' }
            )
        }
        @{
            Case = 'New-SafeguardUser sends the certificate thumbprint as the provider identity'
            Invoke = {
                New-SafeguardUser -Provider -2 -NewUserName 'cert-user' -Thumbprint '00112233445566778899AABBCCDDEEFF00112233' -AdminRoles Auditor
            }
            Requests = @(
                @{ Route = 'GET IdentityProviders'; Response = @(@{ Id = -1; Name = 'Local' }, @{ Id = -2; Name = 'Certificate' }) }
                @{ Route = 'POST Users'; Body = @{
                       Name = 'cert-user'; AdminRoles = @('Auditor')
                       PrimaryAuthenticationProvider = @{ Id = -2; Identity = '00112233445566778899AABBCCDDEEFF00112233' }
                   } }
            )
        }
        @{
            Case = 'Remove-SafeguardUser deletes the resolved user ID'
            Invoke = { Remove-SafeguardUser 19 }
            Requests = @(@{ Route = 'DELETE Users/19' })
        }
        @{
            Case = 'Set-SafeguardUserPassword sends a JSON string rather than an object'
            Invoke = { Set-SafeguardUserPassword 19 (ConvertTo-SecureString 'replacement password' -AsPlainText -Force) }
            Requests = @(@{ Route = 'PUT Users/19/Password'; Body = 'replacement password' })
        }
        @{
            Case = 'Edit-SafeguardUser replaces a bound property and preserves nested provider and roles'
            Invoke = { Edit-SafeguardUser 19 -AllowPersonalAccounts $false -Description '' }
            Requests = @(
                @{ Route = 'GET Users/19'; Response = @{
                       Id = 19; Name = 'local-user'; Description = 'Old'; AllowPersonalAccounts = $true
                       PrimaryAuthenticationProvider = @{ Id = -1 }; AdminRoles = @('Auditor')
                   } }
                @{ Route = 'PUT Users/19'; Body = @{
                       Id = 19; Name = 'local-user'; Description = ''; AllowPersonalAccounts = $false
                       PrimaryAuthenticationProvider = @{ Id = -1 }; AdminRoles = @('Auditor')
                   } }
            )
        }
        @{
            Case = 'Edit-SafeguardUser accepts pipeline objects without reading the user again'
            Invoke = { [pscustomobject]@{ Id = 19; Name = 'local-user'; FirstName = 'Pat' } | Edit-SafeguardUser }
            Requests = @(@{ Route = 'PUT Users/19'; Body = @{ Id = 19; Name = 'local-user'; FirstName = 'Pat' } })
        }
        @{
            Case = 'Enable-SafeguardUser clears Disabled and preserves the existing role'
            Invoke = { Enable-SafeguardUser 19 }
            Requests = @(
                @{ Route = 'GET Users/19'; Response = @{ Id = 19; Name = 'local-user'; Disabled = $true; AdminRoles = @('Auditor') } }
                @{ Route = 'PUT Users/19'; Body = @{ Id = 19; Name = 'local-user'; Disabled = $false; AdminRoles = @('Auditor') } }
            )
        }
        @{
            Case = 'Disable-SafeguardUser sets Disabled and preserves the existing role'
            Invoke = { Disable-SafeguardUser 19 }
            Requests = @(
                @{ Route = 'GET Users/19'; Response = @{ Id = 19; Name = 'local-user'; Disabled = $false; AdminRoles = @('Auditor') } }
                @{ Route = 'PUT Users/19'; Body = @{ Id = 19; Name = 'local-user'; Disabled = $true; AdminRoles = @('Auditor') } }
            )
        }
        @{
            Case = 'Rename-SafeguardUser changes the name without changing the authentication identity'
            Invoke = { Rename-SafeguardUser 19 'new-name' }
            Requests = @(
                @{ Route = 'GET Users/19'; Response = @{
                       Id = 19; Name = 'old-name'; PrimaryAuthenticationProvider = @{ Id = -2; Identity = 'thumbprint' }
                   } }
                @{ Route = 'PUT Users/19'; Body = @{
                       Id = 19; Name = 'new-name'; PrimaryAuthenticationProvider = @{ Id = -2; Identity = 'thumbprint' }
                   } }
            )
        }
        @{
            Case = 'Set-SafeguardUserPreference sends the supplied name and value'
            Invoke = { Set-SafeguardUserPreference 19 'Locale' 'en-US' }
            Requests = @(@{ Route = 'PUT Users/19/Preferences/Locale'; Body = @{ Name = 'Locale'; Value = 'en-US' } })
        }
        @{
            Case = 'Remove-SafeguardUserPreference deletes only the named preference'
            Invoke = { Remove-SafeguardUserPreference 19 'Locale' }
            Requests = @(@{ Route = 'DELETE Users/19/Preferences/Locale' })
        }
        @{
            Case = 'Import-SafeguardUser sends CSV properties and roles without setting a missing password'
            Invoke = {
                $csv = Join-Path $TestDrive 'users.csv'
                @('Provider,NewUserName,FirstName,AdminRoles', '-1,imported,Pat,"Auditor,UserAdmin"') | Set-Content -LiteralPath $csv
                Push-Location $TestDrive
                try { Import-SafeguardUser $csv } finally { Pop-Location }
            }
            Requests = @(
                @{ Route = 'GET IdentityProviders'; Response = @(@{ Id = -1; Name = 'Local' }, @{ Id = -2; Name = 'Certificate' }) }
                @{ Route = 'POST Users'; Body = @{
                       Name = 'imported'; FirstName = 'Pat'; AdminRoles = @('Auditor', 'UserAdmin'); PrimaryAuthenticationProvider = @{ Id = -1 }
                   }; Response = @{ Id = 23; Name = 'imported' } }
            )
        }
    )
}) {
    . (Join-Path $PSScriptRoot '..\RequestShapeContract.ps1')
}
