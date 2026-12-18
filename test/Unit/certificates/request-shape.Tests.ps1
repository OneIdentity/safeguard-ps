# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

$certs = Join-Path $PSScriptRoot '..\..\TestData\CERTS'
$pemData = (Get-Content (Join-Path $certs 'RootCA.pem')) -join ' '
$cerData = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes((Join-Path $certs 'RootCA.cer')))
$pfxData = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes((Join-Path $certs 'UserCert.pfx')))

Describe 'Certificate request shape' -ForEach @(@{
    Modules = @()
    ManifestModules = @('certificates')
    Cases = @(
        @{
            Case = 'Install-SafeguardTrustedCertificate uploads PEM text'
            Invoke = { Install-SafeguardTrustedCertificate (Join-Path $PSScriptRoot '..\..\TestData\CERTS\RootCA.pem') }
            Requests = @(@{ Route = 'POST TrustedCertificates'; Body = @{ Base64CertificateData = $pemData } })
        }
        @{
            Case = 'Install-SafeguardTrustedCertificate base64-encodes a DER certificate'
            Invoke = { Install-SafeguardTrustedCertificate (Join-Path $PSScriptRoot '..\..\TestData\CERTS\RootCA.cer') }
            Requests = @(@{ Route = 'POST TrustedCertificates'; Body = @{ Base64CertificateData = $cerData } })
        }
        @{
            Case = 'Uninstall-SafeguardTrustedCertificate deletes by thumbprint'
            Invoke = { Uninstall-SafeguardTrustedCertificate 'ABC123' }
            Requests = @(@{ Route = 'DELETE TrustedCertificates/ABC123' })
        }
        @{
            Case = 'Install-SafeguardAuditLogSigningCertificate sends the PFX and its passphrase'
            Invoke = { Install-SafeguardAuditLogSigningCertificate (Join-Path $PSScriptRoot '..\..\TestData\CERTS\UserCert.pfx') (ConvertTo-SecureString 'a' -AsPlainText -Force) }
            Requests = @(@{ Route = 'PUT AuditLog/Retention/SigningCertificate'; Body = @{ Base64CertificateData = $pfxData; Passphrase = 'a' } })
        }
        @{
            Case = 'Install-SafeguardAuditLogSigningCertificate omits an empty passphrase'
            Invoke = { Install-SafeguardAuditLogSigningCertificate (Join-Path $PSScriptRoot '..\..\TestData\CERTS\UserCert.pfx') (New-Object System.Security.SecureString) }
            Requests = @(@{ Route = 'PUT AuditLog/Retention/SigningCertificate'; Body = @{ Base64CertificateData = $pfxData } })
        }
        @{
            Case = 'Uninstall-SafeguardAuditLogSigningCertificate deletes the signing certificate'
            Invoke = { Uninstall-SafeguardAuditLogSigningCertificate }
            Requests = @(@{ Route = 'DELETE AuditLog/Retention/SigningCertificate' })
        }
        @{
            Case = 'Install-SafeguardSslCertificate uploads the PFX without assigning it'
            Invoke = { Install-SafeguardSslCertificate (Join-Path $PSScriptRoot '..\..\TestData\CERTS\UserCert.pfx') (ConvertTo-SecureString 'a' -AsPlainText -Force) }
            Requests = @(@{ Route = 'POST SslCertificates'; Body = @{ Base64CertificateData = $pfxData; Passphrase = 'a' }; Response = @{ Thumbprint = 'ABC123' } })
        }
        @{
            Case = 'Install-SafeguardSslCertificate -Assign adds the local appliance to the new certificate'
            Invoke = { Install-SafeguardSslCertificate (Join-Path $PSScriptRoot '..\..\TestData\CERTS\UserCert.pfx') (New-Object System.Security.SecureString) -Assign }
            Requests = @(
                @{ Route = 'POST SslCertificates'; Body = @{ Base64CertificateData = $pfxData }; Response = @{ Thumbprint = 'ABC123' } }
                @{ Service = 'Notification'; Route = 'GET Status'; Response = @{ ApplianceId = 'APPLIANCE1' } }
                @{ Route = 'GET SslCertificates/ABC123/Appliances'; Response = @(@{ Id = 'APPLIANCE0'; Name = 'other' }) }
                @{ Route = 'PUT SslCertificates/ABC123/Appliances'; Body = @(@{ Id = 'APPLIANCE0'; Name = 'other' }, @{ Id = 'APPLIANCE1' }) }
            )
        }
        @{
            Case = 'Uninstall-SafeguardSslCertificate deletes by thumbprint'
            Invoke = { Uninstall-SafeguardSslCertificate 'ABC123' }
            Requests = @(@{ Route = 'DELETE SslCertificates/ABC123' })
        }
        @{
            Case = 'New-SafeguardCertificateSigningRequest sends the default key length and no SANs'
            Invoke = { New-SafeguardCertificateSigningRequest Ssl 'CN=sg.test' (Join-Path $TestDrive 'default.csr') }
            Requests = @(@{
                Route = 'POST ServerCertificateSignatureRequests'; Body = @{ CertificateType = 'Ssl'; Subject = 'CN=sg.test'; KeyLength = 2048 }
                Response = @{ Thumbprint = 'CSR1'; Base64RequestData = 'CSRDATA' }
            })
        }
        @{
            Case = 'New-SafeguardCertificateSigningRequest sends key length and subject alternative names'
            Invoke = {
                New-SafeguardCertificateSigningRequest AuditLogSigning 'CN=sg.test' -KeyLength 4096 -IpAddresses '10.0.0.1', '10.0.0.2' `
                    -DnsNames 'sg.test' -OutFile (Join-Path $TestDrive 'san.csr')
            }
            Requests = @(@{
                Route = 'POST ServerCertificateSignatureRequests'
                Body = @{ CertificateType = 'AuditLogSigning'; Subject = 'CN=sg.test'; KeyLength = 4096; IpAddresses = @('10.0.0.1', '10.0.0.2'); DnsNames = @('sg.test') }
                Response = @{ Thumbprint = 'CSR1'; Base64RequestData = 'CSRDATA' }
            })
        }
        @{
            Case = 'New-SafeguardCertificateSigningRequest rejects an invalid IP address before any request'
            Invoke = { New-SafeguardCertificateSigningRequest Ssl 'CN=sg.test' -IpAddresses 'sg.test' -OutFile (Join-Path $TestDrive 'bad.csr') }
            Throws = 'sg.test is not an IP address'
            Requests = @()
        }
        @{
            Case = 'Remove-SafeguardCertificateSigningRequest deletes by thumbprint'
            Invoke = { Remove-SafeguardCertificateSigningRequest 'CSR1' }
            Requests = @(@{ Route = 'DELETE ServerCertificateSignatureRequests/CSR1' })
        }
    )
}) {
    . (Join-Path $PSScriptRoot '..\RequestShapeContract.ps1')
}
