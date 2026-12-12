# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot '..\..\..\src\a2acallers.psm1') -Force
}

Describe 'A2A credential diagnostics' {
    InModuleScope a2acallers {
        BeforeAll {
            $script:ApiKey = 'synthetic-a2a-key-DO-NOT-LOG'
            $script:NewPassword = 'synthetic-password-DO-NOT-LOG'
            $script:ReaderSecret = 'synthetic-reader-secret-DO-NOT-LOG'
            $script:ExpectedBytes = [byte[]]@(0, 255, 128, 13, 10, 65)
            $script:Certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new()
            # -HttpVersion exists only on PowerShell 7.3+; elsewhere HTTP/1.1 is already the default and nothing is sent.
            $script:ExpectedHttpVersion = $null
            if ((Get-Command Invoke-RestMethod).Parameters.ContainsKey('HttpVersion')) { $script:ExpectedHttpVersion = '1.1' }
            if ($PSVersionTable.PSEdition -ne 'Core' -and -not ([System.Management.Automation.PSTypeName]'SyntheticHttpWebResponse').Type) {
                # Windows PowerShell reports HTTP errors as WebException with a response that has no public constructor.
                Add-Type -TypeDefinition @'
public class SyntheticHttpWebResponse : System.Net.WebResponse
{
    public System.Net.HttpStatusCode StatusCode { get; set; }
    public string StatusDescription { get; set; }
}
'@
            }
        }

        AfterAll {
            $script:Certificate.Dispose()
        }

        BeforeEach {
            $script:Received = $null
            Mock Invoke-RestMethod {
                $script:Received = @{
                    Method = $Method
                    Uri = $Uri
                    Headers = $Headers.Clone()
                    Body = $Body
                    Certificate = $Certificate
                    CertificateThumbprint = $CertificateThumbprint
                    HttpVersion = $HttpVersion
                }
                $script:ReaderSecret
            }
            Mock Invoke-WebRequest {
                $script:Received = @{
                    Method = $Method
                    Uri = $Uri
                    Headers = $Headers.Clone()
                    Certificate = $Certificate
                    CertificateThumbprint = $CertificateThumbprint
                    HttpVersion = $HttpVersion
                    UseBasicParsing = $UseBasicParsing
                }
                [pscustomobject]@{
                    RawContentStream = [System.IO.MemoryStream]::new($script:ExpectedBytes)
                }
            }
        }

        It 'keeps File authorization private and returns one byte array with <Mode>' -ForEach @(
            @{ Mode = 'thumbprint' }
            @{ Mode = 'certificate object' }
        ) {
            $auth = if ($Mode -eq 'thumbprint') {
                @{ Thumbprint = 'synthetic-thumbprint' }
            } else {
                @{ CertificateObject = $script:Certificate }
            }
            $records = @(Get-SafeguardA2aFile 'offline.invalid' $script:ApiKey @auth -Verbose 4>&1)
            $output = @($records | Where-Object { $_ -isnot [System.Management.Automation.VerboseRecord] })
            $diagnostics = ($records | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] }) | Out-String

            $diagnostics | Should -Not -Match ([regex]::Escape($script:ApiKey))
            $diagnostics | Should -Match '---Request---'
            $diagnostics | Should -Match 'application/json'
            $output.Count | Should -Be 1
            Should -ActualValue $output[0] -BeOfType ([byte[]])
            [Convert]::ToBase64String($output[0]) | Should -BeExactly ([Convert]::ToBase64String($script:ExpectedBytes))
            $script:Received.Headers.Authorization | Should -BeExactly "A2A $script:ApiKey"
            $script:Received.Method | Should -Be ([Microsoft.PowerShell.Commands.WebRequestMethod]::Get)
            $script:Received.Uri | Should -BeExactly 'https://offline.invalid/service/a2a/v4/Credentials?type=File'
            $script:Received.HttpVersion | Should -Be $script:ExpectedHttpVersion
            $script:Received.UseBasicParsing | Should -BeTrue
            if ($Mode -eq 'thumbprint') {
                $script:Received.CertificateThumbprint | Should -BeExactly 'synthetic-thumbprint'
            } else {
                [object]::ReferenceEquals($script:Received.Certificate, $script:Certificate) | Should -BeTrue
            }
            Should -Invoke Invoke-WebRequest -Times 1 -Exactly
            Should -Invoke Invoke-RestMethod -Times 0 -Exactly
        }

        It 'keeps legacy password retrieval authorization private without changing the result' {
            $records = @(Get-SafeguardA2aPassword 'offline.invalid' $script:ApiKey `
                -Thumbprint 'synthetic-thumbprint' -Verbose 4>&1)
            $diagnostics = ($records | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] }) | Out-String
            $output = @($records | Where-Object { $_ -isnot [System.Management.Automation.VerboseRecord] })

            $diagnostics | Should -Not -Match ([regex]::Escape($script:ApiKey))
            $diagnostics | Should -Not -Match ([regex]::Escape($script:ReaderSecret))
            $output | Should -BeExactly $script:ReaderSecret
            $script:Received.Headers.Authorization | Should -BeExactly "A2A $script:ApiKey"
            $script:Received.Method | Should -Be ([Microsoft.PowerShell.Commands.WebRequestMethod]::Get)
            $script:Received.Uri | Should -BeExactly 'https://offline.invalid/service/a2a/v4/Credentials?type=Password'
            $script:Received.CertificateThumbprint | Should -BeExactly 'synthetic-thumbprint'
            $script:Received.Body | Should -BeNullOrEmpty
            $script:Received.HttpVersion | Should -Be $script:ExpectedHttpVersion
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        }

        It 'omits update secrets without changing the UTF-8 request body with <Mode>' -ForEach @(
            @{ Mode = 'thumbprint' }
            @{ Mode = 'certificate object' }
        ) {
            $auth = if ($Mode -eq 'thumbprint') {
                @{ Thumbprint = 'synthetic-thumbprint' }
            } else {
                @{ CertificateObject = $script:Certificate }
            }
            $password = ConvertTo-SecureString $script:NewPassword -AsPlainText -Force
            $records = @(Set-SafeguardA2aPassword 'offline.invalid' $script:ApiKey `
                @auth -NewPassword $password -Verbose 4>&1)
            $diagnostics = ($records | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] }) | Out-String

            $diagnostics | Should -Not -Match ([regex]::Escape($script:ApiKey))
            $diagnostics | Should -Not -Match ([regex]::Escape($script:NewPassword))
            $diagnostics | Should -Match '---Request Body---'
            $script:Received.Headers.Authorization | Should -BeExactly "A2A $script:ApiKey"
            $script:Received.Method | Should -Be ([Microsoft.PowerShell.Commands.WebRequestMethod]::Put)
            $script:Received.Uri | Should -BeExactly 'https://offline.invalid/service/a2a/v4/Credentials/Password'
            Should -ActualValue $script:Received.Body -BeOfType ([byte[]])
            [System.Text.Encoding]::UTF8.GetString($script:Received.Body) |
                Should -BeExactly (ConvertTo-Json -InputObject $script:NewPassword)
            $script:Received.HttpVersion | Should -Be $script:ExpectedHttpVersion
            if ($Mode -eq 'thumbprint') {
                $script:Received.CertificateThumbprint | Should -BeExactly 'synthetic-thumbprint'
            } else {
                [object]::ReferenceEquals($script:Received.Certificate, $script:Certificate) | Should -BeTrue
            }
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly
        }

        It 'omits echoed secrets from failure diagnostics while preserving the HTTP error for <Operation>' -ForEach @(
            @{ Operation = 'File' }
            @{ Operation = 'password update' }
        ) {
            $failure = {
                $script:Received = @{ Headers = $Headers.Clone(); Body = $Body }
                $message = "Rejected $script:ApiKey $script:NewPassword"
                if ($PSVersionTable.PSEdition -eq 'Core') {
                    $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::BadRequest)
                    $response.ReasonPhrase = 'Bad Request'
                    $exception = [Microsoft.PowerShell.Commands.HttpResponseException]::new($message, $response)
                } else {
                    $response = [SyntheticHttpWebResponse]::new()
                    $response.StatusCode = [System.Net.HttpStatusCode]::BadRequest
                    $response.StatusDescription = 'Bad Request'
                    $exception = [System.Net.WebException]::new($message, $null, [System.Net.WebExceptionStatus]::ProtocolError, $response)
                }
                $record = [System.Management.Automation.ErrorRecord]::new(
                    $exception, 'SyntheticHttpFailure', [System.Management.Automation.ErrorCategory]::InvalidOperation, $null)
                $record.ErrorDetails = [System.Management.Automation.ErrorDetails]::new(
                    (ConvertTo-Json @{ Code = 12345; Message = $message } -Depth 100))
                throw $record
            }
            Mock Invoke-WebRequest $failure
            Mock Invoke-RestMethod $failure
            $state = @{ Error = $null }
            $records = @(& {
                try {
                    if ($Operation -eq 'File') {
                        Get-SafeguardA2aFile 'offline.invalid' $script:ApiKey `
                            -CertificateObject $script:Certificate -Verbose
                    } else {
                        Set-SafeguardA2aPassword 'offline.invalid' $script:ApiKey `
                            -CertificateObject $script:Certificate `
                            -NewPassword (ConvertTo-SecureString $script:NewPassword -AsPlainText -Force) -Verbose
                    }
                } catch {
                    $state.Error = $_
                }
            } 4>&1 3>&1)
            $diagnostics = $records | Out-String

            $state.Error | Should -Not -BeNullOrEmpty
            $state.Error.Exception.GetType().FullName | Should -BeExactly 'Ex.SafeguardMethodException'
            $state.Error.Exception.HttpStatusCode | Should -Be 400
            $state.Error.Exception.ErrorCode | Should -Be 12345
            $state.Error.Exception.ErrorMessage | Should -BeExactly "Rejected $script:ApiKey $script:NewPassword"
            $diagnostics | Should -Not -Match ([regex]::Escape($script:ApiKey))
            $diagnostics | Should -Not -Match ([regex]::Escape($script:NewPassword))
            $diagnostics | Should -Match '400'
            $diagnostics | Should -Match 'An exception was caught'
            $script:Received.Headers.Authorization | Should -BeExactly "A2A $script:ApiKey"
            if ($Operation -eq 'password update') {
                [System.Text.Encoding]::UTF8.GetString($script:Received.Body) |
                    Should -BeExactly (ConvertTo-Json -InputObject $script:NewPassword)
            }
        }

        It 'does not dump transport exceptions or inner exceptions without an HTTP response' {
            $script:TransportException = [System.InvalidOperationException]::new(
                "Transport failed: $script:ApiKey",
                [System.Exception]::new("Inner failure: $script:NewPassword"))
            Mock Invoke-RestMethod { throw $script:TransportException }
            $state = @{ Error = $null }
            $records = @(& {
                try {
                    Get-SafeguardA2aPassword 'offline.invalid' $script:ApiKey `
                        -Thumbprint 'synthetic-thumbprint' -Verbose
                } catch {
                    $state.Error = $_
                }
            } 4>&1 3>&1)
            $diagnostics = $records | Out-String

            [object]::ReferenceEquals($state.Error.Exception, $script:TransportException) | Should -BeTrue
            $diagnostics | Should -Not -Match ([regex]::Escape($script:ApiKey))
            $diagnostics | Should -Not -Match ([regex]::Escape($script:NewPassword))
            $diagnostics | Should -Match 'An exception was caught'
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly
        }
    }
}
