#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

BeforeAll {
    # Keep the standalone module's aliases out of later manifest imports.
    Import-Module (Join-Path $PSScriptRoot '..\..\..\src\sessionapi.psm1') -Alias @()
}

Describe 'Complete-SafeguardSpsWelcomeWizard request serialization' {
    BeforeEach {
        # Windows PowerShell skips verification through a process-wide callback, so start each test without one.
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $null
        InModuleScope sessionapi {
            $script:SetupBody = $null
            $script:SetupReads = 0
            # Records whether each request skips certificate verification on this edition.
            $script:CertificateSkips = [System.Collections.Generic.List[bool]]::new()
            $script:RecordCertificateSkip = {
                param($SkipCertificateCheck)
                if ($PSVersionTable.PSEdition -eq 'Core') { $script:CertificateSkips.Add([bool]$SkipCertificateCheck) }
                else { $script:CertificateSkips.Add($null -ne [System.Net.ServicePointManager]::ServerCertificateValidationCallback) }
            }
            Mock Invoke-RestMethod {
                & $script:RecordCertificateSkip $SkipCertificateCheck
                $script:SetupReads++
                if ($script:SetupReads -eq 1) {
                    @{ status = 'uninitialized' }
                }
                else {
                    @{ status = 'completed' }
                }
            } -ParameterFilter { $Method -eq 'GET' }
            Mock Invoke-RestMethod {
                & $script:RecordCertificateSkip $SkipCertificateCheck
                $script:SetupBody = $Body
                @{ status = 'booting' }
            } -ParameterFilter { $Method -eq 'POST' }
            Mock Start-Sleep {}
        }

    }

    AfterEach {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $null
    }

    It 'reads the setup status without verifying the self-signed certificate' {
        InModuleScope sessionapi {
            Get-SafeguardSpsWelcomeWizardStatus -Appliance '192.0.2.10' | Should -BeExactly 'uninitialized'
            @($script:CertificateSkips) | Should -Be @($true)
        }
    }

    It 'round-trips special characters with <LineEnding> files, EmptyLicense=<EmptyLicense>, and PollOriginalIp=<PollOriginalIp>' -ForEach @(
        @{ LineEnding = 'LF'; NewLine = "`n"; PollOriginalIp = $false; EmptyLicense = $false }
        @{ LineEnding = 'CRLF'; NewLine = "`r`n"; PollOriginalIp = $true; EmptyLicense = $false }
        @{ LineEnding = 'LF'; NewLine = "`n"; PollOriginalIp = $false; EmptyLicense = $true }
    ) {
        InModuleScope sessionapi -Parameters @{ NewLine = $NewLine; PollOriginalIp = $PollOriginalIp; EmptyLicense = $EmptyLicense; FixtureRoot = $TestDrive } {
            param($NewLine, $PollOriginalIp, $EmptyLicense, $FixtureRoot)

            $parameters = @{
                Appliance = '192.0.2.10'
                RootPassword = ConvertTo-SecureString 'Root"Pass\word' -AsPlainText -Force
                AdminPassword = ConvertTo-SecureString 'Admin\Pass"word' -AsPlainText -Force
                HostName = 'sps'
                DomainName = 'example.test'
                IpAddressWithNetMask = '192.0.2.20/24'
                Gateway = '192.0.2.1'
                PrimaryDns = '192.0.2.2'
                SmtpServer = 'mail.example.test'
                AdminEmail = 'admin@example.test'
                TimeZone = 'America/Denver'
                PrimaryNtpServer = 'time.example.test'
                PollOriginalIp = $PollOriginalIp
            }
            $files = @{
                LicenseFile = 'license'
                CaCertificateFile = 'ca'
                WebServerCertificateFile = 'web-certificate'
                WebServerPrivateKeyFile = 'web-key'
                TimeStampingCertificateFile = 'tsa-certificate'
                TimeStampingPrivateKeyFile = 'tsa-key'
            }
            $contents = @{}
            foreach ($name in $files.Keys) {
                $text = "-----BEGIN $($files[$name])-----${NewLine}" +
                    "synthetic `"quoted`" \path literal \n`tvalue${NewLine}" +
                    "-----END $($files[$name])-----${NewLine}"
                if ($EmptyLicense -and $name -eq 'LicenseFile') { $text = '' }
                $path = Join-Path $FixtureRoot "$name.txt"
                Set-Content -LiteralPath $path -Value $text -NoNewline
                $parameters[$name] = $path
                $contents[$name] = $text.Replace("`r", '')
            }

            Complete-SafeguardSpsWelcomeWizard @parameters

            $payload = $script:SetupBody | ConvertFrom-Json
            $payload.license | Should -BeOfType ([string])
            $payload.license | Should -BeExactly $contents.LicenseFile
            $payload.certificates.ca.certificate | Should -BeExactly $contents.CaCertificateFile
            $payload.certificates.webserver.certificate | Should -BeExactly $contents.WebServerCertificateFile
            $payload.certificates.webserver.private_key | Should -BeExactly $contents.WebServerPrivateKeyFile
            $payload.certificates.tsa.certificate | Should -BeExactly $contents.TimeStampingCertificateFile
            $payload.certificates.tsa.private_key | Should -BeExactly $contents.TimeStampingPrivateKeyFile
            $payload.administration.root_password | Should -BeExactly 'Root"Pass\word'
            $payload.administration.admin_password | Should -BeExactly 'Admin\Pass"word'
            $payload.accept_eula | Should -BeTrue
            $payload.network.vlantag | Should -BeNullOrEmpty
            $payload.network.hostname | Should -BeExactly $parameters.HostName
            $payload.network.domainname | Should -BeExactly $parameters.DomainName
            $payload.network.initial_address | Should -BeExactly $parameters.IpAddressWithNetMask
            $payload.network.gateway | Should -BeExactly $parameters.Gateway
            $payload.network.primary_dns | Should -BeExactly $parameters.PrimaryDns
            $payload.email.smtp_server | Should -BeExactly $parameters.SmtpServer
            $payload.email.admin_email | Should -BeExactly $parameters.AdminEmail
            $payload.datetime.timezone | Should -BeExactly $parameters.TimeZone
            $payload.datetime.primary_ntp_server | Should -BeExactly $parameters.PrimaryNtpServer
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
                $Method -eq 'POST' -and $Uri -eq 'https://192.0.2.10/api/setup'
            }
            $pollAddress = if ($PollOriginalIp) { '192.0.2.10' } else { '192.0.2.20' }
            $expectedReads = if ($PollOriginalIp) { 2 } else { 1 }
            Should -Invoke Invoke-RestMethod -Times $expectedReads -Exactly -ParameterFilter {
                $Method -eq 'GET' -and $Uri -eq "https://$pollAddress/api/setup"
            }
            $script:CertificateSkips.Count | Should -Be 3
            @($script:CertificateSkips | Where-Object { -not $_ }).Count | Should -Be 0
        }
    }
}
