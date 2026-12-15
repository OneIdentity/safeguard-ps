@{
    Name        = "SPS Integration"
    Description = "Tests Safeguard for Privileged Sessions API connectivity and operations"
    Modules     = @("sessionapi")
    Requires    = @("Sps")
    Tags        = @()

    Setup = {
        param($Context)

        $sps = $Context.Environment.Sps
        $secPassword = ConvertTo-SecureString $sps.Password -AsPlainText -Force
        Connect-SafeguardSps $sps.Address $sps.User -Password $secPassword -Insecure
    }

    Execute = {
        param($Context)

        # --- Connect-SafeguardSps ---
        Test-SgPsAssert "Connect-SafeguardSps connects to SPS" {
            # Already connected in Setup, verify session is usable
            $null -ne $SafeguardSpsSession
        }

        # --- Get-SafeguardSpsVersion ---
        Test-SgPsAssert "Get-SafeguardSpsVersion returns version" {
            $version = Get-SafeguardSpsVersion
            $null -ne $version
        }

        # --- Get-SafeguardSpsInfo ---
        Test-SgPsAssert "Get-SafeguardSpsInfo returns info" {
            $info = Get-SafeguardSpsInfo
            $null -ne $info
        }

        # --- Invoke-SafeguardSpsMethod GET firmware/slots ---
        Test-SgPsAssert "Invoke-SafeguardSpsMethod GET firmware slots" {
            $result = Invoke-SafeguardSpsMethod GET "firmware/slots"
            $null -ne $result
        }

        # --- Get-SafeguardSpsFirmwareSlot ---
        Test-SgPsAssert "Get-SafeguardSpsFirmwareSlot returns slots" {
            $slots = Get-SafeguardSpsFirmwareSlot
            $null -ne $slots
        }

        # --- Invoke-SafeguardSpsMethod GET configuration/management/email ---
        Test-SgPsAssert "Invoke-SafeguardSpsMethod GET configuration endpoint" {
            $result = Invoke-SafeguardSpsMethod GET "configuration/management/email"
            $null -ne $result
        }

        # --- Get-SafeguardSpsLoginMethod (pre-login discovery, needs explicit params) ---
        Test-SgPsAssert "Get-SafeguardSpsLoginMethod lists methods" {
            $methods = Get-SafeguardSpsLoginMethod $Context.Environment.Sps.Address -Insecure
            $null -ne $methods
        }

        $conn = (Invoke-SafeguardSpsMethod GET "configuration/rdp/connections").items | Select-Object -First 1
        if (-not $conn) {
            Test-SgPsSkip "SPS SemanticError message includes validation details" "No RDP connection configured"
        }
        elseif ((Get-SafeguardSpsTransaction).Status -ne "closed") {
            Test-SgPsSkip "SPS SemanticError message includes validation details" "An SPS transaction is already open"
        }
        else {
            Test-SgPsAssert "SPS SemanticError message includes validation details" {
                $url = "configuration/rdp/connections/$($conn.key)"
                $original = Invoke-SafeguardSpsMethod GET $url -BodyOutput
                $body = Invoke-SafeguardSpsMethod GET $url -BodyOutput
                $badId = [guid]::NewGuid().ToString()
                $body.transport_security.certificate.selection = "fix"
                $body.transport_security.certificate | Add-Member -NotePropertyName x509_identity -NotePropertyValue $badId -Force
                $message = $null
                $committed = $false

                Open-SafeguardSpsTransaction | Out-Null
                try {
                    Invoke-SafeguardSpsMethod PUT $url -Body $body | Out-Null
                    try {
                        Close-SafeguardSpsTransaction | Out-Null
                        $committed = $true
                    }
                    catch {
                        $message = $_.Exception.Message
                    }
                }
                finally {
                    if (-not $committed -and (Get-SafeguardSpsTransaction).Status -ne "closed") {
                        Clear-SafeguardSpsTransaction | Out-Null
                    }
                }

                if ($committed) {
                    Open-SafeguardSpsTransaction | Out-Null
                    try {
                        Invoke-SafeguardSpsMethod PUT $url -Body $original | Out-Null
                        Close-SafeguardSpsTransaction | Out-Null
                    }
                    finally {
                        if ((Get-SafeguardSpsTransaction).Status -ne "closed") {
                            Clear-SafeguardSpsTransaction | Out-Null
                        }
                    }
                    throw "SPS unexpectedly accepted the invalid certificate reference; the original connection was restored"
                }

                ($message -match "SemanticError") -and ($message -match [regex]::Escape($badId)) -and ($message -match "x509_identity")
            }
        }

        # --- Disconnect-SafeguardSps ---
        Test-SgPsAssert "Disconnect-SafeguardSps disconnects" {
            Disconnect-SafeguardSps
            $true
        }
    }

    Cleanup = {
        param($Context)

        try { Disconnect-SafeguardSps } catch {}
    }
}
