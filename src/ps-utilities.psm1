<# Copyright (c) 2026 One Identity LLC. All rights reserved. #>
# This file contains random Powershell utilities required by some modules
# Nothing is exported from here

# Confirmation helper function
function Get-Confirmation
{
    [CmdletBinding()]
    [OutputType([bool])]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [string]$Title,
        [Parameter(Mandatory=$true,Position=1)]
        [string]$Message,
        [Parameter(Mandatory=$true,Position=2)]
        [string]$YesDescription,
        [Parameter(Mandatory=$true,Position=3)]
        [string]$NoDescription
    )

    $Yes = New-Object System.Management.Automation.Host.ChoiceDescription "&Yes", $YesDescription
    $No = New-Object System.Management.Automation.Host.ChoiceDescription "&No", $NoDescription
    $Options = [System.Management.Automation.Host.ChoiceDescription[]]($Yes, $No)
    $Result = $host.ui.PromptForChoice($Title, $Message, $Options, 0)
    switch ($result)
    {
        0 {$true}
        1 {$false}
    }
}
# Show an SSH host key acceptance prompt
function Show-SshHostKeyPrompt
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [string]$PublicKey,
        [Parameter(Mandatory=$true,Position=1)]
        [string]$Fingerprint
    )
    Write-Host "SSH Host Key:"
    Write-Host "$PublicKey"
    Write-Host "Fingerprint:"
    Write-Host "$Fingerprint"
    Get-Confirmation -Title "SSH Host Key" -Message "Would you like to accept this SSH host key?" `
        -YesDescription "Accept SSH host key and add complete operation." -NoDescription "Deny SSH host key and revert operation."
}
# Test whether a string is an IP address
function Test-IpAddress
{
    [CmdletBinding()]
    [OutputType([bool])]
    Param(
        [Parameter(Mandatory=$true)]
        [string]$IpAddress
    )

    [bool]($IpAddress -as [IPAddress])
}

# Certificate helper function
function Get-CertificateFileContents
{
    [CmdletBinding()]
    [OutputType([string])]
    Param(
        [Parameter(Mandatory=$true, Position=0)]
        [string]$CertificateFile
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    try
    {
        $local:CertificateFullPath = (Resolve-Path $CertificateFile).ToString()
        if ((Get-Item $local:CertificateFullPath).Length -gt 100kb)
        {
            throw "'$CertificateFile' appears to be too large to be a certificate"
        }
    }
    catch
    {
        throw "'$CertificateFile' does not exist"
    }
    $local:CertificateContents = [string](Get-Content $local:CertificateFullPath)
    if (-not ($CertificateContents.StartsWith("-----BEGIN CERTIFICATE-----")))
    {
        Write-Host "Converting to Base64..."
        $local:CertificateContents = [System.IO.File]::ReadAllBytes($local:CertificateFullPath)
        $local:CertificateContents = [System.Convert]::ToBase64String($local:CertificateContents)
    }

    $local:CertificateContents
}
# Load a public X.509 certificate from a PEM or DER file; no private key is required.
# The caller owns the returned certificate and should Reset() it when finished.
function Import-PublicCertificateFile
{
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [string]$CertificateFile
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    $local:ResolvedPath = $null
    try
    {
        $local:ResolvedPath = (Resolve-Path -LiteralPath $CertificateFile -ErrorAction Stop).ProviderPath
    }
    catch
    {
        throw "Certificate file '$CertificateFile' does not exist"
    }
    if (-not (Test-Path -LiteralPath $local:ResolvedPath -PathType Leaf))
    {
        throw "Certificate file '$CertificateFile' is not a file"
    }
    if ((Get-Item -LiteralPath $local:ResolvedPath).Length -gt 100kb)
    {
        throw "Certificate file '$CertificateFile' appears to be too large to be a certificate"
    }

    $local:Bytes = [System.IO.File]::ReadAllBytes($local:ResolvedPath)
    $local:Text = [System.Text.Encoding]::ASCII.GetString($local:Bytes)
    if ($local:Text.Contains("-----BEGIN "))
    {
        # Only CERTIFICATE blocks are read; any other PEM blocks (e.g. a private key) are ignored.
        $local:Blocks = [regex]::Matches($local:Text, "-----BEGIN CERTIFICATE-----([^-]*)-----END CERTIFICATE-----")
        if ($local:Blocks.Count -eq 0)
        {
            throw "Certificate file '$CertificateFile' does not contain a PEM-encoded certificate"
        }
        if ($local:Blocks.Count -gt 1)
        {
            throw "Certificate file '$CertificateFile' contains $($local:Blocks.Count) certificates; it must contain only one certificate"
        }
        try
        {
            $local:Bytes = [System.Convert]::FromBase64String(($local:Blocks[0].Groups[1].Value -replace "\s", ""))
        }
        catch
        {
            throw "Certificate file '$CertificateFile' contains an invalid PEM-encoded certificate"
        }
    }

    # Accept only a single X.509 certificate; this rejects PFX/PKCS#12, keys, and arbitrary data.
    $local:ContentType = $null
    try
    {
        $local:ContentType = [System.Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($local:Bytes)
    }
    catch
    {
        $local:ContentType = $null
    }
    if ($local:ContentType -ne [System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    {
        throw "Certificate file '$CertificateFile' is not a PEM or DER encoded X.509 certificate"
    }
    try
    {
        New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(,$local:Bytes)
    }
    catch
    {
        throw "Certificate file '$CertificateFile' is not a valid X.509 certificate: $($_.Exception.Message)"
    }
}
# Helper function for finding tools to generate certificates
function Get-Tool
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true, Position=0)]
        [string[]]$Paths,
        [Parameter(Mandatory=$true, Position=1)]
        [string]$Tool
    )

    if (-not $PSBoundParameters.ContainsKey("ErrorAction")) { $ErrorActionPreference = "Stop" }
    if (-not $PSBoundParameters.ContainsKey("Verbose")) { $VerbosePreference = $PSCmdlet.GetVariableValue("VerbosePreference") }

    foreach ($local:SearchPath in $Paths)
    {
        Write-Host "Searching $($local:SearchPath) for $Tool"
        $local:ToolPath = (Get-ChildItem -Recurse -EA SilentlyContinue $local:SearchPath | Where-Object { $_.Name -eq $Tool })
        if ($local:ToolPath.Length -gt 0)
        {
            $local:ToolPath[-1].Fullname
            return
        }
    }
    throw "Unable to find $Tool"
}
# Helper function for getting a client certificate from either the system store or from a PFX file
function Use-CertificateFile
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory=$true,Position=0)]
        [string]$CertificateFile,
        [Parameter(Mandatory=$false,Position=1)]
        [SecureString]$Password
    )

    # Resolve relative paths to full paths
    $local:ResolvedPath = (Resolve-Path $CertificateFile).Path

    if (-not $Password)
    {
        Get-PfxCertificate -FilePath $local:ResolvedPath
    }
    else
    {
        $local:X509KeyStorageFlag = 0
        New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $local:ResolvedPath, $Password, $local:X509KeyStorageFlag
    }
}
