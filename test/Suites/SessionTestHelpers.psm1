function Get-SgPsTestLinkedRdpPolicy {
    <#
    .SYNOPSIS
        Resolves the configured SPP-initiated test policy on a trusted SPS cluster.
    #>
    param([string]$PolicyId)

    $trustedIds = @(Get-SafeguardSessionCluster -Insecure | Where-Object Trusted).Id
    $policies = @(Invoke-SafeguardMethod -Insecure Core GET "Cluster/SessionModules/ConnectionPolicies" |
        Where-Object {
            $_.Id -eq $PolicyId -and $_.SessionModuleConnectionId -in $trustedIds -and
                $_.Protocol -eq "Rdp" -and -not $_.IsPolicyDisabled -and
                $_.PolicyCapabilities -contains "CredentialInjection" -and $_.PolicyCapabilities -contains "SppInitiated"
        })
    if ($policies.Count -ne 1) {
        throw "Sps.LinkedRdpPolicy must identify one enabled SPP-initiated RDP policy with credential injection on a trusted SPS cluster."
    }
    $policies[0]
}

Export-ModuleMember -Function Get-SgPsTestLinkedRdpPolicy
