@{
    Appliance = @{
        Address = ''
        # Omitted settings use the bootstrap defaults: Admin / Admin123.
        # AdminUserName = ''
        # AdminPassword = ''
    }
    Sps = @{
        Address = ''
        # User = 'admin'
        Password = ''
        LinkedRdpPolicy = '' # ID of an enabled SPP-initiated RDP policy with credential injection on trusted SPS.
        RdpConnection = ''   # SPS connection key for a disposable RDP rule; enables the transaction validation test.
    }
    ActiveDirectory = @{
        Domain = ''
        Username = ''
        Password = ''
        Controllers = @() # Optional DNS names or IP addresses; one or two enable the explicit-controller tests.
    }
    Ldap = @{
        Address = '' # Reachable LDAPS server (port 636).
        BindDn = ''
        Password = ''
    }
    KeyDiscoveryTarget = @{
        Account = '' # Account name or ID (quoted) on a reachable authorized-key discovery target.
    }
    DirectoryGroup = @{
        Directory = '' # Existing directory identity provider name or ID (quoted).
        Group = ''     # Remote group not yet synchronized to SPP.
        Domain = ''
    }
    SessionTarget = @{
        Asset = ''    # Provisioned SSH asset name or address.
        Account = ''  # Managed login account for that asset.
        Python = 'python'
    }
    DeviceCode = @{
        Enabled = $false # Scripted approval requires a local admin with no MFA.
    }
    InteractiveConsole = @{
        Enabled = $false # Opt in only when running in a terminal that supports clearing the screen.
    }
    AuditHistory = @{
        PatchLogId = ''      # Existing patch audit record ID; the tests never patch the appliance.
        SessionRequestId = '' # Request ID for a recorded session.
        SessionId = ''        # Session ID within that request (quoted).
        DiscoveryLogId = ''   # Account discovery audit record with discovered accounts.
    }
    ApiKeyTarget = @{
        Asset = ''            # Existing supporting asset name or ID (quoted).
        OrdinaryAccount = '' # Existing remote user not yet registered on the asset.
        OrdinaryDomain = ''
    }
}
