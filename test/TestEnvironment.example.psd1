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
        Account = '' # Account name or ID (quoted); blank permits appliance auto-detection.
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
    ApiKeyTarget = @{
        Asset = ''            # Existing supporting asset name or ID (quoted).
        OrdinaryAccount = '' # Existing remote user not yet registered on the asset.
        OrdinaryDomain = ''
    }
}
