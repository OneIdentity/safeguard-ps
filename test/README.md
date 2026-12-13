# safeguard-ps tests

Unit tests run offline against the checkout. Integration tests exercise the exported cmdlets against a
live Safeguard appliance through a Setup → Execute → Cleanup lifecycle with structured reporting.

## Integration test prerequisites

- **PowerShell 7.x** or later
- A running **Safeguard appliance** accessible on the network
- An **admin account** with sufficient privileges (default: `Admin`)
- Resource owner password grant must be enabled on the appliance

## Integration quick start

```powershell
# Run all suites
./test/Invoke-SafeguardPsTests.ps1 -Appliance 192.168.117.15 -AdminPassword root4EDMZ

# Run specific suites
./test/Invoke-SafeguardPsTests.ps1 -Appliance 192.168.117.15 -AdminPassword root4EDMZ `
    -Suite Connect,Users

# Run with SPS appliance
./test/Invoke-SafeguardPsTests.ps1 -Appliance 192.168.117.15 -AdminPassword root4EDMZ `
    -SpsAppliance 192.168.117.16 -SpsUser admin -SpsPassword secret

# Include optional suites (e.g., BackupRestore)
./test/Invoke-SafeguardPsTests.ps1 -Appliance 192.168.117.15 -AdminPassword root4EDMZ `
    -Suite BackupRestore

# List available suites
./test/Invoke-SafeguardPsTests.ps1 -ListSuites

# Exclude specific suites
./test/Invoke-SafeguardPsTests.ps1 -Appliance 192.168.117.15 -AdminPassword root4EDMZ `
    -ExcludeSuite BackupRestore

# Export JSON report for CI
./test/Invoke-SafeguardPsTests.ps1 -Appliance 192.168.117.15 -AdminPassword root4EDMZ `
    -ReportPath results.json
```

## Unit tests

Use Windows PowerShell 5.1 or PowerShell 7 on Windows or Linux. The runner imports exactly
**Pester 5.8.0**, installing it from PSGallery for the current user if it is missing. Use a fresh
`-NoProfile` shell if another Pester version or a live Safeguard session is already loaded. The unit
tests import directly from `src/`; they do not require a Safeguard module install or an appliance.

```powershell
# Run every unit test
.\test\Invoke-SafeguardPsUnitTests.ps1

# Run just the policies folder, or select a specific file
.\test\Invoke-SafeguardPsUnitTests.ps1 -Module policies
.\test\Invoke-SafeguardPsUnitTests.ps1 -Path .\test\Unit\policies\access-policy-schedule-writes.Tests.ps1

# Fail the command on a failed run and write NUnit and JaCoCo reports
.\test\Invoke-SafeguardPsUnitTests.ps1 -CI -ResultPath testResults.xml -CodeCoverage
```

Add new `*.Tests.ps1` files under `test/Unit/<module>/`, using the corresponding `src/*.psm1` base
name. Use `_common` for genuinely cross-module tests. Specify `-Module _common` to run that folder
alone; selecting another module does not implicitly include it. Use either `-Module` or `-Path`, not both.

### Contract tests

`test/Unit/_contract/` statically checks every manifest export and `src/` file against the module
conventions in `AGENTS.md`. Run it with `-Module _contract`. The checks cover:

- manifest files, exports, aliases, duplicate definitions, and unexported `Verb-Safeguard*` functions
  (`Resolve-Safeguard*` helpers are internal by convention)
- help synopsis, description, and example
- approved verbs, the `Safeguard` noun prefix, and singular nouns
- the ErrorAction/Verbose boilerplate, in `begin{}` for pipeline functions
- `ConvertTo-Json -Depth 100`
- ASCII-only source and no PowerShell 7-only syntax

Existing exceptions live in `test/Unit/_contract/ContractAllowlist.psd1`, each with a reason. Fix new
code rather than adding entries. When you fix an allowlisted violation, remove its entry; stale
entries fail the tests.

`-ResultPath` defaults to NUnit XML. With only `-OutputFormat`, the runner writes `testResults.xml`
in that format in the current directory. `-CodeCoverage` writes `coverage.xml` in the current directory
for `src/*.psm1`; no coverage threshold is enforced.

Azure Pipelines runs the runner in a dedicated `UnitTest` stage after `Build`, with Windows
PowerShell 5.1, Windows PowerShell 7, and Linux PowerShell 7 matrix legs. Each leg publishes a
separate NUnit report even when tests fail. Windows PowerShell 7 alone publishes JaCoCo coverage;
coverage is report-only with no percentage threshold. Failed tests or missing result reports block
publication. PRs run only Build and UnitTest; the non-PR publish stages depend on successful
UnitTest and rebuild on fresh agents. See `.agents/skills/build-and-release/SKILL.md` for details.

Each test file declares the exact Pester requirement. Import `UnitTestHelpers.psm1` from the parent
directory. `Get-SgPsUnitImportPath` supplies the manifest and feature module paths; import them from
the test scope so Pester can resolve `-ModuleName`. Register the mock in that scope and supply only
the routes you expect:

```powershell
BeforeAll {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'UnitTestHelpers.psm1')
    $manifest, $policyModule = Get-SgPsUnitImportPath -Module policies
    Import-Module $manifest -Force
    Import-Module $policyModule
}

BeforeEach {
    $script:RequestMock = New-SgPsUnitRequestMock -Routes @{
        'Core GET AccessPolicies/123' = { [pscustomobject]@{ Id = 123 } }
    }
    Mock Invoke-SafeguardMethod {
        Invoke-SgPsUnitRequestMock -RequestMock $script:RequestMock -Service $Service `
            -Method $Method -RelativeUrl $RelativeUrl -Parameters $Parameters -Body $Body
    } -ModuleName policies
}
```

Routes use the key `Service Method RelativeUrl`. Each route script block receives a request object
with `Service`, `Method`, `RelativeUrl`, `Parameters`, and `Body`. The mock appends it to `.Requests`
before responding or throwing for an unexpected request. To fake an appliance session, pair
`Save-SgPsUnitSession` and `Restore-SgPsUnitSession` in setup and cleanup. Use `Set-SgPsUnitSession`
for synthetic defaults, or pass `-Session` with a custom hashtable or `$null`.

## Live policy and welcome wizard validation

Payload checks do not establish appliance acceptance or precedence between day arrays and backing masks.
The live `Policies` suite independently reads expiry and all seven daily schedules
after named edits, unrelated request/session/scope setters, and edits to copies.
It checks the unchanged source as well as the edited copy. Its password requests
exercise approval, all-hour allowance, empty-hour denial and expired-policy denial
using disposable assets with non-routable names, without changing appliance time.
Approve the appliance, credentials and disposable fixtures before running it:

```powershell
pwsh -NoProfile -Command "& .\test\Invoke-SafeguardPsTests.ps1 -Appliance '<approved-lab>' -Suite Policies -TestPrefix '<unique-prefix>' -ReportPath '<report-path>'"
```

Persisted session settings are not proof of visible client behavior. Actual SSH/RDP sessions require
separately approved SPS and managed target fixtures. End-to-end welcome wizard validation requires
a disposable, uninitialized SPS appliance; do not run setup against an appliance whose
configuration must be retained.

## Assigned-principal and Owner Reporting

The Entitlements, Policies, Assets, and AssetAccounts suites exercise the assigned
member, requester, approver, reviewer, and owner getters with disposable user/group
fixtures. They compare exact principal IDs and kinds with known assignments and
independent API reads, including field selection, empty collections, lookup/scoping
errors, persisted changes/removals, and read-only behavior. The Policies suite also verifies
distinct approval sets/quorums and real authorization failures for all six getters.
Entitlements creates 101 groups to exercise membership paging beyond one page.
AssetPartitions provides adjacent partition-owner and resolver coverage.

The Policies suite also covers `-ResolveGroups` with isolated users, overlapping
groups, an emptied group, users sharing a display name, groups reused across approval
sets, and a 101-member group for paging. Expected users and grants come from the
fixture definitions, confirmed by raw API readback, and include membership changes
between invocations, field projection, and error paths. Entitlements verifies that a
user assigned directly and through a group is reported once with both grants. When the
directory group variables below are set, UserGroups verifies that expansion of a
synchronized directory group matches its raw member readback.

Run against a disposable lab using a unique `-TestPrefix` and export a report:

```powershell
.\test\Invoke-SafeguardPsTests.ps1 -Appliance <address> `
    -Suite Entitlements,Policies,Assets,AssetAccounts,AssetPartitions `
    -TestPrefix <unique-prefix> -ReportPath <report.json>
```

The bootstrap user needs permission to create the runner's disposable full-role
administrator. No device-login flow is required. The existing Assets
DirectoryPassword regression scenario renames an existing directory temporarily;
do not run that scenario where existing business objects must remain untouched.
Missing required fixtures or skipped reporting scenarios are validation gaps.

## Directory Creation Tests

The `Directories` suite creates temporary assets in its own partition and deletes
them afterward. AD tests require `SGPS_DIRECTORY_DOMAIN`, `SGPS_DIRECTORY_USERNAME`,
`SGPS_DIRECTORY_PASSWORD`, and `SGPS_DIRECTORY_CONTROLLERS` (comma-separated DNS names
or IP addresses). Configure at least two controllers to exercise the multi-controller
case. The DNS-discovery case also requires working AD DNS discovery from the appliance.

The LDAP test requires `SGPS_LDAP_ADDRESS`, `SGPS_LDAP_BINDDN`, and
`SGPS_LDAP_PASSWORD` for a reachable LDAPS server on port 636. It uses the LDAP
platform and disables directory certificate verification for this lab test.
Unconfigured cases are reported as skipped. Supply passwords only in the test
process environment, and clear them after the run.

```powershell
.\test\Invoke-SafeguardPsTests.ps1 -Appliance <address> -Suite Directories
```

## Directory Structure

```
test/
├── Invoke-SafeguardPsTests.ps1       # Test runner entry point
├── SafeguardPsTestFramework.psm1     # Core framework module
├── README.md                         # This file
└── Suites/                           # Test suite files
    ├── Suite-Connect.ps1             # Connection and auth cmdlets
    ├── Suite-Users.ps1               # User management cmdlets
    └── ...
```

## Architecture

### Test Runner (`Invoke-SafeguardPsTests.ps1`)

The runner handles:
1. Importing the framework module and safeguard-ps from `src/`
2. Connecting to the appliance with admin credentials
3. Discovering `Suite-*.ps1` files from the `Suites/` directory
4. Filtering suites by `-Suite` / `-ExcludeSuite` parameters
5. Running global pre-cleanup to remove stale objects from previous runs
6. Executing each suite through the framework
7. Printing a formatted test report with pass/fail/skip statistics

### Framework Module (`SafeguardPsTestFramework.psm1`)

The framework provides:

| Category | Functions |
|----------|-----------|
| **Context** | `New-SgPsTestContext`, `Get-SgPsTestContext` |
| **Module** | `Import-SgPsModule` |
| **Connection** | `Connect-SgPsTestAppliance`, `Connect-SgPsTestSession`, `Connect-SgPsTestUser` |
| **API** | `Invoke-SgPsApi` |
| **Cleanup** | `Register-SgPsTestCleanup`, `Invoke-SgPsTestCleanup` |
| **Assertions** | `Test-SgPsAssert`, `Test-SgPsAssertEqual`, `Test-SgPsAssertNotNull`, `Test-SgPsAssertContains`, `Test-SgPsAssertThrows`, `Test-SgPsSkip` |
| **Paging** | `Test-SgPsDefaultListMatchesApi`, `Test-SgPsPagedListComplete` |
| **Suite** | `Invoke-SgPsTestSuite` |
| **Reporting** | `Write-SgPsTestReport`, `Export-SgPsTestReport` |
| **Helpers** | `Remove-SgPsTestObject`, `Remove-SgPsStaleTestObject`, `Clear-SgPsStaleTestEnvironment` |

### Suite Lifecycle

Each suite file returns a hashtable with `Setup`, `Execute`, and `Cleanup` scriptblocks:

```powershell
@{
    Name        = "User Management"
    Description = "Tests user CRUD operations"
    Tags        = @("users", "core")

    Setup = {
        param($Context)
        # Create test objects, register cleanup actions
    }

    Execute = {
        param($Context)
        # Run test assertions
        Test-SgPsAssert "Can get users" {
            $users = Get-SafeguardUser
            $null -ne $users
        }
    }

    Cleanup = {
        param($Context)
        # Additional cleanup (registered cleanups run automatically)
    }
}
```

**Lifecycle rules:**
- Setup failure → Execute is skipped, Cleanup still runs
- Each test assertion is recorded individually (pass/fail/skip)
- Registered cleanup actions execute in LIFO order after Cleanup
- All cleanup errors are caught and logged, never propagated

## Writing a New Suite

1. Create `test/Suites/Suite-YourFeature.ps1`
2. Return a hashtable with `Name`, `Description`, `Tags`, `Setup`, `Execute`, `Cleanup`
3. Use `$Context.TestPrefix` when naming test objects (e.g., `"${prefix}_MyTestAsset"`)
4. Register cleanup actions immediately after creating objects
5. Use `Test-SgPsAssert` and friends for assertions in Execute

### Naming Convention

All test objects should use the `$Context.TestPrefix` (default: `SgPsTest`) so the
pre-cleanup can find and remove stale objects from failed runs:

```powershell
$prefix = $Context.TestPrefix
$testUser = "${prefix}_MyUser"
```

### Cleanup Registration

Register cleanup immediately after creating each object:

```powershell
$user = New-SafeguardUser -NewUserName $testUser ...
$Context.SuiteData["UserId"] = $user.Id

Register-SgPsTestCleanup -Description "Delete test user" -Action {
    param($Ctx)
    try { Remove-SafeguardUser $Ctx.SuiteData['UserId'] } catch {}
}
```

## Differences from SafeguardDotNet Framework

| Aspect | SafeguardDotNet | safeguard-ps |
|--------|----------------|--------------|
| API calls | Via dotnet tool processes | Via safeguard-ps cmdlets (in-process) |
| Build step | `dotnet build` required | None — module imported directly |
| Auth | Process args + stdin | `Connect-Safeguard` + `$SafeguardSession` |
| Function prefix | `SgDn` | `SgPs` |
| Object prefix | `SgDnTest` | `SgPsTest` |
| PKCE preflight | Yes (resource owner grant check) | No |

## Test Suite Inventory

29 suites, 306 tests (298 default + 8 SPS-conditional), plus 6 optional (BackupRestore).

| Suite | Tests | Module | Description |
|-------|-------|--------|-------------|
| **Framework Smoke Test** | 4 | — | Verifies test framework itself works |
| **Connect & Core** | 14 | safeguard-ps.psm1 | Connect/Disconnect, tokens, Invoke-SafeguardMethod |
| **User Management** | 23 | users.psm1 | User CRUD, password, search, qualified names and login/display-name precedence |
| **External Federation** | 11 | federation.psm1, users.psm1 | SAML provider lifecycle, field projections, federated users |
| **Data Types** | 8 | safeguard-ps.psm1 | Platforms, timezones, transfer protocols, providers |
| **Management Shell** | 4 | safeguard-ps.psm1 | Get-SafeguardCommand, Get-SafeguardBanner |
| **Asset Management** | 11 | assets.psm1 | Asset CRUD, search, edit |
| **Asset Accounts** | 57 | assets.psm1 | Account CRUD, password, enable/disable, search; partition-scoped account resolution; elevation-group string output, selectors, replacement, clearing, failures, and unrelated-property preservation |
| **Asset Partitions** | 13 | assetpartitions.psm1 | Partition CRUD, owners, enter/exit context |
| **Tags** | 14 | tags.psm1 | Tag CRUD, asset/account tagging |
| **User Groups** | 38 | groups.psm1 | Group CRUD, membership, directory sync options (16 directory-conditional) |
| **Asset Groups** | 10 | assetgroups.psm1 | Group CRUD, membership |
| **Account Groups** | 18 | groups.psm1 | Group CRUD, membership, qualified-name validation |
| **Entitlements** | 17 | entitlements.psm1 | Entitlement CRUD, user/group membership |
| **Access Policies** | 91 | policies.psm1, entitlements.psm1 | Policy CRUD, scope, request property replacement and PolicyAdmin-only session account resolution, policy copy |
| **Access Policy RDP Application Host** | 40 | policies.psm1 | Add/Edit RDP application host asset and login account conveniences with local, directory, and Active Directory login accounts, rejection cases, and unrelated-policy preservation (`-Suite PolicyRdpApplicationHost`) |
| **Access Policy Session Properties** | 64 | policies.psm1 | Complete session and RDP application replacement, convenience precedence, local and directory reference resolution, unrelated-policy preservation, and API validation (`-Suite PolicySessionProperties`) |
| **Access Requests** | 11 | accessrequests.psm1 | Request lifecycle: create, approve, checkout, close, deny |
| **Access Request Scoping** | 5 | policies.psm1, requests.psm1 | Requester access for account-scoped password, SSH key, and file requests and asset-scoped linked and policy-specific directory sessions |
| **Certificates** | 14 | certificates.psm1 | Trusted/SSL certs, CSR lifecycle, audit log signing |
| **A2A Registrations** | 15 | a2a.psm1 | A2A CRUD, credential retrieval config, API keys |
| **A2A Credentials** | 5 | a2a.psm1 | PFX cert auth, password retrieval/set, API key secrets |
| **Settings** | 7 | settings.psm1 | Appliance/core settings read/write/restore |
| **Events** | 12 | events.psm1 | Event names/categories/properties, subscriptions |
| **Appliance Status** | 13 | safeguard-ps.psm1 | Status, version, health, time, state, TLS |
| **Password Profiles** | 22 | assetpartitions.psm1 | Profiles, rules, check/change schedules |
| **Diagnostics** | 10 | diagnostics.psm1 | Ping, nslookup, traceroute, netstat, ARP, telnet |
| **Deleted Objects** | 13 | deleted.psm1 | Delete/restore/purge assets, accounts, users; purge settings |
| **Reports** | 13 | reports.psm1 | All report cmdlets (daily, membership, entitlement, A2A) |
| **Networking** | 5 | networking.psm1 | Network interfaces, DNS suffix (read-only) |
| **Licensing** | 3 | licensing.psm1 | License listing (read-only) |
| **SPS Integration** | 8 | sessionapi.psm1 | SPS connect/disconnect, version, info, firmware (conditional) |
| **Backup & Restore** | 6 | maintenance.psm1 | Backup CRUD, export/import (optional, tagged) |

### Optional / Conditional Suites

- **BackupRestore** — Tagged `optional`, auto-skipped unless explicitly requested via `-Suite BackupRestore`. Puts appliance in maintenance mode.
- **SslCertificateAssignments** — Tagged `optional` and `disruptive`. Select explicitly with
  `-Suite Certificates,SslCertificateAssignments` on an authorized lab appliance. Requires
  an interactive `ROTATE <appliance-id>` confirmation after displaying the rollback certificate.
  Requires separate `TRUST <appliance-id>` confirmation for temporary certificate trust,
  which may replicate within the cluster. Records the trusted list and verifies its exact
  restoration after removing only the generated trust entry.
  Generates a short-lived test server certificate, uploads it through
  `Install-SafeguardSslCertificate` using an encrypted temporary PFX with a random
  in-memory password, and immediately removes that file. Changes only the connected
  node, exercises explicit and default appliance resolution, and independently reads back
  assignment state. Cleanup restores and verifies the original certificate and assignment
  IDs before deleting the test certificate. Retain console access in case HTTPS becomes
  unavailable. Do not run concurrently with other certificate changes. Multi-node behavior
  is not proven by this single-node suite.
- **SPS Integration** — Requires `-SpsAppliance`, `-SpsUser`, `-SpsPassword` parameters. Gracefully skips all tests when SPS is not configured.
- **AccessRequestScoping** — The two session tests require an enabled SPP-initiated RDP
  connection policy with credential injection on a trusted SPS cluster. They submit requests
  without launching remote sessions and skip if no suitable policy exists; the three account
  tests still run.
- **PolicyRdpApplicationHost** — Creates its own Windows and Other Directory fixtures. Three
  Active Directory tests reference, without modifying, the first enabled account of an existing
  enabled Active Directory directory asset and skip if none exists.
- **PolicySessionProperties** — Connection-field persistence coverage uses an existing,
  enabled SPP-initiated RDP connection policy and skips if none exists. The remaining tests
  run without SPS credentials. Set `SGPS_POLICY_SESSION_TARGET` to an authorized provisioned
  SSH target name/address and `SGPS_POLICY_SESSION_ACCOUNT` to its managed login account
  to exercise a real SSH command through an enabled SPP-initiated connection with credential
  injection. This opt-in test requires Python with `paramiko`; optionally set
  `SGPS_POLICY_SESSION_PYTHON` to an isolated environment's Python executable. The test
  creates its own policy and closes its request. Ticket-bearing connection data travels
  over stdin, not process arguments. The client authenticates the SPP ticket with SSH `none`
  authentication (offering a password makes SPS drop the session) and accepts lab host keys
  without persisting them. Do not use this test client for production connections. It
  disables password change after check-in, so it does not modify the target account or SPS
  configuration. Without these
  fixtures, session launch is a validation gap. Wallpaper coverage verifies that access
  requests carry the policy's `SessionRdpShowWallpaper` value for SPS; RDP client rendering
  is not tested.
- **Policies** — Advanced authoring coverage uses disposable identities and policies for
  independent approval sets, a two-person group-backed quorum, expiration and allowed-hour
  request behavior, invalid input rejection, and policy copy. It does not change appliance time.
- **User Groups (directory sync options)** — The directory-group tests for `-LinkDirectoryAccounts`,
  `-PrimaryAuthenticationProvider`, and `-ResetPrimaryAuthenticationProvider` need an existing directory
  identity provider and a directory group that is not already a Safeguard user group. Set
  `SGPS_USERGROUP_DIRECTORY` (directory name or ID), `SGPS_USERGROUP_DIRECTORYGROUP` (group name), and
  optionally `SGPS_USERGROUP_DOMAIN`. Use a group whose members are not existing Safeguard users; users
  synchronized during the run are removed in cleanup. The suite creates and removes its own External
  Federation provider as the alternate primary provider. These tests skip when the variables are unset.

Run `pwsh -NoProfile -File .\test\Test-SslCertificateAssignmentShape.ps1` for local,
non-network regression checks of zero, singleton, and multiple assignment collections.
These checks verify JSON array bodies, preservation of existing assignment properties,
repeat assignment without duplicates, and both appliance resolution modes. They do not
prove persistence or connectivity on a live multi-node topology.

### Test Data

Test certificates are stored in `test/TestData/CERTS/`:
- `RootCA.pem/.pfx/.cer` — Self-signed root CA
- `IntermediateCA.pem/.pfx/.cer` — Intermediate CA signed by RootCA
- `UserCert.pem/.pfx/.cer/.pvk` — End-entity cert signed by IntermediateCA
- All PFX files use password: `a`
