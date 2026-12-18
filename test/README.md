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

## Running the full regression locally

Copy `test/TestEnvironment.example.psd1` to `test/TestEnvironment.psd1` and fill in
`Appliance.Address`, bootstrap credentials (if different from the defaults), and the sections
for the lab fixtures you want to exercise. Then run from the repository root:

```powershell
.\test\Invoke-SafeguardPsTests.ps1 -ListOnly
.\test\Invoke-SafeguardPsTests.ps1
```

Use `-EnvironmentFile <path>` to select a different data file. The default file is located
next to the runner, independent of the working directory. `-ListOnly` previews the current
selection, and `-ListSuites` shows the inventory; both flag suites that cannot run because
environment settings are missing. Neither connects. A missing whole-suite requirement
produces one skip in the report; mixed suites can still run their independent tests.
Settings indicate availability, not reachability or that any appliance-side fixtures exist.
To check the standalone baseline, run the default selection with `-Appliance <address>`,
bootstrap credentials, and no environment file or optional environment overrides. Missing
external capabilities should produce skips; configured but unusable fixtures fail the run.

The default run excludes optional and disruptive suites. Review them with `-ListSuites`
and explicitly select the ones you intend to run with `-Suite` on an authorized lab appliance.

Settings resolve **per field**: explicitly supplied runner parameter, nonempty environment
variable, data file value, then the built-in default (where applicable). Existing runner
parameters and `SGPS_*` overrides still work without a file:

| File section | Environment overrides |
| --- | --- |
| `Appliance` | `SGPS_APPLIANCE`, `SGPS_ADMIN_USERNAME`, `SGPS_ADMIN_PASSWORD` |
| `Sps` | `SGPS_SPS_APPLIANCE`, `SGPS_SPS_USER`, `SGPS_SPS_PASSWORD`, `SGPS_SPS_LINKED_RDP_POLICY`, `SGPS_SPS_RDP_CONNECTION` |
| `ActiveDirectory` | `SGPS_DIRECTORY_DOMAIN`, `SGPS_DIRECTORY_USERNAME`, `SGPS_DIRECTORY_PASSWORD`, `SGPS_DIRECTORY_CONTROLLERS` (comma-separated) |
| `Ldap` | `SGPS_LDAP_ADDRESS`, `SGPS_LDAP_BINDDN`, `SGPS_LDAP_PASSWORD` |
| `KeyDiscoveryTarget` | `SGPS_KEYDISCOVERY_ACCOUNT` |
| `DirectoryGroup` | `SGPS_USERGROUP_DIRECTORY`, `SGPS_USERGROUP_DIRECTORYGROUP`, `SGPS_USERGROUP_DOMAIN` |
| `SessionTarget` | `SGPS_POLICY_SESSION_TARGET`, `SGPS_POLICY_SESSION_ACCOUNT`, `SGPS_POLICY_SESSION_PYTHON` |
| `DeviceCode` | `SGPS_DEVICECODE_E2E` (set to `1` to opt in; any nonempty value enables it for compatibility) |
| `InteractiveConsole` | `SGPS_INTERACTIVE_CONSOLE` (`true` to opt in) |
| `AuditHistory` | `SGPS_AUDIT_PATCH_LOG_ID`, `SGPS_AUDIT_SESSION_REQUEST_ID`, `SGPS_AUDIT_SESSION_ID`, `SGPS_AUDIT_DISCOVERY_LOG_ID` |
| `ApiKeyTarget` | `SGPS_APIKEY_ASSET`, `SGPS_APIKEY_ORDINARY_ACCOUNT`, `SGPS_APIKEY_ORDINARY_DOMAIN` |

`test/TestEnvironment.psd1` is gitignored but stores passwords in plaintext. Restrict access
and don't commit or share it. Keep alternate credential files outside the checkout. For CI,
prefer environment variables injected from its secret store; clear manually set credentials
after use. A password manager can supply `SGPS_ADMIN_PASSWORD` to the runner process without
writing a data file. The runner does not retrieve managed secrets itself.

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
alone; selecting another module does not implicitly include it. Use only one of `-Module`, `-Path`,
or `-ChangedSince`.

Internal helpers use the same per-module layout. Test them directly when the checkout module makes
them available, or use Pester's `InModuleScope` for private functions in `safeguard-ps.psm1`.
Each module's `Resolve-*` helpers are tested in `test/Unit/<module>/resolve.Tests.ps1`. ID and name
resolvers dot-source the shared `test/Unit/ResolverContract.ps1` cases inside a `Describe -ForEach`
over resolver specs (see the key list at the top of that file). Those cases cover pass-through of
any integer ID (built-in objects use zero or negative IDs), blank input, escaped exact-name lookups
by field precedence, none-found and ambiguous errors, and the `q` retry after a rejected filter. Add
per-module cases for scoping, object results, and other behavior specific to the helper.
Use in-memory streams for SSE parsing and mock the REST boundary for request and response tests.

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
with `Service`, `Method`, `RelativeUrl`, `Parameters`, `Body`, and `JsonBody`. The mock appends it to `.Requests`
before responding or throwing for an unexpected request. A route that outputs nothing does not
match the appliance for empty collections: `Invoke-SafeguardMethod` emits an empty JSON array as
one empty-array object, so return `, @()` to model it. To fake an appliance session, pair
`Save-SgPsUnitSession` and `Restore-SgPsUnitSession` in setup and cleanup. Use `Set-SgPsUnitSession`
for synthetic defaults, or pass `-Session` with a custom hashtable or `$null`.

For table-driven request tests, dot-source `test/Unit/RequestShapeContract.ps1` in a `Describe`
with `Modules` and `Cases` data. A case names the invocation and lists its expected requests in order,
including prerequisite reads and responses. The contract checks the service, method, relative URL,
query and exact JSON shape (including raw JSON sent via `-JsonBody`). Use Swagger for the expected
request and include fields that must survive read-modify-write updates in both the read fixture and
the expected write body.

- `Service` on a request defaults to `Core`; set it for `Appliance` or `Notification` calls.
- `JsonShape` compares raw `-JsonBody` text by structure instead of exact text, for JSON built
  without `-Compress`, whose whitespace differs between PowerShell 5.1 and 7.
- A `Response` of `@()` is returned as one empty-array object, as `Invoke-SafeguardMethod` does.
- `ManifestModules` lists modules to mock that must not be imported from their `.psm1` file: the
  root `safeguard-ps` module, or `certificates`, whose standalone import leaves aliases that break
  later manifest reloads. With `Modules = @()`, only the manifest is imported.

Caller cmdlets in `a2acallers` call `Invoke-RestMethod` with a client certificate rather than
`Invoke-SafeguardMethod`, so `test/Unit/a2acallers/request-shape.Tests.ps1` mocks that boundary directly.

## Live policy and welcome wizard validation

Payload checks do not establish appliance acceptance or precedence between day arrays and backing masks.
The live `PolicyApproval` suite independently reads expiry and all seven daily schedules
after named edits, unrelated request/session/scope setters, and edits to copies.
It checks the unchanged source as well as the edited copy. Its password requests
exercise approval, all-hour allowance, empty-hour denial and expired-policy denial
using disposable assets with non-routable names, without changing appliance time.
Approve the appliance, credentials and disposable fixtures before running it:

```powershell
pwsh -NoProfile -Command "& .\test\Invoke-SafeguardPsTests.ps1 -Appliance '<approved-lab>' -Suite PolicyApproval -TestPrefix '<unique-prefix>' -ReportPath '<report-path>'"
```

Persisted session settings are not proof of visible client behavior. Actual SSH/RDP sessions require
separately approved SPS and managed target fixtures. End-to-end welcome wizard validation requires
a disposable, uninitialized SPS appliance; do not run setup against an appliance whose
configuration must be retained.

## Assigned-principal and Owner Reporting

The Entitlements, PolicyPrincipals, Assets, and AssetAccounts suites exercise the assigned
member, requester, approver, reviewer, and owner getters with disposable user/group
fixtures. They compare exact principal IDs and kinds with known assignments and
independent API reads, including field selection, empty collections, lookup/scoping
errors, persisted changes/removals, and read-only behavior. The PolicyPrincipals suite also verifies
distinct approval sets/quorums and real authorization failures for all six getters.
Entitlements creates 101 groups to exercise membership paging beyond one page.
AssetPartitions provides adjacent partition-owner and resolver coverage.

The PolicyPrincipals suite also covers `-ResolveGroups` with isolated users, overlapping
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
    -Suite Entitlements,PolicyPrincipals,Assets,AssetAccounts,AssetPartitions `
    -TestPrefix <unique-prefix> -ReportPath <report.json>
```

The bootstrap user needs permission to create the runner's disposable full-role
administrator. No device-login flow is required. The Assets DirectoryPassword scenario
uses its own Other Directory asset and account, and leaves existing directory assets untouched.

## Directory Creation Tests

The `Directories` suite creates temporary assets in its own partition and deletes
them afterward. AD tests use the `ActiveDirectory` section. `Controllers` is optional:
the DNS-discovery case needs only the service account, the single-controller case needs
one controller DNS name or IP address, and the multi-controller case needs two. The
DNS-discovery case also requires working AD DNS discovery from the appliance. The group
schema mapping round trip creates its own identity provider using the same AD settings.

The LDAP test uses the `Ldap` section for a reachable LDAPS server on port 636. It uses the LDAP
platform and disables directory certificate verification for this lab test.
Unconfigured cases are reported as skipped.

```powershell
.\test\Invoke-SafeguardPsTests.ps1 -Appliance <address> -Suite Directories
```

## Directory Structure

```
test/
├── Invoke-SafeguardPsTests.ps1       # Test runner entry point
├── SafeguardPsTestFramework.psm1     # Core framework module
├── TestEnvironment.example.psd1      # Lab settings template
├── README.md                         # This file
└── Suites/                           # Test suite files
    ├── Suite-Connect.ps1             # Connection and auth cmdlets
    ├── Suite-Users.ps1               # User management cmdlets
    ├── PolicyTestHelpers.psm1        # Fixtures shared by the access policy suites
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
| **Context** | `New-SgPsTestContext`, `Get-SgPsTestContext`, `Test-SgPsRequires` |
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
    Modules     = @("users")
    Requires    = @()
    Tags        = @()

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
- Setup failure → Execute is skipped, Cleanup still runs. The suite records one `Suite Setup`
  failure, and the report's `NotRun` column (`TotalNotRun` in the JSON summary) counts the
  `Test-SgPsAssert*` call sites in Execute that did not run; loops count once, so it is a lower bound
- Each test assertion is recorded individually (pass/fail/skip)
- Registered cleanup actions execute in LIFO order after Cleanup
- All cleanup errors are caught and logged, never propagated

## Writing a New Suite

1. Create `test/Suites/Suite-YourFeature.ps1`
2. Return a hashtable with `Name`, `Description`, `Modules`, `Requires`, `Tags`, `Setup`, `Execute`, `Cleanup`
3. Use `$Context.TestPrefix` when naming test objects (e.g., `"${prefix}_MyTestAsset"`)
4. Register cleanup actions immediately after creating objects
5. Use `Test-SgPsAssert` and friends for assertions in Execute

### Self-provisioning

A suite starts with the bootstrap login and creates its own Safeguard fixtures. Use
local users, disposable `Other` assets, and synthetic directory assets where network
connectivity is not part of the test. Generate events for audit assertions and look up
the records by the test object's ID instead of picking an arbitrary existing record.

Pre-clean exact test-owned names with `Remove-SgPsStaleTestObject` before creating
objects; register cleanup as each object is created, so the stack removes dependents
first even when setup fails. Never pre-clean an external or shared fixture. For an
external prerequisite, declare the whole-suite capability in `Requires` or gate the
affected tests with `Test-SgPsRequires -TestName`. Don't call `Test-SgPsSkip` directly,
silently return, or record a pass when a declared fixture does not work.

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

Suite definitions are the source of truth for module coverage. Generate the current
inventory, including descriptions, modules, incidental dependencies, tags, and requirements:

```powershell
pwsh -NoProfile -File .\test\Invoke-SafeguardPsTests.ps1 -ListSuites
```

### Run tests for a change

```powershell
# Before committing: find and preview tests for known modules
.\test\Invoke-SafeguardPsUnitTests.ps1 -Module policies
.\test\Invoke-SafeguardPsTests.ps1 -ListSuites -Module policies
.\test\Invoke-SafeguardPsTests.ps1 -ListOnly -Module policies

# After committing: preview integration suites and run the affected offline tests
.\test\Invoke-SafeguardPsTests.ps1 -ListOnly -ChangedSince upstream/main
.\test\Invoke-SafeguardPsUnitTests.ps1 -ChangedSince upstream/main

# To run the previewed suites, replace -ListOnly with -Appliance
.\test\Invoke-SafeguardPsTests.ps1 -ChangedSince upstream/main -Appliance <address>
```

`-ChangedSince` uses the Git merge base of the given ref and `HEAD`. It ignores uncommitted changes
and works from any directory because it uses the runner's checkout. A feature module selects suites
that declare it in `Modules` (not `SetupModules`), its unit folder if present, and `_contract`.
Changes to the root module, shared utilities, manifest, or format file select `core-smoke` plus
suites declaring the affected module, and all unit tests. Changed suite files select those suites;
a changed suite helper module in `test/Suites/` selects the suites whose files name it;
integration framework, runner, or environment changes select `core-smoke`. Environment changes
also select `_common` unit tests. Changed unit files select their
folders, while the unit runner and shared unit helpers select all unit tests. The selection helper
is shared by both runners. Docs-only changes select nothing.

Integration selectors combine by intersection: each supplied `-Suite`, `-Module`, `-Tag`, and
`-ChangedSince` filter must match. Within each list, any value can match. Only `-Suite` and
`-ExcludeSuite` accept wildcards; exclusions win. `-ListOnly` shows exactly what would run and why,
including by default. `-ListSuites` without filters shows the full inventory, including optional
suites.

### Suite Metadata

`Modules = @("users")` declares primary modules under test, using source file basenames
without `.psm1`. Declare multiple modules when a suite tests multiple feature areas.
`SetupModules = @("assets")` optionally declares incidental fixture, cleanup, connection,
and raw API dependencies, even when those calls occur inside Execute. Do not promote a
fixture dependency to a primary target merely because a suite references its cmdlets.
`Requires = @("Sps")` means all listed environment capabilities are needed for the whole
suite. No suite phases run if a requirement is missing. Leave `Requires = @()` when some
tests can still run; use `Test-SgPsRequires -Capability ActiveDirectory -Context $Context
-TestName $testNames` to check availability and record skips for only those tests. Omit
`-TestName` for a check that does not record skips, such as conditional setup. Read the
configured settings from `$Context.Environment`, not directly from process variables.

The runner and framework warn when a suite lacks `Modules`. Offline tests in
`test/Unit/_common/suite-metadata.Tests.ps1` check all suite declarations against `src/`,
reject unknown tags and environment capabilities, and check literal Safeguard command references against `Modules`
or `SetupModules`. The AST scan includes nested scriptblocks, module-qualified calls,
aliases, exact command-name strings passed to helpers, and literal references in a suite
helper module that the suite names (see below). It does not infer raw API
endpoint ownership, dynamically constructed names, or transitive calls inside other helpers.
Primary-versus-incidental classification remains an authoring responsibility.

### Shared Suite Helpers

When several suites need the same fixtures, put them in a helper module beside the suites
(for example `test/Suites/PolicyTestHelpers.psm1`) and import it by path in each phase that uses it:

```powershell
Import-Module (Join-Path (Join-Path $Context.TestRoot "Suites") "PolicyTestHelpers.psm1")
```

Helper functions use the `SgPs` noun prefix, store state in `$Context.SuiteData`, and register
cleanup for every object they create. Suites must declare the helper's Safeguard command modules in
`Modules` or `SetupModules`. The runner discovers only `Suite-*.ps1`, so helper modules never run as suites.

### Controlled Tags

Tags describe execution characteristics, not module names. Use `Tags = @()` when none apply.

| Tag | Meaning |
|-----|---------|
| `core-smoke` | Small, broad baseline for changes to shared source modules or the integration framework/runner. |
| `readonly` | Suite does not intentionally mutate appliance state; runner authentication/setup may still do so. |
| `optional` | Excluded unless explicitly selected with `-Suite`, even when a module, tag, or change matches. |
| `disruptive` | May interrupt availability or alter appliance-wide operational state. Requires `-Suite` or `-IncludeDisruptive`; the latter never opts into `optional`. |
| `signalr` | Exercises an event listener. |
| `auth` | Exercises authentication or caller credentials. |

The initial `core-smoke` subset is Connect, ApplianceStatus, DataTypes, ManagementShell,
and FrameworkSmoke. It covers authentication, basic API and helper behavior, appliance
health, and command discovery without the large CRUD suites. Default full runs retain the
same suite set; the current disruptive suites are also optional.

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
- **SPS Integration** — Uses `Sps.Address`, `Sps.User`, and `Sps.Password`. The semantic
  error test also requires `Sps.RdpConnection`, the key of a disposable test-only SPS RDP
  rule. It exercises a transaction on that rule and refuses to run if another transaction
  is open. Without the key, the rest of the SPS API suite still runs.
- **AccessRequestScoping** — The two session tests require an enabled SPP-initiated RDP
  connection policy with credential injection on a trusted SPS cluster. Set
  `Sps.LinkedRdpPolicy` to its ID from `Cluster/SessionModules/ConnectionPolicies` on SPP.
  They submit requests without launching remote sessions; the three account tests still run
  without the setting.
- **PolicyRdpApplicationHost** — Creates its own Windows and Other Directory fixtures. Three
  Active Directory tests use `ActiveDirectory` settings to create a disposable directory
  asset in a dedicated partition and reference its Safeguard service account record.
- **PolicySessionProperties** — Live RDP policy coverage uses `Sps.LinkedRdpPolicy`, as above. The remaining tests
  run without SPS credentials. Set `SessionTarget.Asset` to an authorized provisioned
  SSH target name/address and `SessionTarget.Account` to its managed login account
  to exercise a real SSH command through an enabled SPP-initiated connection with credential
  injection. This opt-in test requires Python with `paramiko`; optionally set
  `SessionTarget.Python` to an isolated environment's Python executable. The test
  creates its own policy and closes its request. Ticket-bearing connection data travels
  over stdin, not process arguments. The client authenticates the SPP ticket with SSH `none`
  authentication (offering a password makes SPS drop the session) and accepts lab host keys
  without persisting them. Do not use this test client for production connections. It
  disables password change after check-in, so it does not modify the target account or SPS
  configuration. Without these
  fixtures, session launch is a validation gap. Wallpaper coverage verifies that access
  requests carry the policy's `SessionRdpShowWallpaper` value for SPS; RDP client rendering
  is not tested.
- **AuthorizedKeyDiscovery** — Only the live discovery cases require `KeyDiscoveryTarget.Account`,
  an explicitly authorized account on a reachable asset configured for SSH key discovery.
- **Audit log drill-downs** — The suites generate local user, request, and custom platform
  script records. Set `AuditHistory.PatchLogId` for a patch record, `AuditHistory.SessionRequestId`
  and `AuditHistory.SessionId` for a recorded SPS session, or `AuditHistory.DiscoveryLogId`
  for an account discovery record with discovered accounts. The suites do not patch the
  appliance, launch external sessions, or discover remote accounts to generate these records.
- **ManagementShell** — Set `InteractiveConsole.Enabled = $true` only in an interactive
  terminal that supports clearing the screen. Only the banner test needs it.
- **PolicyApproval** — Advanced authoring coverage uses disposable identities and policies for
  independent approval sets, a two-person group-backed quorum, expiration and allowed-hour
  request behavior, invalid input rejection, and policy copy. It does not change appliance time.
- **User Groups (directory sync options)** — The directory-group tests for `-LinkDirectoryAccounts`,
  `-PrimaryAuthenticationProvider`, and `-ResetPrimaryAuthenticationProvider` need an existing directory
  identity provider and a directory group that is not already a Safeguard user group. Set
  `DirectoryGroup.Directory` (directory name or ID), `DirectoryGroup.Group` (group name), and
  optionally `DirectoryGroup.Domain`. Use a group whose members are not existing Safeguard users; users
  synchronized during the run are removed in cleanup. The suite creates and removes its own External
  Federation provider as the alternate primary provider.
- **AssetAccounts (API-key application accounts)** — Classification on a supporting platform needs an
  asset whose platform reports `PasswordFeatureProperties.SupportsApiKeyApplicationAccounts`. When no
  such platform can be created (built-in support is currently Starling Connect only), set
  `ApiKeyTarget.Asset` (asset name or ID) to an existing supporting asset. The suite creates and removes
  its own application accounts on it without changing the asset. Optionally set
  `ApiKeyTarget.OrdinaryAccount` to a remote user that is not yet an account on the asset, plus
  `ApiKeyTarget.OrdinaryDomain` if the directory requires a domain, to also verify an ordinary account.

The offline unit test `test/Unit/certificates/ssl-certificate-assignment-shape.Tests.ps1`
(`.\test\Invoke-SafeguardPsUnitTests.ps1 -Module certificates`) covers zero, singleton, and
multiple assignment collections without a network.
These checks verify JSON array bodies, preservation of existing assignment properties,
repeat assignment without duplicates, and both appliance resolution modes. They do not
prove persistence or connectivity on a live multi-node topology.

### Test Data

Test certificates are stored in `test/TestData/CERTS/`:
- `RootCA.pem/.pfx/.cer` — Self-signed root CA
- `IntermediateCA.pem/.pfx/.cer` — Intermediate CA signed by RootCA
- `UserCert.pem/.pfx/.cer/.pvk` — End-entity cert signed by IntermediateCA
- All PFX files use password: `a`
