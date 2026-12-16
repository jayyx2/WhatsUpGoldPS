# Discovery Vault & Scheduled Task Setup Guide

Complete step-by-step instructions for every discovery provider — vault setup, test run, and scheduling.

---

## Prerequisites

1. **Run all commands from an elevated (Administrator) PowerShell prompt.**  
   The LocalMachine DPAPI vault requires admin rights. Scheduled tasks running as SYSTEM require admin rights to register.

2. **Navigate to the discovery folder first:**
   ```powershell
   cd "T:\OneDrive\GitHub\WhatsUpGoldPS\helpers\discovery"
   ```

3. **One-time setup wizard (optional, covers everything interactively):**
   ```powershell
   .\Start-WUGDiscoverySetup.ps1
   ```
   This wizard guides you through all providers, saves credentials to the vault, and schedules tasks.

---

## How It Works

```
┌─────────────────────────────────────────────────┐
│  Step 1: Initialize-WUGDiscoveryVault.ps1        │
│  → Asks for credentials once                     │
│  → Saves encrypted to LocalMachine DPAPI vault   │
│  → Any admin / SYSTEM process can decrypt later  │
└───────────────────┬─────────────────────────────┘
                    │
┌───────────────────▼─────────────────────────────┐
│  Step 2: Register-DiscoveryScheduledTask.ps1     │
│  → Registers task running as SYSTEM              │
│  → Task reads vault credentials automatically    │
│  → -RunNow tests it immediately                  │
└───────────────────┬─────────────────────────────┘
                    │
┌───────────────────▼─────────────────────────────┐
│  Result: Dashboard HTML in                       │
│  C:\ProgramData\WhatsUpGoldPS\Output\            │
│  Updated every time the task fires (daily 2 AM)  │
└─────────────────────────────────────────────────┘
```

The vault stores credentials in `C:\ProgramData\WhatsUpGoldPS\Vault\` encrypted with the Windows machine key. SYSTEM and any administrator on the same machine can decrypt them — no passwords stored in plain text, no credentials in task definitions.

### UniFi scheduled discovery

UniFi Protect is opt-in. Pass `-IncludeProtect` to include it and
`-UseSeparateProtectKey` if its key is stored separately in the vault. A
scheduled UniFi push also requires `-AllowApiKeyInMonitorLibrary`: this
explicitly acknowledges that the API key is stored in WUG monitor headers.
The switch does not place the key itself in the task definition.
Per-device monitor planning defaults to 100 devices per site. A push is
refused before WUG changes if any site exceeds the limit; increase
`-UniFiMaxDevicesPerSite` on Provider or Runner schedules (or
`-MaxDevicesPerSite` on the setup helper) to cover the full site.

```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider UniFi -Target '<console>' -Action Dashboard -IncludeProtect
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider UniFi -Target '<console>' -Action PushToWUG -IncludeProtect -UseSeparateProtectKey -AllowApiKeyInMonitorLibrary
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders UniFi -UniFiTarget '<console>' -PushToWUG -AllowApiKeyInMonitorLibrary -UniFiMaxDevicesPerSite 250
```

Provider schedules accept `-ApiPort` for providers with configurable API
ports. Azure Provider schedules use `-Target` for the tenant ID and optional
`-AzureSubscriptionFilter` for the subscription. `-RunNow` uses the same
vault scope as the registered task and restores the caller's scope afterward.
Scheduled provider pushes use strict completeness checks where supported;
some providers intentionally reject a strict push until their safety gaps are
resolved. Dashboard and export schedules remain available.
Provider schedules default to Dashboard; select a push action explicitly. Runner
schedules can select AWS regions with `-AWSRegion` instead of scanning all regions.
The wizard collects Cisco WLC and CUCM SNMP credentials even when testing is
skipped. A saved credential with a different SNMP version is not removed or
replaced; choose a different vault entry instead.

### Wizard provider options

All 26 setup providers are available in `Start-WUGDiscoverySetup.ps1`. The
wizard collects the following options and uses the same prepared arguments for
direct and UAC-elevated task registration:

* **Azure:** an explicit subscription GUID, existing WUG OAuth2 credential ID,
  and confirmation of complete service-principal visibility for push schedules.
* **Proxmox:** optional pinned reporting, and a required SHA-256 certificate pin,
  Token authentication, one target, and existing WUG REST credential ID for pushes.
* **GCP:** project IDs and one existing WUG OAuth2 credential ID for pushes.
* **LoadMaster:** one saved credential per appliance and one corresponding WUG
  REST credential ID per target for pushes. Password authentication is required;
  API-key reporting uses the appliance's existing `.ApiKey` vault entry.
* **UniFi:** Protect discovery, separate Protect vault keys, and the per-site
  device limit. Push schedules require explicit acknowledgement of API-key
  storage in the WUG monitor library.
* **ConfigDrift:** vendor profile, collection commands, policy packs, and baseline
  store path, SSH vault entry, connection settings, ignore regexes, and optional
  golden-baseline mode. Golden mode creates and approves a missing golden
  baseline on first use; review this before enabling it. Enter commands and
  regexes individually; quotes and separators are preserved.
  Enter `@wug:group name` to resolve targets from a WUG group, or use
  `-ConfigDriftFromWUGGroup` with the scheduler or runner instead of targets.
  One-time tasks can explicitly update or approve baselines after confirmation;
  recurring tasks and `-RunNow` reject these changes. A manually restarted
  one-time task can apply the change again.
  Linux and generic profiles require a command. Do not put credentials in commands,
  which are stored in task arguments.
* **Fortinet:** required VPN tunnels, HA members, and license statuses.
* **Certificates:** explicit hosts or `@wug` for WUG device addresses, custom
  ports, connection timeout, and expiry thresholds. Provider and Runner
  schedules accept `-CertificatesUseWUGDevices`, `-CertificatesPorts`,
  `-CertificatesConnectTimeoutMs`, `-CertificatesWarningDays`,
  `-CertificatesCriticalDays`, and `-CertificatesAlertDays`.
* **Network Neighbors:** protocol selection, SNMP port, and optional SSH vault
  credentials. **Redfish:** shallow discovery and the deep-walk resource limit.
  Their corresponding Provider and Runner schedule options use the
  `NetworkNeighbors` and `Redfish` prefixes.
* **Linux:** choose an SSH vault entry, SSH port, timeout, disk and patch
  thresholds, and allowed listening ports. Runner and scheduler parameters use
  the `Linux` prefix (for example, `-LinuxSshPort` and `-LinuxAllowedPort`).
* **AWS and Azure:** opt into cost reporting and select a report path. Azure
  also supports quota locations, metric timespan, and a per-device performance
  monitor cap (`0` means unlimited). Use the `AWS` or `Azure` prefix for runner
  and scheduler options. Azure cost reporting with a WUG push requires a
  dashboard action.
  Optional unit prices (`DiskGBMonth`, `PublicIPMonth`, `LoadBalancerMonth`)
  can be entered in the wizard or supplied as a hashtable using
  `-AWSUnitPrice` or `-AzureUnitPrice`. Zero is a valid rate; estimates use only
  the rates supplied.
* **Windows:** cluster counter classes and limits, SQL filters and counters,
  inventory attribute selection, and disk type, counters and instance filters
  are available in the wizard and as provider-prefixed runner and scheduler
  options. Disk schedules require `Logical` or `Physical`, not `All`.
* **OCI:** region selection and PowerShell 7 for both discovery tests and tasks.
  If a shared push action is selected, the wizard asks for an OCI reporting action
  or skips OCI explicitly; it does not enable the unsupported push path.

Discovery tests remain dashboard-only and do not push to WUG. They receive the
selected provider options, including Proxmox pins and UniFi/ConfigDrift settings.
Scheduling defaults to dashboards only; a push must be selected explicitly.
JSON and CSV exports are also available as scheduled actions.
The provider-specific action menu offers Azure metrics dashboards and explicitly
approved temporary credential tests, explicitly approved Cisco WLC exports,
Linux/NVIDIA validation, and LoadMaster planning, matching, or explicitly
approved health reconciliation.
Elevated registration with a CurrentUser vault must use the same Windows account;
otherwise rerun the wizard as the intended account or use a LocalMachine vault.
Failed tests prevent push task preparation. Missing prerequisites or declined
confirmations leave that provider unscheduled and report why; existing WUG
credentials are neither created nor rotated by this configuration step.
Advanced setup, runner, and scheduler parameter names still differ where their
roles differ; the wizard maps them rather than requiring identical parameter sets.

### Shared SNMP profiles

Cisco WLC, CUCM and Network Neighbors can use the same named vault entry for
SNMPv1, v2c or v3. Select the same profile in the wizard or pass
`-SnmpProfile` to each setup, the runner, or the scheduler. Names contain
letters, digits, underscores, hyphens or periods. Create a profile interactively
once, then reuse it:

```powershell
.\Setup-CiscoWLC-Discovery.ps1 -SnmpProfile 'SNMP.shared' -SnmpVersion 3 -Community '' -Action None -CollectCredentialsOnly
.\Setup-CUCM-Discovery.ps1 -Target '<cucm>' -SnmpProfile 'SNMP.shared' -Action Dashboard -NonInteractive
.\Setup-NetworkNeighbors-Discovery.ps1 -Target '<switch>' -SnmpProfile 'SNMP.shared' -Action Dashboard -NonInteractive
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider NetworkNeighbors -Target '<switch>' -SnmpProfile 'SNMP.shared' -AuthMethod SnmpV3 -Action Dashboard
```

Different profile names allow different credentials. Existing defaults
(`CiscoWLC.Snmp`, `CUCM.Snmp`, and `Cisco.Snmp`) and compatible legacy entries
remain available; they are not automatically migrated or deleted. Scheduled
tasks running as SYSTEM need the profile in the LocalMachine vault, which is
separate from the current-user vault.

Network Neighbors discovery supports SNMPv3 authentication, privacy, context
and custom SNMP ports. Its WUG push can create v3 credentials only for
MD5/SHA authentication with DES/AES128 privacy; unsupported combinations
fail rather than being downgraded. The standalone protocol inventory scripts
under `helpers\bgp`, `helpers\eigrp`, `helpers\cdp` and `helpers\lldp`
remain limited to v1/v2c. SNMPv3 discovery has offline test coverage but has
not been validated against a live device or WUG server.

Runner schedules accept `-DockerApiPort`, `-F5ApiPort`, `-FortinetApiPort`,
`-LoadMasterApiPort`, `-NutanixApiPort`, `-ProxmoxApiPort`, `-RedfishApiPort`,
`-UniFiApiPort`, and `-VMwareApiPort`. The same options work when invoking the
runner directly. Emitted discovery errors fail scheduled runs and `-RunNow`.
Provider exceptions also fail runner discovery; direct `Invoke-Discovery` calls
continue after warnings by default and can request terminating errors with
`-ErrorAction Stop`. Scheduled provider runs also fail on provider exceptions;
existing encoded-command tasks must be re-registered to use this behavior.
Non-interactive Network Neighbors runs also fail if any requested target or
protocol walk fails; a successful walk returning no neighbors is not a failure.
The signed wrapper, legacy encoded command and `-RunNow` share a JSON-based
argument payload and decoder. Legacy argument strings remain readable.
Catalog providers without named runner parameters can use `-Providers` in the
runner or `-RunnerProviders` in the scheduler, with `-ProviderTargets` and
catalog-declared `-ProviderOptions` hashtables. Provider-mode schedules use
`-Provider`, `-Target`, and the same `-ProviderOptions` structure. New
providers default to reporting only; a provider can opt into strict pushes
only after implementing the `-RequireCompletePush` contract and declaring
`SupportsStrictPush` in its catalog entry. Existing providers retain their
named parameters and safety checks. `-RunNow` still executes in the registering
user's context, not as the scheduled account; test the registered task
separately to verify its permissions and vault access. Current-user
registration tries S4U first and falls back to Interactive if necessary; an
Interactive task runs only while that user is logged on.

On Windows PowerShell 5.1, WUG connections that ignore TLS errors use a
process-wide callback limited to the configured WUG host until
`Disconnect-WUGServer` runs. Redfish and UniFi certificate bypasses are also
process-wide, but are restored after each request. Use trusted certificates
where possible.

### Multi-provider runner

The runner is reporting-only by default. Azure, Certificates, CiscoWLC, ConfigDrift,
CUCM, Docker, F5, Fortinet, GCP, Linux, MSCluster, MSSQL, NetworkNeighbors, NvidiaSmi, OCI, Redfish and UniFi
use their setup scripts and need explicit provider-specific targets. Each
contributes its native monitor plan to the combined master plan as well as
writing provider-specific output in a separate per-run directory. Omitted
targets and empty plans are reported as skipped. CiscoWLC and UniFi controllers,
F5 and Fortinet targets, and Redfish BMCs are scanned separately, using their
own vault credentials.
Reporting-only runner executions do not copy dashboards or web configuration
into a local WUG installation. Standalone setup scripts retain their existing
deployment behavior; use `-SkipDashboardDeployment` to suppress it where supported.
Runner master plans and test reports use a timestamp and unique run ID, so
separate executions sharing an output directory do not overwrite each other.
Scheduled task logs also use unique names for same-second runs.
UniFi monitor headers are redacted from runner plans.
ConfigDrift schedules and runner calls accept `-ConfigDriftProfile`,
`-ConfigDriftCommand`, `-ConfigDriftPolicyPack`, and `-ConfigDriftStorePath`.
The linux and generic profiles require collection commands. Use a persistent
baseline store accessible to the scheduled account; the first successful
audit seeds a missing baseline. Commands are stored in the task configuration
(encoding is not encryption), so do not include credentials in them.

```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders ConfigDrift -ConfigDriftTarget 'linux-host' -ConfigDriftProfile linux -ConfigDriftCommand 'cat /etc/ssh/sshd_config' -ConfigDriftPolicyPack linux-ssh -ConfigDriftStorePath 'C:\ProgramData\WhatsUpGoldPS\ConfigBaselines'
```

After writing its reports, the runner raises an error if any checks failed;
scheduled runs then exit nonzero. Skipped checks alone do not fail a run.
Linux runner discovery fails if SSH collection fails for any requested host;
standalone reports can still show partial inventory.
If every selected provider is skipped, or none is selected, the runner warns
that discovery did not complete. An unavailable HTML runner report also warns
without changing the result of otherwise successful discovery. The scheduler's
`-Show` output includes the last task result as a hexadecimal Windows result
code; `(not run)` indicates the task has never run.

AWS and Bigleaf reporting also use their setup scripts and native dashboards.
AWS defaults to REST collection across enabled regions; AWS.Tools modules are
not required for this runner path. Bigleaf uses its account-wide API and vault
credential. Both retain their opt-in strict push paths.

For reporting, HyperV, Nutanix, Proxmox and VMware each require one explicit
host via their corresponding target option. LoadMaster reporting accepts
multiple hosts via `-LoadMasterTarget`, and resolves each host's own vault
entry. Its setup script creates a separate, stably named dashboard per host;
the runner does not deploy reporting dashboards to a local WUG installation.
LoadMaster runner pushes remain limited to one host and one WUG credential ID.
HyperV, LoadMaster, Nutanix, VMware and Proxmox reporting use their setup scripts and native dashboards;
VMware uses REST by default and does not require PowerCLI. HyperV dashboards
may reconnect to hosts for detailed VM metrics. Proxmox runner reporting uses
the target's vaulted API token, fetches live dashboard metrics, redacts monitor
headers in exported plans, and restores process-wide TLS settings afterwards.
The runner does not deploy the Proxmox dashboard to a local WUG installation.
Proxmox supports opt-in strict runner push with a pinned API endpoint and an
existing WUG REST credential; see the Proxmox section below.

Windows attribute and disk reporting use the native setup scripts and require
explicit `-WindowsAttributesTarget` and `-WindowsDiskIOTarget` host lists.
They use the shared Windows WMI vault credentials. Opt-in runner pushes require
each target to match exactly one existing WUG device by network address and
require every target scan to complete before writes. Attribute entries in the
master plan identify collected attributes; they are not monitor definitions
and do not contain the collected values. Disk monitor creation is library-first,
checks existing definition property bags, and verifies assignments after sync.

```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders HyperV,Proxmox -HyperVTarget '<hyperv>' -ProxmoxTarget '<proxmox>'
```

Opt-in `-PushToWUG` currently supports only explicitly selected AWS, Azure, Bigleaf, Certificates,
CiscoWLC, ConfigDrift, CUCM, Docker, F5, Fortinet, GCP, HyperV, Linux, LoadMaster, MSCluster, MSSQL,
NetworkNeighbors, NvidiaSmi, Nutanix, Proxmox, Redfish, UniFi, VMware, WindowsAttributes and WindowsDiskIO; other providers are rejected, not
silently skipped. UniFi requires
`-AllowApiKeyInMonitorLibrary` because its WUG REST monitor templates store
the API key in their custom headers. Existing runner schedules do not push.
F5 and Fortinet pushes first search all device-result pages and reject failed,
incomplete, or ambiguous matches before creating WUG credentials or monitors.
They recheck new-device identities immediately before creation. Their strict
monitor-library checks reject incomplete pages and invalid or duplicate entries.
Existing REST definitions must match their monitor class and all expected
property bags, including default settings, before any WUG writes. The workflow
revalidates them after creation and re-reads monitor
assignments. Mismatched definitions stop the push; update or remove obsolete
library monitors manually. F5, Fortinet, and Redfish use the saved WUG
connection by default. If a non-interactive push specifies `-WUGServer` without
`-WUGCredential`, it must match the host in that saved connection.
LoadMaster runner push uses the explicit password-based provisioning path.
Specify one target, `-LoadMasterAuthMethod Password`, and the corresponding
existing `-LoadMasterWUGRestCredentialId`; the selected vault must contain
the LoadMaster password and `WUG.Server`. The operator must verify that the
WUG credential matches the appliance. Provisioning can leave partial
resources on failure and health reconciliation can lag or fail.

```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders LoadMaster -LoadMasterTarget '<loadmaster>' -LoadMasterAuthMethod Password -LoadMasterWUGRestCredentialId 101 -PushToWUG
```

For SYSTEM tasks, populate the LocalMachine vault separately and specify
`-UseSystemVault -SkipVaultPopulate`.
Linux runner pushes require every target and monitor command to validate before
provisioning. A monitor reporting an unhealthy `Down` state is still valid.
NetworkNeighbors runner pushes require successful SNMP walks for all requested
protocols, even when a walk returns an empty table.
Redfish runner pushes reject inventories truncated by the configured deep-walk
resource limit; certificate-validation bypass is scoped to individual BMC
requests and restored before later WUG API calls. Custom BMC API ports are
included in monitor URLs and monitor names to avoid library collisions.
CUCM pushes require phone inventory for every target; hostname targets must
already exist in WUG. New IPv4 devices are created from a monitor template.
MSSQL target pushes require successful remote WMI discovery and values for all
selected counters on every target. Hostname targets must already exist in WUG;
missing IPv4 targets are created. Existing WUG credentials are reused, not rotated.
NvidiaSmi runner pushes require password-based SSH validation for every target.
GPU metrics reported as unavailable are omitted; a valid down health result is
still monitored. Existing library commands must match the validated commands.
The standalone MSCluster helper uses the WMI username for newly created WUG
Windows credentials unless `-WUGWindowsUser` is supplied; it does not change
existing credentials. Before a push it requires every requested seed to be
covered by a successful cluster discovery and rejects incomplete resource or
resource-group inventory. It reconciles the monitor library before changing
devices, checks failover interfaces and waits for its own rescans before
renaming devices. Cluster monitors are assigned after the rescan to prevent
the scan from disturbing them. Errors stop the push, but changes already made
are not rolled back. MSCluster runner push uses the same checks and remains
explicitly opt-in.

CiscoWLC plan rows retain `AssignmentArgument` (the AP SNMP instance),
`AssignmentComment` (the AP MAC), and `InterfaceAddress` (the controller
interface needed when the device address is the AP). These fields are present
in JSON and CSV when applicable. They are blueprint information; the generic
discovery sync does not apply them automatically. NVIDIA runs
the same SSH command validation used by its push workflow and includes only
monitors validated for each host; this adds SSH queries even when dashboards
are skipped.

```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders CUCM,NvidiaSmi -CUCMTarget '<cucm>' -NvidiaSmiTarget '<gpu-host>'
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders Redfish -RedfishTarget '<bmc>' -PushToWUG
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders UniFi -UniFiTarget '<console>' -PushToWUG -AllowApiKeyInMonitorLibrary
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders F5,Fortinet -F5Target '<load-balancer>' -FortinetTarget '<firewall>' -RequiredVpnTunnels 'branch-vpn' -PushToWUG
```

---

## Provider Reference

Jump to any provider:
- [Azure](#azure)
- [AWS](#aws)
- [Proxmox](#proxmox)
- [LoadMaster](#loadmaster)
- [Windows Attributes](#windows-attributes)
- [Windows Disk IO](#windows-disk-io)
- [Cisco WLC](#cisco-wlc)
- [Cisco CUCM](#cisco-cucm)
- [Hyper-V](#hyper-v)
- [VMware](#vmware)
- [Nutanix](#nutanix)
- [F5 BIG-IP](#f5-big-ip)
- [Fortinet FortiGate](#fortinet-fortigate)
- [Docker](#docker)
- [Bigleaf](#bigleaf)
- [GCP](#gcp)
- [OCI](#oci)
- [NVIDIA GPU](#nvidia-gpu)
- [Linux](#linux)

---

## Azure

**What you need:** An App Registration (Service Principal) with Reader role on the subscription(s).

**Find credentials:** Azure Portal → App Registrations → your app → Certificates & Secrets

### Step 1 — Save credentials to vault
```powershell
.\Initialize-WUGDiscoveryVault.ps1 -Providers Azure
# Prompts:
#   Tenant ID      : f7b2ef38-1a73-44e0-9b44-ae4d09864721
#   Client ID      : c437ba98-8d2d-4f41-89a5-d4d4ebe7141c
#   Client Secret  : (your secret, hidden)
```

### Step 2 — Test run (verify dashboard generates)
```powershell
.\Setup-Azure-Discovery.ps1 -TenantId '<tenant-id>' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule daily at 2 AM
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Azure -Target '<tenant-id>' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders Azure -AzureTarget '<tenant-id>' -AzureSubscriptionFilter '<subscription-id>' -RunNow
```

For an explicitly approved recurring WUG credential create/read/delete test:
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Azure -Target '<tenant-id>' -Action TestCredential -ApproveTemporaryCredentialTest -TriggerType Daily -TimeOfDay '02:00'
```
The selected vault must contain both the Azure service principal and `WUG.Server`.
Each run creates a uniquely named temporary credential and verifies its removal.
A cleanup error reports its name and, when available, ID for manual inspection.
This tests WUG credential storage, not Azure service-principal authentication.

For runner reporting, `-AzureTarget` identifies the tenant vault credential;
`-AzureSubscriptionFilter` is optional and defaults to all subscriptions visible
to that service principal. This uses the REST setup helper without Az modules.
Non-interactive discovery rejects failed subscription-wide inventory calls,
duplicate or out-of-scope resource IDs, subscription-level resources not yet
handled by the resource-group inventory, and missing or ambiguous subscription
filters before exporting a plan. REST pagination follows empty pages, rejects
cross-origin or repeated continuation links, and does not return partial lists
after a page failure. It cannot detect resources hidden by
permissions.

### Strict WUG push

Strict pushes require one explicit tenant and subscription ID, an existing WUG
OAuth2 REST credential matching that service principal, and
`-ConfirmSubscriptionVisibility` (runner/scheduler:
`-AzureConfirmSubscriptionVisibility`). The operator must verify complete RBAC
visibility; the API cannot prove that hidden resources do not exist.
The selected vault must contain the service principal and `WUG.Server`.

```powershell
.\Setup-Azure-Discovery.ps1 -TenantId '<tenant-id>' -SubscriptionFilter '<subscription-id>' -Action DashboardAndPush -RequireCompletePush -WUGRestCredentialId 166 -ConfirmSubscriptionVisibility -NonInteractive
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Azure -Target '<tenant-id>' -AzureSubscriptionFilter '<subscription-id>' -Action DashboardAndPush -WUGRestCredentialId 166 -AzureConfirmSubscriptionVisibility -UseSystemVault -SkipVaultPopulate
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders Azure -AzureTarget '<tenant-id>' -AzureSubscriptionFilter '<subscription-id>' -PushToWUG -AzureWUGRestCredentialId 166 -AzureConfirmSubscriptionVisibility -UseSystemVault -SkipVaultPopulate
```

Populate the LocalMachine vault separately before registering SYSTEM tasks.
Resource/budget identities determine owned logical devices, not display names
or IP addresses. Existing devices, credentials, library definitions and
assignments must match the complete expected plan; conflicts stop rather than
adopting production devices or overwriting monitors. Required metric discovery
and WUG-compatible metric probes must succeed before provisioning. Numeric zero
is a valid performance sample, not a missing value. The isolated WUG poller
test verified collected Azure metric samples, not just monitor assignment.

Non-strict legacy Azure pushes and generic shared sync remain blocked.
Failures may leave partially provisioned resources; inspect the reported
changes before retrying. Ownership checks enumerate accessible WUG devices and
can take several minutes; avoid concurrent provisioning/cleanup during a scan.

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\Azure-Dashboard.html`

**Re-run anytime:**
```powershell
.\Setup-Azure-Discovery.ps1 -Action Dashboard -NonInteractive
```

---

## AWS

**What you need:** IAM Access Key + Secret Key with EC2/RDS/ELB read permissions.

**Find credentials:** AWS Console → IAM → Users → your user → Security credentials → Access keys

### Step 1 — Save credentials to vault
```powershell
.\Initialize-WUGDiscoveryVault.ps1 -Providers AWS
# Prompts:
#   Access Key ID      : AKIA...
#   Secret Access Key  : (hidden)
#   Region(s)          : all  (or: us-east-1,eu-west-1)
```

### Step 2 — Test run
```powershell
.\Setup-AWS-Discovery.ps1 -Region all -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider AWS -Target 'all' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\AWS-Dashboard.html`

**Specific regions:**
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider AWS -Target 'us-east-1','eu-west-1' -Action Dashboard -UseSystemVault -SkipVaultPopulate -RunNow
```

---

## Proxmox

**What you need:** Proxmox API Token (recommended) or username + password.

**Find credentials:** Datacenter → Permissions → API Tokens → Add  
Token format: `user@realm!tokenname=<uuid>` (e.g., `root@pam!discovery=abc123...`)

### Step 1 — Save credentials to vault (API Token)
```powershell
.\Initialize-WUGDiscoveryVault.ps1 -Providers Proxmox
# Prompts:
#   Proxmox host       : 192.168.1.30
#   Auth method [1]    : 1  (API Token)
#   API Token (hidden) : root@pam!whatsupgoldps=6470f043-...
```

### Step 2 — Test run
```powershell
.\Setup-Proxmox-Discovery.ps1 -Target '192.168.1.30' -AuthMethod Token -Action Dashboard -NonInteractive
```

For a certificate that cannot be chained to a trusted CA, the direct setup
script supports `-PinnedCertificateSha256 <64-hex-leaf-fingerprint>` with token
authentication. Verify the fingerprint through a trusted channel first; the
target name and certificate validity are still checked. Runner and scheduled
tasks accept the same fingerprint as `-ProxmoxPinnedCertificateSha256`.

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Proxmox -Target '192.168.1.30' -AuthMethod Token -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\Proxmox-Dashboard.html`

Non-interactive discovery stops before exporting or pushing if cluster, node,
VM, container or storage enumeration fails, returns an invalid list, or contains
ambiguous identities. Empty VM, container and storage lists are allowed. Optional
guest-agent and reporting metric probes may still fail without stopping discovery.
A successful scan does not prove that the account can see every resource; verify
its Proxmox permissions. Legacy interactive pushes and shared sync still reject
Proxmox plans. Existing monitors created by older versions may still contain API
tokens in their custom headers; strict provisioning does not adopt, remove or
update them.

Strict push inventory requires each VM to have a unique SMBIOS UUID
and each container to have exactly one unique `wugid-` tag followed by 32
hexadecimal UUID characters. Keep each container's tag with that container and
never reuse it, including when cloning or replacing a container. Missing,
duplicate, or malformed identities stop strict discovery. Required metric-probe
failures also stop strict discovery, including for stopped guests; only numeric
metrics actually returned by the probe are proposed.

### Opt-in strict WUG provisioning

Use one explicit API entry point per cluster, a verified leaf-certificate pin,
and an existing **Basic REST API credential** in WUG whose password is the full
Proxmox token (`user@realm!tokenname=secret`). No token is stored in generated
monitor definitions. The selected vault `WUG.Server` connection is used; an
explicit `-WUGServer` must agree with it.

```powershell
# Direct setup: dashboard plus verified provisioning
.\Setup-Proxmox-Discovery.ps1 -Target '<api-host>' -AuthMethod Token `
    -PinnedCertificateSha256 '<64-hex-fingerprint>' -WUGRestCredentialId 137 `
    -RequireCompletePush -Action DashboardAndPush -NonInteractive

# Scheduled provider: populate its vault separately first
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Proxmox `
    -Target '<api-host>' -ProxmoxPinnedCertificateSha256 '<64-hex-fingerprint>' `
    -WUGRestCredentialId 137 -Action DashboardAndPush `
    -UseSystemVault -SkipVaultPopulate

# Scheduled runner uses the same strict path
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders Proxmox `
    -ProxmoxTarget '<api-host>' -ProxmoxPinnedCertificateSha256 '<64-hex-fingerprint>' `
    -ProxmoxWUGRestCredentialId 137 -PushToWUG -UseSystemVault -SkipVaultPopulate
```

Owned logical WUG devices have collision-resistant names and an exact
`DiscoveryHelper.Proxmox.Identity` marker. They use address `0.0.0.0` without
default network monitors: all checks query the pinned API endpoint. Unowned
production devices are never matched by guest name, VMID or IP address.
Credential, monitor-script, assignment and ownership conflicts fail closed;
successful provisioning is checked by readback and repeat runs create only
missing resources. Failed writes may leave partial resources and are reported
explicitly; inspect those resources before retrying.

Guest scripts resolve the current node from cluster inventory on every poll,
verify the expected SMBIOS UUID or container tag, collect the value, and verify
location and identity again before reporting a result. A guest moving during a
poll fails that poll rather than reporting data for the wrong guest; the next
poll resolves its new node. Missing guests, VMID reuse, changed identities and
ambiguous inventory fail closed. Migration does not change library definitions
or owned WUG device names. No live guest migration is performed by discovery.

The API endpoint and certificate pin define the provisioning scope. Retain the
same entry point and pin for repeat runs. Certificate rotation or changing the
entry point requires deliberately reviewing/retiring the old owned scope; this
helper does not silently transfer ownership between scopes.

The Proxmox provider can generate a credential-backed PowerShell monitor plan
using `Invoke-Discovery -Options @{ CredentialBackedMonitors = $true } -IgnoreCertErrors $false`.
These monitors read the full Proxmox token from the assigned WUG REST
credential at poll time. Isolated WUG tests verified active and performance
polling, strict provisioning/readback, and zero-write repeat provisioning.
Conversion rejects monitor URLs
outside the selected HTTPS API host and port, non-GET methods, and disabled
certificate validation. The certificate must be trusted by discovery and the
WUG poller unless an explicitly verified leaf fingerprint is supplied with
`PinnedCertificateSha256` in the provider options. Pinning does not enable push.

Preflight also requires PowerShell monitors to declare REST API credential
support; strict provisioning creates this declaration and validates existing
library definitions instead of adopting incompatible monitors.

Live validation exercised all 11 guest metrics for one VM and one container,
16 node metrics, seven storage scopes and cluster checks by executing the
generated credential-backed scripts against a pinned API on PowerShell 5.1.
A separate isolated WUG test recorded all 22 metrics for that VM/container
pair and both health checks reported Up.
A separate NFS-backed VM migration preserved WUG identities and produced a
fresh WUG CPU sample. This is not a live container-migration test or a claim
that every metric has been verified across migration.

Proxmox can reuse VMIDs after guests are removed, so a VMID alone is not a
safe long-term device identity. Proxmox VE 9.3 adds a cluster ID to
`/cluster/status`; older versions and some unhealthy or mixed-version
clusters may not return one. See the [Proxmox cluster ID documentation](https://pve.proxmox.com/wiki/Cluster_Manager#_cluster_id).

**Multiple Proxmox hosts:**
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Proxmox -Target '192.168.1.30','192.168.1.31' -AuthMethod Token -Action Dashboard -UseSystemVault -SkipVaultPopulate -RunNow
```

---

## LoadMaster

Explicit `PushToWUG` and `DashboardAndPush` actions support password-based
LoadMaster discovery with existing WUG REST credentials. The legacy interactive
push and shared `Start-WUGDiscovery` and `Invoke-WUGDiscoverySync` paths remain
blocked. Generated
performance monitor paths for virtual services, real servers, interfaces and
disks use identity filters rather than array positions. Missing or duplicate
identities observed during discovery are skipped with a warning. Ambiguous
SubVS indices and real-server identities that are duplicated, missing, or
belong to another virtual service are skipped for both health and performance.
Empty or non-object API responses fail discovery instead of publishing a
partial plan. An isolated WUG test recorded a numeric sample using a
virtual-service index filter and an
assigned REST credential, but other filter types and changing metrics remain
unverified. REST active plans for virtual services, sub-virtual services and
real servers use JSONPath Down conditions. For Up and Down, their
`AssignmentEnabled` field is true; for Disabled and Unchecked, it is false.
`ObservedHealthStatus` records the discovery-time state. `AssignmentComment`
contains a deterministic managed-ownership marker for that service identity.
These fields survive JSON, CSV, object and runner-plan exports. They are plan
data, not changes to WUG. Unknown states and ambiguous identities are skipped with
a warning; an absent item must not be interpreted as a deleted or disabled
service. The appliance health item carries `HealthInventoryIssueCount` and
`HealthInventoryIssues` (a JSON array) for detected problems, including missing
VS lists, unverified or ambiguous identities, unknown health states, and
missing or inconsistent real-server counts. It also carries the observation
time and a JSON array of service health keys; these fields survive plan exports.
Real servers reported under a SubVS are included using that SubVS's identity
and endpoint. Missing or inconsistent SubVS real-server counts and nested
SubVS hierarchies are reported as inventory issues and stop reconciliation.
The SubVS real-server path has offline regression coverage and a live WUG
backend connection sample. Aggregate SubVS performance monitors are generated
only when `stats.Vs` contains an unambiguous finite numeric entry for that SubVS's own
index. Otherwise discovery warns and records
`LoadMaster.PerformanceSource = Unavailable`, while preserving health and
available backend monitors. Parent-VS totals and sums of backend counters
must not be presented as true SubVS aggregates.

On the tested appliance, real HTTPS traffic incremented parent-VS and backend
counters, but REST v1 and v2 returned no SubVS statistics row; `vstotals`
reported SubVS health counts, not traffic counters. SNMP is a possible separate
source, not an automatic fallback: the
[B100-MIB VS table](https://mibs.observium.org/mib/B100-MIB/) includes service
indices, connection and byte counters. Before using it for a SubVS, verify
SNMP reachability from the poller and a distinct row matching that SubVS index
and identity. Enable SNMP and apply its settings in the appliance UI first;
the API's enabled flag alone does not establish polling readiness. On tested
firmware `7.2.64.0.64abfcf.DEV`, standard `sysObjectID` and `sysUpTime` GETs
succeeded with `snmpd` running before and after each request. A subsequent
GET for B100-MIB `numServices` (`1.3.6.1.4.1.12196.13.0.2.0`) timed out,
and the process disappeared even though the enabled flag remained true.
Reapplying unchanged SNMP parameters through the UI restored the process
and standard GET responses. Stop vendor-MIB polling on an affected appliance
and resolve the agent failure with Progress support or a supported firmware
fix before retrying. This is not evidence that SubVS counters are absent;
their SNMP availability remains unverified. Discovery
does not enable SNMP or alter appliance access controls.
Zero reported issues does not prove inventory completeness; reconciliation
rejects detected gaps but cannot guarantee complete coverage. A transition to Disabled or Unchecked is not yet represented as
not monitored by WUG's binary active-monitor result: Up means only that the
Down condition did not match. A missing JSONPath result was observed to report Down. Isolated
tests showed that reported status can lag an assignment enablement change:
after disabling an Up assignment it reported either Unknown or still Up, and
immediately after re-enabling it reported Unknown.
Scheduled assignment reconciliation can lag behind LoadMaster state changes
or remain stale if the scheduled task fails. Reconciliation owns enabled state for explicitly
managed assignments, with an explicit operator opt-out; disabling a managed
assignment directly would not be a durable opt-out. For an assignment already
carrying the matching managed marker, dot-sourcing the LoadMaster provider
exposes `Set-LoadMasterHealthAssignmentOptOut -DeviceId <id> -AssignmentId
<id> -PlanItem <health-item> -OptOut $true` (or `$false` to opt back in). It
changes only the ownership marker, checks the WUG response and readback, and
does not claim unmarked assignments or change their enabled state. The helper
supports `-WhatIf`. Concurrent WUG edits are not atomic with reconciliation.
`Sync-LoadMasterHealthAssignments` can manually reconcile existing managed
assignments from a complete, issue-free plan less than five minutes old. Supply
`-Plan $plan` and `-CredentialIdByScope @{ 'LM:<host>:<port>' = <credentialId> }`
for every appliance. It checks all planned and previously managed identities,
monitor definitions, and assigned REST credentials before changing enablement.
It honors opt-outs and supports `-WhatIf`; a failure during updates can leave
earlier updates in place. Explicit pushes create managed health assignments
disabled, then refresh discovery and reconcile their enabled state.
Dashboard and discovery exports remain available. Earlier API-key pushes stored the key
in WUG monitor URLs; review and remove those definitions and rotate exposed
keys. JSON and runner plan exports redact API keys in monitor URLs.

**What you need for standalone discovery:** an API key or bal:password credentials.

**Find API Key:** LoadMaster web UI → System → Certificates & Security → API Security → Enable API Access

For multiple targets, save a separate vault entry for each host. Discovery
resolves every host's own credential before making requests; a missing entry
stops the run. Required API failures stop plan export or dashboard generation
instead of publishing partial inventory. The dashboard displays only the first
target.

Monitor names and unique keys now include the API host, port and service
identities to prevent different endpoints from sharing a WUG template name.
This changes names in newly generated plans; existing WUG monitors are not
renamed or reused automatically.

Preview the proposed separate appliance, VS, SubVS, and real-server WUG
devices without connecting to WUG:

```powershell
.\Setup-LoadMaster-Discovery.ps1 -Target 'lm1.example' -AuthMethod Password `
    -Action PlanWUGDevices -NonInteractive
```

The preview rejects detected inventory issues and uses stable identities, so
services sharing an IP address remain separate. Zero reported issues does not
prove complete inventory. Its names and ownership markers are proposals only: it does not
search for, claim, create, or modify WUG devices.

To compare the proposals with WUG without changing devices, use
`-Action MatchWUGDevices` instead. It uses `WUG.Server` from the selected vault
and reads every accessible device and its LoadMaster ownership attribute.
Matching requires both the exact proposed name and marker, and the same address;
duplicates, renamed devices, unmarked names, and failed or incomplete reads stop
the operation. Shared addresses alone do not match. `NotFound` only describes
the accessible inventory at that moment; it does not authorize creation, prove
complete permissions or inventory, or verify assigned credentials. The scan makes
at least one attribute request per accessible device and may take time.

To push, populate the selected vault with `WUG.Server` and each target's
`LoadMaster.<host>.Credential`, then supply the existing WUG REST credential IDs
in the same order as the targets:

```powershell
.\Setup-LoadMaster-Discovery.ps1 -Target 'lm1.example','lm2.example' `
    -AuthMethod Password -Action PushToWUG -WUGRestCredentialId 101,102 -NonInteractive
```

WUG credentials must contain the corresponding LoadMaster password; the stored
password cannot be verified against the discovery vault. Provisioning checks
existing device ownership, monitor definitions and assigned credentials, creates
new devices and assignments, and refreshes the inventory before reconciliation.
It does not claim unmarked devices. A failure can leave partial resources or
disabled assignments; inspect and resolve the reported conflict before retrying.
Concurrent WUG edits are not atomic with the checks. The account's accessible
inventory may not represent all WUG devices.

For runner reporting with the password vault entry, specify
`-LoadMasterAuthMethod Password` alongside `-LoadMasterTarget`. Pass the same
option when scheduling in Runner mode. Runner reporting defaults to ApiKey.

To schedule reconciliation of **already managed** health assignments, first
populate the selected vault with `WUG.Server` and each target's
`LoadMaster.<host>.Credential`. Supply the existing WUG REST credential IDs in
the same order as the targets. For example:

```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider LoadMaster `
    -Target 'lm1.example','lm2.example' -AuthMethod Password -Action ReconcileHealth `
    -LoadMasterApiPort 443 -WUGRestCredentialId 101,102 -TriggerType Hourly
```

Use `-Action PushToWUG` instead to schedule provisioning and reconciliation
together; `DashboardAndPush` also generates the dashboard.

For SYSTEM, populate the LocalMachine vault separately and add
`-UseSystemVault -SkipVaultPopulate`. `-RunNow` uses the selected vault scope,
but runs under the invoking user rather than SYSTEM. Reconciliation does not
create or claim assignments. Monitor the task logs and failures; an incomplete
or stale inventory stops reconciliation, and an update failure can leave
earlier updates applied.

### Step 1 — Save credentials to vault (API Key)
```powershell
.\Initialize-WUGDiscoveryVault.ps1 -Providers LoadMaster
# Prompts:
#   LoadMaster host(s) : 192.168.1.103
#   Auth method [1]    : 1  (API Key)
#   API Key (hidden)   : S7IKk...
```

### Step 2 — Test run
```powershell
.\Setup-LoadMaster-Discovery.ps1 -Target '192.168.1.103' -AuthMethod ApiKey -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider LoadMaster -Target '192.168.1.103' -AuthMethod ApiKey -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\LoadMaster-Dashboard.html`

---

## Windows Attributes

Collects 36 hardware/OS/software attributes from Windows hosts via WMI.

**What you need:** Local administrator or domain admin credentials for the target hosts.

**Note:** Credentials are tried in order (1, 2, 3...) until one succeeds. Add multiple for different domains/subnets.

### Step 1 — Save credentials to vault
```powershell
.\Initialize-WUGDiscoveryVault.ps1 -Providers Windows
# Prompts:
#   Windows host(s)        : 192.168.75.33
#   Credential #1 Username : .\Administrator   (or DOMAIN\User)
#   Credential #1 Password : (hidden)
#   Add another? [y/N]     : y
#   Credential #2 Username : WUGNINJA\JASON
#   Credential #2 Password : (hidden)
```

### Step 2 — Test run
```powershell
.\Setup-WindowsAttributes-Discovery.ps1 -Target '192.168.75.33' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider WindowsAttributes -Target '192.168.75.33' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\WindowsAttributes-Dashboard.html`

**Multiple targets:**
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider WindowsAttributes -Target '192.168.75.33','192.168.74.74','192.168.1.100' -Action Dashboard -UseSystemVault -SkipVaultPopulate -RunNow
```

**Vault keys:** `Windows.WMI.Credential.1`, `Windows.WMI.Credential.2`, etc.

---

## Windows Disk IO

Same as Windows Attributes but focuses on disk performance metrics and generates disk IO monitors for WUG. **Shares the same WMI credentials** as Windows Attributes — no separate vault entry needed if already set up.

### Test run (after Windows Attributes vault is populated)
```powershell
.\Setup-WindowsDiskIO-Discovery.ps1 -Target '192.168.75.33' -Action Dashboard -NonInteractive
```

### Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider WindowsDiskIO -Target '192.168.75.33' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:30' -RunNow
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\WindowsDiskIO-Dashboard.html`

---

## Cisco WLC

Discovers APs, clients, WLANs, and RF health via SNMP walk of the Cisco WLC MIB.

**What you need:** SNMP v1/v2c community string or SNMP v3 credentials for the WLC.
The setup helper uses a standard walk for v1 and bulk walks for v2c/v3.
Direct `Invoke-Discovery` with the CiscoWLC provider supports v1/v2c only;
use the setup helper for v3.

**Tip:** Use an SNMP simulator (e.g., SNMP Spyder) at a known IP to test without a real WLC.

### Step 1 — Save SNMP credentials to vault

**SNMPv2c:**
```powershell
.\Initialize-WUGDiscoveryVault.ps1 -Providers CiscoWLC
# Prompts:
#   WLC host(s)        : 192.168.75.33
#   SNMP version [1]   : 1      (press Enter = v2c)
#   Community string   : public
```

**SNMPv3:**
```powershell
.\Initialize-WUGDiscoveryVault.ps1 -Providers CiscoWLC
# Prompts:
#   WLC host(s)        : 192.168.75.33
#   SNMP version [1]   : 2      (SNMPv3)
#   Username           : wugninja
#   Context            : (blank)
#   Auth protocol [2]  : 2  (SHA)
#   Auth password      : (hidden)
#   Privacy protocol   : 2  (AES128)
#   Privacy password   : (hidden)
```

### Step 2 — Test run
```powershell
.\Setup-CiscoWLC-Discovery.ps1 -Target '192.168.75.33' -Action Dashboard -NonInteractive
```

For WUG pushes, `-SNMPCredentialName` optionally assigns an existing WUG
SNMPv2 credential; otherwise the devices need an inherited or existing
credential. APs are not capped by default, and `-PollingIntervalSeconds`
controls their monitor assignments. Multiple controllers use stable, separate
`controller-<hash>` directories under `OutputPath`. To use `ExportToWUG` with
those outputs, provide the same controller list; for a single controller,
point `OutputPath` at its controller directory.
Discovery records the controller and inventory hash; export refuses missing,
modified, or differently scoped inventory. It requires valid AP MAC/index pairs
and checks a controller-and-MAC ownership marker before updating WUG devices.
Legacy same-named devices without that marker are not adopted automatically.
Export verifies the dedicated SNMP monitor definition and assignment readback,
and reports attribute or device failures. Inspect WUG before retrying uncertain
creates. Inventory provenance detects accidental file mix-ups, not malicious
changes by someone able to edit both the inventory and its provenance.

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider CiscoWLC -Target '192.168.75.33' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
# After discovering this controller into the specified path:
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider CiscoWLC -Target '192.168.75.33' -Action ExportToWUG -ApproveWLCExport -OutputPath 'C:\ProgramData\WhatsUpGoldPS\Output\wlc1' -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '03:00'
```
Use one controller and its specific discovery output path per export task. A
separate discovery run must refresh that inventory; export does not rediscover it.
WLC provisioning and scheduling have offline coverage but have not been tested
end-to-end against live controller inventory.

**Dashboards:** `C:\ProgramData\WhatsUpGoldPS\Output\summary\dashboards\wireless-dashboard-*.html`

**Vault key:** `CiscoWLC.Snmp`

---

## Cisco CUCM

Walks the `ccmPhoneTable` MIB on the CUCM publisher to inventory registered IP phones.

**What you need:** SNMP v1/v2c community or v3 credentials configured on the CUCM.

**Important:** If sharing a host with CiscoWLC (e.g., SNMP Spyder), load the CUCM MIB profile before running.

### Step 1 — Save SNMP credentials to vault
```powershell
.\Initialize-WUGDiscoveryVault.ps1 -Providers CUCM
# Prompts:
#   CUCM host(s)       : 192.168.75.33
#   SNMP version [1]   : 1      (v2c)
#   Community string   : public
```

### Step 2 — Test run
```powershell
.\Setup-CUCM-Discovery.ps1 -Target '192.168.75.33' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider CUCM -Target '192.168.75.33' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
```

**Vault key:** `CUCM.Snmp`

---

## Hyper-V

Discovers VMs on Microsoft Hyper-V hosts via WMI/CIM.

**What you need:** Administrator credentials on the Hyper-V host (or domain admin).

Non-interactive runs require an explicit target. Push actions reject a missing
target, failed host or VM enumeration, unreachable discovered cluster nodes,
and VM monitors without a usable owner address or GUID before changing WUG.
Report-only actions can still show partial inventory. For multiple targets,
the standalone helper uses the first target's vault credential for all hosts.
An omitted WUG server uses the saved connection.
Hyper-V runner push is opt-in and accepts one seed host. Monitor definitions
and device Windows credential assignments are checked before monitor
assignments are verified. Existing mismatched monitors must be corrected or
removed manually. A discovered device without an IPv4 address must already
exist in WUG. Existing Windows credentials are reused, not rotated; push
failures may leave earlier changes in place.

### Step 1 — Save credentials to vault
```powershell
.\Setup-HyperV-Discovery.ps1 -Target '192.168.1.50' -Action None
# Follow prompts to save PSCredential to vault
```

Or interactively via the wizard:
```powershell
.\Start-WUGDiscoverySetup.ps1
# Select: HyperV
```

### Step 2 — Test run
```powershell
.\Setup-HyperV-Discovery.ps1 -Target '192.168.1.50' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider HyperV -Target '192.168.1.50' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders HyperV -HyperVTarget '192.168.1.50' -PushToWUG
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\HyperV-Dashboard.html`

---

## VMware

Discovers VMs on VMware vCenter or standalone ESXi via the vSphere REST API.

**What you need:** Read-only vSphere credentials (vCenter or ESXi admin).

### Step 1 — Save credentials to vault
```powershell
.\Setup-VMware-Discovery.ps1 -Target '192.168.1.60' -Action None
# Follow prompts to save PSCredential to vault
```

### Step 2 — Test run
```powershell
.\Setup-VMware-Discovery.ps1 -Target '192.168.1.60' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider VMware -Target '192.168.1.60' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\VMware-Dashboard.html`

---

## Nutanix

Discovers VMs and cluster health on Nutanix AHV via Prism Central REST API.

**What you need:** Prism Central admin or viewer credentials (port 9440).

### Step 1 — Save credentials to vault
```powershell
.\Setup-Nutanix-Discovery.ps1 -Target '192.168.1.70' -Action None
# Follow prompts to save PSCredential to vault
```

### Step 2 — Test run
```powershell
.\Setup-Nutanix-Discovery.ps1 -Target '192.168.1.70' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Nutanix -Target '192.168.1.70' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\Nutanix-Dashboard.html`

---

## F5 BIG-IP

Discovers virtual servers, pools, and real servers via the iControl REST API.
The pool availability monitor uses the WUG REST credential at poll time and
reports down if any pool is not `available` or its state cannot be read. Its
new name avoids reusing the older endpoint-only monitor; remove old assignments
manually if no longer needed.

F5 and Fortinet push the same plan used for the dashboard, including any
Fortinet required-resource checks. All requested targets must be discovered
before WUG writes begin. The setup scripts use the first target's vaulted
credential for every target; run them separately when credentials differ.
Existing hostname targets must already be in WUG. Push errors are reported,
but a failure after writes begin can leave a partial update.

**What you need:** F5 credentials with iControl REST access (admin or resource-admin role).

### Step 1 — Save credentials to vault
```powershell
.\Setup-F5-Discovery.ps1 -Target '192.168.1.80' -Action None
# Follow prompts to save PSCredential to vault
```

### Step 2 — Test run
```powershell
.\Setup-F5-Discovery.ps1 -Target '192.168.1.80' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider F5 -Target '192.168.1.80' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\F5-Dashboard.html`

---

## Fortinet FortiGate

Dashboard and export actions work without WUG. Push creates PowerShell monitors
that retrieve the bearer token from the device's WUG REST credential at poll
time; it is not embedded in monitor definitions. This credential access was
tested with synthetic WUG polling, but polling an actual FortiGate remains
unverified. Monitor names end in `[PowerShell]`; older REST monitor assignments
are not automatically removed. Existing WUG credentials are reused by name,
so update the WUG credential separately when the vault token is rotated.

Discovers firewall policies, interfaces, VPN tunnels, and HA status via REST API token.
The SD-WAN link monitor evaluates each reported health-check interface and
child interface, not just HTTP reachability. Missing or malformed link data
fails the monitor. By default, license, HA and VPN checks only test API
reachability. Optional required-resource monitors check only the named VPN
tunnels, HA member hostnames, and license paths and expected status values:

```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Fortinet -Target '<firewall>' -Action PushToWUG `
    -RequiredVpnTunnels 'branch-vpn' -RequiredHaMembers 'fw-secondary' `
    -RequiredLicenseStatuses 'forticare.support.enhanced=licensed'
```

VPN monitors require the exact tunnel `name` in the active IPsec API; do not
select on-demand tunnels unless they must always be active. HA monitors check
member presence in HA statistics, not synchronization or role. License paths
are dot-separated properties under `results` and match the explicitly supplied
status. Missing or malformed data is down. These checks do not infer which
resources are required, and older assignments are not removed automatically:
remove obsolete WUG monitors manually if requirements change.

**What you need:** REST API token from FortiGate (System → Administrators → REST API Admin).

### Step 1 — Save token to vault
```powershell
.\Setup-Fortinet-Discovery.ps1 -Target '192.168.1.1' -Action None
# Follow prompts to save BearerToken to vault
```

### Step 2 — Test run
```powershell
.\Setup-Fortinet-Discovery.ps1 -Target '192.168.1.1' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Fortinet -Target '192.168.1.1' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\Fortinet-Dashboard.html`

---

## Docker

Discovers running containers and host information via the Docker Engine REST API.

**Security:** This helper uses anonymous, unencrypted HTTP, not TLS or client
certificates. The Docker Engine API permits host control. Restrict access to
trusted discovery and WUG pollers on an isolated network; do not expose it
publicly. No vault credential is used.

Discovery reads one statistics sample per running container and creates network
monitors for the interfaces reported in that sample. A failed inventory or
invalid statistics fail the affected target. Monitor names include the target
and full container ID; recreated containers receive new monitors. Old monitors
and assignments are not removed automatically and require manual cleanup.
For WUG push, hostname targets must already exist in WUG; all targets must
be discovered and existing monitor definitions must match before device changes.

### Step 2 — Test run
```powershell
.\Setup-Docker-Discovery.ps1 -Target '192.168.1.90' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Docker -Target '192.168.1.90' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders Docker -DockerTarget '192.168.1.90' -DockerApiPort 2375 -PushToWUG
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\Docker-Dashboard.html`

---

## Bigleaf

Discovers SD-WAN sites and tunnels via the Bigleaf cloud API.

**What you need:** Bigleaf portal username + password (portal.bigleaf.net).

Discovery uses the documented paginated site list and per-site status endpoint.
It generates site-health monitors, not individual circuit-health monitors.
For standalone WUG pushes, a new site must have exactly one CPE configuration
IPv4 address; otherwise add the site to WUG first. A failed device lookup or
ambiguous name stops new-device creation. Bigleaf runner pushes are opt-in and
require complete discovery, matching library definitions, and verified WUG
credential and monitor assignments. Existing credentials are reused, not
rotated. Existing legacy monitors are not removed automatically; changes made
before an error are not rolled back.

### Step 1 — Save credentials to vault
```powershell
.\Setup-Bigleaf-Discovery.ps1 -Target 'bigleaf' -Action None
# Follow prompts to save PSCredential to vault
```

### Step 2 — Test run
```powershell
.\Setup-Bigleaf-Discovery.ps1 -Target 'bigleaf' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Bigleaf -Target 'bigleaf' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
```

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\Bigleaf-Dashboard.html`

---

## GCP

Discovers Compute Engine instances and cloud resources in Google Cloud Platform.

**What you need:** Service account JSON key file with Compute Viewer role.
Runner reporting requires explicit project IDs via `-GCPTarget` and uses the
vaulted `GCP.ServiceAccount` key-file path through the GCP setup helper. The
helper activates that service account in the local gcloud configuration.
Strict opt-in pushes use an explicitly selected existing WUG OAuth2 REST
credential. They do not create or alter that credential; its token refresh and
Google API permissions must be configured and verified separately in WUG.
Non-interactive scans fail before export if a requested project's supported VM,
Cloud SQL or forwarding-rule enumeration is incomplete. Successful API calls do
not prove the account can see every resource. Plans and dashboards distinguish
projects and forwarding-rule regions. Legacy direct pushes reject duplicate
active-monitor names before contacting WUG, but their saved bearer token does
not refresh automatically. Use strict push rather than the legacy direct push.
Strict pushes check owned device identities, existing monitor definitions,
credential assignments, and monitor assignments before making changes.
An error during provisioning may leave partial changes. A successful inventory
scan covers only devices visible to the WUG account; permissions and live
OAuth refresh behavior are not established by these checks. Resources without
an IPv4 address use `0.0.0.0` as their WUG device address.

### Step 1 — Save key file path to vault
```powershell
.\Setup-GCP-Discovery.ps1 -Target 'my-project-id' -Action None
# Follow prompts to save key file path to vault
```

### Step 2 — Test run
```powershell
.\Setup-GCP-Discovery.ps1 -Target 'my-project-id' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider GCP -Target 'my-project-id' -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders GCP -GCPTarget 'project-a','project-b' -RunNow
# After configuring the WUG.Server and GCP.ServiceAccount vault entries and an existing WUG OAuth2 REST credential:
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders GCP -GCPTarget 'project-a','project-b' -PushToWUG -GCPWUGRestCredentialId 77 -UseSystemVault -SkipVaultPopulate -RunNow
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider GCP -Target 'project-a' -Action DashboardAndPush -WUGRestCredentialId 77 -UseSystemVault -SkipVaultPopulate -RunNow
```

For SYSTEM tasks, populate the LocalMachine vault separately before registering.
These push paths have been tested offline with mocks, not against a live WUG/GCP deployment.

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\GCP-Dashboard.html`

---

## OCI

Discovers compute instances and resources in Oracle Cloud Infrastructure.

**What you need:** OCI config file (`~/.oci/config`) with API signing key.
OCI discovery uses Oracle's OCI PowerShell modules, whose documented
prerequisite is PowerShell Core; they do not support the module's Windows
PowerShell 5.1 minimum. OCI discovery has not been validated with a live OCI
account. See [Oracle's prerequisites](https://docs.oracle.com/en-us/iaas/Content/API/SDKDocs/powershell.htm).

Non-interactive discovery fails rather than exporting partial results when
compartment or resource enumeration fails. Discovery and dashboards request
the tenancy's full compartment subtree and follow resource and compartment
pages, subject to the account's permissions. Compute IP
resolution follows VNIC attachment pages to find the primary interface.
Non-interactive and all-region scans fail rather than treating a failed VNIC
lookup as an instance without an IP. By
default the configured or selected region is scanned. Select `-Region all`
or scheduled `-OCIRegion all` to enumerate and scan every ready subscribed
region; a failed regional scan prevents plan export. OCI permissions can
still hide resources. Optional cost queries use the selected OCI config, profile
and region; their compartment scope is based on discovered resources (or the
tenancy root if none were discovered). Strict runner pushes remain blocked.

### Step 1 — Optionally save OCI config to vault
```powershell
. .\DiscoveryHelpers.ps1
Resolve-DiscoveryCredential -Name 'OCI.Config' -CredType OCIConfig
```

The setup uses the saved config path, profile and tenancy when present.
Explicit parameters take precedence; otherwise it falls back to the default
config and profile. A different explicit profile resolves its tenancy from that
profile's config section.

### Step 2 — Test run
```powershell
.\Setup-OCI-Discovery.ps1 -Target '<tenancy-ocid>' -Action Dashboard -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider OCI -Target '<tenancy-ocid>' -OCIRegion 'us-ashburn-1' -Action Dashboard -UsePowerShellCore -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
.\Register-DiscoveryScheduledTask.ps1 -Mode Runner -RunnerProviders OCI -OCITarget '<tenancy-ocid>' -OCIRegion 'us-ashburn-1' -UsePowerShellCore -RunNow
# Use -OCIRegion all to scan all ready subscribed regions.
```

Runner reporting requires `-OCITarget`; `-OCIRegion` is optional in provider and
runner modes. `-UsePowerShellCore` selects the installed PowerShell 7 executable
for an OCI-only scheduled task, including `-RunNow`. Install the Oracle modules
and configure the OCI profile and key file for the task account; SYSTEM must
be able to read them. Mixed-provider tasks still use Windows PowerShell by
default and cannot use this switch. OCI remains unverified against a live account.

**Dashboard:** `C:\ProgramData\WhatsUpGoldPS\Output\OCI-Dashboard.html`

---

## Linux

Collects Linux compliance inventory and provisions shared SSH health/performance monitors.
Every exact monitor command is validated before a push. `Down` means a working health check
found a fault; command errors or malformed/empty output are excluded instead of creating fake
zero values. WUG polling uses password authentication, even if discovery also has a key.

```powershell
# Interactive first run saves the SSH password credential in Linux.Ssh
.\Setup-Linux-Discovery.ps1 -Target '10.0.0.80' -Action None

# Read-only command validation, then provision/update
.\Setup-Linux-Discovery.ps1 -Target '10.0.0.80','10.0.0.82' -Action Validate -NonInteractive
.\Setup-Linux-Discovery.ps1 -Target '10.0.0.80','10.0.0.82' -Action PushToWUG -NonInteractive

# Populate the machine vault on the first registration for a SYSTEM task
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Linux -Target '10.0.0.80','10.0.0.82' -Action PushToWUG -UseSystemVault -TriggerType Daily -TimeOfDay '02:00'
```

Use `-SshCredentialName` to select another compatible vault bundle. The default is `Linux.Ssh`.
The machine vault must contain both the SSH and WUG credentials for unattended pushes.
On later registrations, use `-SkipVaultPopulate` only when those entries are already populated.

The helper writes changed `Linux.*` attributes, preserves last-known values when collection is
unavailable, and sets the Linux OS role only when WUG has no OS classification. The scan timestamp
changes on each successful collection. Shared performance monitors replace host-specific naming;
old host-named monitors/assignments remain untouched and must be reviewed before manual removal.
Existing shared Linux active monitor commands are refreshed from the validated definitions.

**Dashboard:** `Output\Linux-Compliance-Dashboard.html` (`-Action Dashboard`).

---

## NVIDIA GPU

Discovers NVIDIA GPUs on Linux hosts by running `nvidia-smi` over SSH. `PushToWUG` creates a shared **GPU Health** SSH active monitor, per-GPU and host-wide SSH performance monitors, and `NVIDIA.*` inventory device attributes, and sets the device OS role to `Linux` when WUG has none.

**What you need:** An SSH account on each GPU host. It needs no root or sudo. WUG SSH credentials are username/password, so allow password login for that account (for example with an `sshd_config` `Match User` block).

### Step 1 — Save credentials to vault
```powershell
.\Setup-NvidiaSmi-Discovery.ps1 -Target '192.168.75.82' -Action None
# Follow prompts; saved as NvidiaSmi.Ssh (Username, Password, Port)
```

### Step 2 — Test run
```powershell
# Runs every monitor command over SSH and reports the results; changes nothing in WUG
.\Setup-NvidiaSmi-Discovery.ps1 -Target '192.168.75.80','192.168.75.82' -Action Validate -NonInteractive

# Create/update the WUG devices, monitors, and attributes
.\Setup-NvidiaSmi-Discovery.ps1 -Target '192.168.75.80','192.168.75.82' -Action PushToWUG -NonInteractive
```

### Step 3 — Schedule
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider NvidiaSmi -Target '192.168.75.80','192.168.75.82' -Action PushToWUG -UseSystemVault -SkipVaultPopulate -TriggerType Daily -TimeOfDay '02:00' -RunNow
```
A scheduled `PushToWUG` keeps the attributes current (only changed values are written), assigns the per-GPU monitors to GPUs that are added later, and records failures such as an NVML driver/library mismatch in `NVIDIA.Status`.

**Dashboard:** `Output\nvidiasmi-dashboard-gpu.html` (`-Action Dashboard`)

---

## Common Operations

### View all registered tasks
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Show
```

### Remove a task
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Remove 'DiscoverySync-Azure'
```

### Manually trigger a task
```powershell
Start-ScheduledTask -TaskName 'DiscoverySync-Proxmox' -TaskPath '\WhatsUpGoldPS\'
```

### View the latest log for a provider
```powershell
Get-ChildItem 'C:\ProgramData\WhatsUpGoldPS\Output\logs' | Where-Object Name -Like 'DiscoverySync-Azure*' | Sort-Object LastWriteTime -Descending | Select-Object -First 1 | Get-Content
```

### Verify vault credential is saved
```powershell
# Dot-source DiscoveryHelpers, then:
. .\DiscoveryHelpers.ps1
Set-DiscoveryVaultScope -Scope LocalMachine
Get-DiscoveryCredential -Name 'Azure.f7b2ef38-....ServicePrincipal' -ShowRedacted
```

### Schedule hourly instead of daily
```powershell
.\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Proxmox -Target '192.168.1.30' -AuthMethod Token -Action Dashboard -UseSystemVault -SkipVaultPopulate -TriggerType Hourly -RepeatIntervalMinutes 60
```

### Re-run all providers as a batch
```powershell
$providers = @(
    @{ Provider='Azure';            Target='<tenant-id>';    Extra=@{} }
    @{ Provider='AWS';              Target='all';            Extra=@{} }
    @{ Provider='Proxmox';          Target='192.168.1.30';   Extra=@{ AuthMethod='Token' } }
    @{ Provider='LoadMaster';       Target='192.168.1.103';  Extra=@{ AuthMethod='ApiKey' } }
    @{ Provider='WindowsAttributes';Target='192.168.75.33';  Extra=@{} }
    @{ Provider='CiscoWLC';         Target='192.168.75.33';  Extra=@{} }
    @{ Provider='CUCM';             Target='192.168.75.33';  Extra=@{} }
)
foreach ($p in $providers) {
    $args = @{
        Mode              = 'Provider'
        Provider          = $p.Provider
        Target            = @($p.Target)
        Action            = 'Dashboard'
        UseSystemVault    = $true
        SkipVaultPopulate = $true
        RunNow            = $true
    }
    foreach ($k in $p.Extra.Keys) { $args[$k] = $p.Extra[$k] }
    & .\Register-DiscoveryScheduledTask.ps1 @args
}
```

### Copy dashboards to WUG web console
```powershell
# Run on WUG server (or specify UNC path from here):
.\Copy-WUGDashboardReports.ps1 -SourcePath 'C:\ProgramData\WhatsUpGoldPS\Output' -Register -TriggerType Hourly -RepeatIntervalMinutes 30 -RunNow

# Remote WUG server via UNC:
.\Copy-WUGDashboardReports.ps1 -SourcePath 'C:\ProgramData\WhatsUpGoldPS\Output' -Destination '\\wugserver\c$\Program Files (x86)\Ipswitch\WhatsUp\Html\NmConsole'
```

---

## Dashboard Output Locations

| Provider | Dashboard File |
|----------|---------------|
| Azure | `Output\Azure-Dashboard.html` |
| AWS | `Output\AWS-Dashboard.html` |
| Proxmox | `Output\Proxmox-Dashboard.html` |
| LoadMaster | `Output\LoadMaster-Dashboard.html` |
| WindowsAttributes | `Output\WindowsAttributes-Dashboard.html` |
| WindowsDiskIO | `Output\WindowsDiskIO-Dashboard.html` |
| CiscoWLC | `Output\summary\dashboards\wireless-dashboard-index.html` |
| CUCM | `Output\CUCM-PhoneInventory.html` |
| HyperV | `Output\HyperV-Dashboard.html` |
| VMware | `Output\VMware-Dashboard.html` |
| Nutanix | `Output\Nutanix-Dashboard.html` |
| F5 | `Output\F5-Dashboard.html` |
| Fortinet | `Output\Fortinet-Dashboard.html` |
| Docker | `Output\Docker-Dashboard.html` |
| Bigleaf | `Output\Bigleaf-Dashboard.html` |
| GCP | `Output\GCP-Dashboard.html` |
| OCI | `Output\OCI-Dashboard.html` |
| NvidiaSmi | `Output\nvidiasmi-dashboard-gpu.html` |
| Linux | `Output\Linux-Compliance-Dashboard.html` |

All dashboards embed an `Updated:` timestamp in the header, refreshed on every run.

---

## Vault Key Reference

| Provider | Vault Key(s) |
|----------|-------------|
| Azure | `Azure.<TenantId>.ServicePrincipal` |
| AWS | `AWS.Credential` |
| Proxmox | `Proxmox.<host>.Token` or `Proxmox.<host>.Credential` |
| LoadMaster | `LoadMaster.<host>.ApiKey` or `LoadMaster.<host>.Credential` |
| Windows | `Windows.WMI.Credential.1`, `Windows.WMI.Credential.2`, ... |
| CiscoWLC | `CiscoWLC.Snmp` |
| CUCM | `CUCM.Snmp` |
| GCP | `GCP.ServiceAccount` |
| OCI | `OCI.Config` |
| NvidiaSmi | `NvidiaSmi.Ssh` |
| Linux | `Linux.Ssh` (or `-SshCredentialName`) |
| Others | Set via `Setup-<Provider>-Discovery.ps1 -Action None` |

---

*For the full guided interactive experience, run `.\Start-WUGDiscoverySetup.ps1` from an elevated prompt.*
