# WhatsUpGoldPS Release History
## 0.1.23 - 2026-12-29

Changes since the published v0.1.22 release include discovery and scheduling
improvements, inventory and interface reporting, experimental migration tools,
connection security, and API and test-harness fixes.

### Discovery helper modernization

* **Dashboards and reporting** -- Fixed dashboard publication paths; expanded the multi-provider runner to use native setup dashboards and redacted plans rather than placeholder targets. Reporting does not publish dashboards to a local WUG installation by default. Added explicit account, tenant, project, host, and region selection where needed.
* **Shared WUG synchronization** -- Reused library, credential, device-matching, assignment, inventory, and group helpers instead of repeating provider-specific lookup/create loops. New and existing devices are separated before creation; paginated pre-checks prevent duplicate assignments, unchanged inventory is preserved, and failed reads stop rather than pretending resources are absent.
* **Scheduling and first-time setup** -- Brought Provider and Runner task paths into closer alignment, including signed wrappers, encoded commands, and immediate runs. Forwarded custom API ports, subscription/region choices, SNMP profiles, UniFi options, and ConfigDrift commands/policies; preserved delimiter-containing arguments and task vault scope. Wizard and scheduled runs now propagate emitted errors instead of reporting false success.
* **Provider push safety** -- Expanded explicit strict runner pushes and preflight checks across cloud, hypervisor, network, Linux, GPU, and Windows helpers. F5/Fortinet gained authenticated inventory and monitor validation; LoadMaster gained separate service identities, ownership matching, explicit provisioning, and guarded health reconciliation. Existing credentials are reused, not automatically rotated.
* **Azure** -- Added complete-inventory and metric/budget validation, safe REST pagination, subscription visibility confirmation, OAuth credential-backed owned-device provisioning, and strict setup/runner/scheduler entrypoints. Isolated WUG tests verified active polling, real performance samples including zero, readback, and zero-write reruns.
* **Proxmox** -- Added pinned HTTPS discovery and credential-backed PowerShell monitors without embedded API tokens. Stable VM UUIDs and container identity tags define owned logical devices; guest polls resolve the current node and verify identity before and after collection. Migration, replacement, missing, and ambiguous identity cases fail closed rather than polling the wrong guest.
* **Shared SNMP profiles** -- Cisco WLC, CUCM, and Network Neighbors can share multiple named v1/v2c/v3 vault profiles without rewriting legacy entries. Network Neighbors gained v3 discovery, context forwarding, and explicit WUG protocol validation; the SharpSnmpLib authNoPriv construction was corrected.
* **OCI reporting and compatibility** -- Added subscribed-region enumeration, safer compartment/VNIC pagination, and region/config/profile forwarding for cost collection. OCI-only schedules can select PowerShell Core explicitly; the main module remains compatible with Windows PowerShell 5.1.
* **Regression coverage and release hygiene** -- Expanded offline provider, vault, scheduler, dashboard, identity, provisioning, and failure-path tests. Preserved UTF-8 BOM/CRLF compatibility and refreshed timestamped Authenticode signatures on all changed PowerShell files.

### Fixed
* **Scheduled-task E2E reporting** -- A zero failed-device count no longer triggers a false log failure. The test wrapper now propagates emitted discovery errors, and a failed test returns a nonzero process exit.
* **Device attribute requests and geolocation** -- Attribute creation and updates now send an explicit zero-length body for the query-parameter API endpoints, avoiding HTTP 411 from servers that require `Content-Length: 0`. The API helper and pinned HTTPS transport preserve explicit empty bodies while keeping an omitted or null body absent.
* **Master E2E results and failure status** -- The read-only module suite can return result objects to the master runner without changing its default standalone display. Missing scripts, empty results, and suite exceptions are reported as failures; single-result counts work on PowerShell 5.1, and an overall failure raises a terminating error after the report is written.
* **Discovery pre-checks and UniFi retries** -- Failed monitor-library pre-checks stop affected discovery pushes instead of being treated as missing entries. UniFi discovery handles rate limiting with bounded retries, including pinned-request failures and `Retry-After` responses.
* **Discovery credential/export failures** -- Azure credential tests use uniquely named temporary credentials, selected-vault connections, and verified cleanup; their create/read/delete lifecycle was tested against WUG. Cisco WLC exports bind inventory to the controller, require ownership markers, validate monitor definitions and assignment readback, and reject failures rather than silently succeeding. Both actions are schedulable with explicit approval; WLC provisioning remains unverified against live controller inventory. Device-template and active-monitor creation no longer retry transient or network failures automatically.
* **LoadMaster SubVS discovery** -- Distinguish SubVS entries returned alongside parent services and account for SubVS entries in parent server counts. An isolated disabled service and its real server verified discovery and device planning against a live LoadMaster; the fixture was removed afterward.
* **Network-neighbor SNMP loading** -- BGP, EIGRP, CDP and LLDP helpers load the complete SNMP module instead of isolated functions with missing private dependencies. Shared SNMPv2 and v3 profiles authenticated to live devices. A live switch returned four LLDP neighbors whose names and ports matched raw SNMP data; discovery also generated the expected table monitor. WLC and CUCM profile resolution was checked without live controller or CUCM discovery.
* **Discovery parity options** -- Forward validated cloud unit prices and ConfigDrift WUG-group targets; expose safe provider-specific actions and explicitly approved one-time baseline updates.
* **Windows discovery tuning** -- Forward cluster counters, SQL filters, inventory attributes and disk settings through the wizard, runner and scheduler.
* **Scheduled exports** -- Added CSV to the wizard's scheduled action choices.
* **Network discovery options** -- Forward neighbor protocol, SNMP port and optional SSH settings, plus Redfish walk controls, through the wizard and both scheduling modes.
* **Linux discovery options** -- Forward the SSH vault entry, connection settings, disk and patch thresholds, and allowed ports through the wizard, runner, and scheduling modes.
* **LoadMaster reporting** -- Use native setup reporting in the runner, support multiple reporting targets with separate vaulted credentials and stable per-host dashboards, and retain single-host runner push safeguards.
* **Cloud reporting options** -- Forward AWS/Azure cost report settings and Azure quota locations, metric timespan, and performance-monitor limits through the wizard, runner, and scheduler.
* **ConfigDrift options** -- Forward SSH vault and connection settings, ignore patterns, and explicitly selected golden-baseline mode through the wizard, runner, and scheduler.
* **Certificate scheduling options** -- The wizard, Provider schedules, and Runner schedules now forward WUG-device targeting, TLS ports, connection timeout and expiry thresholds.
* **Scheduled AWS scope and push defaults** -- Runner and runner schedules accept `-AWSRegion`; direct provider schedules default to Dashboard rather than pushing without an explicit action. Updated the WUG action example to avoid the blocked legacy Proxmox push.
* **Discovery wizard scheduling safeguards** -- Dashboard-only scheduling is now the default; WUG pushes require an explicit action and invalid choices are rejected. Elevated registration refuses to create CurrentUser-vault tasks under a different Windows account.
* **Discovery wizard advanced workflows** -- Added Azure visibility/OAuth credential selection, Proxmox certificate pins/REST credential selection, GCP OAuth credential selection, per-appliance LoadMaster credentials, UniFi Protect/key-storage acknowledgement/device limits, ConfigDrift profile/commands/policies/store, and Fortinet required-resource settings. Tests and direct/elevated schedules share the selected options; elevated arguments preserve quotes, arrays and vault scope without serializing credentials. OCI tests and reporting schedules use PowerShell 7, with explicit reporting/skip choices when other providers push. Missing prerequisites, failed discovery tests and failed elevated registration cannot report a successful push setup.
* **GCP scheduled inventory and identities** -- Non-interactive scans reject incomplete project enumeration before export, validate gcloud token responses, and keep same-named resources in different projects or forwarding-rule regions separate. Opt-in strict runner and provider pushes reuse an existing WUG OAuth2 REST credential and check ownership, monitor definitions and assignments. OAuth refresh and live API behavior require independent verification; legacy direct pushes still use a short-lived token.
* **OCI scheduling host** -- OCI-only provider and runner tasks can opt into PowerShell 7 using `-UsePowerShellCore`; immediate runs use the same host and propagate its exit status. Provider scheduling also forwards `-OCIRegion`. Regional discovery and scheduling have offline coverage; live Oracle behavior and strict push remain unverified.
* **OCI subscribed-region reporting** -- `-Region all` (or scheduled `-OCIRegion all`) scans all ready subscribed regions and fails before exporting if regional enumeration fails. Visibility remains limited by OCI permissions; strict WUG push is still blocked.
* **OCI cost query scope** -- Cost collection now forwards the selected region, config file and profile instead of querying the SDK defaults and labeling the results as another region.
* **OCI VNIC inventory safety** -- Strict regional discovery rejects failed or malformed VNIC lookups instead of reporting incomplete addresses; secondary interfaces are no longer mistaken for a missing primary interface.
* **Proxmox credential-backed provisioning** -- Opt-in strict setup, runner and scheduled pushes create owned logical devices and PowerShell monitors using an existing WUG REST credential. Pinned TLS, complete inventory and persistent guest identities are required; token-bearing legacy pushes and shared sync remain blocked. Monitor definitions contain no API tokens.
* **Proxmox migration-safe polling** -- Guest monitors resolve the current node at poll time and verify the expected VM UUID or container identity tag before and after collection. Missing/reused identities, ambiguous inventory and migration during a poll fail closed; rediscovery after migration preserves device and monitor definitions.
* **Proxmox monitor preflight** -- Exact ownership, credential assignment, monitor classes/scripts/credential support and assignments are validated before writes and read back afterward. Conflicts stop provisioning rather than adopting existing devices or overwriting monitors.
* **Azure strict inventory** -- Non-interactive scans reject duplicate, malformed and unsupported subscription-level resource IDs and fail if subscription-wide inventory cannot be read, rather than silently returning a partial resource-group inventory. Empty subscription-wide lists remain valid. Permission visibility is still not provable.
* **Azure strict metric validation** -- Strict push discovery fails if metric enumeration, validation, or the WUG poll-pattern probe fails instead of silently dropping or accepting unverified metrics. Isolated WUG performance polling verified numeric-zero samples.
* **Azure strict budget validation** -- Strict push discovery fails on budget enumeration errors or invalid and duplicate budget identities rather than returning an incomplete plan.
* **Azure REST pagination safety** -- Empty pages no longer terminate enumeration prematurely. Repeated, failed or cross-origin continuation pages fail without returning partial results or forwarding the bearer token to another host.
* **Azure strict WUG provisioning** -- Opt-in setup, runner and scheduled pushes group monitors by full resource or budget identity, validate the selected OAuth credential, device ownership, monitor definitions and assignments, and verify changes by readback. Explicit tenant/subscription scope and operator visibility confirmation are required.
* **Azure legacy push safety** -- Non-strict legacy pushes and generic shared sync remain blocked; the strict path does not adopt production devices or overwrite conflicting monitors.
* **Cloud inventory and Proxmox push safety** -- Scheduled Azure and OCI reporting rejects failed inventory enumeration instead of exporting partial plans; Azure rejects missing or ambiguous subscription filters, and OCI resource pagination rejects invalid or repeated pages. Strict Proxmox provisioning does not adopt or modify legacy monitors with embedded tokens.
* **Scheduled Proxmox inventory** -- Non-interactive scans reject failed or malformed required topology lists, duplicate identities and missing targets before exporting a partial plan. Strict push also rejects failed metric probes; reporting probes remain best-effort and permissions can still hide resources.
* **LoadMaster runner push** -- Explicit password-authenticated runner pushes now use the existing safe provisioning and reconciliation path with a selected WUG REST credential ID; scheduled runners forward the same settings. Operators must verify the credential, and failures can leave partial resources.
* **Scheduled Network Neighbors discovery** -- Non-interactive runs now fail when any requested target or SNMP protocol failed, rather than reporting a successful partial scan. Empty tables remain valid.
* **Shared SNMP profiles** -- Cisco WLC, CUCM and Network Neighbors can reuse named v1/v2c/v3 vault profiles without migrating legacy entries. Network Neighbors discovery supports v3 context, authentication and privacy; WUG credential creation rejects unsupported protocol combinations. Live tests covered v2c and SHA/AES128 v3 authentication and populated LLDP inventory with v2c, but not live WLC/CUCM discovery or populated BGP, EIGRP or CDP tables.
* **Discovery scheduling and vault safety** -- Scheduled task wrappers fail on emitted discovery errors and preserve output paths containing commas or semicolons. The wizard uses the FortiGate vault name and collects WLC/CUCM SNMP credentials even when testing is skipped. SNMP version mismatches no longer delete saved WLC/CUCM credentials. Runner schedules and direct runner calls accept provider-specific API ports.
* **Discovery wizard and scheduled tasks** -- The wizard collects GCP key-file paths, preserves Azure tenant and subscription selection, forwards custom API ports, and treats emitted test errors as failures. NvidiaSmi accepts both wizard-created credentials and existing SSH vault bundles. Scheduled provider pushes use available strict completeness checks; `-RunNow` uses the task's vault scope.
* **UniFi incomplete monitor plans** -- A WUG push stops before changes when a site exceeds its per-device monitor limit. Set `-UniFiMaxDevicesPerSite` on Provider or Runner schedules to raise the limit; reporting remains available.
* **Scheduled ConfigDrift profiles** -- Provider and runner schedules now forward the vendor profile, collection commands, policy packs and baseline store, including commands containing separators. Linux and generic profiles require commands at registration.
* **Cisco WLC SNMPv1 discovery** -- Setup and direct provider table queries now use standard walks for SNMPv1 instead of unsupported bulk walks. Direct provider SNMPv3 requests fail explicitly; use the setup helper for v3.
* **Discovery runner output collisions** -- Master plans, test reports and scheduled-task logs now use unique IDs, preventing separate runs in the same second from overwriting one another.
* **Vendor regression fixtures** -- Updated offline F5 and Fortinet library fixtures and preflight-order assertions to reflect strict monitor validation.
* **Reporting-only dashboard deployment** -- Runner reporting no longer publishes native dashboards or web configuration to a local WUG installation. Setup helpers retain their standalone behavior and offer `-SkipDashboardDeployment`.
* **Proxmox runner reporting** -- Reporting uses the native setup dashboard and redacted plan exports with the target's vaulted token. The runner restores TLS settings after Proxmox discovery; strict push is opt-in with a pinned endpoint and selected WUG REST credential.
* **Hypervisor runner reports** -- Hyper-V, Nutanix and VMware reporting now use their provider setup scripts and native dashboards. VMware defaults to REST collection instead of requiring PowerCLI; existing opt-in strict pushes remain unchanged.
* **AWS and Bigleaf runner reports** -- Reporting now uses each provider's setup helper and native dashboard. AWS defaults to REST collection instead of requiring AWS.Tools modules and correctly reads regions from device-plan hashtables; strict opt-in push dispatch is unchanged.
* **OCI vault and runner reporting** -- Setup now honors the saved OCI config and profile, or resolves tenancy from the selected profile. The runner and scheduler forward an explicit tenancy and optional region; OCI runner push remains blocked and current Oracle modules require PowerShell Core.
* **Azure runner reporting** -- Explicit tenant and optional subscription selection now use the REST setup helper and tenant-specific vault credential instead of a placeholder and Az modules. Scheduled runner arguments are forwarded; strict Azure runner push is opt-in with an explicit tenant/subscription, selected WUG OAuth credential, and visibility confirmation.
* **GCP runner reporting** -- The runner now uses explicit project IDs and the GCP setup helper instead of a placeholder target without credentials. Scheduled runner reporting forwards projects through both task wrappers and `-RunNow`.
* **OCI nested inventory and primary VNICs** -- OCI compartment discovery now requests the tenancy subtree, follows pages safely, and honors region overrides in dashboards. Compute discovery checks later VNIC-attachment pages and does not carry a secondary interface's address onto the primary interface. Coverage remains limited by permissions and the selected region; strict runner push remains blocked. Tests use mocks; Oracle's OCI PowerShell modules require PowerShell Core.
* **LoadMaster explicit WUG provisioning** -- Password-based `PushToWUG` and `DashboardAndPush` use explicitly selected WUG REST credentials, verify device ownership and monitor definitions, create managed health assignments disabled, and reconcile from refreshed inventory. Isolated WUG testing verified creation, idempotent reruns, reconciliation preview, and cleanup. Failures can leave partial resources; legacy interactive and shared push paths remain blocked.
* **LoadMaster read-only WUG matching** -- `MatchWUGDevices` compares proposed devices against accessible WUG names and ownership attributes, rejecting conflicts and incomplete reads without changing WUG. Missing matches alone do not authorize creation.
* **LoadMaster separate-device planning** -- `PlanWUGDevices` previews stable appliance, VS, SubVS, and real-server identities, keeping services with shared addresses separate and rejecting inconsistent plan identities. It does not contact WUG or claim existing devices.
* **LoadMaster SubVS real-server inventory** -- Discovery matches SubVS real-server performance statistics reported under the top-level VS, requiring an unambiguous server index and matching address and port. A live WUG test recorded a backend connection sample matching the appliance and removed its temporary resources. These are real-server metrics, not SubVS aggregate metrics: the tested appliance did not return a SubVS entry in its VS statistics. Missing or inconsistent SubVS real-server counts and unsupported nested hierarchies are reported as inventory issues so reconciliation stops.
* **LoadMaster SubVS performance visibility** -- Missing or ambiguous SubVS aggregate statistics now produce an explicit warning and `LoadMaster.PerformanceSource = Unavailable` instead of an unexplained zero monitor count. Genuine per-SubVS REST statistics remain supported; regressions reject parent-VS substitution, duplicate SubVS rows and non-finite metrics while preserving health checks. Live HTTPS traffic incremented parent and backend counters, but neither REST v1 nor v2 exposed a SubVS statistics row. On firmware `7.2.64.0.64abfcf.DEV`, standard system SNMP GETs succeeded and left the agent running; a GET for B100-MIB `numServices` (`1.3.6.1.4.1.12196.13.0.2.0`) timed out and the `snmpd` process disappeared. Reapplying unchanged SNMP settings in the UI restored the agent and system GET responses. Further vendor-MIB probing was stopped; SubVS SNMP counters remain unverified pending appliance remediation. Temporary services were removed.
* **Discovery push device and library preflight** -- The shared F5 and Fortinet push workflow now searches every device-result page, rejects ambiguous or incomplete matches before WUG writes, and rechecks absent devices before creation. Strict monitor-library reads reject incomplete pages and entries with missing or invalid identities; reused REST definitions must match their class and all expected properties before writes.
* **LoadMaster health-state testing** -- Isolated WUG REST monitor assignment tests showed that reported status can lag enablement changes. Discovery plans retain desired assignment state and observed health for Up, Down, Disabled, and Unchecked VS, SubVS, and real servers, including through exports. Scheduled reconciliation can lag or remain stale when a task fails.
* **LoadMaster assignment ownership** -- Service health plans carry stable ownership markers, and a helper can opt already marked assignments out or back in without changing their enabled state. Manual and scheduled reconciliation check fresh, issue-free inventory, ownership, monitor definitions, and assigned REST credentials before updating enablement; an isolated live WUG test verified manual opt-out and cleanup.
* **LoadMaster health-inventory diagnostics** -- Discovery records and exports detected missing lists, unverifiable or ambiguous identities, unknown states, and inconsistent real-server counts instead of leaving skipped health items distinguishable only through warnings. A zero issue count is not proof of inventory completeness.
* **UniFi WUG device reconciliation** -- Reuse a uniquely named existing device when its WUG address differs from the UniFi-reported address, and fail on ambiguous names. Paged assignment prechecks prevent duplicate monitor assignments.
* **UniFi Network monitor plans** -- Corrected the connected-client URL and duplicate site/device monitor keys. Empty radio collections no longer generate radio retry monitors on non-wireless devices.
* **UniFi discovery on PowerShell 5.1** -- Replaced the TLS certificate callback that failed on a worker thread and added bounded retries for UniFi HTTP 429 responses.
* **Clustered Hyper-V VM checks stayed on the old owner after migration** -- Cluster VM status, CPU, and memory now resolve resource GUID ownership through parallel, bounded WMI probes on every poll and fail explicitly when ownership cannot be resolved. No-IP clustered VMs use a stable WUG assignment host across rediscovery, without copying guest inventory onto it. Distinct `HyperV - Cluster VM ... [GUID]` names avoid silently reusing legacy static-owner scripts; existing monitors are left for explicit review. Live validation covered both migration directions and automatic recovery after a failure simulated only on a temporary VM resource, not a host outage.
* **Hyper-V monitor plans contained descriptions but no executable checks** -- Host monitoring now uses native VMMS/ClusSvc service checks and WMI CPU, available-memory (MB), and disk-free (%) counters. GUID-specific VM status and averaged vCPU scripts authenticate WMI explicitly using the device's Windows credential; VM memory reports MB. The setup accepts an external `-HyperVCredential`, assigns a reused Windows credential before synchronization, avoids rescanning cluster siblings, matches existing hosts by address or exact identity, and fails explicitly on synchronization errors. Cluster sibling resolution now uses the real `Address` field, named VM roles no longer produce phantom duplicate VMs, and WMI fallback collects actual VM CPU/memory inventory rather than fake zeros. Local Hyper-V RSAT is optional. `Add-WUGActiveMonitor` adds opt-in `-PowerShellScriptImpersonateFlag` (default 0, unchanged).
* **Docker discovery failed on empty hosts and omitted their address** -- Empty Docker API arrays are now enumerated correctly instead of becoming a phantom container that aborts discovery. Host and container items carry `Docker.HostIP`, and the setup keeps a one-item host plan as an array on PowerShell 5.1. Anonymous monitors no longer try to create an unused REST credential with an empty password, which WUG rejects. The memory-usage monitor is now truthfully named `Memory Usage` and documented in bytes rather than incorrectly claiming CPU usage; legacy misnamed monitors are left untouched for manual review.
* **Proxmox cluster inventory overwrote node classification** -- When the API entry point and a physical node resolve to the same WUG device, inventory is now merged and synchronized once. Node identity takes precedence over cluster identity, cluster-only facts are retained, and repeat runs no longer alternate the same attribute between `Node` and `Cluster`.
* **Discovery reruns recreated performance monitors and rewrote unchanged inventory** -- Shared WUG sync now pre-checks both monitor libraries, creates each missing performance monitor once, and assigns only missing IDs after reading all assignment pages. Failed reads prevent assignment rather than being treated as an empty list. Inventory is merged per device and only changed, nonempty values are written; null/blank values preserve last-known inventory, zero/false remain valid, and written/unchanged/failed counts are reported. Proxmox and Docker now refresh existing device attributes and pre-check assignments. VMware and Hyper-V no longer write attributes twice or copy a no-IP guest's inventory onto its host. `Set-WUGDeviceAttribute` now uses paginated lookups so attributes beyond the first page are updated rather than duplicated.
* **Linux SSH command failures could look healthy** -- Failed `systemctl` calls no longer turn into zero failed units or `OK`, and missing/zero/future package timestamps no longer become misleading patch ages. Collection records systemctl availability and reports unavailable data as Unknown. Unsupported reboot checks remain unknown instead of reporting no reboot needed. Disk commands validate numeric usage and use explicit numeric awk comparisons. The Linux setup also no longer overwrites its typed WUG login parameter with the SSH credential API response (PowerShell variable names are case-insensitive), which prevented credential resolution on pushes.
* **Adding more than about 25 devices to a group failed and left the group partly populated** -- `POST /device-groups/{id}/devices/-` returns HTTP 500 somewhere between 25 and 50 device ids, after having already applied part of the batch. Measured on a live server: 25 ids succeeded, 50 and 83 both failed with one device applied. `Sync-WUGDiscoveryDeviceGroup` now sends ids in batches of 25, reports each failed batch, and re-reads the group to report the number actually added. Adding 83 devices in one call now succeeds.
* **Existing monitors were never detected, so discovery tried to recreate them** -- The monitor pre-check in the discovery setup scripts called `Get-WUGActiveMonitor -Search <name>` and matched on `.name`. That call returns device monitor *assignments*, which have no `.name` property at all, so the match never succeeded. Verified against a live server: searching for `Ping` returned 88 assignment rows and zero name matches, while the monitor library contains `Ping` with id 2. The practical effect was that `$existingActiveNames` stayed empty, every run attempted to recreate monitors that already existed, and devices could end up with no monitors assigned. The same call was also used for the Azure reconciliation pass and for recovering the id of a monitor the API reported as already existing, so neither of those worked either. `Get-WUGPerformanceMonitor -Search` returns the right shape but silently omits system and core monitors, missing four of five sampled built-ins. All of these now read the monitor library once through the new `Get-WUGMonitorLibraryMap` helper.
* **MSCluster group refresh silently disabled on reruns** -- The group type check compared against `static_group`, but the API accepts that value only as a *filter*; it reports the type back as `static`. The comparison could never succeed, so a second run treated the existing group as invalid and fell back to refreshing each device individually.
* **Signed files silently losing a character** -- `Set-AuthenticodeSignature` truncates one character from the last line of code in any file saved with bare LF line endings, because it assumes CRLF when locating the signature block. The loss accumulated with every signing run: the end-of-script comment in `Setup-CUCM-Discovery.ps1` had eroded from `above)` to `ab` across successive commits. All PowerShell files are now normalized to CRLF, and the damaged lines in `Setup-AWS-Discovery.ps1`, `Setup-Azure-Discovery.ps1`, `Setup-CUCM-Discovery.ps1`, `DiscoveryProvider-CUCM.ps1`, and `Start-WUGDiscoveryWizard.ps1` have been restored.
* **NVIDIA GPU discovery failed when creating performance monitors** -- `Setup-NvidiaSmi-Discovery.ps1` called `Add-WUGPerformanceMonitor` with `-Description`, `-SshScriptOption`, `-SshLineEndCharacter` and `-UseDeviceSshCredential`, none of which exist, so parameter binding failed before any API call. It also created a same-named library monitor per device, which WUG rejects as a duplicate on the second host. The push now follows the shared pattern: it creates or reuses the WUG SSH credential, resolves or creates the device, creates each GPU monitor once in the library (`RdcSSH:CredentialID -1`, so it uses the device credential), and assigns it only where not already assigned. A rerun reports everything as already assigned. `Add-WUGPerformanceMonitor` gained an optional `-Description` parameter.

  Every monitor command is now run over SSH on each host before anything is created (also available on its own as `-Action Validate`), and only the commands that return a number are created. Results distinguish OK, Partial, NotReported (nvidia-smi printed `N/A` or `[Not Supported]`), UnknownField, NvidiaSmiError (for example an NVML driver/library mismatch) and SshError. Inventory output now shows `N/A (reported by nvidia-smi)` rather than a value that looked like a failed lookup. The awk programs use only POSIX features under `LC_ALL=C` and produce identical results under gawk, mawk, nawk and busybox awk. When no GPU reports a number, they exit 3 with no output, so WUG shows a failed poll rather than a fabricated 0.
* **Discovery device creation reported "no device ID" for devices it had just created** -- `Add-WUGDeviceTemplate` returns only the errors/warnings list whenever WUG reports any (for example an unknown primary role), which discards `idMap`. `Resolve-WUGDiscoveryTargetDevice` now shows those messages and looks the device up again.
* **Duplicate API error output** -- `Get-WUGAPIResponse` no longer calls `Write-Error` and then throws the same message. A single failed request now surfaces one error record instead of two stacked red blocks (one from `Get-WUGAPIResponse` and one from the calling function).
* **Empty Redfish collections counted as one member** -- `Get-RedfishMembers` returned `@($list.Members)`, and `@($null).Count` is 1 in PowerShell, so a collection reporting `Members@odata.count: 0` was counted as containing one item. A controller with no logical drives reported a volume count of 1 and produced a Volume Health monitor for a volume that does not exist. Nulls are now filtered out.
* **REST API monitor comparisons used the wrong property name** -- A `ComparisonList` entry must carry `CompareValue`; `Value` is accepted by the API, stored, and then ignored, leaving the monitor permanently down with no error anywhere. The Redfish provider now builds comparisons through a single helper so the name cannot drift, and the working form is `{"JsonPathQuery":"['Status']['Health']","AttributeType":1,"ComparisonType":3,"CompareValue":"OK"}`. Entries are *down* conditions, so this reads "report down when health is not OK". Nested and array-indexed paths such as `['PowerSupplies'][0]['Status']['Health']` were both confirmed working against a bogus-path control.
* **Silent discovery lookup failures** -- Empty `catch` blocks around monitor, device, and credential lookups in the AWS, Azure, Bigleaf, Docker, GCP, LoadMaster, Nutanix, NvidiaSmi, OCI, and Proxmox discovery scripts now report the failure. Previously a failed lookup was indistinguishable from "not found", so the script could create a duplicate or silently skip assigning monitors.

### Added
* **WUG certificate trust and connection status** -- `Test-WUGCertificatePin`, `Get-WUGTrustedCertificate`, and `Remove-WUGTrustedCertificate` inspect and manage scoped HTTPS leaf-certificate pins. `Connect-WUGServer` supports explicit pinning or interactive trust enrollment; `Get-WUGConnectionStatus` reports a secret-free connection snapshot.
* **SNMP inventory and history** -- Added monitored-device SNMP system and ENTITY-MIB collection, hardware/firmware and explicitly classified OT reports, CSV/JSON exports, snapshots, comparisons, and a scheduled-run entry point. Optional custom-attribute synchronization supports preview and read-back verification. Native WUG inventory fields are not written; the scheduled-run entry point does not register a Windows task.
* **Read-only UniFi end-to-end tests** -- Exercise live Network and optional Protect discovery, monitor endpoints and numeric values, redacted exports, and dashboard generation without WUG writes.
* **UniFi Protect discovery** -- Opt-in Protect inventory and controller-assigned device health monitor plans use the existing Network key or a separately vaulted Protect key. Live WUG validation covered device assignments and active polling; performance sample collection has not yet been verified.
* **Linux command validation and reusable monitors** -- `Setup-Linux-Discovery.ps1 -Action Validate` runs the exact planned commands over SSH without changing WUG. Pushes validate with password authentication before provisioning; valid unhealthy health responses remain eligible to alert, while failed/empty/malformed commands are excluded. Performance monitors are shared by command or mount point rather than hostname. Existing shared health commands are refreshed after validation, Linux OS classification fills only unset roles, and legacy host-named monitors are left untouched for manual review.
* **NVIDIA GPU status & availability monitor and per-GPU metrics** (`Setup-NvidiaSmi-Discovery.ps1`) -- A shared SSH active monitor, `GPU Health`, is up only when nvidia-smi initializes, no GPU reports lost, `ERR!` or requires reset, and nvidia-smi sees every NVIDIA display/3D controller on the PCI bus (read from sysfs, so `lspci` is not needed). Otherwise it is down and its output gives the reason. It compares against the PCI bus rather than a fixed count, so one library monitor serves any host. A host where SSH works but nvidia-smi fails is now added with GPU Health only, rather than skipped, so the fault raises an alert. The core metrics (utilization, memory utilization, VRAM used %, temperature, power draw) are now per GPU (`GPU0 ...` through `GPU3 ...`, set by `-MaxGpuCount`) using `nvidia-smi -i <index>`, and each host is assigned only the indexes it has. The other metrics stay host-wide. `Add-WUGActiveMonitor` gained an optional `-Description` parameter.
* **NVIDIA GPU device attributes and OS role** (`Setup-NvidiaSmi-Discovery.ps1`) -- PushToWUG now writes GPU inventory to WUG device attributes under `-AttributePrefix` (default `NVIDIA`): `Status`, `GPUCount`, `GPUModels`, `TotalVRAM`, `DriverVersion`, `CudaVersion`, `HostOS`, `HostKernel`, `LastInventory`, and per GPU `GPU<n>.Model`, `.Serial`, `.UUID`, `.PciBusId`, `.VRAM`, `.VBIOS`, `.PowerLimit`, `.ComputeCapability`, `.PCIeLink`, `.ECCMode`, `.PersistenceMode`. Only changed values are written. Values we never got are left out, so an older good value isn't overwritten, while N/A values from nvidia-smi are written as `N/A (reported by nvidia-smi)`. On older drivers that reject a field, the fields are queried one at a time. When a host's nvidia-smi fails, `Status` shows the error and the last known GPU details are kept. The device OS role is set from `uname -s` (`Linux`, or `Unix` for BSD/Solaris/AIX) only when WUG has none. Use `-SkipDeviceAttributes` to turn this off.
* **Redfish (BMC) discovery** (`helpers/discovery/DiscoveryProvider-Redfish.ps1`, `helpers/discovery/Setup-Redfish-Discovery.ps1`) -- Discovers server hardware through the DMTF Redfish API on HPE iLO, Dell iDRAC, Lenovo XCC and Supermicro BMCs, and builds a WhatsUp Gold plan of component health checks, power draw, temperature and fan trends, plus 30 device attributes covering CPU, memory, storage, firmware and BMC identity. A ProLiant DL360 Gen9 produces 35 active and 23 performance monitors.

  The service is walked by default rather than read through the standard collections, because firmware does not always link its own components. Redfish 1.0 boards such as iLO 4 publish most of the tree through legacy `href` entries instead of `@odata.id`: a DL360 Gen9 exposes 3 `@odata.id` references on `Systems/1` against 17 `href` references, and processors, DIMMs and the array controller are reachable only through the latter. Following both styles takes the walk from 30 resources to 129 on the same machine. Vendor differences are held in one place by `Get-RedfishVendorProfile`, which supplies per-vendor extra paths and the type aliases that let `HpSmartStorageDiskDrive`, `Drive` and `PhysicalDrive` resolve to the same concept. The walk costs roughly two minutes per BMC and is the only fetch performed, so nothing is requested twice; `-NoDeepWalk` falls back to the standard collections in about twenty seconds and still enumerates drives directly.

  **Everything is a REST API monitor rather than WhatsUp Gold's native Redfish monitor type.** That was measured, not assumed. The native type resolved only four subsystems on iLO 4 -- system, chassis, temperature and fan -- and returned Unknown for processors, memory, disks and power supplies against every argument format tried (resource name, `@odata.id` path, drive location, CPU socket), each tested alongside a deliberately bogus argument as a control. The cause is visible in the walk: that firmware publishes those components as `HpMemory` and `HpSmartStorageDiskDrive` rather than standard Redfish schema types, and its power supplies carry no `@odata.id` to address at all. WUG's own discovery creates exactly the same four assignment types and no others on every iLO tested, which corroborates the limitation. REST API monitors read the JSON directly and so cover every component, including the aggregate `Processors.Status.HealthRollUp` and `Memory.Status.HealthRollUp` roll-ups that live on the system document and cost no extra request.

  Monitor URLs use the `%Device.Address` percent variable, so one library monitor serves every BMC of the same model. There is no closing percent: `%Device.Address%` does not expand, and a monitor written that way stays down -- verified by an otherwise identical literal-address monitor polling up alongside it.

  Authentication uses a REST API credential assigned to the device, so no `Authorization` header is stored in any monitor definition. Previously the base64 credential was visible in the monitor's custom-header field in the console.

  Schema variation is handled rather than assumed: iLO 4 reports fans as `FanName`/`CurrentReading`, leaf resources use `Status.Health` while component roll-ups use `Status.HealthRollUp`, a DIMM reports `DIMMStatus` instead of a Status block, a Manager exposes `State` but no `Health`, power draw sits at the top level instead of under `PowerControl`, and storage controller firmware is nested as `Current.VersionString`.
* **`Add-WUGActiveMonitor -Type Redfish`** -- Creates native Redfish health monitors (`COMPUTERSYSTEM`, `CHASSIS`, `CPU`, `MEMORY`, `DISK`, `VOLUME`, `PSU`, `FAN`, `TEMP`) through `-RedfishMonitorType`, with `-RedfishPropertyBag` for additional property bag entries. Retained as a module capability even though the discovery provider no longer uses it; the per-instance target is supplied through `Add-WUGActiveMonitorToDevice -Argument`, which the API accepts even though the console does not expose the field.
* **Shared discovery push helpers** (`helpers/discovery/DiscoveryHelpers.ps1`) -- `Connect-WUGDiscoveryServer`, `Get-WUGMonitorLibraryMap`, `Find-WUGDiscoveryDeviceMatch`, `Sync-WUGDiscoveryDeviceGroup`, and `Write-DiscoveryStats` replace logic that had been copied into each setup script. `Get-WUGMonitorLibraryMap` reads the whole library in one request instead of one request per monitor name, which measured roughly eleven times faster for only five names and removes the partial-failure mode; its `-AsObject` switch returns the full monitor so callers that compare property bags can use it as well. `Find-WUGDiscoveryDeviceMatch` reports whether the lookup itself failed, so a search error is no longer mistaken for "device does not exist".

  The MSSQL and Windows disk I/O scripts were deliberately left on `Get-WUGPerformanceMonitor -Search`. That call was measured returning complete results for prefix searches (110 of 110 for `MSSQ`, 60 of 60 for `MSCl`); it only omits the four built-in core monitors, which those scripts never create.
* **Interface grouping and dashboard workflow** (`helpers/interfaces/`) -- Added guided, credential-free profiles for collecting WUG interface status and traffic, with optional read-only SNMP enrichment, CSV review, local dashboards, readiness checks, and recoverable publishing. Operators can optionally create WUG navigation groups or schedule profile refreshes; previews and write operations honor `-WhatIf`/`-Confirm`.
* **Zabbix-to-WUG migration tools** (`examples/Import-ZabbixHostsToWUG.ps1`, `helpers/converters/`) -- Added a guided Zabbix 6.0-7.4 API workflow for selecting hosts, reviewing credential and monitor mappings, saving redacted plans, and approving WUG writes with a final `APPLY`. The separate offline SNMP template converter can generate profiles and supported monitor definitions. Both workflows are explicitly limited; unsupported requirements remain visible for review rather than being represented as a complete migration.
* **Additional discovery wizard providers** -- Added UniFi Network Controller, TLS certificate, configuration-drift, and network-neighbor discovery to the provider workflow, alongside the Linux monitoring integration. Provider-specific requirements and limits are documented in the discovery guide.

### Changed
* **Bundled SNMP and SSH dependencies** -- Updated bundled SharpSnmpLib to 12.5.12 and SSH.NET to 2026.0.1; the modules load bundled assemblies without runtime downloads. Windows PowerShell requires .NET Framework 4.7.1 or later for bundled SNMP and 4.6.2 or later for bundled SSH. SSH.NET no longer supports DSA keys and removes some legacy algorithms; older endpoints may need updated keys or configuration.
* **Automated checks and safe module tests** -- Added Windows PowerShell 5.1 parsing, UTF-8 BOM, export and Authenticode checks, plus offline connection, vault, push-guard, retry and bundled-dependency tests in GitHub Actions. Core module E2E tests are read-only by default; `-AllowWrites` is opt-in and intended only for a disposable server.
* **Per-provider device groups** -- Microsoft Failover Cluster and Proxmox discovery now place the devices they manage into a root-level static group named after the provider (`MSCluster-WhatsUpGoldPS`, `Proxmox-WhatsUpGoldPS`) through the shared `Sync-WUGDiscoveryDeviceGroup` helper. Membership is additive and idempotent, so existing group contents are preserved. Only the cluster script issues a rescan; the Proxmox script places devices in the group without queuing one, so existing monitoring is untouched.
* **Transient API retries** -- `Get-WUGAPIResponse` now retries dropped connections and HTTP 408/429/500/502/503/504 responses using exponential backoff (2, 4, 8 seconds, capped at 30). Controlled by the new `-MaxRetries` parameter (default 3; set 0 to disable). Previously only HTTP 401 was retried.
* **TLS and connection tuning for the WhatsUp Gold API** -- `Connect-WUGServer` now enables TLS 1.2, raises `DefaultConnectionLimit` to 64, and disables `Expect100Continue`, matching the settings the provider helpers already applied. The core API path was previously the least-hardened HTTP client in the module.
* **MSCluster group-based rescan** -- Cluster devices are added to a root-level `MSCluster-WhatsUpGoldPS` static group and refreshed with a single group call instead of one refresh request per device. Falls back to per-device refresh if the group cannot be prepared.

### Validation and remaining limits

On 2026-12-28, the Windows PowerShell 5.1 master E2E run reported 180 passed,
0 failed, and 15 skipped: module cmdlets 7/7, credential API 21/21, discovery
framework 99/99, discovery providers 13 passed and 15 skipped, and geolocation
40/40. Skipped provider checks lacked their configured targets or prerequisites.
An isolated failure probe confirmed that the master runner reports one failed
result and exits nonzero. Core module write-mode tests were not run.

Separate live tests reported UniFi Network 5/5 and Cloud Cost 8 passed, 2
skipped (Azure Reservations permission and unavailable OCI modules). The Cisco
WLC standalone test reported 2 passes and 2 failures: SNMP timed out and its
expected discovery script path does not exist. The approved single-AP test
stopped before device changes because its hard-coded monitor lookup found no
match; it exited zero despite the error. The standalone SYSTEM scheduled-task
test reported 8 passes, 1 failure, and 1 skip: its log check matched
`Devices failed: 0` as an error even though discovery completed and the
dashboard was generated; it also returned process exit zero. The test task was
removed. These are test/environment limitations, not evidence that every
provider or write path passed. The full GitHub Actions workflow was not run as
part of this E2E session.

Earlier Windows PowerShell 5.1 offline runs passed:

```powershell
& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File '.\helpers\test\Invoke-WUGDiscoveryIntegrationTest.ps1'
& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File '.\helpers\test\Invoke-WUGCloudDiscoveryLocalTest.ps1'
```

* **Isolated live WUG validation** -- Azure and Proxmox provisioning/readback passed, and repeated provisioning created no devices, monitors, or assignments. Azure recorded numeric-zero performance samples; Proxmox reported active health Up and recorded four numeric guest performance samples. Every temporary test device and monitor was deleted and independently confirmed absent with HTTP 404. Earlier isolated LoadMaster tests covered provisioning, idempotency, ownership, and reconciliation behavior.
* **Release checks** -- `git diff --check` passed. All 27 changed PowerShell files had valid Authenticode signatures with timestamps, UTF-8 BOM, and CRLF line endings.
* **Migration scope** -- Proxmox migration/replacement cases were exercised offline. A live online migration of one NFS-backed VM from `pve01` to `pve03` preserved its identity, WUG assignments and rediscovered monitor definitions; WUG recorded a new CPU sample and reprovisioning created nothing. Temporary WUG resources were removed. Endpoint or certificate-pin changes define a new owned scope and require explicit review of the old scope.
* **Broader Proxmox live polling** -- On Windows PowerShell 5.1, 92 generated credential-backed checks passed against the pinned API: health and all 11 metrics for one VM and one container, 16 node metrics and two node checks, five metrics and health for each of seven storage scopes, and eight cluster checks. An isolated WUG test recorded all 22 guest metrics and both health checks reported Up. Container performance regressions now also reject identity reuse, missing/duplicate inventory and movement during collection. This expands polling coverage without claiming a live container migration or migration coverage for every metric.
* **Intentional limits** -- OCI live tests were skipped and OCI strict push remains blocked. F5/Fortinet and shared SNMP improvements have offline coverage, not a claim of live validation against every appliance or protocol. GCP OAuth refresh and live polling still require independent verification. Azure visibility depends on operator-confirmed RBAC; an API response cannot prove that hidden resources do not exist.
* **Upgrade behavior** -- Existing schedules do not become push-enabled automatically. Unsafe legacy/shared-sync Azure and Proxmox paths remain blocked; old token-bearing or static-owner monitors require explicit review rather than automatic adoption. Strict provisioning can leave partial changes on failure and reports them for inspection; it does not promise rollback.

See [the discovery scheduling guide](docs/discovery-vault-scheduling.md) for
provider-specific prerequisites, examples, supported push paths, and limitations.

## 0.1.22 - 2026-09-06

### Updates since the original 0.1.22 release candidate
* **Network neighbor monitoring helpers** -- Added BGP, CDP, EIGRP, and LLDP inventory/monitoring plans, SSH inventory collection, dashboard export, credential resolution, and focused README documentation.
* **Microsoft Failover Cluster discovery** -- Added cluster topology discovery, cluster-qualified device keys, online IPv4 selection for multi-subnet roles, guarded property access across OS builds, retry handling for intermittent CIM failures, and SQL cluster setup support.
* **Microsoft Failover Cluster WUG reconciliation** -- Reordered push processing so device roles and role-derived monitors are rescanned before display names and custom cluster monitors are synchronized; reruns now skip rescans for devices that already have performance monitors and only add missing service/role monitors.
* **Discovery reliability** -- Updated SNMP table handling and discovery helpers, including current PowerShell 5.1 behavior and more reliable handling of cluster and provider data.
* **Documentation and release hygiene** -- Updated repository text files to UTF-8 with BOM where required and refreshed signed release content.
* **Interface traffic example** -- Added `Get-WUGInterfaceTrafficChart.ps1`, a standalone HTML chart generator for device or group interface traffic reports, including custom UTC ranges and browser launch support.

### Added
* **Cloud cost, quota, and waste analysis** -- Added opt-in Azure, AWS, and OCI collectors with normalized spend/budget, quota, reservation, and waste findings; optional unit prices allow estimates without inventing provider pricing. Findings can be converted to WUG monitor items or exported to a dashboard; AWS, Azure, and OCI discovery scripts expose the feature through `-IncludeCostAndQuota` and quota options.
* **Linux fleet compliance dashboard** -- Added read-only SSH inventory and threshold checks for OS and patch age, failed systemd units, disk and inode use, NTP, listening ports, reboot status, and SSH settings; exports JSON and an interactive HTML report, with offline parsing and evaluation tests.
* **Configuration drift auditing** -- Added versioned and approved golden baselines, normalized configuration diffs, vendor profiles and policy packs, peer consistency checks, and dashboard reporting from SSH targets, files, or WUG device groups; includes optional WUG publishing and scheduled execution.
* **WhatsUp Gold self-audit example** -- Added a read-only audit for missing or unused credentials, missing active monitors, duplicate monitor names, stale devices, naming and attribute gaps, and orphaned assignments, with CSV and HTML output.
* **WhatsUpGoldPS.Ssh module** (`helpers/ssh/WhatsUpGoldPS.Ssh/`) -- SSH command execution via SSH.NET (Renci.SshNet) with PS 5.1 compatibility; framework-aware assembly loading (`netstandard2.0` preferred, `net40` fallback); functions: `Import-SshNet`, `New-SshSession`, `Invoke-SshCommand`, `Close-SshSession`, `Test-SshConnection`; supports password and private key authentication (Ed25519, RSA, DSA). DSA support was subsequently removed in the SSH.NET 2026 upgrade.
* **NvidiaSmi discovery provider** (`Setup-NvidiaSmi-Discovery.ps1`) -- SSH-based NVIDIA GPU discovery; connects to Linux hosts, runs nvidia-smi, discovers GPU inventory (model, VRAM, driver version, utilization, temperature, power); generates dashboards; creates 14 WUG SSH Script performance monitors (GPU utilization, memory, temperature, power, clocks, fan, encoder/decoder); vault-backed SSH credentials; integrated into wizard and scheduled tasks
* **CiscoWLC in discovery wizard** -- `Start-WUGDiscoveryWizard` and `Start-WUGDiscoverySetup` now include Cisco Wireless LAN Controller as a selectable provider with SNMP v2/v3 auth choice
* **Invoke-DiscoveryTask.ps1** -- Signed task runner wrapper for scheduled tasks; replaces `-EncodedCommand` as the default execution method; compatible with `-ExecutionPolicy RemoteSigned` and EDR products (TrendMicro, CrowdStrike) that block encoded commands
* **SNMP v3 interactive prompts** -- CUCM and CiscoWLC setup scripts now prompt for authentication protocol (SHA, SHA256, SHA512, MD5, None) and privacy protocol (AES128, AES256, DES, None) during v3 setup; choices saved to vault
* **SNMP version auto-reset** -- When the wizard passes a different SNMP version than what's saved in vault, the vault is automatically cleared and new credentials collected (no manual Reset needed)

### Changed
* **Interactive SSH shell support** -- Added and exported `Invoke-SshShellCommand` for network devices that require a terminal, including enable mode, control-character steps, prompt matching, and automatic pager handling; registered in the SSH module manifest.
* **Dashboard warning status formatting** -- The dynamic dashboard now recognizes the abbreviated `Warn` status in both table rows and summary cards.
* **MSCluster push order** -- Create or find devices, assign the Windows credential, apply Windows roles, rescan incomplete devices, restore intended display names, then reconcile custom cluster monitors. This prevents the rescan from overwriting names or disturbing custom monitor assignments.
* **MSCluster reruns** -- A device with existing performance-monitor assignments is treated as already scanned. Complete devices avoid the rescan wait and reconcile only missing monitors.
* **Test reporting** -- The discovery helper test now registers its mock provider after defining it, and the community device-role importer returns a terminating error when an import fails instead of exiting successfully after printing a failed summary.
* **Scheduled tasks default to signed `-File` invocation** -- `Register-DiscoveryScheduledTask.ps1` and `Copy-WUGDashboardReports.ps1` now use `Invoke-DiscoveryTask.ps1` with `-File` by default instead of `-EncodedCommand`; `-ExecutionPolicy Bypass` eliminated from all paths (uses `RemoteSigned`); old behavior available via `-UseEncodedCommand` switch
* **Default SNMP v3 protocols** -- Changed from SHA256/AES256 to SHA/AES128 (more commonly deployed)
* **Task args serialization** -- Scheduled task parameters built directly from typed values (no string parsing); fixes multi-target quoting issues
* **Display in Register output** -- Shows actual script path and args instead of legacy `$psArgs` format

### Fixed
* **MSCluster interrupted pushes** -- A push interrupted after device creation can now be resumed safely: existing incomplete devices are rescanned, renamed after the scan completes, and then receive only the missing custom cluster monitors.
* **Community role import diagnostics** -- Failed device-role template imports are now observable by callers and E2E harnesses through a non-zero terminating error.
* **Community role import request format** -- Wrap downloaded signed packages in the `PackageApply` envelope required by the WUG API; validated with a live import.
* **CUCM wizard "API port" prompt removed** -- CUCM and CiscoWLC are SNMP-based; no longer ask for API port or pass `-ApiPort` (which didn't exist as a parameter)
* **AuthMethod mapping for SNMP providers** -- Wizard, Register script, and elevated task scripts now correctly map `SnmpV2`/`SnmpV3` to `-SnmpVersion 2`/`3` for CUCM and CiscoWLC (previously passed invalid `-AuthMethod` parameter)
* **Register-DiscoveryScheduledTask ValidateSet** -- Added `SnmpV2`, `SnmpV3`, and `NvidiaSmi` to `AuthMethod` and `Provider` validation sets
* **DiscoveryHelpers.ps1 vault Clone error** -- `[OrderedDictionary].Clone()` doesn't exist in PS 5.1; replaced with manual key-by-key copy for cross-scope vault saves
* **MibTranslationCache.ps1 syntax error** -- `Get-MibCacheStatistics` function was missing closing `}`
* **Export-DynamicDashboardHtml strict mode** -- Dashboard generator now disables strict mode internally to prevent `.Count` failures on single-element objects from callers with `Set-StrictMode -Version Latest`
* **CUCM "Cannot index into null array"** -- Added null guard in `Get-CUCMCredentialIdentifier` for when `Add-WUGCredential` returns null

* Fixed
  * **Hardcoded paths in discovery & dashboard scripts** (16 files) -- All discovery helpers and dashboard generators now use dynamic, portable output directories; removed hardcoded `T:\OneDrive\GitHub\WhatsUpGoldPS`, `C:\temp\*`, and `D:\SecureVault\*` paths that broke remote/non-interactive execution. Changes: (1) **Setup-CiscoWLC-Discovery.ps1** -- Standardized parameter from `OutputDirectory` to `OutputPath`, added LOCALAPPDATA defaults for non-interactive mode; (2) **Build-Wireless-Summaries.ps1**, **Export-Wireless-Dashboard-Pack.ps1**, **Export-CUCM-Dashboard.ps1**, **Custom_report.ps1** -- Replaced all `C:\temp` hardcodes with `$env:LOCALAPPDATA\WhatsUpGoldPS\DiscoveryHelpers\Output` with auto-directory creation; (3) **10 dashboard helpers** (Get-*Dashboard.ps1 for AWS, Azure, Docker, GCP, Hyper-V, Nutanix, OCI, Proxmox, VMware, Certificates) -- Replaced fallback logic from `if ($env:TEMP) { $env:TEMP } else { "C:\temp" }` with consistent LOCALAPPDATA pattern and `-LiteralPath` flag in Test-Path calls. Standard pattern: Interactive mode uses `$env:TEMP`, non-interactive/scheduled tasks use `$env:LOCALAPPDATA\WhatsUpGoldPS\DiscoveryHelpers\Output`. All directories auto-created before use; module discovery fallback for repo paths when scripts run standalone
  * `DiscoveryHelpers.ps1` -- `Resolve-DiscoveryCredential` PSCredential and WUGServer credential types used `Get-Credential` GUI modal dialog which auto-cancels in RDP/remote/non-interactive sessions; replaced with console-based `Read-Host` + `Read-Host -AsSecureString` prompts matching the pattern used by AWS, Azure, and BearerToken credential types; affects HyperV, Windows Attributes, Windows Disk IO, Kemp LoadMaster, and WUG Server first-time setup when vault is empty
  * `Register-DiscoveryScheduledTask.ps1` + `Copy-WUGDashboardReports.ps1` -- Scheduled tasks created by the wizard exited immediately; two issues: (1) the `-Command` wrapper spawned a nested `powershell.exe -File "C:\Program Files\..."` whose double-quoted path broke the outer `-Command "..."` string causing Task Scheduler to truncate the command, and (2) `try { }; finally { }` broke because the semicolon between `}` and `finally` terminates the try statement; replaced entire `-Command "one-liner"` approach with `-EncodedCommand` (Base64) which eliminates all quoting and syntax issues
  * 7 `Setup-*-Discovery.ps1` scripts (Proxmox, Azure, OCI, Bigleaf, Nutanix, GCP, Docker) -- Push-to-WUG device creation silently swallowed API errors and falsely reported devices as "created"; `Add-WUGDeviceTemplate` returns an error array with `.messages` properties on failure, but the calling code checked `$devResult.error` (singular, wrong property name) which never matched; also `$stats.DevicesCreated++` incremented outside the device-ID check so failures counted as successes; fixed error detection to inspect result type (array = error), moved counter inside `if ($newDeviceId)`, and added `Write-Warning` with actual API error messages
  * `Start-WUGDiscoverySetup.ps1` -- Fixed GCP credential vault name from `GCP.KeyFile` to `GCP.ServiceAccount` to match `Setup-GCP-Discovery.ps1`
  * `Invoke-WUGDiscoveryRunner.ps1` -- Fixed provider config mismatches: VMware `DashboardFunc` (`Export-VMwareDashboardHtml` → `Export-VMwareDiscoveryDashboardHtml`); GCP VaultName (`GCP.Credential` → `GCP.ServiceAccount`) and CredType (`GCPServiceAccount` → `FilePath`); vault names for Fortinet (`FortiGate-FW1` → `FortiGate.fw1.corp.local`), Nutanix (`Nutanix.Credential` → `Nutanix.nutanix-cluster.corp.local.Credential`), OCI (`OCI.Credential` → `OCI.Config`), Windows (`Windows.WMI.Credential` → `Windows.WMI.Credential.1`); all now match what the corresponding Setup scripts create
  * `Invoke-WUGDiscoveryE2ETest.ps1` -- Fixed vault name/CredType mismatches in both `$vaultConfig` and `$providers` blocks: Fortinet, Nutanix, OCI, GCP vault names and GCP CredType now match Setup scripts
  * `Setup-Proxmox-Discovery.ps1` + `Register-DiscoveryScheduledTask.ps1` + 3 `helpers/proxmox/` example scripts -- Fixed default Proxmox host IP from `192.168.1.39` to `192.168.1.30` in parameter defaults, help text, and usage examples
  * `Setup-F5-Discovery.ps1` + `Setup-Fortinet-Discovery.ps1` -- Fixed `.PARAMETER WUGServer` help text from `192.168.1.250` to `192.168.74.74` (matching actual default values)
  * `DiscoveryProvider-CUCM.ps1` -- Reworked CUCM SNMP table collection for ccmPhoneTable to walk the full subtree (`1.3.6.1.4.1.9.9.156.1.2.1.1`) and assemble rows post-walk, fixing early termination and zero-row results when index OID handling differed from WUG MIB Walker behavior
  * `DiscoveryProvider-CUCM.ps1` -- Added CUCM value normalization/translations for status-related causes and common phone type codes to improve readability of discovery output
  * `Setup-CUCM-Discovery.ps1` -- Reduced dashboard inventory payload to remove low-value/noise columns for faster rendering and cleaner tables
  * `helpers/reports/Dynamic-Dashboard-Template.html` -- Improved dashboard UX/performance: pagination enabled by default with top+bottom controls, pagination forced for large datasets (>1000 rows), default page size updates, status card color alignment with row status dots, and tuned search behavior

* Added
  * `DiscoveryHelpers.ps1` -- `FilePath` credential type in `Resolve-DiscoveryCredential` and `Save-ResolvedCredential`; supports auto-detect for GCP service account key files (`*.ServiceAccount` / `*.KeyFile` vault names), file-path validation via `Test-Path`, and preview display; replaces the unsupported `GCPServiceAccount` CredType that was never in the ValidateSet
  * `DiscoveryHelpers.ps1` -- SNMPv2 and SNMPv3 credential types: new `Resolve-DiscoveryCredential` cases with interactive prompts (community string, username, auth/privacy protocol/password); `ConvertFrom-VaultStored` extended for `SNMPv2` and `SNMPv3` hashtable formats; auto-detection of `SNMPv2`/`SNMPv3` CredType from vault name patterns (`*.Snmp$`)
  * `DiscoveryHelpers.ps1` -- LocalMachine DPAPI integrity fix: integrity hash now uses `LOCALMACHINE` constant instead of user identity when scope is `LocalMachine`, preventing integrity check failures when credentials are read by a different user (e.g., SYSTEM) than the one that saved them
  * `Initialize-WUGDiscoveryVault.ps1` -- **New script**: unified one-command vault initializer for all discovery providers (Azure, AWS, Proxmox, LoadMaster, Windows, CiscoWLC, CUCM); sets LocalMachine scope by default (SYSTEM-accessible); guides through credential entry per provider; prints or auto-registers scheduled tasks; numeric SNMPv3 auth/priv protocol inputs are mapped to named strings (e.g., `2` → `SHA`, `2` → `AES128`) before vault storage
  * `Register-DiscoveryScheduledTask.ps1` -- `-SkipVaultPopulate` switch: separates vault population from task registration; when combined with `-UseSystemVault`, registers task as SYSTEM without running interactive credential prompts (for use after `Initialize-WUGDiscoveryVault.ps1`); default output path now uses `C:\ProgramData\WhatsUpGoldPS\Output` (ProgramData) when `-UseSystemVault` is set, since SYSTEM cannot access `%LOCALAPPDATA%`; added `ApiKey` to `-AuthMethod` ValidateSet; displays `SYSTEM (LocalMachine vault)` in "Run As" field when `-UseSystemVault` is set
  * `Start-WUGDiscoverySetup.ps1` -- `-VaultScope [LocalMachine|CurrentUser]` parameter (default: `LocalMachine`); automatically falls back to `CurrentUser` with a warning if not running as Administrator; propagates `-UseSystemVault -SkipVaultPopulate` to `Register-DiscoveryScheduledTask.ps1` calls when `LocalMachine` scope is active; sets output path to `C:\ProgramData\WhatsUpGoldPS\Output` for LocalMachine scope
  * `Setup-Azure-Discovery.ps1` -- `[Alias('Target')]` on `-TenantId` so all providers can be called uniformly with `-Target`; credential extraction now handles both PSCredential format (legacy) and hashtable Fields-based vault storage; vault path respects `WUG_VAULT_SCOPE` environment variable
  * `Setup-AWS-Discovery.ps1` -- `[Alias('Target')]` on `-Region`; credential extraction handles both PSCredential and hashtable formats from Fields-based vault storage; removes redundant BSTR decryption in later sections
  * `Setup-OCI-Discovery.ps1` -- `[Alias('Target')]` on `-TenancyId` for uniform `-Target` calling convention
  * `Setup-LoadMaster-Discovery.ps1` -- Fixed dashboard output to use fixed filename `LoadMaster-Dashboard.html` (overwrites on each run) instead of timestamped filenames that accumulated without cleanup
  * `DiscoveryProvider-CUCM.ps1` -- End-of-MIB graceful handling: SharpSnmpLib bulk walk throws "empty array" on the final terminating packet (RFC-standard `endOfMibView`) which is not a real failure; catch block now detects this pattern and retains all collected data instead of discarding it and falling back to the WUG COM API
  * `DiscoveryProvider-CiscoWLC.ps1` -- Same end-of-MIB graceful handling applied to AP, client, and WLAN table walk catch blocks
  * `Invoke-WUGScheduledTaskE2ETest.ps1` -- **New script**: end-to-end test for scheduled discovery tasks with LocalMachine DPAPI vault; tests vault setup, task registration as SYSTEM, execution with timeout monitoring, output verification, and cleanup
  * `docs/discovery-vault-scheduling.md` -- **New reference doc**: step-by-step vault setup and scheduling guide for all 17 discovery providers with single-line copy-paste commands, vault key reference table, dashboard output locations, and common operations
  * `helpers/snmp/WhatsUpGoldPS.Snmp` -- **New PowerShell SNMP sub-module**: pure-PowerShell SNMPv1/v2c/v3 client built on SharpSnmpLib (MIT); no WUG COM API or Windows SNMP service dependency; fully compatible with PowerShell 5.1 and runs under SYSTEM scheduled tasks
    * `Import-SharpSnmpLib.ps1` -- loads SharpSnmpLib DLLs from the bundled pre-built zip (`lib/SharpSnmpLib-prebuilt.zip`); auto-selects the correct .NET target framework (net462 / netstandard2.0 / net8.0) based on the PowerShell runtime; used as a prerequisite by all other SNMP functions
    * `Invoke-SNMPBulkWalkFriendly.ps1` -- SNMPv2c/v3 bulk walk returning a structured object (`Variables` array + metadata); handles end-of-MIB-view gracefully; supports auth/privacy protocols (MD5, SHA, SHA256, SHA384, SHA512 / DES, AES128, AES192, AES256); used by CiscoWLC and CUCM discovery providers
    * `Invoke-SNMPMessenger.ps1` -- single OID GET/GETNEXT using the SharpSnmpLib `Messenger` class; SNMPv1/v2c community or v3 USM credentials
    * `Invoke-SNMPCoreStatic.ps1` -- SNMPv2c bulk walk via `Messenger.BulkWalk` (simpler path for v2c-only targets)
    * `Get-SNMPTableSharp.ps1` -- walks an SNMP table OID and returns indexed rows as hashtables; column-to-name mapping via `-ColumnMap`; used by the CiscoWLC provider for structured MIB table retrieval
    * `ConvertTo-SNMPv3AuthProtocol.ps1` / `ConvertTo-SNMPv3PrivProtocol.ps1` -- map friendly name strings (`'SHA'`, `'AES128'`, etc.) to SharpSnmpLib provider objects; `SHA`/`SHA1`/`SHA96` are treated as identical (all map to SHA-1)
    * `SNMPMib.ps1` -- OID-to-name resolution helpers; `Resolve-OID`, `Get-MibTree`
    * `SNMPv3EngineCache.ps1` (Private) -- caches SNMPv3 engine ID discovery results per host to avoid repeated engine-ID probes on repeated walks to the same target; PS 5.1-safe hashtable implementation
    * `SNMPMibTools.ps1` (Private) -- internal MIB parsing utilities
    * **Third-party notice**: SharpSnmpLib is bundled under the MIT License (Copyright © 2008-2024 Malcolm Crowe, Lex Li, LeXtudio Inc.); see `NOTICE.TXT` for full text


  * `Start-WUGDiscoverySetup.ps1` -- UAC self-elevation for Steps 5 and 6 (scheduled task registration); when not running as admin, the wizard now builds a temp script with all registration calls and runs it via `Start-Process -Verb RunAs -Wait` instead of failing with "Access is denied"
  * `Invoke-WUGDiscoveryRunner.ps1` -- `$RunWindowsAttributes` and `$RunWindowsDiskIO` parameters with full provider config, dispatch logic, and WMI credential handling
  * `Invoke-WUGDiscoveryE2ETest.ps1` -- LoadMaster provider: ValidateSet entries, `$LoadMasterTarget` parameter, default targets, vault config, and provider definition block
  * `Setup-WindowsAttributes-Discovery.ps1` + `Setup-WindowsDiskIO-Discovery.ps1` -- NmConsole dashboard copy block (detect WUG install path, copy HTML to `NmConsole\dashboards\`, call `Deploy-DashboardWebConfig`); all 15 providers now deploy dashboards to the WUG web console
  * 11 `Setup-*-Discovery.ps1` scripts (Bigleaf, Docker, GCP, HyperV, LoadMaster, Nutanix, OCI, Proxmox, VMware, WindowsAttributes, WindowsDiskIO) -- `NonInteractive` fallback: when running with `-NonInteractive` but no `-Action`, defaults to Dashboard (`$choice = '5'`) instead of hanging at `Read-Host`; F5, Fortinet, AWS, and Azure already had this safeguard
  * `Setup-F5-Discovery.ps1` + `Setup-Fortinet-Discovery.ps1` + `Setup-LoadMaster-Discovery.ps1` -- `-IncludeParams` on `Export-DiscoveryPlan -Format JSON` in ExportJSON action; all 12 standard providers now include operation parameters in JSON exports consistently

## 0.1.21 - 2026-05-24
* Added -- New Functions (92 total exports; psm1 and psd1 in sync)
  * `Get-WUGPassiveMonitor` -- Retrieve passive monitor templates from the library (`GET /monitors/-?type=passive`), a single template by ID (`GET /monitors/{id}?type=passive`), or device assignments (`GET /devices/{id}/monitors/-?type=passive`); supports `-Search`, `-View`, `-DeviceId`, `-AssignmentView`, `-MonitorId`, pagination
  * `Set-WUGPassiveMonitor` -- Update passive monitor template definitions via `PUT /monitors/{id}?type=passive`; supports `-Name`, `-Description`, `-PropertyBags`, `-UseInDiscovery`
  * `Remove-WUGPassiveMonitor` -- Delete passive monitors from the library by search string (`DELETE /monitors/-?type=passive&search=...`) or by ID (`DELETE /monitors/{id}?type=passive`); supports `-FailIfInUse`
  * `Add-WUGMonitorTemplate` -- Bulk create multiple active, passive, and/or performance monitors in the WUG library in a single `PATCH /api/v1/monitors/-/config/template` request; accepts arrays of monitor templates with property bags
  * `Get-WUGPerformanceMonitor` -- Query performance monitors from the library (default) or from a specific device's assignments; supports `-Search`, `-MonitorTypeId`, `-DeviceId`, `-EnabledOnly`, `-View`
  * `Set-WUGPerformanceMonitor` -- Update an existing performance monitor template via `PUT /api/v1/monitors/{id}`; type-specific parameter sets (RestApi, PowerShell, WmiRaw, WmiFormatted, WindowsPerformanceCounter, Ssh, Snmp, AzureMetrics, CloudWatch) plus custom `-PropertyBag` for non-standard monitors

* Added -- Helpers
  * helpers/reports/ -- Dynamic Dashboard Generator (`Export-DynamicDashboardHtml`)
    * `Export-DynamicDashboardHtml.ps1` -- Universal HTML dashboard generator from any PowerShell object array
      * Pipeline support (`Begin`/`Process`/`End`) -- accepts piped objects or `-Data` array
      * Auto-flattening of nested objects and arrays to readable strings (picks Name/DisplayName, key=value pairs, comma-joined primitives)
      * `-CardField` accepts `[string[]]` -- one or more fields to group summary cards by; each field gets its own labelled row of clickable filter cards with auto-counts
      * `-StatusField` -- keyword-based colour coding (green/red/orange dots for ~40 status keywords: running, up, down, failed, warning, etc.)
      * `-ThresholdField` -- numeric threshold colouring via hashtable array; supports Warning/Critical levels with optional `Invert=$true` for "lower is worse" metrics (e.g. free disk space)
      * `-Offline` switch -- rewrites CDN URLs to local `file:///` paths from `helpers/reports/dependency/` folder for air-gapped environments
      * `-OutputPath` optional -- defaults to `$env:TEMP\WhatsUpGoldPS-Report-<datetime>.html`
      * `-ReportTitle`, `-ExportPrefix`, `-TemplatePath` customisation
      * Auto-detection of status and card fields when not specified (scans for Status/State/PowerState/Health/bestState, falls back to low-cardinality string columns)
      * Column title auto-humanisation: `camelCase` and `PascalCase` to spaced titles (`hostName` -> `Host Name`, `IPAddress` -> `IP Address`)
      * Case-insensitive field resolution (`Resolve-FieldName`) -- PowerShell property names mapped to exact JSON key casing for JavaScript compatibility
      * Template injection uses `[string].Replace()` instead of `-replace` to prevent regex `$` character corruption in JSON data
      * Independent single-item array wrapping for columns vs data (fixes edge case with 1-column or 1-row datasets)
    * `Dynamic-Dashboard-Template.html` -- Self-contained Bootstrap 5 + Bootstrap Table interactive report template
      * Multiple card group rows with labels -- each `-CardField` renders its own section with Total + per-value cards
      * Card click filtering -- click any card to filter the table to matching rows; click again to clear; cross-group independent
      * `formatStatusAuto()` -- automatic status keyword colour coding with coloured dots (green/red/orange/grey)
      * `formatThreshold()` -- numeric threshold formatter with configurable warning/critical levels and invert support
      * 8 export formats: CSV, TXT, XLSX, XLS, JSON, PNG, SQL, TSV (custom implementations via FileSaver + xlsx.js)
      * Row counter, pagination toggle, column toggle, search, sortable columns
      * Collapsible details section with chevron animation
      * Card highlight cleared on search input
    * `Resolve-DependencyPaths.ps1` -- Shared utility for rewriting CDN URLs to local file paths (supports version-pinned and unpinned CDN URLs)
    * `dependency/` -- Pre-downloaded offline copies of all CSS/JS dependencies
      * `bootstrap.min.css`, `bootstrap-table.min.css`, `bootstrap-icons.min.css` (+ `fonts/bootstrap-icons.woff2`, `fonts/bootstrap-icons.woff`)
      * `jquery.min.js`, `popper.min.js`, `bootstrap.min.js`, `bootstrap-table.min.js`
      * `FileSaver.min.js`, `xlsx.full.min.js`, `html2canvas.min.js`
  * helpers/lansweeper/ -- Lansweeper Data API (GraphQL) helper suite for IT asset discovery and vulnerability data
    * `LansweeperHelpers.ps1` -- 20+ functions for Lansweeper Data API integration
      * `Connect-LansweeperPAT` -- Authenticate via Personal Access Token (PAT); validates with `me` query
      * `Connect-LansweeperOAuth` -- Authenticate via OAuth 2.0 authorization code or refresh token flow
      * `Update-LansweeperOAuthToken` -- Refresh expired OAuth access tokens automatically
      * `Disconnect-Lansweeper` -- Clear session state
      * `Invoke-LansweeperGraphQL` -- Core GraphQL executor with auto-refresh, PAT/OAuth header switching, error handling
      * `Get-LansweeperCurrentUser` -- Retrieve authenticated user profile and site list (`me` query)
      * `Get-LansweeperSites` -- List API-client-authorized sites (`authorizedSites` query)
      * `Get-LansweeperSiteInfo` -- Site metadata (name, company, logo)
      * `Get-LansweeperAssetTypes` -- Enumerate all asset type names for a site
      * `Get-LansweeperAssetGroups` -- List asset groups with keys
      * `Get-LansweeperAssets` -- Paginated asset queries with field selection (max 30 paths), filtering, and `-All` auto-pagination
      * `Get-LansweeperAssetDetails` -- Full single-asset detail (OS, processors, memory, disks, network adapters, software, warranties)
      * `Get-LansweeperSources` -- List discovery sources/installations for a site
      * `Get-LansweeperAccounts` -- List authorized accounts for a site
      * `Get-LansweeperVulnerabilities` -- Query CVE data with severity filtering and auto-pagination (Pro/Enterprise plans)
      * `Get-LansweeperPatches` -- Microsoft KB patch articles for a specific CVE
      * `Start-LansweeperExport` -- Initiate bulk async asset export (mutation)
      * `Get-LansweeperExportStatus` -- Check export progress and download URL
      * `Wait-LansweeperExport` -- Poll export status until complete with configurable timeout
      * `Resolve-LansweeperAssetIP` -- IP resolution: assetBasicInfo.ipAddress -> networks[].ipAddressV4 -> DNS fallback
      * `New-LansweeperFilterBlock` -- Build GraphQL filter blocks from hashtable (conjunction + conditions)
      * `Get-LansweeperDashboardData` -- Aggregate assets across sites with optional vulnerability counts into flat dashboard objects
      * `Export-LansweeperDashboardHtml` -- Generate Bootstrap Table HTML report from dashboard data
    * `Lansweeper-Dashboard-Template.html` -- Bootstrap 5 + Bootstrap Table 1.22.1 interactive report template
      * Summary stat cards (Total Assets, Asset Types, Sites, With IP Address)
      * Filter control, column toggle, fullscreen, search, CSV/JSON/XLS export
      * Lansweeper URL deep-link column, vulnerability badge formatters (Critical/High/Medium)
    * `Get-LansweeperDashboard.ps1` -- Orchestration script: PAT auth, site selection, data collection, JSON + HTML export, browser open
    * `discover-lansweeper-immediate-add-with-attributes.ps1` -- WUG discovery script
      * Authenticates to Lansweeper (PAT) and WhatsUp Gold (Connect-WUGServer)
      * Retrieves assets with configurable type filter (Windows, Server, Linux, Network, etc.)
      * Resolves IP per asset, maps Lansweeper type to WUG brand (Microsoft, VMware, Network, AWS, Azure, etc.)
      * Adds devices via `Add-WUGDeviceTemplate` with Ping monitor and 14 custom Lansweeper attributes
      * Attributes: Lansweeper_Source, AssetKey, AssetType, Site, SiteId, Domain, MAC, Manufacturer, Model, Serial, FirstSeen, LastSeen, Url, LastSync
  * helpers/geolocation/ -- Geolocation map helper suite (replaces legacy ASP-based wug-geolocation with pure PowerShell + Leaflet)
    * `GeolocationHelpers.ps1` -- 8 functions for querying WUG devices/groups with lat/lng data and generating interactive Leaflet maps
      * `Initialize-GeoSSLBypass` -- SSL bypass for self-signed certs (compiled C# callback for PS 5.1)
      * `Invoke-GeoAPI` -- REST wrapper with automatic token refresh (5-minute expiry window) and PS 5.1 connection-pool retry
      * `Connect-GeoWUGServer` -- OAuth 2.0 password grant authentication; returns config hashtable with tokens/expiry
      * `Get-GeoDevicesWithLocation` -- Queries devices for `LatLong` attribute ("lat,lng") or separate `Latitude`/`Longitude` attributes (`-UseBuiltinCoords`); supports group filtering; uses `?view=overview` for inline monitor status (eliminates per-device API calls)
      * `Get-GeoGroupsWithLocation` -- Parses device group descriptions for "lat,lng" coordinate pairs with range validation
      * `Get-GeolocationData` -- Combined device + group dataset with `IncludeDevices`/`IncludeGroups` toggles
      * `Export-GeolocationMapHtml` -- Generates self-contained HTML with inline JSON data, configurable center/zoom, clickable WUG console links; new `-TileApiKeys` hashtable parameter injects provider API keys into `%%API_KEYS%%` placeholder
      * `Set-GeoDeviceLocations` -- CSV-based bulk import of lat/lng coordinates onto WUG devices; matches by DeviceName or IP (pre-fetches all devices for O(1) lookup); two attribute modes: combined `LatLong` (default) or separate `Latitude`/`Longitude`; `-WhatIf` support, coordinate validation, progress bar, per-row status reporting
    * `Setup-GeolocationConfig.ps1` -- Interactive one-time setup: prompts for WUG server/credentials, validates API connection, saves all config + API keys to DPAPI vault (`Geolocation.Config` bundle + `Geolocation.RefreshToken`); prompts for 8 tile provider API keys (Thunderforest, Stadia, MapTiler, HERE, Mapbox, Jawg, TomTom, OpenWeatherMap) with free-tier limit display; **migrated from repo-local JSON file to DPAPI vault** -- no sensitive data touches the repo directory
    * `Update-GeolocationMap.ps1` -- Scheduled-task script: reads config from DPAPI vault via `Import-GeolocationConfig`, authenticates via refresh grant, queries devices/groups, generates HTML map, rotates refresh token back to vault; tile API keys come pre-decrypted from vault
    * `Sync-GeolocationAttributes.ps1` -- CSV-to-WUG attribute sync script: reads config from DPAPI vault, authenticates via refresh grant, syncs lat/lng, rotates refresh token back to vault
    * `GeolocationHelpers.ps1` -- Added `Import-GeolocationConfig` function: reads `Geolocation.Config` bundle + `Geolocation.RefreshToken` from vault, converts typed fields (int/double/bool), extracts `TileApiKey.*` fields into hashtable; returns unified config hashtable for all geolocation scripts
    * `Geolocation-Map-Template.html` -- Leaflet 1.9.4 self-contained map template (removed leaflet-providers.js dependency; all tile URLs hardcoded inline)
      * Custom chip-based control panels replacing `L.control.layers`:
        * **Map Tiles** box (collapsible): grouped by provider with labelled rows, radio-button behavior (one active at a time), session persistence via `sessionStorage`
        * **Weather Overlays** box (collapsible, only visible when OpenWeatherMap key present): toggle behavior (multiple active simultaneously)
        * **Layers** box: Device/Group toggle chips with green active state
      * Tile registry system: `addTile(group, name, layer)` function with group/variant structure; `buildControls()` generates chip DOM from registry
      * 12 free tile providers (no API key needed): CartoDB (Voyager/Positron/Dark), Esri (Street/Imagery/Topo/Dark Gray/NatGeo/Ocean), USGS (Imagery/Topo), OpenTopoMap
      * 7 keyed tile provider families (33 variants, rendered only when API key present): Thunderforest (6), Stadia (6), MapTiler (4), HERE (5), Mapbox (5), Jawg (5), TomTom (2)
      * 6 weather overlays (OpenWeatherMap key): Clouds, Rain, Wind, Temperature, Pressure, Snow
      * Chip CSS: pill-shaped, color-coded active states (blue=tile, orange=overlay, green=marker layer), hover/active animations, responsive flexbox layout
      * Popup enhancements: monitor counts (total up / total down), collapsible `<details>` for down monitor list (up to 10), styled WUG deep-links with arrow icon
      * Device (circle) and Group (square) overlay layers with independent toggle
      * SVG status icons: green (Up), red (Down), orange (Maintenance), grey (Unknown)
      * Auto-fit bounds to all markers, legend, session-persisted pan/zoom/tile selection, info bar with generation timestamp
      * Favicon (wug.ninja), title: ninja emoji + "WhatsUpGoldPS Geolocation"
    * No ASP, no jQuery -- pure vanilla JavaScript with only Leaflet as external dependency
  * helpers/docker/ -- Docker Engine REST API helper suite (v1.45+, ports 2375/2376)
    * `DockerHelpers.ps1` -- 11 functions for Docker Engine API
      * `Initialize-SSLBypass` -- Compiled C# SSL bypass for TLS Docker hosts
      * `Invoke-DockerAPI` -- REST wrapper with PS 5.1 connection-pool retry
      * `Connect-DockerServer` -- Validates Docker Engine API reachability via `/version`
      * `Get-DockerSystemInfo` -- System-wide info (`/info`): hostname, version, containers, CPUs, memory, storage driver
      * `Get-DockerContainers` -- List all containers (`/containers/json?all=true`)
      * `Get-DockerContainerDetail` -- Container inspect (`/containers/{id}/json`)
      * `Get-DockerContainerStats` -- Live stats (`/containers/{id}/stats?stream=false`): CPU%, memory%, network I/O, block I/O
      * `Get-DockerNetworks` -- List networks (`/networks`)
      * `Get-DockerVolumes` -- List volumes (`/volumes`)
      * `Get-DockerImages` -- List images (`/images/json`)
      * `Get-DockerDashboard` -- Unified Host + Container dashboard dataset
      * `Export-DockerDashboardHtml` -- Bootstrap Table HTML report with summary cards
    * `Get-DockerDashboard.ps1` -- Multi-host orchestration script with TLS and SSL bypass options
    * `Docker-Dashboard-Template.html` -- Bootstrap Table dashboard with summary cards (Docker Hosts, Containers, Running, Stopped, Paused) and status badge formatters
  * helpers/test/Invoke-WUGHelperTest.ps1 -- Added Docker provider (auth prompt, Connect/SystemInfo/Containers/ContainerDetail/ContainerStats/Networks/Volumes/Images/Dashboard/Export tests, cleanup)
  * helpers/test/Invoke-WUGHelperTest.ps1 -- Added Geolocation provider (WUG auth prompt, Connect/DevicesWithLocation/GroupsWithLocation/GeolocationData/ExportMapHtml tests, cleanup)
  * helpers/test/Invoke-WUGHelperTest.ps1 -- Added Certificates and F5 providers to test harness (previously missing)
  * helpers/fortinet/ -- Fortinet FortiGate + FortiManager dashboard suite (107 functions in FortinetHelpers.ps1)
    * Core: `Connect-FortiGate`, `Disconnect-FortiGate`, `Invoke-FortiAPI`, `New-FortinetDashboardHtml`
    * System: `Get-FortiGateSystemStatus`, `Get-FortiGateSystemResources`, `Get-FortiGateHAStatus`, `Get-FortiGateHAChecksums`, `Get-FortiGateFirmware`, `Get-FortiGateLicenseStatus`, `Get-FortiGateGlobalSettings`, `Get-FortiGateAdmins`, `Get-FortiGateSystemDashboard`, `Export-FortiGateSystemDashboardHtml`
    * Network: `Get-FortiGateInterfaces`, `Get-FortiGateInterfaceConfig`, `Get-FortiGateZones`, `Get-FortiGateRoutes`, `Get-FortiGateIPv6Routes`, `Get-FortiGateStaticRoutes`, `Get-FortiGateARP`, `Get-FortiGateDHCPLeases`, `Get-FortiGateDHCPServers`, `Get-FortiGateDNS`, `Get-FortiGateNetworkDashboard`, `Export-FortiGateNetworkDashboardHtml`
    * Firewall: `Get-FortiGateFirewallPolicies`, `Get-FortiGateAddresses`, `Get-FortiGateAddressGroups`, `Get-FortiGateServices`, `Get-FortiGateServiceGroups`, `Get-FortiGateSchedules`, `Get-FortiGateIPPools`, `Get-FortiGateVIPs`, `Get-FortiGateShapingPolicies`, `Get-FortiGateFirewallDashboard`, `Export-FortiGateFirewallDashboardHtml`
    * VPN: `Get-FortiGateIPSecTunnels`, `Get-FortiGateIPSecPhase1`, `Get-FortiGateIPSecPhase2`, `Get-FortiGateSSLVPNSessions`, `Get-FortiGateSSLVPNSettings`, `Get-FortiGateVPNDashboard`, `Export-FortiGateVPNDashboardHtml`
    * SD-WAN: `Get-FortiGateSDWANMembers`, `Get-FortiGateSDWANHealthCheck`, `Get-FortiGateSDWANConfig`, `Get-FortiGateSDWANHealthCheckConfig`, `Get-FortiGateSDWANRules`, `Get-FortiGateSDWANZones`, `Get-FortiGateSDWANDashboard`, `Export-FortiGateSDWANDashboardHtml`
    * Security Profiles: `Get-FortiGateAntivirusProfiles`, `Get-FortiGateIPSSensors`, `Get-FortiGateWebFilterProfiles`, `Get-FortiGateAppControlProfiles`, `Get-FortiGateDLPSensors`, `Get-FortiGateDNSFilterProfiles`, `Get-FortiGateSSLSSHProfiles`, `Get-FortiGateSecurityDashboard`, `Export-FortiGateSecurityDashboardHtml`
    * User & Auth: `Get-FortiGateLocalUsers`, `Get-FortiGateUserGroups`, `Get-FortiGateLDAPServers`, `Get-FortiGateRADIUSServers`, `Get-FortiGateActiveAuthUsers`, `Get-FortiGateFortiTokens`, `Get-FortiGateSAMLSP`, `Get-FortiGateUserAuthDashboard`, `Export-FortiGateUserAuthDashboardHtml`
    * Wireless: `Get-FortiGateManagedAPs`, `Get-FortiGateWiFiClients`, `Get-FortiGateRogueAPs`, `Get-FortiGateSSIDs`, `Get-FortiGateWTPProfiles`, `Get-FortiGateWirelessDashboard`, `Export-FortiGateWirelessDashboardHtml`
    * Switch: `Get-FortiGateManagedSwitches`, `Get-FortiGateSwitchPorts`, `Get-FortiGateSwitchConfig`, `Get-FortiGateSwitchVLANs`, `Get-FortiGateSwitchLLDP`, `Get-FortiGateSwitchDashboard`, `Export-FortiGateSwitchDashboardHtml`
    * Endpoint: `Get-FortiGateEMSEndpoints`, `Get-FortiGateEMSConfig`, `Get-FortiGateSecurityRating`, `Get-FortiGateEndpointProfiles`, `Get-FortiGateEndpointDashboard`, `Export-FortiGateEndpointDashboardHtml`
    * Log: `Get-FortiGateTrafficLogs`, `Get-FortiGateEventLogs`, `Get-FortiGateUTMLogs`, `Get-FortiGateLogStats`, `Get-FortiGateFortiGuardStatus`, `Get-FortiGateAlertMessages`, `Get-FortiGateLogDashboard`, `Export-FortiGateLogDashboardHtml`
    * FortiManager: `Connect-FortiManager`, `Disconnect-FortiManager`, `Invoke-FortiManagerAPI`, `Get-FortiManagerSystemStatus`, `Get-FortiManagerADOMs`, `Get-FortiManagerDevices`, `Get-FortiManagerPolicyPackages`, `Get-FortiManagerDashboard`, `Export-FortiManagerDashboardHtml`
    * Universal HTML dashboard template (`Fortinet-Dashboard-Template.html`) with dynamic JSON config injection, dark theme, Bootstrap Table 1.22.1
  * helpers/test/Invoke-WUGHelperTest.ps1 -- Added Fortinet provider (12 category test sections + FortiManager, auth prompt, cleanup, per-category HTML report collection)
  * helpers/discovery/ -- Unified Discovery Framework with DPAPI Credential Vault and WUG REST API monitor provisioning
    * `DiscoveryHelpers.ps1` -- 24-function core framework operating in standalone (inventory/audit/CI) or WUG integration mode
      * Provider Registry: `Register-DiscoveryProvider`, `Get-DiscoveryProvider`, `Find-WUGDiscoveryDevices`, `New-DiscoveredItem`, `Invoke-Discovery`, `Export-DiscoveryPlan` (JSON/CSV/objects with automatic secret scrubbing)
      * DPAPI Credential Vault: `Set-DiscoveryVaultPath`, `Set-DiscoveryVaultPassword`, `Clear-DiscoveryVaultPassword`, `Initialize-DiscoveryVault` (ACL-locked directory), `Write-VaultAuditLog`, `Protect-VaultData` (DPAPI + optional AES-256 double encryption), `Unprotect-VaultData`
      * Vault Security Hardening: `Get-VaultHmacKey` / `Get-VaultHmac` -- HMAC-SHA256 integrity verification for vault files using a DPAPI-protected random 32-byte key (`.vault-hmac.key`); AES-256 PBKDF2 iteration count increased to 600,000 (OWASP 2023+ guidance); salt now uses deterministic (machine+user) + random component (`.vault-salt.bin`)
      * Credential Management: `Save-DiscoveryCredential` (AWSKeys/AzureSP/BearerToken/PSCredential bundles), `Get-DiscoveryCredential` (expiry/integrity checks), `Request-DiscoveryCredential` (interactive prompt), `Resolve-DiscoveryCredential` (vault -> prompt -> WUG attribute fallback), `ConvertFrom-VaultStored`, `Save-ResolvedCredential`, `Remove-DiscoveryCredential`
      * WUG Integration: `Invoke-WUGDiscovery`, `Invoke-WUGDiscoverySync` (REST API monitor creation), `New-WUGDiscoveryCredential` (WUG credential store), `Start-WUGDiscovery` (top-level orchestrator)
    * `DiscoveryProvider-AWS.ps1` -- AWS discovery provider (EC2 instances, CloudWatch metrics)
    * `DiscoveryProvider-Azure.ps1` -- Azure discovery provider with per-resource metric enumeration
      * Phase 2: Azure Monitor metric definition enumeration per resource (REST API `metricDefinitions` or `Get-AzMetricDefinition`)
      * Builds REST API Active Monitor per resource (provisioning state health check via ARM API)
      * Builds REST API Performance Monitor per metric definition per resource (Azure Metrics API with JSONPath)
      * `Azure.MetricCount` and `Azure.AvailableMetrics` device attributes for metric visibility
      * Numeric metrics (Average/Total/Count/Max/Min) -> Performance Monitor; string/unspecified -> Active Monitor
    * `DiscoveryProvider-F5.ps1` -- F5 BIG-IP discovery provider (virtual servers, pools, nodes)
    * `DiscoveryProvider-Fortinet.ps1` -- Fortinet FortiGate discovery provider (system, firewall, VPN)
    * `DiscoveryProvider-HyperV.ps1` -- Hyper-V discovery provider (hosts, VMs, health)
    * `DiscoveryProvider-Proxmox.ps1` -- Proxmox VE discovery provider (cluster nodes, QEMU VMs, LXC containers, CPU/memory/disk monitors; API Token auth)
      * LXC container support: queries `/nodes/{node}/lxc` for container list, `/lxc/{vmid}/status/current` + `/lxc/{vmid}/config` for IP resolution via `net\d+` config parsing; adds CT type with same metadata as VMs (Name, IP, Node, Status, Cpus, MaxMem, MaxDisk)
      * Phase 2 metric validation probes each node/VM/CT status endpoint
    * `DiscoveryProvider-VMware.ps1` -- VMware vSphere discovery provider (ESXi hosts, VMs, datastores)
    * `Setup-AWS-Discovery.ps1` -- Interactive AWS discovery script with vault-backed credential storage, menu-driven export/WUG push
    * `Setup-Azure-Discovery.ps1` -- Azure cloud resource discovery with full WUG integration
      * PushToWUG [1]: adds ALL resources as WUG devices (0.0.0.0 for IP-less cloud resources)
      * Creates Azure credential + REST API OAuth2 credential in WUG library from vault SP
      * Assigns both credentials to each device for REST API monitor authentication
      * Per-resource health Active Monitor + per-metric Performance Monitor via `Invoke-WUGDiscoverySync`
      * TestCredential [7]: create, verify, and delete Azure + REST API credentials in WUG (round-trip test)
      * Non-interactive defaults to Dashboard action (scheduled task friendly)
      * Dashboard includes MetricCount column; resources without IP shown as 0.0.0.0
      * Plan summary shows metric counts per resource and total metric-enabled resources
    * `Setup-F5-Discovery.ps1` -- Interactive F5 BIG-IP discovery script with token vault storage
    * `Setup-Fortinet-Discovery.ps1` -- Interactive Fortinet FortiGate discovery script with API key vault storage
    * `Setup-HyperV-Discovery.ps1` -- Interactive Hyper-V discovery script with PSCredential vault storage
    * `Setup-Proxmox-Discovery.ps1` -- Interactive Proxmox VE discovery script with API token vault storage; LXC container (`CT`) device type handling; unified "guest" terminology (VMs + CTs); guest-with-IP / guest-without-IP summary; new `DashboardAndPush` action; sequential Dashboard then PushToWUG execution; full PushToWUG pipeline (credential creation, bulk active/perf monitor creation, device template creation, credential assignment); WUG module auto-import; vault-based credential resolution
    * `Setup-VMware-Discovery.ps1` -- Interactive VMware vSphere discovery script with PSCredential vault storage
    * `Setup-WindowsAttributes-Discovery.ps1` -- Windows system attributes discovery helper; scans WUG devices via WMI (`Win32_OperatingSystem`, `Win32_ComputerSystem`, `Win32_BIOS`, `Win32_Processor`) to collect OS version, CPU, RAM, serial number, domain, last boot time, and more; creates or updates device attributes in WUG via `Set-WUGDeviceAttribute`
      * 16 attribute keys: OSName, OSVersion, OSBuild, ServicePack, Architecture, Manufacturer, Model, SerialNumber, TotalMemoryGB, CPUName, CPUCores, CPULogical, Domain, LastBootTime, InstallDate, SystemType
      * `-IncludeAttribute` -- select specific attributes or `All` (default: all 16)
      * `-AttributePrefix` -- namespace prefix for attribute names (default: `Windows`)
      * Shared Windows WMI credential vault (`Windows.WMI.Credential.N`) -- same creds used by `Setup-WindowsDiskIO-Discovery.ps1`
      * Smart device group detection, multi-credential fallback, `-DryRun`, `-NonInteractive` -- same patterns as DiskIO helper
    * `Setup-WindowsDiskIO-Discovery.ps1` -- Windows disk IO discovery helper; scans WUG devices via WMI to enumerate physical or logical disk instances, creates WmiFormatted performance monitors in the WUG library (one per unique class+property+instance), and assigns them to applicable devices
      * `-DiskType` (Logical/Physical/All) -- queries `Win32_PerfFormattedData_PerfDisk_LogicalDisk` or `PhysicalDisk`; `All` runs both passes sequentially; default: Logical
      * `-IncludeCounter` with `All` option -- default: DiskTransfersPersec (total IOPS); `All` enables 8 counters (reads/writes/transfers, bytes read/write/total, avg queue length, % disk time)
      * `-DeviceGroupSearch 'Windows Infrastructure'` -- auto-finds WUG device group by name; `-WindowsOnly` filters non-Windows devices by role/description
      * Multi-credential support -- vault stores numbered `Windows.WMI.Credential.1`, `.2`, etc. (shared across all `Setup-Windows*` helpers); per-device fallback on access-denied errors (UnauthorizedAccessException, COM 0x80070005)
      * Pre-checks existing library monitors and device assignments to skip duplicates; `-DryRun` for preview without changes
      * DPAPI vault integration via `Resolve-DiscoveryCredential`; WUG server auto-connect from vault; fully non-interactive via `-NonInteractive`
  * helpers/bigleaf/ -- Bigleaf Cloud Connect SD-WAN dashboard suite (API v2)
    * `BigleafHelpers.ps1` -- 13 functions for Bigleaf API integration (HTTP Basic auth, 10 calls/min rate limit)
      * `Connect-BigleafAPI`, `Disconnect-BigleafAPI`, `Invoke-BigleafAPI` (internal wrapper)
      * `Get-BigleafSites`, `Get-BigleafSiteStatus`, `Get-BigleafCircuitStatus`, `Get-BigleafDeviceStatus`, `Get-BigleafSiteRisks`
      * `Get-BigleafAccounts`, `Get-BigleafCompanies`, `Get-BigleafMetadata`
      * `Get-BigleafDashboard` -- Combines sites + status into flat dashboard objects
      * `Export-BigleafDashboardHtml` -- Renders interactive Bootstrap Table HTML report
    * `Get-BigleafDashboard.ps1` -- Orchestration script: Bigleaf auth, data collection, optional WUG device enrichment, JSON + HTML export
    * `Bigleaf-Dashboard-Template.html` -- Bootstrap 5 + Bootstrap Table dashboard with site/circuit status cards
  * helpers/test/ -- Discovery framework test and management tools
    * `Invoke-WUGDiscoveryRunner.ps1` -- Master end-to-end orchestrator for all 7 discovery providers (AWS, Azure, F5, Fortinet, HyperV, Proxmox, VMware); `-Run*` switches for selective execution, vault credential loading, per-provider JSON/CSV plan export + HTML dashboard generation, pass/fail test recording
    * `Invoke-WUGDiscoveryVault.ps1` -- Interactive DPAPI vault manager (List/View/Add/Update/Delete credentials); supports AWSKeys, AzureSP, BearerToken, PSCredential types; `-Action`/`-Name`/`-CredType` parameters for non-interactive use
    * `Invoke-WUGDiscoveryHelperTest.ps1` -- Automated test harness for Discovery Framework and DPAPI Credential Vault (12 test areas: provider registration, single/multi-field vault ops, credential expiry, tamper detection, AES-256 double encryption, secret scrubbing, aliases, standalone discovery with mock provider, audit log, ACL permissions, cleanup); uses temp vault, no network access required
    * `Test-Dashboard-Template.html` -- Bootstrap Table HTML template for test result reports
    * `Register-DiscoveryScheduledTask.ps1` -- Register Windows Scheduled Tasks for recurring discovery runs; three modes: Provider (single provider), Runner (all providers via Invoke-WUGDiscoveryRunner), WUGAction (Setup script action); uses DPAPI vault for fully non-interactive execution; supports 14 providers (AWS, Azure, Bigleaf, Docker, F5, Fortinet, GCP, HyperV, Nutanix, OCI, Proxmox, VMware, WindowsAttributes, WindowsDiskIO); `DashboardAndPush` action; new `Set-RestrictedDirectoryAcl` function locks output/log directories to current user + SYSTEM + Administrators via explicit ACL
  * helpers/test/Invoke-WUGGeomapTest.ps1 -- Dedicated geolocation E2E integration test harness (21 tests)
    * `Connect-WUGServer` + `Connect-GeoWUGServer` authentication
    * `Add-WUGDeviceTemplate` (create geo test device), `Set-WUGDeviceAttribute` for LatLong (combined) and separate Latitude/Longitude, `Get-WUGDeviceAttribute` verification
    * `Add-WUGDeviceGroup` (create geo test group), `Get-GeoDevicesWithLocation` (LatLong + BuiltinCoords modes), `Get-GeoGroupsWithLocation`, `Get-GeolocationData` (all/devices-only/groups-only)
    * `Export-GeolocationMapHtml` (basic + verify markers + all tile providers with fake keys)
    * All-providers test: generates map with keys for all 8 providers, verifies provider blocks rendered, chip UI (`geo-controls`), Weather Overlays box present
    * Cleanup: `Remove-WUGDevice`, `Remove-WUGDeviceGroup`, `Disconnect-WUGServer`

* Test Coverage (this release)
  * `Invoke-WUGModuleTest.ps1`: 168 -> 207 tests (+39 new: Set-WUGRole, Add-WUGMonitorTemplate bulk, Set-WUGMonitorTemplate, Add/Set/Remove-WUGDeviceInterface, Set-WUGDevicePollingConfig, Set-WUGDeviceRole, Set-WUGDeviceMaintenanceSchedule, Get-WUGPassiveMonitor library/search/details/byId/device, Set-WUGPassiveMonitor update/rename/validation, Remove-WUGPassiveMonitor byId, passive monitor cleanup catch-all)
  * `Invoke-WUGHelperTest.ps1`: 222 -> 245 tests (+23 new: full Bigleaf helper suite, Lansweeper helper suite)
  * `Invoke-WUGGeomapTest.ps1`: 21 tests (new file)
  * **Total across all test files: 473** (was 390, +83)

* Changed
  * `DiscoveryProvider-Azure.ps1` -- Major rewrite of metric validation and monitor creation pipeline (end-to-end WUG integration now fully operational)
    * Phase 1: Live health-endpoint probing per resource type -- inspects actual ARM API response to determine correct JSONPath property in priority order: `availabilityState` -> `enabled` -> `state` -> `provisioningState` -> `dailyMaxActiveDevices`; stored in `$healthJsonProp` hashtable per resource type
    * Phase 2 metric enumeration discovers all available Azure Monitor metric definitions per resource; each metric becomes a dedicated REST API Performance Monitor with JSONPath extraction
    * Phase 2.5: P1D metric pre-filter eliminates dead metrics early (24-hour window check)
    * Phase 2.6: Strict single-aggregation validation at PT10M matching WUG's 10-minute poll cycle; groups metrics by aggregation type, probes with EXACT single aggregation (not all 5), uses `PSObject.Properties.Name -contains` for explicit field existence check -- prevents false positives where Azure returns fields when all 5 aggregations are requested but omits them when only one is requested
    * Phase 3: Plan item generation uses hardcoded `timespan=PT10M&interval=PT5M` matching WUG's actual performance monitor poll interval
    * Phase 4: Azure Billing monitors via Azure Consumption Budgets API (`GET /subscriptions/{id}/providers/Microsoft.Consumption/budgets?api-version=2024-08-01`); discovers budgets per subscription; creates 3 monitors per budget (Current Spend, Budget Limit, Forecast Spend) via JSONPath extraction; auto-creates "WUG-Discovery-Monitor" budget ($1000/month) when no budgets exist in a subscription
    * Configurable `-MetricsTimespan` (PT1H/PT6H/PT12H/P1D/P7D) for Azure Monitor metric polling window; P7D recommended for idle labs to prevent empty timeseries errors
    * Resource health check now uses ARM REST API GET with probed JSONPath property (was generic PowerShell stub with hardcoded `provisioningState`)
    * Progress bar during metric enumeration with resource count and name display
  * `Setup-Azure-Discovery.ps1` -- Major WUG push overhaul
    * Added `-MetricsTimespan` parameter with `ValidateSet` (PT1H, PT6H, PT12H, P1D, P7D; default P1D); interactive menu prompt for timespan selection; passed through credential context to DiscoveryProvider
    * PushToWUG now adds ALL resources (previously skipped resources without IP)
    * Cloud resources (no IP) added as 0.0.0.0 devices with Azure Cloud Resource attributes
    * Creates two WUG credentials per tenant: Azure SP for device identity + REST API OAuth2 for monitor auth
    * Credential assignment to every cloud resource device (Azure + REST API)
    * Step 2a/2b: Bulk monitor creation batched in groups of 50 with 2-second pauses between batches to prevent WUG API overload
    * Step 2a/2b: Post-creation reconciliation re-queries WUG monitor library (`Get-WUGActiveMonitor -Search`, `Get-WUGPerformanceMonitor -Search`) to backfill monitor IDs missed during bulk creation tracking
    * Step 2d: Device creation switched from bulk `Add-WUGDeviceTemplates` to one-by-one `Add-WUGDeviceTemplate` (bulk was returning 500 errors)
    * TestCredential option [7] for round-trip credential verification before committing
    * Non-interactive mode defaults to Dashboard (previously required explicit -Action)
    * Plan summary shows metric counts, cloud resource counts, and total plan items
    * ValidateSet for -Action now includes `TestCredential`
  * `Add-WUGDeviceTemplate.ps1` -- Added `-NoDefaultActiveMonitor` switch to suppress default Ping monitor for perf-only cloud resource devices; added `-GroupName` parameter; added Azure and Meraki credential type support in credential objects
  * `Connect-WUGServer.ps1` -- Integrated DPAPI credential vault; when called with no parameters, checks vault for saved WUG credentials and prompts to reuse/reset/new; successful connections auto-save to vault at `%LOCALAPPDATA%\WhatsUpGoldPS\DiscoveryHelpers\Vault`; warns when plaintext `-Password` parameter used on command line (PSReadLine history exposure); vault integrity now uses HMAC-SHA256 with DPAPI-protected key (was plain SHA-256); legacy SHA-256 fallback for pre-HMAC vault files; ACL restriction warning when directory permissions can't be set; **VaultSet now handles `-serverUri` without credentials**: auto-uses vault credentials when server matches, prompts for credentials when vault has a different server or is empty; **`-Password` parameter changed from mandatory to optional** in UserPassSet: when omitted, prompts via `Read-Host -AsSecureString` (masked input) instead of PowerShell's plaintext mandatory parameter prompt
  * `Disconnect-WUGServer.ps1` -- Restores SSL certificate validation on disconnect (PS Core: removes `SkipCertificateCheck` defaults; PS 5.1: nulls `ServerCertificateValidationCallback`); clears all credential-related globals (`WUGBearerHeaders`, `expiry`, `WhatsUpServerBaseURI`, `tokenUri`, `WUGRefreshToken`, `IgnoreSSLErrors`, `_WUGAllowedSSLHosts`)
  * `Get-WUGPerformanceMonitor.ps1` -- Major rewrite: auto-pagination in library mode (loops on `nextPageId` automatically); view validation with library vs device mode enforcing correct `ValidateSet` values with clear error messages; structured output objects with extracted `ClassId`, `BaseType`, `MonitorTypeName` from `monitorTypeInfo`
  * `Get-WUGActiveMonitor.ps1` -- Device mode now auto-paginates (loops on `nextPageId`); merges template metadata into output objects
  * `Set-WUGDeviceRole.ps1` -- `brand`/`os`/`primary` role kinds now use query parameters (not JSON body) per API spec; `sub-role` still uses JSON body; backward compat: extracts value from Body JSON if `-RoleValue` not specified
  * `Add-WUGDeviceInterface.ps1` -- New explicit parameters: `-Address`, `-HostName`, `-DefaultInterface`, `-PollUsingName`; retains `-Body` parameter set for raw JSON
  * `Add-WUGCredential.ps1` -- REST API credential now conditionally includes OAuth2 property bags only when `AuthType = '1'`; fixes 400 errors from sending empty OAuth2 bags with Basic auth
  * `Set-WUGDevicePollingConfig.ps1` -- New explicit `-PollingIntervalSeconds` parameter (was body-only)
  * `Get-WUGAPIResponse.ps1` -- Enhanced diagnostics: body length, UTC token expiry timestamps in debug logging; improved error messages include URI, Method, statusCode, responseBody context
  * `GeolocationHelpers.ps1` -- Eliminated per-device status API calls: uses `?view=overview` on device group endpoint to get `bestState`, `worstState`, `totalActiveMonitors`, `totalActiveMonitorsDown`, `downActiveMonitors` inline (was making N+1 API calls); fixed API response parsing (`$result.data.groups`/`$result.data.devices` instead of `$result.data`); device data now includes `TotalMonitors`, `DownMonitors`, `DownMonitorDetails` fields; `Write-Output` -> `Write-Verbose` for pipeline-clean output; template reading switched to `[System.IO.File]::ReadAllText()` (avoids BOM issues); TLS 1.0/1.1 removed from SSL bypass (TLS 1.2 only)
  * `Add-WUGPerformanceMonitor.ps1` -- Added type-specific parameter sets and auto-generated monitor names when omitted
  * `Add-WUGActiveMonitor.ps1` -- Minor refinements to property bag handling
  * `AzureHelpers.ps1` -- `Invoke-AzureREST` now supports `-Body` parameter for PUT/POST operations; hashtables auto-converted to JSON; Content-Type set to `application/json` when Body is provided
  * All 7 Setup scripts (AWS, Azure, F5, Fortinet, HyperV, Proxmox, VMware) -- Enhanced PushToWUG actions with vault credential integration and improved error handling
  * All 7 Discovery Providers -- Refined monitor template generation and plan item structures
  * Removed unused `tableexport.jquery.plugin` dependency from all 14 dashboard HTML templates -- custom `wireExport()` functions handle all exports via FileSaver + xlsx.js directly; plugin was loaded but never called
  * Standardized HTML dashboard toolbar across all 14 templates (AWS, Azure, Bigleaf, Certificate, Docker, F5, GCP, Hyper-V, Lansweeper, Nutanix, OCI, Proxmox, Test, VMware)
    * Unified `wireExport()`, `updateRowCounter()`, toolbar injection pattern (row counter span + pagination toggle + export dropdown into `.fixed-table-toolbar .columns`)
    * Consistent `data-show-export="false"` to suppress built-in export button in favour of custom dropdown
  * helpers/vmware/ -- Redesigned VMware dashboard data model
    * Hosts always included as own rows (Type="Host"), VMs get Type="VM" (matches Proxmox pattern)
    * Consolidated 4 host-only columns into 2: Version+Build -> "VersionBuild", Manufacturer+Model -> "Hardware"
    * Added VM datastore parsing from `Get-HardDisk .Filename` property (`[DatastoreName] path/to.vmdk`)
    * Added fallback from realtime to 5-minute interval stats for disk metrics (realtime requires vCenter stats level 2+)
    * Added `formatType` formatter, `titleMap` for clean column headers in `VMware-Dashboard-Template.html`
    * Updated `Get-VMwareDashboard.ps1` orchestration: removed `IncludeHostRows` switch, summary counts by Type field
    * Summary cards: ESXi Hosts (blue), VMs (dark), Powered On, Off, Suspended
  * Standardized SSL/TLS self-signed certificate bypass across all on-prem helpers
    * Fortinet, F5, Nutanix: Replaced fragile `delegate { return true; }` / scriptblock callbacks with Proxmox-style compiled `SSLValidator` C# class
    * Compiled callback avoids scriptblock delegate marshaling failures under rapid sequential requests in PS 5.1
    * Sets `SecurityProtocol` (TLS 1.0/1.1/1.2), `Expect100Continue = false`, `DefaultConnectionLimit = 64`
    * PS 7+/Core: Uses `PSDefaultParameterValues` for `SkipCertificateCheck`
  * Fortinet dashboard template: Replaced `{{DASHBOARD_CONFIG}}` placeholder (caused VS Code JS validation errors) with `<script type="application/json">` data block parsed via `JSON.parse()`
  * Standardized HTML dashboard export options across all 11 templates (Azure, AWS, GCP, OCI, Proxmox, Hyper-V, Nutanix, F5, Certificate, Test, Fortinet)
    * Added XLS, PNG, SQL, TSV exports to match existing CSV, TXT, XLSX, JSON -- all dashboards now offer 8 export formats
    * Fixed TXT export: replaced hardcoded WUG device field names (`id`, `name`, `networkAddress`, `hostName`, `downActiveMonitors`) with dynamic `Object.keys()` -- all templates and `Bootstrap-Table-Sample.html` now export actual column data instead of `undefined`
    * Added full export suite to Fortinet dark-theme dashboard (FileSaver, XLSX, html2canvas libraries + export dropdown in header)
  * Replaced all Unicode em-dash (U+2014) characters with ASCII dashes across entire project to prevent encoding corruption on Windows systems
  * `AzureHelpers.ps1` -- Removed Az PowerShell module dependency entirely; all Azure operations now use pure REST API calls (`Invoke-AzureREST`); `Connect-AzureREST` replaces `Connect-AzAccount`; `Get-AzureDashboard.ps1`, `discover-azure-*.ps1`, `DiscoveryProvider-Azure.ps1`, `Setup-Azure-Discovery.ps1` updated to REST-only
  * `ProxmoxHelpers.ps1` -- Added `-ApiToken` parameter to `Get-ProxmoxNodes`, `Get-ProxmoxVMs`, `Get-ProxmoxNodeDetail`, `Get-ProxmoxVMDetail`, `Get-ProxmoxDashboard`; all pass through to `Invoke-ProxmoxAPI -ApiToken`; `Get-ProxmoxDashboard -Cookie` no longer mandatory (token-only auth supported)
  * `ProxmoxHelpers.ps1` -- Fixed PS 5.1 header validation failure for `PVEAPIToken=user@realm!tokenid=secret` format; `Connect-ProxmoxServer` uses `HttpWebRequest.Headers.Add()` on PS 5.1 (bypasses `WebHeaderCollection` validation); `Invoke-ProxmoxAPI` uses `WebRequestSession.Headers` on PS 5.1; PS 7+ uses `-SkipHeaderValidation`
  * `Invoke-WUGHelperTest.ps1` -- Proxmox auth now offers `[1] Username + Password  [2] API Token  [S] Skip`; option 2 resolves `Proxmox.<host>.Token` from DPAPI vault with `BearerToken` CredType (matches `Setup-Proxmox-Discovery.ps1` pattern); vault save/clear on pass/fail for both auth methods
  * `Invoke-WUGHelperTest.ps1` -- Geolocation console URL auto-derived from `WUG.Server` vault data (`$protocol://$server:443`) instead of prompting via `Read-Host`
  * `Invoke-WUGHelperTest.ps1` -- AWS tests auto-expand across all enabled regions; EC2/RDS/ELB loop through `Get-AWSRegionList`; multi-region dashboard passes all discovered regions

* Fixed
  * Fixed `Connect-WUGServer -serverUri <host>` (without `-Credential`/`-Username`/`-Password`) returning 400 error -- VaultSet parameter set only checked vault when `-serverUri` was NOT provided; now checks vault for matching server credentials in all cases
  * Fixed `Connect-WUGServer -serverUri <host> -Username <user>` prompting for password in plaintext -- PowerShell's mandatory parameter prompt shows input unmasked; `-Password` is now optional and prompts via `Read-Host -AsSecureString` (masked with `*`) when omitted
  * Fixed HTML test report showing empty table when only one test result -- `ConvertTo-Json` pipeline with single item produces `{}` instead of `[{}]`; switched to `ConvertTo-Json -InputObject @($array)` in `Invoke-WUGHelperTest.ps1`
  * Fixed `Export-GeolocationMapHtml` using `-replace` (regex) for JSON data injection -- regex special chars (`$`, `(`, `)`) in JSON could corrupt output; switched to `.Replace()` (literal string matching)
  * Fixed Geolocation-Map-Template.html bare `%%DEFAULT_LAT%%` / `%%DEFAULT_LNG%%` / `%%DEFAULT_ZOOM%%` placeholders causing JS parse errors -- wrapped in `parseFloat()`/`parseInt()` so `%%` tokens sit inside valid string literals
  * UTF-8 BOM added to 22 files created in this release that were missing it (all .ps1 and .html files now consistent)

* Security
  * PBKDF2 iteration count increased to 600,000 in DiscoveryHelpers vault encryption (OWASP 2023+ compliance)
  * HMAC-SHA256 vault integrity verification with DPAPI-protected random key (prevents tampering by other local users)
  * ACL restriction on vault/output directories (SYSTEM + Administrators + current user only via `Set-RestrictedDirectoryAcl`)
  * Plaintext credential parameter warning in `Connect-WUGServer` (PSReadLine history exposure risk)
  * SSL/TLS state cleanup on `Disconnect-WUGServer` prevents leaking trust-all-certs to subsequent sessions
  * TLS 1.0/1.1 removed from geolocation SSL bypass (TLS 1.2 only)
  * Geolocation config migrated from repo-local JSON file to DPAPI vault -- refresh tokens, tile API keys, and server connection info now stored in `%LOCALAPPDATA%\WhatsUpGoldPS\DiscoveryHelpers\Vault` with HMAC-SHA256 integrity; no sensitive data in the repo directory
  * All 10 dashboard scripts (AWS, Azure, Bigleaf, Certificate, F5, Hyper-V, Lansweeper, Nutanix, Proxmox, VMware) now use `Resolve-DiscoveryCredential` for vault-first credential resolution; if credentials exist in the vault (from a prior Setup run), they are reused automatically; if not, the user is prompted interactively and the credential is saved to the vault for next time
  * Lansweeper PAT prompt now uses `Resolve-DiscoveryCredential` with `-CredType BearerToken` (was plaintext `Read-Host` without `-AsSecureString`)
  * Proxmox dashboard vault fallback added before falling through to plaintext Username/Password prompts
  * AWS/Azure dashboards try vault before accepting plaintext parameter strings
  * All changed files re-signed (Authenticode code-signing certificate)

* Fixed
  * `Invoke-WUGModuleTest.ps1` -- Passive monitor tests were not cleaning up after themselves; `$script:PassiveMonitorNames` was never initialized causing cleanup loop to silently skip all monitor deletions; now initialized as `List[string]` alongside `$script:PassiveMonitorIds` and populated on each `Add-WUGPassiveMonitor` call; cleanup uses new `Remove-WUGPassiveMonitor` with a catch-all `WhatsUpGoldPS-Test-` search to also remove orphans from prior runs
  * `Invoke-WUGModuleTest.ps1` -- `Get-WUGActiveMonitor (templates)` test returned null because function without `-IncludeAssignments` falls through to global assignments endpoint which can be empty; added `-IncludeAssignments` to the test call
  * `Add-WUGActiveMonitor.ps1` -- SNMP Table discovery operator enum was incorrectly using monitor comparison values (0-6); fixed to use discovery-specific enum (0=IsOneOf, 1=Range, 2=LessThan, 3=GreaterThan, 4=ContainsOneOf)
  * NmConsole dashboard files were publicly accessible without authentication; added child `web.config` with `<deny users="?" />` to `NmConsole\dashboards\` subdirectory; centralized `Deploy-DashboardWebConfig` function in `DiscoveryHelpers.ps1`; all 12 Setup scripts and `Update-GeolocationMap.ps1` now deploy the web.config automatically after copying dashboards; added `<customErrors>` redirect to `/NmConsole` for unauthenticated users
  * Dashboard HTML files were being copied to the NmConsole root directory (risking filename collisions); moved all dashboards to `NmConsole\dashboards\` subdirectory; updated all 14 files (12 Setup scripts, `Copy-WUGDashboardReports.ps1`, `Update-GeolocationMap.ps1`, `Start-WUGDiscoverySetup.ps1`)
  * Data directory path `%LOCALAPPDATA%\DiscoveryHelpers\` was too generic; relocated to `%LOCALAPPDATA%\WhatsUpGoldPS\DiscoveryHelpers\` (Vault and Output subdirectories) across 19 files -- existing users must move or re-create their vault under the new path

## 0.1.19/20 - 2026-03-15 [Released to PowerShell Gallery]
* Added  -- New Functions (85 total exports; psm1 and psd1 in sync)
  * `Get-WUGRole`  -- Browse the device role library: by ID, list all, assignments, templates, percent variables (`/device-role/` endpoints)
  * `Set-WUGRole`  -- Manage the device role library: delete, enable, disable, restore roles; apply templates via PATCH
  * `Import-WUGRoleTemplate`  -- Import and verify device role packages (`POST /device-role/-/config/import[/verify]`)
  * `Export-WUGRoleTemplate`  -- Export device role packages and inventory (`POST /device-role/-/config/export[/content]`) *(disabled  -- API returns 400; not exported until upstream fix)*
  * `Import-WUGMonitorTemplate`  -- Import monitor templates via `PATCH /monitors/-/config/template` with `-Options` (all/clone/transfer/update)
  * `Get-WUGProduct`  -- Product info + API version (`/api/v1/product`, `/api/v1/product/api`)
  * `Get-WUGDeviceScan`  -- Device scan endpoints (`/api/v1/device-scan`)
  * `Get-WUGDeviceRole`  -- Device-level role assignment (`GET /devices/{id}/roles/-`)
  * `Set-WUGDeviceRole`  -- Device/group role assignment (set kind, assign, remove, batch, group)
  * `Get-WUGDeviceReport -ReportType`  -- Umbrella parameter for all `/devices/{id}/reports/` endpoints
  * `Get-WUGDeviceGroupReport -ReportType`  -- Umbrella parameter for all `/device-groups/{id}/reports/` endpoints
  * `Add-WUGPerformanceMonitor`  -- Create + assign performance monitors (9 types: RestApi, PowerShell, WmiRaw, WmiFormatted, WindowsPerformanceCounter, Ssh, Snmp, AzureMetrics, CloudWatch)
  * `Add-WUGPerformanceMonitorToDevice`  -- Assign existing performance monitor templates to devices (bulk support)
  * `Add-WUGPassiveMonitor`  -- Create passive monitors (SnmpTrap with full property bags, Syslog, WinEvent)
  * `Add-WUGPassiveMonitorToDevice`  -- Assign existing passive monitors to devices (bulk support)
  * `Get-WUGCredential`  -- Retrieve credentials, templates, assignments, helpers (`/credentials/` endpoints)
  * `Add-WUGCredential`  -- Create new credentials (`POST /credentials`)
  * `Set-WUGCredential`  -- Update credentials, apply templates, bulk unassign (`PUT/PATCH/DELETE /credentials/`)
  * `Get-WUGDeviceInterface`  -- Retrieve device network interfaces (`GET /devices/{id}/interfaces`)
  * `Set-WUGDeviceInterface`  -- Update device interfaces; `-Batch` for bulk (`PUT/PATCH /devices/{id}/interfaces`)
  * `Add-WUGDeviceInterface`  -- Add a network interface to a device (`POST /devices/{id}/interfaces/-`)
  * `Remove-WUGDeviceInterface`  -- Remove one or all interfaces (`DELETE /devices/{id}/interfaces`)
  * `Get-WUGDeviceStatus`  -- Retrieve device status (`GET /devices/{id}/status`)
  * `Get-WUGDeviceCredential`  -- Retrieve device credential assignments (`GET /devices/{id}/credentials`)
  * `Set-WUGDeviceCredential`  -- Update device credential assignments (`PUT /devices/{id}/credentials`)
  * `Get-WUGDevicePollingConfig`  -- Retrieve device polling config (`GET /devices/{id}/config/polling`)
  * `Set-WUGDevicePollingConfig`  -- Update polling config; `-Batch` for cross-device bulk (`PUT/PATCH /devices/.../config/polling`)
  * `Invoke-WUGDevicePollNow`  -- Trigger immediate poll: single, batch, and device group (`POST/PATCH/PUT /devices/.../poll-now`)
  * `Get-WUGDeviceGroupMembership`  -- Retrieve device group membership (`GET /devices/{id}/group-membership`)
  * `Set-WUGDeviceGroupMembership`  -- Assign/batch group membership (`PUT/PATCH /devices/{id}/group-membership`)
  * `Set-WUGDeviceGroup`  -- Update device group properties, refresh, poll-now (`PUT/PATCH /device-groups/{id}`)
  * `Add-WUGDeviceGroup`  -- Create a child device group (`POST /device-groups/{id}/child`)
  * `Remove-WUGDeviceGroup`  -- Delete a device group (`DELETE /device-groups/{id}`)
  * `Add-WUGDeviceGroupMember`  -- Add devices to a device group (`POST /device-groups/{id}/devices/-`)
  * `Remove-WUGDeviceGroupMember`  -- Remove one/all devices from a group; supports device-side removal
  * `Remove-WUGDeviceAttribute`  -- Remove one or all custom attributes (`DELETE /devices/{id}/attributes`)
  * `Remove-WUGDeviceMonitor`  -- Remove a monitor assignment; `-All` to remove all (`DELETE /devices/{id}/monitors/`)
  * `Set-WUGMonitorTemplate`  -- Apply/import monitor templates, batch library ops, remove all assignments (`PATCH/DELETE /monitors/-/`)
  * `SupportsShouldProcess` / `ShouldProcess` gates on all state-modifying functions for `-WhatIf` and `-Confirm` support
  * `Remove-WUGDevice` now accepts `[string[]]` DeviceId with pipeline support

* Added  -- Helpers
  * helpers/templates/  -- Community device role template importer from progress/WhatsUp-Gold-Device-Templates GitHub repo
  * helpers/vmware/  -- VMware vSphere discovery/sync + dashboard (Get-VsphereDashboard, Export-VsphereDashboardHtml)
  * helpers/proxmox/  -- Proxmox VE discovery/sync + dashboard (Get-ProxmoxDashboard, Export-ProxmoxDashboardHtml)
  * helpers/hyperv/  -- Hyper-V discovery/sync + dashboard (Get-HypervDashboard, Export-HypervDashboardHtml)
  * helpers/nutanix/  -- Nutanix Prism discovery/sync + dashboard (Get-NutanixDashboard, Export-NutanixDashboardHtml)
  * helpers/azure/  -- Azure discovery/sync + dashboard (Get-AzureDashboard, Export-AzureDashboardHtml)
  * helpers/aws/  -- AWS discovery/sync + dashboard (Get-AWSDashboard, Export-AWSDashboardHtml)
  * helpers/gcp/  -- GCP discovery/sync + dashboard (Get-GCPDashboard, Export-GCPDashboardHtml)
  * helpers/oci/  -- OCI discovery/sync + dashboard (Get-OCIDashboard, Export-OCIDashboardHtml)
  * helpers/f5/  -- F5 BIG-IP dashboard suite (Connect-F5Server, Get-F5VirtualServers/Stats, Get-F5Pools/Members/Stats, Get-F5Nodes, Get-F5Dashboard, Export-F5DashboardHtml)
  * helpers/certificates/  -- SSL/TLS certificate scanner + dashboard (Get-CertificateInfo, Get-CertificateDashboard, Export-CertificateDashboardHtml) with expiry countdown highlighting
  * helpers/test/Invoke-WUGModuleTest.ps1  -- End-to-end integration test harness for all exported cmdlets
  * helpers/test/Invoke-WUGHelperTest.ps1  -- End-to-end integration test harness for cloud/infra provider helpers

* Changed  -- Existing Functions Enhanced
  * Split former `Get-WUGDeviceRole` mega-function: role library queries moved to `Get-WUGRole`; `Get-WUGDeviceRole` now only handles `GET /devices/{id}/roles/-`
  * Split former `Set-WUGDeviceRole` mega-function: library management moved to `Set-WUGRole`, import/export to `Import-WUGRoleTemplate` / `Export-WUGRoleTemplate`; `Set-WUGDeviceRole` now only handles device/group role assignments
  * `Add-WUGActiveMonitor`  -- 11 new PropertyBag monitor types: Dns, FileContent, FileProperties, Folder, Ftp, HttpContent, NetworkStatistics, PingJitter, PowerShell, RestApi, Ssh; plus SNMP Table property bags. Sensible defaults; override via `-PropertyBag` hashtable. Added `-DnsRecordType` convenience parameter.
  * `Add-WUGActiveMonitorToDevice`  -- Now supports `[string[]]` for both DeviceId and MonitorId for bulk assignment
  * `Get-WUGActiveMonitor`  -- Added `-MonitorId` (GET /monitors/{id}), `-MonitorAssignments` (GET /monitors/{id}/assignments/-), `-AllMonitors` (deprecated API param), `-Limit`
  * `Remove-WUGActiveMonitor`  -- Added `ById` (DELETE /monitors/{id}) and `RemoveAssignments` (DELETE /monitors/{id}/assignments/-) parameter sets; added `-Type` and `-FailIfInUse` query params
  * `Set-WUGActiveMonitor`  -- Added `BatchDeviceMonitors` mode (PATCH /devices/{id}/monitors/-)
  * `Get-WUGDeviceGroup`  -- Added `-Children`, `-GroupStatus`, `-GroupDevices`, `-GroupDeviceTemplates`, `-GroupDeviceCredentials`, `-Definition` parameter sets with full query params and pagination
  * `Get-WUGDeviceGroupMembership`  -- Added `-IsMember` / `-TargetGroupId` for `GET /devices/{id}/group/{gid}/is-member`
  * `Remove-WUGDeviceGroupMember`  -- Added `-FromDeviceId` / `-FromGroupId` for device-side removal
  * `Get-WUGMonitorTemplate`  -- Added `-SupportedTypes`, `-MonitorTemplate`, `-AllMonitorTemplates` parameter sets
  * `Get-WUGCredential`  -- Added `-CredentialTemplate`, `-AllCredentialTemplates`, `-Helpers`, `-AllAssignments` parameter sets; query params `-DeviceView`, `-Limit`, `-Key`, `-Type`, `-SearchValue`, `-Input` with pagination
  * `Get-WUGDevice`  -- Added `-ReturnHierarchy` and `-State` to search query
  * `Set-WUGDeviceAttribute`  -- Added `-Batch` parameter set (PATCH /devices/{id}/attributes/-)
  * `Set-WUGDeviceGroup -Refresh`  -- Added `-RefreshOptions`, `-DropDataOlderThanHours`, `-RefreshLimit`, `-ImmediateChildren`, `-Search`, `-UpdateNamesForInterfaceActiveMonitor`
  * `Set-WUGDeviceGroup -PollNow`  -- Added `-ImmediateChildren`, `-Search`, `-PollNowLimit`
  * `Set-WUGDeviceMaintenance`  -- Auto-routes single-device calls to `PUT /devices/{id}/config/maintenance` instead of batch
  * `Invoke-WUGDeviceRefresh`  -- Auto-routes single-device calls; added `-GroupId` for group refresh
  * `Invoke-WUGDevicePollNow`  -- Added `-GroupId` for device group poll-now
  * `Get-WUGProduct`  -- Added `/api/v1/product/api` endpoint (`apiVersion` property)
  * Replaced all `Write-Host` calls with `Write-Verbose` (success), `Write-Warning` (skip/caution), or `Write-Debug` (diagnostic)  -- 34 replacements across 18 files
  * Usability: `Get-WUGDeviceGroupReport` defaults GroupId to -2 (All Devices); all 12 report variants follow suit
  * Usability: `Get-WUGDeviceReport` and all 11 report variants auto-fetch all device IDs when DeviceId omitted
  * Usability: `Get-WUGDeviceAttribute`, `Get-WUGDeviceProperties`, `Get-WUGDeviceTemplate`, `Get-WUGDeviceMaintenanceSchedule` auto-fetch all devices when DeviceId omitted
  * Restructured `Get-WUGDeviceReportMemory` to collect-then-iterate pattern
  * Reorganized helpers/ into subdirectories: reports/, vmware/, proxmox/, etc.
  * Removed ghost exports `Add-WUGDevices`, `ConvertTo-BootstrapTable`, `Convert-HTMLTemplate`
  * Changed `Remove-WUGDevices -DeleteDiscoveredDevices` from `[bool]` to `[switch]`

* Bugfixes
  * UTF-8 BOM added to all files for max compatibility
  * Fixed `Set-WUGActiveMonitor` using `/api/v1/monitor/{id}` (singular)  -- changed to `/api/v1/monitors/{id}` (plural)
  * Fixed `Invoke-WUGDevicePollNow` using incorrect paths  -- changed to `PUT /poll-now` (single) and `PATCH /-/poll-now` (batch)
  * Fixed `Invoke-WUGDeviceRefresh` batch path `PATCH /devices/refresh`  -- changed to `PATCH /devices/-/refresh`
  * Fixed `Add-WUGCredential` sending mixed-case `type` values causing 400  -- API requires lowercase; also fixed SSH requiring ConfirmPassword/ConfirmEnablePassword bags, and body always including `description`/`propertyBags`
  * Fixed `Add-WUGActiveMonitor -Type Ftp`  -- wrong classId and property bag prefix
  * Fixed `Add-WUGPassiveMonitor -Type Syslog` and `-Type WinEvent`  -- were stubbed out; fully implemented
  * Fixed `Remove-WUGDevice` using undefined `$id` variable instead of `$DeviceId`
  * Fixed `Set-WUGActiveMonitor` inverted boolean logic  -- replaced `!$Enabled`/`!$UseInDiscovery` with `$PSBoundParameters.ContainsKey()`
  * Fixed `Set-WUGDeviceProperties` duplicate API call overwriting accumulated results; also fixed boolean params using `if ($var)` instead of `$PSBoundParameters.ContainsKey()`
  * Fixed `$ReturnHierarchy` never appended to query string in all 12 `Get-WUGDeviceGroupReport` variants
  * Fixed `Get-WUGDeviceGroupReportPingAvailability` ValidateSet using memory report fields
  * Fixed `Get-WUGDeviceGroupReportMaintenance` referencing undeclared threshold params
  * Fixed `Get-WUGDeviceGroupReportStateChange` and `Get-WUGDeviceReportStateChange` missing threshold params in param block
  * Fixed `Get-WUGDeviceReportInterfaceErrors` `[bool]` types and `[int]$PageId`  -- changed to `[ValidateSet][string]`
  * Fixed `Get-WUGDeviceGroupReportDisk` abbreviated GroupBy values
  * Fixed `Get-WUGDeviceGroupReportMaintenance` GroupBy starting with `defaultColumn` instead of `noGrouping`
  * Fixed `Get-WUGDeviceGroupReportPingResponseTime` and `Get-WUGDeviceReportPingResponseTime` lowercase threshold params
  * Fixed `Add-WUGDeviceTemplates` request body using hardcoded `@("all")` instead of `$options` variable
  * Fixed `Disconnect-WUGServer` referencing `$global:WhatsUpServerBaseURI` after clearing it
  * Fixed `Invoke-WUGDeviceRefresh` `DropDataOlderThanHours` always being sent  -- `[int]` defaults to 0
  * Fixed `!$null -eq $queryString` null-check in 13 report functions  -- corrected to `$null -ne $queryString`
  * Fixed stray backtick in `Set-WUGDeviceMaintenance`, stray `#>` in `Get-WUGDeviceMaintenanceSchedule`
  * Fixed malformed help block in `Add-WUGDeviceTemplates`
  * Restored `AllMonitors` (deprecated) in `Get-WUGActiveMonitor`
  * Added missing `Set-WUGMonitorTemplate`/`Set-WUGDeviceGroupMembership` exports to psm1

* Documentation
  * Rewrote README.MD with full function reference table, quick start guide, report parameter reference, and helper script directory listing
  * Added full CBH (.SYNOPSIS, .DESCRIPTION, .PARAMETER, .EXAMPLE, .NOTES) to all new and enhanced functions
  * Added .EXAMPLE sections to all 63+ existing helper functions across all subdirectories
  * Added comprehensive CBH to all dashboard helper functions and orchestration scripts across all platforms


## 0.1.17/18 - 2025-12-08
* Changed
  * Use new endpoint for Add-WUGDevice, allowing for discovery
  * Moved Add-WUGDevices to Add-WUGDeviceTemplates and added them to the psd1

* Added
  * Add-WUGDeviceTemplate replaces old Add-WUGDevice functionality


## 0.1.15/16 - 2025-12-03
* Changed
  * Copilot suggested improvements to error handling [14 files suggested]
  * Fixed issue with Add-WUGDevice and attribute handling
  * Removed action policy from New_device.ps1 example so it will work when run
  
* Added
  * Invoke-WUGDeviceRefresh (WIP)
  * Set-WUGActiveMontior and Get-WUGActiveMonitor (WIP)
  * Get-WUGDeviceReport (WIP)
* Removed
  * Soon plan to remove Get-WUGDeviceReportXXXX and replace with -ReportType parameter on Get-WUGDeviceReport
  * Soon plan to remove Get-WUGDeviceGroupReportXXXX and replace with -ReportType parameter on Get-WUGDeviceGroupReport

## 0.1.14 - 2025-04-06
* Changed
  * Try to fix problems with Set-WUGDeviceMaintenanceSchedule -EffectiveExpirationDate parameter
  * Fixed Add-WUGDevice not handling device attributes
  * Resigned everything with recovered certificate
  * Updated example Custom_report.ps1
* Added
  * Get-WUGMonitorTemplate
  * Add-WUGActiveMonitor (WIP, use at own risk)
  * Remove-WUGActiveMonitor
  * Add-WUGActiveMonitorToDevice (WIP, use at own risk)
  
## 0.1.13 - 2024-09-28
* Changed
   * Refactor many functions to accept value from pipeline, example: Get-WUGDevice | Get-WUGDeviceCPUReport
   * Moved  global variable checking into Get-WUGAPIRequest, which attempts to auto refresh existing tokens
   * Learning parameter sets

* Added
   * Get-WUGDeviceMaintenanceSchedule, Set-WUGDeviceMaintenanceSchedule

* Removed
   * Request-WUGAuthToken, built into Get-WUGAPIResponse
   * Get-WUGDeviceAttributes, built into Get-WUGDeviceAttribute
   * Set-WUGDeviceAttributes, built into Set-WUGDeviceAttribute
   * Get-WUGDevices, built into Get-WUGDevice.
   * Get-WUGDeviceGroups, built into Get-WUGDeviceGroup

## 0.1.12 - 2024-08-23
### Changed
* Changed
  * Connect-WUGServer -IgnoreSSLErrors parameter now tries to force ignoring certificate errors
  * Refactor Connnect-WUGServer, Disconnect-WUGServer, Get-WUGAPIResponse, Get-WUGDevice, Get-WUGDeviceAttribute Get-WUGDeviceAttributes, Get-WUGDeviceGroup, Get-WUGDeviceGroups, Get-WUGDevices, Get-WUGDeviceTemplate, Remove-WUGDevice, Remove-WUGDevices, Set-WUGDeviceAttribute, Set-WUGDeviceAttributes, Set-WUGDeviceMaintenance, Set-WUGDeviceProperties

## 0.1.11 - 2024-04-01
### Changed
* Functions
  * Added
   * Get-WUGDeviceGroupReportCpu
   * Get-WUGDeviceGroupReportDiskSpaceFree
   * Get-WUGDeviceGroupReportDisk
   * Get-WUGDeviceGroupReportinterfaceDiscards
   * Get-WUGDeviceGroupReportinterfaceErrors
   * Get-WUGDeviceGroupReportinterfaceTraffic
   * Get-WUGDeviceGroupReportinterface
   * Get-WUGDeviceGroupReportMaintenance
   * Get-WUGDeviceGroupReportMemory
   * Get-WUGDeviceGroupReportPingAvailability
   * Get-WUGDeviceGroupReportPingResponseTime
   * Get-WUGDeviceGroupReportStateChange

 
  * Changed
   * -Limit parameter was set to a default value on some fuctions
   * -Limit parameter now has input validation on all functions
   * Fixed empty query string problems caused by the above change
  
## 0.1.10 - 2024-03-29
### Changed
* Functions
  * Get-WUGDeviceReportCpu added
  * Get-WUGDeviceReportDisk added
  * Get-WUGDeviceReportDiskSpaceFree added
  * Get-WUGDeviceReportInterface added
  * Get-WUGDeviceReportInterfaceDiscards added
  * Get-WUGDeviceReportInterfaceErrors added
  * Get-WUGDeviceReportInterfaceTraffic added
  * Get-WUGDeviceReportMemory added
  * Get-WUGDeviceReportPingAvailability added
  * Get-WUGDeviceReportPingResponseTime added
  * Get-WUGDeviceReportStateChange added
  * Small formatting changes on Get-WUGDeviceGroup, Get-WUGDeviceGroups, and Get-WUGDeviceAttributes

## 0.1.9 - ??
### I forgot to document, sorry!

## 0.1.8 - 2024-03-02
### Changed
* Functions
  * Add-WUGDevice - Parameters for credentials and subroles
 
## 0.1.1-0.1.7 - Release Date
### I forgot to document, sorry!

## Version Number - Release Date
0.1 - 2023-03-14

### Fixed
* Nothing, I dunno what's broken yet.

### Added
* Functions
  * Connect-WUGServer - Obtain authorization token for future API calls
  * Get-WUGAPIResponse - Handles all WhatsUp Gold API calls
  * Get-WUGDevice - Returns information from a single device using the DeviceID
  * Get-WUGDevices - Returns information for multiple devices using 
  * Get-WUGDeviceTemplate - Returns information for a single device template (for use with New-WUGDevices -Template $template)
  * New-WUGDevice - Add a single new device to be monitored using your own device template, or use pieces of other templates returned by Get-WUGDeviceTemplate.
  * New-WUGDevices - Add multiple new devices to be monitored
  * Remove-WUGDevice - Remove a single device from monitoring
  * Remove-WUGDevices - Remove multiple devices from monitoring
  * Set-WUGDeviceMaintenance - Enable or disable maintenance mode any amount devices
  * Set-WUGDeviceProperties - Set device properties for any amount of devices

### Changed
