# WhatsUpGoldPS v0.1.23

Changes since v0.1.22 expand discovery, reporting, and opt-in provisioning,
and improve connection security and core API reliability.

## Highlights

- **Interface grouping:** Guided profiles collect WUG interface status and
  traffic, optionally enrich interface details through SNMP, and generate
  local dashboards. CSV review, readiness checks, optional WUG navigation
  groups, publishing, and scheduled refreshes support controlled operations.
- **Inventory reporting:** Collect SNMP system and ENTITY-MIB information for
  monitored devices; produce hardware, firmware, and explicitly classified OT
  reports, snapshots, and change history. Optional custom-attribute updates
  support preview and read-back verification. Native WUG inventory fields are
  not written. See the [inventory guide](../helpers/inventory/README.md).
- **Zabbix migration:** A guided workflow reads Zabbix 6.0-7.4, supports
  redacted save/resume plans, and stages WUG changes for explicit `APPLY`
  approval. A separate offline converter handles supported SNMP template
  definitions. These are selective, experimental migration tools; unsupported
  requirements remain visible and require review.
- **Discovery:** Added UniFi Network and optional Protect, TLS certificate,
  configuration-drift, and network-neighbor workflows, plus Linux monitoring
  integration and Redfish hardware discovery. Azure, Proxmox, Hyper-V,
  LoadMaster, Docker, NVIDIA, and other providers received monitoring,
  reporting, inventory, and provisioning improvements. See the
  [discovery guide](../docs/discovery-guide.md) for provider-specific limits.
- **Safer provisioning and scheduling:** Shared synchronization reuses
  monitor-library entries, checks assignments before adding them, preserves
  last-known inventory when new values are missing, and reports lookup
  failures. Wizard and scheduled runs forward more provider options and
  surface errors. Strict WUG pushes remain opt-in and may leave partial
  changes on failure.
- **Connection security:** Inspect, enroll, and remove scoped HTTPS certificate
  pins with `Test-WUGCertificatePin`, `Get-WUGTrustedCertificate`, and
  `Remove-WUGTrustedCertificate`. `Get-WUGConnectionStatus` provides a
  secret-free connection snapshot.
- **API and testing fixes:** Attribute creation and updates send an explicit
  zero-length body where required, resolving HTTP 411 in geolocation tests.
  The master E2E runner collects module results, counts single failures
  correctly, and raises a terminating error on overall failure. Core module
  E2E tests are read-only by default; `-AllowWrites` is intended only for a
  disposable server.

## Compatibility

- Windows PowerShell 5.1 or later.
- WhatsUp Gold REST API access; individual discovery workflows may require
  provider-specific credentials, permissions, or network access.
- Bundled SharpSnmpLib 12.5.12 requires .NET Framework 4.7.1 or later on
  Windows PowerShell; bundled SSH.NET 2026.0.1 requires 4.6.2 or later.
  SSH.NET no longer supports DSA keys and removes some legacy algorithms;
  older SSH endpoints may need updated keys or configuration.
- Zabbix conversion is selective and experimental. UniFi WUG pushes require
  explicit acknowledgement that API keys are stored in monitor custom headers.
  OCI's current PowerShell modules require PowerShell Core; OCI strict push
  remains blocked.
- Existing schedules do not automatically become push-enabled. Review legacy
  token-bearing or static-owner monitors before replacing them.

## Validation and known limits

The 2026-12-28 Windows PowerShell 5.1 master E2E run reported **180 passed,
0 failed, 15 skipped**: module cmdlets 7/7, credential API 21/21, discovery
framework 99/99, discovery providers 13 passed and 15 skipped, and geolocation
40/40. A controlled single-failure probe confirmed the master runner's nonzero
failure exit. The skipped providers lacked configured targets or prerequisites;
core module write-mode tests were not run.

The live protocol harness uses dedicated vault entries under Windows PowerShell
5.1. Vaulted SNMPv2 and SNMPv3 system walks each retrieved 37 variables.
Vaulted SSH password and private-key authentication both connected and ran
`whoami`. Run `Save-DiscoveryCredential` to create or replace the dedicated
password and key entries, then run `helpers\test\Invoke-ProtocolE2ETest.ps1`.
The 2026-12-29 master rerun passed 187 tests with 14 provider-prerequisite
skips and no failures.

Separate live tests reported UniFi Network **5/5** and Cloud Cost **8 passed,
2 skipped** (Azure Reservations permission and unavailable OCI modules).
The standalone Cisco WLC test reported **2 passes and 2 failures**: an SNMP
timeout and an obsolete discovery script path. The approved single-AP test
stopped before device changes because its hard-coded monitor lookup found no
match, but exited zero despite the error.

The standalone SYSTEM scheduled-task test reported **8 passes, 1 failure, and
1 skip**. Its log check flagged `Devices failed: 0` despite successful discovery
and dashboard generation, and its process exited zero despite the reported
failure. The task was removed. The test harness has since been corrected to
recognize the zero count and propagate failures. A 2026-12-29 SYSTEM rerun
reported **9 passes, 0 failures, and 1 skip** (vault setup was skipped in favor
of the existing vault); discovery and dashboard generation succeeded and the
task was removed. These results do not establish complete provider or
write-path coverage. The complete GitHub Actions workflow was not run in this
E2E session.

## Upgrade

After v0.1.23 is published:

```powershell
Update-Module WhatsUpGoldPS
```

For the complete change list and migration limitations, see
[CHANGELOG.md](../CHANGELOG.md) and the [README](../README.MD).
