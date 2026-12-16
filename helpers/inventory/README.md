# SNMP inventory collection foundation

`InventoryHelpers.ps1` provides an initial SNMP system and ENTITY-MIB collector.
It reuses the SNMP walk and credential format from
`helpers\interfaces\InterfaceGroupSnmpHelpers.ps1`.

```powershell
. .\helpers\interfaces\InterfaceGroupSnmpHelpers.ps1
. .\helpers\inventory\InventoryHelpers.ps1
Initialize-InterfaceGroupSnmp
$profiles = @(Get-InterfaceGroupSnmpCredentials -Names 'MySnmpProfile' -Versions 'V2')
$inventory = Get-WUGSnmpInventory -Target '192.0.2.1' -Credential $profiles[0].Parameters
```

The SNMP result separates raw responses, normalized chassis facts, a native
inventory snapshot and synchronization results. The standalone SNMP collector
does not retrieve WUG native inventory or perform synchronization. A device
with multiple chassis is marked ambiguous instead of arbitrarily assigning
component values to the device. Empty SNMP responses are unavailable, not proof
that a device does not support a method.

`New-WUGInventoryRecord` combines a WUG device, its collection result and any
explicitly supplied groups/classification without inferring OT status from the
manufacturer. `Get-WUGInventoryReportData` computes completeness against the
entire input scope and separates unavailable, failed and unsupported collection.
It produces firmware, hardware, OT and synchronization projections.

`Export-WUGInventoryReports` reuses `Export-DynamicDashboardHtml` and the
existing Bootstrap report template. It creates searchable/sortable HTML
dashboards and CSV/JSON exports. OT records are included only when their
classification was explicitly set to `OT`. Reports label attributes
`Native Field Not Writable` unless a synchronization result explicitly records
their state. Collected firmware alone is never reported as synchronized.

`Sync-WUGInventoryAttributes` is an explicit alternative target for collected
values. It writes namespaced WUG device attributes such as
`WhatsUpGoldPS.Inventory.FirmwareVersion`; these are custom device attributes,
not native inventory fields. It reads the value back from WUG after a write and
marks it `Synchronized` only when the exact value is verified. Reports keep this
attribute synchronization view separate from native-field synchronization.
Missing collection values, failed writes or verification, pending dry runs, and
manually managed attributes have distinct statuses.

```powershell
# Preview changes without writing WUG attributes.
$preview = Sync-WUGInventoryAttributes -Inventory $inventory -WhatIf
Export-WUGInventoryReports -Inventory $preview.Inventory -OutputPath '.\InventoryPreview'

# Apply changes after reviewing the per-attribute confirmation prompts.
$sync = Sync-WUGInventoryAttributes -Inventory $inventory -Confirm
Export-WUGInventoryReports -Inventory $sync.Inventory -OutputPath '.\InventoryReports'
```

Default attribute names are namespaced to WhatsUpGoldPS and can be overridden
with `-AttributeNameMap`. Use `-ManuallyManagedAttributeNames` with exact WUG
attribute names to prevent automatic updates to selected attributes. The
returned `Results` and the `Inventory-Attribute-Synchronization` HTML/CSV report
show the collected value, existing value, target attribute, verification
status, timestamp, and errors. The `Inventory-Synchronization` report remains
about native WUG inventory fields and will continue to show those fields as
unwritable unless a verified native update path is implemented.

`Get-WUGInventory` collects SNMP system and ENTITY-MIB data for monitored WUG
devices, optionally filtered by IPv4 CIDR and device ID. It uses a named SNMP
credential from the existing vault and reads native layer-2 inventory from the
WUG device template when available. CIDR inputs follow standard network
boundaries; host bits in a subnet address are normalized to the network start.
It does not scan addresses that are not already monitored in WUG.
Classification is unclassified by default and can be set for individual WUG
device IDs using `-ClassificationByDeviceId`.

```powershell
Connect-WUGServer -AutoConnect
$inventory = Get-WUGInventory -Subnet '192.0.2.0/24' `
    -SnmpCredentialName 'MySnmpProfile' -SnmpVersion V2 `
    -ClassificationByDeviceId @{ '42' = 'OT' }
Export-WUGInventoryReports -Inventory $inventory -OutputPath '.\InventoryReports'
```

Native inventory reads are snapshots only. The published WUG 2026.1 REST
specification defines `PUT /api/v1/devices/{deviceId}/properties`, but its
`DevicePropertiesWithName` body has no manufacturer, model, firmware, serial
number or hardware revision fields. The template application endpoint is not
documented as an update operation for existing inventory values. WUG device
attributes are a separate feature and are not treated as native inventory
fields. See the [official REST API specification](https://docs.ipswitch.com/NM/WhatsUpGold2026_1/02_Guides/rest_api/index.html).

No verified existing-device native inventory write mapping is available, so
native field synchronization must remain disabled. A collected value is never
reported as synchronized without a matching verified read-back. Scheduled
collection and report generation can be run through
`Invoke-WUGInventoryScheduledRun`. It connects with the existing protected WUG
credential (`Connect-WUGServer -AutoConnect`), uses the SNMP vault profile, and
disconnects in `finally`. No actual Windows scheduled task is registered by
the module.

```powershell
powershell.exe -NoProfile -File .\helpers\inventory\Invoke-WUGInventoryScheduledRun.ps1 `
    -SnmpCredentialName 'MySnmpProfile' -VaultScope CurrentUser `
    -Subnet '192.0.2.0/24' -OutputPath '.\InventoryReports'
```

Each scheduled run stores a timestamped JSON snapshot under
`<OutputPath>\History`, compares it with `Inventory-Latest.json`, and writes
HTML/CSV/JSON change reports through the existing dashboard renderer. The
first run establishes a baseline without reporting changes. Snapshots are not
automatically pruned; apply an organization-approved retention policy to that
directory.

Snapshots can also be exported, imported, and compared independently using
`Export-WUGInventorySnapshot`, `Import-WUGInventorySnapshot`, and
`Compare-WUGInventorySnapshots`. The comparison ignores collection timestamps
and raw collection payloads so routine polling does not look like an asset
change. `Export-WUGInventoryHistoryReport` generates the comparison report
using the shared dashboard engine.

Scheduled attribute synchronization is opt-in. The scheduled runner never
writes attributes unless `-SyncToAttributes` is supplied. Use
`-SyncToAttributes -WhatIfAttributeSync` to generate reports and snapshots for a
dry run without writing attributes. Native inventory-field synchronization
remains disabled because there is no verified existing-device native write
mapping. Do not treat collected firmware as native inventory synchronization.

Run the local fixture tests with:

```powershell
powershell.exe -NoProfile -File .\helpers\test\Invoke-WUGSnmpInventoryTest.ps1
powershell.exe -NoProfile -File .\helpers\test\Invoke-WUGInventoryAttributeSyncTest.ps1
powershell.exe -NoProfile -File .\helpers\test\Invoke-WUGInventoryHistoryTest.ps1
powershell.exe -NoProfile -File .\helpers\test\Invoke-WUGInventoryScheduledRunTest.ps1
```
