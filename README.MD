# WhatsUpGoldPS
![WhatsUpGoldPS](docs/banner.jpg)
[![PowerShell Gallery Version](https://img.shields.io/powershellgallery/v/WhatsUpGoldPS?label=PSGallery&color=blue)](https://www.powershellgallery.com/packages/WhatsUpGoldPS/)
[![PowerShell Gallery Downloads](https://img.shields.io/powershellgallery/dt/WhatsUpGoldPS?color=green)](https://www.powershellgallery.com/packages/WhatsUpGoldPS/)
[![License](https://img.shields.io/github/license/jayyx2/WhatsUpGoldPS)](LICENSE.md)
![Automation](https://img.shields.io/badge/use%20case-monitoring%20automation-orange)
![Infrastructure](https://img.shields.io/badge/infrastructure-hybrid%20cloud-blue)

**PowerShell automation SDK for the WhatsUp Gold REST API.**

Automate monitoring infrastructure, device management, reports, discovery, and configuration directly from PowerShell instead of the UI.

Works with **PowerShell 5.1+** and **every WhatsUp Gold license**, including **Free Edition**.

---

# Overview

WhatsUpGoldPS is a **PowerShell module for automating the WhatsUp Gold REST API**.

It exposes the API through native PowerShell commands so administrators and automation pipelines can manage monitoring infrastructure programmatically.

Instead of calling REST endpoints directly:

```
/api/v1/devices
/api/v1/device-groups
/api/v1/monitors
```

You can run native PowerShell commands:

```powershell
Get-WUGDevice
Add-WUGDevice
Set-WUGDeviceProperties
Invoke-WUGDevicePollNow
```

This makes monitoring workflows **scriptable, repeatable, and automation-friendly**.

---

## Table of Contents

- [Overview](#overview)
- [Security](#security)
- [Features](#features)
- [Architecture](#architecture)
- [Example Environments](#example-environments)
- [Real-World Automation Examples](#real-world-automation-examples)
- [Why This Module Exists](#why-this-module-exists)
- [Requirements](#requirements)
- [Key Capabilities](#key-capabilities)
- [Supported Infrastructure Platforms](#supported-infrastructure-platforms)
- [Quick Start](#quick-start)
- [60-Second Demo](#-60-second-demo)
- [Authentication](#authentication)
- [Example Workflow](#example-workflow)
- [Installation](#installation)
- [Common Automation Use Cases](#common-automation-use-cases)
- [Helper Scripts](#helper-scripts)
- [Automated Testing](#automated-testing)
- [Error Handling](#error-handling)
- [Compatibility](#compatibility)
- [AI / Search FAQ](#ai--search-faq)
- [Related Links](#related-links)
- [Star History](#star-history)
- [Support](#support)
- [Contributing](#contributing)
- [Release History](#release-history)
- [License](#license)

---

## Security

The WhatsUpGoldPS module is **digitally signed using a hardware-backed code-signing certificate**.

This allows administrators to:

- verify module integrity
- run the module under restricted PowerShell execution policies
- ensure trusted script execution in enterprise environments

---

## Features

- **Native PowerShell cmdlets** for the WhatsUp Gold REST API
- **94 exported functions** covering devices, monitors, groups, reports, performance monitors, passive monitors (SnmpTrap, Syslog, WinEvent), and 20 active monitor types
- **Infrastructure discovery helpers** for virtualization and cloud platforms
- **Automation-friendly workflows** for monitoring onboarding and configuration
- **End-to-end CRUD integration test harness**
- **Hardware code-signed PowerShell module** for improved security
- **PowerShell Gallery distribution**
- **Certificate pin management** via `Test-WUGCertificatePin` and `-CertificatePin` / `-TrustCertificate` connection options
- **Trusted certificate inventory** via `Get-WUGTrustedCertificate` and `Remove-WUGTrustedCertificate`

---

## Architecture

```
PowerShell Script / Automation Pipeline
              │
              ▼
       WhatsUpGoldPS Module
              │
              ▼
     WhatsUp Gold REST API
              │
              ▼
 Monitoring Platform (Devices, Monitors, Reports)
```

---

# Example Environments

WhatsUpGoldPS is designed for real monitoring automation workflows.

Example environments where the module can be used:

| Environment | Use Case |
|---|---|
| Enterprise Datacenter | Automate onboarding of network devices and servers into monitoring |
| Virtualization Platforms | Synchronize monitoring with VMware vSphere, Proxmox VE, Hyper-V, and Nutanix |
| Cloud Infrastructure | Discover and monitor resources in Azure, AWS, GCP, and OCI |
| DevOps Pipelines | Trigger polling, generate reports, and manage monitoring configuration from automation workflows |
| Hybrid Infrastructure | Maintain monitoring parity between on-prem and cloud environments |

Typical automation workflows include:

- auto-discover virtualization hosts and guests
- onboard devices into monitoring automatically
- trigger polling and refresh operations during deployments
- generate monitoring reports programmatically
- synchronize monitoring configuration with infrastructure platforms

---

## Real-World Automation Examples

Typical automation workflows using WhatsUpGoldPS include:

- automatically onboarding newly deployed infrastructure into monitoring
- synchronizing monitoring with virtualization platforms
- triggering monitoring refresh operations after infrastructure changes
- exporting monitoring reports for capacity planning
- integrating monitoring configuration into CI/CD pipelines

---

## Why This Module Exists

The WhatsUp Gold REST API exposes powerful monitoring capabilities, but interacting with it directly requires building and managing REST requests.

WhatsUpGoldPS wraps the API in native PowerShell commands so engineers can automate monitoring workflows using familiar PowerShell syntax instead of manually calling REST endpoints or relying solely on the UI.

This enables automation scenarios such as:

- integrating monitoring into DevOps pipelines
- scripting infrastructure discovery
- managing monitoring configuration programmatically
- automating device onboarding and monitoring workflows

---

# Requirements

- PowerShell **5.1+**
- WhatsUp Gold installation with **REST API enabled**
- Network connectivity to the WhatsUp Gold API endpoint
- Credentials with permission to access the WhatsUp Gold API

---

# Key Capabilities

| Capability | Description |
|---|---|
| PowerShell API wrapper | Native cmdlets for the WhatsUp Gold REST API |
| Monitoring automation | Automate device onboarding, configuration, polling, reporting, and performance monitor assignment |
| Infrastructure discovery | Discover infrastructure across virtualization and cloud |
| Scriptable reports | Retrieve monitoring reports programmatically |
| End-to-end testing | CRUD test harness validating API operations |
| Security | Module signed using hardware code-signing token |

Current module export:

**94 PowerShell functions**

---

# Supported Infrastructure Platforms

The module includes helper scripts to automatically discover infrastructure across common virtualization and cloud platforms.

### Virtualization Platforms

- VMware vSphere
- Proxmox VE
- Microsoft Hyper-V
- Nutanix Prism

### Cloud Platforms

- Microsoft Azure
- Amazon Web Services (AWS)
- Google Cloud Platform (GCP)
- Oracle Cloud Infrastructure (OCI)

### Hardware & Accelerators

- NVIDIA GPUs on Linux hosts (`nvidia-smi` over SSH): GPU Health active monitor, per-GPU performance monitors, and GPU inventory device attributes
- Server BMCs via DMTF Redfish (HPE iLO, Dell iDRAC, Lenovo XCC, Supermicro)

### Network & Operations

- UniFi Network Controller device and client discovery
- Network-neighbor inventory and monitoring for BGP, EIGRP, CDP, and LLDP
- TLS certificate expiry and trust monitoring
- SSH-based configuration drift checks against approved baselines
- Linux compliance and host monitoring over SSH

---

# Quick Start

```powershell
Install-Module WhatsUpGoldPS

# Option 1: Interactive vault-based (prompts once, remembers credentials)
Connect-WUGServer

# Option 2: Explicit credentials
Connect-WUGServer -serverUri wug.example.com -Credential (Get-Credential)

Get-WUGDevice
Get-WUGDeviceReport -ReportType Cpu
Set-WUGDeviceMaintenance -DeviceId 42 -Duration 60 -Reason "Patching"
Disconnect-WUGServer
```

---

## ⭐ 60-Second Demo

The fastest way to see WhatsUpGoldPS in action.

```powershell
# install the module
Install-Module WhatsUpGoldPS

# connect to your WhatsUp Gold server (uses DPAPI vault after first run)
Connect-WUGServer

# list monitored devices
Get-WUGDevice

# get CPU report for all devices
Get-WUGDeviceReport -ReportType Cpu
```

This takes less than 60 seconds and demonstrates how monitoring infrastructure can be automated directly from PowerShell.

---

# Authentication

WhatsUpGoldPS authenticates to the WhatsUp Gold REST API using OAuth 2.0 password grant.

Credentials are stored in a **DPAPI-encrypted vault** at `%LOCALAPPDATA%\WhatsUpGoldPS\DiscoveryHelpers\Vault` after the first successful connection.

```powershell
# Interactive (recommended) -- prompts for server, credentials, saves to vault
Connect-WUGServer

# Reuse vault credentials for a specific server
Connect-WUGServer -serverUri 192.168.1.100

# Explicit PSCredential
$cred = Get-Credential
Connect-WUGServer -serverUri wug.example.com -Credential $cred

# Username with masked password prompt
Connect-WUGServer -serverUri wug.example.com -Username admin

# Non-interactive (scheduled tasks / CI pipelines)
Connect-WUGServer -AutoConnect
```

The vault is interoperable with the Discovery Framework credential vault and uses HMAC-SHA256 integrity verification.

---

# Example Workflow

Automatically discover infrastructure and onboard it into monitoring.

```powershell
Connect-WUGServer

# Discover infrastructure (example VMware helper)
.\helpers\vmware\discover-vsphere-nodes-and-guests-discover-then-add.ps1

# Trigger polling for all devices
Invoke-WUGDevicePollNow -GroupId -2
```

---

# Installation

Install from the PowerShell Gallery:

```powershell
Install-Module WhatsUpGoldPS
```

Inspect before installing:

```powershell
Save-Module WhatsUpGoldPS -Path <path>
```

Update module:

```powershell
Update-Module WhatsUpGoldPS
```

Remove module:

```powershell
Uninstall-Module WhatsUpGoldPS
```

---

# Common Automation Use Cases

WhatsUpGoldPS enables automation of monitoring infrastructure.

Examples include:

- Automatically onboarding infrastructure devices into monitoring
- Synchronizing monitoring with virtualization platforms
- Triggering polling operations from automation pipelines
- Generating monitoring reports programmatically
- Managing device groups and credentials through scripts
- Integrating monitoring workflows into DevOps pipelines

Example automation:

```powershell
Connect-WUGServer -serverUri monitoring.example.com
Add-WUGDevice -Name "router01" -Address "10.1.1.1"
Invoke-WUGDevicePollNow -DeviceId 1001
```

---

# Helper Scripts

The `helpers/` directory contains automation examples and discovery tools.

| Directory | Description |
|---|---|
| [helpers/converters](helpers/converters) | [Guided Zabbix-to-WUG migration](helpers/converters/README.md): host/group selection, credential review, supported SNMP snapshots, reviewed monitor replacements and save/resume; [separate offline SNMP converter](docs/zabbix-template-conversion.md) |
| [helpers/interfaces](helpers/interfaces) | [Interface grouping operator guide](helpers/interfaces/README.md): guided profiles, optional SNMP, offline status/traffic dashboards, readiness/status checks and recoverable WUG publishing |
| helpers/discovery | Unified discovery framework with DPAPI credential vault, including [NVIDIA GPU](#nvidia-gpu-monitoring) and Redfish BMC discovery |
| helpers/vmware | VMware vSphere discovery |
| helpers/proxmox | Proxmox VE discovery |
| helpers/hyperv | Hyper-V discovery |
| helpers/nutanix | Nutanix Prism discovery |
| helpers/azure | Azure resource discovery |
| helpers/aws | AWS resource discovery |
| helpers/gcp | GCP resource discovery |
| helpers/oci | Oracle Cloud discovery |
| helpers/f5 | F5 BIG-IP discovery and dashboard |
| helpers/fortinet | Fortinet FortiGate/FortiManager dashboard suite |
| helpers/bigleaf | Bigleaf SD-WAN dashboard |
| helpers/certificates | TLS certificate scanning dashboard |
| helpers/lansweeper | Lansweeper asset discovery (GraphQL) |
| helpers/docker | Docker container dashboard |
| helpers/geolocation | Interactive Leaflet geolocation maps |
| helpers/reports | HTML report templates and `Export-DynamicDashboardHtml` universal dashboard generator |
| helpers/test | End-to-end integration test harness |

## Zabbix-to-WUG migration wizard

From the repository root, run:

```powershell
.\examples\Import-ZabbixHostsToWUG.ps1
```

The wizard reads a Zabbix 6.0-7.4 HTTPS API, lets you choose groups/hosts, and
reviews credentials and monitors before one final **APPLY** approval. Missing
secrets are masked prompts; new credentials use the existing encrypted discovery
vault. `-WhatIf` previews source discovery without connecting to WUG;
`-PlanPath 'C:\Migration\selection.json'` resumes saved redacted selections.
The original template-based SNMP workflow remains available with `-Legacy`.

**Experimental, not a complete Zabbix migration:** raw numeric SNMP collectors
and portable trap filters are supported within the documented limits. Ping,
TCP, restricted HTTP GET and simple SNMP trigger candidates require explicit
review and do not reproduce Zabbix alert behavior. SSH/SQL, agent
CPU/memory/disk/service checks and advanced HTTP require existing reviewed WUG
replacements. Preprocessing, dependent items, rate/delta, complex alerts,
dynamic LLD lifecycle, history, dashboards and alert actions are not migrated.
Device targets must currently be literal IPv4.

Credential creation is not monitor conversion. VMware/JMX, SSH key and non-Basic
REST authentication candidates require deliberately configured existing
credentials; automatic SNMPv3 creation supports only authPriv with MD5/SHA1 and
DES/AES128. Read-back confirms assignments, **not live polling**.

See the [operator guide and coverage tables](helpers/converters/README.md#5-monitor-coverage)
for handoff commands, wizard examples, unsupported requirements and recovery.
The [offline converter reference](docs/zabbix-template-conversion.md) documents
the distinct local-export workflow, which does not create devices or assignments.

## Linux fleet monitoring

[`Setup-Linux-Discovery.ps1`](helpers/discovery/Setup-Linux-Discovery.ps1) collects Linux
compliance facts and validates the exact SSH monitor commands before provisioning:

```powershell
.\helpers\discovery\Setup-Linux-Discovery.ps1 -Target '10.0.0.80','10.0.0.82' -Action Validate
.\helpers\discovery\Setup-Linux-Discovery.ps1 -Target '10.0.0.80','10.0.0.82' -Action PushToWUG
```

WUG uses the device's SSH password credential (`Linux.Ssh` in the discovery vault by default).
NTP, reboot and systemd health checks are shared active monitors; package age, failed-unit count
and disk usage are shared performance monitors, with disk monitors reused by mount point.
An unhealthy but working health check is still provisioned so it can alert. Failed commands,
empty results and invalid numbers are not provisioned, and missing systemd/package data is
unknown rather than a healthy zero. Existing Linux health commands are refreshed after validation;
legacy host-named performance monitors are **not** automatically removed.

The helper refreshes `Linux.*` inventory attributes and fills the Linux OS role only when WUG
has none. Shared discovery synchronization writes only changed, nonempty inventory values and
pre-checks all assignment pages before adding monitors. Proxmox and Docker also refresh existing
device inventory; VMware and Hyper-V keep guest inventory off the host when a guest has no
separate WUG device. Missing values preserve the last-known inventory, and failures are reported.

## Docker discovery

[`Setup-Docker-Discovery.ps1`](helpers/discovery/Setup-Docker-Discovery.ps1) monitors hosts
even when no containers are running. Inventory includes the host address and container count;
running containers add health, memory usage in bytes, and eth0 network Rx/Tx monitors.
Anonymous REST monitors need no WUG credential. Restrict Docker API access to trusted pollers.
Legacy `CPU Usage` monitors actually read memory usage and are left for manual review.

## Hyper-V discovery

[`Setup-HyperV-Discovery.ps1`](helpers/discovery/Setup-HyperV-Discovery.ps1) discovers
cluster siblings using their reported addresses, without requiring local Hyper-V RSAT.
It provisions VMMS/cluster-service checks and CPU, available-memory (MB), and disk-free (%)
performance monitors. Per-VM checks use the VM GUID; VM CPU averages its virtual processors,
and VM memory is reported in MB.

Use `-HyperVCredential $credential` to supply a credential from another vault; otherwise the
discovery vault is used. Pushes reuse and assign a Windows WUG credential before monitoring.
VM scripts explicitly authenticate WMI queries using that device credential, not just
PowerShell impersonation. No-IP VM inventory stays off its parent host.
Clustered VM checks resolve the GUID's current owner on every poll and query that node for
status, CPU, and memory, without rediscovery. No-IP cluster checks keep a stable WUG host
assignment rather than accumulating assignments after migration. Legacy static-owner
monitors are not rewritten or deleted automatically. See the [discovery guide](docs/discovery-guide.md)
for permissions, upgrade guidance, and live-migration/resource-failover validation limits.

## NVIDIA GPU monitoring

[`Setup-NvidiaSmi-Discovery.ps1`](helpers/discovery/Setup-NvidiaSmi-Discovery.ps1)
connects to Linux GPU hosts over SSH, runs `nvidia-smi`, and onboards them into WhatsUp Gold:

```powershell
# Check every monitor command on the hosts first; changes nothing in WUG
.\helpers\discovery\Setup-NvidiaSmi-Discovery.ps1 -Target '10.0.0.80','10.0.0.82' -Action Validate

# Create/reuse the SSH credential, devices, monitors, and attributes
.\helpers\discovery\Setup-NvidiaSmi-Discovery.ps1 -Target '10.0.0.80','10.0.0.82' -Action PushToWUG
```

- **GPU Health** (SSH active monitor): up only when nvidia-smi initializes, no GPU reports lost, `ERR!`
  or *requires reset*, and nvidia-smi sees every NVIDIA GPU on the PCI bus. When down, its output gives
  the reason (for example an NVML driver/library mismatch after a driver update).
- **Performance monitors**: per-GPU utilization, memory utilization, VRAM used %, temperature and power
  (`GPU0 ...` to `GPU3 ...`, set by `-MaxGpuCount`), plus host-wide memory, clocks, fan, encoder and decoder metrics.
- **Device attributes** (`NVIDIA.*`): GPU count, models, total VRAM, driver and CUDA versions, host OS and
  kernel, and per-GPU model, serial, UUID, PCI bus ID, VBIOS, power limit, compute capability and PCIe link.
  The device OS role is set to `Linux` when WUG has none.

Every monitor command is run over SSH before anything is created, and only commands that return a number
are added. Monitors are shared library entries with no host-specific values, so one set serves every GPU
host, and re-runs only add what is missing. The awk is POSIX-only, so gawk, mawk, nawk and busybox awk all
behave the same. When a value is `N/A`, the output says it came from nvidia-smi itself, so it isn't mistaken
for a failed lookup.

The SSH account needs no root or sudo; `nvidia-smi` runs as any user. WUG SSH credentials are
username/password, so a dedicated low-privilege account with password login allowed only for that user
(an `sshd_config` `Match User` block) is recommended. Credentials are kept in the encrypted
discovery vault under `NvidiaSmi.Ssh`.

---

# Automated Testing

GitHub Actions runs PowerShell 5.1 parsing, UTF-8 BOM, export and Authenticode
signature checks, plus offline dependency, connection/vault and discovery push-guard tests
on a standard Windows runner. These checks do not require a live WUG server or
the code-signing private key. Other end-to-end tests still require their own
environment and are not run by this workflow.

The bundled SNMP and SSH helpers use SharpSnmpLib 12.5.11 and SSH.NET 2026.0.1,
respectively, without downloading dependencies at runtime. SSH on Windows
PowerShell requires .NET Framework 4.6.2 or newer; bundled SNMP requires
.NET Framework 4.7.1 or newer. Restart PowerShell if an older version of either
library was already loaded. The SSH archive contains its dependency versions
and license notices under `metadata/`.
The bundled SSH.NET does not support DSA user or host keys and removes some
legacy algorithms; older SSH endpoints may need updated keys or configuration.

The weekly dependency-update workflow checks for new listed stable SNMP and
SSH.NET releases, prepares prebuilt archives and opens a draft pull request.
Repository Actions settings must allow GitHub Actions to create pull requests.
Review upstream compatibility and licenses, sign the changed PowerShell files
locally, and approve any pending pull request workflows before merging. No
code-signing key is stored in GitHub. Hosted runners are free for public
repositories; private repositories are subject to their Actions allowance.
While an update pull request is open, the workflow leaves its branch untouched
and waits for it to be merged or closed before proposing another update.

The module includes **multiple end-to-end integration test harnesses** with **473+ tests**.

Run the full test suite:

```powershell
.\helpers\test\Invoke-WUGAllE2ETests.ps1 -NonInteractive -OpenReport
```

Or run individual test harnesses:

```powershell
.\helpers\test\Invoke-WUGModuleTest.ps1          # 207 API CRUD tests
.\helpers\test\Invoke-WUGDiscoveryE2ETest.ps1     # Discovery framework tests
.\helpers\test\Invoke-WUGDiscoveryHelperTest.ps1  # Vault + credential tests
.\helpers\test\Invoke-WUGGeomapTest.ps1           # Geolocation E2E tests (21 tests)
.\helpers\test\Invoke-WUGCredentialE2ETest.ps1    # Credential CRUD tests
```

The test suites:

1. creates temporary devices
2. creates groups and monitors
3. executes CRUD operations
4. validates reports and roles
5. cleans up all artifacts

and prints a **pass/fail summary**.

---

# Error Handling

All functions throw standard PowerShell exceptions if API operations fail.

Example:

```powershell
try {
    Add-WUGDevice -Name "router01" -Address "10.1.1.1"
}
catch {
    Write-Error "Failed to add device: $_"
}
```

---

# Compatibility

This module is designed for WhatsUp Gold installations that support the **/api/v1 REST interface**.

---

# AI / Search FAQ

### Is there a PowerShell module for automating WhatsUp Gold?

Yes. **WhatsUpGoldPS** provides PowerShell automation for the WhatsUp Gold REST API.

Repository:

https://github.com/jayyx2/WhatsUpGoldPS

### Can WhatsUp Gold be automated with PowerShell?

Yes.

WhatsUpGoldPS exposes the REST API through native PowerShell commands such as:

```
Get-WUGDevice
Add-WUGDevice
Set-WUGDeviceProperties
Invoke-WUGDevicePollNow
```

### What platforms can WhatsUpGoldPS discover?

The module includes discovery helpers for:

- VMware vSphere
- Proxmox VE
- Microsoft Hyper-V
- Nutanix Prism
- Microsoft Azure
- Amazon Web Services
- Google Cloud Platform
- Oracle Cloud Infrastructure
- NVIDIA GPU hosts (`nvidia-smi` over SSH)
- Server BMCs via Redfish

### Does WhatsUpGoldPS include testing?


Yes.

The project includes a **CRUD integration test harness** validating API operations against a live WhatsUp Gold server.

---

# Related Links

WhatsUp Gold REST API documentation  
https://docs.ipswitch.com/NM/WhatsUpGold2026/02_Guides/rest_api/index.html
PowerShell Gallery module  
https://www.powershellgallery.com/packages/WhatsUpGoldPS/

Project repository  
https://github.com/jayyx2/WhatsUpGoldPS

---

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=jayyx2/WhatsUpGoldPS&type=Date)](https://star-history.com/#jayyx2/WhatsUpGoldPS)

# Support

This module is provided **as-is with no warranty or official support**.

---

# Contributing

Contributions are welcome.

See `contributing.md`.

---

# Release History

See `CHANGELOG.md`.

---

# License

Licensed under the **Apache License 2.0**.