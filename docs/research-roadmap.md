# Research and implementation boundaries (2026-12-31)

## Foundation and application intelligence
Microsoft Win32_Process documentation describes PID reuse and parent CreationDate checks: https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-process
Get-AppxPackage current-user inventory: https://learn.microsoft.com/en-us/powershell/module/appx/get-appxpackage
Authenticode signature verification: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature
Offline trust checking requires explicit cache-only WinVerifyTrust options: https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data
Implemented grouping, creation-time-qualified recognized parent hints, unique executable-path hash budgeting, file version metadata and current-user package name hints. Native support adds cache-only WinVerifyTrust file verification and publisher extraction only from successful trust state. Missing certificate/revocation cache or catalog-only signing can prevent validation. This does not authenticate the running memory image or grant trust based on a name. Optional bounded descendant hints require current owner/session, parent creation-time ordering, and depth/count caps. Lineage is not identity; unrelated or short-lived helpers may be missed. Start menu app names add best-effort installation hints. Unsigned scripts remain subject to execution policy: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies

## Behavioural telemetry
Security 4663 records audited access rights used: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663
Sysmon event semantics: https://learn.microsoft.com/sysinternals/downloads/sysmon
ETW session control can require elevated or delegated privileges: https://learn.microsoft.com/en-us/windows/win32/etw/controlling-event-tracing-sessions
Native volume mapping uses QueryDosDeviceW (https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-querydosdevicew) to match NT device paths in audit records, never suffix-only matching. Existing WFP 5156 permitted outbound connection events are distinct from established connections (https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5156). Product reads existing event records only, no audit configuration changes or new ETW sessions. A separate non-distributed CI fixture enables successful file auditing only on a disposable hosted Windows runner, sets a SACL on one synthetic file, checks the actual 4663 evidence and loopback socket, restores original audit policy and deletes the fixture. It never runs on the user's device. Source: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-file-system Distinguish source samples with records but no attributed events. WMI diagnostics are not successful query audits. Unavailable telemetry remains unavailable; do not infer absence of intrusive behaviour. Live kernel ETW, complete file/registry reads and hardware query visibility are not implemented.

## Network intelligence
Get-NetTCPConnection exposes current connections: https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection
Sysmon 3 and 22 provide destination hostname hints and process DNS observations, not authenticated service identities. Only known service categories are retained; no active resolution. TCP service hints require a matching attributed Sysmon connection event with the same process, destination token and port; conflicting or absent hints remain ambiguous or unclassified. TCP destination and socket identifiers are HMAC pseudonyms keyed per desktop session. Never export the key or raw addresses; tokens are linkable within session. Connection history is capped at 4,000, first/last sample times do not prove continuous duration.
TCP EStats needs collection enabled and may require administrative access: https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getpertcpconnectionestats
No byte accounting, packet capture or audit policy changes. No destination reputation queries. Novelty compares preceding samples, not a trusted allowlist.

## Privacy decisions
NIST Privacy Framework risk management: https://www.nist.gov/privacy-framework/privacy-framework-11-privacy-risk-management-practices
Deterministic review rules distinguish missing telemetry, observed sensitive access, weak WMI diagnostics, reported unsigned module hints and access/connection correlation. No numerical risk score or confirmed disclosure claim. Snapshot drift is not an anomaly verdict. No automatic blocking or policy enforcement. Session history is memory only; explicit snapshot export remains. No claim of NIST compliance.

## Distribution and remaining gates
The current PowerShell/WPF preview respects existing execution policy. A signed compiled distribution, approved Falcon compatibility, independently reviewed native telemetry, real audited access validation, stronger process and package identity, persistent storage and representative detection evaluation are outstanding. Never disable or evade endpoint protection.
