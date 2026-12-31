# Windows endpoint privacy inspection (preview)

This is a foreground, read-only inspection of the current user's recognized or explicitly selected applications on a Windows machine you own or are authorized to inspect. It is not an EDR, spyware detector, or complete telemetry source. It does not identify a particular hidden module or prove data theft. The collector installs no service, scheduled task or driver, changes no audit policy, and performs no privilege escalation or network transmission. Desktop summary storage is separately opt-in.

From the reviewed checkout, use the unified CLI (Windows PowerShell must be allowed to run scripts under your existing policy):

~~~powershell
node src/cli.js endpoint
node src/cli.js endpoint --events --network --minutes 15
node src/cli.js endpoint --process claude.exe --fingerprint
~~~

Alternatively, use the native PowerShell entry point (supports multiple exact process names and custom protected folders):

~~~powershell
.\src\endpoint\Inspect.ps1
.\src\endpoint\Inspect.ps1 -IncludeEvents -IncludeNetwork -Minutes 15
.\src\endpoint\Inspect.ps1 -ProcessName 'myassistant.exe' -IncludeEvents
.\src\endpoint\Inspect.ps1 -IncludeFingerprint
.\src\endpoint\Inspect.ps1 -IncludeEvents -ProtectedFolder 'C:\MyProject'
~~~

The commands emit JSON to stdout. Save only if needed and keep it private. No automatic upload. Names are catalog hints, not authenticated publisher identity. Inventory covers current session/current owner processes, optionally including up to 64 additional descendant hints of depth at most four plus best-effort current-user AppX, Start menu and uninstall registry hints, not all installed packages or other users. Up to 64 recognized/selected processes and 2,000 TCP rows are reported per inspection; up to eight distinct executable paths are eligible for optional fingerprinting; matching process rows reuse the per-snapshot result. Optional SHA256 is an on-disk executable hash, not loaded memory identity. Separate cache-only file signature verification can be unavailable or inconclusive; only fixed local drives, bounded file sizes, and non-reparse ancestor paths are accepted. Desktop compares observed hash sets between successive snapshots; legitimate updates can change them too. Optional file version metadata is untrusted on-disk metadata.

## Existing telemetry

- Security 4663: audited successful file read/list and registry query rights in selected standard user folders, explicit local custom folders and categorized registry paths. Requires pre-existing audit policy and matching SACL. It does not capture every ordinary file read.
- Security 5156: a permitted outbound connection, not proof of establishment or data transfer.
- Sysmon 3, 7, 12–14, 22: initiated connections, module loads, registry changes, DNS query hints. Requires Sysmon and relevant event configuration. Registry change is not registry read. Reported signing state comes from the event only.
- WMI-Activity 5858: selected system-query error diagnostics, weak PID/time correlation, not an audit of successful queries.
- Optional established TCP snapshot: address category and port, not traffic payload or historical connection coverage.

Event collection is bounded to a 1–60 minute window and up to 2,000 records per channel. Only events attributed to a current recognized/selected process or optional bounded descendant are returned; Security 4663 events also require the current user SID. PID, image, and creation time checks reduce attribution mistakes but are not immutable process identity. WMI diagnostics lack image confirmation. Ended processes, helpers, short-lived connections, browser extensions, unrecognized applications, encrypted traffic contents and unaudited queries may be missed. A public-looking address is not proof of an Internet destination.

The only correlation alert is audited access followed within 120 seconds by an initiated non-private-address connection for the same observed process instance. This is correlation, never proof of disclosure, and can represent normal application behavior. Empty events, unavailable logs, disabled logs and sampled logs are not a clean bill of health.

Reports omit raw document paths, document contents, registry values, usernames/SIDs, command lines, DNS names and IP addresses. Process names, PIDs, timestamps, categories and optional hashes are still sensitive metadata. Do not share reports without review. Existing Windows audit logs may themselves contain sensitive data; this tool reads relevant records in memory and does not modify them.

Microsoft references:
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663
- https://learn.microsoft.com/sysinternals/downloads/sysmon
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/wmi-activity-event-5858-logged-with-resultcode-0x80041032

Independent endpoint validation, sustained kernel event capture, stronger authenticated process identity, representative coverage evaluation and signed distribution remain future work. Product CI exercises synthetic event transformations and a real Windows process snapshot. A separate disposable hosted Windows fixture successfully tests one audited synthetic file read, child process lineage, loopback socket and privacy review decision under temporary fixture-only audit configuration. No product code modifies auditing. This does not prove coverage for actual AI applications.
