# Windows desktop preview

Download the shadow-ai-windows-desktop-preview artifact from a reviewed CI run, extract the entire ZIP to a local directory, and open Start-ShadowAI.cmd on Windows 11. No Node installation is needed for the endpoint tabs. Keep the extracted directory together. Alternatively run:

~~~powershell
powershell.exe -NoProfile -STA -File .\src\desktop\Desktop.ps1
~~~

Windows PowerShell 5.1 and WPF are built into supported Windows installations. Node.js 22 or 24 is required only for repository scanning. Existing execution policy is respected; the launcher does not bypass it. No installation, automatic elevation, firewall change, audit configuration, background service or startup registration is performed.

## Workflow

1. Open Settings and opt into event records, TCP snapshots or executable fingerprints as needed.
2. Inspect now for one snapshot, or Start monitoring to repeat foreground snapshots. The next inspection starts after the selected interval following completion. Stop or close the window to stop the worker. Monitoring and repository scanning do not overlap.
3. Review telemetry coverage before interpreting results. An unavailable source or empty sample does not prove safety.
4. Inspect App inventory, Processes, Activity, Network, Assessment, Changes, Connections and Privacy alerts. Review signals are correlations, not confirmation of disclosure.
5. History stores up to 20 snapshot summaries in memory. Overlapping event windows can show the same evidence more than once. Export snapshot writes the latest JSON report only to a chosen file. Optional saved history stores timestamp and aggregate counts only using system SQLite under the current user's local app data folder. It is off by default, retains at most 200 rows from the last 30 days when writing, and can be cleared explicitly. The database is not encrypted. No raw event history is persisted.
6. Code scanner uses the existing static scanner on a selected local folder, and supports explicit JSON export. It does not execute the target repository. Run from a trusted environment with a trusted Node executable.

This is a native WPF preview using the existing PowerShell/Node engines rather than Tauri/Rust. It is not a continuous kernel event stream, a system tray agent, an MSI installer, an authenticated running-process publisher inventory or an independent endpoint security assessment. No complete visibility into hidden modules, screen capture, clipboard use, file reads or encrypted data transfer is claimed. See endpoint.md for telemetry limitations. CI validates synthetic WPF rendering, a real foreground worker and stop controls, separately from actual Windows telemetry source tests; local interactive acceptance is still required.

The window can be closed without leaving a scheduled monitoring task. Worker cancellation is best effort while an OS operation is in flight. Reports may contain sensitive application names, timestamps and repository paths; save them only where intended.

## Reviewed comparison reference

In Changes, stop monitoring and explicitly capture a reviewed baseline, or import a previously reviewed local baseline JSON. Export is user initiated. The reference contains recognized families, optional executable hashes, standard event categories and event-backed service hints. It does not contain raw paths, custom folder labels, private endpoint tokens or WMI diagnostic strings. New observations prompt review but do not establish a malicious application or approved behaviour. Clear the reference when scope changes.
