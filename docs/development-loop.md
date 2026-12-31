# Development acceptance loop

Scope: v0.9.1 through v0.9.9. No main merge or v1.0 release. Each candidate goes through research, specification, implementation, actual CI, failure diagnosis, minimal correction and repeated tests. Passing a narrow test does not pass a milestone. Unsupported or externally blocked acceptance criteria stay open. Never change the user's security settings or bypass endpoint protection.

```mermaid
flowchart TD
 A[Research phase] --> B[Implement]
 B --> C[Build and test]
 C --> D{Acceptance gates passed?}
 D -->|No| E[Diagnose and correct]
 E --> C
 D -->|Yes| F{v0.9.9 reached?}
 F -->|No| A
 F -->|Yes| G[Stop at reviewed candidate]
 D -->|External blocker| H[Document and continue independent work]
```

Current checkpoint: v0.9.1 migration. Existing v0.9.0 retained. Continuous foreground polling is not ETW. Toolhelp process lineage remains bounded and owner/session/creation-time checked. No assertion of complete detection. Research: https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/nf-tlhelp32-createtoolhelp32snapshot and https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/ns-tlhelp32-processentry32 .
