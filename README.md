# Shadow AI Detector

**Discover AI integrations in your codebase. Review what is allowed. Flag what changed.**

A local Windows desktop preview and offline repository scanner for developers and security teams. Developer preview, v0.9.0. No paid APIs, external services, third-party npm runtime dependencies or telemetry uploads.

## Quick start

Requires Node.js 22 or 24. Clone this repository, then run:

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm test
node src/cli.js scan examples
node src/cli.js scan examples --json
```

Scan an authorized local directory rather than executing or installing its dependencies.

```sh
node src/cli.js scan /path/to/project --json
```

## Windows desktop preview

The 0.9 development preview adds grouped application families, recognized parent PID hints, deduplicated optional hashes and versions, AppX name hints, session-keyed destination tokens, bounded connection observation history, snapshot novelty, manually reviewed baseline comparison, opt-in persistent SQLite aggregate summaries and per-family privacy review states. These are sampled observations, not full native event streaming, running-memory identity or proof of disclosure. A CI-compiled, optional native support library handles device path aliases and cache-only on-disk file signature verification; the preview remains unsigned.

Double-click `Start-ShadowAI.cmd` in the reviewed checkout or extracted package. The native WPF window provides application inventory, sampled activity, network observations, privacy review signals, source coverage, in-memory history and repository scanning. Monitoring is explicitly started and stopped in the foreground. No service or installer is required. See [desktop documentation](docs/desktop.md).

## Windows endpoint privacy preview

Run `node src/cli.js endpoint --events --network` on your own Windows machine, or `.\src\endpoint\Inspect.ps1` directly in PowerShell. For the native script, add `-IncludeEvents -IncludeNetwork` to inspect existing local telemetry, or `-IncludeFingerprint` for bounded executable hashes. See [endpoint scope, privacy and limitations](docs/endpoint.md). This does not change audit settings or prove data theft.

## Review and gate changes

Generate a candidate inventory (redirect outside the target checkout, or into a deliberately named policy file).

```sh
node src/cli.js baseline /path/to/project > candidate.json
```

Review each integration and exact repository relative location before adopting this candidate as an approved inventory. A candidate is not a security approval.

```sh
node src/cli.js scan /path/to/project --approved approved.json --fail-on-unapproved
```

The gate compares stable integration identifiers and exact relative paths. The same package in a new source file requires review. Removed evidence appears as stale approval entries. Keep the approved inventory and scanner version under independent maintainer control; compare PR code against the trusted base version of the policy, not a policy supplied by the PR author. Do not execute untrusted PR code, install its dependencies, use privileged workflow triggers, or grant the scanner write access to the repository.

Exit 0: scan completed (or the supplied gate matched).
Exit 1: gate detected unapproved evidence.
Exit 2: invalid input or incomplete scan, including eligible files that could not be read or parsed.

Without an approved inventory, findings are observations, not unauthorized activity.

## Historical comparison

Create two complete snapshots using the same detector version. Save them outside the scanned tree.

```sh
node src/cli.js snapshot ./before > before.json
node src/cli.js snapshot ./after > after.json
node src/cli.js diff before.json after.json --json --fail-on-added
```

Snapshots contain only stable evidence IDs, relative paths and signal types. They omit line positions, raw values and timestamps. Moving a line does not create a change; moving to another file or changing the evidence type does. Added and removed evidence are not automatically approval violations. Snapshots are local data, not signed attestations. Different scanner versions cannot be compared. Recreate both with the same version after upgrading.

## Pull request review

```sh
node src/cli.js pr-check ./trusted-base ./candidate --approved ./trusted-base/approved.json --json
```

This independently scans both trees, compares evidence and checks the candidate against the trusted inventory. Exit 1 means unapproved evidence (or any additions when `--fail-on-added` is selected); exit 2 means invalid inputs or incomplete scan on either side. Incomplete comparisons never produce a definitive change list.

A reusable composite GitHub Action is included at the repository root. See [CI integration](docs/ci-integration.md) for an example using a separately pinned scanner and the trusted base policy. It does not execute candidate code, install its dependencies or upload the report. Use a read-only token, ordinary pull_request event and isolated checkout. Do not allow a candidate to choose the scanner or approval inventory.

## Offline HTML and SARIF reports

```sh
node src/cli.js scan ./project --html > inventory.html
node src/cli.js scan ./project --approved approved.json --sarif > inventory.sarif
node src/cli.js diff before.json after.json --html > changes.html
node src/cli.js pr-check ./trusted-base ./candidate --approved ./trusted-base/approved.json --html > review.html
```

Open an HTML report directly in a browser. Reports contain searchable evidence tables, status filters, breakdowns, coverage warnings and PR change summaries. No server, network assets, or remote scripts are needed. Output is escaped, and a hash-based Content Security Policy restricts script and style execution. Keep generated reports private.

SARIF 2.1.0 export is intended for compatible analysis tools. Without a policy, observations are notes; unapproved evidence is a warning, not a confirmed vulnerability. Approved observations and removed evidence are omitted from SARIF; PR additions not already reported as unapproved are notes. Incomplete scans are explicitly marked as unsuccessful in SARIF invocations. Output format does not change CLI exit codes. The CLI does not automatically upload reports or enable GitHub code scanning. External SARIF ingestion is not yet independently verified.

## Detection coverage

| Evidence | v0.9.0 scope |
| --- | --- |
| JavaScript / TypeScript | Known npm names and aliases in package.json; multiline literal import/require heuristics; Deno npm: imports |
| Python | Known distribution names in requirements*.txt and requirements*.in; single-line import heuristics including namespace imports |
| Lockfiles | npm package-lock.json and npm-shrinkwrap.json v1 nested dependencies and v2/v3 package entries; Pipfile.lock default/develop groups. Includes indirect locked packages without claiming direct usage. |
| Deno | npm: specifiers in deno.json / deno.jsonc imports and scopes |
| Selected TOML formats | PEP 621 and Poetry dependency tables, PEP 735 dependency groups, uv.lock and poetry.lock package tables, project .codex/config.toml MCP tables |
| AI providers | Explicit catalog of known SDKs and literal HTTPS endpoint hostnames |
| Models | Small explicit catalog of literal model assignments |
| MCP | mcp.json, .mcp.json, claude_desktop_config.json, project .gemini/settings.json and opencode.json / opencode.jsonc; JSON comments and trailing commas accepted |

Findings contain a stable catalog ID, category, family, relative path, evidence type, first matching line when available, and a path-based test/example hint. No source snippets, arbitrary dependency versions, raw MCP server names, URLs with query strings, arguments or environment values are emitted. MCP server names are represented by SHA-256 identifiers; these are pseudonymous, not anonymized. File paths can themselves be sensitive. Store reports privately.

## Safety and limitations

The scanner reads a quiescent local directory without executing target code, following symbolic links, making network requests or uploading data. It skips common dependency/build directories and selected secret-file names. This is not an operating system sandbox; do not scan actively changing hostile trees or use elevated privileges. It does not implement all .gitignore patterns. It bounds directory entries (25,000), depth (40), eligible source/config size (1 MiB), npm/Pipfile/uv/Poetry lockfile size (8 MiB), lock entries (25,000 for npm), actual total reads (64 MiB) and evidence count (20,000). Skipped eligible files and parse failures mark coverage incomplete; deliberately excluded files and symlinks are outside scope.

The scanner uses explicit catalogs and heuristic source matching rather than full language parsers. It can miss indirect or dynamically constructed imports, complex multiline statements, custom endpoints, unlisted versions/models, pnpm/yarn lockfiles, unsupported TOML constructs, indirect dependencies not present in supported lockfiles, non-JSON MCP configurations and actual runtime AI use. It can also match strings or comments in source. JS comment masking is heuristic, not AST parsing. JSONC parsing does not validate application-specific semantics. Lockfiles are declarations, not proof of installation. New evidence in previously unsupported files requires fresh baseline review. Unknown npm lockfile versions are treated as incomplete. Binary and undecodable eligible file reads still consume the actual byte budget. Reports may be larger after this upgrade. A declaration does not prove execution, a test/example hint does not prove isolation, and a matched inventory does not prove security or compliance. MCP server hashes identify names in files, not the behavior or full configuration of servers. Approval does not cover versions or configuration changes under the same name. No employee monitoring, network interception, credential detection, vulnerability scoring or enterprise-wide shadow AI discovery is claimed.

## Development

```sh
npm test
npm run smoke:package
```

CI also includes a synthetic offline report check in Chrome on Ubuntu with Node 24. The package smoke test packs and installs the CLI in a disposable directory offline, then verifies baseline, approval match, drift and incomplete-scan exit codes. A separate CodeQL source-analysis workflow produces a SARIF artifact; it is not an independent audit. After all matrix checks pass, CI also retains a preview tarball and checksum. The package is marked private until the maintainer reviews publishing readiness. MIT licensed. See SECURITY.md for responsible reporting.

## Roadmap

See [validation scope and source review](docs/validation.md). Next: independent security assessment, broader labeled corpus, broader TOML/YAML parser evaluation, external SARIF ingestion and release readiness. Selected TOML detection is a bounded lexical reader, not a full TOML parser or general configuration validator. Full AST and broader TOML/YAML parser coverage remain future work. See [research and implementation boundaries](docs/research-roadmap.md) for the endpoint roadmap, evidence constraints and remaining release gates. The CI-built desktop package includes native support; a source-only checkout may lack that library.
