# Shadow AI Detector

**Discover AI integrations in your codebase. Review what is allowed. Flag what changed.**

A local, offline CLI for developers and security teams who want a small, reviewable AI integration inventory and a pull request approval gate. Developer preview, v0.1.0. No paid APIs, external services, runtime dependencies or telemetry.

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

## Detection coverage

| Evidence | v0.1.0 scope |
| --- | --- |
| JavaScript / TypeScript | Known npm dependency names in package.json; single-line import, require and dynamic import heuristics |
| Python | Known distribution names in requirements*.txt; single-line import heuristics |
| AI providers | Explicit catalog of known SDKs and literal HTTPS endpoint hostnames |
| Models | Small explicit catalog of literal model assignments |
| MCP | JSON files named mcp.json, .mcp.json or claude_desktop_config.json; mcpServers or servers maps |

Findings contain a stable catalog ID, category, family, relative path, evidence type, first matching line when available, and a path-based test/example hint. No source snippets, arbitrary dependency versions, raw MCP server names, URLs with query strings, arguments or environment values are emitted. MCP server names are represented by SHA-256 identifiers; these are pseudonymous, not anonymized. File paths can themselves be sensitive. Store reports privately.

## Safety and limitations

The scanner reads a quiescent local directory without executing target code, following symbolic links, making network requests or uploading data. It skips common dependency/build directories and selected secret-file names. This is not an operating system sandbox; do not scan actively changing hostile trees or use elevated privileges. It does not implement all .gitignore patterns. It bounds directory entries (25,000), depth (40), eligible file size (1 MiB), total reads (64 MiB) and evidence count (20,000). Skipped eligible files and parse failures mark coverage incomplete; deliberately excluded files and symlinks are outside scope.

The scanner uses explicit catalogs and heuristic source matching rather than full language parsers. It can miss indirect or dynamically constructed imports, multiline statements, custom endpoints, unlisted versions/models, lockfiles, pyproject.toml, transitive dependencies, non-JSON MCP configurations and actual runtime AI use. It can also match strings or comments in source. A declaration does not prove execution, a test/example hint does not prove isolation, and a matched inventory does not prove security or compliance. MCP server hashes identify names in files, not the behavior or full configuration of servers. Approval does not cover versions or configuration changes under the same name. No employee monitoring, network interception, credential detection, vulnerability scoring or enterprise-wide shadow AI discovery is claimed.

## Development

```sh
npm test
npm pack --dry-run
```

The package is marked private until the maintainer reviews publishing readiness. MIT licensed. See SECURITY.md for responsible reporting.

## Roadmap

Improve language and manifest parsing, add reviewed catalog coverage, evaluate package/config identity drift, provide a reusable CI integration, and validate precision/recall against labeled real-world open source projects. No dashboard or backend is required for the first release.
