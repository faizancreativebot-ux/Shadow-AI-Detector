# Validation scope and source review

This is an engineering review of the detector's own source and synthetic fixtures, not an independent penetration test, external audit or assertion that it is vulnerability-free. The scanner is static and intended for quiescent checkouts, not an operating system sandbox. No paid service or agent inference is used.

## Review and remediation

| Area | Review outcome / remediation |
| --- | --- |
| File resource accounting | Invalid binary/UTF-8 data previously bypassed the total byte accounting after being read. Count every successful read immediately, including rejected content; use exact bounded allocation and reject observed size changes. |
| Large manifests | 1 MiB source/config limit remains; supported npm/Pipfile lockfiles now have an 8 MiB per-file cap, within the same 64 MiB actual total. npm lock trees have 25,000 entries maximum. |
| Untrusted evidence | Reject malformed dependency values and unsafe eligible relative paths. Candidate approval output must fit the same input cap. |
| Report execution | Review HTML output escaping, static hashed CSP, and DOM text-only filtering; retain actual Chrome regression test. |
| PR trust | Independently protected scanner/workflow/policy remain required. No candidate code is executed by the scanner. A mutable workflow is not a security boundary. |
| Limitations | No race-free traversal guarantee against a changing hostile filesystem; no full language parser, full catalog, TOML/YAML, dependency version/config drift, enterprise runtime monitoring, or independent security assessment. |

## Pinned public repository acceptance

CI checks three exact public Git commits without installing or executing their dependencies or code. Labels are manually selected from inspected source and manifests, recorded in scripts/validate-corpus.js. These are 10 positive and 6 negative assertions within supported formats; precision and recall apply only to those labels, not to whole repositories. The Python quickstart's pyproject.toml OpenAI declaration is an explicitly known unsupported positive outside those 16 assertions. No detection accuracy claim is made for unreviewed files.

- MCP Gateway: 7478a361e5b5241e52c4b29084401285feafd124
- OpenAI Node quickstart: 7bcc5204b2ed15930746eb1cffee58d9de6c03f9
- OpenAI Python quickstart: 2180c788f6ac6abed41167d95b1daefa5dcee501

## Synthetic resource test

npm run benchmark creates 3,001 eligible files with 601 expected evidence rows, including a 3 MiB lockfile. It records three scanner durations, median, file count, actual bytes, and process lifetime peak RSS. A separate 65 MiB binary input scenario checks that the actual read budget stops at 64 MiB even when decoding fails. Numbers are runner-specific and do not establish production performance. No artificial wall-clock performance threshold is imposed. CI results are the source of truth.

## CodeQL first-pass findings and remediation

The initial security-extended analysis returned 17 results: 12 hostname regex findings (two rules covering six sites), one requirements filename regex resource-risk result, two file-check/open race results, one test script tag-count regex result, and one browser fixture file-to-HTTP result. The exact first-pass report must be retained by CI when available. Replace hostname regex matching with URL parsing and exact hostname lookup, use a non-nested filename matcher, check opened descriptors against current file identity before reading, and replace browser TCP debugger discovery with a private CDP pipe. The tag-count alert was in a test assertion, not the report sanitizer; retain a stronger assertion and actual Chrome hostile-evidence check.

Descriptor checks improve leaf-path safety but do not guarantee race-free ancestor traversal on all operating systems. Continue requiring a static checkout. The browser uses an isolated synthetic CI runner, not a production browser session. Subsequent analysis must be verified rather than assuming the remediation clears all alerts.

## Browser CI reliability

One branch-push run timed out during Chrome startup while the matching pull request run passed the actual browser assertions. Increase the bounded startup window and preserve stage-specific diagnostics; do not skip or retry failed browser assertions.

## Automated source analysis and preview packaging

The Source security workflow runs a pinned CodeQL JavaScript/TypeScript security-extended scan with a read-only repository token and no Code Scanning upload. It retains the SARIF artifact for review, reports findings and fails when results are present. Zero alerts, if observed, mean only zero results from that configured analysis. This does not replace independent review.

The CI package job runs after every test matrix job succeeds, repeats the installed-package smoke test, then creates a preview tarball and SHA-256 checksum in a short-lived GitHub Actions artifact. It does not publish to npm or create a GitHub release. Download only from a reviewed, successful run. The package is intentionally private.

## Remaining release gates

Independent security review, broader representative labeled corpus, parser support for TOML/YAML-based dependency formats, external SARIF ingestion, and maintainer release approval remain outstanding. The package remains private for publication safety. Do not label a preview production-ready solely because regression tests pass.
