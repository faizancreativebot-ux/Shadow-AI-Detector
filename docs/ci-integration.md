# Pull request integration

Use a reviewed immutable commit of Shadow AI Detector and a separately reviewed policy. The action requires Node 22 or 24 and Bash. Its implementation and workflow must be under trusted maintainer control. It is intended for an isolated ephemeral runner with no secrets and read-only repository access. It produces a JSON report in RUNNER_TEMP and a count-only log. Reports contain potentially sensitive relative paths; do not upload them automatically.

First generate and review approved.json in your base branch. Adapt the following example, replacing the placeholder SHA with a reviewed commit that contains action.yml. The example deliberately does not reference a mutable tag or a branch.

```yaml
name: AI inventory review
on:
  pull_request:
permissions:
  contents: read
jobs:
  ai-inventory:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: trusted-base
          persist-credentials: false
          submodules: false
          lfs: false
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ github.sha }}
          path: candidate
          persist-credentials: false
          submodules: false
          lfs: false
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce
        with:
          node-version: '24'
      - uses: faizancreativebot-ux/Shadow-AI-Detector@REPLACE_WITH_REVIEWED_FULL_COMMIT_SHA
        id: shadow-ai
        with:
          base-directory: trusted-base
          candidate-directory: candidate
          approved-file: trusted-base/approved.json
          fail-on-added: 'false'
```

The candidate is the pull request merge tree rather than just the contributor's head, so changes are evaluated in the context of the proposed merge. Keep checkout paths separate. Never run the scanner from the candidate tree and never install dependencies from it. Do not use pull_request_target to run this example.

GitHub pull_request workflows themselves can be modified by PR authors. A required status check alone is not a trusted workflow boundary. Protect the workflow and policy with independently enforced review or a trusted required workflow/ruleset where available. Verify the scanner SHA and status source. This is a static review aid, not an authorization boundary, and does not detect all AI use, dependency version changes or server configuration changes.

Exit 0: approved candidate and complete scans. Exit 1: unapproved candidate or new evidence when strict mode is enabled. Exit 2: invalid input or incomplete scan. The report-path output is a local ephemeral path and may be empty or contain no JSON when input validation fails. The action does not publish PR comments or require write permissions.
