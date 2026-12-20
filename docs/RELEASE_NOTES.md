# SaraSec Quality Workbench 0.2.0

SaraSec brings repeatable code quality and security checks into a local terminal app. The portable preview is packaged for x64 Windows and Linux.

## Download and start

- **Windows x64.** Extract the ZIP and open `sarasec.cmd`. Use a local NTFS folder for AppContainer checks.
- **Linux x64.** Extract the `.tar.gz` archive and run `./sarasec` from the extracted folder. The app includes its Python runtime. Local check execution requires Bubblewrap and working unprivileged user namespaces.

When an archive is made available, it has a SHA-256 checksum and includes a synthetic offline demo. Follow the [portable app guide](INSTALL_APP.md) to run the demo and export its findings.

## Changes in this preview

- The public Pages demo includes a plain-language overview and an aggregate Sara AI case study.
- The default SAST checks suppress a narrower class of false positives involving fixed SQL identifiers.
- Isolated checks produce partial diagnostic results. They cannot certify a full run or establish a full-run baseline.
- The React Doctor integration consumes validated, offline evidence for React projects, including TypeScript.

## What you can do

- Register a target, configure local modes, and preview or run a supported check from the terminal.
- Start with the bundled JUnit and LCOV reports. The demo shows a failing test and two coverage findings in audit mode.
- Review stored findings, compare results with a baseline, and export Markdown, JSON, or SARIF where supported.
- Use the same planner and policy engine from the CLI and the terminal app.

## Current limits

- These downloads cover x64 Windows and glibc-based x64 Linux. Additional scanners may need separate tools or configuration.
- Native Windows scanning is limited to the supported AppContainer checks. Scheduled and pull-request views in the app preview repository configuration. Use CI for scheduled execution.
- Advisory model suggestions and runtime signals are opt-in. Deterministic findings control policy gates.
