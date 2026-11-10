# SaraSec plugin standard

> **Status: design specification, not implemented.** Names and examples below describe a proposed v1 contract; no plugin installation, command, schema, or runtime is currently available. The [backend specification](../specifications/external/backend.md) remains authoritative for shared runner, finding, mode and policy semantics.

## Purpose and ownership

A plugin is an independently versioned package that contributes check descriptors and adapters to SaraSec. It can provide language, framework or domain-specific verification without adding that stack to the host's mandatory dependencies. Built-in adapters use the same logical contracts. A plugin may depend on separately installed tools; it must declare those dependencies and their applicable checks. Installing a plugin neither authorizes scans nor enables checks automatically.

SaraSec owns registration, validated configuration, effective permissions, planning, bounded execution, finding validation, baseline matching, gate policy, persistence and all presentation. Plugins supply capabilities, check-specific planning and normalized evidence. A plugin cannot grant itself network access, alter a CI policy, suppress a finding, change a verdict, run a coding agent, or write a fix to target source. CLI, TUI and CI consume the same registry and services.

## Core, default bundle and optional packages

The core is a usable host and operator shell: registry, configuration, planner, trusted execution boundary, normalization, policy, storage and CLI/TUI. It does not contain scanner-specific implementations. All scanner adapters, including the initial Ruff, mypy, TypeScript/ESLint, test-result, secret, dependency and SAST adapters, are plugin capabilities. The initial default bundle is a distribution choice containing reviewed first-party plugins, not a privileged second API: each check remains independently configurable, and a supported core-only install has no scanner dependencies. Bundled and external plugins follow the same registration, trust, permissions, lifecycle, output and conformance requirements; default packaging never overrides CI policy or grants network permissions. A plugin may implement multiple independently controlled checks; one plugin per tool is not required.

The first Rust/geospatial offering is a single independently distributed package with individually selectable Rust, database, raster, resource and GIS checks. Rust-only use must not require GIS tools or data. Formal verification and network-active checks are optional and disabled unless configured. Design internal boundaries and stable check IDs so that a future package split is possible, but do not implement multiple distribution units prematurely. Splitting a package later requires an explicit identity, configuration and baseline migration; no silent fallback or automatic reclassification of findings.

## Identity, distribution and compatibility

Each package has a stable reverse-domain plugin ID, for example `org.example.rust-gis`, a semantic package version and declared compatible host API major and minor range. Each contributed check has a stable package-scoped ID `<plugin-id>/<local-check-id>`; rule IDs are stable within a check. Duplicate plugin or check IDs fail registration; they are never silently overridden. Rule renames or splits require an explicit migration or results become unclassified.

Initial distribution is an explicitly selected, trusted local package with version and content digest recorded in the lock/CI configuration. Exact archive format, installation paths and transport are implementation decisions, not promises of v1 functionality. No remote package registry, automatic discovery from the target checkout, automatic downloads or execution at installation is required; the host still maintains its local registry of installed plugins. Installation and upgrades must verify identity and pinned digest; removal removes registration, not historical reports. Upgrade/downgrade records versions, compatibility and migration effects. An incompatible required plugin prevents a complete gate; an optional unavailable plugin is shown as unavailable.

The host validates the manifest and API compatibility **before executing plugin code**. A separately released machine-readable schema and conformance fixture must be shipped alongside the first implementation. Unknown fields in v1 descriptors and configs are errors, except a designated namespaced `extensions` object. Incompatible contract changes increment API major; additive changes require an agreed minor version, with explicit capability negotiation. Schema and findings versions are recorded with runs. Do not claim compatibility based solely on package version.

## Descriptor and check model

The descriptor contains `plugin_id`, `plugin_version`, `host_api` range, package digest, publisher, documentation and one or more check descriptors. Each check declares its ID, title, category, supported contexts (`local`, `pull_request`, `scheduled`, `manual`), eligible modes, configuration schema version, applicability, external tools and version constraints, input/output artifact types, resource needs and required permissions. Deterministic checks may support `off`, `audit`, `gate`; AI and telemetry are limited to `off`/`advisory`; integration switches use `off`/`on` without changing a verdict. A plugin's declared modes and default suggestions do not override versioned host policy.

Descriptors identify checks, not command strings supplied by target data. The host resolves approved executables and argument arrays from trusted adapter definitions. Paths are resolved within approved roots with symlink handling. Arbitrary shell execution, untrusted plugin output as instructions, and implicit privilege escalation are forbidden. Declared permissions are requests, never grants. Schemas must describe finite limits and reject unknown or unsafe settings.

## Lifecycle and protocol

The following is a logical interface, independent of any chosen Python API or process transport. It is not an executable protocol example.

1. **Register/describe:** validate package identity and metadata; register immutable descriptors. Descriptor evaluation must not scan a target or perform network access.
2. **Configure:** validate target settings, profile and host policy. Record effective configuration and digest; local overrides cannot silently affect CI.
3. **Plan:** return a bounded, reviewable plan for selected checks: inputs and output destinations, tool/version constraints, approved argument arrays or artifact ingestion, resource limits and permissions. Planning performs no checks or writes to the target. Host validates the complete plan before execution.
4. **Execute:** host runner executes an approved plan in an isolated environment, records lifecycle events and resource use, enforces timeout and cancellation, and normalizes validated results. Plugins cannot launch undeclared subprocesses or network operations outside that plan. The precise transport and enforcement mechanism must be documented and tested before release.
5. **Finish:** each selected check produces one terminal state and coverage metadata. The host validates outputs, redacts sensitive evidence, stores provenance, matches baseline and evaluates policy. Partial findings may be retained on failure but cannot imply a completed check.

Run records include plugin ID/version/digest, host API/schema version, tools and rulesets, check/config digest, scope, target revisions and artifact provenance. Plugins do not make baseline classifications or authoritative CI decisions. For findings without a source location, use a stable scenario/artifact reference rather than inventing a file path. Evidence is bounded, sanitized and stored separately when large; never treat result text as executable.

## State and failures

Use the backend's terminal module states: `passed`, `findings`, `error`, `skipped`, `disabled`, `not_applicable`, `incomplete`, `cancelled`. Uninstalled or incompatible plugins and unavailable tools are **availability or reason codes**, not new terminal states. A required unavailable check resolves to `incomplete`; an explicitly disabled check is `disabled`; `not_applicable` requires a declared, verified applicability condition. A required check that times out, fails to start, is cancelled, produces invalid output, has no analyzed units without a valid not-applicable condition, or omits required artifacts cannot be green. Unsupported or partially verified scopes must be reported; a partial proof is not a full proof.

Only the host applies the existing exit codes: 0 completed and passed policy, 1 policy failed, 2 required checks incomplete, 3 invalid configuration/setup, 130 cancellation. Baseline comparison requires compatible tool, rule, configuration and analyzed scope; otherwise the affected results are `unclassified` and required verification is `incomplete`. A separately approved critical policy may also block existing critical findings as specified by the backend; plugin-supplied severity does not itself determine policy.

## Trust and safety

Plugins and target test commands execute code. Plugin identity and a manifest do not provide sandboxing; even `describe` must run only after a trust decision and in a restricted context if execution is necessary. The host must isolate untrusted target code in an unprivileged, resource-limited execution environment, deny network by default, restrict environment variables and credentials, and mount target source read-only. If the platform cannot enforce an asserted boundary, report it as unavailable and do not run a check requiring it. Some build systems need writable outputs: provide a separate temporary output/cache directory or an isolated writable copy, never write to the original checkout. Resolve output paths and prevent symlink escape.

Explicitly permitted dynamic checks retain existing SaraSec constraints: isolated or allowlisted staging targets, synthetic identities, bounded operations, redirects and DNS validation, no production scanning. An opt-in AI plugin cannot send source externally without project-specific permission. Plugin data, scanner output and target content are untrusted; bound their size and redact secrets. Cancellation must terminate child process groups and any isolated job; a timeout response alone is not proof that CPU work stopped.

## Minimum conformance and release requirements

Each plugin release documents installation/uninstallation, pinned dependencies and licenses, supported platforms/toolchains, check applicability, configuration, data flows, safety boundaries, failure modes and upgrade behavior. It ships synthetic fixtures with expected positive and negative findings, and tests for deterministic output and location-free findings. Contract tests cover unknown fields and incompatible versions; missing tools and zero coverage; malformed or oversized output; timeouts/cancellation and surviving children; hostile paths and symlinks; partial artifacts; offline behavior; duplicate IDs; policy separation and baseline/version drift. Validate that the original target checkout is unchanged, including for tests using temporary build outputs.

A sample plugin should pass the same contract suite as third-party packages. No release may claim conformance, supported isolation, tested command or live CI behavior until the host and plugin have implemented and verified it. Documentation and fixture expectations evolve in the same reviewed change as the contract.
