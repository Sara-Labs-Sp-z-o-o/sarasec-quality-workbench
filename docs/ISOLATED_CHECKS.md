# Single-check diagnostics

Use `--only CHECK` on `sarasec plan` and `sarasec run` to investigate one check in
a configured profile. Copy the exact module key from the regular plan output.
Keys can be built-in aliases such as `quality.coverage` or fully qualified plugin
check IDs when the profile uses those IDs.

This example uses the bundled, synthetic offline artifact demo. From the SaraSec
repository root, install the bundle into your local SaraSec state and preview the
coverage check.

```bash
uv run --locked sarasec plugins bundle add
uv run --locked sarasec plan \
  --manifest examples/targets/artifact-demo/sarasec.yaml \
  --profile standard --only quality.coverage
uv run --locked sarasec run \
  --manifest examples/targets/artifact-demo/sarasec.yaml \
  --repo examples/targets/artifact-demo --profile standard --only quality.coverage
```

The selected check uses the original manifest, profile settings, context,
permissions, adapter and policy. A disabled or blocked check keeps that state.
A key outside the profile exits with code 3.

The run stores a diagnostic report. JSON plans and reports include the selected
key in `only`. Full profile reports omit this field. A successful module result
still leaves the overall verification incomplete (exit 2). A policy block
exits 1 and cancellation exits 130.
Diagnostic reports are unsuitable as baselines and skip automatic GitHub
feedback. Run the full profile to verify the gate.
