# Runnable conformance plugin

Synthetic, independently packaged plugin used by the SaraSec end-to-end conformance suite
(`tests/contract/test_plugin_integration.py`). It wraps an imaginary tool, `synthlint`, so the
suite can drive it with a fake executable on `PATH`, and it exercises the same host paths as the
default bundle: registration, aliasing, bounded execution, baseline comparison and policy.

The script is deliberately small. A plugin author can copy it as a starting point for the
protocol-1 contract: one JSON object on stdout, coverage that is never invented, and a non-zero
exit when the tool cannot give a trustworthy answer.
