# Real TUI screenshots and demo capture

**Purpose:** ensure `sarasec-quality-workbench` has a clear, credible GitHub landing page, with actual screenshots of the keyboard-driven Textual application once implemented.

## Canonical gallery

Capture these screens in `docs/assets/screenshots/` from a **running** build using a safe demonstration target:

| Filename | UI scenario | Required visible information |
|---|---|---|
| `01-targets.png` | Target selection | Example repository, last run, status, available profiles |
| `02-modules.png` | Module toggles | Quality/security categories, off/audit/gate states and availability |
| `03-run.png` | Scan plan or active scan | Checks selected, status and progress, errors distinguished from findings |
| `04-findings.png` | Results and baseline comparison | New, existing and regressed issues; severity and filtering |
| `07-prompt-scope.png` | Synthetic prompt gateway plan | Four POSTs, model, token/cost allowances and external opt-in |
| `08-posthog-signal.png` | Synthetic PostHog observation detail | Runtime category, unverified status, source metadata and triage link |
| `09-local-advice.png` | Synthetic local-model advice detail | Unverified model suggestion, declared source range, model identity and human-review requirement |
| `06-dast-scope.png` | Synthetic DAST plan preview | Exact GET URLs, environment, allowlist and request/time/concurrency limits |
| `05-finding-detail.png` | Agent-ready finding | Rule, source location, sanitized evidence and remediation verification instructions |

Do not add broken README image links before the corresponding images are committed. Replace the README's "pending screenshots" note with actual captioned images only after visual review. Update changed screenshots in the same PR as the UI change.

## Deterministic demo fixture

- Use a bundled synthetic Python/TypeScript sample repository (e.g. `sample-app`) containing deliberate, non-exploitable examples: one typing error, one known test failure, one synthetic secret marker, one vulnerable sample dependency or synthetic scanner result, and an example baseline finding.
- Seed scanner output using real deterministic local runs or well-labelled fixture artifacts. Do **not** fabricate a live security verdict in the app or claim an external provider found it.
- The demo must work offline for the core interface. Optional cloud and PostHog screens display neutral disconnected states unless test mocks are explicitly labelled.
- Keep commit IDs and scan timestamps from reproducible fixture metadata, not from a real deployment.

## Capture protocol

The README's demo capture command generates all five core screenshots from the same synthetic run. It uses a 100-column terminal for readability at typical README width. Add `--review-set` for the wider comparison review screens.

1. Start the documented demo workflow using the current tagged version of the application.
2. Use a consistent terminal width for the selected capture set, a readable font size, and a high-contrast theme.
3. Navigate using the same shortcuts documented in the README and Help screen.
4. Capture the **actual window** as PNG, tightly cropped without cutting text or hiding important context. Textual-native SVG capture may also be retained as a source asset if supported by the implemented renderer.
5. Check that every image is legible at the rendered width used on GitHub. Aim for modest file sizes without losing readable terminal text.
6. Scrub personal names, absolute home paths, access tokens, API keys, provider credentials, live URLs, session identifiers and all private source or user content.
7. Review every captured screen manually; confirm that statuses, module names and actions match the current UI.
8. Commit updated images and captions together with the code changes. The README links must be checked in CI for missing files.

## README gallery layout

Once real screenshots exist, embed a prominent **Modules** screenshot first (independent feature toggles are the most distinctive part of the product), followed by Targets, Run and Findings. Use normal GitHub Markdown images with meaningful alt text, concise captions and relative links. Avoid autoplay GIFs, stock security art and invented metrics.

## Release gate

A public release is not presentation-complete unless: the README quick start is demonstrated on clean Windows/Linux environments; core TUI screenshot gallery is available and genuinely captured; documentation links work; and screenshots contain no private data.
