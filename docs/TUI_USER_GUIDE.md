# Terminal interface

Use the TUI to configure a target, run a check locally, and inspect saved reports. For automated checks, see [CI, baselines and policy](CI_AND_BASELINES.md).

## Getting started

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/). From the repository root:

```bash
uv sync --locked
uv run --locked sarasec config validate --manifest examples/targets/demo/sarasec.yaml
uv run --locked sarasec targets add examples/targets/demo/sarasec.yaml
uv run --locked sarasec tui
```

`SARASEC_HOME` selects the local data directory, including the SQLite store.

## Plan and run from the TUI

In the TUI, select the target with the arrow keys and Enter. Press `R` or choose **Run selected target** to open run setup directly; `P` previews the effective plan. From Plan, press `D` to see check configuration, mode sources and planner decisions. The checkout defaults to the directory where SaraSec was started, and the head revision defaults to that checkout's current Git commit. Change either value if needed. In run setup, Enter or Down advances through fields; Enter opens the baseline choices, and Enter on **Start run** begins the scan. Save module edits as a local revision to include them in a local plan or run. Press `?` in the TUI for the first-run walkthrough and equivalent CLI commands.

## Compare and inspect runs

For a baseline comparison, choose a verified stored run for the same target or provide its exported JSON under **Comparison files**. The baseline supplies the Base revision when the field is empty. Expand **Comparison files** to provide an optional Git diff or rename list for changed-line matching.

During a run, the monitor shows the active check and recent outcomes. Its counter includes plan entries handled without execution. Press `L` for a scrollable activity view of check starts, outcomes, durations where available, and sanitized reasons. Press `Esc` to return to the monitor or results. Activity is available on the current run screen. Ctrl+X appears while a run can still be cancelled. Results show the policy verdict and baseline state after the report is saved.

Press `H` on a selected target for run history; use `[` and `]` to move between pages; in results, select a finding with the arrow keys and press Enter to inspect it. After a local run, `F` opens its results. Press `/` to search findings by rule, path, message, module, severity or baseline relation. To filter exact values, start with fields such as `severity:high verification:verified` or `path:"src/example file.py"`, followed by optional search text; Enter applies the search; use `C` or the Clear search action to clear it. Use `[` and `]` to move between pages.

After a completed run with an eligible offline check in error or incomplete, press `T` in the monitor to choose what to retry. Confirm the checkout and press Start to save a separate report. The retry uses the previous plan's check configuration. Other planned checks remain incomplete in the new report.

Press `A` on **Targets** to register an existing `sarasec.yaml`. Enter moves from the path to **Add target**. Registration validates the manifest, keeps its contents intact and leaves an existing registration with the same target ID in place.

Open **Diagnostics** from Targets with `F2` to see runtime versions, registered package status, declared tool requirements, Git on the launcher's PATH and the local POSIX confinement probe where applicable. Press `C` to request a clipboard copy. If your terminal does not support clipboard escape sequences, press `V` for a selectable text view.

Press `O` after selecting a target to open **Target Overview**. It shows the latest stored run, checkout observations, recorded policy and module coverage. Enter opens its saved results, `F5` refreshes from the local store, and `H` opens History. A run without a saved report shows its last recorded state and keeps results unavailable. When the latest attempts share a start time, open History to choose a specific run. The synthetic Findings demo includes a report for this screen.

Press `M` to edit modules. Use `D` to inspect the draft diff, `V` to validate, and `Ctrl+S` to save a target-local revision in SQLite. Press `R` on a clean draft to preview and restore an earlier revision or the repository manifest. A restore creates a new revision. A change that enables a local gate shows the affected profiles, configured baseline and policy thresholds, then asks for the policy owner before it can be saved. Local TUI plans and runs and local CLI commands using `--target` use the saved revision for the current manifest version. After a manifest change, the repository configuration becomes active until you save a revision for the new version. Explicit `--manifest` invocations and CI use the repository configuration. Configure active network security checks in the repository manifest.

For TUI runs, the head revision is declared metadata. The report also records the observed Git HEAD and whether Git reported tracked or untracked changes before and after the run. Ignored files are not included, and these observations cannot prove that the tree stayed unchanged during a run. A newly recorded baseline with a dirty or unverifiable checkout cannot be used for revision-based comparison. Older reports do not contain these observations.

In **Modules**, recorded outcomes come from the target’s latest attempt. Its profile and declared revision appear above the table. The result is historical and can differ from the current availability or draft mode. Press `F5` to refresh it. An attempt without a stored report leaves the result column empty.

On Targets, press `S` to see effective target settings, including the configuration source, profiles, network limits, and integrations. From Settings, `M` opens the typed module editors and `P` opens the plan. In Plan, press `C` to switch among Local, Pull request, Scheduled, and Manual. The latter three preview the repository manifest and cannot launch a run. Local includes saved local revisions and offers `R` for run setup. Press `D` in Plan to inspect configured inputs, known plugin versions, redacted overrides, and planned gate thresholds.

In Modules, press `U` to create an empty local profile or choose the local default. Press `B` to add checks to a new profile, then review and save the draft. Saved local profiles appear on Targets and are used by local commands that reference the registered target. The repository manifest supplies CI profiles and defaults.

Select a profile on Targets, then open Modules and press `B` to edit its check membership. Use Space to toggle checks and `Ctrl+Enter` to apply the list to the draft. Review it with `D` and save with `Ctrl+S`. The revision applies to local plans. CI continues to use the repository manifest. Adding an active gate prompts for an owner, and network check membership stays in the repository manifest.

Press Enter on a plugin-backed module and use `Ctrl+F` to edit its declared fields. Turn on **Override default** for settings you want to set explicitly. Apply the fields to the module draft, then use `Ctrl+S` in Modules to save a local revision.

## Try the synthetic demo

Use the isolated demo to explore stored findings and exports without running scanners.

```bash
uv run --locked python examples/demo_tui_findings.py
```

Select the demo target, press `H`, then Enter to open the saved synthetic run. Press `E` on Results or Finding Detail to export the whole run as Markdown, an agent brief, a JSON record, SARIF or a CI summary. In Export, use Up/Down or Tab to move between controls. Enter opens the format menu, advances from the destination field, or activates the focused button. Choose **Preview** to read the selected format before saving. Escape returns to the export form with your selections intact. Choose a new file or an existing folder for the suggested filename. Export refuses a symbolic link or junction entered as the destination and uses normal filesystem resolution for parent folders. Ctrl+Q waits for an active export operation to finish before quitting. The brief contains blocking findings and incomplete checks from the stored verdict. Older runs without a verdict can export the full JSON record. Add `--history-pages` to seed enough synthetic runs to try history pagination.

In **Finding Detail**, press `L` for the recorded path, revision observations and scanner provenance. Press `C` to copy usable repository-relative coordinates. An advisory path may name an artifact.

From Finding Location, press `S` when the report records an unchanged path and line along with matching revisions and clean checkout observations. Older reports without path evidence can still display and copy their stored location. Choose a local checkout root and select **Read committed file**. Source preview requires Git 2.46 or newer so Git can disable lazy fetching. The excerpt comes from the recorded Git commit, with redaction, line numbers and the finding line highlighted.

To try the History comparison, run `uv run --locked python examples/demo_tui_findings.py --compare`. Open History with `H`, move to the earlier run, press `B` to set it as the reference, then select the other run and press `C`. Press `D` for recorded scanner and configuration changes, or `F` for the breakdown of stored findings by severity and recorded baseline relation. Press `R` for the reference results or Enter for the selected results. The comparison shows what each report recorded. Differences in counts do not classify findings or change either verdict.

In the AI advice or PostHog plugin settings, press `Ctrl+R` to preview the request. The summary shows the destination, scope, and applicable limits. Use `V` for JSON. Previewing requires no provider connection and saves no receipt. Press `S` in Results for the coordinator preview, which uses the same layout for the publication summary and exact JSON.

Press `A` in Results to see the advisory modules and their findings when a run includes advisories. The advisory view has its own search and shows model suggestions and runtime observations for human review.

Press `T` on a stored finding to record an acknowledgement or assignment with an owner, reason and expiry. The workbench shows the recent local decisions for that finding. Set `SARASEC_TRIAGE_OWNER` to prefill the owner for **Acknowledge**. **Assign** starts with an empty owner.

Press `W` on an eligible blocking finding to prepare a waiver proposal. Enter a reason, proposed approver and expiry, then preview and save a YAML file for the policy owner. The proposal covers the selected finding's fingerprint and its recorded occurrence count. The policy owner can review it as a change to the repository manifest's waivers list. Findings with replaced occurrences require separate policy review.
