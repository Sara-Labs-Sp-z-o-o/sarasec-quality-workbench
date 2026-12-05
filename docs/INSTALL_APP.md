# SaraSec portable preview

Download the Windows x64 ZIP or Linux x64 `.tar.gz` archive when it is made available to you, then extract the entire archive to a folder you can write to. The archive includes the Python runtime, SaraSec and synthetic demo files. Keep the launcher next to the `runtime` and `demo` directories.

- **Windows x64.** Open PowerShell in the extracted folder and run `.\sarasec.cmd`. You can also double-click `sarasec.cmd` to open the terminal app. Use a local NTFS folder for AppContainer checks.
- **Linux x64.** Extract the archive with `tar -xzf`, open the extracted folder and run `./sarasec`. Use a glibc-based distribution. Local checks need Bubblewrap with working unprivileged user namespaces.

Run the same launcher with `--help` for CLI commands. The examples below use the Linux launcher. In PowerShell, substitute `.\sarasec.cmd` for `./sarasec`.

## Run the offline demo

From the extracted folder, run:

```sh
./sarasec plugins bundle add
./sarasec targets add demo/sarasec.yaml
./sarasec run --target artifact-demo --repo demo --profile standard
```

The standard profile reads the bundled JUnit and LCOV reports without network access. Expect one failing test and two coverage findings in audit mode. Copy the run ID shown in the output and use it to export the report:

```sh
./sarasec export --run-id RUN_ID --format markdown
```

The export prints Markdown to the terminal; add `--out report.md` to write a new file. Open the terminal app through the launcher to select the demo target and inspect its run history. The first-party artifact readers work without separately installed scanner tools. On Windows, staging refuses hard-linked files in the target: recreate a uv environment with `uv sync --link-mode copy` (or `UV_LINK_MODE=copy`), set `packageImportMethod: copy` in `pnpm-workspace.yaml` before reinstalling `node_modules`, or use `git clone --no-hardlinks` for a local clone, as appropriate. Other checks may require external tools or additional configuration.

## Compare a gated run against a baseline

Gate findings that need comparison produce an incomplete verdict (exit `2`) without a usable baseline. Choose a gated profile and run the same target and profile at the base checkout first. The base run must record comparable results for the gated checks. Save the printed run ID even if the verdict is incomplete. Use full Git revisions and switch the checkout before the second command.

```sh
./sarasec run --target TARGET --repo CHECKOUT --profile PROFILE --head BASE_REV
./sarasec run --target TARGET --repo CHECKOUT --profile PROFILE --head HEAD_REV --base BASE_REV --baseline BASE_RUN_ID
```

Exit codes are `0` passed, `1` blocked by policy, `2` incomplete, and `3` setup error.

## Move or upgrade the app

From the new extracted folder, run `./sarasec plugins bundle add --upgrade` to update the bundled check registration. If you registered the included demo, run `./sarasec targets add demo/sarasec.yaml` again to update its location. On Windows, use `.\sarasec.cmd` for both commands. Run history is stored in your user profile.

`BUILD-INFO.json` identifies the source commit, package version and bundled Python build.
