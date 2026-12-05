# SaraSec demo

The static site in [`site/`](../site/) shows real SaraSec output on synthetic fixtures. An audit run reads JUnit and LCOV. A second run compares a new JUnit failure with a passing baseline and writes a GitHub Actions job summary. The demo checks for the expected exit code 1. In a required CI step, the same code blocks a pull request.

## Preview

Download the `sarasec-demo` artifact from a **SaraSec demo** workflow run. Extract the archive and open `index.html`. The output is embedded, so the page works offline. Select **Local audit** or **Pull request gate** to view the corresponding output. The gate links to the Actions run that generated it and provides the JSON run record and SARIF export.

To rebuild from a checkout on macOS or Linux, install `rsvg-convert` and use a supported sandbox. On Linux, install bubblewrap. Run these commands from the repository root:

```bash
uv sync --locked
bash examples/demo_portfolio_cli.sh portfolio-output
mkdir -p portfolio-preview
cp -R site/. portfolio-preview/
env -u NO_COLOR uv run --locked python examples/demo_tui_findings.py \
  --review-set --screenshots portfolio-preview/captures
uv run --locked python examples/build_portfolio.py portfolio-preview portfolio-output
```

Open `portfolio-preview/index.html`.

## Publish

After the repository is public, select **GitHub Actions** as the publishing source in **Settings → Pages**. Promote the site from `dev` to `main` through the usual release PR. The workflow deploys a public `main` build and records the site URL in the `github-pages` environment. To rebuild an existing release, run **SaraSec demo** manually and select `main`.

A PR or a run from `dev` produces only the downloadable preview. See the [GitHub Pages workflow guide](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages).

The web presentation follows [Unslop](https://github.com/heydamir/unslop) by Damir Sokolovsky (CC BY 4.0) and the Sara Labs graphic references.
