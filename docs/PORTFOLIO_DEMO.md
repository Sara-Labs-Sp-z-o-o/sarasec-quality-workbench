# Portfolio demo

The static site in [`site/`](../site/) explains the TUI using a synthetic project with two stored runs. The Portfolio demo workflow captures the plan, comparison, finding and export preview from the real Textual app. The demo uses a temporary store and invokes no scanners.

## Preview

Download the `sarasec-portfolio` artifact from a Portfolio demo workflow run. Extract the complete archive and open `index.html`. The site runs offline and includes the images it needs. Each capture opens at full size.

To preview from a checkout on macOS or Linux, install `rsvg-convert` and run the following from the repository root:

```bash
uv sync --locked
mkdir -p portfolio-preview
cp -R site/. portfolio-preview/
env -u NO_COLOR uv run --locked python examples/demo_tui_findings.py \
  --review-set --screenshots portfolio-preview/captures
```

Open `portfolio-preview/index.html`.

## Publish

After the repository is public, select **GitHub Actions** as the publishing source in **Settings → Pages**. Promote the site from `dev` to `main` through the usual release PR. The workflow deploys a public `main` build and records the site URL in the `github-pages` environment. To rebuild an existing release, run **Portfolio demo** manually and select `main`.

A PR or a run from `dev` produces only the downloadable preview. See the [GitHub Pages workflow guide](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages).

The web presentation follows [Unslop](https://github.com/heydamir/unslop) by Damir Sokolovsky (CC BY 4.0) and the Sara Labs graphic references.
