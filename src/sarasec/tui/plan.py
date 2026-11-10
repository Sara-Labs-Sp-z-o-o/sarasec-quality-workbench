"""Read-only local plan preview backed by the shared planner."""

from __future__ import annotations

from collections.abc import Collection

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Footer, Header, Static

from sarasec.config.schema import Manifest
from sarasec.core.planner import Plan


def _safe(value: object) -> str:
    """Keep terminal control characters out of values from a manifest or registry."""
    return "".join(c if c.isprintable() else "�" for c in str(value))


def render_plan(plan: Plan, manifest: Manifest, available: Collection[str]) -> str:
    """Render planner decisions and adapter availability without implying execution."""
    hosts = ", ".join(_safe(host) for host in manifest.network_tests.allowed_hosts) or "none"
    environments = ", ".join(
        _safe(env.value) for env in manifest.network_tests.allowed_environments
    )
    lines = [
        "PLAN PREVIEW",
        "Read-only · no checks will run",
        "Uses the saved manifest; session-only module drafts are not included.",
        "",
        "OVERVIEW",
        f"  Target   {_safe(plan.target_id)}",
        f"  Profile  {_safe(plan.profile)}",
        f"  Context  {_safe(plan.context)}",
        "",
        "NETWORK",
        f"  Setting               {_safe(plan.network)}",
        f"  Allowlisted hosts: {hosts}",
        f"  Allowed environments  {environments or 'none'}",
        "",
        "CHECKS",
        "  Planner decisions and adapter availability are shown separately.",
    ]
    if not plan.entries:
        lines.append("\n  This profile contains no checks; nothing would be verified.")
    for entry in plan.entries:
        availability = "available" if entry.key in available else "unavailable (no adapter)"
        lines.extend(
            [
                "",
                f"  {_safe(entry.key)}",
                f"    mode: {_safe(entry.mode)} ({_safe(entry.mode_source)})"
                f"  ·  plan: {_safe(entry.status)}",
                f"    adapter: {availability}",
            ]
        )
        if entry.network_active:
            lines.append("    network-active")
        if entry.engine:
            lines.append(f"    engine: {_safe(entry.engine)}")
        if entry.reason:
            lines.append(f"    reason: {_safe(entry.reason)}")
    lines.extend(["", "INTEGRATIONS", "  Independent of checks:"])
    lines.extend(
        f"  {_safe(key)}: {_safe(mode)}" for key, mode in sorted(plan.integrations.items())
    )
    lines.extend(
        [
            "",
            "PLAN DETAILS",
            f"  Manifest digest: {_safe(plan.manifest_digest)}",
            f"  Plan digest: {_safe(plan.digest)}",
            "",
            "Execution and run monitoring are not available from this screen.",
        ]
    )
    return "\n".join(lines)


def style_plan(preview: str, plan: Plan) -> Text:
    """Apply presentation styles without interpreting manifest values as markup."""
    headings = {"PLAN PREVIEW", "OVERVIEW", "NETWORK", "CHECKS", "INTEGRATIONS", "PLAN DETAILS"}
    check_names = {f"  {_safe(entry.key)}" for entry in plan.entries}
    result = Text()
    for line in preview.splitlines(keepends=True):
        content = line.rstrip("\n")
        if content in headings:
            style = "bold cyan"
        elif content in check_names:
            style = "bold"
        elif content.startswith("Read-only"):
            style = "bold yellow"
        elif content.startswith("    reason:"):
            style = "yellow"
        else:
            style = ""
        result.append(line, style=style)
    return result


class PlanScreen(Screen[None]):
    BINDINGS = [Binding("escape", "back", "Back"), Binding("q", "back", "Back")]
    CSS = """
    #plan-content { height: 1fr; padding: 0 1; }
    #plan-text { height: auto; }
    """

    def __init__(self, plan: Plan, manifest: Manifest, available: Collection[str]) -> None:
        super().__init__()
        self.plan = plan
        self.preview = render_plan(plan, manifest, available)

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="plan-content"):
            yield Static(style_plan(self.preview, self.plan), id="plan-text", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#plan-content", VerticalScroll).focus()

    def action_back(self) -> None:
        self.app.pop_screen()
