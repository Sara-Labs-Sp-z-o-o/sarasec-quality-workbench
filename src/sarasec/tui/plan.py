"""Read-only local plan preview backed by the shared planner."""

from __future__ import annotations

from collections.abc import Collection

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
        "READ-ONLY PLAN PREVIEW — no checks will run.",
        "Uses the saved manifest; session-only module drafts are not included.",
        f"Target: {_safe(plan.target_id)}  |  Profile: {_safe(plan.profile)}"
        f"  |  Context: {_safe(plan.context)}",
        f"Manifest digest: {_safe(plan.manifest_digest)}",
        f"Plan digest: {_safe(plan.digest)}",
        f"Network setting: {_safe(plan.network)}  |  Allowlisted hosts: {hosts}",
        f"Allowed environments: {environments or 'none'}",
        "Adapter availability is separate from the planner decision.",
        "",
    ]
    if not plan.entries:
        lines.append("This profile contains no checks; nothing would be verified.")
    for entry in plan.entries:
        availability = "available" if entry.key in available else "unavailable (no adapter)"
        lines.append(
            f"{_safe(entry.key)}  |  mode: {_safe(entry.mode)} ({_safe(entry.mode_source)})"
            f"  |  plan: {_safe(entry.status)}  |  adapter: {availability}"
        )
        details = []
        if entry.network_active:
            details.append("network-active")
        if entry.engine:
            details.append(f"engine: {_safe(entry.engine)}")
        if entry.reason:
            details.append(_safe(entry.reason))
        if details:
            lines.append("  " + " | ".join(details))
    lines.extend(["", "Integrations (independent of checks):"])
    lines.extend(
        f"  {_safe(key)}: {_safe(mode)}" for key, mode in sorted(plan.integrations.items())
    )
    lines.append("\nExecution and run monitoring are not available from this screen.")
    return "\n".join(lines)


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
            yield Static(self.preview, id="plan-text", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#plan-content", VerticalScroll).focus()

    def action_back(self) -> None:
        self.app.pop_screen()
