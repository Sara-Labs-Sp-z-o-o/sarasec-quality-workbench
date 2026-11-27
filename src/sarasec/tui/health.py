"""Preview an explicitly scoped, release-locked service health request."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from sarasec.bundle import BundleError
from sarasec.config.loader import manifest_digest
from sarasec.config.schema import Manifest
from sarasec.core.egress import is_listed
from sarasec.core.netgrant import network_grant
from sarasec.core.planner import Context, Plan, PlanError, PlanStatus, build_plan
from sarasec.core.text import safe_text
from sarasec.plugins.network_preview import preview_lines
from sarasec.plugins.registry import PluginRegistry
from sarasec.plugins.windows import windows_bundle_supported
from sarasec.tui.footer import ShortcutFooter

_SERVICE_HEALTH = "org.sarasec.security/service_health"


@dataclass(frozen=True)
class HealthScope:
    plan_digest: str
    lines: tuple[str, ...]


def service_health_scope(
    plan: Plan, manifest: Manifest, registry: PluginRegistry
) -> HealthScope | None:
    active = tuple(e for e in plan.entries if e.network_active and e.status is PlanStatus.PLANNED)
    if not active:
        return None
    if (
        plan.context is not Context.LOCAL
        or len(active) != 1
        or active[0].plugin is None
        or active[0].plugin.check_id != _SERVICE_HEALTH
    ):
        raise ValueError("Network-enabled TUI runs require the first-party service health check.")
    entry = active[0]
    registered = registry.check(_SERVICE_HEALTH)
    try:
        if (
            registered is None
            or registered.plugin.digest is None
            or not windows_bundle_supported(registered, registered.plugin.digest, network=True)
        ):
            raise ValueError("The service health check must match the installed bundle release.")
        expected = build_plan(
            manifest, manifest_digest(manifest), plan.profile, Context.LOCAL, registry
        )
    except (PlanError, BundleError) as exc:
        raise ValueError("Unable to verify the service health plan.") from exc
    if expected != plan or entry.network_preview is None:
        raise ValueError("The service health plan changed. Open a new preview.")
    preview = entry.network_preview
    (request,) = preview["requests"]
    target = urlsplit(request.removeprefix("GET "))
    grant = network_grant(manifest, pull_request=False)
    default_port = 443 if target.scheme == "https" else 80
    if (
        isinstance(grant, str)
        or not request.startswith("GET ")
        or not target.hostname
        or target.scheme not in {"http", "https"}
        or target.path != "/health"
        or target.query
        or target.fragment
        or preview["environment"] not in grant.environments
        or not is_listed(
            target.hostname, target.port or default_port, grant.hosts, default_ports=(default_port,)
        )
    ):
        raise ValueError("The health endpoint is outside the authorized network scope.")
    summary = preview_lines(preview)
    return HealthScope(plan.digest, (request, *summary[:2]))


class HealthConfirmationScreen(ModalScreen[bool]):
    AUTO_FOCUS = "#health-details"
    BINDINGS = [Binding("escape", "cancel", "Cancel")]
    CSS = """
    HealthConfirmationScreen { align: center middle; }
    #health-confirmation { width: 90%; height: 90%; max-height: 18;
                           padding: 0 1; border: solid $accent; background: $surface; }
    #health-details { height: 1fr; min-height: 1; }
    #health-scope { height: auto; }
    #health-actions { height: 3; }
    """

    def __init__(self, scope: HealthScope) -> None:
        super().__init__()
        self.scope = scope

    def compose(self) -> ComposeResult:
        with Vertical(id="health-confirmation"):
            with VerticalScroll(id="health-details"):
                yield Static(
                    "\n".join(safe_text(line) for line in self.scope.lines),
                    id="health-scope",
                    markup=False,
                )
            with Horizontal(id="health-actions"):
                yield Button("Cancel", id="cancel-health")
                yield Button("Run GET /health", id="confirm-health", variant="primary")
        yield ShortcutFooter()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "confirm-health")

    def action_cancel(self) -> None:
        self.dismiss(False)
