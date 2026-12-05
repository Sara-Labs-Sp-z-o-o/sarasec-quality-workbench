"""Preview the CLI's model review request from the repository manifest."""

import asyncio
import json
from pathlib import Path
from typing import Any

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Button, Checkbox, Header, Label, Static

from sarasec.advisory import ollama
from sarasec.advisory.contract import AdviceError
from sarasec.config.loader import LoadedManifest
from sarasec.core.netgrant import ci_network_restriction, in_ci_job
from sarasec.core.text import safe_text
from sarasec.plugins.config import CheckConfigError
from sarasec.plugins.descriptor import DescriptorError
from sarasec.tui.export import ExportFormScroll
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.inputs import PrintableInput
from sarasec.tui.request_preview import RequestPreviewScreen


def _request_facts(result: dict[str, Any]) -> tuple[tuple[str, object], ...]:
    limits = result["limits"]
    source = "Redacted patch and diagnostic metadata" if result["sends_source"] else "Metadata only"
    approval = result.get("allow_cloud_review", result.get("allow_local_review"))
    facts: tuple[tuple[str, object], ...] = (
        ("Provider", result["provider"]),
        ("Model", result["model"]),
        ("Destination", result["origin"]),
        ("Data scope", source),
        ("Selected findings", result["selected_findings"]),
        ("Approval configured", "Yes" if approval else "No"),
        ("Max input tokens", limits["max_input_tokens"]),
        ("Max output tokens", limits["max_output_tokens"]),
        ("Max total tokens", limits["max_total_tokens"]),
        ("Timeout", f"{limits['timeout_s']} s"),
        ("Retain advice", "Yes" if result["retain_advice"] else "No"),
    )
    if "max_cost_micro_usd" in limits:
        facts = (*facts, ("Cost ceiling (µUSD)", limits["max_cost_micro_usd"]))
        restriction = "Cloud requests are disabled in CI." if in_ci_job() else None
    else:
        restriction = ci_network_restriction()
    if restriction:
        facts = (*facts, ("Dispatch restriction", restriction))
    if "preview_digest" in result:
        facts = (*facts, ("Confirmation", "Sending requires this preview's confirmation digest."))
    return facts


class AdvicePreviewScreen(Screen[None]):
    """Show exact outbound inputs without contacting the model provider."""

    AUTO_FOCUS = "#advice-checkout"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("down", "next_field", show=False, priority=True),
        Binding("up", "previous_field", show=False, priority=True),
    ]
    CSS = """
    #advice-content { height: 1fr; padding: 0 1; }
    #advice-content Static, #advice-preview-patch, #advice-status { height: auto; }
    #advice-status { padding: 0 1; }
    """

    def __init__(self, manifest: LoadedManifest) -> None:
        super().__init__()
        self.manifest = manifest
        self.prepared_request: dict[str, Any] | None = None

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static(id="advice-status", markup=False)
        with ExportFormScroll(id="advice-content"):
            yield Static(
                "Model review preview · repository manifest loaded for this target\n"
                "Inspect what sarasec assist review would submit. The preview runs locally.",
                markup=False,
            )
            yield Label("Checkout containing the selected report")
            yield PrintableInput(id="advice-checkout")
            yield Checkbox("Include redacted review patch", id="advice-preview-patch")
            yield Button("Preview request", id="advice-preview-request")
        yield ShortcutFooter(include_app_navigation=False, include_palette=True)

    def action_next_field(self) -> None:
        self.focus_next()

    def action_previous_field(self) -> None:
        self.focus_previous()

    def on_input_changed(self, event: PrintableInput.Changed) -> None:
        self.query_one("#advice-status", Static).update("")

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        self.query_one("#advice-status", Static).update("")

    def on_input_submitted(self, event: PrintableInput.Submitted) -> None:
        self.query_one("#advice-preview-patch", Checkbox).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self._prepare()

    def on_screen_resume(self) -> None:
        self._show_request()

    def _show_request(self) -> None:
        if self.prepared_request is not None and self.app.screen is self:
            request, self.prepared_request = self.prepared_request, None
            self.query_one("#advice-status", Static).update("")
            self.app.push_screen(
                RequestPreviewScreen(
                    "Model review request preview",
                    json.dumps(request, indent=2),
                    _request_facts(request),
                )
            )

    @work
    async def _prepare(self) -> None:
        checkout = self.query_one("#advice-checkout", PrintableInput)
        patch = self.query_one("#advice-preview-patch", Checkbox)
        button = self.query_one("#advice-preview-request", Button)
        status = self.query_one("#advice-status", Static)
        if button.disabled:
            return
        if not checkout.value.strip():
            status.update("Enter the checkout directory.")
            checkout.focus()
            return
        try:
            root = Path(checkout.value).expanduser()
        except RuntimeError:
            status.update("Cannot expand the checkout directory.")
            return
        include_diff = patch.value
        checkout.disabled = patch.disabled = button.disabled = True
        status.update("Preparing the request preview…")
        try:
            config, _, _, selected, request = await asyncio.to_thread(
                ollama.prepare, self.manifest, root, include_diff=include_diff
            )
            result = ollama.preview(config, selected, request)
        except AdviceError as exc:
            status.update(safe_text(str(exc)))
            return
        except (CheckConfigError, DescriptorError):
            status.update("Advice configuration rejected. Check the repository manifest.")
            return
        except (OSError, RuntimeError, ValueError):
            status.update("Cannot prepare the preview. Check the checkout and report artifact.")
            return
        finally:
            if self.is_attached:
                checkout.disabled = patch.disabled = button.disabled = False
                if self.app.screen is self:
                    button.focus()
        self.prepared_request = result
        self._show_request()

    def action_back(self) -> None:
        self.app.pop_screen()
