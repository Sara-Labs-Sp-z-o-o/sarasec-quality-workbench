"""Preview the read-only PostHog request for a module draft."""

import json

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Button, Header, Input, Label, Select, Static

from sarasec.cli.signals import FetchError, Region, fetch_posthog, fetch_posthog_errors
from sarasec.tui.export import ExportFormScroll
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.request_preview import RequestPreviewScreen

POSTHOG_CHECK_ID = "org.sarasec.security/posthog"


class PostHogPreviewScreen(Screen[None]):
    AUTO_FOCUS = "#posthog-source"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("down", "next_field", show=False, priority=True),
        Binding("up", "previous_field", show=False, priority=True),
    ]
    CSS = """
    #posthog-form { height: 1fr; padding: 0 1; }
    #posthog-form Static, #posthog-status { height: auto; }
    #posthog-status { padding: 0 1; }
    """

    def __init__(self, project: int, region: str, origin: str) -> None:
        super().__init__()
        self.project = project
        self.destination_region = region
        self.origin = origin

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static(id="posthog-status", markup=False)
        with ExportFormScroll(id="posthog-form"):
            destination = (
                "self-hosted"
                if self.destination_region == "self_hosted"
                else self.destination_region.upper()
            )
            yield Static(f"PostHog request preview · project {self.project} · {destination}")
            yield Static("Check the required scope here and the assigned key scope in PostHog.")
            sources = [("Error tracking", "errors")]
            if self.destination_region != "self_hosted":
                sources.insert(0, ("Scout emissions", "scout"))
            yield Label("Signal source")
            yield Select(sources, value=sources[0][1], allow_blank=False, id="posthog-source")
            yield Label("Maximum results")
            yield Input("100", type="integer", max_length=8, id="posthog-limit")
            yield Label("Scout lookback in hours", id="posthog-lookback-label")
            yield Input("24", type="integer", max_length=8, id="posthog-lookback")
            yield Button("Preview request", id="posthog-preview")
        yield ShortcutFooter(include_app_navigation=False, include_palette=True)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in {"back", "next_field", "previous_field"}:
            source = next(iter(self.query("#posthog-source").results(Select)), None)
            return source is not None and not source.expanded
        return True

    def action_next_field(self) -> None:
        self.focus_next()

    def action_previous_field(self) -> None:
        self.focus_previous()

    def on_mount(self) -> None:
        self._set_lookback()

    def on_select_changed(self, event: Select.Changed) -> None:
        self._set_lookback()

    def _set_lookback(self) -> None:
        scout = self.query_one("#posthog-source", Select).value == "scout"
        for widget in self.query("#posthog-lookback, #posthog-lookback-label"):
            widget.display = scout

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.focus_next()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        status = self.query_one("#posthog-status", Static)
        source = self.query_one("#posthog-source", Select).value
        if not self.project:
            status.update("Set the PostHog project ID in the module settings.")
            return
        if self.destination_region != "self_hosted" and self.origin:
            status.update("Clear the self-hosted origin for a PostHog Cloud region.")
            return
        try:
            limit = int(self.query_one("#posthog-limit", Input).value)
            region = (
                None
                if self.destination_region == "self_hosted"
                else Region(self.destination_region)
            )
            lookback = None
            if source == "scout" and region is not None:
                lookback = int(self.query_one("#posthog-lookback", Input).value)
                preview = fetch_posthog(self.project, region, lookback, limit, preview=True)
            else:
                preview = fetch_posthog_errors(
                    self.project,
                    region,
                    limit,
                    self_hosted_origin=self.origin if region is None else None,
                    preview=True,
                )
        except ValueError:
            status.update("Enter a whole number for the result limit and lookback.")
        except FetchError as exc:
            status.update(str(exc))
        else:
            status.update("")
            facts: tuple[tuple[str, object], ...] = (
                ("Project", self.project),
                ("Signal", "Scout emissions" if lookback is not None else "Error tracking"),
                ("Request", f"{preview['method']} {preview['url']}"),
                ("Required credential scope", preview["required_scope"]),
                ("Credential status", "Scope not verified by preview"),
                ("Maximum results", limit),
                ("Lookback", f"{lookback} h" if lookback is not None else "Not applicable"),
                ("Response ceiling (bytes)", preview["max_response_bytes"]),
            )
            if preview.get("fetch_blocked_reason"):
                facts = (*facts, ("Fetch restriction", preview["fetch_blocked_reason"]))
            self.app.push_screen(
                RequestPreviewScreen(
                    "PostHog request preview", json.dumps(preview, indent=2), facts
                )
            )

    def action_back(self) -> None:
        self.app.pop_screen()
