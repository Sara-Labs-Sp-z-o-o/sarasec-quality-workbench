"""Keyboard-first shell for the workbench.

The target source is injected so presentation remains independent of storage.
"""

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import Footer, Header, Label, ListItem, ListView, Select, Static

from sarasec.tui.models import Target, TargetSource, UnavailableTargetSource


class HelpScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape", "dismiss", "Close"), Binding("question_mark", "dismiss", "Close")]
    CSS = """
    HelpScreen { align: center middle; }
    #help { width: 64; height: auto; max-width: 100%; padding: 1 2; border: solid $accent; background: $surface; }
    """

    def compose(self) -> ComposeResult:
        with Vertical(id="help"):
            yield Static("Help", classes="heading")
            yield Static("Tab: move focus  |  Arrows: select  |  Enter: choose\nCtrl+P: command palette  |  ?: help  |  Q: quit\n\nTarget selection and profiles are previews. Scanning is not available.")


class WorkbenchApp(App[None]):
    TITLE = "SaraSec Quality Workbench"
    SUB_TITLE = "Early preview"
    BINDINGS = [Binding("q", "quit", "Quit"), Binding("question_mark", "help", "Help")]
    CSS = """
    Screen { layout: vertical; }
    #content { height: 1fr; padding: 1 2; }
    .heading { text-style: bold; margin-bottom: 1; }
    #status { height: auto; margin-bottom: 1; }
    #targets { height: 1fr; min-height: 3; border: solid $primary; }
    #profile-label { margin-top: 1; }
    #profile { width: 100%; max-width: 32; }
    #selection { height: auto; margin-top: 1; }
    """

    def __init__(self, target_source: TargetSource | None = None) -> None:
        super().__init__()
        self.target_source = target_source if target_source is not None else UnavailableTargetSource()
        self.targets: list[Target] = []
        self.selected_target: Target | None = None

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical(id="content"):
            yield Static("Targets", classes="heading")
            yield Static("Loading targets…", id="status", markup=False)
            yield ListView(id="targets")
            yield Label("Profile (selection only)", id="profile-label")
            yield Select([(name.title(), name) for name in ("fast", "standard", "deep")], value="standard", allow_blank=False, id="profile")
            yield Static("No target selected. Scanning is not available yet.", id="selection", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        try:
            self.targets = self.target_source.list_targets()
        except Exception:
            self.query_one("#status", Static).update("Unable to load targets. The target registry is not connected or could not be read.")
            return
        if not self.targets:
            self.query_one("#status", Static).update("No targets configured.")
            return
        self.query_one("#status", Static).update("Select a target. No scan will be started.")
        target_list = self.query_one("#targets", ListView)
        for target in self.targets:
            target_list.append(ListItem(Label(f"{target.name} — {target.path}", markup=False)))

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        index = event.list_view.index
        if index is not None and index < len(self.targets):
            self.selected_target = self.targets[index]
            self.query_one("#selection", Static).update(f"Selected: {self.selected_target.name}. Scanning is not available yet.")

    def action_help(self) -> None:
        self.push_screen(HelpScreen())
