"""Input widgets for user-supplied text."""

from textual.widgets import Input


class PrintableInput(Input):
    def replace(self, text: str, start: int, end: int) -> None:
        if not text or text.isprintable():
            super().replace(text, start, end)
        else:
            self.app.bell()
