"""Shared table rendering for terminal reports and selectable rows."""

from collections.abc import Callable, Iterator

from rich import box
from rich.console import Console, ConsoleOptions, RenderableType
from rich.table import Table
from rich.text import Text

COMPACT_TABLE_WIDTH = 76


def report_table(*, separate_rows: bool = True) -> Table:
    """Full-width report with aligned columns and a distinct header."""
    return Table(
        box=box.HORIZONTALS,
        expand=True,
        show_lines=separate_rows,
        padding=(0, 1),
        header_style="bold cyan",
    )


def table_grid() -> Table:
    """Use the same cell padding for tables drawn inside selectable controls."""
    return Table.grid(padding=(0, 1), pad_edge=False, expand=True)


def table_row(ratios: tuple[int, ...], *cells: Text) -> Table:
    grid = table_grid()
    for ratio in ratios:
        grid.add_column(ratio=ratio, overflow="fold")
    grid.add_row(*cells)
    return grid


def table_headings(*labels: str) -> tuple[Text, ...]:
    return tuple(Text(label, style="bold cyan") for label in labels)


class ResponsiveTable:
    """Choose columns using the width offered by the actual render viewport."""

    def __init__(
        self, build: Callable[[bool], RenderableType], *, compact_below: int = COMPACT_TABLE_WIDTH
    ) -> None:
        self.build = build
        self.compact_below = compact_below

    def __rich_console__(
        self, console: Console, options: ConsoleOptions
    ) -> Iterator[RenderableType]:
        yield self.build(options.max_width < self.compact_below)
