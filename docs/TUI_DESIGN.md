# Terminal UI design guide

SaraSec is a keyboard-first workbench. A screen should make it easy to tell what you are looking at, what state it is in, and what you can do next. Use the frontend specification for feature requirements and this guide when designing or reviewing a screen.

## Readable screens

- Use the shared Header and Footer on full screens. Put the screen title first, then the object being inspected and its key status. Group secondary information under short, descriptive headings.
- Use bold cyan for section headings, bold for the most useful identifiers, and muted text for supporting metadata. Follow Results for status colors. Use green for passed, yellow for incomplete, findings, cancellation, or warnings, and red for failures. Always include the status in words.
- Prefer the app theme tokens for borders, backgrounds, and controls. Use semantic text colors for meaning. Keep code and diff syntax highlighting inside the code view.
- Put context close to the values it explains. Use short copy above a table for distinctions that affect interpretation. For example, recorded finding counts describe each stored report and its own baseline.
- Align repeated fields in tables. Use consistent column labels and right-align numeric counts. Separate rows when cells contain several lines. Show missing data explicitly.
- Wrap long paths, identifiers, and explanations rather than discarding them. Render comparison columns side by side when they fit. At narrower widths, stack detail fields and keep their labels visible.
- Let findings and other primary lists use the available height. Keep long summaries in a bounded scroll area or a separate detail view. Keep the footer available while content scrolls.
- Sanitize and redact stored text before display. Feed untrusted values to literal text widgets or Rich Text. Keep links inactive in report previews.

## Shared table patterns

Use `sarasec.tui.tables.report_table` for full-width report tables such as Plan, Compare, Finding Counts, live run outcomes, and Module Results. Give each column a short label. Align counts to the right, use explicit status labels, and separate rows that contain several lines of detail. Let the viewport set the width so tables fill the available space.

Use the same table padding and heading colors inside selectable rows. Targets, History, and Findings keep their list selection and shortcuts. The Modules grid keeps its row cursor, with fewer columns and wrapped details at narrower widths. Reserve room for the list scrollbar so column headings remain aligned.

Stack paired fields or collapse secondary columns in compact layouts. Preserve the values and their labels. Test a resize from a wide layout into a compact one and back. Check selection and actions as well as the rendered rows.

## Keyboard and feedback

- Up and Down move through list rows or form controls. On forms they follow the same order as Tab and Shift+Tab. Left and Right move the caret in a text field.
- Enter opens a row, opens a closed dropdown, advances from a text field, or activates the focused button. An open dropdown uses arrows for options and Enter to confirm. Escape closes it first, then backs out of the screen.
- Group footer shortcuts in this order. **Navigation** moves between screens and pages, **Actions** applies to the current view, and **More** contains Help, the command palette, and Quit. Show groups that have shortcuts in the current state. Keep the group label beside its first shortcut and repeat it when a group continues on another row. Use the same number of footer rows across screens at a given terminal width. Use the fewest rows that accommodate the widest footer, up to three. Use Help for shortcuts outside the current view. Preserve focus and selection when returning from a report, preview, or detail view.
- Show clear empty, busy, and error states. Keep unavailable and incomplete states visibly distinct from passed. Surface why an action is unavailable when the operator can fix it.

## Review a screen change

Check the main path at about 100 × 28 and again at 80 × 12. Check views with dense tables or code at about 36 columns. Try resizing while the view is open. Test keyboard navigation, long text, empty or incomplete data, and returning from a detail screen. Use the synthetic demo for captures.

Current examples are Plan for responsive check tables, Results for separating details from the findings list, Export for keyboard focus and preview, and Help for grouped shortcuts. See the [frontend specification](../specifications/external/frontend.md) and [screenshot protocol](SCREENSHOTS.md).

## Exact findings filters

In Results and Advisory Results, press `/` and start the query with any combination of `severity:`, `confidence:`, `module:`, `baseline:`, `verification:`, `category:`, `rule:`, `path:`, or `engine:` followed by a value. Enclose values with spaces in double quotes, as in `path:"src/item 50.py"`. In quoted values, enter `\"` for a literal double quote and `\\` for a literal backslash. Matching is case-insensitive and uses the same redacted field values as the TUI. Every filter must match. Add free text after the filters to search the remaining rows. For example, `severity:high verification:verified src/` filters to high-severity, verified findings and searches them for `src/`.

Use `--` before literal text that starts with a filter-like token. For example, `-- module:foo` searches for the literal text `module:foo`.
