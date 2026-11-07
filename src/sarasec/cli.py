"""Command-line entry point for the early terminal shell."""

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(prog="sarasec")
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("tui", help="Open the terminal interface")
    args = parser.parse_args()
    if args.command == "tui":
        from sarasec.tui.app import WorkbenchApp

        WorkbenchApp().run()
