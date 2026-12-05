"""Command line interface for Redivivus.

Split into focused modules; this package re-exports the public names so
`redivivus.cli:main` (project entry point) and existing imports keep working.
"""

from redivivus.cli.app import build_parser, main
from redivivus.cli.elevate import elevate_privileges, ensure_root_privileges, is_root
from redivivus.cli.recover import cmd_recover
from redivivus.cli.scan import cmd_diagnose, cmd_scan
from redivivus.cli.tables import (
    DEFAULT_TABLE_WIDTH,
    compute_column_widths,
    format_cli_table,
    format_markdown_table,
    get_terminal_table_width,
)

__all__ = [
    "DEFAULT_TABLE_WIDTH",
    "build_parser",
    "cmd_diagnose",
    "cmd_recover",
    "cmd_scan",
    "compute_column_widths",
    "elevate_privileges",
    "ensure_root_privileges",
    "format_cli_table",
    "format_markdown_table",
    "get_terminal_table_width",
    "is_root",
    "main",
]
