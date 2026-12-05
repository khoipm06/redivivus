"""Terminal table rendering for the CLI (plain box drawing, no dependencies)."""

import shutil
import textwrap
from typing import Any, List, Optional

from redivivus.colors import (
    bold_cyan,
    dim,
    format_status_badge,
    strip_ansi,
    visible_len,
)

DEFAULT_TABLE_WIDTH = 100

def get_terminal_table_width(default: int = DEFAULT_TABLE_WIDTH, min_width: int = 80, max_width: int = 100) -> int:
    """Returns standardized table width based on terminal size, clamped to [min_width, max_width]."""
    try:
        cols = shutil.get_terminal_size((default, 24)).columns
        return max(min_width, min(cols, max_width))
    except (AttributeError, OSError, ValueError):
        return default


def compute_column_widths(
    headers: List[str],
    rows: List[List[Any]],
    target_width: int,
) -> List[int]:
    """Computes column widths so that the total rendered table width exactly matches target_width."""
    n = len(headers)
    if n == 0:
        return []

    # Border overhead: left (1), right (1), (n-1) separators (1 each),
    # plus 2 spaces padding per column (2*n). Total = 1 + 1 + (n - 1) + 2n = 3n + 1.
    border_overhead = 3 * n + 1
    min_content_needed = 3 * n
    target_width = max(target_width, border_overhead + min_content_needed)
    budget = target_width - border_overhead

    natural = []
    min_widths = []
    for i in range(n):
        h_len = visible_len(headers[i])
        max_c = max([visible_len(str(r[i])) for r in rows if i < len(r)], default=0)
        nat = max(h_len, max_c, 3)
        natural.append(nat)
        # Protect compact columns (<= 15 chars) so identifiers do not wrap prematurely
        if nat <= 15:
            min_widths.append(nat)
        else:
            min_widths.append(max(3, min(h_len, 12)))

    # If sum of min_widths exceeds budget, fall back to header length / 3
    if sum(min_widths) > budget:
        min_widths = [max(3, min(visible_len(headers[i]), 10)) for i in range(n)]

    total_natural = sum(natural)
    if total_natural <= budget:
        extra = budget - total_natural
        widths = list(natural)
        if extra > 0:
            weights = [max(1, w) for w in natural]
            total_weight = sum(weights)
            floats = [(extra * w) / total_weight for w in weights]
            ints = [int(f) for f in floats]
            remainder = extra - sum(ints)
            remainders = sorted(range(n), key=lambda idx: floats[idx] - ints[idx], reverse=True)
            for idx in remainders[:remainder]:
                ints[idx] += 1
            for idx in range(n):
                widths[idx] += ints[idx]
        return widths
    else:
        min_sum = sum(min_widths)
        if budget <= min_sum:
            return min_widths
        flexible_diffs = [max(0, natural[i] - min_widths[i]) for i in range(n)]
        total_flexible = sum(flexible_diffs)
        avail = budget - min_sum
        widths = list(min_widths)
        if total_flexible > 0:
            floats = [(avail * diff) / total_flexible for diff in flexible_diffs]
            ints = [int(f) for f in floats]
            remainder = avail - sum(ints)
            remainders = sorted(range(n), key=lambda idx: floats[idx] - ints[idx], reverse=True)
            for idx in remainders[:remainder]:
                ints[idx] += 1
            for idx in range(n):
                widths[idx] += ints[idx]
        else:
            for i in range(avail):
                widths[i % n] += 1
        return widths


def format_cli_table(
    headers: List[str],
    rows: List[List[Any]],
    alignments: Optional[List[str]] = None,
    target_width: Optional[int] = None,
) -> str:
    """Renders a clean terminal CLI box table with standardized total width.

    Columns automatically stretch or wrap so that every table rendered
    with the same target_width has the exact same total character width.
    """
    if not headers:
        return ""

    n = len(headers)
    if target_width is None:
        target_width = get_terminal_table_width()

    widths = compute_column_widths(headers, rows, target_width)

    if not alignments:
        alignments = ["left"] * n
    elif len(alignments) < n:
        alignments = list(alignments) + ["left"] * (n - len(alignments))

    def align_cell(text: str, width: int, align: str) -> str:
        v_len = visible_len(text)
        if v_len > width:
            text = text[:width]
            v_len = visible_len(text)
        pad = max(0, width - v_len)
        if align == "center":
            left = pad // 2
            right = pad - left
            return " " * left + text + " " * right
        elif align == "right":
            return " " * pad + text
        return text + " " * pad

    def wrap_cell(val: Any, width: int, is_header: bool = False) -> List[str]:
        text = str(val) if val is not None else ""
        if not text:
            return [""]
        if not is_header:
            badge = format_status_badge(text)
            if visible_len(badge) <= width:
                return [badge]
        plain = strip_ansi(text)
        all_lines: List[str] = []
        for line in plain.split("\n"):
            wrapped = textwrap.wrap(line, width=width, break_long_words=True, break_on_hyphens=False)
            all_lines.extend(wrapped or [""])
        return all_lines or [""]

    top_border = dim("┌─" + "─┬─".join("─" * w for w in widths) + "─┐")
    sep_border = dim("├─" + "─┼─".join("─" * w for w in widths) + "─┤")
    bot_border = dim("└─" + "─┴─".join("─" * w for w in widths) + "─┘")
    pipe = dim("│")

    out: List[str] = [top_border]

    # Render header
    hdr_wrapped = [wrap_cell(h, widths[i], is_header=True) for i, h in enumerate(headers)]
    hdr_h = max(len(c) for c in hdr_wrapped)
    for v in range(hdr_h):
        line = f"{pipe} " + f" {pipe} ".join(
            align_cell(bold_cyan(hdr_wrapped[i][v]) if v < len(hdr_wrapped[i]) else "", widths[i], alignments[i])
            for i in range(n)
        ) + f" {pipe}"
        out.append(line)
    out.append(sep_border)

    # Render rows
    for row in rows:
        row_wrapped = [wrap_cell(row[i] if i < len(row) else "", widths[i]) for i in range(n)]
        row_h = max((len(c) for c in row_wrapped), default=1)
        for v in range(row_h):
            line = f"{pipe} " + f" {pipe} ".join(
                align_cell(row_wrapped[i][v] if v < len(row_wrapped[i]) else "", widths[i], alignments[i])
                for i in range(n)
            ) + f" {pipe}"
            out.append(line)

    out.append(bot_border)
    return "\n".join(out)


def format_markdown_table(
    headers: List[str],
    rows: List[List[str]],
    alignments: Optional[List[str]] = None,
) -> str:
    """Renders a clean, balanced GitHub-flavored Markdown table.
    
    alignments: Optional list containing 'left', 'center', or 'right' per column.
    """
    if not headers:
        return ""
    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, val in enumerate(row):
            if i < len(col_widths):
                col_widths[i] = max(col_widths[i], len(str(val)))

    # Ensure minimum column width of 3 for nice markdown separators
    col_widths = [max(w, 3) for w in col_widths]

    if not alignments:
        alignments = ["left"] * len(headers)
    elif len(alignments) < len(headers):
        alignments = alignments + ["left"] * (len(headers) - len(alignments))

    def align_cell(text: str, width: int, align: str) -> str:
        s = str(text)
        if align == "center":
            return s.center(width)
        elif align == "right":
            return s.rjust(width)
        return s.ljust(width)

    def sep_cell(width: int, align: str) -> str:
        if align == "center":
            return ":" + "-" * (width - 2) + ":" if width >= 4 else ":-:"
        elif align == "right":
            return "-" * (width - 1) + ":"
        return ":" + "-" * (width - 1)

    header_line = "| " + " | ".join(align_cell(h, col_widths[i], alignments[i]) for i, h in enumerate(headers)) + " |"
    sep_line = "| " + " | ".join(sep_cell(col_widths[i], alignments[i]) for i in range(len(headers))) + " |"
    body_lines = [
        "| " + " | ".join(align_cell(val, col_widths[i], alignments[i]) for i, val in enumerate(row)) + " |"
        for row in rows
    ]
    return "\n".join([header_line, sep_line] + body_lines)

