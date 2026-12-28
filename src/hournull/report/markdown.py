# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Render a report as Markdown."""

import re

from .content import Cell, Link, Report, Table
from .words import LiteralText


def _span(value: str) -> str:
    fence = "`" * (1 + max(map(len, re.findall(r"\x60+", value)), default=0))
    flat = re.sub(r"\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]", " ", value)
    return fence + " " + flat.replace("|", r"\|") + " " + fence


def _cell(cell: Cell) -> str:
    if isinstance(cell, Link):
        return f"[{cell.label}]({cell.path})"
    return "".join(_span(part.value) if isinstance(part, LiteralText) else part for part in cell)


def _table(table: Table) -> str:
    rows = [
        "## " + _cell(table.caption),
        "",
        "| " + " | ".join(table.columns) + " |",
        "|" + " --- |" * len(table.columns),
    ]
    rows.extend("| " + " | ".join(map(_cell, row)) + " |" for row in table.rows)
    return "\n".join(rows)


def markdown(report: Report) -> str:
    """Return the report as Markdown text."""
    blocks = [report.kicker, "# " + report.title, _cell(report.configuration), *report.summary]
    blocks.extend(map(_table, report.incidents))
    for table in (report.attacks, report.disputed):
        if table:
            blocks.append(_table(table))
    if report.notes:
        blocks.extend(
            ("## " + report.notes_title, "\n".join("- " + _cell(line) for line in report.notes))
        )
    return "\n\n".join(blocks) + "\n"
