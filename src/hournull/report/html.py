# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Render a report as one page that needs no other file and no network."""

import re
from base64 import b64encode
from html import escape
from importlib.resources import files

from .content import Cell, Figure, Link, Report, Table
from .markup import isolated
from .ruler import draw, sample, steps
from .words import LiteralText

_POLICY = "default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:"
_RATE = re.compile(r"\d+ of (?:the )?\d+")


def _style() -> str:
    folder = files("hournull").joinpath("data", "report")
    css = folder.joinpath("page.css").read_text(encoding="utf-8")
    for mark, name in (("SERIF", "hournull-serif.woff2"), ("SANS", "hournull-sans.woff2")):
        css = css.replace(
            f"base64,{mark}", "base64," + b64encode(folder.joinpath(name).read_bytes()).decode()
        )
    return css


def text(cell: Cell) -> str:
    """Return a cell as HTML with everything escaped."""
    if isinstance(cell, Link):
        return f'<a href="{escape(cell.path)}">{escape(cell.label)}</a>'
    return "".join(
        isolated(part.value) if isinstance(part, LiteralText) else escape(part) for part in cell
    )


def _caption(cell: Cell) -> str:
    return re.sub(r"^((?:Table|Figure) \d+\.)", r"<strong>\1</strong>", text(cell))


def _table(table: Table) -> str:
    """Return a table as HTML, with classes that say how each cell is laid out."""
    result = table.columns.index("Result") if "Result" in table.columns else None
    rows = []
    for row in table.rows:
        cells = []
        for i, (name, cell) in enumerate(zip(table.columns, row, strict=True)):
            classes = []
            if isinstance(cell, Link):
                classes.append("short")
            elif result is not None and i != result:
                classes.append("cost" if name == "Cost" else "short" if i else "lead")
            if i == result:
                first = cell[0] if isinstance(cell, tuple) else ""
                right = isinstance(first, LiteralText) and first.value == "correct"
                classes.append("is-correct" if right else "is-other")
            attributes = f' class="{" ".join(classes)}"' if classes else ""
            if i and i != result and not isinstance(cell, Link):
                attributes += f' data-name="{escape(name)}"'
            cells.append(f'<td role="cell"{attributes}>{text(cell)}</td>')
        rows.append('<tr role="row">' + "".join(cells) + "</tr>")
    heads = "".join(f'<th scope="col" role="columnheader">{escape(c)}</th>' for c in table.columns)
    return (
        f'<table role="table"><caption>{_caption(table.caption)}</caption>'
        + (f'<thead role="rowgroup"><tr role="row">{heads}</tr></thead>' if rows else "")
        + f'<tbody role="rowgroup">{"".join(rows)}</tbody></table>'
    )


def _figure(figure: Figure) -> str:
    right, other = figure.key
    return (
        f'<figure><div class="key"><span>{sample(True)}{escape(right)}</span>'
        f"<span>{sample(False)}{escape(other)}</span></div>"
        f"{draw(figure)}<figcaption>{_caption((figure.caption,))}</figcaption></figure>"
    )


def html(report: Report) -> str:
    """Return the report as a complete HTML page."""
    summary = "".join(
        f"<p>{_RATE.sub(lambda m: f'<strong>{m[0]}</strong>', escape(line))}</p>"
        for line in report.summary
    )
    parts = [f'<section class="summary">{summary}</section>'] if summary else []
    if report.figure and report.figure.ruler.rows:
        parts.append(_figure(report.figure))
    tables = [*report.incidents, report.attacks, report.disputed]
    parts.extend(_table(t) for t in tables if t)
    if report.notes:
        notes = "".join(f"<li>{text(line)}</li>" for line in report.notes)
        parts.append(f"<footer><h2>{escape(report.notes_title)}</h2><ul>{notes}</ul></footer>")
    return (
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{_POLICY}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{escape(report.title)}</title>\n<style>\n{_style()}{steps(report.figure)}</style>\n</head>\n"
        f'<body>\n<main>\n<header><p class="kicker">{escape(report.kicker)}</p>'
        f"<h1>{escape(report.title)}</h1>"
        f'<p class="setup">{text(report.configuration)}</p></header>\n'
        + "\n".join(parts)
        + "\n</main>\n</body>\n</html>\n"
    )
