# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Draw when each answer arrived against the first hour."""

from html import escape

from .content import Figure
from .markup import isolated
from .words import duration

_LABELS = 9  # This many labels fit side by side on a wide page.
# The narrowest ruler of the wide and of the narrow layout, in pixels.
_WIDTHS = (390, 280)
_STEP = 15  # the height of a dot with its ring


def _slots(minutes: list[float], axis: int, width: int) -> list[int]:
    """Give each dot the lowest step on which it touches no other."""
    ends: list[float] = []
    slots = []
    for x in (m / axis * width for m in minutes):
        slot = next((i for i, end in enumerate(ends) if x - end >= 12), len(ends))
        ends[slot : slot + 1] = [x]
        slots.append(slot)
    return slots


def _places(figure: Figure) -> dict[str, tuple[list[int], list[int]]]:
    """Return the steps of each incident's dots for the wide and the narrow layout."""
    axis = figure.ruler.axis_minutes
    wide, narrow = _WIDTHS
    return {
        name: (_slots(times, axis, wide), _slots(times, axis, narrow))
        for name, dots in figure.ruler.rows.items()
        for times in [[d.minutes for d in dots]]
    }


def steps(figure: Figure | None) -> str:
    """Return the CSS rules that raise dots which would otherwise touch, for each layout."""
    places = _places(figure).values() if figure else ()
    rules = []
    for layout, prefix, height in ((0, "w", 58), (1, "n", 40)):
        top = max((slot for place in places for slot in place[layout]), default=0)
        lines = [
            f".{prefix}{i} {{ transform: translateY(-{i * _STEP}px); }}" for i in range(1, top + 1)
        ]
        lines += [
            f".{prefix}-top{i} {{ height: {max(height, 24 + i * _STEP)}px; }}"
            for i in range(1, top + 1)
        ]
        rules.append("\n".join(lines))
    wide, narrow = rules
    return (f"@media print, (min-width: 641px) {{\n{wide}\n}}\n" if wide else "") + (
        f"@media screen and (max-width: 640px) {{\n{narrow}\n}}\n" if narrow else ""
    )


def _dot(x: str, y: float, correct: bool, title: str = "", place: str = "") -> str:
    name = "correct" if correct else "other"
    group = f'<g class="{place}">' if place else "<g>"
    return (
        f"{group}{title and f'<title>{escape(title)}</title>'}"
        f'<circle class="ring" cx="{x}" cy="{y}" r="7.5"/>'
        f'<circle class="{name}" cx="{x}" cy="{y}" r="5"/></g>'
    )


def sample(correct: bool) -> str:
    """Return the dot that the chart's key shows."""
    return f'<svg aria-hidden="true">{_dot("7", 7, correct)}</svg>'


def _line(name: str, x: str) -> str:
    return f'<line class="{name}" x1="{x}" x2="{x}" y1="0" y2="100%"/>'


def draw(figure: Figure) -> str:
    """Return the chart as HTML, with a row for each incident above the minute axis."""
    axis = figure.ruler.axis_minutes

    def at(minutes: float) -> str:
        return f"{minutes / axis * 100:.3f}%"

    lines = "".join(
        _line("hour-line" if t == figure.hour else "tick", at(t)) for t in figure.ticks if t
    )
    lanes = []
    places = _places(figure)
    for name, dots in figure.ruler.rows.items():
        total = figure.totals[name]
        wide, narrow = places[name]
        marks = "".join(
            _dot(
                at(d.minutes),
                0,
                d.correct,
                f"{d.question}, {duration(d.minutes * 60)}",
                f"w{w} n{n}" if w or n else "",
            )
            for d, w, n in zip(dots, wide, narrow, strict=True)
        )
        height = f"track w-top{max(wide, default=0)} n-top{max(narrow, default=0)}"
        label = f"{name}, {total}"
        lanes.append(
            f'<div class="lane"><div><strong>{isolated(name)}</strong>'
            f"<span>{escape(total)}</span></div>"
            f'<svg class="{height}" role="img" aria-label="{escape(label)}">{lines}'
            f'<svg y="100%" overflow="visible"><g transform="translate(0 -14)">'
            f'<line class="base" x1="0" x2="100%" y1="0" y2="0"/>{marks}</g></svg></svg></div>'
        )
    step = -(-len(figure.ticks) // _LABELS)

    def crowded(t: int, width: int) -> bool:
        """Say whether a label would run into the one at the hour or at the end."""
        near = [(figure.hour, 38 if t else 30), (axis, 58)]
        return any(t != other and abs(t - other) / axis * width < room for other, room in near)

    texts = []
    for i, t in enumerate(figure.ticks):
        hour = t == figure.hour
        fixed = hour or t == axis
        if not fixed and (i % step or crowded(t, _WIDTHS[0])):
            continue
        anchor = "start" if not t else "end" if t == axis else "middle"
        minor = not fixed and (i % (step * 2) or crowded(t, _WIDTHS[1]))
        classes = "hour" if hour else "minor" if minor else ""
        unit = " min" if t == axis or hour else ""
        texts.append(
            f'<text class="{classes}" x="{at(t)}" y="14" text-anchor="{anchor}">{t}{unit}</text>'
        )
        if hour:
            texts.append(
                f'<text class="hour" x="{at(t)}" y="30" text-anchor="{anchor}">'
                f"{escape(figure.marker)}</text>"
            )
    lanes.append(
        '<div class="lane"><div></div><svg class="axis" aria-hidden="true">'
        + "".join(texts)
        + "</svg></div>"
    )
    return "".join(lanes)
