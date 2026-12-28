# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Cut the report's two typefaces down to the letters, weights and features it uses.

Run it with the two variable fonts from https://github.com/google/fonts, folders
ofl/sourceserif4 and ofl/sourcesans3. It needs fonttools and brotli, which hournull
itself does not.
"""

import argparse
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

OUT = Path(__file__).parents[1] / "src" / "hournull" / "data" / "report"
# Latin with its accents, punctuation, currency signs and the replacement character.
LETTERS = [*range(0x20, 0x7F), *range(0xA0, 0x180), 0x2BC, 0x2C6, 0x2DA, 0x2DC]
LETTERS += [*range(0x2010, 0x2028), *range(0x2030, 0x203B), 0x20AC, 0x2122, 0x2212, 0xFFFD]
FEATURES = ["kern", "liga", "mark", "mkmk", "ccmp", "locl", "tnum", "lnum"]


def build(source: Path, name: str, limits: dict[str, object]) -> Path:
    font = TTFont(source)
    options = subset.Options(layout_features=FEATURES, name_IDs=[0, 1, 2, 3, 4, 5, 6, 13, 14])
    cut = subset.Subsetter(options)
    cut.populate(unicodes=LETTERS)
    cut.subset(font)
    font = instancer.instantiateVariableFont(font, limits)
    # The license reserves the original name for unmodified copies.
    for record in font["name"].names:
        if record.nameID in (1, 3, 4):
            record.string = name
        elif record.nameID == 6:
            record.string = name.replace(" ", "")
    font.flavor = "woff2"
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / (name.lower().replace(" ", "-") + ".woff2")
    font.save(path)
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serif", type=Path)
    parser.add_argument("sans", type=Path)
    args = parser.parse_args()
    for path in (
        build(args.serif, "HourNull Serif", {"wght": (400, 600), "opsz": 18}),
        build(args.sans, "HourNull Sans", {"wght": (400, 600)}),
    ):
        print(path.name, path.stat().st_size, "bytes")
