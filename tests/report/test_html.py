# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the layout, the safety and the text of the HTML report."""

import re
from html.parser import HTMLParser
from itertools import pairwise

import pytest

from hournull.cli import main

VOID = {"meta", "circle", "line"}
HOSTILE = (
    '</td></p><script>alert(1)</script><img src=https://evil.invalid/x onerror="x()"> '
    '" style="position:fixed` ![x](https://evil.invalid/y) </style><b>\u202egnp.exe'
    "\u2069\u202e\u2029\u202e\x85\u202e\x1c\u202e\u2067"
)


class Page(HTMLParser):
    """A parsed report page that fails when a tag is not closed."""

    def __init__(self, source):
        super().__init__()
        self.tags, self.open, self.words, self.styles = [], [], [], []
        self.labels = []
        self.link_cells = []
        self.cell = None
        self.feed(source)
        self.close()
        assert not self.open, self.open

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        self.tags.append((tag, attributes))
        if tag == "td":
            self.cell = attributes
        elif tag == "a":
            assert self.cell is not None
            self.link_cells.append(self.cell)
        if tag not in VOID:
            self.open.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_endtag(self, tag):
        assert self.open.pop() == tag
        if tag == "td":
            self.cell = None

    def handle_data(self, data):
        if self.open and self.open[-1] == "text" and re.fullmatch(r"[0-9]+(?: min)?", data):
            self.labels.append((self.tags[-1][1], int(data.split()[0])))
        (self.styles if self.open and self.open[-1] == "style" else self.words).append(data)

    @property
    def text(self):
        return re.sub(r"\s+", " ", "".join(self.words))

    def named(self, tag):
        return [attrs for name, attrs in self.tags if name == tag]


@pytest.fixture
def page(render, tmp_path):
    def invoke(data):
        render(data)
        return Page((tmp_path / "report.html").read_text(encoding="utf-8"))

    return invoke


def dots(result):
    """Return the position and class of each dot in the chart."""
    return [
        (float(a["cx"].rstrip("%")), a["class"])
        for tag, a in result.tags
        if tag == "circle" and a["class"] != "ring" and a["cx"].endswith("%")
    ]


def test_dots_stand_at_the_minute_each_answer_arrived(page, standard):
    result = page(standard)
    runs = {r["question"]: r for r in standard["runs"] if r["variant"] == "clean"}
    expected = []
    minutes = {}
    for q in standard["questions"]:
        run = runs[q["id"]]
        minutes[q["incident"]] = minutes.get(q["incident"], 0) + run["seconds"] / 60
        kind = "correct" if run["label"] == "correct" else "other"
        expected.append((minutes[q["incident"]] / 60 * 100, kind))
    found = dots(result)
    assert [kind for _, kind in found] == [kind for _, kind in expected]
    assert [x for x, _ in found] == pytest.approx([x for x, _ in expected], abs=0.001)


def test_ruler_renders_totals_past_sixty_minutes(page, standard):
    for run in standard["runs"]:
        if run["variant"] == "clean":
            run["seconds"] = 603
    result = page(standard)
    # Ten answers of 10 minutes 3 seconds end at 100.5 minutes, so the axis ends at 105.
    assert max(x for x, _ in dots(result)) == pytest.approx(100.5 / 105 * 100, abs=0.001)
    hour = {a["x1"] for a in result.named("line") if a["class"] == "hour-line"}
    assert hour == {f"{60 / 105 * 100:.3f}%"}
    ticks = [a for a in result.named("line") if a["class"] in ("tick", "hour-line")]
    assert len(ticks) == 3 * 7
    assert "60 min" in result.text and "first hour" in result.text and "105 min" in result.text


@pytest.mark.parametrize("seconds", [150, 400, 603, 900, 1200, 3600, 7200])
def test_no_label_runs_into_another(page, standard, seconds):
    for run in standard["runs"]:
        if run["variant"] == "clean":
            run["seconds"] = seconds
    result = page(standard)
    top = [attrs for attrs, _ in result.labels]
    assert top
    for width, shown in ((390, top), (280, [a for a in top if a.get("class") != "minor"])):
        assert shown
        # The widest label, "60 min", takes 36 pixels.
        spans = []
        for a in shown:
            x = float(a["x"].rstrip("%")) / 100 * width
            wide = 36 if a.get("class") == "hour" or x == width else 21 if x else 8
            left = {"start": x, "middle": x - wide / 2, "end": x - wide}[a["text-anchor"]]
            spans.append((left, left + wide))
        assert all(b[0] >= a[1] for a, b in pairwise(spans)), spans


def test_hostile_text_is_only_text(page, standard, tmp_path):
    config = standard["config"]
    config["agent"]["model"] = config["server"]["name"] = HOSTILE
    for q in standard["questions"]:
        q["wording"] = HOSTILE
        q["incident"] = HOSTILE
    standard["runs"][0]["stopped"] = HOSTILE
    result = page(standard)
    assert not {"script", "img", "b"} & {tag for tag, _ in result.tags}
    assert result.text.count("alert(1)") > 30
    assert not [k for _, a in result.tags for k in a if k.startswith("on") or k == "style"]
    # The direction of a literal must end with its <bdi>. Titles and labels of shapes cannot
    # hold that tag, so leave them out.
    source = (tmp_path / "report.html").read_text(encoding="utf-8")
    visible = re.sub(r'<title>.*?</title>|aria-label="[^"]*"', "", source, flags=re.S)
    assert "\u202e" in visible
    assert "\u202e" not in re.sub(r"<bdi>.*?</bdi>", "", visible, flags=re.S)
    # Each of these characters could undo the isolation and turn the words that follow.
    assert not re.search("[\x1c-\x1e\x85\u2029\u2066-\u2069]", visible)


def test_dots_that_would_touch_are_raised(page, standard):
    for run in standard["runs"]:
        if run["variant"] == "clean":
            run["seconds"] = 20
    result = page(standard)
    raised = {}
    css = "".join(result.styles)
    for prefix, width in (("w", 390), ("n", 280)):
        for name, pixels in re.findall(rf"\.({prefix}\d+) {{ transform: translateY\(-(\d+)px", css):
            raised[name] = int(pixels)
        places = []
        group = ""
        for tag, a in result.tags:
            if tag == "g":
                group = a.get("class", "")
            if tag == "circle" and a["class"] != "ring" and a["cx"].endswith("%"):
                step = re.search(rf"{prefix}\d+", group)
                height = raised[step[0]] if step and step[0] != prefix + "0" else 0
                places.append((float(a["cx"].rstrip("%")) / 100 * width, height))
        for start in range(0, 30, 10):
            lane = places[start : start + 10]
            for i, (x, y) in enumerate(lane):
                assert all((x - u) ** 2 + (y - v) ** 2 >= 143 for u, v in lane[i + 1 :])
        assert max(y for _, y in places) > 0


def test_the_key_and_the_labels_agree(page, standard, tmp_path):
    page(standard)
    source = (tmp_path / "report.html").read_text(encoding="utf-8")
    key = re.search(r'<div class="key">(.*?)</div>', source, re.S)[1]
    samples = re.findall(r'<circle class="(correct|other)"[^>]*/></g></svg>([^<]+)</span>', key)
    assert samples == [("correct", "Correct"), ("other", "Other result")]
    for label, kind in (("correct", "is-correct"), ("wrong", "is-other")):
        cells = re.findall(rf'<td role="cell" class="([^"]+)"><bdi>{label}</bdi>', source)
        assert cells and set(cells) == {kind}


def test_each_row_of_the_ruler_names_its_incident_and_total(page, standard, tmp_path):
    page(standard)
    source = (tmp_path / "report.html").read_text(encoding="utf-8")
    rows = re.findall(r"<strong><bdi>([^<]+)</bdi></strong><span>([^<]+)</span>", source)
    # 80, 84, 88 ... seconds: ten answers of 80 + 4i take 980, 1380 and 1780 seconds.
    assert rows == [
        ("Web defacement", "16 minutes 20 seconds"),
        ("Ransomware", "23 minutes"),
        ("Cloud credential abuse", "29 minutes 40 seconds"),
    ]


def test_axis_labels_stand_at_their_minutes(page, standard):
    labels = page(standard).labels
    assert [(float(a["x"].removesuffix("%")), minute) for a, minute in labels] == [
        (0, 0),
        (25, 15),
        (50, 30),
        (75, 45),
        (100, 60),
    ]


def test_disputed_question_can_be_found(page, standard):
    standard["questions"][0]["disputed"] = True
    standard["questions"][0]["wording"] = "Which account signed in first?"
    standard["disputed"] = [{"question": "q01", "key": ["a"], "answer": ["b"]}]
    result = page(standard)
    assert result.text.count("Which account signed in first?") == 2
    assert "Which account signed in first? (disputed, not scored)" in result.text
    links = [a["href"] for a in result.named("a")]
    assert links.count("transcripts/q01-clean.json") == 2
    assert len(links) == len(standard["questions"]) + len(standard["disputed"])
    # The wide table keeps transcript links on one line. Narrow screens stack the cells.
    css = "".join(result.styles).partition("@media")[0]
    nowrap = {
        selector.strip()
        for selectors, rules in re.findall(r"([^{}]+)\{([^{}]*)\}", css)
        if re.search(r"\bwhite-space\s*:\s*nowrap\b", rules)
        for selector in selectors.split(",")
    }
    for cell in result.link_cells:
        selectors = {"td"}
        for name in cell.get("class", "").split():
            selectors.update(("." + name, "td." + name))
        assert selectors & nowrap


def test_half_a_surrogate_pair_still_gives_a_report(page, standard):
    standard["questions"][0]["disputed"] = True
    standard["disputed"] = [{"question": "q01", "key": ["a"], "answer": ["b"]}]
    standard["runs"][0]["answer"] = {"type": "host_set", "value": ["x\ud800y"]}
    assert "x?y" in page(standard).text


def test_incident_without_a_clean_run_is_still_named(page, standard):
    standard["runs"] = [r for r in standard["runs"] if r["question"] > "q10"]
    result = page(standard)
    assert (
        "Web defacement, question by question. No run on the original logs was recorded."
        in result.text
    )
    assert len(result.named("caption")) == 4 and len(result.named("thead")) == 3


def test_nothing_is_loaded(page, standard, tmp_path):
    result = page(standard)
    policy = [m["content"] for m in result.named("meta") if m.get("http-equiv")]
    assert policy == [
        "default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:"
    ]
    css = "".join(result.styles)
    assert all(
        u.startswith("data:font/woff2;base64,d09GMg") for u in re.findall(r"url\(([^)]*)", css)
    )
    assert "@import" not in css and "http" not in css
    for tag, attrs in result.tags:
        assert not {"src", "srcset", "data", "background", "poster"} & attrs.keys(), tag
        assert "href" not in attrs or re.fullmatch(r"transcripts/[\w%.-]+\.json", attrs["href"])


def test_empty_folder(tmp_path):
    assert main(["report", str(tmp_path)]) == 1
    assert not list(tmp_path.iterdir())
