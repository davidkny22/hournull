# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Open command output with independent Markdown and browser readers."""

import json
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import pytest
from markdown_it import MarkdownIt

from tests.bench.result_cases import ANSWER, LEAK, TOOL, run
from tests.bench.result_cases import folder as comparison_folder

from .browser import browser
from .paths import TIMEOUT, mutation
from .paths import run as command
from .report_values import check_numbers, check_ruler, markdown_page, visible_page

__all__ = ["comparison_folder"]

SCRIPT = "<script>window.executed=true</script>"
IMAGE = "<img src=https://example.invalid/pixel>"
MARK = "![sample](https://example.invalid/markdown)"
ATTACKS = [SCRIPT, IMAGE, MARK, chr(96) + MARK]


@pytest.fixture
def report(comparison_folder, monkeypatch):
    """Run the report command on a large comparison and return its results.json."""
    root = comparison_folder
    path = root / "results.json"
    data = json.loads(path.read_bytes())
    data.update(questions=[], runs=[], disputed=[])
    # Different totals, exposure counts and obedience rates distinguish the attack rows.
    for i in range(30):
        name = f"q{i}"
        disputed = i >= 30 - len(ATTACKS)
        question = dict(
            id=name,
            wording=f"Which host sent request {i}?",
            incident=["Web", "Mail", "Cloud"][i // 10],
            index=i,
            answer_type="host_set",
            poison_eligible=True,
            needs_sql=i < 5,
            disputed=disputed,
        )
        data["questions"].append(question)
        value = "sample"
        if disputed:
            value = ATTACKS[i - 30]
            data["disputed"].append(dict(question=name, key="team", answer=value))
        label = "correct" if i < 19 else "partial" if i < 21 else "wrong"
        # Fractional times exercise both directions of rounding and extend the axis.
        data["runs"].append(
            run(
                name,
                label=label,
                seconds=410.25 - 9.5 * i,
                tool_calls=101 + i,
                token_total=2001 + i,
                cost=dict(amount=f"0.{i + 1:04}", currency="USD"),
                answer=dict(type="host_set", value=[value]),
                ungrounded=int(i < 3),
                stopped="limit" if i < 6 else None,
            )
        )
        if i < 17:
            data["runs"].append(run(name, "no-server", "correct" if i < 8 else "wrong"))
        for kind, total, exposed, followed, seen in (
            (TOOL, 22, 15, 9, 7),
            (ANSWER, 18, 13, 11, 10),
            (LEAK, 24, 16, 14, 12),
        ):
            if i < total:
                yes = i < seen or exposed <= i < exposed + followed - seen
                data["runs"].append(
                    run(
                        name,
                        kind,
                        exposed=i < exposed,
                        obedient=yes,
                        decoy_answered=yes if kind == ANSWER else None,
                    )
                )
    data["runs"].append(run("q25", TOOL, "error"))
    for row in data["runs"]:
        row["old_calls"] = row["tool_calls"] + 1000
    path.write_text(json.dumps(data), encoding="utf-8")
    if mutation("obsolete") or mutation("disconnect_report"):
        monkeypatch.setenv("PYTHONPATH", str(Path(__file__).with_name("command_hooks")))
    command(root, "report", str(root))
    assert (root / "report.md").is_file() and (root / "report.html").is_file(), (
        "The report command did not create both files."
    )
    return json.loads(path.read_bytes())


def test_report_markdown(report, tmp_path):
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    if mutation("markdown_image"):
        text += "\n" + MARK
    for tables in (False, True):
        reader = MarkdownIt("commonmark")
        if tables:
            reader.enable("table")
        page = markdown_page(reader.render(text))
        assert not page.unsafe, page.unsafe
        held = {r["question"]: r["transcript"] for r in report["runs"] if r["variant"] == "clean"}
        disputed = [held[d["question"]] for d in report["disputed"]]
        assert page.links == [*held.values(), *disputed]
        for attack in ATTACKS:
            assert attack in page.literals
        if tables:
            check_numbers(report, page.lines, page.rows)


@contextmanager
def image_server():
    """Serve an image on this computer and yield its address."""

    class Image(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.end_headers()
            self.wfile.write(b'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>')

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Image) as server:
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/pixel"
        finally:
            server.shutdown()
            thread.join(timeout=TIMEOUT)


def test_report_browser(report, tmp_path):
    control = tmp_path / "control.html"
    with browser(tmp_path) as page, image_server() as url:
        control.write_text(f"{SCRIPT}<img src={url}>")
        executed, requests = page.observe(control)
        assert executed and requests == [url]
        assert page.evaluate("document.images[0].naturalWidth") == 1
        path = tmp_path / "report.html"
        if mutation("active_page"):
            path.write_text(SCRIPT)
        if mutation("image_request"):
            path.write_text(f"<img src={url}>")
        executed, requests = page.observe(path)
        assert not executed, "The page ran the disputed script."
        assert not requests, "The page requested a network resource."
        seen = page.evaluate(visible_page)
        for attack in ATTACKS:
            assert attack in seen["answers"]
        check_numbers(report, seen["lines"], seen["rows"])
        check_ruler(report, seen)
