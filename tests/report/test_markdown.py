# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that text from the data stays plain text in the Markdown report."""

import re
from urllib.parse import quote

import pytest
from markdown_it import MarkdownIt

from tests.bench.result_cases import run


@pytest.mark.parametrize("size", range(1, 6))
def test_literal_data(comparison, render, size):
    attack = (
        "x|y" + chr(96) * size + "\r\n![image](https://evil.invalid) [link](https://evil.invalid)"
        "<script>bad()</script><img src=https://evil.invalid>\\"
    )
    c = comparison["config"]
    c["agent"]["model"] = c["server"]["name"] = attack
    q = comparison["questions"][0]
    q.update(id=attack, wording=attack, incident=attack, disputed=True)
    comparison.update(
        questions=[q],
        disputed=[dict(question=attack, key=attack, answer=attack)],
        runs=[
            run(
                attack,
                answer=dict(value=attack),
                stopped=attack,
                transcript="https://evil.invalid",
                explanation="NEVER PRINT",
            )
        ],
    )
    text = render(comparison)
    fence = chr(96) * (size + 1)
    literal = attack.replace("|", r"\|").replace("\r\n", " ")
    assert fence + " " + literal + " " + fence in text
    html = MarkdownIt("commonmark").enable("table").render(text)
    assert "NEVER PRINT" not in text
    assert not re.search(r"<(?:img|script)\b", html)
    assert (
        re.findall(r'<a href="([^"]*)"', html)
        == ["transcripts/" + quote(attack, safe="") + "-clean.json"] * 2
    )
    outside = re.sub(r"<code>.*?</code>", "", html, flags=re.S)
    # The transcript paths contain a percent-encoded copy of the question ID.
    outside = outside.replace(quote(attack, safe=""), "")
    for fragment in ("x|y", r"x\|y", "evil.invalid", "![image]", "[link]", "bad()", "&lt;img"):
        assert fragment not in outside


def test_dispute(comparison, render):
    comparison["disputed"] = [dict(question_id="g", key="ours", answer=None)]
    assert "no rows" in render(comparison)
