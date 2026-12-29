# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check which question files load and which field each error names."""

import pytest

from hournull.bench.questions import load_questions
from hournull.bench.values import equal, normalize


@pytest.mark.parametrize(
    ("change", "field"),
    [
        ({"time_resolution": "0s"}, "time_resolution"),
        ({"time_resolution": "0.00ms"}, "time_resolution"),
        ({"time_resolution": "1fortnight"}, "time_resolution"),
        ({"keys": {"default": True}}, "keys.default"),
        ({"keys": {"default": 1.0}}, "keys.default"),
        ({"keys": {}}, "keys.default"),
        (
            {"source": {"title": "test", "url": "test", "official_answer": []}},
            "source.official_answer",
        ),
        ({"answer_type": "unknown"}, "answer_type"),
        ({"unanswerable": True}, "keys.default"),
        ({"typed_path": [{}]}, "typed_path"),
        ({"dataset": "*"}, "dataset"),
        ({"unanswerable": 0}, "unanswerable"),
        ({"derivation": {"script": "derive.py", "profiles": {}}}, "derivation.profiles"),
        ({"derivation": {}}, "derivation.script"),
    ],
)
def test_load_errors(question, change, field, command):
    path = question(**{"keys": {"default": 1}, **change})
    status, out = command("check")
    assert status == 1 and path.name in out and field in out


def test_id(folder, question, command):
    path = question("Bad", keys={"default": 1})
    status, out = command("check")
    assert status == 1 and "id" in out and path.name in out
    path.write_text(path.read_text().replace("Bad", "same"))
    question("same", keys={"default": 1})
    status, out = command("check")
    assert status == 1 and "id" in out and "same" in out


def test_unanswered_file(folder, question, command, unanswered):
    question("a", keys={"default": 1})
    question("b", keys={"default": 1})
    with unanswered("b.yaml"):
        status, output = command("check")
    assert status == 1 and "b.yaml" in output


def test_link_to_itself(folder, question):
    question("a", keys={"default": 1})
    link = folder / "b.yaml"
    try:
        link.symlink_to(link)
    except OSError:
        pytest.skip("This account may not create links.")
    assert [q.id for q in load_questions(folder)] == ["a"]


def test_optional_query(folder, question, command):
    path = question(keys={"default": 2})
    path.write_text(
        "\n".join(
            line
            for line in path.read_text().splitlines()
            if not line.startswith("reference_query:")
        )
    )
    assert not load_questions(folder)[0].eligible
    assert command("check") == (0, "")


def test_normalization():
    assert normalize("identity_set", [" A ", "a", "B."]) == ["a", "b."]
    assert normalize("ordered_list", ["B.", "::ffff:192.0.2.1", "b"]) == ["b", "192.0.2.1", "b"]
    assert normalize("ip_set", ["2001:db8:0::1"]) == ["2001:db8::1"]
    for length in (32, 40, 64, 128):
        assert equal("value_set", ["A" * length], ["a" * length])
    assert not equal("value_set", ["Ab"], ["ab"])
    assert not equal("timestamp", "2000-01-01T00:00:00", "2000-01-01T00:00:00.001Z")
    envelope = {"$untrusted": {"value": "Example."}}
    assert normalize("host_set", [envelope]) == ["example"]
    envelope["$untrusted"]["chars"] = 0
    with pytest.raises(ValueError):
        normalize("host_set", [envelope])


def test_repeated_yaml_question(question, command):
    path = question()
    original = (
        "keys:\n  default: 1\n  default: 2\n"
        "note: &info\n  yes: first\n  true: second\n"
        "copies: [*info, *info]\n" + path.read_text()
    )
    path.write_text(original)
    status, message = command("build")
    assert status == 1 and path.name in message
    assert (
        "The key 'default' on line 3 repeats the one on line 2. Combine them into one." in message
    )
    assert (
        message.count("The key True on line 6 repeats the one on line 5. Combine them into one.")
        == 1
    )
    assert path.read_text() == original
