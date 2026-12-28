# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that parsing and mapping lose no value, and that invalid maps are refused."""

from collections import Counter

import pytest

from hournull.intake import RawRecord
from hournull.packs import convert, load_pack
from hournull.packs.pairs import kv
from hournull.packs.payload import xml_event
from hournull.packs.transforms import transform


def pack(tmp_path, body):
    path = tmp_path / "fields.yaml"
    path.write_text("pack: fields\nversion: 1\nocsf_version: 1.10.0\n" + body)
    return load_pack(path)


def route(tmp_path, parser, source):
    return pack(
        tmp_path,
        f"""
match: {{native: {{line_matches: 'marker'}}}}
routes:
  - class: dns_activity
    parse: {parser}
    map:
      message: {{from: {source}}}
      time: {{value: 1, parse: epoch_s}}
""",
    )


def record(payload):
    return RawRecord(payload, None, 1, None, None, None)


def evidence(mapping, line):
    result = convert(record(line), [mapping])
    assert result.status == "converted"
    (event,) = result.events
    assert event.rejection is None
    return Counter(
        [event.event["message"], *(p["value"] for p in event.event["unmapped"].values())]
    )


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('url="/a b="', {"url": "/a b="}),
        ('a=" b="', {"a": " b="}),
        ('a=" b="" c=1', {"a": ' b="', "c": "1"}),
        (r'd="\" a=" e=1', {"d": '" a=', "e": "1"}),
        ("prefix text=original x=1", {"text": "prefix text=original", "x": "1"}),
        ('text="only pair"', {"text": 'text="only pair"'}),
    ],
)
def test_quotes_and_reserved_name(line, expected):
    assert kv(line) == expected


def test_pair_evidence(tmp_path):
    mapping = route(tmp_path, "kv", "id")
    for n in range(100):
        line = f'prefix id=marker{n} text="word {n}" id={n} x="a {n}" tail'
        assert evidence(mapping, line) == Counter(
            [f"marker{n}", f"a {n}", f'prefix text="word {n}" id={n} tail']
        )


def test_xml_names():
    line = (
        '<Event Origin="src"><EventData><Data Name="k">a</Data><Data Name="k">b</Data>'
        "<Binary>ff</Binary><Data>c</Data><Data/><Data>d</Data></EventData>"
        '<RenderingInfo Culture="en"><Message>m</Message></RenderingInfo>'
        '<UserData><Item a="v">one</Item><Item a="w">two</Item><Item>three</Item>'
        "<Empty/></UserData></Event>"
    )
    assert xml_event(line) == {
        "Origin": "src",
        "EventData.k": "a",
        "EventData.k.1": "b",
        "EventData.Binary": "ff",
        "EventData.0": "c",
        "EventData.2": "d",
        "RenderingInfo.Culture": "en",
        "RenderingInfo.Message": "m",
        "UserData.Item.a": "v",
        "UserData.Item.a.1": "w",
        "UserData.Item": "one",
        "UserData.Item.1": "two",
        "UserData.Item.2": "three",
    }


def test_xml_evidence(tmp_path):
    mapping = route(tmp_path, "xml_event", "EventData.k")
    for n in range(100):
        parts = [f'<Event id="{n}"><EventData><Binary>ff</Binary>']
        values = [str(n), "ff"]
        for i in range(1 + n % 8):
            parts.append(f'<Data Name="k" a="{i}">marker{i}</Data>')
            values.extend([str(i), f"marker{i}"])
        parts.append(
            '</EventData><UserData><Group>before<A x="attr">child</A>after</Group>'
            "<Group><A>again</A></Group></UserData><RenderingInfo>info</RenderingInfo></Event>"
        )
        values.extend(["before", "attr", "child", "after", "again", "info"])
        assert evidence(mapping, "".join(parts)) == Counter(values)


@pytest.mark.parametrize(
    ("value", "table", "expected"),
    [
        ("4", {4: "Success"}, "Success"),
        (4, {"4": "Success"}, "Success"),
        (True, {"true": "yes"}, "yes"),
        (True, {1: "bad"}, True),
    ],
)
def test_text_comparison(value, table, expected):
    assert transform(value, (("map_values", table),)) == expected


def test_signed_integer():
    assert transform("-1", (("int", None),)) == -1
    assert transform("-003", (("int", None),)) == -3


@pytest.mark.parametrize(
    ("payload", "status"),
    [
        ({"id": None}, "unmatched"),
        ({"id": 1, "x": None}, "unrouted"),
        ({"id": 0, "x": False, "y": None}, "converted"),
    ],
)
def test_null_fields(tmp_path, payload, status):
    mapping = pack(
        tmp_path,
        """
match: {native: {json_has_field: id}}
routes:
  - class: dns_activity
    when: [{field: x, exists: true}, {field: y, exists: false}]
""",
    )
    assert convert(record(payload), [mapping]).status == status


@pytest.mark.parametrize(
    ("paths", "key"),
    [
        ("time: {from: timestamp}", "map.time.parse"),
        ("query: {from: q}, query.hostname: {from: h}", "map.query.hostname"),
        ("query.hostname: {from: h}, query: {from: q}", "map.query.hostname"),
        ("answers: {from: a}, answers.0.rdata: {from: b}", "map.answers.0.rdata"),
    ],
)
def test_invalid_mapping(tmp_path, paths, key):
    with pytest.raises(ValueError) as error:
        pack(tmp_path, "routes:\n  - class: dns_activity\n    map: {" + paths + "}\n")
    assert f"fields, route 1, {key}:" in str(error.value)
