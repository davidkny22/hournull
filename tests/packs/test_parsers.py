# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the line parsers, the transforms and the time formats one by one."""

import re
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from hournull.packs.pairs import kv
from hournull.packs.payload import regex, w3c, xml_event
from hournull.packs.times import parse_time
from hournull.packs.transforms import transform


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (r'key="HKLM\x\" data=""', {"key": "HKLM\\x\\", "data": ""}),
        (r'data=""C:\a.exe"" b=1', {"data": r'"C:\a.exe"', "b": "1"}),
        (r'msg="say \"hi\" now" b=2', {"msg": 'say "hi" now', "b": "2"}),
        (
            r'srcip=1.1.1.1 url="/a\" srcip=9.9.9.9 \" sentbyte=5 msg="ok then"',
            {"srcip": "1.1.1.1", "url": '/a" srcip=9.9.9.9 \\', "sentbyte": "5", "msg": "ok then"},
        ),
        (
            'srcip=1.1.1.1 hostname="a" srcip=9.9.9.9 x="" url="/"',
            {"srcip": "1.1.1.1", "hostname": "a", "text": "srcip=9.9.9.9", "x": "", "url": "/"},
        ),
        (
            'user="bob" logged in from host="x"',
            {"user": "bob", "host": "x", "text": "logged in from"},
        ),
        ('key="open', {"key": "open"}),
        ("unstructured", None),
    ],
)
def test_pairs(line, expected):
    assert kv(line) == expected


def test_columns():
    assert w3c("a - c", "#Fields: x y z") == {"x": "a", "z": "c"}
    assert w3c("a", None) is None
    assert w3c("a", "#Fields: x y") is None


def test_pattern():
    pattern = re.compile("(?P<name>[a-z]+)")
    assert regex("word", pattern) == {"name": "word"}
    assert regex("word!", pattern) is None


def test_windows():
    line = (
        '<Event xmlns="urn:event"><System><EventID Qualifiers="x">4</EventID></System>'
        '<EventData><Data Name="a">X</Data><Data>Y</Data><Data>Z</Data></EventData>'
        "<UserData><Op><Value>Q</Value></Op></UserData></Event>"
    )
    assert xml_event(line) == {
        "System.EventID": "4",
        "System.EventID.Qualifiers": "x",
        "EventData.a": "X",
        "EventData.0": "Y",
        "EventData.1": "Z",
        "UserData.Op.Value": "Q",
    }
    for bad in (
        "<Event>",
        "<Else/>",
        '<!DOCTYPE Event SYSTEM "file:///fake"><Event/>',
        '<!DOCTYPE Event [<!ENTITY a "test">]><Event>&a;</Event>',
    ):
        assert xml_event(bad) is None


@pytest.mark.parametrize(
    ("name", "arg", "value", "expected"),
    [
        ("lower", None, "X", "x"),
        ("upper", None, "x", "X"),
        ("strip", None, " x ", "x"),
        ("index", -1, ["x", "y"], "y"),
        ("index", 2, ["x"], None),
        ("split", ":", "x:y", ["x", "y"]),
        ("int", None, "012", 12),
        ("float", None, "1.25", 1.25),
        ("default", 5, None, 5),
        ("default", 5, 0, 0),
        ("map_values", {"a": 3}, "a", 3),
        ("map_values", {}, "a", "a"),
    ],
)
def test_operations(name, arg, value, expected):
    assert transform(value, ((name, arg),)) == expected


@pytest.mark.parametrize(
    ("value", "name", "domain"),
    [
        (r"LAB\Sam", "Sam", "LAB"),
        ("Sam", "Sam", None),
        (r"\Sam", "Sam", None),
        (r"first\second\Sam", r"first\second\Sam", None),
        ("", None, None),
        ("-", None, None),
        ("N/A", None, None),
        ("LAB\\", None, None),
        (r"LAB\-", None, None),
        (r"LAB\N/A", None, None),
    ],
)
def test_account_parts(value, name, domain):
    assert transform(value, (("account_name", None),)) == name
    assert transform(value, (("account_domain", None),)) == domain


@pytest.mark.parametrize(
    "value", ["1_000", " 1", "1 ", "\u0661", "-", "--1", "- 1", "+1", True, 1.0]
)
def test_digits(value):
    with pytest.raises(ValueError):
        transform(value, (("int", None),))


@pytest.mark.parametrize(
    ("op", "value"),
    [
        (("epoch_s", None), "1.123456789"),
        (("epoch_ms", None), "1123.4567"),
        (("iso8601", None), "1970-01-01T01:00:01.1234567+01:00"),
        (("strptime", "%Y/%m/%d %H:%M:%S.%f"), "1970/01/01 00:00:01.123456789"),
    ],
)
def test_time(op, value):
    assert parse_time(value, op, ZoneInfo("UTC")) == datetime(
        1970, 1, 1, 0, 0, 1, 123456, tzinfo=UTC
    )


def test_data_name_only_names_the_field():
    line = (
        '<Event><System><Provider Name="service"/></System>'
        '<EventData><Data Name="A" Type="string">first</Data>'
        '<Data Name="A" Type="number">2</Data></EventData>'
        '<UserData><Data Name="other"/></UserData></Event>'
    )
    assert xml_event(line) == {
        "System.Provider.Name": "service",
        "EventData.A": "first",
        "EventData.A.Type": "string",
        "EventData.A.1": "2",
        "EventData.A.Type.1": "number",
        "UserData.Data.Name": "other",
    }


def test_zone():
    with pytest.raises(ValueError):
        parse_time("2020-01-01", ("iso8601", None))
    assert parse_time("2020-01-01", ("iso8601", None), ZoneInfo("America/New_York")).hour == 5
