# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check how each reader recognizes a file and splits it into records."""

import gzip
import json

import pytest

from hournull.intake import ExportInfo, open_records


def read(tmp_path, content, name):
    """Return the records of a file with this content, and check which reader took it."""
    path = tmp_path / "log.gz"
    path.write_bytes(content)
    with open_records(path) as (reader, records):
        assert reader.name == name
        return list(records)


def test_quoted_csv(tmp_path):
    rows = read(tmp_path, b'"name","count"\r\n"x","5"\r\n', "text-lines")
    assert [row.payload for row in rows] == ['"name","count"', '"x","5"']
    assert all(row.malformed is None for row in rows)


@pytest.mark.parametrize("value", [b'"x"', b"5"])
def test_non_object_line(tmp_path, value):
    first, bad, last = read(tmp_path, b'{"a":1}\n' + value + b'\n{"b":2}', "jsonl")
    assert first.payload == {"a": 1} and first.malformed is None
    assert bad.source_line == 2 and bad.malformed
    assert last.payload == {"b": 2} and last.malformed is None


def named(tmp_path, name, content):
    """Return the name of the reader that takes a file of this name, and its records."""
    path = tmp_path / name
    path.write_bytes(gzip.compress(content) if name.endswith(".gz") else content)
    with open_records(path) as (reader, records):
        return reader.name, list(records)


@pytest.mark.parametrize(
    "cut", [b'"a":1}', b'x"}', b"}", b'\x00\x00{"a":1}', b"half a wo", b'{"a":1}}']
)
@pytest.mark.parametrize(
    "name", ["eve.json", "alerts.json.1.gz", "EVE.JSONL", "a.ndjson", "eve.json-20260131"]
)
def test_json_lines_without_their_start(tmp_path, name, cut):
    # The second record is larger than what a reader sees of a file before it takes it.
    large = b'{"b":"' + b"x" * 70_000 + b'"}'
    content = b"\r\n".join([cut + b" ", b"", large, b'{"c":', b'{"d":4}'])
    reader, (first, second, damaged, last) = named(tmp_path, name, content)
    assert reader == "jsonl"
    assert first.malformed and damaged.malformed and damaged.source_line == 4
    assert second.payload == {"b": "x" * 70_000} and last.payload == {"d": 4}
    assert second.doubtful and last.doubtful


def test_blank_line_before_a_cut_line(tmp_path):
    reader, (first, last) = named(tmp_path, "eve.json", b'\n"a":1}\n{"b":2}\n')
    assert reader == "jsonl" and first.malformed and first.source_line == 2
    assert last.payload == {"b": 2} and last.doubtful


@pytest.mark.parametrize(
    "content",
    [
        b'{"a":1}\n{"b":2}\n',
        # The second line looks like a row of a Splunk export.
        b'{"a":1}\n{"result":"ok"}\n',
        b'\n{"a":1}\n{"b":2}\n',
        b'\xef\xbb\xbf{"a":1}\n{"b":2}\n',
    ],
)
def test_whole_json_lines_are_not_doubtful(tmp_path, content):
    reader, rows = named(tmp_path, "eve.json", content)
    assert reader == "jsonl" and len(rows) == 2
    assert not any(row.malformed or row.doubtful for row in rows)


@pytest.mark.parametrize("cut", ['raw": "GET /"}}', '{"_raw": "GET /", "sourcetype": "iis"}}'])
def test_export_without_its_start(tmp_path, cut):
    row = json.dumps({"preview": False, "result": {"_raw": "GET /", "sourcetype": "iis"}}).encode()
    reader, (first, last) = named(tmp_path, "export.json", cut.encode() + b"\n" + row + b"\n")
    assert reader == "splunk-json-export" and first.malformed
    assert (last.payload, last.splunk_sourcetype) == ("GET /", "iis") and last.doubtful


@pytest.mark.parametrize(
    ("name", "content"),
    [
        # An attacker who can break a line writes JSON into a text log, but does not name the file.
        ("web.log", b'GET /a}\n{"forged":1}\n{"forged":2}\n'),
        ("json.log", b'GET /a}\n{"forged":1}\n'),
        ("web.json.log", b'GET /a}\n{"forged":1}\n'),
        # An ordinary line among the others shows that this is a text log.
        ("fw.json", b'GET /a}\n{"forged":1}\nGET /b\n'),
        ("web.jsons", b'GET /a}\n{"forged":1}\n'),
        ("notes.json", b'first\nsecond\n{"a":1}\n'),
        ("one.json", b'"a":1}\n'),
    ],
)
def test_text_that_holds_json(tmp_path, name, content):
    reader, rows = named(tmp_path, name, content)
    assert reader == "text-lines"
    assert [row.payload for row in rows] == content.decode().splitlines()


def test_array_with_one_object_per_line(tmp_path):
    reader, rows = named(tmp_path, "array.json", b'[\n{"a":1},\n{"b":2}\n]\n')
    assert reader == "json-array" and [row.payload for row in rows] == [{"a": 1}, {"b": 2}]


def test_blank_json_lines(tmp_path):
    rows = read(tmp_path, b' \t{"a":1}\n\n \t\r\n{"b":2}\n\n', "jsonl")
    assert [(row.source_line, row.payload) for row in rows] == [(1, {"a": 1}), (4, {"b": 2})]
    assert all(row.malformed is None for row in rows)


def test_json_lines(tmp_path):
    rows = read(
        tmp_path, b'{"a":"\\x41","b":"\\\\x41","c":"\xff"}\r\nsecret\n{"ok":true}\n', "jsonl"
    )
    assert [r.source_line for r in rows] == [1, 2, 3]
    assert rows[0].payload == {"a": r"\x41", "b": r"\x41", "c": r"\xff"}
    assert rows[1].malformed and "secret" not in rows[1].malformed
    assert rows[2].payload == {"ok": True}


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16", "utf-16-be"])
def test_text(tmp_path, encoding):
    data = "#Version: 1.0\r\n#Fields: a\n\nx\u2028y\rz\r\n#Fields: b c\n#plain\ncut"
    prefix = b"\xfe\xff" if encoding == "utf-16-be" else b""
    a, b, c = read(tmp_path, prefix + data.encode(encoding), "text-lines")
    assert (a.source_line, a.payload, a.w3c_fields) == (4, "x\u2028y\rz", "#Fields: a")
    assert (b.source_line, b.payload, b.w3c_fields) == (6, "#plain", "#Fields: b c")
    assert (c.source_line, c.payload, c.malformed) == (7, "cut", None)


def test_zero_byte(tmp_path):
    rows = read(tmp_path, b"first\na\x00b\nlast\n", "text-lines")
    assert [row.payload for row in rows] == ["first", "a\x00b", "last"]
    assert all(row.malformed is None for row in rows)


def test_long_lines(tmp_path):
    first = b"start" + bytes(200_000) + b"end"
    last = b"tail" + bytes(150_000)
    rows = read(tmp_path, first + b"\r\n" + last, "text-lines")
    assert [row.payload for row in rows] == [first.decode(), last.decode()]


def test_empty_file(tmp_path):
    assert read(tmp_path, b"", "text-lines") == []


@pytest.mark.parametrize("element", [b"5", b'"a,b"', b"null", b"true", b"false", b"[{},{}]"])
def test_non_object(tmp_path, element):
    data = b'[{"a":1},\n' + element + b',\n{"b":2}]'
    first, bad, last = read(tmp_path, data, "json-array")
    assert first.payload == {"a": 1} and first.malformed is None
    assert bad.source_line == 2 and bad.malformed
    assert (last.source_line, last.payload, last.malformed) == (3, {"b": 2}, None)


@pytest.mark.parametrize(
    ("zone", "offset"),
    [
        ("UT", "+00:00"),
        ("GMT", "+00:00"),
        ("UTC", "+00:00"),
        ("EST", "-05:00"),
        ("EDT", "-04:00"),
        ("CST", "-06:00"),
        ("CDT", "-05:00"),
        ("MST", "-07:00"),
        ("MDT", "-06:00"),
        ("PST", "-08:00"),
        ("PDT", "-07:00"),
        ("+0530", "+05:30"),
        ("XYZ", None),
    ],
)
def test_export(tmp_path, zone, offset):
    def row(raw):
        return json.dumps(
            {
                "result": {
                    "_raw": raw,
                    "sourcetype": "x",
                    "host": "h",
                    "source": "s",
                    "_time": "2016-08-28 17:54:31.000 " + zone,
                }
            }
        )

    data = "\n".join([row(r'{"x":"\x01"}'), row("log {}"), row("{bad"), '{"lastrow":true}', ""])
    a, b, c = read(tmp_path, data.encode(), "splunk-json-export")
    assert (a.payload, a.splunk_sourcetype) == ({"x": r"\x01"}, "x")
    assert a.export == ExportInfo("2016-08-28T17:54:31" + offset if offset else None, "h", "s")
    assert b.payload == "log {}"
    assert c.malformed and c.source_line == 3


@pytest.mark.parametrize("wrapper", [False, True])
def test_array(tmp_path, wrapper):
    value = {"nested": [{"key": '"],\\' * 30000}]}
    body = "[\n" + json.dumps(value) + ',\n{"k":"\\x41"},\nbroken,{}]'
    if wrapper:
        body = '{"Records":' + body + "}"
    a, b, c = read(tmp_path, body.encode(), "json-array")
    assert (a.payload, a.source_line) == (value, 2)
    assert (b.payload, b.source_line) == ({"k": r"\x41"}, 3)
    assert c.source_line == 4 and c.malformed


@pytest.mark.parametrize("content", [b'{"x":', b'[{"x":1}', b'{"Records":[{}]', b"[{},]"])
def test_cut(tmp_path, content):
    rows = read(tmp_path, content, "jsonl" if content.startswith(b'{"x"') else "json-array")
    assert rows[-1].malformed


def test_compressed(tmp_path):
    path = tmp_path / "log"
    data = b'{"a":1}\n' * 20000
    path.write_bytes(gzip.compress(data))
    seen = bytearray()
    with open_records(path, observe=seen.extend) as (reader, records):
        assert reader.name == "jsonl"
        assert next(records).payload == {"a": 1}
        assert len(seen) < len(data)
        assert sum(1 for _ in records) == 19999
    assert seen == data
    compressed = gzip.compress(data)
    for cut in (len(compressed) // 2, len(compressed) - 4):
        with pytest.raises(EOFError):
            read(tmp_path, compressed[:cut], "jsonl")


def test_bracketed_text(tmp_path):
    rows = read(tmp_path, b"[INFO] started\n[INFO] finished\n", "text-lines")
    assert [row.payload for row in rows] == ["[INFO] started", "[INFO] finished"]
    assert all(row.malformed is None for row in rows)


def test_broken_first_object(tmp_path):
    (row,) = read(tmp_path, b" \t[ {broken}, {}]", "json-array")
    assert row.source_line == 1 and row.malformed


def test_empty_array(tmp_path):
    assert read(tmp_path, b"[]", "json-array") == []


def test_broken_records_wrapper(tmp_path):
    (row,) = read(tmp_path, b'{"Records":', "json-array")
    assert row.source_line == 1 and row.malformed


def test_array_streaming(tmp_path):
    path = tmp_path / "cloud"
    data = b'{"Records":[' + b"{}," * 50000 + b"{}]}"
    path.write_bytes(data)
    seen = bytearray()
    with open_records(path, observe=seen.extend) as (_, records):
        assert next(records).payload == {}
        assert len(seen) < len(data)
        assert sum(1 for _ in records) == 50000
    assert seen == data


def test_export_damage(tmp_path):
    first = b'{"result":{"_raw":"one"}}\n'
    end = b'{"lastrow":true}\n'
    path = tmp_path / "export"
    data = first + b"bad\n" + first + end + b" " * 100000
    path.write_bytes(gzip.compress(data))
    seen = bytearray()
    with open_records(path, observe=seen.extend) as (_, records):
        a, b, c = records
        assert a.payload == c.payload == "one"
        assert b.source_line == 2 and b.malformed
    assert seen == data


@pytest.mark.parametrize(
    "signature",
    [
        b"ElfFile\0",
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"PK\x07\x08",
        b"PAR1",
        b"\xfd7zXZ\0",
        b"BZh",
        b"\x28\xb5\x2f\xfd",
    ],
)
def test_unknown(tmp_path, signature):
    with pytest.raises(ValueError, match=r"log.gz.*No reader recognizes"):
        read(tmp_path, signature + b"data", "")
    (row,) = read(tmp_path, b"log " + signature + b"\n", "text-lines")
    assert row.malformed is None


def test_outside(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(tmp_path))
    folder = tmp_path / "team-1.dist-info"
    folder.mkdir()
    (folder / "METADATA").write_text("Name: team\nVersion: 1\n")
    (folder / "entry_points.txt").write_text(
        "[hournull.readers]\nz = external_reader:Reader\na = external_reader:Reader\n"
    )
    (tmp_path / "external_reader.py").write_text("""
from hournull.intake import RawRecord
class Reader:
    def __init__(self,table):
        self.name=table["label"]
    def sniff(self,head):
        return head==b"{}\\n"*21845+b"{"
    def records(self,stream):
        yield RawRecord(stream.readline().decode(),None,1,None,None,None)
""")
    path = tmp_path / "log"
    path.write_bytes(gzip.compress(b"{}\n" * 30000))
    with open_records(path, {"readers": {"a": {"label": "a"}, "z": {"label": "z"}}}) as (
        reader,
        records,
    ):
        assert reader.name == "a"
        assert next(records).payload == "{}\n"
