# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check packaging, numeric fidelity and safe diagnostics."""

import json
from importlib.metadata import EntryPoint
from pathlib import Path

import duckdb
import pytest

from hournull import plugins
from hournull.cli import main
from hournull.intake.streams import HEAD_SIZE

from .test_commits import COMMAND, messages
from .test_readers import read

CMD = COMMAND[3:]


def test_joined_exports(logs, capsys):
    def export(name):
        return json.dumps(
            {"result": {"_raw": json.dumps({"at": "2020-01-01T00:00:00Z", "msg": name})}}
        )

    end = '{"lastrow":true}'
    (logs / "data").write_text(
        "\n".join(["", export("a"), export("b"), end, " \t", export("c"), export("d"), end])
    )
    assert main(CMD) == 0
    assert capsys.readouterr().out.count("Records read 4, malformed 0, converted 4") == 2
    assert messages() == [(name,) for name in "abcd"]


@pytest.mark.parametrize(
    "prefix,reader",
    [
        (b'{"result": {"_raw":"', "splunk-json-export"),
        (b'{"preview":false,"result":{"_raw":"', "splunk-json-export"),
        (b'{"result":"', "jsonl"),
        (b'{"result": ["', "jsonl"),
        (b'{"note":"', "jsonl"),
    ],
)
def test_large_head(tmp_path, prefix, reader):
    raw = prefix + b"x" * HEAD_SIZE
    if reader == "jsonl":
        raw += b'"]}' if b"[" in prefix else b'"}'
    else:
        raw += b'"}}'
    (row,) = read(tmp_path, raw, reader)
    assert not row.malformed


def test_directives(tmp_path):
    names = [
        "Version",
        "Fields",
        "Software",
        "Start-Date",
        "End-Date",
        "Date",
        "Remark",
        "Alert",
        "EventID",
        "fields",
    ]
    rows = read(tmp_path, "\n".join(f"#{name}: note" for name in names).encode(), "text-lines")
    assert [(r.source_line, r.payload) for r in rows] == [
        (8, "#Alert: note"),
        (9, "#EventID: note"),
        (10, "#fields: note"),
    ]


def test_numbers(logs, capsys):
    data = (
        b'{"at":"2020-01-01T00:00:00Z","score":['
        b"0.1,12.35,1475020800.123456,1.2500,1e-1,12,3.14159265358979323846,"
        b"9007199254740993,1e999,1e-999,1000000000000000100,1000000000000000128]}"
    )
    (row,) = read(logs, data, "jsonl")
    assert row.payload["score"] == [
        0.1,
        12.35,
        1475020800.123456,
        1.25,
        0.1,
        12,
        "3.14159265358979323846",
        "9007199254740993",
        "1e999",
        "1e-999",
        1000000000000000100,
        "1000000000000000128",
    ]
    assert main(CMD) == 0
    assert "written 1, rejected 0" in capsys.readouterr().out


def test_factory(logs, installed_entries, monkeypatch, capsys):
    point = EntryPoint(name="outside", group="hournull.readers", value="bad_reader:build")
    monkeypatch.setattr(plugins, "entry_points", lambda: (*installed_entries, point))
    monkeypatch.syspath_prepend(str(logs.parent))
    Path("bad_reader.py").write_text("def build(table):\n    raise ValueError('private failure')\n")
    (logs / "input").write_text("{}")
    assert main(CMD) == 1
    out, err = capsys.readouterr()
    assert "Reader 'outside'" in out and "[components.readers.outside]" in out
    assert "could not be read" not in out and "private failure" not in out + err


def test_reader_of_another_package_keeps_its_files(logs, installed_entries, monkeypatch, capsys):
    point = EntryPoint(name="outside", group="hournull.readers", value="own_reader:Reader")
    monkeypatch.setattr(plugins, "entry_points", lambda: (*installed_entries, point))
    monkeypatch.syspath_prepend(str(logs.parent))
    # It inherits its name from hournull's own reader.
    Path("own_reader.py").write_text(
        "from hournull.intake.jsonl import JsonLines\n"
        "class Reader(JsonLines):\n"
        "    def sniff(self, head):\n"
        "        return head.startswith(b'{\"inner\"')\n"
        "    def records(self, stream):\n"
        "        for record in super().records(stream):\n"
        "            record.payload = record.payload['inner']\n"
        "            yield record\n"
    )
    row = '{"inner":{"at":"2020-01-01T00:00:00Z","msg":"first"}}\n'
    (logs / "sensor.json").write_text(row * 2)
    assert main(CMD) == 0
    assert "written 2, rejected 0" in capsys.readouterr().out


def test_text_of_a_cut_log_is_untrusted(logs):
    # The pack trusts the signature of an alert, since only the sensor writes it.
    alert = (
        '{"timestamp":"2026-12-20T10:00:05+0000","event_type":"alert","src_ip":"192.0.2.9",'
        '"dest_ip":"192.0.2.2","alert":{"signature":"%s","category":"a","action":"allowed",'
        '"signature_id":1}}\n'
    )
    (logs / "cut.json").write_text("GET /a}\n" + alert % "planted")
    (logs / "whole.json").write_text(alert % "real")
    assert main(CMD) == 0
    files = [str(path) for path in Path("hournull-data").rglob("*.parquet")]
    rows = duckdb.sql(
        "SELECT event->>'$.finding_info.title', flagged FROM read_parquet($1)", params=[files]
    ).fetchall()
    trusted = {title: "finding_info.title" not in flags for title, flags in rows}
    assert trusted == {"planted": False, "real": True}


def test_names(logs, capsys):
    for name in ("hz-canary", "Web", "bad-context"):
        assert main(["datasets", "drop", name, "--yes"]) == 2
        assert "dataset name" in capsys.readouterr().err
        config = Path("hournull.toml")
        config.write_text(
            f'[sources.test]\nurl="https://localhost"\nindex="logs"\ndataset="{name}"'
        )
        assert main(["ingest", "--source", "test"]) == 2
        assert "sources.test.dataset" in capsys.readouterr().err
        config.unlink()
    assert main([*CMD[:-1], "--pack", "absent"]) == 2
    error = capsys.readouterr().err
    assert "absent" in error and "local" in error and "suricata-eve" in error
