# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the order in which packs load and the errors for an invalid pack."""

import pytest

from hournull.intake import RawRecord
from hournull.packs import convert, load_pack, load_packs


def test_file_order(tmp_path, monkeypatch):
    shipped = tmp_path / "data" / "packs"
    team = tmp_path / "team" / "packs"
    for directory in (shipped, team):
        directory.mkdir(parents=True)
    for folder, file, name in [
        (shipped, "a", "builtin"),
        (shipped, "b", "hidden"),
        (team, "z", "last"),
        (team, "b", "replacement"),
    ]:
        (folder / f"{file}.yaml").write_text(
            f"pack: {name}\nversion: 1\nocsf_version: 1.10.0\nroutes: [{{class: dns_activity}}]"
        )
    monkeypatch.setenv("HOURNULL_PATH", str(team.parent))
    monkeypatch.setattr("hournull.plugins._PACKAGE", tmp_path)
    assert [p.name for p in load_packs()] == ["replacement", "last", "builtin"]


def test_all_diagnostics(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text("""
pack: bad
version: 1
ocsf_version: 1.10.0
unknown: true
converter: missing_package:no_such_function
match: {native: {line_matches: '['}}
routes:
  - when: {field: x, equal: foo}
  - class: dns_activity
    activity: bogus
    parse: {regex: '('}
    map:
      unmapped: {from: extra}
      nowhere: {from: x, typo: y}
      time: {from: x, tz: Bogus/Zone, parse: 'strptime:%f'}
      message: {from: x, transform: ['split:.', 'default:x', 'map_values:{a: b}']}
    flagged: [invalid]
    observables: {fake: missing, src_ip: nowhere}
""")
    with pytest.raises(ValueError) as exc:
        load_pack(path)
    errors = str(exc.value)
    for key in (
        "unknown",
        "converter",
        "routes",
        "match.native.line_matches",
        "route 1, class",
        "route 1, when.0.equal",
        "route 2, activity",
        "route 2, parse.regex",
        "route 2, map.unmapped",
        "route 2, map.nowhere",
        "route 2, map.nowhere.typo",
        "route 2, map.time.tz",
        "route 2, map.time.parse",
        "route 2, flagged.invalid",
        "route 2, observables.fake",
        "route 2, observables.src_ip",
        *(f"route 2, map.message.transform.{i}" for i in range(3)),
    ):
        assert f"bad, {key}:" in errors


SSH = """pack: ssh
version: 1
ocsf_version: "1.10.0"
match: {native: {line_matches: 'sshd'}}
routes:
  - parse: {regex: '(?P<when>\\w+ +\\d+ [\\d:]+) (?P<text>.*)'}
    class: base_event
    map:
      time: TIME
      message: {from: text}
    flagged: [message]
"""


@pytest.mark.parametrize("form", ["%b %d %H:%M:%S", "%H:%M", "%%Y %m %d"])
def test_time_format_without_a_year(tmp_path, form):
    path = tmp_path / "ssh.yaml"
    path.write_text(SSH.replace("TIME", f"{{from: when, parse: {{strptime: '{form}'}}, tz: UTC}}"))
    with pytest.raises(ValueError, match="year 1900") as caught:
        load_pack(path)
    assert "ssh, route 1, map.time.parse:" in str(caught.value)


@pytest.mark.parametrize("form", ["%Y-%m-%d", "%d.%m.%y", "%c", "%x", "%G-W%V-%u"])
def test_time_format_with_a_year(tmp_path, form):
    path = tmp_path / "ssh.yaml"
    path.write_text(SSH.replace("TIME", f"{{from: when, parse: {{strptime: '{form}'}}, tz: UTC}}"))
    assert load_pack(path)


def test_year_from_a_template(tmp_path):
    path = tmp_path / "ssh.yaml"
    time = "{template: '2026 {when}', parse: {strptime: '%Y %b %d %H:%M:%S'}, tz: Europe/Berlin}"
    path.write_text(SSH.replace("TIME", time))
    line = "Dec 20 10:00:00 web-1 sshd[812]: Failed password for root from 203.0.113.9"
    (event,) = convert(RawRecord(line, None, 1, None, None, None), [load_pack(path)]).events
    assert event.instant.isoformat() == "2026-12-20T09:00:00+00:00"


def test_repeated_yaml_route(tmp_path, monkeypatch, capsys):
    from hournull import ocsf
    from hournull.cli import main

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOURNULL_PATH", str(tmp_path))
    folder = tmp_path / "packs"
    folder.mkdir()
    path = folder / "local.yaml"
    pack = (
        f"pack: local\nversion: 1\nocsf_version: {ocsf.version}\nroutes:\n"
        "  - class: base_event\n    class: dns_activity\n"
    )
    (tmp_path / "input").write_text("{}\n")
    for extra in ("", "    typo: true\n"):
        path.write_text(pack + extra)
        assert main(["ingest", "--dataset", "local", "--pack", "local", "input"]) == 1
        message = capsys.readouterr().err
        assert (
            "local" in message
            and "The key 'class' on line 6 repeats the one on line 5. Combine them into one."
            in message
        )
        if extra:
            assert "route 1, typo" in message
