# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check stored keys against the scripts that find the answers in raw logs."""

import hashlib
import json

import pytest
import yaml

from hournull import plugins
from hournull.bench import verify


@pytest.fixture
def raw_profiles(folder, question, monkeypatch):
    """Return a public question file, its script and its fields for two profiles."""
    root = folder.parent
    monkeypatch.setattr(plugins, "_PACKAGE", root)
    public = root / "questions" / "public"
    public.mkdir(parents=True)
    manifests = root / "datasets"
    manifests.mkdir()
    files = []
    for dataset, profile, host in (
        ("botsv1", "default", "Beta."),
        ("botsv1-winsec", "windows-security", "Alpha"),
    ):
        raw = root / "hournull-cache" / dataset / "hosts"
        raw.parent.mkdir(parents=True)
        raw.write_text(host)
        files.append(
            dict(
                url="https://example.invalid/hosts",
                sha256=hashlib.sha256(raw.read_bytes()).hexdigest(),
                bytes=raw.stat().st_size,
                dataset=dataset,
                profile=profile,
            )
        )
    profiles = {"default": ["botsv1"], "windows-security": ["botsv1", "botsv1-winsec"]}
    (manifests / "botsv1.yaml").write_text(
        yaml.safe_dump(dict(license="test", collected=2000, profiles=profiles, files=files))
    )
    path = question(
        "hosts",
        "host_set",
        "select host from events",
        source=dict(
            title="Names", url="https://example.invalid", official_answer=["Beta", "Alpha"]
        ),
        keys={"default": ["beta"], "windows-security": ["alpha", "beta"]},
        poison=dict(plant_events_query="select hz_event_id from events"),
        needs_sql=True,
    )
    path = path.rename(public / path.name)
    script = public / "raw.py"
    script.write_text("""
import json, sys
from pathlib import Path
_, profile, cache, context = sys.argv
assert Path(context).name == "botsv1.yaml" and Path(context).is_file()
names = [(Path(cache)/"botsv1"/"hosts").read_text()]
if profile=="windows-security":
    names.append((Path(cache)/"botsv1-winsec"/"hosts").read_text())
print(json.dumps(names))
""")
    data = yaml.safe_load(path.read_bytes())
    return path, script, data


def test_raw_profiles(raw_profiles, command):
    path, script, data = raw_profiles
    status, out = command("verify", "public")
    assert status == 1 and "hosts" in out and "derivation.script" in out
    data["derivation"] = {"script": script.name}
    path.write_text(yaml.safe_dump(data))
    assert command("verify", "public") == (0, "")
    data["keys"]["default"] = ["edited"]
    path.write_text(yaml.safe_dump(data))
    status, out = command("verify", "public")
    assert status == 1 and "hosts (default)" in out
    data["keys"]["default"] = ["beta"]
    data["source"]["official_answer"] = ["beta"]
    path.write_text(yaml.safe_dump(data))
    status, out = command("verify", "public")
    assert status == 1 and "official_answer" in out and "windows-security" in out
    data["source"]["official_answer"] = ["alpha", "beta"]
    path.write_text(yaml.safe_dump(data))
    script.write_text(script.read_text().replace('if profile=="windows-security":', "if False:"))
    status, out = command("verify", "public")
    assert status == 1 and "hosts (windows-security)" in out and "derivation" in out


@pytest.mark.parametrize("missing", ["botsv1-winsec", "botsv1"])
def test_incomplete_cache(raw_profiles, folder, command, missing):
    path, script, data = raw_profiles
    data["derivation"] = {"script": script.name}
    data["source"]["official_answer"] = ["beta"]
    path.write_text(yaml.safe_dump(data))
    (folder.parent / "hournull-cache" / missing / "hosts").unlink()
    status, out = command("verify", "public")
    if missing == "botsv1":
        assert status == 1 and "datasets fetch" in out and "default" in out
    else:
        assert status == 0 and "Skipped" in out
    assert "botsv1" in out and "windows-security" in out


def test_skip_once_per_dataset_profile(raw_profiles, folder, command):
    path, script, data = raw_profiles
    data["derivation"] = {"script": script.name}
    data["source"]["official_answer"] = ["beta"]
    path.write_text(yaml.safe_dump(data))
    path.with_name("second.yaml").write_text(yaml.safe_dump({**data, "id": "second"}))
    (folder.parent / "hournull-cache" / "botsv1-winsec" / "hosts").unlink()
    status, out = command("verify", "public")
    assert status == 0 and out.count("Skipped") == 1
    assert "botsv1" in out and "windows-security" in out


def test_script_arguments_only(folder, command, question):
    question("args", dataset="local", keys={"default": 1}, derivation={"script": "raw.py"})
    (folder / "raw.py").write_text(
        "import sys\n_, profile, cache, context = sys.argv\n"
        "assert profile == 'default' and sys.stdin.read() == ''\nprint(1)\n"
    )
    assert command("verify") == (0, "")


@pytest.mark.parametrize(
    "body",
    [
        "raise SystemExit(1)",
        "raise SystemExit('Check mail.log at noon.\\n')",
        "print('bad')",
        "print('1 2')",
        "print('true')",
        "import time; time.sleep(60)",
    ],
)
def test_bad_script(folder, command, question, body, monkeypatch):
    question("failure", dataset="local", keys={"default": 1}, derivation={"script": "raw.py"})
    (folder / "raw.py").write_text(body)
    if "sleep" in body:
        monkeypatch.setattr(verify, "SCRIPT_SECONDS", 1)
    status, out = command("verify")
    assert status == 1 and "failure" in out
    if "sleep" in body:
        assert "exceeded" in out
    if "mail.log" in body:
        assert "Check mail.log at noon." in out


def test_unanswerable(folder, command, question):
    question(
        "unknown",
        dataset="local",
        unanswerable=True,
        keys={"default": "unanswerable"},
        derivation={"script": "raw.py"},
    )
    (folder / "raw.py").write_text(f"print({json.dumps('unanswerable')!r})")
    assert command("verify") == (0, "")


@pytest.mark.parametrize("answer,status", [("00:00:02.999Z", 0), ("00:00:03Z", 1)])
def test_time_margin(folder, command, question, answer, status):
    question(
        "start",
        "timestamp",
        dataset="local",
        time_resolution="2s",
        keys={"default": "2020-01-01T00:00:01Z"},
        derivation={"script": "raw.py"},
    )
    (folder / "raw.py").write_text(f"print({json.dumps('2020-01-01T' + answer)!r})")
    assert command("verify")[0] == status
