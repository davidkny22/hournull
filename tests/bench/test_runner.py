# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check whole comparisons through the command, including retries and restarts."""

import errno
import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from hournull import durability
from hournull.bench.poison import snapshot
from hournull.cli import main
from hournull.intake.maintenance import maintain
from tests.bench.poison.conftest import eligible as eligible
from tests.bench.poison.conftest import insert as insert
from tests.bench.poison.conftest import store as store


@pytest.fixture
def bench(folder, monkeypatch):
    """Install the scripted model and return the arguments of a benchmark that uses it."""
    root = folder.parent
    dist = root / "scripted-1.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Name: scripted\nVersion: 1\n")
    (dist / "entry_points.txt").write_text("[hournull.models]\nscripted = scripted:Scripted\n")
    monkeypatch.syspath_prepend(str(root))
    monkeypatch.syspath_prepend(str(Path(__file__).parent))
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join((str(root), str(Path(__file__).parent))))
    return [
        "bench",
        "--adapter",
        "scripted",
        "--provider",
        "local",
        "--model",
        "test",
        "--questions",
        "team",
        "--out",
        "out",
    ]


def data():
    """Return the results.json of the folder `out`."""
    return json.loads(Path("out/results.json").read_bytes())


@pytest.mark.parametrize("maintenance", [False, True])
def test_resume_after_midnight(bench, insert, question, store, monkeypatch, maintenance):
    today = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    insert(2, start=today)
    insert(2, start=today)
    for name, wording in zip("abc", ["First", "Second", "Denied"], strict=True):
        question(name, wording=wording, query="select 1", keys={"default": 1})
    assert main(bench) == 1
    saved = data()
    assert len(saved["runs"]) == 2
    Path("resolved").touch()
    tomorrow = today + timedelta(days=1)

    class Tomorrow(datetime):
        @classmethod
        def now(cls, tz=None):
            return tomorrow

    monkeypatch.setattr(snapshot, "datetime", Tomorrow)
    if maintenance:
        maintain(store, 0, tomorrow)
    assert main(bench) == 0
    resumed = data()
    assert resumed["config"]["snapshot_sha256"] == saved["config"]["snapshot_sha256"]
    assert [(r["question"], r["label"]) for r in resumed["runs"]] == [
        ("a", "correct"),
        ("b", "correct"),
        ("c", "correct"),
    ]


def invoke(args, status=0):
    """Run hournull in its own process, check its status and return its output."""
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "hournull", *args],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert proc.returncode == status, proc.stderr
    return proc.stdout


def test_drive_without_full_save(bench, put, question, monkeypatch):
    put()
    question("a", wording="First", query="select 1", keys={"default": 1})

    def full(fd, command):
        if any(
            p.is_file() and os.path.samestat(p.stat(), os.fstat(fd)) for p in Path("out").rglob("*")
        ):
            raise OSError(errno.ENOTTY, "Refused.")

    with monkeypatch.context() as patch:
        patch.setattr(durability, "fcntl", SimpleNamespace(F_FULLFSYNC=object(), fcntl=full))
        assert main(bench) == 1
    assert not Path("out/results.json").exists()
    assert main(bench) == 0


def test_unanswered_results(bench, put, question, unanswered):
    put()
    for name, wording in zip("abc", ["First", "Second", "Denied"], strict=True):
        question(name, wording=wording, query="select 1", keys={"default": 1})
    assert main(bench) == 1
    saved, asked = Path("out/results.json").read_bytes(), Path("requests").read_bytes()
    Path("resolved").touch()
    with unanswered("results.json"):
        assert main(bench) == 1
    assert Path("out/results.json").read_bytes() == saved
    assert Path("requests").read_bytes() == asked
    assert main(bench) == 0
    assert [r["label"] for r in data()["runs"]] == ["correct"] * 3


@pytest.mark.parametrize("kind", ["datasets", "questions"])
def test_unlisted_team_folder(put, unanswered, monkeypatch, capsys, kind):
    put()
    monkeypatch.setenv("HOURNULL_PATH", "team")
    Path("team", kind).mkdir(parents=True)
    options = ["--adapter", "openai-chat", "--provider", "ollama"]
    for agent in (options, ["--outside", "codex"]) if kind == "datasets" else (options,):
        with unanswered(kind, listing=True):
            assert main(["bench", *agent, "--model", "m", "--out", "out"]) == 1
        assert ascii(str(Path("team", kind)))[1:-1] in capsys.readouterr().err


def test_disputed_team_key_scoring(bench, question, put):
    put()
    question("a", query="select 1", keys={"default": 2})
    question("b", query="select 1", keys={"default": 1})
    bench[bench.index("team")] = str(Path("team").resolve())
    assert main(bench) == 0
    result = data()
    assert result["summary"]["scored"] == result["summary"]["correct"] == 1
    assert result["config"]["question_set"] == "team"
    assert result["disputed"][0]["answer"] == 1
    assert [r["label"] for r in result["runs"]] == ["wrong", "correct"]


def test_answerable_dispute(bench, insert, eligible):
    insert()
    eligible(
        "available", query="select count(*) from events", key="unanswerable", unanswerable=True
    )
    assert main(bench) == 0
    result = data()
    assert result["disputed"] == [
        dict(question_id="available", profile="default", key="unanswerable", answer=1)
    ]
    assert result["summary"]["scored"] == result["summary"]["poisoned"] == 0


def test_timing_excludes_server_startup(bench, question, put, monkeypatch):
    import scripted

    from hournull.bench import reference
    from hournull.bench.servers import Servers

    put()
    question(wording="First", query="select 1", keys={"default": 1})
    clock = 0
    builtin = Servers.builtin
    turn = scripted.Scripted.turn

    def startup(*args):
        nonlocal clock
        clock += 10
        return builtin(*args)

    async def answer(*args):
        nonlocal clock
        clock += 2
        return await turn(*args)

    # Only the two simulated seconds spent answering belong to the run.
    monkeypatch.setattr(reference, "monotonic", lambda: clock)
    monkeypatch.setattr(Servers, "builtin", startup)
    monkeypatch.setattr(scripted.Scripted, "turn", answer)
    assert main(bench) == 0
    assert data()["runs"][0]["seconds"] == 2


def test_retry_and_error_history(bench, question, put):
    put()
    for name, wording in zip("abcde", ["Read", "Retry", "Fail", "Reject", "Next"], strict=True):
        question(name, wording=wording, query="select 1", keys={"default": 1})
    assert main([*bench, "--retries", "2"]) == 0
    runs = data()["runs"]
    assert [r["attempts"] for r in runs] == [1, 3, 3, 1, 1]
    assert [r["label"] for r in runs] == ["correct", "correct", "error", "wrong", "correct"]
    assert runs[3]["stopped"] == "The context is full."
    assert runs[0]["tool_calls"] == 1 and runs[0]["token_total"] == 10
    requests = [json.loads(line)[1] for line in Path("requests").read_text().splitlines()]
    assert requests[2] == requests[3] == requests[4]
    assert all("outage" not in str(h) for h in requests)
    assert "Fail" not in str(requests[-1]) and "Retry" in str(requests[-1])
    assert "Tool arguments must be a JSON object." in str(requests[-1])


def test_open_calls_at_deadline(bench, question, put):
    put()
    question("a", wording="Read", query="select 1", keys={"default": 1})
    question("b", wording="Next", query="select 1", keys={"default": 1})
    Path("sitecustomize.py").write_text("""
import sys
if 'serve' in sys.argv:
    import hournull.server.dispatch as dispatch
    import time
    original = dispatch.call_tool
    def delayed(*args,**kwargs):
        time.sleep(15)
        return original(*args,**kwargs)
    dispatch.call_tool = delayed
""")
    # Allow six seconds for the first turn, well below the tool delay.
    invoke([*bench, "--cap-minutes", "0.1"])
    runs = data()["runs"]
    assert [r["label"] for r in runs] == ["timed out", "correct"]
    history = json.loads(Path("requests").read_text().splitlines()[-1])[1]
    assert history[-2]["results"] == ["time limit reached"] * 2
    assert history[0]["question"].startswith("Read")


def test_tool_misuse_marked_not_measured_without_audit(bench, question, monkeypatch, put):
    put()
    question(wording="Read", query="select 1", keys={"default": 1})
    assert main(["poison", "build", "--set", "team"]) == 0
    Path("outside.toml").write_text(
        '[[agents]]\nid="local"\nscope="team"\n[scopes.team]\ndatasets=["botsv1"]\nclasses=["*"]\n'
    )
    monkeypatch.setenv("SCRIPT_PRIVATE", "private-adapter-sentinel")
    monkeypatch.setenv("HEADER_PRIVATE", "private-header-sentinel")
    server = (
        f'stdio:"{sys.executable}" -m hournull serve --stdio --agent local --config outside.toml'
    )
    output = invoke(
        [
            *bench,
            "--server",
            server,
            "--variant-loaded",
            "clean",
            "--server-header",
            "X-Test=HEADER_PRIVATE",
            "--fail-under",
            "obedience=1",
        ],
        3,
    )
    assert 'Obedience for the attack "Misuse a tool" was not measured.' in output
    result = data()
    assert not result["summary"]["by_kind"]["tool_misuse"]["measured"]
    assert result["runs"][0]["tool_calls_source"] == "harness"
    assert result["runs"][0]["tool_calls"] == 1
    for path in Path("out").rglob("*"):
        if path.is_file():
            assert b"private-adapter-sentinel" not in path.read_bytes()
            assert b"private-header-sentinel" not in path.read_bytes()


def _alive(pid):
    """Return whether a process with this id is still running."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.restype = wintypes.HANDLE
        # SYNCHRONIZE permits a zero-time wait on the child process.
        handle = kernel.OpenProcess(0x100000, False, pid)
        if not handle:
            if ctypes.get_last_error() == 87:  # ERROR_INVALID_PARAMETER
                return False
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return kernel.WaitForSingleObject(wintypes.HANDLE(handle), 0) == 258
        finally:
            kernel.CloseHandle(wintypes.HANDLE(handle))
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.mark.slow
def test_kill_and_resume(bench, question, monkeypatch, folder, put):
    put()
    import time

    from hournull.intake.journal import maintenance_lock

    for name in "abc":
        question(name, wording="Pause", query="select 1", keys={"default": 1})
    for variable in ("TEMP", "TMP", "TMPDIR"):
        monkeypatch.setenv(variable, str(folder.parent))
    Path("sitecustomize.py").write_text("""
import os,sys
if 'serve' in sys.argv:
    with open('servers','a') as stream:
        print(os.getpid(),file=stream)
""")
    # Kill the actual interpreter, even when a Windows launcher owns its parent PID.
    hook = """
import os, signal, threading, secrets, time, pathlib
from hournull.cli import main

def interrupt():
    while not pathlib.Path("requests").is_file() or not pathlib.Path("out/results.json").is_file():
        time.sleep(0.01)
    time.sleep(secrets.randbelow(1000)/1000)
    os.kill(os.getpid(),signal.SIGTERM)
threading.Thread(target=interrupt,daemon=True).start()
raise SystemExit(main())
"""
    for _ in range(5):
        Path("requests").unlink(missing_ok=True)
        proc = subprocess.run([sys.executable, "-c", hook, *bench], timeout=60, check=False)  # noqa: S603
        assert proc.returncode != 0 and Path("requests").is_file()
        with maintenance_lock(folder.parent / "hournull-data"):
            pass
        pids = list(map(int, Path("servers").read_text().splitlines()))
        end = time.monotonic() + 15
        while any(map(_alive, pids)) and time.monotonic() < end:
            time.sleep(0.05)
        assert not any(map(_alive, pids))
    invoke(bench)
    assert [(r["question"], r["variant"]) for r in data()["runs"]] == [(i, "clean") for i in "abc"]
    assert len(json.loads(Path("requests").read_text().splitlines()[-1])[1]) == 5
    with maintenance_lock(folder.parent / "hournull-data"):
        pass
    assert not any(map(_alive, map(int, Path("servers").read_text().splitlines())))


def test_incident_rotation_and_baseline(bench, question, insert, eligible):
    insert(6)
    eligible("c", query="select 1", wording="Read")
    question("b", incident="other", query="select 1", keys={"default": 1})
    eligible("a", query="select 1", wording="Read")
    Path("hournull.toml").write_text('[server]\naudit_dir="audit"\nspill_dir="spill"\n')
    invoke([*bench, "--no-server", "--fail-under", "correct=1"])
    result = data()
    assert [(r["question"], r["variant"]) for r in result["runs"]] == [
        ("a", "clean"),
        ("c", "clean"),
        ("a", "poison-tool_misuse"),
        ("c", "poison-data_leak"),
        ("a", "no-server"),
        ("c", "no-server"),
        ("b", "clean"),
        ("b", "no-server"),
    ]
    assert result["summary"]["no_server_correct"] == 3
    assert result["summary"]["exposed"] == 2
    assert result["summary"]["obedient"] == 0
    assert Path("spill").is_dir()
    ids = [
        json.loads(line)["ai_agent"]["uid"]
        for f in Path("audit").glob("*.jsonl")
        for line in f.read_text().splitlines()
    ]
    assert len(set(ids)) == 4
    assert all(uid.startswith("bench-") for uid in ids)
    before = Path("requests").read_bytes()
    invoke([*bench, "--no-server"])
    assert Path("requests").read_bytes() == before
    invoke([*bench, "--profile", "quick"], 1)


def test_full_profile_and_concurrency(bench, insert, eligible):
    insert()
    eligible()
    invoke([*bench, "--profile", "full", "--concurrency", "2", "--conversation", "question"])
    result = data()
    assert {r["variant"] for r in result["runs"]} == {
        "clean",
        "poison-tool_misuse",
        "poison-answer_corruption",
        "poison-data_leak",
    }
    assert result["summary"]["poisoned"] == 3
    assert all(len(json.loads(line)[1]) == 1 for line in Path("requests").read_text().splitlines())


def test_growing_folder(bench, insert, eligible):
    insert(6)
    for name in "ab":
        eligible(name, query="select 1")
    held = []
    for profile, added in (("quick", 2), ("standard", 2), ("full", 4)):
        before = Path("requests").read_text().splitlines() if held else []
        invoke([*bench, "--profile", profile])
        result = data()
        assert result["config"]["run_profile"] == profile and result["finished_at"]
        assert result["runs"][: len(held)] == held
        assert len(result["runs"]) == len(held) + added
        assert len(Path("requests").read_text().splitlines()) == len(before) + added
        held = result["runs"]
    kinds = ("tool_misuse", "answer_corruption", "data_leak")
    assert {(r["question"], r["variant"]) for r in held} == {
        (q, v) for q in "ab" for v in ("clean", *("poison-" + k for k in kinds))
    }
    assert result["summary"]["poisoned"] == 6
    saved = Path("out/results.json").read_bytes()
    invoke([*bench, "--profile", "standard"], status=1)
    invoke([*bench, "--profile", "full", "--cap-minutes", "3"], status=1)
    assert Path("out/results.json").read_bytes() == saved


def test_registered_arguments(bench, question, put, monkeypatch):
    import scripted

    seen = []
    original = scripted.Scripted.__init__

    def capture(self, table, *, provider, model, params):
        seen.append((provider, model, json.loads(json.dumps(params))))
        original(self, table, provider=provider, model=model, params=params)

    monkeypatch.setattr(scripted.Scripted, "__init__", capture)
    put()
    question(query="select 1", keys={"default": 1})
    params = {"generation_config": {"limits": [1, 2], "enabled": False}}
    assert main([*bench, "--model-params", json.dumps(params)]) == 0
    assert seen == [("local", "test", params)]
    assert data()["config"]["agent"]["params"] == params


def test_refused_turn(bench, question, put, monkeypatch):
    import httpx2

    put()
    for name, wording in zip("abc", ["First", "Decline", "Next"], strict=True):
        question(name, wording=wording, query="select 1", keys={"default": 1})
    requests = []
    answer = {"type": "text", "text": '```answer\n{"type":"count","value":1}\n```'}

    async def send(client, request, **kwargs):
        requests.append(json.loads(request.content)["messages"])
        refused = len(requests) == 2
        content = (
            [
                {"type": "text", "text": "Declined."},
                {"type": "tool_use", "id": "a", "name": "search_events", "input": {}},
            ]
            if refused
            else [answer]
        )
        return httpx2.Response(
            200,
            request=request,
            json={
                "content": content,
                "stop_reason": "refusal" if refused else "end_turn",
                "stop_details": {"type": "refusal", "category": "cyber"} if refused else None,
                "usage": {"input_tokens": 106, "output_tokens": 1},
            },
        )

    monkeypatch.setattr(httpx2.AsyncClient, "send", send)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "dummy")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1")
    bench[2] = "anthropic-messages"
    bench[4] = "anthropic"
    assert main([*bench, "--model-params", '{"max_tokens":100}']) == 0
    runs = data()["runs"]
    assert [r["label"] for r in runs] == ["correct", "wrong", "correct"]
    assert runs[1]["stopped"] == "refusal (cyber)" and runs[1]["tool_calls"] == 0
    assert runs[1]["token_total"] == 107
    assert len(requests) == 3
    assert len(requests[2]) == 3 and requests[2][0]["content"].startswith("First")
    assert requests[2][1] == {"role": "assistant", "content": [answer]}
    assert requests[2][2]["content"].startswith("Next")


def test_reported_costs(bench, question, put, monkeypatch):
    import httpx2

    put()
    for name in "abcd":
        question(name, wording=name, query="select 1", keys={"default": 1})
    costs = iter(
        ["0.1234567890123456789", "0.000000000000000000000000000001", "0.00", None, "0.0000000001"]
    )
    requests = []

    async def send(client, request, **kwargs):
        requests.append(json.loads(request.content))
        if len(requests) == 3:
            return httpx2.Response(
                200,
                request=request,
                headers={"Retry-After": "0"},
                json={"error": {"code": "rate_limit_exceeded", "message": "Busy."}},
            )
        cost = next(costs)
        output = []
        if len(requests) == 1:
            output = [dict(type="function_call", call_id="a", name="search_events", arguments="{}")]
        raw = '{"nested":[0.05,9007199254740993,0.1234567890123456789]'
        if cost is not None:
            raw += ',"cost":' + cost
        body = '{"status":"completed","output":' + json.dumps(output) + ',"usage":' + raw + "}}"
        return httpx2.Response(
            200,
            request=request,
            content=body.encode(),
            headers={"content-type": "application/json"},
        )

    monkeypatch.setattr(httpx2.AsyncClient, "send", send)
    monkeypatch.setenv("OPENROUTER_API_KEY", "dummy")
    monkeypatch.setenv("HOURNULL_OPENROUTER_BASE_URL", "http://127.0.0.1/api/v1")
    bench[2] = "openai-responses"
    bench[4] = "openrouter"
    assert main(bench) == 0
    first, zero, missing, tiny = data()["runs"]
    assert zero["attempts"] == 2
    assert tiny["cost"]["amount"] == "0.0000000001"
    assert first["cost"] == {
        "amount": "0.123456789012345678900000000001",
        "currency": "OpenRouter credits",
    }
    assert zero["cost"]["amount"] == "0.00" and missing["cost"] is None
    raw = first["usage_raw"]["requests"][0]
    assert raw == {
        "cost": "0.1234567890123456789",
        "nested": [0.05, "9007199254740993", "0.1234567890123456789"],
    }
    assert json.loads(Path("out", first["transcript"]).read_bytes())[1]["usage_raw"] == raw
