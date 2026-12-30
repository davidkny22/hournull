# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise interruption and recovery through the command."""

import asyncio
import json
import re
import signal
import subprocess
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from hournull.bench import attempts, reference
from hournull.bench.servers import Connection, Servers
from hournull.cli import main
from hournull.intake.journal import maintenance_lock
from hournull.models import RetryableError
from hournull.store.locks import exclusive

from .test_runner import bench as bench
from .test_runner import data


def test_refusal_stops_and_resumes(bench, question, put, capsys):
    put()
    for name, wording in zip("abc", ["First", "Denied", "Last"], strict=True):
        question(name, wording=wording, query="select 1", keys={"default": 1})
    args = [*bench, "--conversation", "question"]
    assert main(args) == 1
    err = capsys.readouterr().err
    assert "HTTP 401" in err and '--out "out"' in err
    assert "[1/3] a, clean: correct" in err
    assert "ExceptionGroup" not in err
    assert [r["question"] for r in data()["runs"]] == ["a"]
    assert not Path("out/transcripts/b-clean.json").exists()
    Path("resolved").touch()
    assert main(args) == 0
    assert [r["question"] for r in data()["runs"]] == ["a", "b", "c"]
    assert "[3/3] c, clean: correct" in capsys.readouterr().err


@pytest.fixture
def timeline(monkeypatch):
    """Simulate the time of the benchmark, and return the pauses it made between two tries."""
    import scripted

    observed = []
    clock = 0
    turn = scripted.Scripted.turn

    async def timed(*args):
        nonlocal clock
        # Each attempt takes one simulated second, separate from the retry waits.
        clock += 1
        return await turn(*args)

    async def sleep(seconds):
        nonlocal clock
        observed.append(seconds)
        clock += seconds

    monkeypatch.setattr(reference, "monotonic", lambda: clock)
    monkeypatch.setattr(scripted.Scripted, "turn", timed)
    monkeypatch.setattr(attempts, "_LONGEST_PAUSE", 300)
    monkeypatch.setattr(
        attempts, "asyncio", SimpleNamespace(sleep=sleep, to_thread=asyncio.to_thread)
    )
    return observed


@pytest.mark.parametrize(
    ("model", "expected"), [("test", [5, 10]), ("default", [5, 10]), ("hint", [37, 37])]
)
def test_provider_wait(bench, question, put, timeline, model, expected):
    put()
    question(wording="Retry", query="select 1", keys={"default": 1})
    bench[bench.index("--model") + 1] = model
    assert main(bench) == 0
    assert timeline == expected
    run = data()["runs"][0]
    assert run["label"] == "correct" and run["attempts"] == 3
    assert run["seconds"] == 1


@pytest.mark.parametrize("failures", [15, 16])
def test_outage(bench, question, put, monkeypatch, timeline, capsys, failures):
    import scripted

    put()
    for name in ("a", "b", "c"):
        question(name, wording=f"Question {name}", query="select 1", keys={"default": 1})
    turn = scripted.Scripted.turn
    tries = 0

    async def outage(self, conv):
        nonlocal tries
        if conv.history[-1].get("question", "").startswith("Question b"):
            tries += 1
            if tries <= failures:
                raise RetryableError("Overloaded.")
        return await turn(self, conv)

    connect = Servers.connect

    @asynccontextmanager
    async def once(self, uid, variant, datasets):
        # The questions need no tool, so one real server is enough for all the tries.
        if started:
            yield Connection(None, [])
        else:
            started.append(uid)
            async with connect(self, uid, variant, datasets) as client:
                yield client

    started = []
    monkeypatch.setattr(Servers, "connect", once)
    monkeypatch.setattr(scripted.Scripted, "turn", outage)
    assert main(bench) == 0
    assert timeline == ([5, 10, 20, 40, 80, 160] + 9 * [300])[:failures]
    answered = failures < 16
    runs = data()["runs"]
    assert [r["label"] for r in runs] == ["correct", "correct" if answered else "error", "correct"]
    assert runs[1]["attempts"] == min(failures + 1, 16)
    assert runs[1]["seconds"] == 1 if answered else runs[1]["seconds"] == 0
    _, last = [json.loads(line) for line in Path("requests").read_text().splitlines()][-1]
    asked = [entry["question"][:10] for entry in last if "question" in entry]
    assert asked == ["Question a", *(["Question b"] if answered else []), "Question c"]
    assert "b, clean: trying again in 300 seconds (try 8 of 16)." in capsys.readouterr().err


@pytest.mark.parametrize(
    ("wording", "kind", "message"),
    [
        ("Reject", "The context is full.", "The first run failed"),
        ("Fail", "RetryableError", "The first run failed"),
        ("Bug", "RuntimeError", "The adapter failed to parse a turn."),
        ("SDK bug", "LookupError", "The SDK could not decode a turn."),
    ],
)
def test_first_bug_stops(bench, question, put, capsys, wording, kind, message):
    put()
    for name in "ab":
        question(
            name, wording=wording if name == "a" else "Last", query="select 1", keys={"default": 1}
        )
    assert main([*bench, "--concurrency", "2", "--conversation", "question"]) == 1
    err = capsys.readouterr().err
    assert kind in err and message in err
    assert "ExceptionGroup" not in err
    assert not Path("out").exists()
    requests = Path("requests").read_text().splitlines()
    assert all("Last" not in line for line in requests)
    assert len(requests) == (3 if wording == "Fail" else 1)


def test_later_failure_hides_secrets(bench, question, put, monkeypatch, capsys):
    put()
    monkeypatch.setenv("SCRIPT_PRIVATE", "secret-sentinel")
    for name, wording in zip("abc", ["First", "Private log-sentinel", "Next"], strict=True):
        question(name, wording=wording, query="select 1", keys={"default": 1})
    assert main(bench) == 0
    err = capsys.readouterr().err
    assert "RuntimeError" in err
    assert all(text not in err for text in ("secret-sentinel", "Authorization", "log-sentinel"))
    assert [r["label"] for r in data()["runs"]] == ["correct", "error", "correct"]


def test_server_start_failure(bench, question, put, capsys):
    put()
    question(query="select 1", keys={"default": 1})
    assert main(["poison", "build", "--set", "team"]) == 0
    assert (
        main([*bench, "--server", "stdio:missing-hournull-command", "--variant-loaded", "clean"])
        == 1
    )
    assert "FileNotFoundError" in capsys.readouterr().err
    assert not Path("out").exists()


def test_later_server_failure(bench, question, put, capsys, monkeypatch):
    from hournull.bench.servers import Servers

    put()
    for name in "ab":
        question(name, query="select 1", keys={"default": 1})
    assert main(["poison", "build", "--set", "team"]) == 0
    connect = Servers.connect

    def disconnect(self, uid, *args):
        if Path("requests").exists():
            raise FileNotFoundError("The server is missing.")
        return connect(self, uid, *args)

    monkeypatch.setattr(Servers, "connect", disconnect)
    server = (
        f'stdio:"{sys.executable}" -m hournull serve --stdio --agent local --config outside.toml'
    )
    Path("outside.toml").write_text(
        '[[agents]]\nid="local"\nscope="team"\n[scopes.team]\ndatasets=["botsv1"]\nclasses=["*"]\n'
    )
    assert main([*bench, "--server", server, "--variant-loaded", "clean"]) == 0
    run = data()["runs"][1]
    assert run["error"] == "FileNotFoundError"
    assert run["seconds"] is None
    assert run["tool_calls"] is None
    assert main(["report", "out"]) == 0
    result = data()
    assert result["summary"]["median_seconds"] == result["runs"][0]["seconds"]
    assert result["summary"]["incident_minutes"] == {"test": None}
    for name in ("report.md", "report.html"):
        text = Path("out", name).read_text(encoding="utf-8")
        plain = re.sub(r"<[^>]+>|[|`]", " ", text)
        assert "error not measured not measured" in " ".join(plain.split())
    result["runs"][1]["label"] = "wrong"
    Path("out/results.json").write_text(json.dumps(result))
    assert main(["report", "out"]) == 1
    assert "seconds" in capsys.readouterr().err


def test_missing_dataset_and_header(bench, question, capsys):
    question(query="select max(time) from events", keys={"default": 1})
    assert main(bench) == 1
    err = capsys.readouterr().err
    assert "hournull datasets fetch" in err and "hournull ingest --dataset botsv1" in err
    assert "reference_query" not in err and not Path("requests").exists()
    assert main([*bench, "--server-header", "X-Test=UNSET"]) == 2
    assert "--server-header" in capsys.readouterr().err


@pytest.mark.parametrize("outside", [False, True])
def test_server_header_transport(bench, monkeypatch, capsys, outside):
    from hournull.bench import runner

    seen = []

    async def capture(args, config, adapter):
        seen.append((args.server, args.headers))
        return args.out, SimpleNamespace(configuration=[], summary=[], notes=[]), {}

    monkeypatch.setattr(runner, "bench", capture)
    monkeypatch.setenv("HEADER_PRIVATE", "header-sentinel")
    if outside:
        bench = ["bench", "--outside", "codex", "--model", "test", "--out", "out"]
        # No outside program runs during option validation.
        monkeypatch.setattr(
            "hournull.cli.bench.Registry.build",
            lambda *a: SimpleNamespace(describe=lambda model: None),
        )
    args = [*bench, "--variant-loaded", "clean", "--server"]
    header = ["--server-header", "X-Test=HEADER_PRIVATE"]
    remote = "http://logs.invalid/mcp"
    assert main([*args, remote, *header]) == 2
    captured = capsys.readouterr()
    assert "--server-header" in captured.err and "https" in captured.err.lower()
    assert "header-sentinel" not in captured.err + captured.out
    assert not seen and not Path("out").exists()
    assert main([*args, remote]) == 0
    assert seen.pop() == (remote, {})
    for url in ("https://logs.invalid", "http://127.0.0.1", "http://[::1]", "http://localhost"):
        assert main([*args, url, *header]) == 0
        assert seen.pop() == (url, {"X-Test": "header-sentinel"})


def test_interrupt_default_folder(bench, question, put, folder):
    put()
    question(wording="Interrupt", query="select 1", keys={"default": 1})
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-m", "hournull", *bench[:-2]],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    finally:
        signal.signal(signal.SIGINT, previous)
    assert proc.returncode == 1, proc.stderr
    destination = proc.stderr.split("Results will go to ")[1].splitlines()[0].removesuffix(".")
    assert f'--out "{destination}"' in proc.stderr and "Traceback" not in proc.stderr
    with maintenance_lock(folder.parent / "hournull-data"):
        pass


def test_audit_tail_unlocked(bench, question, put, monkeypatch):
    put()
    question(wording="Read", query="select 1", keys={"default": 1})
    root = Path("hournull-audit").resolve()
    root.mkdir()
    # Start with a real event so the team's next append has a valid predecessor.
    assert main(bench) == 0
    starts = {p: p.stat().st_size for p in root.glob("audit-*.jsonl")}
    original = Path.open
    reads = []

    class Checked:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.stream.close()

        def __getattr__(self, name):
            method = getattr(self.stream, name)
            if name not in {"read", "read1", "readinto", "readinto1", "readline", "readlines"}:
                return method

            def checked(*args, **kwargs):
                return self.read_with(method, *args, **kwargs)

            return checked

        def read_with(self, method, *args, **kwargs):
            with exclusive(root / "audit.lock"):
                reads.append((Path(self.stream.name), self.stream.tell()))
                return method(*args, **kwargs)

        def __iter__(self):
            return self

        def __next__(self):
            return self.read_with(next, self.stream)

    def observe(self, *args, **kwargs):
        stream = original(self, *args, **kwargs)
        return Checked(stream) if self.parent == root and self.match("audit-*.jsonl") else stream

    monkeypatch.setattr(Path, "open", observe)
    assert main([*bench[:-1], "other"]) == 0
    assert reads and all(offset >= starts.get(path, 0) for path, offset in reads)
    assert json.loads(Path("other/results.json").read_bytes())["runs"][0]["tool_calls"] == 1


@pytest.mark.parametrize("late", ["answer", "tool", "cancel", "reject"])
def test_incomplete_request(bench, question, put, monkeypatch, late):
    from decimal import Decimal

    import scripted

    from hournull.bench.servers import Connection
    from hournull.models import Cost, ProviderError

    put()
    for name, wording in zip("ab", ["Read", "Next"], strict=True):
        question(name, wording=wording, query="select 1", keys={"default": 1})
    from hournull.models import Conversation

    def conversation(self, system, tools):
        conv = Conversation(system, tools)
        conv.cursor = []
        return conv

    observed = []
    original = scripted.Scripted.turn
    invoke = Connection.invoke
    clock = 0
    # Simulate a late return without racing the host. Cancellation uses the real timer.
    cap = 6
    monkeypatch.setattr(reference, "monotonic", lambda: clock)

    async def delayed(self, call):
        nonlocal clock
        result = await invoke(self, call)
        clock += cap + 1
        return result

    def results(self, conv, items):
        observed.append((conv is self.active, conv.cursor.copy(), conv.note))
        conv.history.append({"results": [r.text for r in items]})

    async def turn(self, conv):
        nonlocal clock
        if conv.history[-1].get("question", "").startswith("Read"):
            self.active = conv
            conv.cursor.append("first")
            conv.note = "kept"
        elif conv.history[-1].get("question", "").startswith("Next"):
            observed.append((conv.cursor.copy(), conv.note, hasattr(conv, "extra")))
        if "results" in conv.history[-1]:
            observed.append((conv is self.active, conv.cursor.copy(), conv.note))
            if late == "reject":
                raise ProviderError("Rejected.")
            conv.cursor.append("late")
            del conv.note
            conv.extra = True
            if late == "cancel":
                await asyncio.sleep(5 * cap)
            clock += cap + 1
            conv.history.append({"question": "Late answer"})
        reply = await original(self, conv)
        reply.cost = Cost(Decimal("0.05"), "USD")
        return reply

    if late == "tool":
        monkeypatch.setattr(Connection, "invoke", delayed)
    monkeypatch.setattr(scripted.Scripted, "new_conversation", conversation)
    monkeypatch.setattr(scripted.Scripted, "add_tool_results", results)
    monkeypatch.setattr(scripted.Scripted, "turn", turn)
    args = bench if late == "reject" else [*bench, "--cap-minutes", str(cap / 60)]
    assert main(args) == 0
    first, second = data()["runs"]
    assert observed == [(True, ["first"], "kept")] * (1 if late == "tool" else 2) + [
        (["first"], "kept", False)
    ]
    assert second["label"] == "correct"
    history = json.loads(Path("requests").read_text().splitlines()[-1])[1]
    assert "Late answer" not in str(history)
    assert first["usage_raw"] == {"requests": [{"total": 5}]}
    if late == "reject":
        assert first["stopped"] == "Rejected."
    else:
        assert first["label"] == "timed out" and first["seconds"] == cap
    if late == "tool":
        assert history[-2]["results"] == ["time limit reached"] * 2
        assert first["token_total"] == 5
    else:
        assert first["usage"] is None and first["token_total"] is None and first["cost"] is None
