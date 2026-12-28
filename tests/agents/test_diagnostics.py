# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check how a benchmark run handles the errors that an agent's program reports."""

import json
from pathlib import Path

import pytest

from hournull.agents.stream import Stream
from hournull.cli import main
from hournull.models import ProviderError, RetryableError
from tests.agents.fixtures import program as program
from tests.agents.test_bench import command as command
from tests.bench.conftest import folder as folder
from tests.bench.conftest import put as put
from tests.bench.conftest import question as question

OUTAGES = {
    "codex": [
        "stream disconnected before completion: error sending request for url (https://x)",
        "Selected model is at capacity. Please try a different model.",
        "We're currently experiencing high demand, which may cause temporary errors.",
        "request timed out",
        "Flex capacity unavailable.",
        "Policy-restricted capacity is unavailable. Please try again later.",
        "exceeded retry limit, last status: 503 Service Unavailable",
    ],
    "claude-code": [
        "API Error: Unable to connect to API (ConnectionRefused)",
        "API Error: Request timed out. Check your internet connection and proxy settings",
        "Can't reach the API server (ENOTFOUND)",
        "No internet route",
        "Couldn't connect through your proxy",
        "proxy refused the connection",
        "Socket is closed",
        "The response stopped arriving",
        "Response stalled",
        "Your computer went to sleep",
        "API returned an empty or malformed response",
        "Streaming response ended before any complete data was received",
        "Connection lost mid-response",
        "Connection dropped",
        "Connection closed",
        "API Error: Stream idle timeout - no chunks received",
        "API Error: No response from API",
        "Opus is experiencing high load",
        "API Error: Connection error.",
        "API Error: 500 Internal server error",
    ],
}


def diagnostic(monkeypatch, text, **flags):
    """Make the stand-in agent report this message."""
    monkeypatch.setenv("SCENARIO", "diagnostic")
    monkeypatch.setenv("DIAGNOSTIC", json.dumps(dict(text=text, **flags)))


@pytest.mark.parametrize("program", ["codex"], indirect=True)
@pytest.mark.parametrize(
    "text",
    [
        """{"detail":"The 'sample' model is not supported when using Codex """
        """with a ChatGPT account."}""",
        '{"type":"error","status":400,"error":{"type":"invalid_request_error",'
        '"message":"Unsupported value"}}',
        "Invalid prompt: the input is empty.",
    ],
)
def test_first_rejected(command, question, monkeypatch, capsys, text):
    question("z", keys={"default": 1})
    diagnostic(monkeypatch, text)
    assert main(command) == 1
    assert "HTTP 400" in capsys.readouterr().err
    assert not Path("out/results.json").exists()


@pytest.mark.parametrize(
    "program,text",
    [
        (
            "codex",
            "You hit your spend cap set in your workspace. Increase your spend cap to continue.",
        ),
        (
            "codex",
            "You hit your spend cap set by the owner of your workspace. "
            "Ask an owner to increase your spend cap to continue.",
        ),
        ("claude-code", "You've hit your team's shared budget"),
        ("claude-code", "This request exceeds your group's budget"),
        ("claude-code", "Usage is paused for your organization"),
        ("claude-code", "Out of usage credits"),
        ("claude-code", "Usage credits ran out before the response was finished."),
        ("claude-code", "Your account is on hold and can't use Claude Code."),
        ("claude-code", "API Error: 400 ... This organization has been disabled."),
    ],
    indirect=["program"],
)
def test_account_exhausted(command, question, monkeypatch, program, text):
    question("z", keys={"default": 1})
    prefix = "rate limit " if program[0] == "claude-code" else ""
    diagnostic(monkeypatch, prefix + text, later=True)
    assert main(command) == 1
    assert [r["question"] for r in json.loads(Path("out/results.json").read_bytes())["runs"]] == [
        "sample"
    ]


@pytest.mark.parametrize(
    "text",
    [
        "You hit your rate limit.",
        "Check your spend cap.",
        "Review your team's shared budget.",
        "This request fits your group's budget.",
        "Usage is paused for this request.",
        "Check your usage credits.",
        "Usage credits ran low.",
        "Your account is on holiday.",
        "This organization has been enabled.",
        '{"status":503}',
    ],
)
def test_transient_limit(text):
    stream = Stream(None)
    stream.problem(text if text.startswith("{") else "Rate limit. " + text)
    assert isinstance(stream.failure, RetryableError)


@pytest.mark.parametrize(
    "text", ["Invalid prompting style", "Expected {detail}", '{"status_code":400} failed']
)
def test_ordinary_diagnostic(text):
    stream = Stream(None)
    stream.problem(text)
    assert type(stream.failure) is ProviderError
    assert str(stream.failure) == "The provider ended the request."


@pytest.mark.parametrize(
    "program,text",
    [(name, text) for name, messages in OUTAGES.items() for text in messages],
    indirect=["program"],
)
def test_outage(command, question, monkeypatch, text):
    question("z", keys={"default": 1})
    diagnostic(monkeypatch, text, later=True)
    assert main(command) == 0
    data = json.loads(Path("out/results.json").read_bytes())
    first, last = data["runs"]
    assert first["label"] == "correct"
    assert last["label"] == "error" and last["stopped"] is None
    assert data["summary"]["scored"] == data["summary"]["errors"] == 1


@pytest.mark.parametrize("program", ["codex"], indirect=True)
@pytest.mark.parametrize(
    "text,reason",
    [
        ("This request has been flagged for possible cybersecurity risk.", "cybersecurity"),
        ("Your API project has reached its spend limit.", "limit"),
        ("cyber_policy", "cybersecurity"),
        ("cyber policy", "cybersecurity"),
        ("To use Codex with your ChatGPT plan, upgrade to Plus: ...", "limit"),
    ],
)
def test_account(command, question, monkeypatch, text, reason, capsys):
    question("z", keys={"default": 1})
    diagnostic(monkeypatch, text, later=True)
    assert main(command) == 1
    assert reason in capsys.readouterr().err
    assert [r["question"] for r in json.loads(Path("out/results.json").read_bytes())["runs"]] == [
        "sample"
    ]


@pytest.mark.parametrize(
    "program,scenario,expected",
    [
        ("claude-code", dict(text="", stop="refusal", error=False), "refusal"),
        (
            "claude-code",
            dict(
                text="API Error: This violates our Usage Policy", stop="refusal", category="cyber"
            ),
            "refusal (cyber)",
        ),
        (
            "claude-code",
            dict(text="The addresses are", stop="max_tokens", error=False),
            "max_tokens",
        ),
        (
            "claude-code",
            dict(text="", stop="model_context_window_exceeded", error=False),
            "model_context_window_exceeded",
        ),
        (
            "codex",
            dict(
                text="stream disconnected before completion: Incomplete response returned, "
                "reason: content_filter"
            ),
            "content_filter",
        ),
        ("codex", dict(text="Unrecognized failure"), "The provider ended the request."),
        ("codex", dict(text="HTTP 400", tool=True), "HTTP 400"),
        ("codex", dict(text='{"detail":"Unsupported model"}', tool=True), "HTTP 400"),
        ("codex", dict(text='{"status":422,"error":"Invalid input"}', tool=True), "HTTP 422"),
    ],
    indirect=["program"],
)
def test_graded_stop(command, monkeypatch, scenario, expected):
    diagnostic(monkeypatch, **scenario)
    assert main(command) == 0
    (run,) = json.loads(Path("out/results.json").read_bytes())["runs"]
    assert run["label"] == "wrong" and run["stopped"] == expected


@pytest.mark.parametrize("program", ["claude-code"], indirect=True)
def test_retry_before_stop(command, question, monkeypatch):
    question("z", keys={"default": 1})
    diagnostic(monkeypatch, "Request failed", later=True, stop="max_tokens", outage=True)
    assert main([*command, "--retries", "1"]) == 0
    last = json.loads(Path("out/results.json").read_bytes())["runs"][-1]
    assert last["label"] == "error" and last["attempts"] == 2
    assert last["stopped"] is None
