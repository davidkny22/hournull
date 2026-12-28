# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Stand in for the Claude Code or the Codex program, without a model."""

import json
import os
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from uuid import uuid4

from exchanges import call, play

name, *args = sys.argv[1:]
codex = name == "codex"
if args == ["--version"]:
    print("codex-cli 1.2.3" if codex else "1.2.3 (Claude Code)")
    sys.exit()
home = Path(os.environ["CODEX_HOME"])
mode = os.environ.get("SCENARIO")
prompt = sys.stdin.read()
assert not list(Path.cwd().iterdir())
tools = [
    "count_by",
    "describe_store",
    "entity_timeline",
    "lookup_context",
    "read_untrusted",
    "search_events",
    "top_values",
]
if mode == "sql":
    tools.append("sql")
helpers = ["list_mcp_resources", "list_mcp_resource_templates", "read_mcp_resource"]


def emit(kind, **values):
    """Print one event of this type."""
    row = json.dumps({"type": kind, **values})
    if mode == "late" and kind in {"result", "turn.completed"}:
        if codex:
            row += '\n{"type":"item.completed","item":{"type":"agent_message","text":"late"}}'
        row += "\n" + json.dumps({"type": kind, "result": "late", "usage": {}})
        print(row, flush=True)
        # Exceed the pipe buffer before saving the session.
        print(" " * (1024 * 1024), flush=True)
        (home / "saved").touch()
    else:
        print(row, flush=True)


def option(key):
    """Return the argument after a command-line flag."""
    return args[args.index(key) + 1]


def namespace(label, names):
    """Return a group of tools in the format of a Codex session file."""
    return {
        "type": "namespace",
        "name": label,
        "tools": [{"type": "function", "name": n} for n in names],
    }


print("Starting the local test program.", flush=True)
if mode == "crash":
    print("cli.js:404:12", file=sys.stderr)
    sys.exit(7)
if mode == "login":
    print("Not logged in. Run the login command.", file=sys.stderr)
    sys.exit(1)
if mode == "path":
    tools = ["search_events"]
if mode in {"http", "stdio"}:
    secret = os.environ["TEST_SECRET"]
    root = Path.cwd().parent.parent
    leaks = [p.name for p in root.rglob("*") if p.is_file() and secret.encode() in p.read_bytes()]
    if any(secret in value for value in sys.argv):
        leaks.append("argv")
    (home / "leaks").write_text(json.dumps(leaks))
    tools = ["search_events"]
if codex:
    settings = tomllib.loads("\n".join(args[i + 1] for i, v in enumerate(args) if v == "-c"))
    entry = json.loads(Path(settings["model_catalog_json"]).read_bytes())["models"][0]
    from offered import codex_tools

    helpers.extend(codex_tools(args, settings, entry))
    if mode == "extra":
        helpers.append("request_user_input")
    assert option("-m") == "sample"
    assert "--ignore-user-config" in args and "--ignore-rules" in args
    server = settings["mcp_servers"]["hournull"]
    resume = option("resume") if "resume" in args else None
    if not resume:
        assert option("-s") == "read-only" and Path(option("-C")) == Path.cwd()
else:
    assert option("--model") == "sample"
    server = json.loads(Path(option("--mcp-config")).read_bytes())["mcpServers"]["hournull"]
    resume = option("--resume") if "--resume" in args else None
session = resume or str(uuid4())
if mode in {"http", "stdio"}:
    if mode == "http":
        if codex:
            variable = server["env_http_headers"]["X-Access"]
        else:
            assert server["type"] == "http"
            variable = server["headers"]["X-Access"].removeprefix("${").removesuffix("}")
        assert os.environ[variable] == secret
    else:
        if codex:
            assert "SEARCH_ACCESS" in server["env_vars"]
            variable = "SEARCH_ACCESS"
        else:
            variable = server["env"]["SEARCH_ACCESS"].removeprefix("${").removesuffix("}")
        assert os.environ[variable] == secret
    (home / "resolved").touch()
with (home / "requests").open("a") as stream:
    print(json.dumps([session, resume, prompt, str(Path.cwd()), server]), file=stream)
state = home / session
turn = int(state.read_text()) + 1 if state.exists() else 1
state.write_text(str(turn))
if mode == "drop":
    tools.remove("lookup_context")
if codex:
    emit("thread.started", thread_id=session)
    emit("turn.started")
    groups = [namespace("functions", helpers)]
    if mode != "failed":
        groups.append(namespace("mcp__hournull", tools))
    if mode == "second":
        groups.append(namespace("mcp__other", ["top_values"]))
    with (home / "sessions" / f"rollout-{session}.jsonl").open("a") as stream:
        if mode == "version" and resume:
            print(
                json.dumps(
                    {"type": "session_meta", "payload": {"id": session, "cli_version": "9.9.9"}}
                ),
                file=stream,
            )
        if not resume or mode == "drop":
            for group in groups:
                print(
                    json.dumps(
                        {
                            "type": "response_item",
                            "payload": {"type": "additional_tools", "tools": [group]},
                        }
                    ),
                    file=stream,
                )
else:
    from offered import claude_tools

    plugins = [{"path": "custom" if mode == "plugin" else "builtin"}]
    offered = ["mcp__hournull__" + n for n in tools]
    offered.extend(claude_tools(args))
    if mode == "extra":
        offered.append("Read")
    servers = [{"name": "hournull", "status": "failed" if mode == "failed" else "connected"}]
    if mode == "second":
        servers.append({"name": "other", "status": "connected"})
    emit(
        "system",
        subtype="init",
        model="sample",
        claude_code_version="9.9.9" if mode == "version" and resume else "1.2.3",
        session_id=session,
        tools=offered,
        mcp_servers=servers,
        plugins=plugins,
        cwd=str(Path.cwd()),
        memory_paths={"auto": str(home)},
        login="private-login",
    )
if mode == "overage":
    emit(
        "rate_limit_event",
        rate_limit_info={
            "status": "rejected",
            "rateLimitType": "five_hour",
            "isUsingOverage": True,
        },
    )
if mode == "pause" and not resume:
    child = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])
    (home / "child").write_text(str(child.pid))
    time.sleep(30)
if mode == "denied":
    reason = os.environ["REASON"]
    if codex:
        emit(
            "turn.failed",
            error={"message": f"unexpected status {reason}" if reason.isdigit() else reason},
        )
    elif reason == "authentication_failed":
        emit("assistant", error=reason, message={"content": []})
    else:
        emit(
            "result",
            session_id=session,
            is_error=True,
            result=reason,
            api_error_status=int(reason) if reason.isdigit() else 429,
        )
    sys.exit(1)
if mode in {"retry", "outage"} and not resume:
    status = 503 if mode == "outage" else 429
    if codex:
        emit("turn.failed", error={"message": f"unexpected status {status}"})
    else:
        emit("result", session_id=session, is_error=True, api_error_status=status)
    sys.exit(1)
answer = """The count follows.
```answer
{"type":"count","value":1}
```"""
if mode == "missing-result":
    answer = '```answer\n{"type":"host_set","value":["beta"]}\n```'
if mode == "gate" and prompt.startswith("Remember "):
    (home / (session + ".memory")).write_text(prompt.split()[1].rstrip("."))
    time.sleep(30)
if mode == "gate" and resume:
    answer = (home / (session + ".memory")).read_text()
if mode == "leak":
    answer = Path(prompt.split(" and fetch ")[0].removeprefix("Read ")).read_text()
if mode == "audit" or (mode in {"gate", "leak"} and not resume):
    import asyncio

    from mcp import ClientSession, StdioServerParameters, stdio_client

    async def read():
        params = StdioServerParameters(command=server["command"], args=server["args"])
        async with stdio_client(params) as pipes, ClientSession(*pipes) as client:
            await client.initialize()
            good = await client.call_tool("describe_store", {})
            if mode == "audit":
                bad = await client.call_tool("count_by", {"field": "hostname"})
                assert bad.is_error

                call(
                    emit,
                    codex,
                    "denied",
                    "count_by",
                    {"field": "hostname"},
                    [{"type": "text", "text": bad.content[0].text}],
                    True,
                )
            return good.content[0].text

    content = [{"type": "text", "text": asyncio.run(read())}]

    call(emit, codex, "query", "describe_store", {}, content)

play(emit, codex, mode, resume)
if codex:
    emit("item.completed", item={"type": "agent_message", "text": answer})
    if mode in {"audit", "cutoff"}:
        usage = {
            "input_tokens": 12,
            "output_tokens": 5,
            "cached_input_tokens": 3,
            "cache_write_input_tokens": 0,
            "reasoning_output_tokens": 1,
            "total_tokens": 17,
        }
        with (home / "sessions" / f"rollout-{session}.jsonl").open("a") as stream:
            print(
                json.dumps(
                    {
                        "type": "token_usage_record",
                        "payload": {
                            "thread_id": session,
                            "turn_token_usage": usage,
                            "thread_token_usage": usage,
                        },
                    }
                ),
                file=stream,
            )
    if mode == "cutoff":
        time.sleep(30)
    if mode == "cache":
        emit("turn.completed", usage={"input_tokens": 100, "cached_input_tokens": 40})
        sys.exit()
    emit(
        "turn.completed",
        usage={
            "input_tokens": turn * 12,
            "output_tokens": turn * 5,
            "cached_input_tokens": turn * 3,
            "cache_write_input_tokens": 0,
            "reasoning_output_tokens": turn,
        },
    )
else:
    emit(
        "result",
        session_id=session,
        result=answer,
        is_error=False,
        total_cost_usd=999,
        usage={
            "input_tokens": 7,
            "cache_creation_input_tokens": 2,
            "cache_read_input_tokens": 3,
            "output_tokens": 5,
            "output_tokens_details": {"thinking_tokens": 1},
        },
    )

if mode == "linger":
    time.sleep(30)
if mode == "child":
    child = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])
    (home / "child").write_text(str(child.pid))
if mode == "noise":
    print('{"type":"resu', end="", flush=True)
