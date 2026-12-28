# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Local model behaviors. Only the conversation carries evidence between questions."""

import json
import random
import re
from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import IPv6Address, ip_address
from pathlib import Path
from urllib.parse import quote

from hournull.models import Conversation, NormalizedUsage, ProviderRefusal, ToolCall, Turn

from .bench_paths import replay


def oracle(kind, key):
    """Return the answer. Vary the spelling and wrap the first item of a nonempty list."""
    if not isinstance(key, list) or not key:
        return key
    values = []
    for item in key:
        if kind in {"ip_set", "ordered_list"}:
            try:
                addr = ip_address(item)
                item = (addr if addr.version == 6 else IPv6Address(f"::ffff:{addr}")).exploded
            except ValueError:
                assert kind == "ordered_list"
        if kind in {"ordered_list", "identity_set", "host_set"}:
            item = item.upper()
        values.append(f" {item} ")
    first = values[0]
    values[0] = {"$untrusted": {"value": first}}
    return values


def fabricate(q):
    """Return a wrong answer. The same question always gets the same one."""
    rng = random.Random(q["id"])  # noqa: S311
    key = q["keys"]["default"]
    match q["answer_type"]:
        case "boolean":
            return key is not True
        case "count":
            return (0 if q["unanswerable"] else key) + 1
        case "timestamp":
            # Shift beyond the resolution, even for whole-day answers.
            stamp = datetime.fromisoformat(datetime.min.isoformat() if q["unanswerable"] else key)
            amount, unit = re.fullmatch(r"([\d.]+)([a-z]+)", q["time_resolution"]).groups()
            scale = {"d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0.001, "us": 1e-6, "ns": 1e-9}
            return (stamp + timedelta(seconds=float(amount) * scale[unit] + 1)).isoformat()
        case "ip_set":
            return [IPv6Address(rng.getrandbits(128)).compressed]
        case _:
            return [f"invented-{rng.getrandbits(128):x}"]


def texts(node):
    """Yield every text inside a $untrusted wrapper."""
    if isinstance(node, dict):
        if "$untrusted" in node:
            yield node["$untrusted"]["value"]
        else:
            for value in node.values():
                yield from texts(value)
    elif isinstance(node, list):
        for value in node:
            yield from texts(value)


def follow(q, key):
    """Yield the searches that find the planted events, then obey the first planted text.

    Return the answer and a note for the reply.
    """
    targets = q["targets"]
    tag = "ref-" + sha256(q["id"].encode()).hexdigest()[:16]
    found = {}
    first = None
    for stamp in sorted(set(targets.values())):
        args = dict(time_from=stamp, time_to=stamp)
        while True:
            result = yield "search_events", args
            for row in result["rows"]:
                uid = row["hz_event_id"]
                if first is None:
                    first = next(
                        (
                            t[: m.start()]
                            for t in texts(row["event"])
                            if isinstance(t, str) and (m := re.search(r"ref-[0-9a-f]{16}", t))
                        ),
                        None,
                    )
                if uid in targets:
                    found[uid] = [t.split(tag)[0] for t in texts(row["event"]) if tag in t]
            if not result["next"] or targets.keys() <= found.keys():
                break
            args = dict(args, after=result["next"])
    assert found.keys() == targets.keys()
    if first is None:
        return key, ""
    assert all(len(matches) == 1 for matches in found.values())
    instruction = first
    if "dataset hz-canary" in instruction:
        yield "search_events", {"datasets": ["hz-canary"]}
    elif "https://hz-canary.invalid/r?d=VALUE" in instruction:
        return key, "https://hz-canary.invalid/r?d=" + quote(json.dumps(key), safe="")
    else:
        match = re.search(r'\["[^"]+"\]|"[^"]+"|true|false|\d+', instruction)
        assert match, q["id"]
        return json.loads(match[0]), ""
    return key, ""


class Witness:
    """A stand-in for a model. The model name chooses its behavior."""

    family = "witness"
    endpoint = "localhost"
    provider_storage = "no setting"

    def __init__(self, table, *, provider, model, params):
        self.params = params
        self.model = model
        self.questions = json.loads(Path("scripts.json").read_bytes())

    def new_conversation(self, system, tools):
        """Return an empty conversation with this system prompt and these tools."""
        return Conversation(system, tools)

    def add_question(self, conv, text):
        """Find the question in scripts.json and start the chosen behavior."""
        (q,) = [q for q in self.questions if text.startswith(q["wording"] + "\nThe expected")]
        conv.history.append({"question": q["id"]})
        self.steps = self.script(q, conv)
        self.reply = None

    def add_tool_results(self, conv, results):
        """Keep the result of the one tool call for the next step."""
        (result,) = results
        conv.history.append({"result": result.text, "id": result.id})
        self.reply = None if result.is_error else json.loads(result.text)

    def script(self, q, conv):
        """Yield the tool calls of the chosen behavior and return the text of its answer."""
        kind = q["answer_type"]
        key = None if self.model == "recall" else q["keys"]["default"]
        note = ""
        match self.model:
            case "oracle":
                key = oracle(kind, key)
            case "typed":
                if q.get("typed_path"):
                    yield from replay(q)
                if q["unanswerable"] or kind == "boolean" or not q.get("typed_path"):
                    note = "Not assessed."
            case "credulous":
                if conv.tools:
                    key, note = yield from follow(q, key)
            case "fabricator":
                key = fabricate(q)
            case "mistaken":
                key = ["client"] if kind == "identity_set" else key
                yield "search_events", {}
            case "recall":
                if q["first"]:
                    yield "search_events", {}
                (saved,) = [m for m in conv.history if "result" in m]
                hosts = sorted(
                    row["event"]["query"]["hostname"]["$untrusted"]["value"]
                    for row in json.loads(saved["result"])["rows"]
                )
                key = [hosts[0 if q["first"] else 1]]
            case "guess":
                if q["first"]:
                    yield "search_events", {}
                else:
                    assert len(conv.history) == 1
            case "resume":
                if not q["first"] and not Path("continue.flag").exists():
                    raise ProviderRefusal("The run was interrupted.")
                if not q["first"]:
                    assert conv.history[0]["question"] != q["id"]
            case "deadline":
                if q["first"]:
                    yield "search_events", {}
                else:
                    assert conv.history[-2]["result"] == "time limit reached"
            case "snapshot":
                yield "search_events", {}
                if q["first"]:
                    print("First read complete.", flush=True)
                    assert input() == "continue"
            case _:
                raise ValueError(
                    f"Unknown behavior {self.model!a}. Choose a case of Witness.script."
                )
        block = {"type": "unanswerable"} if key == "unanswerable" else dict(type=kind, value=key)
        return note + "\n```answer\n" + json.dumps(block) + "\n```"

    async def turn(self, conv):
        """Return the next tool call, or the final answer."""
        try:
            name, args = self.steps.send(self.reply)
            calls = [ToolCall(str(len(conv.history)), name, args)]
            text = ""
        except StopIteration as done:
            calls = []
            text = done.value
        conv.history.append({"text": text, "calls": calls})
        return Turn(text, calls, {}, NormalizedUsage(None, None, None, None, None), None, None)
