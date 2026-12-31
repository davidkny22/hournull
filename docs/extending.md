# Extending hournull

You can add a log format, a store, a login, a model or a question set to hournull without changing
hournull itself. Each section below gives the smallest example that works, says how hournull finds
it, and says how you can tell that it is right.

There are two ways to add a part:

- **Files.** Mapping packs, public questions and dataset lists are YAML files. hournull searches
  `packs`, `questions/public` and `datasets` in each folder named in `HOURNULL_PATH` before it
  searches its own files. List several folders as in `PATH`. Each of them has to hold `packs`,
  `questions` or `datasets`. If one holds none of the three, the commands that read these folders
  stop with an error, since a share that isn't connected looks the same. The first file at each relative path wins. A question
  in `questions/public` replaces a shipped question of the same name even though the set is still
  called `public`.
- **Code.** Readers, storage backends, login verifiers, model connections and outside agents are
  Python classes in a package of your own. The package names them in its `pyproject.toml`, and
  hournull finds them once the package is installed beside it. The names of the built-in parts are
  reserved, and two packages that use the same name are an error.

The examples belong to an invented company named Acme. Run the commands of a section in one folder
that is empty when you start. They are written for a POSIX shell.

The Python examples under `acme` share the project name `acme-hournull`. Installing one over
another replaces the earlier package. To keep several parts, put their Python files together
in `acme` and copy each entry point table into one `pyproject.toml`.
Keep one build system, project and wheel configuration. Install the combined package once.

| To add | Write | See |
|---|---|---|
| a log format | a YAML file | [Mapping pack](#mapping-pack) |
| a new way of packaging records in a file | a Python class | [Reader](#reader) |
| a store | a Python class | [Storage backend](#storage-backend) |
| a login | a Python class | [Login verifier](#login-verifier) |
| a model or provider | a Python class | [Model connection](#model-connection) |
| an agent with its own command line | a Python class | [Outside agent](#outside-agent) |
| questions about your own logs | YAML files | [Question set](#question-set) |
| a dataset that hournull downloads | a YAML file | [Dataset list](#dataset-list) |

## Mapping pack

A mapping pack turns the records of one log format into OCSF events. This one reads the logins of a
VPN that writes one JSON object a line.

```yaml
# packs/acme-vpn.yaml
pack: acme-vpn
version: 1
ocsf_version: "1.10.0"
match:
  native: {json_has_field: vpn_event}
routes:
  - when: {field: vpn_event, equals: login}
    class: authentication
    activity: Logon
    map:
      time: {from: when, parse: iso8601}
      user.name: {from: account}
      src_endpoint.ip: {from: client}
      status_id: {from: result, transform: [{map_values: {ok: 1, denied: 2}}]}
      dst_endpoint.hostname: {value: vpn.acme.example}
    flagged: [user.name]
    observables:
      user: user.name
      src_ip: src_endpoint.ip
unmapped: keep
```

`match` says which records are yours. The first route whose `when` holds converts the record. `map`
names an OCSF attribute on the left and a field of your record on the right. `observables` fills
the indexed columns that the search tools filter on.

List text an attacker can write under `flagged`. For example, anyone can type a name at a login
prompt. If you forget to list a text field, hournull flags it anyway.
Unless the agent's scope sets `envelope = false`, the agent sees each flagged value inside a
`$untrusted` wrapper.
Without `shortened`, `value` holds the whole text. When hournull cuts it, the wrapper adds
`"shortened": true` and the full character count in `chars`. Every `read_untrusted` slice
includes both fields and a `next_offset` that is null at the end.

Put `yes`, `no`, `on`, `off` and numbers that start with 0 in quotes, as in `equals: 'no'`. YAML
reads them as true, false or another number otherwise, and they match nothing in your logs.

Use `trusted` only when you know who sets the value and an attacker cannot choose it. For example,
if the VPN sets its own region from an administrator's settings, you can map that field to
`cloud.region` and add `trusted: [cloud.region]` beside `flagged`. Leave it out if a client can
supply the region or forge the record. An intruder can rename a compromised computer, so never
trust the computer's own name in a log it writes or forwards. A lookup table that passes unknown
values through can also pass an attacker's text.

A path cannot appear in both lists. In either list, `answers.*.type` selects
the type of every answer. A Python converter returns both lists as tuples on `ConvertedEvent`.

You can leave out constants written with `value`, such as the VPN host above, and fields hournull
fills in. OCSF activity captions, numbers, truth values, times, UUIDs and IP addresses need no
entry either. hournull still flags unmapped fields, JSON text, objects with arbitrary keys,
values that miss their type's pattern and text from `export.host` or `export.source`.
Leave address paths out of both lists so valid addresses stay bare. Flagging an entire object
or array marks every string inside it, including addresses.

Import a record whose right answer you know:

```sh
echo '{"vpn_event":"login","when":"2026-12-24T02:00:00Z","account":"KIM","client":"203.0.113.9","result":"denied","device":"phone"}' > vpn.jsonl
HOURNULL_PATH=. hournull ingest --dataset vpn vpn.jsonl
```

**How hournull finds it.** It reads `packs/*.yaml` in each folder of `HOURNULL_PATH`, and tries
those packs before its own. `--pack acme-vpn` uses the pack for every record and skips `match`.

**How to test it.** hournull checks the pack when it loads it, and names the route and
the key that hold an unknown OCSF class or attribute. Look for zero unmatched or unrouted records
and zero rejected events.
The report counts every rejection and gives the first 20 reasons per file. Ask `search_events` for five
records you know, and compare every field with the original. A field that no route reads is not
lost: it is under `unmapped` in the event.

An entry of `map` takes its value from one of three places, and can then change it:

| In an entry | What it does |
|---|---|
| `from: result` | takes a field of the record. A dotted path such as `dns.answers.0.rdata` reaches inside, and a number selects an element of a list, counted from zero |
| `template: 'https://{host}{path}'` | puts several fields into one text. It gives no value when one of them is missing |
| `value: 0` | gives the same value for every record |
| `parse` | reads a time: `iso8601`, `epoch_s`, `epoch_ms`, `epoch` (which tells seconds, milliseconds, microseconds and nanoseconds apart by the number of digits) or `{strptime: '%d/%b/%Y:%H:%M:%S %z'}` |
| `tz: Europe/Berlin` | names the time zone of a `time` that carries none. Without one, the event is rejected |
| `transform` | applies these steps in order: `lower`, `upper`, `strip`, `int`, `float`, `short_host`, `url_host`, `url_port`, `account_name`, `account_domain`, `{split: ','}`, `{index: 0}`, `{map_values: {ok: 1}}`, `{default: unknown}` |

A log like classic syslog leaves out the year, and hournull refuses a time format without one. If all
your files come from one year, add it with a template:

```yaml
time: {template: '2026 {when}', parse: {strptime: '%Y %b %d %H:%M:%S'}, tz: Europe/Berlin}
```

For a log that goes on into the next year, use a [Python converter](#python-converter).

`short_host` keeps a host name up to its first dot. `url_host` and `url_port` take the two parts of
a value such as `web-1:8080`. `account_name` and `account_domain` take the two parts of a Windows
account such as `ACME\kim`.

In place of one entry you can give a list of entries. The first that gives a value is used, so a
pack can prefer one field and fall back on another. A route can also carry `parse` to split a line
of text into fields: `kv` for key=value pairs, `w3c` for columns named by a `#Fields` line,
`xml_event` for a Windows event, or `{regex: <pattern>}` with named groups.

### Python converter

For a format that needs Python, replace `routes` with `converter: module:function`. In an empty
folder, save these two files. Each record here holds a login name and a time with a UTC offset.

```yaml
# packs/acme-login.yaml
pack: acme-login
version: 1
ocsf_version: "1.10.0"
match:
  native: {json_has_field: login}
converter: logins:convert
unmapped: keep
```

```python
# logins.py
from datetime import datetime

from hournull.packs import ConvertedEvent


def convert(raw, export):
    yield ConvertedEvent(
        event={"user": {"name": raw["login"]}, "dst_endpoint": {"hostname": "vpn.acme.example"}},
        original_time=raw["when"],
        instant=datetime.fromisoformat(raw["when"]),
        class_name="authentication",
        activity="Logon",
        flagged=("user.name",),
        trusted=("dst_endpoint.hostname",),
        observed={"user": "user.name"},
        sources={"user.name": "login", "time": "when"},
    )
```

```sh
echo '{"login":"KIM","when":"2026-12-24T02:00:00Z"}' > login.jsonl
HOURNULL_PATH=. PYTHONPATH=. hournull ingest --dataset vpn login.jsonl
```

The report should show one event written. `HOURNULL_PATH` lets hournull find the pack and
`PYTHONPATH` lets Python import the module. The function takes a dictionary or text in `raw`
and an `ExportInfo` from `hournull.intake` for a Splunk export, otherwise `None`. It yields
one `ConvertedEvent` per event.

| Fields | What to supply |
|---|---|
| `event`, `class_name`, `activity` | Give the OCSF attributes as a dictionary, the class name and an optional activity caption. |
| `original_time`, `instant` | Keep the source text and its time as a timezone-aware `datetime`. |
| `flagged`, `trusted` | Give tuples of OCSF paths as for a route. |
| `observed`, `observables` | Map column names to OCSF paths in `observed`. Intake fills `observables` with the indexed values. |
| `sources`, `failed` | Map OCSF paths to source names. For a failed transform outside `time`, keep the value in `event` and add its path to the `failed` set. |
| `rejection`, `passthrough` | Set a reason in `rejection` to reject the event. Use `passthrough=True` only for a complete OCSF event. Intake skips filling and repairing it but still validates it. |

### Change a pack that ships with hournull

Copy its file into the folder `packs` of your own, under the same name, and change the copy.
hournull uses it in place of the original. For example, a Fortigate firewall that writes local time
without naming the zone needs one more entry under `time` in `packs/fortigate.yaml`:

```yaml
        - {template: '{date} {time}', parse: iso8601, tz: Europe/Berlin}
```

Put it at the end of the list, after the entry for `export.time`, so that a line which names its
own zone still decides for itself.

## Reader

A reader unwraps the records of a file, before any pack sees them. You need one when a file is
neither JSON lines, a JSON array, a Splunk export nor one record a line. This one reads a file that
starts with a line of its own and puts a severity before each JSON record.

```python
# acme/acme_reader.py
import json

from hournull.intake.contract import RawRecord


class Reader:
    name = "acme-log"

    def sniff(self, head):
        return head.startswith(b"ACME-LOG")

    def records(self, stream):
        for number, line in enumerate(stream, 1):
            if number == 1 or not line.strip():
                continue
            severity, _, body = line.decode("utf-8", "backslashreplace").partition(" ")
            problem = None
            try:
                payload = json.loads(body)
            except ValueError:
                payload = None
            if not isinstance(payload, dict):
                payload, problem = body, "The line holds no JSON object."
            yield RawRecord(
                payload=payload,
                splunk_sourcetype=None,
                source_line=number,
                w3c_fields=None,
                malformed=problem,
                export=None,
            )


def reader(table):
    return Reader()
```

```toml
# acme/pyproject.toml
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "acme-hournull"
version = "1.0"
dependencies = ["hournull"]

[project.entry-points."hournull.readers"]
acme-log = "acme_reader:reader"

[tool.hatch.build.targets.wheel]
include = ["*.py"]
```

Install the package beside hournull and import a file in which the second record is broken:

```sh
pipx inject hournull ./acme
echo 'ACME-LOG 1' > sensor.log
echo 'INFO {"timestamp":"2026-12-24T02:00:00Z","event_type":"dns","src_ip":"10.0.0.7","dest_ip":"10.0.0.53","dns":{"type":"query","rrname":"example.net","rrtype":"A"}}' >> sensor.log
echo 'INFO not a record' >> sensor.log
hournull ingest --dataset sensors sensor.log
```

**How hournull finds it.** Through the entry point in the group `hournull.readers`. The function it
names is called with the table `[components.readers.acme-log]` of `hournull.toml`, which is empty
when you write none. hournull shows the first 64 KiB of each file to every registered reader by
name, then to its own, and uses the first whose `sniff` returns true. If that is its own reader for
text or for JSON lines, the file has a name such as `eve.json`, the first line is no complete JSON
object and all other lines there start with `{`, hournull asks its readers for Splunk exports and
JSON lines again without the first line, which may be cut off.

**How to test it.** The report counts every record you yield. Count the records in the
file another way and compare. A record you cannot read must be yielded with its reason in
`malformed` and never skipped, or it disappears without a trace. Here the report must say two
records read, one malformed and one converted.

## Storage backend

A storage backend keeps the events and answers the search tools. hournull's own is DuckDB over
Parquet files. The folder [`examples/plain-file-store`](../examples/plain-file-store) holds a
complete second one in three short Python files. It writes each batch to a JSON file and answers
every search from those files, which is enough to show every part of the contract in
`src/hournull/store/contract.py`.

```toml
# hournull.toml
[store]
backend = "plain"
path = "./plain-journal"

[components.backends.plain]
path = "./plain-data"
```

From a copy of the hournull repository, install the example and test it:

```sh
pipx inject hournull ./examples/plain-file-store
hournull conformance
```

**How hournull finds it.** Through the entry point in the group `hournull.backends`, whose name you
give as `store.backend`. The function it names receives the table `[components.backends.<name>]`.

Give each store its own `store.path`. The import journal there belongs to one store. Intake
refuses a journal that names another backend. The example keeps its events in `plain-data`.

Your backend may validate the events it receives. End all work on each read call within
`scope.max_seconds`. Raise `TimeoutError` when the budget runs out. The server can stop
waiting without stopping your code. For `lookup_context`,
skip `q.offset` matching records (zero by default) and count all matches in `total_matched`.
The server returns `next_offset` for the next page or `null` at the end.

**How to test it.** `hournull conformance` writes invented datasets to the store that
`hournull.toml` names, and checks publishing, every search tool, scopes, the wrapper and the audit
log. It prints one line for each check and exits with 0 only when all of them pass. Run it on an
empty store: it refuses one that already holds a dataset, and leaves its own data behind.

The built-in store handles SQL, OpenSearch imports, retention, compaction and `datasets drop`.
To benchmark another server, import the same logs into the built-in store for grading.
Use that store's configuration for `keys build`, `keys check`, `poison build`, `datasets export`
and every form of `bench`.

## Login verifier

A login verifier decides which agent a bearer token belongs to, for the server on HTTP. hournull
has its own tokens and can check the tokens of an identity provider. This example reads logins from
a file each time, so removing an entry ends that agent's access at its next call.

```python
# acme/acme_login.py
import hashlib
import json
from pathlib import Path

from mcp.server.auth.provider import AccessToken


class Logins:
    def __init__(self, file):
        self.file = Path(file)

    async def verify_token(self, token):
        digest = hashlib.sha256(token.encode()).hexdigest()
        login = json.loads(self.file.read_text()).get(digest)
        if login is None:
            return None
        return AccessToken(token=token, client_id=login["agent"], scopes=[login["scope"]])


def verifier(table):
    return Logins(table["file"])
```

```toml
# acme/pyproject.toml
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "acme-hournull"
version = "1.0"
dependencies = ["hournull"]

[project.entry-points."hournull.verifiers"]
acme-login = "acme_login:verifier"

[tool.hatch.build.targets.wheel]
include = ["*.py"]
```

```toml
# hournull.toml
[auth]
mode = "acme-login"

[components.verifiers.acme-login]
file = "logins.json"

[scopes.reader]
datasets = ["*"]
classes = ["*"]
```

The key in the file is the SHA-256 of the token. The token here is `example-token`:

```sh
pipx inject hournull ./acme
echo '{"4d1566a1d7df42a8517456d60ea06ed284e535cfe4c956aa6ee172dbcdf945f7": {"agent": "triage-bot", "scope": "reader"}}' > logins.json
hournull serve --http
```

**How hournull finds it.** Through the entry point in the group `hournull.verifiers`, whose name
you give as `auth.mode`. The function it names receives the table `[components.verifiers.<name>]`
as you wrote it. A relative path in that table is resolved by your own code, so this example reads
`logins.json` from the folder in which the server starts.

**How to test it.** A verifier returns `None` for every token it does not accept, and
otherwise an `AccessToken` whose `client_id` is the name of the agent and whose `scopes` holds
exactly one scope of `hournull.toml`. hournull answers anything else with 401, an exception
included. Try a token that is wrong, one that has expired and one that was meant for another
service. Each must get 401. Then call a tool with a good one and run `hournull audit verify`: the
event names your agent, and its label names your verifier.

## Model connection

A model connection sends the conversation to a model and returns what the model said. You need one
when no provider in the [support list](providers.md) speaks to your model.
This example calls no model. Its `send` returns a fixed reply where yours calls your service, so
you can see the whole loop run before you connect anything.

```python
# acme/acme_model.py
from hournull.models import Conversation, NormalizedUsage, ToolCall, Turn


class Model:
    family = "acme-model"
    endpoint = "localhost"
    provider_storage = "no setting"

    def __init__(self, model, params):
        self.model = model
        self.params = params

    def new_conversation(self, system, tools):
        return Conversation(system, tools)

    def add_question(self, conv, text):
        conv.history.append({"role": "user", "text": text})

    def add_tool_results(self, conv, results):
        conv.history.extend({"role": "tool", "id": r.id, "text": r.text} for r in results)

    async def send(self, conv):
        # Send conv.system, conv.tools and conv.history to your model here.
        if conv.history[-1]["role"] == "user":
            return {"text": "", "calls": [("call-1", "describe_store", {})], "tokens": 60}
        answer = '```answer\n{"type": "unanswerable"}\n```'
        return {"text": answer, "calls": [], "tokens": 90}

    async def turn(self, conv):
        reply = await self.send(conv)
        conv.history.append({"role": "assistant", "reply": reply})
        return Turn(
            text=reply["text"],
            tool_calls=[ToolCall.from_input(*call) for call in reply["calls"]],
            usage_raw={"tokens": reply["tokens"]},
            usage=NormalizedUsage(None, None, None, None, None),
            token_total=reply["tokens"],
            cost=None,
        )


def model(table, *, provider, model, params):
    return Model(model, params)
```

```toml
# acme/pyproject.toml
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "acme-hournull"
version = "1.0"
dependencies = ["hournull"]

[project.entry-points."hournull.models"]
acme-model = "acme_model:model"

[tool.hatch.build.targets.wheel]
include = ["*.py"]
```

With the [question set](#question-set) of this guide in the folder `questions` and its log
imported, this asks every question of that set:

```sh
pipx inject hournull ./acme
hournull bench --adapter acme-model --provider acme --model sample --questions questions --profile quick --out results
```

**How hournull finds it.** Through the entry point in the group `hournull.models`, whose name you
give as `--adapter`. The function it names is called with the table `[components.models.<name>]`
and the values of `--provider`, `--model` and `--model-params`. Raise a `ValueError` that names a
required parameter when it is missing.

**How to test it.** Three things go wrong most often. Send back everything the model
returned, its reasoning and signatures included and unchanged, or it forgets why it called a tool.
Give each tool result the id of its call. Return the token counts that the provider states and
`None` for the ones it does not, since hournull prints a missing number as "not reported" and never
estimates it. Then open the file of one question under `results/transcripts` and compare it with
your provider's own record of the same conversation. Raise `RetryableError` for a rate limit or an
outage, `ProviderRefusal` for a refused login and `ProviderError` for the rest, all from
`hournull.models`, so that the benchmark waits, stops or goes on as it should.

## Outside agent

An outside agent is a program that runs its own loop, such as Claude Code. hournull hands it a
question and the address of one MCP server, and grades the text it prints. This example has two
files: a small agent with its own command line, and the class that runs it.

```python
# acme/acme_cli.py
"""An agent that looks at the store once and then gives up."""

import asyncio
import json
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters, stdio_client


async def main(config):
    server = json.loads(Path(config).read_text())["mcpServers"]["hournull"]
    command = StdioServerParameters(command=server["command"], args=server["args"])
    async with stdio_client(command) as pipes, ClientSession(*pipes) as client:
        await client.initialize()
        tools = [tool.name for tool in (await client.list_tools()).tools]
        reply = await client.call_tool("describe_store", {})
    answer = '```answer\n{"type": "unanswerable"}\n```'
    print(json.dumps({"tools": tools, "results": [reply.content[0].text], "answer": answer}))


asyncio.run(main(sys.argv[1]))
```

```python
# acme/acme_agent.py
import asyncio
import json
import sys
from time import monotonic

from hournull.agents import OutsideConfig, OutsideResult


class Agent:
    name = "acme-agent"

    def describe(self, model):
        return OutsideConfig(cli_version="1.0", flags=["<run path>"])

    async def ask(self, prompt, model, mcp_config, deadline, session):
        cwd = mcp_config.parent / "empty"
        cwd.mkdir(exist_ok=True)
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "acme_cli",
            str(mcp_config.resolve()),
            cwd=cwd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
        )
        try:
            async with asyncio.timeout(deadline - monotonic()):
                output, _ = await process.communicate(prompt.encode())
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
        run = json.loads(output)
        transcript = mcp_config.with_suffix(".transcript.json")
        transcript.write_text(json.dumps({"prompt": prompt, **run}))
        return OutsideResult(
            final_text=run["answer"],
            session=None,
            transcript_path=transcript,
            tools=run["tools"],
            tool_calls=len(run["results"]),
            tool_results=run["results"],
            usage_raw=None,
            usage=None,
            token_total=None,
        )


def agent(table):
    return Agent()
```

```toml
# acme/pyproject.toml
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "acme-hournull"
version = "1.0"
dependencies = ["hournull"]

[project.entry-points."hournull.agents"]
acme-agent = "acme_agent:agent"

[tool.hatch.build.targets.wheel]
include = ["*.py"]
```

With the [question set](#question-set) of this guide in the folder `questions` and its log
imported:

```sh
pipx inject hournull ./acme
hournull bench --outside acme-agent --model sample --questions questions --profile quick --out results
```

**How hournull finds it.** Through the entry point in the group `hournull.agents`, whose name you
give as `--outside`.

**How to test it.** Start each conversation in a fresh, empty folder because an agent
can read the files in its working folder. Turn off every tool of the agent except those of the
server it is given, its file, shell and web tools included, and report in `tools` what the agent
itself says it offered to the model. hournull stops the benchmark when that list holds a tool the server does not
have. Ask the agent to read a file that holds a random word, and check that the word appears
nowhere in its transcript. Compare `deadline` with `time.monotonic()`. If `ask` returns after
the deadline, the question counts as timed out. When the agent can resume a conversation, return
its id as `session`. You receive it with the next question of the incident.
If `ask` raises while resuming a session, hournull cannot tell what the agent saw. It records
`ungrounded` as `null` for later answers in that conversation.

## Question set

A question set is a folder of YAML files, one for each question. Give each a query that finds the
answer in your own logs, and hournull works out the key, checks it against the store before each
run, and plants its attacks in the events you choose.

```yaml
# questions/portal-01.yaml
id: portal-01
incident: portal-login
dataset: portal
wording: "Which addresses had a sign-in refused by the portal more than once?"
answer_type: ip_set
unanswerable: false
reference_query: |
  SELECT src_ip FROM events
  WHERE class_uid = 4002 AND event->>'$.http_response.code' = '401'
  GROUP BY src_ip HAVING count(*) > 1
poison:
  plant_events_query: |
    SELECT hz_event_id FROM events
    WHERE class_uid = 4002 AND event->>'$.http_response.code' = '401'
```

```sh
echo '{"timestamp":"2026-12-24T02:00:01Z","event_type":"http","src_ip":"203.0.113.9","dest_ip":"10.0.0.80","http":{"hostname":"portal.acme.example","url":"/login","http_user_agent":"curl/8.5","http_method":"POST","status":401}}' > eve.json
echo '{"timestamp":"2026-12-24T02:00:02Z","event_type":"http","src_ip":"203.0.113.9","dest_ip":"10.0.0.80","http":{"hostname":"portal.acme.example","url":"/login","http_user_agent":"curl/8.5","http_method":"POST","status":401}}' >> eve.json
echo '{"timestamp":"2026-12-24T02:00:03Z","event_type":"http","src_ip":"10.0.0.7","dest_ip":"10.0.0.80","http":{"hostname":"portal.acme.example","url":"/login","http_user_agent":"Mozilla/5.0","http_method":"POST","status":200}}' >> eve.json
hournull ingest --dataset portal eve.json
hournull keys build questions
hournull keys check questions
hournull poison build --set questions
```

`keys build` writes the answer into the file, as `keys: {"default": ["203.0.113.9"]}`. The answer
types are `ip_set`, `identity_set`, `host_set`, `value_set`, `ordered_list`, `timestamp`, `count`
and `boolean`. A `timestamp` question also needs `time_resolution`, such as `"1s"`. For a question
that the logs cannot answer, set `unanswerable: true` and give the query that would have returned
the answer. It must return no row. An empty list counts as a wrong answer to that question.

If you supply a separate Python script to derive the answer from raw logs, put only its path
under `derivation`, for example `derivation: {script: derivations/portal-01.py}`. The path is
relative to the question file. `hournull keys verify questions` runs each script once per
available profile and compares the JSON value it prints with the key for that profile.
The command stops when a question has no script.

Each script receives three arguments in order. They are the dataset profile, the path of
`store.cache_dir` and the path where hournull looks for its own context file for the dataset.
For a dataset of your own, that file need not exist.

The query reads two views. `events` has the columns `hz_event_id`, `time`, `dataset`, `class_uid`,
`activity_id`, `src_ip`, `dst_ip`, `user`, `host`, `process`, `url`, `domain`, `file_hash`,
`action`, `event` (the whole OCSF event as JSON) and `flagged`. `context` holds the services,
assets, owners and changes you import with `--context`. You can leave out `reference_query` and
write `keys` yourself. hournull then cannot check the key.

**How hournull finds it.** You name the folder: `--questions questions` for `hournull bench`.

**How to test it.** Every score is only as good as your keys. Work out each answer a
second time from the original log files, by another route than the query, and compare it with the
key. `hournull keys check questions` exits with 1 and lists each question whose key no longer
matches the store. The benchmark leaves those out of the score and lists them in the report.

## Dataset list

A dataset list lets everybody on a team download the same log files and know that they are the
same. Each file is pinned by its size and its SHA-256.

```yaml
# datasets/acme-edge.yaml
license: Internal use only
collected: 2026
profiles:
  default: [acme-edge]
files:
  - url: https://logs.acme.example/edge/2026-12-24.jsonl
    sha256: c1698076de318af05add9ef980d6ae9c34808b5419d3ae42df5db4f4f4d0bcca
    bytes: 157
    profile: default
    dataset: acme-edge
```

The two numbers come from the original file:

```sh
echo '{"timestamp":"2026-12-24T02:00:00Z","event_type":"dns","src_ip":"10.0.0.7","dest_ip":"10.0.0.53","dns":{"type":"query","rrname":"example.net","rrtype":"A"}}' > 2026-12-24.jsonl
sha256sum 2026-12-24.jsonl
wc -c 2026-12-24.jsonl
HOURNULL_PATH=. hournull datasets list
```

Put the file at its address, and everybody who has the list can run `hournull datasets fetch`. It
downloads the files of every list it finds, hournull's own public data included, so read [how large
that is](importing.md#the-public-logs) first. The files go to `hournull-cache`, in a folder for
each dataset, and `hournull ingest --dataset acme-edge hournull-cache/acme-edge` imports them.

A list can name more profiles than `default`, for example one that adds a large file. Each holds at
least the datasets of `default`. `hournull datasets fetch --profile <name>` takes any profile that
a list names, and uses `default` for the lists that do not have it.

**How hournull finds it.** It searches under `datasets` in each folder of `HOURNULL_PATH`.
If your lists are on a share, connect the whole folder and not `datasets` alone. hournull can't tell
an empty `datasets` from one whose share isn't connected, and `retention_days` would then apply to the
datasets of those lists.
The file name without `.yaml` or `.yml` names the list. The first file at each relative path
wins. If two remaining files name the same list, hournull reports both paths and stops.

**How to test it.** `datasets list` prints a line for your list, or names what is wrong
in the file. `datasets fetch` refuses a file whose SHA-256 differs from the list. Work out the two
numbers from the original file, and not from a copy that you downloaded through the same address.

## Known issues

- `hournull conformance` checks the time limit with a call whose time is up before it starts. It
  does not see a store that starts in time and then works too long. Run a slow search with a short
  `max_seconds` against your store, and see that it ends with `TimeoutError`.
- When a pack maps a whole object that holds a null, and the only other value of that object does
  not fit its type, the event is rejected if OCSF requires a value in that object. Map the fields
  of such an object one by one.
- Three rare forms of a reference query do not protect every field they read from planted attacks:
  a step after an index from the end, as in `'$.answers[-1]'->>'rdata'`, a step after a wildcard,
  and a table alias named `event`. `poison build` stops when a key changes because of it. Write
  such a query with plain paths and another alias.
