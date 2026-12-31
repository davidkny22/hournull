# Limits and known issues

## The server

- **An agent can bypass the server.** hournull only controls what goes through it. An agent that can run commands or read files under the account that owns `hournull-data` can open the logs directly, and can change the audit log. Run the server under an account or on a computer that the agent can't use. This matters most with `--stdio`, where the server runs as the user who started the agent.
- **The "untrusted" label doesn't stop an agent from obeying the text.** The label tells the model which text not to trust. The model can still obey it.
- **Text without a warning isn't known to be harmless.** The warning on suspicious text comes from a fixed list of patterns.
- **A mapping pack can trust a field by mistake.** Then that field's text reaches the agent without the label. In logs from Windows, Sysmon, the registry, Wazuh and Fortigate, hournull labels all free text, the computer's name included.
- **The label doesn't help if someone can write to the log of a cloud service or a network sensor itself.** Words that the service or sensor writes, such as the name of a call, can reach the agent without the label. Protect the place where you keep these logs.
- **SQL is off until you grant it.** Then two things check every query. The first only lets certain kinds of `SELECT` through. The second is a DuckDB instance that only runs a `SELECT` and can only open the files of the scope. It also blocks the network and extensions. It isn't a sandbox for any SQL, and a flaw in both at once would let a query through.
- **What an agent reads goes to the provider of its model.** [Models and providers](providers.md#what-a-service-keeps) says what each provider states about keeping it.
- **The limits of a scope are for one call.** Nothing limits how many calls an agent makes. The memory of several scopes adds up.
- **The files aren't encrypted.** hournull's copy of your logs, the downloads and the audit log are ordinary files.
- **On a Mac, hournull can't keep its files on a WebDAV drive.** Imports fail if hournull's copy of the logs is there, tool calls fail if the audit log is there, and `bench` and `report` fail if the results folder is there. You can't tell from the error messages that the drive is the cause. Apple's driver ignores the locks that keep two writers out of the same file, so events could be stored twice and the audit log could break. Keep all three on a drive of the computer.

## The audit log

- **`hournull audit verify` misses two kinds of tampering by itself.** They are someone deleting the newest lines, and someone rewriting the log from some line on with new fingerprints. The log has no secret key, so you can only detect these if you compare the log with a fingerprint and a count that you have stored somewhere else.
- **Only simple tampering is tested.** The tests change or remove each field in a small log, and they remove, copy and swap lines, one change at a time. Only removing the newest line goes unnoticed. The tests don't show what an attacker who looked for a way around the check could do.
- **Only tool calls are recorded.** A refused login or a malformed request is not in it. For each call, it has the parameters as the agent wrote them, and only a SHA-256 hash of the result.

## Importing

- **hournull reads a file once.** If you add more logs to the file after importing it, they won't be imported. The report names the file. A file whose logs `retention_days` has deleted isn't imported again either. For both, delete the dataset with `hournull datasets drop` and import its files again.
- **Some records can end up in hournull twice.** This can happen if you import an older and shorter copy of a file after the file itself. It can also happen if the source gives you one record in two different files.
- **Some searches miss an incomplete Sysmon event.** If an event lacks something that its kind needs, such as the computer name, hournull keeps it as a base event. You can find it by time, by user and by the process that acted, but not by class, domain or file hash. No search by process finds an incomplete event about the start of a process. A search by process also misses every event that doesn't give the ID of the process. An agent whose scope lists `classes` needs `base_event` in that list. Export these events whole.
- **Windows can't open very long paths by default.** `ingest` names the files and folders whose paths have about 260 characters or more, and it imports the rest. To import them too, move the logs to a shorter path or turn on [long paths](https://learn.microsoft.com/windows/win32/fileio/maximum-file-path-limitation) in Windows.
- **Very late records from OpenSearch are left out.** If a record arrives in OpenSearch later than `catch_up_hours`, it is not imported and hournull does not tell you.

## The benchmark

- **The injections are a fixed set of 24 texts, 8 of each kind.** An attacker who adapts to your agent can do better than they do, so your agent likely resists real attacks less well than the results suggest.
- **A model may have seen the public logs.** The logs and their answers are on the internet, so scores on the public questions may be higher than on an incident nobody has seen. `--no-server` gives you evidence about this, but doesn't settle it.
- **The cloud logs have little in them besides the attack.** So they don't show how well an agent finds an attack among ordinary activity.
- **The owners, assets and changes that come with the public logs are made up.**
- **Grading is exact.** A reasonable answer that differs from the answer key isn't counted as correct, so scores are lower than with a lenient grader.
- **30 questions aren't many.** That's why each rate has a range. On the original logs, the questions about one attack share a conversation, so one mistake can lead to the next, and the true range is probably wider.
- **On your own questions, a score is only as good as your answer keys.**
- **Times aren't fully comparable.** The time of Claude Code, Codex or another program includes its start, and the time of hournull's own agent doesn't.
- **The benchmark sees less on a server it didn't start.** With Claude Code, Codex or another program, the number of tool calls then comes from the program's own record. Misuse of a tool isn't measured on such a server.
- **OpenRouter can add plugins.** An organization can force a plugin on by blocking overrides, and a plugin your account turns on by default stays on if OpenRouter has no way to turn it off in a request. Such a plugin can add information from outside the logs or change an answer.
- **A connection that's only fixture-tested can break when the provider changes its service.** It may stay broken until somebody reports it.

## Known issues

- **A question can be left out of the score after a long outage.** `bench` waits about 50 minutes for the provider. If a question still fails then, the report counts it as an error, and running the same command again doesn't ask it again. If you expect a longer outage, set `--retries` to a higher number when you start.
- **A broken character in signed reasoning can end a conversation.** If a model puts one into reasoning that its provider signs, the provider may refuse to answer the later questions about that attack. `--conversation question` limits the damage to a single question.
- **Long SQL queries can run over the time limit.** A query of several hundred thousand characters can end one or two seconds too late, and the other agents of the server can wait that long. Split it up.
- **A short SQL query can use gigabytes of the server's memory.** In some nested expressions, such as `nullif` or `CASE x WHEN`, DuckDB copies what is inside, so each level can double the memory or more. `max_memory` doesn't limit this. An agent could be talked into such a query by a prompt injection. SQL is off until you grant it. If you do, limit the memory of the whole server, for example with `docker run --memory`, and set that limit well above the `max_memory` of all scopes together. A server that reaches it stops for every agent until you start it again, and the call that caused it isn't in the audit log.
- **A plain-text log with a JSON name can be read as JSON.** That happens if a text log has a name such as `fw.json` and every other line in its first 64 KiB starts with `{`. Someone who can write those lines, or a single very long one, can then plant events and hide the rest of the log, whose own lines count as malformed. All text from the file is labeled as untrusted. Give text logs another name.
- **Searches can report the wrong error when hournull loses access to its copy of your logs.** If that happens while the server runs, searches wait before they fail, so they can end with `time budget` and not with `PermissionError`. Give hournull access again, and the next search works.
- **SQL can still ignore the offset of a time.** hournull refuses a full time with an offset that is written out in the query. It can't tell for a time that the query puts together or takes from an event, a list or a JSON text, such as `(event->>'$.metadata.original_time')::timestamp`, or for a time of day without a date, such as `'15:00:00+05:00'`. Comparing an event's own text with a time compares the characters and not the moments. `hournull keys build` doesn't check your reference queries for offsets at all. Compare the `time` column with full times in UTC, and ask your agents to do the same.
