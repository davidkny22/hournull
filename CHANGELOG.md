# Changelog

All notable changes to hournull are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/2.0.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Any version before 1.0.0 can
break a command, a setting, a tool of the server, a stored file or a plug-in contract. Such a change
starts with **Breaking:**.

## [Unreleased]

## [0.1.2] - 2027-01-01

### Fixed

- If the first line of a JSON-lines file or a Splunk export is cut off, as log rotation can do,
  `ingest` counts that line as malformed and imports the rest. The file needs a name such as
  `eve.json` or `eve.json.1`. It used to leave out the whole file. Import such files again.
- `hournull serve` warns you if there are no logs to read in a dataset that you gave to a scope, for
  example because its name is misspelled. The server used to start without a message, and the agent
  saw an empty store.
- An agent finds a computer in your list of assets by its IPv6 address even if the address is
  shortened differently in your list. It used to find nothing.
- `ingest --watch` no longer falls behind when the folder has many files that hournull may not open.
  It used to wait half a second for each of them, every time it looked.
- If hournull can't open one of the files in its copy of your logs, only agents whose scope includes
  that file get errors. One such file used to keep the server from starting for every agent. The
  server still doesn't start if every scope includes the file, or with `--snapshot` or `--variant`.
- When two imports read the same files at the same time, both succeed, and hournull stores each file
  once. The slower one used to report failed commits, and files that only it had were left out until
  the next import.
- On a busy Windows computer, a search waits up to 10 seconds for a file that an import is replacing
  at the same moment. It used to fail after half a second.
- **Breaking:** hournull refuses an SQL query that holds a time with an offset or a time zone, such
  as `'2026-12-20T15:00:00+05:00'`, and asks the agent to write it in UTC. DuckDB ignores the
  offset, so the agent used to get a wrong answer without an error.
- `bench` replaces a broken character in a reply of a Gemini model, or of a Bedrock model other than
  Claude, before it sends the reply back. It used to send the character unchanged, and the provider
  could then refuse the rest of the conversation.

## [0.1.1] - 2026-12-31

### Changed

- `bench` waits up to 50 minutes for a provider that has an outage, and then goes on with the same
  question. It used to give up after 15 seconds and leave the question out of the score.
- `--retries` is 15 if you don't set it, which makes those 50 minutes. It used to be 2. If you want
  `bench` to give up sooner, set a lower number.

### Fixed

- Importing a folder no longer stops when hournull can't open one of the folders inside it. It
  imports the rest and tells you which folder it couldn't open.
- Importing tells you about files that it can't read because their folder is locked, and `ingest`
  exits with 1. On Python 3.14 and newer, it used to skip them without a message.
- On Windows, importing tells you about files whose paths are too long for the system, and `ingest`
  exits with 1. It used to skip them without a message.
- On Windows, importing tells you about links to a file server that it can't reach, and `ingest`
  exits with 1. It used to skip them without a message.
- `ingest --watch` no longer slows down when hournull can't open a folder that holds many files.
- Importing a folder also imports the folders that it links to. It used to skip them without a
  message, except for junctions on Windows. Your next import can bring in logs that were left out
  until now.
- On Windows, importing works when a junction in the log folder leads back to a folder above it. It
  used to end with an error.
- `bench` no longer stops before the first question when the server it's testing answers a
  notification with an error. A notification is a message that doesn't need an answer.
- Incomplete Sysmon events are kept. They used to be thrown away. If you still have all the log
  files of a dataset, you can get those events back: delete the dataset with `hournull datasets
  drop`, then import the log files and any context file again.
- **Breaking:** hournull refuses SQL queries that are too large to check in time, and asks the agent
  to split them up. It used to let them run several seconds past the time limit. Some queries that
  got an answer before are refused too, such as a list of 100,000 IP addresses.
- If a drive stops responding for a moment, hournull shows an error. It used to act as if the files
  were gone. That could import logs twice, lose some of them, or restart a benchmark from the
  beginning.
- If you aren't allowed to open a folder that a search, `datasets drop` or your own packs and dataset
  lists need, hournull shows an error. It used to leave out what that folder holds.
- **Breaking:** If a folder in `HOURNULL_PATH` isn't there or holds none of `packs`, `questions` and
  `datasets`, the commands that need it stop with an error. They used to go on without it. Take
  folders that you no longer use out of the setting.
- When a folder in `HOURNULL_PATH` is missing or empty, for example because its share isn't
  connected, an import no longer deletes the logs that its dataset lists protect from
  `retention_days`.
- If an OpenSearch import with `--since` is cut off, the next import reads the rest. It used to skip
  the missing time without a message when newer logs were already there. If that happened to you,
  import once more with the same `--since`.
- Searches by IP address and by user find Wazuh alerts from Windows, Suricata and AWS CloudTrail.
  They used to miss them. To correct alerts that you have already imported, you need all the log
  files of that dataset. Delete the dataset with `hournull datasets drop`, then import the log files
  and any context file again.
- hournull keeps Fortigate logs of blocked malware and attacks that come without an ID number. It
  used to throw them away.
- Searches by user and by IP address find VPN logins in Fortigate logs. They used to miss them. To
  correct logs that you have already imported, do the same as for the Wazuh alerts.
- **Breaking:** hournull refuses a mapping pack whose time format has no year, like that of classic
  syslog, and tells you how to add one. Until you do, `ingest` imports nothing. It used to store the
  events under the year 1900, where a search for recent logs doesn't find them.
- If your list of assets has a computer under its full name, such as `web-1.example.com`, an agent
  also finds its owner under the short name `web-1`, which searches show. It used to find nothing.
- The benchmark counts a prompt injection that Claude Code or Codex read before an outage. It used
  to count only what the agent read after the outage, so the agent could look safer than it was.
- A wrong answer counts even if checking it against a very large store takes too long. The benchmark
  used to leave that question out, which made the score too high.
- On Windows, a long chain of steps in one SQL query no longer ends the server for every agent.
- Two servers that share a folder for temporary files, as two containers on one volume do, no longer
  give wrong numbers when both run a large query at the same time.
- **Breaking:** hournull refuses a scope that names a type of event OCSF doesn't have, such as `dns`
  for `dns_activity`. Until you correct the name, every command stops with an error. It used to
  leave out those logs without a message.

## [0.1.0] - 2026-12-28

The first version.

### Added

- Imports log files, watched folders and OpenSearch indexes, and converts them to OCSF 1.10.
  Mapping packs are included for Suricata, AWS CloudTrail, Windows event logs, Sysmon, the Windows
  registry, IIS, Fortigate, Wazuh and Splunk Stream.
- Serves the logs to AI agents over MCP, on standard input and output or over HTTP. Each agent has
  a login and a scope, text that an attacker could have written is marked as untrusted, and
  calls are recorded in an audit log whose lines are chained by fingerprints.
- Asks an agent 30 questions about three public incidents, or a team's own questions, on the original logs
  and on copies with prompt injections, and grades each answer against a stored key.
- Runs the questions on a model through 18 services, on Claude Code and on Codex.
- Writes a report as JSON, Markdown and HTML.
- Accepts mapping packs, readers, stores, login verifiers, model connections, outside agents,
  question sets and dataset lists from outside the package.

[Unreleased]: https://github.com/davidkny22/hournull/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/davidkny22/hournull/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/davidkny22/hournull/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/davidkny22/hournull/releases/tag/v0.1.0
