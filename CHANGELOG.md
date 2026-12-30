# Changelog

All notable changes to hournull are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/2.0.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Any version before 1.0.0 can
break a command, a setting, a tool of the server, a stored file or a plug-in contract. Such a change
starts with **Breaking:**.

## [Unreleased]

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

[Unreleased]: https://github.com/davidkny22/hournull/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/davidkny22/hournull/releases/tag/v0.1.0
