# Contributing to hournull

Thank you for helping. In the near future, security teams may rely on hournull, so a good bug report is worth as much here as code.

## The short version

- **Found a way around a protection?** [Report it privately](#report-a-security-problem). Please don't open a public issue.
- **Found a bug?** [Open an issue](#report-a-bug) with the command you ran and a few invented log lines, so that I can reproduce the problem.
- **Missing a feature?** [Open an issue](#suggest-a-feature) about the problem you have. Don't start with code.
- **Want to write code?** Pick an issue labelled `good first issue` or `help wanted`, or [agree on the idea with me first](#agree-on-the-idea-first).
- **Fixing a typo, a broken link or an obvious one-line bug?** Open a pull request. You don't need an issue for it.

I maintain hournull alone, so my answer can take a week or two.

## Report a security problem

Use **Report a vulnerability** on the repository's Security tab. Only I can read what you send there.

A security problem is a way around one of hournull's protections. For example, an agent can search logs outside its scope, an agent receives an attacker's text without the mark for untrusted text, or a call is missing from the audit log.
You can find the known limits in [Limits and known issues](docs/limits.md).

## Report a bug

Search the open and closed issues first. If yours is there, add what is new about your case.

A good report has:

- the command you ran and what it printed
- what you expected
- your system, your Python version and your hournull version
- a few invented log lines that I can reproduce the problem with
- the cause, if you found it

The [bug form](https://github.com/davidkny22/hournull/issues/new?template=bug.md) asks for all of this. An agent can start from it with `gh issue create --template Bug`.

**Never paste real logs.** They can hold names, addresses and passwords.

An agent can help you write the report. Before you post it, check that every detail is right and that none is missing.

## Suggest a feature

Describe the problem before the solution: what you were trying to do, where you got stuck, and what you do instead today. The [idea form](https://github.com/davidkny22/hournull/issues/new?template=idea.md) asks for it.

You can often add a log format, a store, a login, a model or an agent without changing hournull at all. The steps are in [Extending hournull](docs/extending.md).

## Write code

### Agree on the idea first

Open an issue, and wait for my answer, before you start on:

- a feature
- a new dependency
- a change to a command, a setting, a plug-in contract or a stored format
- a change to the questions, the attacks or the grading, because nobody can compare results from before and after such a change

That way, you don't build something that I can't merge.

You can start on an issue labelled `good first issue`, `help wanted` or `bug` without asking. Read its discussion and the pull requests linked to it first, the closed ones too. Then leave a comment, so that nobody does the same work twice.

### Set up

You need Python 3.12 or later and Git. Fork the repository, then:

```sh
git clone https://github.com/<your username>/hournull
cd hournull
python -m venv .venv
source .venv/bin/activate
python -m pip install --constraint requirements.lock --editable ".[dev]"
```

In PowerShell, activate the environment with `.venv\Scripts\Activate.ps1`.

### Make the change

Read [AGENTS.md](AGENTS.md) first, whether you are a person or an agent. In it you'll find how the code is organized, what must never break, and how to write code, tests, comments and commit messages here.

While you work, run the tests of the part you change. Most folders in `tests` are named after the part of `src/hournull` they test:

```sh
python -m pytest tests/audit
```

Before you open the pull request, run everything. The tests take several minutes:

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest -m "not slow"
```

The same checks run on Linux, Windows and macOS once the pull request is open, so you don't need all three systems.
You don't have to run the tests marked `slow`. They take much longer, and some need the public logs, a large download.

### Use an AI agent if you like

Most of hournull was written by AI agents, and yours are welcome. I ask for two things:

- **Give proof that somebody else can run again.** The reviewer decides from that, so an agent can write and open a pull request on its own.
- **Say on the form who did what:** which agent wrote the change, whether you read the diff, ran it, or did neither, and who answers questions. "Neither" doesn't mean I'll close the pull request.

### Open the pull request

Keep it to one change. If you have two, open two pull requests.

The form is a list of fields: what changes for a user, the commands that show it, what could go wrong and what nobody checked. An agent can fill it in for you. Below the fields is a checklist of what has to be true before a change can be merged.
Where you didn't run something or don't know the answer, write that.

## What happens next

- **I put the changes that help the most users first,** whatever order they came in.
- **I may change your code or finish it myself.** You stay credited as its author.
- **Add commits instead of rewriting the old ones,** so that I can see what changed since I last looked. I squash them when I merge.
- **If a check fails and your change isn't the reason,** say so in a comment and say why.
- **If I can't tell whether a change is right and nobody answers,** I may close the pull request or finish it myself.
- **Give me at least a week to get to your issue or pull request.** If you've waited longer than two, leave a comment on it.

## License

hournull is under the [Apache License 2.0](LICENSE). What you contribute comes under the same license.

hournull has a short [contributor agreement](CLA.md).
You keep the copyright to your work, and your work is only ever released under an open source license.
You agree once, by ticking the box in your first pull request. An agent can't agree for you.
