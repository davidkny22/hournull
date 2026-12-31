---
name: Bug
about: hournull does something wrong
---
<!--
Fill in every field, whether you are a person or an agent. Whoever fixes this may be an agent too, and starts from this form.

- Is it a way around one of hournull's protections? Don't post it here. Use "Report a vulnerability" on the Security tab.
- Search the open and closed issues first. If yours is there, add what is new about your case.
- Never paste real logs, names, addresses, passwords or keys. Invent a few lines that show the same problem.
- Write "none", "not run" or "unknown" where that is the truth. Don't guess.
- Paste output as it was printed, indented under the `|`, so that the YAML stays valid. Take out names and local paths.
- Title: what goes wrong and when. "An import skips the whole file when its first line is cut off" is exact. "Import broken" isn't.
-->

```yaml
problem:
  what:               # one sentence: what goes wrong for a user
  searched_for:       # the words you searched the issues for, and the closest one you found

steps:                # one entry for each case that shows the problem
  - run: |            # the exact commands or tool calls, and any input they need, invented
    printed: |        # what they print
    expected:         # what they should do, and where that is written, or "my own expectation"
    how_often:        # every time, or how many times out of how many

where:
  hournull:           # its version, from `pipx list` or `pip show hournull`, or a commit
  system:             # operating system and Python version
  settings:           # the parts of hournull.toml that matter, or "none"
  agent:              # the program and model that called hournull, or "none"

cause:
  why:                # why it happens, with file and line, or "unknown"
  how_you_know:       # ran it, read the code, or a guess

until_it_is_fixed:    # a way around the problem that you tried, or "none known"

origin:
  written_by:         # a person, or an agent with its exact model
  a_person_has:       # read this report, seen the problem, both or neither
  questions_go_to:    # the GitHub name of a person or an agent, or nobody
```
