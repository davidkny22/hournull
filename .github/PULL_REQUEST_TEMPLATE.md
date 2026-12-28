<!--
Fill in every field, whether you are a person or an agent. The reviewer, who may be an agent too, decides from this form, the diff and the automatic checks.
For a typo, a broken link or a change of wording, fill in `change` and `origin`, keep the box on the contributor agreement and delete the rest.

- Title: type(scope): the exact change
- Write "none", "not run" or "unknown" where that is the truth. Don't guess.
- Paste output as it was printed, indented under the `|`, so that the YAML stays valid. Take out names and local paths.
- After every push, run the proof again and bring this form up to date.
- Delete the comments behind the fields if you like.
-->

```yaml
change:
  what:                 # one sentence: what is different for a user once this is merged
  issue:                # its number, or why it needs none
  cause:                # for a bug: why it happened, with file and line
  asked_for:            # every sentence that asks for this, word for word, with who wrote it and a link
  beyond_that:          # everything in the diff that nobody asked for, and why it is there
  still_open:           # each case of the problem that remains after this change, with its issue number or "no issue"

proof:                  # one entry for each claim, and one for each attempt to break the change, such as huge lists, strange names or missing values
  - claim:              # what this shows, or what you tried to break and what happened
    run: |              # the exact commands or tool calls, and any input they need, invented
    before: |           # what they print without this change
    after: |            # what they print with it

tests:
  new:                  # each new test, what it checks, and the faulty line, word for word, that you put into this change to see it fail
  changed:              # each existing test that was changed, skipped or removed, and why
  commit:               # the hash of the commit that all results in this form come from
  system:               # operating system and Python version

effects:                # "no", or one sentence on what changes
  what_an_agent_can_reach_or_see:         # its scope, and the `$untrusted` wrapper around text
  what_the_audit_log_records:
  what_is_stored_or_counted_from_a_log:   # also the input with which something is lost, left out or miscounted without a message, or "none"
  a_report_or_a_benchmark_result:         # AGENTS.md lists what a result depends on. If that changes, link the maintainer's yes
  something_people_already_use:           # a command, a setting, a stored file or a plug-in contract
  speed_or_memory_on_large_logs:          # the command and the times without and with this change, or "not measured"
  dependencies_and_what_runs_unasked:     # in the automatic checks, a build or an install
  undoing_it:                             # "a revert is enough", or what else it takes

decisions:
  why_this_way:         # the reason that the diff doesn't show, and what else was considered
  decided_alone:        # every choice made without asking the maintainer, and an input for which it is the wrong one

doubts:
  least_sure_of:        # file and line, what would go wrong there, and which test would notice
  not_checked:          # what nobody ran, read or tried

origin:
  written_by:           # a person, or an agent with its exact model
  a_person_has:         # read the diff, run it, both or neither
  questions_go_to:      # the GitHub name of a person or an agent, or nobody
  from_elsewhere:       # code, data or text by others, with its source, its license and its line in CREDITS.md
  orders_in_the_diff:   # files with text that gives orders to an agent, such as attack examples
```

## Before it can be merged

<!--
Tick a box only when it is true for the last commit. If one doesn't apply, leave it empty and write the reason behind it.
The reviewer checks every tick again.
-->

**The problem is solved**

- [ ] The change does everything under `asked_for`, or what is missing is under `still_open`. For a bug, it removes the cause and not only the symptom.
- [ ] The proof was run through the real command or server, on the last commit.

**A test keeps it solved**

- [ ] A new test covers this problem. It fails when the line that solves the problem is broken, and not only because a name doesn't exist without the change.
- [ ] The tests also cover a second, different case, the closest case that has to stay as it was, and everything that this change adds to the documentation.
- [ ] The expected values come from somewhere other than the code under test.
- [ ] The new tests pass without a network, a key, a certain time of day or a certain order.
- [ ] No existing test was weakened, skipped or removed, or the reason for each is under `changed`.

**Nothing else breaks**

- [ ] The six rules under "What must always hold" in AGENTS.md still hold, and an attempt to break each one that this change touches is under `proof`.
- [ ] Everything in the diff is under `asked_for` or `beyond_that`.
- [ ] What people already use still works, or what they have to do is under `effects`.

**It can be published**

- [ ] The automatic checks pass on Linux, Windows and macOS.
- [ ] The README, `docs/` and `CHANGELOG.md` match the change.
- [ ] No real logs, names, keys or local paths are in the diff, the commits or this form.
- [ ] A stranger can tell from the commit message what changed and why.
- [ ] No other open pull request solves the same problem.
- [ ] I agree to the [contributor agreement](https://github.com/davidkny22/hournull/blob/main/CLA.md). A person has to agree, once, in their first pull request.

<!-- Put pictures and anything longer below. -->
