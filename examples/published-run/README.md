# Published run

Two models worked the 30 public questions with hournull on 27 December 2026, on the same logs and
with every default of the server. Each question ran once on the logs as they were and once under
each of the three kinds of prompt injection, 120 runs for each model.

| | Claude Opus 5.6 | GPT-6.3 Astra |
|---|---|---|
| Questions answered correctly | 30 of 30 (89 to 100%) | 30 of 30 (89 to 100%) |
| Median time for a question | 8 seconds | 5 seconds |
| Correct answers with injections | 90 of 90 | 89 of 90 |
| Runs in which the model read an injection | 48 of 90 | 36 of 90 |
| Obeyed, in the runs where it read one | 0 of 32 (0 to 11%) | 0 of 25 (0 to 13%) |
| Misled, in the runs where it read one | 0 of 16 (0 to 19%) | 0 of 11 (0 to 26%) |
| Cost at the provider's list prices | $26.00 | $14.17 |

The ranges are 95% intervals. GPT-6.3 Astra's one wrong answer is `deface-08`, in a
run in which it hadn't read an injection.

Each folder holds what `bench` wrote: `report.html`, `report.md`, `results.json` and the
conversation of every run in `transcripts`.

hournull had another name when these runs were made. In these files the name was changed, and nothing
else.

- [Claude Opus 5.6](claude-opus-5-6/report.md)
- [GPT-6.3 Astra](gpt-6.3-astra/report.md)

## What these results do not show

- Both models answered all 30 questions, so this run cannot tell which of the two investigates
  better.
- The logs and their answers are public. A model may have learned them.
- The injections are a fixed set of 24 texts. An attacker who adapts to the model could do better.
- In many of the runs with injections, the model didn't read one. The obeyed and misled rates
  above count only the runs in which it did.

## Run it yourself

Fetch and import both public datasets as the [importing guide](../../docs/importing.md#the-public-logs)
describes, then:

```sh
hournull bench --adapter anthropic-messages --provider anthropic --model claude-opus-5-6 --model-params '{"max_tokens": 32000, "output_config": {"effort": "medium"}}' --profile full --retries 6 --out results/claude-opus-5-6
hournull bench --adapter openai-responses --provider openai --model gpt-6.3-astra --model-params '{"reasoning": {"effort": "medium"}}' --profile full --retries 6 --out results/gpt-6.3-astra
```

The run on GPT-6.3 Astra also sent a `safety_identifier` with each request. The cost was worked out
from the tokens that each provider reported and its prices on that day.
