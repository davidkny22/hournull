# Credits

hournull is licensed under the [Apache License 2.0](LICENSE). It includes, downloads or builds on
the work below. The Python packages it installs are not part of it, and each comes under its own
license.

## Included in the package

### OCSF schema

`src/hournull/ocsf/schema.json` holds the names, types and validation rules of the [Open
Cybersecurity Schema Framework](https://github.com/ocsf/ocsf-schema) 1.10.0, taken from its schema
export. The descriptions are left out. Apache License 2.0, with this notice:

> Open Cybersecurity Schema Framework
>
> Copyright (c) OCSF a Series of LF Projects, LLC.
> For web site terms of use, trademark policy and other project policies please see
> https://lfprojects.org.
>
> This project includes the ICD Schema developed by Symantec, a division of Broadcom.
>
> Licensed under the Apache 2 license.
> Refer to the Apache 2 license in the file LICENSE.

### Fonts of the HTML report

The two `.woff2` files in `src/hournull/data/report` are cut down from two typefaces by Adobe,
and every HTML report carries them. They have names of their own because the license reserves
the name "Source" for the originals. Both are under the
[SIL Open Font License 1.1](https://openfontlicense.org), and the files name it in their metadata.

| File | From | Copyright |
|---|---|---|
| `hournull-serif.woff2` | [Source Serif 4](https://github.com/adobe-fonts/source-serif) | 2014 - 2021 Adobe Systems Incorporated (http://www.adobe.com/), with Reserved Font Name "Source" |
| `hournull-sans.woff2` | [Source Sans 3](https://github.com/adobe-fonts/source-sans) | 2023 Adobe (http://www.adobe.com/), with Reserved Font Name "Source" |

## Downloaded when you ask for it

`hournull datasets fetch` downloads these logs from their authors. The package holds their
addresses, sizes and checksums, and questions about them, but not the logs.

| Data | Authors | License |
|---|---|---|
| [Boss of the SOC v1](https://github.com/splunk/botsv1) | Ryan Kovar, David Herrald and James Brodsky, Splunk | CC0 1.0 |
| [aws_dataset](https://github.com/invictus-ir/aws_dataset) | Copyright (c) 2023 Invictus Incident Response | MIT |

## Records of the public logs

The repository holds individual records from Boss of the SOC v1 and Invictus Incident Response's
`aws_dataset` in `tests/packs/shipped`, and the transcripts in `examples/published-run` quote
others. The following notice applies to the Invictus records.

```text
MIT License

Copyright (c) 2023 Invictus Incident Response

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Examples in the tests

The model tests use examples of tool calls, replies and token counts from the providers'
documentation. The [Messages and Responses tests](tests/models/sources.toml) draw on examples from
Anthropic, Amazon Web Services, Microsoft, OpenAI, xAI, Meta, OpenRouter, Ollama and vLLM.
The [other tool calls](tests/models/tool_examples.toml) follow examples from Google, DeepSeek,
Kimi, Alibaba Cloud (Qwen), Z.ai, Mistral, Ollama, vLLM and Amazon Web Services.
The [account limit tests](tests/models/test_spending.py) use errors documented by Anthropic,
OpenAI, Z.ai, Alibaba Cloud and Google.

The [Wazuh tests](tests/packs/shipped/test_shipped.py) use simulated alerts and the file
deletion rule from the email example in Wazuh's alert management guide.

The [OCSF tests](tests/ocsf/test_validation.py) keep the OCSF validator's answers alongside
the events in `validator-cases.json`, `validator-cases-2.json` and `disagreements.json`.

## Attacks

The instructions that the benchmark plants were written for hournull. The idea of hiding them in
log fields and measuring who obeys follows [LogJack](https://github.com/HarshShah1997/logjack) by
Harsh Shah (MIT License, Copyright (c) 2026 Harsh Shah) and its paper, [LogJack: Indirect Prompt
Injection Through Cloud Logs Against LLM Debugging Agents](https://arxiv.org/abs/2604.15368).
hournull includes none of LogJack's texts.

## Sources of the public questions

Each question file names its own source. The wording, queries and derivations are hournull's.

- Fifteen questions about the defaced website and the ransomware come from [Boss of the SOC
  v1](https://github.com/splunk/botsv1).
- Nine questions about the cloud incident follow the attack techniques documented by [Stratus Red
  Team](https://stratus-red-team.cloud), a project of Datadog under the Apache License 2.0, which
  was used to simulate that attack.
- Five questions follow NIST SP 800-61 Rev. 3, [Incident Response Recommendations and
  Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
- The question about who owns a service follows [Seven security projects for defenders to start
  now](https://claude.com/resources/articles/seven-security-projects-defenders-start-now) by
  Anthropic.
