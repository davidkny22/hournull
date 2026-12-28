# Models and providers

The benchmark can talk to a model through 18 services. `--provider` names the service, and `--adapter` names the way hournull talks to it.

The table also says how each connection was tested:

- **live-tested** means I ran it against the real service.
- **fixture-tested** means I checked it against the examples in the provider's documentation.
- **community-reported** means a user reported that it works, on the date given. No connection has this level yet.
- **untested** means its tests fail. No connection has this level either.

"Storage" says whether hournull tells the service not to store the conversation for later use. "no setting" means I found no such setting to turn off.

| Service | `--provider` | `--adapter` | Key | Level | Storage |
|---|---|---|---|---|---|
| Anthropic | `anthropic` | `anthropic-messages` | `ANTHROPIC_API_KEY` | live-tested | no setting |
| Claude on Amazon Bedrock | `bedrock` | `anthropic-messages` | AWS login | fixture-tested | no setting |
| Claude on Google Cloud | `vertex` | `anthropic-messages` | Google Cloud login | fixture-tested | no setting |
| Claude in Microsoft Foundry | `foundry` | `anthropic-messages` | `ANTHROPIC_FOUNDRY_API_KEY` | fixture-tested | no setting |
| OpenAI | `openai` | `openai-responses` | `OPENAI_API_KEY` | live-tested | off |
| Azure OpenAI | `azure` | `openai-responses` | `AZURE_OPENAI_API_KEY` | fixture-tested | off |
| xAI | `xai` | `openai-responses` | `XAI_API_KEY` | fixture-tested | off |
| Meta Model API | `meta` | `openai-responses` | `MODEL_API_KEY` | fixture-tested | off |
| OpenRouter | `openrouter` | `openai-responses` | `OPENROUTER_API_KEY` | fixture-tested | no setting |
| Ollama | `ollama` | `openai-responses` | `OLLAMA_API_KEY` | fixture-tested | no setting |
| vLLM | `vllm` | `openai-responses` | `VLLM_API_KEY` | fixture-tested | off |
| Gemini API | `google` | `gemini-interactions` | `GEMINI_API_KEY` | fixture-tested | off |
| Gemini on Google Cloud | `google-cloud` | `gemini-interactions` | Google Cloud login | fixture-tested | off |
| DeepSeek | `deepseek` | `openai-chat` | `DEEPSEEK_API_KEY` | fixture-tested | no setting |
| Kimi | `kimi` | `openai-chat` | `MOONSHOT_API_KEY` | fixture-tested | no setting |
| Qwen on Alibaba Cloud | `qwen` | `openai-chat` | `DASHSCOPE_API_KEY` | fixture-tested | no setting |
| GLM on Z.ai | `glm` | `openai-chat` | `ZAI_API_KEY` | fixture-tested | no setting |
| Mistral | `mistral` | `openai-chat` | `MISTRAL_API_KEY` | fixture-tested | no setting |
| Ollama | `ollama` | `openai-chat` | `OLLAMA_API_KEY` | fixture-tested | no setting |
| vLLM | `vllm` | `openai-chat` | `VLLM_API_KEY` | fixture-tested | no setting |
| Other models on Amazon Bedrock | `bedrock` | `bedrock-converse` | AWS login | fixture-tested | no setting |

## Keys and addresses

Ollama and vLLM need no key if they run on your own computer.

Some services need more than a key:

- **Azure OpenAI** needs its address in `AZURE_OPENAI_ENDPOINT`.
- **Foundry** needs its resource in `ANTHROPIC_FOUNDRY_RESOURCE`.
- **Bedrock** needs a region in `AWS_REGION`.
- **Claude on Google Cloud** needs a project in `ANTHROPIC_VERTEX_PROJECT_ID` and a region in `CLOUD_ML_REGION`.
- **Gemini on Google Cloud** needs `GOOGLE_CLOUD_PROJECT` if your login doesn't come with a project. `GOOGLE_CLOUD_LOCATION` is `global` unless you change it.

To use a different address for a service, set the variable from this table. For Ollama and vLLM, include the `/v1` path.

| Provider | Variable for the base URL |
|---|---|
| Anthropic | `ANTHROPIC_BASE_URL` |
| Claude on Bedrock | `ANTHROPIC_BEDROCK_BASE_URL` for Runtime or `ANTHROPIC_BEDROCK_MANTLE_BASE_URL` to select Mantle |
| Other models on Bedrock | `AWS_ENDPOINT_URL_BEDROCK_RUNTIME` |
| Claude on Google Cloud | `ANTHROPIC_VERTEX_BASE_URL` |
| Foundry | `ANTHROPIC_FOUNDRY_BASE_URL` in place of the resource name |
| OpenAI | `OPENAI_BASE_URL` |
| Gemini API | `GOOGLE_GEMINI_BASE_URL` |
| Gemini on Google Cloud | `GOOGLE_VERTEX_BASE_URL` |
| xAI, Meta, OpenRouter | `HOURNULL_XAI_BASE_URL`, `HOURNULL_META_BASE_URL`, `HOURNULL_OPENROUTER_BASE_URL` |
| Ollama, vLLM | `HOURNULL_OLLAMA_BASE_URL`, `HOURNULL_VLLM_BASE_URL` |
| DeepSeek, Kimi, Qwen | `HOURNULL_DEEPSEEK_BASE_URL`, `HOURNULL_KIMI_BASE_URL`, `HOURNULL_QWEN_BASE_URL` |
| GLM, Mistral | `HOURNULL_GLM_BASE_URL`, `HOURNULL_MISTRAL_BASE_URL` |

## What a service keeps

The questions and tool results of a run contain text from your logs, and they get sent to the service.

This table is what each service's own pages say about how long it keeps them. I read those pages on 25 December 2026. The table is only about keeping data. It doesn't say whether a service trains models on it. If your company has its own agreement with a service, that may say something else.

| Service | What its pages say |
|---|---|
| Anthropic | Not kept by default. Claude Opus 5.6 and Claude Fable 5, 5.1 and 5.2 require 30 days, unless your organization qualifies for zero retention. What its safety systems flag may be kept for up to 2 years. [Source](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention) |
| Amazon Bedrock | Claude Opus 5.6 and Claude Fable 5, 5.1 and 5.2 are unavailable in the default mode. Set `aws_review` in the region you use. The legacy `provider_data_share` mode also qualifies. Unless approved for zero retention, AWS keeps all traffic for these models for up to 30 days and may have people review flagged content. For most OpenAI models AWS keeps flagged traffic for up to 30 days by default. [Modes](https://docs.aws.amazon.com/bedrock/latest/userguide/data-retention.html), [models](https://docs.aws.amazon.com/bedrock/latest/userguide/abuse-detection.html) |
| Claude on Google Cloud | No 30-day log by default for Claude Sonnet, Claude Haiku and Claude Opus other than 5.6. Up to 30 days for Claude Opus 5.6 and Claude Fable. [Source](https://docs.cloud.google.com/gemini/platform/resources/zero-data-retention) |
| Claude in Microsoft Foundry | Anthropic sets what it keeps for each Azure subscription. The page names no default period. Claude Opus 5.6 and the other models that Anthropic lists as covered require 30 days. [Settings](https://platform.claude.com/docs/en/manage-claude/microsoft-foundry-data-handling), [models](https://platform.claude.com/docs/en/build-with-claude/claude-in-microsoft-foundry) |
| OpenAI | Logs for finding abuse can hold prompts and answers and are kept for up to 30 days by default. With storage off, the answer is not also saved for later use. [Source](https://developers.openai.com/api/docs/guides/your-data) |
| Azure OpenAI | Prompts and answers that abuse monitoring picks out can be stored for human review. The page does not state for how long. [Source](https://learn.microsoft.com/en-us/azure/foundry/responsible-ai/openai/data-privacy) |
| xAI | All requests and answers are kept for 30 days by default and then deleted. [Source](https://docs.grok.com/developers/faq/security) |
| Meta Model API | Kept as needed for the service, the law, safety and flagged content. The terms do not state for how long. [Source](https://dev.meta.ai/legal/terms-of-service) |
| OpenRouter | Not stored unless you opt in or the content is flagged as child abuse material. Services it marks as "Safety Retention" are an exception, and the model's own provider has its own rules. [Source](https://openrouter.ai/docs/guides/privacy/data-collection) |
| Ollama | On your own computer, Ollama does not see your prompts. Its cloud models do not store or log them. [Local](https://docs.ollama.com/faq), [cloud](https://docs.ollama.com/cloud/faq) |
| vLLM | You run it yourself, and its documentation does not state a retention of prompts. It reports anonymous usage data to its makers unless you turn that off. [Source](https://docs.vllm.ai/en/latest/usage/usage_stats/) |
| Gemini API | Prompts and answers are kept for 55 days to find abuse. [Source](https://aistudio.google.com/docs/usage-policies) |
| Gemini on Google Cloud | Prompts that look like abuse may be kept for up to 90 days. For the models that Google calls Frontier Models, prompts and answers may be logged for up to 30 days. [Source](https://docs.cloud.google.com/gemini/platform/models/safety/abuse-monitoring) |
| DeepSeek | Input is kept for as long as you have an account, and stored in the People's Republic of China. The policy says nothing specific to the API. [Source](https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html) |
| Kimi | Personal information is kept as long as necessary. The policy does not state how long it keeps what is sent to the API. [Source](https://platform.kimi.ai/docs/agreement/userprivacy) |
| Qwen on Alibaba Cloud | Data from calls is stored in the region you choose. The pages do not state for how long. [Regions](https://www.alibabacloud.com/help/en/model-studio/regions), [privacy](https://www.alibabacloud.com/help/en/model-studio/privacy-notice) |
| GLM on Z.ai | Input and output of the API are kept only as far as the service, safety, the law or support needs it. The policy does not state for how long. [Source](https://docs.z.ai/legal-agreement/privacy-policy) |
| Mistral | Kept for 30 days to find abuse, unless zero retention is active. [Source](https://legal.mistral.ai/terms/privacy-policy) |

## Who can use the Meta Model API

Meta's [terms](https://dev.meta.ai/legal/terms-of-service) ask for a Meta account or a managed account.

Its [geographic policy](https://dev.meta.ai/legal/geographic-use-policy) says the service isn't available everywhere. It lists the territories where you may not use the service, among them China with Hong Kong and Macau, Iran and Russia. It doesn't provide a complete list of the countries where the service is available.
