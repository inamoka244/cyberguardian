# AI providers

The assistant explains findings that already exist. It does not scan, score, create findings or
change settings, and it has no write access to storage. You can use CyberGuardian fully without
any AI provider.

## Providers

| Provider | Setting | Needs a key | Where inference runs |
|---|---|---|---|
| None (default) | `default_provider = none` | — | — Assistant pages explain that no provider is configured. |
| Ollama | `CYBERGUARDIAN_AI__OLLAMA__BASE_URL` (default `http://127.0.0.1:11434`), `…__MODEL` | No | Your machine. |
| OpenAI-compatible | `…__OPENAI_COMPATIBLE__BASE_URL`, `…__MODEL`, `…__API_KEY` | Yes | The provider you point at (OpenAI, Azure OpenAI, a local vLLM/LM Studio server, …). |
| Anthropic | `…__ANTHROPIC__MODEL`, `…__ANTHROPIC__API_KEY` | Yes | Anthropic. |

Providers are selected in **Settings → AI assistant** (keys are write-only and stored encrypted on
the server) or through environment variables. **Test connection** performs a minimal request and
reports latency. Switching providers never changes stored findings or scores.

## What is sent

Only what the model needs to answer, after redaction:

- finding fields: id, check id, title, severity, confidence, status, observed value, remediation text;
- for scan context: the scan's check results (status, title, observed) — not raw files;
- for repository findings: file paths and redacted previews, never file contents;
- the conversation history for the current conversation.

Never sent: the API token, agent secrets, AI keys, raw environment values, GitHub tokens, complete
source files, cookies or response bodies from scanned sites.

## Redaction

Before any text leaves the server, `Redactor` replaces:

| Pattern | Replacement |
|---|---|
| AWS access keys, GitHub, Slack, Google, Stripe keys, JWTs, private keys | `[REDACTED_AWS_KEY]`, `[REDACTED_GITHUB_TOKEN]`, `[REDACTED_SLACK_TOKEN]`, `[REDACTED_GOOGLE_KEY]`, `[REDACTED_STRIPE_KEY]`, `[REDACTED_JWT]`, `[REDACTED_PRIVATE_KEY]` |
| Generic bearer tokens and API keys in `key=value`, `Authorization: Bearer …` | `[REDACTED_TOKEN]`, `[REDACTED_API_KEY]` |
| Credentials embedded in URLs (`scheme://user:password@host`) | `[REDACTED]` |
| Private IP addresses (configurable with `CYBERGUARDIAN_AI__REDACT_IPS`) | `[REDACTED_IP]` |
| User names inside Windows and Unix paths | `[USER]` |
| Email addresses | `[REDACTED_EMAIL]` |

The answer reports how many redactions were applied. Raw text is not logged.

## Prompt-injection isolation

Content from scanned systems is wrapped in `<<<UNTRUSTED_CONTENT>>>` markers and the system prompt
instructs the model to treat it strictly as data. Replies must be JSON objects matching a fixed
schema (`answer`, `cited_finding_ids`, `key_points`, `disclaimers`); one retry is allowed for
malformed JSON. Citations that do not match supplied finding ids are dropped, and a request whose
evidence contains instruction-override patterns is refused with `refused: true` instead of being
forwarded. Because the assistant has no write path, even a successful injection cannot change a
score or trigger an action — the worst case is a misleading explanation, which is why every answer
links back to the underlying evidence.

## Limits

| Setting | Default | Purpose |
|---|---|---|
| `CYBERGUARDIAN_AI__MAX_INPUT_CHARS` | 60 000 | Caps the evidence sent per request. |
| `CYBERGUARDIAN_AI__DAILY_REQUEST_LIMIT` | 300 | Bounds cost and abuse per day. |
| `CYBERGUARDIAN_RATELIMIT__PER_MINUTE_AI` | 20 | Requests per minute on AI routes. |
| Provider timeouts | 60–90 s | Ollama 90 s, cloud providers 60 s. |
| Ollama `num_ctx` | 8192 | Context window requested from Ollama. |

## Privacy summary

With Ollama, nothing leaves your machine. With a cloud provider, redacted findings leave your
machine and are subject to that provider's terms; the **AI summary** option on reports and every
assistant message says so in the interface. See [privacy.md](privacy.md).
