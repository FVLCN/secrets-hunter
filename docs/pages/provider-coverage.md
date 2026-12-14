# Provider Coverage

Secrets Hunter recognizes **30 providers** through names, aliases and dedicated value patterns.

A provider can be recognized from a variable name or file path even when its credentials have no dedicated pattern. The entropy detector can still discover those credentials.

For an explanation of how these detection methods work together, see [Detection Methods](https://docs.fvlcn.dev/secrets-hunter/detection-methods/).

## Providers with dedicated patterns

10 providers have dedicated value patterns. Of these, 7 have dedicated secret patterns.

- **Secret** patterns identify potentially sensitive credentials.
- **Public credential** patterns identify credentials intended for public use.
- **Non-secret identifier** patterns identify resource identifiers.

Public credentials and non-secret identifiers help the scanner reject values picked up by other detection methods.

Secrets Hunter matches provider terms against consecutive parts of assignment names and file paths. For example, `GOOGLE_CLOUD_API_KEY` matches both `google` and `googlecloud`.

| Provider | Recognized terms | Secrets | Public credentials | Non-secret identifiers |
|---|---|---|---|---|
| Anthropic | `anthropic` | API Key, Admin API Key | — | Tool ID, Server Tool ID |
| Azure DevOps | `azdo`, `azuredevops` | Personal Access Token | — | — |
| GitLab | `gitlab` | Personal Access Token | — | — |
| Google | `google` | — | reCAPTCHA v2 Test Secret | — |
| Google Cloud | `gcp`, `googlecloud` | API Key | — | — |
| OpenAI | `openai` | — | — | Tool Call ID, Function Call Item ID, Response ID, Conversation ID |
| PostHog | `posthog` | Secret API Token, Personal API Key, OAuth Access Token, OAuth Refresh Token | Project Token | — |
| Stripe | `stripe` | API Key | Publishable Key | Price ID |
| Telegram | `telegram` | Bot Token | — | — |
| Twilio | `twilio` | — | — | API Key SID |

Multiple providers share the **Message ID** pattern. Secrets Hunter classifies matching values as non-secret identifiers. The variable name or file path can still identify the provider.

## Providers recognized through names and paths

The following 20 providers contribute evidence through recognized terms in assignment names and file paths.

| Provider | Recognized terms |
|---|---|
| Auth0 | `auth0` |
| AWS | `aws` |
| Azure | `azure` |
| Cloudflare | `cloudflare` |
| Datadog | `datadog` |
| DigitalOcean | `digitalocean` |
| GitHub | `github` |
| Jira | `jira` |
| Kafka | `kafka` |
| Mailgun | `mailgun` |
| MariaDB | `mariadb` |
| MongoDB | `mongodb`, `mongo` |
| MySQL | `mysql` |
| Okta | `okta` |
| PagerDuty | `pagerduty` |
| PostgreSQL | `postgres`, `postgresql` |
| Redis | `redis` |
| SendGrid | `sendgrid` |
| Sentry | `sentry` |
| Slack | `slack` |
