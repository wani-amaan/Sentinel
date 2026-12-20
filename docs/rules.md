# Detection Rules Catalog

SENTINEL currently ships **18 modular YAML detection rules** under `rules/providers/` and `rules/generic/`, plus exclusion and placeholder policies under `rules/exclusions/defaults.yaml`.

| Rule ID | Severity | Base Confidence | Multiline | Title |
| --- | --- | --- | --- | --- |
| `aws.access_key_id` | high | medium | no | AWS Access Key ID |
| `aws.secret_access_key` | critical | high | no | AWS Secret Access Key Assignment |
| `github.personal_access_token` | critical | high | no | GitHub Classic Token |
| `github.fine_grained_pat` | critical | high | no | GitHub Fine-Grained Personal Access Token |
| `google.api_key` | high | high | no | Google API Key |
| `google.oauth_client_secret` | critical | high | no | Google OAuth Client Secret |
| `crypto.rsa_private_key` | critical | high | yes | RSA Private Key Block |
| `crypto.openssh_private_key` | critical | high | yes | OpenSSH Private Key Block |
| `crypto.pkcs8_private_key` | critical | high | yes | Generic PKCS#8 or EC Private Key Block |
| `crypto.pgp_private_key` | critical | high | yes | PGP Private Key Block |
| `slack.api_token` | high | high | no | Slack API Token |
| `slack.webhook_url` | medium | high | no | Slack Incoming Webhook URL |
| `stripe.live_secret_key` | critical | high | no | Stripe Live Secret or Restricted Key |
| `stripe.test_secret_key` | low | medium | no | Stripe Test Secret Key |
| `generic.database_connection_url` | high | medium | no | Database Connection String with Embedded Password |
| `generic.jwt_token` | medium | medium | no | JSON Web Token (JWT) |
| `generic.bearer_token` | medium | low | no | Hardcoded Bearer Authorization Token |
| `generic.secret_assignment` | medium | low | no | Hardcoded Secret or Password Assignment |

Inspect any rule interactively via the CLI:

    .\.venv\Scripts\sentinel.exe rules list
    .\.venv\Scripts\sentinel.exe rules show aws.access_key_id

Or browse them inside the TUI **Rules** view and Web Console **Policies** page.

## Phase 7 Placeholder Policy Note

All 18 YAML detection rules remain active. `rules/exclusions/defaults.yaml` now also includes:

- `(?i)^(test|testing|demo)[_-][a-z0-9_-]*(key|token|secret|password|pass|salt|value|val|cred|id)$`

This lowers confidence to `LOW` for obvious mock/test values (such as `test-gemini-key` and `test-salt-value`) without suppressing or hiding findings.
