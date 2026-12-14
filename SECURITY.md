# Security policy

Cyden is a local preview in development. There is no supported hosted release yet. Review the [threat model](THREAT-MODEL.md) before considering deployment.

## Reporting a vulnerability

Use GitHub private vulnerability reporting. Open the repository’s **Security** tab and select **Report a vulnerability**. We will enable private reporting before making the repository public. If the option is unavailable, request that it be enabled without sharing vulnerability details publicly.

Include the affected revision, expected and observed behavior, impact and a minimal reproduction using synthetic records. Remove identifying information, secrets and customer data. Never include patient or financial records.

Limit testing to your own local copy with mocked DNS. This project grants no permission to probe third-party systems. Passive public TXT checks do not authorize intrusive or internal assessments. Those require separate explicit authorization.

## Data boundaries

The application stores no assessment history and does not log queries. Browser state, the DNS resolver and hosting infrastructure may retain data. Submit public domains only. Render processes requests, including submitted domains. In Render Free mode, Cyden holds client IP addresses in memory for one minute for rate limiting. Keep local copies on loopback. Use the [documented preview configuration](README.md#optional-render-free-preview) only on Render Free.
