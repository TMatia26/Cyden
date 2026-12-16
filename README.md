# Cyden

**Email security visibility for small businesses** · Local build · Target release **v0.1.0 Public Preview**

Cyden helps business owners and their IT providers inspect public email authentication policies. Enter a domain to see the published evidence, what it means, when it was checked and what to ask IT next. No inbox access, account or questionnaire is required.

## Run locally

Use Node.js 26 (tested on 26.15.0). From the repository root, run the tests and start the server.

```sh
node --test
node server.mjs
```

Open [127.0.0.1:3000](http://127.0.0.1:3000), enter a public ASCII domain without a URL, port or email address and select **Check email policies**. Stop with Ctrl+C. No package installation, API key or build step is needed.

Tests use synthetic DNS responses and loopback HTTP. Submitting the live form sends the domain and its `_dmarc` name to Google Public DNS over HTTPS. The resolver can observe and retain queries. Avoid private names.

## Optional Render Free preview

Keep the default loopback configuration for local use. Render recommends [Free instances](https://render.com/docs/free) for previews only. Use a workspace without a payment method to avoid overage charges. Stop if payment is required. The workspace shares 750 free hours per month and bandwidth and build quotas. Exhaustion can suspend services or block builds. After 15 idle minutes, startup can take about a minute. Reload before retrying a timed-out check.

After deployment approval, use **New → Web Service** with the approved repository and reviewed `main` revision. Choose Node, Free, one instance, auto-deploy off and the default TCP health check. Leave the root directory blank. Set build command `node --test`, start command `node server.mjs`, `NODE_VERSION=26.15.0` and `CYDEN_RENDER_FREE=true`. Leave [Render’s environment variables](https://render.com/docs/environment-variables) intact. Cyden binds to `0.0.0.0` on `PORT` and accepts the assigned `RENDER_EXTERNAL_HOSTNAME`.

For the existing service, keep `CYDEN_RENDER_FREE=true` and `NODE_VERSION=26.15.0`. No custom domain variable is needed. Leave `RENDER`, `RENDER_SERVICE_TYPE`, `PORT` and `RENDER_EXTERNAL_HOSTNAME` provider-managed. Only `RENDER_EXTERNAL_HOSTNAME=cyden.onrender.com` enables https://cydensecurity.net as the primary address. Keep https://cyden.onrender.com enabled for existing links. Leave Cloudflare DNS only and keep the www redirect to the apex in Render. The application rejects www if it reaches Node. After approval and deployment, verify both URLs independently and confirm the www redirect.

Select **Deploy Web Service** only when ready for public access. Verify the revision, HTTP redirect, HTTPS page and a public example.com check before announcing. Confirm both DNS queries work and review platform log settings. Suspend the service if checks fail.

Both public addresses share the same rate limits. Render processes requests and may retain request metadata. Cyden keeps IP addresses in memory for one minute to enforce three checks per IP and ten total per rolling minute. Shared IPs share a quota. See the [threat model](THREAT-MODEL.md) before changing ingress or instance type.

## Example findings

**Synthetic demonstration for example.com.** These values illustrate the interface and do not describe live DNS.

| Check | TXT evidence | Interpretation and next step |
| --- | --- | --- |
| SPF | `v=spf1 -all` | Every sender reaches a fail rule. Confirm that this exact domain should send no mail before relying on this policy. |
| DMARC | `v=DMARC1; p=none` | The domain requests no enforcement for failing messages. Review legitimate senders and alignment before tightening policy. |

<details>
<summary>View the browser screenshot with synthetic findings</summary>

![Cyden displaying SPF and DMARC findings for synthetic example.com records](docs/demo.png)

</details>

## Architecture

```mermaid
flowchart LR
    UI["Browser · app.js"] -->|POST /api/check| API["Node API · server.mjs"]
    API --> Check["Policy checks · assess.mjs"]
    Check -->|Two independent TXT lookups| DNS["Collector · dns.mjs"]
    DNS <-->|HTTPS| Resolver["Google Public DNS"]
    DNS -->|Evidence or failure| Check
    Check -->|Findings| API
    API -->|JSON| UI
```

The Node.js server serves an explicit list of assets and validates domain input, Host and browser Origin. The collector uses a fixed resolver, rejects redirects and never connects to the submitted domain. Each lookup has a 4.5-second deadline and a 64 KiB response cap. The API accepts up to 1 KiB per request and limits the process to ten checks per rolling minute. The browser renders evidence as text under a restrictive content security policy.

## How to read a result

- **SPF** checks direct sender policy syntax and the first catch-all rule. Leading spaces remain visible and trigger a warning. SPF does not automatically inherit a parent policy.
- **DMARC** reports the requested policy at the exact lookup name. An organizational-domain policy may still apply when the direct record is absent.
- **DNS evidence** distinguishes unrelated TXT records, NOERROR/NODATA and NXDOMAIN. NXDOMAIN applies only to the queried name. Negative answers require a single structurally checked SOA record from a matching or enclosing zone.
- **Unknown** covers failed, truncated, ambiguous or unsupported responses, including aliases and some escaped TXT values. Legitimate replies with missing or extra authority records can be inconclusive. Retry before changing DNS.

Results reflect one potentially cached resolver snapshot. Syntax checks are partial. Cyden does not recursively evaluate SPF, discover inherited DMARC policy, test DKIM, authenticate DNSSEC or verify mail delivery. Findings establish neither security nor compliance.

## Engineering and review

The founder directs requirements, manually validates findings and approves releases. AI tools assist with code, tests, documentation and review. Assessment rules are deterministic and use no runtime AI, database or analytics.

See [security reporting](SECURITY.md), [threat model](THREAT-MODEL.md), [roadmap](ROADMAP.md) and [changelog](CHANGELOG.md). The public preview has not launched. Licensing is deferred.
