# Cyden
Free, independent cybersecurity visibility for small businesses working with outsourced IT. Share findings with your provider. No result establishes security or compliance.

## Local use
With Node.js 26 (tested on 26.15.0), run `node --test`, then `node server.mjs`. Open http://127.0.0.1:3000 and stop with Ctrl+C. No install or build required. Tests use mocked DNS and local HTTP. Submitting sends the domain and _dmarc name to Google Public DNS over HTTPS. The resolver can observe and retain requests. Passive public SPF and DMARC lookups require no ownership confirmation. Future intrusive or internal assessments require explicit authorization.

## Design
Static browser assets call POST /api/check with `{"domain":"example.com"}`. server.mjs serves an explicit file list and enforces request controls. dns.mjs retrieves TXT answers from a fixed HTTPS origin. assess.mjs normalizes ASCII names and interprets evidence without I/O. One Node process avoids a Python bridge, database, build chain and runtime AI. A free Node web host with outbound HTTPS could run this design after the safeguards in THREAT-MODEL.md.

## Reading DNS evidence
Cyden checks the submitted name for SPF and _dmarc beneath it for DMARC independently.

- A positive TXT answer shows only matching policy text. Unrelated TXT records are omitted. Leading SPF spaces remain visible and trigger a formatting warning.
- NOERROR/NODATA means no TXT answer was returned. A positive TXT answer with no matching policy is reported separately in the evidence.
- NXDOMAIN applies only to the queried name. For the submitted name, verify spelling and DNS. For _dmarc, the business domain may still exist and an organizational-domain policy may apply. SPF has no automatic parent fallback.
- For either negative DNS result, Cyden requires exactly one authority record, a structurally checked SOA for the queried name or an enclosing zone. This conservative rule can leave legitimate replies with extra authority records or no SOA inconclusive.
- Unknown means the lookup failed or the reply could not be interpreted reliably. Examples include timeouts, truncation, unsupported aliases, escaped TXT data and ambiguous negative answers. Retry before changing DNS.

## Before public use
Keep this version on loopback. The ten-check rolling minute limit is shared by all callers in one process. Public hosting requires reviewed HTTPS and origin settings, fair abuse controls, and verification of hosting and resolver privacy practices. See THREAT-MODEL.md.

## Scope
Enter a public ASCII domain without URL, port or email address. Internationalized names are deferred. Results describe one potentially cached resolver snapshot. Syntax checks are partial. No recursive SPF evaluation, sender verification, DKIM testing, DMARC inheritance or delivery simulation. See ROADMAP.md.
