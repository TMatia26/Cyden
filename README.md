# Cyden
Free, independent cybersecurity visibility for small businesses working with outsourced IT. Share findings with your provider. No result establishes security or compliance.

## Local use
With Node.js 26 (tested on 26.15.0), run `node --test`, then `node server.mjs`. Open http://127.0.0.1:3000 and stop with Ctrl+C. No install or build required. Tests use mocked DNS and local HTTP. Submitting sends the domain and _dmarc name to Google Public DNS over HTTPS. The resolver can observe and retain requests. Passive public SPF and DMARC lookups require no ownership confirmation. Future intrusive or internal assessments require explicit authorization.

## Design
Static browser assets call POST /api/check with `{"domain":"example.com"}`. server.mjs serves an explicit file list and enforces request controls. dns.mjs retrieves TXT answers from a fixed HTTPS origin. assess.mjs normalizes ASCII names and interprets evidence without I/O. One Node process avoids a Python bridge, database, build chain and runtime AI. A free Node web host with outbound HTTPS could run this design after the safeguards in THREAT-MODEL.md.

## Scope
Enter a public ASCII domain without URL, port or email address. Internationalized names are deferred. Results describe one potentially cached resolver snapshot. Syntax checks are partial. No recursive SPF evaluation, sender verification, DKIM testing, DMARC inheritance or delivery simulation. See ROADMAP.md.
