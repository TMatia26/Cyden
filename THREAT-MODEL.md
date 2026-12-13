# Initial threat model
Protect network boundaries, domain privacy, capacity and report accuracy.
- Passive public SPF and DMARC lookups require no ownership assertion. Disclose the resolver and public records before submission. Anyone with local access can submit a public domain. This grants no permission for further testing.
- Future intrusive or internal assessments must use a separate server-side authorization check tied to the target and assessment scope before any probe. Never infer permission from a DNS lookup or a client-supplied flag.
- Hostile pages could trigger queries. Bind loopback, check Host and browser Origin and require JSON. These controls do not authenticate local clients.
- Prevent SSRF and target rebinding by sending encoded questions only to a fixed TLS resolver. Never connect to returned addresses or follow redirects. The resolver and local trust store remain dependencies.
- Hostile TXT values can inject markup or mislead. Bound bytes, filter types, render with textContent and enforce CSP. A compromised resolver can still mislead.
- Cap sockets, time, request and response sizes and global rate. Local callers can exhaust quotas. Before hosting add edge limits and shared quotas across replicas. Review proxy configuration and platform logs.
- No database, analytics or query logs. Browser state and resolver caches can retain evidence. Do not submit private names.
- Future HTTPS checks require isolated egress, rejection of all non-public IPv4/IPv6 addresses including mapped and metadata ranges, validation of every answer, address pinning with original TLS identity, peer checks, no redirects and strict header/time limits. Block arbitrary ports and body collection.
