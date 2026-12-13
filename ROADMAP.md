# Roadmap
1. Current slice covers direct SPF and DMARC evidence, owner guidance and mocked tests.
2. Expand fixtures for SPF mechanisms, macros and DMARC tags. Review inherited policy discovery and public suffix handling before reporting effective policy. Test keyboard and screen reader access.
3. Add DNSSEC evidence from a validating resolver. Never infer unsigned status solely from a missing flag.
4. Review outbound isolation. Add HTTPS on port 443, certificate trust, hostname and expiry, then bounded header inspection. Use mock transports before authorized integration.
5. Review privacy disclosures, abuse controls and platform limits before requesting deployment approval.
