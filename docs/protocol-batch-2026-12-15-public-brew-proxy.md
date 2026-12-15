# Protocol batch: public Brew Configuration proxy settings

Brew Configuration v3 can carry a fixed, credential-free proxy configuration for managed Homebrew. The wire contract does not change the daemon's own networking or grant any operation authority.

## Document and bounds

`brewmdm.brew-configuration/v3` adds a required, non-empty `proxy` object to the existing `revision`, `issuedAt` and `settings` fields. The revision, timestamp and setting vocabulary retain the v2 rules. The closed object has four optional, case-sensitive string fields: `https_proxy`, `http_proxy`, `all_proxy` and `no_proxy`. An omitted key is unset. Empty `no_proxy` is an explicit value, distinct from omission. A document without a proxy block remains a v1 or v2 document; a v3 reader does not fall back to either revision.

The new [limits file](https://github.com/m7kni/brewmdm-protocol/blob/main/schema/brew-configuration-v3-limits.v1.json) owns proxy bounds. The byte, depth, node, revision and setting limits are inherited from v2. The JSON Schema checks the parsed shape and lexical form. The strict codecs also check the port range, DNS and address syntax and bypass prefix lengths. They reject duplicate decoded member names, non-canonical JSON integers, aliases, unknown fields and nulls before typed decoding can erase a distinction.

## Literal forms

- `http_proxy` and `https_proxy` accept `http://` or `https://`; `all_proxy` also accepts `socks5://` or `socks5h://`. The key names the destination traffic; the scheme names the proxy transport.
- The URI must contain only the scheme, a fixed host and an explicit unsigned decimal port without leading zeroes. A host is an ASCII DNS name, a dotted-decimal IPv4 address or bracketed IPv6. There is no path (including `/`), query, fragment, zone identifier, whitespace, escape or userinfo. This rejects both empty userinfo and percent-encoded userinfo without stripping or repairing the value.
- `no_proxy` is empty, `*` alone, or a comma-separated list of DNS names or suffixes (a leading dot is allowed), literal addresses or literal address prefixes. IPv6 here is unbracketed. Prefix lengths are unsigned decimal without redundant leading zeroes. Empty list entries, mixed wildcards, brackets, zones, ports and whitespace are not accepted.

These are static checks of written values, not evidence about resolution, routing, egress or Homebrew behaviour. Strings are preserved as written. No secret reference, authenticated proxy, configuration discovery, URL fetch, or environment change is defined here.

## Source bytes and adoption

The existing acknowledgement hashes the exact configuration bytes delivered to the endpoint. Keep those bytes for that digest; do not decode and re-encode first. The public encoders produce valid documents, not a cross-language canonical digest format. V1 and v2 schemas and codecs retain their existing behaviour. This batch does not change Effective Policy, operation admissions or receipts.

The Go and TypeScript bindings are for control-plane authoring and delivery; the Swift binding is for the macOS reader. No consumer use is added here. A consumer repin proves compilation, not authoring or launch behaviour. Do not deliver v3 to a target until its deployed reader is eligible. Agent core and the Linux agent have no Brew Configuration reader change in this batch. Publication, pins and runtime verification are separate work.
