# Protocol batch: inventory codec agreement

Frozen 2026-12-27. This cut aligns the strict inventory readers. It adds no fields or limits and does not change hash revisions or the canonical bytes of valid records.

- Homebrew inventory v2 requires a matching installed identity for every outdated formula and cask. A pinned formula's outdated entry must name one of its installed versions. The snapshot timestamp still requires a `Z` suffix and exactly three fractional digits.
- Device facts, custom attribute definitions and values (including `date-time` values), and Homebrew dependency edges use RFC 3339 with uppercase `T` and `Z`, or a numeric offset. A dot followed by decimal digits is optional after the seconds. The readers validate Gregorian dates and ordinary seconds, not leap seconds. For comparisons they keep nanosecond precision, truncating any further digits as Go does.
- Custom attribute `definitionId` uses the RFC UUID variant: the first hexadecimal digit of the fourth group is `8`, `9`, `a`, or `b`, case insensitive. There is no extra version-nibble restriction. The custom attributes schema states this rule for definitions and values.

Writers keep their existing field names, timestamp text and hash revisions. Senders using orphan records, mismatched pins, non-RFC UUID variants or malformed timestamps must correct their payloads before repinning. No other timestamp readers or consumer pins change in this cut.
