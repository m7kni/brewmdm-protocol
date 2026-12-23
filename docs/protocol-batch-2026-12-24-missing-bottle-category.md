---
kind: reference
reader: integrator
---

# A failure category for a missing bottle

This cut adds one value, `failure-missing-bottle`, to the categories of the operation output summary v1. It is a minor release, `4.1.0`: every summary that was valid stays valid, with the same bytes.

## Why

A managed install or upgrade of a formula needs a bottle for the endpoint. When there is none, the endpoint could only report `failure-generic`, which does not tell an administrator what to do.

## Meaning

`failure-missing-bottle` says that Homebrew refused the operation because the formula has no bottle for this endpoint. An endpoint sends it only when Homebrew said so. It never infers it from a catalogue or from another failure. It takes the place of `failure-generic` for that run.

## Telling an endpoint that the server accepts it

The category list is closed, so a server that does not know a value refuses the whole summary. A server that accepts this category therefore says so on its response to `POST /agent/v1/operations/poll` and on the upgrade response of `GET /agent/v1/operations/stream`:

```
BrewMDM-Output-Categories: failure-missing-bottle
```

The value is a comma-separated list, so later categories can join it. An endpoint sends `failure-missing-bottle` only after one of those responses named it, and otherwise reports `failure-generic`. An endpoint that does not read the header is unaffected, and so is a server that never sends it.

A consumer adopts this revision before it sends the header.
