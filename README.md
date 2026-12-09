# Alert Case Correlator

Groups offline alert evidence by asset and rule using event time.

AI-assisted portfolio project. The included input is fictional. This is an offline decision-support exercise, not a claim about production use or operational experience.

## Demo output

![Terminal output from the extended alert-case-correlator example](docs/terminal-preview.png)

Captured from the extended synthetic fixture. The [full JSON output](verification/extended.output.json) is clickable and copyable.

## Run

Python 3.9+; standard library only.

```sh
python3 main.py examples/demo.json
python3 -m unittest discover -v
```

## Data contract and review

Required fields: idle_seconds and alerts with event_id, timestamp, asset and rule. Input may be out of order. An idle gap strictly greater than the threshold splits a case. Duplicate IDs with identical evidence are ignored; conflicting duplicates reject the input. The demo returns two cases and one duplicate.

Inspect the JSON output before acting. The CLI does not connect to services, modify source data, or apply changes.

## Extended workflow

Run `python3 main.py examples/extended.json` to exercise source-independent rule families and late-event review.

| Field | Type | Behavior |
| --- | --- | --- |
| correlation.idle_seconds | positive integer | Gap greater than this splits a case |
| correlation.allowed_lateness_seconds | nonnegative integer | Bound against maximum event time already seen for the same asset and family |
| correlation.rule_families | object mapping rule to family strings | Unmapped rules form their own family |
| alerts[].event_id, asset, rule, source | strings | IDs deduplicate globally; contradictory evidence rejects the file |
| alerts[].timestamp, ingested_at | timezone-aware strings | Ordered by ingestion time, then event ID |
| alerts[].severity | enum | low, medium, high, critical |

Processing has three stages: deduplicate by evidence identity and earliest ingress; maintain per-family event-time high-water marks in ingress order; sort accepted evidence and sessionize by actual event time. The demo groups three observations across two rules and quarantines an arrival four minutes behind the watermark. Triage weight counts only maximum severity per independent source to avoid artificially inflating repeated-source volume. It is neither a calibrated threat score nor a substitute for analyst review. Case IDs use an anchor event, so batch recomputation with a different earliest accepted record can change the ID. Memory is O(n); sort is O(n log n).

## Reproduce the results

Run `python3 main.py examples/extended.json` to replay the extended case. Compare the output with [the captured result](verification/extended.output.json). Run `python3 verification/replay.py` to verify both fixtures against the captured output. The [verification record](verification/result.json) records fixture and output hashes.
