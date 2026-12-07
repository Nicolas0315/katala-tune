# Saved baseline findings acceptance receipt

Scope: Issue #34, acceptance items 1 and 3 at the findings level. Builds on the merged retention backend (PR #98) and the saved-baseline reader (PR #103). This slice does not close Issue #34.

## Delivered behavior

- `lib/baseline-findings.js` and `tune_core::baseline_findings` turn the cpu/mem/commit saved-baseline reports into findings. Both share one mapping. They are wired into analysis enrichment: `enrich` in main.js and `Engine::enrich` in tune-core.
- A finding appears only when the report state is `elevated`, `rising` or `elevated_and_rising`:

| Finding id | Severity | When |
| --- | --- | --- |
| `baseline-cpu` | info | Elevated only. CPU has no trend assessment, so a CPU `rising` report is rejected. |
| `baseline-mem` | info / warn | warn when rising, or rising and elevated; info when only elevated. `rising` is a growing gap from the time-slot median, not proof that usage itself grew (flat usage against a falling baseline also widens the gap), so the title says the gap is widening and the advice asks to check the usage trend before suspecting a leak. |
| `baseline-commit` | info / warn | Same as `baseline-mem`. |

- No finding is produced in any of these cases:
  - `insufficient` or `within_baseline` (immature baseline: too few history hours or days, poor recent, profile or endpoint coverage).
  - Malformed or partial reports.
  - An unreadable or missing store, or another node's data.
  - A metric whose read throws (the analysis itself does not fail).
- The detail text names the evidence: the elevated-hour count, the change and slope of the residual in percentage points, and the length of the history compared. The structured `baseline` field repeats the raw values.
- Reading never writes: `total_changes` is unchanged in both languages.
- Nothing runs automatically. The advice only suggests what to check.

## Deterministic evidence

Shared fixture: `crates/tune-core/tests/fixtures/baseline-findings.json`. The clock is fixed at 2026-10-26 12:30 UTC, and all databases are synthetic and in memory.

| Check | Result |
| --- | --- |
| Report cases | 7 literal cases. JS (`test/baseline-findings.test.js`) and Rust (`tests/baseline_findings.rs`) both equal the same expected findings, including text and rounding: normal, info, warn, both, ordering, CPU-rising rejected, malformed. |
| Saved time series | 7 scenarios over 27 days of hourly history plus 24 recent hours: flat (none), step up (elevated), slow ramp (rising), steep ramp (elevated and rising), 4-day history (withheld), missing recent hours (withheld), flat usage against a history whose time-of-day profile falls (rising, titled as a widening gap rather than growth). Same results in JS and Rust. |
| DB path vs pure path | The Rust findings read from the DB equal the pure mapping of the same reports. |
| Failure paths | An unreadable store, another node, an empty node id or a dropped history table gives no finding. |

Not covered here:
- Item 2 (long-term capacity): covered by PR #98 retention tests.
- Item 4: the event overlay on the time-series screen, and its screen-check record, remain open.
