# Notes: evaluateobservability

Standard-library Go port of `evaluate_observability` that validates service observability manifests across required pillars, log retention, alert threshold, trace correlation, and AI agent auditing.

## Design decisions

1. Pointer fields on `ObservabilitySpec` and `Pillars` distinguish omitted JSON fields from zero values (`false`, `0`, `0.0`), so missing required keys return sentinel errors instead of silently failing controls.
2. `math.RoundToEven` calculates `Score` to match Python's banker's rounding (`5/8 * 100 = 62.5 -> 62`, `7/8 * 100 = 87.5 -> 88`) instead of rounding halves away from zero.
3. `MissingPillars` and `Findings` are initialized as empty non-nil slices so JSON serialization emits `[]` rather than `null`, matching the Python tuple output.

## Interviewer questions

1. Q: Why use pointer fields instead of plain `bool` and `int64` on `ObservabilitySpec`?
   A: In Go, missing JSON fields decode to zero values. Pointer fields let the validator reject omitted required keys explicitly while still treating explicit `false` or `0.0` as control evaluations.
2. Q: How do you guarantee score parity with Python on fractional percentages?
   A: Out of eight controls, odd counts produce `.5` percentages. Using `math.RoundToEven` applies round-half-to-even just like Python's `round()`.
3. Q: What happens when `error_rate_alert_pct` is `0.0` versus negative or `NaN`?
   A: `NaN` and infinity return `ErrInvalidErrorRate`, while finite `0.0` or values above `5.0` are accepted as input and recorded as a failed control finding matching `(0, 5.0]`.
