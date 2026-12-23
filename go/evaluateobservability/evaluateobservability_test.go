package evaluateobservability

import (
	"errors"
	"math"
	"testing"
)

func boolPtr(v bool) *bool        { return &v }
func intPtr(v int64) *int64       { return &v }
func floatPtr(v float64) *float64 { return &v }

func baseSpec() *ObservabilitySpec {
	return &ObservabilitySpec{
		ServiceID: "payments-api",
		Pillars: &Pillars{
			Metrics:    boolPtr(true),
			Logs:       boolPtr(true),
			Traces:     boolPtr(true),
			Dashboards: boolPtr(true),
		},
		RetentionDays:           intPtr(30),
		ErrorRateAlertPct:       floatPtr(5.0),
		TraceCorrelationEnabled: boolPtr(true),
		AgentActionAuditEnabled: boolPtr(true),
	}
}

func TestNormalPassingManifestScores100(t *testing.T) {
	report, err := EvaluateObservability(baseSpec())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !report.Passed || report.Score != 100 || report.CheckedControls != 8 || report.PassedControls != 8 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(report.MissingPillars) != 0 || len(report.Findings) != 0 {
		t.Fatalf("expected empty findings and missing pillars, got %+v", report)
	}
}

func TestEmptyManifestAndServiceIDRejected(t *testing.T) {
	if _, err := EvaluateObservability(nil); !errors.Is(err, ErrEmptyManifest) {
		t.Fatalf("expected ErrEmptyManifest, got %v", err)
	}
	spec := baseSpec()
	spec.ServiceID = "   "
	if _, err := EvaluateObservability(spec); !errors.Is(err, ErrInvalidServiceID) {
		t.Fatalf("expected ErrInvalidServiceID, got %v", err)
	}
}

func TestInvalidMissingPillarAndNonFiniteErrorRate(t *testing.T) {
	spec := baseSpec()
	spec.Pillars.Dashboards = nil
	if _, err := EvaluateObservability(spec); !errors.Is(err, ErrInvalidPillars) {
		t.Fatalf("expected ErrInvalidPillars, got %v", err)
	}
	spec2 := baseSpec()
	spec2.ErrorRateAlertPct = floatPtr(math.NaN())
	if _, err := EvaluateObservability(spec2); !errors.Is(err, ErrInvalidErrorRate) {
		t.Fatalf("expected ErrInvalidErrorRate, got %v", err)
	}
}

func TestNegativeAndZeroRetentionRejected(t *testing.T) {
	for _, days := range []int64{0, -1, -30} {
		spec := baseSpec()
		spec.RetentionDays = intPtr(days)
		if _, err := EvaluateObservability(spec); !errors.Is(err, ErrInvalidRetention) {
			t.Fatalf("retention_days=%d: expected ErrInvalidRetention, got %v", days, err)
		}
	}
}

func TestLimitBoundariesForRetentionAndErrorRate(t *testing.T) {
	spec := baseSpec()
	spec.RetentionDays = intPtr(29)
	spec.ErrorRateAlertPct = floatPtr(5.01)
	report, err := EvaluateObservability(spec)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Passed || report.PassedControls != 6 || report.Score != 75 {
		t.Fatalf("unexpected boundary report: %+v", report)
	}
	if len(report.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %v", report.Findings)
	}
}

func TestZeroErrorRateFailsControlAndUnicodeServiceIDTrims(t *testing.T) {
	spec := baseSpec()
	spec.ServiceID = "  tāmaki-λ  "
	spec.ErrorRateAlertPct = floatPtr(0.0)
	report, err := EvaluateObservability(spec)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.ServiceID != "tāmaki-λ" {
		t.Fatalf("expected trimmed unicode service_id, got %q", report.ServiceID)
	}
	if report.Passed || report.PassedControls != 7 || report.Score != 88 {
		t.Fatalf("expected 7/8 score 88, got %+v", report)
	}
}

func TestRoundHalfToEvenMatchesPython(t *testing.T) {
	spec := baseSpec()
	spec.Pillars.Traces = boolPtr(false)
	spec.ErrorRateAlertPct = floatPtr(6.5)
	spec.AgentActionAuditEnabled = boolPtr(false)
	report, err := EvaluateObservability(spec)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.PassedControls != 5 || report.Score != 62 {
		t.Fatalf("expected 5/8 score 62 (round-half-to-even), got %+v", report)
	}
}
