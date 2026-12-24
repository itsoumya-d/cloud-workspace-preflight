// Package evaluateobservability validates observability posture across pillars, retention, alerts, and agent audit. The Go version of `evaluate_observability` in `cloud_preflight/platform_observability.py`.
package evaluateobservability

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ErrEmptyManifest reports a missing or empty observability manifest.
var ErrEmptyManifest = errors.New("observability manifest must be a non-empty object")

// ErrInvalidServiceID reports a missing or blank service identifier.
var ErrInvalidServiceID = errors.New("service_id must be a non-empty string")

// ErrInvalidPillars reports missing or non-boolean pillar flags.
var ErrInvalidPillars = errors.New("pillars must contain boolean metrics, logs, traces, and dashboards")

// ErrInvalidRetention reports a missing or non-positive retention_days value.
var ErrInvalidRetention = errors.New("retention_days must be a positive integer")

// ErrInvalidErrorRate reports a missing or non-finite error_rate_alert_pct value.
var ErrInvalidErrorRate = errors.New("error_rate_alert_pct must be a finite number")

// ErrInvalidFlag reports a missing or non-boolean correlation or agent-audit flag.
var ErrInvalidFlag = errors.New("trace_correlation_enabled and agent_action_audit_enabled must be booleans")

// Pillars captures the four required observability pillars.
type Pillars struct {
	// Metrics indicates whether metric collection is enabled.
	Metrics *bool `json:"metrics"`
	// Logs indicates whether structured logging is enabled.
	Logs *bool `json:"logs"`
	// Traces indicates whether distributed tracing is enabled.
	Traces *bool `json:"traces"`
	// Dashboards indicates whether operational dashboards are configured.
	Dashboards *bool `json:"dashboards"`
}

// ObservabilitySpec describes the manifest fields evaluated by EvaluateObservability.
type ObservabilitySpec struct {
	// ServiceID identifies the service under review.
	ServiceID string `json:"service_id"`
	// Pillars contains the required metrics, logs, traces, and dashboards flags.
	Pillars *Pillars `json:"pillars"`
	// RetentionDays sets log and metric retention in days.
	RetentionDays *int64 `json:"retention_days"`
	// ErrorRateAlertPct sets the alert threshold percentage.
	ErrorRateAlertPct *float64 `json:"error_rate_alert_pct"`
	// TraceCorrelationEnabled indicates whether correlation IDs propagate end to end.
	TraceCorrelationEnabled *bool `json:"trace_correlation_enabled"`
	// AgentActionAuditEnabled indicates whether AI agent actions are audited.
	AgentActionAuditEnabled *bool `json:"agent_action_audit_enabled"`
}

// ObservabilityReport holds the aggregated validation outcome and findings.
type ObservabilityReport struct {
	// ServiceID is the trimmed identifier of the evaluated service.
	ServiceID string `json:"service_id"`
	// Passed is true when every checked control passed.
	Passed bool `json:"passed"`
	// Score is the percentage of passed controls rounded half to even.
	Score int64 `json:"score"`
	// CheckedControls is the total number of controls evaluated.
	CheckedControls int64 `json:"checked_controls"`
	// PassedControls is the number of controls that satisfied policy.
	PassedControls int64 `json:"passed_controls"`
	// MissingPillars lists required observability pillars that are disabled.
	MissingPillars []string `json:"missing_pillars"`
	// Findings lists human-readable messages for every failed control.
	Findings []string `json:"findings"`
}

func formatFloatLikePython(value float64) string {
	if value == math.Trunc(value) && math.Abs(value) < 1e15 {
		return fmt.Sprintf("%.1f", value)
	}
	return strconv.FormatFloat(value, 'g', -1, 64)
}

// EvaluateObservability validates a service observability manifest across required pillars, retention, alert threshold, tracing, and agent auditing.
func EvaluateObservability(spec *ObservabilitySpec) (ObservabilityReport, error) {
	if spec == nil {
		return ObservabilityReport{}, ErrEmptyManifest
	}
	serviceID := strings.TrimSpace(spec.ServiceID)
	if serviceID == "" {
		return ObservabilityReport{}, ErrInvalidServiceID
	}
	if spec.Pillars == nil {
		return ObservabilityReport{}, ErrInvalidPillars
	}

	required := []struct {
		name  string
		value *bool
	}{
		{name: "metrics", value: spec.Pillars.Metrics},
		{name: "logs", value: spec.Pillars.Logs},
		{name: "traces", value: spec.Pillars.Traces},
		{name: "dashboards", value: spec.Pillars.Dashboards},
	}

	missingPillars := []string{}
	findings := []string{}
	var checked int64
	var passedCount int64

	for _, pillar := range required {
		checked++
		if pillar.value == nil {
			return ObservabilityReport{}, ErrInvalidPillars
		}
		if *pillar.value {
			passedCount++
		} else {
			missingPillars = append(missingPillars, pillar.name)
			findings = append(findings, fmt.Sprintf("Missing observability pillar: %s.", pillar.name))
		}
	}

	checked++
	if spec.RetentionDays == nil || *spec.RetentionDays <= 0 {
		return ObservabilityReport{}, ErrInvalidRetention
	}
	if *spec.RetentionDays >= 30 {
		passedCount++
	} else {
		findings = append(findings, fmt.Sprintf("retention_days=%d is below minimum 30 days.", *spec.RetentionDays))
	}

	checked++
	if spec.ErrorRateAlertPct == nil || math.IsNaN(*spec.ErrorRateAlertPct) || math.IsInf(*spec.ErrorRateAlertPct, 0) {
		return ObservabilityReport{}, ErrInvalidErrorRate
	}
	if *spec.ErrorRateAlertPct > 0.0 && *spec.ErrorRateAlertPct <= 5.0 {
		passedCount++
	} else {
		findings = append(findings, fmt.Sprintf("error_rate_alert_pct=%s must be within (0, 5.0].", formatFloatLikePython(*spec.ErrorRateAlertPct)))
	}

	checked++
	if spec.TraceCorrelationEnabled == nil {
		return ObservabilityReport{}, ErrInvalidFlag
	}
	if *spec.TraceCorrelationEnabled {
		passedCount++
	} else {
		findings = append(findings, "trace_correlation_enabled must be true for end-to-end debugging.")
	}

	checked++
	if spec.AgentActionAuditEnabled == nil {
		return ObservabilityReport{}, ErrInvalidFlag
	}
	if *spec.AgentActionAuditEnabled {
		passedCount++
	} else {
		findings = append(findings, "agent_action_audit_enabled must be true to observe AI agent actions.")
	}

	score := int64(math.RoundToEven((float64(passedCount) / float64(checked)) * 100.0))
	return ObservabilityReport{
		ServiceID:       serviceID,
		Passed:          passedCount == checked,
		Score:           score,
		CheckedControls: checked,
		PassedControls:  passedCount,
		MissingPillars:  missingPillars,
		Findings:        findings,
	}, nil
}
