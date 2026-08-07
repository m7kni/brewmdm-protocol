package report

import "testing"

func TestReportDefaultsRespectPublishedBounds(t *testing.T) {
	if ReportV1MaximumWindowSeconds == 0 {
		t.Fatal("maximum report window must be positive")
	}
	if ReportV1DefaultWindowSeconds > ReportV1MaximumWindowSeconds {
		t.Fatal("default report window exceeds maximum window")
	}
	if ReportV1DefaultScheduleCadenceSeconds < ReportV1ScheduleCadenceMinimumSeconds {
		t.Fatal("default report cadence is below minimum")
	}
}
