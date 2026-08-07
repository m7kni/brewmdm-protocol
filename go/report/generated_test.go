package report

import "testing"

func TestReportDefaultsRespectPublishedBounds(t *testing.T) {
	if ReportV1DefaultWindowSeconds > ReportV1MaximumWindowDays*24*60*60 {
		t.Fatal("default report window exceeds maximum window")
	}
	if ReportV1DefaultScheduleCadenceSeconds < ReportV1ScheduleCadenceMinimumSeconds {
		t.Fatal("default report cadence is below minimum")
	}
}
