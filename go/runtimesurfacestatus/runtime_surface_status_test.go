package runtimesurfacestatus

import "testing"

func TestReportedAtRejectsNull(t *testing.T) {
	raw := `{"schemaId":"` + RuntimeSurfaceStatusSchemaIDV1 + `","protocolVersion":1,` +
		`"state":"surfaces-ready","reportedAtUnixMilliseconds":null}`
	if _, err := DecodeStatusV1([]byte(raw)); err == nil {
		t.Fatal("accepted null reportedAtUnixMilliseconds")
	}
}
