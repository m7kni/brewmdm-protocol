package endpointsecret

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWave19DeliveryAndReceiptAreStrict(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-secret-delivery-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeDeliveryV1(valid); err != nil {
		t.Fatalf("valid vector: %v", err)
	}
	deliveryWithPath := []byte(`{"schemaId":"urn:brewmdm:protocol:endpoint-secret-delivery:v1","protocolVersion":1,"operationId":"11111111-1111-4111-8111-111111111111","deliveryAttemptId":"22222222-2222-4222-8222-222222222222","offerDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","deliveryId":"33333333-3333-4333-8333-333333333333","bindings":[{"secretId":"44444444-4444-4444-8444-444444444444","revisionId":"55555555-5555-4555-8555-555555555555","environmentVariableName":"BREWMDM_TEST_MARKER","wrappedValue":"synthetic-marker","path":"/tmp/value"}]}`)
	if _, err := DecodeDeliveryV1(deliveryWithPath); err == nil {
		t.Fatal("delivery accepted a filesystem path")
	}

	receiptWithValue := []byte(`{"schemaId":"urn:brewmdm:protocol:endpoint-secret-receipt:v1","protocolVersion":1,"operationId":"11111111-1111-4111-8111-111111111111","deliveryAttemptId":"22222222-2222-4222-8222-222222222222","offerDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","deliveryId":"33333333-3333-4333-8333-333333333333","bindings":[{"secretId":"44444444-4444-4444-8444-444444444444","revisionId":"55555555-5555-4555-8555-555555555555","environmentVariableName":"BREWMDM_TEST_MARKER","wrappedValue":"synthetic-marker"}],"acceptedAt":1786489200}`)
	if _, err := DecodeReceiptV1(receiptWithValue); err == nil {
		t.Fatal("receipt accepted secret material")
	}
}
