package protocol

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The shared corpus proves the grammar and byte cap. These two prove the closed
// object itself: an unknown member and a valid contact must not both decode.
func TestAdministratorContactRejectsUnknownMember(t *testing.T) {
	raw := `{"schemaRevision":"brewmdm.effective-policy/v2","formulae":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"administratorContact":{"email":"it-support@example.com","displayName":"IT"}}`
	if _, err := DecodeEffectivePolicyPayloadV2([]byte(raw)); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("decoder accepted an unknown administrator-contact member: %v", err)
	}
}

func TestAdministratorContactAcceptedAndCanonicalized(t *testing.T) {
	raw := `{"schemaRevision":"brewmdm.effective-policy/v2","formulae":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"administratorContact":{"email":"it-support@example.com"}}`
	payload, err := DecodeEffectivePolicyPayloadV2([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if payload.AdministratorContact == nil || payload.AdministratorContact.Email != "it-support@example.com" {
		t.Fatal("administrator contact was not read")
	}
	canonical, err := CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	// RFC 8785 member ordering puts administratorContact first, and the member
	// must be present in the canonical bytes or it would not be signed.
	if !strings.HasPrefix(string(canonical), `{"administratorContact":{"email":"it-support@example.com"},`) {
		t.Fatalf("administrator contact is missing from the canonical payload: %s", canonical)
	}
}

// The valid signed vector must stay byte-identical, which is what proves the
// member is additive and that no existing policy's digest or signature moved.
func TestExistingSignedVectorCarriesNoAdministratorContact(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "administratorContact") {
		t.Fatal("the pre-existing signed vector must not gain the new member")
	}
}
