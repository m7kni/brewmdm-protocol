package catalogue

import "testing"

const (
	catalogueTestUserID    = "11111111-1111-4111-8111-111111111111"
	catalogueTestRequestID = "22222222-2222-4222-8222-222222222222"
	catalogueTestDeviceID  = "44444444-4444-4444-8444-444444444444"
)

func catalogueString(value string) *string { return &value }

func TestCatalogueEntryRejectsCaskSelfInstallAndUTF8Overflow(t *testing.T) {
	entry := CatalogueEntryV1{
		SchemaID: CatalogueEntryV1SchemaID, ProtocolVersion: 1,
		Identity: "homebrew/core/ripgrep", Kind: CataloguePackageKindV1Formula,
		DisplayName: "ripgrep", Required: false, SelfInstallable: true,
	}
	if !ValidCatalogueEntryV1(entry) {
		t.Fatal("valid formula entry was rejected")
	}
	entry.Kind = CataloguePackageKindV1Cask
	if ValidCatalogueEntryV1(entry) {
		t.Fatal("cask self-install was accepted")
	}
	entry.Kind = CataloguePackageKindV1Formula
	entry.DisplayName = string(make([]byte, CatalogueV1DisplayNameUTF8BytesMaximum+1))
	if ValidCatalogueEntryV1(entry) {
		t.Fatal("display name over UTF-8 byte bound was accepted")
	}
}

func TestCatalogueRequestEnforcesLifecycleAndDeviceLocalBounds(t *testing.T) {
	request := CatalogueRequestV1{
		SchemaID: CatalogueRequestV1SchemaID, ProtocolVersion: 1, RequestID: catalogueTestRequestID,
		Kind: CataloguePackageKindV1Formula, Identity: "homebrew/core/ripgrep",
		Creator:       CatalogueRequestCreatorV1{Kind: "console-user", UserID: catalogueString(catalogueTestUserID)},
		Justification: "Needed for repository searches.", State: CatalogueRequestStateV1Pending,
		CreatedAt: 1_700_000_000, StateChangedAt: 1_700_000_000,
	}
	if !ValidCatalogueRequestV1(request) {
		t.Fatal("valid pending request was rejected")
	}
	request.State = CatalogueRequestStateV1Approved
	if ValidCatalogueRequestV1(request) {
		t.Fatal("approved request without resolver and policy revision was accepted")
	}
	request.State = CatalogueRequestStateV1Pending
	request.Creator = CatalogueRequestCreatorV1{
		Kind: "device-self-service", DeviceID: catalogueString(catalogueTestDeviceID),
		LocalUser: &CatalogueLocalMacOSUserV1{Kind: "local-macos-user", UID: 0, AuditSessionID: 1},
	}
	if ValidCatalogueRequestV1(request) {
		t.Fatal("device-local user UID below bound was accepted")
	}
}
