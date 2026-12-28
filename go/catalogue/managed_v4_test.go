package catalogue

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// The shared vector must survive each generated v4 model with no member lost.
func TestManagedCatalogueV4VectorsRoundTrip(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/managed-catalogue-v4.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors map[string]json.RawMessage
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	page := &ManagedCatalogueQueryResponseV4{}
	for name, model := range map[string]any{
		"queryRequest":  &ManagedCatalogueQueryRequestV4{},
		"queryResponse": page,
	} {
		decoder := json.NewDecoder(bytes.NewReader(vectors[name]))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(model); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		encoded, err := json.Marshal(model)
		if err != nil {
			t.Fatal(err)
		}
		var want, got any
		if json.Unmarshal(vectors[name], &want) != nil || json.Unmarshal(encoded, &got) != nil || !reflect.DeepEqual(want, got) {
			t.Errorf("%s changed: %s", name, encoded)
		}
	}
	if len(page.Items) != 2 || len(page.StoreItems) != 2 {
		t.Fatalf("page = %+v", page)
	}
	outdated, absent := page.Items[0], page.Items[1]
	if outdated.InstallState != ManagedCatalogueInstallStateV4UpdateAvailable || outdated.InstalledVersion == nil || *outdated.InstalledVersion != "2.0" {
		t.Errorf("outdated package = %+v", outdated)
	}
	if absent.InstallState != ManagedCatalogueInstallStateV4NotInstalled || absent.InstalledVersion != nil {
		t.Errorf("absent package = %+v", absent)
	}
	unknown, current := page.StoreItems[0], page.StoreItems[1]
	if unknown.InstallState != ManagedCatalogueInstallStateV4Unknown || unknown.InstalledVersion != nil {
		t.Errorf("unknown store item = %+v", unknown)
	}
	if current.InstallState != ManagedCatalogueInstallStateV4UpToDate || current.InstalledVersion == nil || *current.InstalledVersion != "3.4" {
		t.Errorf("current store item = %+v", current)
	}
	if CatalogueV1ManagedPageV4ResponseBytesMaximum != 4194304 {
		t.Error("generated limits do not match the v4 bounds")
	}
}
