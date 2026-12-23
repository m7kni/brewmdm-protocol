package catalogue

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// The shared vector must survive each generated v3 model with no member lost.
func TestManagedCatalogueV3VectorsRoundTrip(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/managed-catalogue-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors map[string]json.RawMessage
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	page := &ManagedCatalogueQueryResponseV3{}
	for name, model := range map[string]any{
		"queryRequest":          &ManagedCatalogueQueryRequestV3{},
		"queryResponse":         page,
		"storeSelectionRequest": &ManagedCatalogueStoreSelectionRequestV3{},
		"storeSelectionResult":  &ManagedCatalogueStoreSelectionResultV3{},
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
	if len(page.StoreItems) != 2 || page.StoreItems[0].Request == nil ||
		page.StoreItems[0].Request.Source != ManagedCatalogueStoreSourceV3LicensedStore || page.StoreItems[1].Request != nil {
		t.Errorf("store items = %+v", page.StoreItems)
	}
	if CatalogueV1ManagedAppStoreIDUTF8BytesMaximum != 20 || CatalogueV1ManagedPageV3ResponseBytesMaximum != 4194304 {
		t.Error("generated limits do not match the v3 bounds")
	}
}
