package protocol

import (
	"encoding/json"
	"fmt"
	"testing"
)

// BenchmarkDecodeHomebrewInventorySnapshotV2 measures the strict v2 decoder and
// each of its stages. The stages add up to the decode, so they show which
// repeated pass is worth removing.
func BenchmarkDecodeHomebrewInventorySnapshotV2(b *testing.B) {
	for _, packages := range []int{200, 2000} {
		snapshot := benchmarkInventorySnapshotV2(b, packages)
		raw, err := json.Marshal(snapshot)
		if err != nil {
			b.Fatal(err)
		}
		for _, stage := range []struct {
			name string
			run  func() error
		}{
			{"decode", func() error { _, err := DecodeHomebrewInventorySnapshotV2(raw); return err }},
			{"stage=preflight", func() error {
				p := jsonPreflight{raw: raw, maximumNodes: homebrewInventoryAggregateJSONNodes, maximumDepth: homebrewInventoryNestingDepth}
				return p.run()
			}},
			{"stage=shape", func() error { return requireHomebrewSnapshotV2Shape(raw) }},
			{"stage=typed", func() error { return json.Unmarshal(raw, new(HomebrewInventorySnapshotV2)) }},
			{"stage=verify", func() error { return VerifyHomebrewInventorySnapshotV2(snapshot) }},
		} {
			b.Run(fmt.Sprintf("packages=%d/%s", packages, stage.name), func(b *testing.B) {
				b.SetBytes(int64(len(raw)))
				b.ReportAllocs()
				for b.Loop() {
					if err := stage.run(); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// benchmarkInventorySnapshotV2 builds a valid snapshot of synthetic formulae.
// One in ten is outdated and each has catalogue metadata.
func benchmarkInventorySnapshotV2(b *testing.B, packages int) HomebrewInventorySnapshotV2 {
	b.Helper()
	text := func(value string) *string { return &value }
	content := HomebrewInventoryContentV2{
		HashRevision: homebrewInventoryHashRevisionV2,
		Installed: HomebrewInventoryContentV1{
			HashRevision: homebrewInventoryHashRevisionV1,
			SourceFormat: "homebrew-info-json-v2",
			Casks:        []HomebrewInventoryCaskV1{},
		},
		Outdated: HomebrewInventoryOutdatedProjectionV2{
			SourceFormat: "homebrew-outdated-json-v2",
			Formulae:     []HomebrewInventoryOutdatedRecordV2{},
			Casks:        []HomebrewInventoryOutdatedRecordV2{},
		},
	}
	for index := range packages {
		token := fmt.Sprintf("example-%05d", index)
		outdated := index%10 == 0
		identity := HomebrewInventoryIdentityV1{
			Kind: HomebrewInventoryPackageKindV1Formula, Tap: text("homebrew/core"), Token: token,
		}
		content.Installed.Formulae = append(content.Installed.Formulae, HomebrewInventoryFormulaV1{
			Identity:      identity,
			Installed:     []HomebrewInventoryInstalledVersionV1{{Version: "1.2.3", InstalledOnRequest: index%4 == 0}},
			LinkedVersion: text("1.2.3"),
			Outdated:      outdated,
			License:       text("Apache-2.0"),
		})
		if outdated {
			content.Outdated.Formulae = append(content.Outdated.Formulae, HomebrewInventoryOutdatedRecordV2{
				Identity: identity, InstalledVersions: []string{"1.2.3"}, CurrentVersion: "1.2.4",
			})
		}
		content.CatalogueMetadata = append(content.CatalogueMetadata, HomebrewInventoryCatalogueMetadataEntryV2{
			Kind:             HomebrewInventoryPackageKindV1Formula,
			Identity:         "homebrew/core/" + token,
			DisplayName:      token,
			Description:      text("Synthetic package used to measure the inventory decoder"),
			Homepage:         text("https://example.com/" + token),
			AvailableVersion: text("1.2.4"),
			Availability: HomebrewInventoryCatalogueAvailabilityV2{
				Platform: "macos", Architecture: "arm64", Status: "bottle", BottleTag: text("arm64_tahoe"),
			},
		})
	}
	hash, err := HashHomebrewInventoryContentV2(content)
	if err != nil {
		b.Fatal(err)
	}
	return HomebrewInventorySnapshotV2{
		CollectedAt:           "2026-01-01T00:00:00.000Z",
		AgentVersion:          "1.0.0",
		EndpointUpdateVariant: EndpointUpdateVariantV1Test,
		SourceVersions:        HomebrewInventorySourceVersionsV1{HomebrewVersion: "6.0.0"},
		Content:               content,
		ContentHash:           hash,
	}
}
