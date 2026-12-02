package enrollmentrecord_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentrecord"
)

type successorVectors struct {
	Valid []struct {
		Name                 string
		Initiation, Proposal struct{ Raw, BodyDigest string }
		Record               struct {
			Value enrollmentrecord.DeviceEnrollmentRecordV2
		}
	}
	Invalid []struct {
		Kind, Name, Raw string
		// Value is a typed record. JSON null or a missing member reads as the
		// zero value, which is what a typed field holds in its place.
		Value enrollmentrecord.DeviceEnrollmentRecordV2
	}
	Equality []struct {
		Name    string
		Equal   bool
		Claim   struct{ Platform, DeviceIdentityCustody string }
		Triples []enrollmentcommitment.CustodyTripleV2
	}
}

func readSuccessorVectors(t *testing.T) successorVectors {
	t.Helper()
	raw, err := os.ReadFile("../../vectors/valid/device-enrollment-successors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors successorVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

func TestCustodySuccessorVectors(t *testing.T) {
	vectors := readSuccessorVectors(t)
	for _, c := range vectors.Valid {
		t.Run(c.Name, func(t *testing.T) {
			i, ei := deviceauthv2.DecodeInteractiveClaimInitiationV3([]byte(c.Initiation.Raw))
			p, ep := enrollmentcommitment.DecodePlatformPrefixProposalV2([]byte(c.Proposal.Raw))
			if ei != nil || ep != nil {
				t.Fatalf("decode: initiation=%v proposal=%v", ei, ep)
			}
			if i.ProtocolVersion != 3 || i.Platform != c.Name || p.Platform != c.Name ||
				i.DeviceIdentityCustody != p.DeviceIdentityCustody {
				t.Fatal("custody changed between records")
			}
			if _, err := deviceauthv2.DecodeDeviceEnrollmentTransportV2([]byte(c.Initiation.Raw)); err == nil {
				t.Fatal("initiation v2 accepted v3")
			}
			if _, err := enrollmentcommitment.DecodePlatformPrefixProposal([]byte(c.Proposal.Raw)); err == nil {
				t.Fatal("proposal v1 accepted v2")
			}
			for _, proof := range []struct {
				raw, bodyDigest string
				digest          func([]byte) (string, error)
				limit           uint64
			}{
				{c.Initiation.Raw, c.Initiation.BodyDigest, deviceauthv2.InteractiveClaimInitiationBodyDigestV3, deviceauthv2.DeviceAuthenticationV2EnrollmentIngressBytes},
				{c.Proposal.Raw, c.Proposal.BodyDigest, enrollmentcommitment.PlatformPrefixProposalBodyDigestV2, enrollmentcommitment.DeviceEnrollmentCommitmentV1IngressBytes},
			} {
				got, err := proof.digest([]byte(proof.raw))
				if err != nil || got != proof.bodyDigest {
					t.Fatalf("original-byte digest = %q, %v; want %q", got, err, proof.bodyDigest)
				}
				changed, err := proof.digest(bytes.TrimSpace([]byte(proof.raw)))
				if err != nil || changed == got {
					t.Fatal("whitespace change did not change the digest")
				}
				padded := append([]byte(proof.raw), bytes.Repeat([]byte{' '}, int(proof.limit)-len(proof.raw))...)
				if _, err := proof.digest(padded); err != nil {
					t.Fatal("inherited ingress maximum refused", err)
				}
				if _, err := proof.digest(append(padded, ' ')); err == nil {
					t.Fatal("inherited ingress maximum plus one accepted")
				}
			}
		})
	}
	for _, c := range vectors.Invalid {
		if c.Kind == "record" {
			continue // TestDeviceEnrollmentRecordV2IsBuiltFromThePairTable
		}
		t.Run(c.Kind+"/"+c.Name, func(t *testing.T) {
			var err error
			switch c.Kind {
			case "initiation":
				_, err = deviceauthv2.InteractiveClaimInitiationBodyDigestV3([]byte(c.Raw))
			case "proposal":
				_, err = enrollmentcommitment.PlatformPrefixProposalBodyDigestV2([]byte(c.Raw))
			default:
				t.Fatalf("unknown vector kind %q", c.Kind)
			}
			if err == nil {
				t.Fatal("accepted invalid successor")
			}
		})
	}
}

// Record v2 is a typed value the server builds; it has no byte form and no
// byte bound. The class comes from the pair table and never from the caller.
func TestDeviceEnrollmentRecordV2IsBuiltFromThePairTable(t *testing.T) {
	vectors := readSuccessorVectors(t)
	for _, c := range vectors.Valid {
		t.Run(c.Name, func(t *testing.T) {
			i, err := deviceauthv2.DecodeInteractiveClaimInitiationV3([]byte(c.Initiation.Raw))
			if err != nil {
				t.Fatal(err)
			}
			built, err := enrollmentrecord.NewDeviceEnrollmentRecordV2(i.Platform, i.DeviceIdentityCustody)
			if err != nil || built != c.Record.Value {
				t.Fatalf("built %+v, %v; want %+v", built, err, c.Record.Value)
			}
			if err := c.Record.Value.Validate(); err != nil {
				t.Fatal("pair-table row refused", err)
			}
		})
	}
	records := 0
	for _, c := range vectors.Invalid {
		if c.Kind != "record" {
			continue
		}
		records++
		t.Run(c.Name, func(t *testing.T) {
			if err := c.Value.Validate(); err == nil {
				t.Fatalf("validated %+v", c.Value)
			}
			built, err := enrollmentrecord.NewDeviceEnrollmentRecordV2(c.Value.Platform, c.Value.DeviceIdentityCustody)
			// A valid pair still builds its exact row when only the stored class is invalid.
			for _, valid := range vectors.Valid {
				want := valid.Record.Value
				if want.Platform == c.Value.Platform && want.DeviceIdentityCustody == c.Value.DeviceIdentityCustody {
					if err != nil || built != want {
						t.Fatalf("built %+v, %v; want %+v", built, err, want)
					}
					return
				}
			}
			if err == nil {
				t.Fatalf("builder accepted an invalid pair and returned %+v", built)
			}
		})
	}
	if records == 0 {
		t.Fatal("no record refusal vectors")
	}
}

// Every record below is checked against the retained claim. A record that is
// valid by itself but names the other platform must still be refused.
func TestCustodyEqualityVectors(t *testing.T) {
	equal, refused := 0, 0
	for _, c := range readSuccessorVectors(t).Equality {
		t.Run(c.Name, func(t *testing.T) {
			err := enrollmentcommitment.RequireEqualCustodyV2(c.Claim.Platform, c.Claim.DeviceIdentityCustody, c.Triples...)
			if (err == nil) != c.Equal {
				t.Fatalf("equality = %v, want %t", err, c.Equal)
			}
		})
		if c.Equal {
			equal++
		} else {
			refused++
		}
	}
	if equal == 0 || refused == 0 {
		t.Fatalf("equality vectors: %d equal, %d refused", equal, refused)
	}
}
