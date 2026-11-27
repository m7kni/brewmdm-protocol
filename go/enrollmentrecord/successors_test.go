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

func TestCustodySuccessorVectors(t *testing.T) {
	type input struct{ Raw, BodyDigest string }
	var vectors struct {
		Valid []struct {
			Name                         string
			Initiation, Record, Proposal input
		}
		Invalid []struct{ Kind, Name, Raw string }
	}
	raw, err := os.ReadFile("../../vectors/valid/device-enrollment-successors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, c := range vectors.Valid {
		t.Run(c.Name, func(t *testing.T) {
			i, ei := deviceauthv2.DecodeInteractiveClaimInitiationV3([]byte(c.Initiation.Raw))
			r, er := enrollmentrecord.DecodeDeviceEnrollmentRecordV2([]byte(c.Record.Raw))
			p, ep := enrollmentcommitment.DecodePlatformPrefixProposalV2([]byte(c.Proposal.Raw))
			if ei != nil || er != nil || ep != nil {
				t.Fatalf("decode: initiation=%v record=%v proposal=%v", ei, er, ep)
			}
			if i.ProtocolVersion != 3 || i.Platform != c.Name || r.Platform != c.Name || p.Platform != c.Name ||
				i.DeviceIdentityCustody != r.DeviceIdentityCustody || i.DeviceIdentityCustody != p.DeviceIdentityCustody ||
				r.DeviceIdentityCustodyClass != "software-unattested" {
				t.Fatal("custody changed between records")
			}
			if _, err := deviceauthv2.DecodeDeviceEnrollmentTransportV2([]byte(c.Initiation.Raw)); err == nil {
				t.Fatal("initiation v2 accepted v3")
			}
			if _, err := enrollmentcommitment.DecodePlatformPrefixProposal([]byte(c.Proposal.Raw)); err == nil {
				t.Fatal("proposal v1 accepted v2")
			}
			for _, proof := range []struct {
				input
				digest func([]byte) (string, error)
				limit  uint64
			}{
				{c.Initiation, deviceauthv2.InteractiveClaimInitiationBodyDigestV3, deviceauthv2.DeviceAuthenticationV2EnrollmentIngressBytes},
				{c.Proposal, enrollmentcommitment.PlatformPrefixProposalBodyDigestV2, enrollmentcommitment.DeviceEnrollmentCommitmentV1IngressBytes},
			} {
				got, err := proof.digest([]byte(proof.Raw))
				if err != nil || got != proof.BodyDigest {
					t.Fatalf("original-byte digest = %q, %v; want %q", got, err, proof.BodyDigest)
				}
				changed, err := proof.digest(bytes.TrimSpace([]byte(proof.Raw)))
				if err != nil || changed == got {
					t.Fatal("whitespace change did not change the digest")
				}
				padded := append([]byte(proof.Raw), bytes.Repeat([]byte{' '}, int(proof.limit)-len(proof.Raw))...)
				if _, err := proof.digest(padded); err != nil {
					t.Fatal("inherited ingress maximum refused", err)
				}
				if _, err := proof.digest(append(padded, ' ')); err == nil {
					t.Fatal("inherited ingress maximum plus one accepted")
				}
			}
			paddedRecord := append([]byte(c.Record.Raw), bytes.Repeat([]byte{' '}, int(deviceauthv2.DeviceAuthenticationV2EnrollmentIngressBytes)-len(c.Record.Raw))...)
			if _, err := enrollmentrecord.DecodeDeviceEnrollmentRecordV2(paddedRecord); err != nil {
				t.Fatal("record ingress maximum refused", err)
			}
			if _, err := enrollmentrecord.DecodeDeviceEnrollmentRecordV2(append(paddedRecord, ' ')); err == nil {
				t.Fatal("record ingress maximum plus one accepted")
			}
		})
	}
	for _, c := range vectors.Invalid {
		t.Run(c.Kind+"/"+c.Name, func(t *testing.T) {
			var err error
			switch c.Kind {
			case "initiation":
				_, err = deviceauthv2.InteractiveClaimInitiationBodyDigestV3([]byte(c.Raw))
			case "record":
				_, err = enrollmentrecord.DecodeDeviceEnrollmentRecordV2([]byte(c.Raw))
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
