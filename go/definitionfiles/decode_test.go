package definitionfiles

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

const (
	receiptRecord = "definitionFileReceipt"
	pageRecord    = "definitionFileScopePage"
)

var decoders = map[string]func([]byte) (any, error){
	receiptRecord: func(raw []byte) (any, error) { return DecodeDefinitionFileReceiptV1(raw) },
	pageRecord:    func(raw []byte) (any, error) { return DecodeDefinitionFileScopePageV1(raw) },
}

type mutation struct {
	ID, Record string
	Path       []any
	Value      json.RawMessage // Absent removes a member; explicit JSON null sets it.
}

type rawEdit struct {
	ID, Record, Find, PrependHex, AppendHex string
	Replace, ReplaceHex                     *string
	Accept                                  bool
}

type corpus struct {
	Valid                                          map[string]json.RawMessage
	ValidMembers, InvalidMembers, InvalidSemantics []mutation
	Raw                                            []rawEdit
}

func readCorpus(t *testing.T) corpus {
	t.Helper()
	raw, err := os.ReadFile("../../vectors/definition-files-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors corpus
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Valid) != len(decoders) || len(vectors.ValidMembers) == 0 || len(vectors.InvalidMembers) == 0 ||
		len(vectors.InvalidSemantics) == 0 || len(vectors.Raw) == 0 {
		t.Fatal("incomplete definition file corpus")
	}
	return vectors
}

func TestDefinitionFilesSharedRecords(t *testing.T) {
	vectors := readCorpus(t)
	for record, seed := range vectors.Valid {
		t.Run(record, func(t *testing.T) { expectRecord(t, record, seed, seed) })
	}
	for _, entry := range vectors.ValidMembers {
		t.Run(entry.ID, func(t *testing.T) {
			raw := mutate(t, vectors.Valid[entry.Record], entry.Path, entry.Value)
			expectRecord(t, entry.Record, raw, raw)
		})
	}
}

func TestDefinitionFilesSharedRefusals(t *testing.T) {
	vectors := readCorpus(t)
	for _, group := range [][]mutation{vectors.InvalidMembers, vectors.InvalidSemantics} {
		for _, entry := range group {
			t.Run(entry.ID, func(t *testing.T) {
				expectRecord(t, entry.Record, mutate(t, vectors.Valid[entry.Record], entry.Path, entry.Value), nil)
			})
		}
	}
}

func TestDefinitionFilesSharedRaw(t *testing.T) {
	vectors := readCorpus(t)
	for _, entry := range vectors.Raw {
		t.Run(entry.ID, func(t *testing.T) {
			seed := vectors.Valid[entry.Record]
			var compact bytes.Buffer
			if err := json.Compact(&compact, seed); err != nil {
				t.Fatal(err)
			}
			raw := compact.Bytes()
			if entry.Find != "" {
				if bytes.Count(raw, []byte(entry.Find)) != 1 || (entry.Replace == nil) == (entry.ReplaceHex == nil) {
					t.Fatal("raw edit needs one matching site and one replacement")
				}
				var replacement []byte
				if entry.Replace != nil {
					replacement = []byte(*entry.Replace)
				} else {
					replacement = fromHex(t, *entry.ReplaceHex)
				}
				raw = bytes.Replace(raw, []byte(entry.Find), replacement, 1)
			}
			raw = append(fromHex(t, entry.PrependHex), raw...)
			raw = append(raw, fromHex(t, entry.AppendHex)...)
			if bytes.Equal(raw, compact.Bytes()) {
				t.Fatal("raw edit did not change the seed")
			}
			var want []byte
			if entry.Accept {
				want = seed
			}
			expectRecord(t, entry.Record, raw, want)
		})
	}
}

func TestDefinitionFilesListBounds(t *testing.T) {
	vectors := readCorpus(t)
	digest := strings.Repeat("a", 64)
	fileList := func(count int) any {
		files := make([]DefinitionFileV1, count)
		for i := range files {
			files[i] = DefinitionFileV1{Path: fmt.Sprintf("%03d.sh", i), SHA256: digest}
		}
		return files
	}
	pathList := func(count int) any {
		paths := make([]string, count)
		for i := range paths {
			paths[i] = fmt.Sprintf("%03d.sh", i)
		}
		return paths
	}
	scopeList := func(count int) any {
		scopes := make([]DefinitionFileScopeV1, count)
		for i := range scopes {
			scopes[i] = DefinitionFileScopeV1{
				ScopeID: identifierAt(1, i), ItemID: identifierAt(2, i), AttemptID: identifierAt(3, i),
				Kind: DefinitionFilesScopeKindV1, Root: "/Definitions/", Paths: []string{"a.sh"},
			}
		}
		return scopes
	}
	for _, tc := range []struct {
		name, record string
		path         []any
		maximum      int
		list         func(int) any
	}{
		{"files", receiptRecord, []any{"files"}, DefinitionFilesV1FilesPerScope, fileList},
		{"paths", pageRecord, []any{"scopes", 0.0, "paths"}, DefinitionFilesV1FilesPerScope, pathList},
		{"scopes", pageRecord, []any{"scopes"}, DefinitionFilesV1ScopesPerPage, scopeList},
	} {
		t.Run(tc.name, func(t *testing.T) {
			atLimit := mutate(t, vectors.Valid[tc.record], tc.path, marshal(t, tc.list(tc.maximum)))
			expectRecord(t, tc.record, atLimit, atLimit)
			over := mutate(t, vectors.Valid[tc.record], tc.path, marshal(t, tc.list(tc.maximum+1)))
			expectRecord(t, tc.record, over, nil)
		})
	}
}

func TestDefinitionFilesValueBounds(t *testing.T) {
	vectors := readCorpus(t)
	seconds := uint64(deviceauthv2.DeviceAuthenticationV2MaximumUnixSeconds)
	for _, tc := range []struct {
		name, record  string
		path          []any
		atLimit, over any
	}{
		// "." sorts before "f", so the longer first path stays in order.
		{"path", receiptRecord, []any{"files", 0.0, "path"},
			"." + strings.Repeat("a", DefinitionFilesV1PathAsciiBytes-1), "." + strings.Repeat("a", DefinitionFilesV1PathAsciiBytes)},
		{"scope path", pageRecord, []any{"scopes", 0.0, "paths", 0.0},
			"." + strings.Repeat("a", DefinitionFilesV1PathAsciiBytes-1), "." + strings.Repeat("a", DefinitionFilesV1PathAsciiBytes)},
		{"root", pageRecord, []any{"scopes", 0.0, "root"},
			"/" + strings.Repeat("a", DefinitionFilesV1RootAsciiBytes-2) + "/", "/" + strings.Repeat("a", DefinitionFilesV1RootAsciiBytes-1) + "/"},
		{"size", receiptRecord, []any{"files", 0.0, "size"}, DefinitionFilesV1FileSizeBytes, DefinitionFilesV1FileSizeBytes + 1},
		{"observedAt", receiptRecord, []any{"observedAt"}, seconds, seconds + 1},
		{"issuedAt", pageRecord, []any{"scopes", 0.0, "issuedAt"}, seconds, seconds + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			atLimit := mutate(t, vectors.Valid[tc.record], tc.path, marshal(t, tc.atLimit))
			expectRecord(t, tc.record, atLimit, atLimit)
			expectRecord(t, tc.record, mutate(t, vectors.Valid[tc.record], tc.path, marshal(t, tc.over)), nil)
		})
	}
}

// The largest valid record must fit its byte bound, or a server could issue a
// scope that no reader can answer.
func TestDefinitionFilesByteBounds(t *testing.T) {
	vectors := readCorpus(t)
	seconds := uint64(deviceauthv2.DeviceAuthenticationV2MaximumUnixSeconds)
	paths := make([]string, DefinitionFilesV1FilesPerScope)
	files := make([]DefinitionFileV1, len(paths))
	for i := range paths {
		paths[i] = fmt.Sprintf("%03d", i) + strings.Repeat("a", DefinitionFilesV1PathAsciiBytes-3)
		files[i] = DefinitionFileV1{Path: paths[i], Size: DefinitionFilesV1FileSizeBytes, SHA256: strings.Repeat("a", 64)}
	}
	scopes := make([]DefinitionFileScopeV1, DefinitionFilesV1ScopesPerPage)
	for i := range scopes {
		scopes[i] = DefinitionFileScopeV1{
			ScopeID: identifierAt(1, i), ItemID: identifierAt(2, i), AttemptID: identifierAt(3, i),
			Kind: DefinitionFilesScopeKindV1, Root: "/" + strings.Repeat("a", DefinitionFilesV1RootAsciiBytes-2) + "/",
			Paths: paths, IssuedAt: seconds,
		}
	}
	cursor := identifierAt(2, len(scopes))
	for _, tc := range []struct {
		record  string
		maximum int
		largest any
	}{
		{receiptRecord, int(deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes), DefinitionFileReceiptV1{
			SchemaID: DefinitionFileReceiptSchemaIDV1, ProtocolVersion: DefinitionFilesV1FormatVersion,
			ScopeID: identifierAt(1, 0), AttemptID: identifierAt(3, 0), ObservedAt: seconds, Files: files,
		}},
		{pageRecord, DefinitionFilesV1ScopePageBytes, DefinitionFileScopePageV1{
			SchemaID: DefinitionFileScopePageSchemaIDV1, ProtocolVersion: DefinitionFilesV1FormatVersion,
			Scopes: scopes, NextAfter: &cursor,
		}},
	} {
		t.Run(tc.record, func(t *testing.T) {
			largest := marshal(t, tc.largest)
			expectRecord(t, tc.record, largest, largest)
			seed := vectors.Valid[tc.record]
			atLimit := append(bytes.Clone(seed), bytes.Repeat([]byte{' '}, tc.maximum-len(seed))...)
			expectRecord(t, tc.record, atLimit, seed)
			expectRecord(t, tc.record, append(atLimit, '\n'), nil)
		})
	}
}

func identifierAt(prefix, index int) string {
	return fmt.Sprintf("%d0000000-0000-4000-8000-%012d", prefix, index)
}

// expectRecord also checks that the other decoder refuses the same bytes.
func expectRecord(t *testing.T, record string, raw, want []byte) {
	t.Helper()
	if decoders[record] == nil {
		t.Fatalf("unknown record %q", record)
	}
	for name, decode := range decoders {
		got, err := decode(raw)
		if name != record || want == nil {
			if err == nil {
				t.Fatalf("%s unexpectedly accepted %d bytes", name, len(raw))
			}
			if !reflect.ValueOf(got).IsZero() {
				t.Fatal("refusal returned a partial record")
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s refused %d bytes: %v", name, len(raw), err)
		}
		// Compare every member, including zero, null and empty lists.
		if encoded := marshal(t, got); !reflect.DeepEqual(parsed(t, encoded), parsed(t, want)) {
			t.Fatalf("decoded %s = %s, want %s", name, encoded, want)
		}
	}
}

func mutate(t *testing.T, seed []byte, path []any, value json.RawMessage) []byte {
	t.Helper()
	if len(path) == 0 {
		t.Fatal("empty mutation path")
	}
	root := parsed(t, seed)
	target := root
	for _, step := range path[:len(path)-1] {
		switch step := step.(type) {
		case string:
			target = target.(map[string]any)[step]
		case float64:
			target = target.([]any)[int(step)]
		}
	}
	switch step := path[len(path)-1].(type) {
	case string:
		fields := target.(map[string]any)
		if value != nil {
			fields[step] = parsed(t, value)
		} else if _, exists := fields[step]; exists {
			delete(fields, step)
		} else {
			t.Fatalf("cannot delete missing member %q", step)
		}
	case float64:
		target.([]any)[int(step)] = parsed(t, value)
	default:
		t.Fatalf("invalid mutation step %v", step)
	}
	if reflect.DeepEqual(root, parsed(t, seed)) {
		t.Fatal("mutation did not change the seed")
	}
	return marshal(t, root)
}

func parsed(t *testing.T, raw []byte) any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func marshal(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fromHex(t *testing.T, encoded string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
