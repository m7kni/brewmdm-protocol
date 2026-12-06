package protocol

import (
	"encoding/json"
	"reflect"
	"strings"
	"unicode/utf8"
)

func validAdminScriptsV1(scripts []AdminScriptV1) bool {
	if len(scripts) == 0 || len(scripts) > AdminScriptMaximumScriptsV1 {
		return false
	}
	for i, script := range scripts {
		if !adminScriptUUID(script.ScriptID) || !adminScriptUUID(script.RevisionID) ||
			(i > 0 && scripts[i-1].ScriptID >= script.ScriptID) || script.RunAs != adminScriptRunAsV1 ||
			!adminScriptText(script.Source, AdminScriptSourceUtf8BytesV1) || script.Source == "" || strings.ContainsRune(script.Source, 0) ||
			(script.AttributeDefinitionID != nil && !adminScriptUUID(*script.AttributeDefinitionID)) ||
			script.Limits.TimeoutMillis < AdminScriptMinimumTimeoutMillisV1 || script.Limits.TimeoutMillis > AdminScriptMaximumTimeoutMillisV1 ||
			script.Limits.OutputBytes > AdminScriptMaximumOutputUtf8BytesV1 ||
			len(script.RedactOutputKeys) > AdminScriptMaximumRedactionKeysV1 {
			return false
		}
		switch script.Schedule.Kind {
		case "once":
			if script.Schedule.IntervalSeconds != nil {
				return false
			}
		case "recurring":
			if interval := script.Schedule.IntervalSeconds; interval == nil || *interval < AdminScriptMinimumIntervalSecondsV1 || *interval > AdminScriptMaximumIntervalSecondsV1 {
				return false
			}
		default:
			return false
		}
		for j, key := range script.RedactOutputKeys {
			if !adminScriptKey(key) || (j > 0 && script.RedactOutputKeys[j-1] >= key) {
				return false
			}
		}
	}
	return true
}

func adminScriptKey(key string) bool {
	if key == "" || len(key) > AdminScriptRedactionKeyAsciiBytesV1 {
		return false
	}
	for i := 0; i < len(key); i++ {
		b := key[i]
		if b != '_' && (b < 'A' || b > 'Z') && (b < 'a' || b > 'z') && (i == 0 || b < '0' || b > '9') {
			return false
		}
	}
	return true
}

func adminScriptUUID(value string) bool {
	_, err := decodeUUID(value)
	return err == nil
}

func adminScriptText(value string, limit int) bool {
	return len(value) <= limit && utf8.ValidString(value)
}

// DecodeAdminScriptResultV1 validates closed result data, not sender identity or
// policy authority. Use ValidateAdminScriptResultContextV1 after authentication.
func DecodeAdminScriptResultV1(raw []byte) (AdminScriptResultV1, error) {
	var value AdminScriptResultV1
	if len(raw) > AdminScriptResultOuterIngressBytesV1 || !utf8.Valid(raw) {
		return value, ErrInvalidProtocol
	}
	preflight := jsonPreflight{raw: raw, maximumNodes: AdminScriptResultAggregateJsonNodesV1, maximumDepth: AdminScriptResultNestingDepthV1}
	if preflight.run() != nil || !validPolicyShapeV4(raw, reflect.TypeOf(value), false) ||
		json.Unmarshal(raw, &value) != nil || !validAdminScriptResultV1(value) {
		return AdminScriptResultV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func validAdminScriptResultV1(value AdminScriptResultV1) bool {
	if value.SchemaID != AdminScriptResultSchemaIDV1 || !adminScriptUUID(value.InstanceID) || !adminScriptUUID(value.DeviceID) ||
		!adminScriptUUID(value.ScriptID) || !adminScriptUUID(value.RevisionID) || !adminScriptUUID(value.RunID) ||
		value.EffectiveRevision > effectivePolicyMaximumSafeInteger || value.ExitCode > AdminScriptMaximumExitCodeV1 ||
		value.DurationMillis > AdminScriptMaximumTimeoutMillisV1 || !utf8.ValidString(value.Stdout) || !utf8.ValidString(value.Stderr) ||
		len(value.Stdout) > AdminScriptMaximumOutputUtf8BytesV1 ||
		len(value.Stderr) > AdminScriptMaximumOutputUtf8BytesV1-len(value.Stdout) {
		return false
	}
	return value.Attribute == nil || (value.ExitCode == 0 && adminScriptUUID(value.Attribute.DefinitionID) &&
		adminScriptText(value.Attribute.Value, AdminScriptMaximumAttributeUtf8BytesV1))
}

// ValidateAdminScriptResultContextV1 binds a result to the authenticated sender's
// exact, previously verified effective policy. It does not verify signatures or
// authenticate the sender, and cannot establish that arbitrary text is secret-free.
func ValidateAdminScriptResultContextV1(value AdminScriptResultV1, policy EffectivePolicyBundleV4) error {
	if !validAdminScriptResultV1(value) || !validAdminScriptsV1(policy.Payload.AdminScripts) ||
		value.InstanceID != policy.InstanceID || value.DeviceID != policy.DeviceID || value.EffectiveRevision != policy.EffectiveRevision {
		return ErrInvalidProtocol
	}
	for _, script := range policy.Payload.AdminScripts {
		if script.ScriptID != value.ScriptID {
			continue
		}
		if script.RevisionID != value.RevisionID || value.DurationMillis > script.Limits.TimeoutMillis ||
			uint64(len(value.Stdout)+len(value.Stderr)) > script.Limits.OutputBytes ||
			!maskedAdminScriptText(value.Stdout, script.RedactOutputKeys) || !maskedAdminScriptText(value.Stderr, script.RedactOutputKeys) {
			return ErrInvalidProtocol
		}
		if a := value.Attribute; a != nil && (script.AttributeDefinitionID == nil || a.DefinitionID != *script.AttributeDefinitionID ||
			!maskedAdminScriptText(a.Value, script.RedactOutputKeys)) {
			return ErrInvalidProtocol
		}
		return nil
	}
	return ErrInvalidProtocol
}

func maskedAdminScriptText(text string, keys []string) bool {
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\r' || r == '\n' }) {
		key, value, found := strings.Cut(line, "=")
		if !found || value == "[REDACTED]" {
			continue
		}
		for _, protected := range keys {
			if key == protected {
				return false
			}
		}
	}
	return true
}
