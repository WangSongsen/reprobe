package contract_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

func TestRetestProtoContract(t *testing.T) {
	t.Parallel()

	file := retestDescriptor(t)
	const serviceName = "RTSPEvidenceService"
	const methodName = "RetestRTSPWeakCredential"
	if got := file.Services().Len(); got != 1 {
		t.Fatalf("%s declares %d services, want 1", file.Path(), got)
	}
	service := file.Services().ByName(serviceName)
	if service == nil {
		t.Fatalf("%s is missing service %s", file.Path(), serviceName)
	}
	if got := service.Methods().Len(); got != 1 {
		t.Fatalf("%s declares %d methods, want 1", service.FullName(), got)
	}
	method := service.Methods().ByName(methodName)
	if method == nil {
		t.Fatalf("%s is missing method %s", service.FullName(), methodName)
	}
	if method.IsStreamingClient() || method.IsStreamingServer() {
		t.Errorf("%s must be unary", method.FullName())
	}
	if got := method.Input().FullName(); got != "reprobe.v1.RetestRTSPWeakCredentialRequest" {
		t.Errorf("%s input = %s, want reprobe.v1.RetestRTSPWeakCredentialRequest", method.FullName(), got)
	}
	if got := method.Output().FullName(); got != "reprobe.v1.RetestRTSPWeakCredentialResponse" {
		t.Errorf("%s output = %s, want reprobe.v1.RetestRTSPWeakCredentialResponse", method.FullName(), got)
	}

	// These allowlists define the entire wire payload, including field numbers.
	// Credential values and unredacted protocol data have no field in any message.
	messages := map[protoreflect.Name][]wireField{
		"RetestRTSPWeakCredentialRequest": {
			{1, "run_id", "string", false},
			{2, "scope_id", "string", false},
			{3, "authorization_receipt_ref", "string", false},
			{4, "target_alias", "string", false},
			{5, "host", "string", false},
			{6, "port", "uint32", false},
			{7, "path", "string", false},
			{8, "credential_ref", "string", false},
			{9, "attempt_timeout_ms", "uint32", false},
			{10, "total_timeout_ms", "uint32", false},
		},
		"RetestRTSPWeakCredentialResponse": {
			{1, "evidence", "reprobe.v1.EvidenceBundle", false},
			{2, "audit_event_id", "string", false},
		},
		"EvidenceBundle": {
			{1, "schema_version", "string", false},
			{2, "evidence_id", "string", false},
			{3, "run_id", "string", false},
			{4, "fingerprint_key_id", "string", false},
			{5, "target_fingerprint", "string", false},
			{6, "probe", "reprobe.v1.ProbeSpec", false},
			{7, "attempts", "repeated reprobe.v1.Attempt", false},
			{8, "collector_version", "string", false},
			{9, "collected_at", "google.protobuf.Timestamp", false},
		},
		"ProbeSpec": {
			{1, "protocol", "string", false},
			{2, "method", "string", false},
			{3, "timeout_ms", "uint32", false},
			{4, "credential_groups", "uint32", false},
			{5, "max_network_round_trips", "uint32", false},
		},
		"Attempt": {
			{1, "id", "string", false},
			{2, "kind", "reprobe.v1.AttemptKind", false},
			{3, "outcome", "reprobe.v1.AttemptOutcome", false},
			{4, "rtsp_status", "uint32", true},
			{5, "auth_scheme", "reprobe.v1.AuthScheme", true},
			{6, "realm_fingerprint", "string", true},
			{7, "sdp_valid", "bool", true},
			{8, "error_class", "reprobe.v1.ErrorClass", true},
			{9, "latency_ms", "uint32", true},
		},
	}
	if got := file.Messages().Len(); got != len(messages) {
		t.Errorf("%s declares %d messages, want %d", file.Path(), got, len(messages))
	}
	for name, want := range messages {
		t.Run(string(name), func(t *testing.T) {
			checkMessage(t, file.Messages().ByName(name), want)
		})
	}

	enums := map[protoreflect.Name][]protoreflect.Name{
		"AttemptKind": {
			"ATTEMPT_KIND_UNSPECIFIED",
			"ATTEMPT_KIND_ANONYMOUS",
			"ATTEMPT_KIND_HISTORICAL_CREDENTIAL",
			"ATTEMPT_KIND_NEGATIVE_CONTROL",
		},
		"AttemptOutcome": {
			"ATTEMPT_OUTCOME_UNSPECIFIED",
			"ATTEMPT_OUTCOME_ACCEPTED",
			"ATTEMPT_OUTCOME_REJECTED",
			"ATTEMPT_OUTCOME_TIMEOUT",
			"ATTEMPT_OUTCOME_CONNECTION_ERROR",
			"ATTEMPT_OUTCOME_PROTOCOL_ERROR",
			"ATTEMPT_OUTCOME_UNSUPPORTED_AUTH",
		},
		"AuthScheme": {
			"AUTH_SCHEME_UNSPECIFIED",
			"AUTH_SCHEME_DIGEST",
			"AUTH_SCHEME_BASIC",
			"AUTH_SCHEME_OTHER",
		},
		"ErrorClass": {
			"ERROR_CLASS_UNSPECIFIED",
			"ERROR_CLASS_DEADLINE_EXCEEDED",
			"ERROR_CLASS_TOTAL_BUDGET_EXHAUSTED",
			"ERROR_CLASS_DNS_FAILURE",
			"ERROR_CLASS_CONNECTION_REFUSED",
			"ERROR_CLASS_CONNECTION_RESET",
			"ERROR_CLASS_IO_ERROR",
			"ERROR_CLASS_MALFORMED_RTSP",
			"ERROR_CLASS_INVALID_SDP",
			"ERROR_CLASS_UNEXPECTED_STATUS",
			"ERROR_CLASS_CHALLENGE_MISMATCH",
			"ERROR_CLASS_UNSUPPORTED_AUTH_SCHEME",
		},
	}
	if got := file.Enums().Len(); got != len(enums) {
		t.Errorf("%s declares %d enums, want %d", file.Path(), got, len(enums))
	}
	for name, want := range enums {
		t.Run(string(name), func(t *testing.T) {
			enum := file.Enums().ByName(name)
			if enum == nil {
				t.Fatalf("%s is missing enum %s", file.Path(), name)
			}
			if got := enum.Values().Len(); got != len(want) {
				t.Errorf("%s has %d values, want %d", enum.FullName(), got, len(want))
			}
			for number, name := range want {
				value := enum.Values().ByNumber(protoreflect.EnumNumber(number))
				if value == nil || value.Name() != name {
					t.Errorf("%s value %d = %v, want %s", enum.FullName(), number, value, name)
				}
			}
		})
	}
}

func retestDescriptor(t *testing.T) protoreflect.FileDescriptor {
	t.Helper()

	const protoPath = "reprobe/v1/reprobe.proto"
	root := filepath.Join("..", "..")
	path := filepath.Join(root, "proto", protoPath)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("descriptor for %s is missing: %v", protoPath, err)
	}
	output := filepath.Join(t.TempDir(), "reprobe.binpb")
	build := exec.CommandContext(t.Context(), "buf", "build", "--as-file-descriptor-set", "-o", output)
	build.Dir = root
	if log, err := build.CombinedOutput(); err != nil {
		t.Fatalf("buf build descriptor: %v\n%s", err, log)
	}
	content, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read descriptor set: %v", err)
	}
	var set descriptorpb.FileDescriptorSet
	if err := proto.Unmarshal(content, &set); err != nil {
		t.Fatalf("decode descriptor set: %v", err)
	}
	files, err := protodesc.NewFiles(&set)
	if err != nil {
		t.Fatalf("register descriptor set: %v", err)
	}
	file, err := files.FindFileByPath(protoPath)
	if err != nil {
		t.Fatalf("descriptor for %s is missing: %v", protoPath, err)
	}
	if got := file.Package(); got != "reprobe.v1" {
		t.Errorf("%s package = %s, want reprobe.v1", file.Path(), got)
	}
	const goPackage = "github.com/WangSongsen/reprobe/gen/go/reprobe/v1;reprobev1"
	if got := file.Options().(*descriptorpb.FileOptions).GetGoPackage(); got != goPackage {
		t.Errorf("%s go_package = %s, want %s", file.Path(), got, goPackage)
	}
	for _, descriptor := range set.File {
		switch descriptor.GetName() {
		case protoPath, "google/protobuf/timestamp.proto":
		default:
			t.Errorf("unexpected file in contract descriptor set: %s", descriptor.GetName())
		}
	}
	return file
}

type wireField struct {
	number   protoreflect.FieldNumber
	name     protoreflect.Name
	wireType string
	optional bool
}

func checkMessage(t *testing.T, message protoreflect.MessageDescriptor, want []wireField) {
	t.Helper()

	if message == nil {
		t.Fatal("message is missing")
	}
	if got := message.Fields().Len(); got != len(want) {
		t.Errorf("%s has %d fields, want %d", message.FullName(), got, len(want))
	}
	for _, expected := range want {
		field := message.Fields().ByNumber(expected.number)
		if field == nil {
			t.Errorf("%s is missing field %d (%s)", message.FullName(), expected.number, expected.name)
			continue
		}
		wireType := field.Kind().String()
		switch field.Kind() {
		case protoreflect.EnumKind:
			wireType = string(field.Enum().FullName())
		case protoreflect.MessageKind:
			wireType = string(field.Message().FullName())
		}
		if field.IsList() {
			wireType = "repeated " + wireType
		}
		got := wireField{field.Number(), field.Name(), wireType, field.HasOptionalKeyword()}
		if got != expected {
			t.Errorf("%s field %d = %+v, want %+v", message.FullName(), expected.number, got, expected)
		}
	}
}
