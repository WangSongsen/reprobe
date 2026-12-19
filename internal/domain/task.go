// Package domain 校验本地 artifact，不解析名称或机密。
package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type Transport string
type FindingKind string

const (
	TCP                Transport   = "tcp"
	RTSPWeakCredential FindingKind = "rtsp_weak_credential"
	MaxTaskBytes                   = 64 << 10
)

type RetestTask struct {
	SchemaVersion string        `json:"schema_version"`
	TaskID        string        `json:"task_id"`
	CreatedAt     string        `json:"created_at"`
	Target        Target        `json:"target"`
	Finding       Finding       `json:"finding"`
	Authorization Authorization `json:"authorization"`
}

type Target struct {
	Host      string    `json:"host"`
	Port      uint16    `json:"port"`
	Path      string    `json:"path"`
	Transport Transport `json:"transport"`
}

type Finding struct {
	Kind            FindingKind `json:"kind"`
	SourceFindingID string      `json:"source_finding_id"`
	CredentialRef   string      `json:"credential_ref"`
	ObservedAt      string      `json:"observed_at"`
}

type Authorization struct {
	ScopeID string `json:"scope_id"`
}

// TaskPolicy 保存一个 capability 实例的公开 allowlist。
type TaskPolicy struct {
	ScopeID string
	Targets []Target
}

var (
	identifier     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hostLabel      = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	numericHost    = regexp.MustCompile(`(?i)^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+))*$`)
	pathChars      = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	timestamp      = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
	errInvalidTask = errors.New("invalid retest task")
)

// ParseRetestTask 检查内在契约。dispatch 之前调用 ValidateTaskPolicy。
func ParseRetestTask(raw []byte) (RetestTask, error) {
	var task RetestTask
	if len(raw) > MaxTaskBytes || !strictJSON(raw, &task) || !task.valid() {
		return RetestTask{}, errInvalidTask
	}
	return task, nil
}

func (t RetestTask) valid() bool {
	f := t.Finding
	switch f.CredentialRef {
	case "__proto__", "constructor", "prototype":
		return false
	}
	return t.SchemaVersion == "reprobe.task.v1" && identifier.MatchString(t.TaskID) &&
		identifier.MatchString(t.Authorization.ScopeID) && identifier.MatchString(f.SourceFindingID) &&
		identifier.MatchString(f.CredentialRef) && f.Kind == RTSPWeakCredential &&
		canonicalTime(t.CreatedAt) != "" && canonicalTime(f.ObservedAt) != "" &&
		t.Target.Transport == TCP && t.Target.Port > 0 && validHost(t.Target.Host) &&
		pathChars.MatchString(t.Target.Path) && path.Clean(t.Target.Path) == t.Target.Path
}

func validHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && ip.String() == host && !ip.Is4In6() && ip.IsGlobalUnicast()
	}
	if len(host) > 253 || strings.EqualFold(host, "localhost") || numericHost.MatchString(host) {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func canonicalTime(s string) string {
	// time.Parse 还会接受个位数的小时、逗号分隔的小数秒和溢出的时区。
	if !timestamp.MatchString(s) {
		return ""
	}
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || v.UTC().Year() < 1 || v.UTC().Year() > 9999 {
		return ""
	}
	return v.UTC().Format(time.RFC3339Nano)
}

// ValidateTaskPolicy 匹配完整的 target 元组。凭据绑定仍是能够访问凭据
// 记录的服务的职责。
func ValidateTaskPolicy(task RetestTask, policy TaskPolicy) error {
	if !task.valid() || policy.ScopeID != task.Authorization.ScopeID || !slices.Contains(policy.Targets, task.Target) {
		return errors.New("task outside configured scope")
	}
	return nil
}

// NormalizeTask 使用固定的 JSON 字段顺序和 UTC 时刻。保留 target 的精确
// 拼写，因为它们参与服务的授权检查。
func NormalizeTask(task RetestTask) ([]byte, string, error) {
	if !task.valid() {
		return nil, "", errInvalidTask
	}
	task.CreatedAt = canonicalTime(task.CreatedAt)
	task.Finding.ObservedAt = canonicalTime(task.Finding.ObservedAt)
	raw, err := json.Marshal(task)
	if err != nil {
		return nil, "", errInvalidTask
	}
	return raw, fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), nil
}

// strictJSON 要求每个带 tag 的字段恰好出现一次，包括可空字段。
// 单靠 encoding/json 会折叠键的大小写并接受重复成员。绝不向外传播可能
// 包含不可信输入的解码器错误。
func strictJSON[T any](raw []byte, dst *T) bool {
	if !utf8.Valid(raw) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if !matchesShape(dec, reflect.TypeFor[T]()) {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF && json.Unmarshal(raw, dst) == nil
}

func matchesShape(dec *json.Decoder, shape reflect.Type) bool {
	token, err := dec.Token()
	if err != nil {
		return false
	}
	if token == nil {
		return shape.Kind() == reflect.Pointer
	}
	if shape.Kind() == reflect.Pointer {
		shape = shape.Elem()
	}
	switch shape.Kind() {
	case reflect.Struct:
		if token != json.Delim('{') {
			return false
		}
		required := make(map[string]reflect.Type, shape.NumField())
		for field := range shape.Fields() {
			required[field.Tag.Get("json")] = field.Type
		}
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			if err != nil || !ok || required[name] == nil || !matchesShape(dec, required[name]) {
				return false
			}
			delete(required, name)
		}
		closeToken, err := dec.Token()
		return err == nil && closeToken == json.Delim('}') && len(required) == 0
	case reflect.Slice:
		if token != json.Delim('[') {
			return false
		}
		for dec.More() {
			if !matchesShape(dec, shape.Elem()) {
				return false
			}
		}
		closeToken, err := dec.Token()
		return err == nil && closeToken == json.Delim(']')
	default:
		// Unmarshal 检查标量类型和数值范围。
		_, nested := token.(json.Delim)
		return !nested
	}
}
