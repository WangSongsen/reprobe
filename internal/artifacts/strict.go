package artifacts

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// 完整性敏感的 JSON 一律严格解码：未知字段、重复 key、尾随数据与非字符串
// 对象 key 全部被拒绝，因此被修改过的 marker 或 manifest 无法通过新增或
// 遮蔽成员来蒙混过关。
//
// 契约：DecodeStrict 只强制形状。顶层 JSON null（解码为零值 struct）
// 不会报错，因此调用方必须随后校验业务不变量——每个生产调用点都在信任
// 结果之前配套一次 valid() 检查。
var errMalformedJSON = errors.New("malformed json")

// DecodeStrict 是严格解码器的导出入口，使 artifacts 包之外的调用方
// （如 dispatcher 的 probe lease）共享同一契约，而不是维护第二个解析器。
func DecodeStrict(raw []byte, dst any) error {
	return decodeStrict(raw, dst)
}

func decodeStrict(raw []byte, dst any) error {
	if !utf8.Valid(raw) {
		return errMalformedJSON
	}
	if err := checkUniqueKeys(bytes.NewReader(raw)); err != nil {
		return errMalformedJSON
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errMalformedJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return errMalformedJSON
	}
	return nil
}

func marshalStrict(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}

func checkUniqueKeys(r io.Reader) error {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	return walkUnique(dec)
}

func walkUnique(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok || seen[key] {
				return errMalformedJSON
			}
			seen[key] = true
			if err := walkUnique(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := walkUnique(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	default:
		return nil
	}
}
